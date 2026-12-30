package dev.rustmail

import android.accounts.Account
import android.app.Application
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.ClearTokenRequest
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.auth.api.identity.RevokeAccessRequest
import com.google.android.gms.common.api.Scope
import com.google.firebase.messaging.FirebaseMessaging
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object Native {
    init { System.loadLibrary("rustmail_core") }
    @JvmStatic external fun call(path: String, key: ByteArray, request: String): String
}

internal data class MailAccount(val id: String, val email: String)
internal data class MailRow(val account: String, val message: JSONObject) {
    val id: String get() = message.getString("id")
}

internal class MailFault(val code: String) : Exception(code)

internal fun json(vararg values: Pair<String, Any?>) = JSONObject().apply {
    for ((key, value) in values) if (value != null) put(key, value)
}
internal fun JSONArray.objects() = (0 until length()).map(::getJSONObject)
internal fun JSONArray.strings() = (0 until length()).map(::getString)
internal fun Any?.objectOrNull() = this as? JSONObject
internal fun Any?.textOrNull() = this as? String
internal fun JSONObject.array(key: String) = optJSONArray(key) ?: JSONArray()

open class RustMailApp : Application() {
    internal open val otpInbox: OtpInbox by lazy { GmailOtpInbox(data) }
    internal val data by lazy { MailData(this) }
    override fun onCreate() {
        super.onCreate()
        data.push = PushConfig.load(this)
        MailSync.schedule(this)
    }
}

internal val Context.mail: MailData get() = (applicationContext as RustMailApp).data

internal class Vault(private val context: Context) {
    private val preferences = context.getSharedPreferences("vault", Context.MODE_PRIVATE)

    @Synchronized
    private fun secret(): SecretKey {
        val vault = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return vault.getKey("rustmail.vault.v1", null) as? SecretKey
            ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(KeyGenParameterSpec.Builder("rustmail.vault.v1",
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256).build())
                generateKey()
            }
    }

    @Synchronized
    fun read(name: String): ByteArray? {
        val encoded = preferences.getString(name, null) ?: return null
        val packed = Base64.decode(encoded, Base64.NO_WRAP)
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, secret(), GCMParameterSpec(128, packed.copyOfRange(0, 12)))
            updateAAD(name.toByteArray())
            doFinal(packed, 12, packed.size - 12)
        }
    }

    @Synchronized
    fun write(name: String, value: ByteArray) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, secret())
            updateAAD(name.toByteArray())
        }
        val encoded = Base64.encodeToString(cipher.iv + cipher.doFinal(value), Base64.NO_WRAP)
        check(preferences.edit().putString(name, encoded).commit())
    }

    fun remove(name: String) { preferences.edit().remove(name).apply() }

    val databaseKey: ByteArray by lazy {
        read("db") ?: ByteArray(32).also { SecureRandom().nextBytes(it); write("db", it) }
    }
}

internal class MailData(val context: Context) {
    internal val vault = Vault(context)
    val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
    private val locks = ConcurrentHashMap<String, Mutex>()
    private val authorization = Identity.getAuthorizationClient(context)
    private val scopes = listOf(Scope("https://www.googleapis.com/auth/gmail.modify"))
    private val database = context.noBackupFilesDir.resolve("rustmail.sqlite").path

    suspend fun <T> serial(account: String, block: suspend () -> T): T =
        locks.computeIfAbsent(account) { Mutex() }.withLock { block() }

    suspend fun call(op: String, vararg args: Pair<String, Any?>): Any? = withContext(Dispatchers.IO) {
        val request = json("op" to op, *args)
        val result = JSONObject(Native.call(database, vault.databaseKey, request.toString()))
        if (result.has("error")) throw MailFault(result.getString("error"))
        result.opt("data").takeUnless { it == JSONObject.NULL }
    }

    suspend fun accounts() = (call("accounts") as JSONArray).objects().map {
        MailAccount(it.getString("id"), it.getString("email"))
    }

    internal fun gmailRequest(email: String?): AuthorizationRequest {
        val request = AuthorizationRequest.builder().setRequestedScopes(scopes)
        if (email != null) request.setAccount(Account(email, "com.google"))
        return request.build()
    }

    suspend fun authorize(email: String?): AuthorizationResult =
        authorization.authorize(gmailRequest(email)).await()

    fun authorizationResult(intent: android.content.Intent) = authorization.getAuthorizationResultFromIntent(intent)

    suspend fun connect(result: AuthorizationResult, email: String?): MailAccount {
        val token = result.accessToken?.takeIf { it.isNotBlank() } ?: throw MailFault("authorization_required")
        if (!result.grantedScopes.containsAll(scopes.map { it.scopeUri })) throw MailFault("scope_denied")
        val connected = call("connect", "token" to token, "email" to email) as JSONObject
        return MailAccount(connected.getString("id"), connected.getString("email"))
    }

    private val verifiedTokens = ConcurrentHashMap<String, String>()

    suspend fun token(account: MailAccount): String {
        val result = authorize(account.email)
        val token = result.accessToken ?: throw MailFault("authorization_required")
        if (result.hasResolution()) throw MailFault("authorization_required")
        val fingerprint = java.security.MessageDigest.getInstance("SHA-256")
            .digest(token.toByteArray()).let { Base64.encodeToString(it, Base64.NO_WRAP) }
        if (verifiedTokens[account.id] != fingerprint) {
            call("verifyAccount", "account" to account.id, "token" to token)
            verifiedTokens[account.id] = fingerprint
        }
        return token
    }

    suspend fun clearToken(token: String) {
        authorization.clearToken(ClearTokenRequest.builder().setToken(token).build()).await()
    }

    suspend fun invalidate(account: MailAccount, token: String) {
        verifiedTokens.remove(account.id)
        clearToken(token)
    }

    suspend fun revoke(account: MailAccount) {
        authorization.revokeAccess(RevokeAccessRequest.builder()
            .setAccount(Account(account.email, "com.google")).setScopes(scopes).build()).await()
        verifiedTokens.remove(account.id)
    }

    fun enabled(key: String, account: String, default: Boolean = false) =
        prefs.getBoolean("$key/$account", default)

    fun toggle(key: String, account: String, checked: Boolean) {
        prefs.edit().putBoolean("$key/$account", checked).apply()
    }

    suspend fun list(account: String?, folder: String, query: String, offset: Int): List<MailRow> =
        (call("list", "account" to account, "folder" to folder, "query" to query, "offset" to offset) as JSONArray)
            .objects().map { MailRow(it.getString("account"), it.getJSONObject("message")) }

    suspend fun queueChange(account: String, id: String, type: String, add: List<String> = emptyList(),
                            remove: List<String> = emptyList()) {
        serial(account) {
            call("queueChange", "account" to account, "id" to id, "type" to type,
                "add" to JSONArray(add), "remove" to JSONArray(remove))
        }
        MailSync.enqueue(context, account)
    }

    suspend fun queueSend(account: String, draft: JSONObject) {
        serial(account) { call("queueSend", "account" to account, "draft" to draft) }
        MailSync.enqueue(context, account)
    }

    @Volatile internal var push: PushConfig? = null
    fun pushConfigured() = push != null

    fun configure(config: PushConfig) {
        check(push == null && !prefs.contains("push-config"))
        config.initialize(context)
        check(prefs.edit().putString("push-config", config.encode()).commit())
        push = config
    }

    fun alerting(account: String) = enabled("notify", account, true) && MailNotifications.available(context)

    private fun registration(account: String) = vault.read("relay/$account")?.let { JSONObject(it.decodeToString()) }

    suspend fun enroll(account: MailAccount, idToken: String) {
        val registration = registration(account.id) ?: json("slot" to account.id,
            "secret" to Base64.encodeToString(ByteArray(32).apply { SecureRandom().nextBytes(this) },
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING))
        val messaging = FirebaseMessaging.getInstance()
        relay("/register", registration, messaging.token.await(), idToken)
        vault.write("relay/${account.id}", registration.toString().encodeToByteArray())
        prefs.edit().remove("watch/${account.id}").apply()
        messaging.isAutoInitEnabled = true
        MailSync.enqueue(context, account.id)
    }

    suspend fun renewWatch(account: MailAccount, accessToken: String) {
        if (!pushConfigured()) return
        val registration = registration(account.id) ?: return
        val now = System.currentTimeMillis()
        val token = FirebaseMessaging.getInstance().token.await()
        val previous = vault.read("fcm/${account.id}")?.decodeToString()
        val expires = prefs.getLong("watch/${account.id}", 0)
        val alerting = alerting(account.id)
        if (expires > now + TimeUnit.DAYS.toMillis(1) && previous == token &&
            prefs.contains("push-alerts/${account.id}") && enabled("push-alerts", account.id) == alerting) return
        relay("/device", registration, token)
        toggle("push-alerts", account.id, alerting)
        val watch = call("watch", "account" to account.id, "token" to accessToken,
            "topic" to checkNotNull(push).topic) as JSONObject
        prefs.edit().putLong("watch/${account.id}", watch.getString("expiration").toLong()).apply()
        vault.write("fcm/${account.id}", token.encodeToByteArray())
    }

    suspend fun unlink(account: MailAccount) {
        serial(account.id) {
            val registration = registration(account.id)
            if (registration != null && pushConfigured()) {
                val remaining = relay("/unregister", registration).optInt("remaining", -1)
                if (remaining == 0) {
                    // Stop the watch only after the relay confirms there are no sibling devices.
                    runCatching { call("stop", "account" to account.id, "token" to token(account)) }
                }
            }
            revoke(account)
            removeLocal(account)
        }
    }

    suspend fun removeLocal(account: MailAccount) {
        call("unlink", "account" to account.id)
        vault.remove("relay/${account.id}")
        vault.remove("fcm/${account.id}")
        val ids = rules().filter { it.account != account.id }
        saveRules(ids)
        val edit = prefs.edit()
        for (key in prefs.all.keys) if (key.endsWith("/${account.id}")) edit.remove(key)
        edit.apply()
        MailNotifications.cancelAccount(context, account.id)
    }

    private suspend fun relay(path: String, registration: JSONObject, token: String? = null,
                              identity: String? = null): JSONObject = withContext(Dispatchers.IO) {
        val uri = URI(checkNotNull(push).relay + path)
        require(uri.scheme == "https" && uri.host != null && uri.userInfo == null)
        val connection = uri.toURL().openConnection() as javax.net.ssl.HttpsURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 10_000
            connection.readTimeout = 10_000
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            if (identity != null) connection.setRequestProperty("Authorization", "Bearer $identity")
            connection.outputStream.use { output ->
                output.write(json("slot" to registration.getString("slot"), "secret" to registration.getString("secret"),
                    "token" to token, "alerts" to alerting(registration.getString("slot"))).toString().encodeToByteArray())
            }
            if (connection.responseCode !in 200..299) throw MailFault("push_enrollment_failed")
            JSONObject(connection.inputStream.bufferedReader().use { it.readText() })
        } finally {
            connection.disconnect()
        }
    }

    fun rules(): List<OtpRule> = vault.read("otp-rules")?.decodeToString()?.let { serialized ->
        JSONArray(serialized).objects().map(OtpRule::from)
    } ?: emptyList()

    fun saveRules(rules: List<OtpRule>) {
        vault.write("otp-rules", JSONArray(rules.map(OtpRule::toJson)).toString().encodeToByteArray())
    }
}

internal fun newDraft(): JSONObject = json("id" to UUID.randomUUID().toString(),
    "to" to "", "subject" to "", "body" to "", "attachments" to JSONArray())

internal object MailSync {
    private val network = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
    fun schedule(context: Context) {
        WorkManager.getInstance(context).enqueueUniquePeriodicWork("mail-periodic",
            ExistingPeriodicWorkPolicy.UPDATE, PeriodicWorkRequestBuilder<MailWorker>(15, TimeUnit.MINUTES)
                .setConstraints(network).build())
    }

    fun inboxChange(context: Context, account: String) {
        val work = OneTimeWorkRequestBuilder<MailWorker>().setConstraints(network)
            .setInputData(workDataOf("account" to account, "receiveOnly" to true)).build()
        WorkManager.getInstance(context).enqueueUniqueWork("mail-arrival/$account", ExistingWorkPolicy.KEEP, work)
    }

    fun enqueue(context: Context, account: String? = null, history: String? = null, urgent: Boolean = false,
                foreground: Boolean = false) {
        val work = OneTimeWorkRequestBuilder<MailWorker>().setConstraints(network)
            .setInputData(workDataOf("account" to account.orEmpty(), "history" to history.orEmpty()))
        // Pre-Android 12 expedited work requires a foreground service.
        if (urgent && android.os.Build.VERSION.SDK_INT >= 31) {
            work.setExpedited(androidx.work.OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
        }
        // A backoff on a failed attachment upload must not block an incoming alert.
        // Use the event id so a retry cannot hold up a newer push for this account.
        val manager = WorkManager.getInstance(context)
        if (foreground) {
            manager.enqueueUniqueWork("mail-resume", ExistingWorkPolicy.KEEP, work.build())
        } else if (history != null) {
            manager.enqueueUniqueWork("mail-push/$account/$history", ExistingWorkPolicy.KEEP, work.build())
        } else {
            manager.enqueueUniqueWork("mail-sync/${account.orEmpty()}", ExistingWorkPolicy.APPEND_OR_REPLACE, work.build())
        }
    }
}
