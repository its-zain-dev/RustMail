package dev.rustmail

import android.app.KeyguardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.PowerManager
import android.os.SystemClock
import kotlinx.coroutines.*
import org.json.JSONArray
import org.json.JSONObject

// One budget per focused field. The clock is monotonic, so clock changes cannot
// prolong a session. Waiting on the network is included in the budget.
internal const val WINDOW_MS = 50_000L
internal const val RECENT_MS = 90_000L

internal fun nextCheck(elapsed: Long, failures: Int, requestMs: Long): Long? {
    if (elapsed !in 0 until WINDOW_MS || failures >= 4) return null
    val period = when {
        failures >= 2 -> 12_000L
        elapsed >= 32_000 || failures > 0 -> 8_000L
        else -> 4_000L
    }
    val sleep = maxOf(1_000L, period - requestMs)
    return sleep.takeIf { elapsed + it < WINDOW_MS }
}

internal fun Context.canWait(account: MailAccount, target: FillTarget, authenticated: Boolean): Boolean {
    val dest = target.destination
    return getSystemService(PowerManager::class.java).isInteractive &&
        !getSystemService(KeyguardManager::class.java).isDeviceLocked &&
        (authenticated || !mail.prefs.getBoolean("app_lock", false)) &&
        mail.enabled("otp", account.id) && target.allows(account) &&
        resolveOtp(dest.pkg, dest.domain, dest.domain?.let { "https" }) == dest
}

internal object UsedCodes {
    val ledger = Redemptions()
}

internal interface OtpInbox {
    suspend fun accounts(): List<MailAccount>
    fun reader(account: MailAccount, dest: OtpDestination): suspend () -> JSONObject
}

internal val Context.otpInbox get() = (applicationContext as RustMailApp).otpInbox

internal class GmailOtpInbox(private val mail: MailData) : OtpInbox {
    override suspend fun accounts() = mail.accounts()
    override fun reader(account: MailAccount, dest: OtpDestination): suspend () -> JSONObject =
        InboxCursor(mail, account, dest)::check
}

private class InboxCursor(private val mail: MailData, private val account: MailAccount,
                          private val dest: OtpDestination) {
    private var cursor: String? = null
    private var token: String? = null
    private var renewed = false

    suspend fun check(): JSONObject {
        if (token == null) {
            val grant = withTimeout(6_000) { mail.authorize(account.email) }
            if (grant.hasResolution() || "https://www.googleapis.com/auth/gmail.modify" !in grant.grantedScopes)
                throw MailFault("authorization_required")
            token = grant.accessToken?.takeIf { it.isNotBlank() } ?: throw MailFault("authorization_required")
        }
        // The initial Rust request verifies the account on this grant and
        // captures historyId. A new grant always starts with a new baseline.
        return try {
            val result = mail.call("otpWindow", "account" to account.id, "token" to token,
                "cursor" to cursor, "domains" to JSONArray(dest.issuers.toList()),
                "sender" to dest.pin?.sender) as JSONObject
            cursor = result.getString("cursor")
            result
        } catch (error: MailFault) {
            if (error.code != "gmail_http_401" || renewed) throw error
            renewed = true
            mail.invalidate(account, checkNotNull(token))
            token = null
            cursor = null
            currentCoroutineContext().ensureActive()
            check()
        }
    }
}

internal class Match(val delivery: JSONObject, val received: Long) {
    fun usable(account: String, now: Long = System.currentTimeMillis()): Boolean {
        val date = delivery.optLong("date")
        return date in (now - RECENT_MS)..(now + 15_000) &&
            delivery.optString("code").matches(Regex("[0-9]{4,8}")) &&
            !UsedCodes.ledger.used(account, delivery.optString("id"))
    }
}

internal suspend fun Context.awaitInboxCode(account: MailAccount, target: FillTarget,
                                            authenticated: Boolean): Match? = withContext(Dispatchers.IO) {
    val read = otpInbox.reader(account, target.destination)
    val connectivity = getSystemService(ConnectivityManager::class.java)
    val start = SystemClock.elapsedRealtime()
    var failures = 0
    var error: Exception? = null
    var notified = false
    while (isActive && SystemClock.elapsedRealtime() - start < WINDOW_MS) {
        if (!canWait(account, target, authenticated) || account !in otpInbox.accounts()) return@withContext null
        val before = SystemClock.elapsedRealtime()
        try {
            val network = connectivity.getNetworkCapabilities(connectivity.activeNetwork)
            if (network?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) != true)
                throw MailFault("network_unavailable")
            val result = read()
            ensureActive()
            if (!canWait(account, target, authenticated)) return@withContext null
            failures = 0
            error = null
            val found = result.optJSONObject("candidate")?.let { Match(it, SystemClock.elapsedRealtime()) }
            // MailWorker owns inbox persistence and notifications. Queue a catch-up
            // only on changes, never on every tick, and never advance its cursor here.
            if (!notified && (found != null || (result.optBoolean("changed") && !result.optBoolean("reset")))) {
                MailSync.inboxChange(applicationContext, account.id)
                notified = true
            }
            if (found != null && found.usable(account.id)) return@withContext found
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            val status = (failure as? MailFault)?.code
            if (status !in setOf("network_unavailable", "gmail_http_500", "gmail_http_502",
                    "gmail_http_503", "gmail_http_504")) throw failure
            failures++
            error = failure
        }
        val now = SystemClock.elapsedRealtime()
        delay(nextCheck(now - start, failures, now - before) ?: break)
    }
    error?.let { throw it }
    null
}

// Best effort while Android keeps the bound service's process alive. The
// authenticated tap takes ownership and can resume without this warm-up.
internal object OtpWaiting {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private class Active(val nonce: String, val account: MailAccount, val answer: Deferred<Match?>)
    private var active: Active? = null

    @Synchronized fun cancel(nonce: String? = null) {
        if (nonce == null || active?.nonce == nonce) {
            active?.answer?.cancel()
            active = null
        }
    }

    @Synchronized fun start(context: Context, nonce: String, target: FillTarget,
                            account: MailAccount, ready: (String) -> Unit) {
        cancel()
        val app = context.applicationContext
        val answer = scope.async {
            withTimeoutOrNull(WINDOW_MS) { app.awaitInboxCode(account, target, false) }
        }
        val window = Active(nonce, account, answer)
        active = window
        scope.launch {
            val hit = try {
                val result = answer.await()
                result?.takeIf { it.usable(account.id) && app.canWait(account, target, false) &&
                    account in app.otpInbox.accounts() }
            } catch (_: Exception) { null }
            if (hit != null) {
                synchronized(this@OtpWaiting) {
                    if (active === window) runCatching { ready(hit.delivery.getString("code")) }
                }
            }
        }
        // No database, Intent extras or preferences for the extracted value.
        scope.launch {
            delay(WINDOW_MS + 1_000)
            cancel(nonce)
        }
    }

    suspend fun select(context: Context, nonce: String, account: MailAccount, target: FillTarget,
                       authenticated: Boolean): JSONObject? {
        val warm = synchronized(this) {
            active?.takeIf { it.nonce == nonce && it.account == account }?.also { active = null }
        }
        if (warm != null) {
            val match = try { warm.answer.await() }
                catch (cancelled: CancellationException) { currentCoroutineContext().ensureActive(); null }
                finally { warm.answer.cancel() }
            if (match != null && match.usable(account.id) &&
                SystemClock.elapsedRealtime() - match.received in 0..4_000L) return match.delivery
        }
        return context.awaitInboxCode(account, target, authenticated)?.delivery
    }
}
