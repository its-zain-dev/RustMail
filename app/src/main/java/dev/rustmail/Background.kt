package dev.rustmail

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.RemoteInput
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject

internal object MailEvents {
    val version = MutableStateFlow(0L)
    fun changed() { version.value = System.nanoTime() }
}

class MailWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val mail = applicationContext.mail
        val requested = inputData.getString("account").orEmpty()
        val history = inputData.getString("history").orEmpty()
        val receiveOnly = inputData.getBoolean("receiveOnly", false)
        var retry = false
        for (account in mail.accounts().filter { requested.isEmpty() || it.id == requested }) {
            try {
                mail.serial(account.id) {
                    val seen = mail.prefs.getString("history-push/${account.id}", null)?.toBigIntegerOrNull()
                    val incoming = history.toBigIntegerOrNull()
                    if (seen != null && incoming != null && incoming <= seen) return@serial
                    suspend fun sync(token: String) = mail.call("sync", "account" to account.id, "receiveOnly" to (receiveOnly || incoming != null),
                        "token" to token, "otp" to mail.enabled("otp", account.id)) as JSONObject
                    var token = mail.token(account)
                    val result = try { sync(token) } catch (failure: MailFault) {
                        if (failure.code != "gmail_http_401") throw failure
                        mail.invalidate(account, token)
                        token = mail.token(account)
                        sync(token)
                    }
                    mail.prefs.edit().remove("sync-error/${account.id}")
                        .putLong("last-sync/${account.id}", System.currentTimeMillis()).apply()
                    MailEvents.changed()
                    if (mail.alerting(account.id)) {
                        for (id in result.array("changed").strings().take(25)) {
                            val message = mail.call("message", "account" to account.id, "id" to id).objectOrNull() ?: continue
                            val age = System.currentTimeMillis() - message.optLong("date")
                            if (!notifyAge(age, result.optBoolean("initial"))) continue
                            val notified = mail.prefs.getStringSet("notified/${account.id}", emptySet()).orEmpty()
                            if (id in notified) continue
                            val code = if (mail.enabled("otp", account.id)) {
                                mail.call("otp", "account" to account.id, "id" to id).textOrNull()
                            } else null
                            if (!MailNotifications.show(applicationContext, account.id, message, code != null)) continue
                            mail.prefs.edit().putStringSet("notified/${account.id}", (notified.toList().takeLast(199) + id).toSet()).apply()
                        }
                    }
                    val cursor = result.optString("cursor").toBigIntegerOrNull()
                    if (cursor != null && (seen == null || cursor > seen)) mail.prefs.edit()
                        .putString("history-push/${account.id}", cursor.toString()).apply()
                    if (incoming != null && (cursor == null || cursor < incoming)) retry = true
                    if (incoming == null && !receiveOnly) {
                        try {
                            mail.renewWatch(account, token)
                            mail.prefs.edit().remove("watch-error/${account.id}").apply()
                        } catch (cancelled: CancellationException) { throw cancelled }
                        catch (_: Exception) {
                            mail.prefs.edit().putBoolean("watch-error/${account.id}", true).apply()
                            retry = true
                        }
                    }
                    result.optString("sendError").takeIf { it.isNotEmpty() }?.let { throw MailFault(it) }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                val code = (failure as? MailFault)?.code ?: "authorization_or_network"
                mail.prefs.edit().putString("sync-error/${account.id}", code).apply()
                if (code !in setOf("authorization_required", "gmail_http_401", "gmail_http_403")) retry = true
            }
        }
        MailEvents.changed()
        return if (retry && runAttemptCount < 6) Result.retry() else Result.success()
    }
}

internal fun notifyAge(age: Long, initial: Boolean): Boolean =
    age >= -15_000L && (!initial || age <= 30 * 60_000L) && age <= 24 * 60 * 60_000L

class MailPush : FirebaseMessagingService() {
    override fun onMessageReceived(message: RemoteMessage) {
        val slot = message.data["slot"] ?: return
        val history = message.data["history"] ?: return
        if (!slot.matches(Regex("[0-9a-f-]{36}")) || history.length !in 1..24 || history.any { it !in '0'..'9' }) return
        if (!mail.pushConfigured()) return
        mail.prefs.edit().putLong("last-push/$slot", System.currentTimeMillis()).apply()
        MailSync.enqueue(this, slot, history, urgent = message.priority == RemoteMessage.PRIORITY_HIGH)
    }

    override fun onNewToken(token: String) {
        MailSync.enqueue(this)
    }

    override fun onDeletedMessages() {
        MailSync.enqueue(this)
    }
}

internal object MailNotifications {
    private const val CHANNEL = "mail"
    private fun tag(account: String, id: String) = "$account/$id"

    fun available(context: Context): Boolean {
        val manager = context.getSystemService(NotificationManager::class.java)
        return manager.areNotificationsEnabled() &&
            manager.getNotificationChannel(CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE
    }

    fun show(context: Context, account: String, message: JSONObject, hasOtp: Boolean): Boolean {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (!available(context)) return false
        manager.createNotificationChannel(NotificationChannel(CHANNEL, context.getString(R.string.inbox),
            NotificationManager.IMPORTANCE_DEFAULT))
        val id = message.getString("id")
        val privateMode = context.mail.prefs.getBoolean("hide_notifications", true)
        val locked = context.mail.prefs.getBoolean("app_lock", false)
        val intent = activityIntent(context, account, id, "open")
        val notification = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_mail)
            .setContentTitle(if (locked) context.getString(R.string.new_mail)
                else if (hasOtp) context.getString(R.string.verification_code)
                else message.optString("subject").ifBlank {
                context.getString(R.string.no_subject)
            })
            .setContentText(if (locked) null else message.optString("from"))
            .setContentIntent(intent)
            .setAutoCancel(true)
            .setVisibility(if (privateMode || locked || hasOtp) NotificationCompat.VISIBILITY_SECRET else NotificationCompat.VISIBILITY_PRIVATE)
            .setGroup("rustmail/$account")
        if (hasOtp) {
            val copy = if (locked) PendingIntent.getActivity(context, 0,
                action(context, account, id, "copy", OtpFillActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                else receiverIntent(context, account, id, "copy")
            notification.addAction(NotificationCompat.Action.Builder(0, context.getString(R.string.copy_code),
                copy).setAuthenticationRequired(true).build())
        }
        if (!locked) {
            val archive = NotificationCompat.Action.Builder(0, context.getString(R.string.archive),
                receiverIntent(context, account, id, "archive")).setAuthenticationRequired(true).build()
            val reply = NotificationCompat.Action.Builder(0, context.getString(R.string.reply),
                receiverIntent(context, account, id, "reply", true))
                .addRemoteInput(RemoteInput.Builder("reply_body").setLabel(context.getString(R.string.reply)).build())
                .setAuthenticationRequired(true).build()
            notification.addAction(archive).addAction(reply)
        }
        return try {
            manager.notify(tag(account, id), 1, notification.build())
            true
        } catch (_: SecurityException) { false }
    }

    private fun action(context: Context, account: String, id: String, name: String, component: Class<*>) =
        Intent(context, component).setAction("dev.rustmail.$name")
            .setData(android.net.Uri.Builder().scheme("rustmail").authority(name).appendPath(account).appendPath(id).build())
            .putExtra("account", account).putExtra("message", id)

    private fun activityIntent(context: Context, account: String, id: String, name: String) =
        PendingIntent.getActivity(context, 0, action(context, account, id, name, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

    private fun receiverIntent(context: Context, account: String, id: String, name: String, mutable: Boolean = false) =
        PendingIntent.getBroadcast(context, 0, action(context, account, id, name, MailActionReceiver::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or if (mutable) PendingIntent.FLAG_MUTABLE else PendingIntent.FLAG_IMMUTABLE)

    fun cancel(context: Context, account: String, id: String) =
        context.getSystemService(NotificationManager::class.java).cancel(tag(account, id), 1)

    fun cancelAccount(context: Context, account: String) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.activeNotifications.filter { it.tag?.startsWith("$account/") == true }
            .forEach { manager.cancel(it.tag, it.id) }
    }
}

class MailActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val account = intent.getStringExtra("account") ?: return
        val id = intent.getStringExtra("message") ?: return
        if (context.mail.prefs.getBoolean("app_lock", false) ||
            context.getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                when (intent.action) {
                    "dev.rustmail.copy" -> {
                        val message = context.mail.call("message", "account" to account, "id" to id).objectOrNull()
                            ?: return@launch
                        val code = context.mail.call("otp", "account" to account, "id" to id).textOrNull()
                        if (context.mail.prefs.getBoolean("app_lock", false) ||
                            !context.mail.enabled("otp", account) ||
                            context.getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) return@launch
                        val usable = code != null && UsedCodes.ledger.claim(account, id,
                            message.getLong("date"), System.currentTimeMillis())
                        if (usable) copySensitive(context, checkNotNull(code))
                        if (!usable || Build.VERSION.SDK_INT < 33) {
                            kotlinx.coroutines.withContext(Dispatchers.Main) {
                                android.widget.Toast.makeText(context, if (usable) R.string.copied else R.string.code_expired,
                                    android.widget.Toast.LENGTH_SHORT).show()
                            }
                        }
                    }
                    "dev.rustmail.archive" -> context.mail.queueChange(account, id, "modify", remove = listOf("INBOX"))
                    "dev.rustmail.reply" -> {
                        val body = RemoteInput.getResultsFromIntent(intent)?.getCharSequence("reply_body")
                            ?.toString()?.takeIf { it.isNotBlank() } ?: return@launch
                        val message = context.mail.call("message", "account" to account, "id" to id)
                            .objectOrNull() ?: return@launch
                        context.mail.queueSend(account, replyDraft(message, body))
                    }
                    else -> return@launch
                }
                MailNotifications.cancel(context, account, id)
                MailEvents.changed()
            } catch (_: Exception) {
                // Keep the original notification available if the action could not be queued.
            } finally { pending.finish() }
        }
    }
}

internal fun replyDraft(message: JSONObject, body: String = ""): JSONObject {
    val original = message.optString("subject")
    val from = message.optString("from")
    val recipient = Regex("<([^<>]+)>").find(from)?.groupValues?.get(1) ?: from.trim()
    return newDraft().apply {
        put("to", recipient)
        put("subject", if (original.startsWith("Re:", true)) original else "Re: $original")
        put("body", body)
        val messageId = message.optString("messageId")
        if (messageId.isNotEmpty()) {
            put("reply", json("threadId" to message.getString("threadId"), "messageId" to messageId,
                "references" to message.optString("references")))
        }
    }
}

internal fun copySensitive(context: Context, value: String) {
    val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
    val clip = android.content.ClipData.newPlainText(context.getString(R.string.verification_code), value)
    clip.description.extras = android.os.PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
    }
    clipboard.setPrimaryClip(clip)
    // Background notification actions can write the clipboard. Do not try to
    // read it back without a focused window. Android marks the clip sensitive.
    if (Build.VERSION.SDK_INT >= 29 && (context !is android.app.Activity || !context.hasWindowFocus())) return
    val timestamp = clipboard.primaryClipDescription?.timestamp
    android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
        if (Build.VERSION.SDK_INT >= 28 && timestamp != null && clipboard.primaryClipDescription?.timestamp == timestamp) {
            clipboard.clearPrimaryClip()
        }
    }, 60_000)
}
