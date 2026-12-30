package dev.rustmail

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.content.pm.verify.domain.DomainVerificationManager
import android.content.pm.verify.domain.DomainVerificationUserState
import android.os.SystemClock
import android.net.Uri
import java.util.UUID
import android.widget.RemoteViews
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.IDN
import java.security.MessageDigest
import java.util.Locale

internal data class OtpRule(val packageName: String, val signature: String, val domain: String,
                            val sender: String, val account: String) {
    fun toJson() = json("package" to packageName, "signature" to signature, "domain" to domain,
        "sender" to sender, "account" to account)
    companion object {
        fun from(value: JSONObject) = OtpRule(value.getString("package"), value.getString("signature"),
            value.getString("domain"), value.getString("sender"), value.getString("account"))
    }
}

internal const val CHROME = "com.android.chrome"
internal const val CHROME_CERT = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"

@Suppress("DEPRECATION")
internal fun signature(context: Context, packageName: String): String? = runCatching {
    val manager = context.packageManager
    if (packageName == CHROME && Build.VERSION.SDK_INT >= 28 &&
        manager.hasSigningCertificate(packageName,
            CHROME_CERT.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
            PackageManager.CERT_INPUT_SHA256)) return CHROME_CERT
    val signatures = if (Build.VERSION.SDK_INT >= 28) {
        manager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners
    } else manager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures
    val signer = signatures?.singleOrNull() ?: return null
    MessageDigest.getInstance("SHA-256").digest(signer.toByteArray()).joinToString("") { "%02x".format(it.toInt() and 255) }
}.getOrNull()

internal fun exactDomain(value: String): String? = runCatching {
    val domain = IDN.toASCII(value.trim().trimEnd('.'), IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
    domain.takeIf { it.length <= 253 && it.split('.').size >= 2 && !it.substringAfterLast('.').all(Char::isDigit) }
}.getOrNull()

private fun verifiedLinks(context: Context, pkg: String): Set<String> {
    if (Build.VERSION.SDK_INT < 31) return emptySet()
    return runCatching {
        val state = context.getSystemService(DomainVerificationManager::class.java)
            ?.getDomainVerificationUserState(pkg) ?: return emptySet()
        if (!state.isLinkHandlingAllowed) return emptySet()
        state.hostToStateMap.filterValues {
            // User-selected associations alone are not proof of site ownership.
            it == DomainVerificationUserState.DOMAIN_STATE_VERIFIED
        }.keys.mapNotNull(::exactDomain).toSet()
    }.getOrDefault(emptySet())
}

internal fun Context.resolveOtp(pkg: String, domain: String?, scheme: String?): OtpDestination? {
    val cert = signature(this, pkg) ?: return null
    val links = if (pkg == CHROME) emptySet() else verifiedLinks(this, pkg)
    return destination(mail.rules(), pkg, cert, domain, scheme, links)
}

internal data class FillTarget(val ids: List<AutofillId>, val destination: OtpDestination,
                               val maxLength: Int, val recipient: String? = null) {
    fun allows(account: MailAccount) = destination.allows(account.id) &&
        (recipient == null || recipient.equals(account.email, true))
}

private data class Node(val view: AssistStructure.ViewNode, val parent: Node?) {
    val host: String? = view.webDomain ?: parent?.host
    val scheme: String? = if (Build.VERSION.SDK_INT >= 28 && view.webDomain != null) view.webScheme else parent?.scheme
    val isText: Boolean get() = view.autofillType == android.view.View.AUTOFILL_TYPE_TEXT &&
        view.visibility == android.view.View.VISIBLE && view.isEnabled

    fun input(): OtpInput {
        val html = view.htmlInfo?.attributes.orEmpty().associate { it.first.lowercase(Locale.ROOT) to it.second }
        val hints = view.autofillHints.orEmpty().toList() + listOfNotNull(html["autocomplete"])
        val labels = listOfNotNull(view.idEntry, view.hint, html["name"], html["id"], html["aria-label"],
            html["placeholder"], html["label"], html["type"], html["aria-description"])
        val numeric = html["inputmode"].equals("numeric", true) || html["type"].equals("number", true) || html["type"].equals("tel", true) ||
            (view.inputType and android.text.InputType.TYPE_MASK_CLASS) == android.text.InputType.TYPE_CLASS_NUMBER
        val limit = html["maxlength"]?.toIntOrNull() ?: if (Build.VERSION.SDK_INT >= 28) view.maxTextLength else -1
        val password = view.inputType and android.text.InputType.TYPE_MASK_CLASS == android.text.InputType.TYPE_CLASS_NUMBER &&
            view.inputType and android.text.InputType.TYPE_MASK_VARIATION == android.text.InputType.TYPE_NUMBER_VARIATION_PASSWORD
        return OtpInput(hints, if (password) labels + "password" else labels, limit, numeric)
    }

    // Use only explicitly typed email/username inputs from the same origin.
    // Never search arbitrary page text or password fields for account names.
    fun recipient(): String? {
        if (!isText) return null
        val hints = input().hints.flatMap { it.lowercase(Locale.ROOT).split(' ') }
        if (hints.any { it.contains("password") || it.startsWith("cc-") } ||
            hints.none { it in setOf("email", "emailaddress", "username") }) return null
        val value = view.autofillValue?.takeIf { it.isText }?.textValue?.toString()?.trim() ?: return null
        return value.takeIf { it.length <= 254 && android.util.Patterns.EMAIL_ADDRESS.matcher(it).matches() }
    }

    fun group(): List<AutofillId>? {
        val container = parent?.let { if (it.view.childCount == 1) it.parent else it } ?: return null
        if (container.view.childCount !in 4..16) return null
        val cells = (0 until container.view.childCount).mapNotNull { index ->
            val child = Node(container.view.getChildAt(index), container)
            when {
                child.isText -> child
                child.view.childCount == 1 -> Node(child.view.getChildAt(0), child).takeIf { it.isText } ?: return null
                child.view.childCount == 0 && child.view.autofillType == android.view.View.AUTOFILL_TYPE_NONE -> null
                else -> return null
            }
        }
        if (cells.none { it.view.autofillId == view.autofillId }) return null
        if (cells.any { !it.isText || it.host != host || it.scheme != scheme ||
                (it.view.htmlInfo == null) != (view.htmlInfo == null) }) return null
        if (!isDigitGroup(cells.map { it.input() })) return null
        return cells.map { it.view.autofillId ?: return null }.takeIf { it.distinct().size == cells.size }
    }
}

// Process-only diagnostic. Do not retain the origin, account, input values or mail.
internal object OtpStatus {
    val state = kotlinx.coroutines.flow.MutableStateFlow(R.string.otp_no_request)
    fun report(reason: Int) { state.value = reason }
}

internal fun Context.otpTarget(structure: AssistStructure, report: (Int) -> Unit = {}): FillTarget? {
    val pkg = structure.activityComponent?.packageName ?: return null
    val stack = ArrayDeque<Node>()
    for (i in 0 until structure.windowNodeCount) stack.add(Node(structure.getWindowNodeAt(i).rootViewNode, null))
    var scanned = 0
    var result: FillTarget? = null
    val recipients = mutableMapOf<String?, MutableSet<String>>()
    while (stack.isNotEmpty()) {
        if (++scanned > 4000) return null
        val node = stack.removeLast()
        val view = node.view
        if (!view.isFocused && node.isText && (pkg == CHROME || view.htmlInfo == null)) {
            val host = node.host?.let(::exactDomain)
            if (pkg != CHROME || (node.scheme == "https" && host != null)) {
                node.recipient()?.let { recipients.getOrPut(host) { mutableSetOf() }.add(it.lowercase(Locale.ROOT)) }
            }
        }
        if (view.isFocused && node.isText) {
            if (result != null || (pkg != CHROME && view.htmlInfo != null)) return null
            report(R.string.otp_bad_origin)
            val normalized = node.host?.let { exactDomain(it) ?: return null }
            val destination = resolveOtp(pkg, normalized, node.scheme) ?: return null
            report(R.string.otp_bad_field)
            val input = node.input()
            val ids = if (input.position != null || input.maxLength == 1) node.group() ?: return null
                else if (input.isCodeFor(destination)) listOf(view.autofillId ?: return null) else return null
            result = FillTarget(ids, destination, if (ids.size == 1) input.maxLength else ids.size)
        }
        if (view.childCount + scanned + stack.size > 4000) return null
        for (i in 0 until view.childCount) stack.add(Node(view.getChildAt(i), node))
    }
    val target = result ?: return null
    val emails = recipients[target.destination.domain].orEmpty()
    if (emails.size > 1) return null
    return target.copy(recipient = emails.singleOrNull())
}

// Bind the system's authentication callback to exactly one recent field and
// package. No code, email or message is included in the PendingIntent.
internal object FillTickets {
    private val tickets = linkedMapOf<String, Pair<Long, FillTarget>>()
    @Synchronized fun issue(target: FillTarget): String {
        val nonce = UUID.randomUUID().toString()
        tickets.clear()
        tickets[nonce] = SystemClock.elapsedRealtime() to target
        return nonce
    }
    @Synchronized fun take(nonce: String): FillTarget? {
        val (whenIssued, target) = tickets.remove(nonce) ?: return null
        return target.takeIf { SystemClock.elapsedRealtime() - whenIssued in 0L..90_000L }
    }
}

internal fun Context.otpPresentation(title: String = getString(R.string.auto_suggestion)) =
    RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
        setTextViewText(android.R.id.text1, title)
    }

class OtpService : AutofillService() {
    private var last: Job? = null

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        last?.cancel()
        OtpWaiting.cancel()
        val key = AtomicReference<String?>()
        val job = CoroutineScope(Dispatchers.IO).launch {
            OtpStatus.report(R.string.otp_bad_field)
            var delivered = false
            try {
                val structure = request.fillContexts.lastOrNull()?.structure ?: return@launch
                val target = otpTarget(structure, OtpStatus::report) ?: return@launch
                if (getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) return@launch
                OtpStatus.report(R.string.otp_no_account)
                val eligible = otpInbox.accounts().filter { mail.enabled("otp", it.id) && target.allows(it) }
                if (eligible.isEmpty()) return@launch
                val account = eligible.singleOrNull()?.takeUnless { mail.prefs.getBoolean("app_lock", false) }
                val delayed = if (account != null && Build.VERSION.SDK_INT >= 33)
                    request.delayedFillIntentSender else null
                ensureActive()
                val nonce = FillTickets.issue(target)
                key.set(nonce)
                val app = applicationContext
                val offer = OtpOffer(app, target, request, nonce)
                val initial = offer.build(null, delayed != null)
                if (cancellationSignal.isCanceled) return@launch
                delivered = true
                callback.onSuccess(initial)
                OtpStatus.report(R.string.otp_sent)
                ensureActive()
                if (account != null && !cancellationSignal.isCanceled) {
                    OtpWaiting.start(app, nonce, target, account) { digits ->
                        if (Build.VERSION.SDK_INT >= 33 && delayed != null && !cancellationSignal.isCanceled) {
                            val intent = Intent().putExtra(EXTRA_FILL_RESPONSE, offer.build(digits, false))
                            delayed.sendIntent(app, 0, intent, null, null)
                        }
                    }
                    if (cancellationSignal.isCanceled) OtpWaiting.cancel(nonce)
                }
            } catch (_: kotlinx.coroutines.CancellationException) {
                // Superseded by a newer Android request.
            } catch (_: Exception) {
                OtpStatus.report(R.string.otp_provider_error)
            } finally {
                if (!delivered && !cancellationSignal.isCanceled) callback.onSuccess(null)
            }
        }
        last = job
        cancellationSignal.setOnCancelListener {
            job.cancel()
            key.get()?.let(OtpWaiting::cancel)
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) { callback.onSuccess() }
}

internal fun Context.otpOffer(target: FillTarget, request: FillRequest?): FillResponse =
    OtpOffer(this, target, request, FillTickets.issue(target)).build(null, false)

// Only retain the presentation spec, never the original form or FillRequest.
// Both menus use the same one-shot system authentication callback.
@Suppress("DEPRECATION")
private class OtpOffer(private val context: Context, private val target: FillTarget,
                       request: FillRequest?, nonce: String) {
    private val action = Intent(context, OtpFillActivity::class.java).setAction("dev.rustmail.FILL")
        .setData(Uri.Builder().scheme("rustmail").authority("fill").appendPath(nonce).build())
    private val pending = PendingIntent.getActivity(context, 0, action, PendingIntent.FLAG_ONE_SHOT or
        (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0))
    private val inlineSpec: Any? = if (Build.VERSION.SDK_INT >= 30) runCatching {
        request?.inlineSuggestionsRequest?.inlinePresentationSpecs?.firstOrNull {
            UiVersions.getVersions(it.style).contains(UiVersions.INLINE_UI_VERSION_1)
        }
    }.getOrNull() else null

    fun build(code: String?, delayed: Boolean): FillResponse {
        val title = if (code == null) context.getString(R.string.auto_suggestion)
            else context.getString(R.string.auto_ready, code)
        val presentation = context.otpPresentation(title)
        val dataset = Dataset.Builder(presentation).setAuthentication(pending.intentSender)
        for (id in target.ids) dataset.setValue(id, null, presentation)
        if (Build.VERSION.SDK_INT >= 30 && inlineSpec != null) {
            runCatching {
                val spec = inlineSpec as android.widget.inline.InlinePresentationSpec
                val attribution = PendingIntent.getBroadcast(context, 0,
                    Intent(context, MailActionReceiver::class.java).setAction("dev.rustmail.ATTRIBUTION"),
                    PendingIntent.FLAG_IMMUTABLE)
                val inline = InlineSuggestionUi.newContentBuilder(attribution).setTitle(title).build()
                dataset.setInlinePresentation(android.service.autofill.InlinePresentation(inline.slice, spec, false))
            }
        }
        val response = FillResponse.Builder().addDataset(dataset.build())
        if (delayed && Build.VERSION.SDK_INT >= 33) response.setFlags(FillResponse.FLAG_DELAY_FILL)
        return response.build()
    }
}
