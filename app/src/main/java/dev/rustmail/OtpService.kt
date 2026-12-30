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
                               val maxLength: Int)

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
        val numeric = html["inputmode"].equals("numeric", true) || html["type"].equals("number", true) ||
            (view.inputType and android.text.InputType.TYPE_MASK_CLASS) == android.text.InputType.TYPE_CLASS_NUMBER
        val limit = html["maxlength"]?.toIntOrNull() ?: if (Build.VERSION.SDK_INT >= 28) view.maxTextLength else -1
        val password = view.inputType and android.text.InputType.TYPE_MASK_CLASS == android.text.InputType.TYPE_CLASS_NUMBER &&
            view.inputType and android.text.InputType.TYPE_MASK_VARIATION == android.text.InputType.TYPE_NUMBER_VARIATION_PASSWORD
        return OtpInput(hints, if (password) labels + "password" else labels, limit, numeric)
    }

    fun group(): List<AutofillId>? {
        val container = parent ?: return null
        if (container.view.childCount !in 4..8) return null
        val cells = (0 until container.view.childCount).map { Node(container.view.getChildAt(it), container) }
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
    while (stack.isNotEmpty()) {
        if (++scanned > 4000) return null
        val node = stack.removeLast()
        val view = node.view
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
    return result
}

// Bind the system's authentication callback to exactly one recent field and
// package. No code, email or message is included in the PendingIntent.
internal object FillTickets {
    private val tickets = linkedMapOf<String, Pair<Long, FillTarget>>()
    @Synchronized fun issue(target: FillTarget): String {
        val nonce = UUID.randomUUID().toString()
        if (tickets.size >= 12) tickets.remove(tickets.keys.first())
        tickets[nonce] = SystemClock.elapsedRealtime() to target
        return nonce
    }
    @Synchronized fun take(nonce: String): FillTarget? {
        val (whenIssued, target) = tickets.remove(nonce) ?: return null
        return target.takeIf { SystemClock.elapsedRealtime() - whenIssued in 0L..120_000L }
    }
}

internal fun Context.otpPresentation() = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
    setTextViewText(android.R.id.text1, getString(R.string.fetch_code))
}

class OtpService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val job: Job = CoroutineScope(Dispatchers.IO).launch {
            OtpStatus.report(R.string.otp_bad_field)
            val response = runCatching { offer(request) }.onFailure {
                OtpStatus.report(R.string.otp_provider_error)
            }.getOrNull()
            if (!cancellationSignal.isCanceled) callback.onSuccess(response)
        }
        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) { callback.onSuccess() }

    @Suppress("DEPRECATION")
    private suspend fun offer(request: FillRequest): FillResponse? {
        if (getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) return null
        val target = otpTarget(request.fillContexts.lastOrNull()?.structure ?: return null, OtpStatus::report)
            ?: return null
        OtpStatus.report(R.string.otp_no_account)
        if (mail.accounts().none { mail.enabled("otp", it.id) && target.destination.allows(it.id) }) return null
        return otpOffer(target, request).also { OtpStatus.report(R.string.otp_sent) }
    }
}

@Suppress("DEPRECATION")
internal fun Context.otpOffer(target: FillTarget, request: FillRequest?): FillResponse {
    val action = Intent(this, OtpFillActivity::class.java).setAction("dev.rustmail.FILL")
        .setData(Uri.Builder().scheme("rustmail").authority("fill").appendPath(FillTickets.issue(target)).build())
    // Android attaches EXTRA_ASSIST_STRUCTURE to the explicit, one-shot intent.
    val pending = PendingIntent.getActivity(this, 0, action, PendingIntent.FLAG_ONE_SHOT or
        (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0))
    val presentation = otpPresentation()
    val dataset = Dataset.Builder(presentation).setAuthentication(pending.intentSender)
    for (id in target.ids) dataset.setValue(id, null, presentation)
    if (Build.VERSION.SDK_INT >= 30 && request != null) {
        // Dropdown fallback stays intact if the keyboard has no compatible inline style.
        runCatching {
            val spec = request.inlineSuggestionsRequest?.inlinePresentationSpecs?.firstOrNull {
                UiVersions.getVersions(it.style).contains(UiVersions.INLINE_UI_VERSION_1)
            } ?: return@runCatching
            val attribution = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE)
            val inline = InlineSuggestionUi.newContentBuilder(attribution)
                .setTitle(getString(R.string.fetch_code)).build()
            dataset.setInlinePresentation(android.service.autofill.InlinePresentation(inline.slice, spec, false))
        }
    }
    return FillResponse.Builder().addDataset(dataset.build()).build()
}
