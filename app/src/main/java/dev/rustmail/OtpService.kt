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
import android.view.autofill.AutofillValue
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

internal fun matchingRule(rules: List<OtpRule>, pkg: String, cert: String, domain: String?, scheme: String?): OtpRule? {
    if (domain != null && (pkg != CHROME || cert != CHROME_CERT || scheme != "https")) return null
    if (domain == null && pkg == CHROME) return null
    return rules.singleOrNull { rule ->
        rule.packageName == pkg && rule.signature == cert && rule.domain == domain.orEmpty()
    }
}

class OtpService : AutofillService() {
    private data class Target(val node: AssistStructure.ViewNode, val domain: String?, val scheme: String?)

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val job: Job = CoroutineScope(Dispatchers.Main).launch {
            val response = runCatching { fill(request) }.getOrNull()
            if (!cancellationSignal.isCanceled) callback.onSuccess(response)
        }
        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) { callback.onSuccess() }

    private suspend fun fill(request: FillRequest): FillResponse? {
        val mail = mail
        if (mail.prefs.getBoolean("app_lock", false) ||
            getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked) return null
        val structure = request.fillContexts.lastOrNull()?.structure ?: return null
        val pkg = structure.activityComponent?.packageName ?: return null
        val cert = signature(this, pkg) ?: return null
        val focused = (0 until structure.windowNodeCount).flatMap {
            findFocused(structure.getWindowNodeAt(it).rootViewNode)
        }.singleOrNull() ?: return null
        val rawDomain = focused.domain
        val domain = rawDomain?.let { exactDomain(it) ?: return null }
        val rule = matchingRule(mail.rules(), pkg, cert, domain, focused.scheme) ?: return null
        if (!mail.enabled("otp", rule.account)) return null
        val code = mail.call("otp", "account" to rule.account, "sender" to rule.sender).textOrNull() ?: return null
        val viewId = focused.node.autofillId ?: return null
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, getString(R.string.fill_code))
        }
        val value = AutofillValue.forText(code)
        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder(presentation)
        if (Build.VERSION.SDK_INT >= 30) {
            val spec = request.inlineSuggestionsRequest?.inlinePresentationSpecs?.firstOrNull {
                UiVersions.getVersions(it.style).contains(UiVersions.INLINE_UI_VERSION_1)
            }
            if (spec != null) {
                val attribution = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE)
                val inline = InlineSuggestionUi.newContentBuilder(attribution)
                    .setTitle(getString(R.string.fill_code)).build()
                @Suppress("DEPRECATION")
                dataset.setValue(viewId, value, presentation, android.service.autofill.InlinePresentation(inline.slice, spec, false))
                return FillResponse.Builder().addDataset(dataset.build()).build()
            }
        }
        @Suppress("DEPRECATION")
        dataset.setValue(viewId, value)
        return FillResponse.Builder().addDataset(dataset.build()).build()
    }

    private fun findFocused(root: AssistStructure.ViewNode): List<Target> {
        val found = mutableListOf<Target>()
        val stack = ArrayDeque<Target>()
        stack.add(Target(root, null, null))
        var scanned = 0
        while (stack.isNotEmpty() && scanned++ < 4000) {
            val (node, parentDomain, parentScheme) = stack.removeLast()
            val ownDomain = node.webDomain
            val domain = ownDomain ?: parentDomain
            val scheme = if (Build.VERSION.SDK_INT >= 28) {
                if (ownDomain != null) node.webScheme else parentScheme
            } else null
            val hints = node.autofillHints.orEmpty().any {
                it.equals("smsOTPCode", true) || it.equals("emailOTPCode", true) || it.equals("one-time-code", true)
            }
            val html = node.htmlInfo?.attributes.orEmpty().any {
                it.first.equals("autocomplete", true) && it.second.split(' ').lastOrNull() == "one-time-code"
            }
            if (node.isFocused && node.autofillType == android.view.View.AUTOFILL_TYPE_TEXT && (hints || html)) {
                found.add(Target(node, domain, scheme))
            }
            for (index in 0 until node.childCount) stack.add(Target(node.getChildAt(index), domain, scheme))
        }
        return if (stack.isEmpty()) found else emptyList()
    }
}
