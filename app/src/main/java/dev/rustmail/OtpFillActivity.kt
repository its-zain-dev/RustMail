package dev.rustmail

import android.app.KeyguardManager
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject

// This is a dataset authentication result, never an exported intent endpoint.
// The original app stays underneath. No mailbox navigation or clipboard write.
class OtpFillActivity : FragmentActivity() {
    private var choices by mutableStateOf<List<MailAccount>>(emptyList())
    private var failure by mutableStateOf<Int?>(null)
    private var title by mutableStateOf("")
    private var busy by mutableStateOf(false)
    private var authenticated = false
    private lateinit var target: FillTarget
    private var account: MailAccount? = null

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        val ticket = FillTickets.take(intent.data?.lastPathSegment.orEmpty())
        if (ticket == null || locked()) return finish()
        target = ticket
        title = ticket.destination.display
        setContent { Panel() }
        lifecycleScope.launch {
            val valid = withContext(Dispatchers.IO) {
                runCatching {
                    val structure = intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
                    structure != null && otpTarget(structure) == ticket
                }.getOrDefault(false)
            }
            if (!valid || locked()) return@launch finish()
            if (mail.prefs.getBoolean("app_lock", false)) unlock() else choose()
        }
    }

    private fun locked() = getSystemService(KeyguardManager::class.java).isDeviceLocked

    private fun unlock() {
        val methods = if (Build.VERSION.SDK_INT >= 30)
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
            else BiometricManager.Authenticators.BIOMETRIC_STRONG
        if (BiometricManager.from(this).canAuthenticate(methods) != BiometricManager.BIOMETRIC_SUCCESS) return finish()
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    authenticated = true
                    choose()
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = finish()
            })
        val info = BiometricPrompt.PromptInfo.Builder().setTitle(getString(R.string.unlock))
            .setAllowedAuthenticators(methods)
        if (Build.VERSION.SDK_INT < 30) info.setNegativeButtonText(getString(R.string.cancel))
        prompt.authenticate(info.build())
    }

    private fun choose() {
        lifecycleScope.launch {
            val enabled = runCatching {
                mail.accounts().filter { mail.enabled("otp", it.id) && target.destination.allows(it.id) }
            }.getOrNull() ?: return@launch finish()
            when (enabled.size) {
                0 -> finish()
                1 -> fetch(enabled.single())
                else -> choices = enabled
            }
        }
    }

    private suspend fun valid(selected: MailAccount): Boolean {
        if (isFinishing || locked() || !mail.enabled("otp", selected.id) ||
            (!authenticated && mail.prefs.getBoolean("app_lock", false))) return false
        val dest = target.destination
        return withContext(Dispatchers.IO) {
            dest.allows(selected.id) && resolveOtp(dest.pkg, dest.domain, dest.domain?.let { "https" }) == dest &&
                selected in mail.accounts()
        }
    }

    private fun fetch(selected: MailAccount) {
        if (busy) return
        account = selected
        choices = emptyList()
        failure = null
        busy = true
        lifecycleScope.launch {
            try {
                if (!valid(selected)) return@launch finish()
                val message = withTimeout(15_000) {
                    mail.lookupForFill(selected, target.destination) { valid(selected) }
                }
                if (message == null) {
                    failure = R.string.otp_missing
                    return@launch
                }
                if (!valid(selected) || !lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) return@launch finish()
                complete(selected, message)
            } catch (_: TimeoutCancellationException) {
                failure = R.string.login_network
            } catch (cancel: CancellationException) {
                throw cancel
            } catch (error: Exception) {
                failure = when ((error as? MailFault)?.code) {
                    "authorization_required", "gmail_http_401", "gmail_http_403" -> R.string.authorization_required
                    else -> R.string.login_network
                }
            } finally {
                busy = false
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun complete(selected: MailAccount, response: JSONObject) {
        val code = response.getString("code")
        if (locked() || !code.matches(Regex("[0-9]{4,8}")) ||
            (target.maxLength > 0 && code.length > target.maxLength) ||
            (target.ids.size > 1 && code.length != target.ids.size) ||
            !redeemed.claim(selected.id, response.getString("id"), response.getLong("date"), System.currentTimeMillis())) {
            failure = R.string.otp_missing
            return
        }
        val dataset = Dataset.Builder(otpPresentation())
        target.ids.forEachIndexed { index, id ->
            val value = if (target.ids.size == 1) code else code[index].toString()
            dataset.setValue(id, AutofillValue.forText(value))
        }
        val result = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build())
        if (Build.VERSION.SDK_INT >= 31) {
            result.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
        }
        setResult(RESULT_OK, result)
        finish()
    }

    override fun onStop() {
        super.onStop()
        // Never release a code after switching to another app.
        if (!isFinishing) finish()
    }

    @Composable
    private fun Panel() {
        MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
            Surface(shape = MaterialTheme.shapes.extraLarge) {
                Column(Modifier.width(312.dp).verticalScroll(rememberScrollState()).padding(22.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(stringResource(R.string.verification_code), style = MaterialTheme.typography.titleLarge)
                    Text(title, style = MaterialTheme.typography.bodyMedium)
                    if (choices.isNotEmpty()) {
                        Text(stringResource(R.string.otp_choose))
                        for (item in choices) {
                            OutlinedButton(onClick = { fetch(item) }, modifier = Modifier.fillMaxWidth()) {
                                Text(item.email)
                            }
                        }
                    } else if (failure != null) {
                        Text(stringResource(failure!!))
                        Button(onClick = { account?.let { fetch(it) } }) { Text(stringResource(R.string.login_retry)) }
                    } else {
                        LinearProgressIndicator(Modifier.fillMaxWidth())
                        Text(stringResource(if (busy) R.string.otp_checking else R.string.otp_verifying))
                    }
                    TextButton(onClick = { finish() }, modifier = Modifier.align(Alignment.End)) {
                        Text(stringResource(R.string.cancel))
                    }
                }
            }
        }
    }

    companion object { private val redeemed = Redemptions() }
}

private suspend fun MailData.lookupForFill(account: MailAccount, destination: OtpDestination,
                                          allowed: suspend () -> Boolean): JSONObject? {
    // Rust checks the profile against the selected account before every lookup.
    suspend fun grant(): String {
        val result = authorize(account.email)
        if (result.hasResolution() || "https://www.googleapis.com/auth/gmail.modify" !in result.grantedScopes) {
            throw MailFault("authorization_required")
        }
        return result.accessToken?.takeIf { it.isNotBlank() } ?: throw MailFault("authorization_required")
    }
    var token = grant()
    var renewed = false
    suspend fun lookup() = call("freshCode", "account" to account.id, "token" to token,
        "domains" to JSONArray(destination.issuers.toList()), "sender" to destination.pin?.sender).objectOrNull()
    // Bounded grace period for a message still in transit. No background polling.
    for (pause in listOf(0L, 1_500L, 3_000L)) {
        delay(pause)
        if (!allowed()) return null
        val answer = try { lookup() } catch (failure: MailFault) {
            if (failure.code != "gmail_http_401" || renewed) throw failure
            renewed = true
            invalidate(account, token)
            token = grant()
            if (!allowed()) return null
            lookup()
        }
        if (answer != null) return answer
    }
    return null
}
