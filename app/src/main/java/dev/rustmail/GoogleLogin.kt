package dev.rustmail

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.common.api.ApiException
import com.google.android.gms.common.api.CommonStatusCodes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import java.security.MessageDigest

// Only a fresh, explicit first sign-in can delegate account choice to Google.
// Lost activity results and cancelled account pickers must never use that fallback.
internal sealed interface LoginTarget {
    val email: String?
    data object First : LoginTarget { override val email: String? = null }
    data object Picker : LoginTarget { override val email: String? = null }
    class Account(override val email: String) : LoginTarget {
        init { require(email.isNotBlank()) }
    }
}

internal fun LoginTarget?.forConsent(): LoginTarget = when (this) {
    null, LoginTarget.Picker -> throw MailFault("missing_account")
    else -> this
}

internal sealed interface LoginState {
    data object Idle : LoginState
    data object Picking : LoginState
    data object Authorizing : LoginState
    class Consent(val intent: PendingIntent) : LoginState
    data object Waiting : LoginState
    data object Verifying : LoginState
    data object Connected : LoginState
    data class Failure(val message: Int, val status: Int? = null, val setup: Boolean = false) : LoginState
}

internal fun googleFailure(status: Int): LoginState.Failure = when (status) {
    CommonStatusCodes.INTERNAL_ERROR -> LoginState.Failure(R.string.login_internal, status, setup = true)
    CommonStatusCodes.DEVELOPER_ERROR ->
        LoginState.Failure(R.string.login_config, status, setup = true)
    CommonStatusCodes.NETWORK_ERROR, CommonStatusCodes.TIMEOUT ->
        LoginState.Failure(R.string.login_network, status)
    CommonStatusCodes.CANCELED, 12501 -> LoginState.Failure(R.string.login_interrupted, status)
    else -> LoginState.Failure(R.string.login_google_error, status, setup = true)
}

internal fun loginFailure(code: String?): LoginState.Failure = when (code) {
    "gmail_http_403" -> LoginState.Failure(R.string.login_forbidden, 403, setup = true)
    "gmail_http_401" -> LoginState.Failure(R.string.login_token, 401)
    "network_unavailable" -> LoginState.Failure(R.string.login_network)
    "storage_failure" -> LoginState.Failure(R.string.login_storage)
    "scope_denied" -> LoginState.Failure(R.string.login_scope)
    "authorization_required" -> LoginState.Failure(R.string.login_token)
    "missing_result" -> LoginState.Failure(R.string.login_interrupted)
    "missing_account" -> LoginState.Failure(R.string.login_missing_account)
    else -> LoginState.Failure(R.string.login_google_error, setup = true)
}

// A cancelled consent activity can still carry a Google error. Let the SDK decode
// it first, but never accept credentials from a non-successful activity result.
internal fun <T> readConsent(ok: Boolean, decode: (() -> T)?): T {
    val result = decode?.invoke()
    if (!ok || result == null) throw MailFault("missing_result")
    return result
}

internal class GoogleLogin : ViewModel() {
    var state by mutableStateOf<LoginState>(LoginState.Idle)
        private set
    var target by mutableStateOf<LoginTarget?>(null)
        private set
    private var refreshed = false

    fun dismiss() {
        target = null
        state = LoginState.Idle
    }

    fun failedToLaunch() {
        state = LoginState.Failure(R.string.login_play_services)
    }

    fun start(mail: MailData, request: LoginTarget, available: Boolean) {
        if (state != LoginState.Idle) return
        target = request
        refreshed = false
        if (!available) return failedToLaunch()
        if (request == LoginTarget.Picker) state = LoginState.Picking
        else runLogin { authorize(mail, request.email) }
    }

    fun selected(mail: MailData, email: String?) {
        if (state != LoginState.Picking || email.isNullOrBlank()) {
            target = LoginTarget.Picker
            state = loginFailure("missing_account")
            return
        }
        target = LoginTarget.Account(email)
        runLogin { authorize(mail, email) }
    }

    private suspend fun authorize(mail: MailData, email: String?) {
        state = LoginState.Authorizing
        val result = withTimeout(45_000) { mail.authorize(email) }
        val resolution = result.pendingIntent
        if (resolution != null) state = LoginState.Consent(resolution)
        else verify(mail, email, result)
    }

    fun launched() {
        state = LoginState.Waiting
    }

    fun consent(mail: MailData, ok: Boolean, intent: Intent?) {
        runLogin {
            val result = readConsent(ok, intent?.let { response -> { mail.authorizationResult(response) } })
            val email = target.forConsent().email
            verify(mail, email, result)
        }
    }

    private suspend fun verify(mail: MailData, email: String?, result: AuthorizationResult) {
        state = LoginState.Verifying
        val account = try {
            mail.connect(result, email)
        } catch (failure: MailFault) {
            val stale = result.accessToken
            if (failure.code != "gmail_http_401" || refreshed || stale == null) throw failure
            refreshed = true
            withTimeout(15_000) { mail.clearToken(stale) }
            return authorize(mail, email)
        }
        target = null
        MailEvents.changed()
        MailSync.enqueue(mail.context, account.id)
        state = LoginState.Connected
    }

    private fun runLogin(block: suspend () -> Unit) {
        viewModelScope.launch {
            try {
                block()
            } catch (error: ApiException) {
                state = googleFailure(error.statusCode)
            } catch (_: TimeoutCancellationException) {
                state = loginFailure("network_unavailable")
            } catch (_: CancellationException) {
                // Google Tasks can be cancelled independently of the ViewModel.
                currentCoroutineContext().ensureActive()
                state = loginFailure("missing_result")
            } catch (error: Exception) {
                state = loginFailure((error as? MailFault)?.code)
            }
        }
    }
}

@Suppress("DEPRECATION")
internal fun signingFingerprint(context: Context): String? {
    val manager = context.packageManager
    val signatures = if (Build.VERSION.SDK_INT >= 28) {
        manager.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            .signingInfo?.apkContentsSigners
    } else manager.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
    val certificate = signatures?.singleOrNull() ?: return null
    return MessageDigest.getInstance("SHA-1").digest(certificate.toByteArray())
        .joinToString(":") { "%02X".format(it.toInt() and 255) }
}
