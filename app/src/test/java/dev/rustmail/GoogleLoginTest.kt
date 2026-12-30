package dev.rustmail

import com.google.android.gms.common.api.CommonStatusCodes
import org.junit.Assert.*
import org.junit.Test

class GoogleLoginTest {
    @Test fun onlyExplicitFirstSignInDelegatesChoiceToGoogle() {
        assertNull(LoginTarget.First.forConsent().email)
        assertEquals("account@example.org", LoginTarget.Account("account@example.org").forConsent().email)
        for (target in listOf(null, LoginTarget.Picker)) {
            assertEquals("missing_account", assertThrows(MailFault::class.java) { target.forConsent() }.code)
        }
        assertThrows(IllegalArgumentException::class.java) { LoginTarget.Account("  ") }
    }

    @Test fun internalErrorDoesNotClaimBadConfiguration() {
        val error = googleFailure(8)
        assertEquals(R.string.login_internal, error.message)
        assertEquals(8, error.status)
        assertFalse(googleFailure(CommonStatusCodes.CANCELED).setup)
    }

    @Test fun emptyIntentReportsIncompleteAuthorizationForEitherResultCode() {
        for (ok in listOf(false, true)) {
            val error = assertThrows(MailFault::class.java) { readConsent<String>(ok, null) }
            assertEquals(R.string.login_interrupted, loginFailure(error.code).message)
        }
    }

    @Test fun cancelledConsentStillDecodesErrorsFromGoogle() {
        val error = IllegalStateException()
        val caught = assertThrows(IllegalStateException::class.java) {
            readConsent<String>(false) { throw error }
        }
        assertSame(error, caught)
    }

    @Test fun cancelledActivityCanNeverConnectAnAccount() {
        assertThrows(MailFault::class.java) { readConsent(false) { "result" } }
    }

    @Test fun successfulConsentReturnsTheDecodedResult() {
        val result = Any()
        assertSame(result, readConsent(true) { result })
    }

    @Test fun configurationErrorsShowSetupInstructionsAndTheStatusCode() {
        val failure = googleFailure(CommonStatusCodes.DEVELOPER_ERROR)
        assertTrue(failure.setup)
        assertEquals(10, failure.status)
        assertEquals(R.string.login_config, failure.message)
        assertTrue(loginFailure("gmail_http_403").setup)
        assertEquals(R.string.login_forbidden, loginFailure("gmail_http_403").message)
    }

    @Test fun distinguishesNetworkAndPermissionErrors() {
        assertEquals(R.string.login_network, googleFailure(CommonStatusCodes.NETWORK_ERROR).message)
        assertEquals(R.string.login_network, loginFailure("network_unavailable").message)
        assertEquals(R.string.login_scope, loginFailure("scope_denied").message)
        assertEquals(R.string.login_token, loginFailure("gmail_http_401").message)
    }
}
