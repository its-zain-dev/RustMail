package dev.rustmail

import org.junit.Assert.*
import org.junit.Test

class OtpPolicyTest {
    private fun site(host: String, cert: String = CHROME_CERT, scheme: String? = "https") =
        destination(emptyList(), CHROME, cert, host, scheme)

    @Test fun automaticSiteDoesNotNeedAnyManualRule() {
        val web = site("www.canva.com")!!
        assertTrue("canva.com" in web.issuers)
        assertTrue(web.allows("selected-account"))
        assertNull(web.pin)
        assertEquals(setOf("login.example.org"), site("login.example.org")!!.issuers)
    }

    @Test fun untrustedContextsDoNotInheritWebsitePermissions() {
        for (host in listOf("www.canva.com.other.site", "notcanva.com", "login.canva.com.test",
                "user.canva.com", "canva-com.example")) {
            assertFalse("canva.com" in site(host)!!.issuers)
        }
        assertNull(site("www.canva.com", scheme = null))
        assertNull(site("www.canva.com", scheme = "http"))
        assertNull(site("www.canva.com", cert = "other"))
        assertNull(destination(emptyList(), "com.example", "id", "www.canva.com", "https"))
        assertNull(destination(emptyList(), CHROME, CHROME_CERT, null, null))
    }

    @Test fun verifiedNativeHostsOnly() {
        val app = "org.example.reader"
        assertNull(destination(emptyList(), app, "cert", null, null))
        val allowed = destination(emptyList(), app, "cert", null, null, setOf("www.example.org"))!!
        assertTrue("example.org" in allowed.issuers)
        assertFalse("other.example.org" in allowed.issuers)
    }

    @Test fun customRuleIsARestrictionAndSignatureChangesFailClosed() {
        val pin = OtpRule(CHROME, CHROME_CERT, "www.canva.com", "code@example.org", "primary")
        val target = destination(listOf(pin), CHROME, CHROME_CERT, pin.domain, "https")!!
        assertEquals(pin, target.pin)
        assertTrue(target.issuers.isEmpty())
        assertFalse(target.allows("other"))
        assertTrue(target.allows("primary"))
        assertNull(destination(listOf(pin.copy(signature = "old")), CHROME, CHROME_CERT, pin.domain, "https"))
        assertNull(destination(listOf(pin, pin.copy(account = "second")), CHROME, CHROME_CERT, pin.domain, "https"))
    }

    @Test fun detectsRealFieldHintsWithoutGuessingPasswordsAndPaymentFields() {
        for (hint in listOf("section-login one-time-code", "smsOTPCode", "emailOTPCode")) {
            assertTrue(isCodeField(listOf(hint), emptyList(), 6))
        }
        for (label in listOf("verificationCode", "login_code", "Enter OTP", "رمز التحقق")) {
            assertTrue(isCodeField(emptyList(), listOf(label), -1))
        }
        assertFalse(isCodeField(emptyList(), listOf("code"), 6))
        assertFalse(isCodeField(listOf("one-time-code"), listOf("CVV"), 4))
        assertFalse(isCodeField(listOf("current-password"), listOf("login code"), 6))
        assertFalse(isCodeField(listOf("one-time-code"), emptyList(), 1))
    }

    @Test fun canvaSimpleCodeRequiresTrustedHostAndNumericOrSixDigitField() {
        val field = OtpInput(emptyList(), listOf("Code"), -1, numeric = true)
        for (host in canvaHosts) {
            assertTrue(field.isCodeFor(site(host)!!))
            assertTrue(field.copy(maxLength = 6, numeric = false).isCodeFor(site(host)!!))
            assertFalse(field.copy(numeric = false).isCodeFor(site(host)!!))
            assertFalse(field.copy(maxLength = 4).isCodeFor(site(host)!!))
            assertFalse(field.copy(hints = listOf("postal-code")).isCodeFor(site(host)!!))
            assertFalse(field.copy(hints = listOf("cc-csc")).isCodeFor(site(host)!!))
            for (label in listOf("promoCode", "cvv", "password", "coupon")) {
                assertFalse(field.copy(labels = listOf("Code", label)).isCodeFor(site(host)!!))
            }
        }
        for (host in listOf("canva.com.example.org", "other.canva.com", "example.com")) {
            assertFalse(field.isCodeFor(site(host)!!))
        }
        val native = destination(emptyList(), "app.example", "cert", null, null, setOf("canva.com"))!!
        assertFalse(field.isCodeFor(native))
    }

    @Test fun onlyCompleteOrderedDigitGroupsCanShareACode() {
        val cells = (1..6).map { OtpInput(listOf("smsOTPCode$it"), emptyList(), 1) }
        assertTrue(isDigitGroup(cells))
        assertTrue(isDigitGroup(List(6) { OtpInput(listOf("one-time-code"), emptyList(), 1) }))
        assertFalse(isDigitGroup(cells.reversed()))
        assertFalse(isDigitGroup(cells.take(3)))
        assertFalse(isDigitGroup(cells.take(5) + OtpInput(emptyList(), listOf("amount"), 1)))
        assertFalse(isDigitGroup(List(6) { OtpInput(listOf("emailOTPCode"), emptyList(), 6) }))
        assertFalse(isDigitGroup(List(6) { OtpInput(listOf("smsOTPCode1"), emptyList(), 1) }))
    }

    @Test fun staleFutureAndRepeatedDeliveriesAreNotFilled() {
        val used = Redemptions()
        assertTrue(used.claim("one", "m", 1000, 2000))
        assertFalse(used.claim("one", "m", 1000, 2001))
        assertTrue(used.claim("two", "m", 1000, 2000))
        assertFalse(used.claim("one", "new", 1000, 1001 + OTP_TTL))
        assertFalse(used.claim("one", "future", 50000, 2000))
    }
}
