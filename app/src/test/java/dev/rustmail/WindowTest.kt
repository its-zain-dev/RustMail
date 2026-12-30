package dev.rustmail

import org.junit.Assert.*
import org.junit.Test

class WindowTest {
    @Test fun onlyShortInteractiveBurstAndBoundedRetries() {
        assertEquals(3650L, nextCheck(350, 0, 350))
        assertEquals(8000L, nextCheck(32000, 0, 0))
        assertEquals(1000L, nextCheck(6500, 0, 6500))
        assertEquals(12000L, nextCheck(5200, 2, 0))
        assertNull(nextCheck(38000, 3, 0))
        assertNull(nextCheck(0, 4, 0))
        assertNull(nextCheck(50000, 0, 0))
        assertNull(nextCheck(-1, 0, 0))
        var calls = 1
        var clock = 0L
        while (true) {
            clock += nextCheck(clock, 0, 0) ?: break
            calls++
        }
        assertEquals(11, calls)
        assertEquals(48000L, clock)
    }

    @Test fun fieldAccountRestrictionIsAdditionalToSenderPolicy() {
        val account = MailAccount("account", "user@example.invalid")
        val dest = destination(emptyList(), CHROME, CHROME_CERT, "www.canva.com", "https")!!
        val target = FillTarget(emptyList(), dest, 6, "USER@example.invalid")
        assertTrue(target.allows(account))
        assertFalse(target.allows(account.copy(email = "other@example.invalid")))
        val pin = OtpRule(CHROME, CHROME_CERT, "www.canva.com", "sender@canva.com", "other")
        assertFalse(target.copy(destination = dest.copy(pin = pin)).allows(account))
    }
}
