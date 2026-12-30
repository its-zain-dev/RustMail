package dev.rustmail

import org.junit.Assert.*
import org.junit.Test

class DeliveryTest {
    private fun config(relay: String = "https://mail.example.org", topic: String = "projects/mail-app/topics/inbox") =
        PushConfig("mail-app", "1234567890", "1:1234567890:android:123456789abcdef0",
            "AIza" + "x".repeat(35), "1234567890-example.apps.googleusercontent.com", topic, relay)

    @Test fun acceptsOnlySecureOriginAndMatchingFirebaseProject() {
        assertEquals("mail-app", config().project)
        for (url in listOf("http://mail.example.org", "https://host", "https://a@mail.example.org",
                "https://mail.example.org/path", "https://mail.example.org?param=x", "https://mail.example.org#id")) {
            assertTrue(runCatching { config(url) }.isFailure)
        }
        assertTrue(runCatching { config(topic = "projects/unrelated/topics/inbox") }.isFailure)
    }

    @Test fun deferredSyncNotifiesWhileFirstSyncAvoidsFlooding() {
        val hour = 3_600_000L
        assertTrue(notifyAge(hour, false))
        assertFalse(notifyAge(hour, true))
        assertFalse(notifyAge(-60_000L, false))
        assertFalse(notifyAge(25 * hour, false))
        assertTrue(notifyAge(30_000L, true))
    }
}
