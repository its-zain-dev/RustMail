package dev.rustmail

import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class FormTest {
    @Test fun systemSessionAcceptsAnArrivalWithoutOpeningInbox() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("systemAutofill") == "1")
        val inst = InstrumentationRegistry.getInstrumentation()
        val app = inst.targetContext.applicationContext as TestMailApp
        val fixture = ArrivalFixture()
        val rules = app.mail.rules()
        val opened = inst.addMonitor(MainActivity::class.java.name, null, false)
        val auth = inst.addMonitor(OtpFillActivity::class.java.name, null, false)
        app.fixture = fixture
        app.mail.saveRules(listOf(OtpRule(app.packageName, signature(app, app.packageName)!!, "",
            "verify@example.invalid", fixture.item.id)))
        app.mail.toggle("otp", fixture.item.id, true)
        try {
            ActivityScenario.launch(InputProbeActivity::class.java).use { scenario ->
                val start = SystemClock.elapsedRealtime()
                scenario.onActivity { it.focusCode() }
                var filled = false
                while (!filled && SystemClock.elapsedRealtime() - start < 24_000) {
                    SystemClock.sleep(200)
                    scenario.onActivity { filled = it.field.text.toString() == "470193" }
                }
                val end = SystemClock.elapsedRealtime()
                println("System session test: checks=${fixture.calls.get()}, auth=${auth.hits}, inbox=${opened.hits}, " +
                    "fill=$filled, simulatedArrivalMs=${fixture.arrival - start}, totalMs=${end - start}, " +
                    "state=${app.getString(OtpStatus.state.value)}")
                assertTrue("No real Android Autofill request", fixture.calls.get() >= 2)
                assertTrue("Authentication did not run", auth.hits > 0)
                assertEquals(0, opened.hits)
                assertTrue("No value returned to original field", filled)
            }
        } finally {
            OtpWaiting.cancel()
            app.fixture = null
            app.mail.saveRules(rules)
            app.mail.prefs.edit().remove("otp/${fixture.item.id}").apply()
            inst.removeMonitor(opened)
            inst.removeMonitor(auth)
        }
    }
}
