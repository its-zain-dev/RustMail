package dev.rustmail

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DeviceTest {
    @Test fun emptyVaultThroughTheRealJniBridge() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(context.mail.accounts().isEmpty())
        assertTrue(context.mail.list(null, "INBOX", "", 0).isEmpty())
        assertEquals(32, context.mail.vault.databaseKey.size)
        assertArrayEquals(context.mail.vault.databaseKey, context.mail.vault.read("db"))
    }

    @Test fun exactTargetsOnly() {
        val web = OtpRule(CHROME, CHROME_CERT, "login.example.org", "code@example.org", "account-a")
        val native = OtpRule("org.example.demo", "cert-a", "", "code@example.org", "account-a")
        val rules = listOf(web, native)
        assertEquals(web, matchingRule(rules, CHROME, CHROME_CERT, "login.example.org", "https"))
        assertNull(matchingRule(rules, CHROME, CHROME_CERT, "login.example.org.attacker.net", "https"))
        assertNull(matchingRule(rules, CHROME, CHROME_CERT, "login.example.org", "http"))
        assertNull(matchingRule(rules, CHROME, "other", "login.example.org", "https"))
        assertNull(matchingRule(rules, CHROME, CHROME_CERT, null, null))
        assertEquals(native, matchingRule(rules, native.packageName, native.signature, null, null))
        assertNull(matchingRule(rules, native.packageName, "new-cert", null, null))
        assertNull(matchingRule(rules, native.packageName, native.signature, "login.example.org", "https"))
        assertNull(matchingRule(rules + web.copy(account = "account-b"), CHROME, CHROME_CERT, "login.example.org", "https"))
    }

    @Test fun singleGoogleRequestOnlyAsksForMailAndKeepsReauthorizationPinned() {
        val data = InstrumentationRegistry.getInstrumentation().targetContext.mail
        val initial = data.gmailRequest(LoginTarget.First.email)
        assertNull(initial.account)
        assertEquals(listOf("https://www.googleapis.com/auth/gmail.modify"), initial.requestedScopes.map { it.scopeUri })
        assertFalse(initial.isOfflineAccessRequested)
        val again = data.gmailRequest(LoginTarget.Account("account@example.org").email)
        assertEquals("account@example.org", again.account?.name)
        assertEquals("com.google", again.account?.type)
        assertEquals(initial.requestedScopes, again.requestedScopes)
    }

    @Test fun interruptedGoogleConsentSurvivesActivityRecreation() {
        androidx.test.core.app.ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val login = androidx.lifecycle.ViewModelProvider(activity)[GoogleLogin::class.java]
                login.launched()
                login.consent(activity.mail, ok = false, intent = null)
            }
            scenario.recreate()
            scenario.onActivity { activity ->
                val login = androidx.lifecycle.ViewModelProvider(activity)[GoogleLogin::class.java]
                assertEquals(R.string.login_interrupted, (login.state as LoginState.Failure).message)
                login.dismiss()
                assertEquals(LoginState.Idle, login.state)
                login.start(activity.mail, LoginTarget.Picker, available = true)
                login.selected(activity.mail, null)
                assertEquals(R.string.login_missing_account, (login.state as LoginState.Failure).message)
                assertTrue(signingFingerprint(activity)!!.matches(Regex("([A-F0-9]{2}:){19}[A-F0-9]{2}")))
            }
        }
    }

    @Test fun launcherOpensOnNewInstall() {
        androidx.test.core.app.ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { assertFalse(it.isFinishing) }
        }
    }
}
