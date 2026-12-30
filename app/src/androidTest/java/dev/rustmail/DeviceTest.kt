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
        assertEquals(web, destination(rules, CHROME, CHROME_CERT, "login.example.org", "https")?.pin)
        assertFalse("example.org" in destination(rules, CHROME, CHROME_CERT, "login.example.org.attacker.net", "https")!!.issuers)
        assertNull(destination(rules, CHROME, CHROME_CERT, "login.example.org", "http"))
        assertNull(destination(rules, CHROME, "other", "login.example.org", "https"))
        assertNull(destination(rules, CHROME, CHROME_CERT, null, null))
        assertEquals(native, destination(rules, native.packageName, native.signature, null, null)?.pin)
        assertNull(destination(rules, native.packageName, "new-cert", null, null))
        assertNull(destination(rules, native.packageName, native.signature, "login.example.org", "https"))
        assertNull(destination(rules + web.copy(account = "account-b"), CHROME, CHROME_CERT, "login.example.org", "https"))
    }

    @Test fun buildsLockedDatasetForAndroidWithoutStoringASecretInTheSuggestion() {
        androidx.test.core.app.ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val destination = destination(emptyList(), CHROME, CHROME_CERT, "www.canva.com", "https")!!
                val fields = (1..6).map { android.widget.EditText(activity).autofillId }
                for (ids in listOf(fields.take(1), fields)) {
                    val target = FillTarget(ids, destination, 6)
                    val key = FillTickets.issue(target)
                    assertEquals(target, FillTickets.take(key))
                    assertNull(FillTickets.take(key))
                    val response = activity.otpOffer(target, null)
                    val parcel = android.os.Parcel.obtain()
                    try {
                        response.writeToParcel(parcel, 0)
                        parcel.setDataPosition(0)
                        assertNotNull(android.service.autofill.FillResponse.CREATOR.createFromParcel(parcel))
                    } finally {
                        parcel.recycle()
                    }
                }
            }
        }
    }

    @Test fun autofillEndpointIsPrivateAndRequiresAValidRequest() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val intent = android.content.Intent(context, OtpFillActivity::class.java)
        val component = android.content.ComponentName(context, OtpFillActivity::class.java)
        assertFalse(context.packageManager.getActivityInfo(component, 0).exported)
        androidx.test.core.app.ActivityScenario.launchActivityForResult<OtpFillActivity>(intent).use {
            assertEquals(android.app.Activity.RESULT_CANCELED, it.result.resultCode)
        }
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

    @Test fun quickSettingsCodeLookupRequiresSystemTileBinding() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val component = android.content.ComponentName(context, CodeTile::class.java)
        val tile = context.packageManager.getServiceInfo(component, 0)
        assertEquals("android.permission.BIND_QUICK_SETTINGS_TILE", tile.permission)
        assertFalse(context.packageManager.getActivityInfo(
            android.content.ComponentName(context, OtpFillActivity::class.java), 0).exported)
    }

    @Test fun pushFileRoundTripsOnlyClientValues() {
        val config = PushConfig("mail-app", "1234567890", "1:1234567890:android:123456789abcdef0",
            "AIza" + "x".repeat(35), "1234567890-example.apps.googleusercontent.com",
            "projects/mail-app/topics/inbox", "https://mail.example.org")
        assertEquals(config.relay, PushConfig.parse(config.encode()).relay)
        val invalid = org.json.JSONObject(config.encode()).put("private_key", "invalid")
        assertTrue(runCatching { PushConfig.parse(invalid.toString()) }.isFailure)
    }

    @Test fun launcherOpensOnNewInstall() {
        androidx.test.core.app.ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { assertFalse(it.isFinishing) }
        }
    }
}
