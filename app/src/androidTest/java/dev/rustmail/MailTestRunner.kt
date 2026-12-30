package dev.rustmail

import android.app.Application
import android.content.Context
import androidx.test.runner.AndroidJUnitRunner
import java.util.concurrent.atomic.AtomicInteger
import org.json.JSONObject

// Only the instrumentation process can install this transport. Production
// does not include it. All Android sessions, authentication and callbacks are real.
class MailTestRunner : AndroidJUnitRunner() {
    override fun newApplication(cl: ClassLoader, className: String, context: Context): Application =
        super.newApplication(cl, TestMailApp::class.java.name, context)
}

class TestMailApp : RustMailApp() {
    internal var fixture: OtpInbox? = null
    internal override val otpInbox: OtpInbox get() = fixture ?: super.otpInbox
}

internal class ArrivalFixture : OtpInbox {
    val item = MailAccount("probe", "probe@example.invalid")
    val calls = AtomicInteger(0)
    @Volatile var arrival = 0L
    @Volatile var offline = false
    override suspend fun accounts() = listOf(item)
    override fun reader(account: MailAccount, dest: OtpDestination): suspend () -> JSONObject = {
        check(account == item && dest.pin?.account == item.id)
        val index = calls.incrementAndGet()
        if (offline) throw MailFault("network_unavailable")
        val data = JSONObject()
        if (index >= 2) {
            arrival = android.os.SystemClock.elapsedRealtime()
            data.put("candidate", json("date" to System.currentTimeMillis(),
                "code" to "470193", "id" to "probe-arrival"))
        }
        data
    }
}
