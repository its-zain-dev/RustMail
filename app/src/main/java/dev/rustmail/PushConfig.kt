package dev.rustmail

import android.content.Context
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import org.json.JSONObject
import java.net.URI

// Public Android client configuration only. No server key or access token is imported.
internal class PushConfig(
    val project: String, val number: String, val appId: String, val apiKey: String,
    val client: String, val topic: String, val relay: String
) {
    init {
        require(project.matches(Regex("[a-z][a-z0-9-]{4,28}[a-z0-9]")))
        require(number.matches(Regex("[0-9]{5,20}")))
        require(appId.matches(Regex("1:$number:android:[a-f0-9]{8,64}")))
        require(apiKey.matches(Regex("AIza[a-zA-Z0-9_-]{35}")))
        require(client.matches(Regex("$number-[a-z0-9]+[.]apps[.]googleusercontent[.]com")))
        require(topic.matches(Regex("projects/$project/topics/[a-zA-Z][a-zA-Z0-9._~-]{2,254}")))
        val uri = URI(relay)
        require(uri.scheme == "https" && uri.host?.contains('.') == true &&
            uri.userInfo == null && uri.query == null && uri.fragment == null &&
            uri.path.isEmpty() && uri.port == -1 && relay == "https://${uri.host}")
    }

    fun initialize(context: Context) {
        if (FirebaseApp.getApps(context).isEmpty()) {
            FirebaseApp.initializeApp(context, FirebaseOptions.Builder()
                .setApplicationId(appId).setApiKey(apiKey).setProjectId(project)
                .setGcmSenderId(number).build())
        }
        require(FirebaseApp.getInstance().options.applicationId == appId)
    }

    fun encode() = json("FIREBASE_PROJECT_ID" to project, "FIREBASE_SENDER_ID" to number,
        "FIREBASE_APP_ID" to appId, "FIREBASE_API_KEY" to apiKey, "GOOGLE_WEB_CLIENT_ID" to client,
        "WATCH_TOPIC" to topic, "RELAY_URL" to relay).toString()

    companion object {
        fun parse(data: String): PushConfig {
            val obj = JSONObject(data)
            require(obj.length() == 7)
            return PushConfig(obj.getString("FIREBASE_PROJECT_ID"), obj.getString("FIREBASE_SENDER_ID"),
                obj.getString("FIREBASE_APP_ID"), obj.getString("FIREBASE_API_KEY"),
                obj.getString("GOOGLE_WEB_CLIENT_ID"), obj.getString("WATCH_TOPIC"),
                obj.getString("RELAY_URL").trimEnd('/'))
        }

        fun load(context: Context): PushConfig? = runCatching {
            val stored = context.getSharedPreferences("settings", Context.MODE_PRIVATE).getString("push-config", null)
            when {
                stored != null -> parse(stored)
                BuildConfig.FIREBASE_APP_ID.isBlank() -> null
                else -> PushConfig(BuildConfig.FIREBASE_PROJECT_ID, BuildConfig.FIREBASE_SENDER_ID,
                    BuildConfig.FIREBASE_APP_ID, BuildConfig.FIREBASE_API_KEY, BuildConfig.GOOGLE_WEB_CLIENT_ID,
                    BuildConfig.WATCH_TOPIC, BuildConfig.RELAY_URL.trimEnd('/'))
            }?.also { it.initialize(context) }
        }.getOrNull()
    }
}
