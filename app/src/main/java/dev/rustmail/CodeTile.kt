package dev.rustmail

import android.app.Activity
import android.app.PendingIntent
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast

internal const val MANUAL_CODES = "dev.rustmail.MANUAL_CODES"

// Only the system can bind this service. No target application or web
// origin is assumed, so this path can never return an Autofill dataset.
class CodeTile : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply { state = Tile.STATE_INACTIVE; updateTile() }
    }

    @Suppress("DEPRECATION")
    override fun onClick() {
        super.onClick()
        val show = Runnable {
            val intent = Intent(this, OtpFillActivity::class.java).setAction(MANUAL_CODES)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
            if (Build.VERSION.SDK_INT >= 34) {
                startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
            } else startActivityAndCollapse(intent)
        }
        if (isLocked) unlockAndRun(show) else show.run()
    }
}

internal fun Activity.addCodeTile() {
    fun instructions() = Toast.makeText(this, R.string.tile_manual, Toast.LENGTH_LONG).show()
    if (Build.VERSION.SDK_INT < 33) return instructions()
    runCatching {
        getSystemService(StatusBarManager::class.java).requestAddTileService(
            ComponentName(this, CodeTile::class.java), getString(R.string.fetch_code),
            Icon.createWithResource(this, R.drawable.ic_mail), mainExecutor
        ) { result ->
            if (result != StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED &&
                result != StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED) instructions()
        }
    }.onFailure { instructions() }
}
