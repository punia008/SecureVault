package com.securevault.app.proof

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.securevault.app.MainActivity
import com.securevault.app.net.Shield
import com.securevault.app.net.ShieldSettings
import com.securevault.app.net.VaultVpnService

/** Quick Settings tile: the Shield on or off in one swipe, with today's block count under it. */
class ShieldTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        refresh()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            unlockAndRun { toggle() }
        } else {
            toggle()
        }
    }

    private fun toggle() {
        if (ShieldSettings(this).enabled) {
            Shield.disable(this)
        } else {
            when (Shield.enable(this)) {
                // Android must ask the user once: open the app, which shows the question.
                is Shield.Result.NeedsConsent, is Shield.Result.Failed -> openApp()
                Shield.Result.On -> Unit
            }
        }
        refresh()
    }

    private fun openApp() {
        val i = Intent(this, MainActivity::class.java).putExtra(MainActivity.EXTRA_OPEN_SHIELD, true)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
            startActivityAndCollapse(i)
        }
    }

    private fun refresh() {
        val t = qsTile ?: return
        val s = ShieldSettings(this)
        t.state = if (s.enabled) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        t.label = Shield.title(this)
        t.subtitle = when {
            !s.enabled -> "Off"
            VaultVpnService.status != VaultVpnService.Status.ON -> "Starting..."
            else -> "${s.blockedToday() + VaultVpnService.unsavedBlocked()} blocked today"
        }
        t.updateTile()
    }
}
