package dev.rexy.r3x

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class R3xQuickSettingsTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            unlockAndRun { handleTileClick() }
        } else {
            handleTileClick()
        }
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val snap = R3xWidgetState.snapshot(this)
        val isActive = snap.status == "connected" || snap.status == "connecting"
        tile.state = if (isActive) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.qs_tile_label)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_stat_r3x)
        tile.subtitle = when {
            snap.status == "connected" && snap.showServerOnTile && snap.serverName.isNotBlank() ->
                snap.serverName
            snap.status == "connected" -> getString(R.string.qs_state_connected)
            snap.status == "connecting" -> getString(R.string.qs_state_connecting)
            snap.paused || snap.status == "paused" -> getString(R.string.qs_state_paused)
            else -> getString(R.string.qs_state_disconnected)
        }
        tile.updateTile()
    }

    private fun handleTileClick() {
        R3xWidgetState.init(applicationContext)
        val snap = R3xWidgetState.snapshot(this)
        if (snap.status == "connected" || snap.status == "connecting") {
            val stopIntent = Intent(this, R3xVpnService::class.java).apply {
                action = R3xVpnService.ACTION_STOP
            }
            val ok = runCatching { startService(stopIntent) }.isSuccess
            if (!ok) {
                R3xVpnService.stopActive()
                R3xWidgetState.updateStateFromNative(
                    "disconnected",
                    snap.serverName,
                    snap.coreName,
                    getString(R.string.qs_state_disconnected),
                    false,
                    0L
                )
            }
            refreshTile()
            return
        }

        val launch = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra(MainActivity.EXTRA_VPN_ACTION, if (snap.paused) "resume" else "connect")
            putExtra(MainActivity.EXTRA_ACTION_TOKEN, R3xWidgetState.getOrCreateActionToken(this@R3xQuickSettingsTileService))
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pi = PendingIntent.getActivity(
                this,
                101,
                launch,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            startActivityAndCollapse(pi)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(launch)
        }
    }
}
