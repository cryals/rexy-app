package dev.rexy.r3x

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class R3xWidgetActionReceiver : BroadcastReceiver() {
    companion object {
        const val ACTION_STOP = "dev.rexy.r3x.action.WIDGET_STOP"
    }

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_STOP) return
        R3xWidgetState.init(context.applicationContext)
        val stopIntent = Intent(context, R3xVpnService::class.java).apply {
            action = R3xVpnService.ACTION_STOP
        }
        val started = runCatching { context.startService(stopIntent) }.isSuccess
        if (!started) {
            R3xVpnService.stopActive()
            val snap = R3xWidgetState.snapshot(context)
            R3xWidgetState.updateStateFromNative(
                "disconnected",
                snap.serverName,
                snap.coreName,
                context.getString(R.string.qs_state_disconnected),
                false,
                0L
            )
        }
    }
}
