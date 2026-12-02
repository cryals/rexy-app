package dev.rexy.r3x

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews

class R3xMiniWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray
    ) {
        R3xWidgetState.init(context.applicationContext)
        val snap = R3xWidgetState.snapshot(context)
        val isActive = snap.status == "connected" || snap.status == "connecting"

        val surfaceBg = if (isActive) {
            R.drawable.widget_squircle_active_bg
        } else {
            R.drawable.widget_squircle_bg
        }
        val iconColor = if (isActive) 0xFFEADDFF.toInt() else 0xFFCBC4D0.toInt()
        val textColor = if (isActive) 0xFFFFFFFF.toInt() else 0xFFE6E0E9.toInt()
        val labelText = when {
            snap.status == "connected" -> context.getString(R.string.qs_state_connected)
            snap.status == "connecting" -> context.getString(R.string.qs_state_connecting)
            snap.paused || snap.status == "paused" -> context.getString(R.string.qs_state_paused)
            else -> context.getString(R.string.app_name)
        }

        for (appWidgetId in appWidgetIds) {
            val views = RemoteViews(context.packageName, R.layout.widget_r3x_mini)
            views.setInt(R.id.widget_mini_surface, "setBackgroundResource", surfaceBg)
            views.setInt(R.id.widget_mini_icon, "setColorFilter", iconColor)
            views.setTextViewText(R.id.widget_mini_label, labelText)
            views.setTextColor(R.id.widget_mini_label, textColor)

            val clickPending = if (isActive) {
                val stopIntent = Intent(context, R3xWidgetActionReceiver::class.java).apply {
                    action = R3xWidgetActionReceiver.ACTION_STOP
                }
                PendingIntent.getBroadcast(
                    context,
                    2000 + appWidgetId,
                    stopIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            } else {
                val launchIntent = Intent(context, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    putExtra(MainActivity.EXTRA_VPN_ACTION, if (snap.paused) "resume" else "connect")
                    putExtra(MainActivity.EXTRA_ACTION_TOKEN, R3xWidgetState.getOrCreateActionToken(context))
                }
                PendingIntent.getActivity(
                    context,
                    2100 + appWidgetId,
                    launchIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            }
            views.setOnClickPendingIntent(R.id.widget_mini_root, clickPending)
            appWidgetManager.updateAppWidget(appWidgetId, views)
        }
    }
}
