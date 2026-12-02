package dev.rexy.r3x

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews

class R3xVpnWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray
    ) {
        R3xWidgetState.init(context.applicationContext)
        val snap = R3xWidgetState.snapshot(context)
        val isActive = snap.status == "connected" || snap.status == "connecting"
        val isPaused = !isActive && (snap.paused || snap.status == "paused")

        val statusLabel = when {
            snap.status == "connected" -> context.getString(R.string.qs_state_connected)
            snap.status == "connecting" -> context.getString(R.string.qs_state_connecting)
            isPaused -> context.getString(R.string.qs_state_paused)
            else -> context.getString(R.string.qs_state_disconnected)
        }
        val iconColor = when {
            isActive -> 0xFFD0BCFF.toInt()
            isPaused -> 0xFFFFB74D.toInt()
            else -> 0xFFCAC4D0.toInt()
        }
        val statusColor = when {
            snap.status == "connected" -> 0xFFA8DAB5.toInt()
            snap.status == "connecting" -> 0xFFD0BCFF.toInt()
            isPaused -> 0xFFFFB74D.toInt()
            else -> 0xFFCAC4D0.toInt()
        }
        val serverTitle = snap.serverName.ifBlank { context.getString(R.string.app_name) }
        val detailText = when {
            snap.speedText.isNotBlank() -> snap.speedText
            snap.coreName.isNotBlank() && isActive -> snap.coreName
            isPaused -> context.getString(R.string.vpn_notification_paused_sub)
            else -> context.getString(R.string.widget_tap_connect)
        }
        val btnText = when {
            snap.status == "connected" -> context.getString(R.string.widget_btn_disconnect)
            snap.status == "connecting" -> context.getString(R.string.widget_btn_connecting)
            isPaused -> context.getString(R.string.vpn_action_resume)
            else -> context.getString(R.string.widget_btn_connect)
        }
        val btnBg = if (isActive) {
            R.drawable.widget_pill_stop_btn
        } else {
            R.drawable.widget_pill_btn
        }

        for (appWidgetId in appWidgetIds) {
            val views = RemoteViews(context.packageName, R.layout.widget_r3x_card)
            views.setInt(R.id.widget_card_icon, "setColorFilter", iconColor)
            views.setTextViewText(R.id.widget_card_status, statusLabel)
            views.setTextColor(R.id.widget_card_status, statusColor)
            views.setTextViewText(R.id.widget_card_server, serverTitle)
            views.setTextViewText(R.id.widget_card_detail, detailText)
            views.setTextViewText(R.id.widget_card_toggle_btn, btnText)
            views.setInt(R.id.widget_card_toggle_btn, "setBackgroundResource", btnBg)

            val openIntent = Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
            val openPending = PendingIntent.getActivity(
                context,
                3000 + appWidgetId,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            views.setOnClickPendingIntent(R.id.widget_card_root, openPending)

            val togglePending = if (isActive) {
                val stopIntent = Intent(context, R3xWidgetActionReceiver::class.java).apply {
                    action = R3xWidgetActionReceiver.ACTION_STOP
                }
                PendingIntent.getBroadcast(
                    context,
                    3100 + appWidgetId,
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
                    3200 + appWidgetId,
                    launchIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            }
            views.setOnClickPendingIntent(R.id.widget_card_toggle_btn, togglePending)
            appWidgetManager.updateAppWidget(appWidgetId, views)
        }
    }
}
