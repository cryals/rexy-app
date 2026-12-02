package dev.rexy.r3x

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.graphics.Color

object R3xCoreProvisioner {
    private const val CHANNEL_ID = "r3x_provisioning_channel"
    private const val NOTIFICATION_ID = 1002
    private const val ACCENT_COLOR = 0xFF6750A4.toInt()

    @Volatile
    private var appContext: Context? = null

    fun init(context: Context) {
        appContext = context.applicationContext
        createChannel(context.applicationContext)
    }

    private fun createChannel(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            ctx.getString(R.string.provisioning_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = ctx.getString(R.string.provisioning_channel_description)
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    @JvmStatic
    fun updateProgressFromNative(active: Boolean, current: Int, total: Int, label: String) {
        val ctx = appContext ?: return
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        if (!active) {
            nm.cancel(NOTIFICATION_ID)
            return
        }
        createChannel(ctx)
        val safeTotal = total.coerceAtLeast(0)
        val safeCurrent = current.coerceIn(0, safeTotal.coerceAtLeast(1))
        val notif = Notification.Builder(ctx, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_r3x)
            .setColor(ACCENT_COLOR)
            .setContentTitle(ctx.getString(R.string.app_name))
            .setContentText(label.ifBlank { ctx.getString(R.string.provisioning_channel_description) })
            .setProgress(safeTotal, safeCurrent, safeTotal == 0)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_PROGRESS)
            .build()
        runCatching { nm.notify(NOTIFICATION_ID, notif) }
    }
}
