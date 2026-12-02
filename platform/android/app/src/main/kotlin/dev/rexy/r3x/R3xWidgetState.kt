package dev.rexy.r3x

import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.TileService
import java.security.MessageDigest
import java.security.SecureRandom

data class VpnUiSnapshot(
    val status: String,
    val serverName: String,
    val coreName: String,
    val speedText: String,
    val paused: Boolean,
    val connectedSinceMs: Long,
    val showServerOnTile: Boolean
)

object R3xWidgetState {
    private const val PREFS_NAME = "r3x_widget_state"
    private const val KEY_STATUS = "status"
    private const val KEY_SERVER = "server_name"
    private const val KEY_CORE = "core_name"
    private const val KEY_SPEED = "speed_text"
    private const val KEY_PAUSED = "paused"
    private const val KEY_SINCE_MS = "connected_since_ms"
    private const val KEY_QS_SHOW_SERVER = "qs_show_server"
    private const val KEY_ACTION_TOKEN = "action_token"

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var cachedActionToken: String? = null

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun snapshot(context: Context): VpnUiSnapshot {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return VpnUiSnapshot(
            status = prefs.getString(KEY_STATUS, "disconnected") ?: "disconnected",
            serverName = prefs.getString(KEY_SERVER, "") ?: "",
            coreName = prefs.getString(KEY_CORE, "") ?: "",
            speedText = prefs.getString(KEY_SPEED, "") ?: "",
            paused = prefs.getBoolean(KEY_PAUSED, false),
            connectedSinceMs = prefs.getLong(KEY_SINCE_MS, 0L),
            showServerOnTile = prefs.getBoolean(KEY_QS_SHOW_SERVER, false)
        )
    }

    @JvmStatic
    fun updateStateFromNative(
        status: String,
        server: String,
        core: String,
        speed: String,
        paused: Boolean,
        connectedSinceMs: Long
    ) {
        val ctx = appContext ?: return
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_STATUS, status)
            .putString(KEY_SERVER, server)
            .putString(KEY_CORE, core)
            .putString(KEY_SPEED, speed)
            .putBoolean(KEY_PAUSED, paused)
            .putLong(KEY_SINCE_MS, connectedSinceMs)
            .apply()

        R3xVpnService.updateNotificationFromNative(status, server, core, speed, paused, connectedSinceMs)
        notifyTilesAndWidgets(ctx)
    }

    @JvmStatic
    fun setShowServerOnTile(show: Boolean) {
        val ctx = appContext ?: return
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_QS_SHOW_SERVER, show)
            .apply()
        R3xVpnService.refreshNotification()
        notifyTilesAndWidgets(ctx)
    }

    fun getOrCreateActionToken(context: Context): String {
        cachedActionToken?.takeIf { it.length >= 32 }?.let { return it }
        synchronized(this) {
            cachedActionToken?.takeIf { it.length >= 32 }?.let { return it }
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val existing = prefs.getString(KEY_ACTION_TOKEN, null)
            if (!existing.isNullOrBlank() && existing.length >= 32) {
                cachedActionToken = existing
                return existing
            }
            val bytes = ByteArray(16)
            SecureRandom().nextBytes(bytes)
            val generated = bytes.joinToString("") { "%02x".format(it) }
            prefs.edit().putString(KEY_ACTION_TOKEN, generated).apply()
            cachedActionToken = generated
            return generated
        }
    }

    fun isValidActionToken(context: Context, token: String?): Boolean {
        if (token.isNullOrBlank()) return false
        val expected = getOrCreateActionToken(context)
        return MessageDigest.isEqual(
            expected.toByteArray(Charsets.UTF_8),
            token.toByteArray(Charsets.UTF_8)
        )
    }

    fun notifyTilesAndWidgets(context: Context) {
        val app = context.applicationContext
        runCatching {
            TileService.requestListeningState(
                app,
                ComponentName(app, R3xQuickSettingsTileService::class.java)
            )
        }
        val mgr = AppWidgetManager.getInstance(app)
        listOf(R3xVpnWidgetProvider::class.java, R3xMiniWidgetProvider::class.java).forEach { cls ->
            val ids = mgr.getAppWidgetIds(ComponentName(app, cls))
            if (ids.isNotEmpty()) {
                val intent = Intent(app, cls).apply {
                    action = AppWidgetManager.ACTION_APPWIDGET_UPDATE
                    putExtra(AppWidgetManager.EXTRA_APPWIDGET_IDS, ids)
                }
                app.sendBroadcast(intent)
            }
        }
    }
}
