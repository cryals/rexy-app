package dev.rexy.r3x

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

class R3xVpnService : VpnService() {
    companion object {
        const val ACTION_START = "dev.rexy.r3x.action.START_VPN"
        const val ACTION_STOP = "dev.rexy.r3x.action.STOP_VPN"
        const val ACTION_PAUSE = "dev.rexy.r3x.action.PAUSE_VPN"
        const val ACTION_RESUME = "dev.rexy.r3x.action.RESUME_VPN"
        const val CHANNEL_ID = "r3x_vpn_channel"
        const val NOTIFICATION_ID = 1001
        const val EXTRA_DNS_SERVER = "extra_dns_server"
        const val EXTRA_KILL_SWITCH = "extra_kill_switch"
        const val EXTRA_SERVER_NAME = "extra_server_name"
        const val EXTRA_CORE_NAME = "extra_core_name"
        const val EXTRA_BYPASS_PACKAGES = "extra_bypass_packages"
        private const val ACCENT_COLOR = 0xFF6750A4.toInt()

        @Volatile
        private var activeInstance: R3xVpnService? = null

        @Volatile
        private var lastServerName: String = ""

        @Volatile
        private var lastCoreName: String = ""

        @Volatile
        private var lastSpeedText: String = ""

        @Volatile
        private var lastPaused: Boolean = false

        @Volatile
        private var lastConnectedSinceMs: Long = 0L

        @JvmStatic
        fun stopActive() {
            activeInstance?.let { svc ->
                svc.teardownTunnel(dismissNotification = true)
                svc.stopSelf()
            }
        }

        @JvmStatic
        fun refreshNotification() {
            val svc = activeInstance ?: return
            val nm = svc.getSystemService(NotificationManager::class.java) ?: return
            val status = if (lastPaused) "paused" else "connected"
            if (status == "connected" && lastConnectedSinceMs <= 0L) {
                return
            }
            val notif = if (lastPaused) {
                svc.buildPausedNotification()
            } else {
                svc.buildActiveNotification()
            }
            runCatching { nm.notify(NOTIFICATION_ID, notif) }
        }

        @JvmStatic
        fun updateNotificationFromNative(
            status: String,
            server: String,
            core: String,
            speed: String,
            paused: Boolean,
            connectedSinceMs: Long
        ) {
            if (server.isNotBlank()) lastServerName = server
            if (core.isNotBlank()) lastCoreName = core
            lastSpeedText = speed
            lastPaused = paused
            lastConnectedSinceMs = connectedSinceMs

            val svc = activeInstance ?: return
            val nm = svc.getSystemService(NotificationManager::class.java) ?: return
            if (status == "disconnected" && !paused) {
                nm.cancel(NOTIFICATION_ID)
                return
            }
            val notif = if (paused) {
                svc.buildPausedNotification()
            } else {
                svc.buildActiveNotification()
            }
            runCatching { nm.notify(NOTIFICATION_ID, notif) }
        }
    }

    private var tunnelInterface: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        R3xWidgetState.init(applicationContext)
        createNotificationChannel()
        registerNetworkMonitor()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                lastPaused = false
                teardownTunnel(dismissNotification = true)
                R3xWidgetState.updateStateFromNative(
                    "disconnected",
                    lastServerName,
                    lastCoreName,
                    getString(R.string.qs_state_disconnected),
                    false,
                    0L
                )
                runCatching { R3xNativeBridge.onExternalVpnAction("disconnect") }
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_PAUSE -> {
                lastPaused = true
                teardownTunnel(dismissNotification = false)
                val nm = getSystemService(NotificationManager::class.java)
                nm?.notify(NOTIFICATION_ID, buildPausedNotification())
                R3xWidgetState.updateStateFromNative(
                    "paused",
                    lastServerName,
                    lastCoreName,
                    getString(R.string.vpn_notification_paused),
                    true,
                    0L
                )
                runCatching { R3xNativeBridge.onExternalVpnAction("pause") }
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RESUME -> {
                lastPaused = false
                val launch = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    putExtra(MainActivity.EXTRA_VPN_ACTION, "resume")
                    putExtra(MainActivity.EXTRA_ACTION_TOKEN, R3xWidgetState.getOrCreateActionToken(this@R3xVpnService))
                }
                startActivity(launch)
                stopSelf()
                return START_NOT_STICKY
            }
        }

        lastPaused = false
        intent?.getStringExtra(EXTRA_SERVER_NAME)?.takeIf { it.isNotBlank() }?.let { lastServerName = it }
        intent?.getStringExtra(EXTRA_CORE_NAME)?.takeIf { it.isNotBlank() }?.let { lastCoreName = it }
        if (lastConnectedSinceMs <= 0L) {
            lastConnectedSinceMs = System.currentTimeMillis()
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                buildActiveNotification(),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, buildActiveNotification())
        }

        establishTunnel(
            dnsServer = intent?.getStringExtra(EXTRA_DNS_SERVER)?.takeIf { it.isNotBlank() } ?: "1.1.1.1",
            killSwitch = intent?.getBooleanExtra(EXTRA_KILL_SWITCH, false) ?: false,
            bypassPackages = intent?.getStringArrayListExtra(EXTRA_BYPASS_PACKAGES) ?: emptyList()
        )
        return START_NOT_STICKY
    }

    private fun establishTunnel(
        dnsServer: String,
        killSwitch: Boolean,
        bypassPackages: List<String>
    ) {
        tunnelInterface?.runCatching { close() }
        tunnelInterface = null

        val safeDns = dnsServer.trim().takeIf { InetAddresses.isNumericAddress(it) } ?: "1.1.1.1"
        val builder = Builder()
            .setSession("R3X")
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .setMtu(1500)
        runCatching { builder.addDnsServer(safeDns) }
            .onFailure { runCatching { builder.addDnsServer("1.1.1.1") } }

        // Capture IPv6 as well so dual-stack devices do not bypass the tunnel over IPv6.
        runCatching {
            builder.addAddress("fdfe:dcba:9876::1", 126)
            builder.addRoute("::", 0)
        }

        if (killSwitch) {
            builder.setBlocking(true)
        }

        // Fail closed if self-exclusion fails, otherwise tun2socks/core packets would loop back into tun0.
        val selfExcluded = runCatching {
            builder.addDisallowedApplication(packageName)
            true
        }.getOrDefault(false)
        if (!selfExcluded) {
            R3xNativeBridge.onVpnTunnelRevoked()
            stopSelf()
            return
        }

        for (pkg in bypassPackages) {
            if (pkg.isNotBlank()) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

        val established = builder.establish()
        if (established != null) {
            tunnelInterface = established
            val dupFd = runCatching {
                ParcelFileDescriptor.dup(established.fileDescriptor).detachFd()
            }.getOrElse {
                established.runCatching { close() }
                tunnelInterface = null
                R3xNativeBridge.onVpnTunnelRevoked()
                stopSelf()
                return
            }
            R3xNativeBridge.onVpnTunnelEstablished(dupFd)
        } else {
            R3xNativeBridge.onVpnTunnelRevoked()
            stopSelf()
        }
    }

    private fun teardownTunnel(dismissNotification: Boolean) {
        R3xNativeBridge.onVpnTunnelRevoked()
        tunnelInterface?.runCatching { close() }
        tunnelInterface = null
        if (dismissNotification) {
            lastConnectedSinceMs = 0L
            stopForeground(STOP_FOREGROUND_REMOVE)
            getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        } else {
            stopForeground(STOP_FOREGROUND_DETACH)
        }
    }

    override fun onRevoke() {
        lastPaused = false
        teardownTunnel(dismissNotification = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            activeInstance = null
        }
        unregisterNetworkMonitor()
        if (!lastPaused) {
            teardownTunnel(dismissNotification = true)
        } else {
            tunnelInterface?.runCatching { close() }
            tunnelInterface = null
        }
        super.onDestroy()
    }

    private fun registerNetworkMonitor() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = cm.getNetworkCapabilities(network)
                val metered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
                R3xNativeBridge.onNetworkChanged(true, metered)
            }

            override fun onLost(network: Network) {
                R3xNativeBridge.onNetworkChanged(false, false)
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        cm.registerNetworkCallback(req, cb)
        networkCallback = cb
    }

    private fun unregisterNetworkMonitor() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        networkCallback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        networkCallback = null
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.vpn_channel_description)
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun openAppPendingIntent(): PendingIntent {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        return PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    private fun serviceActionPendingIntent(reqCode: Int, action: String): PendingIntent {
        val intent = Intent(this, R3xVpnService::class.java).apply { this.action = action }
        return PendingIntent.getService(
            this,
            reqCode,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    private fun buildActiveNotification(): Notification {
        val showServer = R3xWidgetState.snapshot(this).showServerOnTile
        val title = if (showServer && lastServerName.isNotBlank()) {
            lastServerName
        } else {
            getString(R.string.app_name)
        }
        val body = lastSpeedText.ifBlank { getString(R.string.vpn_notification_active) }
        val coreLabel = lastCoreName.ifBlank { "R3X" }

        val publicFallback = if (!showServer) {
            Notification.Builder(this, CHANNEL_ID)
                .setContentTitle(getString(R.string.qs_tile_label))
                .setContentText(getString(R.string.qs_state_connected))
                .setSmallIcon(R.drawable.ic_stat_r3x)
                .setColor(ACCENT_COLOR)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .build()
        } else {
            null
        }

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setSubText(getString(R.string.vpn_sub_connected, coreLabel))
            .setSmallIcon(R.drawable.ic_stat_r3x)
            .setColor(ACCENT_COLOR)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(if (showServer) Notification.VISIBILITY_PUBLIC else Notification.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setContentIntent(openAppPendingIntent())
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(R.string.vpn_action_pause),
                    serviceActionPendingIntent(2, ACTION_PAUSE)
                ).build()
            )
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(R.string.vpn_action_disconnect),
                    serviceActionPendingIntent(1, ACTION_STOP)
                ).build()
            )

        if (publicFallback != null) {
            builder.setPublicVersion(publicFallback)
        }
        if (lastConnectedSinceMs > 0L) {
            builder.setUsesChronometer(true).setWhen(lastConnectedSinceMs)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    private fun buildPausedNotification(): Notification {
        val showServer = R3xWidgetState.snapshot(this).showServerOnTile
        val server = if (showServer && lastServerName.isNotBlank()) {
            lastServerName
        } else {
            getString(R.string.vpn_notification_paused_sub)
        }
        val resumeIntent = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra(MainActivity.EXTRA_VPN_ACTION, "resume")
            putExtra(MainActivity.EXTRA_ACTION_TOKEN, R3xWidgetState.getOrCreateActionToken(this@R3xVpnService))
        }
        val resumePending = PendingIntent.getActivity(
            this,
            3,
            resumeIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val publicFallback = if (!showServer) {
            Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("${getString(R.string.app_name)} · ${getString(R.string.vpn_notification_paused)}")
                .setContentText(getString(R.string.vpn_notification_paused_sub))
                .setSmallIcon(R.drawable.ic_stat_r3x)
                .setColor(ACCENT_COLOR)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .build()
        } else {
            null
        }

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("${getString(R.string.app_name)} · ${getString(R.string.vpn_notification_paused)}")
            .setContentText(server)
            .setSubText(getString(R.string.vpn_notification_paused_sub))
            .setSmallIcon(R.drawable.ic_stat_r3x)
            .setColor(ACCENT_COLOR)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(if (showServer) Notification.VISIBILITY_PUBLIC else Notification.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setContentIntent(openAppPendingIntent())
            .setOngoing(false)
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(R.string.vpn_action_resume),
                    resumePending
                ).build()
            )
            .addAction(
                Notification.Action.Builder(
                    null,
                    getString(R.string.vpn_action_disconnect),
                    serviceActionPendingIntent(1, ACTION_STOP)
                ).build()
            )
        if (publicFallback != null) {
            builder.setPublicVersion(publicFallback)
        }
        return builder.build()
    }
}
