package dev.rexy.r3x

import android.Manifest
import android.app.NativeActivity
import android.app.StatusBarManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Rect
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Looper
import android.os.PersistableBundle
import android.view.View
import android.view.ViewTreeObserver
import android.view.WindowInsets
import android.view.WindowInsetsAnimation
import android.widget.FrameLayout
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.math.ceil

class MainActivity : NativeActivity() {
    companion object {
        private const val REQ_VPN_CONSENT = 4001
        private const val REQ_POST_NOTIF = 4002
        const val EXTRA_VPN_ACTION = "dev.rexy.r3x.extra.VPN_ACTION"
        const val EXTRA_ACTION_TOKEN = "dev.rexy.r3x.extra.ACTION_TOKEN"
    }

    private var insetsObserverView: View? = null
    private var globalLayoutListener: ViewTreeObserver.OnGlobalLayoutListener? = null
    private var lastTopDp = -1
    private var lastBottomDp = -1
    private var lastImeDp = -1

    @Volatile
    private var pendingDns: String = "1.1.1.1"

    @Volatile
    private var pendingKillSwitch: Boolean = false

    @Volatile
    private var pendingServerName: String = ""

    @Volatile
    private var pendingCoreName: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        R3xKeystoreStore.init(applicationContext)
        R3xWidgetState.init(applicationContext)
        R3xCoreProvisioner.init(applicationContext)
        R3xNativeBridge.setDataDir(filesDir.absolutePath)
        applicationInfo?.nativeLibraryDir?.let { R3xNativeBridge.setNativeLibDir(it) }
        val resId = resources.getIdentifier("status_bar_height", "dimen", "android")
        val density = resources.displayMetrics.density.coerceAtLeast(1f)
        val initialTopDp = if (resId > 0) {
            ceil((resources.getDimensionPixelSize(resId) / density).toDouble()).toInt()
        } else {
            28
        }
        lastTopDp = initialTopDp
        lastBottomDp = 0
        lastImeDp = 0
        R3xNativeBridge.setSafeAreaInsets(initialTopDp, 0)
        R3xNativeBridge.setImeBottomDp(0)
        R3xNativeBridge.registerActivity(this)
        R3xNativeBridge.initKeystoreBridge()
        super.onCreate(savedInstanceState)

        // Attach a non-interactive child observer view instead of overriding decorView's
        // OnApplyWindowInsetsListener, which SlintAndroidJavaHelper replaces after onCreate().
        val observerView = View(this).apply {
            visibility = View.INVISIBLE
            isClickable = false
            isFocusable = false
            isFocusableInTouchMode = false
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            setWillNotDraw(true)
        }
        insetsObserverView = observerView
        addContentView(
            observerView,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        )
        observerView.setOnApplyWindowInsetsListener { _, insets ->
            updateWindowInsets(insets)
            insets
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            observerView.setWindowInsetsAnimationCallback(
                object : WindowInsetsAnimation.Callback(
                    WindowInsetsAnimation.Callback.DISPATCH_MODE_CONTINUE_ON_SUBTREE
                ) {
                    override fun onProgress(
                        insets: WindowInsets,
                        runningAnimations: MutableList<WindowInsetsAnimation>
                    ): WindowInsets {
                        updateWindowInsets(insets)
                        return insets
                    }

                    override fun onEnd(animation: WindowInsetsAnimation) {
                        updateWindowInsets(windowManager.currentWindowMetrics.windowInsets)
                    }
                }
            )
        } else {
            val listener = ViewTreeObserver.OnGlobalLayoutListener {
                updateWindowInsets(null)
            }
            globalLayoutListener = listener
            window.decorView.viewTreeObserver.addOnGlobalLayoutListener(listener)
        }
        observerView.requestApplyInsets()
        updateWindowInsets(null)
        requestNotificationPermissionIfNeeded()
        dispatchExternalVpnIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        R3xNativeBridge.onActivityLifecycle(true)
        insetsObserverView?.requestApplyInsets()
        updateWindowInsets(null)
    }

    override fun onPause() {
        R3xNativeBridge.onActivityLifecycle(false)
        super.onPause()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        dispatchExternalVpnIntent(intent)
    }

    private fun dispatchExternalVpnIntent(intent: Intent?) {
        val action = intent?.getStringExtra(EXTRA_VPN_ACTION)?.trim()?.lowercase() ?: return
        val token = intent.getStringExtra(EXTRA_ACTION_TOKEN)
        intent.removeExtra(EXTRA_VPN_ACTION)
        intent.removeExtra(EXTRA_ACTION_TOKEN)
        if (!R3xWidgetState.isValidActionToken(this, token)) {
            return
        }
        if (action in setOf("connect", "disconnect", "toggle", "pause", "resume")) {
            R3xNativeBridge.onExternalVpnAction(action)
        }
    }

    private fun updateWindowInsets(explicitInsets: WindowInsets?) {
        val d = resources.displayMetrics.density.coerceAtLeast(1f)
        val (topPx, navBottomPx, imeBottomPx) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val metricsInsets = windowManager.currentWindowMetrics.windowInsets
            val sys = metricsInsets.getInsets(
                WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()
            )
            val imePx = if (explicitInsets != null) {
                explicitInsets.getInsets(WindowInsets.Type.ime()).bottom
            } else {
                maxOf(
                    window.decorView.rootWindowInsets?.getInsets(WindowInsets.Type.ime())?.bottom ?: 0,
                    metricsInsets.getInsets(WindowInsets.Type.ime()).bottom
                )
            }
            Triple(sys.top, sys.bottom, (imePx - sys.bottom).coerceAtLeast(0))
        } else {
            @Suppress("DEPRECATION")
            val src = explicitInsets ?: window.decorView.rootWindowInsets
            @Suppress("DEPRECATION")
            val top = src?.systemWindowInsetTop ?: 0
            @Suppress("DEPRECATION")
            val rawBottom = src?.systemWindowInsetBottom ?: 0
            val visible = Rect()
            window.decorView.getWindowVisibleDisplayFrame(visible)
            val obscured = (window.decorView.rootView.height - visible.bottom).coerceAtLeast(0)
            val combinedBottom = maxOf(rawBottom, obscured)
            val combinedDp = ceil((combinedBottom / d).toDouble()).toInt()
            if (combinedDp > 80) {
                Triple(top, 0, combinedBottom)
            } else {
                Triple(top, combinedBottom, 0)
            }
        }
        val topDp = ceil((topPx / d).toDouble()).toInt()
        val bottomDp = ceil((navBottomPx / d).toDouble()).toInt()
        val imeDp = ceil((imeBottomPx / d).toDouble()).toInt()
        if (topDp != lastTopDp || bottomDp != lastBottomDp) {
            lastTopDp = topDp
            lastBottomDp = bottomDp
            R3xNativeBridge.setSafeAreaInsets(topDp, bottomDp)
        }
        if (imeDp != lastImeDp) {
            lastImeDp = imeDp
            R3xNativeBridge.setImeBottomDp(imeDp)
        }
    }

    override fun onDestroy() {
        globalLayoutListener?.let { listener ->
            val vto = window.decorView.viewTreeObserver
            if (vto.isAlive) {
                vto.removeOnGlobalLayoutListener(listener)
            }
        }
        globalLayoutListener = null
        insetsObserverView?.let { v ->
            v.setOnApplyWindowInsetsListener(null)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                v.setWindowInsetsAnimationCallback(null)
            }
        }
        insetsObserverView = null
        R3xNativeBridge.clearActivity(this)
        super.onDestroy()
    }

    fun requestVpnFromNative(
        dns: String,
        killSwitch: Boolean,
        serverName: String,
        coreName: String
    ) {
        pendingDns = dns.ifBlank { "1.1.1.1" }
        pendingKillSwitch = killSwitch
        pendingServerName = serverName
        pendingCoreName = coreName
        runOnUiThread { requestAndStartVpn() }
    }

    fun stopVpnFromNative() {
        runOnUiThread { stopVpnService() }
    }

    fun copyToClipboard(text: String, sensitive: Boolean) {
        runOnUiThread {
            val cm = getSystemService(ClipboardManager::class.java) ?: return@runOnUiThread
            val clip = ClipData.newPlainText("R3X", text)
            if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                clip.description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
            cm.setPrimaryClip(clip)
        }
    }

    fun readFromClipboard(): String {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return readClipboardSync()
        }
        val latch = CountDownLatch(1)
        var result = ""
        runOnUiThread {
            result = readClipboardSync()
            latch.countDown()
        }
        runCatching { latch.await(1, TimeUnit.SECONDS) }
        return result
    }

    private fun readClipboardSync(): String {
        val cm = getSystemService(ClipboardManager::class.java) ?: return ""
        val clip = cm.primaryClip ?: return ""
        if (clip.itemCount == 0) return ""
        return clip.getItemAt(0).coerceToText(this)?.toString() ?: ""
    }

    fun requestAddQuickSettingsTile() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return
        }
        runOnUiThread {
            val sbm = getSystemService(StatusBarManager::class.java) ?: return@runOnUiThread
            sbm.requestAddTileService(
                ComponentName(this, R3xQuickSettingsTileService::class.java),
                getString(R.string.qs_tile_label),
                Icon.createWithResource(this, R.drawable.ic_stat_r3x),
                mainExecutor
            ) {}
        }
    }

    fun requestAndStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(prepareIntent, REQ_VPN_CONSENT)
        } else {
            startVpnService()
        }
    }

    fun stopVpnService() {
        val stopIntent = Intent(this, R3xVpnService::class.java).apply {
            action = R3xVpnService.ACTION_STOP
        }
        startService(stopIntent)
    }

    private fun startVpnService() {
        val intent = Intent(this, R3xVpnService::class.java).apply {
            action = R3xVpnService.ACTION_START
            putExtra(R3xVpnService.EXTRA_DNS_SERVER, pendingDns)
            putExtra(R3xVpnService.EXTRA_KILL_SWITCH, pendingKillSwitch)
            putExtra(R3xVpnService.EXTRA_SERVER_NAME, pendingServerName)
            putExtra(R3xVpnService.EXTRA_CORE_NAME, pendingCoreName)
        }
        startForegroundService(intent)
    }

    @Deprecated("Required for NativeActivity VPN consent result")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_CONSENT) {
            if (resultCode == RESULT_OK) {
                startVpnService()
            } else {
                R3xNativeBridge.onVpnTunnelRevoked()
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                ActivityCompat.requestPermissions(
                    this,
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    REQ_POST_NOTIF
                )
            }
        }
    }
}
