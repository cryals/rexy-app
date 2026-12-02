package dev.rexy.r3x

import android.Manifest
import android.app.NativeActivity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Rect
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Looper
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
    }

    private var globalLayoutListener: ViewTreeObserver.OnGlobalLayoutListener? = null
    private var lastTopDp = -1
    private var lastBottomDp = -1
    private var lastImeDp = -1

    override fun onCreate(savedInstanceState: Bundle?) {
        R3xKeystoreStore.init(applicationContext)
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
        val insetsObserverView = View(this).apply {
            visibility = View.INVISIBLE
            isClickable = false
            isFocusable = false
            isFocusableInTouchMode = false
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            setWillNotDraw(true)
        }
        addContentView(
            insetsObserverView,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        )
        insetsObserverView.setOnApplyWindowInsetsListener { _, insets ->
            updateWindowInsets(insets)
            insets
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            insetsObserverView.setWindowInsetsAnimationCallback(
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
        }
        val listener = ViewTreeObserver.OnGlobalLayoutListener {
            updateWindowInsets(null)
        }
        globalLayoutListener = listener
        window.decorView.viewTreeObserver.addOnGlobalLayoutListener(listener)
        insetsObserverView.requestApplyInsets()
        updateWindowInsets(null)
        requestNotificationPermissionIfNeeded()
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
        R3xNativeBridge.clearActivity()
        super.onDestroy()
    }

    fun requestVpnFromNative() {
        runOnUiThread { requestAndStartVpn() }
    }

    fun stopVpnFromNative() {
        runOnUiThread { stopVpnService() }
    }

    fun copyToClipboard(text: String) {
        runOnUiThread {
            val cm = getSystemService(ClipboardManager::class.java)
            cm?.setPrimaryClip(ClipData.newPlainText("R3X", text))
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
