package dev.rexy.r3x

object R3xNativeBridge {
    init {
        System.loadLibrary("r3x_app_lib")
    }

    external fun setDataDir(path: String)
    external fun setNativeLibDir(path: String)
    external fun setSafeAreaInsets(topDp: Int, bottomDp: Int)
    external fun setImeBottomDp(imeDp: Int)
    external fun registerActivity(activity: MainActivity)
    external fun clearActivity(activity: MainActivity)
    external fun initKeystoreBridge()
    external fun onVpnTunnelEstablished(tunFd: Int)
    external fun onVpnTunnelRevoked()
    external fun onNetworkChanged(available: Boolean, isMetered: Boolean)
    external fun onExternalVpnAction(action: String)
    external fun onActivityLifecycle(resumed: Boolean)
}
