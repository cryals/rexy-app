-keep class **SlintAndroidJavaHelper** { *; }
-keep class dev.rexy.r3x.R3xNativeBridge { *; }
-keep class dev.rexy.r3x.R3xKeystoreStore {
    public static void init(android.content.Context);
    public static void setSecret(java.lang.String, java.lang.String);
    public static java.lang.String getSecret(java.lang.String);
    public static void deleteSecret(java.lang.String);
}
-keep class dev.rexy.r3x.R3xVpnService {
    public static void stopActive();
    public static void updateNotificationFromNative(java.lang.String, java.lang.String, java.lang.String, java.lang.String, boolean, long);
}
-keep class dev.rexy.r3x.R3xWidgetState {
    public static void updateStateFromNative(java.lang.String, java.lang.String, java.lang.String, java.lang.String, boolean, long);
    public static void setShowServerOnTile(boolean);
}
-keep class dev.rexy.r3x.R3xCoreProvisioner {
    public static void updateProgressFromNative(boolean, int, int, java.lang.String);
}
-keepclassmembers class dev.rexy.r3x.MainActivity {
    public void copyToClipboard(java.lang.String, boolean);
    public java.lang.String readFromClipboard();
    public void requestVpnFromNative(java.lang.String, boolean, java.lang.String, java.lang.String);
    public void stopVpnFromNative();
    public void requestAddQuickSettingsTile();
}
-keepclassmembers class * {
    native <methods>;
}
