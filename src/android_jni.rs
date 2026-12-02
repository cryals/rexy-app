use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{JNI_TRUE, jboolean, jint};
use r3x_domain::R3xError;
use r3x_storage::{AndroidKeystoreBridge, register_android_keystore_bridge};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

static ACTIVE_TUN_FD: AtomicI32 = AtomicI32::new(-1);
static VPN_CONSENT_DENIED: AtomicBool = AtomicBool::new(false);
static NETWORK_AVAILABLE: AtomicBool = AtomicBool::new(true);
static NETWORK_METERED: AtomicBool = AtomicBool::new(false);
static ANDROID_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static ANDROID_NATIVE_LIB_DIR: OnceLock<PathBuf> = OnceLock::new();
static SAFE_AREA_TOP_DP: AtomicI32 = AtomicI32::new(28);
static SAFE_AREA_BOTTOM_DP: AtomicI32 = AtomicI32::new(0);
static IME_BOTTOM_DP: AtomicI32 = AtomicI32::new(0);
static ACTIVITY_BRIDGE: Mutex<Option<(JavaVM, GlobalRef)>> = Mutex::new(None);

#[must_use]
pub fn active_tun_fd() -> Option<i32> {
    let fd = ACTIVE_TUN_FD.load(Ordering::Acquire);
    (fd >= 0).then_some(fd)
}

pub fn clear_vpn_consent_denied() {
    VPN_CONSENT_DENIED.store(false, Ordering::Release);
}

#[must_use]
pub fn is_vpn_consent_denied() -> bool {
    VPN_CONSENT_DENIED.load(Ordering::Acquire)
}

#[must_use]
pub fn android_data_dir() -> Option<PathBuf> {
    ANDROID_DATA_DIR.get().cloned()
}

#[must_use]
pub fn android_native_lib_dir() -> Option<PathBuf> {
    ANDROID_NATIVE_LIB_DIR.get().cloned()
}

#[must_use]
pub fn android_safe_area_top_dp() -> f32 {
    SAFE_AREA_TOP_DP.load(Ordering::Acquire).max(0) as f32
}

#[must_use]
pub fn android_safe_area_bottom_dp() -> f32 {
    SAFE_AREA_BOTTOM_DP.load(Ordering::Acquire).max(0) as f32
}

#[must_use]
pub fn android_ime_bottom_dp() -> f32 {
    IME_BOTTOM_DP.load(Ordering::Acquire).max(0) as f32
}

pub fn copy_to_clipboard(text: &str) -> Result<(), R3xError> {
    let guard = ACTIVITY_BRIDGE
        .lock()
        .map_err(|_| R3xError::Storage("Android activity lock poisoned".to_owned()))?;
    let (jvm, activity) = guard
        .as_ref()
        .ok_or_else(|| R3xError::Storage("Android MainActivity not registered".to_owned()))?;
    let mut env = jvm
        .attach_current_thread()
        .map_err(|e| R3xError::Storage(format!("JNI attach failed: {e}")))?;
    let j_text = env
        .new_string(text)
        .map_err(|e| R3xError::Storage(format!("JNI string failed: {e}")))?;
    let _ = env.call_method(
        activity.as_obj(),
        "copyToClipboard",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&j_text)],
    );
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        return Err(R3xError::Storage(
            "Android copyToClipboard failed".to_owned(),
        ));
    }
    Ok(())
}

#[must_use]
pub fn read_from_clipboard() -> Option<String> {
    let guard = ACTIVITY_BRIDGE.lock().ok()?;
    let (jvm, activity) = guard.as_ref()?;
    let mut env = jvm.attach_current_thread().ok()?;
    let val = env
        .call_method(
            activity.as_obj(),
            "readFromClipboard",
            "()Ljava/lang/String;",
            &[],
        )
        .ok()?;
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        return None;
    }
    let obj = val.l().ok()?;
    if obj.is_null() {
        return None;
    }
    let jstr = JString::from(obj);
    let txt = env.get_string(&jstr).ok()?;
    Some(String::from(txt))
}

pub fn request_start_vpn() -> Result<(), R3xError> {
    let guard = ACTIVITY_BRIDGE
        .lock()
        .map_err(|_| R3xError::Network("Android activity lock poisoned".to_owned()))?;
    let (jvm, activity) = guard.as_ref().ok_or_else(|| {
        R3xError::Network("Android MainActivity is not registered yet".to_owned())
    })?;
    let mut env = jvm
        .attach_current_thread()
        .map_err(|e| R3xError::Network(format!("JNI attach failed: {e}")))?;
    let _ = env.call_method(activity.as_obj(), "requestVpnFromNative", "()V", &[]);
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        return Err(R3xError::Network(
            "Android requestVpnFromNative raised an exception".to_owned(),
        ));
    }
    Ok(())
}

pub fn request_stop_vpn() {
    if let Ok(guard) = ACTIVITY_BRIDGE.lock()
        && let Some((jvm, activity)) = guard.as_ref()
        && let Ok(mut env) = jvm.attach_current_thread()
    {
        let _ = env.call_method(activity.as_obj(), "stopVpnFromNative", "()V", &[]);
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }
}

#[must_use]
pub fn is_network_available() -> bool {
    NETWORK_AVAILABLE.load(Ordering::Acquire)
}

#[must_use]
pub fn is_network_metered() -> bool {
    NETWORK_METERED.load(Ordering::Acquire)
}

struct JniAndroidKeystoreBridge {
    jvm: JavaVM,
}

impl JniAndroidKeystoreBridge {
    fn clear_exception_to_err(env: &mut JNIEnv<'_>, op: &str) -> Result<(), R3xError> {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
            return Err(R3xError::SecretStoreUnavailable(format!(
                "Android Keystore call failed during {op}"
            )));
        }
        Ok(())
    }
}

impl AndroidKeystoreBridge for JniAndroidKeystoreBridge {
    fn set_secret(&self, key: &str, value: &str) -> Result<(), R3xError> {
        let mut env = self
            .jvm
            .attach_current_thread()
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI attach failed: {e}")))?;
        let j_key = env
            .new_string(key)
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI string error: {e}")))?;
        let j_val = env
            .new_string(value)
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI string error: {e}")))?;
        let _ = env.call_static_method(
            "dev/rexy/r3x/R3xKeystoreStore",
            "setSecret",
            "(Ljava/lang/String;Ljava/lang/String;)V",
            &[JValue::Object(&j_key), JValue::Object(&j_val)],
        );
        Self::clear_exception_to_err(&mut env, "setSecret")
    }

    fn get_secret(&self, key: &str) -> Result<Option<String>, R3xError> {
        let mut env = self
            .jvm
            .attach_current_thread()
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI attach failed: {e}")))?;
        let j_key = env
            .new_string(key)
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI string error: {e}")))?;
        let call_res = env.call_static_method(
            "dev/rexy/r3x/R3xKeystoreStore",
            "getSecret",
            "(Ljava/lang/String;)Ljava/lang/String;",
            &[JValue::Object(&j_key)],
        );
        Self::clear_exception_to_err(&mut env, "getSecret")?;
        let val = call_res
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI return error: {e}")))?;
        let obj = val
            .l()
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI object error: {e}")))?;
        if obj.is_null() {
            return Ok(None);
        }
        let jstr = JString::from(obj);
        let decoded = env
            .get_string(&jstr)
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI decode error: {e}")))?;
        Ok(Some(String::from(decoded)))
    }

    fn delete_secret(&self, key: &str) -> Result<(), R3xError> {
        let mut env = self
            .jvm
            .attach_current_thread()
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI attach failed: {e}")))?;
        let j_key = env
            .new_string(key)
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI string error: {e}")))?;
        let _ = env.call_static_method(
            "dev/rexy/r3x/R3xKeystoreStore",
            "deleteSecret",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&j_key)],
        );
        Self::clear_exception_to_err(&mut env, "deleteSecret")
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_setDataDir(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    path: JString<'_>,
) {
    if let Ok(java_str) = env.get_string(&path) {
        let p = PathBuf::from(String::from(java_str));
        let _ = ANDROID_DATA_DIR.set(p);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_setNativeLibDir(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    path: JString<'_>,
) {
    if let Ok(java_str) = env.get_string(&path) {
        let p = PathBuf::from(String::from(java_str));
        let _ = ANDROID_NATIVE_LIB_DIR.set(p);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_setSafeAreaInsets(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    top_dp: jint,
    bottom_dp: jint,
) {
    SAFE_AREA_TOP_DP.store(top_dp.max(0), Ordering::Release);
    SAFE_AREA_BOTTOM_DP.store(bottom_dp.max(0), Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_setImeBottomDp(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    ime_dp: jint,
) {
    IME_BOTTOM_DP.store(ime_dp.max(0), Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_registerActivity(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    activity: JObject<'_>,
) {
    if let (Ok(jvm), Ok(global)) = (env.get_java_vm(), env.new_global_ref(activity))
        && let Ok(mut guard) = ACTIVITY_BRIDGE.lock()
    {
        *guard = Some((jvm, global));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_clearActivity(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    if let Ok(mut guard) = ACTIVITY_BRIDGE.lock() {
        *guard = None;
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_initKeystoreBridge(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    if let Ok(jvm) = env.get_java_vm() {
        register_android_keystore_bridge(Arc::new(JniAndroidKeystoreBridge { jvm }));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_onVpnTunnelEstablished(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    tun_fd: jint,
) {
    VPN_CONSENT_DENIED.store(false, Ordering::Release);
    ACTIVE_TUN_FD.store(tun_fd, Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_onVpnTunnelRevoked(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    ACTIVE_TUN_FD.store(-1, Ordering::Release);
    VPN_CONSENT_DENIED.store(true, Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_onNetworkChanged(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    available: jboolean,
    metered: jboolean,
) {
    NETWORK_AVAILABLE.store(available == JNI_TRUE, Ordering::Release);
    NETWORK_METERED.store(metered == JNI_TRUE, Ordering::Release);
}
