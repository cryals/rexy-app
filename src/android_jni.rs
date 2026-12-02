use crate::{MainWindow, R3xAppState};
use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{JNI_TRUE, jboolean, jint};
use r3x_domain::R3xError;
use r3x_storage::{AndroidKeystoreBridge, register_android_keystore_bridge};
use slint::Global;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;

static ACTIVE_TUN_FD: AtomicI32 = AtomicI32::new(-1);
static TUN_BRIDGE_ACTIVE: AtomicBool = AtomicBool::new(false);
static VPN_CONSENT_DENIED: AtomicBool = AtomicBool::new(false);
static VPN_REVOKED_SEQ: AtomicU64 = AtomicU64::new(0);
static NETWORK_AVAILABLE: AtomicBool = AtomicBool::new(true);
static NETWORK_METERED: AtomicBool = AtomicBool::new(false);
static APP_IN_FOREGROUND: AtomicBool = AtomicBool::new(true);

static ANDROID_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static ANDROID_NATIVE_LIB_DIR: OnceLock<PathBuf> = OnceLock::new();
static SAFE_AREA_TOP_DP: AtomicI32 = AtomicI32::new(28);
static SAFE_AREA_BOTTOM_DP: AtomicI32 = AtomicI32::new(0);
static IME_BOTTOM_DP: AtomicI32 = AtomicI32::new(0);

static ACTIVITY_BRIDGE: Mutex<Option<(Arc<JavaVM>, Arc<GlobalRef>)>> = Mutex::new(None);
static UI_WEAK: Mutex<Option<slint::Weak<MainWindow>>> = Mutex::new(None);
static PENDING_EXTERNAL_ACTION: Mutex<Option<String>> = Mutex::new(None);
static VPN_STATE_NOTIFY: OnceLock<Arc<Notify>> = OnceLock::new();

static SAVED_JVM: OnceLock<Arc<JavaVM>> = OnceLock::new();
static KEYSTORE_CLASS: OnceLock<GlobalRef> = OnceLock::new();
static VPN_SERVICE_CLASS: OnceLock<GlobalRef> = OnceLock::new();
static WIDGET_STATE_CLASS: OnceLock<GlobalRef> = OnceLock::new();
static PROVISIONER_CLASS: OnceLock<GlobalRef> = OnceLock::new();

fn vpn_notify() -> &'static Arc<Notify> {
    VPN_STATE_NOTIFY.get_or_init(|| Arc::new(Notify::new()))
}

#[must_use]
pub fn vpn_state_notify() -> Arc<Notify> {
    Arc::clone(vpn_notify())
}

#[must_use]
pub fn vpn_revoked_seq() -> u64 {
    VPN_REVOKED_SEQ.load(Ordering::Acquire)
}

#[must_use]
pub fn is_app_in_foreground() -> bool {
    APP_IN_FOREGROUND.load(Ordering::Acquire)
}

pub fn register_ui_weak(weak: slint::Weak<MainWindow>) {
    if let Ok(mut guard) = UI_WEAK.lock() {
        *guard = Some(weak);
    }
    push_insets_to_ui();
}

pub fn take_pending_external_action() -> Option<String> {
    PENDING_EXTERNAL_ACTION
        .lock()
        .ok()
        .and_then(|mut g| g.take())
}

fn push_insets_to_ui() {
    let weak_opt = UI_WEAK.lock().ok().and_then(|g| g.clone());
    if let Some(weak) = weak_opt {
        let top = android_safe_area_top_dp();
        let bottom = android_safe_area_bottom_dp();
        let ime = android_ime_bottom_dp();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_safe_area_top(top);
                st.set_safe_area_bottom(bottom);
                st.set_ime_bottom(ime);
            }
        });
    }
}

fn close_fd_quietly(fd: i32) {
    if fd >= 0 {
        // SAFETY: fd was created or duped specifically for native ownership and is not used after close.
        unsafe {
            libc::close(fd);
        }
    }
}

#[must_use]
pub fn active_tun_fd() -> Option<i32> {
    let fd = ACTIVE_TUN_FD.load(Ordering::Acquire);
    (fd >= 0).then_some(fd)
}

/// Transfers ownership of the established TUN FD out of the global slot so it is consumed once.
#[must_use]
pub fn take_active_tun_fd() -> Option<i32> {
    let fd = ACTIVE_TUN_FD.swap(-1, Ordering::AcqRel);
    (fd >= 0).then_some(fd)
}

pub fn close_tun_fd(fd: i32) {
    close_fd_quietly(fd);
}

pub fn set_tun_bridge_active(active: bool) {
    TUN_BRIDGE_ACTIVE.store(active, Ordering::Release);
}

#[must_use]
pub fn is_tun_bridge_active() -> bool {
    TUN_BRIDGE_ACTIVE.load(Ordering::Acquire) || ACTIVE_TUN_FD.load(Ordering::Acquire) >= 0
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

fn activity_snapshot() -> Option<(Arc<JavaVM>, Arc<GlobalRef>)> {
    let guard = ACTIVITY_BRIDGE.lock().ok()?;
    guard
        .as_ref()
        .map(|(jvm, act)| (Arc::clone(jvm), Arc::clone(act)))
}

fn jvm_snapshot() -> Option<Arc<JavaVM>> {
    SAVED_JVM
        .get()
        .cloned()
        .or_else(|| activity_snapshot().map(|(jvm, _)| jvm))
}

fn cache_class_ref(env: &mut JNIEnv<'_>, slot: &OnceLock<GlobalRef>, name: &str) {
    if slot.get().is_some() {
        return;
    }
    if let Ok(cls) = env.find_class(name)
        && let Ok(global) = env.new_global_ref(cls)
    {
        let _ = slot.set(global);
    } else if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

fn class_from_cache<'a>(
    env: &mut JNIEnv<'a>,
    slot: &'a OnceLock<GlobalRef>,
    fallback_name: &str,
) -> Result<JClass<'a>, R3xError> {
    if let Some(global) = slot.get() {
        let local = env
            .new_local_ref(global.as_obj())
            .map_err(|e| R3xError::Storage(format!("JNI new_local_ref failed: {e}")))?;
        return Ok(JClass::from(local));
    }
    env.find_class(fallback_name).map_err(|e| {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        R3xError::Storage(format!("JNI find_class({fallback_name}) failed: {e}"))
    })
}

fn check_and_clear_exception(env: &mut JNIEnv<'_>, op: &str) -> Result<(), R3xError> {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        return Err(R3xError::Network(format!(
            "Android JNI exception during {op}"
        )));
    }
    Ok(())
}

struct JniFrameErr(R3xError);

impl From<jni::errors::Error> for JniFrameErr {
    fn from(err: jni::errors::Error) -> Self {
        Self(R3xError::Network(format!("JNI local frame failed: {err}")))
    }
}

impl From<R3xError> for JniFrameErr {
    fn from(err: R3xError) -> Self {
        Self(err)
    }
}

fn in_local_frame<T>(
    env: &mut JNIEnv<'_>,
    capacity: i32,
    f: impl FnOnce(&mut JNIEnv<'_>) -> Result<T, R3xError>,
) -> Result<T, R3xError> {
    env.with_local_frame::<_, T, JniFrameErr>(capacity, |inner| f(inner).map_err(JniFrameErr))
        .map_err(|e| e.0)
}

pub fn copy_to_clipboard(text: &str, sensitive: bool) -> Result<(), R3xError> {
    let (jvm, activity) = activity_snapshot()
        .ok_or_else(|| R3xError::Storage("Android MainActivity not registered".to_owned()))?;
    let mut env = jvm
        .attach_current_thread()
        .map_err(|e| R3xError::Storage(format!("JNI attach failed: {e}")))?;
    in_local_frame(&mut env, 16, |env| {
        let j_text = env
            .new_string(text)
            .map_err(|e| R3xError::Storage(format!("JNI string failed: {e}")))?;
        let j_sensitive = jboolean::from(sensitive);
        let res = env.call_method(
            activity.as_obj(),
            "copyToClipboard",
            "(Ljava/lang/String;Z)V",
            &[JValue::Object(&j_text), JValue::Bool(j_sensitive)],
        );
        check_and_clear_exception(env, "copyToClipboard")?;
        res.map_err(|e| R3xError::Storage(format!("Android copyToClipboard failed: {e}")))?;
        Ok(())
    })
}

#[must_use]
pub fn read_from_clipboard() -> Option<String> {
    let (jvm, activity) = activity_snapshot()?;
    let mut env = jvm.attach_current_thread().ok()?;
    in_local_frame(&mut env, 16, |env| {
        let val = match env.call_method(
            activity.as_obj(),
            "readFromClipboard",
            "()Ljava/lang/String;",
            &[],
        ) {
            Ok(v) => v,
            Err(_) => {
                if env.exception_check().unwrap_or(false) {
                    let _ = env.exception_clear();
                }
                return Ok(None);
            }
        };
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
            return Ok(None);
        }
        let Ok(obj) = val.l() else {
            return Ok(None);
        };
        if obj.is_null() {
            return Ok(None);
        }
        let jstr = JString::from(obj);
        let Ok(txt) = env.get_string(&jstr) else {
            return Ok(None);
        };
        Ok(Some(String::from(txt)))
    })
    .ok()
    .flatten()
}

pub fn request_start_vpn(
    dns: &str,
    kill_switch: bool,
    server_name: &str,
    core_name: &str,
) -> Result<(), R3xError> {
    let (jvm, activity) = activity_snapshot().ok_or_else(|| {
        R3xError::Network("Android MainActivity is not registered yet".to_owned())
    })?;
    let mut env = jvm
        .attach_current_thread()
        .map_err(|e| R3xError::Network(format!("JNI attach failed: {e}")))?;
    in_local_frame(&mut env, 16, |env| {
        let j_dns = env
            .new_string(dns)
            .map_err(|e| R3xError::Network(format!("JNI string error: {e}")))?;
        let j_server = env
            .new_string(server_name)
            .map_err(|e| R3xError::Network(format!("JNI string error: {e}")))?;
        let j_core = env
            .new_string(core_name)
            .map_err(|e| R3xError::Network(format!("JNI string error: {e}")))?;
        let res = env.call_method(
            activity.as_obj(),
            "requestVpnFromNative",
            "(Ljava/lang/String;ZLjava/lang/String;Ljava/lang/String;)V",
            &[
                JValue::Object(&j_dns),
                JValue::Bool(jboolean::from(kill_switch)),
                JValue::Object(&j_server),
                JValue::Object(&j_core),
            ],
        );
        check_and_clear_exception(env, "requestVpnFromNative")?;
        res.map_err(|e| R3xError::Network(format!("requestVpnFromNative failed: {e}")))?;
        Ok(())
    })
}

pub fn request_stop_vpn() {
    TUN_BRIDGE_ACTIVE.store(false, Ordering::Release);
    close_fd_quietly(ACTIVE_TUN_FD.swap(-1, Ordering::AcqRel));

    if let Some(jvm) = jvm_snapshot()
        && let Ok(mut env) = jvm.attach_current_thread()
    {
        let stopped_static = in_local_frame(&mut env, 16, |env| {
            let cls = class_from_cache(env, &VPN_SERVICE_CLASS, "dev/rexy/r3x/R3xVpnService")?;
            let res = env.call_static_method(cls, "stopActive", "()V", &[]);
            check_and_clear_exception(env, "R3xVpnService.stopActive")?;
            res.map_err(|e| R3xError::Network(e.to_string()))?;
            Ok(())
        })
        .is_ok();
        if stopped_static {
            return;
        }
    }

    if let Some((jvm, activity)) = activity_snapshot()
        && let Ok(mut env) = jvm.attach_current_thread()
    {
        let _ = in_local_frame(&mut env, 16, |env| {
            let _ = env.call_method(activity.as_obj(), "stopVpnFromNative", "()V", &[]);
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            Ok(())
        });
    }
}

pub fn update_vpn_ui_state(
    status: &str,
    server: &str,
    core: &str,
    speed: &str,
    paused: bool,
    connected_since_ms: i64,
) {
    let Some(jvm) = jvm_snapshot() else { return };
    let Ok(mut env) = jvm.attach_current_thread() else {
        return;
    };
    let _ = in_local_frame(&mut env, 24, |env| {
        if let Ok(cls) = class_from_cache(env, &WIDGET_STATE_CLASS, "dev/rexy/r3x/R3xWidgetState") {
            let Ok(j_status) = env.new_string(status) else {
                return Ok(());
            };
            let Ok(j_server) = env.new_string(server) else {
                return Ok(());
            };
            let Ok(j_core) = env.new_string(core) else {
                return Ok(());
            };
            let Ok(j_speed) = env.new_string(speed) else {
                return Ok(());
            };
            let _ = env.call_static_method(
                cls,
                "updateStateFromNative",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZJ)V",
                &[
                    JValue::Object(&j_status),
                    JValue::Object(&j_server),
                    JValue::Object(&j_core),
                    JValue::Object(&j_speed),
                    JValue::Bool(jboolean::from(paused)),
                    JValue::Long(connected_since_ms),
                ],
            );
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
        }
        Ok(())
    });
}

pub fn update_provisioning_progress(active: bool, current: i32, total: i32, label: &str) {
    let Some(jvm) = jvm_snapshot() else { return };
    let Ok(mut env) = jvm.attach_current_thread() else {
        return;
    };
    let _ = in_local_frame(&mut env, 16, |env| {
        if let Ok(cls) =
            class_from_cache(env, &PROVISIONER_CLASS, "dev/rexy/r3x/R3xCoreProvisioner")
            && let Ok(j_label) = env.new_string(label)
        {
            let _ = env.call_static_method(
                cls,
                "updateProgressFromNative",
                "(ZIILjava/lang/String;)V",
                &[
                    JValue::Bool(jboolean::from(active)),
                    JValue::Int(current),
                    JValue::Int(total),
                    JValue::Object(&j_label),
                ],
            );
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
        }
        Ok(())
    });
}

pub fn request_add_qs_tile() -> Result<(), R3xError> {
    let (jvm, activity) = activity_snapshot()
        .ok_or_else(|| R3xError::Network("Android MainActivity not registered".to_owned()))?;
    let mut env = jvm
        .attach_current_thread()
        .map_err(|e| R3xError::Network(format!("JNI attach failed: {e}")))?;
    in_local_frame(&mut env, 16, |env| {
        let res = env.call_method(activity.as_obj(), "requestAddQuickSettingsTile", "()V", &[]);
        check_and_clear_exception(env, "requestAddQuickSettingsTile")?;
        res.map_err(|e| R3xError::Network(format!("requestAddQuickSettingsTile failed: {e}")))?;
        Ok(())
    })
}

pub fn set_qs_tile_show_server(show: bool) {
    let Some(jvm) = jvm_snapshot() else { return };
    let Ok(mut env) = jvm.attach_current_thread() else {
        return;
    };
    let _ = in_local_frame(&mut env, 16, |env| {
        if let Ok(cls) = class_from_cache(env, &WIDGET_STATE_CLASS, "dev/rexy/r3x/R3xWidgetState") {
            let _ = env.call_static_method(
                cls,
                "setShowServerOnTile",
                "(Z)V",
                &[JValue::Bool(jboolean::from(show))],
            );
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
        }
        Ok(())
    });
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
    jvm: Arc<JavaVM>,
}

impl AndroidKeystoreBridge for JniAndroidKeystoreBridge {
    fn set_secret(&self, key: &str, value: &str) -> Result<(), R3xError> {
        let mut env = self
            .jvm
            .attach_current_thread()
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI attach failed: {e}")))?;
        in_local_frame(&mut env, 16, |env| {
            let cls = class_from_cache(env, &KEYSTORE_CLASS, "dev/rexy/r3x/R3xKeystoreStore")
                .map_err(|e| R3xError::SecretStoreUnavailable(e.to_string()))?;
            let j_key = env
                .new_string(key)
                .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI string error: {e}")))?;
            let j_val = env
                .new_string(value)
                .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI string error: {e}")))?;
            let res = env.call_static_method(
                cls,
                "setSecret",
                "(Ljava/lang/String;Ljava/lang/String;)V",
                &[JValue::Object(&j_key), JValue::Object(&j_val)],
            );
            check_and_clear_exception(env, "setSecret")
                .map_err(|e| R3xError::SecretStoreUnavailable(e.to_string()))?;
            res.map_err(|e| R3xError::SecretStoreUnavailable(format!("setSecret failed: {e}")))?;
            Ok(())
        })
    }

    fn get_secret(&self, key: &str) -> Result<Option<String>, R3xError> {
        let mut env = self
            .jvm
            .attach_current_thread()
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI attach failed: {e}")))?;
        in_local_frame(&mut env, 16, |env| {
            let cls = class_from_cache(env, &KEYSTORE_CLASS, "dev/rexy/r3x/R3xKeystoreStore")
                .map_err(|e| R3xError::SecretStoreUnavailable(e.to_string()))?;
            let j_key = env
                .new_string(key)
                .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI string error: {e}")))?;
            let call_res = env.call_static_method(
                cls,
                "getSecret",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&j_key)],
            );
            check_and_clear_exception(env, "getSecret")
                .map_err(|e| R3xError::SecretStoreUnavailable(e.to_string()))?;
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
        })
    }

    fn delete_secret(&self, key: &str) -> Result<(), R3xError> {
        let mut env = self
            .jvm
            .attach_current_thread()
            .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI attach failed: {e}")))?;
        in_local_frame(&mut env, 16, |env| {
            let cls = class_from_cache(env, &KEYSTORE_CLASS, "dev/rexy/r3x/R3xKeystoreStore")
                .map_err(|e| R3xError::SecretStoreUnavailable(e.to_string()))?;
            let j_key = env
                .new_string(key)
                .map_err(|e| R3xError::SecretStoreUnavailable(format!("JNI string error: {e}")))?;
            let res = env.call_static_method(
                cls,
                "deleteSecret",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&j_key)],
            );
            check_and_clear_exception(env, "deleteSecret")
                .map_err(|e| R3xError::SecretStoreUnavailable(e.to_string()))?;
            res.map_err(|e| R3xError::SecretStoreUnavailable(format!("deleteSecret failed: {e}")))?;
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_setDataDir(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    path: JString<'_>,
) {
    if let Ok(java_str) = env.get_string(&path) {
        let raw = String::from(java_str);
        let p = PathBuf::from(raw.trim());
        if !raw.trim().is_empty() && p.is_absolute() {
            let _ = ANDROID_DATA_DIR.set(p);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_setNativeLibDir(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    path: JString<'_>,
) {
    if let Ok(java_str) = env.get_string(&path) {
        let raw = String::from(java_str);
        let p = PathBuf::from(raw.trim());
        if !raw.trim().is_empty() && p.is_absolute() {
            let _ = ANDROID_NATIVE_LIB_DIR.set(p);
        }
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
    push_insets_to_ui();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_setImeBottomDp(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    ime_dp: jint,
) {
    IME_BOTTOM_DP.store(ime_dp.max(0), Ordering::Release);
    push_insets_to_ui();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_registerActivity(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    activity: JObject<'_>,
) {
    if let (Ok(jvm), Ok(global)) = (env.get_java_vm(), env.new_global_ref(activity)) {
        let arc_jvm = Arc::new(jvm);
        let _ = SAVED_JVM.set(Arc::clone(&arc_jvm));
        if let Ok(mut guard) = ACTIVITY_BRIDGE.lock() {
            *guard = Some((arc_jvm, Arc::new(global)));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_clearActivity(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    activity: JObject<'_>,
) {
    if let Ok(mut guard) = ACTIVITY_BRIDGE.lock() {
        let should_clear = match guard.as_ref() {
            Some((_, cur)) => {
                activity.is_null() || env.is_same_object(cur.as_obj(), activity).unwrap_or(false)
            }
            None => false,
        };
        if should_clear {
            *guard = None;
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_initKeystoreBridge(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    cache_class_ref(&mut env, &KEYSTORE_CLASS, "dev/rexy/r3x/R3xKeystoreStore");
    cache_class_ref(&mut env, &VPN_SERVICE_CLASS, "dev/rexy/r3x/R3xVpnService");
    cache_class_ref(&mut env, &WIDGET_STATE_CLASS, "dev/rexy/r3x/R3xWidgetState");
    cache_class_ref(
        &mut env,
        &PROVISIONER_CLASS,
        "dev/rexy/r3x/R3xCoreProvisioner",
    );
    if let Ok(jvm) = env.get_java_vm() {
        let arc_jvm = Arc::new(jvm);
        let _ = SAVED_JVM.set(Arc::clone(&arc_jvm));
        register_android_keystore_bridge(Arc::new(JniAndroidKeystoreBridge { jvm: arc_jvm }));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_onVpnTunnelEstablished(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    tun_fd: jint,
) {
    if tun_fd < 0 {
        return;
    }
    VPN_CONSENT_DENIED.store(false, Ordering::Release);
    let prev = ACTIVE_TUN_FD.swap(tun_fd, Ordering::AcqRel);
    if prev >= 0 && prev != tun_fd {
        close_fd_quietly(prev);
    }
    vpn_notify().notify_waiters();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_onVpnTunnelRevoked(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    TUN_BRIDGE_ACTIVE.store(false, Ordering::Release);
    let prev = ACTIVE_TUN_FD.swap(-1, Ordering::AcqRel);
    close_fd_quietly(prev);
    VPN_CONSENT_DENIED.store(true, Ordering::Release);
    VPN_REVOKED_SEQ.fetch_add(1, Ordering::AcqRel);
    vpn_notify().notify_waiters();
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

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_onExternalVpnAction(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    action: JString<'_>,
) {
    if let Ok(java_str) = env.get_string(&action) {
        let act = String::from(java_str).trim().to_ascii_lowercase();
        if matches!(
            act.as_str(),
            "connect" | "disconnect" | "toggle" | "pause" | "resume"
        ) {
            if let Ok(mut guard) = PENDING_EXTERNAL_ACTION.lock() {
                *guard = Some(act);
            }
            vpn_notify().notify_waiters();
            let _ = slint::invoke_from_event_loop(|| {});
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_rexy_r3x_R3xNativeBridge_onActivityLifecycle(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    resumed: jboolean,
) {
    APP_IN_FOREGROUND.store(resumed == JNI_TRUE, Ordering::Release);
}
