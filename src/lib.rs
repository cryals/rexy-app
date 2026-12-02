#[cfg(target_os = "android")]
pub mod android_jni;
pub mod controller;
pub mod i18n;
#[cfg(any(target_os = "windows", target_os = "linux"))]
pub mod tray;

use parking_lot::{Mutex, RwLock};
use r3x_cores::{CoreManager, SupervisedProcess, create_all_adapters_with_geo};
use r3x_diagnostics::{RoutingManager, TelemetryHub};
use r3x_domain::{AppSettings, LogCategory, LogLevel};
use r3x_engine::{EngineConfig, LogHub, R3xEngine};
#[cfg(not(target_os = "android"))]
use r3x_network::{SystemProxyManager, create_platform_proxy_backend};
use r3x_profiles::SubscriptionManager;
use r3x_storage::{AppPaths, R3xDatabase, SecretStore, create_default_secret_store};
#[cfg(target_os = "android")]
use slint::{ComponentHandle, Global};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

slint::include_modules!();

#[derive(Clone)]
pub struct AppBootstrap {
    pub paths: AppPaths,
    pub runtime: tokio::runtime::Handle,
    pub shutdown_token: CancellationToken,
    pub db: Arc<R3xDatabase>,
    pub logs: Arc<LogHub>,
    pub engine: Arc<R3xEngine>,
    pub core_manager: Arc<CoreManager>,
    pub routing: Arc<RoutingManager>,
    pub telemetry: Arc<TelemetryHub>,
    pub sub_manager: Arc<SubscriptionManager>,
    pub secret_store: Arc<dyn SecretStore>,
    pub cached_settings: Arc<RwLock<AppSettings>>,
    pub telemetry_interval_ms: Arc<AtomicU64>,
    #[cfg(not(target_os = "android"))]
    pub proxy_manager: Arc<Mutex<SystemProxyManager>>,
    pub android_tun_bridge: Arc<Mutex<Option<Arc<SupervisedProcess>>>>,
    pub vpn_paused: Arc<AtomicBool>,
    pub provisioning_active: Arc<AtomicBool>,
    pub provisioning_progress: Arc<Mutex<(u32, u32, String)>>,
    pub i18n: Arc<i18n::I18nManager>,
}

fn clean_stale_runtime_dirs(cache_dir: &Path) {
    for sub in ["runtime", "preview"] {
        let dir = cache_dir.join(sub);
        if dir.is_dir()
            && let Err(err) = std::fs::remove_dir_all(&dir)
        {
            warn!(path = %dir.display(), error = %err, "Failed sweeping stale cache directory");
        }
    }
}

pub fn init_services(
    paths: &AppPaths,
) -> Result<(AppBootstrap, tokio::runtime::Runtime), r3x_domain::R3xError> {
    init_services_with_secret_store(paths, create_default_secret_store())
}

pub fn init_services_with_secret_store(
    paths: &AppPaths,
    secret_store: Arc<dyn SecretStore>,
) -> Result<(AppBootstrap, tokio::runtime::Runtime), r3x_domain::R3xError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    paths.ensure_all_dirs()?;
    clean_stale_runtime_dirs(&paths.cache_dir);

    let worker_threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(2)
        .clamp(2, 4);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(8)
        .enable_all()
        .thread_name("r3x-async")
        .build()
        .map_err(|e| r3x_domain::R3xError::Storage(format!("tokio runtime init: {e}")))?;
    let runtime_handle = runtime.handle().clone();

    let logs = Arc::new(LogHub::new(Some(paths.logs_dir.clone())));
    let db_outcome =
        R3xDatabase::open_with_secret_store(&paths.db_path, Arc::clone(&secret_store))?;
    if let Some(quarantined) = db_outcome.quarantined_corrupt_path {
        let msg = format!(
            "Recovered from corrupt database; previous file quarantined at {}",
            quarantined.display()
        );
        warn!("{msg}");
        logs.record(LogCategory::Application, LogLevel::Warn, "r3x-storage", msg);
    }

    let db = Arc::new(db_outcome.db);
    let settings = db.load_settings()?;
    let telemetry_interval = settings.performance_profile.telemetry_interval_ms();
    let i18n = Arc::new(i18n::I18nManager::new(
        &paths.data_dir.join("locales"),
        &settings.language,
    ));
    let engine_cfg = EngineConfig {
        work_root: paths.cache_dir.join("runtime"),
        mixed_port: settings.mixed_port,
        socks_port: settings.socks_port,
        http_port: settings.http_port,
        ipv6_enabled: settings.ipv6_enabled,
        allow_lan: settings.allow_lan,
        auto_reconnect: settings.auto_reconnect,
        ..EngineConfig::default()
    };
    let engine = Arc::new(R3xEngine::new(engine_cfg, Arc::clone(&logs)));
    #[cfg(target_os = "android")]
    let (native_lib_dir, bundled_dir) = (crate::android_jni::android_native_lib_dir(), None);
    #[cfg(not(target_os = "android"))]
    let (native_lib_dir, bundled_dir) = (None, CoreManager::discover_default_bundled_dir_strict());
    let core_manager = Arc::new(
        CoreManager::new(paths.cores_dir.clone(), Some(Arc::clone(&db)))
            .with_native_lib_dir(native_lib_dir)
            .with_bundled_dir(bundled_dir),
    );
    let installed_cores = core_manager.discover_installed();
    for adapter in
        create_all_adapters_with_geo(&installed_cores, Some(core_manager.geo_assets_dir()))
    {
        let installed = installed_cores.contains_key(&adapter.id());
        engine.register_adapter(adapter, installed);
    }

    let routing = Arc::new(RoutingManager::new(Arc::clone(&db)));
    let telemetry = Arc::new(TelemetryHub::new());
    let sub_manager = Arc::new(SubscriptionManager::new(Arc::clone(&db))?);
    #[cfg(not(target_os = "android"))]
    let proxy_manager = Arc::new(Mutex::new(SystemProxyManager::new(
        create_platform_proxy_backend(),
        paths.cache_dir.clone(),
    )));

    logs.record(
        LogCategory::Application,
        LogLevel::Info,
        "r3x-app",
        format!(
            "R3X services initialized ({} installed core(s), secret store: {})",
            installed_cores.len(),
            secret_store.backend_name()
        ),
    );

    let bootstrap = AppBootstrap {
        paths: paths.clone(),
        runtime: runtime_handle,
        shutdown_token: CancellationToken::new(),
        db,
        logs,
        engine,
        core_manager,
        routing,
        telemetry,
        sub_manager,
        secret_store,
        cached_settings: Arc::new(RwLock::new(settings)),
        telemetry_interval_ms: Arc::new(AtomicU64::new(telemetry_interval)),
        #[cfg(not(target_os = "android"))]
        proxy_manager,
        android_tun_bridge: Arc::new(Mutex::new(None)),
        vpn_paused: Arc::new(AtomicBool::new(false)),
        provisioning_active: Arc::new(AtomicBool::new(false)),
        provisioning_progress: Arc::new(Mutex::new((0, 0, String::new()))),
        i18n,
    };

    Ok((bootstrap, runtime))
}

pub fn build_window(bootstrap: &AppBootstrap) -> Result<MainWindow, slint::PlatformError> {
    let ui = MainWindow::new()?;
    let arc_boot = Arc::new(bootstrap.clone());
    controller::wire_i18n_callback(&ui, &arc_boot);
    controller::sync_all_models(&ui, &arc_boot);
    controller::wire_all_callbacks(&ui, &arc_boot);
    Ok(ui)
}

pub fn shutdown_services(bootstrap: &AppBootstrap, runtime: tokio::runtime::Runtime) {
    bootstrap.shutdown_token.cancel();
    #[cfg(target_os = "android")]
    let tun_bridge = bootstrap.android_tun_bridge.lock().take();
    #[cfg(not(target_os = "android"))]
    {
        if let Err(err) = bootstrap.proxy_manager.lock().disable_and_restore() {
            warn!(error = %err, "Failed restoring system proxy during shutdown");
        }
    }
    runtime.block_on(async {
        #[cfg(target_os = "android")]
        if let Some(bridge) = tun_bridge {
            let _ = bridge.terminate().await;
        }
        let _ = bootstrap.engine.disconnect().await;
    });
    #[cfg(target_os = "android")]
    android_jni::request_stop_vpn();
    runtime.shutdown_timeout(Duration::from_secs(3));
}

pub fn main() {
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let paths = match AppPaths::from_env_or_system() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("Failed resolving application paths: {err}");
            return;
        }
    };
    let (bootstrap, runtime) = match init_services(&paths) {
        Ok((b, rt)) => (Arc::new(b), rt),
        Err(err) => {
            eprintln!("Failed initializing R3X services: {err}");
            return;
        }
    };

    info!("Starting R3X desktop UI");
    match build_window(&bootstrap) {
        Ok(ui) => {
            #[cfg(any(target_os = "windows", target_os = "linux"))]
            let _tray = {
                let settings = bootstrap.cached_settings.read().clone();
                tray::restore_window_state(&ui, &settings.window_state);
                let handle = tray::DesktopTrayHandle::initialize(&bootstrap.db);
                tray::attach_window_close_persistence(&ui, &bootstrap.db);
                handle
            };
            controller::start_background_provisioning(&ui, &bootstrap);
            let telemetry_timer = controller::start_telemetry_timer(&ui, &bootstrap);
            if let Err(err) = ui.run() {
                eprintln!("UI event loop exited with error: {err}");
            }
            drop(telemetry_timer);
            drop(ui);
        }
        Err(err) => {
            eprintln!("Failed constructing R3X window: {err}");
        }
    }
    shutdown_services(&bootstrap, runtime);
}

#[cfg(target_os = "android")]
fn android_log_err(msg: &str) {
    use std::ffi::CString;
    unsafe extern "C" {
        fn __android_log_write(
            prio: std::ffi::c_int,
            tag: *const std::ffi::c_char,
            text: *const std::ffi::c_char,
        ) -> std::ffi::c_int;
    }
    const ANDROID_LOG_ERROR: std::ffi::c_int = 6;
    if let Ok(c_msg) = CString::new(msg.replace('\0', " ")) {
        // SAFETY: Both tag and c_msg are valid NUL-terminated C strings.
        unsafe {
            __android_log_write(ANDROID_LOG_ERROR, c"R3X".as_ptr(), c_msg.as_ptr());
        }
    }
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(android_app: slint::android::AndroidApp) {
    std::panic::set_hook(Box::new(|info| {
        android_log_err(&format!("R3X panic: {info}"));
    }));
    let app_internal = android_app.internal_data_path();
    if let Err(err) = slint::android::init(android_app) {
        android_log_err(&format!("Failed initializing Slint Android backend: {err}"));
        return;
    }
    let Some(root) = android_jni::android_data_dir().or(app_internal) else {
        android_log_err(
            "Android private app data directory is unavailable; refusing insecure temp fallback",
        );
        return;
    };
    let paths = AppPaths::from_root(&root);
    let (bootstrap, runtime) = match init_services(&paths) {
        Ok((b, rt)) => (Arc::new(b), rt),
        Err(err) => {
            android_log_err(&format!("Failed initializing R3X services: {err}"));
            return;
        }
    };
    match build_window(&bootstrap) {
        Ok(ui) => {
            ui.set_disable_hover(true);
            MaterialWindowAdapter::get(&ui).set_disable_hover(true);
            android_jni::register_ui_weak(ui.as_weak());
            controller::start_background_provisioning(&ui, &bootstrap);
            let telemetry_timer = controller::start_telemetry_timer(&ui, &bootstrap);
            if let Err(err) = ui.run() {
                android_log_err(&format!("R3X Android UI event loop failed: {err}"));
            }
            drop(telemetry_timer);
            drop(ui);
        }
        Err(err) => {
            android_log_err(&format!("Failed constructing R3X UI window: {err}"));
        }
    }
    shutdown_services(&bootstrap, runtime);
}
