use crate::i18n::I18nManager;
use crate::{
    AppBootstrap, ConnectionRow, CoreRow, DiagnosticRow, HeroState, LogRow, MainWindow, ProfileRow,
    R3xAppState, R3xI18n, R3xMetrics, R3xPalette, R3xThemeController, R3xThemeMode, RoutingRuleRow,
    RuleSetRow, SegmentedModeItem, SubscriptionRow,
};
use chrono::Utc;
use parking_lot::Mutex;
use r3x_cores::{
    ActiveCoreRecord, DownloadProgress, MihomoAdapter, SingBoxAdapter, XrayAdapter,
    create_all_adapters_with_geo, default_core_manifests_ref,
    download_and_install_core_with_progress, download_geo_assets_with_progress,
    platform_allows_downloaded_exec, supports_auto_download,
};
use r3x_diagnostics::{
    DiagnosticContext, NetworkDoctor, build_line_and_area_paths, export_redacted_report,
    measure_profile_latency, preview_core_routing, test_dns_resolver, validate_dns_config,
};
use r3x_domain::{
    AccentConfig, AppSettings, AuthConfig, ConnectionHistoryEntry, ConnectionMode, ConnectionState,
    CoreId, CorePreference, DiagnosticCheckId, DiagnosticResult, DiagnosticStatus, DnsConfig,
    DnsLeakProtectionMode, DnsMode, Endpoint, InterfaceMode, Language, LogCategory, LogLevel,
    PerformanceProfile, Profile, ProfileOptions, ProfileSource, ProtocolConfig, ProtocolType,
    R3xError, RedactedSecret, RoutingRule, RuleAction, RuleMatcher, SecurityConfig,
    SubscriptionImportSource, ThemeMode, TimeRange, TlsSettings, TrafficSample, TransportConfig,
};
use r3x_engine::{ConnectRequest, CoreConfigContext};
use r3x_network::{create_platform_proxy_backend, recover_network_state};
use r3x_profiles::{infer_country_code, parse_import_payload, parse_profile_uri, profile_to_uri};
use r3x_security::{EncryptedEnvelope, MAX_BACKUP_FILE_BYTES, Redactor};
use slint::{
    Color, ComponentHandle, Global, Model, ModelRc, SharedString, Timer, TimerMode, VecModel,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

#[derive(Default)]
struct OpTokens {
    connect: Option<CancellationToken>,
    latency: Option<CancellationToken>,
    doctor: Option<CancellationToken>,
    subs: Option<CancellationToken>,
    cores: Option<CancellationToken>,
    install_ops_in_flight: usize,
}

fn next_op_token(
    slot: &mut Option<CancellationToken>,
    shutdown: &CancellationToken,
) -> CancellationToken {
    if let Some(prev) = slot.take() {
        prev.cancel();
    }
    let next = shutdown.child_token();
    *slot = Some(next.clone());
    next
}

fn has_active_event_loop() -> bool {
    slint::invoke_from_event_loop(|| {}).is_ok()
}

fn run_offloaded<T, W, D>(bootstrap: &Arc<AppBootstrap>, work: W, on_done: D)
where
    T: Send + 'static,
    W: FnOnce() -> T + Send + 'static,
    D: FnOnce(T) + Send + 'static,
{
    if has_active_event_loop() {
        let rt = bootstrap.runtime.clone();
        rt.spawn(async move {
            let res = tokio::task::spawn_blocking(work).await;
            if let Ok(val) = res {
                let _ = slint::invoke_from_event_loop(move || on_done(val));
            }
        });
    } else {
        let val = work();
        on_done(val);
    }
}

pub fn wire_i18n_callback(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>) {
    let i18n = Arc::clone(&bootstrap.i18n);
    R3xI18n::get(ui).on_lookup(move |_rev, key| i18n.t_shared(key.as_str()));
}

fn sync_i18n_ui(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>, lang: &Language) {
    let (active, changed) = bootstrap.i18n.set_language(lang);
    let state = R3xAppState::get(ui);
    let target_code = lang.code();
    if state.get_language_code().as_str() != target_code {
        state.set_language_code(target_code.into());
    }
    let i18n_ui = R3xI18n::get(ui);
    if changed || i18n_ui.get_locale().as_str() != active {
        i18n_ui.set_locale(active.into());
        i18n_ui.set_rev(i18n_ui.get_rev().wrapping_add(1));
    }
}

pub(crate) fn clean_display_name(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|&c| {
            let cp = c as u32;
            !(0x1F1E6..=0x1F1FF).contains(&cp) && cp != 0xFE0F && cp != 0x200D
        })
        .collect();
    let trimmed = filtered
        .trim()
        .trim_start_matches(['|', '•', '·', '-', '—', ':'])
        .trim();
    if trimmed.is_empty() {
        raw.trim().to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn human_secret_store_name(raw: &str, i18n: &I18nManager) -> String {
    match raw {
        "windows_credential_manager" => i18n.t("settings.store_win"),
        "linux_secret_service" => i18n.t("settings.store_linux"),
        "android_keystore" => "Android Keystore".to_owned(),
        "in_memory_test_store" => i18n.t("settings.store_mem"),
        "unavailable" => i18n.t("settings.store_unavail"),
        _ => i18n.t("settings.store_local"),
    }
}

fn human_mode_label(mode: ConnectionMode, i18n: &I18nManager) -> String {
    match mode {
        ConnectionMode::Tun => i18n.t("mode.tun"),
        ConnectionMode::SystemProxy => i18n.t("mode.proxy"),
        ConnectionMode::Mixed => i18n.t("mode.mixed"),
    }
}

fn human_core_description(
    id: CoreId,
    i18n: &I18nManager,
    is_android: bool,
    fallback: &str,
) -> String {
    match id {
        CoreId::Xray => i18n.t("cores.desc_xray"),
        CoreId::SingBox => {
            if is_android {
                i18n.t("cores.desc_sing_box_android")
            } else {
                i18n.t("cores.desc_sing_box_desktop")
            }
        }
        CoreId::Mihomo => i18n.t("cores.desc_mihomo"),
        CoreId::Hysteria2 => i18n.t("cores.desc_hysteria2"),
        CoreId::WireGuard => i18n.t("cores.desc_wireguard"),
        CoreId::AmneziaWg => i18n.t("cores.desc_amneziawg"),
        CoreId::NaiveProxy => i18n.t("cores.desc_naiveproxy"),
        CoreId::Mieru => i18n.t("cores.desc_mieru"),
        CoreId::OpenVpn => i18n.t("cores.desc_openvpn"),
        CoreId::ShadowsocksRust => i18n.t("cores.desc_shadowsocks_rust"),
        CoreId::V2Fly => i18n.t("cores.desc_v2fly"),
        CoreId::Juicity => i18n.t("cores.desc_juicity"),
        CoreId::Brook => i18n.t("cores.desc_brook"),
        CoreId::Tor => i18n.t("cores.desc_tor"),
        _ => fallback.to_owned(),
    }
}

#[cfg_attr(not(target_os = "android"), allow(unused_variables))]
fn copy_text_to_clipboard(text: &str, sensitive: bool) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        crate::android_jni::copy_to_clipboard(text, sensitive).map_err(|e| e.to_string())
    }
    #[cfg(not(target_os = "android"))]
    {
        let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
        cb.set_text(text.to_owned()).map_err(|e| e.to_string())
    }
}

fn read_text_from_clipboard() -> Result<String, String> {
    #[cfg(target_os = "android")]
    {
        crate::android_jni::read_from_clipboard()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "Android clipboard is empty".to_owned())
    }
    #[cfg(not(target_os = "android"))]
    {
        let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
        cb.get_text().map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "android")]
async fn terminate_android_tun_bridge_async(bootstrap: &AppBootstrap) {
    let bridge = bootstrap.android_tun_bridge.lock().take();
    if let Some(bridge) = bridge {
        let _ = bridge.terminate().await;
    }
    crate::android_jni::request_stop_vpn();
}

#[cfg(target_os = "android")]
fn terminate_android_tun_bridge(bootstrap: &AppBootstrap) {
    if let Some(bridge) = bootstrap.android_tun_bridge.lock().take() {
        bootstrap.runtime.spawn(async move {
            let _ = bridge.terminate().await;
        });
    }
    crate::android_jni::request_stop_vpn();
}

#[cfg(any(target_os = "android", test))]
fn parse_android_tun_dns(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        return sa.ip().to_string();
    }
    "1.1.1.1".to_owned()
}

fn active_local_proxy_url(bootstrap: &AppBootstrap) -> Option<String> {
    if !matches!(
        bootstrap.engine.connection_state(),
        ConnectionState::Connected
    ) {
        return None;
    }
    let session = bootstrap.engine.current_session()?;
    session
        .local_http_port
        .map(|p| format!("http://127.0.0.1:{p}"))
}

fn resolve_selected_profile(bootstrap: &AppBootstrap, settings: &AppSettings) -> Option<Profile> {
    if let Some(id) = settings.selected_profile_id
        && let Ok(Some(prof)) = bootstrap.db.get_profile(id)
    {
        return Some(prof);
    }
    bootstrap.db.get_first_profile().ok().flatten()
}

fn update_and_save_settings<F>(bootstrap: &AppBootstrap, f: F) -> Result<AppSettings, R3xError>
where
    F: FnOnce(&mut AppSettings),
{
    let mut settings = bootstrap.db.load_settings()?;
    f(&mut settings);
    bootstrap.db.save_settings(&settings)?;
    bootstrap.telemetry_interval_ms.store(
        settings.performance_profile.telemetry_interval_ms(),
        Ordering::Release,
    );
    *bootstrap.cached_settings.write() = settings.clone();
    Ok(settings)
}

fn auto_select_first_profile_if_missing(bootstrap: &AppBootstrap) {
    let cur = bootstrap.cached_settings.read().selected_profile_id;
    let has_valid = cur
        .and_then(|id| bootstrap.db.get_profile(id).ok().flatten())
        .is_some();
    if !has_valid && let Ok(Some(first)) = bootstrap.db.get_first_profile() {
        let _ = update_and_save_settings(bootstrap, |s| {
            s.selected_profile_id = Some(first.id);
        });
    }
}

fn find_matching_subscription_by_url(
    bootstrap: &AppBootstrap,
    raw_url: &str,
) -> Option<r3x_domain::Subscription> {
    let normalized = Url::parse(raw_url.trim()).ok()?;
    let target_str = normalized.as_str();
    let subs = bootstrap.db.list_subscriptions().ok()?;
    subs.into_iter().find(|sub| {
        matches!(
            &sub.source,
            SubscriptionImportSource::RemoteUrl { url }
            if Url::parse(url.trim()).ok().is_some_and(|u| u.as_str() == target_str)
        )
    })
}

fn localize_doctor_result(r: &DiagnosticResult, i18n: &I18nManager) -> (String, String) {
    let s = r.summary.as_str();
    let summary = match r.check_id {
        DiagnosticCheckId::InternetConnectivity => {
            if s.starts_with("Tunnel HTTP connectivity verified") {
                i18n.t("doctor.sum_internet_tunnel_ok")
            } else if s.starts_with("TCP connectivity verified") {
                i18n.t("doctor.sum_internet_ok")
            } else if s.starts_with("Timed out") {
                i18n.t("doctor.sum_internet_timeout")
            } else {
                i18n.t("doctor.sum_internet_fail")
            }
        }
        DiagnosticCheckId::DnsResolution => {
            if s.starts_with("Resolved ") {
                i18n.t("doctor.sum_dns_ok")
            } else if s.starts_with("Resolver returned zero") {
                i18n.t("doctor.sum_dns_empty")
            } else if s.starts_with("DNS lookup timed out") {
                i18n.t("doctor.sum_dns_timeout")
            } else {
                i18n.t("doctor.sum_dns_fail")
            }
        }
        DiagnosticCheckId::ServerReachability => {
            if s == "No server profile selected" {
                i18n.t("doctor.sum_reach_none")
            } else if s.starts_with("Direct pre-tunnel TCP handshake succeeded")
                || s.starts_with("TCP handshake succeeded")
            {
                i18n.t("doctor.sum_reach_ok")
            } else if s.starts_with("TCP connect") && s.contains("timed out") {
                i18n.t("doctor.sum_reach_timeout")
            } else {
                i18n.t("doctor.sum_reach_fail")
            }
        }
        DiagnosticCheckId::TlsConnectivity => {
            if s.starts_with("Active profile does not use") {
                i18n.t("doctor.sum_tls_na")
            } else if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_tls_ok")
            } else {
                i18n.t("doctor.sum_tls_fail")
            }
        }
        DiagnosticCheckId::CoreProcessHealth => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_core_ok")
            } else if s.to_ascii_lowercase().contains("standby")
                || s.to_ascii_lowercase().contains("no active")
                || matches!(
                    r.status,
                    DiagnosticStatus::NotTested | DiagnosticStatus::Warning
                )
            {
                i18n.t("doctor.sum_core_idle")
            } else {
                i18n.t("doctor.sum_core_fail")
            }
        }
        DiagnosticCheckId::ConfigurationValidity => {
            if s.starts_with("No active profile") {
                i18n.t("doctor.sum_cfg_none")
            } else if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_cfg_ok")
            } else {
                i18n.t("doctor.sum_cfg_fail")
            }
        }
        DiagnosticCheckId::CoreCompatibility => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_compat_ok")
            } else {
                i18n.t("doctor.sum_compat_fail")
            }
        }
        DiagnosticCheckId::TunInterface => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                if cfg!(target_os = "android") {
                    i18n.t("doctor.sum_tun_android_ok")
                } else {
                    i18n.t("doctor.sum_tun_desktop_ok")
                }
            } else {
                i18n.t("doctor.sum_tun_fail")
            }
        }
        DiagnosticCheckId::SystemProxy => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                if cfg!(target_os = "android") {
                    i18n.t("doctor.sum_proxy_android_ok")
                } else {
                    i18n.t("doctor.sum_proxy_desktop_ok")
                }
            } else {
                i18n.t("doctor.sum_proxy_fail")
            }
        }
        DiagnosticCheckId::RoutingState => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_routing_ok")
            } else {
                i18n.t("doctor.sum_routing_fail")
            }
        }
        DiagnosticCheckId::Ipv4Connectivity => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_ipv4_ok")
            } else {
                i18n.t("doctor.sum_ipv4_fail")
            }
        }
        DiagnosticCheckId::Ipv6Connectivity => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_ipv6_ok")
            } else {
                i18n.t("doctor.sum_ipv6_fail")
            }
        }
        DiagnosticCheckId::DnsLeaks => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_leaks_ok")
            } else {
                i18n.t("doctor.sum_leaks_fail")
            }
        }
        DiagnosticCheckId::NetworkAdapterConflicts => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_adapters_ok")
            } else {
                i18n.t("doctor.sum_adapters_warn")
            }
        }
        DiagnosticCheckId::RequiredPermissions => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_perms_ok")
            } else {
                i18n.t("doctor.sum_perms_fail")
            }
        }
        DiagnosticCheckId::LocalPortAvailability => {
            if matches!(r.status, DiagnosticStatus::Passed) {
                i18n.t("doctor.sum_ports_ok")
            } else {
                i18n.t("doctor.sum_ports_fail")
            }
        }
    };

    let action = if r.suggested_actions.is_empty() {
        String::new()
    } else {
        match r.check_id {
            DiagnosticCheckId::InternetConnectivity => i18n.t("doctor.act_internet"),
            DiagnosticCheckId::DnsResolution => i18n.t("doctor.act_dns"),
            DiagnosticCheckId::ServerReachability => i18n.t("doctor.act_reach"),
            DiagnosticCheckId::TlsConnectivity => i18n.t("doctor.act_tls"),
            DiagnosticCheckId::ConfigurationValidity | DiagnosticCheckId::CoreCompatibility => {
                i18n.t("doctor.act_compat")
            }
            DiagnosticCheckId::TunInterface => i18n.t("doctor.act_tun"),
            DiagnosticCheckId::SystemProxy => i18n.t("doctor.act_proxy"),
            DiagnosticCheckId::Ipv6Connectivity => i18n.t("doctor.act_ipv6"),
            DiagnosticCheckId::DnsLeaks => i18n.t("doctor.act_leaks"),
            DiagnosticCheckId::NetworkAdapterConflicts => i18n.t("doctor.act_adapters"),
            DiagnosticCheckId::LocalPortAvailability => i18n.t("doctor.act_ports"),
            _ => r.suggested_actions.join(" "),
        }
    };
    (summary, action)
}

fn core_slug(id: CoreId) -> &'static str {
    match id {
        CoreId::Xray => "xray",
        CoreId::SingBox => "sing-box",
        CoreId::Mihomo => "mihomo",
        CoreId::Hysteria2 => "hysteria2",
        CoreId::WireGuard => "wireguard",
        CoreId::AmneziaWg => "amneziawg",
        CoreId::NaiveProxy => "naiveproxy",
        CoreId::Mieru => "mieru",
        CoreId::OpenVpn => "openvpn",
        CoreId::ShadowsocksRust => "shadowsocks-rust",
        CoreId::V2Fly => "v2fly",
        CoreId::Juicity => "juicity",
        CoreId::Brook => "brook",
        CoreId::Tor => "tor",
        CoreId::OpenConnect => "openconnect",
        CoreId::Ikev2 => "ikev2",
        CoreId::Sstp => "sstp",
        CoreId::SoftEther => "softether",
        CoreId::OpenSshTun => "openssh-tun",
    }
}

fn core_id_from_error_text(raw: &str) -> String {
    const ALL_CORES: [CoreId; 19] = [
        CoreId::Xray,
        CoreId::SingBox,
        CoreId::Mihomo,
        CoreId::Hysteria2,
        CoreId::WireGuard,
        CoreId::AmneziaWg,
        CoreId::NaiveProxy,
        CoreId::Mieru,
        CoreId::OpenVpn,
        CoreId::ShadowsocksRust,
        CoreId::V2Fly,
        CoreId::Juicity,
        CoreId::Brook,
        CoreId::Tor,
        CoreId::OpenConnect,
        CoreId::Ikev2,
        CoreId::Sstp,
        CoreId::SoftEther,
        CoreId::OpenSshTun,
    ];
    let norm = raw.trim().to_ascii_lowercase();
    for id in ALL_CORES {
        let slug = core_slug(id);
        let name = id.display_name().to_ascii_lowercase();
        if norm == slug || norm == name {
            return slug.to_owned();
        }
    }
    for id in ALL_CORES {
        let slug = core_slug(id);
        let name = id.display_name().to_ascii_lowercase();
        if norm.contains(&name) || norm.contains(slug) {
            return slug.to_owned();
        }
    }
    String::new()
}

fn refresh_engine_cores(bootstrap: &AppBootstrap) -> Vec<ActiveCoreRecord> {
    bootstrap.core_manager.invalidate_cache();
    let installed_cores = bootstrap.core_manager.discover_installed();
    for adapter in create_all_adapters_with_geo(
        &installed_cores,
        Some(bootstrap.core_manager.geo_assets_dir()),
    ) {
        let installed = installed_cores.contains_key(&adapter.id());
        bootstrap.engine.register_adapter(adapter, installed);
    }
    installed_cores.into_values().collect()
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_rate_mbps(bps: u64) -> String {
    let mbps = (bps as f64) * 8.0 / 1_000_000.0;
    if mbps >= 0.1 || bps == 0 {
        format!("{mbps:.1} Mbps")
    } else {
        format!("{:.0} Kbps", (bps as f64) * 8.0 / 1_000.0)
    }
}

fn parse_hex_color(raw: &str) -> Option<Color> {
    let hex = raw.trim().trim_start_matches('#');
    if hex.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some(Color::from_rgb_u8(r, g, b))
}

pub fn apply_theme_settings(ui: &MainWindow, mode: ThemeMode, accent: &AccentConfig) {
    let pal = R3xPalette::get(ui);
    let mut accent_changed = false;
    match accent {
        AccentConfig::CustomHex(hex) => {
            if let Some(c) = parse_hex_color(hex) {
                if !pal.get_custom_accent_enabled() || pal.get_custom_accent() != c {
                    pal.set_custom_accent(c);
                    pal.set_custom_accent_enabled(true);
                    accent_changed = true;
                }
            } else if pal.get_custom_accent_enabled() {
                pal.set_custom_accent_enabled(false);
                accent_changed = true;
            }
        }
        AccentConfig::Dynamic | AccentConfig::Default => {
            if pal.get_custom_accent_enabled() {
                pal.set_custom_accent_enabled(false);
                accent_changed = true;
            }
        }
    }

    let r3x_mode = match mode {
        ThemeMode::System => R3xThemeMode::System,
        ThemeMode::Light => R3xThemeMode::Light,
        ThemeMode::Dark => R3xThemeMode::Dark,
        ThemeMode::Amoled => R3xThemeMode::Amoled,
    };
    if accent_changed || pal.get_theme_mode() != r3x_mode {
        R3xThemeController::get(ui).invoke_apply_theme(r3x_mode, true);
    }
}

fn latency_tier_for(latency_ms: Option<u32>) -> i32 {
    match latency_ms {
        None => 0,
        Some(ms) if ms <= 120 => 1,
        Some(ms) if ms <= 280 => 2,
        Some(_) => 3,
    }
}

fn profile_to_row(p: &Profile, selected_id: Option<Uuid>, i18n: &I18nManager) -> ProfileRow {
    let selected = selected_id.is_some_and(|sid| sid == p.id);
    let raw_name = p.effective_name();
    let clean_name = clean_display_name(raw_name);
    let country_code = p
        .country_code
        .clone()
        .or_else(|| infer_country_code(raw_name))
        .unwrap_or_else(|| "XX".to_owned());
    let allow_insecure = match &p.security {
        SecurityConfig::Tls(t) => t.allow_insecure,
        _ => false,
    };
    ProfileRow {
        id: p.id.to_string().into(),
        name: clean_name.into(),
        protocol: p.protocol.protocol_type.display_name().into(),
        transport: p.transport.label().into(),
        security_label: p.security.label().into(),
        server_display: format!(
            "{}:{}",
            Redactor::redact_str(&p.endpoint.host),
            p.endpoint.port
        )
        .into(),
        country_code: country_code.into(),
        latency_text: p
            .latency_ms
            .map(|ms| i18n.tf("servers.ms_val", &[("ms", &ms.to_string())]))
            .unwrap_or_else(|| "—".to_owned())
            .into(),
        latency_ms: p.latency_ms.map(|v| v as i32).unwrap_or(-1),
        is_favorite: p.favorite,
        is_selected: selected,
        allow_insecure,
        latency_tier: latency_tier_for(p.latency_ms),
        core_hint: match p.core_preference {
            CorePreference::Auto => i18n.t("common.auto").into(),
            CorePreference::Preferred(c) => c.display_name().into(),
        },
        subscription_id: match &p.source {
            ProfileSource::Subscription { subscription_id } => subscription_id.to_string().into(),
            _ => "".into(),
        },
    }
}

fn sync_settings_ui(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>, settings: &AppSettings) {
    let state = R3xAppState::get(ui);
    sync_i18n_ui(ui, bootstrap, &settings.language);
    let i18n = &bootstrap.i18n;
    state.set_is_android(cfg!(target_os = "android"));
    #[cfg(target_os = "android")]
    {
        state.set_safe_area_top(crate::android_jni::android_safe_area_top_dp());
        state.set_safe_area_bottom(crate::android_jni::android_safe_area_bottom_dp());
        state.set_ime_bottom(crate::android_jni::android_ime_bottom_dp());
    }
    state.set_app_version(concat!("v", env!("CARGO_PKG_VERSION")).into());
    state.set_show_onboarding(!settings.onboarding_completed);
    state.set_startup_core_choice(match settings.global_core_preference {
        CorePreference::Auto => 0,
        CorePreference::Preferred(CoreId::Xray) => 1,
        CorePreference::Preferred(CoreId::SingBox) => 2,
        CorePreference::Preferred(CoreId::Mihomo) => 3,
        CorePreference::Preferred(_) => 0,
    });
    state.set_drawer_collapsed(settings.window_state.drawer_collapsed);
    state.set_reduced_motion(settings.reduced_motion);
    R3xMetrics::get(ui).set_reduced_motion(settings.reduced_motion);
    state.set_interface_advanced(matches!(settings.interface_mode, InterfaceMode::Advanced));
    state.set_theme_mode_index(match settings.theme_mode {
        ThemeMode::System => 0,
        ThemeMode::Light => 1,
        ThemeMode::Dark => 2,
        ThemeMode::Amoled => 3,
    });
    if let AccentConfig::CustomHex(ref hex) = settings.accent {
        state.set_custom_accent_hex(hex.into());
    }
    apply_theme_settings(ui, settings.theme_mode, &settings.accent);

    state.set_connection_mode_index(match settings.preferred_connection_mode {
        ConnectionMode::Tun => 0,
        ConnectionMode::SystemProxy => 1,
        ConnectionMode::Mixed => 2,
    });
    state.set_connection_modes(ModelRc::from(Rc::new(VecModel::from(vec![
        SegmentedModeItem {
            id: "tun".into(),
            label: i18n.t_shared("mode.tun_short"),
            enabled: true,
            disabled_reason: "".into(),
        },
        SegmentedModeItem {
            id: "proxy".into(),
            label: i18n.t_shared("mode.proxy_short"),
            enabled: true,
            disabled_reason: "".into(),
        },
        SegmentedModeItem {
            id: "mixed".into(),
            label: i18n.t_shared("mode.mixed_short"),
            enabled: true,
            disabled_reason: "".into(),
        },
    ]))));
    state.set_performance_profile_index(match settings.performance_profile {
        PerformanceProfile::Eco => 0,
        PerformanceProfile::Balanced => 1,
        PerformanceProfile::Performance => 2,
    });
    state.set_mixed_port_text(settings.mixed_port.to_string().into());
    state.set_socks_port_text(settings.socks_port.to_string().into());
    state.set_http_port_text(settings.http_port.to_string().into());
    state.set_allow_lan(settings.allow_lan);
    state.set_ipv6_enabled(settings.ipv6_enabled);
    state.set_auto_reconnect(settings.auto_reconnect);
    state.set_kill_switch(settings.kill_switch);
    state.set_minimize_to_tray(settings.minimize_to_tray);
    state.set_auto_start_on_boot(settings.auto_start_on_boot);
    state.set_connect_on_launch(settings.connect_on_launch);
    let store_name = human_secret_store_name(bootstrap.secret_store.backend_name(), i18n);
    state.set_secret_store_status(
        if bootstrap.secret_store.is_available() {
            i18n.tf("settings.secret_store_ready", &[("store", &store_name)])
        } else {
            i18n.tf("settings.secret_store_unavail", &[("store", &store_name)])
        }
        .into(),
    );
    state.set_global_core_pref_label(match settings.global_core_preference {
        CorePreference::Auto => i18n.t("cores.policy_auto").into(),
        CorePreference::Preferred(id) => i18n
            .tf("cores.policy_preferred", &[("name", id.display_name())])
            .into(),
    });
    if state.get_doctor_report_text().is_empty() && !state.get_doctor_running() {
        state.set_doctor_summary(i18n.t_shared("diag.doctor_summary_idle"));
    }
}

fn sync_subscriptions_ui(
    ui: &MainWindow,
    bootstrap: &Arc<AppBootstrap>,
    subs: &[r3x_domain::Subscription],
    profiles: &[Profile],
) {
    let state = R3xAppState::get(ui);
    let i18n = &bootstrap.i18n;
    let sub_rows: Vec<SubscriptionRow> = subs
        .iter()
        .map(|s| {
            let masked_url = match &s.source {
                SubscriptionImportSource::RemoteUrl { url } => Redactor::redact_str(url),
                SubscriptionImportSource::LocalFile { filename } => filename.clone(),
                SubscriptionImportSource::Clipboard => i18n.t("common.clipboard"),
            };
            let mut proto_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
            for p in profiles.iter().filter(|p| {
                matches!(
                    &p.source,
                    ProfileSource::Subscription { subscription_id } if *subscription_id == s.id
                )
            }) {
                *proto_counts
                    .entry(p.protocol.protocol_type.display_name())
                    .or_insert(0) += 1;
            }
            let mut proto_vec: Vec<(&'static str, usize)> = proto_counts.into_iter().collect();
            proto_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            let protocols_summary = proto_vec
                .into_iter()
                .map(|(name, cnt)| format!("{cnt}× {name}"))
                .collect::<Vec<_>>()
                .join(" · ");

            let mut desc_parts: Vec<String> = Vec::new();
            if let Some(ref ann) = s.metadata.announcement
                && !ann.trim().is_empty()
            {
                desc_parts.push(ann.trim().to_owned());
            }
            if let Some(ref web) = s.metadata.website_url
                && !web.trim().is_empty()
            {
                desc_parts.push(format!("{}: {}", i18n.t("subs.website_prefix"), web.trim()));
            }
            if s.metadata.update_interval_hours > 0 {
                let hrs = s.metadata.update_interval_hours.to_string();
                desc_parts.push(i18n.tf("subs.interval_hours", &[("hours", &hrs)]));
            }
            if let Some(ref err_txt) = s.last_error
                && !err_txt.trim().is_empty()
            {
                desc_parts.push(format!(
                    "{}: {}",
                    i18n.t("subs.last_error_prefix"),
                    Redactor::redact_str(err_txt)
                ));
            }
            if desc_parts.is_empty() && s.server_count > 0 {
                let cnt = s.server_count.to_string();
                desc_parts.push(i18n.tf("subs.imported_count", &[("count", &cnt)]));
            }
            let description_text = desc_parts.join(" · ");

            let used = format_bytes(s.metadata.used_bytes());
            let unlimited = s.metadata.is_unlimited();
            let total = s
                .metadata
                .total_bytes
                .map(format_bytes)
                .unwrap_or_else(|| i18n.t("subs.unlimited"));
            let ratio = s.metadata.usage_ratio().unwrap_or(0.0) as f32;
            let expires = s
                .metadata
                .expire_at
                .map(|t| {
                    let date_str = t.format("%Y-%m-%d").to_string();
                    i18n.tf("subs.expires_date", &[("date", &date_str)])
                })
                .unwrap_or_else(|| i18n.t("subs.no_expiry"));
            let updated = s
                .last_updated_at
                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| i18n.t("subs.never_refreshed"));
            let status_text = match s.status {
                r3x_domain::SubscriptionStatus::Active => i18n.t("subs.status_active"),
                r3x_domain::SubscriptionStatus::Error => i18n.t("subs.status_error"),
                r3x_domain::SubscriptionStatus::Expired => i18n.t("subs.status_expired"),
                r3x_domain::SubscriptionStatus::Expiring => i18n.t("subs.status_expiring"),
                _ => i18n.t("subs.status_disabled"),
            };
            SubscriptionRow {
                id: s.id.to_string().into(),
                name: s.name.clone().into(),
                url_masked: masked_url.into(),
                description_text: description_text.into(),
                protocols_summary: protocols_summary.into(),
                profile_count: s.server_count as i32,
                used_text: used.into(),
                total_text: total.into(),
                usage_ratio: ratio,
                is_unlimited: unlimited,
                expires_text: expires.into(),
                last_updated: updated.into(),
                auto_update: s.enabled,
                status_text: status_text.into(),
                is_error: matches!(s.status, r3x_domain::SubscriptionStatus::Error),
            }
        })
        .collect();
    state.set_subscription_count(sub_rows.len() as i32);
    state.set_subscriptions(ModelRc::from(Rc::new(VecModel::from(sub_rows))));
}

fn sync_profiles_ui(
    ui: &MainWindow,
    bootstrap: &Arc<AppBootstrap>,
    settings: &AppSettings,
    profiles: &[Profile],
) {
    let state = R3xAppState::get(ui);
    let i18n = &bootstrap.i18n;

    let selected_profile = settings
        .selected_profile_id
        .and_then(|id| profiles.iter().find(|p| p.id == id))
        .or_else(|| profiles.first())
        .cloned();
    let selected_id = selected_profile.as_ref().map(|p| p.id);

    let mut proto_set: BTreeSet<&'static str> = BTreeSet::new();
    for p in profiles {
        proto_set.insert(p.protocol.protocol_type.display_name());
    }
    let avail_protos: Vec<SharedString> = proto_set.into_iter().map(SharedString::from).collect();
    state.set_available_protocols(ModelRc::from(Rc::new(VecModel::from(avail_protos))));

    let search = state.get_server_search_query().to_ascii_lowercase();
    let fav_only = state.get_server_filter_favorites();
    let sub_filter = state.get_selected_subscription_id().to_string();
    let proto_filter = state.get_server_protocol_filter().to_string();

    let profile_rows: Vec<ProfileRow> = profiles
        .iter()
        .filter(|p| !fav_only || p.favorite)
        .filter(|p| proto_filter.is_empty() || p.protocol.protocol_type.display_name() == proto_filter)
        .filter(|p| {
            if sub_filter.is_empty() {
                true
            } else {
                matches!(&p.source, ProfileSource::Subscription { subscription_id } if subscription_id.to_string() == sub_filter)
            }
        })
        .filter(|p| {
            if search.is_empty() {
                true
            } else {
                p.effective_name().to_ascii_lowercase().contains(&search)
                    || p.endpoint.host.to_ascii_lowercase().contains(&search)
                    || p.protocol
                        .protocol_type
                        .display_name()
                        .to_ascii_lowercase()
                        .contains(&search)
            }
        })
        .map(|p| profile_to_row(p, selected_id, i18n))
        .collect();

    state.set_profile_count(profiles.len() as i32);
    let existing = state.get_profiles();
    if let Some(vec_model) = existing.as_any().downcast_ref::<VecModel<ProfileRow>>() {
        vec_model.set_vec(profile_rows);
    } else {
        state.set_profiles(ModelRc::from(Rc::new(VecModel::from(profile_rows))));
    }

    if let Some(ref sp) = selected_profile {
        let sp_raw_name = sp.effective_name();
        let sp_clean_name = clean_display_name(sp_raw_name);
        let sp_cc = sp
            .country_code
            .clone()
            .or_else(|| infer_country_code(sp_raw_name))
            .unwrap_or_else(|| "xx".to_owned())
            .to_ascii_lowercase();
        state.set_has_selected_server(true);
        state.set_selected_profile_id(sp.id.to_string().into());
        state.set_server_name(sp_clean_name.into());
        state.set_server_subtitle(
            format!(
                "{} · {} · {}",
                sp.protocol.protocol_type.display_name(),
                sp.transport.label(),
                sp.security.label()
            )
            .into(),
        );
        state.set_server_flag_code(sp_cc.into());
        state.set_server_latency(
            sp.latency_ms
                .map(|m| i18n.tf("servers.ms_val", &[("ms", &m.to_string())]))
                .unwrap_or_else(|| i18n.t("servers.untested"))
                .into(),
        );
        state.set_selected_server_protocol(sp.protocol.protocol_type.display_name().into());
        state.set_selected_server_transport(sp.transport.label().into());
        state.set_selected_server_security(sp.security.label().into());
    } else {
        state.set_has_selected_server(false);
        state.set_selected_profile_id("".into());
        state.set_server_name(i18n.t_shared("home.no_server"));
        state.set_server_subtitle(i18n.t_shared("home.no_server_sub"));
        state.set_server_flag_code("xx".into());
        state.set_server_latency("—".into());
    }
}

fn sync_routing_ui(
    ui: &MainWindow,
    bootstrap: &Arc<AppBootstrap>,
    rules: &[RoutingRule],
    rule_sets: &[r3x_domain::RuleSet],
    dns: &DnsConfig,
) {
    let state = R3xAppState::get(ui);
    let i18n = &bootstrap.i18n;
    let rule_rows: Vec<RoutingRuleRow> = rules
        .iter()
        .map(|r| RoutingRuleRow {
            id: r.id.to_string().into(),
            name: r.name.clone().into(),
            group: r.group.clone().into(),
            matcher_summary: format!("{:?}", r.matcher).into(),
            action_label: match r.action {
                RuleAction::Proxy | RuleAction::SelectedProfile(_) => {
                    i18n.t_shared("routing.action_proxy")
                }
                RuleAction::Direct => i18n.t_shared("routing.action_direct"),
                RuleAction::Block => i18n.t_shared("routing.action_block"),
            },
            priority: r.priority,
            enabled: r.enabled,
        })
        .collect();
    state.set_routing_rule_count(rule_rows.len() as i32);
    state.set_routing_rules(ModelRc::from(Rc::new(VecModel::from(rule_rows))));

    let rs_rows: Vec<RuleSetRow> = rule_sets
        .iter()
        .map(|rs| RuleSetRow {
            id: rs.id.to_string().into(),
            tag: rs.tag.clone().into(),
            kind: rs.kind.clone().into(),
            entry_count: rs.entry_count as i32,
            enabled: rs.enabled,
        })
        .collect();
    state.set_rule_sets(ModelRc::from(Rc::new(VecModel::from(rs_rows))));

    state.set_dns_mode_index(match dns.primary.mode {
        DnsMode::System => 0,
        DnsMode::Custom => 1,
        DnsMode::DoH => 2,
        DnsMode::DoT => 3,
        DnsMode::DoQ => 4,
    });
    state.set_dns_primary_address(dns.primary.address.clone().into());
    state.set_dns_fallback_address(
        dns.fallback
            .as_ref()
            .map(|f| f.address.clone())
            .unwrap_or_default()
            .into(),
    );
    state.set_dns_ipv6(dns.enable_ipv6);
    state.set_dns_leak_mode_index(match dns.leak_protection {
        DnsLeakProtectionMode::Off => 0,
        DnsLeakProtectionMode::StrictTunnelOnly => 1,
        DnsLeakProtectionMode::FakeIp => 2,
    });
}

fn sync_history_ui(
    ui: &MainWindow,
    bootstrap: &Arc<AppBootstrap>,
    history: &[ConnectionHistoryEntry],
) {
    let state = R3xAppState::get(ui);
    let i18n = &bootstrap.i18n;
    let conn_query = state.get_connections_search().to_ascii_lowercase();
    let hist_rows: Vec<ConnectionRow> = history
        .iter()
        .filter(|h| {
            if conn_query.is_empty() {
                true
            } else {
                let clean = clean_display_name(&h.profile_name).to_ascii_lowercase();
                clean.contains(&conn_query)
                    || h.profile_name.to_ascii_lowercase().contains(&conn_query)
                    || h.core_id
                        .display_name()
                        .to_ascii_lowercase()
                        .contains(&conn_query)
                    || h.disconnect_reason
                        .to_ascii_lowercase()
                        .contains(&conn_query)
            }
        })
        .map(|h| ConnectionRow {
            id: h.id.to_string().into(),
            target: clean_display_name(&h.profile_name).into(),
            protocol: human_mode_label(h.mode, i18n).into(),
            rule: if h.disconnect_reason.is_empty() {
                i18n.t_shared("conn.ended")
            } else {
                h.disconnect_reason.clone().into()
            },
            core_name: h.core_id.display_name().into(),
            down_text: format_bytes(h.bytes_down).into(),
            up_text: format_bytes(h.bytes_up).into(),
            duration_text: h.started_at.format("%Y-%m-%d %H:%M").to_string().into(),
        })
        .collect();
    state.set_connection_history(ModelRc::from(Rc::new(VecModel::from(hist_rows))));
}

fn sync_cores_ui(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>, settings: &AppSettings) {
    let state = R3xAppState::get(ui);
    let i18n = &bootstrap.i18n;
    let installed_cores = bootstrap.core_manager.discover_installed();
    let manifests = default_core_manifests_ref().unwrap_or(&[]);
    let is_android = cfg!(target_os = "android");

    let core_rows: Vec<CoreRow> = manifests
        .iter()
        .map(|m| {
            let inst = installed_cores.get(&m.id);
            let preferred =
                matches!(settings.global_core_preference, CorePreference::Preferred(id) if id == m.id);
            let platforms = m
                .supported_platforms
                .iter()
                .map(|p| format!("{p:?}"))
                .collect::<Vec<_>>()
                .join(", ");
            let fallback_desc = m.limitations.join(" ");
            CoreRow {
                id: core_slug(m.id).into(),
                name: m.name.clone().into(),
                version: inst
                    .map(|r| r.version.clone())
                    .unwrap_or_else(|| m.version.clone())
                    .into(),
                license: m.license.clone().into(),
                install_status: match inst {
                    Some(r) if r.is_bundled => i18n.t_shared("cores.bundled"),
                    Some(_) => i18n.t_shared("cores.installed"),
                    None => i18n.t_shared("cores.not_installed"),
                },
                is_installed: inst.is_some(),
                is_bundled: inst.is_some_and(|r| r.is_bundled),
                is_preferred: preferred,
                can_auto_download: supports_auto_download(m.id),
                is_installing: false,
                platforms_text: platforms.into(),
                protocols_count: m.capabilities.protocols.len() as i32,
                binary_path: inst
                    .map(|r| r.binary_path.display().to_string())
                    .unwrap_or_else(|| i18n.t("cores.not_downloaded"))
                    .into(),
                limitations: human_core_description(m.id, i18n, is_android, &fallback_desc).into(),
            }
        })
        .collect();
    state.set_cores(ModelRc::from(Rc::new(VecModel::from(core_rows))));
    sync_selected_core_row(&state);
}

pub fn sync_all_models(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>) {
    let settings = bootstrap.db.load_settings().unwrap_or_default();
    bootstrap.telemetry_interval_ms.store(
        settings.performance_profile.telemetry_interval_ms(),
        Ordering::Release,
    );
    *bootstrap.cached_settings.write() = settings.clone();

    let dns = bootstrap.db.load_dns_config().unwrap_or_default();
    let subs = bootstrap.db.list_subscriptions().unwrap_or_default();
    let profiles = bootstrap.db.list_profiles().unwrap_or_default();
    let rules = bootstrap.routing.list_rules_sorted().unwrap_or_default();
    let rule_sets = bootstrap.routing.list_rule_sets().unwrap_or_default();
    let history = bootstrap.db.list_connection_history(50).unwrap_or_default();

    sync_settings_ui(ui, bootstrap, &settings);
    sync_subscriptions_ui(ui, bootstrap, &subs, &profiles);
    sync_profiles_ui(ui, bootstrap, &settings, &profiles);
    sync_routing_ui(ui, bootstrap, &rules, &rule_sets, &dns);
    sync_history_ui(ui, bootstrap, &history);
    sync_cores_ui(ui, bootstrap, &settings);
    sync_connection_and_telemetry_ui(ui, bootstrap);
    sync_logs_to_ui(ui, bootstrap);
}

pub fn sync_connection_and_telemetry_ui(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>) {
    let state = R3xAppState::get(ui);
    #[cfg(target_os = "android")]
    {
        state.set_safe_area_top(crate::android_jni::android_safe_area_top_dp());
        state.set_safe_area_bottom(crate::android_jni::android_safe_area_bottom_dp());
        state.set_ime_bottom(crate::android_jni::android_ime_bottom_dp());
    }
    let i18n = &bootstrap.i18n;
    let conn_state = bootstrap.engine.connection_state();
    let session = bootstrap.engine.current_session();
    let installed_count = bootstrap.engine.installed_cores().len();
    let paused = bootstrap.vpn_paused.load(Ordering::Acquire);
    state.set_vpn_paused(paused && !matches!(conn_state, ConnectionState::Connected));

    let prov_active = bootstrap.provisioning_active.load(Ordering::Acquire);
    state.set_provisioning_active(prov_active);
    if prov_active {
        let (cur, total, lbl) = bootstrap.provisioning_progress.lock().clone();
        let ratio = if total > 0 {
            (cur as f32 / total as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        state.set_provisioning_progress(ratio);
        state.set_provisioning_label(lbl.into());
    }

    #[cfg(target_os = "android")]
    if !matches!(conn_state, ConnectionState::Connected) && !conn_state.is_busy() && !paused {
        let has_stale = bootstrap.android_tun_bridge.lock().is_some();
        if has_stale || crate::android_jni::active_tun_fd().is_some() {
            terminate_android_tun_bridge(bootstrap);
        }
    }

    match &conn_state {
        ConnectionState::Disconnected => {
            state.set_hero_state(HeroState::Disconnected);
            state.set_status_label(if paused {
                i18n.t_shared("status.paused")
            } else {
                i18n.t_shared("status.disconnected")
            });
            state.set_session_timer("00:00:00".into());
            state.set_missing_core_id("".into());
            state.set_show_proxy_switch_hint(false);
            state
                .set_active_connections(ModelRc::from(Rc::new(VecModel::from(
                    Vec::<ConnectionRow>::new(),
                ))));
            if paused {
                state.set_hero_title(state.get_server_name());
                state.set_hero_subtitle(i18n.t_shared("home.vpn_paused_sub"));
            } else if state.get_has_selected_server() {
                state.set_hero_title(i18n.t_shared("home.ready_title"));
                state.set_hero_subtitle(i18n.t_shared("home.ready_sub"));
            } else {
                state.set_hero_title(i18n.t_shared("home.empty_title"));
                state.set_hero_subtitle(i18n.t_shared("home.empty_sub"));
            }
            state.set_active_core_name(i18n.t_shared("home.ready_cores"));
            state.set_active_core_subtitle(if installed_count > 0 {
                i18n.tf(
                    "home.ready_cores_count",
                    &[("count", &installed_count.to_string())],
                )
                .into()
            } else {
                i18n.t_shared("home.no_cores_installed")
            });
            state.set_active_core_badge(if installed_count > 0 {
                i18n.t_shared("common.ready")
            } else {
                i18n.t_shared("home.need_core_badge")
            });
            state.set_active_sockets_value(i18n.t_shared("home.no_active_conns"));
            state.set_active_sockets_detail(i18n.t_shared("home.connect_to_view"));
            if !state.get_has_traffic_data() {
                let idle_lbl = i18n.t_shared("common.idle");
                state.set_download_total(idle_lbl.clone());
                state.set_upload_total(idle_lbl);
                let qv = state.get_quality_value().to_string();
                if !qv.chars().any(|c| c.is_ascii_digit()) && !qv.ends_with("...") {
                    state.set_quality_value("—".into());
                    state.set_quality_detail(i18n.t_shared("home.quality_untested"));
                }
                let cur_ip = state.get_external_ip().to_string();
                if cur_ip.trim().parse::<std::net::IpAddr>().is_err() && !cur_ip.ends_with("...") {
                    state.set_external_ip(i18n.t_shared("home.ip_not_checked"));
                    state.set_external_ip_location(i18n.t_shared("home.ip_tap_refresh"));
                }
            }
        }
        ConnectionState::Connected => {
            state.set_hero_state(HeroState::Connected);
            state.set_status_label(i18n.t_shared("status.connected"));
            state.set_missing_core_id("".into());
            state.set_show_proxy_switch_hint(false);
            if let Some(ref s) = session {
                let elapsed = Utc::now()
                    .signed_duration_since(s.started_at)
                    .num_seconds()
                    .max(0);
                let hrs = elapsed / 3600;
                let mins = (elapsed % 3600) / 60;
                let secs = elapsed % 60;
                let timer_txt = format!("{hrs:02}:{mins:02}:{secs:02}");
                let clean_profile = clean_display_name(&s.profile_name);
                let mode_lbl = human_mode_label(s.mode, i18n);
                state.set_session_timer(timer_txt.clone().into());
                state.set_hero_title(clean_profile.clone().into());
                state
                    .set_hero_subtitle(format!("{} · {mode_lbl}", s.core_id.display_name()).into());
                state.set_active_core_name(s.core_id.display_name().into());
                state.set_active_core_subtitle(
                    i18n.tf("home.core_running_ver", &[("version", &s.core_version)])
                        .into(),
                );
                state.set_active_core_badge(i18n.t_shared("common.active"));

                let snap_now = bootstrap.engine.telemetry();
                let conn_query = state.get_connections_search().to_ascii_lowercase();
                let show_active = conn_query.is_empty()
                    || clean_profile.to_ascii_lowercase().contains(&conn_query)
                    || s.core_id
                        .display_name()
                        .to_ascii_lowercase()
                        .contains(&conn_query)
                    || mode_lbl.to_ascii_lowercase().contains(&conn_query);
                let active_rows = if show_active {
                    vec![ConnectionRow {
                        id: s.session_id.to_string().into(),
                        target: clean_profile.into(),
                        protocol: mode_lbl.into(),
                        rule: i18n.t_shared("conn.active_tunnel"),
                        core_name: s.core_id.display_name().into(),
                        down_text: snap_now
                            .total_down_bytes
                            .map(format_bytes)
                            .unwrap_or_else(|| "—".to_owned())
                            .into(),
                        up_text: snap_now
                            .total_up_bytes
                            .map(format_bytes)
                            .unwrap_or_else(|| "—".to_owned())
                            .into(),
                        duration_text: timer_txt.into(),
                    }]
                } else {
                    Vec::new()
                };
                state.set_active_connections(ModelRc::from(Rc::new(VecModel::from(active_rows))));
            }
        }
        ConnectionState::Error { code, message } => {
            state.set_hero_state(HeroState::Error);
            state.set_status_label(i18n.t_shared("status.error"));
            state.set_error_code(code.into());
            state.set_error_message(message.into());
        }
        busy => {
            state.set_hero_state(HeroState::Busy);
            let busy_label = match busy {
                ConnectionState::Preparing => i18n.t_shared("status.preparing"),
                ConnectionState::Validating => i18n.t_shared("status.validating"),
                ConnectionState::StartingCore => i18n.t_shared("status.starting_core"),
                ConnectionState::EstablishingTunnel => i18n.t_shared("status.establishing_tunnel"),
                ConnectionState::Connecting => i18n.t_shared("status.connecting"),
                ConnectionState::Disconnecting => i18n.t_shared("status.disconnecting"),
                ConnectionState::Reconnecting { .. } => i18n.t_shared("status.reconnecting"),
                _ => i18n.t_shared("status.busy"),
            };
            state.set_status_label(busy_label);
        }
    }

    // Only pay sysinfo process sampling when Diagnostics -> Monitor is actually visible
    let viewing_monitor = state.get_current_nav() == 5 && state.get_diagnostics_tab() == 0;
    if viewing_monitor {
        let res_sample = bootstrap.telemetry.sample_resources(None);
        state.set_ui_ram_text(
            res_sample
                .ui_rss_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "N/A".to_owned())
                .into(),
        );
        state.set_ui_cpu_text(
            res_sample
                .ui_cpu_pct
                .map(|c| format!("{c:.1}%"))
                .unwrap_or_else(|| "N/A".to_owned())
                .into(),
        );
    }

    let snap = bootstrap.engine.telemetry();
    if viewing_monitor {
        state.set_core_ram_text(
            snap.core_rss_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "N/A".to_owned())
                .into(),
        );
        state.set_core_cpu_text(
            snap.core_cpu_pct
                .map(|c| format!("{c:.1}%"))
                .unwrap_or_else(|| "N/A".to_owned())
                .into(),
        );
    }

    if matches!(conn_state, ConnectionState::Connected) {
        let down = snap.down_bps.unwrap_or(0);
        let up = snap.up_bps.unwrap_or(0);
        bootstrap.telemetry.record_traffic(TrafficSample {
            timestamp: Utc::now(),
            down_bps: down,
            up_bps: up,
            total_down_bytes: snap.total_down_bytes.unwrap_or(0),
            total_up_bytes: snap.total_up_bytes.unwrap_or(0),
        });
        state.set_download_speed(format_rate_mbps(down).into());
        state.set_upload_speed(format_rate_mbps(up).into());
        state.set_download_total(
            snap.total_down_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "Live".to_owned())
                .into(),
        );
        state.set_upload_total(
            snap.total_up_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "Live".to_owned())
                .into(),
        );
        let sock_cnt = snap.active_connections.unwrap_or(0);
        state.set_active_sockets_value(if sock_cnt == 0 {
            i18n.t_shared("home.tunnel_active")
        } else {
            i18n.tf("home.active_count", &[("count", &sock_cnt.to_string())])
                .into()
        });
        state.set_active_sockets_detail(i18n.t_shared("home.tap_for_details"));
    }

    // Build SVG chart paths only when traffic history has points and user is on Home or Monitor
    let cur_nav = state.get_current_nav();
    let show_chart = cur_nav == 0 || viewing_monitor;
    if show_chart {
        let range = match state.get_monitoring_range_index() {
            1 => TimeRange::FiveMin,
            2 => TimeRange::FifteenMin,
            3 => TimeRange::OneHour,
            _ => TimeRange::OneMin,
        };
        let samples = bootstrap.telemetry.traffic_for_range(range);
        if samples.len() >= 2 {
            let downs: Vec<f64> = samples.iter().map(|s| s.down_bps as f64).collect();
            let ups: Vec<f64> = samples.iter().map(|s| s.up_bps as f64).collect();
            let max_v = downs
                .iter()
                .chain(ups.iter())
                .copied()
                .fold(1024.0_f64, f64::max);
            let (dl_line, dl_area) = build_line_and_area_paths(&downs, 600.0, 180.0, Some(max_v));
            let (ul_line, _) = build_line_and_area_paths(&ups, 600.0, 180.0, Some(max_v));
            state.set_has_traffic_data(true);
            state.set_download_stroke_path(dl_line.into());
            state.set_download_fill_path(dl_area.into());
            state.set_upload_stroke_path(ul_line.into());
        } else if state.get_has_traffic_data() {
            state.set_has_traffic_data(false);
            state.set_download_stroke_path("".into());
            state.set_download_fill_path("".into());
            state.set_upload_stroke_path("".into());
        }
    }
}

pub fn sync_logs_to_ui(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>) {
    let state = R3xAppState::get(ui);
    let cat = match state.get_diagnostics_tab() {
        2 => Some(LogCategory::Core),
        3 => Some(LogCategory::Subscription),
        4 => Some(LogCategory::Application),
        5 => Some(LogCategory::Platform),
        _ => None,
    };
    let query = state.get_log_search().to_ascii_lowercase();
    let entries = bootstrap.logs.recent(cat, 250);
    state.set_log_entry_count(bootstrap.logs.len(None) as i32);

    let rows: Vec<LogRow> = entries
        .into_iter()
        .filter(|e| {
            query.is_empty()
                || e.message.to_ascii_lowercase().contains(&query)
                || e.source.to_ascii_lowercase().contains(&query)
        })
        .map(|e| LogRow {
            timestamp: e.timestamp.format("%H:%M:%S").to_string().into(),
            category: format!("{:?}", e.category).into(),
            level: format!("{:?}", e.level).into(),
            source: e.source.into(),
            message: e.message.into(),
        })
        .collect();
    state.set_log_lines(ModelRc::from(Rc::new(VecModel::from(rows))));
}

fn sync_selected_core_row(state: &R3xAppState<'_>) {
    let target = state.get_selected_core_id();
    let cores = state.get_cores();
    let found = (0..cores.row_count())
        .filter_map(|i| cores.row_data(i))
        .find(|r| r.id == target)
        .or_else(|| cores.row_data(0));
    if let Some(row) = found {
        state.set_selected_core(row);
    }
}

fn core_id_from_slug(slug: &str) -> Option<CoreId> {
    serde_json::from_str(&format!("\"{}\"", slug.trim())).ok()
}

fn push_android_state(bootstrap: &AppBootstrap) {
    #[cfg(target_os = "android")]
    {
        let conn = bootstrap.engine.connection_state();
        let paused = bootstrap.vpn_paused.load(Ordering::Acquire);
        let settings = bootstrap.cached_settings.read().clone();
        let selected_name = resolve_selected_profile(bootstrap, &settings)
            .map(|p| clean_display_name(p.effective_name()))
            .unwrap_or_else(|| "R3X".to_owned());

        match conn {
            ConnectionState::Connected => {
                if let Some(s) = bootstrap.engine.current_session() {
                    let snap = bootstrap.engine.telemetry();
                    let speed = format!(
                        "↓ {} · ↑ {}",
                        format_rate_mbps(snap.down_bps.unwrap_or(0)),
                        format_rate_mbps(snap.up_bps.unwrap_or(0))
                    );
                    let srv = clean_display_name(&s.profile_name);
                    crate::android_jni::update_vpn_ui_state(
                        "connected",
                        &srv,
                        s.core_id.display_name(),
                        &speed,
                        false,
                        s.started_at.timestamp_millis(),
                    );
                }
            }
            ConnectionState::Disconnected if paused => {
                crate::android_jni::update_vpn_ui_state(
                    "paused",
                    &selected_name,
                    "",
                    &bootstrap.i18n.t("status.paused"),
                    true,
                    0,
                );
            }
            ConnectionState::Disconnected | ConnectionState::Error { .. } => {
                crate::android_jni::update_vpn_ui_state(
                    "disconnected",
                    &selected_name,
                    "",
                    &bootstrap.i18n.t("status.disconnected"),
                    false,
                    0,
                );
            }
            _ => {
                crate::android_jni::update_vpn_ui_state(
                    "connecting",
                    &selected_name,
                    "",
                    &bootstrap.i18n.t("status.connecting"),
                    false,
                    0,
                );
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = bootstrap;
}

async fn disconnect_active_tunnel(bootstrap: &AppBootstrap, mark_paused: bool) {
    bootstrap.vpn_paused.store(mark_paused, Ordering::Release);
    #[cfg(target_os = "android")]
    terminate_android_tun_bridge_async(bootstrap).await;
    #[cfg(not(target_os = "android"))]
    {
        if let Err(err) = bootstrap.proxy_manager.lock().disable_and_restore() {
            bootstrap.logs.record(
                LogCategory::Network,
                LogLevel::Warn,
                "r3x-proxy",
                format!("Failed restoring system proxy cleanly: {err}"),
            );
        }
    }
    let _ = bootstrap.engine.disconnect().await;
    push_android_state(bootstrap);
}

fn spawn_connect_flow(u: slint::Weak<MainWindow>, b: Arc<AppBootstrap>, ops: Arc<Mutex<OpTokens>>) {
    let cur = b.engine.connection_state();
    if matches!(cur, ConnectionState::Connected) || cur.is_busy() {
        b.engine.cancel_pending();
        let b_bg = Arc::clone(&b);
        let u_bg = u.clone();
        b.runtime.spawn(async move {
            disconnect_active_tunnel(&b_bg, false).await;
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = u_bg.upgrade() {
                    sync_all_models(&w, &b_bg);
                }
            });
        });
        return;
    }

    b.vpn_paused.store(false, Ordering::Release);
    let settings = b.db.load_settings().unwrap_or_default();
    let Some(profile) = resolve_selected_profile(&b, &settings) else {
        if let Some(w) = u.upgrade() {
            R3xAppState::get(&w).set_current_nav(1);
        }
        return;
    };
    let dns = b.db.load_dns_config().unwrap_or_default();
    let rules = b.routing.list_rules_sorted().unwrap_or_default();
    let op_cancel = next_op_token(&mut ops.lock().connect, &b.shutdown_token);
    let b_bg = Arc::clone(&b);
    let u_bg = u.clone();
    b.runtime.spawn(async move {
        #[cfg(target_os = "android")]
        terminate_android_tun_bridge_async(&b_bg).await;

        if op_cancel.is_cancelled() {
            return;
        }

        let prof_name = clean_display_name(profile.effective_name());
        let primary_dns = dns.primary.address.clone();
        #[cfg_attr(not(target_os = "android"), allow(unused_mut))]
        let mut res = b_bg
            .engine
            .connect(ConnectRequest {
                profile,
                subscription_preference: CorePreference::Auto,
                global_preference: settings.global_core_preference,
                mode: settings.preferred_connection_mode,
                dns,
                routing_rules: rules,
                tun_fd: None,
            })
            .await;

        #[cfg(not(target_os = "android"))]
        if let Ok(ref session) = res
            && matches!(
                settings.preferred_connection_mode,
                ConnectionMode::SystemProxy | ConnectionMode::Mixed
            )
            && let Some(http_port) = session.local_http_port.or(Some(settings.mixed_port))
        {
            let proxy_res = b_bg.proxy_manager.lock().enable_loopback(http_port);
            if let Err(err) = proxy_res {
                let _ = b_bg.engine.disconnect().await;
                res = Err(err);
            }
        }

        #[cfg(target_os = "android")]
        if let Ok(ref session) = res
            && matches!(
                settings.preferred_connection_mode,
                ConnectionMode::Tun | ConnectionMode::Mixed
            )
        {
            let notify = crate::android_jni::vpn_state_notify();
            let dns_param = parse_android_tun_dns(&primary_dns);
            let setup_res: Result<(), R3xError> = async {
                let mut tun_fd = crate::android_jni::take_active_tun_fd();
                if tun_fd.is_none() {
                    crate::android_jni::clear_vpn_consent_denied();
                    crate::android_jni::request_start_vpn(
                        &dns_param,
                        settings.kill_switch,
                        &prof_name,
                        session.core_id.display_name(),
                    )?;
                    let wait_res = tokio::time::timeout(Duration::from_secs(45), async {
                        loop {
                            if let Some(fd) = crate::android_jni::take_active_tun_fd() {
                                return Some(fd);
                            }
                            if crate::android_jni::is_vpn_consent_denied()
                                || op_cancel.is_cancelled()
                            {
                                return None;
                            }
                            notify.notified().await;
                        }
                    })
                    .await;
                    tun_fd = wait_res.ok().flatten();
                }
                let tun_fd = tun_fd.ok_or_else(|| {
                    R3xError::SecurityViolation(b_bg.i18n.t("err.android_vpn_denied"))
                })?;

                let tun2socks_bin = crate::android_jni::android_native_lib_dir()
                    .map(|d| d.join("libtun2socks.so"))
                    .filter(|p| p.exists())
                    .ok_or_else(|| {
                        crate::android_jni::close_tun_fd(tun_fd);
                        R3xError::CoreProcessFailed {
                            core: "tun2socks".to_owned(),
                            reason: "bundled libtun2socks.so not found in native library dir"
                                .to_owned(),
                        }
                    })?;
                let socks_port = session.local_socks_port.unwrap_or(settings.socks_port);
                let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<r3x_domain::LogEntry>(128);
                let logs_ref = Arc::clone(&b_bg.logs);
                tokio::spawn(async move {
                    while let Some(entry) = log_rx.recv().await {
                        logs_ref.push_entry(entry);
                    }
                });
                let args = vec![
                    "--device".to_owned(),
                    format!("fd://{tun_fd}"),
                    "--proxy".to_owned(),
                    format!("socks5://127.0.0.1:{socks_port}"),
                    "--mtu".to_owned(),
                    "1500".to_owned(),
                    "--loglevel".to_owned(),
                    "warn".to_owned(),
                ];
                let spawn_res = r3x_cores::SupervisedProcess::spawn_with_inherited_fd(
                    session.core_id,
                    &tun2socks_bin,
                    &args,
                    &b_bg.paths.cache_dir,
                    log_tx,
                    Some(tun_fd),
                );
                // Close parent's dup FD whether child succeeded (it inherited a copy) or failed
                crate::android_jni::close_tun_fd(tun_fd);
                let proc_handle = Arc::new(spawn_res?);
                crate::android_jni::set_tun_bridge_active(true);

                tokio::time::sleep(Duration::from_millis(250)).await;
                if !proc_handle.is_alive() {
                    crate::android_jni::set_tun_bridge_active(false);
                    return Err(R3xError::CoreProcessFailed {
                        core: "tun2socks".to_owned(),
                        reason: "Android TUN bridge exited right after startup".to_owned(),
                    });
                }
                b_bg.logs.record(
                    LogCategory::Network,
                    LogLevel::Info,
                    "tun2socks",
                    format!("Bridged Android tun0 -> socks5://127.0.0.1:{socks_port}"),
                );
                *b_bg.android_tun_bridge.lock() = Some(proc_handle);
                Ok(())
            }
            .await;

            if let Err(err) = setup_res {
                terminate_android_tun_bridge_async(&b_bg).await;
                let _ = b_bg.engine.disconnect().await;
                res = Err(err);
            }
        }
        #[cfg(not(target_os = "android"))]
        let _ = (&prof_name, &primary_dns);

        push_android_state(&b_bg);
        let installed_now = b_bg.core_manager.discover_installed();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = u_bg.upgrade() {
                sync_all_models(&w, &b_bg);
                if let Err(err) = res {
                    let st = R3xAppState::get(&w);
                    st.set_hero_state(HeroState::Error);
                    st.set_error_code(err.code().into());
                    let raw_msg = err.to_string();
                    let slug = match &err {
                        R3xError::CoreNotInstalled(c) => core_id_from_error_text(c),
                        R3xError::CoreIncompatible { core, .. } => {
                            let candidate = core_id_from_error_text(core);
                            let is_inst = core_id_from_slug(&candidate)
                                .is_some_and(|cid| installed_now.contains_key(&cid));
                            if is_inst { String::new() } else { candidate }
                        }
                        _ => String::new(),
                    };
                    let proxy_hint = raw_msg.to_ascii_lowercase().contains("proxy");
                    let display_msg = match &err {
                        R3xError::CoreNotInstalled(core) => {
                            b_bg.i18n.tf("err.core_not_installed", &[("core", core)])
                        }
                        R3xError::CoreIncompatible { core, reason } => b_bg.i18n.tf(
                            "err.core_incompatible",
                            &[("core", core), ("reason", reason)],
                        ),
                        _ => raw_msg,
                    };
                    st.set_missing_core_id(slug.into());
                    st.set_show_proxy_switch_hint(proxy_hint);
                    st.set_error_message(display_msg.into());
                }
            }
        });
    });
}

fn spawn_pause_or_resume(
    u: slint::Weak<MainWindow>,
    b: Arc<AppBootstrap>,
    ops: Arc<Mutex<OpTokens>>,
) {
    let cur = b.engine.connection_state();
    if matches!(cur, ConnectionState::Connected) || cur.is_busy() {
        let b_bg = Arc::clone(&b);
        let u_bg = u.clone();
        b.runtime.spawn(async move {
            disconnect_active_tunnel(&b_bg, true).await;
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = u_bg.upgrade() {
                    sync_all_models(&w, &b_bg);
                }
            });
        });
    } else if b.vpn_paused.load(Ordering::Acquire) {
        spawn_connect_flow(u, b, ops);
    }
}

fn set_provisioning_ui_progress(
    u: &slint::Weak<MainWindow>,
    b: &Arc<AppBootstrap>,
    active: bool,
    cur: u32,
    total: u32,
    label: String,
) {
    b.provisioning_active.store(active, Ordering::Release);
    *b.provisioning_progress.lock() = (cur, total, label.clone());
    #[cfg(target_os = "android")]
    crate::android_jni::update_provisioning_progress(active, cur as i32, total as i32, &label);

    let u_ui = u.clone();
    let ratio = if total > 0 {
        (cur as f32 / total as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(w) = u_ui.upgrade() {
            let st = R3xAppState::get(&w);
            st.set_provisioning_active(active);
            st.set_provisioning_progress(ratio);
            st.set_provisioning_label(label.into());
        }
    });
}

/// First-launch background asset & desktop-core provisioning worker.
/// Bundled `Xray-core` and `sing-box` are immediately ready without waiting on this task.
pub fn start_background_provisioning(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>) {
    if !has_active_event_loop() {
        return;
    }
    let u = ui.as_weak();
    let b = Arc::clone(bootstrap);
    let cancel = bootstrap.shutdown_token.child_token();

    bootstrap.runtime.spawn(async move {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }

        let need_geo = !b.core_manager.has_geo_assets();
        let extra_cores: Vec<CoreId> = if platform_allows_downloaded_exec() {
            let installed = b.core_manager.discover_installed();
            [
                CoreId::Mihomo,
                CoreId::Hysteria2,
                CoreId::Mieru,
                CoreId::ShadowsocksRust,
                CoreId::V2Fly,
                CoreId::Juicity,
                CoreId::Brook,
            ]
            .into_iter()
            .filter(|id| !installed.contains_key(id) && supports_auto_download(*id))
            .collect()
        } else {
            Vec::new()
        };

        if !need_geo && extra_cores.is_empty() {
            return;
        }

        let total_steps = (if need_geo { 100 } else { 0 }) + (extra_cores.len() as u32 * 100);

        if need_geo && !cancel.is_cancelled() {
            let label = b.i18n.t("cores.provisioning_geo");
            set_provisioning_ui_progress(&u, &b, true, 5, total_steps, label.clone());
            let b_prog = Arc::clone(&b);
            let u_prog = u.clone();
            let geo_res =
                download_geo_assets_with_progress(&b.core_manager, |p: DownloadProgress| {
                    let step = u32::from(p.percent).min(100);
                    set_provisioning_ui_progress(
                        &u_prog,
                        &b_prog,
                        true,
                        step,
                        total_steps,
                        format!("{} ({}%)", p.item, p.percent),
                    );
                })
                .await;
            match geo_res {
                Ok(()) => {
                    let _ = refresh_engine_cores(&b);
                    b.logs.record(
                        LogCategory::Platform,
                        LogLevel::Info,
                        "r3x-provisioner",
                        "GeoIP and GeoSite routing assets installed in background",
                    );
                }
                Err(err) => {
                    b.logs.record(
                        LogCategory::Platform,
                        LogLevel::Warn,
                        "r3x-provisioner",
                        format!("Background GeoIP/GeoSite fetch skipped: {err}"),
                    );
                }
            }
        }

        let total_cores = extra_cores.len();
        for (idx, core_id) in extra_cores.into_iter().enumerate() {
            if cancel.is_cancelled() {
                break;
            }
            let base = (if need_geo { 100 } else { 0 }) + (idx as u32 * 100);
            let lbl = b.i18n.tf(
                "cores.provisioning_core",
                &[
                    ("name", core_id.display_name()),
                    ("cur", &(idx + 1).to_string()),
                    ("total", &total_cores.to_string()),
                ],
            );
            set_provisioning_ui_progress(&u, &b, true, base + 5, total_steps, lbl.clone());
            let b_prog = Arc::clone(&b);
            let u_prog = u.clone();
            let res = download_and_install_core_with_progress(&b.core_manager, core_id, |p| {
                let step = base + u32::from(p.percent).min(100);
                set_provisioning_ui_progress(
                    &u_prog,
                    &b_prog,
                    true,
                    step,
                    total_steps,
                    format!("{} ({}%)", core_id.display_name(), p.percent),
                );
            })
            .await;
            match res {
                Ok(rec) => {
                    let _ = refresh_engine_cores(&b);
                    b.logs.record(
                        LogCategory::Platform,
                        LogLevel::Info,
                        "r3x-provisioner",
                        format!("Provisioned {} v{}", core_id.display_name(), rec.version),
                    );
                }
                Err(err) => {
                    b.logs.record(
                        LogCategory::Platform,
                        LogLevel::Warn,
                        "r3x-provisioner",
                        format!(
                            "Background provisioning failed for {}: {err}",
                            core_id.display_name()
                        ),
                    );
                }
            }
        }

        let done_lbl = b.i18n.t("cores.provisioning_done");
        set_provisioning_ui_progress(&u, &b, false, total_steps, total_steps, done_lbl);
        let u_done = u.clone();
        let b_done = Arc::clone(&b);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = u_done.upgrade() {
                let s = b_done.cached_settings.read().clone();
                sync_cores_ui(&w, &b_done, &s);
            }
        });
    });
}

pub fn wire_all_callbacks(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>) {
    let ui_weak = ui.as_weak();
    let state = R3xAppState::get(ui);
    let op_tokens = Arc::new(Mutex::new(OpTokens::default()));

    // Navigation & Onboarding & Modal Management
    {
        let u = ui_weak.clone();
        state.on_nav_selected(move |idx| {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_current_nav(idx);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_complete_onboarding(move || {
            let _ = update_and_save_settings(&b, |s| s.onboarding_completed = true);
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_show_onboarding(false);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_skip_onboarding(move || {
            let _ = update_and_save_settings(&b, |s| s.onboarding_completed = true);
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_show_onboarding(false);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_apply_startup_core_choice(move |choice| {
            let pref = match choice {
                1 => CorePreference::Preferred(CoreId::Xray),
                2 => CorePreference::Preferred(CoreId::SingBox),
                3 => CorePreference::Preferred(CoreId::Mihomo),
                _ => CorePreference::Auto,
            };
            if let Ok(settings) = update_and_save_settings(&b, |s| s.global_core_preference = pref)
                && let Some(w) = u.upgrade()
            {
                sync_cores_ui(&w, &b, &settings);
                sync_settings_ui(&w, &b, &settings);
                R3xAppState::get(&w).set_startup_core_choice(choice);
            }
            if choice == 3
                && platform_allows_downloaded_exec()
                && !b
                    .core_manager
                    .discover_installed()
                    .contains_key(&CoreId::Mihomo)
            {
                let cancel = {
                    let mut guard = ops.lock();
                    guard.install_ops_in_flight += 1;
                    next_op_token(&mut guard.cores, &b.shutdown_token)
                };
                if let Some(w) = u.upgrade() {
                    let st = R3xAppState::get(&w);
                    st.set_core_install_busy(true);
                    st.set_core_install_progress(0.0);
                    st.set_core_install_status(b.i18n.t("cores.downloading_mihomo").into());
                }
                let b_bg = Arc::clone(&b);
                let u_bg = u.clone();
                let ops_bg = Arc::clone(&ops);
                b.runtime.spawn(async move {
                    if cancel.is_cancelled() {
                        let remaining = {
                            let mut guard = ops_bg.lock();
                            guard.install_ops_in_flight =
                                guard.install_ops_in_flight.saturating_sub(1);
                            guard.install_ops_in_flight
                        };
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = u_bg.upgrade() {
                                R3xAppState::get(&w).set_core_install_busy(remaining > 0);
                            }
                        });
                        return;
                    }
                    let u_prog = u_bg.clone();
                    let res = download_and_install_core_with_progress(
                        &b_bg.core_manager,
                        CoreId::Mihomo,
                        |p| {
                            let pct = (f32::from(p.percent) / 100.0).clamp(0.0, 1.0);
                            let u_p = u_prog.clone();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = u_p.upgrade() {
                                    R3xAppState::get(&w).set_core_install_progress(pct);
                                }
                            });
                        },
                    )
                    .await;
                    let _ = refresh_engine_cores(&b_bg);
                    let remaining = {
                        let mut guard = ops_bg.lock();
                        guard.install_ops_in_flight = guard.install_ops_in_flight.saturating_sub(1);
                        guard.install_ops_in_flight
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = u_bg.upgrade() {
                            let s = b_bg.cached_settings.read().clone();
                            sync_cores_ui(&w, &b_bg, &s);
                            let st = R3xAppState::get(&w);
                            st.set_core_install_busy(remaining > 0);
                            let msg = match res {
                                Ok(rec) => b_bg
                                    .i18n
                                    .tf("cores.mihomo_ok", &[("version", &rec.version)]),
                                Err(e) => b_bg
                                    .i18n
                                    .tf("cores.mihomo_err", &[("error", &e.to_string())]),
                            };
                            st.set_core_install_status(msg.clone().into());
                            st.set_snackbar_message(msg.into());
                        }
                    });
                });
            }
        });
    }
    {
        let u = ui_weak.clone();
        state.on_open_modal(move |id| {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_form_submitting(false);
                st.set_form_sub_error("".into());
                st.set_form_import_error("".into());
                st.set_active_modal(id);
            }
        });
    }
    {
        let u = ui_weak.clone();
        state.on_close_modal(move || {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_form_submitting(false);
                st.set_form_sub_error("".into());
                st.set_form_import_error("".into());
                st.set_active_modal("".into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        state.on_dismiss_snackbar(move || {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_snackbar_message("".into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        state.on_quick_settings_clicked(move || {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_active_modal("quick_settings".into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        state.on_open_server_selector(move || {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_current_nav(2);
            }
        });
    }
    {
        let u = ui_weak.clone();
        state.on_open_diagnostics_clicked(move || {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_current_nav(5);
            }
        });
    }
    {
        let u = ui_weak.clone();
        state.on_open_connections_clicked(move || {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_current_nav(4);
            }
        });
    }

    // 1-Tap Smart Paste (Happ / INCY style) with duplicate subscription URL guard
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_smart_paste_clicked(move || {
            let clip_res = read_text_from_clipboard();
            let raw = match clip_res {
                Ok(s) if !s.trim().is_empty() => s.trim().to_owned(),
                _ => {
                    if let Some(w) = u.upgrade() {
                        R3xAppState::get(&w)
                            .set_snackbar_message(b.i18n.t("common.clipboard_empty").into());
                    }
                    return;
                }
            };

            let single_line = !raw.contains('\n') && !raw.contains('\r') && !raw.contains(' ');
            if single_line && (raw.starts_with("https://") || raw.starts_with("http://")) {
                let b_bg = Arc::clone(&b);
                let u_bg = u.clone();
                b.runtime.spawn(async move {
                    let existing = find_matching_subscription_by_url(&b_bg, &raw);
                    let res = match existing {
                        Some(sub) => b_bg
                            .sub_manager
                            .refresh_subscription(sub.id)
                            .await
                            .map(|s| (s, true)),
                        None => b_bg
                            .sub_manager
                            .add_remote_and_fetch(None, &raw)
                            .await
                            .map(|s| (s, false)),
                    };
                    auto_select_first_profile_if_missing(&b_bg);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = u_bg.upgrade() {
                            sync_all_models(&w, &b_bg);
                            let st = R3xAppState::get(&w);
                            match res {
                                Ok((sub, existed)) => {
                                    let cnt = sub.server_count.to_string();
                                    let key = if existed {
                                        "subs.refreshed_existing"
                                    } else {
                                        "subs.added_toast"
                                    };
                                    st.set_snackbar_message(
                                        b_bg.i18n
                                            .tf(key, &[("name", &sub.name), ("count", &cnt)])
                                            .into(),
                                    );
                                }
                                Err(err) => {
                                    st.set_snackbar_message(
                                        b_bg.i18n
                                            .tf("subs.fetch_failed", &[("error", &err.to_string())])
                                            .into(),
                                    );
                                }
                            }
                        }
                    });
                });
                return;
            }

            let parsed = if single_line && raw.contains("://") {
                parse_profile_uri(&raw, ProfileSource::ImportedUri).map(|p| vec![p])
            } else {
                parse_import_payload(raw.as_bytes(), ProfileSource::ImportedUri).map(|r| r.profiles)
            };

            match parsed {
                Ok(list) if !list.is_empty() => {
                    let _ = b.db.upsert_profiles_batch(&list);
                    let _ = update_and_save_settings(&b, |s| {
                        s.selected_profile_id = Some(list[0].id);
                    });
                    if let Some(w) = u.upgrade() {
                        sync_all_models(&w, &b);
                        R3xAppState::get(&w).set_snackbar_message(
                            b.i18n
                                .tf(
                                    "modal.import_success",
                                    &[("count", &list.len().to_string())],
                                )
                                .into(),
                        );
                    }
                }
                _ => {
                    if let Some(w) = u.upgrade() {
                        R3xAppState::get(&w)
                            .set_snackbar_message(b.i18n.t("home.smart_paste_no_match").into());
                    }
                }
            }
        });
    }

    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_copy_ip_clicked(move || {
            let Some(w) = u.upgrade() else { return };
            let st = R3xAppState::get(&w);
            let ip = st.get_external_ip().to_string();
            let trimmed = ip.trim();
            if trimmed.is_empty()
                || trimmed == b.i18n.t("home.ip_not_checked")
                || trimmed == b.i18n.t("home.ip_checking")
                || trimmed.parse::<std::net::IpAddr>().is_err()
            {
                st.set_snackbar_message(b.i18n.t("home.ip_need_refresh").into());
                return;
            }
            let msg = match copy_text_to_clipboard(trimmed, false) {
                Ok(()) => b.i18n.tf("home.ip_copied", &[("ip", trimmed)]),
                Err(e) => b.i18n.tf("common.clipboard_err", &[("error", &e)]),
            };
            st.set_snackbar_message(msg.into());
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_refresh_ip_clicked(move || {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_external_ip(b.i18n.t("home.ip_checking").into());
                st.set_external_ip_location(b.i18n.t("home.ip_querying").into());
            }
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            b.runtime.spawn(async move {
                let proxy_url = active_local_proxy_url(&b_bg);
                let connected =
                    matches!(b_bg.engine.connection_state(), ConnectionState::Connected);

                if connected && proxy_url.is_none() {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = u_bg.upgrade() {
                            let st = R3xAppState::get(&w);
                            st.set_external_ip(b_bg.i18n.t("home.ip_not_checked").into());
                            st.set_external_ip_location(b_bg.i18n.t("home.ip_socks_only").into());
                            st.set_snackbar_message(b_bg.i18n.t("home.ip_socks_only").into());
                        }
                    });
                    return;
                }

                let mut client_builder = reqwest::Client::builder()
                    .https_only(true)
                    .timeout(Duration::from_secs(6));
                if let Some(ref px) = proxy_url
                    && let Ok(proxy) = reqwest::Proxy::all(px)
                {
                    client_builder = client_builder.proxy(proxy);
                }

                let probe: Result<(String, Option<String>), String> = match client_builder.build() {
                    Ok(client) => {
                        let primary = match client.get("https://ipwho.is/").send().await {
                            Ok(resp) if resp.status().is_success() => {
                                match resp.json::<serde_json::Value>().await {
                                    Ok(v) if v.get("ip").and_then(|x| x.as_str()).is_some() => {
                                        let ip = v["ip"].as_str().unwrap_or_default().to_owned();
                                        let city = v["city"].as_str().unwrap_or("");
                                        let country = v["country"].as_str().unwrap_or("");
                                        let loc = match (city.is_empty(), country.is_empty()) {
                                            (false, false) => Some(format!("{city}, {country}")),
                                            (false, true) => Some(city.to_owned()),
                                            (true, false) => Some(country.to_owned()),
                                            (true, true) => None,
                                        };
                                        Ok((ip, loc))
                                    }
                                    _ => Err("invalid ipwho response".to_owned()),
                                }
                            }
                            Ok(resp) => Err(format!("HTTP {}", resp.status())),
                            Err(e) => Err(e.to_string()),
                        };

                        match primary {
                            Ok(v) => Ok(v),
                            Err(_) => {
                                match client.get("https://api.ipify.org?format=json").send().await {
                                    Ok(resp) if resp.status().is_success() => {
                                        match resp.json::<serde_json::Value>().await {
                                            Ok(v) => {
                                                if let Some(ip) =
                                                    v.get("ip").and_then(|x| x.as_str())
                                                {
                                                    Ok((ip.to_owned(), None))
                                                } else {
                                                    Err("Missing IP field".to_owned())
                                                }
                                            }
                                            Err(e) => Err(e.to_string()),
                                        }
                                    }
                                    Ok(resp) => Err(format!("HTTP {}", resp.status())),
                                    Err(e) => Err(e.to_string()),
                                }
                            }
                        }
                    }
                    Err(e) => Err(e.to_string()),
                };

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        let st = R3xAppState::get(&w);
                        match probe {
                            Ok((ip, maybe_loc)) => {
                                let loc = maybe_loc.unwrap_or_else(|| {
                                    if connected {
                                        b_bg.i18n.t("home.ip_via_vpn")
                                    } else {
                                        b_bg.i18n.t("home.ip_verified")
                                    }
                                });
                                st.set_external_ip(ip.into());
                                st.set_external_ip_location(loc.into());
                            }
                            Err(e) => {
                                st.set_external_ip(b_bg.i18n.t("home.ip_not_checked").into());
                                st.set_external_ip_location(
                                    b_bg.i18n.t("home.ip_failed_sub").into(),
                                );
                                st.set_snackbar_message(
                                    b_bg.i18n
                                        .tf("home.ip_failed_toast", &[("error", &e)])
                                        .into(),
                                );
                            }
                        }
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_paste_into_sub_url(move || {
            let Some(w) = u.upgrade() else { return };
            let st = R3xAppState::get(&w);
            match read_text_from_clipboard() {
                Ok(text) if !text.trim().is_empty() => {
                    st.set_form_sub_url(text.trim().into());
                    st.set_form_sub_error("".into());
                }
                _ => {
                    st.set_snackbar_message(b.i18n.t("common.clipboard_empty").into());
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_paste_into_import_uri(move || {
            let Some(w) = u.upgrade() else { return };
            let st = R3xAppState::get(&w);
            match read_text_from_clipboard() {
                Ok(text) if !text.trim().is_empty() => {
                    st.set_form_import_text(text.trim().into());
                    st.set_form_import_error("".into());
                }
                _ => {
                    st.set_snackbar_message(b.i18n.t("common.clipboard_empty").into());
                }
            }
        });
    }

    // Appearance & Settings
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_theme_selected(move |idx| {
            let mode = match idx {
                0 => ThemeMode::System,
                1 => ThemeMode::Light,
                3 => ThemeMode::Amoled,
                _ => ThemeMode::Dark,
            };
            if let Ok(s) = update_and_save_settings(&b, |s| s.theme_mode = mode)
                && let Some(w) = u.upgrade()
            {
                R3xAppState::get(&w).set_theme_mode_index(idx);
                apply_theme_settings(&w, mode, &s.accent);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_language_selected(move |code| {
            let lang = Language::from_code(code.as_str());
            let _ = update_and_save_settings(&b, |s| s.language = lang.clone());
            if let Some(w) = u.upgrade() {
                sync_i18n_ui(&w, &b, &lang);
                sync_all_models(&w, &b);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_reduced_motion_toggled(move |enabled| {
            let _ = update_and_save_settings(&b, |s| s.reduced_motion = enabled);
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_reduced_motion(enabled);
                R3xMetrics::get(&w).set_reduced_motion(enabled);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_interface_mode_toggled(move |advanced| {
            let _ = update_and_save_settings(&b, |s| {
                s.interface_mode = if advanced {
                    InterfaceMode::Advanced
                } else {
                    InterfaceMode::Simple
                };
            });
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_interface_advanced(advanced);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_apply_custom_accent(move |hex| {
            let trimmed = hex.trim().to_owned();
            if parse_hex_color(&trimmed).is_none() {
                if let Some(w) = u.upgrade() {
                    R3xAppState::get(&w)
                        .set_snackbar_message(b.i18n.t("settings.invalid_hex").into());
                }
                return;
            }
            if let Ok(s) =
                update_and_save_settings(&b, |s| s.accent = AccentConfig::CustomHex(trimmed))
                && let Some(w) = u.upgrade()
            {
                apply_theme_settings(&w, s.theme_mode, &s.accent);
                R3xAppState::get(&w)
                    .set_snackbar_message(b.i18n.t("settings.accent_applied").into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_mode_selected(move |idx, _id| {
            let _ = update_and_save_settings(&b, |s| {
                s.preferred_connection_mode = match idx {
                    1 => ConnectionMode::SystemProxy,
                    2 => ConnectionMode::Mixed,
                    _ => ConnectionMode::Tun,
                };
            });
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_connection_mode_index(idx);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_performance_profile_selected(move |idx| {
            let _ = update_and_save_settings(&b, |s| {
                s.performance_profile = match idx {
                    0 => PerformanceProfile::Eco,
                    2 => PerformanceProfile::Performance,
                    _ => PerformanceProfile::Balanced,
                };
            });
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_performance_profile_index(idx);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_save_network_ports(move |mixed, socks, http| {
            let (Ok(mp), Ok(sp), Ok(hp)) = (
                mixed.trim().parse::<u16>(),
                socks.trim().parse::<u16>(),
                http.trim().parse::<u16>(),
            ) else {
                if let Some(w) = u.upgrade() {
                    R3xAppState::get(&w)
                        .set_snackbar_message(b.i18n.t("settings.invalid_port").into());
                }
                return;
            };
            if mp == 0 || sp == 0 || hp == 0 {
                if let Some(w) = u.upgrade() {
                    R3xAppState::get(&w)
                        .set_snackbar_message(b.i18n.t("settings.port_range").into());
                }
                return;
            }
            let _ = update_and_save_settings(&b, |s| {
                s.mixed_port = mp;
                s.socks_port = sp;
                s.http_port = hp;
            });
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_snackbar_message(b.i18n.t("settings.ports_saved").into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_toggle_setting(move |key, enabled| {
            if let Ok(settings) = update_and_save_settings(&b, |s| match key.as_str() {
                "auto_reconnect" => s.auto_reconnect = enabled,
                "allow_lan" => s.allow_lan = enabled,
                "ipv6_enabled" => s.ipv6_enabled = enabled,
                "kill_switch" => s.kill_switch = enabled,
                "minimize_to_tray" => s.minimize_to_tray = enabled,
                "auto_start_on_boot" => s.auto_start_on_boot = enabled,
                "connect_on_launch" => s.connect_on_launch = enabled,
                _ => {}
            }) && let Some(w) = u.upgrade()
            {
                sync_settings_ui(&w, &b, &settings);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_add_qs_tile_clicked(move || {
            #[cfg(target_os = "android")]
            let msg = match crate::android_jni::request_add_qs_tile() {
                Ok(()) => b.i18n.t("settings.qs_tile_requested"),
                Err(e) => e.to_string(),
            };
            #[cfg(not(target_os = "android"))]
            let msg = b.i18n.t("settings.qs_tile_android_only");
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_snackbar_message(msg.into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        state.on_toggle_qs_tile_privacy(move |show| {
            #[cfg(target_os = "android")]
            crate::android_jni::set_qs_tile_show_server(show);
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_qs_tile_show_server(show);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_rerun_onboarding(move || {
            let _ = update_and_save_settings(&b, |s| s.onboarding_completed = false);
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_onboarding_step(0);
                st.set_show_onboarding(true);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_recover_network_clicked(move || {
            let b_work = Arc::clone(&b);
            let u_done = u.clone();
            let b_done = Arc::clone(&b);
            run_offloaded(
                &b,
                move || {
                    let backend = create_platform_proxy_backend();
                    let msg = match recover_network_state(&b_work.paths.cache_dir, backend.as_ref())
                    {
                        Ok(rep) => rep.notes.join("; "),
                        Err(e) => b_work
                            .i18n
                            .tf("settings.recovery_failed", &[("error", &e.to_string())]),
                    };
                    b_work
                        .logs
                        .record(LogCategory::Network, LogLevel::Info, "r3x-recovery", &msg);
                    msg
                },
                move |msg| {
                    if let Some(w) = u_done.upgrade() {
                        sync_logs_to_ui(&w, &b_done);
                        R3xAppState::get(&w).set_snackbar_message(msg.into());
                    }
                },
            );
        });
    }

    // Encrypted Backups (Argon2id + XChaCha20-Poly1305 offloaded via spawn_blocking)
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_submit_backup_export(move |passphrase| {
            let pass_owned = passphrase.to_string();
            let b_work = Arc::clone(&b);
            let b_done = Arc::clone(&b);
            let u_done = u.clone();
            run_offloaded(
                &b,
                move || {
                    if pass_owned.len() < 8 {
                        return Err(R3xError::Validation(b_work.i18n.t("backup.pass_short")));
                    }
                    b_work
                        .db
                        .export_encrypted_backup(&pass_owned)
                        .and_then(|env| {
                            let fname =
                                format!("r3x-backup-{}.r3xbak", Utc::now().format("%Y%m%d-%H%M%S"));
                            let dest = b_work.paths.backups_dir.join(fname);
                            let json = serde_json::to_string_pretty(&env)
                                .map_err(|e| R3xError::Storage(e.to_string()))?;
                            fs::write(&dest, json)?;
                            Ok(dest)
                        })
                },
                move |res| {
                    if let Some(w) = u_done.upgrade() {
                        let st = R3xAppState::get(&w);
                        match res {
                            Ok(path) => {
                                let disp = path.display().to_string();
                                st.set_backup_path_text(disp.clone().into());
                                st.set_backup_status_text(
                                    b_done.i18n.tf("backup.exported", &[("path", &disp)]).into(),
                                );
                            }
                            Err(e) => {
                                st.set_backup_status_text(
                                    b_done
                                        .i18n
                                        .tf("backup.failed", &[("error", &e.to_string())])
                                        .into(),
                                );
                            }
                        }
                    }
                },
            );
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_submit_backup_restore(move |path, passphrase| {
            let path_buf = PathBuf::from(path.trim());
            let pass_owned = passphrase.to_string();
            let b_work = Arc::clone(&b);
            let b_done = Arc::clone(&b);
            let u_done = u.clone();
            run_offloaded(
                &b,
                move || -> Result<(), R3xError> {
                    let meta = fs::metadata(&path_buf)?;
                    if meta.len() > MAX_BACKUP_FILE_BYTES as u64 {
                        return Err(R3xError::Validation(b_work.i18n.t("backup.too_large")));
                    }
                    let raw = fs::read_to_string(&path_buf)?;
                    let env: EncryptedEnvelope = serde_json::from_str(&raw)
                        .map_err(|e| R3xError::Validation(e.to_string()))?;
                    b_work.db.restore_encrypted_backup(&env, &pass_owned)
                },
                move |res| {
                    if let Some(w) = u_done.upgrade() {
                        sync_all_models(&w, &b_done);
                        let st = R3xAppState::get(&w);
                        st.set_backup_status_text(
                            match res {
                                Ok(()) => b_done.i18n.t("backup.restored"),
                                Err(e) => b_done
                                    .i18n
                                    .tf("backup.restore_failed", &[("error", &e.to_string())]),
                            }
                            .into(),
                        );
                    }
                },
            );
        });
    }

    // Import URI / Config / Manual Profile / Subscriptions
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_submit_import_uri(move |raw| {
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() {
                if let Some(w) = u.upgrade() {
                    R3xAppState::get(&w)
                        .set_form_import_error(b.i18n.t("modal.import_err_empty").into());
                }
                return;
            }
            let b_work = Arc::clone(&b);
            let b_done = Arc::clone(&b);
            let u_done = u.clone();
            let apply_import = move |parsed: Result<Vec<Profile>, R3xError>| match parsed {
                Ok(list) if !list.is_empty() => {
                    let _ = b_work.db.upsert_profiles_batch(&list);
                    if b_work.cached_settings.read().selected_profile_id.is_none() {
                        let _ = update_and_save_settings(&b_work, |s| {
                            s.selected_profile_id = Some(list[0].id);
                        });
                    }
                    b_work.logs.record(
                        LogCategory::Application,
                        LogLevel::Info,
                        "r3x-profiles",
                        format!("Imported {} profile(s) from UI", list.len()),
                    );
                    Ok(list.len())
                }
                Ok(_) => Ok(0),
                Err(e) => Err(e),
            };

            run_offloaded(
                &b,
                move || {
                    let parsed = if !trimmed.contains('\n') && trimmed.contains("://") {
                        parse_profile_uri(&trimmed, ProfileSource::ImportedUri).map(|p| vec![p])
                    } else {
                        parse_import_payload(trimmed.as_bytes(), ProfileSource::ImportedUri)
                            .map(|res| res.profiles)
                    };
                    apply_import(parsed)
                },
                move |res| {
                    if let Some(w) = u_done.upgrade() {
                        match res {
                            Ok(count) if count > 0 => {
                                sync_all_models(&w, &b_done);
                                let st = R3xAppState::get(&w);
                                st.set_form_import_text("".into());
                                st.set_form_import_error("".into());
                                st.set_active_modal("".into());
                                st.set_snackbar_message(
                                    b_done
                                        .i18n
                                        .tf(
                                            "modal.import_success",
                                            &[("count", &count.to_string())],
                                        )
                                        .into(),
                                );
                            }
                            Ok(_) => {
                                R3xAppState::get(&w).set_form_import_error(
                                    b_done.i18n.t("modal.import_err_none").into(),
                                );
                            }
                            Err(e) => {
                                R3xAppState::get(&w).set_form_import_error(
                                    b_done
                                        .i18n
                                        .tf("modal.import_err_parse", &[("error", &e.to_string())])
                                        .into(),
                                );
                            }
                        }
                    }
                },
            );
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_submit_manual_profile(move |name, proto_idx, host, port_str, secret, sni| {
            let port = port_str.trim().parse::<u16>().unwrap_or(443);
            let proto = match proto_idx {
                1 => ProtocolType::Trojan,
                2 => ProtocolType::Shadowsocks,
                3 => ProtocolType::Hysteria2,
                _ => ProtocolType::Vless,
            };
            if host.trim().is_empty() || port == 0 {
                if let Some(w) = u.upgrade() {
                    R3xAppState::get(&w)
                        .set_snackbar_message(b.i18n.t("modal.manual_err_req").into());
                }
                return;
            }
            let now = Utc::now();
            let prof_name = if name.trim().is_empty() {
                format!("{} {}:{}", proto.display_name(), host.trim(), port)
            } else {
                name.trim().to_owned()
            };
            let sni_opt = (!sni.trim().is_empty()).then(|| sni.trim().to_owned());
            let security = if sni_opt.is_some()
                || matches!(proto, ProtocolType::Trojan | ProtocolType::Hysteria2)
            {
                SecurityConfig::Tls(TlsSettings {
                    sni: sni_opt,
                    alpn: Vec::new(),
                    fingerprint: Some("chrome".to_owned()),
                    allow_insecure: false,
                    ech_config: None,
                })
            } else {
                SecurityConfig::None
            };
            let profile = Profile {
                id: Uuid::new_v4(),
                name: prof_name.clone(),
                custom_name: None,
                source: ProfileSource::Manual,
                protocol: ProtocolConfig::simple(proto),
                transport: if matches!(proto, ProtocolType::Hysteria2) {
                    TransportConfig::Quic {
                        security: None,
                        header_type: None,
                    }
                } else {
                    TransportConfig::RawTcp { header_type: None }
                },
                security,
                flow: None,
                endpoint: Endpoint {
                    host: host.trim().to_owned(),
                    port,
                    local_addresses: Vec::new(),
                    dns_servers: Vec::new(),
                },
                auth: AuthConfig {
                    inline_secret: (!secret.is_empty())
                        .then(|| RedactedSecret::new(secret.to_string())),
                    ..Default::default()
                },
                options: ProfileOptions::default(),
                core_preference: CorePreference::Auto,
                favorite: false,
                country_code: infer_country_code(&prof_name),
                city: None,
                latency_ms: None,
                created_at: now,
                updated_at: now,
            };
            if b.db.upsert_profile(&profile).is_ok() {
                let _ = update_and_save_settings(&b, |s| s.selected_profile_id = Some(profile.id));
            }
            if let Some(w) = u.upgrade() {
                sync_all_models(&w, &b);
                R3xAppState::get(&w).set_snackbar_message(b.i18n.t("modal.manual_saved").into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_submit_add_subscription(move |name, url| {
            let sub_name = (!name.trim().is_empty()).then(|| name.trim().to_owned());
            let sub_url = url.trim().to_owned();
            if sub_url.is_empty() {
                if let Some(w) = u.upgrade() {
                    R3xAppState::get(&w).set_form_sub_error(b.i18n.t("modal.sub_err_empty").into());
                }
                return;
            }
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_form_submitting(true);
                st.set_form_sub_error("".into());
            }
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            b.runtime.spawn(async move {
                let existing = find_matching_subscription_by_url(&b_bg, &sub_url);
                let res = match existing {
                    Some(sub) => b_bg
                        .sub_manager
                        .refresh_subscription(sub.id)
                        .await
                        .map(|s| (s, true)),
                    None => b_bg
                        .sub_manager
                        .add_remote_and_fetch(sub_name, &sub_url)
                        .await
                        .map(|s| (s, false)),
                };
                auto_select_first_profile_if_missing(&b_bg);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        sync_all_models(&w, &b_bg);
                        let st = R3xAppState::get(&w);
                        st.set_form_submitting(false);
                        match res {
                            Ok((sub, existed)) => {
                                st.set_form_sub_name("".into());
                                st.set_form_sub_url("".into());
                                st.set_form_sub_error("".into());
                                st.set_active_modal("".into());
                                let cnt = sub.server_count.to_string();
                                let key = if existed {
                                    "subs.refreshed_existing"
                                } else {
                                    "subs.added_toast"
                                };
                                st.set_snackbar_message(
                                    b_bg.i18n
                                        .tf(key, &[("name", &sub.name), ("count", &cnt)])
                                        .into(),
                                );
                            }
                            Err(e) => {
                                let err_msg = b_bg
                                    .i18n
                                    .tf("subs.fetch_failed", &[("error", &e.to_string())]);
                                st.set_form_sub_error(err_msg.clone().into());
                                st.set_snackbar_message(err_msg.into());
                            }
                        }
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_refresh_subscription(move |id_str| {
            let Ok(id) = Uuid::parse_str(id_str.trim()) else {
                return;
            };
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            b.runtime.spawn(async move {
                let res = b_bg.sub_manager.refresh_subscription(id).await;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        sync_all_models(&w, &b_bg);
                        let msg = match res {
                            Ok(sub) => {
                                let cnt = sub.server_count.to_string();
                                b_bg.i18n.tf(
                                    "subs.refreshed_toast",
                                    &[("name", &sub.name), ("count", &cnt)],
                                )
                            }
                            Err(e) => b_bg
                                .i18n
                                .tf("subs.refresh_failed", &[("error", &e.to_string())]),
                        };
                        R3xAppState::get(&w).set_snackbar_message(msg.into());
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_refresh_all_subscriptions(move || {
            let cancel = next_op_token(&mut ops.lock().subs, &b.shutdown_token);
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            b.runtime.spawn(async move {
                let subs = b_bg.db.list_subscriptions().unwrap_or_default();
                let sem = Arc::new(Semaphore::new(4));
                let mut join_set = JoinSet::new();
                for sub in subs.into_iter().filter(|s| s.enabled) {
                    let b_sub = Arc::clone(&b_bg);
                    let sem_sub = Arc::clone(&sem);
                    let c = cancel.clone();
                    join_set.spawn(async move {
                        let Ok(_permit) = sem_sub.acquire_owned().await else {
                            return false;
                        };
                        if c.is_cancelled() {
                            return false;
                        }
                        b_sub.sub_manager.refresh_subscription(sub.id).await.is_ok()
                    });
                }
                let mut refreshed = 0usize;
                let mut errors = 0usize;
                while let Some(joined) = join_set.join_next().await {
                    if let Ok(ok) = joined {
                        if ok {
                            refreshed += 1;
                        } else {
                            errors += 1;
                        }
                    }
                }
                auto_select_first_profile_if_missing(&b_bg);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        sync_all_models(&w, &b_bg);
                        R3xAppState::get(&w).set_snackbar_message(
                            b_bg.i18n
                                .tf(
                                    "subs.refresh_all_toast",
                                    &[
                                        ("refreshed", &refreshed.to_string()),
                                        ("errors", &errors.to_string()),
                                    ],
                                )
                                .into(),
                        );
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_delete_subscription(move |id_str| {
            if let Ok(id) = Uuid::parse_str(id_str.trim()) {
                let _ = b.db.delete_subscription(id);
                if let Some(w) = u.upgrade() {
                    sync_all_models(&w, &b);
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_select_subscription(move |id_str| {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_selected_subscription_id(id_str);
                let s = b.cached_settings.read().clone();
                let profiles = b.db.list_profiles().unwrap_or_default();
                sync_profiles_ui(&w, &b, &s, &profiles);
            }
        });
    }

    // Server Selection, Favorites, Export & Real Latency Probes
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_select_profile(move |id_str| {
            if let Ok(id) = Uuid::parse_str(id_str.trim())
                && let Ok(settings) =
                    update_and_save_settings(&b, |s| s.selected_profile_id = Some(id))
                && let Some(w) = u.upgrade()
            {
                let profiles = b.db.list_profiles().unwrap_or_default();
                sync_profiles_ui(&w, &b, &settings, &profiles);
                sync_connection_and_telemetry_ui(&w, &b);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_toggle_favorite_profile(move |id_str| {
            if let Ok(id) = Uuid::parse_str(id_str.trim())
                && let Ok(Some(mut p)) = b.db.get_profile(id)
            {
                p.favorite = !p.favorite;
                p.updated_at = Utc::now();
                let _ = b.db.upsert_profile(&p);
                if let Some(w) = u.upgrade() {
                    let s = b.cached_settings.read().clone();
                    let profiles = b.db.list_profiles().unwrap_or_default();
                    sync_profiles_ui(&w, &b, &s, &profiles);
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_delete_profile(move |id_str| {
            if let Ok(id) = Uuid::parse_str(id_str.trim()) {
                let _ = b.db.delete_profile(id);
                if let Some(w) = u.upgrade() {
                    let s = b.cached_settings.read().clone();
                    let profiles = b.db.list_profiles().unwrap_or_default();
                    sync_profiles_ui(&w, &b, &s, &profiles);
                    sync_connection_and_telemetry_ui(&w, &b);
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_set_server_filter(move |query, fav_only| {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_server_search_query(query);
                st.set_server_filter_favorites(fav_only);
                let s = b.cached_settings.read().clone();
                let profiles = b.db.list_profiles().unwrap_or_default();
                sync_profiles_ui(&w, &b, &s, &profiles);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_set_protocol_filter(move |proto| {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_server_protocol_filter(proto);
                let s = b.cached_settings.read().clone();
                let profiles = b.db.list_profiles().unwrap_or_default();
                sync_profiles_ui(&w, &b, &s, &profiles);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_export_profile_uri(move |id_str| {
            if let Ok(id) = Uuid::parse_str(id_str.trim())
                && let Ok(Some(prof)) = b.db.get_profile(id)
                && let Some(w) = u.upgrade()
            {
                let st = R3xAppState::get(&w);
                match profile_to_uri(&prof) {
                    Ok(uri) => {
                        let copied = copy_text_to_clipboard(&uri, true).is_ok();
                        st.set_exported_uri_preview(uri.into());
                        st.set_snackbar_message(
                            if copied {
                                b.i18n.t("servers.uri_copied")
                            } else {
                                b.i18n.t("servers.uri_shown_below")
                            }
                            .into(),
                        );
                    }
                    Err(e) => {
                        let msg = format!("Export N/A: {e}");
                        st.set_exported_uri_preview(msg.clone().into());
                        st.set_snackbar_message(msg.into());
                    }
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_test_latency_clicked(move || {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_quality_value(b.i18n.t("home.quality_testing").into());
                st.set_quality_detail(b.i18n.t("home.quality_probe_label").into());
            }
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            b.runtime.spawn(async move {
                let settings = b_bg.db.load_settings().unwrap_or_default();
                let Some(mut target) = resolve_selected_profile(&b_bg, &settings) else {
                    return;
                };
                let probe = measure_profile_latency(&target, Duration::from_secs(3)).await;
                let (val, msg) = match probe {
                    Ok(ms) => {
                        target.latency_ms = Some(ms);
                        let _ = b_bg.db.upsert_profile(&target);
                        let ms_str = ms.to_string();
                        (
                            b_bg.i18n.tf("home.quality_rtt", &[("ms", &ms_str)]),
                            b_bg.i18n.tf("home.quality_rtt_msg", &[("ms", &ms_str)]),
                        )
                    }
                    Err(e) => {
                        target.latency_ms = None;
                        let _ = b_bg.db.upsert_profile(&target);
                        (
                            b_bg.i18n.t("home.quality_unreachable"),
                            b_bg.i18n
                                .tf("home.quality_unreachable_msg", &[("error", &e.to_string())]),
                        )
                    }
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        let s = b_bg.cached_settings.read().clone();
                        let profiles = b_bg.db.list_profiles().unwrap_or_default();
                        sync_profiles_ui(&w, &b_bg, &s, &profiles);
                        sync_connection_and_telemetry_ui(&w, &b_bg);
                        let st = R3xAppState::get(&w);
                        st.set_quality_value(val.into());
                        st.set_quality_detail(b_bg.i18n.t("home.quality_probe_detail").into());
                        st.set_snackbar_message(msg.into());
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_test_all_latencies(move || {
            let cancel = next_op_token(&mut ops.lock().latency, &b.shutdown_token);
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_snackbar_message(b.i18n.t("servers.testing_all").into());
            }
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            b.runtime.spawn(async move {
                let profiles = b_bg.db.list_profiles().unwrap_or_default();
                let sem = Arc::new(Semaphore::new(8));
                let mut join_set = JoinSet::new();

                for p in profiles {
                    let s_permit = Arc::clone(&sem);
                    let c = cancel.clone();
                    join_set.spawn(async move {
                        let Ok(_permit) = s_permit.acquire_owned().await else {
                            return None;
                        };
                        if c.is_cancelled() {
                            return None;
                        }
                        let res = measure_profile_latency(&p, Duration::from_secs(3)).await;
                        Some((p, res))
                    });
                }

                let mut updated = Vec::new();
                let mut ok_cnt = 0usize;
                while let Some(joined) = join_set.join_next().await {
                    if cancel.is_cancelled() {
                        return;
                    }
                    if let Ok(Some((mut p, res))) = joined {
                        match res {
                            Ok(ms) => {
                                p.latency_ms = Some(ms);
                                ok_cnt += 1;
                            }
                            Err(_) => {
                                p.latency_ms = None;
                            }
                        }
                        updated.push(p);
                    }
                }
                if !updated.is_empty() {
                    let _ = b_bg.db.upsert_profiles_batch(&updated);
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        let s = b_bg.cached_settings.read().clone();
                        let latest = b_bg.db.list_profiles().unwrap_or_default();
                        sync_profiles_ui(&w, &b_bg, &s, &latest);
                        sync_connection_and_telemetry_ui(&w, &b_bg);
                        R3xAppState::get(&w).set_snackbar_message(
                            b_bg.i18n
                                .tf(
                                    "servers.tested_all_toast",
                                    &[("count", &ok_cnt.to_string())],
                                )
                                .into(),
                        );
                    }
                });
            });
        });
    }

    // Hero Connect / Disconnect / Pause / Resume Actions
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_hero_action_clicked(move || {
            spawn_connect_flow(u.clone(), Arc::clone(&b), Arc::clone(&ops));
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_pause_resume_clicked(move || {
            spawn_pause_or_resume(u.clone(), Arc::clone(&b), Arc::clone(&ops));
        });
    }

    // Routing & DNS & Pure-Memory Raw Config Preview
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_add_preset_rules(move || {
            let _ = b.routing.install_default_presets();
            if let Some(w) = u.upgrade() {
                let rules = b.routing.list_rules_sorted().unwrap_or_default();
                let rule_sets = b.routing.list_rule_sets().unwrap_or_default();
                let dns = b.db.load_dns_config().unwrap_or_default();
                sync_routing_ui(&w, &b, &rules, &rule_sets, &dns);
                R3xAppState::get(&w).set_snackbar_message(b.i18n.t("routing.presets_added").into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_submit_add_rule(move |name, type_idx, value, action_idx| {
            let matcher = match type_idx {
                1 => {
                    if let Ok(net) = value.trim().parse::<ipnet::IpNet>() {
                        RuleMatcher::Cidr(net)
                    } else {
                        RuleMatcher::Ip(value.trim().to_owned())
                    }
                }
                2 => RuleMatcher::ProcessName(value.trim().to_owned()),
                _ => RuleMatcher::DomainSuffix(value.trim().to_owned()),
            };
            let action = match action_idx {
                1 => RuleAction::Proxy,
                2 => RuleAction::Block,
                _ => RuleAction::Direct,
            };
            let rule = RoutingRule {
                id: Uuid::new_v4(),
                name: name.trim().to_owned(),
                enabled: true,
                priority: 50,
                group: "User".to_owned(),
                matcher,
                action,
            };
            let msg = match b.routing.upsert_rule(&rule) {
                Ok(()) => b.i18n.t("routing.rule_added"),
                Err(e) => b
                    .i18n
                    .tf("routing.rule_invalid", &[("error", &e.to_string())]),
            };
            if let Some(w) = u.upgrade() {
                let rules = b.routing.list_rules_sorted().unwrap_or_default();
                let rule_sets = b.routing.list_rule_sets().unwrap_or_default();
                let dns = b.db.load_dns_config().unwrap_or_default();
                sync_routing_ui(&w, &b, &rules, &rule_sets, &dns);
                R3xAppState::get(&w).set_snackbar_message(msg.into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_toggle_routing_rule(move |id_str, enabled| {
            if let Ok(id) = Uuid::parse_str(id_str.trim()) {
                let _ = b.routing.toggle_rule(id, enabled);
                if let Some(w) = u.upgrade() {
                    let rules = b.routing.list_rules_sorted().unwrap_or_default();
                    let rule_sets = b.routing.list_rule_sets().unwrap_or_default();
                    let dns = b.db.load_dns_config().unwrap_or_default();
                    sync_routing_ui(&w, &b, &rules, &rule_sets, &dns);
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_delete_routing_rule(move |id_str| {
            if let Ok(id) = Uuid::parse_str(id_str.trim()) {
                let _ = b.routing.delete_rule(id);
                if let Some(w) = u.upgrade() {
                    let rules = b.routing.list_rules_sorted().unwrap_or_default();
                    let rule_sets = b.routing.list_rule_sets().unwrap_or_default();
                    let dns = b.db.load_dns_config().unwrap_or_default();
                    sync_routing_ui(&w, &b, &rules, &rule_sets, &dns);
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_save_dns_config(move || {
            let Some(w) = u.upgrade() else { return };
            let st = R3xAppState::get(&w);
            let mode = match st.get_dns_mode_index() {
                0 => DnsMode::System,
                1 => DnsMode::Custom,
                3 => DnsMode::DoT,
                4 => DnsMode::DoQ,
                _ => DnsMode::DoH,
            };
            let leak = match st.get_dns_leak_mode_index() {
                0 => DnsLeakProtectionMode::Off,
                2 => DnsLeakProtectionMode::FakeIp,
                _ => DnsLeakProtectionMode::StrictTunnelOnly,
            };
            let fb_addr = st.get_dns_fallback_address().trim().to_owned();
            let mut cfg = DnsConfig::default();
            cfg.primary.mode = mode;
            cfg.primary.address = st.get_dns_primary_address().trim().to_owned();
            cfg.enable_ipv6 = st.get_dns_ipv6();
            cfg.leak_protection = leak;
            if fb_addr.is_empty() {
                cfg.fallback = None;
            } else if let Some(ref mut fb) = cfg.fallback {
                fb.address = fb_addr;
            }
            let msg = match validate_dns_config(&cfg).and_then(|()| b.db.save_dns_config(&cfg)) {
                Ok(()) => b.i18n.t("dns.saved"),
                Err(e) => b.i18n.tf("dns.invalid", &[("error", &e.to_string())]),
            };
            st.set_snackbar_message(msg.into());
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_test_dns_clicked(move || {
            let Some(w) = u.upgrade() else { return };
            let st = R3xAppState::get(&w);
            let mut resolver = DnsConfig::default().primary;
            resolver.mode = match st.get_dns_mode_index() {
                0 => DnsMode::System,
                1 => DnsMode::Custom,
                3 => DnsMode::DoT,
                4 => DnsMode::DoQ,
                _ => DnsMode::DoH,
            };
            resolver.address = st.get_dns_primary_address().trim().to_owned();
            st.set_dns_test_status(b.i18n.t("dns.probing").into());
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            b.runtime.spawn(async move {
                let res = test_dns_resolver(&resolver, Duration::from_secs(3)).await;
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        let ms = res.latency_ms.to_string();
                        let status = if res.reachable {
                            b_bg.i18n
                                .tf("dns.probe_ok", &[("ms", &ms), ("details", &res.details)])
                        } else {
                            b_bg.i18n.tf("dns.probe_err", &[("details", &res.details)])
                        };
                        R3xAppState::get(&w).set_dns_test_status(status.into());
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_refresh_raw_config(move |core_idx| {
            let core_id = match core_idx {
                1 => CoreId::SingBox,
                2 => CoreId::Mihomo,
                _ => CoreId::Xray,
            };
            let settings = b.db.load_settings().unwrap_or_default();
            let rules = b.routing.list_rules_sorted().unwrap_or_default();
            let dns = b.db.load_dns_config().unwrap_or_default();
            let selected = settings
                .selected_profile_id
                .and_then(|id| b.db.get_profile(id).ok().flatten());

            let preview = if let Some(prof) = selected {
                let ctx = CoreConfigContext {
                    profile: prof,
                    mode: settings.preferred_connection_mode,
                    dns,
                    routing_rules: rules.clone(),
                    work_dir: PathBuf::new(),
                    mixed_port: settings.mixed_port,
                    socks_port: settings.socks_port,
                    http_port: settings.http_port,
                    ipv6_enabled: settings.ipv6_enabled,
                    allow_lan: settings.allow_lan,
                    tun_interface_name: "r3x-tun0".to_owned(),
                    tun_fd: None,
                };
                let rendered = match core_id {
                    CoreId::Xray => XrayAdapter::render_config_preview(&ctx),
                    CoreId::SingBox => SingBoxAdapter::render_config_preview(&ctx),
                    _ => MihomoAdapter::render_config_preview(&ctx),
                };
                match rendered {
                    Ok(raw) => Redactor::redact_str(&raw),
                    Err(err) => {
                        let fallback = preview_core_routing(core_id, &rules);
                        format!("// Full config N/A ({err})\n// Routing preview:\n{fallback:#}")
                    }
                }
            } else {
                serde_json::to_string_pretty(&preview_core_routing(core_id, &rules))
                    .unwrap_or_else(|_| "{}".to_owned())
            };

            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_raw_config_preview(preview.into());
            }
        });
    }

    // Connections & History
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_clear_connection_history(move || {
            let _ = b.db.clear_connection_history();
            if let Some(w) = u.upgrade() {
                sync_history_ui(&w, &b, &[]);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_connections_search_changed(move |query| {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_connections_search(query);
                let history = b.db.list_connection_history(50).unwrap_or_default();
                sync_history_ui(&w, &b, &history);
                sync_connection_and_telemetry_ui(&w, &b);
            }
        });
    }

    // Diagnostics, Telemetry & Logs
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_set_monitoring_range(move |idx| {
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_monitoring_range_index(idx);
                sync_connection_and_telemetry_ui(&w, &b);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_toggle_monitoring_pause(move || {
            let next = !b.telemetry.is_paused();
            b.telemetry.set_paused(next);
            if let Some(w) = u.upgrade() {
                R3xAppState::get(&w).set_monitoring_paused(next);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_run_network_doctor(move || {
            let cancel = next_op_token(&mut ops.lock().doctor, &b.shutdown_token);
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_doctor_running(true);
                st.set_doctor_summary(b.i18n.t("diag.doctor_summary_running").into());
            }
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            b.runtime.spawn(async move {
                let settings = b_bg.db.load_settings().unwrap_or_default();
                let dns = b_bg.db.load_dns_config().unwrap_or_default();
                let active_profile = resolve_selected_profile(&b_bg, &settings);
                let proxy_url = active_local_proxy_url(&b_bg);
                let doctor = NetworkDoctor::new(DiagnosticContext {
                    db: Arc::clone(&b_bg.db),
                    engine: Arc::clone(&b_bg.engine),
                    active_profile,
                    settings,
                    dns,
                    connectivity_probe_addr: None,
                    tls_probe_url: None,
                    dns_lookup_host: None,
                });
                let report = doctor.run_all_with_proxy(proxy_url.as_deref()).await;
                if cancel.is_cancelled() {
                    return;
                }
                let redacted_text = export_redacted_report(&report);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        let passed = report
                            .results
                            .iter()
                            .filter(|r| matches!(r.status, DiagnosticStatus::Passed))
                            .count();
                        let warnings = report
                            .results
                            .iter()
                            .filter(|r| matches!(r.status, DiagnosticStatus::Warning))
                            .count();
                        let failed = report
                            .results
                            .iter()
                            .filter(|r| matches!(r.status, DiagnosticStatus::Failed))
                            .count();
                        let rows: Vec<DiagnosticRow> = report
                            .results
                            .iter()
                            .map(|r| {
                                let (key, label) = match r.status {
                                    DiagnosticStatus::Passed => {
                                        ("passed", b_bg.i18n.t_shared("diag.status_passed"))
                                    }
                                    DiagnosticStatus::Warning => {
                                        ("warning", b_bg.i18n.t_shared("diag.status_warning"))
                                    }
                                    DiagnosticStatus::Failed => {
                                        ("failed", b_bg.i18n.t_shared("diag.status_failed"))
                                    }
                                    DiagnosticStatus::Unsupported => (
                                        "unsupported",
                                        b_bg.i18n.t_shared("diag.status_unsupported"),
                                    ),
                                    DiagnosticStatus::Running => {
                                        ("running", b_bg.i18n.t_shared("diag.status_running"))
                                    }
                                    DiagnosticStatus::NotTested => {
                                        ("not_tested", b_bg.i18n.t_shared("diag.status_not_tested"))
                                    }
                                };
                                let (summary, suggested_action) =
                                    localize_doctor_result(r, &b_bg.i18n);
                                DiagnosticRow {
                                    id: format!("{:?}", r.check_id).into(),
                                    title: format_check_title(r.check_id, &b_bg.i18n).into(),
                                    status_key: key.into(),
                                    status_label: label,
                                    summary: summary.into(),
                                    technical_details: r.technical_details.clone().into(),
                                    suggested_action: suggested_action.into(),
                                    duration_text: r
                                        .duration_ms
                                        .map(|m| {
                                            b_bg.i18n
                                                .tf("diag.duration_ms", &[("ms", &m.to_string())])
                                        })
                                        .unwrap_or_else(|| "—".to_owned())
                                        .into(),
                                }
                            })
                            .collect();
                        let st = R3xAppState::get(&w);
                        st.set_doctor_running(false);
                        st.set_diagnostic_checks(ModelRc::from(Rc::new(VecModel::from(rows))));
                        st.set_doctor_report_text(redacted_text.into());
                        st.set_doctor_summary(
                            b_bg.i18n
                                .tf(
                                    "diag.doctor_summary_done",
                                    &[
                                        ("total", &report.results.len().to_string()),
                                        ("passed", &passed.to_string()),
                                        ("warn", &warnings.to_string()),
                                        ("failed", &failed.to_string()),
                                    ],
                                )
                                .into(),
                        );
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_export_doctor_report(move || {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                let txt = st.get_doctor_report_text().to_string();
                if txt.is_empty() {
                    st.set_snackbar_message(b.i18n.t("diag.run_doctor_first").into());
                } else {
                    let copied = copy_text_to_clipboard(&txt, false).is_ok();
                    st.set_active_modal("report_preview".into());
                    if copied {
                        st.set_snackbar_message(b.i18n.t("diag.report_copied").into());
                    }
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_refresh_logs(move || {
            if let Some(w) = u.upgrade() {
                sync_logs_to_ui(&w, &b);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_clear_logs(move || {
            b.logs.clear(None);
            if let Some(w) = u.upgrade() {
                sync_logs_to_ui(&w, &b);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_export_logs(move || {
            let Some(w) = u.upgrade() else { return };
            let st = R3xAppState::get(&w);
            let cat = match st.get_diagnostics_tab() {
                2 => Some(LogCategory::Core),
                3 => Some(LogCategory::Subscription),
                4 => Some(LogCategory::Application),
                5 => Some(LogCategory::Platform),
                _ => None,
            };
            let query = st.get_log_search().to_ascii_lowercase();
            let entries = b.logs.recent(cat, 250);
            let lines: Vec<String> = entries
                .into_iter()
                .filter(|e| {
                    query.is_empty()
                        || e.message.to_ascii_lowercase().contains(&query)
                        || e.source.to_ascii_lowercase().contains(&query)
                })
                .map(|e| {
                    format!(
                        "[{}] {:?}/{:?} {}: {}",
                        e.timestamp.format("%H:%M:%S"),
                        e.category,
                        e.level,
                        e.source,
                        Redactor::redact_str(&e.message)
                    )
                })
                .collect();
            if lines.is_empty() {
                st.set_snackbar_message(b.i18n.t("diag.logs_export_empty").into());
                return;
            }
            let payload = lines.join("\n");
            let msg = match copy_text_to_clipboard(&payload, false) {
                Ok(()) => b
                    .i18n
                    .tf("diag.logs_exported", &[("count", &lines.len().to_string())]),
                Err(e) => b.i18n.tf("common.clipboard_err", &[("error", &e)]),
            };
            st.set_snackbar_message(msg.into());
        });
    }

    // Core Manager
    {
        let u = ui_weak.clone();
        state.on_select_core(move |id| {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_selected_core_id(id);
                sync_selected_core_row(&st);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_set_preferred_core(move |slug| {
            if let Some(core_id) = core_id_from_slug(&slug) {
                let prev = b.cached_settings.read().global_core_preference;
                let already_preferred =
                    matches!(prev, CorePreference::Preferred(id) if id == core_id);
                if let Ok(settings) = update_and_save_settings(&b, |s| {
                    s.global_core_preference = if already_preferred {
                        CorePreference::Auto
                    } else {
                        CorePreference::Preferred(core_id)
                    };
                }) && let Some(w) = u.upgrade()
                {
                    sync_cores_ui(&w, &b, &settings);
                    sync_settings_ui(&w, &b, &settings);
                    let st = R3xAppState::get(&w);
                    if ops.lock().install_ops_in_flight == 0 {
                        st.set_core_install_busy(false);
                        st.set_core_install_status("".into());
                    }
                    st.set_snackbar_message(
                        if already_preferred {
                            b.i18n.t("cores.auto_set")
                        } else {
                            b.i18n
                                .tf("cores.pref_set", &[("name", core_id.display_name())])
                        }
                        .into(),
                    );
                }
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_reset_core_auto(move || {
            if let Ok(settings) =
                update_and_save_settings(&b, |s| s.global_core_preference = CorePreference::Auto)
                && let Some(w) = u.upgrade()
            {
                sync_cores_ui(&w, &b, &settings);
                sync_settings_ui(&w, &b, &settings);
                let st = R3xAppState::get(&w);
                if ops.lock().install_ops_in_flight == 0 {
                    st.set_core_install_busy(false);
                    st.set_core_install_status("".into());
                }
                st.set_snackbar_message(b.i18n.t("cores.auto_set").into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_verify_cores_clicked(move || {
            let b_work = Arc::clone(&b);
            let b_done = Arc::clone(&b);
            let u_done = u.clone();
            run_offloaded(
                &b,
                move || refresh_engine_cores(&b_work).len(),
                move |cnt| {
                    if let Some(w) = u_done.upgrade() {
                        let s = b_done.cached_settings.read().clone();
                        sync_cores_ui(&w, &b_done, &s);
                        sync_connection_and_telemetry_ui(&w, &b_done);
                        R3xAppState::get(&w).set_snackbar_message(
                            b_done
                                .i18n
                                .tf("cores.verified_toast", &[("count", &cnt.to_string())])
                                .into(),
                        );
                    }
                },
            );
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_install_core(move |slug| {
            let Some(core_id) = core_id_from_slug(&slug) else {
                return;
            };
            let cancel = {
                let mut guard = ops.lock();
                guard.install_ops_in_flight += 1;
                next_op_token(&mut guard.cores, &b.shutdown_token)
            };
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_core_install_busy(true);
                st.set_core_install_progress(0.0);
                st.set_core_install_status(
                    b.i18n
                        .tf("cores.downloading_one", &[("name", core_id.display_name())])
                        .into(),
                );
            }
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            let ops_bg = Arc::clone(&ops);
            b.runtime.spawn(async move {
                if cancel.is_cancelled() {
                    let remaining = {
                        let mut guard = ops_bg.lock();
                        guard.install_ops_in_flight = guard.install_ops_in_flight.saturating_sub(1);
                        guard.install_ops_in_flight
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = u_bg.upgrade() {
                            R3xAppState::get(&w).set_core_install_busy(remaining > 0);
                        }
                    });
                    return;
                }
                let u_prog = u_bg.clone();
                let res =
                    download_and_install_core_with_progress(&b_bg.core_manager, core_id, |p| {
                        let pct = (f32::from(p.percent) / 100.0).clamp(0.0, 1.0);
                        let u_p = u_prog.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = u_p.upgrade() {
                                R3xAppState::get(&w).set_core_install_progress(pct);
                            }
                        });
                    })
                    .await;
                let _discovered = refresh_engine_cores(&b_bg);
                let remaining = {
                    let mut guard = ops_bg.lock();
                    guard.install_ops_in_flight = guard.install_ops_in_flight.saturating_sub(1);
                    guard.install_ops_in_flight
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        let st = R3xAppState::get(&w);
                        st.set_core_install_busy(remaining > 0);
                        st.set_core_install_progress(0.0);
                        match res {
                            Ok(rec) => {
                                let ok_msg = b_bg.i18n.tf(
                                    "cores.installed_one",
                                    &[("name", core_id.display_name()), ("version", &rec.version)],
                                );
                                st.set_core_install_status(ok_msg.clone().into());
                                st.set_snackbar_message(ok_msg.into());
                                st.set_error_code("".into());
                                st.set_missing_core_id("".into());
                            }
                            Err(err) => {
                                let err_msg = b_bg.i18n.tf(
                                    "cores.install_failed",
                                    &[
                                        ("name", core_id.display_name()),
                                        ("error", &err.to_string()),
                                    ],
                                );
                                st.set_core_install_status(err_msg.clone().into());
                                st.set_snackbar_message(err_msg.into());
                            }
                        }
                        let s = b_bg.cached_settings.read().clone();
                        sync_cores_ui(&w, &b_bg, &s);
                        sync_connection_and_telemetry_ui(&w, &b_bg);
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_install_core_from_file(move |slug, path| {
            let Some(core_id) = core_id_from_slug(&slug) else {
                return;
            };
            let path_buf = PathBuf::from(path.trim());
            let b_work = Arc::clone(&b);
            let b_done = Arc::clone(&b);
            let u_done = u.clone();
            run_offloaded(
                &b,
                move || {
                    let res = b_work
                        .core_manager
                        .install_from_local_file(core_id, "local", &path_buf);
                    let _ = refresh_engine_cores(&b_work);
                    res
                },
                move |res| {
                    if let Some(w) = u_done.upgrade() {
                        let s = b_done.cached_settings.read().clone();
                        sync_cores_ui(&w, &b_done, &s);
                        sync_connection_and_telemetry_ui(&w, &b_done);
                        let st = R3xAppState::get(&w);
                        let msg = match res {
                            Ok(rec) => {
                                st.set_form_core_file_path("".into());
                                b_done.i18n.tf(
                                    "cores.installed_local",
                                    &[("name", core_id.display_name()), ("version", &rec.version)],
                                )
                            }
                            Err(e) => b_done
                                .i18n
                                .tf("cores.local_failed", &[("error", &e.to_string())]),
                        };
                        st.set_core_install_status(msg.clone().into());
                        st.set_snackbar_message(msg.into());
                    }
                },
            );
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_uninstall_core(move |slug| {
            let Some(core_id) = core_id_from_slug(&slug) else {
                return;
            };
            let msg = match b.core_manager.uninstall(core_id) {
                Ok(()) => {
                    let discovered = refresh_engine_cores(&b);
                    let still_bundled = discovered
                        .iter()
                        .any(|r| r.core_id == core_id && r.is_bundled);
                    if still_bundled {
                        b.i18n.tf(
                            "cores.uninstalled_reverted",
                            &[("name", core_id.display_name())],
                        )
                    } else {
                        b.i18n
                            .tf("cores.uninstalled_one", &[("name", core_id.display_name())])
                    }
                }
                Err(e) => b
                    .i18n
                    .tf("cores.uninstall_err", &[("error", &e.to_string())]),
            };
            if let Some(w) = u.upgrade() {
                let s = b.cached_settings.read().clone();
                sync_cores_ui(&w, &b, &s);
                sync_connection_and_telemetry_ui(&w, &b);
                R3xAppState::get(&w).set_snackbar_message(msg.into());
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        let ops = Arc::clone(&op_tokens);
        state.on_install_recommended_cores(move || {
            let cancel = {
                let mut guard = ops.lock();
                guard.install_ops_in_flight += 1;
                next_op_token(&mut guard.cores, &b.shutdown_token)
            };
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_core_install_busy(true);
                st.set_core_install_progress(0.0);
                st.set_core_install_status(b.i18n.t("cores.downloading_rec").into());
            }
            let b_bg = Arc::clone(&b);
            let u_bg = u.clone();
            let ops_bg = Arc::clone(&ops);
            b.runtime.spawn(async move {
                if cancel.is_cancelled() {
                    let remaining = {
                        let mut guard = ops_bg.lock();
                        guard.install_ops_in_flight = guard.install_ops_in_flight.saturating_sub(1);
                        guard.install_ops_in_flight
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = u_bg.upgrade() {
                            R3xAppState::get(&w).set_core_install_busy(remaining > 0);
                        }
                    });
                    return;
                }
                let (r_xray, r_sb) = tokio::join!(
                    download_and_install_core_with_progress(
                        &b_bg.core_manager,
                        CoreId::Xray,
                        |_| {}
                    ),
                    download_and_install_core_with_progress(
                        &b_bg.core_manager,
                        CoreId::SingBox,
                        |_| {}
                    ),
                );
                let mut ok_names: Vec<&str> = Vec::new();
                let mut errors: Vec<String> = Vec::new();
                for (cid, r) in [(CoreId::Xray, r_xray), (CoreId::SingBox, r_sb)] {
                    match r {
                        Ok(_) => ok_names.push(cid.display_name()),
                        Err(e) => errors.push(format!("{}: {e}", cid.display_name())),
                    }
                }
                let _ = refresh_engine_cores(&b_bg);
                let remaining = {
                    let mut guard = ops_bg.lock();
                    guard.install_ops_in_flight = guard.install_ops_in_flight.saturating_sub(1);
                    guard.install_ops_in_flight
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = u_bg.upgrade() {
                        let st = R3xAppState::get(&w);
                        st.set_core_install_busy(remaining > 0);
                        st.set_core_install_progress(0.0);
                        let msg = if errors.is_empty() {
                            st.set_error_code("".into());
                            st.set_missing_core_id("".into());
                            b_bg.i18n
                                .tf("cores.updated_rec", &[("names", &ok_names.join(", "))])
                        } else if !ok_names.is_empty() {
                            format!("{} · {}", ok_names.join(", "), errors.join("; "))
                        } else {
                            errors.join("; ")
                        };
                        st.set_core_install_status(msg.clone().into());
                        st.set_snackbar_message(msg.into());
                        let s = b_bg.cached_settings.read().clone();
                        sync_cores_ui(&w, &b_bg, &s);
                        sync_connection_and_telemetry_ui(&w, &b_bg);
                    }
                });
            });
        });
    }
    {
        let u = ui_weak.clone();
        state.on_open_core_manager_for(move |slug| {
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                if !slug.trim().is_empty() {
                    st.set_selected_core_id(slug);
                    sync_selected_core_row(&st);
                }
                st.set_current_nav(6);
            }
        });
    }
    {
        let u = ui_weak.clone();
        let b = Arc::clone(bootstrap);
        state.on_switch_to_proxy_and_retry(move || {
            let _ = update_and_save_settings(&b, |s| {
                s.preferred_connection_mode = ConnectionMode::SystemProxy;
            });
            if let Some(w) = u.upgrade() {
                let st = R3xAppState::get(&w);
                st.set_connection_mode_index(1);
                st.set_show_proxy_switch_hint(false);
                st.set_error_code("".into());
                st.set_snackbar_message(b.i18n.t("err.proxy_switched").into());
                st.invoke_hero_action_clicked();
            }
        });
    }
}

fn format_check_title(id: DiagnosticCheckId, i18n: &I18nManager) -> String {
    match id {
        DiagnosticCheckId::InternetConnectivity => i18n.t("doctor.title_internet"),
        DiagnosticCheckId::DnsResolution => i18n.t("doctor.title_dns"),
        DiagnosticCheckId::ServerReachability => i18n.t("doctor.title_reach"),
        DiagnosticCheckId::TlsConnectivity => i18n.t("doctor.title_tls"),
        DiagnosticCheckId::CoreProcessHealth => i18n.t("doctor.title_core"),
        DiagnosticCheckId::ConfigurationValidity => i18n.t("doctor.title_cfg"),
        DiagnosticCheckId::CoreCompatibility => i18n.t("doctor.title_compat"),
        DiagnosticCheckId::TunInterface => i18n.t("doctor.title_tun"),
        DiagnosticCheckId::SystemProxy => i18n.t("doctor.title_proxy"),
        DiagnosticCheckId::RoutingState => i18n.t("doctor.title_routing"),
        DiagnosticCheckId::Ipv4Connectivity => i18n.t("doctor.title_ipv4"),
        DiagnosticCheckId::Ipv6Connectivity => i18n.t("doctor.title_ipv6"),
        DiagnosticCheckId::DnsLeaks => i18n.t("doctor.title_leaks"),
        DiagnosticCheckId::NetworkAdapterConflicts => i18n.t("doctor.title_adapters"),
        DiagnosticCheckId::RequiredPermissions => i18n.t("doctor.title_perms"),
        DiagnosticCheckId::LocalPortAvailability => i18n.t("doctor.title_ports"),
    }
}

pub fn start_telemetry_timer(ui: &MainWindow, bootstrap: &Arc<AppBootstrap>) -> Timer {
    let timer = Timer::default();
    let u = ui.as_weak();
    let b = Arc::clone(bootstrap);
    let last_telemetry: Rc<RefCell<Option<Instant>>> = Rc::new(RefCell::new(None));
    let last_android_notif: Rc<RefCell<Option<Instant>>> = Rc::new(RefCell::new(None));
    let last_log_count: Rc<RefCell<(usize, i32, String)>> =
        Rc::new(RefCell::new((0, -1, String::new())));
    let snack_tracker: Rc<RefCell<(String, Option<Instant>)>> =
        Rc::new(RefCell::new((String::new(), None)));

    #[cfg(target_os = "android")]
    let last_revoked_seq: Rc<RefCell<u64>> =
        Rc::new(RefCell::new(crate::android_jni::vpn_revoked_seq()));

    timer.start(TimerMode::Repeated, Duration::from_millis(250), move || {
        let Some(w) = u.upgrade() else { return };
        let st = R3xAppState::get(&w);

        // Handle external actions on Android (Widget / QS Tile / Notification Pause-Resume)
        #[cfg(target_os = "android")]
        {
            let cur_seq = crate::android_jni::vpn_revoked_seq();
            if cur_seq != *last_revoked_seq.borrow() {
                *last_revoked_seq.borrow_mut() = cur_seq;
                let cstate = b.engine.connection_state();
                if matches!(cstate, ConnectionState::Connected) || cstate.is_busy() {
                    let b_rev = Arc::clone(&b);
                    let u_rev = u.clone();
                    b.runtime.spawn(async move {
                        disconnect_active_tunnel(&b_rev, false).await;
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = u_rev.upgrade() {
                                sync_all_models(&w, &b_rev);
                            }
                        });
                    });
                }
            }
            if let Some(ext_act) = crate::android_jni::take_pending_external_action() {
                match ext_act.as_str() {
                    "connect" => {
                        if matches!(b.engine.connection_state(), ConnectionState::Disconnected) {
                            st.invoke_hero_action_clicked();
                        }
                    }
                    "disconnect" => {
                        let cs = b.engine.connection_state();
                        if matches!(cs, ConnectionState::Connected) || cs.is_busy() {
                            st.invoke_hero_action_clicked();
                        } else if b.vpn_paused.swap(false, Ordering::Release) {
                            push_android_state(&b);
                            sync_connection_and_telemetry_ui(&w, &b);
                        }
                    }
                    "toggle" => st.invoke_hero_action_clicked(),
                    "pause" | "resume" => st.invoke_pause_resume_clicked(),
                    _ => {}
                }
            }
        }

        // Adaptive cadence: honor PerformanceProfile when connected/active; back off when idle or backgrounded
        let connected_or_busy = {
            let cs = b.engine.connection_state();
            matches!(cs, ConnectionState::Connected) || cs.is_busy()
        };
        #[cfg(target_os = "android")]
        let in_fg = crate::android_jni::is_app_in_foreground();
        #[cfg(not(target_os = "android"))]
        let in_fg = true;

        let configured_ms = b.telemetry_interval_ms.load(Ordering::Acquire).max(250);
        let effective_ms = if !in_fg {
            5000
        } else if connected_or_busy || b.provisioning_active.load(Ordering::Acquire) {
            configured_ms
        } else {
            configured_ms.max(4000)
        };

        let run_telemetry = {
            let mut last = last_telemetry.borrow_mut();
            match *last {
                None => {
                    *last = Some(Instant::now());
                    true
                }
                Some(ts) if ts.elapsed() >= Duration::from_millis(effective_ms) => {
                    *last = Some(Instant::now());
                    true
                }
                Some(_) => false,
            }
        };
        if run_telemetry {
            sync_connection_and_telemetry_ui(&w, &b);
        }

        if connected_or_busy {
            let mut n_last = last_android_notif.borrow_mut();
            let should_push = n_last.is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
            if should_push {
                *n_last = Some(Instant::now());
                push_android_state(&b);
            }
        } else {
            *last_android_notif.borrow_mut() = None;
        }

        // Refresh logs ONLY when viewer is visible AND log count/tab/search changed
        let dtab = st.get_diagnostics_tab();
        if st.get_current_nav() == 5 && dtab >= 2 {
            let cur_len = b.logs.len(None);
            let cur_search = st.get_log_search().to_string();
            let mut prev = last_log_count.borrow_mut();
            if prev.0 != cur_len || prev.1 != dtab || prev.2 != cur_search {
                *prev = (cur_len, dtab, cur_search);
                sync_logs_to_ui(&w, &b);
            }
        }

        // Snackbar 4-second auto-dismiss
        let cur = st.get_snackbar_message().to_string();
        let mut tracker = snack_tracker.borrow_mut();
        if cur.is_empty() {
            tracker.0.clear();
            tracker.1 = None;
        } else if cur != tracker.0 {
            tracker.0 = cur;
            tracker.1 = Some(Instant::now());
        } else if tracker
            .1
            .is_some_and(|shown_at| shown_at.elapsed() >= Duration::from_secs(4))
        {
            st.set_snackbar_message("".into());
            tracker.0.clear();
            tracker.1 = None;
        }
    });
    timer
}

#[cfg(test)]
mod tests {
    use super::{clean_display_name, parse_android_tun_dns};

    #[test]
    fn clean_display_name_removes_flag_emoji_and_pipe_prefix() {
        assert_eq!(
            clean_display_name("\u{1F1F5}\u{1F1F1} | Варшава [XHTTP]"),
            "Варшава [XHTTP]"
        );
        assert_eq!(
            clean_display_name("\u{1F1E9}\u{1F1EA} - Франкфурт"),
            "Франкфурт"
        );
        assert_eq!(clean_display_name("Tokyo Edge"), "Tokyo Edge");
        assert_eq!(
            clean_display_name("\u{1F1F5}\u{1F1F1}"),
            "\u{1F1F5}\u{1F1F1}"
        );
    }

    #[test]
    fn parse_android_tun_dns_validates_ip_literals_and_falls_back_on_hostnames() {
        assert_eq!(parse_android_tun_dns("8.8.8.8"), "8.8.8.8");
        assert_eq!(parse_android_tun_dns("9.9.9.9:53"), "9.9.9.9");
        assert_eq!(
            parse_android_tun_dns("2606:4700:4700::1111"),
            "2606:4700:4700::1111"
        );
        assert_eq!(parse_android_tun_dns("dns.google"), "1.1.1.1");
        assert_eq!(
            parse_android_tun_dns("https://cloudflare-dns.com/dns-query"),
            "1.1.1.1"
        );
    }
}
