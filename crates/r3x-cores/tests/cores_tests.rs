use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use r3x_cores::{
    AmneziaWgAdapter, BrookAdapter, CoreManager, ExternalCliVpnAdapter, Hysteria2Adapter,
    JuicityAdapter, MieruAdapter, MihomoAdapter, NaiveProxyAdapter, OpenVpnAdapter,
    ShadowsocksRustAdapter, SingBoxAdapter, SupervisedProcess, TorAdapter, V2FlyAdapter,
    WireGuardAdapter, XrayAdapter, create_all_adapters, default_core_manifests, probe_tcp_ready,
    select_release_asset_name,
};
use r3x_domain::{
    AmneziaWgObfuscation, AuthConfig, ConnectionMode, CoreId, CorePreference, CpuArch, DnsConfig,
    Endpoint, LogEntry, Platform, Profile, ProfileOptions, ProfileSource, ProtocolConfig,
    ProtocolType, RealitySettings, RedactedSecret, RoutingRule, RuleAction, RuleMatcher,
    SecurityConfig, TransportConfig,
};
use r3x_engine::{CoreAdapter, CoreConfigContext};
use r3x_security::compute_sha256_bytes;
use serde_json::Value;
use std::fs::File;
use std::io::Write;
use std::net::TcpListener;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::mpsc;
use uuid::Uuid;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn sample_ctx(profile: Profile, mode: ConnectionMode, dir: &std::path::Path) -> CoreConfigContext {
    CoreConfigContext {
        profile,
        mode,
        dns: DnsConfig::default(),
        routing_rules: vec![RoutingRule {
            id: Uuid::new_v4(),
            name: "Bypass CN".to_owned(),
            enabled: true,
            priority: 1,
            group: "default".to_owned(),
            matcher: RuleMatcher::GeoIp("private".to_owned()),
            action: RuleAction::Direct,
        }],
        work_dir: dir.to_path_buf(),
        mixed_port: 10808,
        socks_port: 10809,
        http_port: 10810,
        ipv6_enabled: false,
        allow_lan: false,
        tun_interface_name: "r3x-tun0".to_owned(),
        tun_fd: None,
    }
}

fn sample_vless_reality() -> Profile {
    let now = Utc::now();
    Profile {
        id: Uuid::new_v4(),
        name: "DE Reality".to_owned(),
        custom_name: None,
        source: ProfileSource::Manual,
        protocol: ProtocolConfig::simple(ProtocolType::Vless),
        transport: TransportConfig::Xhttp {
            path: "/xhttp".to_owned(),
            host: Some("cdn.example.invalid".to_owned()),
            mode: Some("auto".to_owned()),
        },
        security: SecurityConfig::Reality(RealitySettings {
            sni: "cdn.example.invalid".to_owned(),
            public_key: "pubkey".to_owned(),
            short_id: "1234".to_owned(),
            spider_x: None,
            fingerprint: Some("chrome".to_owned()),
        }),
        flow: Some(r3x_domain::FlowType::XtlsRprxVision),
        endpoint: Endpoint {
            host: "203.0.113.10".to_owned(),
            port: 443,
            local_addresses: vec![],
            dns_servers: vec![],
        },
        auth: AuthConfig {
            inline_secret: Some(RedactedSecret::new("11111111-1111-1111-1111-111111111111")),
            ..Default::default()
        },
        options: ProfileOptions::default(),
        core_preference: CorePreference::Auto,
        favorite: false,
        country_code: Some("DE".to_owned()),
        city: Some("Frankfurt".to_owned()),
        latency_ms: Some(24),
        created_at: now,
        updated_at: now,
    }
}

fn sample_profile(
    protocol_type: ProtocolType,
    transport: TransportConfig,
    security: SecurityConfig,
) -> Profile {
    let mut p = sample_vless_reality();
    p.name = format!("{protocol_type:?} Test");
    p.protocol = ProtocolConfig::simple(protocol_type);
    p.transport = transport;
    p.security = security;
    p.flow = None;
    p
}

#[test]
fn all_14_core_manifests_parse_cleanly() {
    let manifests = default_core_manifests().expect("manifests");
    assert_eq!(manifests.len(), 14);
    assert!(manifests.iter().any(|m| m.id == CoreId::Xray));
    assert!(manifests.iter().any(|m| m.id == CoreId::SingBox));
    assert!(manifests.iter().any(|m| m.id == CoreId::Mihomo));
}

#[tokio::test]
async fn xray_singbox_and_mihomo_generate_valid_configs_and_cleanup() {
    let dir = tempdir().expect("tempdir");
    let vless = sample_vless_reality();

    let xray = XrayAdapter::new(None);
    let xcfg = xray
        .generate_config(&sample_ctx(
            vless.clone(),
            ConnectionMode::SystemProxy,
            dir.path(),
        ))
        .await
        .expect("xray config");
    let xjson: Value = serde_json::from_str(&xcfg.config_contents).expect("valid xray json");
    assert_eq!(xjson["outbounds"][0]["protocol"], "vless");
    assert_eq!(xjson["outbounds"][0]["streamSettings"]["network"], "xhttp");
    assert_eq!(
        xjson["outbounds"][0]["streamSettings"]["security"],
        "reality"
    );

    let mut hy2 = vless.clone();
    hy2.protocol = ProtocolConfig::simple(ProtocolType::Hysteria2);
    hy2.transport = TransportConfig::Quic {
        security: Some("tls".to_owned()),
        header_type: None,
    };
    hy2.security = SecurityConfig::None;
    hy2.flow = None;

    let sb = SingBoxAdapter::new(None);
    let scfg = sb
        .generate_config(&sample_ctx(hy2.clone(), ConnectionMode::Tun, dir.path()))
        .await
        .expect("sing-box config");
    let sjson: Value = serde_json::from_str(&scfg.config_contents).expect("valid sb json");
    assert_eq!(sjson["inbounds"][0]["type"], "tun");
    assert_eq!(sjson["outbounds"][0]["type"], "hysteria2");

    let mihomo = MihomoAdapter::new(None);
    let mcfg = mihomo
        .generate_config(&sample_ctx(hy2, ConnectionMode::Mixed, dir.path()))
        .await
        .expect("mihomo config");
    let myaml: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&mcfg.config_contents).expect("valid mihomo yaml");
    assert_eq!(myaml["proxies"][0]["type"], "hysteria2");
    assert_eq!(myaml["tun"]["enable"], true);

    xray.cleanup(dir.path()).await.expect("cleanup");
    assert!(!dir.path().exists());
}

#[test]
fn core_manager_installs_verifies_rolls_back_and_uninstalls() {
    let dir = tempdir().expect("tempdir");
    let mgr = CoreManager::new(dir.path().join("cores"), None);
    let bin_name = CoreManager::binary_filename(CoreId::Xray);

    let zip_v1 = dir.path().join("xray-v1.zip");
    {
        let f = File::create(&zip_v1).expect("zip1");
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file(bin_name, zip::write::SimpleFileOptions::default())
            .expect("entry1");
        zw.write_all(b"xray-binary-v1").expect("w1");
        zw.finish().expect("fin1");
    }
    let sha1 = compute_sha256_bytes(&std::fs::read(&zip_v1).expect("read1"));

    // Reject mismatched checksum
    assert!(
        mgr.install_from_archive(CoreId::Xray, "1.0.0", &zip_v1, &"f".repeat(64))
            .is_err()
    );

    let r1 = mgr
        .install_from_archive(CoreId::Xray, "1.0.0", &zip_v1, &sha1)
        .expect("install v1");
    assert_eq!(r1.version, "1.0.0");

    let zip_v2 = dir.path().join("xray-v2.zip");
    {
        let f = File::create(&zip_v2).expect("zip2");
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file(bin_name, zip::write::SimpleFileOptions::default())
            .expect("entry2");
        zw.write_all(b"xray-binary-v2").expect("w2");
        zw.finish().expect("fin2");
    }
    let sha2 = compute_sha256_bytes(&std::fs::read(&zip_v2).expect("read2"));
    let r2 = mgr
        .install_from_archive(CoreId::Xray, "2.0.0", &zip_v2, &sha2)
        .expect("install v2");
    assert_eq!(r2.version, "2.0.0");
    assert!(mgr.verify_installed_binary(CoreId::Xray).is_ok());

    let rolled = mgr.rollback(CoreId::Xray).expect("rollback");
    assert_eq!(rolled.version, "1.0.0");

    mgr.uninstall(CoreId::Xray).expect("uninstall");
    assert!(mgr.discover_installed().is_empty());
}

#[tokio::test]
async fn supervised_process_spawns_real_listener_streams_logs_and_terminates() {
    let probe_listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral");
    let port = probe_listener.local_addr().expect("addr").port();
    drop(probe_listener);

    let dir = tempdir().expect("tempdir");
    let (tx, mut rx) = mpsc::channel::<LogEntry>(32);

    // Real cross-platform Python TCP server subprocess simulating a bound proxy core inbound.
    let script = format!(
        "import socket, sys; s=socket.socket(); s.bind(('127.0.0.1', {port})); s.listen(1); print('READY_ON_{port}', flush=True); s.accept()"
    );
    let args = vec!["-c".to_owned(), script];
    let proc_handle = SupervisedProcess::spawn(
        CoreId::Xray,
        std::path::Path::new("python"),
        &args,
        dir.path(),
        tx,
    )
    .expect("spawn real python socket listener");

    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    assert!(probe_tcp_ready(addr, Duration::from_secs(3)).await);
    assert!(proc_handle.is_alive());

    let log_entry = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("log timeout")
        .expect("log entry");
    assert!(log_entry.message.contains("READY_ON_"));

    proc_handle.terminate().await.expect("terminate");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!proc_handle.is_alive());
}

#[tokio::test]
async fn extended_core_adapters_generate_valid_configs_for_all_protocols() {
    let dir = tempdir().expect("tempdir");
    let mgr = CoreManager::new(dir.path().join("cores"), None);
    let all = create_all_adapters(&mgr);
    assert_eq!(all.len(), 19);

    let hy2_prof = sample_profile(
        ProtocolType::Hysteria2,
        TransportConfig::Quic {
            security: None,
            header_type: None,
        },
        SecurityConfig::None,
    );
    let hy2 = Hysteria2Adapter::new(None);
    let hy2_cfg = hy2
        .generate_config(&sample_ctx(
            hy2_prof,
            ConnectionMode::SystemProxy,
            &dir.path().join("hy2"),
        ))
        .await
        .expect("hy2 cfg");
    assert!(hy2_cfg.config_contents.contains("socks5:"));

    let mut awg_prof = sample_profile(
        ProtocolType::AmneziaWg,
        TransportConfig::UdpRaw,
        SecurityConfig::AmneziaWg(AmneziaWgObfuscation {
            version: "1.5".to_owned(),
            jc: 5,
            jmin: 40,
            jmax: 80,
            s1: 12,
            s2: 24,
            s3: None,
            s4: None,
            h1: 1001,
            h2: 1002,
            h3: 1003,
            h4: 1004,
            special_junk: vec!["<b 0xdeadbeef>".to_owned()],
        }),
    );
    awg_prof.auth.public_key = Some("PeerPubKey123456".to_owned());
    let awg = AmneziaWgAdapter::amneziawg(None);
    let awg_cfg = awg
        .generate_config(&sample_ctx(
            awg_prof.clone(),
            ConnectionMode::Tun,
            &dir.path().join("awg"),
        ))
        .await
        .expect("awg cfg");
    assert!(awg_cfg.config_contents.contains("Jc = 5"));
    assert!(awg_cfg.config_contents.contains("H1 = 1001"));
    assert!(awg_cfg.config_contents.contains("I1 = <b 0xdeadbeef>"));

    let mut wg_prof = sample_profile(
        ProtocolType::WireGuard,
        TransportConfig::UdpRaw,
        SecurityConfig::NoiseWg,
    );
    wg_prof.auth.public_key = Some("PeerPubKey123456".to_owned());
    let wg = WireGuardAdapter::wireguard(None);
    assert!(wg.supports_profile(&wg_prof).is_runnable());
    let wg_cfg = wg
        .generate_config(&sample_ctx(
            wg_prof,
            ConnectionMode::Tun,
            &dir.path().join("wg"),
        ))
        .await
        .expect("wg cfg");
    assert!(wg_cfg.config_contents.contains("[Interface]"));

    let naive = NaiveProxyAdapter::new(None);
    let n_prof = sample_profile(
        ProtocolType::NaiveProxy,
        TransportConfig::Http2 {
            path: "/".to_owned(),
            hosts: vec![],
        },
        SecurityConfig::None,
    );
    let n_cfg = naive
        .generate_config(&sample_ctx(
            n_prof,
            ConnectionMode::SystemProxy,
            &dir.path().join("naive"),
        ))
        .await
        .expect("naive");
    assert!(n_cfg.config_contents.contains("socks://"));

    let mieru = MieruAdapter::new(None);
    let m_prof = sample_profile(
        ProtocolType::Mieru,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    let m_cfg = mieru
        .generate_config(&sample_ctx(
            m_prof,
            ConnectionMode::SystemProxy,
            &dir.path().join("mieru"),
        ))
        .await
        .expect("mieru");
    assert!(m_cfg.config_contents.contains("activeProfile"));

    let ovpn = OpenVpnAdapter::new(None);
    let o_prof = sample_profile(
        ProtocolType::OpenVpnUdp,
        TransportConfig::UdpRaw,
        SecurityConfig::None,
    );
    let o_cfg = ovpn
        .generate_config(&sample_ctx(
            o_prof,
            ConnectionMode::Tun,
            &dir.path().join("ovpn"),
        ))
        .await
        .expect("ovpn");
    assert!(o_cfg.config_contents.contains("dev tun"));

    let ss_rust = ShadowsocksRustAdapter::new(None);
    let ss_prof = sample_profile(
        ProtocolType::Shadowsocks2022,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    assert!(
        ss_rust
            .generate_config(&sample_ctx(
                ss_prof,
                ConnectionMode::SystemProxy,
                &dir.path().join("ss")
            ))
            .await
            .is_ok()
    );

    let v2 = V2FlyAdapter::new(None);
    let v_prof = sample_profile(
        ProtocolType::Vless,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    assert!(v2.supports_profile(&v_prof).is_runnable());

    let ju = JuicityAdapter::new(None);
    let j_prof = sample_profile(
        ProtocolType::Juicity,
        TransportConfig::Quic {
            security: None,
            header_type: None,
        },
        SecurityConfig::None,
    );
    assert!(
        ju.generate_config(&sample_ctx(
            j_prof,
            ConnectionMode::SystemProxy,
            &dir.path().join("juicity")
        ))
        .await
        .is_ok()
    );

    let br = BrookAdapter::new(None);
    let b_prof = sample_profile(
        ProtocolType::Brook,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    assert!(
        br.generate_config(&sample_ctx(
            b_prof,
            ConnectionMode::SystemProxy,
            &dir.path().join("brook")
        ))
        .await
        .is_ok()
    );

    let mut t_prof = sample_profile(
        ProtocolType::Socks5,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    t_prof
        .options
        .raw_extra
        .insert("tor".to_owned(), "true".to_owned());
    let tor = TorAdapter::new(None);
    assert!(tor.supports_profile(&t_prof).is_runnable());
    let tor_cfg = tor
        .generate_config(&sample_ctx(
            t_prof,
            ConnectionMode::SystemProxy,
            &dir.path().join("tor"),
        ))
        .await
        .expect("tor");
    assert!(tor_cfg.config_contents.contains("SocksPort"));

    let oc = ExternalCliVpnAdapter::openconnect(None);
    let oc_prof = sample_profile(
        ProtocolType::OpenConnect,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    assert!(
        oc.generate_config(&sample_ctx(
            oc_prof,
            ConnectionMode::Tun,
            &dir.path().join("oc")
        ))
        .await
        .is_ok()
    );
}

#[test]
fn release_asset_selector_picks_expected_platform_assets() {
    let xray_assets = vec![
        "Xray-windows-64.zip".to_owned(),
        "Xray-windows-64.zip.dgst".to_owned(),
        "Xray-linux-64.zip".to_owned(),
        "Xray-android-arm64-v8a.zip".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(
            CoreId::Xray,
            Platform::Windows,
            CpuArch::X86_64,
            &xray_assets
        )
        .as_deref(),
        Some("Xray-windows-64.zip")
    );
    assert_eq!(
        select_release_asset_name(CoreId::Xray, Platform::Linux, CpuArch::X86_64, &xray_assets)
            .as_deref(),
        Some("Xray-linux-64.zip")
    );
    assert_eq!(
        select_release_asset_name(
            CoreId::Xray,
            Platform::Android,
            CpuArch::Aarch64,
            &xray_assets
        )
        .as_deref(),
        Some("Xray-android-arm64-v8a.zip")
    );

    let sing_assets = vec![
        "sing-box-1.12.12-windows-amd64.zip".to_owned(),
        "sing-box-1.12.12-linux-amd64.tar.gz".to_owned(),
        "sing-box-1.12.12-android-arm64.tar.gz".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(
            CoreId::SingBox,
            Platform::Windows,
            CpuArch::X86_64,
            &sing_assets
        )
        .as_deref(),
        Some("sing-box-1.12.12-windows-amd64.zip")
    );
    assert_eq!(
        select_release_asset_name(
            CoreId::SingBox,
            Platform::Linux,
            CpuArch::X86_64,
            &sing_assets
        )
        .as_deref(),
        Some("sing-box-1.12.12-linux-amd64.tar.gz")
    );
    assert_eq!(
        select_release_asset_name(
            CoreId::SingBox,
            Platform::Android,
            CpuArch::Aarch64,
            &sing_assets
        )
        .as_deref(),
        Some("sing-box-1.12.12-android-arm64.tar.gz")
    );

    let mihomo_assets = vec![
        "mihomo-windows-amd64-compatible-v1.19.12.zip".to_owned(),
        "mihomo-windows-amd64-legacy-v1.19.12.zip".to_owned(),
        "mihomo-windows-amd64-v1.19.12.zip".to_owned(),
        "mihomo-windows-amd64-v1.19.12.zip.sha256".to_owned(),
        "mihomo-linux-amd64-v1.19.12.gz".to_owned(),
        "mihomo-android-arm64-v1.19.12.gz".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(
            CoreId::Mihomo,
            Platform::Windows,
            CpuArch::X86_64,
            &mihomo_assets
        )
        .as_deref(),
        Some("mihomo-windows-amd64-v1.19.12.zip")
    );
    assert_eq!(
        select_release_asset_name(
            CoreId::Mihomo,
            Platform::Linux,
            CpuArch::X86_64,
            &mihomo_assets
        )
        .as_deref(),
        Some("mihomo-linux-amd64-v1.19.12.gz")
    );
    assert_eq!(
        select_release_asset_name(
            CoreId::Mihomo,
            Platform::Android,
            CpuArch::Aarch64,
            &mihomo_assets
        )
        .as_deref(),
        Some("mihomo-android-arm64-v1.19.12.gz")
    );

    let hy2_assets = vec![
        "hysteria-windows-amd64.exe".to_owned(),
        "hysteria-linux-amd64".to_owned(),
        "hysteria-android-arm64".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(
            CoreId::Hysteria2,
            Platform::Windows,
            CpuArch::X86_64,
            &hy2_assets
        )
        .as_deref(),
        Some("hysteria-windows-amd64.exe")
    );
    assert_eq!(
        select_release_asset_name(
            CoreId::Hysteria2,
            Platform::Android,
            CpuArch::Aarch64,
            &hy2_assets
        )
        .as_deref(),
        Some("hysteria-android-arm64")
    );
}

#[test]
fn core_manager_installs_from_local_raw_zip_and_gzip() {
    let dir = tempdir().expect("tempdir");
    let mgr = CoreManager::new(dir.path().join("cores"), None);
    let staging = dir.path().join("staging");
    std::fs::create_dir_all(&staging).expect("staging");

    // 1. Raw binary
    let raw_src = staging.join("custom-hysteria");
    std::fs::write(&raw_src, b"dummy-hysteria2-binary-payload").expect("write raw");
    let raw_rec = mgr
        .install_from_local_file(CoreId::Hysteria2, "2.6.2", &raw_src)
        .expect("install raw");
    assert!(raw_rec.binary_path.is_file());
    assert!(mgr.discover_installed().contains_key(&CoreId::Hysteria2));

    // 2. ZIP archive
    let zip_path = staging.join("Xray-bundle.zip");
    {
        let file = File::create(&zip_path).expect("zip create");
        let mut writer = ZipWriter::new(file);
        #[cfg(target_os = "windows")]
        let entry = "xray.exe";
        #[cfg(not(target_os = "windows"))]
        let entry = "xray";
        writer
            .start_file(entry, SimpleFileOptions::default())
            .expect("start file");
        writer
            .write_all(b"dummy-xray-binary-payload")
            .expect("write zip");
        writer.finish().expect("finish zip");
    }
    let zip_rec = mgr
        .install_from_local_file(CoreId::Xray, "26.2.6", &zip_path)
        .expect("install zip");
    assert!(zip_rec.binary_path.is_file());
    assert!(mgr.discover_installed().contains_key(&CoreId::Xray));

    // 3. Single-file .gz archive
    let gz_path = staging.join("mihomo.gz");
    {
        let file = File::create(&gz_path).expect("gz create");
        let mut enc = GzEncoder::new(file, Compression::default());
        enc.write_all(b"dummy-mihomo-binary-payload")
            .expect("write gz");
        enc.finish().expect("finish gz");
    }
    let gz_rec = mgr
        .install_from_local_file(CoreId::Mihomo, "1.19.12", &gz_path)
        .expect("install gz");
    assert!(gz_rec.binary_path.is_file());
    assert!(mgr.discover_installed().contains_key(&CoreId::Mihomo));

    // Uninstall removes active installation
    mgr.uninstall(CoreId::Xray).expect("uninstall xray");
    assert!(!mgr.discover_installed().contains_key(&CoreId::Xray));
}

#[test]
fn core_manager_discovers_and_verifies_bundled_cores_with_user_override() {
    let dir = tempdir().expect("tempdir");
    let bundled_dir = dir.path().join("bundled");
    std::fs::create_dir_all(&bundled_dir).expect("create bundled dir");

    let bundled_xray = bundled_dir.join(CoreManager::binary_filename(CoreId::Xray));
    let bundled_singbox = bundled_dir.join(CoreManager::binary_filename(CoreId::SingBox));
    std::fs::write(&bundled_xray, b"bundled-xray-binary").expect("write bundled xray");
    std::fs::write(&bundled_singbox, b"bundled-singbox-binary").expect("write bundled singbox");

    let mgr = CoreManager::new(dir.path().join("cores"), None)
        .with_bundled_dir(Some(bundled_dir.clone()));

    let installed = mgr.discover_installed();
    let xray = installed
        .get(&CoreId::Xray)
        .expect("bundled xray discovered");
    assert!(xray.is_bundled);
    assert_eq!(xray.binary_path, bundled_xray);

    let singbox = installed
        .get(&CoreId::SingBox)
        .expect("bundled singbox discovered");
    assert!(singbox.is_bundled);
    assert_eq!(singbox.binary_path, bundled_singbox);

    assert_eq!(
        mgr.verify_installed_binary(CoreId::Xray)
            .expect("verify bundled xray"),
        bundled_xray
    );

    // User-installed update overrides bundled binary
    let override_src = dir.path().join("xray-override.bin");
    std::fs::write(&override_src, b"user-override-xray-v99").expect("write override");
    let override_rec = mgr
        .install_from_local_file(CoreId::Xray, "99.0.0", &override_src)
        .expect("install override");
    assert!(!override_rec.is_bundled);
    assert_eq!(override_rec.version, "99.0.0");

    let after_override = mgr.discover_installed();
    let active_xray = after_override.get(&CoreId::Xray).expect("override xray");
    assert!(!active_xray.is_bundled);
    assert_eq!(active_xray.version, "99.0.0");
    assert_ne!(active_xray.binary_path, bundled_xray);

    // Uninstalling user override reverts cleanly back to bundled binary
    mgr.uninstall(CoreId::Xray).expect("uninstall override");
    let reverted = mgr.discover_installed();
    let fallback_xray = reverted.get(&CoreId::Xray).expect("fallback to bundled");
    assert!(fallback_xray.is_bundled);
    assert_eq!(fallback_xray.binary_path, bundled_xray);
}

#[test]
fn strip_ansi_codes_strips_escape_sequences() {
    assert_eq!(
        r3x_cores::strip_ansi_codes("\x1b[32mINFO\x1b[0m [0000] started cleanly\r"),
        "INFO [0000] started cleanly"
    );
    assert_eq!(r3x_cores::strip_ansi_codes("plain text"), "plain text");
}

#[tokio::test]
async fn singbox_1_14_schema_uses_typed_dns_and_route_actions() {
    use r3x_domain::{DnsMode, DnsResolver};

    let dir = tempdir().expect("tempdir");
    let sb = SingBoxAdapter::new(None);
    let mut hy2 = sample_profile(
        ProtocolType::Hysteria2,
        TransportConfig::Quic {
            security: Some("tls".to_owned()),
            header_type: None,
        },
        SecurityConfig::None,
    );
    hy2.protocol = ProtocolConfig::simple(ProtocolType::Hysteria2);

    for (mode, addr, expected_type, expected_resolver) in [
        (DnsMode::System, "", "local", "primary-dns"),
        (DnsMode::Custom, "1.1.1.1", "udp", "dns-local"),
        (
            DnsMode::DoH,
            "https://dns.google/dns-query",
            "https",
            "dns-local",
        ),
        (DnsMode::DoT, "tls://9.9.9.9", "tls", "dns-local"),
        (
            DnsMode::DoQ,
            "quic://dns.adguard-dns.com",
            "quic",
            "dns-local",
        ),
    ] {
        let mut ctx = sample_ctx(hy2.clone(), ConnectionMode::Tun, dir.path());
        ctx.dns.primary = DnsResolver {
            tag: "primary".to_owned(),
            mode,
            address: addr.to_owned(),
            bootstrap_ip: None,
        };
        let gen_cfg = sb.generate_config(&ctx).await.expect("generate sing-box");
        let parsed: Value = serde_json::from_str(&gen_cfg.config_contents).expect("valid json");

        assert_eq!(parsed["dns"]["servers"][0]["type"], expected_type);
        assert!(parsed["dns"].get("strategy").is_none());
        assert_eq!(
            parsed["route"]["default_domain_resolver"],
            expected_resolver
        );
        let rules = parsed["route"]["rules"].as_array().expect("route rules");
        assert!(rules.iter().any(|r| r["action"] == "sniff"));
        assert!(rules.iter().any(|r| r["action"] == "hijack-dns"));
        let outbounds = parsed["outbounds"].as_array().expect("outbounds");
        assert!(!outbounds.iter().any(|o| o["type"] == "block"));
        let inbounds = parsed["inbounds"].as_array().expect("inbounds");
        assert!(inbounds.iter().all(|i| i.get("file_descriptor").is_none()));
        assert!(inbounds.iter().all(|i| i.get("sniff").is_none()));
        assert_eq!(parsed["route"]["auto_detect_interface"], true);
    }

    let mut fd_ctx = sample_ctx(hy2, ConnectionMode::Tun, dir.path());
    fd_ctx.tun_fd = Some(42);
    fd_ctx.dns.primary = DnsResolver {
        tag: "primary".to_owned(),
        mode: DnsMode::System,
        address: String::new(),
        bootstrap_ip: None,
    };
    let bridged = sb.generate_config(&fd_ctx).await.expect("bridged config");
    assert_eq!(bridged.local_socks_port, Some(fd_ctx.mixed_port));
    let bridged_json: Value = serde_json::from_str(&bridged.config_contents).expect("json");
    let bridged_inbounds = bridged_json["inbounds"].as_array().expect("inbounds");
    assert_eq!(bridged_inbounds.len(), 1);
    assert_eq!(bridged_inbounds[0]["type"], "mixed");

    let mut fakeip_ctx = fd_ctx;
    fakeip_ctx.dns.leak_protection = r3x_domain::DnsLeakProtectionMode::FakeIp;
    let fakeip_preview =
        SingBoxAdapter::render_config_preview(&fakeip_ctx).expect("fakeip preview");
    let fakeip_json: Value = serde_json::from_str(&fakeip_preview).expect("json");
    let dns_servers = fakeip_json["dns"]["servers"]
        .as_array()
        .expect("dns servers");
    assert!(dns_servers.iter().any(|s| s["type"] == "fakeip"));
    assert_eq!(fakeip_json["dns"]["rules"][0]["server"], "dns-fakeip");
    assert_eq!(bridged_inbounds[0]["type"], "mixed");
    assert!(bridged_inbounds.iter().all(|i| i["type"] != "tun"));
    assert_eq!(bridged_json["route"]["auto_detect_interface"], false);
    assert_eq!(bridged_json["dns"]["servers"][0]["type"], "udp");
    assert_eq!(bridged_json["dns"]["servers"][0]["server"], "1.1.1.1");
    let bridged_dns = bridged_json["dns"]["servers"]
        .as_array()
        .expect("dns servers");
    assert!(bridged_dns.iter().all(|s| s["type"] != "local"));
}

#[test]
fn downloader_supports_all_9_cores_digests_and_security_checks() {
    use r3x_cores::downloader::{
        extract_sha256_from_digest_text, normalize_release_version, parse_api_sha256_digest,
        validate_allowed_download_url,
    };

    assert_eq!(normalize_release_version("app/v2.14.0"), "2.14.0");
    assert_eq!(normalize_release_version("v26.11.9"), "26.11.9");

    // 1. Hysteria2 skips -avx when non-avx exists
    let hy2 = vec![
        "hysteria-windows-amd64-avx.exe".to_owned(),
        "hysteria-windows-amd64.exe".to_owned(),
        "hashes.txt".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(CoreId::Hysteria2, Platform::Windows, CpuArch::X86_64, &hy2)
            .as_deref(),
        Some("hysteria-windows-amd64.exe")
    );

    // 2. Mihomo skips go12x / legacy variants
    let mihomo = vec![
        "mihomo-windows-amd64-go120-v1.19.34.zip".to_owned(),
        "mihomo-windows-amd64-v1.19.34.zip".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(CoreId::Mihomo, Platform::Windows, CpuArch::X86_64, &mihomo)
            .as_deref(),
        Some("mihomo-windows-amd64-v1.19.34.zip")
    );

    // 3. Mieru, ShadowsocksRust, V2Fly, Juicity, Brook
    let mieru = vec![
        "mieru_3.40.0_windows_amd64.zip".to_owned(),
        "mieru_3.40.0_windows_amd64.zip.sha256.txt".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(CoreId::Mieru, Platform::Windows, CpuArch::X86_64, &mieru)
            .as_deref(),
        Some("mieru_3.40.0_windows_amd64.zip")
    );

    let ss = vec![
        "shadowsocks-v1.25.0.x86_64-pc-windows-msvc.zip".to_owned(),
        "shadowsocks-v1.25.0.x86_64-pc-windows-msvc.zip.sha256".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(
            CoreId::ShadowsocksRust,
            Platform::Windows,
            CpuArch::X86_64,
            &ss
        )
        .as_deref(),
        Some("shadowsocks-v1.25.0.x86_64-pc-windows-msvc.zip")
    );

    let v2 = vec![
        "v2ray-windows-64.zip".to_owned(),
        "v2ray-windows-64.zip.dgst".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(CoreId::V2Fly, Platform::Windows, CpuArch::X86_64, &v2)
            .as_deref(),
        Some("v2ray-windows-64.zip")
    );

    let juicity = vec![
        "juicity-linux-amd64.zip".to_owned(),
        "juicity-linux-amd64.zip.dgst".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(CoreId::Juicity, Platform::Linux, CpuArch::X86_64, &juicity)
            .as_deref(),
        Some("juicity-linux-amd64.zip")
    );

    let brook = vec![
        "brook_windows_amd64.exe".to_owned(),
        "brook_linux_amd64".to_owned(),
        "Brook.apk".to_owned(),
    ];
    assert_eq!(
        select_release_asset_name(CoreId::Brook, Platform::Windows, CpuArch::X86_64, &brook)
            .as_deref(),
        Some("brook_windows_amd64.exe")
    );
    assert_eq!(
        select_release_asset_name(CoreId::Brook, Platform::Android, CpuArch::Aarch64, &brook),
        None
    );

    // Digest extraction formats + GitHub API digest + URL check
    let sample_hex = "a".repeat(64);
    assert_eq!(
        extract_sha256_from_digest_text(
            &format!("SHA256= {sample_hex}\n"),
            "Xray-windows-64.zip",
            true
        )
        .as_deref(),
        Some(sample_hex.as_str())
    );
    assert_eq!(
        extract_sha256_from_digest_text(
            &format!("{sample_hex}  hysteria-windows-amd64.exe\n"),
            "hysteria-windows-amd64.exe",
            false
        )
        .as_deref(),
        Some(sample_hex.as_str())
    );
    assert_eq!(
        extract_sha256_from_digest_text(&sample_hex, "mieru.zip", true).as_deref(),
        Some(sample_hex.as_str())
    );
    assert_eq!(
        parse_api_sha256_digest(Some(&format!("sha256:{}", sample_hex.to_uppercase()))).as_deref(),
        Some(sample_hex.as_str())
    );
    assert!(validate_allowed_download_url("https://github.com/XTLS/Xray-core/releases").is_ok());
    assert!(validate_allowed_download_url("http://github.com/foo").is_err());
    assert!(validate_allowed_download_url("https://evil.example/payload.zip").is_err());
}

#[test]
fn core_manager_enforces_path_containment_and_prunes_old_versions() {
    let dir = tempdir().expect("tempdir");
    let cores_dir = dir.path().join("cores");
    let mgr = CoreManager::new(cores_dir.clone(), None);

    // Install v1 -> v2 -> v3 and confirm v1 directory is pruned while previous (v2) remains
    let src = dir.path().join("dummy.bin");
    std::fs::write(&src, b"v1-binary").expect("write v1");
    mgr.install_from_local_file(CoreId::Hysteria2, "1.0.0", &src)
        .expect("v1");
    std::fs::write(&src, b"v2-binary").expect("write v2");
    mgr.install_from_local_file(CoreId::Hysteria2, "2.0.0", &src)
        .expect("v2");
    std::fs::write(&src, b"v3-binary").expect("write v3");
    mgr.install_from_local_file(CoreId::Hysteria2, "3.0.0", &src)
        .expect("v3");

    let hy2_root = cores_dir.join("hysteria2");
    assert!(!hy2_root.join("1.0.0").exists());
    assert!(hy2_root.join("2.0.0").exists());
    assert!(hy2_root.join("3.0.0").exists());

    // Tampered active.json pointing outside cores_dir must be rejected
    let outside_bin = dir.path().join("outside-evil.exe");
    std::fs::write(&outside_bin, b"evil").expect("outside");
    let mut tampered: r3x_cores::ActiveCoreRecord =
        serde_json::from_str(&std::fs::read_to_string(hy2_root.join("active.json")).unwrap())
            .unwrap();
    tampered.binary_path = outside_bin;
    std::fs::write(
        hy2_root.join("active.json"),
        serde_json::to_string_pretty(&tampered).unwrap(),
    )
    .unwrap();
    mgr.invalidate_cache();
    assert!(mgr.verify_installed_binary(CoreId::Hysteria2).is_err());
}

#[tokio::test]
async fn adapters_reject_directive_and_cli_injection_and_authenticate_clash_apis() {
    let dir = tempdir().expect("tempdir");

    // 1. Tor rejects newline + ClientTransportPlugin directive
    let tor = TorAdapter::new(None);
    let mut tor_prof = sample_profile(
        ProtocolType::Shadowsocks,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    tor_prof
        .options
        .raw_extra
        .insert("tor".to_owned(), "true".to_owned());
    tor_prof.options.raw_extra.insert(
        "bridge".to_owned(),
        "obfs4 198.51.100.1:443\nClientTransportPlugin obfs4 exec /tmp/pwn".to_owned(),
    );
    assert!(
        tor.generate_config(&sample_ctx(
            tor_prof,
            ConnectionMode::SystemProxy,
            &dir.path().join("tor")
        ))
        .await
        .is_err()
    );

    // 2. OpenVPN rejects dangerous plugin directives in ovpn_raw
    let ovpn = OpenVpnAdapter::new(None);
    let mut ovpn_prof = sample_profile(
        ProtocolType::OpenVpnTcp,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    ovpn_prof.options.raw_extra.insert(
        "ovpn_raw".to_owned(),
        "client\nproto tcp\nremote 198.51.100.1 1194\nplugin /tmp/evil.so\n".to_owned(),
    );
    assert!(
        ovpn.generate_config(&sample_ctx(
            ovpn_prof,
            ConnectionMode::Tun,
            &dir.path().join("ovpn")
        ))
        .await
        .is_err()
    );

    // 3. WireGuard rejects newline/control chars
    let wg = WireGuardAdapter::wireguard(None);
    let mut wg_prof = sample_profile(
        ProtocolType::WireGuard,
        TransportConfig::UdpRaw,
        SecurityConfig::None,
    );
    wg_prof.auth.inline_secret = Some(RedactedSecret::new("key\nPostUp = id".to_owned()));
    wg_prof.auth.public_key = Some("pub".to_owned());
    assert!(
        wg.generate_config(&sample_ctx(
            wg_prof,
            ConnectionMode::Tun,
            &dir.path().join("wg")
        ))
        .await
        .is_err()
    );

    // 4. ExternalCliVpn rejects leading '-' flag injection
    let ssh_tun = ExternalCliVpnAdapter::openssh_tun(None);
    let mut ssh_prof = sample_profile(
        ProtocolType::OpenSshTun,
        TransportConfig::RawTcp { header_type: None },
        SecurityConfig::None,
    );
    ssh_prof.endpoint.host = "-oProxyCommand=calc".to_owned();
    assert!(
        ssh_tun
            .generate_config(&sample_ctx(
                ssh_prof,
                ConnectionMode::Tun,
                &dir.path().join("ssh")
            ))
            .await
            .is_err()
    );

    // 5. NaiveProxy URL-encodes '@' in password safely
    let naive = NaiveProxyAdapter::new(None);
    let mut naive_prof = sample_profile(
        ProtocolType::NaiveProxy,
        TransportConfig::Http3,
        SecurityConfig::None,
    );
    naive_prof.auth.username = Some("user".to_owned());
    naive_prof.auth.inline_secret = Some(RedactedSecret::new("p@ss#word".to_owned()));
    let naive_cfg = naive
        .generate_config(&sample_ctx(
            naive_prof,
            ConnectionMode::SystemProxy,
            &dir.path().join("naive"),
        ))
        .await
        .expect("naive cfg");
    let naive_json: Value = serde_json::from_str(&naive_cfg.config_contents).expect("json");
    assert_eq!(
        naive_json["proxy"].as_str(),
        Some("quic://user:p%40ss%23word@203.0.113.10:443")
    );

    // 6. Mihomo rejects commas inside routing rules & emits bearer secret
    let mihomo = MihomoAdapter::new(None);
    let mut mihomo_ctx = sample_ctx(
        sample_profile(
            ProtocolType::Vless,
            TransportConfig::RawTcp { header_type: None },
            SecurityConfig::None,
        ),
        ConnectionMode::SystemProxy,
        &dir.path().join("mihomo"),
    );
    mihomo_ctx.routing_rules.push(RoutingRule {
        id: Uuid::new_v4(),
        name: "bad".to_owned(),
        enabled: true,
        priority: 5,
        group: "sec".to_owned(),
        matcher: RuleMatcher::Domain("bad.example,DIRECT".to_owned()),
        action: RuleAction::Block,
    });
    assert!(mihomo.generate_config(&mihomo_ctx).await.is_err());

    mihomo_ctx.routing_rules.pop();
    let mihomo_ok = mihomo
        .generate_config(&mihomo_ctx)
        .await
        .expect("valid mihomo");
    assert!(mihomo_ok.config_contents.contains("secret:"));

    // 7. sing-box includes clash_api bearer secret & localhost CORS
    let sb = SingBoxAdapter::new(None);
    let sb_cfg = sb
        .generate_config(&sample_ctx(
            sample_profile(
                ProtocolType::Vless,
                TransportConfig::RawTcp { header_type: None },
                SecurityConfig::None,
            ),
            ConnectionMode::SystemProxy,
            &dir.path().join("sb"),
        ))
        .await
        .expect("sb cfg");
    let sb_json: Value = serde_json::from_str(&sb_cfg.config_contents).expect("json");
    let secret = sb_json["experimental"]["clash_api"]["secret"]
        .as_str()
        .unwrap_or("");
    assert!(!secret.is_empty());
}
