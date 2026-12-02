use super::common::{is_process_alive, write_secret_file};
use crate::manifests::find_manifest;
use crate::supervisor::{
    ProcessRegistry, SupervisedProcess, probe_tcp_ready, read_process_metrics,
};
use chrono::Utc;
use parking_lot::RwLock;
use r3x_domain::{
    ConnectionMode, CoreCapabilities, CoreId, CoreManifest, DnsConfig, DnsLeakProtectionMode,
    DnsMode, FlowType, LogEntry, Profile, ProtocolType, R3xError, RuleAction, RuleMatcher,
    SecurityConfig, SupportStatus, TransportConfig,
};
use r3x_engine::{
    BoxFuture, CoreAdapter, CoreConfigContext, CoreHealth, CoreStats, GeneratedCoreConfig,
    RunningCoreHandle,
};
use serde_json::{Value, json};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

pub struct SingBoxAdapter {
    manifest: CoreManifest,
    binary_path: RwLock<Option<PathBuf>>,
    processes: ProcessRegistry,
}

impl SingBoxAdapter {
    #[must_use]
    pub fn new(binary_path: Option<PathBuf>) -> Self {
        let manifest = find_manifest(CoreId::SingBox).unwrap_or_else(|| CoreManifest {
            id: CoreId::SingBox,
            name: "sing-box".to_owned(),
            version: "1.12.12".to_owned(),
            release_source: "https://github.com/SagerNet/sing-box/releases".to_owned(),
            license: "GPL-3.0-only".to_owned(),
            supported_platforms: Vec::new(),
            supported_archs: Vec::new(),
            checksums_sha256: Default::default(),
            signature_verification: "sha256".to_owned(),
            capabilities: CoreCapabilities {
                protocols: vec![
                    ProtocolType::Vless,
                    ProtocolType::Hysteria2,
                    ProtocolType::TuicV5,
                ],
                transports: vec!["TCP".to_owned(), "QUIC".to_owned()],
                supports_tls: true,
                supports_reality: true,
                supports_vision: true,
                supports_udp: true,
                supports_ipv6: true,
                supports_tun: true,
                supports_system_proxy: true,
                supports_routing: true,
                supports_stats: true,
                supports_dns: true,
            },
            limitations: Vec::new(),
            integration_type: r3x_domain::CoreIntegrationType::ExternalBinary,
            changelog_summary: None,
        });
        Self {
            manifest,
            binary_path: RwLock::new(binary_path),
            processes: ProcessRegistry::new(),
        }
    }

    pub fn set_binary_path(&self, path: Option<PathBuf>) {
        *self.binary_path.write() = path;
    }

    fn build_tls_object(profile: &Profile) -> Option<Value> {
        match &profile.security {
            SecurityConfig::None => None,
            SecurityConfig::Tls(t) => Some(json!({
                "enabled": true,
                "server_name": t.sni.clone().unwrap_or_else(|| profile.endpoint.host.clone()),
                "insecure": t.allow_insecure,
                "alpn": t.alpn,
                "utls": {
                    "enabled": t.fingerprint.is_some(),
                    "fingerprint": t.fingerprint.clone().unwrap_or_else(|| "chrome".to_owned()),
                }
            })),
            SecurityConfig::Reality(r) => Some(json!({
                "enabled": true,
                "server_name": r.sni,
                "reality": {
                    "enabled": true,
                    "public_key": r.public_key,
                    "short_id": r.short_id,
                },
                "utls": {
                    "enabled": true,
                    "fingerprint": r.fingerprint.clone().unwrap_or_else(|| "chrome".to_owned()),
                }
            })),
            _ => None,
        }
    }

    fn build_transport_object(profile: &Profile) -> Option<Value> {
        match &profile.transport {
            TransportConfig::WebSocket { path, host, .. } => Some(json!({
                "type": "ws",
                "path": path,
                "headers": host.as_ref().map(|h| json!({ "Host": h })).unwrap_or_else(|| json!({}))
            })),
            TransportConfig::Grpc { service_name, .. } => Some(json!({
                "type": "grpc",
                "service_name": service_name
            })),
            TransportConfig::HttpUpgrade { path, host } => Some(json!({
                "type": "httpupgrade",
                "path": path,
                "host": host
            })),
            TransportConfig::Http2 { path, hosts } => Some(json!({
                "type": "http",
                "path": path,
                "host": hosts
            })),
            _ => None,
        }
    }

    fn build_outbound(profile: &Profile) -> Result<Value, R3xError> {
        let secret = profile
            .auth
            .inline_secret
            .as_ref()
            .map(|s| s.expose().to_owned())
            .unwrap_or_default();

        let mut obj = match profile.protocol.protocol_type {
            ProtocolType::Vless => {
                let mut v = json!({
                    "type": "vless",
                    "tag": "proxy",
                    "server": profile.endpoint.host,
                    "server_port": profile.endpoint.port,
                    "uuid": secret,
                });
                if let Some(flow) = profile.flow {
                    v["flow"] = json!(match flow {
                        FlowType::XtlsRprxVision => "xtls-rprx-vision",
                        FlowType::XtlsRprxVisionUdp443 => "xtls-rprx-vision-udp443",
                    });
                }
                v
            }
            ProtocolType::Vmess => json!({
                "type": "vmess",
                "tag": "proxy",
                "server": profile.endpoint.host,
                "server_port": profile.endpoint.port,
                "uuid": secret,
                "security": profile.protocol.cipher.clone().unwrap_or_else(|| "auto".to_owned()),
                "alter_id": profile.protocol.alter_id.unwrap_or(0),
            }),
            ProtocolType::Trojan => json!({
                "type": "trojan",
                "tag": "proxy",
                "server": profile.endpoint.host,
                "server_port": profile.endpoint.port,
                "password": secret,
            }),
            ProtocolType::Shadowsocks | ProtocolType::Shadowsocks2022 => json!({
                "type": "shadowsocks",
                "tag": "proxy",
                "server": profile.endpoint.host,
                "server_port": profile.endpoint.port,
                "method": profile.protocol.cipher.clone().unwrap_or_else(|| "aes-256-gcm".to_owned()),
                "password": secret,
            }),
            ProtocolType::Hysteria2 => {
                let mut h = json!({
                    "type": "hysteria2",
                    "tag": "proxy",
                    "server": profile.endpoint.host,
                    "server_port": profile.endpoint.port,
                    "password": secret,
                });
                if let Some(up) = profile.options.up_mbps {
                    h["up_mbps"] = json!(up);
                }
                if let Some(dn) = profile.options.down_mbps {
                    h["down_mbps"] = json!(dn);
                }
                if let Some(obfs) = profile.protocol.protocol_params.get("obfs") {
                    h["obfs"] = json!({
                        "type": obfs,
                        "password": profile.auth.secondary_secret.as_ref().map(|s| s.expose()).unwrap_or_default()
                    });
                }
                h
            }
            ProtocolType::TuicV5 | ProtocolType::TuicV4 => json!({
                "type": "tuic",
                "tag": "proxy",
                "server": profile.endpoint.host,
                "server_port": profile.endpoint.port,
                "uuid": secret,
                "password": profile.auth.secondary_secret.as_ref().map(|s| s.expose()).unwrap_or_default(),
                "congestion_control": profile.options.congestion_control.clone().unwrap_or_else(|| "bbr".to_owned()),
            }),
            ProtocolType::AnyTls => json!({
                "type": "anytls",
                "tag": "proxy",
                "server": profile.endpoint.host,
                "server_port": profile.endpoint.port,
                "password": secret,
            }),
            ProtocolType::WireGuard => json!({
                "type": "wireguard",
                "tag": "proxy",
                "server": profile.endpoint.host,
                "server_port": profile.endpoint.port,
                "local_address": if profile.endpoint.local_addresses.is_empty() {
                    vec!["10.0.0.2/32".to_owned()]
                } else {
                    profile.endpoint.local_addresses.clone()
                },
                "private_key": secret,
                "peer_public_key": profile.auth.public_key.clone().unwrap_or_default(),
                "mtu": profile.protocol.mtu.unwrap_or(1408),
            }),
            ProtocolType::Socks5 => json!({
                "type": "socks",
                "tag": "proxy",
                "server": profile.endpoint.host,
                "server_port": profile.endpoint.port,
                "username": profile.auth.username,
                "password": if secret.is_empty() { Value::Null } else { json!(secret) }
            }),
            ProtocolType::Http | ProtocolType::Https => json!({
                "type": "http",
                "tag": "proxy",
                "server": profile.endpoint.host,
                "server_port": profile.endpoint.port,
                "username": profile.auth.username,
                "password": if secret.is_empty() { Value::Null } else { json!(secret) }
            }),
            other => {
                return Err(R3xError::CoreIncompatible {
                    core: "sing-box".to_owned(),
                    reason: format!("protocol {other:?} unsupported by sing-box adapter"),
                });
            }
        };

        if profile.protocol.protocol_type != ProtocolType::WireGuard {
            if let Some(tls) = Self::build_tls_object(profile) {
                obj["tls"] = tls;
            }
            if let Some(tr) = Self::build_transport_object(profile) {
                obj["transport"] = tr;
            }
        }
        Ok(obj)
    }

    fn parse_dns_host_port(raw: &str, default_port: u16) -> (String, u16) {
        let trimmed = raw
            .trim()
            .trim_start_matches("tls://")
            .trim_start_matches("quic://")
            .trim_start_matches("udp://");
        let without_path = trimmed.split('/').next().unwrap_or(trimmed);
        if let Ok(sock) = without_path.parse::<SocketAddr>() {
            return (sock.ip().to_string(), sock.port());
        }
        if let Ok(ip) = without_path.parse::<IpAddr>() {
            return (ip.to_string(), default_port);
        }
        if let Some((host, port_str)) = without_path.rsplit_once(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (host.trim_matches(&['[', ']'][..]).to_owned(), port);
        }
        (without_path.to_owned(), default_port)
    }

    fn bootstrap_dns_server(tag: &str, use_bridged_tun: bool) -> Value {
        if use_bridged_tun {
            json!({
                "type": "udp",
                "tag": tag,
                "server": "1.1.1.1",
                "server_port": 53
            })
        } else {
            json!({
                "type": "local",
                "tag": tag
            })
        }
    }

    fn build_dns_config(dns: &DnsConfig, use_bridged_tun: bool) -> (Value, &'static str) {
        let primary_raw = dns.primary.address.trim();
        let detour_proxy =
            !matches!(dns.leak_protection, DnsLeakProtectionMode::Off) || use_bridged_tun;
        let (mut dns_cfg, resolver_tag) = match dns.primary.mode {
            DnsMode::System => (
                json!({
                    "servers": [Self::bootstrap_dns_server("primary-dns", use_bridged_tun)]
                }),
                "primary-dns",
            ),
            DnsMode::Custom => {
                let (host, port) = Self::parse_dns_host_port(primary_raw, 53);
                let mut srv = json!({
                    "type": "udp",
                    "tag": "primary-dns",
                    "server": if host.is_empty() { "1.1.1.1".to_owned() } else { host.clone() },
                    "server_port": port
                });
                if detour_proxy {
                    srv["detour"] = json!("proxy");
                }
                if host.parse::<IpAddr>().is_err() && !host.is_empty() {
                    srv["domain_resolver"] = json!("dns-local");
                }
                (
                    json!({
                        "servers": [
                            srv,
                            Self::bootstrap_dns_server("dns-local", use_bridged_tun)
                        ]
                    }),
                    "dns-local",
                )
            }
            DnsMode::DoH => {
                let with_scheme =
                    if primary_raw.starts_with("http://") || primary_raw.starts_with("https://") {
                        primary_raw.to_owned()
                    } else {
                        format!("https://{primary_raw}")
                    };
                let (host, port, path) = match url::Url::parse(&with_scheme) {
                    Ok(u) => (
                        u.host_str().unwrap_or("1.1.1.1").to_owned(),
                        u.port().unwrap_or(443),
                        if u.path().is_empty() || u.path() == "/" {
                            "/dns-query".to_owned()
                        } else {
                            u.path().to_owned()
                        },
                    ),
                    Err(_) => ("1.1.1.1".to_owned(), 443, "/dns-query".to_owned()),
                };
                let mut srv = json!({
                    "type": "https",
                    "tag": "primary-dns",
                    "server": host,
                    "server_port": port,
                    "path": path
                });
                if detour_proxy {
                    srv["detour"] = json!("proxy");
                }
                if host.parse::<IpAddr>().is_err() {
                    srv["domain_resolver"] = json!("dns-local");
                }
                (
                    json!({
                        "servers": [
                            srv,
                            Self::bootstrap_dns_server("dns-local", use_bridged_tun)
                        ]
                    }),
                    "dns-local",
                )
            }
            DnsMode::DoT | DnsMode::DoQ => {
                let kind = if dns.primary.mode == DnsMode::DoT {
                    "tls"
                } else {
                    "quic"
                };
                let (host, port) = Self::parse_dns_host_port(primary_raw, 853);
                let mut srv = json!({
                    "type": kind,
                    "tag": "primary-dns",
                    "server": if host.is_empty() { "1.1.1.1".to_owned() } else { host.clone() },
                    "server_port": port
                });
                if detour_proxy {
                    srv["detour"] = json!("proxy");
                }
                if host.parse::<IpAddr>().is_err() && !host.is_empty() {
                    srv["domain_resolver"] = json!("dns-local");
                }
                (
                    json!({
                        "servers": [
                            srv,
                            Self::bootstrap_dns_server("dns-local", use_bridged_tun)
                        ]
                    }),
                    "dns-local",
                )
            }
        };

        if matches!(dns.leak_protection, DnsLeakProtectionMode::FakeIp) {
            if let Some(servers) = dns_cfg.get_mut("servers").and_then(Value::as_array_mut) {
                servers.push(json!({
                    "type": "fakeip",
                    "tag": "dns-fakeip",
                    "inet4_range": "198.18.0.0/15",
                    "inet6_range": "fc00::/18"
                }));
            }
            dns_cfg["rules"] = json!([
                {
                    "query_type": ["A", "AAAA"],
                    "server": "dns-fakeip"
                }
            ]);
        }

        (dns_cfg, resolver_tag)
    }

    fn build_route_rules(ctx: &CoreConfigContext) -> Vec<Value> {
        let mut rules = vec![
            json!({ "action": "sniff" }),
            json!({ "protocol": "dns", "action": "hijack-dns" }),
        ];
        for rule in &ctx.routing_rules {
            if !rule.enabled {
                continue;
            }
            let mut r = match rule.action {
                RuleAction::Proxy | RuleAction::SelectedProfile(_) => {
                    json!({ "outbound": "proxy" })
                }
                RuleAction::Direct => json!({ "outbound": "direct" }),
                RuleAction::Block => json!({ "action": "reject" }),
            };
            match &rule.matcher {
                RuleMatcher::Domain(d) => r["domain"] = json!([d]),
                RuleMatcher::DomainSuffix(d) => r["domain_suffix"] = json!([d]),
                RuleMatcher::DomainKeyword(d) => r["domain_keyword"] = json!([d]),
                RuleMatcher::Ip(ip) => r["ip_cidr"] = json!([ip]),
                RuleMatcher::Cidr(c) => r["ip_cidr"] = json!([c.to_string()]),
                RuleMatcher::Port(p) => r["port"] = json!([p]),
                RuleMatcher::Protocol(pr) => r["protocol"] = json!([pr]),
                RuleMatcher::ProcessName(pn) => r["process_name"] = json!([pn]),
                _ => continue,
            }
            rules.push(r);
        }
        rules
    }

    fn build_config_bundle(
        ctx: &CoreConfigContext,
        clash_secret: &str,
    ) -> Result<SingBoxConfigBundle, R3xError> {
        let listen_ip = if ctx.allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let use_bridged_tun = cfg!(target_os = "android") || ctx.tun_fd.is_some();
        let mut inbounds = Vec::new();
        let mut local_http = None;
        let mut local_socks = None;
        let mut tun_name = None;

        if matches!(
            ctx.mode,
            ConnectionMode::SystemProxy | ConnectionMode::Mixed
        ) || (use_bridged_tun && matches!(ctx.mode, ConnectionMode::Tun))
        {
            inbounds.push(json!({
                "type": "mixed",
                "tag": "mixed-in",
                "listen": listen_ip,
                "listen_port": ctx.mixed_port
            }));
            local_http = Some(ctx.mixed_port);
            local_socks = Some(ctx.mixed_port);
        }

        if matches!(ctx.mode, ConnectionMode::Tun | ConnectionMode::Mixed) {
            tun_name = Some(ctx.tun_interface_name.clone());
            if !use_bridged_tun {
                inbounds.push(json!({
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": ctx.tun_interface_name,
                    "address": if ctx.ipv6_enabled {
                        json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
                    } else {
                        json!(["172.19.0.1/30"])
                    },
                    "auto_route": true,
                    "strict_route": true,
                    "stack": "mixed"
                }));
            }
        }

        let (dns_cfg, resolver_tag) = Self::build_dns_config(&ctx.dns, use_bridged_tun);
        let clash_port = ctx.http_port.saturating_add(100);

        let cfg = json!({
            "log": { "level": "warn", "timestamp": true },
            "dns": dns_cfg,
            "inbounds": inbounds,
            "outbounds": [
                Self::build_outbound(&ctx.profile)?,
                { "type": "direct", "tag": "direct" }
            ],
            "route": {
                "rules": Self::build_route_rules(ctx),
                "final": "proxy",
                "auto_detect_interface": !use_bridged_tun,
                "default_domain_resolver": resolver_tag
            },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{clash_port}"),
                    "secret": clash_secret,
                    "access_control_allow_origin": ["http://127.0.0.1"],
                    "access_control_allow_private_network": false
                }
            }
        });

        let contents = serde_json::to_string_pretty(&cfg)
            .map_err(|e| R3xError::Storage(format!("serialize sing-box config: {e}")))?;
        Ok(SingBoxConfigBundle {
            contents,
            local_http,
            local_socks,
            tun_name,
            clash_port,
        })
    }

    /// Renders sing-box JSON config purely in memory with redacted runtime API secret.
    pub fn render_config_preview(ctx: &CoreConfigContext) -> Result<String, R3xError> {
        Ok(Self::build_config_bundle(ctx, "***REDACTED***")?.contents)
    }
}

struct SingBoxConfigBundle {
    contents: String,
    local_http: Option<u16>,
    local_socks: Option<u16>,
    tun_name: Option<String>,
    clash_port: u16,
}

impl CoreAdapter for SingBoxAdapter {
    fn id(&self) -> CoreId {
        CoreId::SingBox
    }

    fn version(&self) -> &str {
        &self.manifest.version
    }

    fn manifest(&self) -> CoreManifest {
        self.manifest.clone()
    }

    fn capabilities(&self) -> CoreCapabilities {
        self.manifest.capabilities.clone()
    }

    fn supports_profile(&self, profile: &Profile) -> SupportStatus {
        if self
            .manifest
            .capabilities
            .protocols
            .contains(&profile.protocol.protocol_type)
            && self
                .manifest
                .capabilities
                .supports_transport(&profile.transport)
        {
            SupportStatus::Supported
        } else {
            SupportStatus::Unsupported
        }
    }

    fn validate_profile(&self, profile: &Profile) -> Result<(), R3xError> {
        if profile.endpoint.host.trim().is_empty() || profile.endpoint.port == 0 {
            return Err(R3xError::Validation(
                "endpoint host and port must be non-empty".to_owned(),
            ));
        }
        Ok(())
    }

    fn generate_config<'a>(
        &'a self,
        ctx: &'a CoreConfigContext,
    ) -> BoxFuture<'a, Result<GeneratedCoreConfig, R3xError>> {
        Box::pin(async move {
            let clash_secret = r3x_security::generate_ipc_token();
            let bundle = Self::build_config_bundle(ctx, &clash_secret)?;

            let config_path = ctx.work_dir.join("sing-box.json");
            write_secret_file(&config_path, &bundle.contents)?;

            Ok(GeneratedCoreConfig {
                core_id: CoreId::SingBox,
                config_path,
                config_contents: bundle.contents,
                local_http_port: bundle.local_http,
                local_socks_port: bundle.local_socks,
                tun_interface_name: bundle.tun_name,
                api_endpoint: Some(format!("127.0.0.1:{}", bundle.clash_port)),
            })
        })
    }

    fn start<'a>(
        &'a self,
        config: &'a GeneratedCoreConfig,
        log_tx: mpsc::Sender<LogEntry>,
    ) -> BoxFuture<'a, Result<RunningCoreHandle, R3xError>> {
        Box::pin(async move {
            let binary = self
                .binary_path
                .read()
                .clone()
                .ok_or_else(|| R3xError::CoreNotInstalled("sing-box".to_owned()))?;
            let work_dir = config
                .config_path
                .parent()
                .unwrap_or(Path::new("."))
                .to_path_buf();
            let args = vec![
                "run".to_owned(),
                "-c".to_owned(),
                config.config_path.to_string_lossy().into_owned(),
            ];
            let proc_handle = Arc::new(SupervisedProcess::spawn(
                CoreId::SingBox,
                &binary,
                &args,
                &work_dir,
                log_tx,
            )?);
            let pid = proc_handle.pid;
            self.processes.insert(proc_handle);
            Ok(RunningCoreHandle {
                core_id: CoreId::SingBox,
                pid: Some(pid),
                work_dir,
                api_endpoint: config.api_endpoint.clone(),
                started_at: Utc::now(),
            })
        })
    }

    fn health_check<'a>(
        &'a self,
        handle: &'a RunningCoreHandle,
    ) -> BoxFuture<'a, Result<CoreHealth, R3xError>> {
        Box::pin(async move {
            let alive = handle
                .pid
                .and_then(|p| self.processes.get(p))
                .is_some_and(|p| p.is_alive());
            let api_ready = if alive {
                if let Some(ref ep) = handle.api_endpoint
                    && let Ok(addr) = ep.parse::<SocketAddr>()
                {
                    probe_tcp_ready(addr, Duration::from_millis(1200)).await
                } else {
                    false
                }
            } else {
                false
            };

            Ok(CoreHealth {
                process_alive: alive,
                control_api_reachable: api_ready,
                tunnel_ready: alive && api_ready,
                details: if alive && api_ready {
                    "sing-box control API reachable".to_owned()
                } else if !alive {
                    "sing-box process terminated".to_owned()
                } else {
                    "sing-box control API unreachable".to_owned()
                },
            })
        })
    }

    fn is_process_alive(&self, handle: &RunningCoreHandle) -> Option<bool> {
        is_process_alive(&self.processes, handle)
    }

    fn collect_stats<'a>(
        &'a self,
        handle: &'a RunningCoreHandle,
    ) -> BoxFuture<'a, Result<CoreStats, R3xError>> {
        Box::pin(async move {
            let (cpu, rss) = handle.pid.map(read_process_metrics).unwrap_or((None, None));
            Ok(CoreStats {
                core_cpu_pct: cpu,
                core_rss_bytes: rss,
                ..CoreStats::default()
            })
        })
    }

    fn stop<'a>(&'a self, handle: RunningCoreHandle) -> BoxFuture<'a, Result<(), R3xError>> {
        Box::pin(async move {
            if let Some(pid) = handle.pid
                && let Some(proc_handle) = self.processes.remove(pid)
            {
                proc_handle.terminate().await?;
            }
            Ok(())
        })
    }

    fn cleanup<'a>(&'a self, work_dir: &'a Path) -> BoxFuture<'a, Result<(), R3xError>> {
        Box::pin(async move {
            let cfg = work_dir.join("sing-box.json");
            if cfg.exists() {
                let _ = fs::remove_file(&cfg);
            }
            if work_dir.exists() {
                let _ = fs::remove_dir_all(work_dir);
            }
            Ok(())
        })
    }
}
