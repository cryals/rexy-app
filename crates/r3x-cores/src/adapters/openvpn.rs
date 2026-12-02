use super::common::{
    check_health_with_optional_endpoint, cleanup_runtime_dir, collect_pid_stats,
    ensure_private_dir, is_process_alive, reject_control_chars, resolve_manifest,
    spawn_process_with_args, stop_process_handle, validate_basic_endpoint, write_secret_file,
};
use crate::supervisor::ProcessRegistry;
use parking_lot::RwLock;
use r3x_domain::{
    CoreCapabilities, CoreId, CoreManifest, LogEntry, Profile, ProtocolType, R3xError,
    SupportStatus,
};
use r3x_engine::{
    BoxFuture, CoreAdapter, CoreConfigContext, CoreHealth, CoreStats, GeneratedCoreConfig,
    RunningCoreHandle,
};
use std::fs;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;

/// Invokes user-installed `openvpn` CLI out-of-process (`GPL-2.0-only` isolation: zero linking).
pub struct OpenVpnAdapter {
    manifest: CoreManifest,
    binary_path: RwLock<Option<PathBuf>>,
    processes: ProcessRegistry,
}

impl OpenVpnAdapter {
    #[must_use]
    pub fn new(binary_path: Option<PathBuf>) -> Self {
        Self {
            manifest: resolve_manifest(CoreId::OpenVpn, "OpenVPN", "GPL-2.0-only"),
            binary_path: RwLock::new(binary_path),
            processes: ProcessRegistry::new(),
        }
    }

    pub fn set_binary_path(&self, path: Option<PathBuf>) {
        *self.binary_path.write() = path;
    }

    fn sanitize_ovpn_raw(raw_ovpn: &str) -> Result<String, R3xError> {
        const ALLOWED: &[&str] = &[
            "client",
            "dev",
            "proto",
            "remote",
            "resolv-retry",
            "nobind",
            "persist-key",
            "persist-tun",
            "cipher",
            "data-ciphers",
            "data-ciphers-fallback",
            "auth",
            "verb",
            "remote-cert-tls",
            "key-direction",
            "compress",
            "comp-lzo",
            "tls-client",
            "reneg-sec",
            "sndbuf",
            "rcvbuf",
            "mute",
            "auth-nocache",
            "redirect-gateway",
            "dhcp-option",
            "pull",
            "nobind",
            "float",
            "explicit-exit-notify",
            "mtu-disc",
            "tun-mtu",
            "mssfix",
            "fragment",
            "verify-x509-name",
            "tls-version-min",
            "tls-cipher",
        ];
        const INLINE_BLOCKS: &[&str] = &[
            "ca",
            "cert",
            "key",
            "tls-auth",
            "tls-crypt",
            "tls-crypt-v2",
            "extra-certs",
        ];

        let mut clean_lines = Vec::new();
        let mut active_block: Option<&str> = None;
        for line in raw_ovpn.lines() {
            let trimmed = line.trim();
            if trimmed.contains('\0') {
                return Err(R3xError::SecurityViolation(
                    "OpenVPN config contains NUL byte".to_owned(),
                ));
            }
            if let Some(block) = active_block {
                let end_tag = format!("</{block}>");
                if trimmed == end_tag {
                    active_block = None;
                }
                clean_lines.push(trimmed.to_owned());
                continue;
            }
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if let Some(tag) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
                let lower = tag.to_ascii_lowercase();
                if let Some(&allowed_blk) = INLINE_BLOCKS.iter().find(|&&b| b == lower) {
                    active_block = Some(allowed_blk);
                    clean_lines.push(format!("<{allowed_blk}>"));
                    continue;
                }
                return Err(R3xError::SecurityViolation(format!(
                    "OpenVPN inline block '<{tag}>' is not permitted"
                )));
            }
            let mut parts = trimmed.split_whitespace();
            let Some(directive) = parts.next() else {
                continue;
            };
            let dir_lower = directive.to_ascii_lowercase();
            if dir_lower == "auth-user-pass" {
                if parts.next().is_some() {
                    return Err(R3xError::SecurityViolation(
                        "OpenVPN auth-user-pass cannot reference local paths".to_owned(),
                    ));
                }
                clean_lines.push("auth-user-pass".to_owned());
                continue;
            }
            if !ALLOWED.contains(&dir_lower.as_str()) {
                return Err(R3xError::SecurityViolation(format!(
                    "OpenVPN directive '{directive}' is not permitted in R3X"
                )));
            }
            clean_lines.push(trimmed.to_owned());
        }
        if active_block.is_some() {
            return Err(R3xError::Validation(
                "unterminated inline block in OpenVPN configuration".to_owned(),
            ));
        }
        clean_lines.push(String::new());
        Ok(clean_lines.join("\n"))
    }

    fn render_ovpn(ctx: &CoreConfigContext) -> Result<(String, Option<String>), R3xError> {
        let p = &ctx.profile;
        reject_control_chars("OpenVPN host", &p.endpoint.host)?;
        let auth_file_contents = match (&p.auth.username, &p.auth.inline_secret) {
            (Some(u), Some(s)) if !u.trim().is_empty() && !s.is_empty() => {
                reject_control_chars("OpenVPN username", u)?;
                reject_control_chars("OpenVPN password", s.expose())?;
                Some(format!("{u}\n{}\n", s.expose()))
            }
            _ => None,
        };

        if let Some(raw_ovpn) = p.options.raw_extra.get("ovpn_raw")
            && !raw_ovpn.trim().is_empty()
        {
            let mut sanitized = Self::sanitize_ovpn_raw(raw_ovpn)?;
            if auth_file_contents.is_some() && !sanitized.contains("auth-user-pass auth.txt") {
                sanitized.push_str("auth-user-pass auth.txt\n");
            }
            return Ok((sanitized, auth_file_contents));
        }

        let proto = match p.protocol.protocol_type {
            ProtocolType::OpenVpnTcp => "tcp-client",
            _ => "udp",
        };
        let cipher = p.protocol.cipher.as_deref().unwrap_or("AES-256-GCM");
        reject_control_chars("OpenVPN cipher", cipher)?;
        let mut lines = vec![
            "client".to_owned(),
            "dev tun".to_owned(),
            format!("proto {proto}"),
            format!("remote {} {}", p.endpoint.host.trim(), p.endpoint.port),
            "resolv-retry infinite".to_owned(),
            "nobind".to_owned(),
            "persist-key".to_owned(),
            "persist-tun".to_owned(),
            format!("data-ciphers {cipher}"),
            "verb 3".to_owned(),
        ];
        if auth_file_contents.is_some() {
            lines.push("auth-user-pass auth.txt".to_owned());
        }
        lines.push(String::new());
        Ok((lines.join("\n"), auth_file_contents))
    }
}

impl CoreAdapter for OpenVpnAdapter {
    fn id(&self) -> CoreId {
        CoreId::OpenVpn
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
        match profile.protocol.protocol_type {
            ProtocolType::OpenVpnUdp | ProtocolType::OpenVpnTcp => SupportStatus::Supported,
            ProtocolType::OpenVpnCloak => SupportStatus::Experimental,
            _ => SupportStatus::Unsupported,
        }
    }

    fn validate_profile(&self, profile: &Profile) -> Result<(), R3xError> {
        validate_basic_endpoint(profile, "OpenVPN")?;
        if !matches!(
            profile.protocol.protocol_type,
            ProtocolType::OpenVpnUdp | ProtocolType::OpenVpnTcp | ProtocolType::OpenVpnCloak
        ) {
            return Err(R3xError::Validation(
                "OpenVPN adapter supports only OpenVPN profiles".to_owned(),
            ));
        }
        Ok(())
    }

    fn generate_config<'a>(
        &'a self,
        ctx: &'a CoreConfigContext,
    ) -> BoxFuture<'a, Result<GeneratedCoreConfig, R3xError>> {
        Box::pin(async move {
            self.validate_profile(&ctx.profile)?;
            ensure_private_dir(&ctx.work_dir)?;
            let (ovpn, auth_opt) = Self::render_ovpn(ctx)?;
            if let Some(auth_txt) = auth_opt {
                let auth_path = ctx.work_dir.join("auth.txt");
                write_secret_file(&auth_path, auth_txt)?;
            }
            let config_path = ctx.work_dir.join("client.ovpn");
            write_secret_file(&config_path, &ovpn)?;
            Ok(GeneratedCoreConfig {
                core_id: CoreId::OpenVpn,
                config_path,
                config_contents: ovpn,
                local_http_port: None,
                local_socks_port: None,
                tun_interface_name: Some(ctx.tun_interface_name.clone()),
                api_endpoint: None,
            })
        })
    }

    fn start<'a>(
        &'a self,
        config: &'a GeneratedCoreConfig,
        log_tx: mpsc::Sender<LogEntry>,
    ) -> BoxFuture<'a, Result<RunningCoreHandle, R3xError>> {
        Box::pin(async move {
            let work_dir = config
                .config_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let args = vec![
                "--config".to_owned(),
                config.config_path.display().to_string(),
                "--script-security".to_owned(),
                "1".to_owned(),
                "--verb".to_owned(),
                "3".to_owned(),
            ];
            spawn_process_with_args(
                CoreId::OpenVpn,
                &self.binary_path,
                &self.processes,
                work_dir,
                args,
                None,
                log_tx,
            )
        })
    }

    fn health_check<'a>(
        &'a self,
        handle: &'a RunningCoreHandle,
    ) -> BoxFuture<'a, Result<CoreHealth, R3xError>> {
        Box::pin(async move {
            Ok(
                check_health_with_optional_endpoint("OpenVPN", &self.processes, handle, false)
                    .await,
            )
        })
    }

    fn is_process_alive(&self, handle: &RunningCoreHandle) -> Option<bool> {
        is_process_alive(&self.processes, handle)
    }

    fn collect_stats<'a>(
        &'a self,
        handle: &'a RunningCoreHandle,
    ) -> BoxFuture<'a, Result<CoreStats, R3xError>> {
        Box::pin(async move { Ok(collect_pid_stats(handle)) })
    }

    fn stop<'a>(&'a self, handle: RunningCoreHandle) -> BoxFuture<'a, Result<(), R3xError>> {
        Box::pin(async move { stop_process_handle(&self.processes, handle).await })
    }

    fn cleanup<'a>(&'a self, work_dir: &'a Path) -> BoxFuture<'a, Result<(), R3xError>> {
        Box::pin(async move {
            let auth_file = work_dir.join("auth.txt");
            if auth_file.exists() {
                let _ = fs::remove_file(&auth_file);
            }
            cleanup_runtime_dir(work_dir);
            Ok(())
        })
    }
}
