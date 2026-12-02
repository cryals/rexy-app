use crate::manifests::find_manifest;
use crate::supervisor::{
    ProcessRegistry, SupervisedProcess, probe_tcp_ready, read_process_metrics,
};
use chrono::Utc;
use parking_lot::RwLock;
use r3x_domain::{
    CoreCapabilities, CoreId, CoreIntegrationType, CoreManifest, LogEntry, Profile, R3xError,
};
use r3x_engine::{CoreHealth, CoreStats, RunningCoreHandle};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

pub(crate) fn resolve_manifest(id: CoreId, default_name: &str, license: &str) -> CoreManifest {
    find_manifest(id).unwrap_or_else(|| CoreManifest {
        id,
        name: default_name.to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        release_source: "https://github.com/cryals/rexy-app".to_owned(),
        license: license.to_owned(),
        supported_platforms: Vec::new(),
        supported_archs: Vec::new(),
        checksums_sha256: BTreeMap::new(),
        signature_verification: "sha256".to_owned(),
        capabilities: CoreCapabilities {
            protocols: Vec::new(),
            transports: Vec::new(),
            supports_tls: false,
            supports_reality: false,
            supports_vision: false,
            supports_udp: false,
            supports_ipv6: false,
            supports_tun: false,
            supports_system_proxy: false,
            supports_routing: false,
            supports_stats: false,
            supports_dns: false,
        },
        limitations: Vec::new(),
        integration_type: CoreIntegrationType::ExternalBinary,
        changelog_summary: None,
    })
}

pub(crate) fn reject_control_chars(label: &str, value: &str) -> Result<(), R3xError> {
    if value
        .chars()
        .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_control())
    {
        return Err(R3xError::SecurityViolation(format!(
            "{label} contains forbidden control or newline characters"
        )));
    }
    Ok(())
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), R3xError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

pub(crate) fn write_secret_file(path: &Path, contents: impl AsRef<[u8]>) -> Result<(), R3xError> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    file.write_all(contents.as_ref())?;
    Ok(())
}

pub(crate) fn validate_basic_endpoint(profile: &Profile, core_label: &str) -> Result<(), R3xError> {
    if profile.endpoint.port == 0 {
        return Err(R3xError::Validation(format!(
            "{core_label} profile '{}' missing valid server port",
            profile.effective_name()
        )));
    }
    r3x_security::validate_strict_hostname_or_ip(&profile.endpoint.host)?;
    Ok(())
}

pub(crate) fn spawn_process_with_args(
    core_id: CoreId,
    binary_slot: &RwLock<Option<PathBuf>>,
    processes: &ProcessRegistry,
    work_dir: PathBuf,
    args: Vec<String>,
    api_endpoint: Option<String>,
    log_tx: mpsc::Sender<LogEntry>,
) -> Result<RunningCoreHandle, R3xError> {
    let binary = binary_slot
        .read()
        .clone()
        .ok_or_else(|| R3xError::CoreNotInstalled(core_id.to_string()))?;
    if !binary.exists() {
        return Err(R3xError::CoreNotInstalled(format!(
            "{} binary not found at {}",
            core_id.display_name(),
            binary.display()
        )));
    }
    let proc_handle = Arc::new(SupervisedProcess::spawn(
        core_id, &binary, &args, &work_dir, log_tx,
    )?);
    let pid = proc_handle.pid;
    processes.insert(proc_handle);
    Ok(RunningCoreHandle {
        core_id,
        pid: Some(pid),
        work_dir,
        api_endpoint,
        started_at: Utc::now(),
    })
}

pub(crate) async fn check_health_with_optional_endpoint(
    core_label: &str,
    processes: &ProcessRegistry,
    handle: &RunningCoreHandle,
    require_endpoint: bool,
) -> CoreHealth {
    let alive = handle
        .pid
        .and_then(|p| processes.get(p))
        .is_some_and(|p| p.is_alive());
    let endpoint_ready = if !alive {
        false
    } else if !require_endpoint {
        true
    } else if let Some(ref ep) = handle.api_endpoint
        && let Ok(addr) = ep.parse::<SocketAddr>()
    {
        probe_tcp_ready(addr, Duration::from_millis(1200)).await
    } else {
        false
    };

    CoreHealth {
        process_alive: alive,
        control_api_reachable: endpoint_ready,
        tunnel_ready: alive && endpoint_ready,
        details: if alive && endpoint_ready {
            format!("{core_label} process active and accepting connections")
        } else if !alive {
            format!("{core_label} process terminated")
        } else {
            format!(
                "{core_label} inbound unreachable at {}",
                handle.api_endpoint.as_deref().unwrap_or("unknown")
            )
        },
    }
}

pub(crate) fn is_process_alive(
    processes: &ProcessRegistry,
    handle: &RunningCoreHandle,
) -> Option<bool> {
    Some(
        handle
            .pid
            .and_then(|p| processes.get(p))
            .is_some_and(|p| p.is_alive()),
    )
}

pub(crate) fn collect_pid_stats(handle: &RunningCoreHandle) -> CoreStats {
    let (cpu, rss) = handle.pid.map(read_process_metrics).unwrap_or((None, None));
    CoreStats {
        core_cpu_pct: cpu,
        core_rss_bytes: rss,
        ..CoreStats::default()
    }
}

pub(crate) async fn stop_process_handle(
    processes: &ProcessRegistry,
    handle: RunningCoreHandle,
) -> Result<(), R3xError> {
    if let Some(pid) = handle.pid
        && let Some(proc_handle) = processes.remove(pid)
    {
        proc_handle.terminate().await?;
    }
    Ok(())
}

pub(crate) fn cleanup_runtime_dir(work_dir: &Path) {
    if work_dir.exists() {
        let _ = fs::remove_dir_all(work_dir);
    }
}
