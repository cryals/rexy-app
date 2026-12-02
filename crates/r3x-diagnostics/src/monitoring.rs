use chrono::{Duration as ChronoDuration, Utc};
use parking_lot::RwLock;
use r3x_domain::{
    LatencySample, Profile, ProtocolType, R3xError, ResourceSample, RingBuffer, SecurityConfig,
    TimeRange, TrafficSample, TransportConfig,
};
use rustls::pki_types::ServerName;
use std::fmt::Write as _;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio_rustls::TlsConnector;

struct TelemetryState {
    traffic: RingBuffer<TrafficSample>,
    latency: RingBuffer<LatencySample>,
    resources: RingBuffer<ResourceSample>,
    paused: bool,
    sys: Option<System>,
    #[cfg(target_os = "android")]
    android_cpu_prev: std::collections::HashMap<u32, (u64, Instant)>,
}

pub struct TelemetryHub {
    state: RwLock<TelemetryState>,
}

impl Default for TelemetryHub {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryHub {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RwLock::new(TelemetryState {
                traffic: RingBuffer::new(3600),
                latency: RingBuffer::new(600),
                resources: RingBuffer::new(600),
                paused: false,
                sys: System::new().ok(),
                #[cfg(target_os = "android")]
                android_cpu_prev: std::collections::HashMap::new(),
            }),
        }
    }

    pub fn set_paused(&self, paused: bool) {
        self.state.write().paused = paused;
    }

    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.state.read().paused
    }

    pub fn clear(&self) {
        let mut guard = self.state.write();
        guard.traffic.clear();
        guard.latency.clear();
        guard.resources.clear();
    }

    pub fn record_traffic(&self, sample: TrafficSample) {
        let mut guard = self.state.write();
        if !guard.paused {
            guard.traffic.push(sample);
        }
    }

    pub fn record_latency(&self, sample: LatencySample) {
        let mut guard = self.state.write();
        if !guard.paused {
            guard.latency.push(sample);
        }
    }

    #[must_use]
    pub fn sample_resources(&self, core_pid: Option<u32>) -> ResourceSample {
        let mut guard = self.state.write();
        let ui_pid = Pid::from_u32(std::process::id());
        let target_core_pid = core_pid.filter(|&p| p > 0).map(Pid::from_u32);

        let mut pids = vec![ui_pid];
        if let Some(cp) = target_core_pid {
            pids.push(cp);
        }

        let logical_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f32)
            .unwrap_or(1.0)
            .max(1.0);

        let st = &mut *guard;
        let (ui_cpu_pct, ui_rss_bytes, core_cpu_pct, core_rss_bytes) = if let Some(ref mut sys) =
            st.sys
        {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&pids),
                true,
                ProcessRefreshKind::nothing().with_cpu().with_memory(),
            );
            #[cfg(target_os = "android")]
            let (u_cpu, c_cpu) = {
                prune_stale_android_pids(&mut st.android_cpu_prev, &pids);
                (
                    sample_android_proc_cpu_pct(
                        &mut st.android_cpu_prev,
                        ui_pid.as_u32(),
                        logical_cpus,
                    ),
                    target_core_pid.and_then(|cp| {
                        sample_android_proc_cpu_pct(
                            &mut st.android_cpu_prev,
                            cp.as_u32(),
                            logical_cpus,
                        )
                    }),
                )
            };
            #[cfg(not(target_os = "android"))]
            let (u_cpu, c_cpu) = (
                sys.process(ui_pid)
                    .map(|p| (p.cpu_usage() / logical_cpus).clamp(0.0, 100.0)),
                target_core_pid
                    .and_then(|cp| sys.process(cp))
                    .map(|p| (p.cpu_usage() / logical_cpus).clamp(0.0, 100.0)),
            );
            let u_rss = sys.process(ui_pid).map(|p| p.memory());
            let c_rss = target_core_pid
                .and_then(|cp| sys.process(cp))
                .map(|p| p.memory());
            (u_cpu, u_rss, c_cpu, c_rss)
        } else {
            #[cfg(target_os = "android")]
            {
                prune_stale_android_pids(&mut st.android_cpu_prev, &pids);
                let u_cpu = sample_android_proc_cpu_pct(
                    &mut st.android_cpu_prev,
                    ui_pid.as_u32(),
                    logical_cpus,
                );
                let c_cpu = target_core_pid.and_then(|cp| {
                    sample_android_proc_cpu_pct(&mut st.android_cpu_prev, cp.as_u32(), logical_cpus)
                });
                (u_cpu, None, c_cpu, None)
            }
            #[cfg(not(target_os = "android"))]
            {
                (None, None, None, None)
            }
        };

        let sample = ResourceSample {
            timestamp: Utc::now(),
            ui_cpu_pct,
            core_cpu_pct,
            ui_rss_bytes,
            core_rss_bytes,
        };
        if !guard.paused {
            guard.resources.push(sample.clone());
        }
        sample
    }

    #[must_use]
    pub fn traffic_for_range(&self, range: TimeRange) -> Vec<TrafficSample> {
        let guard = self.state.read();
        let cutoff = Utc::now() - ChronoDuration::seconds(range.seconds() as i64);
        guard
            .traffic
            .iter()
            .filter(|s| s.timestamp >= cutoff)
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn latest_resources(&self) -> Option<ResourceSample> {
        self.state.read().resources.latest().cloned()
    }

    #[must_use]
    pub fn latest_latency(&self) -> Option<LatencySample> {
        self.state.read().latency.latest().cloned()
    }

    #[must_use]
    pub fn traffic_len(&self) -> usize {
        self.state.read().traffic.len()
    }
}

pub async fn measure_tcp_latency(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<u32, R3xError> {
    if host.trim().is_empty() || port == 0 {
        return Err(R3xError::Validation(
            "invalid host or port for TCP latency probe".to_owned(),
        ));
    }
    let target = format!("{}:{port}", host.trim());
    let start = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(&target)).await {
        Ok(Ok(_)) => {
            let ms = start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            Ok(ms.max(1))
        }
        Ok(Err(e)) => Err(R3xError::Network(format!(
            "TCP latency probe to {target} failed: {e}"
        ))),
        Err(_) => Err(R3xError::Timeout(timeout.as_millis() as u64)),
    }
}

fn validate_ping_host(host: &str) -> Result<String, R3xError> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.starts_with('-')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(R3xError::Validation(
            "invalid host for ICMP latency probe".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

#[must_use]
pub fn parse_ping_rtt_ms(output: &str) -> Option<u32> {
    let lower = output.to_lowercase();
    for line in lower.lines() {
        for marker in ["time<", "время<"] {
            if let Some(idx) = line.find(marker) {
                let rest = &line[idx + marker.len()..];
                let num_str: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if let Ok(v) = num_str.parse::<f64>()
                    && v <= 1.0
                {
                    return Some(1);
                }
            }
        }
        for marker in ["time=", "время="] {
            if let Some(idx) = line.find(marker) {
                let rest = line[idx + marker.len()..].trim_start();
                let num_str: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if let Ok(v) = num_str.parse::<f64>()
                    && v.is_finite()
                {
                    return Some(v.round().max(1.0) as u32);
                }
            }
        }
        if let Some(pos) = line.find("ms")
            && (line.contains("average")
                || line.contains("minimum")
                || line.contains("среднее")
                || line.contains("минимальное"))
        {
            let before = line[..pos].trim_end();
            if let Some(last_sep) = before.rfind(|c: char| !c.is_ascii_digit() && c != '.') {
                let digits = &before[last_sep + 1..];
                if let Ok(v) = digits.parse::<f64>()
                    && v.is_finite()
                {
                    return Some(v.round().max(1.0) as u32);
                }
            }
        }
    }
    None
}

fn explicit_ping_binary() -> std::path::PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let candidate = std::path::PathBuf::from(root)
                .join("System32")
                .join("PING.EXE");
            if candidate.is_file() {
                return candidate;
            }
        }
        std::path::PathBuf::from(r"C:\Windows\System32\PING.EXE")
    }
    #[cfg(target_os = "android")]
    {
        for p in ["/system/bin/ping", "/system/bin/ping6"] {
            let pb = std::path::PathBuf::from(p);
            if pb.is_file() {
                return pb;
            }
        }
        std::path::PathBuf::from("/system/bin/ping")
    }
    #[cfg(all(unix, not(target_os = "android")))]
    {
        for p in ["/bin/ping", "/usr/bin/ping"] {
            let pb = std::path::PathBuf::from(p);
            if pb.is_file() {
                return pb;
            }
        }
        std::path::PathBuf::from("/usr/bin/ping")
    }
}

pub async fn measure_icmp_latency(host: &str, timeout: Duration) -> Result<u32, R3xError> {
    let clean_host = validate_ping_host(host)?;
    let ping_bin = explicit_ping_binary();
    let mut cmd = Command::new(&ping_bin);
    cmd.stdin(Stdio::null()).kill_on_drop(true);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let wait_ms = timeout.as_millis().clamp(500, 10_000).to_string();
        cmd.args(["-n", "1", "-w", &wait_ms, &clean_host])
            .creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let wait_sec = timeout.as_secs().clamp(1, 10).to_string();
        cmd.args(["-c", "1", "-W", &wait_sec, &clean_host]);
    }

    let start = Instant::now();
    let output = tokio::time::timeout(timeout + Duration::from_millis(750), cmd.output())
        .await
        .map_err(|_| R3xError::Timeout(timeout.as_millis() as u64))?
        .map_err(|e| R3xError::Network(format!("ICMP ping command failed: {e}")))?;

    if !output.status.success() {
        return Err(R3xError::Network(format!(
            "ICMP ping to {clean_host} unreachable"
        )));
    }
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(parse_ping_rtt_ms(&text)
        .unwrap_or_else(|| start.elapsed().as_millis().clamp(1, 10_000) as u32))
}

fn shared_probe_tls_connector() -> &'static TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(cfg))
    })
}

async fn measure_tls_reachability(
    host: &str,
    port: u16,
    sni: &str,
    timeout: Duration,
) -> Result<u32, R3xError> {
    let target = format!("{}:{port}", host.trim());
    let start = Instant::now();
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&target))
        .await
        .map_err(|_| R3xError::Timeout(timeout.as_millis() as u64))?
        .map_err(|e| R3xError::Network(format!("TCP connect to {target} failed: {e}")))?;

    let server_name = ServerName::try_from(sni.trim().to_owned())
        .or_else(|_| ServerName::try_from(host.trim().to_owned()))
        .map_err(|_| R3xError::Validation("invalid TLS server name".to_owned()))?;

    let connector = shared_probe_tls_connector();
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(R3xError::Timeout(timeout.as_millis() as u64));
    }
    match tokio::time::timeout(remaining, connector.connect(server_name, tcp)).await {
        Ok(Ok(_)) => Ok((start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32).max(1)),
        Ok(Err(e)) => {
            if let Some(tls_err) = e.get_ref().and_then(|r| r.downcast_ref::<rustls::Error>())
                && matches!(
                    tls_err,
                    rustls::Error::InvalidCertificate(_)
                        | rustls::Error::UnsupportedNameType
                        | rustls::Error::NoApplicationProtocol
                )
            {
                return Ok((start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32).max(1));
            }
            Err(R3xError::Network(format!(
                "TLS handshake to {target} blocked/reset: {e}"
            )))
        }
        Err(_) => Err(R3xError::Timeout(timeout.as_millis() as u64)),
    }
}

pub async fn measure_profile_latency(
    profile: &Profile,
    timeout: Duration,
) -> Result<u32, R3xError> {
    let host = profile.endpoint.host.trim();
    let port = profile.endpoint.port;
    if host.is_empty() || port == 0 {
        return Err(R3xError::Validation(
            "invalid server host or port".to_owned(),
        ));
    }

    let is_udp = matches!(
        profile.protocol.protocol_type,
        ProtocolType::Hysteria2
            | ProtocolType::TuicV4
            | ProtocolType::TuicV5
            | ProtocolType::WireGuard
            | ProtocolType::AmneziaWg
    ) || matches!(
        profile.transport,
        TransportConfig::Quic { .. } | TransportConfig::Mkcp { .. }
    );

    if is_udp {
        return measure_icmp_latency(host, timeout).await;
    }

    match &profile.security {
        SecurityConfig::Tls(t) => {
            let sni = t
                .sni
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(host);
            measure_tls_reachability(host, port, sni, timeout).await
        }
        SecurityConfig::Reality(r) => {
            let sni = if r.sni.trim().is_empty() {
                host
            } else {
                r.sni.as_str()
            };
            measure_tls_reachability(host, port, sni, timeout).await
        }
        _ => measure_tcp_latency(host, port, timeout).await,
    }
}

const MAX_SVG_POINTS: usize = 240;

fn append_area_suffix(line: &str, width: f32, height: f32) -> String {
    if line.is_empty() {
        return String::new();
    }
    let mut area = String::with_capacity(line.len() + 36);
    area.push_str(line);
    let _ = write!(area, " L {width:.2} {height:.2} L 0.00 {height:.2} Z");
    area
}

#[must_use]
pub fn build_line_and_area_paths(
    values: &[f64],
    width: f32,
    height: f32,
    max_y: Option<f64>,
) -> (String, String) {
    let line = build_line_path(values, width, height, max_y);
    let area = append_area_suffix(&line, width, height);
    (line, area)
}

#[must_use]
pub fn build_line_path(values: &[f64], width: f32, height: f32, max_y: Option<f64>) -> String {
    if values.len() < 2
        || !width.is_finite()
        || !height.is_finite()
        || width <= 0.0
        || height <= 8.0
    {
        return String::new();
    }

    let sampled_buf: Vec<f64>;
    let points: &[f64] = if values.len() > MAX_SVG_POINTS {
        let step = values.len() as f64 / MAX_SVG_POINTS as f64;
        sampled_buf = (0..MAX_SVG_POINTS)
            .map(|bucket| {
                let start = ((bucket as f64) * step) as usize;
                let end = ((((bucket + 1) as f64) * step).ceil() as usize)
                    .min(values.len())
                    .max(start + 1);
                values[start..end]
                    .iter()
                    .copied()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .fold(0.0_f64, f64::max)
            })
            .collect();
        &sampled_buf
    } else {
        values
    };

    let computed_max = max_y
        .filter(|m| m.is_finite() && *m > 0.0)
        .unwrap_or_else(|| {
            points
                .iter()
                .copied()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .fold(1.0_f64, f64::max)
        });

    let pad_y = 6.0_f32;
    let usable_h = (height - pad_y * 2.0).max(1.0);
    let step_x = width / ((points.len() - 1) as f32);

    let mut out = String::with_capacity(points.len() * 18);
    for (idx, &raw_val) in points.iter().enumerate() {
        let clamped = if raw_val.is_finite() && raw_val >= 0.0 {
            raw_val.min(computed_max)
        } else {
            0.0
        };
        let norm = (clamped / computed_max) as f32;
        let x = ((idx as f32) * step_x).clamp(0.0, width);
        let y = (height - pad_y - norm * usable_h).clamp(pad_y, height - pad_y);
        if idx == 0 {
            let _ = write!(out, "M {x:.2} {y:.2}");
        } else {
            let _ = write!(out, " L {x:.2} {y:.2}");
        }
    }
    out
}

#[must_use]
pub fn build_area_path(values: &[f64], width: f32, height: f32, max_y: Option<f64>) -> String {
    let line = build_line_path(values, width, height, max_y);
    append_area_suffix(&line, width, height)
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn parse_proc_stat_cpu_ticks(stat_content: &str) -> Option<u64> {
    let (_, after_comm) = stat_content.rsplit_once(')')?;
    let mut fields = after_comm.split_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

#[cfg(target_os = "android")]
fn prune_stale_android_pids(
    prev: &mut std::collections::HashMap<u32, (u64, Instant)>,
    active: &[Pid],
) {
    prev.retain(|&pid, _| active.iter().any(|p| p.as_u32() == pid));
}

#[cfg(target_os = "android")]
fn sample_android_proc_cpu_pct(
    prev: &mut std::collections::HashMap<u32, (u64, Instant)>,
    pid: u32,
    logical_cpus: f32,
) -> Option<f32> {
    const USER_HZ: f64 = 100.0;
    let stat_content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let ticks_now = parse_proc_stat_cpu_ticks(&stat_content)?;
    let now = Instant::now();
    let pct = match prev.insert(pid, (ticks_now, now)) {
        Some((ticks_prev, ts_prev)) => {
            let dt = now.saturating_duration_since(ts_prev).as_secs_f64();
            if dt < 0.05 {
                0.0
            } else {
                let delta_ticks = ticks_now.saturating_sub(ticks_prev);
                let total_cpu_ticks_capacity = dt * USER_HZ * f64::from(logical_cpus.max(1.0));
                ((delta_ticks as f64 / total_cpu_ticks_capacity) * 100.0).clamp(0.0, 100.0) as f32
            }
        }
        None => 0.0,
    };
    Some(pct)
}

#[cfg(test)]
mod tests {
    use super::{parse_ping_rtt_ms, parse_proc_stat_cpu_ticks};

    #[test]
    fn parse_ping_rtt_ms_handles_linux_and_windows_outputs() {
        assert_eq!(
            parse_ping_rtt_ms("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=23.4 ms"),
            Some(23)
        );
        assert_eq!(
            parse_ping_rtt_ms("Ответ от 1.1.1.1: число байт=32 время=47мс TTL=56"),
            Some(47)
        );
        assert_eq!(
            parse_ping_rtt_ms("Ответ от 127.0.0.1: число байт=32 время<1мс TTL=128"),
            Some(1)
        );
        assert_eq!(parse_ping_rtt_ms("Request timed out."), None);
    }

    #[test]
    fn parse_proc_stat_cpu_ticks_extracts_utime_and_stime() {
        let standard =
            "10900 (dev.rexy.r3x) S 1 10900 10900 0 -1 4194368 123 0 4 0 150 45 0 0 20 0 12 0";
        assert_eq!(parse_proc_stat_cpu_ticks(standard), Some(195));

        let with_spaces_and_parens =
            "42 (RenderThread (1)) R 1 42 42 0 -1 0 10 0 2 0 1200 340 0 0 20 0 4 0";
        assert_eq!(
            parse_proc_stat_cpu_ticks(with_spaces_and_parens),
            Some(1540)
        );

        assert_eq!(parse_proc_stat_cpu_ticks("malformed"), None);
    }
}
