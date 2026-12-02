use r3x_domain::R3xError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

pub const MAX_SUBSCRIPTION_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_CONFIG_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PROFILES_PER_SUBSCRIPTION: usize = 10_000;
pub const MAX_BACKUP_FILE_BYTES: usize = 32 * 1024 * 1024;

pub fn validate_subscription_size(bytes: usize) -> Result<(), R3xError> {
    if bytes > MAX_SUBSCRIPTION_BYTES {
        return Err(R3xError::Validation(format!(
            "subscription payload size {bytes} bytes exceeds maximum {MAX_SUBSCRIPTION_BYTES} bytes"
        )));
    }
    Ok(())
}

pub fn validate_config_size(bytes: usize) -> Result<(), R3xError> {
    if bytes > MAX_CONFIG_BYTES {
        return Err(R3xError::Validation(format!(
            "configuration payload size {bytes} bytes exceeds maximum {MAX_CONFIG_BYTES} bytes"
        )));
    }
    Ok(())
}

#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    let is_benchmark = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
        || is_benchmark
}

fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || v6.is_unicast_link_local()
        || v6.is_unique_local()
}

pub fn is_forbidden_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "ip6-localhost"
    {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_forbidden_ip(ip);
    }
    false
}

pub fn validate_remote_subscription_url(raw: &str) -> Result<Url, R3xError> {
    let trimmed = raw.trim();
    if trimmed.len() > 4096 {
        return Err(R3xError::Validation(
            "subscription URL exceeds 4096 characters".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| R3xError::Validation(format!("invalid subscription URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(R3xError::SecurityViolation(format!(
            "unsupported remote subscription URL scheme '{}'; only https allowed",
            parsed.scheme()
        )));
    }
    match parsed.host() {
        Some(Host::Domain(domain)) => {
            if is_forbidden_host(domain) {
                return Err(R3xError::SecurityViolation(format!(
                    "subscription URL host '{domain}' is forbidden (loopback/local)"
                )));
            }
        }
        Some(Host::Ipv4(v4)) => {
            if is_forbidden_ipv4(v4) {
                return Err(R3xError::SecurityViolation(format!(
                    "subscription URL IPv4 '{v4}' is forbidden (private/loopback/link-local)"
                )));
            }
        }
        Some(Host::Ipv6(v6)) => {
            if is_forbidden_ipv6(v6) {
                return Err(R3xError::SecurityViolation(format!(
                    "subscription URL IPv6 '{v6}' is forbidden (private/loopback/link-local)"
                )));
            }
        }
        None => {
            return Err(R3xError::Validation(
                "subscription URL missing host".to_owned(),
            ));
        }
    }
    Ok(parsed)
}

pub fn validate_strict_hostname_or_ip(raw: &str) -> Result<(), R3xError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(R3xError::Validation(
            "endpoint host must be 1..=253 characters".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@'))
    {
        return Err(R3xError::SecurityViolation(
            "endpoint host contains illegal whitespace or delimiter characters".to_owned(),
        ));
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if trimmed.starts_with('-') || trimmed.starts_with('.') {
        return Err(R3xError::SecurityViolation(
            "endpoint hostname cannot start with '-' or '.'".to_owned(),
        ));
    }
    let host_no_trailing = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if host_no_trailing.is_empty() {
        return Err(R3xError::Validation(
            "endpoint hostname cannot be empty".to_owned(),
        ));
    }
    for label in host_no_trailing.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(R3xError::SecurityViolation(format!(
                "invalid endpoint hostname '{trimmed}'"
            )));
        }
    }
    Ok(())
}

pub fn validate_strict_sni_hostname(raw: &str) -> Result<&str, R3xError> {
    let trimmed = raw.trim();
    validate_strict_hostname_or_ip(trimmed)?;
    if trimmed.contains(':') && trimmed.parse::<IpAddr>().is_err() {
        return Err(R3xError::SecurityViolation(
            "TLS SNI hostname cannot contain ':' unless it is a valid IPv6 literal".to_owned(),
        ));
    }
    Ok(trimmed)
}

pub fn validate_strict_public_sni_hostname(raw: &str) -> Result<&str, R3xError> {
    let trimmed = validate_strict_sni_hostname(raw)?;
    if let Ok(ip) = trimmed.parse::<IpAddr>()
        && is_forbidden_ip(ip)
    {
        return Err(R3xError::SecurityViolation(format!(
            "refusing internal/private IP literal '{trimmed}' in TLS probe"
        )));
    }
    if is_forbidden_host(trimmed) {
        return Err(R3xError::SecurityViolation(format!(
            "refusing forbidden internal hostname '{trimmed}' in TLS probe"
        )));
    }
    Ok(trimmed)
}

#[must_use]
pub fn sanitize_filename(raw: &str) -> String {
    let mut filtered: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while filtered.contains("..") {
        filtered = filtered.replace("..", "_");
    }
    let trimmed = filtered.trim_matches('.');
    if trimmed.is_empty() {
        "unnamed".to_owned()
    } else {
        trimmed.chars().take(96).collect()
    }
}
