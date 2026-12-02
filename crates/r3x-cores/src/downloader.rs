use crate::manager::{ActiveCoreRecord, CoreManager};
use r3x_domain::{CoreId, CpuArch, Platform, R3xError};
use r3x_security::compute_sha256_file;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{info, warn};
use url::Url;

const MAX_CORE_DOWNLOAD_BYTES: u64 = 150 * 1024 * 1024;
static CORE_CRYPTO_INIT: OnceLock<()> = OnceLock::new();

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

#[must_use]
pub fn github_repo(core_id: CoreId) -> Option<&'static str> {
    match core_id {
        CoreId::Xray => Some("XTLS/Xray-core"),
        CoreId::SingBox => Some("SagerNet/sing-box"),
        CoreId::Mihomo => Some("MetaCubeX/mihomo"),
        CoreId::Hysteria2 => Some("apernet/hysteria"),
        CoreId::Mieru => Some("enfein/mieru"),
        CoreId::ShadowsocksRust => Some("shadowsocks/shadowsocks-rust"),
        CoreId::V2Fly => Some("v2fly/v2ray-core"),
        CoreId::Juicity => Some("juicity/juicity"),
        CoreId::Brook => Some("txthinking/brook"),
        _ => None,
    }
}

#[must_use]
pub fn supports_auto_download(core_id: CoreId) -> bool {
    github_repo(core_id).is_some()
        && select_supported_on_platform(core_id, Platform::current(), CpuArch::current())
}

fn select_supported_on_platform(core_id: CoreId, platform: Platform, arch: CpuArch) -> bool {
    let probe = match core_id {
        CoreId::ShadowsocksRust => matches!(platform, Platform::Windows),
        CoreId::Mieru => matches!(platform, Platform::Windows | Platform::Linux),
        CoreId::Juicity => matches!(platform, Platform::Windows | Platform::Linux),
        _ => matches!(
            platform,
            Platform::Windows | Platform::Linux | Platform::Android
        ),
    };
    probe && matches!(arch, CpuArch::X86_64 | CpuArch::Aarch64)
}

fn is_ignored_auxiliary_asset(lower: &str) -> bool {
    [
        ".dgst",
        ".sha256",
        ".sha256sum",
        ".sha512",
        ".sig",
        ".asc",
        ".minisig",
        ".deb",
        ".rpm",
        ".apk",
        ".dmg",
        ".pkg",
        ".msi",
        ".sbom",
        ".txt",
        ".md",
        ".yaml",
        ".yml",
        ".json",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn has_supported_archive_or_binary_ext(lower: &str) -> bool {
    lower.ends_with(".zip")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".gz")
        || lower.ends_with(".exe")
        || (!lower.contains('.'))
}

#[must_use]
pub fn select_release_asset_name(
    core_id: CoreId,
    platform: Platform,
    arch: CpuArch,
    asset_names: &[String],
) -> Option<String> {
    let mut candidates: Vec<&str> = asset_names
        .iter()
        .map(String::as_str)
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            !is_ignored_auxiliary_asset(&lower) && has_supported_archive_or_binary_ext(&lower)
        })
        .collect();

    // Stable deterministic order
    candidates.sort();

    let match_arch = |lower: &str, patterns: &[&str]| patterns.iter().any(|p| lower.contains(p));

    let win_x64 = [
        "windows-64",
        "windows-amd64",
        "windows_amd64",
        "windows-x86_64",
        "x86_64-pc-windows-msvc",
    ];
    let win_arm64 = [
        "windows-arm64",
        "windows_arm64",
        "windows-aarch64",
        "aarch64-pc-windows-msvc",
    ];
    let lin_x64 = ["linux-64", "linux-amd64", "linux_amd64", "linux-x86_64"];
    let lin_arm64 = ["linux-arm64", "linux_arm64", "linux-aarch64"];
    let and_arm64 = ["android-arm64", "android_arm64", "android-arm64-v8a"];
    let and_x64 = ["android-amd64", "android-64", "android-x86_64"];

    let arch_pats: &[&str] = match (platform, arch) {
        (Platform::Windows, CpuArch::X86_64) => &win_x64,
        (Platform::Windows, CpuArch::Aarch64) => &win_arm64,
        (Platform::Linux, CpuArch::X86_64) => &lin_x64,
        (Platform::Linux, CpuArch::Aarch64) => &lin_arm64,
        (Platform::Android, CpuArch::Aarch64) => &and_arm64,
        (Platform::Android, CpuArch::X86_64) => &and_x64,
        _ => return None,
    };

    let mut matched: Vec<&str> = candidates
        .into_iter()
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            let prefix_ok = match core_id {
                CoreId::Xray => lower.starts_with("xray-"),
                CoreId::SingBox => lower.starts_with("sing-box-"),
                CoreId::Mihomo => lower.starts_with("mihomo-"),
                CoreId::Hysteria2 => lower.starts_with("hysteria-"),
                CoreId::Mieru => lower.starts_with("mieru"),
                CoreId::ShadowsocksRust => lower.starts_with("shadowsocks-"),
                CoreId::V2Fly => lower.starts_with("v2ray-"),
                CoreId::Juicity => lower.starts_with("juicity-"),
                CoreId::Brook => lower.starts_with("brook"),
                _ => false,
            };
            prefix_ok && match_arch(&lower, arch_pats)
        })
        .collect();

    if matched.is_empty() {
        return None;
    }

    // Score best match (prefer standard over legacy/compatible/alpha/go120/musl, prefer .zip/.tar.gz)
    matched.sort_by_key(|name| {
        let lower = name.to_ascii_lowercase();
        let mut penalty = 0i32;
        if lower.contains("legacy") {
            penalty += 20;
        }
        if lower.contains("compatible") {
            penalty += 15;
        }
        if lower.contains("go120") || lower.contains("go121") {
            penalty += 10;
        }
        if lower.contains("alpha") || lower.contains("beta") {
            penalty += 10;
        }
        if lower.contains("musl") {
            penalty += 5;
        }
        if lower.contains("v1-") {
            penalty -= 2;
        }
        if lower.ends_with(".zip") {
            penalty -= 3;
        } else if lower.ends_with(".tar.gz") {
            penalty -= 2;
        } else if lower.ends_with(".exe") {
            penalty -= 1;
        }
        (penalty, name.len())
    });

    matched.first().map(|s| (*s).to_owned())
}

fn validate_allowed_download_url(raw: &str) -> Result<Url, R3xError> {
    let url = Url::parse(raw)
        .map_err(|e| R3xError::Network(format!("invalid release URL '{raw}': {e}")))?;
    if url.scheme() != "https" {
        return Err(R3xError::SecurityViolation(format!(
            "refusing non-HTTPS core download URL '{raw}'"
        )));
    }
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let allowed = host == "github.com"
        || host == "api.github.com"
        || host == "objects.githubusercontent.com"
        || host == "release-assets.githubusercontent.com"
        || host.ends_with(".githubusercontent.com");
    if !allowed {
        return Err(R3xError::SecurityViolation(format!(
            "untrusted core download host '{host}'"
        )));
    }
    Ok(url)
}

fn build_github_http_client(timeout_secs: u64) -> Result<reqwest::Client, R3xError> {
    CORE_CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::limited(6))
        .use_preconfigured_tls(tls_config)
        .user_agent(concat!("R3X/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| R3xError::Network(format!("failed building HTTP client for cores: {e}")))
}

fn extract_sha256_from_digest_text(text: &str, asset_name: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        // Format 1: Xray .dgst: `SHA256= <64-hex>` or `SHA2-256= <64-hex>`
        if let Some(rest) = trimmed
            .strip_prefix("SHA256=")
            .or_else(|| trimmed.strip_prefix("SHA2-256="))
            .or_else(|| trimmed.strip_prefix("SHA256 ="))
        {
            let hex = rest.trim().to_ascii_lowercase();
            if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(hex);
            }
        }
        // Format 2: sha256sum file: `<64-hex>  <filename>`
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 2
            && parts[0].len() == 64
            && parts[0].bytes().all(|b| b.is_ascii_hexdigit())
        {
            let fname = parts[1].trim_start_matches('*');
            if fname.ends_with(asset_name) || fname == asset_name {
                return Some(parts[0].to_ascii_lowercase());
            }
        }
    }
    None
}

async fn try_verify_asset_digest(
    client: &reqwest::Client,
    release: &GitHubRelease,
    asset_name: &str,
    downloaded_path: &std::path::Path,
) -> Result<(), R3xError> {
    let dgst_exact = format!("{asset_name}.dgst");
    let sha_exact = format!("{asset_name}.sha256");
    let checksum_asset = release.assets.iter().find(|a| {
        a.name == dgst_exact
            || a.name == sha_exact
            || a.name.eq_ignore_ascii_case("checksums.txt")
            || a.name.eq_ignore_ascii_case("sha256sums")
            || a.name.eq_ignore_ascii_case("sha256sums.txt")
    });
    let Some(meta) = checksum_asset else {
        return Ok(());
    };
    if meta.size > 1024 * 1024 {
        return Ok(());
    }
    let Ok(url) = validate_allowed_download_url(&meta.browser_download_url) else {
        return Ok(());
    };
    let Ok(resp) = client.get(url).send().await else {
        return Ok(());
    };
    if !resp.status().is_success() {
        return Ok(());
    }
    let Ok(body) = resp.text().await else {
        return Ok(());
    };
    if let Some(expected_hex) = extract_sha256_from_digest_text(&body, asset_name) {
        let actual_hex = compute_sha256_file(downloaded_path)?;
        if actual_hex != expected_hex {
            return Err(R3xError::SecurityViolation(format!(
                "downloaded archive SHA-256 mismatch for {asset_name}: expected {expected_hex}, got {actual_hex}"
            )));
        }
        info!(asset = %asset_name, "Verified upstream SHA-256 checksum for downloaded core");
    }
    Ok(())
}

pub async fn download_and_install_core(
    manager: &CoreManager,
    core_id: CoreId,
) -> Result<ActiveCoreRecord, R3xError> {
    let repo = github_repo(core_id).ok_or_else(|| R3xError::CoreIncompatible {
        core: core_id.to_string(),
        reason: format!(
            "{} does not provide automated single-binary GitHub releases; install from a local file or OS package manager",
            core_id.display_name()
        ),
    })?;

    let platform = Platform::current();
    let arch = CpuArch::current();
    let client = build_github_http_client(180)?;
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    info!(core = %core_id, url = %api_url, "Fetching latest official GitHub release");

    let resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| R3xError::Network(format!("GitHub release lookup failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(R3xError::Network(format!(
            "GitHub API returned HTTP {} for {}",
            resp.status(),
            repo
        )));
    }

    let release: GitHubRelease = resp
        .json()
        .await
        .map_err(|e| R3xError::Network(format!("invalid GitHub release JSON: {e}")))?;

    let asset_names: Vec<String> = release.assets.iter().map(|a| a.name.clone()).collect();
    let selected_name = select_release_asset_name(core_id, platform, arch, &asset_names)
        .ok_or_else(|| R3xError::CoreIncompatible {
            core: core_id.to_string(),
            reason: format!(
                "no compatible {} release asset found for {:?}/{:?} in {} ({})",
                core_id.display_name(),
                platform,
                arch,
                release.tag_name,
                repo
            ),
        })?;

    let asset = release
        .assets
        .iter()
        .find(|a| a.name == selected_name)
        .ok_or_else(|| R3xError::Network("selected release asset missing".to_owned()))?;

    if asset.size > MAX_CORE_DOWNLOAD_BYTES {
        return Err(R3xError::SecurityViolation(format!(
            "core release asset '{}' size {} exceeds 150 MB limit",
            asset.name, asset.size
        )));
    }

    let download_url = validate_allowed_download_url(&asset.browser_download_url)?;
    info!(core = %core_id, asset = %asset.name, tag = %release.tag_name, "Downloading core archive");

    let mut dl_resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| R3xError::Network(format!("core binary download failed: {e}")))?;
    if !dl_resp.status().is_success() {
        return Err(R3xError::Network(format!(
            "asset download returned HTTP {}",
            dl_resp.status()
        )));
    }

    let stage_dir: PathBuf = manager.temp_staging_dir(core_id);
    if stage_dir.exists() {
        let _ = fs::remove_dir_all(&stage_dir);
    }
    fs::create_dir_all(&stage_dir)?;
    let downloaded_path = stage_dir.join(&asset.name);

    {
        let mut out = File::create(&downloaded_path)?;
        let mut written = 0u64;
        while let Some(chunk) = dl_resp
            .chunk()
            .await
            .map_err(|e| R3xError::Network(format!("error streaming core asset: {e}")))?
        {
            written = written.saturating_add(chunk.len() as u64);
            if written > MAX_CORE_DOWNLOAD_BYTES {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(R3xError::SecurityViolation(
                    "core asset download exceeded 150 MB limit".to_owned(),
                ));
            }
            out.write_all(&chunk)?;
        }
    }

    if let Err(err) =
        try_verify_asset_digest(&client, &release, &asset.name, &downloaded_path).await
    {
        warn!(core = %core_id, error = %err, "Checksum verification rejected downloaded asset");
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    let version = release.tag_name.trim_start_matches('v').to_owned();
    let res = manager.install_from_local_file(core_id, &version, &downloaded_path);
    let _ = fs::remove_dir_all(&stage_dir);
    res
}
