use crate::manager::{ActiveCoreRecord, CoreManager};
use crate::manifests::find_manifest;
use r3x_domain::{CoreId, CpuArch, Platform, R3xError};
use r3x_security::{compute_sha256_file, sanitize_filename};
use serde::Deserialize;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{info, warn};
use url::Url;

const MAX_CORE_DOWNLOAD_BYTES: u64 = 150 * 1024 * 1024;
const GEO_ASSETS_REPO: &str = "Loyalsoldier/v2ray-rules-dat";
static SHARED_GITHUB_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct DownloadProgress {
    pub item: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: u8,
}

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
    #[serde(default)]
    digest: Option<String>,
}

struct StageDirGuard(Option<PathBuf>);

impl StageDirGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0
            && p.exists()
        {
            let _ = fs::remove_dir_all(p);
        }
    }
}

#[must_use]
pub fn platform_allows_downloaded_exec() -> bool {
    !cfg!(target_os = "android")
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
        CoreId::Brook => matches!(platform, Platform::Windows | Platform::Linux),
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
        || lower.ends_with(".xz")
        || (!lower.contains('.'))
}

#[must_use]
pub fn select_release_asset_name(
    core_id: CoreId,
    platform: Platform,
    arch: CpuArch,
    asset_names: &[String],
) -> Option<String> {
    if !select_supported_on_platform(core_id, platform, arch) {
        return None;
    }

    let mut candidates: Vec<&str> = asset_names
        .iter()
        .map(String::as_str)
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            !is_ignored_auxiliary_asset(&lower)
                && has_supported_archive_or_binary_ext(&lower)
                && !lower.ends_with(".xz")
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

    // Score best match (prefer standard over legacy/compatible/alpha/go12x/avx/musl, prefer .zip/.tar.gz)
    matched.sort_by_key(|name| {
        let lower = name.to_ascii_lowercase();
        let mut penalty = 0i32;
        if lower.contains("legacy") {
            penalty += 20;
        }
        if lower.contains("compatible") {
            penalty += 15;
        }
        if ["go120", "go121", "go122", "go123", "go124", "go125"]
            .iter()
            .any(|g| lower.contains(g))
        {
            penalty += 10;
        }
        if lower.contains("alpha") || lower.contains("beta") {
            penalty += 10;
        }
        if lower.contains("-avx") {
            penalty += 5;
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

#[must_use]
pub fn normalize_release_version(tag_name: &str) -> String {
    let trimmed = tag_name.trim();
    let without_ns = trimmed.strip_prefix("app/").unwrap_or(trimmed);
    without_ns.trim_start_matches('v').to_owned()
}

pub fn validate_allowed_download_url(raw: &str) -> Result<Url, R3xError> {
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

fn shared_github_client() -> Result<reqwest::Client, R3xError> {
    let res = SHARED_GITHUB_CLIENT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root_store =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 6 {
                return attempt.error("too many redirects downloading core asset");
            }
            if let Err(err) = validate_allowed_download_url(attempt.url().as_str()) {
                return attempt.error(err.to_string());
            }
            attempt.follow()
        });
        reqwest::Client::builder()
            .timeout(Duration::from_secs(180))
            .redirect(redirect_policy)
            .use_preconfigured_tls(tls_config)
            .user_agent(concat!("R3X/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("failed building HTTP client for cores: {e}"))
    });
    match res {
        Ok(client) => Ok(client.clone()),
        Err(msg) => Err(R3xError::Network(msg.clone())),
    }
}

fn is_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[must_use]
pub fn extract_sha256_from_digest_text(
    text: &str,
    asset_name: &str,
    per_asset_checksum_file: bool,
) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Format 1: Xray / V2Fly / Juicity .dgst: `SHA256= <64-hex>` or `SHA2-256= <64-hex>`
        if let Some(rest) = trimmed
            .strip_prefix("SHA256=")
            .or_else(|| trimmed.strip_prefix("SHA2-256="))
            .or_else(|| trimmed.strip_prefix("SHA256 ="))
        {
            let hex = rest.trim().to_ascii_lowercase();
            if is_hex_sha256(&hex) {
                return Some(hex);
            }
        }
        // Format 2: sha256sum / hashes.txt: `<64-hex>  [*]<filename>`
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 2 && is_hex_sha256(parts[0]) {
            let fname = parts[1].trim_start_matches('*');
            if fname == asset_name || fname.ends_with(asset_name) {
                return Some(parts[0].to_ascii_lowercase());
            }
        }
        // Format 3: single-hash `.sha256` / `.sha256.txt` dedicated to one asset
        if per_asset_checksum_file && parts.len() == 1 && is_hex_sha256(parts[0]) {
            return Some(parts[0].to_ascii_lowercase());
        }
    }
    None
}

#[must_use]
pub fn parse_api_sha256_digest(digest: Option<&str>) -> Option<String> {
    let raw = digest?.trim();
    let hex = raw.strip_prefix("sha256:")?;
    let lower = hex.to_ascii_lowercase();
    is_hex_sha256(&lower).then_some(lower)
}

async fn resolve_expected_sha256(
    client: &reqwest::Client,
    core_id: Option<CoreId>,
    release: &GitHubRelease,
    asset: &GitHubAsset,
) -> Result<String, R3xError> {
    // 1. Pinned manifest checksums take highest precedence when populated.
    if let Some(id) = core_id
        && let Some(manifest) = find_manifest(id)
        && let Some(pinned) = manifest.checksums_sha256.get(&asset.name)
    {
        let lower = pinned.trim().to_ascii_lowercase();
        if is_hex_sha256(&lower) {
            return Ok(lower);
        }
    }

    // 2. Upstream per-asset or release-wide SHA-256 manifest files.
    let name_lower = asset.name.to_ascii_lowercase();
    let dgst_exact = format!("{name_lower}.dgst");
    let sha_exact = format!("{name_lower}.sha256");
    let sha_txt_exact = format!("{name_lower}.sha256.txt");
    let sha_sum_exact = format!("{name_lower}.sha256sum");

    let checksum_asset = release.assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower == dgst_exact
            || lower == sha_exact
            || lower == sha_txt_exact
            || lower == sha_sum_exact
            || lower == "hashes.txt"
            || lower == "checksums.txt"
            || lower == "sha256sums"
            || lower == "sha256sums.txt"
    });

    if let Some(meta) = checksum_asset {
        let meta_lower = meta.name.to_ascii_lowercase();
        let per_asset = meta_lower == dgst_exact
            || meta_lower == sha_exact
            || meta_lower == sha_txt_exact
            || meta_lower == sha_sum_exact;
        if meta.size <= 1024 * 1024 {
            let url = validate_allowed_download_url(&meta.browser_download_url)?;
            let resp = client.get(url).send().await.map_err(|e| {
                R3xError::Network(format!(
                    "failed downloading checksum file '{}': {e}",
                    meta.name
                ))
            })?;
            if resp.status().is_success() {
                let body = resp.text().await.map_err(|e| {
                    R3xError::Network(format!("failed reading checksum file '{}': {e}", meta.name))
                })?;
                if let Some(hex) = extract_sha256_from_digest_text(&body, &asset.name, per_asset) {
                    return Ok(hex);
                }
            }
        }
    }

    // 3. GitHub Release Asset API `digest` (`sha256:<64-hex>`).
    if let Some(api_hex) = parse_api_sha256_digest(asset.digest.as_deref()) {
        return Ok(api_hex);
    }

    // Fail closed if no cryptographic SHA-256 digest could be obtained.
    Err(R3xError::SecurityViolation(format!(
        "refusing unverified download for '{}': no pinned, checksum-asset, or GitHub API SHA-256 digest available",
        asset.name
    )))
}

async fn verify_downloaded_file_sha256(
    client: &reqwest::Client,
    core_id: Option<CoreId>,
    release: &GitHubRelease,
    asset: &GitHubAsset,
    downloaded_path: &Path,
) -> Result<(), R3xError> {
    let expected_hex = resolve_expected_sha256(client, core_id, release, asset).await?;
    let actual_hex = compute_sha256_file(downloaded_path)?;
    if actual_hex != expected_hex {
        return Err(R3xError::SecurityViolation(format!(
            "downloaded archive SHA-256 mismatch for {}: expected {}, got {}",
            asset.name, expected_hex, actual_hex
        )));
    }
    info!(asset = %asset.name, "Verified fail-closed SHA-256 checksum for downloaded asset");
    Ok(())
}

async fn stream_asset_to_file<F>(
    client: &reqwest::Client,
    asset: &GitHubAsset,
    dest_path: &Path,
    item_label: &str,
    on_progress: &mut F,
) -> Result<(), R3xError>
where
    F: FnMut(DownloadProgress) + Send,
{
    if asset.size > MAX_CORE_DOWNLOAD_BYTES {
        return Err(R3xError::SecurityViolation(format!(
            "release asset '{}' size {} exceeds 150 MB limit",
            asset.name, asset.size
        )));
    }
    let download_url = validate_allowed_download_url(&asset.browser_download_url)?;
    let mut dl_resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| R3xError::Network(format!("asset download failed: {e}")))?;
    if !dl_resp.status().is_success() {
        return Err(R3xError::Network(format!(
            "asset download returned HTTP {}",
            dl_resp.status()
        )));
    }

    let total = if asset.size > 0 {
        Some(asset.size)
    } else {
        dl_resp.content_length()
    };

    let mut out = File::create(dest_path)?;
    let mut written = 0u64;
    let mut last_reported_pct = u8::MAX;
    while let Some(chunk) = dl_resp
        .chunk()
        .await
        .map_err(|e| R3xError::Network(format!("error streaming asset: {e}")))?
    {
        written = written.saturating_add(chunk.len() as u64);
        if written > MAX_CORE_DOWNLOAD_BYTES {
            return Err(R3xError::SecurityViolation(
                "asset download exceeded 150 MB limit".to_owned(),
            ));
        }
        out.write_all(&chunk)?;
        let pct = total
            .filter(|&t| t > 0)
            .map(|t| ((written.saturating_mul(100)) / t).min(100) as u8)
            .unwrap_or(0);
        if pct != last_reported_pct || written == total.unwrap_or(0) {
            last_reported_pct = pct;
            on_progress(DownloadProgress {
                item: item_label.to_owned(),
                downloaded_bytes: written,
                total_bytes: total,
                percent: pct,
            });
        }
    }
    out.flush()?;
    Ok(())
}

pub async fn download_and_install_core(
    manager: &CoreManager,
    core_id: CoreId,
) -> Result<ActiveCoreRecord, R3xError> {
    download_and_install_core_with_progress(manager, core_id, |_| {}).await
}

pub async fn download_and_install_core_with_progress<F>(
    manager: &CoreManager,
    core_id: CoreId,
    mut on_progress: F,
) -> Result<ActiveCoreRecord, R3xError>
where
    F: FnMut(DownloadProgress) + Send,
{
    if !platform_allows_downloaded_exec() {
        return Err(R3xError::CoreIncompatible {
            core: core_id.to_string(),
            reason: "Android OS SELinux blocks execution of downloaded binaries outside nativeLibraryDir; use the bundled cores"
                .to_owned(),
        });
    }

    let repo = github_repo(core_id).ok_or_else(|| R3xError::CoreIncompatible {
        core: core_id.to_string(),
        reason: format!(
            "{} does not provide automated single-binary GitHub releases; install from a local file or OS package manager",
            core_id.display_name()
        ),
    })?;

    let platform = Platform::current();
    let arch = CpuArch::current();
    let client = shared_github_client()?;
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

    let stage_dir: PathBuf = manager.temp_staging_dir(core_id);
    if stage_dir.exists() {
        let _ = fs::remove_dir_all(&stage_dir);
    }
    fs::create_dir_all(&stage_dir)?;
    let _stage_guard = StageDirGuard::new(stage_dir.clone());

    let safe_name = sanitize_filename(&asset.name);
    let downloaded_path = stage_dir.join(safe_name);

    info!(core = %core_id, asset = %asset.name, tag = %release.tag_name, "Downloading core archive");
    stream_asset_to_file(
        &client,
        asset,
        &downloaded_path,
        core_id.display_name(),
        &mut on_progress,
    )
    .await?;

    if let Err(err) =
        verify_downloaded_file_sha256(&client, Some(core_id), &release, asset, &downloaded_path)
            .await
    {
        warn!(core = %core_id, error = %err, "Checksum verification rejected downloaded asset");
        return Err(err);
    }

    let version = normalize_release_version(&release.tag_name);
    manager.install_from_local_file(core_id, &version, &downloaded_path)
}

pub async fn download_geo_assets_with_progress<F>(
    manager: &CoreManager,
    mut on_progress: F,
) -> Result<(), R3xError>
where
    F: FnMut(DownloadProgress) + Send,
{
    let geo_dir = manager.geo_assets_dir();
    fs::create_dir_all(&geo_dir)?;
    let stage_dir = geo_dir.join("_staging");
    if stage_dir.exists() {
        let _ = fs::remove_dir_all(&stage_dir);
    }
    fs::create_dir_all(&stage_dir)?;
    let _stage_guard = StageDirGuard::new(stage_dir.clone());

    let client = shared_github_client()?;
    let api_url = format!("https://api.github.com/repos/{GEO_ASSETS_REPO}/releases/latest");
    let resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| R3xError::Network(format!("Geo rules release lookup failed: {e}")))?;
    if !resp.status().is_success() {
        return Err(R3xError::Network(format!(
            "Geo rules GitHub API returned HTTP {}",
            resp.status()
        )));
    }
    let release: GitHubRelease = resp
        .json()
        .await
        .map_err(|e| R3xError::Network(format!("invalid Geo rules release JSON: {e}")))?;

    let targets = ["geoip.dat", "geosite.dat"];
    for (idx, filename) in targets.iter().enumerate() {
        let asset = release
            .assets
            .iter()
            .find(|a| a.name == *filename)
            .ok_or_else(|| R3xError::Network(format!("Geo rules release missing '{filename}'")))?;
        let tmp_file = stage_dir.join(sanitize_filename(&asset.name));
        let base_pct = (idx as u8) * 50;
        let mut forward = |mut prog: DownloadProgress| {
            prog.percent = base_pct.saturating_add(prog.percent / 2);
            on_progress(prog);
        };
        stream_asset_to_file(&client, asset, &tmp_file, filename, &mut forward).await?;
        verify_downloaded_file_sha256(&client, None, &release, asset, &tmp_file).await?;

        let final_path = geo_dir.join(filename);
        if final_path.exists() {
            let _ = fs::remove_file(&final_path);
        }
        if fs::rename(&tmp_file, &final_path).is_err() {
            fs::copy(&tmp_file, &final_path)?;
            let _ = fs::remove_file(&tmp_file);
        }
    }

    on_progress(DownloadProgress {
        item: "geoip.dat + geosite.dat".to_owned(),
        downloaded_bytes: 1,
        total_bytes: Some(1),
        percent: 100,
    });
    Ok(())
}
