use crate::manifests::find_manifest;
use flate2::read::GzDecoder;
use r3x_domain::{CoreId, CoreInstallState, R3xError};
use r3x_security::{
    ArchiveLimits, compute_sha256_file, extract_targz_safely, extract_zip_safely,
    sanitize_filename, verify_sha256_file,
};
use r3x_storage::R3xDatabase;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveCoreRecord {
    pub core_id: CoreId,
    pub version: String,
    pub binary_path: PathBuf,
    pub sha256: String,
    #[serde(default)]
    pub is_bundled: bool,
    pub previous_version: Option<String>,
    pub previous_binary_path: Option<PathBuf>,
    pub previous_sha256: Option<String>,
}

pub struct CoreManager {
    cores_dir: PathBuf,
    db: Option<Arc<R3xDatabase>>,
    native_lib_dir: Option<PathBuf>,
    bundled_dir: Option<PathBuf>,
}

impl CoreManager {
    #[must_use]
    pub fn new(cores_dir: PathBuf, db: Option<Arc<R3xDatabase>>) -> Self {
        Self {
            cores_dir,
            db,
            native_lib_dir: None,
            bundled_dir: None,
        }
    }

    #[must_use]
    pub fn with_native_lib_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.native_lib_dir = dir;
        self
    }

    #[must_use]
    pub fn with_bundled_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.bundled_dir = dir;
        self
    }

    #[must_use]
    pub fn discover_default_bundled_dir() -> Option<PathBuf> {
        let dir = std::env::var_os("R3X_BUNDLED_CORES_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|p| p.join("cores")))
                    .filter(|p| p.is_dir())
            });
        #[cfg(target_os = "linux")]
        let dir = dir.or_else(|| {
            let sys_cores = PathBuf::from("/usr/share/r3x/cores");
            sys_cores.is_dir().then_some(sys_cores)
        });
        dir
    }

    #[must_use]
    pub fn temp_staging_dir(&self, core_id: CoreId) -> PathBuf {
        self.core_root(core_id).join("_staging")
    }

    #[must_use]
    pub fn binary_filename(core_id: CoreId) -> &'static str {
        let base = match core_id {
            CoreId::Xray => "xray",
            CoreId::SingBox => "sing-box",
            CoreId::Mihomo => "mihomo",
            CoreId::Hysteria2 => "hysteria",
            CoreId::WireGuard => "wireguard",
            CoreId::AmneziaWg => "amneziawg-go",
            CoreId::NaiveProxy => "naive",
            CoreId::Mieru => "mieru",
            CoreId::OpenVpn => "openvpn",
            CoreId::ShadowsocksRust => "sslocal",
            CoreId::V2Fly => "v2ray",
            CoreId::Juicity => "juicity-client",
            CoreId::Brook => "brook",
            CoreId::Tor => "tor",
            CoreId::OpenConnect => "openconnect",
            CoreId::Ikev2 => "swanctl",
            CoreId::Sstp => "sstpc",
            CoreId::SoftEther => "vpnclient",
            CoreId::OpenSshTun => "ssh",
        };
        #[cfg(target_os = "windows")]
        {
            match base {
                "xray" => "xray.exe",
                "sing-box" => "sing-box.exe",
                "mihomo" => "mihomo.exe",
                "hysteria" => "hysteria.exe",
                "wireguard" => "wireguard.exe",
                "amneziawg-go" => "amneziawg-go.exe",
                "naive" => "naive.exe",
                "mieru" => "mieru.exe",
                "openvpn" => "openvpn.exe",
                "sslocal" => "sslocal.exe",
                "v2ray" => "v2ray.exe",
                "juicity-client" => "juicity-client.exe",
                "brook" => "brook.exe",
                "tor" => "tor.exe",
                "openconnect" => "openconnect.exe",
                "swanctl" => "swanctl.exe",
                "sstpc" => "sstpc.exe",
                "vpnclient" => "vpnclient.exe",
                _ => "ssh.exe",
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            base
        }
    }

    fn core_root(&self, core_id: CoreId) -> PathBuf {
        let slug = serde_json::to_value(core_id)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("{core_id:?}").to_ascii_lowercase());
        self.cores_dir.join(slug)
    }

    fn active_record_path(&self, core_id: CoreId) -> PathBuf {
        self.core_root(core_id).join("active.json")
    }

    pub fn install_from_archive(
        &self,
        core_id: CoreId,
        version: &str,
        archive_path: &Path,
        expected_archive_sha256: &str,
    ) -> Result<ActiveCoreRecord, R3xError> {
        verify_sha256_file(archive_path, expected_archive_sha256)?;
        self.install_extracted_or_raw(core_id, version, archive_path, true)
    }

    pub fn install_from_local_file(
        &self,
        core_id: CoreId,
        version: &str,
        source_path: &Path,
    ) -> Result<ActiveCoreRecord, R3xError> {
        self.install_extracted_or_raw(core_id, version, source_path, false)
    }

    fn install_extracted_or_raw(
        &self,
        core_id: CoreId,
        version: &str,
        source_path: &Path,
        strict_archive_ext: bool,
    ) -> Result<ActiveCoreRecord, R3xError> {
        if !source_path.is_file() {
            return Err(R3xError::Validation(format!(
                "core file does not exist: {}",
                source_path.display()
            )));
        }

        let safe_ver = sanitize_filename(version);
        let install_dir = self.core_root(core_id).join(&safe_ver);
        if install_dir.exists() {
            fs::remove_dir_all(&install_dir)?;
        }
        fs::create_dir_all(&install_dir)?;

        let file_name = source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let expected_bin = Self::binary_filename(core_id);
        let expected_stem = expected_bin
            .strip_suffix(".exe")
            .unwrap_or(expected_bin)
            .to_ascii_lowercase();

        let binary_path = if file_name.ends_with(".zip") {
            let extracted =
                extract_zip_safely(source_path, &install_dir, ArchiveLimits::default())?;
            Self::locate_extracted_binary(
                core_id,
                &install_dir,
                expected_bin,
                &expected_stem,
                extracted,
            )?
        } else if file_name.ends_with(".tar.gz") || file_name.ends_with(".tgz") {
            let extracted =
                extract_targz_safely(source_path, &install_dir, ArchiveLimits::default())?;
            Self::locate_extracted_binary(
                core_id,
                &install_dir,
                expected_bin,
                &expected_stem,
                extracted,
            )?
        } else if file_name.ends_with(".gz") && !strict_archive_ext {
            let dest = install_dir.join(expected_bin);
            let f = File::open(source_path)?;
            let decoder = GzDecoder::new(f);
            let max_bytes = 200 * 1024 * 1024u64;
            let mut limited = decoder.take(max_bytes + 1);
            let mut out = File::create(&dest)?;
            let copied = io::copy(&mut limited, &mut out)?;
            if copied > max_bytes || copied == 0 {
                let _ = fs::remove_file(&dest);
                return Err(R3xError::SecurityViolation(format!(
                    "gzip core binary '{file_name}' size {copied} outside valid bounds"
                )));
            }
            dest
        } else if !strict_archive_ext {
            let dest = install_dir.join(expected_bin);
            fs::copy(source_path, &dest)?;
            dest
        } else {
            return Err(R3xError::Validation(format!(
                "unsupported core archive format: {file_name}"
            )));
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&binary_path)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&binary_path, perms)?;
        }

        let bin_sha256 = compute_sha256_file(&binary_path)?;
        let prev = self.load_active_record(core_id).ok().flatten();

        let record = ActiveCoreRecord {
            core_id,
            version: safe_ver,
            binary_path: binary_path.clone(),
            sha256: bin_sha256.clone(),
            is_bundled: false,
            previous_version: prev.as_ref().map(|p| p.version.clone()),
            previous_binary_path: prev.as_ref().map(|p| p.binary_path.clone()),
            previous_sha256: prev.as_ref().map(|p| p.sha256.clone()),
        };

        self.save_active_record(&record)?;
        self.persist_state_to_db(core_id, &record, &bin_sha256);
        Ok(record)
    }

    fn locate_extracted_binary(
        core_id: CoreId,
        install_dir: &Path,
        expected_bin: &str,
        expected_stem: &str,
        extracted: Vec<PathBuf>,
    ) -> Result<PathBuf, R3xError> {
        if let Some(exact) = extracted.iter().find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(expected_bin))
        }) {
            return Ok(exact.clone());
        }

        // Fallback: upstream archives (e.g. mihomo-windows-amd64.exe, brook_windows_amd64.exe)
        let candidate = extracted.into_iter().find(|p| {
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            let lower = name.to_ascii_lowercase();
            let is_non_binary = [
                ".txt", ".md", ".json", ".yaml", ".yml", ".dat", ".sig", ".dgst", ".service", ".1",
                ".bash", ".fish", ".zsh",
            ]
            .iter()
            .any(|ext| lower.ends_with(ext));
            if is_non_binary {
                return false;
            }
            if cfg!(target_os = "windows") && !lower.ends_with(".exe") {
                return false;
            }
            lower.starts_with(expected_stem)
                || (core_id == CoreId::ShadowsocksRust && lower.starts_with("sslocal"))
        });

        if let Some(found) = candidate {
            let normalized = install_dir.join(expected_bin);
            if found != normalized {
                fs::copy(&found, &normalized)?;
                return Ok(normalized);
            }
            return Ok(found);
        }

        Err(R3xError::CoreIncompatible {
            core: core_id.to_string(),
            reason: format!("archive missing expected binary '{expected_bin}'"),
        })
    }

    pub fn rollback(&self, core_id: CoreId) -> Result<ActiveCoreRecord, R3xError> {
        let current = self.load_active_record(core_id)?.ok_or_else(|| {
            R3xError::CoreNotInstalled(format!("{core_id} has no installed active record"))
        })?;
        let (prev_ver, prev_bin, prev_sha) = match (
            current.previous_version.clone(),
            current.previous_binary_path.clone(),
            current.previous_sha256.clone(),
        ) {
            (Some(v), Some(p), Some(s)) => (v, p, s),
            _ => {
                return Err(R3xError::Validation(format!(
                    "no previous version available to roll back {core_id}"
                )));
            }
        };

        verify_sha256_file(&prev_bin, &prev_sha)?;
        let rolled = ActiveCoreRecord {
            core_id,
            version: prev_ver,
            binary_path: prev_bin,
            sha256: prev_sha.clone(),
            is_bundled: false,
            previous_version: Some(current.version),
            previous_binary_path: Some(current.binary_path),
            previous_sha256: Some(current.sha256),
        };
        self.save_active_record(&rolled)?;
        self.persist_state_to_db(core_id, &rolled, &prev_sha);
        Ok(rolled)
    }

    pub fn uninstall(&self, core_id: CoreId) -> Result<(), R3xError> {
        let root = self.core_root(core_id);
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        if let Some(ref db) = self.db
            && let Some(manifest) = find_manifest(core_id)
        {
            let _ = db.save_core_metadata(&manifest, &CoreInstallState::NotInstalled);
        }
        Ok(())
    }

    fn discover_bundled_binary(&self, core_id: CoreId) -> Option<ActiveCoreRecord> {
        let mut candidates = Vec::new();
        if let Some(ref native_dir) = self.native_lib_dir {
            let so_name = format!("lib{}.so", Self::binary_filename(core_id).replace('-', ""));
            candidates.push(native_dir.join(so_name));
        }
        if let Some(ref bundled_dir) = self.bundled_dir {
            candidates.push(bundled_dir.join(Self::binary_filename(core_id)));
        }

        for candidate in candidates {
            if candidate.is_file()
                && let Ok(sha256) = compute_sha256_file(&candidate)
            {
                let version = find_manifest(core_id)
                    .map(|m| m.version)
                    .unwrap_or_else(|| "bundled".to_owned());
                return Some(ActiveCoreRecord {
                    core_id,
                    version,
                    binary_path: candidate,
                    sha256,
                    is_bundled: true,
                    previous_version: None,
                    previous_binary_path: None,
                    previous_sha256: None,
                });
            }
        }
        None
    }

    pub fn verify_installed_binary(&self, core_id: CoreId) -> Result<PathBuf, R3xError> {
        if let Some(rec) = self.load_active_record(core_id)? {
            if !rec.binary_path.exists() {
                return Err(R3xError::CoreNotInstalled(format!(
                    "binary missing at {}",
                    rec.binary_path.display()
                )));
            }
            verify_sha256_file(&rec.binary_path, &rec.sha256)?;
            return Ok(rec.binary_path);
        }
        if let Some(bundled) = self.discover_bundled_binary(core_id) {
            return Ok(bundled.binary_path);
        }
        Err(R3xError::CoreNotInstalled(core_id.to_string()))
    }

    #[must_use]
    pub fn discover_installed(&self) -> HashMap<CoreId, ActiveCoreRecord> {
        let mut out = HashMap::new();
        for core_id in [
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
        ] {
            if let Ok(Some(rec)) = self.load_active_record(core_id)
                && verify_sha256_file(&rec.binary_path, &rec.sha256).is_ok()
            {
                out.insert(core_id, rec);
                continue;
            }

            if let Some(bundled) = self.discover_bundled_binary(core_id) {
                out.insert(core_id, bundled);
            }
        }
        out
    }

    fn load_active_record(&self, core_id: CoreId) -> Result<Option<ActiveCoreRecord>, R3xError> {
        let path = self.active_record_path(core_id);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        let rec: ActiveCoreRecord = serde_json::from_str(&raw)
            .map_err(|e| R3xError::Storage(format!("invalid active core metadata: {e}")))?;
        Ok(Some(rec))
    }

    fn save_active_record(&self, rec: &ActiveCoreRecord) -> Result<(), R3xError> {
        let path = self.active_record_path(rec.core_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(rec)
            .map_err(|e| R3xError::Storage(format!("serialize active record: {e}")))?;
        fs::write(&path, raw)?;
        Ok(())
    }

    fn persist_state_to_db(&self, core_id: CoreId, rec: &ActiveCoreRecord, sha256: &str) {
        if let Some(ref db) = self.db
            && let Some(manifest) = find_manifest(core_id)
        {
            let state = CoreInstallState::Installed {
                version: rec.version.clone(),
                binary_path: rec.binary_path.to_string_lossy().into_owned(),
                sha256: sha256.to_owned(),
            };
            let _ = db.save_core_metadata(&manifest, &state);
        }
    }
}
