use crate::migrations::{apply_migrations, schema_version};
use crate::secrets::{MemorySecretStore, SecretStore};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::Utc;
use parking_lot::Mutex;
use r3x_domain::{
    AppSettings, ConnectionHistoryEntry, CoreId, CoreInstallState, CoreManifest, DiagnosticReport,
    DnsConfig, Profile, ProfileSource, R3xError, RedactedSecret, RoutingRule, RuleSet,
    Subscription, SubscriptionImportSource,
};
use r3x_security::{EncryptedEnvelope, decrypt_backup, encrypt_backup};
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

const MASTER_DEK_SECRET_KEY: &str = "r3x_db_master_dek_v1";
const SEALED_PREFIX: &str = "r3xenc:v1:";
const MAX_DIAGNOSTIC_RESULTS: i64 = 50;
const MAX_CONNECTION_HISTORY: i64 = 500;
const MAX_QUARANTINED_FILES: usize = 3;

#[derive(Debug)]
pub struct DatabaseOpenResult {
    pub db: R3xDatabase,
    pub quarantined_corrupt_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportBundle {
    pub format_version: u32,
    pub exported_at: String,
    pub settings: AppSettings,
    pub dns: DnsConfig,
    pub subscriptions: Vec<Subscription>,
    pub profiles: Vec<Profile>,
    pub routing_rules: Vec<RoutingRule>,
    pub rule_sets: Vec<RuleSet>,
}

pub struct R3xDatabase {
    conn: Mutex<Connection>,
    secret_store: Arc<dyn SecretStore>,
    cached_dek: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

impl fmt::Debug for R3xDatabase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("R3xDatabase")
            .field("secret_backend", &self.secret_store.backend_name())
            .finish()
    }
}

impl R3xDatabase {
    pub fn open_with_recovery(path: &Path) -> Result<DatabaseOpenResult, R3xError> {
        Self::open_with_secret_store(path, Arc::new(MemorySecretStore::new()))
    }

    pub fn open_with_secret_store(
        path: &Path,
        secret_store: Arc<dyn SecretStore>,
    ) -> Result<DatabaseOpenResult, R3xError> {
        if let Some(parent) = path.parent() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(parent)?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(parent)?;
            }
        }

        let mut quarantined_corrupt_path = None;
        if path.exists() {
            match Self::try_open_and_check(path) {
                Ok(conn) => {
                    Self::apply_private_db_permissions(path);
                    return Ok(DatabaseOpenResult {
                        db: Self {
                            conn: Mutex::new(conn),
                            secret_store,
                            cached_dek: Mutex::new(None),
                        },
                        quarantined_corrupt_path: None,
                    });
                }
                Err(err) => {
                    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
                    let backup_name = format!(
                        "{}.corrupt.{ts}",
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("r3x.db")
                    );
                    let quarantine = path.with_file_name(backup_name);
                    warn!(
                        error = %err,
                        quarantine = %quarantine.display(),
                        "SQLite database corruption detected; quarantining and recreating"
                    );
                    fs::rename(path, &quarantine)?;
                    Self::apply_private_file_permissions(&quarantine);
                    Self::prune_old_quarantined_files(path);
                    for suffix in ["-wal", "-shm"] {
                        let sidecar = PathBuf::from(format!("{}{suffix}", path.display()));
                        if sidecar.exists() {
                            let _ = fs::remove_file(sidecar);
                        }
                    }
                    quarantined_corrupt_path = Some(quarantine);
                }
            }
        }

        let conn = Self::try_open_and_check(path)?;
        Self::apply_private_db_permissions(path);
        Ok(DatabaseOpenResult {
            db: Self {
                conn: Mutex::new(conn),
                secret_store,
                cached_dek: Mutex::new(None),
            },
            quarantined_corrupt_path,
        })
    }

    pub fn open_in_memory() -> Result<Self, R3xError> {
        Self::open_in_memory_with_secret_store(Arc::new(MemorySecretStore::new()))
    }

    pub fn open_in_memory_with_secret_store(
        secret_store: Arc<dyn SecretStore>,
    ) -> Result<Self, R3xError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| R3xError::Storage(format!("failed opening in-memory db: {e}")))?;
        Self::configure_and_migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            secret_store,
            cached_dek: Mutex::new(None),
        })
    }

    #[cfg(unix)]
    fn apply_private_file_permissions(target: &Path) {
        use std::os::unix::fs::PermissionsExt;
        if target.exists() {
            let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));
        }
    }

    #[cfg(not(unix))]
    fn apply_private_file_permissions(_target: &Path) {}

    fn apply_private_db_permissions(db_path: &Path) {
        Self::apply_private_file_permissions(db_path);
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
            Self::apply_private_file_permissions(&sidecar);
        }
    }

    fn prune_old_quarantined_files(db_path: &Path) {
        let Some(parent) = db_path.parent() else {
            return;
        };
        let prefix = format!(
            "{}.corrupt.",
            db_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("r3x.db")
        );
        let Ok(entries) = fs::read_dir(parent) else {
            return;
        };
        let mut quarantined: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&prefix))
            })
            .collect();
        quarantined.sort();
        while quarantined.len() > MAX_QUARANTINED_FILES {
            let oldest = quarantined.remove(0);
            let _ = fs::remove_file(oldest);
        }
    }

    fn try_open_and_check(path: &Path) -> Result<Connection, R3xError> {
        let conn = Connection::open(path)
            .map_err(|e| R3xError::Storage(format!("failed opening {}: {e}", path.display())))?;
        let check: String = conn
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(|e| R3xError::Storage(format!("SQLite quick_check failed: {e}")))?;
        if !check.eq_ignore_ascii_case("ok") {
            return Err(R3xError::Storage(format!(
                "SQLite quick_check reported corruption: {check}"
            )));
        }
        Self::configure_and_migrate(&conn)?;
        Ok(conn)
    }

    fn configure_and_migrate(conn: &Connection) -> Result<(), R3xError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA secure_delete = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -8000;",
        )
        .map_err(|e| R3xError::Storage(format!("failed configuring SQLite pragmas: {e}")))?;
        apply_migrations(conn)
    }

    fn get_or_init_dek(&self) -> Result<Zeroizing<[u8; 32]>, R3xError> {
        let mut cache = self.cached_dek.lock();
        if let Some(ref existing) = *cache {
            return Ok(existing.clone());
        }
        if !self.secret_store.is_available() {
            return Err(R3xError::SecretStoreUnavailable(format!(
                "platform SecretStore ({}) unavailable; refusing plaintext secret storage",
                self.secret_store.backend_name()
            )));
        }
        if let Some(raw_b64) = self.secret_store.get_secret(MASTER_DEK_SECRET_KEY)? {
            let raw_b64 = Zeroizing::new(raw_b64);
            let decoded = Zeroizing::new(
                B64.decode(raw_b64.trim())
                    .map_err(|e| R3xError::SecurityViolation(format!("corrupt DB DEK: {e}")))?,
            );
            let arr: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
                R3xError::SecurityViolation("invalid stored DB DEK length".to_owned())
            })?;
            let dek = Zeroizing::new(arr);
            *cache = Some(dek.clone());
            return Ok(dek);
        }

        let mut arr = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(arr.as_mut());
        let encoded = Zeroizing::new(B64.encode(arr.as_ref()));
        self.secret_store
            .set_secret(MASTER_DEK_SECRET_KEY, encoded.as_str())?;
        *cache = Some(arr.clone());
        Ok(arr)
    }

    fn seal_field(&self, id: &str, field: &str, plaintext: &str) -> Result<String, R3xError> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        let dek = self.get_or_init_dek()?;
        let cipher = XChaCha20Poly1305::new_from_slice(dek.as_ref())
            .map_err(|e| R3xError::SecurityViolation(format!("DEK cipher init failed: {e}")))?;
        let mut nonce_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from(nonce_bytes);
        let aad = format!("r3x:v1:{id}:{field}");
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| R3xError::SecurityViolation(format!("seal field {field}: {e}")))?;
        Ok(format!(
            "{SEALED_PREFIX}{}:{}",
            B64.encode(nonce_bytes),
            B64.encode(ct)
        ))
    }

    fn unseal_field(&self, id: &str, field: &str, stored: &str) -> Result<String, R3xError> {
        let Some(rest) = stored.strip_prefix(SEALED_PREFIX) else {
            return Ok(stored.to_owned());
        };
        let (nonce_b64, ct_b64) = rest
            .split_once(':')
            .ok_or_else(|| R3xError::SecurityViolation("malformed sealed field".to_owned()))?;
        let nonce_bytes = B64
            .decode(nonce_b64)
            .map_err(|_| R3xError::SecurityViolation("invalid sealed nonce".to_owned()))?;
        let nonce_arr: [u8; 24] = nonce_bytes
            .as_slice()
            .try_into()
            .map_err(|_| R3xError::SecurityViolation("invalid sealed nonce length".to_owned()))?;
        let ct = B64
            .decode(ct_b64)
            .map_err(|_| R3xError::SecurityViolation("invalid sealed ciphertext".to_owned()))?;
        let dek = self.get_or_init_dek()?;
        let cipher = XChaCha20Poly1305::new_from_slice(dek.as_ref())
            .map_err(|e| R3xError::SecurityViolation(format!("DEK cipher init failed: {e}")))?;
        let aad = format!("r3x:v1:{id}:{field}");
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    &XNonce::from(nonce_arr),
                    Payload {
                        msg: ct.as_ref(),
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| {
                    R3xError::SecurityViolation(format!(
                        "failed decrypting sealed database field '{field}'"
                    ))
                })?,
        );
        String::from_utf8(pt.to_vec())
            .map_err(|_| R3xError::SecurityViolation("sealed secret is not UTF-8".to_owned()))
    }

    fn seal_subscription_for_storage(&self, sub: &Subscription) -> Result<Subscription, R3xError> {
        let mut out = sub.clone();
        if let SubscriptionImportSource::RemoteUrl { ref mut url } = out.source
            && !url.starts_with(SEALED_PREFIX)
        {
            let sealed = self.seal_field(&sub.id.to_string(), "sub_url", url)?;
            *url = sealed;
        }
        Ok(out)
    }

    fn unseal_subscription_from_storage(&self, sub: &mut Subscription) -> Result<(), R3xError> {
        let id = sub.id.to_string();
        if let SubscriptionImportSource::RemoteUrl { ref mut url } = sub.source {
            *url = self.unseal_field(&id, "sub_url", url)?;
        }
        Ok(())
    }

    fn seal_profile_for_storage(&self, profile: &Profile) -> Result<Profile, R3xError> {
        let mut out = profile.clone();
        let id = out.id.to_string();
        if let Some(ref s) = out.auth.inline_secret
            && !s.expose().starts_with(SEALED_PREFIX)
        {
            out.auth.inline_secret = Some(RedactedSecret::new(self.seal_field(
                &id,
                "inline_secret",
                s.expose(),
            )?));
        }
        if let Some(ref s) = out.auth.secondary_secret
            && !s.expose().starts_with(SEALED_PREFIX)
        {
            out.auth.secondary_secret = Some(RedactedSecret::new(self.seal_field(
                &id,
                "secondary_secret",
                s.expose(),
            )?));
        }
        if let Some(ref s) = out.auth.preshared_secret
            && !s.expose().starts_with(SEALED_PREFIX)
        {
            out.auth.preshared_secret = Some(RedactedSecret::new(self.seal_field(
                &id,
                "preshared_secret",
                s.expose(),
            )?));
        }
        if let Some(ovpn) = out.options.raw_extra.get("ovpn_raw").cloned()
            && !ovpn.starts_with(SEALED_PREFIX)
        {
            let sealed = self.seal_field(&id, "ovpn_raw", &ovpn)?;
            out.options.raw_extra.insert("ovpn_raw".to_owned(), sealed);
        }
        Ok(out)
    }

    fn unseal_profile_from_storage(&self, profile: &mut Profile) -> Result<(), R3xError> {
        let id = profile.id.to_string();
        if let Some(ref s) = profile.auth.inline_secret {
            let plain = self.unseal_field(&id, "inline_secret", s.expose())?;
            profile.auth.inline_secret = Some(RedactedSecret::new(plain));
        }
        if let Some(ref s) = profile.auth.secondary_secret {
            let plain = self.unseal_field(&id, "secondary_secret", s.expose())?;
            profile.auth.secondary_secret = Some(RedactedSecret::new(plain));
        }
        if let Some(ref s) = profile.auth.preshared_secret {
            let plain = self.unseal_field(&id, "preshared_secret", s.expose())?;
            profile.auth.preshared_secret = Some(RedactedSecret::new(plain));
        }
        if let Some(ovpn) = profile.options.raw_extra.get("ovpn_raw").cloned() {
            let plain = self.unseal_field(&id, "ovpn_raw", &ovpn)?;
            profile
                .options
                .raw_extra
                .insert("ovpn_raw".to_owned(), plain);
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64, R3xError> {
        let conn = self.conn.lock();
        schema_version(&conn)
    }

    pub fn upsert_subscription(&self, sub: &Subscription) -> Result<(), R3xError> {
        let sealed = self.seal_subscription_for_storage(sub)?;
        let json = serde_json::to_string(&sealed)
            .map_err(|e| R3xError::Storage(format!("serialize subscription: {e}")))?;
        let status_str = serde_json::to_string(&sealed.status)
            .map_err(|e| R3xError::Storage(format!("serialize status: {e}")))?;
        let conn = self.conn.lock();
        conn.prepare_cached(
            "INSERT INTO subscriptions (id, name, enabled, pinned, status, data_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               enabled = excluded.enabled,
               pinned = excluded.pinned,
               status = excluded.status,
               data_json = excluded.data_json,
               updated_at = excluded.updated_at",
        )
        .map_err(|e| R3xError::Storage(format!("prepare upsert subscription: {e}")))?
        .execute(params![
            sealed.id.to_string(),
            sealed.name,
            i32::from(sealed.enabled),
            i32::from(sealed.pinned),
            status_str,
            json,
            sealed.updated_at.to_rfc3339()
        ])
        .map_err(|e| R3xError::Storage(format!("upsert subscription: {e}")))?;
        Ok(())
    }

    pub fn list_subscriptions(&self) -> Result<Vec<Subscription>, R3xError> {
        let raw_items: Vec<String> = {
            let conn = self.conn.lock();
            let mut stmt = conn
                .prepare_cached(
                    "SELECT data_json FROM subscriptions ORDER BY pinned DESC, name ASC",
                )
                .map_err(|e| R3xError::Storage(format!("prepare list_subscriptions: {e}")))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| R3xError::Storage(format!("query list_subscriptions: {e}")))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| R3xError::Storage(e.to_string()))?);
            }
            out
        };
        let mut items = Vec::with_capacity(raw_items.len());
        for raw in raw_items {
            let mut sub: Subscription = serde_json::from_str(&raw)
                .map_err(|e| R3xError::Storage(format!("decode subscription: {e}")))?;
            self.unseal_subscription_from_storage(&mut sub)?;
            items.push(sub);
        }
        Ok(items)
    }

    pub fn get_subscription(&self, id: Uuid) -> Result<Option<Subscription>, R3xError> {
        let raw: Option<String> = {
            let conn = self.conn.lock();
            conn.prepare_cached("SELECT data_json FROM subscriptions WHERE id = ?1")
                .map_err(|e| R3xError::Storage(format!("prepare get_subscription: {e}")))?
                .query_row(params![id.to_string()], |row| row.get(0))
                .optional()
                .map_err(|e| R3xError::Storage(format!("query get_subscription: {e}")))?
        };
        raw.map(|s| {
            let mut sub: Subscription = serde_json::from_str(&s)
                .map_err(|e| R3xError::Storage(format!("decode subscription: {e}")))?;
            self.unseal_subscription_from_storage(&mut sub)?;
            Ok(sub)
        })
        .transpose()
    }

    pub fn delete_subscription(&self, id: Uuid) -> Result<(), R3xError> {
        let conn = self.conn.lock();
        conn.prepare_cached("DELETE FROM subscriptions WHERE id = ?1")
            .map_err(|e| R3xError::Storage(format!("prepare delete subscription: {e}")))?
            .execute(params![id.to_string()])
            .map_err(|e| R3xError::Storage(format!("delete subscription: {e}")))?;
        Ok(())
    }

    pub fn upsert_profile(&self, profile: &Profile) -> Result<(), R3xError> {
        self.upsert_profiles_batch(std::slice::from_ref(profile))
    }

    pub fn upsert_profiles_batch(&self, profiles: &[Profile]) -> Result<(), R3xError> {
        if profiles.is_empty() {
            return Ok(());
        }
        let mut prepared_rows = Vec::with_capacity(profiles.len());
        for profile in profiles {
            let sealed = self.seal_profile_for_storage(profile)?;
            let sub_id = match &sealed.source {
                ProfileSource::Subscription { subscription_id } => {
                    Some(subscription_id.to_string())
                }
                _ => None,
            };
            let protocol_str = format!("{:?}", sealed.protocol.protocol_type);
            let json = serde_json::to_string(&sealed)
                .map_err(|e| R3xError::Storage(format!("serialize profile: {e}")))?;
            prepared_rows.push((sealed, sub_id, protocol_str, json));
        }

        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| R3xError::Storage(format!("begin batch upsert tx: {e}")))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO profiles (id, subscription_id, name, custom_name, favorite, protocol, latency_ms, data_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                       subscription_id = excluded.subscription_id,
                       name = excluded.name,
                       custom_name = excluded.custom_name,
                       favorite = excluded.favorite,
                       protocol = excluded.protocol,
                       latency_ms = excluded.latency_ms,
                       data_json = excluded.data_json,
                       updated_at = excluded.updated_at",
                )
                .map_err(|e| R3xError::Storage(format!("prepare upsert profile: {e}")))?;
            for (sealed, sub_id, protocol_str, json) in &prepared_rows {
                stmt.execute(params![
                    sealed.id.to_string(),
                    sub_id,
                    sealed.name,
                    sealed.custom_name,
                    i32::from(sealed.favorite),
                    protocol_str,
                    sealed.latency_ms.map(i64::from),
                    json,
                    sealed.updated_at.to_rfc3339(),
                ])
                .map_err(|e| R3xError::Storage(format!("upsert profile: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| R3xError::Storage(format!("commit batch upsert profiles: {e}")))?;
        Ok(())
    }

    pub fn replace_subscription_profiles(
        &self,
        subscription_id: Uuid,
        profiles: &[Profile],
    ) -> Result<(), R3xError> {
        let existing_raw: Vec<String> = {
            let conn = self.conn.lock();
            let mut stmt = conn
                .prepare_cached("SELECT data_json FROM profiles WHERE subscription_id = ?1")
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![subscription_id.to_string()], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            let mut prev = Vec::new();
            for r in rows {
                prev.push(r.map_err(|e| R3xError::Storage(e.to_string()))?);
            }
            prev
        };

        let mut existing_by_fp: HashMap<String, (bool, Option<String>)> =
            HashMap::with_capacity(existing_raw.len());
        for raw in existing_raw {
            if let Ok(p) = serde_json::from_str::<Profile>(&raw) {
                existing_by_fp
                    .entry(p.dedup_fingerprint())
                    .or_insert((p.favorite, p.custom_name));
            }
        }

        let mut prepared_rows = Vec::with_capacity(profiles.len());
        for p in profiles {
            let mut merged = p.clone();
            if let Some((fav, custom_name)) = existing_by_fp.get(&merged.dedup_fingerprint()) {
                merged.favorite = *fav || p.favorite;
                if merged.custom_name.is_none() {
                    merged.custom_name = custom_name.clone();
                }
            }
            let sealed = self.seal_profile_for_storage(&merged)?;
            let json = serde_json::to_string(&sealed)
                .map_err(|e| R3xError::Storage(format!("serialize profile: {e}")))?;
            let protocol_str = format!("{:?}", sealed.protocol.protocol_type);
            prepared_rows.push((sealed, protocol_str, json));
        }

        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| R3xError::Storage(format!("begin tx: {e}")))?;

        tx.execute(
            "DELETE FROM profiles WHERE subscription_id = ?1",
            params![subscription_id.to_string()],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO profiles (id, subscription_id, name, custom_name, favorite, protocol, latency_ms, data_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )
                .map_err(|e| R3xError::Storage(format!("prepare insert profile: {e}")))?;
            for (sealed, protocol_str, json) in &prepared_rows {
                stmt.execute(params![
                    sealed.id.to_string(),
                    subscription_id.to_string(),
                    sealed.name,
                    sealed.custom_name,
                    i32::from(sealed.favorite),
                    protocol_str,
                    sealed.latency_ms.map(i64::from),
                    json,
                    sealed.updated_at.to_rfc3339(),
                ])
                .map_err(|e| R3xError::Storage(format!("insert profile in tx: {e}")))?;
            }
        }

        tx.commit()
            .map_err(|e| R3xError::Storage(format!("commit replace profiles: {e}")))?;
        Ok(())
    }

    pub fn list_profiles(&self) -> Result<Vec<Profile>, R3xError> {
        let raw_items: Vec<String> = {
            let conn = self.conn.lock();
            let mut stmt = conn
                .prepare_cached("SELECT data_json FROM profiles ORDER BY favorite DESC, name ASC")
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| R3xError::Storage(e.to_string()))?);
            }
            out
        };
        let mut out = Vec::with_capacity(raw_items.len());
        for raw in raw_items {
            let mut p: Profile = serde_json::from_str(&raw)
                .map_err(|e| R3xError::Storage(format!("decode profile: {e}")))?;
            self.unseal_profile_from_storage(&mut p)?;
            out.push(p);
        }
        Ok(out)
    }

    pub fn get_profile(&self, id: Uuid) -> Result<Option<Profile>, R3xError> {
        let raw: Option<String> = {
            let conn = self.conn.lock();
            conn.prepare_cached("SELECT data_json FROM profiles WHERE id = ?1")
                .map_err(|e| R3xError::Storage(e.to_string()))?
                .query_row(params![id.to_string()], |row| row.get(0))
                .optional()
                .map_err(|e| R3xError::Storage(e.to_string()))?
        };
        raw.map(|s| {
            let mut p: Profile = serde_json::from_str(&s)
                .map_err(|e| R3xError::Storage(format!("decode profile: {e}")))?;
            self.unseal_profile_from_storage(&mut p)?;
            Ok(p)
        })
        .transpose()
    }

    pub fn get_first_profile(&self) -> Result<Option<Profile>, R3xError> {
        let raw: Option<String> = {
            let conn = self.conn.lock();
            conn.prepare_cached(
                "SELECT data_json FROM profiles ORDER BY favorite DESC, name ASC LIMIT 1",
            )
            .map_err(|e| R3xError::Storage(e.to_string()))?
            .query_row([], |row| row.get(0))
            .optional()
            .map_err(|e| R3xError::Storage(e.to_string()))?
        };
        raw.map(|s| {
            let mut p: Profile = serde_json::from_str(&s)
                .map_err(|e| R3xError::Storage(format!("decode profile: {e}")))?;
            self.unseal_profile_from_storage(&mut p)?;
            Ok(p)
        })
        .transpose()
    }

    pub fn delete_profile(&self, id: Uuid) -> Result<(), R3xError> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM profiles WHERE id = ?1",
            params![id.to_string()],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), R3xError> {
        let json = serde_json::to_string(settings)
            .map_err(|e| R3xError::Storage(format!("serialize settings: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO settings (key, value_json, updated_at) VALUES ('app', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![json, Utc::now().to_rfc3339()],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_settings(&self) -> Result<AppSettings, R3xError> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'app'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        match raw {
            Some(s) => serde_json::from_str(&s)
                .map_err(|e| R3xError::Storage(format!("decode settings: {e}"))),
            None => Ok(AppSettings::default()),
        }
    }

    pub fn save_dns_config(&self, dns: &DnsConfig) -> Result<(), R3xError> {
        let json = serde_json::to_string(dns)
            .map_err(|e| R3xError::Storage(format!("serialize dns: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO dns_profiles (id, is_active, data_json, updated_at) VALUES ('default', 1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at",
            params![json, Utc::now().to_rfc3339()],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_dns_config(&self) -> Result<DnsConfig, R3xError> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT data_json FROM dns_profiles WHERE is_active = 1 LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        match raw {
            Some(s) => {
                serde_json::from_str(&s).map_err(|e| R3xError::Storage(format!("decode dns: {e}")))
            }
            None => Ok(DnsConfig::default()),
        }
    }

    pub fn upsert_routing_rule(&self, rule: &RoutingRule) -> Result<(), R3xError> {
        self.upsert_routing_rules_batch(std::slice::from_ref(rule))
    }

    pub fn upsert_routing_rules_batch(&self, rules: &[RoutingRule]) -> Result<(), R3xError> {
        if rules.is_empty() {
            return Ok(());
        }
        let mut rows = Vec::with_capacity(rules.len());
        for rule in rules {
            let json = serde_json::to_string(rule)
                .map_err(|e| R3xError::Storage(format!("serialize routing rule: {e}")))?;
            rows.push((rule, json));
        }
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| R3xError::Storage(format!("begin rules tx: {e}")))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO routing_rules (id, priority, enabled, group_name, data_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                       priority = excluded.priority,
                       enabled = excluded.enabled,
                       group_name = excluded.group_name,
                       data_json = excluded.data_json",
                )
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            for (rule, json) in &rows {
                stmt.execute(params![
                    rule.id.to_string(),
                    rule.priority,
                    i32::from(rule.enabled),
                    rule.group,
                    json
                ])
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            }
        }
        tx.commit()
            .map_err(|e| R3xError::Storage(format!("commit rules tx: {e}")))?;
        Ok(())
    }

    pub fn get_routing_rule(&self, id: Uuid) -> Result<Option<RoutingRule>, R3xError> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .prepare_cached("SELECT data_json FROM routing_rules WHERE id = ?1")
            .map_err(|e| R3xError::Storage(e.to_string()))?
            .query_row(params![id.to_string()], |row| row.get(0))
            .optional()
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        raw.map(|s| {
            serde_json::from_str(&s).map_err(|e| R3xError::Storage(format!("decode rule: {e}")))
        })
        .transpose()
    }

    pub fn list_routing_rules(&self) -> Result<Vec<RoutingRule>, R3xError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare_cached("SELECT data_json FROM routing_rules ORDER BY priority ASC")
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        let mut rules = Vec::new();
        for r in rows {
            let raw = r.map_err(|e| R3xError::Storage(e.to_string()))?;
            let rule: RoutingRule = serde_json::from_str(&raw)
                .map_err(|e| R3xError::Storage(format!("decode rule: {e}")))?;
            rules.push(rule);
        }
        Ok(rules)
    }

    pub fn delete_routing_rule(&self, id: Uuid) -> Result<(), R3xError> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM routing_rules WHERE id = ?1",
            params![id.to_string()],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn upsert_rule_set(&self, rs: &RuleSet) -> Result<(), R3xError> {
        let json = serde_json::to_string(rs)
            .map_err(|e| R3xError::Storage(format!("serialize rule set: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO rule_sets (id, tag, enabled, data_json) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET tag = excluded.tag, enabled = excluded.enabled, data_json = excluded.data_json",
            params![rs.id.to_string(), rs.tag, i32::from(rs.enabled), json],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn delete_rule_set(&self, id: Uuid) -> Result<(), R3xError> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM rule_sets WHERE id = ?1",
            params![id.to_string()],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_rule_sets(&self) -> Result<Vec<RuleSet>, R3xError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT data_json FROM rule_sets ORDER BY tag ASC")
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let raw = r.map_err(|e| R3xError::Storage(e.to_string()))?;
            out.push(
                serde_json::from_str(&raw)
                    .map_err(|e| R3xError::Storage(format!("decode rule_set: {e}")))?,
            );
        }
        Ok(out)
    }

    pub fn append_connection_history(
        &self,
        entry: &ConnectionHistoryEntry,
    ) -> Result<(), R3xError> {
        let json = serde_json::to_string(entry)
            .map_err(|e| R3xError::Storage(format!("serialize history: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO connection_history (id, profile_id, started_at, ended_at, data_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET ended_at = excluded.ended_at, data_json = excluded.data_json",
            params![
                entry.id.to_string(),
                entry.profile_id.to_string(),
                entry.started_at.to_rfc3339(),
                entry.ended_at.map(|t| t.to_rfc3339()),
                json
            ],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        let _ = conn.execute(
            "DELETE FROM connection_history
             WHERE id NOT IN (SELECT id FROM connection_history ORDER BY started_at DESC LIMIT ?1)",
            params![MAX_CONNECTION_HISTORY],
        );
        Ok(())
    }

    pub fn list_connection_history(
        &self,
        limit: usize,
    ) -> Result<Vec<ConnectionHistoryEntry>, R3xError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT data_json FROM connection_history ORDER BY started_at DESC LIMIT ?1")
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |row| row.get::<_, String>(0))
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let raw = r.map_err(|e| R3xError::Storage(e.to_string()))?;
            out.push(
                serde_json::from_str(&raw)
                    .map_err(|e| R3xError::Storage(format!("decode history: {e}")))?,
            );
        }
        Ok(out)
    }

    pub fn clear_connection_history(&self) -> Result<(), R3xError> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM connection_history", [])
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn save_core_metadata(
        &self,
        manifest: &CoreManifest,
        install_state: &CoreInstallState,
    ) -> Result<(), R3xError> {
        let core_key =
            serde_json::to_string(&manifest.id).map_err(|e| R3xError::Storage(e.to_string()))?;
        let m_json =
            serde_json::to_string(manifest).map_err(|e| R3xError::Storage(e.to_string()))?;
        let s_json =
            serde_json::to_string(install_state).map_err(|e| R3xError::Storage(e.to_string()))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO core_metadata (core_id, manifest_json, install_state_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(core_id) DO UPDATE SET
               manifest_json = excluded.manifest_json,
               install_state_json = excluded.install_state_json,
               updated_at = excluded.updated_at",
            params![core_key, m_json, s_json, Utc::now().to_rfc3339()],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_core_metadata(
        &self,
        core_id: CoreId,
    ) -> Result<Option<(CoreManifest, CoreInstallState)>, R3xError> {
        let core_key =
            serde_json::to_string(&core_id).map_err(|e| R3xError::Storage(e.to_string()))?;
        let conn = self.conn.lock();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT manifest_json, install_state_json FROM core_metadata WHERE core_id = ?1",
                params![core_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| R3xError::Storage(e.to_string()))?;
        match row {
            Some((m_raw, s_raw)) => {
                let m = serde_json::from_str(&m_raw)
                    .map_err(|e| R3xError::Storage(format!("decode manifest: {e}")))?;
                let s = serde_json::from_str(&s_raw)
                    .map_err(|e| R3xError::Storage(format!("decode install state: {e}")))?;
                Ok(Some((m, s)))
            }
            None => Ok(None),
        }
    }

    pub fn save_diagnostic_report(&self, report: &DiagnosticReport) -> Result<(), R3xError> {
        let json = serde_json::to_string(report)
            .map_err(|e| R3xError::Storage(format!("serialize report: {e}")))?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO diagnostic_results (generated_at, report_json) VALUES (?1, ?2)",
            params![report.generated_at.to_rfc3339(), json],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        let _ = conn.execute(
            "DELETE FROM diagnostic_results
             WHERE id NOT IN (SELECT id FROM diagnostic_results ORDER BY id DESC LIMIT ?1)",
            params![MAX_DIAGNOSTIC_RESULTS],
        );
        Ok(())
    }

    pub fn export_bundle(&self) -> Result<ExportBundle, R3xError> {
        Ok(ExportBundle {
            format_version: 1,
            exported_at: Utc::now().to_rfc3339(),
            settings: self.load_settings()?,
            dns: self.load_dns_config()?,
            subscriptions: self.list_subscriptions()?,
            profiles: self.list_profiles()?,
            routing_rules: self.list_routing_rules()?,
            rule_sets: self.list_rule_sets()?,
        })
    }

    pub fn import_bundle(&self, bundle: &ExportBundle) -> Result<(), R3xError> {
        if bundle.format_version != 1 {
            return Err(R3xError::Validation(format!(
                "unsupported export bundle version {}",
                bundle.format_version
            )));
        }
        let settings_json = serde_json::to_string(&bundle.settings)
            .map_err(|e| R3xError::Storage(format!("serialize settings: {e}")))?;
        let dns_json = serde_json::to_string(&bundle.dns)
            .map_err(|e| R3xError::Storage(format!("serialize dns: {e}")))?;

        let mut sealed_subs = Vec::with_capacity(bundle.subscriptions.len());
        for sub in &bundle.subscriptions {
            let sealed = self.seal_subscription_for_storage(sub)?;
            let json = serde_json::to_string(&sealed)
                .map_err(|e| R3xError::Storage(format!("serialize subscription: {e}")))?;
            let status_str = serde_json::to_string(&sealed.status)
                .map_err(|e| R3xError::Storage(format!("serialize status: {e}")))?;
            sealed_subs.push((sealed, status_str, json));
        }

        let mut sealed_profiles = Vec::with_capacity(bundle.profiles.len());
        for profile in &bundle.profiles {
            let sealed = self.seal_profile_for_storage(profile)?;
            let sub_id = match &sealed.source {
                ProfileSource::Subscription { subscription_id } => {
                    Some(subscription_id.to_string())
                }
                _ => None,
            };
            let protocol_str = format!("{:?}", sealed.protocol.protocol_type);
            let json = serde_json::to_string(&sealed)
                .map_err(|e| R3xError::Storage(format!("serialize profile: {e}")))?;
            sealed_profiles.push((sealed, sub_id, protocol_str, json));
        }

        let mut rules_rows = Vec::with_capacity(bundle.routing_rules.len());
        for rule in &bundle.routing_rules {
            let json = serde_json::to_string(rule)
                .map_err(|e| R3xError::Storage(format!("serialize routing rule: {e}")))?;
            rules_rows.push((rule, json));
        }

        let mut rs_rows = Vec::with_capacity(bundle.rule_sets.len());
        for rs in &bundle.rule_sets {
            let json = serde_json::to_string(rs)
                .map_err(|e| R3xError::Storage(format!("serialize rule set: {e}")))?;
            rs_rows.push((rs, json));
        }

        let now = Utc::now().to_rfc3339();
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| R3xError::Storage(format!("begin import_bundle tx: {e}")))?;

        tx.execute(
            "INSERT INTO settings (key, value_json, updated_at) VALUES ('app', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![settings_json, now],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO dns_profiles (id, is_active, data_json, updated_at) VALUES ('default', 1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at",
            params![dns_json, now],
        )
        .map_err(|e| R3xError::Storage(e.to_string()))?;

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO subscriptions (id, name, enabled, pinned, status, data_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO UPDATE SET
                       name = excluded.name,
                       enabled = excluded.enabled,
                       pinned = excluded.pinned,
                       status = excluded.status,
                       data_json = excluded.data_json,
                       updated_at = excluded.updated_at",
                )
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            for (sealed, status_str, json) in &sealed_subs {
                stmt.execute(params![
                    sealed.id.to_string(),
                    sealed.name,
                    i32::from(sealed.enabled),
                    i32::from(sealed.pinned),
                    status_str,
                    json,
                    sealed.updated_at.to_rfc3339(),
                ])
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            }
        }
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO profiles (id, subscription_id, name, custom_name, favorite, protocol, latency_ms, data_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                       subscription_id = excluded.subscription_id,
                       name = excluded.name,
                       custom_name = excluded.custom_name,
                       favorite = excluded.favorite,
                       protocol = excluded.protocol,
                       latency_ms = excluded.latency_ms,
                       data_json = excluded.data_json,
                       updated_at = excluded.updated_at",
                )
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            for (sealed, sub_id, protocol_str, json) in &sealed_profiles {
                stmt.execute(params![
                    sealed.id.to_string(),
                    sub_id,
                    sealed.name,
                    sealed.custom_name,
                    i32::from(sealed.favorite),
                    protocol_str,
                    sealed.latency_ms.map(i64::from),
                    json,
                    sealed.updated_at.to_rfc3339(),
                ])
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            }
        }
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO routing_rules (id, priority, enabled, group_name, data_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                       priority = excluded.priority,
                       enabled = excluded.enabled,
                       group_name = excluded.group_name,
                       data_json = excluded.data_json",
                )
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            for (rule, json) in &rules_rows {
                stmt.execute(params![
                    rule.id.to_string(),
                    rule.priority,
                    i32::from(rule.enabled),
                    rule.group,
                    json,
                ])
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            }
        }
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO rule_sets (id, tag, enabled, data_json) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(id) DO UPDATE SET tag = excluded.tag, enabled = excluded.enabled, data_json = excluded.data_json",
                )
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            for (rs, json) in &rs_rows {
                stmt.execute(params![
                    rs.id.to_string(),
                    rs.tag,
                    i32::from(rs.enabled),
                    json,
                ])
                .map_err(|e| R3xError::Storage(e.to_string()))?;
            }
        }

        tx.commit()
            .map_err(|e| R3xError::Storage(format!("commit import_bundle tx: {e}")))?;
        Ok(())
    }

    pub fn export_encrypted_backup(&self, passphrase: &str) -> Result<EncryptedEnvelope, R3xError> {
        let bundle = self.export_bundle()?;
        let bytes = Zeroizing::new(
            serde_json::to_vec(&bundle)
                .map_err(|e| R3xError::Storage(format!("serialize bundle: {e}")))?,
        );
        encrypt_backup(bytes.as_ref(), passphrase)
    }

    pub fn restore_encrypted_backup(
        &self,
        envelope: &EncryptedEnvelope,
        passphrase: &str,
    ) -> Result<(), R3xError> {
        let plain = Zeroizing::new(decrypt_backup(envelope, passphrase)?);
        let bundle: ExportBundle = serde_json::from_slice(plain.as_ref())
            .map_err(|e| R3xError::Validation(format!("corrupt backup bundle JSON: {e}")))?;
        self.import_bundle(&bundle)
    }
}
