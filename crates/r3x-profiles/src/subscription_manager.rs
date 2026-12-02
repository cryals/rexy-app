use crate::formats::parse_import_payload;
use crate::headers::parse_subscription_headers;
use chrono::Utc;
use r3x_domain::{
    CorePreference, ProfileSource, R3xError, Subscription, SubscriptionImportSource,
    SubscriptionMetadata, SubscriptionStatus,
};
use r3x_security::{
    MAX_SUBSCRIPTION_BYTES, Redactor, is_forbidden_ip, validate_remote_subscription_url,
};
use r3x_storage::R3xDatabase;
use reqwest::Client;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use uuid::Uuid;

static CRYPTO_INIT: OnceLock<()> = OnceLock::new();
static DEFAULT_SUB_CLIENT: OnceLock<Client> = OnceLock::new();

fn ensure_rustls_provider() {
    CRYPTO_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

struct SsrfSafeDnsResolver;

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let safe: Vec<SocketAddr> = addrs.filter(|sa| !is_forbidden_ip(sa.ip())).collect();
            if safe.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "resolved address for '{host}' is forbidden (private/loopback/link-local)"
                    ),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(safe.into_iter()) as Addrs)
        })
    }
}

pub fn build_http_client(timeout_secs: u64) -> Result<Client, R3xError> {
    if timeout_secs == 20
        && let Some(cached) = DEFAULT_SUB_CLIENT.get()
    {
        return Ok(cached.clone());
    }
    ensure_rustls_provider();
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        match validate_remote_subscription_url(attempt.url().as_str()) {
            Ok(_) => attempt.follow(),
            Err(err) => attempt.error(err.to_string()),
        }
    });
    let client = Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(redirect_policy)
        .dns_resolver(Arc::new(SsrfSafeDnsResolver))
        .use_preconfigured_tls(tls_config)
        .user_agent(concat!("R3X/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| R3xError::Network(format!("failed constructing HTTP client: {e}")))?;
    if timeout_secs == 20 {
        let _ = DEFAULT_SUB_CLIENT.set(client.clone());
    }
    Ok(client)
}

#[derive(Clone)]
pub struct SubscriptionManager {
    client: Client,
    db: Arc<R3xDatabase>,
    #[cfg(test)]
    allow_local_mock_http: bool,
}

impl SubscriptionManager {
    pub fn new(db: Arc<R3xDatabase>) -> Result<Self, R3xError> {
        let client = build_http_client(20)?;
        Ok(Self {
            client,
            db,
            #[cfg(test)]
            allow_local_mock_http: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_local_mock_test(db: Arc<R3xDatabase>) -> Result<Self, R3xError> {
        ensure_rustls_provider();
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| R3xError::Network(format!("failed constructing mock HTTP client: {e}")))?;
        Ok(Self {
            client,
            db,
            allow_local_mock_http: true,
        })
    }

    fn validate_source_url(&self, raw_url: &str) -> Result<url::Url, R3xError> {
        #[cfg(test)]
        if self.allow_local_mock_http {
            return url::Url::parse(raw_url.trim())
                .map_err(|e| R3xError::Validation(format!("invalid test subscription URL: {e}")));
        }
        validate_remote_subscription_url(raw_url)
    }

    pub fn create_and_import_local(
        &self,
        name: String,
        source: SubscriptionImportSource,
        payload: &[u8],
    ) -> Result<Subscription, R3xError> {
        let now = Utc::now();
        let sub_id = Uuid::new_v4();
        let parsed = parse_import_payload(
            payload,
            ProfileSource::Subscription {
                subscription_id: sub_id,
            },
        )?;

        let sub = Subscription {
            id: sub_id,
            name,
            source,
            enabled: true,
            pinned: false,
            status: SubscriptionStatus::Active,
            metadata: SubscriptionMetadata::default(),
            core_preference: CorePreference::Auto,
            last_updated_at: Some(now),
            last_error: None,
            server_count: parsed.profiles.len(),
            created_at: now,
            updated_at: now,
        };
        self.db.upsert_subscription(&sub)?;
        self.db
            .replace_subscription_profiles(sub_id, &parsed.profiles)?;
        Ok(sub)
    }

    pub async fn add_remote_and_fetch(
        &self,
        name: Option<String>,
        raw_url: &str,
    ) -> Result<Subscription, R3xError> {
        let valid_url = self.validate_source_url(raw_url)?;
        let now = Utc::now();
        let sub_id = Uuid::new_v4();
        let mut sub = Subscription {
            id: sub_id,
            name: name.unwrap_or_else(|| valid_url.host_str().unwrap_or("Subscription").to_owned()),
            source: SubscriptionImportSource::RemoteUrl {
                url: valid_url.to_string(),
            },
            enabled: true,
            pinned: false,
            status: SubscriptionStatus::Active,
            metadata: SubscriptionMetadata::default(),
            core_preference: CorePreference::Auto,
            last_updated_at: None,
            last_error: None,
            server_count: 0,
            created_at: now,
            updated_at: now,
        };
        self.db.upsert_subscription(&sub)?;

        match self.refresh_subscription(sub.id).await {
            Ok(updated) => Ok(updated),
            Err(err) => {
                sub.status = SubscriptionStatus::Error;
                let cleaned = r3x_security::redact_url_paths(&err.to_string());
                sub.last_error = Some(Redactor::redact_str(&cleaned));
                let _ = self.db.upsert_subscription(&sub);
                Err(err)
            }
        }
    }

    pub async fn refresh_subscription(&self, id: Uuid) -> Result<Subscription, R3xError> {
        let mut sub = self
            .db
            .get_subscription(id)?
            .ok_or_else(|| R3xError::Validation(format!("subscription {id} not found")))?;

        let url = match &sub.source {
            SubscriptionImportSource::RemoteUrl { url } => self.validate_source_url(url)?,
            _ => {
                return Err(R3xError::Validation(
                    "local subscription cannot be refreshed over HTTP".to_owned(),
                ));
            }
        };

        let res = self.fetch_and_parse(id, url.as_str()).await;
        match res {
            Ok((parsed_headers, parsed_profiles)) => {
                let now = Utc::now();
                if let Some(title) = parsed_headers.title
                    && sub.name.trim().is_empty()
                {
                    sub.name = title;
                }
                sub.metadata = parsed_headers.metadata;
                sub.status = match sub.metadata.expire_at {
                    Some(exp) if exp < now => SubscriptionStatus::Expired,
                    Some(exp) if exp < now + chrono::Duration::days(7) => {
                        SubscriptionStatus::Expiring
                    }
                    _ => SubscriptionStatus::Active,
                };
                sub.last_updated_at = Some(now);
                sub.last_error = None;
                sub.server_count = parsed_profiles.len();
                sub.updated_at = now;

                self.db.upsert_subscription(&sub)?;
                self.db
                    .replace_subscription_profiles(id, &parsed_profiles)?;
                Ok(sub)
            }
            Err(err) => {
                // Never overwrite last working profiles on refresh error.
                sub.status = SubscriptionStatus::Error;
                let cleaned = r3x_security::redact_url_paths(&err.to_string());
                sub.last_error = Some(Redactor::redact_str(&cleaned));
                sub.updated_at = Utc::now();
                let _ = self.db.upsert_subscription(&sub);
                Err(err)
            }
        }
    }

    async fn fetch_and_parse(
        &self,
        sub_id: Uuid,
        url: &str,
    ) -> Result<
        (
            crate::headers::ParsedSubscriptionHeaders,
            Vec<r3x_domain::Profile>,
        ),
        R3xError,
    > {
        let mut resp = self.client.get(url).send().await.map_err(|e| {
            let cleaned =
                r3x_security::redact_url_paths(&format!("subscription request failed: {e}"));
            R3xError::Network(Redactor::redact_str(&cleaned))
        })?;

        if let Some(remote_sa) = resp.remote_addr()
            && is_forbidden_ip(remote_sa.ip())
        {
            #[cfg(not(test))]
            return Err(R3xError::SecurityViolation(format!(
                "refusing remote subscription connection to forbidden address {}",
                remote_sa.ip()
            )));
            #[cfg(test)]
            if !self.allow_local_mock_http {
                return Err(R3xError::SecurityViolation(format!(
                    "refusing remote subscription connection to forbidden address {}",
                    remote_sa.ip()
                )));
            }
        }

        if !resp.status().is_success() {
            return Err(R3xError::Network(format!(
                "subscription server returned HTTP {}",
                resp.status()
            )));
        }

        if let Some(len) = resp.content_length()
            && len as usize > MAX_SUBSCRIPTION_BYTES
        {
            return Err(R3xError::Validation(format!(
                "subscription Content-Length {len} exceeds {MAX_SUBSCRIPTION_BYTES} byte limit"
            )));
        }

        let headers = parse_subscription_headers(resp.headers());
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            let cleaned =
                r3x_security::redact_url_paths(&format!("failed reading subscription body: {e}"));
            R3xError::Network(Redactor::redact_str(&cleaned))
        })? {
            if body.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
                return Err(R3xError::Validation(format!(
                    "subscription payload exceeded {MAX_SUBSCRIPTION_BYTES} byte limit"
                )));
            }
            body.extend_from_slice(&chunk);
        }

        let parsed = parse_import_payload(
            &body,
            ProfileSource::Subscription {
                subscription_id: sub_id,
            },
        )?;
        Ok((headers, parsed.profiles))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn subscription_manager_preserves_existing_profiles_on_refresh_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let fail_mode = Arc::new(AtomicBool::new(false));
        let fail_srv = Arc::clone(&fail_mode);

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let should_fail = fail_srv.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    if should_fail {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nfail",
                            )
                            .await;
                    } else {
                        let body = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443#LocalSrv";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSubscription-Userinfo: upload=10; download=90; total=1000\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let db = Arc::new(R3xDatabase::open_in_memory().expect("db"));
        let mgr = SubscriptionManager::new_for_local_mock_test(Arc::clone(&db)).expect("mgr");
        let sub = mgr
            .add_remote_and_fetch(Some("LocalFeed".to_owned()), &format!("http://{addr}/sub"))
            .await
            .expect("initial fetch");
        assert_eq!(sub.server_count, 1);
        assert_eq!(db.list_profiles().expect("profiles").len(), 1);

        fail_mode.store(true, Ordering::Relaxed);
        assert!(mgr.refresh_subscription(sub.id).await.is_err());

        assert_eq!(db.list_profiles().expect("preserved profiles").len(), 1);
        let subs = db.list_subscriptions().expect("subs");
        assert_eq!(subs[0].status, SubscriptionStatus::Error);
    }
}
