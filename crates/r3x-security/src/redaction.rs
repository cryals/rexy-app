use r3x_domain::{DiagnosticReport, LogEntry};
use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

static URI_CREDENTIAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://)([^/@\s]{1,256})@")
        .unwrap_or_else(|_| unreachable!("static regex must compile"))
});

static OPAQUE_URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(vmess|ssr|ss)://[A-Za-z0-9+/=_-]{8,}")
        .unwrap_or_else(|_| unreachable!("static regex must compile"))
});

static QUERY_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([?&](?:token|key|auth|pass|password|pwd|secret|pbk|sid|shortId|obfs-password|obfsPassword|sni_secret|uuid|id|psk|privateKey|publicKey)=)([^&\s#]+)")
        .unwrap_or_else(|_| unreachable!("static regex must compile"))
});

static JSON_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)("(?:password|pass|uuid|id|private[_-]?key|preshared[_-]?key|pre_shared_key|psk|token|secret|auth|public[_-]?key|short[_-]?id|obfs-password|obfsPassword|passphrase|authorization|credential)"\s*:\s*")([^"]*)(")"#)
        .unwrap_or_else(|_| unreachable!("static regex must compile"))
});

static KV_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)(?:^|([\s,;]))((?:uuid|private[-_]?key|preshared[-_]?key|pre_shared_key|psk|PrivateKey|PresharedKey|Password|Secret|Token|Auth|Passphrase|obfs-password|Authorization)\s*[:=]\s*)([^\r\n,;]+)")
        .unwrap_or_else(|_| unreachable!("static regex must compile"))
});

static URL_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(https?://)(?:[^/@\s]+@)?([A-Za-z0-9.\[\]:-]+)(/[^\s"'<>),;]*)"#)
        .unwrap_or_else(|_| unreachable!("static regex must compile"))
});

#[must_use]
pub fn redact_url_paths(input: &str) -> String {
    if !input.contains("://") {
        return input.to_owned();
    }
    URL_PATH_RE
        .replace_all(input, "${1}${2}/[REDACTED]")
        .into_owned()
}

static CLI_FLAG_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(--?(?:password|token|secret|passphrase|auth)(?:=|\s+))([^\s]+)")
        .unwrap_or_else(|_| unreachable!("static regex must compile"))
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")
        .unwrap_or_else(|_| unreachable!("static regex must compile"))
});

pub struct Redactor;

impl Redactor {
    #[must_use]
    pub fn redact_str(input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let mut cur: Cow<'_, str> = Cow::Borrowed(input);
        if cur.contains("://") {
            if cur.contains('@') {
                cur = Cow::Owned(
                    URI_CREDENTIAL_RE
                        .replace_all(&cur, "${1}[REDACTED]@")
                        .into_owned(),
                );
            }
            if cur.contains("://") {
                cur = Cow::Owned(
                    OPAQUE_URI_RE
                        .replace_all(&cur, "${1}://[REDACTED]")
                        .into_owned(),
                );
            }
        }
        if cur.contains('?') || cur.contains('&') {
            cur = Cow::Owned(
                QUERY_SECRET_RE
                    .replace_all(&cur, "${1}[REDACTED]")
                    .into_owned(),
            );
        }
        if cur.contains('"') {
            cur = Cow::Owned(
                JSON_SECRET_RE
                    .replace_all(&cur, "${1}[REDACTED]${3}")
                    .into_owned(),
            );
        }
        if cur.contains(':') || cur.contains('=') {
            cur = Cow::Owned(
                KV_SECRET_RE
                    .replace_all(&cur, "${1}${2}[REDACTED]")
                    .into_owned(),
            );
        }
        if cur.contains("--") || cur.contains(" -") {
            cur = Cow::Owned(
                CLI_FLAG_SECRET_RE
                    .replace_all(&cur, "${1}[REDACTED]")
                    .into_owned(),
            );
        }
        if cur.contains(' ') {
            cur = Cow::Owned(BEARER_RE.replace_all(&cur, "${1} [REDACTED]").into_owned());
        }
        cur.into_owned()
    }

    #[must_use]
    pub fn redact_log_entry(entry: &LogEntry) -> LogEntry {
        let mut cloned = entry.clone();
        cloned.message = Self::redact_str(&entry.message);
        cloned
    }

    #[must_use]
    pub fn redact_diagnostic_report(report: &DiagnosticReport) -> DiagnosticReport {
        let mut cloned = report.clone();
        for res in &mut cloned.results {
            res.summary = Self::redact_str(&res.summary);
            res.technical_details = Self::redact_str(&res.technical_details);
            for action in &mut res.suggested_actions {
                *action = Self::redact_str(action);
            }
        }
        cloned
    }
}
