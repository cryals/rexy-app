use parking_lot::RwLock;
use r3x_domain::Language;
use slint::SharedString;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::warn;

pub const EN_JSON: &str = include_str!("../resources/i18n/en.json");
pub const RU_JSON: &str = include_str!("../resources/i18n/ru.json");
pub const UK_JSON: &str = include_str!("../resources/i18n/uk.json");
pub const BE_JSON: &str = include_str!("../resources/i18n/be.json");
pub const KK_JSON: &str = include_str!("../resources/i18n/kk.json");

const BUILTIN_BUNDLES: &[(&str, &str)] = &[
    ("en", EN_JSON),
    ("ru", RU_JSON),
    ("uk", UK_JSON),
    ("be", BE_JSON),
    ("kk", KK_JSON),
];

type TranslationMap = Arc<HashMap<String, SharedString>>;

struct ActiveLocaleState {
    initialized: bool,
    requested: Language,
    active_code: String,
    active_map: TranslationMap,
    custom_overlay: TranslationMap,
}

fn parse_bundle_map(code: &str, raw_json: &str) -> TranslationMap {
    let raw: HashMap<String, String> = serde_json::from_str(raw_json)
        .unwrap_or_else(|err| panic!("invalid built-in locale bundle {code}.json: {err}"));
    let converted: HashMap<String, SharedString> = raw
        .into_iter()
        .map(|(k, v)| (k, SharedString::from(v)))
        .collect();
    Arc::new(converted)
}

/// Key-based runtime localization manager with lazy built-in translations,
/// system locale auto-detection, English fallback, and user overlay JSON files
/// loaded from `<data_dir>/locales/<code>.json`.
pub struct I18nManager {
    locales_dir: PathBuf,
    en_map: TranslationMap,
    builtin_cache: RwLock<HashMap<&'static str, TranslationMap>>,
    state: RwLock<ActiveLocaleState>,
}

impl I18nManager {
    pub fn new(locales_dir: &Path, initial: &Language) -> Self {
        let en_map = parse_bundle_map("en", EN_JSON);
        let mut cache = HashMap::new();
        cache.insert("en", Arc::clone(&en_map));

        let manager = Self {
            locales_dir: locales_dir.to_path_buf(),
            en_map: Arc::clone(&en_map),
            builtin_cache: RwLock::new(cache),
            state: RwLock::new(ActiveLocaleState {
                initialized: false,
                requested: Language::En,
                active_code: "en".to_string(),
                active_map: en_map,
                custom_overlay: Arc::new(HashMap::new()),
            }),
        };
        let _ = manager.set_language(initial);
        manager
    }

    pub fn locales_dir(&self) -> &Path {
        &self.locales_dir
    }

    pub fn available_builtin_codes() -> &'static [&'static str] {
        &["en", "ru", "uk", "be", "kk"]
    }

    pub fn requested_language(&self) -> Language {
        self.state.read().requested.clone()
    }

    pub fn active_code(&self) -> String {
        self.state.read().active_code.clone()
    }

    fn get_or_parse_builtin(&self, code: &str) -> Option<TranslationMap> {
        if let Some(cached) = self.builtin_cache.read().get(code) {
            return Some(Arc::clone(cached));
        }
        let (static_code, raw_json) = BUILTIN_BUNDLES.iter().find(|(c, _)| *c == code).copied()?;
        let parsed = parse_bundle_map(static_code, raw_json);
        let mut cache = self.builtin_cache.write();
        let entry = cache
            .entry(static_code)
            .or_insert_with(|| Arc::clone(&parsed));
        Some(Arc::clone(entry))
    }

    /// Switches active locale. Returns `(active_code, changed)` so callers can skip
    /// redundant UI invalidation when both requested language and resolved code match.
    pub fn set_language(&self, language: &Language) -> (String, bool) {
        let active_code = self.resolve_language_code(language);
        let primary = active_code
            .split('-')
            .next()
            .unwrap_or(active_code.as_str());

        let has_overlay_file = self.overlay_file_exists(primary)
            || (primary != active_code && self.overlay_file_exists(&active_code));

        {
            let guard = self.state.read();
            if guard.initialized
                && !has_overlay_file
                && guard.requested == *language
                && guard.active_code == active_code
                && guard.custom_overlay.is_empty()
            {
                return (active_code, false);
            }
        }

        let active_map = self
            .get_or_parse_builtin(&active_code)
            .or_else(|| self.get_or_parse_builtin(primary))
            .unwrap_or_else(|| Arc::clone(&self.en_map));

        let custom_overlay = Arc::new(self.load_overlay(&active_code, primary));

        let mut guard = self.state.write();
        let changed = !guard.initialized
            || guard.active_code != active_code
            || *guard.custom_overlay != *custom_overlay;
        guard.initialized = true;
        guard.requested = language.clone();
        guard.active_code = active_code.clone();
        guard.active_map = active_map;
        guard.custom_overlay = custom_overlay;
        (active_code, changed)
    }

    /// Zero-copy (`SharedString` refcount clone) lookup for Slint UI bindings.
    pub fn t_shared(&self, key: &str) -> SharedString {
        let guard = self.state.read();
        if let Some(val) = guard.custom_overlay.get(key) {
            return val.clone();
        }
        if let Some(val) = guard.active_map.get(key) {
            return val.clone();
        }
        drop(guard);
        if let Some(val) = self.en_map.get(key) {
            return val.clone();
        }
        SharedString::from(key)
    }

    pub fn t(&self, key: &str) -> String {
        self.t_shared(key).to_string()
    }

    pub fn tf(&self, key: &str, args: &[(&str, &str)]) -> String {
        let template = self.t_shared(key);
        if args.is_empty() || !template.as_str().contains('{') {
            return template.to_string();
        }
        format_template(template.as_str(), args)
    }

    fn resolve_language_code(&self, language: &Language) -> String {
        match language {
            Language::System => {
                let detected = sys_locale::get_locale();
                resolve_detected_locale(detected.as_deref(), &self.locales_dir)
            }
            Language::En => "en".to_string(),
            Language::Ru => "ru".to_string(),
            Language::Uk => "uk".to_string(),
            Language::Be => "be".to_string(),
            Language::Kk => "kk".to_string(),
            Language::Custom(raw) => sanitize_locale_code(raw).unwrap_or_else(|| "en".to_string()),
        }
    }

    fn overlay_file_exists(&self, code: &str) -> bool {
        sanitize_locale_code(code)
            .map(|safe| self.locales_dir.join(format!("{safe}.json")).is_file())
            .unwrap_or(false)
    }

    fn load_overlay(&self, active_code: &str, primary: &str) -> HashMap<String, SharedString> {
        let mut merged = HashMap::new();
        if primary != active_code {
            self.merge_overlay_file(primary, &mut merged);
        }
        self.merge_overlay_file(active_code, &mut merged);
        merged
    }

    fn merge_overlay_file(&self, code: &str, target: &mut HashMap<String, SharedString>) {
        let Some(safe_code) = sanitize_locale_code(code) else {
            return;
        };
        let path = self.locales_dir.join(format!("{safe_code}.json"));
        if !path.is_file() {
            return;
        }
        match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<HashMap<String, String>>(&raw) {
                Ok(parsed) => {
                    for (k, v) in parsed {
                        target.insert(k, SharedString::from(v));
                    }
                }
                Err(err) => {
                    warn!(
                        "Failed parsing custom locale overlay {}: {err}",
                        path.display()
                    );
                }
            },
            Err(err) => {
                warn!(
                    "Failed reading custom locale overlay {}: {err}",
                    path.display()
                );
            }
        }
    }
}

pub fn normalize_locale_tag(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .split(['.', '@'])
        .next()
        .unwrap_or("")
        .trim()
        .replace('_', "-")
        .to_ascii_lowercase();
    sanitize_locale_code(&stripped)
}

pub fn resolve_system_locale_code(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return "en".to_string();
    };
    let Some(norm) = normalize_locale_tag(raw) else {
        return "en".to_string();
    };
    let primary = norm.split('-').next().unwrap_or(norm.as_str());
    if BUILTIN_BUNDLES.iter().any(|(code, _)| *code == primary) {
        primary.to_string()
    } else {
        "en".to_string()
    }
}

fn resolve_detected_locale(raw: Option<&str>, locales_dir: &Path) -> String {
    let Some(raw) = raw else {
        return "en".to_string();
    };
    let Some(norm) = normalize_locale_tag(raw) else {
        return "en".to_string();
    };
    let primary = norm.split('-').next().unwrap_or(norm.as_str());

    if locales_dir.join(format!("{norm}.json")).is_file() {
        return norm;
    }
    if primary != norm && locales_dir.join(format!("{primary}.json")).is_file() {
        return primary.to_string();
    }
    if BUILTIN_BUNDLES.iter().any(|(code, _)| *code == primary) {
        return primary.to_string();
    }
    "en".to_string()
}

fn sanitize_locale_code(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .collect();
    if cleaned.is_empty() || cleaned == "system" {
        None
    } else {
        Some(cleaned)
    }
}

fn format_template(template: &str, args: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(open_idx) = rest.find('{') {
        out.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + 1..];
        if let Some(close_idx) = after_open.find('}') {
            let name = &after_open[..close_idx];
            if let Some((_, value)) = args.iter().find(|(k, _)| *k == name) {
                out.push_str(value);
            } else {
                out.push('{');
                out.push_str(name);
                out.push('}');
            }
            rest = &after_open[close_idx + 1..];
        } else {
            out.push('{');
            rest = after_open;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn extract_placeholders(value: &str) -> BTreeSet<String> {
        let mut placeholders = BTreeSet::new();
        let mut rest = value;
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            if let Some(close) = after.find('}') {
                let name = &after[..close];
                if !name.is_empty() && !name.contains('{') {
                    placeholders.insert(name.to_string());
                }
                rest = &after[close + 1..];
            } else {
                break;
            }
        }
        placeholders
    }

    fn collect_files(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
        let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {dir:?}: {e}"));
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                collect_files(&path, ext, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some(ext) {
                out.push(path);
            }
        }
    }

    fn extract_call_keys(src: &str, call_marker: &str) -> Vec<String> {
        let mut keys = Vec::new();
        let mut pos = 0;
        while let Some(found) = src[pos..].find(call_marker) {
            let start = pos + found + call_marker.len();
            let after = src[start..].trim_start();
            if let Some(after_quote) = after.strip_prefix('"')
                && let Some(end_quote) = after_quote.find('"')
            {
                let key = &after_quote[..end_quote];
                if !key.is_empty() {
                    keys.push(key.to_string());
                }
            }
            pos = start;
        }
        keys
    }

    #[test]
    fn all_locale_files_have_complete_key_and_placeholder_parity() {
        let en: BTreeMap<String, String> =
            serde_json::from_str(EN_JSON).expect("parse en.json bundle");
        assert!(!en.is_empty(), "en.json must not be empty");
        let en_keys: BTreeSet<&String> = en.keys().collect();

        for (code, raw) in BUILTIN_BUNDLES {
            let map: BTreeMap<String, String> =
                serde_json::from_str(raw).unwrap_or_else(|e| panic!("parse {code}.json: {e}"));
            let keys: BTreeSet<&String> = map.keys().collect();
            let missing: Vec<_> = en_keys.difference(&keys).collect();
            let extra: Vec<_> = keys.difference(&en_keys).collect();
            assert!(
                missing.is_empty() && extra.is_empty(),
                "locale {code}.json parity mismatch: missing={missing:?}, extra={extra:?}"
            );

            for (key, en_val) in &en {
                let loc_val = map.get(key).expect("key present");
                assert!(
                    !loc_val.trim().is_empty(),
                    "locale {code}.json has blank translation for {key}"
                );
                let en_ph = extract_placeholders(en_val);
                let loc_ph = extract_placeholders(loc_val);
                assert_eq!(
                    en_ph, loc_ph,
                    "placeholder mismatch for key {key} in {code}.json: en={en_ph:?}, {code}={loc_ph:?}"
                );
            }
        }
    }

    fn has_legacy_i18n_hardcode(src: &str) -> bool {
        src.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|tok| matches!(tok, "is_ru" | "is_ru_lang" | "get_is_ru" | "language_index"))
    }

    #[test]
    fn every_code_and_ui_key_exists_in_en_json_and_zero_is_ru_remains() {
        let en: BTreeMap<String, String> =
            serde_json::from_str(EN_JSON).expect("parse en.json bundle");
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));

        let mut slint_files = Vec::new();
        collect_files(&root.join("ui"), "slint", &mut slint_files);
        assert!(!slint_files.is_empty(), "expected .slint files");

        for file in slint_files {
            let src = std::fs::read_to_string(&file).expect("read .slint");
            assert!(
                !has_legacy_i18n_hardcode(&src),
                "legacy hardcoded is_ru/language_index found in {}",
                file.display()
            );
            for key in extract_call_keys(&src, "R3xI18n.t(") {
                assert!(
                    en.contains_key(&key),
                    "Slint i18n key {key:?} in {} is missing from en.json",
                    file.display()
                );
            }
        }

        let mut rs_files = Vec::new();
        collect_files(&root.join("src"), "rs", &mut rs_files);
        for file in rs_files {
            if file.file_name().and_then(|s| s.to_str()) == Some("i18n.rs") {
                continue;
            }
            let src = std::fs::read_to_string(&file).expect("read .rs");
            assert!(
                !has_legacy_i18n_hardcode(&src),
                "legacy hardcoded is_ru/language_index found in {}",
                file.display()
            );
            for marker in ["i18n.t(", "i18n.tf(", "i18n.t_shared("] {
                for key in extract_call_keys(&src, marker) {
                    assert!(
                        en.contains_key(&key),
                        "Rust i18n key {key:?} in {} is missing from en.json",
                        file.display()
                    );
                }
            }
        }

        let smoke_path = root.join("tests").join("ui_smoke.rs");
        let smoke_src = std::fs::read_to_string(&smoke_path).expect("read ui_smoke.rs");
        assert!(
            !has_legacy_i18n_hardcode(&smoke_src),
            "legacy is_ru/language_index reference found in tests/ui_smoke.rs"
        );
    }

    #[test]
    fn fallback_chain_and_external_locale_overlay_work() {
        assert_eq!(resolve_system_locale_code(Some("ru_RU.UTF-8")), "ru");
        assert_eq!(resolve_system_locale_code(Some("uk-UA")), "uk");
        assert_eq!(resolve_system_locale_code(Some("be_BY")), "be");
        assert_eq!(resolve_system_locale_code(Some("kk-Cyrl-KZ")), "kk");
        assert_eq!(resolve_system_locale_code(Some("fr-FR")), "en");
        assert_eq!(resolve_system_locale_code(None), "en");

        let dir = tempfile::tempdir().expect("tempdir");
        let locales_dir = dir.path().join("locales");
        std::fs::create_dir_all(&locales_dir).expect("create locales dir");
        std::fs::write(locales_dir.join("ru.json"), r#"{"nav.home": "Мой дом"}"#)
            .expect("write ru overlay");
        std::fs::write(locales_dir.join("fr.json"), r#"{"nav.home": "Accueil"}"#)
            .expect("write fr overlay");

        let i18n = I18nManager::new(&locales_dir, &Language::Uk);
        assert_eq!(i18n.active_code(), "uk");
        assert_eq!(i18n.t("nav.home"), "Головна");
        assert_eq!(i18n.t("unknown.key.sample"), "unknown.key.sample");

        assert_eq!(i18n.set_language(&Language::Uk), ("uk".to_string(), false));
        assert_eq!(i18n.set_language(&Language::Ru), ("ru".to_string(), true));
        assert_eq!(i18n.t("nav.home"), "Мой дом");
        assert_eq!(i18n.t("nav.servers"), "Серверы");

        i18n.set_language(&Language::Custom("fr".to_string()));
        assert_eq!(i18n.t("nav.home"), "Accueil");
        assert_eq!(i18n.t("nav.servers"), "Servers");
    }
}
