use serde_json::Value;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn cli_version_cores_and_profile_import_validate_json() {
    let dir = tempdir().expect("tempdir");
    let exe = env!("CARGO_BIN_EXE_r3x");

    let ver_out = Command::new(exe)
        .env("R3X_DATA_DIR", dir.path())
        .args(["--json", "version"])
        .output()
        .expect("run r3x version");
    assert!(ver_out.status.success());
    let ver_json: Value = serde_json::from_slice(&ver_out.stdout).expect("valid version JSON");
    assert_eq!(ver_json["name"], "R3X");

    let cores_out = Command::new(exe)
        .env("R3X_DATA_DIR", dir.path())
        .args(["--json", "cores", "list"])
        .output()
        .expect("run r3x cores list");
    assert!(cores_out.status.success());
    let cores_json: Value = serde_json::from_slice(&cores_out.stdout).expect("valid cores JSON");
    assert_eq!(cores_json.as_array().map(Vec::len), Some(14));

    let info_out = Command::new(exe)
        .env("R3X_DATA_DIR", dir.path())
        .args(["--json", "cores", "info", "xray"])
        .output()
        .expect("run r3x cores info");
    assert!(info_out.status.success());
    let info_json: Value = serde_json::from_slice(&info_out.stdout).expect("valid core info");
    assert_eq!(info_json["id"], "xray");

    let raw_uuid = "11111111-1111-1111-1111-111111111111";
    let uri = format!("vless://{raw_uuid}@198.51.100.5:443#CLITestNode");
    let val_out = Command::new(exe)
        .env("R3X_DATA_DIR", dir.path())
        .args(["--json", "profiles", "validate", &uri])
        .output()
        .expect("validate uri");
    assert!(
        val_out.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&val_out.stderr)
    );
    let has_db_after_validate = walk_files_contain(dir.path(), ".db", None);
    assert!(
        !has_db_after_validate,
        "profiles validate should not initialize SQLite database"
    );

    let imp_out = Command::new(exe)
        .env("R3X_DATA_DIR", dir.path())
        .args(["--json", "profiles", "import", &uri])
        .output()
        .expect("import uri");

    if r3x_storage::create_default_secret_store().is_available() {
        assert!(
            imp_out.status.success(),
            "import failed with available secret store: {}",
            String::from_utf8_lossy(&imp_out.stderr)
        );

        let list_out = Command::new(exe)
            .env("R3X_DATA_DIR", dir.path())
            .args(["--json", "profiles", "list"])
            .output()
            .expect("list profiles");
        assert!(list_out.status.success());
        let list_stdout = String::from_utf8_lossy(&list_out.stdout);
        assert!(
            !list_stdout.contains(raw_uuid),
            "profiles list leaked raw credential UUID: {list_stdout}"
        );
        let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("list json");
        assert_eq!(list_json.as_array().map(Vec::len), Some(1));
    } else {
        assert!(
            !imp_out.status.success(),
            "profiles import must fail closed when no OS credential store is available"
        );
        let stderr = String::from_utf8_lossy(&imp_out.stderr);
        assert!(
            stderr.contains("E_SECRET_STORE"),
            "expected E_SECRET_STORE failure when secret store unavailable, got: {stderr}"
        );
    }

    assert!(
        !walk_files_contain(dir.path(), "", Some(raw_uuid.as_bytes())),
        "raw secret UUID must never be stored in plaintext under R3X_DATA_DIR"
    );
}

fn walk_files_contain(dir: &std::path::Path, suffix: &str, needle: Option<&[u8]>) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if walk_files_contain(&path, suffix, needle) {
                return true;
            }
            continue;
        }
        let name_matches = suffix.is_empty()
            || path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(suffix));
        if !name_matches {
            continue;
        }
        match needle {
            None => return true,
            Some(bytes) => {
                if std::fs::read(&path)
                    .is_ok_and(|data| data.windows(bytes.len()).any(|w| w == bytes))
                {
                    return true;
                }
            }
        }
    }
    false
}
