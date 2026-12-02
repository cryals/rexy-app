# R3X Test & Verification Results

## v1.2.0 Final Verification (2026-12-02, Windows `x86_64` MSVC & Android `arm64-v8a`, Rust `1.100.0`)

- **Workspace Test Total:** **51 passed, 0 failed, 0 ignored** across all 11 workspace crates.
- **Physical Mobile E2E Verification:** Verified on **ARM64 Android handset** (`arm64-v8a`, Android API `32`): IME keyboard modal lifting, i18n reactivity, server ICMP/TLS/TCP reachability probes, and live full-device `tun0` forwarding over both `Xray-core` (`libxray.so`) and `sing-box` (`libsingbox.so`) + `libtun2socks.so`.

### 1. Automated Quality, Security & Compliance Gates

| Check / Suite | Command Executed | Outcome | Details |
|---|---|---|---|
| Formatting | `cargo fmt --all -- --check` | **Passed** (`exit=0`) | Clean across workspace after final edits |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | **Passed** (`exit=0`) | Zero Rust warnings (`material-1.1.0` drop-shadow warning untouched) |
| Supply Chain & Licenses | `cargo deny check licenses bans sources` | **Passed** (`exit=0`) | `bans ok, licenses ok, sources ok` |
| Vulnerability Audit | `cargo audit` | **Passed** (`exit=0`) | Scanned `754` deps against `1,594` advisories: **`0` vulnerabilities**, `8` allowed upstream `unmaintained` warnings |
| Fuzz Harnesses | `cargo check --manifest-path fuzz/Cargo.toml` | **Passed** (`exit=0`, `51.20s`) | Checked `fuzz_uri_parser`, `fuzz_import_payload`, `fuzz_redactor`, `fuzz_ipc_frame` (`E:\r3x-check-target`, cleaned) |
| Dual-Portal MkDocs | `rexy-docs/scripts/build-all.ps1` | **Passed & Live** | Built `public/users` (`4.13s`) and `public/developers` (`0.67s`) under `--strict`; pushed (`7708af4`), deployed to GitHub Pages (`HTTP 200` on `/`, `/users/`, `/developers/`) |

### 2. Per-Crate Test Breakdown (`cargo test --workspace --locked`)

| Crate | Test Binary | Passed / Failed / Ignored | Duration | Key Covered Behaviors |
|---|---|---|---|---|
| `r3x-app` | lib (`i18n`, `controller`) | `4 / 0 / 0` | `0.13s` | 5-locale (`en`/`ru`/`uk`/`be`/`kk`) key & placeholder parity, zero hardcoded `is_ru` guard, external `<data_dir>/locales/` overlay fallback, clean profile display names |
| `r3x-app` | `tests/ui_smoke.rs` | `1 / 0 / 0` | `1.68s` | Headless `i-slint-backend-testing`: onboarding persistence, 8 nav views, Light/AMOLED themes, reactive `R3xI18n` switch, Reduced Motion, VLESS SQLite import, routing presets, raw Xray config preview, encrypted `.r3xbak` backup, redacted logs |
| `r3x-cli` | `tests/cli_tests.rs` | `1 / 0 / 0` | `1.23s` | `--json` `version`, `cores list` (14 manifests), `cores info xray`, `profiles validate/import/list` |
| `r3x-cores` | `tests/cores_tests.rs` | `10 / 0 / 0` | `0.65s` | All 14 manifests parse; `sing-box 1.14` typed DNS/routing + Android bridged TUN DNS/`auto_detect_interface` assertions; bundled core discovery; local zip/gzip override; Xray/sing-box/Mihomo + extended & external adapters; archive install/verify/rollback/uninstall; real TCP subprocess + logs |
| `r3x-diagnostics` | lib (`monitoring`) | `2 / 0 / 0` | `0.00s` | Android `/proc/{pid}/stat` ticks extraction (incl. spaces/parens in comm) & cross-locale ICMP ping RTT parser |
| `r3x-diagnostics` | `tests/diagnostics_tests.rs` | `4 / 0 / 0` | `0.09s` | Routing CRUD/sorting/core previews; DNS validation, probe & leak check; all 16 Network Doctor checks + redacted report; TelemetryHub pause, `sysinfo` RSS, TCP RTT, SVG paths |
| `r3x-domain` | `tests/domain_tests.rs` | `5 / 0 / 0` | `0.00s` | 10-state FSM transitions, `RingBuffer`, unlimited quota behavior, `RedactedSecret` Debug redaction, serde roundtrips |
| `r3x-engine` | `tests/engine_tests.rs` | `5 / 0 / 0` | `0.07s` | Connect/disconnect lifecycle, health-check gate, mid-start cancellation cleanup, `CoreSelector` hierarchy & proxy-mode XHTTP hint, redacted `LogHub` |
| `r3x-ipc` | `tests/ipc_tests.rs` | `2 / 0 / 0` | `0.00s` | Live Named Pipe / local socket handshake, 256-bit token auth, `E_IPC_VERSION_MISMATCH`, 4 MiB frame rejection |
| `r3x-network` | `tests/network_tests.rs` | `2 / 0 / 0` | `0.02s` | Transactional proxy snapshot restore & crash recovery, kill-switch recovery, free port discovery, interface enumeration |
| `r3x-profiles` | `tests/profiles_tests.rs` | `7 / 0 / 0` | `0.23s` | URI parse/export, city/flag country inference, Base64/YAML/JSON/WG/AWG/OpenVPN parse, untrusted headers, QR SVG+PNG roundtrip, HTTP failure preservation, `proptest` |
| `r3x-security` | `tests/security_tests.rs` | `5 / 0 / 0` | `1.90s` | Redactor, zip-slip & size-bomb guard, SHA-256, Argon2id+XChaCha20 AEAD, URL validation, `proptest` |
| `r3x-storage` | `tests/storage_tests.rs` | `3 / 0 / 0` | `1.92s` | SQLite WAL migrations & CRUD, `PRAGMA quick_check` corruption quarantine recovery, `.r3xbak` backup & fail-closed secret store guarantees |

### 3. Release Packaging, CLI Smoke, Windows GUI & Android Device E2E

| Target | Artifact / Check | Exact Result |
|---|---|---|
| Windows Release Portable | `packaging/windows/package-portable.ps1` (`--locked --release`, LTO thin) | Compiled in `13m 35s`; `r3x-app.exe` (`36,761,600 B`), `r3x-daemon.exe` (`10,748,416 B`), `r3x.exe` (`10,357,248 B`), bundled `xray.exe` + `sing-box.exe` (`v1.14.7`), `r3x-1.2.0-windows-x86_64-portable.zip` (`65,136,404 B`), `r3x-sbom.cdx.json` (`205,327 B`, `754` deps) |
| Release CLI & `sing-box` Config Smoke | `dist/r3x.exe --json` & `dist/cores/sing-box.exe check -c` | `version` (`344.22 ms`), `cores list` (`206.82 ms`), `diagnostics run` (`1328.97 ms`) exited `0`; `sing-box check -c` exited `0` |
| Windows Desktop UI Verification | `r3x-app.exe` interactive capture (`960x700` & default) | Verified Kazakh (`kk`) live switching across titlebar/sidebar/tagline, unclipped Routing & Diagnostics scrollviews, normalized UI CPU% (`0.2%`), `#7C4DFF` `on_primary` contrast, Light `System` swatch contrast |
| Android ARM64 NDK + Release APK | `packaging/android/build-android.ps1 -Release` | `libr3x_app_lib.so` (`9m 32s`, `29,834,848 B` in APK) + bundled `libxray.so`, `libsingbox.so` (`1.14.7`), `libtun2socks.so`; Gradle `assembleRelease` in `1m 16s` -> `r3x-1.2.0-android-arm64.apk` (`57,112,120 B`) |
| Android Physical Device E2E | ARM64 Android handset (`arm64-v8a`, SDK `32`) | Verified keyboard IME modal lift, wrapped `EmptyStateView`, single-plus subscription button, `/proc/{pid}/stat` CPU% (`0.2%`), ICMP/TLS reachability probes, live full-device `tun0` VPN traffic over `Xray-core` & `sing-box` + `libtun2socks.so`, and clean disconnect |

### 4. Explicitly Unexecuted Checks

- Live interactive Slint GUI test on physical **Linux Wayland/X11** compositors (Linux CI compiles & validates packages headless)
- Local Windows **Inno Setup (`ISCC.exe`)** compilation (automated in `.github/workflows/windows.yml`)
- Multi-hour (`8h–24h`) continuous proxy/TUN throughput and battery endurance soak tests against live external endpoints
