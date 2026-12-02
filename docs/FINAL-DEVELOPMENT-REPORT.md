# R3X (Rexy) — Final Development Report

**Product:** R3X (*Rust-powered Expressive Proxy* — *"Many cores. One experience."*)
**Version:** `1.2.0`
**License:** `GPL-3.0-only`
**Date:** 2026-12-02
**Final Release Assessment:** **`Production Release (`v1.2.0` — Windows & Android Hardware-Verified)`**

---

## 1. Executive Summary

Across Waves 1–4, **R3X (Rexy)** was designed, implemented, audited, benchmarked, packaged, and documented across two local Git repositories:

1. **`D:\Rexy\rexy-app`** — 11-crate Rust `2024` Edition (`rustc 1.100.0`) workspace paired with a native **Slint `1.19`** (`Material 3 Expressive`) frontend (`r3x-app`), background IPC daemon (`r3x-daemon`), headless JSON CLI (`r3x`), Android Kotlin/`VpnService`/JNI host (`platform/android/`), packaging scripts (`packaging/`), fuzz targets (`fuzz/`), Criterion benchmarks, 8 GitHub Actions workflows (`.github/workflows/`), and full technical documentation (`docs/`).
2. **`D:\Rexy\rexy-docs`** — Dual-portal **MkDocs Material** documentation site (`public/users/`, `public/developers/`, `landing/index.html`) with strict CI (`docs-ci.yml`) and GitHub Pages deployment (`deploy-docs.yml`).

No WebView, Electron, Tauri, HTML shell, ads, trackers, forced accounts, or telemetry opt-in traps exist anywhere in the codebase.

---

## 2. Implemented & Verified Architecture Inventory

### 2.1 Rust Workspace Crates (`11` Members + `4` Standalone Fuzz Targets)

| Crate / Target | Status | Summary |
|---|---|---|
| `r3x-domain` | **Verified** (`5/5`) | Typed domain entities (`Profile`, 45 `ProtocolType`s decoupled from `TransportConfig`/`SecurityConfig`/`FlowType`, `Subscription`, `CoreManifest`, 10-state `ConnectionState` FSM, `RoutingRule`, `DnsConfig`, `AppSettings`, `RingBuffer`, `RedactedSecret`, `R3xError`) |
| `r3x-security` | **Verified** (`5/5`) | `Redactor`, `extract_zip_safely` & `extract_targz_safely`, SHA-256 verification, Argon2id + XChaCha20-Poly1305 encrypted backups, 256-bit constant-time IPC tokens, URL/filename/bounds validation |
| `r3x-storage` | **Verified** (`3/3`) | Bundled SQLite WAL DB (`rusqlite`), forward-only migrations, startup `PRAGMA quick_check` quarantine recovery (`r3x.db.corrupt.<ts>`), fail-closed OS secret store (`Credential Manager`, `Secret Service`, `AndroidKeystoreBridge`) |
| `r3x-ipc` | **Verified** (`2/2`) | Versioned length-prefixed JSON protocol (`<= 4 MiB`), Windows Named Pipes & Linux `0600` Unix Domain Sockets |
| `r3x-engine` | **Verified** (`5/5`) | Async `tokio::sync::Mutex` single-flight engine, health-check readiness gate, `CancellationToken` cleanup, deterministic `CoreSelector`, bounded `LogHub` |
| `r3x-profiles` | **Verified** (`7/7`) | Multi-format parser/exporter (`vless://`, `vmess://`, `trojan://`, `ss://`, `ssr://`, `hy2://`, `tuic://`, `anytls://`, `naive+*://`, `mieru://`, `juicity://`, `socks*://`, `http*://`, `ssh://`, `brook://`, Base64, Clash YAML via `serde-saphyr`, JSON, WG/AWG INI, `.ovpn`), city/flag country inference, untrusted header sanitization, QR SVG/PNG |
| `r3x-cores` | **Verified** (`10/10`) | `CoreManager` (14 embedded manifests, bundled offline core discovery, SHA-256 verification & rollback), `SupervisedProcess` lifecycle, all 19 `CoreAdapter` implementations including `sing-box 1.14` schema + Android bridged `TUN` adaptation |
| `r3x-network` | **Verified** (`2/2`) | Transactional OS proxy snapshot/restore, crash-recovery marker, `KillSwitchManager`, TUN & interface/port probes |
| `r3x-diagnostics` | **Verified** (`2+4`) + **4 Benches** | `RoutingManager` + Xray/sing-box/Mihomo rule previews, `DnsManager` probes/leak check, 16-check `NetworkDoctor`, ICMP+TLS reachability probes, `TelemetryHub` (`/proc/{pid}/stat` + `sysinfo` normalized CPU/RSS + SVG path builders) |
| `r3x-daemon` & `r3x-cli` | **Verified** (`1/1` CLI + Release Smoke) | Full IPC server wired to all 19 adapters + JSON CLI (`version`, `cores`, `profiles`, `subscriptions`, `connect`, `disconnect`, `diagnostics`, `logs`, `recover-network`) |
| `r3x-app` (`src/`, `ui/`, `resources/i18n/`) | **Verified** (`4+1` + Desktop & Android GUI) | Native Slint `1.19` + Material 3 Expressive screens, Graphite/Warm Light/AMOLED themes, accessible custom accents (`#7C4DFF`), key-based i18n (`en`, `ru`, `uk`, `be`, `kk` + `<data_dir>/locales/`), `Reduced Motion`, `ConnectionHeroButton` scalloped SVG morph, onboarding gate, encrypted backup/restore, `DesktopTrayHandle`, `android_jni.rs`, `libtun2socks.so` bridge |
| `fuzz/` (`r3x-fuzz`) | **Typechecked** (`exit=0`, `51.20s`) | `fuzz_uri_parser`, `fuzz_import_payload`, `fuzz_redactor`, `fuzz_ipc_frame` (`cargo check --manifest-path fuzz/Cargo.toml`) |

---

## 3. Exact Verified Metrics & Build Artifacts

### 3.1 Final Workspace Test & Compliance Suite (`2026-12-02`)

- **`cargo fmt --all -- --check`:** Passed (`exit=0`).
- **`cargo clippy --workspace --all-targets -- -D warnings`:** Passed (`exit=0`, zero Rust warnings, zero R3X Slint warnings).
- **`cargo test --workspace --locked`:** **51 passed, 0 failed, 0 ignored** across 11 crates.
- **`cargo deny check licenses bans sources`:** **`bans ok, licenses ok, sources ok`**.
- **`cargo audit`:** `1,594` advisories checked across `754` lockfile dependencies -> **`0` security vulnerabilities** (`8` allowed upstream `unmaintained` warnings).
- **`fuzz/` check:** `cargo check --manifest-path fuzz/Cargo.toml` -> **`exit=0`** (`51.20s`).
- **`rexy-docs` build & deploy:** `.\scripts\build-all.ps1` (`mkdocs build --strict`) -> **`exit=0`** (User Portal `4.13s`, Developer Portal `0.67s`), pushed (`7708af4`) and live on GitHub Pages (`HTTP 200` across `/`, `/users/`, `/developers/`).

### 3.2 Criterion Microbenchmarks (`r3x-diagnostics` baseline)

| Benchmark | Lower Bound | Median Estimate | Upper Bound |
|---|---|---|---|
| `parse_1000_vless_uris` | `5.4576 ms` | **`5.7116 ms`** | `6.0048 ms` |
| `redact_dense_secrets` | `87.837 us` | **`90.921 us`** | `94.986 us` |
| `build_area_path_3600` | `1.6210 ms` | **`1.7879 ms`** | `1.9453 ms` |
| `preview_routing_100_rules` | `405.62 us` | **`425.94 us`** | `453.13 us` |

### 3.3 Packaged Release Artifacts & Checksums (`D:\Rexy\rexy-app\dist\`)

| File | Exact Size (Bytes) | SHA-256 (`dist/SHA256SUMS.txt`) |
|---|---|---|
| `r3x-app.exe` | `36,761,600` | `5a79b187d17252a8c2ceed9ce60ead8c09eef2ad4bb65a104647dc0d31ef7712` |
| `r3x-daemon.exe` | `10,748,416` | `09d4a5d0cf23bfa8dfa2c71a09323494437045e07780b121b561c6151d6fe424` |
| `r3x.exe` | `10,357,248` | `948ef65720fbd8639da4b63ca2f542dc6e87a4be7e3f567ae0bbd690603d558c` |
| `r3x-1.2.0-windows-x86_64-portable.zip` | `65,136,404` | `70b19b81c4ba8398fbba1d1bff00e993034c169b6804c4cc01d0f92a4ba51d1f` |
| `r3x-1.2.0-android-arm64.apk` | `57,112,120` | `fbb00366831ee5e4806e724135b8c0d4915aa48bb521e8d9a70b8349d68c7054` |
| `r3x-sbom.cdx.json` (`754` packages) | `205,327` | `5c38a7ce2402d804733caf68e8c1b2baf228e77e4a9673fde2578c6ef9e00a89` |

### 3.4 Observed Release CLI Latency, Desktop GUI & Physical Android Verification

- **`dist/r3x.exe --json version`:** `344.22 ms` (`exit=0`)
- **`dist/r3x.exe --json cores list`:** `206.82 ms` (`exit=0`)
- **`dist/r3x.exe --json diagnostics run`:** `1328.97 ms` (`exit=0`)
- **`dist/cores/sing-box.exe check -c`:** `exit=0` on generated `sing-box 1.14` schema.
- **Android Release NDK + Gradle (`build-android.ps1 -Release`):** Rust `1.100.0` `aarch64-linux-android` built `libr3x_app_lib.so` (`29,834,848` B in APK) in `9m 32s`, bundled `libxray.so` + `libsingbox.so` (`1.14.7`) + `libtun2socks.so`, and Gradle `assembleRelease` produced `r3x-1.2.0-android-arm64.apk` (`57,112,120` B) in `1m 16s`.
- **Physical Device E2E (`Xiaomi MI MAX 2`, `arm64-v8a`, SDK `32`):** Verified IME soft-keyboard modal lifting, wrapped empty states, normalized `/proc/{pid}/stat` UI CPU% (`0.2%`), server ICMP/TLS reachability probes, and live full-device `tun0` VPN traffic over both `Xray-core` (`libxray.so`) and `sing-box` (`libsingbox.so`) + `libtun2socks.so`, with clean interface and child-process teardown.

---

## 4. Explicit Remaining Scope Notes

1. **Unexecuted Local Environments:** Live interactive GUI verification on physical **Linux Wayland/X11** compositors and local Windows **Inno Setup (`ISCC.exe`)** execution run through GitHub Actions CI workflows (`linux.yml`, `windows.yml`, `release.yml`).
2. **Long-Horizon Endurance Profiling:** Upstream proxy binaries (`xray`, `sing-box`) are bundled and verified across config generation, local TCP probes, and physical Android device `TUN` sessions; multi-hour (`8h–24h`) continuous high-load tunnel endurance benchmarks remain outside automated local CI bounds.
3. **Missing Initial Catalog File:** `PROXY-PROTOCOLS-AND-CORES.md` was absent from `D:\Rexy` during initial audit; protocol/adapter coverage follows `docs/PROTOCOL-SUPPORT.md`.

---

## 5. Sign-Off Summary

R3X `v1.2.0` compiles cleanly across desktop `x86_64` and `aarch64-linux-android`, passes `51/51` workspace unit/integration/UI/CLI tests, passes `cargo clippy --all-targets -D warnings`, passes `cargo deny` (`bans/licenses/sources`), reports `0` known dependency vulnerabilities in `cargo audit`, ships bundled offline cores across Windows/Linux/Android with key-based 5-language i18n and refreshed Desktop/Mobile UX, verifies live full-device `TUN` routing on physical Android hardware (`Xray-core` + `sing-box` + `libtun2socks.so`), and builds & publishes dual-portal MkDocs Material sites (`rexy-docs`).
