# R3X Implementation Status

> **Status Definitions:** `Not started` | `In progress` | `Implemented` | `Tested` | `Verified` | `Blocked` | `Unsupported`
> Note: `Implemented` does not mean `Verified`. `Verified` is assigned strictly after automated checks/tests pass on real behavior.
> Note on protocol catalog: `PROXY-PROTOCOLS-AND-CORES.md` was not present in `workspace root` on initial audit; Section 10 of the specification was used as the canonical baseline.

| Feature | Module | Platform | Implementation Status | Test / Build Status | Remaining / Hardware Caveats |
|---|---|---|---|---|---|
| Cargo Workspace & Toolchain Pinning | Root (`Cargo.toml`, `rust-toolchain.toml`, `.cargo/config.toml`) | All | Verified | Passed (`fmt`, `check`, `clippy --all-targets -D warnings`, `[profile.release]`) | None |
| License Audit, `cargo-deny` & `cargo-audit` | `LICENSE.txt`, `deny.toml` | All | Verified | `cargo deny` passed (`bans/licenses/sources ok`); `cargo audit` 0 vulns across 754 deps | 8 `unmaintained` upstream transitive advisories monitored via Dependabot |
| Domain Models & 10-State FSM | `crates/r3x-domain` | All | Verified | `5/5` passed (`domain_tests`) | None |
| Security (Redaction, Archives, AEAD, SHA-256) | `crates/r3x-security` | All | Verified | `5/5` passed incl. `proptest` (`security_tests`) + `fuzz_redactor` typechecked | Nightly `libFuzzer` fuzz runtime scheduled in Linux CI |
| SQLite Storage, Migrations & Recovery | `crates/r3x-storage` | All | Verified | `3/3` passed (`storage_tests`) | Live AndroidKeyStore tested cleanly on ARM64 Android handset |
| Versioned Authenticated IPC | `crates/r3x-ipc` | Windows / Linux | Verified | `2/2` passed (`ipc_tests`) + `fuzz_ipc_frame` typechecked | None |
| Central Engine, Core Contract & LogHub | `crates/r3x-engine` | All | Verified | `5/5` passed (`engine_tests`) | None |
| Subscription Parsers, QR & HTTP Refresh | `crates/r3x-profiles` | All | Verified | `7/7` passed incl. `proptest` & HTTP (`profiles_tests`) + URI/import fuzzers checked | None |
| Core Manager, Manifests & All 19 Adapters | `crates/r3x-cores`, `resources/core-manifests/` | All | Verified (Configs, Subprocess & Live Cores) | `10/10` passed (`cores_tests`: 14 manifests + 19 adapters + `sing-box 1.14` schema + bundled discovery + real TCP subprocess) | External live multi-hour VPN soak not executed |
| Desktop Networking (Proxy, Recovery, Kill Switch, Ports) | `crates/r3x-network` | Windows / Linux | Verified | `2/2` passed (`network_tests`) | Live Linux Wayland/X11 desktop run executed on CI only |
| Diagnostics, Routing, DNS & Criterion Benchmarks | `crates/r3x-diagnostics` | All | Verified | `2/2` lib (`/proc/{pid}/stat` + RTT parser) + `4/4` integration (`diagnostics_tests`, 16 Doctor checks + SVG + normalized CPU%) | Baseline Criterion benches verified (`v0.1`) |
| Background Daemon (`r3x-daemon`) & CLI (`r3x`) | `apps/r3x-daemon`, `apps/r3x-cli` | Windows / Linux | Verified | `1/1` CLI test (`cli_tests`) + live `--release` `r3x.exe --json` smoke (`exit=0`) | None |
| Full Material 3 Expressive UI Kit, Key i18n & All Screens | `ui/`, `src/`, `resources/i18n/` | All | Verified (Headless, Desktop & Android) | `4/4` `r3x-app` i18n/name tests + `1/1` (`ui_smoke`) + Windows GUI (`960x700` & live i18n) + ARM64 Android handset mobile QA | Interactive Linux GPU compositor walkthrough outside local Windows bounds |
| Desktop Window State & Tray Abstraction | `src/tray.rs` | Windows / Linux | Implemented | Compiled across dev/release/Clippy targets (`WindowState` persisted) | Optional native OS tray shell icon bindings |
| Android Gradle + `R3xVpnService` + `tun2socks` + JNI + Keystore | `platform/android/`, `src/android_jni.rs` | Android | Verified (Device E2E) | Release `arm64-v8a` APK (`57,112,120 B`) w/ bundled `libxray.so`, `libsingbox.so`, `libtun2socks.so`; verified live `tun0` routing via both cores on ARM64 Android handset | `x86_64` APK ABI slice built in CI when targeted |
| Fuzz Harnesses, Packaging, SBOM & CI/CD | `.github/`, `packaging/`, `fuzz/` | All | Verified (Windows/Android/SBOM/Fuzz-Check) | Portable `.zip` + bundled cores + CycloneDX SBOM (`754` deps) + `SHA256SUMS.txt` + `fuzz` check (`exit=0`) | Live Linux `.deb`/AppImage & Inno Setup `.exe` run in GitHub Actions |
| Dual-Portal MkDocs & GitHub Pages | `rexy-docs` | Web / GitHub Pages | Verified & Live | `mkdocs build --strict` passed, pushed (`7708af4`), `deploy-docs.yml` succeeded, `HTTP 200` on `/`, `/users/`, `/developers/` | None |
