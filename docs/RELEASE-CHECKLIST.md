# R3X Release Checklist (`v1.2.0`)

| Check | Status | Measured Result / Evidence |
|---|---|---|
| `cargo fmt --all -- --check` | **Passed** | Exited `0` after final Rust edits |
| `cargo clippy --workspace --all-targets -- -D warnings` | **Passed** | Exited `0`; zero Rust warnings across all 11 crates (`material-1.1.0` drop-shadow warning untouched) |
| `cargo test --workspace --locked` | **Passed** | `51 passed, 0 failed, 0 ignored` across 11 crates (`r3x-app` lib: 4, `ui_smoke`: 1, `cli_tests`: 1, `cores_tests`: 10, `r3x-diagnostics` lib: 2, `diagnostics_tests`: 4, `domain_tests`: 5, `engine_tests`: 5, `ipc_tests`: 2, `network_tests`: 2, `profiles_tests`: 7, `security_tests`: 5, `storage_tests`: 3) |
| `cargo deny check licenses bans sources` | **Passed** | `bans ok, licenses ok, sources ok` |
| `cargo audit` | **Passed (0 Vulns)** | 754 dependencies scanned against 1,594 advisories; `0` vulnerabilities, `8` allowed upstream `unmaintained` warnings (`exit=0`) |
| Fuzz Targets (`cargo check --manifest-path fuzz/Cargo.toml`) | **Passed** | All 4 libFuzzer targets (`fuzz_uri_parser`, `fuzz_import_payload`, `fuzz_redactor`, `fuzz_ipc_frame`) checked cleanly (`51.20s`, `exit=0`) |
| Criterion Microbenchmarks (`r3x-diagnostics`) | **Passed (v0.1 baseline)** | `BENCH_EXIT=0`: `parse_1000_vless_uris` `5.7116 ms`, `redact_dense_secrets` `90.921 us`, `build_area_path_3600` `1.7879 ms`, `preview_routing_100_rules` `425.94 us` |
| CycloneDX 1.5 SBOM (`dist/r3x-sbom.cdx.json`) | **Passed** | `754` packages, `205,327` bytes |
| Windows `x86_64` Release Portable + CLI & GUI Check | **Passed** | `r3x-app.exe` (`36,761,600 B`), `r3x-daemon.exe` (`10,748,416 B`), `r3x.exe` (`10,357,248 B`), bundled `cores/`, portable `.zip` (`65,136,404 B`), 6-entry `SHA256SUMS.txt`; CLI smoke + live UI screenshots + `sing-box check -c` passed |
| Android `arm64-v8a` Release APK + Device E2E | **Passed** | `libr3x_app_lib.so` + `libxray.so` + `libsingbox.so` + `libtun2socks.so` -> `r3x-1.2.0-android-arm64.apk` (`57,112,120 B`); live `tun0` VPN routing (`Xray-core` & `sing-box`) + IME lift verified on ARM64 Android handset (SDK 32) |
| Dual-Portal MkDocs Strict Build & Pages Deploy (`rexy-docs`) | **Passed & Live** | `.\scripts\build-all.ps1` (`--strict`) exited `0`; pushed (`7708af4`), deployed to GitHub Pages (`HTTP 200` on `/`, `/users/`, `/developers/`) |
| Live Linux GPU Compositor & 8–24h Soak | **Out of Local Scope** | Linux builds/tests run on `ubuntu-24.04` GitHub Actions (`ci.yml`, `linux.yml`, `release.yml`) |
