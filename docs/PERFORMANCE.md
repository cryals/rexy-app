# R3X Performance Benchmarks & Binary Budget

All metrics below were measured directly on Windows `x86_64` (`Rust 1.100.0`, release/bench profile) on `2026-11-28`.

## 1. Criterion Microbenchmarks (`crates/r3x-diagnostics/benches/r3x_benchmarks.rs`)

Command executed:

```powershell
cargo bench -p r3x-diagnostics --bench r3x_benchmarks --locked -- --sample-size 10 --measurement-time 1
```

| Benchmark | Workload | Lower Bound | Median Estimate | Upper Bound | Notes |
|---|---|---|---|---|---|
| `parse_1000_vless_uris` | 1,000 VLESS WS/TLS URIs parsed into `Profile` models | `5.4576 ms` | **`5.7116 ms`** | `6.0048 ms` | ~5.7 us per VLESS profile |
| `redact_dense_secrets` | Repeated multi-secret URI + Bearer + key=value scrubbing via `Redactor::redact_str` | `87.837 us` | **`90.921 us`** | `94.986 us` | Zero UI thread blocking on log export |
| `build_area_path_3600` | 3,600 telemetry points (1-hour window @ 1s) converted to SVG `<path>` fill/stroke | `1.6210 ms` | **`1.7879 ms`** | `1.9453 ms` | Bounded ring-buffer SVG rendering |
| `preview_routing_100_rules` | 100 routing rules compiled to Xray + sing-box + Mihomo config previews simultaneously | `405.62 us` | **`425.94 us`** | `453.13 us` | Instant raw config preview refresh |

## 2. Release Artifact Sizes & CLI Cold-Start Latency (`[profile.release]`)

Release profile (`Cargo.toml`): `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `debug = false`.

| Artifact / Executable | Exact Size (Bytes) | Size (MiB) | Platform / Role |
|---|---|---|---|
| `r3x-app.exe` | `36,761,600` | `35.06` MiB | Native Slint 1.19 GUI (`x86_64-pc-windows-msvc`) |
| `r3x-daemon.exe` | `10,748,416` | `10.25` MiB | Background IPC daemon + 19 core adapters |
| `r3x.exe` | `10,357,248` | `9.88` MiB | Headless CLI (`--json` automation) |
| `r3x-1.2.0-windows-x86_64-portable.zip` | `65,136,404` | `62.12` MiB | Portable ZIP bundle (EXEs + bundled `xray.exe` & `sing-box.exe` + manifests + licenses) |
| `r3x-1.2.0-android-arm64.apk` | `57,112,120` | `54.47` MiB | Release ARM64 APK (`libr3x_app_lib.so` + bundled `libxray.so`, `libsingbox.so`, `libtun2socks.so`) |

### CLI Cold-Start Timings (`dist/r3x.exe`)

Measured cleanly with an isolated temporary `R3X_DATA_DIR` (`2026-12-02` `v1.2.0`):

- `r3x.exe --json version`: `344.22 ms` (`exit=0`)
- `r3x.exe --json cores list`: `206.82 ms` (`exit=0`)
- `r3x.exe --json diagnostics run` (real SQLite boot + OS probes): `1328.97 ms` (`exit=0`)

## 3. UI & Telemetry Memory Discipline

- **Live Telemetry (`TelemetryHub`):** Tracks multi-core normalized UI and active core child-process CPU% (`0–100%`) + RSS memory through `sysinfo` on desktop and `/proc/{pid}/stat` tick deltas on Android rather than synthetic metrics.
- **Reduced Motion (`R3xMetrics.reduced_motion`):** Collapses shape-morph and panel transition durations to `0ms` cleanly when enabled.
- **Deferred Measurement:** Multi-hour (`8h–24h`) continuous live proxy/TUN tunnel throughput and battery/soak profiling against external servers have not been executed in automated local CI and remain documented in `docs/KNOWN-LIMITATIONS.md`.
