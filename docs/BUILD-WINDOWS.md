# Building & Packaging R3X for Windows

## 1. Supported Targets & Prerequisites

- **OS:** Windows 10 / Windows 11 (`x86_64-pc-windows-msvc` verified; `aarch64-pc-windows-msvc` CI cross-check configured).
- **Toolchain:** Rust `1.100.0` (`rust-toolchain.toml`), MSVC Build Tools / Windows SDK (linker stack configured to `/STACK:8000000` in `.cargo/config.toml`).
- **Optional:** Python 3 (used cleanly by `packaging/generate-sbom.ps1` to generate CycloneDX 1.5 JSON without PowerShell 5.1 case-insensitive key collisions), Inno Setup 6 (`ISCC.exe` for installer `.exe`).

## 2. Building Workspace Binaries

```powershell
cargo build --release --locked -p r3x-app -p r3x-daemon -p r3x-cli
```

Uses `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `debug = false`) + `rustls` (`ring`) so no OpenSSL or NASM installation is required.

## 3. Portable Archive, CycloneDX SBOM & SHA-256 Verification

```powershell
.\packaging\windows\package-portable.ps1 -DistDir dist
```

Verified local output (`2026-12-02`):

- `dist/r3x-app.exe` — `36,761,600` bytes (`35.06` MiB), SHA-256 `5a79b187d17252a8c2ceed9ce60ead8c09eef2ad4bb65a104647dc0d31ef7712`
- `dist/r3x-daemon.exe` — `10,748,416` bytes (`10.25` MiB), SHA-256 `09d4a5d0cf23bfa8dfa2c71a09323494437045e07780b121b561c6151d6fe424`
- `dist/r3x.exe` — `10,357,248` bytes (`9.88` MiB), SHA-256 `948ef65720fbd8639da4b63ca2f542dc6e87a4be7e3f567ae0bbd690603d558c`
- `dist/cores/xray.exe` (`34,864,640` bytes) & `dist/cores/sing-box.exe` (`82,455,040` bytes, `v1.14.7`) bundled offline inside the portable ZIP
- `dist/r3x-1.2.0-windows-x86_64-portable.zip` — `65,136,404` bytes (`62.12` MiB), SHA-256 `70b19b81c4ba8398fbba1d1bff00e993034c169b6804c4cc01d0f92a4ba51d1f`
- `dist/r3x-sbom.cdx.json` — `205,327` bytes (`754` packages), SHA-256 `5c38a7ce2402d804733caf68e8c1b2baf228e77e4a9673fde2578c6ef9e00a89`

## 4. Inno Setup Installer

```powershell
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" packaging\windows\r3x-installer.iss
```

CI automation in `.github/workflows/windows.yml` installs Inno Setup via Chocolatey and compiles `r3x-1.2.0-windows-x86_64-setup.exe`.
