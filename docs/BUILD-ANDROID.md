# Building R3X for Android

## 1. Prerequisites

- **Rust Toolchain:** `1.100.0` (pinned by `rust-toolchain.toml`) with Android targets installed:
  ```powershell
  rustup target add --toolchain 1.100.0 aarch64-linux-android x86_64-linux-android
  ```
- **Android SDK & NDK:**
  - `compileSdk = 36`, `minSdk = 29` (Android 10+), `targetSdk = 36`
  - Android NDK `27.2.12479018`
  - Android SDK Build-Tools `35.0.0` / `36.0.0`
- **JDK:** Java 17+ (tested locally with JDK `21.0.12.1`; CI uses Temurin JDK 17)
- **Gradle:** CI pins Gradle `8.13` (recommended for AGP `8.9.1` + Kotlin `2.1.20` without deprecation warnings); local verification also succeeded on system Gradle `9.6.0`.

## 2. Automated Build Scripts

=== "Windows (PowerShell)"

```powershell
# Cross-compile debug libr3x_app_lib.so on an external scratch drive & build APK:
.\packaging\android\build-android.ps1 -TargetDir "$env:TEMP\r3x-android-target"

# Or release build (configure signing env vars first):
.\packaging\android\build-android.ps1 -TargetDir "$env:TEMP\r3x-android-target" -Release
```

=== "Linux (Bash)"

```bash
./packaging/android/build-android.sh
```

## 3. Release Signing Environment Variables

Never commit `.keystore` or `.jks` secrets. `platform/android/app/build.gradle.kts` reads signing credentials strictly from environment variables when building `assembleRelease`:

- `R3X_KEYSTORE_PATH`
- `R3X_KEYSTORE_PASSWORD`
- `R3X_KEY_ALIAS`
- `R3X_KEY_PASSWORD`

## 4. Verified Local Release Build & Device E2E Output (2026-12-02)

- **Native Libraries Bundled in `arm64-v8a`:**
  - `libr3x_app_lib.so` (`aarch64-linux-android` release `cdylib` built via NDK `27.2.12479018` with `-C link-arg=-Wl,-z,max-page-size=16384`): `29,834,848` bytes inside APK
  - `libxray.so` (official `Xray-core` Android ARM64 release binary, SHA-256 verified): `33,593,272` bytes
  - `libsingbox.so` (official `sing-box` `1.14.7` Android ARM64 release binary): `83,223,512` bytes
  - `libtun2socks.so` (official `xjasonlyu/tun2socks` Linux ARM64 bridge binary): `11,010,174` bytes
- **Android Release APK (`gradle assembleRelease` on Gradle `9.6.0` / AGP `8.9.1`):** `BUILD SUCCESSFUL in 1m 16s` (`47` tasks), producing `dist/r3x-1.2.0-android-arm64.apk` (`57,112,120` bytes, SHA-256 `fbb00366831ee5e4806e724135b8c0d4915aa48bb521e8d9a70b8349d68c7054`).
- **Physical Device Verification (`ARM64 Android handset`, `arm64-v8a`, SDK `32`):** Verified soft keyboard IME modal lift (`insetsObserverView` + `WindowInsetsAnimation.Callback`), multi-protocol reachability probes, and live full-device `tun0` (`172.19.0.1/30`, MTU `1500`) browser traffic forwarding over both `Xray-core` (`libxray.so`) and `sing-box` (`libsingbox.so`) + `libtun2socks.so`, plus clean `tun0` and child-process teardown on disconnect.
- **Scope Caveat:** `arm64-v8a` native libraries are built and bundled by `packaging/android/build-android.ps1`; `x86_64` APK ABI slice remains unpopulated unless cross-compiled explicitly for `x86_64-linux-android`.
