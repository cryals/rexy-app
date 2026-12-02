param(
    [string]$TargetDir = (Join-Path ([System.IO.Path]::GetTempPath()) "r3x-android-target"),
    [switch]$Release = $true
)

$ErrorActionPreference = "Stop"
$ndkRoot = "$env:LOCALAPPDATA\Android\Sdk\ndk\30.0.16248370"
if (!(Test-Path $ndkRoot)) {
    $ndkRoot = (Get-ChildItem "$env:LOCALAPPDATA\Android\Sdk\ndk" -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
}
$ndkBin = "$ndkRoot\toolchains\llvm\prebuilt\windows-x86_64\bin"
if (!(Test-Path $ndkBin)) {
    throw "Android NDK toolchain not found at $ndkBin"
}

$env:CARGO_TARGET_DIR = $TargetDir
$env:ANDROID_NDK = $ndkRoot
$env:ANDROID_NDK_ROOT = $ndkRoot
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = "$ndkBin\aarch64-linux-android29-clang.cmd"
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS = "-C link-arg=-Wl,-z,max-page-size=16384"
$env:CC_aarch64_linux_android = "$ndkBin\aarch64-linux-android29-clang.cmd"
$env:CXX_aarch64_linux_android = "$ndkBin\aarch64-linux-android29-clang++.cmd"
$env:AR_aarch64_linux_android = "$ndkBin\llvm-ar.exe"

if ($Release) {
    cargo build --lib --target aarch64-linux-android --release --locked
} else {
    cargo build --lib --target aarch64-linux-android --locked
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$profileDir = if ($Release) { "release" } else { "debug" }
$soSrc = Join-Path $TargetDir "aarch64-linux-android\$profileDir\libr3x_app_lib.so"
$jniOut = "platform\android\app\src\main\jniLibs\arm64-v8a"
New-Item -ItemType Directory -Path $jniOut -Force | Out-Null
Copy-Item $soSrc (Join-Path $jniOut "libr3x_app_lib.so") -Force

& "$PSScriptRoot\..\fetch-bundled-cores.ps1" -Platform android -OutDir $jniOut
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
Push-Location "platform\android"
$task = if ($Release) { "assembleRelease" } else { "assembleDebug" }
if ($Release -and [string]::IsNullOrWhiteSpace($env:R3X_KEYSTORE_PATH)) {
    gradle $task -Pr3xAllowDebugSigning=true
} else {
    gradle $task
}
$gradleCode = $LASTEXITCODE
Pop-Location
if ($gradleCode -ne 0) { exit $gradleCode }

if ($Release) {
    New-Item -ItemType Directory -Path "dist" -Force | Out-Null
    $apkSrc = Get-ChildItem "platform\android\app\build\outputs\apk\release\*arm64-v8a*.apk" | Select-Object -First 1
    if ($null -eq $apkSrc) {
        $apkSrc = Get-ChildItem "platform\android\app\build\outputs\apk\release\*.apk" | Select-Object -First 1
    }
    if ($apkSrc) {
        Copy-Item $apkSrc.FullName "dist\r3x-1.2.0-android-arm64.apk" -Force
    }
}
exit 0
