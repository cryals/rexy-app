# Known Limitations & Deferred Scope

R3X maintains strict engineering honesty between implemented features and unexecuted external runtime environments:

1. **Bundled Primary Cores vs Optional Manifests:** `Xray-core` and `sing-box` (`1.14.7`) are pre-bundled offline in Windows/Linux/Android release packages (plus `libtun2socks.so` on Android for full-device `TUN` bridging). Other supported cores across the 14 embedded manifests and 19 adapters (`Mihomo`, `Hysteria 2`, `WireGuard`, `OpenVPN` CLI, etc.) install via **Core Manager**, local archives, or system `PATH`.
2. **Unexecuted Environments in This Release:**
   - Interactive GUI visual walkthrough on live **Linux Wayland/X11** desktop compositors (Linux build/test/packaging runs in GitHub Actions `ubuntu-24.04` runners, not physical local GPU compositors).
   - 8–24h continuous high-load tunnel endurance / soak benchmark against external VPN servers (live Windows GUI + physical Android ARM64 Android handset `TUN` E2E verification passed cleanly; multi-hour soak benchmarks remain outside local CI bounds).
   - Live Windows `ISCC.exe` Inno Setup installer compilation locally if Inno Setup 6 is not installed on the workstation (CI workflow builds the installer automatically; portable ZIP + unarchived EXEs verified locally).
3. **Desktop System Tray Native Icon Hooks:** `src/tray.rs` provides `DesktopTrayHandle` and persisted close/minimize/autostart preferences (`WindowState` + tray status snapshots) cleanly decoupled from Wayland/Headless CI blockers; direct native shell status-icon binding (`Shell_NotifyIconW` / StatusNotifierItem) remains an optional enhancement.
4. **Protocol Scope:** `MASQUE`, `TrustTunnel`, `Sudoku`, `MTProto`, `Tailscale`, `Headscale`, `ZeroTier`, and `Nebula` are modeled and recognized as `ImportOnly` profiles (`docs/PROTOCOL-SUPPORT.md`); `PPTP` and unencrypted `L2TP` are intentionally blocked.
5. **macOS & iOS:** Architecture (`r3x-domain`, `r3x-engine`, `r3x-cores`, adaptive Slint UI) avoids platform lock-in, though Apple targets (`NetworkExtension` / notarization) are out of scope for `v1.2.0`.
