# R3X Security Architecture

## 1. Defense-in-Depth Layers

1. **TLS & Cryptography:** Workspace HTTP/DoH clients use `rustls` with WebPKI roots (`ring` backend) — `openssl` and `openssl-sys` are explicitly banned in `deny.toml`.
2. **YAML/Parser Safety:** Clash/Mihomo YAML imports parse with `serde_yaml_ng` guarded by a pre-parse YAML anchor/alias bomb filter (`> 16` anchors or any alias token rejected); deprecated `serde_yaml` / `serde_yml` crates are banned in `deny.toml`.
3. **Encrypted Local Storage (`r3x-storage`):** VPN secrets and subscription URLs in SQLite are sealed per-field with XChaCha20-Poly1305 bound via AAD to record ID and field name using an OS `SecretStore`-held 256-bit DEK (`Windows Credential Manager`, `Linux Secret Service`, or `@Synchronized` AAD-bound `AndroidKeyStore`), failing closed when unavailable and enabling `PRAGMA secure_delete = ON`.
4. **Archive Extraction Guard (`r3x-security::archive`):** Core archive unpacking enforces relative-only canonical paths, validates every directory component against symlinks prior to creation, denies symlinks/hardlinks, uses `create_new(true)` + `O_NOFOLLOW`, and caps file count and decompressed byte totals.
5. **Binary Integrity (`CoreManager`):** Downloaded cores verify SHA-256 checksums or immutable GitHub release digests fail-closed over HTTPS redirect-guarded hosts before replacing an active installation; bundled/cached cores support `.sha256` sidecar checks and roll back automatically on mismatch.
6. **Local IPC Authentication (`r3x-ipc`):** `r3x-daemon` enforces `0600` POSIX permissions inside `0700` `$XDG_RUNTIME_DIR/r3x/daemon.sock` on Unix, an explicit `OW`/`SY`/`BA` SDDL `SecurityDescriptor` on Windows Named Pipes, `4 MiB` frame limits, concurrency caps, I/O timeouts, protocol version checks, and constant-time comparison (`subtle::ConstantTimeEq`) of 256-bit runtime tokens.
7. **Crash-Safe Network Hygiene & Known Constraints:** Pre-connection OS proxy snapshots persist in the runtime journal so `recover_network_state()` restores clean internet access on restart. Desktop Tunnel & Proxy Guard handles proxy cleanup (it does not mutate OS firewall rules); Android uses `VpnService.setBlocking(true)` while connected (Pause intentionally closes `tun0`). Upstream `brook client` CLI accepts credentials exclusively via `--password` argv (runtime logs scrub CLI secret flags).
8. **Android Release Signing:** Production releases should configure GitHub repository secrets `R3X_KEYSTORE_BASE64`, `R3X_KEYSTORE_PASSWORD`, and `R3X_KEYSTORE_ALIAS`; `release.yml` emits a warning if falling back to `-Pr3xAllowDebugSigning=true`.
9. **License & Dependency Governance:** `deny.toml` enforces `GPL-3.0-only` compatibility across crates (`cargo deny check licenses bans sources`); `OpenVPN` (`GPL-2.0-only`) is strictly invoked as an unlinked external binary via `OpenVpnAdapter`.

## 2. Automated Security Checks

- **`cargo deny check licenses bans sources`:** Verified passing (`bans ok, licenses ok, sources ok`).
- **`cargo audit` (RustSec):** Scanned 752 dependencies with **0 known security vulnerabilities** (8 non-vulnerability `unmaintained` upstream transitive advisories logged in `crates`/`Cargo.lock` tracking: `bincode`, `chrono`, `pin-utils`, `ttf-parser`, `unsafe-libyaml`, `zbus_names`, `zvariant`, `zvariant_derive`).
- **Fuzz Harnesses (`fuzz/`):** 4 libFuzzer targets (`fuzz_uri_parser`, `fuzz_import_payload`, `fuzz_redactor`, `fuzz_ipc_frame`) wired into `.github/workflows/security.yml`.
