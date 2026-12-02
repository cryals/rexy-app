#!/usr/bin/env python3
"""Download and verify official Xray-core & sing-box release binaries for bundling."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import pathlib
import stat
import sys
import tarfile
import urllib.request
from urllib.parse import urljoin, urlparse
import zipfile

USER_AGENT = "R3X-Bundler/1.3.0"
ALLOWED_HOSTS = (
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)


def _check_https_host(url: str) -> None:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not (
        host in ALLOWED_HOSTS or host.endswith(".githubusercontent.com")
    ):
        raise ValueError(f"Refusing untrusted URL: {url}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urljoin(req.full_url, newurl)
        _check_https_host(resolved)
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            parsed = urlparse(redirected.full_url)
            if (parsed.hostname or "").lower() != "api.github.com":
                for k in list(redirected.headers.keys()):
                    if k.lower() == "authorization":
                        redirected.headers.pop(k, None)
                for k in list(redirected.unredirected_hdrs.keys()):
                    if k.lower() == "authorization":
                        redirected.unredirected_hdrs.pop(k, None)
        return redirected


_OPENER = urllib.request.build_opener(_SafeRedirectHandler())


def _fetch_bytes(url: str, accept: str | None = None) -> bytes:
    _check_https_host(url)
    headers = {"User-Agent": USER_AGENT}
    if accept:
        headers["Accept"] = accept
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok and (urlparse(url).hostname or "").lower() == "api.github.com":
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, headers=headers)
    with _OPENER.open(req, timeout=120) as resp:
        _check_https_host(resp.geturl())
        return resp.read()


def _extract_sha256(text: str, asset_name: str) -> str | None:
    for line in text.splitlines():
        s = line.strip()
        for prefix in ("SHA256=", "SHA2-256=", "SHA256 ="):
            if s.startswith(prefix):
                hex_val = s[len(prefix) :].strip().lower()
                if len(hex_val) == 64 and all(c in "0123456789abcdef" for c in hex_val):
                    return hex_val
        parts = s.split()
        if (
            len(parts) >= 2
            and len(parts[0]) == 64
            and all(c in "0123456789abcdef" for c in parts[0].lower())
        ):
            fname = parts[1].lstrip("*")
            if fname == asset_name or fname.endswith(asset_name):
                return parts[0].lower()
    return None


def _verify_asset(release: dict, target_asset: dict, data: bytes) -> None:
    asset_name = target_asset["name"]
    actual = hashlib.sha256(data).hexdigest().lower()
    dgst_names = {
        f"{asset_name}.dgst",
        f"{asset_name}.sha256",
        "checksums.txt",
        "sha256sums",
        "sha256sums.txt",
    }
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        if name in dgst_names or name.lower() in dgst_names:
            digest_text = _fetch_bytes(asset["browser_download_url"]).decode(
                "utf-8", errors="ignore"
            )
            expected = _extract_sha256(digest_text, asset_name)
            if expected:
                if actual != expected:
                    raise RuntimeError(
                        f"SHA-256 mismatch for {asset_name}: expected {expected}, got {actual}"
                    )
                print(f"[bundle] Verified SHA-256 for {asset_name} (checksum file): {actual[:16]}...")
                return

    gh_digest = target_asset.get("digest")
    if isinstance(gh_digest, str) and gh_digest.lower().startswith("sha256:"):
        expected = gh_digest.split(":", 1)[1].strip().lower()
        if len(expected) == 64 and all(c in "0123456789abcdef" for c in expected):
            if actual != expected:
                raise RuntimeError(
                    f"SHA-256 mismatch for {asset_name}: expected {expected}, got {actual}"
                )
            print(f"[bundle] Verified SHA-256 for {asset_name} (GitHub digest): {actual[:16]}...")
            return

    raise RuntimeError(
        f"Refusing unverified release asset {asset_name}: no SHA-256 checksum file or GitHub digest found"
    )


def _pick_asset(assets: list[dict], patterns: tuple[str, ...]) -> dict:
    for asset in assets:
        name = asset.get("name", "")
        lower = name.lower()
        if any(
            lower.endswith(bad)
            for bad in (".dgst", ".sha256", ".sig", ".asc", ".txt", ".json")
        ):
            continue
        if "legacy" in lower or "compatible" in lower:
            continue
        if any(p in lower for p in patterns) and (
            lower.endswith(".zip") or lower.endswith(".tar.gz")
        ):
            return asset
    raise RuntimeError(f"No matching archive asset found for patterns={patterns}")


def _extract_binary(archive_name: str, raw: bytes, binary_names: tuple[str, ...]) -> bytes:
    lower = archive_name.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for info in zf.infolist():
                if pathlib.PurePosixPath(info.filename).name.lower() in binary_names:
                    return zf.read(info)
    elif lower.endswith(".tar.gz") or lower.endswith(".tgz"):
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and pathlib.PurePosixPath(member.name).name.lower() in binary_names:
                    fh = tf.extractfile(member)
                    if fh is not None:
                        return fh.read()
    raise RuntimeError(f"Binary {binary_names} not found inside {archive_name}")


def bundle_core(repo: str, patterns: tuple[str, ...], inner_names: tuple[str, ...], dest: pathlib.Path) -> None:
    sidecar = pathlib.Path(f"{dest}.sha256")
    if dest.is_file() and dest.stat().st_size > 1024 * 1024 and sidecar.is_file():
        recorded = sidecar.read_text(encoding="utf-8", errors="ignore").strip().split()[0:1]
        expected = recorded[0].lower() if recorded else ""
        actual = hashlib.sha256(dest.read_bytes()).hexdigest().lower()
        if len(expected) == 64 and actual == expected:
            print(f"[bundle] Reusing verified cached core: {dest} ({dest.stat().st_size} B)")
            return
        print(f"[bundle] Cached core checksum mismatch or missing for {dest}; re-downloading...")
    release_raw = _fetch_bytes(
        f"https://api.github.com/repos/{repo}/releases/latest",
        accept="application/vnd.github+json",
    )
    release = json.loads(release_raw.decode("utf-8"))
    asset = _pick_asset(release.get("assets", []), patterns)
    name = asset["name"]
    print(f"[bundle] Downloading {repo} -> {name}...")
    payload = _fetch_bytes(asset["browser_download_url"])
    _verify_asset(release, asset, payload)
    binary = _extract_binary(name, payload, inner_names)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(binary)
    sidecar.write_text(f"{hashlib.sha256(binary).hexdigest().lower()}  {dest.name}\n", encoding="utf-8")
    if os.name != "nt":
        dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"[bundle] Installed {dest} ({len(binary)} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--platform", choices=("android", "windows", "linux"), required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    out_dir = pathlib.Path(args.out_dir)
    if args.platform == "android":
        targets = [
            ("XTLS/Xray-core", ("android-arm64-v8a", "android-arm64"), ("xray",), out_dir / "libxray.so"),
            ("SagerNet/sing-box", ("android-arm64",), ("sing-box",), out_dir / "libsingbox.so"),
            ("xjasonlyu/tun2socks", ("linux-arm64",), ("tun2socks-linux-arm64", "tun2socks"), out_dir / "libtun2socks.so"),
        ]
    elif args.platform == "windows":
        targets = [
            ("XTLS/Xray-core", ("windows-64",), ("xray.exe",), out_dir / "xray.exe"),
            ("SagerNet/sing-box", ("windows-amd64",), ("sing-box.exe",), out_dir / "sing-box.exe"),
        ]
    else:
        targets = [
            ("XTLS/Xray-core", ("linux-64",), ("xray",), out_dir / "xray"),
            ("SagerNet/sing-box", ("linux-amd64",), ("sing-box",), out_dir / "sing-box"),
        ]

    for repo, patterns, inner_names, dest in targets:
        bundle_core(repo, patterns, inner_names, dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
