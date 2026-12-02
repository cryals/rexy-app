// Copyright © SixtyFPS GmbH <info@slint.dev>
// SPDX-License-Identifier: MIT

fn main() {
    slint_build::compile(".").unwrap();
    #[cfg(windows)]
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some()
        && let Ok(ico) = std::fs::canonicalize("packaging/windows/r3x.ico")
    {
        println!("cargo:rerun-if-changed=packaging/windows/r3x.ico");
        let mut res = winresource::WindowsResource::new();
        res.set_icon(ico.to_string_lossy().as_ref());
        let _ = res.compile();
    }
}
