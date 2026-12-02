use r3x_domain::{CoreId, CoreManifest, R3xError};
use std::sync::OnceLock;

const EMBEDDED_MANIFESTS: &[&str] = &[
    include_str!("../../../resources/core-manifests/xray.json"),
    include_str!("../../../resources/core-manifests/sing-box.json"),
    include_str!("../../../resources/core-manifests/mihomo.json"),
    include_str!("../../../resources/core-manifests/hysteria2.json"),
    include_str!("../../../resources/core-manifests/wireguard.json"),
    include_str!("../../../resources/core-manifests/amneziawg.json"),
    include_str!("../../../resources/core-manifests/naiveproxy.json"),
    include_str!("../../../resources/core-manifests/mieru.json"),
    include_str!("../../../resources/core-manifests/openvpn.json"),
    include_str!("../../../resources/core-manifests/shadowsocks-rust.json"),
    include_str!("../../../resources/core-manifests/v2fly.json"),
    include_str!("../../../resources/core-manifests/juicity.json"),
    include_str!("../../../resources/core-manifests/brook.json"),
    include_str!("../../../resources/core-manifests/tor.json"),
];

static PARSED_MANIFESTS: OnceLock<Result<Vec<CoreManifest>, String>> = OnceLock::new();

pub fn default_core_manifests_ref() -> Result<&'static [CoreManifest], R3xError> {
    let cached = PARSED_MANIFESTS.get_or_init(|| {
        let mut manifests = Vec::with_capacity(EMBEDDED_MANIFESTS.len());
        for raw in EMBEDDED_MANIFESTS {
            let parsed: CoreManifest = serde_json::from_str(raw)
                .map_err(|e| format!("invalid embedded core manifest JSON: {e}"))?;
            manifests.push(parsed);
        }
        Ok(manifests)
    });
    match cached {
        Ok(list) => Ok(list.as_slice()),
        Err(msg) => Err(R3xError::Storage(msg.clone())),
    }
}

pub fn default_core_manifests() -> Result<Vec<CoreManifest>, R3xError> {
    default_core_manifests_ref().map(|slice| slice.to_vec())
}

#[must_use]
pub fn find_manifest(id: CoreId) -> Option<CoreManifest> {
    default_core_manifests_ref()
        .ok()
        .and_then(|list| list.iter().find(|m| m.id == id).cloned())
}
