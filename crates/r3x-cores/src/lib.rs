pub mod adapters;
pub mod downloader;
pub mod manager;
pub mod manifests;
pub mod supervisor;

pub use adapters::{
    AmneziaWgAdapter, BrookAdapter, ExternalCliVpnAdapter, Hysteria2Adapter, JuicityAdapter,
    MieruAdapter, MihomoAdapter, NaiveProxyAdapter, OpenVpnAdapter, ShadowsocksRustAdapter,
    SingBoxAdapter, TorAdapter, V2FlyAdapter, WireGuardAdapter, XrayAdapter, create_all_adapters,
    create_all_adapters_with_geo, create_all_adapters_with_installed, create_primary_adapters,
};
pub use downloader::{
    DownloadProgress, download_and_install_core, download_and_install_core_with_progress,
    download_geo_assets_with_progress, github_repo, platform_allows_downloaded_exec,
    select_release_asset_name, supports_auto_download,
};
pub use manager::{ActiveCoreRecord, CoreManager};
pub use manifests::{default_core_manifests, default_core_manifests_ref, find_manifest};
pub use supervisor::{SupervisedProcess, probe_tcp_ready, read_process_metrics, strip_ansi_codes};
