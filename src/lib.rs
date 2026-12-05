//! Ядро vpn-chain: единый источник правды и генератор xray-конфига.

pub mod apply;
pub mod cli;
pub mod lists;
pub mod parsers;
pub mod render;
pub mod state;

pub use apply::{
    apply, ApplyError, ApplyOutcome, ConfigValidator, ServiceRestarter, SystemctlRestarter,
    XrayTestValidator,
};
pub use cli::{
    run, Cli, Command, ExitCommand, ForceArg, RestarterProvider, SystemRestarterProvider,
    SystemValidatorProvider, ValidatorProvider,
};
pub use lists::{
    default_sources, download_lists, meta_path, parse_cidr_list, parse_domain_list, refresh_lists,
    save_lists, sha256_hex, update, update_geodata, FetchError, Fetcher, GeoAsset, ListCounts,
    ListsError, ListsMeta, Source, SourceRecord, SourceTarget, UpdatePaths, UpdateReport,
    UreqFetcher,
};
pub use parsers::{
    parse_awg_conf, parse_vless, parse_vless_reality, parse_vless_xhttp, parse_vpn_link,
    ParseError, VlessPath,
};
pub use render::{render, render_value, Lists, RenderError};
pub use state::{
    AwgPath, DefaultRoute, Entrance, Exit, ForceMode, Pin, Probes, RealityInbound, RealityPath,
    State, StateError, User, XhttpPath,
};
