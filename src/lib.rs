//! Ядро vpn-chain: единый источник правды и генератор xray-конфига.

pub mod apply;
pub mod awg;
pub mod awg_apply;
pub mod cli;
pub mod fallback;
pub mod lists;
pub mod panel;
pub mod parsers;
pub mod provision;
pub mod recover;
pub mod render;
pub mod state;
pub mod users;

pub use apply::{
    apply, ApplyError, ApplyOutcome, ConfigValidator, ServiceRestarter, SystemctlRestarter,
    XrayTestValidator,
};
pub use awg::{entrance_setconf, exit_config, exit_setconf, strip_for_setconf, AwgConfigError};
pub use awg_apply::{
    apply_awg, entrance_nft_rules, release_awg, setup_awg_interface, AwgApplyError, CommandOutput,
    CommandRunner, SystemCommandRunner, ENTRANCE_IFACE,
};
pub use cli::{
    run, run_with_runner, ApplyArgs, AwgCommand, Cli, Command, ExitCommand, ForceArg,
    RestarterProvider, SystemRestarterProvider, SystemValidatorProvider, UserCommand,
    ValidatorProvider,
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
    is_sub_token, AwgInbound, AwgPath, DefaultRoute, Entrance, Exit, ForceMode, Pin, Probes,
    RealityInbound, RealityPath, State, StateError, User, XhttpPath, SUB_TOKEN_LEN,
};
pub use users::{
    issue_user, new_sub_token, new_uuid, reality_link, subscription_text, IssuedUser, UserDraft,
    UserError,
};
