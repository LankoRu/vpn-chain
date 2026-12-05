//! Ядро vpn-chain: единый источник правды и генератор xray-конфига.

pub mod apply;
pub mod cli;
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
pub use parsers::{
    parse_awg_conf, parse_vless, parse_vless_reality, parse_vless_xhttp, parse_vpn_link,
    ParseError, VlessPath,
};
pub use render::{render, render_value, Lists, RenderError};
pub use state::{
    AwgPath, DefaultRoute, Entrance, Exit, ForceMode, Pin, Probes, RealityInbound, RealityPath,
    State, StateError, User, XhttpPath,
};
