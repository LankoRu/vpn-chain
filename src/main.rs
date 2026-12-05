use clap::Parser;
use vpn_chain::cli::{run, Cli, SystemRestarterProvider, SystemValidatorProvider};

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    run(cli, &SystemValidatorProvider, &SystemRestarterProvider)
}
