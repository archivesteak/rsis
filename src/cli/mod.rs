//! `rsis` CLI driver: `makensis`-compatible mode + modern `clap` toolchain subcommands.

pub mod args;
pub mod build_cmd;
pub mod build_stubs;
pub mod cmdhelp;
pub mod error;
pub mod inspect;
pub mod makensis;
pub mod paths;

use std::env;
use std::process::ExitCode;

use clap::Parser;

use crate::cli::args::{Cli, Commands};

/// Entry point invoked by `src/main.rs`.
pub fn run() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();

    if makensis::is_makensis_invocation(&raw_args) {
        let code = makensis::run_makensis(&raw_args);
        return ExitCode::from(code.clamp(0, 255) as u8);
    }

    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Build(args) => build_cmd::run_build(args),
        Commands::DumpIr(args) => build_cmd::run_dump_ir(args),
        Commands::Inspect(args) => inspect::run_inspect(args),
        Commands::BuildStubs(args) => build_stubs::run_build_stubs(args),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
