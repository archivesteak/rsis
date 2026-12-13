//! `rsis` CLI driver: `makensis`-compatible mode + modern `clap` toolchain subcommands.

pub mod args;
pub mod build_cmd;
pub mod build_stubs;
pub mod cmdhelp;
pub mod diff;
pub mod error;
pub mod inspect;
pub mod makensis;
pub mod paths;

use std::env;
use std::process::ExitCode;

use clap::Parser;

use crate::cli::args::{Cli, Commands};

/// Normalize `-Werror` to `--warnings-as-errors` (before `--`) so GCC/Clang-style `-Werror`
/// works alongside `-W` and `--warnings-as-errors` without clashing with clap's short flag bundling.
fn normalize_clap_args(raw_args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_args.len() + 1);
    out.push(
        env::args()
            .next()
            .unwrap_or_else(|| "rsis".to_string()),
    );
    let mut after_double_dash = false;
    for arg in raw_args {
        if arg == "--" {
            after_double_dash = true;
            out.push(arg.clone());
        } else if !after_double_dash && arg == "-Werror" {
            out.push("--warnings-as-errors".to_string());
        } else {
            out.push(arg.clone());
        }
    }
    out
}

/// Entry point invoked by `src/main.rs`.
pub fn run() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();

    if makensis::is_makensis_invocation(&raw_args) {
        let code = makensis::run_makensis(&raw_args);
        return ExitCode::from(code.clamp(0, 255) as u8);
    }

    let cli = Cli::parse_from(normalize_clap_args(&raw_args));
    let result = match cli.command {
        Commands::Build(args) => build_cmd::run_build(args).map(|()| ExitCode::SUCCESS),
        Commands::DumpIr(args) => build_cmd::run_dump_ir(args).map(|()| ExitCode::SUCCESS),
        Commands::Inspect(args) => inspect::run_inspect(args).map(|()| ExitCode::SUCCESS),
        Commands::Diff(args) => diff::run_diff(args),
        Commands::BuildStubs(args) => {
            build_stubs::run_build_stubs(args).map(|()| ExitCode::SUCCESS)
        }
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {}", error::format_cli_error(&err));
            ExitCode::FAILURE
        }
    }
}
