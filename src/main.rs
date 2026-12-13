//! `rsis` CLI binary entry point (`makensis`-compatible mode + modern `clap` subcommands).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    rsis::cli::run()
}
