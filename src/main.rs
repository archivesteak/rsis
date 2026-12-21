//! `rsis` CLI binary entry point.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    rsis::cli::run()
}
