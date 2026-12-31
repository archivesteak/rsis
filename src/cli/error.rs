//! Unified CLI error types and diagnostic formatting for `rsis::cli`.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::common::ContainerError;
use crate::compiler::CompileError;
use crate::compress::CompressError;
use crate::cpack::CPackError;
use crate::ir::IrError;
use crate::lang::LangError;
use crate::nsi::{NsiError, NsiWarning};
use crate::pe::PeError;
use crate::sdk::SdkError;
use crate::spec::SpecError;
use crate::ts::TsError;

/// Top-level error type for `rsis` CLI subcommands.
#[derive(Debug, Error)]
pub enum CliError {
    /// Filesystem I/O failure with context.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    /// Declarative TOML installer spec error.
    #[error("{0}")]
    Spec(#[from] SpecError),

    /// Multi-language SDK protocol / `$script` error.
    #[error("{0}")]
    Sdk(#[from] SdkError),

    /// TypeScript / JavaScript frontend error.
    #[error("{0}")]
    Ts(#[from] TsError),

    /// CPack External Generator integration error.
    #[error("{0}")]
    CPack(#[from] CPackError),

    /// NSIS script parsing/preprocessing/lowering failure (retains `file:line` spans).
    #[error("{0}")]
    Nsi(#[from] NsiError),

    /// IR loading or validation error.
    #[error("{0}")]
    Ir(#[from] IrError),

    /// Language catalog or `.nlf` / JSON language loading error.
    #[error("{0}")]
    Lang(#[from] LangError),

    /// Backend compiler / `RSISPAK` PE packer error.
    #[error("{0}")]
    Compile(#[from] CompileError),

    /// PE parsing error (e.g., during `rsis inspect` / `rsis diff`).
    #[error("PE error: {0}")]
    Pe(#[from] PeError),

    /// `RSISPAK` v1 container / manifest / VM decode or integrity error.
    #[error("RSISPAK container error: {0}")]
    Container(#[from] ContainerError),

    /// Compression / decompression error.
    #[error("compression error: {0}")]
    Compress(#[from] CompressError),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// CLI argument or usage validation error.
    #[error("{0}")]
    Usage(String),

    /// Missing script or input file.
    #[error("input file not found: '{}'", .0.display())]
    InputNotFound(PathBuf),

    /// Warnings were treated as errors (`/WX` or `--warnings-as-errors`).
    #[error("aborting due to {count} warning(s) treated as errors ({flag})")]
    WarningsAsErrors {
        count: usize,
        flag: &'static str,
        warnings: Vec<String>,
    },

    /// Subprocess or stub build failure.
    #[error("{0}")]
    BuildStubs(String),

    /// TUF update signing, rotation, or verification error (`rsis update`).
    #[error("{0}")]
    Update(#[from] rsis_updater::UpdaterError),
}

impl CliError {
    /// Exit code following RSIS CLI convention (`2` for argument/usage errors, `1` for runtime/build/verification failures).
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            _ => 1,
        }
    }
    /// Wrap a `std::io::Error` with a descriptive context message.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Construct a warnings-as-errors abort carrying the triggering flag label.
    pub fn warnings_as_errors(count: usize, flag: &'static str) -> Self {
        Self::WarningsAsErrors {
            count,
            flag,
            warnings: Vec::new(),
        }
    }

    /// Construct a warnings-as-errors abort retaining formatted warning diagnostics.
    pub fn warnings_as_errors_with_details(warnings: Vec<String>, flag: &'static str) -> Self {
        Self::WarningsAsErrors {
            count: warnings.len(),
            flag,
            warnings,
        }
    }
}

/// Read a single 1-based line from a UTF-8 source file for rich diagnostic snippets.
fn read_source_line(file: &str, line: usize) -> Option<String> {
    if line == 0 || file.is_empty() || file.starts_with('<') {
        return None;
    }
    let path = Path::new(file);
    if !path.is_file() {
        return None;
    }
    let f = File::open(path).ok()?;
    let reader = BufReader::new(f);
    for (idx, line_res) in reader.lines().enumerate() {
        if idx + 1 == line {
            let text = line_res.ok()?;
            let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text).trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
            return None;
        }
    }
    None
}

/// Format an [`NsiWarning`] with source span, snippet, and include/macro callstack using
/// [`crate::nsi::SourceSpan::format_details`].
pub fn format_nsi_warning(warn: &NsiWarning) -> String {
    let mut out = match warn.code {
        Some(code) => format!("warning {code}: {}", warn.message),
        None => format!("warning: {}", warn.message),
    };
    if let Some(ref span) = warn.span {
        out.push_str(&format!(" ({span})"));
        let details = if span.snippet().is_some() {
            span.format_details()
        } else if let Some(src_line) = read_source_line(&span.file, span.line) {
            span.clone().with_snippet(&src_line).format_details()
        } else {
            span.format_details()
        };
        out.push_str(&details);
    }
    out
}

/// Format a [`CliError`] with rich `SourceSpan` snippet/callstack context or actionable hints.
pub fn format_cli_error(err: &CliError) -> String {
    if let CliError::Nsi(nsi_err) = err {
        let base = nsi_err.to_string();
        if let Some(span) = nsi_err.span() {
            if span.snippet().is_none() {
                if let Some(src_line) = read_source_line(&span.file, span.line) {
                    let extra = span.clone().with_snippet(&src_line);
                    if let Some(snip) = extra.snippet() {
                        if let Some((head, rest)) = base.split_once("\n  from ") {
                            return format!("{head}\n  > {snip}\n  from {rest}");
                        }
                        return format!("{base}\n  > {snip}");
                    }
                }
            }
        }
        return base;
    }
    if let CliError::Compile(CompileError::StubNotFound { .. }) = err {
        let base = err.to_string();
        if !base.contains("rsis build-stubs") {
            return format!(
                "{base}\n  hint: build stubs with `rsis build-stubs --out-dir ./target/stubs --arches x64,x86`, pass `--stub-dir <DIR>`, or set `RSIS_STUBS_DIR` / `RSIS_STUB_DIR`."
            );
        }
        return base;
    }
    err.to_string()
}

/// Crate result alias for CLI commands.
pub type Result<T> = std::result::Result<T, CliError>;
