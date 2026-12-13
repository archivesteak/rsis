//! Unified CLI error types for `rsis::cli`.

use std::path::PathBuf;

use crate::compiler::CompileError;
use crate::compress::CompressError;
use crate::format::FormatError;
use crate::ir::IrError;
use crate::lang::LangError;
use crate::nsi::NsiError;
use crate::pe::PeError;
use thiserror::Error;

/// Top-level error type for `rsis` commands.
#[derive(Debug, Error)]
pub enum CliError {
    /// Filesystem I/O failure with context.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    /// NSIS script parsing/preprocessing/lowering failure (retains `file:line` spans).
    #[error("{0}")]
    Nsi(#[from] NsiError),

    /// IR loading, serialization, or validation error.
    #[error("{0}")]
    Ir(#[from] IrError),

    /// Language catalog or `.nlf` / JSON language loading error.
    #[error("{0}")]
    Lang(#[from] LangError),

    /// Backend compiler / PE packer error.
    #[error("{0}")]
    Compile(#[from] CompileError),

    /// PE parsing error (e.g., during `rsis inspect`).
    #[error("PE error: {0}")]
    Pe(#[from] PeError),

    /// NSIS binary format / overlay / CRC32 error.
    #[error("NSIS format error: {0}")]
    Format(#[from] FormatError),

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

    /// Warnings were treated as errors (`/WX`).
    #[error("aborting due to {0} warning(s) treated as errors (/WX)")]
    WarningsAsErrors(usize),

    /// Subprocess or stub build failure.
    #[error("{0}")]
    BuildStubs(String),
}

impl CliError {
    /// Wrap a `std::io::Error` with a descriptive context message.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, CliError>;
