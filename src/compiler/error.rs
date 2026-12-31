//! Error types returned by the `rsis::compiler` backend.

use std::path::PathBuf;

use rsis_core::common::ContainerError;
use rsis_core::compress::CompressError;
#[cfg(feature = "ir")]
use nsi_rs::ir::IrError;
#[cfg(feature = "lang")]
use nsi_rs::lang::LangError;
use pe_rs::PeError;
#[cfg(feature = "spec")]
use crate::spec::SpecError;
use thiserror::Error;

/// Errors produced while validating, lowering, patching, compressing, or writing an installer.
#[derive(Debug, Error)]
pub enum CompileError {
    /// IR validation failed prior to compilation.
    #[cfg(feature = "ir")]
    #[error("IR validation failed: {0}")]
    Ir(#[from] IrError),

    /// Declarative spec validation or lowering failed.
    #[cfg(feature = "spec")]
    #[error("spec error: {0}")]
    Spec(#[from] SpecError),

    /// `RSISPAK` v1 container or `RsisManifest`/`VmModule` encoding error.
    #[error("RSISPAK container error: {0}")]
    Container(#[from] ContainerError),

    /// Compression or stream framing error.
    #[error("compression error: {0}")]
    Compress(#[from] CompressError),

    /// PE parsing, resource editing, icon, dialog, version info, or manifest error.
    #[error("PE processing error: {0}")]
    Pe(#[from] PeError),

    /// Language catalog or manifest language table error.
    #[cfg(feature = "lang")]
    #[error("language table error: {0}")]
    Lang(#[from] LangError),

    /// Filesystem I/O error with descriptive context.
    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    /// No matching stub executable could be found.
    #[error("stub PE not found for target '{target}' (codec '{codec}'); searched: {}. Hint: build stubs with 'rsis build-stubs --out-dir target/stubs', pass --stub-dir <DIR>, set RSIS_STUBS_DIR, or use CompileOptions::discover().", if searched.is_empty() { "<no stub directories configured>".to_string() } else { searched.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ") })]
    StubNotFound {
        target: String,
        codec: String,
        searched: Vec<PathBuf>,
    },

    /// A required external resource file (icon, bitmap, UI exe, license file, stub, asset) does not exist.
    #[error("missing resource file ({kind}): {}", path.display())]
    MissingResourceFile { kind: &'static str, path: PathBuf },

    /// Unresolved variable, label, function, or section reference encountered during lowering.
    #[error("unresolved {kind} '{name}' in {context}")]
    UnresolvedSymbol {
        kind: &'static str,
        name: String,
        context: String,
    },

    /// A relative jump (`+N` / `-N`) resolved outside the valid instruction table bounds.
    #[error("relative jump {offset:+} at entry #{entry_index} in {context} resolved out of bounds ({resolved}, entries={entry_count})")]
    InvalidRelativeJump {
        offset: i32,
        entry_index: usize,
        resolved: isize,
        entry_count: usize,
        context: String,
    },

    /// Numeric/size overflow exceeding container or VM limits.
    #[error("binary format overflow: {0}")]
    Overflow(String),

    /// Unsupported or invalid resource/UI/instruction configuration discovered during compilation.
    #[error("invalid build configuration: {0}")]
    InvalidConfig(String),

    /// An external build hook (`!packhdr`, `!uninstfinalize`, or `!finalize`) failed.
    #[error("{kind} hook command failed (exit={exit_code:?}): {detail} (command: {command})")]
    HookFailed {
        kind: &'static str,
        command: String,
        exit_code: Option<i32>,
        detail: String,
    },
}

impl CompileError {
    /// Wrap a `std::io::Error` with a descriptive context string.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Read a file from disk or return a structured `MissingResourceFile` / `Io` error.
    pub(crate) fn read_file_bytes(
        kind: &'static str,
        path: &std::path::Path,
    ) -> Result<Vec<u8>, Self> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(Self::MissingResourceFile {
                    kind,
                    path: path.to_path_buf(),
                })
            }
            Err(err) => Err(Self::io(
                format!("reading {kind} '{}'", path.display()),
                err,
            )),
        }
    }
}
