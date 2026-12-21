//! Error and rich field-path validation diagnostics for `rsis::spec`.

use std::fmt;
use std::path::PathBuf;

use thiserror::Error;

/// A single structured validation diagnostic tied to a TOML/spec field path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationDiagnostic {
    /// Dot/bracket field path (e.g., `"compression.dictSizeMb"`, `"sections[0].files[1].source"`).
    pub path: String,
    /// Human-readable description of the problem.
    pub message: String,
}

impl ValidationDiagnostic {
    /// Create a new diagnostic for `path`.
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

/// Errors produced when parsing, validating, resolving files, or lowering an [`crate::spec::InstallerSpec`].
#[derive(Debug, Error)]
pub enum SpecError {
    /// TOML deserialization failure.
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    /// TOML serialization failure.
    #[error("TOML serialization error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    /// JSON Schema serialization error.
    #[error("JSON schema serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Unsupported installer spec format (e.g., `.json`; RSIS declarative specs use TOML only).
    #[error("unsupported installer spec format '{format}': {message}")]
    UnsupportedFormat { format: String, message: String },

    /// One or more semantic validation diagnostics with field paths.
    #[error("installer spec validation failed ({} error(s)):\n{}", .0.len(), format_diagnostics(.0))]
    Validation(Vec<ValidationDiagnostic>),

    /// Invalid glob pattern in a `files_glob` rule.
    #[error("invalid glob pattern '{pattern}' at {path}: {source}")]
    InvalidGlob {
        path: String,
        pattern: String,
        #[source]
        source: globset::Error,
    },

    /// Filesystem I/O error with path context.
    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    /// A required input file or directory was not found during glob/file resolution.
    #[error("missing file ({kind}): {}", path.display())]
    MissingFile { kind: &'static str, path: PathBuf },

    /// Language catalog planning error.
    #[error("language catalog error: {0}")]
    Lang(#[from] nsi_rs::lang::LangError),

    /// PE resource metadata error (version info or manifest validation).
    #[error("PE specification error: {0}")]
    Pe(#[from] pe_rs::PeError),

    /// Spec lowering / bytecode generation error.
    #[error("spec lowering error: {0}")]
    Lower(String),
}

impl SpecError {
    /// Construct an I/O error with descriptive context.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Construct a single-diagnostic validation error.
    pub fn validation(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Validation(vec![ValidationDiagnostic::new(path, message)])
    }

    /// Construct an unsupported-format error (e.g., rejecting `.json` spec authoring).
    pub fn unsupported_format(format: impl Into<String>, message: impl Into<String>) -> Self {
        Self::UnsupportedFormat {
            format: format.into(),
            message: message.into(),
        }
    }
}

fn format_diagnostics(diags: &[ValidationDiagnostic]) -> String {
    diags
        .iter()
        .map(|d| format!("  - {d}"))
        .collect::<Vec<_>>()
        .join("\n")
}
