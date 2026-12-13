//! Structured diagnostic and error types for `rsis::nsi`.

use std::fmt;
use std::path::PathBuf;

use crate::ir::IrError;
use thiserror::Error;

/// Source file location attached to errors and warnings (`file:line`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceSpan {
    /// Script path, include path, macro stack description, or virtual buffer name.
    pub file: String,
    /// 1-based line number (`0` when not bound to a specific line).
    pub line: usize,
}

impl SourceSpan {
    /// Create a new source span.
    pub fn new(file: impl Into<String>, line: usize) -> Self {
        Self {
            file: file.into(),
            line,
        }
    }
}

impl fmt::Display for SourceSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "{}:{}", self.file, self.line)
        } else {
            f.write_str(&self.file)
        }
    }
}

/// Non-fatal compiler warning collected during NSI preprocessing or compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsiWarning {
    /// Optional NSIS warning code (e.g. `6000..=9000` range from `build.h`).
    pub code: Option<u32>,
    /// Human-readable diagnostic text.
    pub message: String,
    /// Source location where the warning originated.
    pub span: Option<SourceSpan>,
}

impl fmt::Display for NsiWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(code) = self.code {
            write!(f, "warning {code}: {}", self.message)?;
        } else {
            write!(f, "warning: {}", self.message)?;
        }
        if let Some(ref span) = self.span {
            write!(f, " ({span})")?;
        }
        Ok(())
    }
}

/// Errors produced during NSI decoding, lexing, preprocessing, plugin resolution, or IR compilation.
#[derive(Debug, Error)]
pub enum NsiError {
    /// Filesystem I/O failure.
    #[error("I/O error for '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Character encoding / charset error.
    #[error("{span}: encoding error: {message}")]
    Encoding { span: SourceSpan, message: String },

    /// Lexer / line-parsing error (unterminated string, bad comment, invalid hex bytes).
    #[error("{span}: syntax error: {message}")]
    Lex { span: SourceSpan, message: String },

    /// Preprocessor directive error (`!error`, `!assert`, `!if`, `!define`, `!include`, etc.).
    #[error("{span}: preprocessor error: {message}")]
    Preprocessor { span: SourceSpan, message: String },

    /// Macro definition or invocation error.
    #[error("{span}: macro error: {message}")]
    Macro { span: SourceSpan, message: String },

    /// Unknown command or plugin call.
    #[error("{span}: invalid command '{command}'")]
    InvalidCommand { span: SourceSpan, command: String },

    /// Command placed outside its valid context (Section, Function, PageEx, or global).
    #[error("{span}: {message}")]
    InvalidPlacement { span: SourceSpan, message: String },

    /// Command received too few or too many parameters.
    #[error("{span}: '{command}' expects {expected} parameter(s), got {actual}")]
    WrongArgCount {
        span: SourceSpan,
        command: String,
        expected: String,
        actual: usize,
    },

    /// Invalid argument value for a command.
    #[error("{span}: invalid argument for '{command}': {message}")]
    InvalidArg {
        span: SourceSpan,
        command: String,
        message: String,
    },

    /// Invalid numeric literal.
    #[error("{span}: invalid number '{value}' in '{command}'")]
    InvalidNumber {
        span: SourceSpan,
        command: String,
        value: String,
    },

    /// Plugin scanning or invocation error.
    #[error("{span}: plugin error: {message}")]
    Plugin { span: SourceSpan, message: String },

    /// Missing file required by `File`, `ReserveFile`, `Icon`, `LicenseData`, `!include`, etc.
    #[error("{span}: file not found: '{path}'")]
    FileNotFound { span: SourceSpan, path: String },

    /// Unclosed block (`Section`, `Function`, `PageEx`, `!if`, `!macro`, `SectionGroup`, etc.).
    #[error("{span}: unclosed block: {message}")]
    UnclosedBlock { span: SourceSpan, message: String },

    /// Language / `.nlf` loading error.
    #[error("{span}: language error: {source}")]
    Language {
        span: SourceSpan,
        #[source]
        source: crate::lang::LangError,
    },

    /// PE / version info / manifest error.
    #[error("{span}: PE error: {source}")]
    Pe {
        span: SourceSpan,
        #[source]
        source: crate::pe::PeError,
    },

    /// `rsis::ir` construction or validation error.
    #[error("{0}")]
    Ir(#[from] IrError),
}

impl NsiError {
    /// Convenience constructor for a preprocessor error at `span`.
    pub fn preproc(span: SourceSpan, message: impl Into<String>) -> Self {
        Self::Preprocessor {
            span,
            message: message.into(),
        }
    }

    /// Convenience constructor for an invalid argument error at `span`.
    pub fn invalid_arg(
        span: SourceSpan,
        command: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::InvalidArg {
            span,
            command: command.into(),
            message: message.into(),
        }
    }

    /// Convenience constructor for a syntax/lexer error at `span`.
    pub fn lex(span: SourceSpan, message: impl Into<String>) -> Self {
        Self::Lex {
            span,
            message: message.into(),
        }
    }
}

impl From<NsiError> for IrError {
    fn from(err: NsiError) -> Self {
        match err {
            NsiError::Ir(ir) => ir,
            NsiError::Io { path, source } => IrError::Io { path, source },
            other => IrError::Frontend(other.to_string()),
        }
    }
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, NsiError>;
