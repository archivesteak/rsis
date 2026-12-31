//! Structured diagnostic and error types for `rsis::nsi`.

use std::fmt;
use std::path::PathBuf;

use crate::ir::IrError;
use thiserror::Error;

/// Single caller frame in an active `!include` or `!insertmacro` callstack.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallFrame {
    /// Caller script path, include path, or macro source name.
    pub file: String,
    /// 1-based line number in the caller (`0` when not bound to a specific line).
    pub line: usize,
    /// Optional context label (e.g., `"!insertmacro FOO"` or `"!include \"bar.nsh\""`).
    pub context: Option<String>,
}

impl CallFrame {
    /// Create a new callstack frame.
    pub fn new(file: impl Into<String>, line: usize, context: Option<String>) -> Self {
        Self {
            file: file.into(),
            line,
            context,
        }
    }
}

impl fmt::Display for CallFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ref ctx) = self.context {
            if self.line > 0 {
                write!(f, "{ctx} at {}:{}", self.file, self.line)
            } else {
                write!(f, "{ctx} at {}", self.file)
            }
        } else if self.line > 0 {
            write!(f, "{}:{}", self.file, self.line)
        } else {
            f.write_str(&self.file)
        }
    }
}

/// Cold-path diagnostic context (source snippet and include/macro callstack) stored behind
/// `Option<Box<...>>` on [`SourceSpan`] so `SourceSpan` and `Result<_, NsiError>` stay compact.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
struct SpanExtras {
    snippet: Option<String>,
    callstack: Vec<CallFrame>,
}

/// Source file location attached to errors and warnings (`file:line`),
/// optionally carrying a source line snippet and active include/macro callstack.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceSpan {
    /// Script path, include path, macro stack description, or virtual buffer name.
    pub file: String,
    /// 1-based line number (`0` when not bound to a specific line).
    pub line: usize,
    extra: Option<Box<SpanExtras>>,
}

impl SourceSpan {
    /// Create a new source span.
    pub fn new(file: impl Into<String>, line: usize) -> Self {
        Self {
            file: file.into(),
            line,
            extra: None,
        }
    }

    /// Optional trimmed source line snippet at this diagnostic location.
    pub fn snippet(&self) -> Option<&str> {
        self.extra.as_deref().and_then(|e| e.snippet.as_deref())
    }

    /// Active caller frames ordered from innermost caller to outermost caller.
    pub fn callstack(&self) -> &[CallFrame] {
        self.extra
            .as_deref()
            .map_or(&[], |e| e.callstack.as_slice())
    }

    /// Attach a source line snippet to this span (trimmed and bounded for display).
    pub fn with_snippet(mut self, raw_line: &str) -> Self {
        let trimmed = truncate_snippet(raw_line.trim(), 160);
        if !trimmed.is_empty() {
            self.extra
                .get_or_insert_with(|| Box::new(SpanExtras::default()))
                .snippet = Some(trimmed);
        }
        self
    }

    /// Attach caller frames (innermost caller first) to this span.
    pub fn with_callstack(mut self, callstack: Vec<CallFrame>) -> Self {
        if !callstack.is_empty() {
            self.extra
                .get_or_insert_with(|| Box::new(SpanExtras::default()))
                .callstack = callstack;
        }
        self
    }

    /// Populate missing callstack frames from `active_stack` (outermost-first slice).
    pub(crate) fn set_callstack_if_empty(&mut self, active_stack: &[CallFrame]) {
        if active_stack.is_empty() {
            return;
        }
        let ex = self
            .extra
            .get_or_insert_with(|| Box::new(SpanExtras::default()));
        if ex.callstack.is_empty() {
            ex.callstack = active_stack.iter().rev().cloned().collect();
        }
    }

    /// Format optional source snippet and include/macro callstack lines for rich diagnostics.
    pub fn format_details(&self) -> String {
        let Some(ref ex) = self.extra else {
            return String::new();
        };
        if ex.snippet.is_none() && ex.callstack.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        if let Some(ref snip) = ex.snippet {
            out.push_str("\n  > ");
            out.push_str(snip);
        }
        for frame in &ex.callstack {
            out.push_str("\n  from ");
            let _ = fmt::Write::write_fmt(&mut out, format_args!("{frame}"));
        }
        out
    }
}

fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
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
            for frame in span.callstack() {
                write!(f, "\n  from {frame}")?;
            }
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
    #[error("{span}: encoding error: {message}{}", span.format_details())]
    Encoding { span: SourceSpan, message: String },

    /// Lexer / line-parsing error (unterminated string, bad comment, invalid hex bytes).
    #[error("{span}: syntax error: {message}{}", span.format_details())]
    Lex { span: SourceSpan, message: String },

    /// Preprocessor directive error (`!error`, `!assert`, `!if`, `!define`, `!include`, etc.).
    #[error("{span}: preprocessor error: {message}{}", span.format_details())]
    Preprocessor { span: SourceSpan, message: String },

    /// Macro definition or invocation error.
    #[error("{span}: macro error: {message}{}", span.format_details())]
    Macro { span: SourceSpan, message: String },

    /// Unknown command or plugin call.
    #[error("{span}: invalid command '{command}'{}", span.format_details())]
    InvalidCommand { span: SourceSpan, command: String },

    /// Command placed outside its valid context (Section, Function, PageEx, or global).
    #[error("{span}: {message}{}", span.format_details())]
    InvalidPlacement { span: SourceSpan, message: String },

    /// Command received too few or too many parameters.
    #[error("{span}: '{command}' expects {expected} parameter(s), got {actual}{}", span.format_details())]
    WrongArgCount {
        span: SourceSpan,
        command: String,
        expected: String,
        actual: usize,
    },

    /// Invalid argument value for a command.
    #[error("{span}: invalid argument for '{command}': {message}{}", span.format_details())]
    InvalidArg {
        span: SourceSpan,
        command: String,
        message: String,
    },

    /// Invalid numeric literal.
    #[error("{span}: invalid number '{value}' in '{command}'{}", span.format_details())]
    InvalidNumber {
        span: SourceSpan,
        command: String,
        value: String,
    },

    /// Plugin scanning or invocation error.
    #[error("{span}: plugin error: {message}{}", span.format_details())]
    Plugin { span: SourceSpan, message: String },

    /// Missing file required by `File`, `ReserveFile`, `Icon`, `LicenseData`, `!include`, etc.
    #[error("{span}: file not found: '{path}'{}", span.format_details())]
    FileNotFound { span: SourceSpan, path: String },

    /// Unclosed block (`Section`, `Function`, `PageEx`, `!if`, `!macro`, `SectionGroup`, etc.).
    #[error("{span}: unclosed block: {message}{}", span.format_details())]
    UnclosedBlock { span: SourceSpan, message: String },

    /// Language / `.nlf` loading error.
    #[error("{span}: language error: {source}{}", span.format_details())]
    Language {
        span: SourceSpan,
        #[source]
        source: crate::lang::LangError,
    },

    /// PE / version info / manifest error.
    #[error("{span}: PE error: {source}{}", span.format_details())]
    Pe {
        span: SourceSpan,
        #[source]
        source: pe_rs::PeError,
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

    /// Return the [`SourceSpan`] attached to this error, if any.
    pub fn span(&self) -> Option<&SourceSpan> {
        match self {
            Self::Encoding { span, .. }
            | Self::Lex { span, .. }
            | Self::Preprocessor { span, .. }
            | Self::Macro { span, .. }
            | Self::InvalidCommand { span, .. }
            | Self::InvalidPlacement { span, .. }
            | Self::WrongArgCount { span, .. }
            | Self::InvalidArg { span, .. }
            | Self::InvalidNumber { span, .. }
            | Self::Plugin { span, .. }
            | Self::FileNotFound { span, .. }
            | Self::UnclosedBlock { span, .. }
            | Self::Language { span, .. }
            | Self::Pe { span, .. } => Some(span),
            Self::Io { .. } => None,
            Self::Ir(ir) => ir.span(),
        }
    }

    /// Return a mutable reference to the [`SourceSpan`] attached to this error, if any.
    pub fn span_mut(&mut self) -> Option<&mut SourceSpan> {
        match self {
            Self::Encoding { span, .. }
            | Self::Lex { span, .. }
            | Self::Preprocessor { span, .. }
            | Self::Macro { span, .. }
            | Self::InvalidCommand { span, .. }
            | Self::InvalidPlacement { span, .. }
            | Self::WrongArgCount { span, .. }
            | Self::InvalidArg { span, .. }
            | Self::InvalidNumber { span, .. }
            | Self::Plugin { span, .. }
            | Self::FileNotFound { span, .. }
            | Self::UnclosedBlock { span, .. }
            | Self::Language { span, .. }
            | Self::Pe { span, .. } => Some(span),
            Self::Io { .. } => None,
            Self::Ir(ir) => ir.span_mut(),
        }
    }

    /// Populate missing source snippet and include/macro callstack frames on the innermost error span.
    pub(crate) fn enrich_span(&mut self, raw_line: &str, active_stack: &[CallFrame]) {
        let Some(span) = self.span_mut() else {
            return;
        };
        let trimmed = truncate_snippet(raw_line.trim(), 160);
        if trimmed.is_empty() && active_stack.is_empty() {
            return;
        }
        let ex = span
            .extra
            .get_or_insert_with(|| Box::new(SpanExtras::default()));
        if ex.snippet.is_none() && !trimmed.is_empty() {
            ex.snippet = Some(trimmed);
        }
        if ex.callstack.is_empty() && !active_stack.is_empty() {
            ex.callstack = active_stack.iter().rev().cloned().collect();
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
