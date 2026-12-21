//! Source span tracking and structured `file:line:col` errors for `rsis::ts`.

use std::fmt;
use std::path::PathBuf;

use oxc_span::Span;
use thiserror::Error;

/// Exact 1-based source location (`file:line:col`) with optional source line snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsSpan {
    /// Display file path or virtual source name (e.g., `"installer.ts"` or `"<stdin>"`).
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// 1-based UTF-8 column number (in Unicode scalar values).
    pub col: usize,
    /// 0-based byte offset in the source file.
    pub offset: u32,
    /// Optional trimmed line text from the source file.
    pub snippet: Option<String>,
}

impl TsSpan {
    /// Construct a [`TsSpan`] from a 0-based byte offset into `source`.
    pub fn from_offset(file: impl Into<String>, source: &str, offset: u32) -> Self {
        let (line, col, snippet) = locate_offset(source, offset as usize);
        Self {
            file: file.into(),
            line,
            col,
            offset,
            snippet,
        }
    }

    /// Construct a [`TsSpan`] from an `oxc_span::Span` inside `source`.
    pub fn from_span(file: impl Into<String>, source: &str, span: Span) -> Self {
        Self::from_offset(file, source, span.start)
    }

    /// Construct a file-level span pointing at `1:1`.
    pub fn file_start(file: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            line: 1,
            col: 1,
            offset: 0,
            snippet: None,
        }
    }
}

impl fmt::Display for TsSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.col)
    }
}

/// Compute 1-based `(line, col, optional_trimmed_snippet)` for a byte offset in `source`.
pub fn locate_offset(source: &str, raw_offset: usize) -> (usize, usize, Option<String>) {
    let clamped = raw_offset.min(source.len());
    // Ensure we land on a valid UTF-8 char boundary.
    let mut offset = clamped;
    while offset > 0 && !source.is_char_boundary(offset) {
        offset -= 1;
    }

    let prefix = &source[..offset];
    let mut line = 1usize;
    let mut line_start = 0usize;
    for (idx, b) in prefix.bytes().enumerate() {
        if b == b'\n' {
            line += 1;
            line_start = idx + 1;
        }
    }
    let col = source[line_start..offset].chars().count() + 1;

    let line_end = source[line_start..]
        .find('\n')
        .map(|rel| line_start + rel)
        .unwrap_or(source.len());
    let raw_line = source[line_start..line_end].trim_end_matches('\r');
    let trimmed = raw_line.trim();
    let snippet = if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    };

    (line, col, snippet)
}

fn format_with_snippet(span: &TsSpan, kind: &str, message: &str) -> String {
    match &span.snippet {
        Some(snip) => format!("{span}: {kind}: {message}\n  | {snip}"),
        None => format!("{span}: {kind}: {message}"),
    }
}

/// Errors returned while parsing, validating, evaluating, or VM-lowering a TS/JS installer script.
#[derive(Debug, Error)]
pub enum TsError {
    /// Filesystem I/O error reading a script or imported module.
    #[error("I/O error ({context} '{}'): {source}", path.display())]
    Io {
        path: PathBuf,
        context: String,
        #[source]
        source: std::io::Error,
    },

    /// Oxc lexer/parser syntax error.
    #[error("{}", format_with_snippet(.span, "syntax error", .message))]
    Parse { span: TsSpan, message: String },

    /// Oxc semantic validation error (duplicate bindings, illegal control flow, etc.).
    #[error("{}", format_with_snippet(.span, "semantic error", .message))]
    Semantic { span: TsSpan, message: String },

    /// Compile-time declarative config evaluation error.
    #[error("{}", format_with_snippet(.span, "evaluation error", .message))]
    Eval { span: TsSpan, message: String },

    /// Runtime callback/section/page/nsDialogs JS-to-VM AST lowering error.
    #[error("{}", format_with_snippet(.span, "runtime lowering error", .message))]
    Lower { span: TsSpan, message: String },

    /// Local module import resolution or loading error.
    #[error("{}", format_with_snippet(.span, "import error", &format!("'{specifier}': {message}")))]
    Import {
        span: TsSpan,
        specifier: String,
        message: String,
    },

    /// Cyclic local import detected across `.ts`/`.js` modules.
    #[error("cyclic module import detected: {}", format_cycle(.cycle))]
    CyclicImport { cycle: Vec<PathBuf> },

    /// Invalid JSON encountered in an imported `.json` file.
    #[error("failed to parse imported JSON '{}': {source}", path.display())]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    /// Spec schema deserialization or semantic validation error.
    #[error(transparent)]
    Spec(#[from] crate::spec::SpecError),
}

impl TsError {
    pub fn io(path: impl Into<PathBuf>, context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            context: context.into(),
            source,
        }
    }

    pub fn parse(span: TsSpan, message: impl Into<String>) -> Self {
        Self::Parse {
            span,
            message: message.into(),
        }
    }

    pub fn semantic(span: TsSpan, message: impl Into<String>) -> Self {
        Self::Semantic {
            span,
            message: message.into(),
        }
    }

    pub fn eval(span: TsSpan, message: impl Into<String>) -> Self {
        Self::Eval {
            span,
            message: message.into(),
        }
    }

    pub fn lower(span: TsSpan, message: impl Into<String>) -> Self {
        Self::Lower {
            span,
            message: message.into(),
        }
    }

    pub fn import(
        span: TsSpan,
        specifier: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::Import {
            span,
            specifier: specifier.into(),
            message: message.into(),
        }
    }

    /// Return the primary [`TsSpan`] attached to this error, if any.
    pub fn span(&self) -> Option<&TsSpan> {
        match self {
            Self::Parse { span, .. }
            | Self::Semantic { span, .. }
            | Self::Eval { span, .. }
            | Self::Lower { span, .. }
            | Self::Import { span, .. } => Some(span),
            _ => None,
        }
    }
}

fn format_cycle(cycle: &[PathBuf]) -> String {
    cycle
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(" -> ")
}
