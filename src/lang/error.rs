//! Error and non-fatal warning types for `rsis::lang`.

use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::lang::BuiltinStringId;

/// Fatal errors encountered when loading language sources or resolving language tables.
#[derive(Debug, Error)]
pub enum LangError {
    /// I/O error reading or writing a language file.
    #[error("I/O error for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The `.nlf` header line did not begin with `NLF v`.
    #[error("invalid NLF header: expected `NLF v6`, found `{found}`")]
    InvalidNlfHeader { found: String },

    /// The `.nlf` header specified a version outside `2..=6`.
    #[error("unsupported NLF version {version}: expected NLF v2..=v{expected}")]
    UnsupportedNlfVersion { version: u32, expected: u32 },

    /// Invalid or zero Win32 LANGID.
    #[error("invalid language ID `{value}`")]
    InvalidLangId { value: String },

    /// Invalid font size in `.nlf` header.
    #[error("invalid font size `{value}`")]
    InvalidFontSize { value: String },

    /// Invalid codepage number in `.nlf` header.
    #[error("invalid codepage `{value}`")]
    InvalidCodepage { value: String },

    /// Unicode-only NLF files must specify codepage 1200 (matching NSIS `lang.cpp`).
    #[error("unicode-only language files must use codepage 1200, found {0}")]
    InvalidUnicodeCodepage(u32),

    /// Codepage is not supported by the decoder.
    #[error("unsupported codepage {0}")]
    UnsupportedCodepage(u32),

    /// Text encoding error (invalid UTF-8, unpaired UTF-16 surrogates, or unsupported BOM).
    #[error("invalid text encoding: {0}")]
    InvalidEncoding(String),

    /// Unsupported Unicode encoding (such as UTF-32 BOM).
    #[error("unsupported text encoding: {0}")]
    UnsupportedEncoding(String),

    /// Reached end-of-file before reading all required NLF v6 lines.
    #[error("unexpected end of NLF file while reading {expected}")]
    UnexpectedEof { expected: String },

    /// JSON serialization or deserialization failed.
    #[error("JSON language definition error: {0}")]
    Json(#[from] serde_json::Error),

    /// Attempted to register a language ID that is already present in the catalog.
    #[error("duplicate language ID {0}")]
    DuplicateLanguage(u16),

    /// Exceeded NSIS `MAX_CODED` (0x3FFF) language string slot limit.
    #[error("too many LangStrings ({count}); maximum allowed by NSIS is {max}")]
    TooManyLangStrings { count: usize, max: usize },

    /// Circular `$(...)` reference detected between LangStrings.
    #[error("recursive LangString `{name}` in language {lang_id}")]
    RecursiveLangString { name: String, lang_id: u16 },

    /// Unicode-only language (codepage 1200) cannot be used in an ANSI installer.
    #[error("unicode-only language {name} (LANGID {lang_id}) cannot be used in an ANSI installer")]
    UnicodeOnlyLanguageInAnsi { lang_id: u16, name: String },
}

/// Non-fatal diagnostics produced during language string definition or resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LangWarning {
    /// A user `LangString` / `LicenseLangString` was not defined for a registered language;
    /// English or first-language fallback was used instead.
    MissingTranslation {
        name: String,
        lang_id: u16,
        lang_name: Option<String>,
        fallback_lang_id: Option<u16>,
    },

    /// A `$(Name)` reference pointed to a LangString that has no definition in any language.
    UndefinedLangString { name: String },

    /// A built-in string was missing from a language spec and fell back to English/default.
    MissingBuiltinString {
        id: BuiltinStringId,
        lang_id: u16,
        lang_name: Option<String>,
        fallback_lang_id: Option<u16>,
    },

    /// A `LangString` was overwritten for the same `(name, lang_id)` pair.
    DuplicateLangString { name: String, lang_id: u16 },
}

impl std::fmt::Display for LangWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LangWarning::MissingTranslation {
                name,
                lang_id,
                lang_name,
                fallback_lang_id,
            } => {
                if let Some(lname) = lang_name {
                    write!(
                        f,
                        "LangString \"{name}\" is not set in language table of language {lname} ({lang_id})"
                    )?;
                } else {
                    write!(
                        f,
                        "LangString \"{name}\" is not set in language table of language {lang_id}"
                    )?;
                }
                if let Some(fb) = fallback_lang_id {
                    write!(f, "; falling back to language {fb}")?;
                }
                Ok(())
            }
            LangWarning::UndefinedLangString { name } => {
                write!(f, "LangString \"{name}\" is referenced but never defined")
            }
            LangWarning::MissingBuiltinString {
                id,
                lang_id,
                lang_name,
                fallback_lang_id,
            } => {
                if let Some(lname) = lang_name {
                    write!(
                        f,
                        "built-in string \"{}\" is missing for language {lname} ({lang_id})",
                        id.lang_string_name()
                    )?;
                } else {
                    write!(
                        f,
                        "built-in string \"{}\" is missing for language {lang_id}",
                        id.lang_string_name()
                    )?;
                }
                if let Some(fb) = fallback_lang_id {
                    write!(f, "; falling back to language {fb}")?;
                }
                Ok(())
            }
            LangWarning::DuplicateLangString { name, lang_id } => {
                write!(
                    f,
                    "LangString \"{name}\" set multiple times for language {lang_id}"
                )
            }
        }
    }
}
