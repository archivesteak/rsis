//! NLF-decoupled localization and language catalog for RSIS.
//!
//! Supports NSIS `.nlf` v2..=v6 parsing, `LangString` / `LicenseLangString` resolution,
//! and dense `0..N` manifest language table planning while keeping the core data model
//! 100% NLF-agnostic.
//!
//! Callers can populate a [`LanguageCatalog`] from:
//! - [`LanguageCatalog::default_english`] (built-in English defaults, zero external files)
//! - [`ProgrammaticLanguageSource`] (fluent Rust builder, zero `.nlf` files)
//! - [`JsonLanguageSource`] (clean JSON definitions via `serde_json`, zero `.nlf` files)
//! - [`NlfFileSource`] (NSIS `.nlf` v2..=v6 compatibility loader)

pub mod catalog;
pub mod error;
pub mod nlf;
pub mod nlf_id;
pub mod source;
pub mod spec;

pub use rsis_core::common::DEFAULT_LANG_ID;

/// Minimum supported NSIS Language File (`.nlf`) format version (`NLF v2`).
pub const MIN_NLF_VERSION: u32 = 2;

/// Latest supported NSIS Language File (`.nlf`) format version (`NLF v6`).
pub const NLF_VERSION: u32 = 6;

/// Default ASCII codepage used as host input metadata when an `.nlf` omits a codepage (`1252`).
pub const DEFAULT_ASCII_CODEPAGE: u32 = 1252;

/// Codepage constant marking Unicode-only `.nlf` input files (`1200` = UTF-16LE).
pub const UNICODE_CODEPAGE: u32 = 1200;

/// Number of non-special built-in NLF string IDs (`NLF_STRINGS_NO_SPECIAL`).
pub const NLF_STRINGS_NO_SPECIAL: usize = 91;

/// Total number of built-in NLF string IDs (`NLF_STRINGS`).
pub const NLF_STRING_COUNT: usize = 95;

/// Default RSIS branding version substituted for `%s` in `^Branding`.
pub const DEFAULT_BRANDING_VERSION: &str = rsis_core::vm::DEFAULT_BRANDING_VERSION;

pub use catalog::{
    extract_references, parse_direct_lang_ref, ExpandedString, FontOverride, LangSlotInfo,
    LangStringEntry, LangTablePlanner, LanguageCatalog, MissingTranslationPolicy, PlannedLanguage,
    PlannedManifestLanguages, ResolvedString,
};
pub use error::{LangError, LangWarning};
pub use nlf::{parse_nlf, parse_nlf_v6, trim_nlf_quotes, unescape_nlf_string};
pub use nlf_id::{
    BuiltinStringId, BuiltinStringMeta, NlfStringId, NlfStringMeta, TableMode,
    BUILTIN_STRING_TABLE, NLF_STRING_TABLE,
};
pub use source::{
    JsonLanguageSource, LanguageSource, NlfFileSource, ProgrammaticLanguageSource,
};
pub use spec::{encoding_for_codepage, is_unicode_codepage, LanguageSpec};
