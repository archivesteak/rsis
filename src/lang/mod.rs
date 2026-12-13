//! NLF-decoupled localization and language catalog for RSIS.
//!
//! Faithfully implements NSIS v3.12 language table semantics (`NLFStrings[]`, `.nlf` v6
//! parsing, `LangString` / `LicenseLangString` resolution, and `NB_LANGTABLES` binary slot
//! packing) while keeping the core data model 100% NLF-agnostic.
//!
//! Callers can populate a [`LanguageCatalog`] from:
//! - [`LanguageCatalog::default_english`] (built-in English defaults, zero external files)
//! - [`ProgrammaticLanguageSource`] (fluent Rust builder, zero `.nlf` files)
//! - [`JsonLanguageSource`] (clean JSON definitions via `serde_json`, zero `.nlf` files)
//! - [`NlfFileSource`] (NSIS `.nlf` v6 compatibility loader)

pub mod catalog;
pub mod error;
pub mod nlf;
pub mod nlf_id;
pub mod source;
pub mod spec;

/// Default NSIS Win32 LANGID (`1033` = English - United States, `0x0409`).
pub const NSIS_DEFAULT_LANG: u16 = 1033;

/// Minimum supported NSIS Language File (`.nlf`) format version (`NLF v2`).
pub const MIN_NLF_VERSION: u32 = 2;

/// Latest supported NSIS Language File (`.nlf`) format version (`NLF v6`).
pub const NLF_VERSION: u32 = 6;

/// Default ASCII codepage matching NSIS `NSISRT_GetASCIICodepage()` (`1252`).
pub const DEFAULT_ASCII_CODEPAGE: u32 = 1252;

/// Codepage constant used by NSIS for Unicode-only language files (`1200` = UTF-16LE).
pub const UNICODE_CODEPAGE: u32 = 1200;

/// Maximum number of LangString slots encodable by NSIS (`MAX_CODED = 0x3FFF`).
pub const MAX_LANG_STRINGS: usize = 0x3FFF;

/// Number of statically pre-allocated language table slots per mode (`LANG_BRANDING`..`LANG_GIGA`).
pub const STATIC_LANG_STRING_COUNT: usize = 36;

/// Number of non-special built-in NLF string IDs (`NLF_STRINGS_NO_SPECIAL`).
pub const NLF_STRINGS_NO_SPECIAL: usize = 91;

/// Total number of built-in NLF string IDs (`NLF_STRINGS`).
pub const NLF_STRING_COUNT: usize = 95;

/// Fixed byte header size of each language table entry in `NB_LANGTABLES`
/// (`u16 lang_id` + `i32 dlg_offset` + `i32 rtl` = 10 bytes).
pub const LANGTABLE_HEADER_BYTES: usize = 2 + 4 + 4;

/// Default NSIS branding version substituted for `%s` in `^Branding`.
pub const DEFAULT_BRANDING_VERSION: &str = "v3.12";

pub use catalog::{
    extract_references, parse_direct_lang_ref, ExpandedString, FontOverride, LangSlotInfo,
    LangStringEntry, LangTablePlanner, LanguageCatalog, MissingTranslationPolicy,
    ResolvedLangTable, ResolvedLangTables, ResolvedString,
};
pub use error::{LangError, LangWarning};
pub use nlf::{parse_nlf, parse_nlf_v6, trim_nlf_quotes, unescape_nlf_string};
pub use nlf_id::{
    BuiltinStringId, BuiltinStringMeta, NlfStringId, NlfStringMeta, StaticSlotScope, TableMode,
    BUILTIN_STRING_TABLE, NLF_STRING_TABLE,
};
pub use source::{
    JsonLanguageSource, LanguageSource, NlfFileSource, ProgrammaticLanguageSource,
};
pub use spec::{encoding_for_codepage, is_unicode_codepage, LanguageSpec};
