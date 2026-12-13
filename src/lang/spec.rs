//! NLF-agnostic `LanguageSpec` definition and Windows codepage helpers.

use std::borrow::Cow;
use encoding_rs::Encoding;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::lang::{BuiltinStringId, DEFAULT_ASCII_CODEPAGE, NSIS_DEFAULT_LANG};

fn default_codepage() -> u32 {
    DEFAULT_ASCII_CODEPAGE
}

/// Complete, NLF-agnostic specification of one installer language.
///
/// Can be constructed from an `.nlf` file (`NlfFileSource`), JSON (`JsonLanguageSource`),
/// fluent Rust code (`ProgrammaticLanguageSource`), or built-in defaults (`LanguageSpec::default_english()`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageSpec {
    /// Win32 LANGID (e.g., `1033` for English US, `1031` for German, `1025` for Arabic).
    pub lang_id: u16,

    /// Human-readable language name (e.g., `"English"`, `"German"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Optional dialog font face override (`None` corresponds to `-` in `.nlf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_name: Option<String>,

    /// Optional dialog font point size (`None` corresponds to `-` in `.nlf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_size: Option<u32>,

    /// Windows codepage associated with this language.
    ///
    /// - `1252` (`DEFAULT_ASCII_CODEPAGE`) corresponds to `-` in `.nlf` (NSIS ASCII default).
    /// - `1200` (`UNICODE_CODEPAGE`) marks a Unicode-only language (e.g., Armenian, Georgian, Hindi).
    #[serde(default = "default_codepage")]
    pub codepage: u32,

    /// Right-to-left UI direction flag (true for Arabic, Hebrew, Farsi, Pashto, etc.).
    #[serde(default)]
    pub rtl: bool,

    /// Built-in string entries keyed by `BuiltinStringId`.
    ///
    /// Partial maps are valid: any missing entries fall back to English/default values
    /// during table resolution.
    #[serde(default)]
    pub strings: IndexMap<BuiltinStringId, String>,
}

impl LanguageSpec {
    /// Create a minimal language spec with default ASCII codepage (1252), LTR layout,
    /// and no string overrides.
    pub fn new(lang_id: u16) -> Self {
        Self {
            lang_id,
            name: None,
            font_name: None,
            font_size: None,
            codepage: DEFAULT_ASCII_CODEPAGE,
            rtl: false,
            strings: IndexMap::new(),
        }
    }

    /// Create the complete built-in English (`1033`) language specification populated with
    /// every default string from NSIS `NLFStrings[]`, requiring zero external `.nlf` files.
    pub fn default_english() -> Self {
        let mut strings = IndexMap::with_capacity(BuiltinStringId::FILE_ENTRY_COUNT);
        for id in BuiltinStringId::file_entries() {
            if let Some(default_val) = id.default_english() {
                strings.insert(id, default_val.to_string());
            }
        }
        Self {
            lang_id: NSIS_DEFAULT_LANG,
            name: Some("English".to_string()),
            font_name: None,
            font_size: None,
            codepage: DEFAULT_ASCII_CODEPAGE,
            rtl: false,
            strings,
        }
    }

    /// Win32 `PRIMARYLANGID(lang_id)` (`lang_id & 0x03FF`).
    #[inline]
    pub const fn primary_lang_id(&self) -> u16 {
        self.lang_id & 0x03FF
    }

    /// Win32 `SUBLANGID(lang_id)` (`lang_id >> 10`).
    #[inline]
    pub const fn sub_lang_id(&self) -> u16 {
        self.lang_id >> 10
    }

    /// Returns `true` if this language uses a Unicode-only codepage (`1200`, `1201`, `12000`, `12001`, or `65001`).
    #[inline]
    pub const fn is_unicode_only(&self) -> bool {
        is_unicode_codepage(self.codepage)
    }

    /// Returns the `encoding_rs::Encoding` corresponding to this language's `codepage`, if supported.
    pub fn encoding(&self) -> Option<&'static Encoding> {
        encoding_for_codepage(self.codepage)
    }

    /// Direct lookup of an explicitly stored string in `self.strings`.
    pub fn get_string(&self, id: BuiltinStringId) -> Option<&str> {
        self.strings.get(&id).map(String::as_str)
    }

    /// Set or replace a built-in string value in `self.strings`.
    pub fn set_string(&mut self, id: BuiltinStringId, value: impl Into<String>) -> Option<String> {
        self.strings.insert(id, value.into())
    }

    /// Resolve a built-in string from this `LanguageSpec` alone (without English fallback
    /// for missing message entries), deriving special entries (`^Font`, `^FontSize`, `^RTL`,
    /// `^Language`) from the struct metadata fields when not explicitly overridden.
    pub fn resolve_local_string(&self, id: BuiltinStringId) -> Option<Cow<'_, str>> {
        match id {
            BuiltinStringId::Font => self
                .font_name
                .as_deref()
                .or_else(|| self.get_string(id))
                .map(Cow::Borrowed),
            BuiltinStringId::FontSize => self
                .font_size
                .map(|sz| Cow::Owned(sz.to_string()))
                .or_else(|| self.get_string(id).map(Cow::Borrowed)),
            BuiltinStringId::Rtl => Some(Cow::Borrowed(if self.rtl { "1" } else { "0" })),
            BuiltinStringId::Language => self
                .name
                .as_deref()
                .or_else(|| self.get_string(id))
                .map(Cow::Borrowed),
            _ => self.get_string(id).map(Cow::Borrowed),
        }
    }

    /// Resolve a built-in string from this `LanguageSpec`, falling back to the NSIS
    /// default English string if absent.
    pub fn resolve_string_or_default(&self, id: BuiltinStringId) -> Option<Cow<'_, str>> {
        self.resolve_local_string(id)
            .or_else(|| id.default_english().map(Cow::Borrowed))
    }

    /// Returns `true` if all 89 non-virtual NLF file entries are explicitly present in `self.strings`.
    pub fn has_all_builtin_strings(&self) -> bool {
        BuiltinStringId::file_entries().all(|id| self.strings.contains_key(&id))
    }
}

/// Returns `true` if `codepage` is one of the Unicode codepages recognized by NSIS `NStreamEncoding::IsUnicodeCodepage`.
#[inline]
pub const fn is_unicode_codepage(codepage: u32) -> bool {
    matches!(codepage, 1200 | 1201 | 12000 | 12001 | 65001)
}

/// Map a Windows codepage identifier to its corresponding `encoding_rs::Encoding`.
pub fn encoding_for_codepage(codepage: u32) -> Option<&'static Encoding> {
    match codepage {
        0 | 1252 | 28591 => Some(encoding_rs::WINDOWS_1252),
        866 => Some(encoding_rs::IBM866),
        874 => Some(encoding_rs::WINDOWS_874),
        932 => Some(encoding_rs::SHIFT_JIS),
        936 => Some(encoding_rs::GBK),
        949 => Some(encoding_rs::EUC_KR),
        950 => Some(encoding_rs::BIG5),
        1200 => Some(encoding_rs::UTF_16LE),
        1201 => Some(encoding_rs::UTF_16BE),
        1250 => Some(encoding_rs::WINDOWS_1250),
        1251 => Some(encoding_rs::WINDOWS_1251),
        1253 => Some(encoding_rs::WINDOWS_1253),
        1254 => Some(encoding_rs::WINDOWS_1254),
        1255 => Some(encoding_rs::WINDOWS_1255),
        1256 => Some(encoding_rs::WINDOWS_1256),
        1257 => Some(encoding_rs::WINDOWS_1257),
        1258 => Some(encoding_rs::WINDOWS_1258),
        20866 => Some(encoding_rs::KOI8_R),
        21866 => Some(encoding_rs::KOI8_U),
        28592 => Some(encoding_rs::ISO_8859_2),
        28593 => Some(encoding_rs::ISO_8859_3),
        28594 => Some(encoding_rs::ISO_8859_4),
        28595 => Some(encoding_rs::ISO_8859_5),
        28596 => Some(encoding_rs::ISO_8859_6),
        28597 => Some(encoding_rs::ISO_8859_7),
        28598 => Some(encoding_rs::ISO_8859_8),
        28600 => Some(encoding_rs::ISO_8859_10),
        28603 => Some(encoding_rs::ISO_8859_13),
        28604 => Some(encoding_rs::ISO_8859_14),
        28605 => Some(encoding_rs::ISO_8859_15),
        28606 => Some(encoding_rs::ISO_8859_16),
        50220..=50222 => Some(encoding_rs::ISO_2022_JP),
        51932 => Some(encoding_rs::EUC_JP),
        54936 => Some(encoding_rs::GB18030),
        65001 => Some(encoding_rs::UTF_8),
        _ => None,
    }
}
