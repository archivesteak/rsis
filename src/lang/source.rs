//! `LanguageSource` trait and built-in sources (`NlfFileSource`, `JsonLanguageSource`,
//! `ProgrammaticLanguageSource`).
//!
//! Only `NlfFileSource` knows anything about `.nlf` syntax. Callers can define full
//! multi-language installers with zero `.nlf` files via `JsonLanguageSource`,
//! `ProgrammaticLanguageSource`, or `LanguageSpec::default_english()`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::lang::error::LangError;
use crate::lang::nlf::parse_nlf;
use crate::lang::{BuiltinStringId, LanguageSpec, UNICODE_CODEPAGE};

/// Abstract source capable of loading a `LanguageSpec` into a `LanguageCatalog`.
pub trait LanguageSource {
    /// Load and validate the `LanguageSpec` produced by this source.
    fn load(&self) -> Result<LanguageSpec, LangError>;
}

impl LanguageSource for LanguageSpec {
    fn load(&self) -> Result<LanguageSpec, LangError> {
        if self.lang_id == 0 {
            return Err(LangError::InvalidLangId {
                value: "0".to_string(),
            });
        }
        Ok(self.clone())
    }
}

// ============================================================================
// NlfFileSource — NSIS .nlf v6 compatibility source
// ============================================================================

#[derive(Debug, Clone)]
enum NlfInput {
    Path(PathBuf),
    Bytes(Vec<u8>),
}

/// Loads a `LanguageSpec` from an NSIS `.nlf` v6 file or raw byte slice.
#[derive(Debug, Clone)]
pub struct NlfFileSource {
    input: NlfInput,
    name_override: Option<String>,
}

impl NlfFileSource {
    /// Create a source that reads an `.nlf` v6 file from disk.
    ///
    /// The language name defaults to the file stem (e.g., `German.nlf` -> `"German"`),
    /// matching NSIS `LoadLangFile`.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self {
            input: NlfInput::Path(path.into()),
            name_override: None,
        }
    }

    /// Create a source from raw `.nlf` v6 bytes (UTF-8 BOM, UTF-16LE/BE BOM, or ANSI codepage).
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            input: NlfInput::Bytes(bytes.into()),
            name_override: None,
        }
    }

    /// Create a source from raw `.nlf` v6 bytes with an explicit language name.
    pub fn from_bytes_named(name: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            input: NlfInput::Bytes(bytes.into()),
            name_override: Some(name.into()),
        }
    }

    /// Override the language name (`^Language`) derived from this source.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name_override = Some(name.into());
        self
    }
}

impl LanguageSource for NlfFileSource {
    fn load(&self) -> Result<LanguageSpec, LangError> {
        match &self.input {
            NlfInput::Path(path) => {
                let bytes = fs::read(path).map_err(|source| LangError::Io {
                    path: path.clone(),
                    source,
                })?;
                let derived_name = self.name_override.clone().or_else(|| {
                    path.file_stem()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_string())
                });
                parse_nlf(&bytes, derived_name)
            }
            NlfInput::Bytes(bytes) => parse_nlf(bytes, self.name_override.clone()),
        }
    }
}

// ============================================================================
// JsonLanguageSource — clean JSON language definitions (zero .nlf syntax)
// ============================================================================

#[derive(Debug, Clone)]
enum JsonInput {
    Path(PathBuf),
    Text(String),
    Bytes(Vec<u8>),
}

/// Loads and serializes clean JSON language definitions via `serde_json` without any `.nlf` syntax.
#[derive(Debug, Clone)]
pub struct JsonLanguageSource {
    input: JsonInput,
}

impl JsonLanguageSource {
    /// Load a JSON language definition from a file path.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self {
            input: JsonInput::Path(path.into()),
        }
    }

    /// Load a JSON language definition from an in-memory JSON string.
    pub fn from_json(json: impl Into<String>) -> Self {
        Self {
            input: JsonInput::Text(json.into()),
        }
    }

    /// Load a JSON language definition from raw UTF-8 bytes (optional UTF-8 BOM stripped).
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            input: JsonInput::Bytes(bytes.into()),
        }
    }

    /// Construct a `JsonLanguageSource` by serializing a `LanguageSpec` to JSON.
    pub fn from_spec(spec: &LanguageSpec) -> Result<Self, LangError> {
        let json = Self::serialize_spec(spec)?;
        Ok(Self::from_json(json))
    }

    /// Serialize a `LanguageSpec` to compact JSON.
    pub fn serialize_spec(spec: &LanguageSpec) -> Result<String, LangError> {
        Ok(serde_json::to_string(spec)?)
    }

    /// Serialize a `LanguageSpec` to pretty-printed JSON.
    pub fn serialize_spec_pretty(spec: &LanguageSpec) -> Result<String, LangError> {
        Ok(serde_json::to_string_pretty(spec)?)
    }

    /// Write a `LanguageSpec` to disk as pretty-printed JSON.
    pub fn write_spec_to_path(spec: &LanguageSpec, path: impl AsRef<Path>) -> Result<(), LangError> {
        let json = Self::serialize_spec_pretty(spec)?;
        fs::write(path.as_ref(), json).map_err(|source| LangError::Io {
            path: path.as_ref().to_path_buf(),
            source,
        })
    }
}

impl LanguageSource for JsonLanguageSource {
    fn load(&self) -> Result<LanguageSpec, LangError> {
        let spec: LanguageSpec = match &self.input {
            JsonInput::Path(path) => {
                let bytes = fs::read(path).map_err(|source| LangError::Io {
                    path: path.clone(),
                    source,
                })?;
                let payload = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
                serde_json::from_slice(payload)?
            }
            JsonInput::Text(text) => {
                let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(text);
                serde_json::from_str(stripped)?
            }
            JsonInput::Bytes(bytes) => {
                let payload = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
                serde_json::from_slice(payload)?
            }
        };

        if spec.lang_id == 0 {
            return Err(LangError::InvalidLangId {
                value: "0".to_string(),
            });
        }
        Ok(spec)
    }
}

// ============================================================================
// ProgrammaticLanguageSource — fluent Rust builder (zero .nlf files)
// ============================================================================

/// Fluent Rust builder for defining languages programmatically with zero `.nlf` files.
///
/// Any built-in strings not explicitly set will automatically fall back to English/default
/// values when resolved inside a `LanguageCatalog` (or can be eagerly populated via
/// [`with_english_defaults`](Self::with_english_defaults)).
#[derive(Debug, Clone)]
pub struct ProgrammaticLanguageSource {
    spec: LanguageSpec,
}

impl ProgrammaticLanguageSource {
    /// Start building a new language specification with the given Win32 LANGID.
    pub fn new(lang_id: u16) -> Self {
        Self {
            spec: LanguageSpec::new(lang_id),
        }
    }

    /// Start building a language specification pre-populated with all English default strings.
    pub fn from_english(lang_id: u16) -> Self {
        let mut spec = LanguageSpec::default_english();
        spec.lang_id = lang_id;
        if lang_id != crate::lang::NSIS_DEFAULT_LANG {
            spec.name = None;
        }
        Self { spec }
    }

    /// Start building from an existing `LanguageSpec`.
    pub fn from_spec(spec: LanguageSpec) -> Self {
        Self { spec }
    }

    /// Set the human-readable language name (`^Language`).
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.spec.name = Some(name.into());
        self
    }

    /// Set both dialog font face name and point size.
    pub fn font(mut self, font_name: impl Into<String>, font_size: u32) -> Self {
        self.spec.font_name = Some(font_name.into());
        self.spec.font_size = Some(font_size);
        self
    }

    /// Set the dialog font face name.
    pub fn font_name(mut self, font_name: impl Into<String>) -> Self {
        self.spec.font_name = Some(font_name.into());
        self
    }

    /// Set the dialog font point size.
    pub fn font_size(mut self, font_size: u32) -> Self {
        self.spec.font_size = Some(font_size);
        self
    }

    /// Set the Windows codepage (default is `1252`).
    pub fn codepage(mut self, codepage: u32) -> Self {
        self.spec.codepage = codepage;
        self
    }

    /// Mark this language as Unicode-only (`codepage = 1200`).
    pub fn unicode_only(mut self) -> Self {
        self.spec.codepage = UNICODE_CODEPAGE;
        self
    }

    /// Set whether this language uses right-to-left (RTL) UI layout.
    pub fn rtl(mut self, rtl: bool) -> Self {
        self.spec.rtl = rtl;
        self
    }

    /// Set a single built-in string by `BuiltinStringId`.
    pub fn string(mut self, id: BuiltinStringId, value: impl Into<String>) -> Self {
        self.spec.strings.insert(id, value.into());
        self
    }

    /// Set multiple built-in strings from an iterator.
    pub fn strings<I, S>(mut self, iter: I) -> Self
    where
        I: IntoIterator<Item = (BuiltinStringId, S)>,
        S: Into<String>,
    {
        for (id, value) in iter {
            self.spec.strings.insert(id, value.into());
        }
        self
    }

    /// Fill any missing non-virtual built-in strings with NSIS English defaults.
    pub fn with_english_defaults(mut self) -> Self {
        for id in BuiltinStringId::file_entries() {
            if !self.spec.strings.contains_key(&id) {
                if let Some(default_val) = id.default_english() {
                    self.spec.strings.insert(id, default_val.to_string());
                }
            }
        }
        self
    }

    /// Consume the builder and return the constructed `LanguageSpec`.
    pub fn build(self) -> LanguageSpec {
        self.spec
    }
}

impl LanguageSource for ProgrammaticLanguageSource {
    fn load(&self) -> Result<LanguageSpec, LangError> {
        if self.spec.lang_id == 0 {
            return Err(LangError::InvalidLangId {
                value: "0".to_string(),
            });
        }
        Ok(self.spec.clone())
    }
}
