//! `LanguageCatalog`, user `LangString` / `LicenseLangString` storage, `$(...)` reference
//! resolution, and NSIS `NB_LANGTABLES`-compatible slot allocation and binary packing.

use std::collections::HashSet;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::lang::error::{LangError, LangWarning};
use crate::lang::nlf_id::{NlfStringId, TableMode};
use crate::lang::source::LanguageSource;
use crate::lang::{
    DEFAULT_BRANDING_VERSION, LANGTABLE_HEADER_BYTES, LanguageSpec, MAX_LANG_STRINGS,
    NSIS_DEFAULT_LANG,
};

fn default_true() -> bool {
    true
}

fn default_last_used_lang() -> u16 {
    NSIS_DEFAULT_LANG
}

/// Global font override corresponding to NSIS `SetFont` (`build_font` / `build_font_size`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontOverride {
    pub font_name: String,
    pub font_size: u32,
}

/// User-defined `LangString` or `LicenseLangString` entry spanning one or more languages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LangStringEntry {
    /// Canonical display name preserving first-defined casing.
    pub name: String,
    /// `true` if defined via `define_license_lang_string` (`LicenseLangString`).
    #[serde(default)]
    pub is_license: bool,
    /// Whether NSIS string preprocessing (`$var`, `$(...)`) runs on this string.
    /// `true` for `LangString`, `false` for `LicenseLangString`.
    #[serde(default = "default_true")]
    pub process: bool,
    /// Per-language string values keyed by Win32 LANGID.
    #[serde(default)]
    pub translations: IndexMap<u16, String>,
}

impl LangStringEntry {
    /// Returns `true` if the license text for `lang_id` begins with an RTF header (`{\rtf`).
    pub fn is_rtf(&self, lang_id: u16) -> bool {
        self.translations
            .get(&lang_id)
            .is_some_and(|s| s.starts_with("{\\rtf"))
    }
}

/// Result of resolving a single `LangString` or built-in `^Internal` name for a specific language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedString {
    pub value: String,
    pub used_fallback: bool,
    pub fallback_lang_id: Option<u16>,
    pub warning: Option<LangWarning>,
}

/// Result of recursively expanding `$(Name)` / `$(^Internal)` references inside a string template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandedString {
    pub text: String,
    pub warnings: Vec<LangWarning>,
}

/// Metadata for a single allocated slot inside a resolved NSIS language table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LangSlotInfo {
    /// Zero-based slot index in the language table (`0..MAX_LANG_STRINGS`).
    pub slot: usize,
    /// Negative NSIS string-table reference (`-(slot as i32) - 1`, e.g., `-1` for `^Branding`).
    pub nsis_ref: i32,
    /// Canonical name (e.g., `"^Branding"`, `"^SetupCaption"`, or `"WelcomeMsg"`).
    pub name: String,
    /// If this slot is a built-in NLF string, its `NlfStringId`.
    pub builtin_id: Option<NlfStringId>,
    /// Whether NSIS variable/`$(...)` preprocessing applies to this slot.
    pub process: bool,
    /// Whether this slot carries license data (`LicenseLangString` or `^LicenseData`).
    pub is_license: bool,
}

/// Resolved language table for one registered language, ready for `NB_LANGTABLES` packing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLangTable {
    pub lang_id: u16,
    pub name: Option<String>,
    pub codepage: u32,
    pub font_name: Option<String>,
    pub font_size: Option<u32>,
    pub rtl: bool,
    /// Dialog resource ID offset matching NSIS `GenerateLangTables` (`0`, `100`, `200`, ...).
    pub dlg_offset: i32,
    /// Resolved string values indexed directly by `LangSlotInfo::slot`.
    pub strings: Vec<String>,
}

impl ResolvedLangTable {
    /// Look up the resolved string value for a given zero-based slot index.
    #[inline]
    pub fn get_slot(&self, slot: usize) -> Option<&str> {
        self.strings.get(slot).map(String::as_str)
    }
}

/// Complete resolved set of language tables for Installer or Uninstaller mode,
/// compatible with NSIS `NB_LANGTABLES` binary packing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLangTables {
    pub mode: TableMode,
    /// Slot definitions in exact index order (`0..slots.len()`).
    /// Slots `0..36` always correspond to the 36 static exehead slots (`LANG_BRANDING`..`LANG_GIGA`).
    pub slots: Vec<LangSlotInfo>,
    /// Per-language tables in registration order.
    pub tables: Vec<ResolvedLangTable>,
    /// Non-fatal warnings emitted during resolution (missing translations, undefined references).
    pub warnings: Vec<LangWarning>,
}

impl ResolvedLangTables {
    /// Total number of slots in each language table.
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Exact byte size of one language table record in NSIS `NB_LANGTABLES` (`header.langtable_size`).
    ///
    /// Layout per table: `LANGID (u16, 2B) + dlg_offset (i32, 4B) + rtl (i32, 4B) + slot_count * i32`.
    #[inline]
    pub fn langtable_size_bytes(&self) -> usize {
        LANGTABLE_HEADER_BYTES + self.slots.len() * std::mem::size_of::<i32>()
    }

    /// Look up the zero-based slot index for a LangString or built-in `^Internal` name (case-insensitive).
    pub fn slot_index(&self, name: &str) -> Option<usize> {
        self.slots
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .map(|s| s.slot)
    }

    /// Look up the negative NSIS reference (`-(slot + 1)`) for a name (case-insensitive).
    pub fn nsis_ref(&self, name: &str) -> Option<i32> {
        self.slot_index(name).map(|slot| -(slot as i32) - 1)
    }

    /// Look up the zero-based slot index for a built-in `NlfStringId`, if allocated.
    pub fn builtin_slot(&self, id: NlfStringId) -> Option<usize> {
        self.slots
            .iter()
            .find(|s| s.builtin_id == Some(id))
            .map(|s| s.slot)
    }

    /// Look up a resolved language table by Win32 LANGID.
    pub fn table_for_lang(&self, lang_id: u16) -> Option<&ResolvedLangTable> {
        self.tables.iter().find(|t| t.lang_id == lang_id)
    }

    /// Iterate over language tables in the exact reverse order written into NSIS `NB_LANGTABLES`.
    ///
    /// NSIS `lang.cpp:657` writes tables from `num_lang_tables - 1` down to `0` so that
    /// `exehead/Ui.c:211` (which also iterates backwards) checks the first registered language first
    /// and selects it as the fallback default.
    pub fn tables_in_nsis_binary_order(&self) -> impl ExactSizeIterator<Item = &ResolvedLangTable> {
        self.tables.iter().rev()
    }

    /// Pack all language tables into the exact binary format of NSIS `NB_LANGTABLES`.
    ///
    /// `encode_string` receives `(table, slot_info, raw_string)` and must return the string offset
    /// (`i32`) in `NB_STRINGS` (or `0` for empty string / negative alias ref).
    pub fn pack_nb_langtables<F>(&self, mut encode_string: F) -> Vec<u8>
    where
        F: FnMut(&ResolvedLangTable, &LangSlotInfo, &str) -> i32,
    {
        let table_size = self.langtable_size_bytes();
        let mut out = Vec::with_capacity(self.tables.len() * table_size);

        for table in self.tables_in_nsis_binary_order() {
            out.extend_from_slice(&table.lang_id.to_le_bytes());
            out.extend_from_slice(&table.dlg_offset.to_le_bytes());
            let rtl_flag: i32 = if table.rtl { 1 } else { 0 };
            out.extend_from_slice(&rtl_flag.to_le_bytes());

            for slot_info in &self.slots {
                let text = table
                    .strings
                    .get(slot_info.slot)
                    .map(String::as_str)
                    .unwrap_or("");
                let offset = encode_string(table, slot_info, text);
                out.extend_from_slice(&offset.to_le_bytes());
            }
        }

        out
    }
}

/// NLF-agnostic localization catalog embedded directly inside `rsis::ir`.
///
/// Holds all registered languages (from `.nlf`, JSON, programmatic builders, or built-in English),
/// global inner-string overrides (`Name`, `Caption`, `BrandingText`, etc.), user `LangString`s,
/// and `LicenseLangString`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageCatalog {
    /// Registered languages in registration order, keyed by Win32 LANGID.
    #[serde(default)]
    languages: IndexMap<u16, LanguageSpec>,

    /// User-defined `LangString` and `LicenseLangString` entries, keyed by canonical name.
    #[serde(default)]
    lang_strings: IndexMap<String, LangStringEntry>,

    /// Global overrides for built-in NLF strings (corresponding to NSIS `UserInnerStrings`).
    #[serde(default)]
    inner_overrides: IndexMap<NlfStringId, String>,

    /// Optional global dialog font override (`SetFont`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    global_font: Option<FontOverride>,

    /// Optional branding version substituted for `%s` in `^Branding` (defaults to `"v3.12"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branding_version: Option<String>,

    /// If `true`, disables `^SpaceAvailable` and `^SpaceRequired` texts (`SpaceTexts none`).
    #[serde(default)]
    no_space_texts: bool,

    /// Most recently referenced/added language ID (used when `lang_id == 0`, matching NSIS `last_used_lang`).
    #[serde(default = "default_last_used_lang")]
    last_used_lang: u16,
}

impl Default for LanguageCatalog {
    fn default() -> Self {
        Self::new()
    }
}

impl LanguageCatalog {
    /// Create an empty `LanguageCatalog` with no registered languages yet.
    ///
    /// If resolved while still empty, table generation automatically synthesizes
    /// built-in English (`1033`), matching NSIS `GenerateLangTables`.
    pub fn new() -> Self {
        Self {
            languages: IndexMap::new(),
            lang_strings: IndexMap::new(),
            inner_overrides: IndexMap::new(),
            global_font: None,
            branding_version: None,
            no_space_texts: false,
            last_used_lang: NSIS_DEFAULT_LANG,
        }
    }

    /// Create a complete English (`1033`) catalog ready to use with zero external `.nlf` files.
    pub fn default_english() -> Self {
        let mut catalog = Self::new();
        let _ = catalog.add_language(LanguageSpec::default_english());
        catalog
    }

    /// Load a `LanguageSpec` from any `LanguageSource` and register it.
    ///
    /// Returns the registered Win32 LANGID, or `LangError::DuplicateLanguage` if already present.
    pub fn add_source(&mut self, source: &impl LanguageSource) -> Result<u16, LangError> {
        let spec = source.load()?;
        self.add_language(spec)
    }

    /// Load a `LanguageSpec` from any `LanguageSource` and insert or replace it.
    pub fn upsert_source(&mut self, source: &impl LanguageSource) -> Result<u16, LangError> {
        let spec = source.load()?;
        let lang_id = spec.lang_id;
        self.upsert_language(spec)?;
        Ok(lang_id)
    }

    /// Register a `LanguageSpec` directly.
    ///
    /// Returns `LangError::DuplicateLanguage` if `spec.lang_id` is already registered,
    /// matching NSIS `LoadLangFile`'s duplicate check.
    pub fn add_language(&mut self, spec: LanguageSpec) -> Result<u16, LangError> {
        if spec.lang_id == 0 {
            return Err(LangError::InvalidLangId {
                value: "0".to_string(),
            });
        }
        if self.languages.contains_key(&spec.lang_id) {
            return Err(LangError::DuplicateLanguage(spec.lang_id));
        }
        let lang_id = spec.lang_id;
        self.languages.insert(lang_id, spec);
        self.last_used_lang = lang_id;
        Ok(lang_id)
    }

    /// Register a `LanguageSpec`, replacing any previously registered spec with the same `lang_id`.
    pub fn upsert_language(&mut self, spec: LanguageSpec) -> Result<Option<LanguageSpec>, LangError> {
        if spec.lang_id == 0 {
            return Err(LangError::InvalidLangId {
                value: "0".to_string(),
            });
        }
        let lang_id = spec.lang_id;
        let prev = self.languages.insert(lang_id, spec);
        self.last_used_lang = lang_id;
        Ok(prev)
    }

    /// Look up a registered language by Win32 LANGID.
    pub fn language(&self, lang_id: u16) -> Option<&LanguageSpec> {
        self.languages.get(&lang_id)
    }

    /// Mutable lookup of a registered language by Win32 LANGID.
    pub fn language_mut(&mut self, lang_id: u16) -> Option<&mut LanguageSpec> {
        self.languages.get_mut(&lang_id)
    }

    /// Returns `true` if `lang_id` has been registered.
    pub fn contains_language(&self, lang_id: u16) -> bool {
        self.languages.contains_key(&lang_id)
    }

    /// Number of explicitly registered languages.
    pub fn language_count(&self) -> usize {
        self.languages.len()
    }

    /// Iterate over all registered languages in registration order.
    pub fn languages(&self) -> impl ExactSizeIterator<Item = &LanguageSpec> {
        self.languages.values()
    }

    /// Iterate over all registered Win32 LANGIDs in registration order.
    pub fn language_ids(&self) -> impl ExactSizeIterator<Item = u16> + '_ {
        self.languages.keys().copied()
    }

    /// Returns the most recently used language ID (`last_used_lang`).
    #[inline]
    pub fn last_used_lang(&self) -> u16 {
        self.last_used_lang
    }

    /// Override `last_used_lang` (used when `lang_id == 0`).
    #[inline]
    pub fn set_last_used_lang(&mut self, lang_id: u16) {
        if lang_id != 0 {
            self.last_used_lang = lang_id;
        }
    }

    /// Determine the preferred fallback language ID: English (`1033`) if registered,
    /// otherwise the first registered language.
    pub fn fallback_lang_id(&self) -> Option<u16> {
        if self.languages.contains_key(&NSIS_DEFAULT_LANG) {
            Some(NSIS_DEFAULT_LANG)
        } else {
            self.languages.keys().next().copied()
        }
    }

    /// Set a global override for a built-in NLF string (matching NSIS `SetInnerString`).
    ///
    /// Returns the previous override value if one was already set.
    pub fn set_inner_string(
        &mut self,
        id: NlfStringId,
        value: impl Into<String>,
    ) -> Option<String> {
        self.inner_overrides.insert(id, value.into())
    }

    /// Get the global inner-string override for `id`, if set.
    pub fn inner_string(&self, id: NlfStringId) -> Option<&str> {
        self.inner_overrides.get(&id).map(String::as_str)
    }

    /// Set the installer application name (`Name` directive), automatically computing
    /// `^NameDA` with doubled ampersands when `name_da` is `None` and `name` contains `&`
    /// (matching `ref/nsis/Source/script.cpp:1243`).
    pub fn set_app_name(&mut self, name: impl Into<String>, name_da: Option<String>) {
        let name = name.into();
        let computed_da = match name_da {
            Some(da) if !da.is_empty() => Some(da),
            _ if name.contains('&') => Some(name.replace('&', "&&")),
            _ => None,
        };
        self.inner_overrides.insert(NlfStringId::Name, name);
        if let Some(da) = computed_da {
            self.inner_overrides.insert(NlfStringId::NameDA, da);
        } else {
            self.inner_overrides.shift_remove(&NlfStringId::NameDA);
        }
    }

    /// Set a global dialog font override (`SetFont`).
    pub fn set_global_font(&mut self, font_name: impl Into<String>, font_size: u32) {
        self.global_font = Some(FontOverride {
            font_name: font_name.into(),
            font_size,
        });
    }

    /// Return the global font override, if configured.
    pub fn global_font(&self) -> Option<&FontOverride> {
        self.global_font.as_ref()
    }

    /// Set the version string substituted into `%s` of `^Branding` (defaults to `"v3.12"`).
    pub fn set_branding_version(&mut self, version: impl Into<String>) {
        self.branding_version = Some(version.into());
    }

    /// Return the effective branding version string.
    pub fn branding_version(&self) -> &str {
        self.branding_version
            .as_deref()
            .unwrap_or(DEFAULT_BRANDING_VERSION)
    }

    /// Configure `SpaceTexts none` (`no_space_texts`).
    pub fn set_no_space_texts(&mut self, no_space_texts: bool) {
        self.no_space_texts = no_space_texts;
    }

    /// Register or update a user `LangString` translation for `(name, lang_id)`.
    ///
    /// Passing `lang_id == 0` uses `self.last_used_lang` (matching NSIS semantics).
    /// Returns `Some(LangWarning::DuplicateLangString)` if this `(name, lang_id)` was overwritten.
    pub fn define_lang_string(
        &mut self,
        name: impl Into<String>,
        lang_id: u16,
        text: impl Into<String>,
    ) -> Option<LangWarning> {
        self.define_lang_string_internal(name.into(), lang_id, text.into(), false)
    }

    /// Register or update a `LicenseLangString` entry for `(name, lang_id)`.
    ///
    /// License entries are marked `is_license = true` and `process = false` (not variable-preprocessed
    /// and exempt from `NSIS_MAX_STRLEN` checks, matching NSIS `TOK_LICENSELANGSTRING`).
    pub fn define_license_lang_string(
        &mut self,
        name: impl Into<String>,
        lang_id: u16,
        data: impl Into<String>,
    ) -> Option<LangWarning> {
        self.define_lang_string_internal(name.into(), lang_id, data.into(), true)
    }

    fn define_lang_string_internal(
        &mut self,
        name: String,
        lang_id: u16,
        text: String,
        is_license: bool,
    ) -> Option<LangWarning> {
        let effective_lang = if lang_id == 0 {
            self.last_used_lang
        } else {
            self.last_used_lang = lang_id;
            lang_id
        };

        let existing_key = self.find_lang_string_key(&name).map(str::to_owned);
        let key = existing_key.unwrap_or_else(|| name.clone());

        let entry = self
            .lang_strings
            .entry(key.clone())
            .or_insert_with(|| LangStringEntry {
                name: key.clone(),
                is_license,
                process: !is_license,
                translations: IndexMap::new(),
            });

        if is_license {
            entry.is_license = true;
            entry.process = false;
        }

        let prev = entry.translations.insert(effective_lang, text);
        if prev.is_some() {
            Some(LangWarning::DuplicateLangString {
                name: entry.name.clone(),
                lang_id: effective_lang,
            })
        } else {
            None
        }
    }

    /// Case-insensitive lookup of a user `LangString` / `LicenseLangString` entry.
    pub fn get_lang_string(&self, name: &str) -> Option<&LangStringEntry> {
        let key = self.find_lang_string_key(name)?;
        self.lang_strings.get(key)
    }

    /// Access all registered user `LangString` / `LicenseLangString` entries.
    pub fn lang_strings(&self) -> &IndexMap<String, LangStringEntry> {
        &self.lang_strings
    }

    fn find_lang_string_key(&self, name: &str) -> Option<&str> {
        if self.lang_strings.contains_key(name) {
            return self.lang_strings.get_key_value(name).map(|(k, _)| k.as_str());
        }
        self.lang_strings
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .map(String::as_str)
    }

    /// Validate that no registered language requires Unicode-only mode (`codepage == 1200`)
    /// when targeting an ANSI installer (matching `lang.cpp:753`).
    pub fn validate_for_ansi(&self) -> Result<(), LangError> {
        for spec in self.languages.values() {
            if spec.is_unicode_only() {
                return Err(LangError::UnicodeOnlyLanguageInAnsi {
                    lang_id: spec.lang_id,
                    name: spec
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("LANGID {}", spec.lang_id)),
                });
            }
        }
        Ok(())
    }

    /// Resolve a single `LangString` or built-in `^Internal` name for `lang_id`
    /// (without expanding nested `$(...)` references inside the resolved value).
    ///
    /// Preserves English / first-language fallback and returns a non-fatal `LangWarning`
    /// when a user translation is missing or undefined.
    pub fn resolve_lang_string(&self, name: &str, lang_id: u16) -> ResolvedString {
        let effective_langs = self.effective_languages();
        self.resolve_lang_string_with_langs(name, lang_id, &effective_langs)
    }

    /// Recursively expand all `$(Name)` and `$(^Internal)` references in `text` for `lang_id`.
    ///
    /// Honors NSIS `$$` escaping, preserves English / first-language fallback, collects
    /// non-fatal `LangWarning`s, and returns `Err(LangError::RecursiveLangString)` on cycles.
    pub fn expand_references(
        &self,
        text: &str,
        lang_id: u16,
    ) -> Result<ExpandedString, LangError> {
        let effective_langs = self.effective_languages();
        let mut warnings = Vec::new();
        let mut stack = Vec::new();
        let expanded = self.expand_rec(text, lang_id, &effective_langs, &mut stack, &mut warnings)?;
        Ok(ExpandedString {
            text: expanded,
            warnings,
        })
    }

    /// Start an incremental NSIS-compatible language table planner (mirroring `CEXEBuild::InitLangTables`
    /// and `DefineLangString` / `DefineInnerLangString`).
    pub fn plan_tables(&self, mode: TableMode) -> LangTablePlanner {
        LangTablePlanner::new(mode)
    }

    /// Resolve language tables for `mode` containing the 36 static exehead slots,
    /// all explicitly `referenced` names, and all transitively referenced `$(...)` names.
    pub fn resolve_tables(
        &self,
        mode: TableMode,
        referenced: &[&str],
    ) -> Result<ResolvedLangTables, LangError> {
        let mut planner = LangTablePlanner::new(mode);
        for name in referenced {
            planner.define_lang_string(name)?;
        }
        planner.finish(self)
    }

    /// Resolve language tables for `mode` containing the 36 static exehead slots,
    /// every user-defined `LangString` / `LicenseLangString` in this catalog,
    /// and all transitively referenced `$(...)` names.
    pub fn resolve_all_tables(&self, mode: TableMode) -> Result<ResolvedLangTables, LangError> {
        let mut planner = LangTablePlanner::new(mode);
        planner.define_all_user_strings(self)?;
        planner.finish(self)
    }

    fn effective_languages(&self) -> Vec<LanguageSpec> {
        if self.languages.is_empty() {
            vec![LanguageSpec::default_english()]
        } else {
            self.languages.values().cloned().collect()
        }
    }

    fn resolve_lang_string_with_langs(
        &self,
        name: &str,
        lang_id: u16,
        effective_langs: &[LanguageSpec],
    ) -> ResolvedString {
        let target_spec = effective_langs.iter().find(|s| s.lang_id == lang_id);
        let target_lang_name = target_spec.and_then(|s| s.name.clone());

        // Built-in ^Internal string resolution
        if let Some(id) = NlfStringId::from_lang_string_name(name) {
            return self.resolve_builtin_with_langs(id, lang_id, target_spec, effective_langs);
        }

        // User LangString / LicenseLangString resolution
        let Some(entry) = self.get_lang_string(name) else {
            return ResolvedString {
                value: String::new(),
                used_fallback: false,
                fallback_lang_id: None,
                warning: Some(LangWarning::UndefinedLangString {
                    name: name.to_string(),
                }),
            };
        };

        if let Some(val) = entry.translations.get(&lang_id) {
            return ResolvedString {
                value: val.clone(),
                used_fallback: false,
                fallback_lang_id: None,
                warning: None,
            };
        }

        // Missing translation for `lang_id` -> English (1033) fallback, then first registered
        // language with a translation, then first defined translation in insertion order.
        let fallback = self.find_user_fallback(entry, lang_id, effective_langs);
        let (value, fallback_lang_id) = match fallback {
            Some((fb_lang, fb_val)) => (fb_val.to_string(), Some(fb_lang)),
            None => (String::new(), None),
        };

        ResolvedString {
            value,
            used_fallback: fallback_lang_id.is_some(),
            fallback_lang_id,
            warning: Some(LangWarning::MissingTranslation {
                name: entry.name.clone(),
                lang_id,
                lang_name: target_lang_name,
                fallback_lang_id,
            }),
        }
    }

    fn find_user_fallback<'a>(
        &self,
        entry: &'a LangStringEntry,
        target_lang_id: u16,
        effective_langs: &[LanguageSpec],
    ) -> Option<(u16, &'a str)> {
        // 1. English (1033) if defined
        if target_lang_id != NSIS_DEFAULT_LANG {
            if let Some(en) = entry.translations.get(&NSIS_DEFAULT_LANG) {
                return Some((NSIS_DEFAULT_LANG, en.as_str()));
            }
        }
        // 2. First registered language that has a translation
        for spec in effective_langs {
            if spec.lang_id != target_lang_id {
                if let Some(val) = entry.translations.get(&spec.lang_id) {
                    return Some((spec.lang_id, val.as_str()));
                }
            }
        }
        // 3. First available translation in insertion order
        entry
            .translations
            .iter()
            .find(|(&lid, _)| lid != target_lang_id)
            .map(|(&lid, val)| (lid, val.as_str()))
    }

    fn resolve_builtin_with_langs(
        &self,
        id: NlfStringId,
        lang_id: u16,
        target_spec: Option<&LanguageSpec>,
        effective_langs: &[LanguageSpec],
    ) -> ResolvedString {
        // 1. Explicit per-language override via `LangString ^Foo <lang_id> "..."`
        if let Some(entry) = self.get_lang_string(id.lang_string_name()) {
            if let Some(val) = entry.translations.get(&lang_id) {
                if !val.is_empty() {
                    return ResolvedString {
                        value: val.clone(),
                        used_fallback: false,
                        fallback_lang_id: None,
                        warning: None,
                    };
                }
            }
        }

        // 2. SpaceTexts none
        if self.no_space_texts
            && matches!(id, NlfStringId::SpaceAvail | NlfStringId::SpaceReq)
        {
            return ResolvedString {
                value: String::new(),
                used_fallback: false,
                fallback_lang_id: None,
                warning: None,
            };
        }

        // 3. Virtual ^NameDA fallback (lang.cpp:876-880)
        if id == NlfStringId::NameDA {
            let val = self
                .inner_overrides
                .get(&NlfStringId::NameDA)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "$(^Name)".to_string());
            return ResolvedString {
                value: val,
                used_fallback: false,
                fallback_lang_id: None,
                warning: None,
            };
        }

        // 4. Global UserInnerStrings override (lang.cpp:881-883)
        if let Some(override_val) = self.inner_overrides.get(&id) {
            if !override_val.is_empty() {
                return ResolvedString {
                    value: override_val.clone(),
                    used_fallback: false,
                    fallback_lang_id: None,
                    warning: None,
                };
            }
        }

        // 5. Special metadata strings (^Font, ^FontSize, ^RTL, ^Language)
        match id {
            NlfStringId::Font => {
                let value = self
                    .global_font
                    .as_ref()
                    .map(|f| f.font_name.clone())
                    .or_else(|| target_spec.and_then(|s| s.font_name.clone()))
                    .or_else(|| {
                        target_spec
                            .and_then(|s| s.get_string(NlfStringId::Font))
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| id.default_english().unwrap_or("MS Shell Dlg").to_string());
                return ResolvedString {
                    value,
                    used_fallback: false,
                    fallback_lang_id: None,
                    warning: None,
                };
            }
            NlfStringId::FontSize => {
                let value = self
                    .global_font
                    .as_ref()
                    .map(|f| f.font_size.to_string())
                    .or_else(|| target_spec.and_then(|s| s.font_size.map(|n| n.to_string())))
                    .or_else(|| {
                        target_spec
                            .and_then(|s| s.get_string(NlfStringId::FontSize))
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| id.default_english().unwrap_or("8").to_string());
                return ResolvedString {
                    value,
                    used_fallback: false,
                    fallback_lang_id: None,
                    warning: None,
                };
            }
            NlfStringId::Rtl => {
                let rtl = target_spec.is_some_and(|s| s.rtl);
                return ResolvedString {
                    value: if rtl { "1" } else { "0" }.to_string(),
                    used_fallback: false,
                    fallback_lang_id: None,
                    warning: None,
                };
            }
            NlfStringId::Language => {
                let value = target_spec
                    .and_then(|s| s.name.clone())
                    .or_else(|| {
                        target_spec
                            .and_then(|s| s.get_string(NlfStringId::Language))
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| id.default_english().unwrap_or("English").to_string());
                return ResolvedString {
                    value,
                    used_fallback: false,
                    fallback_lang_id: None,
                    warning: None,
                };
            }
            NlfStringId::LicenseData => {
                return ResolvedString {
                    value: String::new(),
                    used_fallback: false,
                    fallback_lang_id: None,
                    warning: None,
                };
            }
            _ => {}
        }

        // 6. Direct string from target language spec
        if let Some(spec) = target_spec {
            if let Some(raw) = spec.get_string(id) {
                let value = if id == NlfStringId::Branding {
                    format_branding(raw, self.branding_version())
                } else {
                    raw.to_string()
                };
                return ResolvedString {
                    value,
                    used_fallback: false,
                    fallback_lang_id: None,
                    warning: None,
                };
            }
        }

        // 7. Fallback to English (1033) spec -> first registered language spec -> NSIS default English
        let fallback_spec = effective_langs
            .iter()
            .find(|s| s.lang_id == NSIS_DEFAULT_LANG && s.lang_id != lang_id && s.get_string(id).is_some())
            .or_else(|| {
                effective_langs
                    .iter()
                    .find(|s| s.lang_id != lang_id && s.get_string(id).is_some())
            });

        let (raw, fallback_lang_id) = match fallback_spec {
            Some(fb) => (fb.get_string(id).unwrap(), Some(fb.lang_id)),
            None => (id.default_english().unwrap_or(""), Some(NSIS_DEFAULT_LANG)),
        };

        let value = if id == NlfStringId::Branding {
            format_branding(raw, self.branding_version())
        } else {
            raw.to_string()
        };

        ResolvedString {
            value,
            used_fallback: true,
            fallback_lang_id,
            warning: None,
        }
    }

    fn expand_rec(
        &self,
        text: &str,
        lang_id: u16,
        effective_langs: &[LanguageSpec],
        stack: &mut Vec<String>,
        warnings: &mut Vec<LangWarning>,
    ) -> Result<String, LangError> {
        let bytes = text.as_bytes();
        let len = bytes.len();
        let mut out = String::with_capacity(len);
        let mut i = 0;

        while i < len {
            if bytes[i] == b'$' {
                if i + 1 < len && bytes[i + 1] == b'$' {
                    out.push_str("$$");
                    i += 2;
                    continue;
                }
                if i + 1 < len && bytes[i + 1] == b'(' {
                    if let Some(rel_close) = text[i + 2..].find(')') {
                        let ref_name = &text[i + 2..i + 2 + rel_close];
                        if !ref_name.is_empty() {
                            let canonical = ref_name.to_ascii_lowercase();
                            if stack.iter().any(|s| s == &canonical) {
                                return Err(LangError::RecursiveLangString {
                                    name: ref_name.to_string(),
                                    lang_id,
                                });
                            }
                            let resolved = self.resolve_lang_string_with_langs(
                                ref_name,
                                lang_id,
                                effective_langs,
                            );
                            if let Some(w) = resolved.warning {
                                warnings.push(w);
                            }
                            let should_process = self.should_process_name(ref_name);
                            if should_process && resolved.value.contains("$(") {
                                stack.push(canonical);
                                let nested = self.expand_rec(
                                    &resolved.value,
                                    lang_id,
                                    effective_langs,
                                    stack,
                                    warnings,
                                )?;
                                stack.pop();
                                out.push_str(&nested);
                            } else {
                                out.push_str(&resolved.value);
                            }
                            i = i + 2 + rel_close + 1;
                            continue;
                        }
                    }
                }
            }
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }

        Ok(out)
    }

    fn should_process_name(&self, name: &str) -> bool {
        if let Some(id) = NlfStringId::from_lang_string_name(name) {
            return id.is_processed();
        }
        if let Some(entry) = self.get_lang_string(name) {
            return entry.process;
        }
        true
    }
}

/// Format NSIS `^Branding` template (`"Nullsoft Install System %s"`) by replacing `%s`
/// with `version`, matching `CreatePlatformStrfmt` + `_stprintf` in `lang.cpp:888-893`.
fn format_branding(template: &str, version: &str) -> String {
    if let Some(pos) = template.find("%s") {
        let mut out = String::with_capacity(template.len() - 2 + version.len());
        out.push_str(&template[..pos]);
        out.push_str(version);
        out.push_str(&template[pos + 2..]);
        out
    } else {
        template.to_string()
    }
}

/// Extract all `$(Name)` / `$(^Internal)` LangString reference names from `text`,
/// respecting NSIS `$$` escaping.
pub fn extract_references(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut refs = Vec::new();
    let mut i = 0;

    while i < len {
        if bytes[i] == b'$' {
            if i + 1 < len && bytes[i + 1] == b'$' {
                i += 2;
                continue;
            }
            if i + 1 < len && bytes[i + 1] == b'(' {
                if let Some(rel_close) = text[i + 2..].find(')') {
                    let ref_name = &text[i + 2..i + 2 + rel_close];
                    if !ref_name.is_empty() {
                        refs.push(ref_name.to_string());
                        i = i + 2 + rel_close + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    refs
}

/// If `text` consists solely of a single `$(Name)` reference (matching `build.cpp:507-518`),
/// returns `Some("Name")`.
pub fn parse_direct_lang_ref(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("$(")?;
    let close = rest.find(')')?;
    if close + 1 == rest.len() && close > 0 {
        Some(&rest[..close])
    } else {
        None
    }
}

/// Incremental NSIS-compatible language table slot planner.
///
/// Mirrors `CEXEBuild::InitLangTables`, `DefineLangString`, `DefineInnerLangString`,
/// and `GenerateLangTables` in `ref/nsis/Source/lang.cpp`.
#[derive(Debug, Clone)]
pub struct LangTablePlanner {
    mode: TableMode,
    /// Ordered slot descriptors (`0..slots.len()`). Slots `0..36` are always the static exehead slots.
    slots: Vec<LangSlotInfo>,
    /// Case-insensitive name (`to_ascii_lowercase`) -> slot index.
    slot_by_lower: IndexMap<String, usize>,
}

impl LangTablePlanner {
    /// Initialize a planner pre-populated with the 36 static exehead slots (`-1..-36`).
    pub fn new(mode: TableMode) -> Self {
        let mut planner = Self {
            mode,
            slots: Vec::with_capacity(NlfStringId::STATIC_SLOT_COUNT),
            slot_by_lower: IndexMap::with_capacity(NlfStringId::STATIC_SLOT_COUNT),
        };
        for id in NlfStringId::static_ids(mode) {
            let _ = planner.alloc_slot(id.lang_string_name(), Some(id), id.is_processed(), false);
        }
        debug_assert_eq!(planner.slots.len(), NlfStringId::STATIC_SLOT_COUNT);
        planner
    }

    /// Returns the mode (`Install` or `Uninstall`).
    #[inline]
    pub fn mode(&self) -> TableMode {
        self.mode
    }

    /// Number of currently allocated slots.
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Allocate (or reuse) a slot for `name` and return its negative NSIS reference `-(slot + 1)`.
    ///
    /// Mirrors `CEXEBuild::DefineLangString(name)`.
    pub fn define_lang_string(&mut self, name: &str) -> Result<i32, LangError> {
        self.define_lang_string_with_process(name, None)
    }

    /// Allocate (or reuse) a slot for `name` with an optional explicit `process` override.
    pub fn define_lang_string_with_process(
        &mut self,
        name: &str,
        process_override: Option<bool>,
    ) -> Result<i32, LangError> {
        let lower = name.to_ascii_lowercase();
        if let Some(&slot) = self.slot_by_lower.get(&lower) {
            if let Some(proc_flag) = process_override {
                self.slots[slot].process = proc_flag;
            }
            return Ok(-(slot as i32) - 1);
        }

        let builtin_id = NlfStringId::from_lang_string_name(name);
        let canonical_name = builtin_id
            .map(|id| id.lang_string_name())
            .unwrap_or(name);
        let process = process_override
            .unwrap_or_else(|| builtin_id.is_none_or(NlfStringId::is_processed));
        let is_license = builtin_id == Some(NlfStringId::LicenseData);

        let slot = self.alloc_slot(canonical_name, builtin_id, process, is_license)?;
        Ok(-(slot as i32) - 1)
    }

    /// Allocate (or reuse) a slot for a built-in `NlfStringId` and return `-(slot + 1)`.
    ///
    /// Mirrors `CEXEBuild::DefineInnerLangString(id)`.
    pub fn define_inner_lang_string(&mut self, id: NlfStringId) -> Result<i32, LangError> {
        self.define_lang_string_with_process(id.lang_string_name(), Some(id.is_processed()))
    }

    /// Allocate slots for every user-defined `LangString` and `LicenseLangString` in `catalog`.
    pub fn define_all_user_strings(&mut self, catalog: &LanguageCatalog) -> Result<(), LangError> {
        for entry in catalog.lang_strings().values() {
            let lower = entry.name.to_ascii_lowercase();
            if let Some(&slot) = self.slot_by_lower.get(&lower) {
                self.slots[slot].process = entry.process;
                self.slots[slot].is_license = entry.is_license;
            } else {
                let builtin_id = NlfStringId::from_lang_string_name(&entry.name);
                self.alloc_slot(&entry.name, builtin_id, entry.process, entry.is_license)?;
            }
        }
        Ok(())
    }

    /// Look up the zero-based slot index of `name` if already allocated.
    pub fn slot_of(&self, name: &str) -> Option<usize> {
        self.slot_by_lower.get(&name.to_ascii_lowercase()).copied()
    }

    /// Finalize language tables against `catalog`:
    /// - Runs fixed-point discovery of transitive `$(...)` references across all languages
    ///   (matching `lang.cpp:540-613`)
    /// - Synchronizes canonical names and `is_license`/`process` flags from `catalog`
    /// - Detects recursive `$(...)` cycles (matching `lang.cpp:616-654`)
    /// - Computes exact NSIS `dlg_offset` values (`0`, `100`, `200`, ..., matching `lang.cpp:749-816`)
    /// - Emits non-fatal warnings for missing/undefined translations while preserving fallback
    pub fn finish(mut self, catalog: &LanguageCatalog) -> Result<ResolvedLangTables, LangError> {
        let effective_langs = catalog.effective_languages();
        let num_langs = effective_langs.len();

        // Sync process/is_license/canonical name for already-allocated user slots.
        for slot in &mut self.slots {
            if let Some(entry) = catalog.get_lang_string(&slot.name) {
                if slot.builtin_id.is_none() {
                    slot.name = entry.name.clone();
                }
                if entry.is_license {
                    slot.is_license = true;
                    slot.process = false;
                }
            }
        }

        // Fixed-point loop resolving strings and discovering transitive `$(...)` references.
        let mut per_lang_strings: Vec<Vec<String>> = vec![Vec::new(); num_langs];
        let mut warnings: Vec<LangWarning> = Vec::new();
        let mut undefined_warned: HashSet<String> = HashSet::new();
        let mut resolved_up_to = 0usize;

        while resolved_up_to < self.slots.len() {
            let current_len = self.slots.len();
            for slot_idx in resolved_up_to..current_len {
                let slot_name = self.slots[slot_idx].name.clone();
                let should_process = self.slots[slot_idx].process;

                let mut newly_discovered: Vec<String> = Vec::new();

                for (lang_idx, spec) in effective_langs.iter().enumerate() {
                    let resolved = catalog.resolve_lang_string_with_langs(
                        &slot_name,
                        spec.lang_id,
                        &effective_langs,
                    );

                    if let Some(warning) = resolved.warning {
                        match &warning {
                            LangWarning::UndefinedLangString { name } => {
                                if undefined_warned.insert(name.to_ascii_lowercase()) {
                                    warnings.push(warning);
                                }
                            }
                            _ => warnings.push(warning),
                        }
                    }

                    if should_process {
                        for r in extract_references(&resolved.value) {
                            newly_discovered.push(r);
                        }
                    }

                    per_lang_strings[lang_idx].push(resolved.value);
                }

                for ref_name in newly_discovered {
                    let lower = ref_name.to_ascii_lowercase();
                    if !self.slot_by_lower.contains_key(&lower) {
                        let builtin_id = NlfStringId::from_lang_string_name(&ref_name);
                        let user_entry = catalog.get_lang_string(&ref_name);
                        let canonical = builtin_id
                            .map(|id| id.lang_string_name())
                            .or_else(|| user_entry.map(|e| e.name.as_str()))
                            .unwrap_or(ref_name.as_str());
                        let is_license = builtin_id == Some(NlfStringId::LicenseData)
                            || user_entry.is_some_and(|e| e.is_license);
                        let process = if let Some(id) = builtin_id {
                            id.is_processed()
                        } else if let Some(e) = user_entry {
                            e.process
                        } else {
                            true
                        };
                        self.alloc_slot(canonical, builtin_id, process, is_license)?;
                    }
                }
            }
            resolved_up_to = current_len;
        }

        // Cycle detection per language across all allocated slots.
        for (lang_idx, spec) in effective_langs.iter().enumerate() {
            self.check_cycles_for_language(spec.lang_id, &per_lang_strings[lang_idx])?;
        }

        // Compute NSIS `dlg_offset` exactly matching `lang.cpp:749-816`.
        let mut cur_offset: i32 = if num_langs == 1 { 0 } else { 100 };
        let has_global_font = catalog.global_font.is_some();

        let mut tables = Vec::with_capacity(num_langs);
        for (lang_idx, spec) in effective_langs.into_iter().enumerate() {
            let needs_custom_dialogs = (spec.font_name.is_some() && !has_global_font) || spec.rtl;
            let dlg_offset = if needs_custom_dialogs {
                let offset = cur_offset;
                cur_offset += 100;
                offset
            } else {
                0
            };

            tables.push(ResolvedLangTable {
                lang_id: spec.lang_id,
                name: spec.name,
                codepage: spec.codepage,
                font_name: spec.font_name,
                font_size: spec.font_size,
                rtl: spec.rtl,
                dlg_offset,
                strings: std::mem::take(&mut per_lang_strings[lang_idx]),
            });
        }

        Ok(ResolvedLangTables {
            mode: self.mode,
            slots: self.slots,
            tables,
            warnings,
        })
    }

    fn alloc_slot(
        &mut self,
        name: &str,
        builtin_id: Option<NlfStringId>,
        process: bool,
        is_license: bool,
    ) -> Result<usize, LangError> {
        let slot = self.slots.len();
        if slot >= MAX_LANG_STRINGS {
            return Err(LangError::TooManyLangStrings {
                count: slot + 1,
                max: MAX_LANG_STRINGS,
            });
        }
        let info = LangSlotInfo {
            slot,
            nsis_ref: -(slot as i32) - 1,
            name: name.to_string(),
            builtin_id,
            process,
            is_license,
        };
        self.slots.push(info);
        self.slot_by_lower.insert(name.to_ascii_lowercase(), slot);
        Ok(slot)
    }

    fn check_cycles_for_language(
        &self,
        lang_id: u16,
        strings: &[String],
    ) -> Result<(), LangError> {
        // 0 = unvisited, 1 = visiting, 2 = visited
        let mut state = vec![0u8; self.slots.len()];

        for start in 0..self.slots.len() {
            if state[start] == 0 {
                self.dfs_cycle(start, lang_id, strings, &mut state)?;
            }
        }
        Ok(())
    }

    fn dfs_cycle(
        &self,
        slot: usize,
        lang_id: u16,
        strings: &[String],
        state: &mut [u8],
    ) -> Result<(), LangError> {
        state[slot] = 1;
        if self.slots[slot].process {
            if let Some(text) = strings.get(slot) {
                for ref_name in extract_references(text) {
                    if let Some(&target_slot) = self.slot_by_lower.get(&ref_name.to_ascii_lowercase())
                    {
                        match state[target_slot] {
                            1 => {
                                return Err(LangError::RecursiveLangString {
                                    name: self.slots[target_slot].name.clone(),
                                    lang_id,
                                });
                            }
                            0 => {
                                self.dfs_cycle(target_slot, lang_id, strings, state)?;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        state[slot] = 2;
        Ok(())
    }
}
