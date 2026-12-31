//! `LanguageCatalog`, user `LangString` / `LicenseLangString` storage, `$(...)` reference
//! resolution, and dense `0..N` manifest language table planning.

mod expand;
mod planner;

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::lang::error::{LangError, LangWarning};
use crate::lang::nlf_id::{BuiltinStringId, TableMode};
use crate::lang::source::LanguageSource;
use crate::lang::{
    LanguageSpec, DEFAULT_ASCII_CODEPAGE, DEFAULT_BRANDING_VERSION, DEFAULT_LANG_ID,
};
use rsis_core::vm::{UiStringId, UI_STRING_COUNT};

pub use expand::{extract_references, parse_direct_lang_ref};
pub use planner::LangTablePlanner;

use expand::format_branding;

fn default_true() -> bool {
    true
}

fn default_last_used_lang() -> u16 {
    DEFAULT_LANG_ID
}

/// Policy controlling how untranslated user `LangString` / `LicenseLangString` slots are
/// resolved for a language that has no explicit translation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MissingTranslationPolicy {
    /// Leave untranslated user `LangString` slots empty (`""`) while still emitting
    /// [`LangWarning::MissingTranslation`].
    Empty,
    /// Fall back to English (`1033`), then the first registered language with a translation,
    /// while emitting [`LangWarning::MissingTranslation`] with `fallback_lang_id`.
    #[default]
    FallbackToDefault,
}

fn is_default_missing_policy(policy: &MissingTranslationPolicy) -> bool {
    *policy == MissingTranslationPolicy::FallbackToDefault
}

/// Global font override corresponding to `SetFont`.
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
    /// Whether variable / `$(...)` preprocessing runs on this string.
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

impl ResolvedString {
    /// Construct a directly resolved string with no fallback and no warning.
    pub fn direct(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            used_fallback: false,
            fallback_lang_id: None,
            warning: None,
        }
    }
}

/// Result of recursively expanding `$(Name)` / `$(^Internal)` references inside a string template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpandedString {
    pub text: String,
    pub warnings: Vec<LangWarning>,
}

/// Metadata for a single dense `0..N` slot inside a planned RSIS manifest language table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LangSlotInfo {
    /// Dense zero-based slot index (`0..N`).
    pub slot: u32,
    /// Canonical name (e.g., `"^Branding"`, `"^SetupCaption"`, or `"WelcomeMsg"`).
    pub name: String,
    /// If this slot is a built-in string, its [`BuiltinStringId`].
    pub builtin_id: Option<BuiltinStringId>,
    /// Whether variable / `$(...)` preprocessing applies to this slot.
    pub process: bool,
    /// Whether this slot carries license data (`LicenseLangString` or `^LicenseData`).
    pub is_license: bool,
}

/// Planned language table for one registered language in natural registration order,
/// ready for lowering into [`rsis_core::vm::ManifestLanguage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedLanguage {
    pub lang_id: u16,
    pub name: Option<String>,
    /// Host input codepage metadata (retained for `.nlf`/`.nsi` script diagnostics).
    pub codepage: u32,
    pub font_name: Option<String>,
    pub font_size: Option<u16>,
    pub rtl: bool,
    /// Dialog resource ID offset (`0`, `100`, `200`, ...) when custom font or RTL dialog copies exist.
    pub dlg_offset: i32,
    /// Resolved raw string templates indexed directly by [`LangSlotInfo::slot`] (`0..N`).
    pub strings: Vec<String>,
    /// Mapping from [`UiStringId`] (`0..93`) to its dense `u32` slot index in `strings`, if allocated.
    #[serde(with = "serde_builtin_slots")]
    pub builtin_slots: [Option<u32>; UI_STRING_COUNT],
}

impl PlannedLanguage {
    /// Look up the resolved string value for a given dense `u32` slot index.
    #[inline]
    pub fn get_slot(&self, slot: u32) -> Option<&str> {
        self.strings.get(slot as usize).map(String::as_str)
    }

    /// Look up the resolved string value for a runtime [`UiStringId`], if allocated.
    #[inline]
    pub fn get_ui_string(&self, id: UiStringId) -> Option<&str> {
        let slot = self.builtin_slots[id.as_index()]?;
        self.get_slot(slot)
    }
}

mod serde_builtin_slots {
    use super::UI_STRING_COUNT;
    use serde::de::{self, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(
        arr: &[Option<u32>; UI_STRING_COUNT],
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tup = serializer.serialize_tuple(UI_STRING_COUNT)?;
        for elem in arr {
            tup.serialize_element(elem)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<[Option<u32>; UI_STRING_COUNT], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ArrayVisitor;

        impl<'de> Visitor<'de> for ArrayVisitor {
            type Value = [Option<u32>; UI_STRING_COUNT];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "an array of {UI_STRING_COUNT} Option<u32> values")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut arr = [None; UI_STRING_COUNT];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(arr)
            }
        }

        deserializer.deserialize_tuple(UI_STRING_COUNT, ArrayVisitor)
    }
}

/// Lazy O(1) lowercase-name lookup cache for [`PlannedManifestLanguages::slot_index`].
#[derive(Debug, Default)]
pub(super) struct SlotIndexCache(OnceLock<HashMap<String, u32>>);

impl Clone for SlotIndexCache {
    fn clone(&self) -> Self {
        Self(OnceLock::new())
    }
}

impl PartialEq for SlotIndexCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for SlotIndexCache {}

/// Complete planned set of dense `0..N` language tables in natural registration order,
/// ready to populate [`rsis_core::vm::RsisManifest::languages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedManifestLanguages {
    pub mode: TableMode,
    /// Dense slot definitions in exact index order (`0..slots.len()`).
    pub slots: Vec<LangSlotInfo>,
    /// Mapping from [`UiStringId`] (`0..93`) to its dense `u32` slot index, if allocated.
    #[serde(with = "serde_builtin_slots")]
    pub builtin_slots: [Option<u32>; UI_STRING_COUNT],
    /// Per-language tables in natural registration order.
    pub languages: Vec<PlannedLanguage>,
    /// Non-fatal warnings emitted during resolution (missing translations, undefined references).
    pub warnings: Vec<LangWarning>,
    #[serde(skip)]
    pub(super) slot_index_cache: SlotIndexCache,
}

impl PlannedManifestLanguages {
    /// Total number of dense slots in each language table.
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// O(1) case-insensitive lookup of the dense `u32` slot index for a LangString or built-in `^Internal` name.
    pub fn slot_index(&self, name: &str) -> Option<u32> {
        let map = self.slot_index_cache.0.get_or_init(|| {
            let mut m = HashMap::with_capacity(self.slots.len());
            for s in &self.slots {
                m.entry(s.name.to_ascii_lowercase()).or_insert(s.slot);
            }
            m
        });
        if map.len() == self.slots.len() {
            map.get(&name.to_ascii_lowercase()).copied()
        } else {
            self.slots
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(name))
                .map(|s| s.slot)
        }
    }

    /// Look up the dense `u32` slot index for a [`BuiltinStringId`], if allocated.
    pub fn builtin_slot(&self, id: BuiltinStringId) -> Option<u32> {
        if let Some(ui_id) = id.to_ui_string_id() {
            return self.builtin_slots[ui_id.as_index()];
        }
        self.slots
            .iter()
            .find(|s| s.builtin_id == Some(id))
            .map(|s| s.slot)
    }

    /// Look up the dense `u32` slot index for a runtime [`UiStringId`], if allocated.
    #[inline]
    pub fn ui_slot(&self, id: UiStringId) -> Option<u32> {
        self.builtin_slots[id.as_index()]
    }

    /// Look up a planned language table by Win32 LANGID.
    pub fn language(&self, lang_id: u16) -> Option<&PlannedLanguage> {
        self.languages.iter().find(|t| t.lang_id == lang_id)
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

    /// Global overrides for built-in strings.
    #[serde(default)]
    inner_overrides: IndexMap<BuiltinStringId, String>,

    /// Optional global dialog font override (`SetFont`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    global_font: Option<FontOverride>,

    /// Optional branding version substituted for `%s` in `^Branding` (defaults to [`DEFAULT_BRANDING_VERSION`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branding_version: Option<String>,

    /// If `true`, disables `^SpaceAvailable` and `^SpaceRequired` texts (`SpaceTexts none`).
    #[serde(default)]
    no_space_texts: bool,

    /// Most recently referenced/added language ID (used when `lang_id == 0`).
    #[serde(default = "default_last_used_lang")]
    last_used_lang: u16,

    /// Policy controlling resolution of missing user `LangString` translations.
    #[serde(default, skip_serializing_if = "is_default_missing_policy")]
    missing_translation_policy: MissingTranslationPolicy,
}

impl Default for LanguageCatalog {
    fn default() -> Self {
        Self::new()
    }
}

impl LanguageCatalog {
    /// Create an empty `LanguageCatalog` with no registered languages yet.
    ///
    /// If planned while still empty, language planning automatically synthesizes
    /// built-in English (`1033`).
    pub fn new() -> Self {
        Self {
            languages: IndexMap::new(),
            lang_strings: IndexMap::new(),
            inner_overrides: IndexMap::new(),
            global_font: None,
            branding_version: None,
            no_space_texts: false,
            last_used_lang: DEFAULT_LANG_ID,
            missing_translation_policy: MissingTranslationPolicy::default(),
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
    /// Returns `LangError::DuplicateLanguage` if `spec.lang_id` is already registered.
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
        if self.languages.contains_key(&DEFAULT_LANG_ID) {
            Some(DEFAULT_LANG_ID)
        } else {
            self.languages.keys().next().copied()
        }
    }

    /// Returns the host input codepage metadata of the first registered language, or
    /// [`DEFAULT_ASCII_CODEPAGE`] (`1252`) when no languages are registered (or when `0`).
    #[inline]
    pub fn default_codepage(&self) -> u32 {
        self.languages
            .values()
            .next()
            .map(|spec| {
                if spec.codepage == 0 {
                    DEFAULT_ASCII_CODEPAGE
                } else {
                    spec.codepage
                }
            })
            .unwrap_or(DEFAULT_ASCII_CODEPAGE)
    }

    /// Returns the configured [`MissingTranslationPolicy`].
    #[inline]
    pub fn missing_translation_policy(&self) -> MissingTranslationPolicy {
        self.missing_translation_policy
    }

    /// Configures how untranslated user `LangString` slots are resolved.
    #[inline]
    pub fn set_missing_translation_policy(&mut self, policy: MissingTranslationPolicy) {
        self.missing_translation_policy = policy;
    }

    /// Set a global override for a built-in string.
    ///
    /// Returns the previous override value if one was already set.
    pub fn set_inner_string(
        &mut self,
        id: BuiltinStringId,
        value: impl Into<String>,
    ) -> Option<String> {
        self.inner_overrides.insert(id, value.into())
    }

    /// Get the global inner-string override for `id`, if set.
    pub fn inner_string(&self, id: BuiltinStringId) -> Option<&str> {
        self.inner_overrides.get(&id).map(String::as_str)
    }

    /// Returns `true` if a global inner-string override has been set for `id`.
    #[inline]
    pub fn has_inner_override(&self, id: BuiltinStringId) -> bool {
        self.inner_overrides.contains_key(&id)
    }

    /// Set the installer application name (`Name` directive), automatically computing
    /// `^NameDA` with doubled ampersands when `name_da` is `None` and `name` contains `&`.
    pub fn set_app_name(&mut self, name: impl Into<String>, name_da: Option<String>) {
        let name = name.into();
        let computed_da = match name_da {
            Some(da) if !da.is_empty() => Some(da),
            _ if name.contains('&') => Some(name.replace('&', "&&")),
            _ => None,
        };
        self.inner_overrides.insert(BuiltinStringId::Name, name);
        if let Some(da) = computed_da {
            self.inner_overrides.insert(BuiltinStringId::NameDA, da);
        } else {
            self.inner_overrides.shift_remove(&BuiltinStringId::NameDA);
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

    /// Set the version string substituted into `%s` of `^Branding` (defaults to [`DEFAULT_BRANDING_VERSION`]).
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
    /// Passing `lang_id == 0` uses `self.last_used_lang`.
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
    /// License entries are marked `is_license = true` and `process = false` (not variable-preprocessed).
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

    /// Resolve a single `LangString` or built-in `^Internal` name for `lang_id`
    /// (without expanding nested `$(...)` references inside the resolved value),
    /// using the catalog's configured [`MissingTranslationPolicy`].
    pub fn resolve_lang_string(&self, name: &str, lang_id: u16) -> ResolvedString {
        self.resolve_lang_string_with_policy(name, lang_id, self.missing_translation_policy)
    }

    /// Resolve a single `LangString` or built-in `^Internal` name for `lang_id`
    /// using an explicit [`MissingTranslationPolicy`].
    pub fn resolve_lang_string_with_policy(
        &self,
        name: &str,
        lang_id: u16,
        policy: MissingTranslationPolicy,
    ) -> ResolvedString {
        let effective_langs = self.effective_languages();
        self.resolve_lang_string_with_langs(name, lang_id, &effective_langs, policy)
    }

    /// Start an incremental dense `0..N` language table planner for `mode`.
    pub fn plan_tables(&self, mode: TableMode) -> LangTablePlanner {
        LangTablePlanner::new(mode)
    }

    /// Plan manifest language tables for `mode` containing all explicitly `referenced` names
    /// and all transitively referenced `$(...)` names, returning dense `0..N` `u32` slots and
    /// natural-order [`PlannedLanguage`] entries ready for `RsisManifest`.
    pub fn plan_manifest_languages(
        &self,
        mode: TableMode,
        referenced: &[&str],
    ) -> Result<PlannedManifestLanguages, LangError> {
        let mut planner = LangTablePlanner::new(mode);
        for name in referenced {
            planner.define_lang_string(name);
        }
        planner.plan_manifest_languages(self)
    }

    /// Plan manifest language tables for `mode` containing every runtime [`UiStringId`],
    /// every user-defined `LangString` / `LicenseLangString` in this catalog,
    /// and all transitively referenced `$(...)` names.
    pub fn plan_all_manifest_languages(
        &self,
        mode: TableMode,
    ) -> Result<PlannedManifestLanguages, LangError> {
        let mut planner = LangTablePlanner::new(mode);
        planner.define_all_ui_strings();
        planner.define_all_user_strings(self);
        planner.plan_manifest_languages(self)
    }

    pub(super) fn effective_languages(&self) -> Vec<LanguageSpec> {
        if self.languages.is_empty() {
            vec![LanguageSpec::default_english()]
        } else {
            self.languages.values().cloned().collect()
        }
    }

    pub(super) fn resolve_lang_string_with_langs(
        &self,
        name: &str,
        lang_id: u16,
        effective_langs: &[LanguageSpec],
        policy: MissingTranslationPolicy,
    ) -> ResolvedString {
        let target_spec = effective_langs.iter().find(|s| s.lang_id == lang_id);
        let target_lang_name = target_spec.and_then(|s| s.name.clone());

        // Built-in ^Internal string resolution
        if let Some(id) = BuiltinStringId::from_lang_string_name(name) {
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
            return ResolvedString::direct(val.clone());
        }

        // Missing translation for `lang_id`
        let (value, fallback_lang_id) = match policy {
            MissingTranslationPolicy::Empty => (String::new(), None),
            MissingTranslationPolicy::FallbackToDefault => {
                match self.find_user_fallback(entry, lang_id, effective_langs) {
                    Some((fb_lang, fb_val)) => (fb_val.to_string(), Some(fb_lang)),
                    None => (String::new(), None),
                }
            }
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
        if target_lang_id != DEFAULT_LANG_ID {
            if let Some(en) = entry.translations.get(&DEFAULT_LANG_ID) {
                return Some((DEFAULT_LANG_ID, en.as_str()));
            }
        }
        for spec in effective_langs {
            if spec.lang_id != target_lang_id {
                if let Some(val) = entry.translations.get(&spec.lang_id) {
                    return Some((spec.lang_id, val.as_str()));
                }
            }
        }
        entry
            .translations
            .iter()
            .find(|(&lid, _)| lid != target_lang_id)
            .map(|(&lid, val)| (lid, val.as_str()))
    }

    fn resolve_builtin_with_langs(
        &self,
        id: BuiltinStringId,
        lang_id: u16,
        target_spec: Option<&LanguageSpec>,
        effective_langs: &[LanguageSpec],
    ) -> ResolvedString {
        if let Some(entry) = self.get_lang_string(id.lang_string_name()) {
            if let Some(val) = entry.translations.get(&lang_id) {
                if !val.is_empty() {
                    return ResolvedString::direct(val.clone());
                }
            }
        }

        if self.no_space_texts
            && matches!(id, BuiltinStringId::SpaceAvail | BuiltinStringId::SpaceReq)
        {
            return ResolvedString::direct(String::new());
        }

        if id == BuiltinStringId::NameDA {
            let val = self
                .inner_overrides
                .get(&BuiltinStringId::NameDA)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "$(^Name)".to_string());
            return ResolvedString::direct(val);
        }

        if let Some(override_val) = self.inner_overrides.get(&id) {
            return ResolvedString::direct(override_val.clone());
        }

        match id {
            BuiltinStringId::Font => {
                let value = self
                    .global_font
                    .as_ref()
                    .map(|f| f.font_name.clone())
                    .or_else(|| target_spec.and_then(|s| s.font_name.clone()))
                    .or_else(|| {
                        target_spec
                            .and_then(|s| s.get_string(BuiltinStringId::Font))
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| id.default_english().unwrap_or("MS Shell Dlg").to_string());
                return ResolvedString::direct(value);
            }
            BuiltinStringId::FontSize => {
                let value = self
                    .global_font
                    .as_ref()
                    .map(|f| f.font_size.to_string())
                    .or_else(|| target_spec.and_then(|s| s.font_size.map(|n| n.to_string())))
                    .or_else(|| {
                        target_spec
                            .and_then(|s| s.get_string(BuiltinStringId::FontSize))
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| id.default_english().unwrap_or("8").to_string());
                return ResolvedString::direct(value);
            }
            BuiltinStringId::Rtl => {
                let rtl = target_spec.is_some_and(|s| s.rtl);
                return ResolvedString::direct(if rtl { "1" } else { "0" });
            }
            BuiltinStringId::Language => {
                let value = target_spec
                    .and_then(|s| s.name.clone())
                    .or_else(|| {
                        target_spec
                            .and_then(|s| s.get_string(BuiltinStringId::Language))
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| id.default_english().unwrap_or("English").to_string());
                return ResolvedString::direct(value);
            }
            BuiltinStringId::LicenseData => {
                return ResolvedString::direct(String::new());
            }
            _ => {}
        }

        if let Some(spec) = target_spec {
            if let Some(raw) = spec.get_string(id) {
                let value = if id == BuiltinStringId::Branding {
                    format_branding(raw, self.branding_version())
                } else {
                    raw.to_string()
                };
                return ResolvedString::direct(value);
            }
        }

        let fallback_spec = effective_langs
            .iter()
            .find(|s| {
                s.lang_id == DEFAULT_LANG_ID && s.lang_id != lang_id && s.get_string(id).is_some()
            })
            .or_else(|| {
                effective_langs
                    .iter()
                    .find(|s| s.lang_id != lang_id && s.get_string(id).is_some())
            });

        let (raw, fallback_lang_id) = match fallback_spec {
            Some(fb) => (fb.get_string(id).unwrap(), Some(fb.lang_id)),
            None => (id.default_english().unwrap_or(""), Some(DEFAULT_LANG_ID)),
        };

        let value = if id == BuiltinStringId::Branding {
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

    /// Validate that all registered languages have non-zero IDs and that no `LangString`
    /// references form a cycle (using iterative DFS).
    pub fn validate_structural(&self) -> Result<(), LangError> {
        for (&lang_id, spec) in &self.languages {
            if lang_id == 0 || spec.lang_id == 0 {
                return Err(LangError::InvalidLangId {
                    value: "0".to_string(),
                });
            }
        }
        let effective_langs = self.effective_languages();
        let mut roots: Vec<String> = self.lang_strings.keys().cloned().collect();
        let mut seen_lower: HashSet<String> =
            roots.iter().map(|n| n.to_ascii_lowercase()).collect();
        for &builtin_id in self.inner_overrides.keys() {
            let bname = builtin_id.lang_string_name();
            if seen_lower.insert(bname.to_ascii_lowercase()) {
                roots.push(bname.to_string());
            }
        }

        let resolve_neighbors = |node_name: &str, lang_id: u16| -> Vec<String> {
            if let Some(entry) = self.get_lang_string(node_name) {
                if !entry.process {
                    return Vec::new();
                }
            } else if BuiltinStringId::from_lang_string_name(node_name).is_none() {
                return Vec::new();
            }
            let resolved = self.resolve_lang_string_with_langs(
                node_name,
                lang_id,
                &effective_langs,
                self.missing_translation_policy,
            );
            extract_references(&resolved.value)
        };

        for spec in &effective_langs {
            let mut state: HashMap<String, u8> = HashMap::new();
            for start_name in &roots {
                let start_key = start_name.to_ascii_lowercase();
                if state.get(&start_key).copied().unwrap_or(0) != 0 {
                    continue;
                }
                state.insert(start_key.clone(), 1);
                let init_neighbors = resolve_neighbors(start_name, spec.lang_id);
                let mut stack: Vec<(String, std::vec::IntoIter<String>)> =
                    vec![(start_key, init_neighbors.into_iter())];
                while let Some((node_key, iter)) = stack.last_mut() {
                    if let Some(target_name) = iter.next() {
                        let target_key = target_name.to_ascii_lowercase();
                        match state.get(&target_key).copied().unwrap_or(0) {
                            1 => {
                                return Err(LangError::RecursiveLangString {
                                    name: target_name,
                                    lang_id: spec.lang_id,
                                });
                            }
                            0 => {
                                state.insert(target_key.clone(), 1);
                                let next_neighbors = resolve_neighbors(&target_name, spec.lang_id);
                                stack.push((target_key, next_neighbors.into_iter()));
                            }
                            _ => {}
                        }
                    } else {
                        state.insert(node_key.clone(), 2);
                        stack.pop();
                    }
                }
            }
        }
        Ok(())
    }
}
