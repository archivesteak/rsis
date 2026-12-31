//! Incremental dense `0..N` language table slot planner ([`LangTablePlanner`]).

use std::collections::HashSet;

use indexmap::IndexMap;
use rsis_core::vm::{UiStringId, UI_STRING_COUNT};

use crate::lang::error::{LangError, LangWarning};
use crate::lang::nlf_id::{BuiltinStringId, TableMode};

use super::expand::extract_references;
use super::{
    LangSlotInfo, LanguageCatalog, PlannedLanguage, PlannedManifestLanguages, SlotIndexCache,
};

/// Incremental dense `0..N` language table slot planner for `RsisManifest`.
///
/// Discovers transitive `$(...)` references across all languages, preserves
/// `LicenseLangString` `process = false` semantics, detects recursive `$(...)` cycles via DFS,
/// computes per-language `dlg_offset` values, and emits dense `0..N` `u32` slot indices plus
/// natural-order [`PlannedLanguage`] records.
#[derive(Debug, Clone)]
pub struct LangTablePlanner {
    mode: TableMode,
    /// Dense slot descriptors (`0..slots.len()`).
    slots: Vec<LangSlotInfo>,
    /// Case-insensitive name (`to_ascii_lowercase`) -> dense `u32` slot index.
    slot_by_lower: IndexMap<String, u32>,
}

impl LangTablePlanner {
    /// Initialize an empty dense slot planner for `mode`.
    pub fn new(mode: TableMode) -> Self {
        Self {
            mode,
            slots: Vec::new(),
            slot_by_lower: IndexMap::new(),
        }
    }

    /// Returns the mode (`Install` or `Uninstall`).
    #[inline]
    pub fn mode(&self) -> TableMode {
        self.mode
    }

    /// Number of currently allocated dense slots.
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Allocate (or reuse) a dense `0..N` `u32` slot for `name`.
    pub fn define_lang_string(&mut self, name: &str) -> u32 {
        self.define_lang_string_with_process(name, None)
    }

    /// Allocate (or reuse) a dense `0..N` `u32` slot for `name` with an optional explicit `process` override.
    pub fn define_lang_string_with_process(
        &mut self,
        name: &str,
        process_override: Option<bool>,
    ) -> u32 {
        let lower = name.to_ascii_lowercase();
        if let Some(&slot) = self.slot_by_lower.get(&lower) {
            if let Some(proc_flag) = process_override {
                self.slots[slot as usize].process = proc_flag;
            }
            return slot;
        }

        let builtin_id = BuiltinStringId::from_lang_string_name(name);
        let canonical_name = builtin_id
            .map(|id| id.lang_string_name())
            .unwrap_or(name);
        let process = process_override
            .unwrap_or_else(|| builtin_id.is_none_or(BuiltinStringId::is_processed));
        let is_license = builtin_id == Some(BuiltinStringId::LicenseData);

        self.alloc_slot(canonical_name, builtin_id, process, is_license)
    }

    /// Allocate (or reuse) a dense `0..N` `u32` slot for a built-in [`BuiltinStringId`].
    pub fn define_inner_lang_string(&mut self, id: BuiltinStringId) -> u32 {
        self.define_lang_string_with_process(id.lang_string_name(), Some(id.is_processed()))
    }

    /// Allocate (or reuse) a dense `0..N` `u32` slot for a runtime [`UiStringId`].
    pub fn define_ui_string(&mut self, id: UiStringId) -> u32 {
        self.define_inner_lang_string(BuiltinStringId::from_ui_string_id(id))
    }

    /// Allocate dense slots for all 93 runtime [`UiStringId`] entries.
    pub fn define_all_ui_strings(&mut self) {
        for ui_id in UiStringId::ALL {
            self.define_ui_string(ui_id);
        }
    }

    /// Allocate dense slots for every user-defined `LangString` and `LicenseLangString` in `catalog`.
    pub fn define_all_user_strings(&mut self, catalog: &LanguageCatalog) {
        for entry in catalog.lang_strings().values() {
            let lower = entry.name.to_ascii_lowercase();
            if let Some(&slot) = self.slot_by_lower.get(&lower) {
                self.slots[slot as usize].process = entry.process;
                self.slots[slot as usize].is_license = entry.is_license;
            } else {
                let builtin_id = BuiltinStringId::from_lang_string_name(&entry.name);
                self.alloc_slot(&entry.name, builtin_id, entry.process, entry.is_license);
            }
        }
    }

    /// Look up the dense `u32` slot index of `name` if already allocated.
    pub fn slot_of(&self, name: &str) -> Option<u32> {
        self.slot_by_lower.get(&name.to_ascii_lowercase()).copied()
    }

    /// Finalize dense `0..N` manifest language tables against `catalog`:
    /// - Runs fixed-point discovery of transitive `$(...)` references across all languages
    /// - Preserves `LicenseLangString` `process = false` semantics
    /// - Detects recursive `$(...)` cycles via DFS per language
    /// - Computes `dlg_offset` values (`0`, `100`, `200`, ...) for custom-font / RTL languages
    /// - Populates `builtin_slots: [Option<u32>; UI_STRING_COUNT]`
    /// - Emits languages in natural registration order ready for [`rsis_core::vm::RsisManifest`]
    pub fn plan_manifest_languages(
        mut self,
        catalog: &LanguageCatalog,
    ) -> Result<PlannedManifestLanguages, LangError> {
        let effective_langs = catalog.effective_languages();
        let num_langs = effective_langs.len();
        let policy = catalog.missing_translation_policy();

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
        let mut per_lang_strings: Vec<Vec<String>> =
            vec![vec![String::new(); self.slots.len()]; num_langs];
        let mut resolved_slots: Vec<bool> = vec![false; self.slots.len()];
        let mut warnings: Vec<LangWarning> = Vec::new();
        let mut undefined_warned: HashSet<String> = HashSet::new();
        let mut progress = true;

        while progress {
            progress = false;
            let current_len = self.slots.len();
            for lang_strings in &mut per_lang_strings {
                if lang_strings.len() < current_len {
                    lang_strings.resize(current_len, String::new());
                }
            }
            if resolved_slots.len() < current_len {
                resolved_slots.resize(current_len, false);
            }

            for slot_idx in 0..current_len {
                if resolved_slots[slot_idx] {
                    continue;
                }

                resolved_slots[slot_idx] = true;
                progress = true;

                let slot_name = self.slots[slot_idx].name.clone();
                let should_process = self.slots[slot_idx].process;

                let mut newly_discovered: Vec<String> = Vec::new();

                for (lang_idx, spec) in effective_langs.iter().enumerate() {
                    let resolved = catalog.resolve_lang_string_with_langs(
                        &slot_name,
                        spec.lang_id,
                        &effective_langs,
                        policy,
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

                    per_lang_strings[lang_idx][slot_idx] = resolved.value;
                }

                for ref_name in newly_discovered {
                    let lower = ref_name.to_ascii_lowercase();
                    if !self.slot_by_lower.contains_key(&lower) {
                        let builtin_id = BuiltinStringId::from_lang_string_name(&ref_name);
                        let user_entry = catalog.get_lang_string(&ref_name);
                        let canonical = builtin_id
                            .map(|id| id.lang_string_name())
                            .or_else(|| user_entry.map(|e| e.name.as_str()))
                            .unwrap_or(ref_name.as_str());
                        let is_license = builtin_id == Some(BuiltinStringId::LicenseData)
                            || user_entry.is_some_and(|e| e.is_license);
                        let process = if let Some(id) = builtin_id {
                            id.is_processed()
                        } else if let Some(e) = user_entry {
                            e.process
                        } else {
                            true
                        };
                        self.alloc_slot(canonical, builtin_id, process, is_license);
                        progress = true;
                    }
                }
            }
        }

        // Cycle detection per language across all allocated slots.
        for (lang_idx, spec) in effective_langs.iter().enumerate() {
            self.check_cycles_for_language(spec.lang_id, &per_lang_strings[lang_idx])?;
        }

        // Build dense UiStringId -> Option<u32> slot lookup table.
        let mut builtin_slots = [None; UI_STRING_COUNT];
        for slot in &self.slots {
            if let Some(ui_id) = slot.builtin_id.and_then(BuiltinStringId::to_ui_string_id) {
                builtin_slots[ui_id.as_index()] = Some(slot.slot);
            }
        }

        // Compute per-language `dlg_offset` (`0`, `100`, `200`, ...) in natural registration order.
        let mut cur_offset: i32 = if num_langs == 1 { 0 } else { 100 };
        let has_global_font = catalog.global_font().is_some();

        let mut languages = Vec::with_capacity(num_langs);
        for (lang_idx, spec) in effective_langs.into_iter().enumerate() {
            let needs_custom_dialogs = (spec.font_name.is_some() && !has_global_font) || spec.rtl;
            let dlg_offset = if needs_custom_dialogs {
                let offset = cur_offset;
                cur_offset += 100;
                offset
            } else {
                0
            };

            languages.push(PlannedLanguage {
                lang_id: spec.lang_id,
                name: spec.name,
                codepage: spec.codepage,
                font_name: spec.font_name,
                font_size: spec.font_size.and_then(|sz| u16::try_from(sz).ok()),
                rtl: spec.rtl,
                dlg_offset,
                strings: std::mem::take(&mut per_lang_strings[lang_idx]),
                builtin_slots,
            });
        }

        Ok(PlannedManifestLanguages {
            mode: self.mode,
            slots: self.slots,
            builtin_slots,
            languages,
            warnings,
            slot_index_cache: SlotIndexCache::default(),
        })
    }

    fn alloc_slot(
        &mut self,
        name: &str,
        builtin_id: Option<BuiltinStringId>,
        process: bool,
        is_license: bool,
    ) -> u32 {
        let slot = self.slots.len() as u32;
        let info = LangSlotInfo {
            slot,
            name: name.to_string(),
            builtin_id,
            process,
            is_license,
        };
        self.slots.push(info);
        self.slot_by_lower.insert(name.to_ascii_lowercase(), slot);
        slot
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
        start: usize,
        lang_id: u16,
        strings: &[String],
        state: &mut [u8],
    ) -> Result<(), LangError> {
        let mut stack: Vec<(usize, std::vec::IntoIter<usize>)> = Vec::new();
        state[start] = 1;
        stack.push((start, self.cycle_neighbors(start, strings).into_iter()));

        while let Some((node, iter)) = stack.last_mut() {
            if let Some(target_slot) = iter.next() {
                match state[target_slot] {
                    1 => {
                        return Err(LangError::RecursiveLangString {
                            name: self.slots[target_slot].name.clone(),
                            lang_id,
                        });
                    }
                    0 => {
                        state[target_slot] = 1;
                        let neighbors = self.cycle_neighbors(target_slot, strings);
                        stack.push((target_slot, neighbors.into_iter()));
                    }
                    _ => {}
                }
            } else {
                state[*node] = 2;
                stack.pop();
            }
        }
        Ok(())
    }

    fn cycle_neighbors(&self, slot: usize, strings: &[String]) -> Vec<usize> {
        if !self.slots[slot].process {
            return Vec::new();
        }
        let Some(text) = strings.get(slot) else {
            return Vec::new();
        };
        extract_references(text)
            .into_iter()
            .filter_map(|ref_name| {
                self.slot_by_lower
                    .get(&ref_name.to_ascii_lowercase())
                    .map(|&s| s as usize)
            })
            .collect()
    }
}
