//! Recursive `$(Name)` / `$(^Internal)` reference expansion and `^Branding` formatting.

use crate::lang::error::{LangError, LangWarning};
use crate::lang::nlf_id::BuiltinStringId;
use crate::lang::LanguageSpec;

use super::{ExpandedString, LanguageCatalog, MissingTranslationPolicy};

const MAX_LANG_EXPAND_DEPTH: usize = 64;
const MAX_LANG_EXPAND_STEPS: usize = 10_000;
const MAX_LANG_EXPAND_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct LangExpandBudget {
    depth: usize,
    steps: usize,
    bytes: usize,
}

impl LangExpandBudget {
    fn step(&mut self, name: &str, lang_id: u16) -> Result<(), LangError> {
        self.steps += 1;
        if self.steps > MAX_LANG_EXPAND_STEPS {
            return Err(LangError::ExpansionLimitExceeded {
                name: name.to_string(),
                lang_id,
                reason: format!("exceeded maximum reference substitutions ({MAX_LANG_EXPAND_STEPS})"),
            });
        }
        Ok(())
    }

    fn push_str(
        &mut self,
        out: &mut String,
        s: &str,
        name: &str,
        lang_id: u16,
    ) -> Result<(), LangError> {
        self.bytes = self.bytes.saturating_add(s.len());
        if self.bytes > MAX_LANG_EXPAND_BYTES {
            return Err(LangError::ExpansionLimitExceeded {
                name: name.to_string(),
                lang_id,
                reason: format!("exceeded maximum expanded size ({MAX_LANG_EXPAND_BYTES} bytes)"),
            });
        }
        out.push_str(s);
        Ok(())
    }
}

impl LanguageCatalog {
    /// Recursively expand all `$(Name)` and `$(^Internal)` references in `text` for `lang_id`.
    ///
    /// Honors `$$` escaping, respects `self.missing_translation_policy()`, collects
    /// non-fatal `LangWarning`s, and returns `Err(LangError::RecursiveLangString)` on cycles.
    pub fn expand_references(
        &self,
        text: &str,
        lang_id: u16,
    ) -> Result<ExpandedString, LangError> {
        let effective_langs = self.effective_languages();
        let mut warnings = Vec::new();
        let mut stack = Vec::new();
        let mut budget = LangExpandBudget::default();
        let expanded = self.expand_rec(
            text,
            lang_id,
            &effective_langs,
            self.missing_translation_policy(),
            &mut stack,
            &mut warnings,
            &mut budget,
            "<root>",
        )?;
        Ok(ExpandedString {
            text: expanded,
            warnings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_rec(
        &self,
        text: &str,
        lang_id: u16,
        effective_langs: &[LanguageSpec],
        policy: MissingTranslationPolicy,
        stack: &mut Vec<String>,
        warnings: &mut Vec<LangWarning>,
        budget: &mut LangExpandBudget,
        current_name: &str,
    ) -> Result<String, LangError> {
        if budget.depth >= MAX_LANG_EXPAND_DEPTH {
            return Err(LangError::ExpansionLimitExceeded {
                name: current_name.to_string(),
                lang_id,
                reason: format!("exceeded maximum nesting depth ({MAX_LANG_EXPAND_DEPTH})"),
            });
        }
        budget.depth += 1;
        let mut out = String::with_capacity(text.len());
        let res = scan_lang_refs(text, |chunk| match chunk {
            LangRefChunk::Literal(lit) => budget.push_str(&mut out, lit, current_name, lang_id),
            LangRefChunk::EscapedDollar => budget.push_str(&mut out, "$$", current_name, lang_id),
            LangRefChunk::Reference(ref_name) => {
                budget.step(ref_name, lang_id)?;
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
                    policy,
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
                        policy,
                        stack,
                        warnings,
                        budget,
                        ref_name,
                    );
                    stack.pop();
                    out.push_str(&nested?);
                } else {
                    budget.push_str(&mut out, &resolved.value, ref_name, lang_id)?;
                }
                Ok(())
            }
        });
        budget.depth -= 1;
        res?;
        Ok(out)
    }

    fn should_process_name(&self, name: &str) -> bool {
        if let Some(id) = BuiltinStringId::from_lang_string_name(name) {
            return id.is_processed();
        }
        if let Some(entry) = self.get_lang_string(name) {
            return entry.process;
        }
        true
    }
}

/// Format the `^Branding` template (e.g., `"RSIS Installer %s"`) by replacing the first `%s`
/// with `version`. Upstream `.nlf` default branding templates are normalized to RSIS branding
/// so installers built from third-party `.nlf` packs carry clean RSIS branding by default.
pub(super) fn format_branding(template: &str, version: &str) -> String {
    let normalized = if template.eq_ignore_ascii_case(concat!("Null", "soft Install System %s")) {
        "RSIS Installer %s"
    } else {
        template
    };
    if let Some(pos) = normalized.find("%s") {
        let mut out = String::with_capacity(normalized.len() - 2 + version.len());
        out.push_str(&normalized[..pos]);
        out.push_str(version);
        out.push_str(&normalized[pos + 2..]);
        out
    } else {
        normalized.to_string()
    }
}

enum LangRefChunk<'a> {
    Literal(&'a str),
    EscapedDollar,
    Reference(&'a str),
}

/// Unified zero-copy scanner for `$$` escapes and `$(Name)` / `$(^Internal)` references.
fn scan_lang_refs<'a, E>(
    text: &'a str,
    mut on_chunk: impl FnMut(LangRefChunk<'a>) -> Result<(), E>,
) -> Result<(), E> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut literal_start = 0usize;
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'$' && i + 1 < len {
            let next = bytes[i + 1];
            if next == b'$' {
                if i > literal_start {
                    on_chunk(LangRefChunk::Literal(&text[literal_start..i]))?;
                }
                on_chunk(LangRefChunk::EscapedDollar)?;
                i += 2;
                literal_start = i;
                continue;
            }
            if next == b'(' {
                if let Some(rel_close) = text[i + 2..].find(')') {
                    let ref_name = &text[i + 2..i + 2 + rel_close];
                    if !ref_name.is_empty() {
                        if i > literal_start {
                            on_chunk(LangRefChunk::Literal(&text[literal_start..i]))?;
                        }
                        on_chunk(LangRefChunk::Reference(ref_name))?;
                        i = i + 2 + rel_close + 1;
                        literal_start = i;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    if literal_start < len {
        on_chunk(LangRefChunk::Literal(&text[literal_start..len]))?;
    }
    Ok(())
}

/// Extract all `$(Name)` / `$(^Internal)` LangString reference names from `text`,
/// respecting `$$` escaping.
pub fn extract_references(text: &str) -> Vec<String> {
    let mut refs = Vec::new();
    let _ = scan_lang_refs::<std::convert::Infallible>(text, |chunk| {
        if let LangRefChunk::Reference(name) = chunk {
            refs.push(name.to_string());
        }
        Ok(())
    });
    refs
}

/// If `text` consists solely of a single `$(Name)` reference, returns `Some("Name")`.
pub fn parse_direct_lang_ref(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("$(")?;
    let close = rest.find(')')?;
    if close + 1 == rest.len() && close > 0 {
        Some(&rest[..close])
    } else {
        None
    }
}
