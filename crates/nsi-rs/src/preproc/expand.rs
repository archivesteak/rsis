//! Symbol and environment expansion (`${VAR}`, `$%ENV%`, `$\r`/`$\n`/`$\t`, `${U+XXXX}`, `${__COUNTER__}`).

use std::borrow::Cow;
use std::collections::HashSet;

use crate::error::{NsiError, Result, SourceSpan};

use super::{PreprocState, MAX_EXPAND_DEPTH, MAX_EXPAND_OUTPUT_BYTES, MAX_EXPAND_STEPS};

impl PreprocState {
    /// Faithful port of `CEXEBuild::ps_addtoline` (`script.cpp:474-643`):
    /// - Converts `$\r`, `$\n`, `$\t` to `\r`, `\n`, `\t`
    /// - Expands `${VAR}` recursively (including nested `${A${B}}`), with cycle guard `hist`
    ///   and depth/step/output-byte budgets against DAG blowup
    /// - Handles dynamic symbols `${__COUNTER__}`, `${U+XXXX}`, `${\n}`, `${\r}`, `${\t}`, `${$}`
    /// - Expands `$%ENVVAR%` recursively with cycle guard
    pub fn expand_line(&mut self, input: &str) -> String {
        if !input.contains('$') {
            return input.to_string();
        }
        let mut out = String::with_capacity(input.len());
        let mut hist = HashSet::new();
        let mut budget = ExpandBudget::default();
        let _ = self.expand_into(input, &mut out, &mut hist, &mut budget);
        out
    }

    /// Fallible expansion used by the compiler so expansion-budget violations surface as errors.
    pub(crate) fn expand_line_checked<'a>(
        &mut self,
        input: &'a str,
        span: &SourceSpan,
    ) -> Result<Cow<'a, str>> {
        if !input.contains('$') {
            return Ok(Cow::Borrowed(input));
        }
        let mut out = String::with_capacity(input.len());
        let mut hist = HashSet::new();
        let mut budget = ExpandBudget::default();
        self.expand_into(input, &mut out, &mut hist, &mut budget)
            .map_err(|msg| NsiError::preproc(span.clone(), msg))?;
        Ok(Cow::Owned(out))
    }

    fn expand_into(
        &mut self,
        input: &str,
        out: &mut String,
        hist: &mut HashSet<String>,
        budget: &mut ExpandBudget,
    ) -> std::result::Result<(), String> {
        if budget.depth >= MAX_EXPAND_DEPTH {
            return Err(format!(
                "preprocessor expansion exceeded maximum nesting depth ({MAX_EXPAND_DEPTH})"
            ));
        }
        if !input.contains('$') {
            return budget.push_str(out, input);
        }
        budget.depth += 1;
        let res = self.expand_into_inner(input, out, hist, budget);
        budget.depth -= 1;
        res
    }

    fn expand_into_inner(
        &mut self,
        input: &str,
        out: &mut String,
        hist: &mut HashSet<String>,
        budget: &mut ExpandBudget,
    ) -> std::result::Result<(), String> {
        let bytes = input.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'\\' {
                    match bytes[i + 2] {
                        b'r' => {
                            budget.push_char(out, '\r')?;
                            i += 3;
                            continue;
                        }
                        b'n' => {
                            budget.push_char(out, '\n')?;
                            i += 3;
                            continue;
                        }
                        b't' => {
                            budget.push_char(out, '\t')?;
                            i += 3;
                            continue;
                        }
                        _ => {}
                    }
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    if let Some(close_idx) = find_matching_brace(input, i + 2) {
                        let inner_raw = &input[i + 2..close_idx];
                        if !inner_raw.is_empty() {
                            budget.step()?;
                            let mut defname = String::new();
                            self.expand_into(inner_raw, &mut defname, hist, budget)?;

                            let resolved = self.resolve_symbol_value(&defname);
                            let key = defname.to_ascii_lowercase();
                            if let Some(val) = resolved {
                                if !hist.contains(&key) {
                                    hist.insert(key.clone());
                                    let res = self.expand_into(&val, out, hist, budget);
                                    hist.remove(&key);
                                    res?;
                                    i = close_idx + 1;
                                    continue;
                                }
                            }
                        }
                    }
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                    if let Some(rel_end) = input[i + 2..].find('%') {
                        let close_idx = i + 2 + rel_end;
                        let inner_raw = &input[i + 2..close_idx];
                        if !inner_raw.is_empty() && self.allow_host_env {
                            budget.step()?;
                            let mut envname = String::new();
                            self.expand_into(inner_raw, &mut envname, hist, budget)?;
                            let key = format!("%{}", envname.to_ascii_lowercase());
                            if let Ok(val) = std::env::var(&envname) {
                                if !hist.contains(&key) {
                                    hist.insert(key.clone());
                                    let res = self.expand_into(&val, out, hist, budget);
                                    hist.remove(&key);
                                    res?;
                                    i = close_idx + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            let ch = input[i..].chars().next().unwrap();
            budget.push_char(out, ch)?;
            i += ch.len_utf8();
        }
        Ok(())
    }

    fn resolve_symbol_value(&mut self, name: &str) -> Option<String> {
        if let Some(val) = self.defines.get(name) {
            return Some(val.to_string());
        }
        if name.eq_ignore_ascii_case("__COUNTER__") {
            let v = self.counter;
            self.counter = self.counter.wrapping_add(1);
            return Some(v.to_string());
        }
        if let Some(hex) = name.strip_prefix("U+") {
            if !hex.is_empty()
                && !hex.starts_with(['+', '-', ' ', '\t'])
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                if let Ok(cp) = u32::from_str_radix(hex, 16) {
                    if cp != 0 {
                        // Reject surrogates and out-of-range scalars (leave `${U+...}` unexpanded).
                        if let Some(ch) = char::from_u32(cp) {
                            return Some(ch.to_string());
                        }
                    }
                }
            }
        }
        match name {
            "\\n" => Some("\n".to_string()),
            "\\r" => Some("\r".to_string()),
            "\\t" => Some("\t".to_string()),
            "$" => Some("$".to_string()),
            _ => None,
        }
    }
}

#[derive(Default)]
struct ExpandBudget {
    depth: usize,
    steps: usize,
    bytes: usize,
}

impl ExpandBudget {
    fn step(&mut self) -> std::result::Result<(), String> {
        self.steps += 1;
        if self.steps > MAX_EXPAND_STEPS {
            return Err(format!(
                "preprocessor expansion exceeded maximum substitution count ({MAX_EXPAND_STEPS})"
            ));
        }
        Ok(())
    }

    fn push_str(&mut self, out: &mut String, s: &str) -> std::result::Result<(), String> {
        self.bytes = self.bytes.saturating_add(s.len());
        if self.bytes > MAX_EXPAND_OUTPUT_BYTES {
            return Err(format!(
                "preprocessor expansion exceeded maximum output size ({MAX_EXPAND_OUTPUT_BYTES} bytes)"
            ));
        }
        out.push_str(s);
        Ok(())
    }

    fn push_char(&mut self, out: &mut String, ch: char) -> std::result::Result<(), String> {
        self.bytes = self.bytes.saturating_add(ch.len_utf8());
        if self.bytes > MAX_EXPAND_OUTPUT_BYTES {
            return Err(format!(
                "preprocessor expansion exceeded maximum output size ({MAX_EXPAND_OUTPUT_BYTES} bytes)"
            ));
        }
        out.push(ch);
        Ok(())
    }
}

/// Find the matching `}` for a `${` opening at `start - 2`, counting ONLY nested `${`
/// (matching `script.cpp:549`, so literal `{` inside a define name does not shift brace depth).
fn find_matching_brace(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'}' {
            if depth == 0 {
                return Some(i);
            }
            depth -= 1;
        }
        i += 1;
    }
    None
}
