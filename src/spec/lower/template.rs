//! Global symbol table (`GlobalTable`) and string template parsing (`parse_template`).

use std::collections::HashMap;

use nsi_rs::ir::variable::{BuiltinVar, INST_BASE_VARS_NUM};
use nsi_rs::lang::PlannedManifestLanguages;
use rsis_core::vm::{BuiltinId, KnownFolderId, StringTemplate, TemplatePart};

#[derive(Debug, Default)]
pub(super) struct GlobalTable {
    user_vars: Vec<String>,
    by_lower: HashMap<String, u16>,
}

impl GlobalTable {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn intern(&mut self, name: &str) -> u16 {
        let clean = name.strip_prefix('$').unwrap_or(name);
        if let Some(b) = BuiltinVar::from_name(clean) {
            return b.index();
        }
        let lower = clean.to_ascii_lowercase();
        if let Some(&slot) = self.by_lower.get(&lower) {
            return slot;
        }
        let slot = INST_BASE_VARS_NUM + self.user_vars.len() as u16;
        self.user_vars.push(clean.to_string());
        self.by_lower.insert(lower, slot);
        slot
    }

    pub(super) fn lookup(&self, name: &str) -> Option<u16> {
        let clean = name.strip_prefix('$').unwrap_or(name);
        if let Some(b) = BuiltinVar::from_name(clean) {
            return Some(b.index());
        }
        self.by_lower.get(&clean.to_ascii_lowercase()).copied()
    }

    pub(super) fn total_count(&self) -> u16 {
        INST_BASE_VARS_NUM + self.user_vars.len() as u16
    }

    /// Match the longest declared user variable name at the start of `rest`, requiring an
    /// identifier boundary after the match so declaring `APP` never hijacks `$APP_DIR`.
    fn longest_user_var_match(&self, rest: &str) -> Option<(usize, u16)> {
        let mut best: Option<(usize, u16)> = None;
        for (i, name) in self.user_vars.iter().enumerate() {
            let nlen = name.len();
            if nlen <= rest.len()
                && rest.is_char_boundary(nlen)
                && rest[..nlen].eq_ignore_ascii_case(name)
                && is_ident_boundary(&rest[nlen..])
                && best.is_none_or(|(blen, _)| nlen > blen)
            {
                best = Some((nlen, INST_BASE_VARS_NUM + i as u16));
            }
        }
        best
    }
}

#[inline]
fn is_ident_boundary(tail: &str) -> bool {
    match tail.as_bytes().first() {
        None => true,
        Some(&b) => !(b.is_ascii_alphanumeric() || b == b'_'),
    }
}

/// Map built-in global slot (`20..32`) to VM `BuiltinId`, if applicable.
pub(crate) const fn global_slot_to_builtin_id(slot: u16) -> Option<BuiltinId> {
    match slot {
        20 => Some(BuiltinId::CmdLine),
        21 => Some(BuiltinId::InstDir),
        22 => Some(BuiltinId::OutDir),
        23 => Some(BuiltinId::ExeDir),
        24 => Some(BuiltinId::Language),
        25 => Some(BuiltinId::TempDir),
        26 => Some(BuiltinId::PluginsDir),
        27 => Some(BuiltinId::ExePath),
        28 => Some(BuiltinId::ExeFile),
        29 => Some(BuiltinId::HwndParent),
        30 => Some(BuiltinId::ClickText),
        31 => Some(BuiltinId::OrigOutDir),
        _ => None,
    }
}

pub(super) fn parse_template(
    raw: &str,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
) -> StringTemplate {
    parse_template_with_warnings(raw, globals, planned, None)
}

pub(super) fn parse_template_with_warnings(
    raw: &str,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
    mut warnings: Option<&mut Vec<String>>,
) -> StringTemplate {
    let mut parts: Vec<TemplatePart> = Vec::new();
    let mut lit = String::new();
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    let flush_lit = |lit: &mut String, parts: &mut Vec<TemplatePart>| {
        if !lit.is_empty() {
            parts.push(TemplatePart::Literal(std::mem::take(lit)));
        }
    };

    while i < len {
        if bytes[i] == b'$' && i + 1 < len {
            let next = bytes[i + 1];
            // `$$` escape -> literal `$`
            if next == b'$' {
                lit.push('$');
                i += 2;
                continue;
            }
            // `$\r`, `$\n`, `$\t`
            if next == b'\\' && i + 2 < len {
                match bytes[i + 2] {
                    b'r' => {
                        lit.push('\r');
                        i += 3;
                        continue;
                    }
                    b'n' => {
                        lit.push('\n');
                        i += 3;
                        continue;
                    }
                    b't' => {
                        lit.push('\t');
                        i += 3;
                        continue;
                    }
                    _ => {}
                }
            }
            // `$(LangString)` reference
            if next == b'(' {
                if let Some(rel_close) = raw[i + 2..].find(')') {
                    let ref_name = &raw[i + 2..i + 2 + rel_close];
                    if let Some(slot) = planned.slot_index(ref_name) {
                        flush_lit(&mut lit, &mut parts);
                        parts.push(TemplatePart::LangStr(slot));
                        i = i + 2 + rel_close + 1;
                        continue;
                    } else if !ref_name.is_empty() && !ref_name.contains(char::is_whitespace) {
                        if let Some(w) = warnings.as_deref_mut() {
                            let msg = format!(
                                "unresolved template language string '$({ref_name})' left as literal text"
                            );
                            if !w.contains(&msg) {
                                w.push(msg);
                            }
                        }
                    }
                }
            }
            // `${VarName}` braced interpolation
            if next == b'{' {
                if let Some(rel_close) = raw[i + 2..].find('}') {
                    let name = &raw[i + 2..i + 2 + rel_close];
                    if let Some(kf) = KnownFolderId::from_nsis_name(name) {
                        flush_lit(&mut lit, &mut parts);
                        parts.push(TemplatePart::KnownFolder(kf));
                        i = i + 2 + rel_close + 1;
                        continue;
                    }
                    if let Some(slot) = globals.lookup(name) {
                        flush_lit(&mut lit, &mut parts);
                        parts.push(TemplatePart::Global(slot));
                        i = i + 2 + rel_close + 1;
                        continue;
                    }
                    if !name.is_empty() && !name.contains(char::is_whitespace) {
                        if let Some(w) = warnings.as_deref_mut() {
                            let msg = format!(
                                "unresolved template variable '${{{name}}}' left as literal text (declare it in `variables` or escape as '$${{{name}}}')"
                            );
                            if !w.contains(&msg) {
                                w.push(msg);
                            }
                        }
                    }
                }
            }
            // Unbraced `$NAME`: longest match among known folders, built-ins, and user globals
            let rest = &raw[i + 1..];
            if let Some((mlen, part)) = match_unbraced_token(rest, globals) {
                flush_lit(&mut lit, &mut parts);
                parts.push(part);
                i += 1 + mlen;
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        lit.push(ch);
        i += ch.len_utf8();
    }

    flush_lit(&mut lit, &mut parts);
    StringTemplate(parts)
}

fn match_unbraced_token(rest: &str, globals: &GlobalTable) -> Option<(usize, TemplatePart)> {
    let mut best_len = 0usize;
    let mut best_part: Option<TemplatePart> = None;

    // 1. KnownFolderId (check all 47 + PROGRAMDATA alias)
    if rest.len() >= 11
        && rest.is_char_boundary(11)
        && rest[..11].eq_ignore_ascii_case("PROGRAMDATA")
    {
        best_len = 11;
        best_part = Some(TemplatePart::KnownFolder(KnownFolderId::CommonProgramData));
    }
    for idx in 0..KnownFolderId::COUNT as u8 {
        if let Some(kf) = KnownFolderId::from_u8(idx) {
            let n = kf.nsis_name();
            if n.len() > best_len
                && n.len() <= rest.len()
                && rest.is_char_boundary(n.len())
                && rest[..n.len()].eq_ignore_ascii_case(n)
            {
                best_len = n.len();
                best_part = Some(TemplatePart::KnownFolder(kf));
            }
        }
    }

    // 2. BuiltinVar (all 32)
    for b in BuiltinVar::ALL {
        let n = b.name();
        if n.len() > best_len
            && n.len() <= rest.len()
            && rest.is_char_boundary(n.len())
            && rest[..n.len()].eq_ignore_ascii_case(n)
        {
            best_len = n.len();
            best_part = Some(TemplatePart::Global(b.index()));
        }
    }

    // 3. Declared user globals (with identifier-boundary guard)
    if let Some((ulen, slot)) = globals.longest_user_var_match(rest) {
        if ulen > best_len {
            best_len = ulen;
            best_part = Some(TemplatePart::Global(slot));
        }
    }

    best_part.map(|p| (best_len, p))
}
