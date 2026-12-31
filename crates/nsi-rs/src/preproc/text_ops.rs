//! Preprocessor string and path operations: `!searchparse`, `!searchreplace`,
//! slash normalization, and zero-dependency case-insensitive wildcard matching.

use std::fs;
use std::path::{Path, PathBuf};

use crate::ascii_ci;
use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::{decode_bytes_with_default, split_physical_lines, CharsetSpec, LineParser};
use crate::preproc::{CheckedReadError, PreprocState, MAX_EXPAND_OUTPUT_BYTES};

impl PreprocState {
    /// Handle `!searchreplace` (`scriptpp.cpp:687`).
    pub fn handle_searchreplace(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let ignore_case = line.get_str(1).eq_ignore_ascii_case("/ignorecase");
        let off = usize::from(ignore_case);
        if line.num_tokens() != 5 + off {
            return Err(NsiError::preproc(
                span.clone(),
                "!searchreplace expects [/ignorecase] output source search replace",
            ));
        }

        let sym = line.get_str(1 + off);
        let src = line.get_str(2 + off);
        let search = line.get_str(3 + off);
        let replace = line.get_str(4 + off);

        if search.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!searchreplace: search string must not be empty",
            ));
        }

        let result = replace_bounded(src, search, replace, ignore_case, MAX_EXPAND_OUTPUT_BYTES)
            .map_err(|msg| NsiError::preproc(span.clone(), msg))?;

        self.defines.try_set(sym, result, span)?;
        Ok(())
    }

    /// Handle `!searchparse` (`scriptpp.cpp:726`).
    pub fn handle_searchparse(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut ignore_case = false;
        let mut no_errors = false;
        let mut is_file = false;
        let mut parm_offs = 1usize;

        while parm_offs < line.num_tokens() {
            let tok = line.get_str(parm_offs);
            if tok.eq_ignore_ascii_case("/ignorecase") {
                ignore_case = true;
                parm_offs += 1;
            } else if tok.eq_ignore_ascii_case("/noerrors") {
                no_errors = true;
                parm_offs += 1;
            } else if tok.eq_ignore_ascii_case("/file") {
                is_file = true;
                parm_offs += 1;
            } else {
                break;
            }
        }

        if parm_offs + 3 > line.num_tokens() {
            return Err(NsiError::preproc(
                span.clone(),
                "!searchparse: not enough parameters",
            ));
        }

        let source_arg = line.get_str(parm_offs);
        parm_offs += 1;
        let pattern_tokens: Vec<&str> = (parm_offs..line.num_tokens())
            .map(|i| line.get_str(i))
            .collect();

        let matched = if is_file {
            let path = resolve_path_ci_fallback(&self.resolve_path(source_arg));
            let bytes = match self.read_file_checked(&path, span, "!searchparse /file") {
                Ok(b) => b,
                Err(CheckedReadError::Policy(err)) => return Err(err),
                Err(_) => {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!searchparse /file: error opening \"{source_arg}\""),
                    ));
                }
            };
            let text = decode_bytes_with_default(&bytes, CharsetSpec::Auto, self.unicode_default, span)?;
            let logical_lines = join_continued_lines(&text);

            let mut best: Option<(usize, Vec<(String, String)>)> = None;
            let mut best_fail_delim = 0usize;
            let mut found_all = false;

            for logical in logical_lines {
                let res = search_parse_single(&logical, &pattern_tokens, ignore_case);
                if let Some(fail_delim) = res.failed_delim_idx {
                    if fail_delim > best_fail_delim {
                        best_fail_delim = fail_delim;
                    }
                    if res.matched_slots > 0
                        && best
                            .as_ref()
                            .is_none_or(|(best_slots, _)| res.matched_slots > *best_slots)
                    {
                        best = Some((res.matched_slots, res.pairs));
                    }
                } else {
                    best = Some((res.matched_slots, res.pairs));
                    found_all = true;
                    break;
                }
            }

            if !found_all && !no_errors {
                let tok_str = pattern_tokens
                    .get(best_fail_delim * 2)
                    .copied()
                    .unwrap_or("");
                let prefix = if best_fail_delim == 0 {
                    "starting "
                } else {
                    ""
                };
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!searchparse: {prefix}string \"{tok_str}\" not found in file"),
                ));
            }
            best.map(|(_, pairs)| pairs).unwrap_or_default()
        } else {
            let res = search_parse_single(source_arg, &pattern_tokens, ignore_case);
            if let Some(fail_delim) = res.failed_delim_idx {
                if !no_errors {
                    let tok_str = pattern_tokens.get(fail_delim * 2).copied().unwrap_or("");
                    let prefix = if fail_delim == 0 { "starting " } else { "" };
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!searchparse: {prefix}string \"{tok_str}\" not found"),
                    ));
                }
            }
            res.pairs
        };

        for (k, v) in matched {
            self.defines.try_set(k, v, span)?;
        }
        Ok(())
    }
}

/// Normalize NSIS path separators for the host OS.
pub fn normalize_slashes(raw: &str) -> String {
    #[cfg(windows)]
    {
        raw.replace('/', "\\")
    }
    #[cfg(not(windows))]
    {
        raw.replace('\\', "/")
    }
}

/// Resolve a filesystem path with case-insensitive component fallback on case-sensitive
/// platforms (Linux/macOS). On Windows, returns `path` unchanged.
pub fn resolve_path_ci_fallback(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        if path.exists() {
            return path.to_path_buf();
        }
        resolve_path_ci_components(path).unwrap_or_else(|| path.to_path_buf())
    }
}

#[cfg(not(windows))]
fn resolve_path_ci_components(path: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let mut acc = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::RootDir => acc.push(Component::RootDir.as_os_str()),
            Component::CurDir => {
                if acc.as_os_str().is_empty() {
                    acc.push(".");
                }
            }
            Component::ParentDir => acc.push(".."),
            Component::Normal(name) => {
                let direct = acc.join(name);
                if direct.exists() {
                    acc = direct;
                    continue;
                }
                let target = name.to_str()?;
                let dir_to_scan = if acc.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    acc.as_path()
                };
                let entries = fs::read_dir(dir_to_scan).ok()?;
                let mut matches: Vec<String> = entries
                    .flatten()
                    .filter_map(|e| e.file_name().to_str().map(str::to_owned))
                    .filter(|n| n.eq_ignore_ascii_case(target))
                    .collect();
                if matches.is_empty() {
                    return None;
                }
                matches.sort_by(|a, b| {
                    a.to_ascii_lowercase()
                        .cmp(&b.to_ascii_lowercase())
                        .then_with(|| a.cmp(b))
                });
                acc.push(&matches[0]);
            }
        }
    }
    Some(acc)
}

pub(super) fn match_files_in_path(path: &Path) -> Vec<PathBuf> {
    let path_str = path.to_string_lossy();
    if !path_str.contains(['*', '?']) {
        let candidate = resolve_path_ci_fallback(path);
        return if candidate.is_file() {
            vec![candidate]
        } else {
            Vec::new()
        };
    }

    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let resolved_dir = resolve_path_ci_fallback(dir);
    let Some(spec) = path.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&resolved_dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| ascii_ci::wildcard_match_ci(spec, n))
        })
        .collect();
    out.sort_by(|a, b| {
        let an = a.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let bn = b.file_name().and_then(|s| s.to_str()).unwrap_or("");
        an.to_ascii_lowercase()
            .cmp(&bn.to_ascii_lowercase())
            .then_with(|| an.cmp(bn))
    });
    out
}

fn replace_bounded(
    src: &str,
    search: &str,
    replace: &str,
    ignore_case: bool,
    max_bytes: usize,
) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(src.len().min(max_bytes));
    let src_bytes = src.as_bytes();
    let search_len = search.len();
    let mut i = 0;

    while i < src_bytes.len() {
        let matched = if i + search_len <= src_bytes.len() && src.is_char_boundary(i + search_len) {
            if ignore_case {
                src[i..i + search_len].eq_ignore_ascii_case(search)
            } else {
                &src[i..i + search_len] == search
            }
        } else {
            false
        };
        if matched {
            if out.len().saturating_add(replace.len()) > max_bytes {
                return Err(format!(
                    "!searchreplace output exceeded maximum size ({max_bytes} bytes)"
                ));
            }
            out.push_str(replace);
            i += search_len;
        } else {
            let ch = src[i..].chars().next().unwrap();
            if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                return Err(format!(
                    "!searchreplace output exceeded maximum size ({max_bytes} bytes)"
                ));
            }
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

fn join_continued_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for line in split_physical_lines(text) {
        if let Some(prefix) = line.strip_suffix('\\') {
            cur.push_str(prefix);
        } else if !cur.is_empty() {
            cur.push_str(line);
            out.push(std::mem::take(&mut cur));
        } else if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct SearchParseResult {
    pairs: Vec<(String, String)>,
    /// Number of capture slots populated (counting skipped `""` slots too).
    matched_slots: usize,
    /// `None` when every delimiter matched; `Some(delim_idx)` on first missing delimiter.
    failed_delim_idx: Option<usize>,
}

/// Faithful port of `CEXEBuild::searchParseString` (`scriptpp.cpp:838-878`).
///
/// Captures any pending `def_out` BEFORE checking whether the terminating delimiter matched
/// (so `/noerrors` assigns the remainder into the tail variable), and counts empty `""`
/// capture slots accurately via `matched_slots` and `failed_delim_idx`.
fn search_parse_single(source: &str, tokens: &[&str], ignore_case: bool) -> SearchParseResult {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut matched_slots = 0usize;
    let mut pos = 0usize;
    let mut idx = 0usize;
    let mut delim_idx = 0usize;
    let mut def_out: Option<&str> = None;
    let mut src_start: Option<usize> = None;

    loop {
        let tok = tokens.get(idx).copied().unwrap_or("");
        let past_end = idx >= tokens.len();
        idx += 1;

        let found_pos = if tok.is_empty() {
            None
        } else {
            find_substr(source, pos, tok, ignore_case)
        };

        // Always commit any pending capture slot (even when `tok` wasn't found, matching
        // `scriptpp.cpp:857-864` where `source_string` ran to NUL so tail captures remainder).
        if let Some(start) = src_start {
            let end = found_pos.unwrap_or(source.len());
            if let Some(def) = def_out {
                if !def.is_empty() {
                    pairs.push((def.to_string(), source[start..end].to_string()));
                }
            }
            matched_slots += 1;
        }

        if tok.is_empty() && past_end {
            return SearchParseResult {
                pairs,
                matched_slots,
                failed_delim_idx: None,
            };
        }

        if !tok.is_empty() {
            if let Some(found) = found_pos {
                pos = found + tok.len();
            } else {
                return SearchParseResult {
                    pairs,
                    matched_slots,
                    failed_delim_idx: Some(delim_idx),
                };
            }
        }

        delim_idx += 1;
        let next_def = tokens.get(idx).copied().unwrap_or("");
        idx += 1;
        def_out = if next_def.is_empty() {
            None
        } else {
            Some(next_def)
        };
        src_start = Some(pos);
    }
}

fn find_substr(haystack: &str, start: usize, needle: &str, ignore_case: bool) -> Option<usize> {
    if !ignore_case {
        return haystack[start..].find(needle).map(|rel| start + rel);
    }
    let needle_len = needle.len();
    let mut i = start;
    while i + needle_len <= haystack.len() {
        if haystack.is_char_boundary(i + needle_len)
            && haystack[i..i + needle_len].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
        let ch = haystack[i..].chars().next()?;
        i += ch.len_utf8();
    }
    None
}
