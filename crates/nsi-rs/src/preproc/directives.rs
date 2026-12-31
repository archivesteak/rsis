//! Preprocessor directive handlers: `!define`, `!undef`, `!verbose`, `!pragma`, `!cd`,
//! `!addincludedir`, `!tempfile`, `!delfile`, `!appendfile`, `!appendmemfile`,
//! `!packhdr`, `!finalize`/`!uninstfinalize`, `!system`/`!execute`/`!makensis`.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::{
    decode_bytes_with_default, parse_int, split_physical_lines, CharsetSpec, LineParser,
};
use crate::ascii_ci::wildcard_match_ci;
use crate::preproc::fmt::{format_strftime_local, format_strftime_utc, try_format_intfmt};
use crate::preproc::text_ops::{normalize_slashes, resolve_path_ci_fallback};
use crate::preproc::{
    CheckedReadError, ExitCodeCmp, PackHdrSpec, PostBuildCmd, PreprocState, WarningAction,
    MAX_MEMFILE_BYTES, MAX_TOTAL_MEMFILE_BYTES,
};

static NEXT_TEMPFILE_ID: AtomicU64 = AtomicU64::new(1);

impl PreprocState {
    /// Handle `!define` (`scriptpp.cpp:923`).
    pub fn handle_define(&mut self, line: &mut LineParser, span: &SourceSpan) -> Result<()> {
        let mut dupe_mode: u8 = 0; // 0 = error on dupe, 1 = /ifndef, 2 = /redef
        let mut no_errors = false;

        loop {
            let tok = line.get_str(1);
            if tok.eq_ignore_ascii_case("/ifndef") {
                if dupe_mode != 0 {
                    return Err(NsiError::preproc(
                        span.clone(),
                        "!define: cannot combine or repeat /ifndef and /redef",
                    ));
                }
                dupe_mode = 1;
                line.eat_token();
            } else if tok.eq_ignore_ascii_case("/redef") {
                if dupe_mode != 0 {
                    return Err(NsiError::preproc(
                        span.clone(),
                        "!define: cannot combine or repeat /ifndef and /redef",
                    ));
                }
                dupe_mode = 2;
                line.eat_token();
            } else if tok.eq_ignore_ascii_case("/noerrors") {
                no_errors = true;
                line.eat_token();
            } else {
                break;
            }
        }

        let flag_or_name = line.get_str(1).to_string();
        if flag_or_name.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!define requires a symbol name",
            ));
        }

        let (sym_name, value) = if flag_or_name.eq_ignore_ascii_case("/date")
            || flag_or_name.eq_ignore_ascii_case("/utcdate")
        {
            if line.num_tokens() != 4 {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!define /date|/utcdate expects symbol and format",
                ));
            }
            let sym = line.get_str(2).to_string();
            let fmt = line.get_str(3);
            let formatted = if flag_or_name.eq_ignore_ascii_case("/utcdate") {
                format_strftime_utc(fmt, self.source_date_epoch)
            } else {
                format_strftime_local(fmt, self.source_date_epoch)
            };
            (sym, formatted)
        } else if flag_or_name.eq_ignore_ascii_case("/file")
            || flag_or_name.eq_ignore_ascii_case("/file_noerr")
            || flag_or_name.eq_ignore_ascii_case("/file_native")
        {
            if line.num_tokens() != 4 {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!define /file expects symbol and filename",
                ));
            }
            let sym = line.get_str(2).to_string();
            let filename = line.get_str(3);
            let path = resolve_path_ci_fallback(&self.resolve_path(filename));
            let allow_missing = no_errors || flag_or_name.eq_ignore_ascii_case("/file_noerr");
            let native_nl = flag_or_name.eq_ignore_ascii_case("/file_native");

            let content = match self.read_file_checked(&path, span, "!define /file") {
                Ok(bytes) => {
                    let decoded = decode_bytes_with_default(
                        &bytes,
                        CharsetSpec::Auto,
                        self.unicode_default,
                        span,
                    )?;
                    if native_nl {
                        decoded
                    } else {
                        split_physical_lines(&decoded).join("\n")
                    }
                }
                Err(CheckedReadError::Policy(err)) => return Err(err),
                Err(_) if allow_missing => String::new(),
                Err(_) => {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!define {flag_or_name}: file not found (\"{filename}\")"),
                    ));
                }
            };
            (sym, content)
        } else if flag_or_name.eq_ignore_ascii_case("/math") {
            let tc = line.num_tokens();
            if tc != 5 && tc != 6 {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!define /math expects symbol val1 op [val2]",
                ));
            }
            let sym = line.get_str(2).to_string();
            let v1 = parse_int(line.get_str(3)).unwrap_or(0);
            let op = line.get_str(4);
            let v2 = if tc == 6 {
                parse_int(line.get_str(5)).unwrap_or(0)
            } else {
                0
            };

            let (result_str, is_unary) = match op {
                "+" => (v1.wrapping_add(v2).to_string(), false),
                "-" => (v1.wrapping_sub(v2).to_string(), false),
                "*" => (v1.wrapping_mul(v2).to_string(), false),
                "&" => ((v1 & v2).to_string(), false),
                "|" => ((v1 | v2).to_string(), false),
                "^" => ((v1 ^ v2).to_string(), false),
                "~" => ((!v1).to_string(), true),
                "!" => (i32::from(v1 == 0).to_string(), true),
                "&&" => (i32::from(v1 != 0 && v2 != 0).to_string(), false),
                "||" => (i32::from(v1 != 0 || v2 != 0).to_string(), false),
                "<<" | "<<<" => (v1.wrapping_shl(v2 as u32).to_string(), false),
                ">>" => (v1.wrapping_shr(v2 as u32).to_string(), false),
                ">>>" => (((v1 as u32).wrapping_shr(v2 as u32)).to_string(), false),
                "/" => {
                    if v2 == 0 {
                        return Err(NsiError::preproc(
                            span.clone(),
                            format!("!define /math: division by zero ({v1} / 0)"),
                        ));
                    }
                    (v1.wrapping_div(v2).to_string(), false)
                }
                "%" => {
                    if v2 == 0 {
                        return Err(NsiError::preproc(
                            span.clone(),
                            format!("!define /math: division by zero ({v1} % 0)"),
                        ));
                    }
                    (v1.wrapping_rem(v2).to_string(), false)
                }
                other => {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!define /math: unknown operator '{other}'"),
                    ));
                }
            };

            if (is_unary && tc != 5) || (!is_unary && tc != 6) {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!define /math: wrong number of operands for '{op}'"),
                ));
            }
            (sym, result_str)
        } else if flag_or_name.eq_ignore_ascii_case("/intfmt") {
            if line.num_tokens() != 5 {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!define /intfmt expects symbol fmt value",
                ));
            }
            let sym = line.get_str(2).to_string();
            let fmt = line.get_str(3);
            let val = parse_int(line.get_str(4)).unwrap_or(0);
            let formatted = try_format_intfmt(fmt, val)
                .map_err(|msg| NsiError::preproc(span.clone(), msg))?;
            (sym, formatted)
        } else {
            if line.num_tokens() >= 4 {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!(
                        "!define expects 1..=2 parameters, got {}",
                        line.num_tokens().saturating_sub(1)
                    ),
                ));
            }
            let val = if line.num_tokens() >= 3 {
                line.get_str(2).to_string()
            } else {
                String::new()
            };
            (flag_or_name, val)
        };

        if dupe_mode == 2 {
            self.defines.try_set(sym_name, value, span)?;
            return Ok(());
        }
        if !self.defines.try_add(sym_name.clone(), value, span)? {
            if dupe_mode == 1 || no_errors {
                return Ok(());
            }
            return Err(NsiError::preproc(
                span.clone(),
                format!("!define: \"{sym_name}\" already defined"),
            ));
        }
        Ok(())
    }

    /// Handle `!undef [/noerrors] sym [...]` (`scriptpp.cpp:1080`).
    pub fn handle_undef(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut no_err = false;
        let mut stop_switch = false;
        let mut handled = 0usize;

        for ti in 1..line.num_tokens() {
            let name = line.get_str(ti);
            if !stop_switch && name.eq_ignore_ascii_case("/noerrors") {
                no_err = true;
                continue;
            }
            stop_switch = true;
            handled += 1;
            if !self.defines.remove(name) && !no_err {
                self.emit_warning(
                    Some(6000),
                    format!("!undef: \"{name}\" not defined"),
                    Some(span.clone()),
                )?;
            }
        }
        if handled == 0 {
            return Err(NsiError::preproc(
                span.clone(),
                "!undef requires at least one symbol name",
            ));
        }
        Ok(())
    }

    /// Handle `!verbose <level|push|pop> [...]` (`scriptpp.cpp:880`).
    pub fn handle_verbose(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        for argi in 1..line.num_tokens() {
            let tok = line.get_str(argi);
            if tok.eq_ignore_ascii_case("push") {
                self.verbose_stack.push(self.verbosity);
            } else if tok.eq_ignore_ascii_case("pop") {
                if let Some(prev) = self.verbose_stack.pop() {
                    self.verbosity = prev;
                } else {
                    self.emit_warning(
                        Some(6011),
                        "!verbose: Pop failed, stack is empty",
                        Some(span.clone()),
                    )?;
                }
            } else if let Some(v) = parse_int(tok) {
                if !(0..=4).contains(&v) {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!verbose: invalid verbose level {v} (expected 0..=4)"),
                    ));
                }
                self.verbosity = v;
            } else {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!verbose: invalid verbose level \"{tok}\""),
                ));
            }
        }
        Ok(())
    }

    /// Handle `!pragma` (`script.cpp:2508`).
    pub fn handle_pragma(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let sub = line.get_str(1);
        if sub.eq_ignore_ascii_case("warning") {
            let action = line.get_str(2);
            if action.eq_ignore_ascii_case("push") {
                self.warning_policy_stack.push(self.warning_policy.clone());
            } else if action.eq_ignore_ascii_case("pop") {
                if let Some(prev) = self.warning_policy_stack.pop() {
                    self.warning_policy = prev;
                } else {
                    self.emit_warning(
                        Some(6011),
                        "!pragma warning: Pop failed, stack is empty",
                        Some(span.clone()),
                    )?;
                }
            } else {
                let act = if action.eq_ignore_ascii_case("disable") {
                    Some(WarningAction::Disable)
                } else if action.eq_ignore_ascii_case("enable")
                    || action.eq_ignore_ascii_case("warning")
                {
                    Some(WarningAction::Enable)
                } else if action.eq_ignore_ascii_case("default") {
                    Some(WarningAction::Default)
                } else if action.eq_ignore_ascii_case("error") {
                    Some(WarningAction::Error)
                } else {
                    None
                };

                if let Some(act) = act {
                    if line.num_tokens() <= 3 {
                        self.emit_warning(
                            None,
                            format!("!pragma warning {action}: missing warning code or 'all'"),
                            Some(span.clone()),
                        )?;
                    } else {
                        for ti in 3..line.num_tokens() {
                            let target = line.get_str(ti);
                            if target.eq_ignore_ascii_case("all") {
                                self.warning_policy.default_action = Some(act);
                                self.warning_policy.per_code.clear();
                            } else if let Some(code) = parse_int(target).filter(|&c| c >= 0) {
                                self.warning_policy.per_code.insert(code as u32, act);
                            } else {
                                self.emit_warning(
                                    None,
                                    format!("!pragma warning {action}: invalid warning code '{target}'"),
                                    Some(span.clone()),
                                )?;
                            }
                        }
                    }
                } else {
                    self.emit_warning(
                        None,
                        format!("!pragma warning: unknown action '{action}'"),
                        Some(span.clone()),
                    )?;
                }
            }
        } else if sub.eq_ignore_ascii_case("verifyloadimage")
            || sub.eq_ignore_ascii_case("verifychm")
            || sub.eq_ignore_ascii_case("internal")
        {
            // Recognized NSIS internal pragmas (e.g., MUI2 `verifyloadimage`) — safe no-op.
        } else {
            self.emit_warning(
                None,
                format!("unknown pragma '{sub}'"),
                Some(span.clone()),
            )?;
        }
        Ok(())
    }

    /// Handle `!addincludedir dir`.
    pub fn handle_addincludedir(&mut self, dir: &str) {
        let resolved = resolve_path_ci_fallback(&self.resolve_path(dir));
        self.include_dirs.push(resolved);
    }

    /// Handle `!cd dir` by updating the virtual `cwd` (never mutating process-global cwd!).
    pub fn handle_cd(&mut self, dir: &str, span: &SourceSpan) -> Result<()> {
        if dir.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!cd: directory cannot be empty",
            ));
        }
        let target = resolve_path_ci_fallback(&self.resolve_path(dir));
        if self.is_read_restricted() {
            self.check_read_path_allowed(&target, span, "!cd")?;
        }
        if !target.is_dir() {
            return Err(NsiError::preproc(
                span.clone(),
                format!("!cd: error changing to \"{}\"", target.display()),
            ));
        }
        self.cwd = fs::canonicalize(&target).unwrap_or(target);
        Ok(())
    }

    /// Handle `!tempfile symbol` (`scriptpp.cpp:464`) using atomic `create_new(true)` + process-wide counter.
    pub fn handle_tempfile(&mut self, symbol: &str, span: &SourceSpan) -> Result<()> {
        self.ensure_unsafe_allowed(span, "!tempfile")?;
        if self.defines.contains(symbol) {
            return Err(NsiError::preproc(
                span.clone(),
                format!("!tempfile: \"{symbol}\" already defined"),
            ));
        }

        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let mut created_path: Option<PathBuf> = None;

        for _ in 0..1024 {
            let seq = NEXT_TEMPFILE_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = tmp_dir.join(format!("rsis_nsi_{pid}_{seq}.tmp"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(_) => {
                    created_path = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(NsiError::Io {
                        path: candidate,
                        source,
                    });
                }
            }
        }

        let path = created_path.ok_or_else(|| {
            NsiError::preproc(
                span.clone(),
                "!tempfile: unable to allocate unique temporary filename",
            )
        })?;
        let path_str = path.to_string_lossy().into_owned();
        if !self.defines.add(symbol, path_str) {
            let _ = fs::remove_file(&path);
            return Err(NsiError::preproc(
                span.clone(),
                format!("!tempfile: \"{symbol}\" already defined"),
            ));
        }
        self.temp_files.push(path);
        Ok(())
    }

    /// Handle `!delfile [/nonfatal] file` (`scriptpp.cpp:483`).
    pub fn handle_delfile(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        self.ensure_unsafe_allowed(span, "!delfile")?;
        let mut fatal = true;
        let mut idx = 1usize;
        if line.num_tokens() == 3 {
            if line.get_str(1).eq_ignore_ascii_case("/nonfatal") {
                fatal = false;
                idx = 2;
            } else {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!delfile: invalid option '{}'", line.get_str(1)),
                ));
            }
        }
        let pattern = line.get_str(idx);
        let resolved = self.resolve_path(pattern);

        let mut matched = 0usize;
        if !pattern.contains(['*', '?']) {
            let resolved = resolve_path_ci_fallback(&resolved);
            if resolved.is_file() {
                matched = 1;
                match fs::remove_file(&resolved) {
                    Ok(()) => self.untrack_temp_file(&resolved),
                    Err(err) => {
                        let msg = format!(
                            "!delfile: \"{}\" couldn't be deleted ({err})",
                            resolved.display()
                        );
                        if fatal {
                            return Err(NsiError::preproc(span.clone(), msg));
                        }
                        self.emit_warning(Some(6005), msg, Some(span.clone()))?;
                    }
                }
            }
        } else {
            let dir = resolve_path_ci_fallback(
                resolved
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(self.cwd.as_path()),
            );
            let spec = resolved
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(pattern);

            if let Ok(entries) = fs::read_dir(&dir) {
                let mut paths: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_file()
                            && p.file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|n| wildcard_match_ci(spec, n))
                    })
                    .collect();
                paths.sort();
                for p in paths {
                    matched += 1;
                    match fs::remove_file(&p) {
                        Ok(()) => self.untrack_temp_file(&p),
                        Err(err) => {
                            let msg = format!(
                                "!delfile: \"{}\" couldn't be deleted ({err})",
                                p.display()
                            );
                            if fatal {
                                return Err(NsiError::preproc(span.clone(), msg));
                            }
                            self.emit_warning(Some(6005), msg, Some(span.clone()))?;
                        }
                    }
                }
            }
        }

        if matched == 0 {
            let msg = format!("!delfile: \"{pattern}\" couldn't be deleted");
            if fatal {
                return Err(NsiError::preproc(span.clone(), msg));
            }
            self.emit_warning(Some(6006), msg, Some(span.clone()))?;
        }
        Ok(())
    }

    fn untrack_temp_file(&mut self, deleted: &Path) {
        self.temp_files.retain(|p| p != deleted);
    }

    /// Handle `!appendfile [/CHARSET=...] [/RAWNL] file text` (`scriptpp.cpp:534`).
    ///
    /// When `/CHARSET=` is omitted and the target file already exists with a UTF BOM
    /// (`UTF-8`, `UTF-16LE`, `UTF-16BE`), preserves the existing file's encoding before
    /// falling back to `ACP` (matching `LogicLib.nsh` and upstream NSIS).
    pub fn handle_appendfile(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        self.ensure_unsafe_allowed(span, "!appendfile")?;
        let mut tok = 1usize;
        let mut charset = CharsetSpec::Acp;
        let mut explicit_charset = false;
        let mut raw_nl = false;

        while tok < line.num_tokens() {
            let p = line.get_str(tok);
            if p.eq_ignore_ascii_case("/rawnl") {
                raw_nl = true;
                tok += 1;
            } else if p
                .get(..9)
                .is_some_and(|pfx| pfx.eq_ignore_ascii_case("/charset="))
            {
                charset = CharsetSpec::parse(&p[9..]).ok_or_else(|| {
                    NsiError::preproc(span.clone(), format!("!appendfile: invalid charset '{p}'"))
                })?;
                explicit_charset = true;
                tok += 1;
            } else {
                break;
            }
        }

        if line.num_tokens() != tok + 2 {
            return Err(NsiError::preproc(
                span.clone(),
                "!appendfile expects file and text arguments",
            ));
        }

        let file_arg = line.get_str(tok);
        let text_arg = line.get_str(tok + 1);
        let path = resolve_path_ci_fallback(&self.resolve_path(file_arg));

        let file_is_empty = fs::metadata(&path).map(|m| m.len() == 0).unwrap_or(true);
        if !explicit_charset && !file_is_empty {
            if let Ok(mut existing) = fs::File::open(&path) {
                let mut head = [0u8; 3];
                if let Ok(n) = existing.read(&mut head) {
                    if let Some(detected) = CharsetSpec::detect_bom(&head[..n]) {
                        charset = detected;
                    }
                }
            }
        }

        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|source| NsiError::Io {
                path: path.clone(),
                source,
            })?;

        let text_out = if raw_nl {
            text_arg.to_string()
        } else {
            #[cfg(windows)]
            {
                let mut s = String::with_capacity(text_arg.len() + 8);
                let mut prev_cr = false;
                for ch in text_arg.chars() {
                    if ch == '\n' && !prev_cr {
                        s.push('\r');
                    }
                    s.push(ch);
                    prev_cr = ch == '\r';
                }
                s
            }
            #[cfg(not(windows))]
            {
                text_arg.to_string()
            }
        };

        let bytes = charset.encode_text(&text_out, explicit_charset && file_is_empty);
        f.write_all(&bytes).map_err(|source| NsiError::Io {
            path,
            source,
        })?;
        Ok(())
    }

    /// Handle `!appendmemfile` (`scriptpp.cpp:596`, used heavily by `LogicLib.nsh`).
    pub fn handle_appendmemfile(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg1 = line.get_str(1);
        let is_delete = arg1.is_empty();

        if line.num_tokens() == 2 {
            if arg1.is_empty() {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!appendmemfile: symbol name cannot be empty",
                ));
            }
            if let Some(old_handle) = self.defines.get(arg1).map(str::to_owned) {
                if let Some(removed) = self.memfiles.remove(&old_handle) {
                    self.total_memfile_bytes = self.total_memfile_bytes.saturating_sub(removed.len());
                }
            }
            let handle = format!("~M{}", self.next_memfile_id);
            self.next_memfile_id += 1;
            self.memfiles.insert(handle.clone(), String::new());
            self.defines.try_set(arg1, handle, span)?;
            return Ok(());
        }

        if is_delete {
            let sym = line.get_str(2);
            let handle = self
                .defines
                .get(sym)
                .map(str::to_owned)
                .ok_or_else(|| {
                    NsiError::preproc(
                        span.clone(),
                        format!("!appendmemfile: memfile '{sym}' not found"),
                    )
                })?;
            let Some(removed) = self.memfiles.remove(&handle) else {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!appendmemfile: invalid memfile handle for '{sym}'"),
                ));
            };
            self.total_memfile_bytes = self.total_memfile_bytes.saturating_sub(removed.len());
            self.defines.remove(sym);
        } else {
            let sym = arg1;
            let data = line.get_str(2);
            let handle = self
                .defines
                .get(sym)
                .map(str::to_owned)
                .ok_or_else(|| {
                    NsiError::preproc(
                        span.clone(),
                        format!("!appendmemfile: memfile '{sym}' not found"),
                    )
                })?;
            let buf = self.memfiles.get_mut(&handle).ok_or_else(|| {
                NsiError::preproc(
                    span.clone(),
                    format!("!appendmemfile: invalid memfile handle for '{sym}'"),
                )
            })?;
            let new_buf_len = buf.len().saturating_add(data.len());
            if new_buf_len > MAX_MEMFILE_BYTES {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!(
                        "!appendmemfile: memfile '{sym}' exceeded maximum size ({MAX_MEMFILE_BYTES} bytes)"
                    ),
                ));
            }
            let new_total = self.total_memfile_bytes.saturating_add(data.len());
            if new_total > MAX_TOTAL_MEMFILE_BYTES {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!(
                        "!appendmemfile: total memfile storage exceeded maximum budget ({MAX_TOTAL_MEMFILE_BYTES} bytes)"
                    ),
                ));
            }
            buf.push_str(data);
            self.total_memfile_bytes = new_total;
        }
        Ok(())
    }

    /// Retrieve the contents of a memfile bound to define `sym` (for `!include /memfile <sym>`).
    pub fn get_memfile_content(&self, sym: &str) -> Option<String> {
        let handle = self.defines.get(sym)?;
        self.memfiles.get(handle).cloned()
    }

    /// Handle `!packhdr temp_file cmd`.
    pub fn handle_packhdr(&mut self, temp_file: &str, cmd: &str, span: &SourceSpan) -> Result<()> {
        self.ensure_unsafe_allowed(span, "!packhdr")?;
        self.pack_hdr = Some(PackHdrSpec {
            temp_file: normalize_slashes(temp_file),
            command: cmd.to_string(),
        });
        Ok(())
    }

    /// Handle `!finalize` and `!uninstfinalize`.
    pub fn handle_finalize(
        &mut self,
        is_uninst: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        self.ensure_unsafe_allowed(
            span,
            if is_uninst {
                "!uninstfinalize"
            } else {
                "!finalize"
            },
        )?;
        let cmd = line.get_str(1).to_string();
        let (cmp_op, cmp_val) = if line.num_tokens() == 2 {
            (ExitCodeCmp::Ignore, 0)
        } else if line.num_tokens() == 4 {
            let op = ExitCodeCmp::parse(line.get_str(2)).ok_or_else(|| {
                NsiError::preproc(
                    span.clone(),
                    format!("!finalize: invalid comparison operator '{}'", line.get_str(2)),
                )
            })?;
            let val = parse_int(line.get_str(3)).ok_or_else(|| {
                NsiError::preproc(
                    span.clone(),
                    format!("!finalize: invalid return value '{}'", line.get_str(3)),
                )
            })?;
            (op, val)
        } else {
            return Err(NsiError::preproc(
                span.clone(),
                "!finalize expects command [op retval]",
            ));
        };

        let entry = PostBuildCmd {
            command: cmd,
            cmp_op,
            cmp_val,
        };
        if is_uninst {
            self.uninst_finalize_cmds.push(entry);
        } else {
            self.finalize_cmds.push(entry);
        }
        Ok(())
    }

    /// Handle `!system`, `!execute`, and `!makensis` (`scriptpp.cpp:1145`).
    ///
    /// Only `!system` spawns through the host command shell (`cmd /C` / `sh -c`);
    /// `!execute` and `!makensis` spawn the executable directly.
    pub fn handle_execute(
        &mut self,
        is_system: bool,
        is_makensis: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd_name = line.get_str(0);
        self.ensure_unsafe_allowed(span, cmd_name)?;
        let raw_cmd = line.get_str(1);

        let (cmp_op, cmp_val, out_sym) = match line.num_tokens() - 1 {
            1 => (ExitCodeCmp::Ignore, 0, None),
            2 => {
                let sym = line.get_str(2);
                if sym.is_empty() {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("{cmd_name}: empty return symbol name"),
                    ));
                }
                (ExitCodeCmp::Ignore, 0, Some(sym.to_string()))
            }
            3 => {
                let op = ExitCodeCmp::parse(line.get_str(2)).ok_or_else(|| {
                    NsiError::preproc(
                        span.clone(),
                        format!(
                            "{cmd_name}: invalid comparison operator '{}'",
                            line.get_str(2)
                        ),
                    )
                })?;
                let val = parse_int(line.get_str(3)).ok_or_else(|| {
                    NsiError::preproc(
                        span.clone(),
                        format!("{cmd_name}: invalid return code '{}'", line.get_str(3)),
                    )
                })?;
                (op, val, None)
            }
            _ => {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("{cmd_name}: wrong number of arguments"),
                ));
            }
        };

        let exec_str = if is_makensis {
            let exe = resolve_makensis_exe(self.nsis_dir.as_deref());
            if raw_cmd.is_empty() {
                exe
            } else {
                format!("{exe} {raw_cmd}")
            }
        } else {
            raw_cmd.to_string()
        };

        let status_code = if is_system {
            run_shell_command(&exec_str, &self.cwd)
        } else {
            run_direct_command(&exec_str, &self.cwd)
        };

        if let Some(sym) = out_sym {
            self.defines.set(sym, status_code.to_string());
        } else if !cmp_op.check(status_code, cmp_val) {
            return Err(NsiError::preproc(
                span.clone(),
                format!("{cmd_name}: returned {status_code}, aborting"),
            ));
        }
        Ok(())
    }
}

fn resolve_makensis_exe(nsis_dir: Option<&Path>) -> String {
    if let Some(d) = nsis_dir {
        let candidates = if cfg!(windows) {
            ["makensis.exe", "makensis"]
        } else {
            ["makensis", "makensis.exe"]
        };
        for name in candidates {
            let p = resolve_path_ci_fallback(&d.join(name));
            if p.is_file() {
                return format!("\"{}\"", p.display());
            }
        }
    }
    if let Ok(cur) = std::env::current_exe() {
        if cur.is_file()
            && cur
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|stem| {
                    stem.eq_ignore_ascii_case("rsis") || stem.eq_ignore_ascii_case("makensis")
                })
        {
            return format!("\"{}\"", cur.display());
        }
    }
    "makensis".to_string()
}

fn run_shell_command(cmd: &str, cwd: &Path) -> i32 {
    #[cfg(windows)]
    let output = {
        use std::os::windows::process::CommandExt;
        let mut c = Command::new("cmd");
        // `/S /C "<cmd>"` guarantees cmd.exe strips only the outermost quotes and
        // preserves internal double-quoted executable paths and arguments verbatim.
        c.raw_arg("/S");
        c.raw_arg("/C");
        c.raw_arg(format!("\"{cmd}\""));
        c.current_dir(cwd).output()
    };
    #[cfg(not(windows))]
    let output = Command::new("sh")
        .args(["-c", cmd])
        .current_dir(cwd)
        .output();

    match output {
        Ok(out) => out.status.code().unwrap_or(-1),
        Err(_) => -1,
    }
}

/// Spawn an executable directly without a shell (for `!execute` and `!makensis`).
fn run_direct_command(cmdline: &str, cwd: &Path) -> i32 {
    let trimmed = cmdline.trim_start();
    if trimmed.is_empty() {
        return -1;
    }

    let (program, rest) = split_program_and_args(trimmed);
    if program.is_empty() {
        return -1;
    }

    #[cfg(windows)]
    let output = {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(program);
        if !rest.is_empty() {
            cmd.raw_arg(rest);
        }
        cmd.current_dir(cwd).output()
    };

    #[cfg(not(windows))]
    let output = {
        let mut cmd = Command::new(program);
        cmd.args(split_posix_args(rest));
        cmd.current_dir(cwd).output()
    };

    match output {
        Ok(out) => out.status.code().unwrap_or(-1),
        Err(_) => -1,
    }
}

fn split_program_and_args(s: &str) -> (&str, &str) {
    if let Some(after_quote) = s.strip_prefix('"') {
        if let Some(end) = after_quote.find('"') {
            return (&after_quote[..end], after_quote[end + 1..].trim_start());
        }
        return (after_quote, "");
    }
    match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(pos) => (&s[..pos], s[pos..].trim_start()),
        None => (s, ""),
    }
}

#[cfg(not(windows))]
fn split_posix_args(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut has_token = false;

    for ch in s.chars() {
        if let Some(q) = in_quote {
            if ch == q {
                in_quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
            has_token = true;
        } else if ch.is_ascii_whitespace() {
            if has_token {
                args.push(std::mem::take(&mut cur));
                has_token = false;
            }
        } else {
            cur.push(ch);
            has_token = true;
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}
