//! Bridge between `NsiCompiler` and `PreprocState`: conditional branches (`!if*`/`!else`/`!endif`),
//! `!addplugindir`, `!include` (including `/memfile`), and `!macro`/`!insertmacro`.

use std::collections::HashSet;
use std::path::Path;

use crate::error::{CallFrame, NsiError, Result, SourceSpan};
use crate::lexer::{split_physical_lines, CharsetSpec, LineParser};
use crate::plugins::PluginTarget;
use crate::preproc::{
    resolve_path_ci_fallback, MacroDef, MAX_INCLUDE_COUNT, MAX_INCLUDE_DEPTH, MAX_MACRO_DEPTH,
    MAX_MACRO_INVOCATIONS, MAX_TOTAL_MACRO_INVOCATIONS,
};
use crate::tokens::TokenId;

use super::parse_helpers::starts_with_ignore_ascii_case;
use super::NsiCompiler;

impl NsiCompiler {
    /// Handle `!else`, `!if`, `!ifdef`, `!ifndef`, `!ifmacrodef`, `!ifmacrondef`, `!endif`.
    /// Returns `Ok(true)` if handled.
    pub(super) fn handle_pp_branch(
        &mut self,
        mut id: TokenId,
        line: &mut LineParser,
        span: &SourceSpan,
    ) -> Result<bool> {
        let mut from_else = false;

        if id == TokenId::PElse {
            if self
                .pp
                .if_stack
                .last()
                .is_some_and(|b| b.inherited_ignore)
            {
                return Ok(true);
            }
            let Some(block) = self.pp.if_stack.last_mut() else {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!else: no if block open",
                ));
            };
            if block.else_used {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!else: else already used in current if block",
                ));
            }
            if line.num_tokens() == 1 {
                block.else_used = true;
                if block.has_execed {
                    block.ignore = true;
                } else {
                    block.ignore = !block.ignore;
                    block.has_execed = true;
                }
                return Ok(true);
            }
            line.eat_token();
            let sub = line.get_str(0);
            if line.num_tokens() <= 1 {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!else {sub}: missing condition"),
                ));
            }
            let sub_id = if sub.eq_ignore_ascii_case("if") {
                TokenId::PIf
            } else if sub.eq_ignore_ascii_case("ifdef") {
                TokenId::PIfDef
            } else if sub.eq_ignore_ascii_case("ifndef") {
                TokenId::PIfNDef
            } else if sub.eq_ignore_ascii_case("ifmacrodef") {
                TokenId::PIfMacroDef
            } else if sub.eq_ignore_ascii_case("ifmacrondef") {
                TokenId::PIfMacroNDef
            } else {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!else: invalid keyword '{sub}'"),
                ));
            };
            if block.has_execed {
                block.ignore = true;
                return Ok(true);
            }
            id = sub_id;
            from_else = true;
        }

        match id {
            TokenId::PIf
            | TokenId::PIfDef
            | TokenId::PIfNDef
            | TokenId::PIfMacroDef
            | TokenId::PIfMacroNDef => {
                if !from_else {
                    self.pp.start_ifblock();
                }
                if self
                    .pp
                    .if_stack
                    .last()
                    .is_some_and(|b| b.inherited_ignore)
                {
                    return Ok(true);
                }

                let is_true = match id {
                    TokenId::PIf => {
                        self.pp
                            .eval_if_line(line, 1, line.num_tokens(), true, span)?
                    }
                    TokenId::PIfDef => {
                        self.pp
                            .eval_ifdef_chain(&line.tokens()[1..], false, false, span)?
                    }
                    TokenId::PIfNDef => {
                        self.pp
                            .eval_ifdef_chain(&line.tokens()[1..], false, true, span)?
                    }
                    TokenId::PIfMacroDef => {
                        self.pp
                            .eval_ifdef_chain(&line.tokens()[1..], true, false, span)?
                    }
                    TokenId::PIfMacroNDef => {
                        self.pp
                            .eval_ifdef_chain(&line.tokens()[1..], true, true, span)?
                    }
                    _ => unreachable!(),
                };

                if let Some(block) = self.pp.if_stack.last_mut() {
                    if is_true {
                        block.has_execed = true;
                        block.ignore = false;
                    } else {
                        block.ignore = true;
                    }
                }
                Ok(true)
            }
            TokenId::PEndIf => {
                if !self.pp.end_ifblock() {
                    return Err(NsiError::preproc(
                        span.clone(),
                        "!endif: no if block open",
                    ));
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Handle `!addplugindir [/target] dir` (`H6`: defaults target filter to current plugin target).
    pub(super) fn handle_addplugindir(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let (target, dir_arg) = if line.num_tokens() == 3 {
            let sw = line.get_str(1);
            let target = PluginTarget::parse_nsis(sw).ok_or_else(|| {
                NsiError::preproc(
                    span.clone(),
                    format!("!addplugindir: unknown target switch '{sw}'"),
                )
            })?;
            (target, line.get_str(2))
        } else {
            (self.current_plugin_target(), line.get_str(1))
        };
        let resolved = resolve_path_ci_fallback(&self.pp.resolve_path(dir_arg));
        self.plugins.add_plugin_dir(Some(target), resolved);
        Ok(())
    }

    pub(super) fn handle_include(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut required = true;
        let mut memfile = false;
        let mut charset = CharsetSpec::Auto;
        let total = line.num_tokens();
        let mut file_idx = 1usize;

        while file_idx + 1 < total {
            let tok = line.get_str(file_idx);
            if tok.eq_ignore_ascii_case("/nonfatal") {
                required = false;
                file_idx += 1;
            } else if tok.eq_ignore_ascii_case("/memfile") {
                memfile = true;
                file_idx += 1;
            } else if starts_with_ignore_ascii_case(tok, "/charset=") {
                charset = CharsetSpec::parse(&tok[9..]).ok_or_else(|| {
                    NsiError::preproc(span.clone(), format!("!include: invalid charset '{tok}'"))
                })?;
                file_idx += 1;
            } else {
                break;
            }
        }

        if file_idx + 1 != total {
            return Err(NsiError::preproc(
                span.clone(),
                "!include: unexpected arguments",
            ));
        }

        let target = line.get_str(file_idx);
        if target.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!include: empty file name",
            ));
        }

        if memfile {
            if let Some(content) = self.pp.get_memfile_content(target) {
                if self.pp.include_depth >= MAX_INCLUDE_DEPTH {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!include: too many levels of includes ({MAX_INCLUDE_DEPTH} max)"),
                    ));
                }
                self.pp.include_count += 1;
                if self.pp.include_count > MAX_INCLUDE_COUNT {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!include: exceeded maximum total includes ({MAX_INCLUDE_COUNT})"),
                    ));
                }
                self.pp.include_depth += 1;
                self.pp.call_stack.push(CallFrame::new(
                    span.file.clone(),
                    span.line,
                    Some(format!("!include /memfile \"{target}\"")),
                ));
                // M2: `/memfile` sets `__FILE__` to `"<memory>"` (matching `scriptpp.cpp`)
                let saved = self.pp.push_file_predefines(Path::new("<memory>"), false);
                let lines: Vec<String> = split_physical_lines(&content)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                let res = self.process_line_stream(&lines, "<memory>", false);
                self.pp.pop_file_predefines(saved);
                self.pp.call_stack.pop();
                self.pp.include_depth -= 1;
                return res;
            }
            if required {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!include /memfile: memfile \"{target}\" not found"),
                ));
            }
            return Ok(());
        }

        let files = self.pp.resolve_include_files_checked(target, span)?;
        if files.is_empty() {
            if required {
                return Err(NsiError::FileNotFound {
                    span: span.clone(),
                    path: target.to_string(),
                });
            }
            self.pp.emit_warning(
                Some(6004),
                format!("!include: could not find: \"{target}\""),
                Some(span.clone()),
            )?;
            return Ok(());
        }

        for path in files {
            self.pp.call_stack.push(CallFrame::new(
                span.file.clone(),
                span.line,
                Some(format!("!include \"{target}\"")),
            ));
            let res = self.include_file_path(&path, charset);
            self.pp.call_stack.pop();
            res?;
        }
        Ok(())
    }

    pub(super) fn handle_macro_def(
        &mut self,
        line: &LineParser,
        source_lines: &[String],
        cursor: &mut usize,
        span: &SourceSpan,
    ) -> Result<()> {
        let name = line.get_str(1).to_string();
        if name.is_empty() {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: "!macro requires a macro name".into(),
            });
        }
        if self.pp.macro_exists(&name) {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: format!("!macro: macro named \"{name}\" already exists"),
            });
        }

        let mut params = Vec::new();
        let mut seen_params = HashSet::new();
        for pc in 2..line.num_tokens() {
            let p = line.get_str(pc);
            if p.is_empty() {
                return Err(NsiError::Macro {
                    span: span.clone(),
                    message: format!("!macro: macro parameter {} is empty", pc - 1),
                });
            }
            if !seen_params.insert(p.to_ascii_lowercase()) {
                return Err(NsiError::Macro {
                    span: span.clone(),
                    message: format!("!macro: duplicate parameter name '{p}'"),
                });
            }
            params.push(p.to_string());
        }

        let mut body_lines = Vec::new();
        let mut found_end = false;
        let mut in_comment = false;
        while *cursor < source_lines.len() {
            let raw = source_lines[*cursor].trim_end_matches(['\r', '\n', ' ', '\t']);
            *cursor += 1;

            let mut probe = LineParser::new(in_comment);
            let parsed_ok = probe.parse(raw, false).is_ok();
            in_comment = probe.in_comment_block();
            if parsed_ok {
                let first = probe.get_str(0);
                if first.eq_ignore_ascii_case("!macroend") {
                    found_end = true;
                    break;
                }
                if first.eq_ignore_ascii_case("!macro") {
                    let inner_span = SourceSpan::new(span.file.clone(), *cursor);
                    return Err(NsiError::Macro {
                        span: inner_span,
                        message: "can't define a macro inside a macro".into(),
                    });
                }
            }

            if raw.is_empty() {
                body_lines.push(" ".to_string());
            } else {
                body_lines.push(raw.to_string());
            }
        }

        if !found_end {
            return Err(NsiError::UnclosedBlock {
                span: span.clone(),
                message: format!("!macro \"{name}\" unterminated (no !macroend found)"),
            });
        }

        self.pp.insert_macro(MacroDef {
            name,
            params,
            lines: body_lines,
        });
        Ok(())
    }

    pub(super) fn handle_insert_macro(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let name = line.get_str(1).to_string();
        let macro_def = self.pp.get_macro(&name).cloned().ok_or_else(|| NsiError::Macro {
            span: span.clone(),
            message: format!("!insertmacro: macro named \"{name}\" not found"),
        })?;

        let passed = line.num_tokens().saturating_sub(2);
        if passed != macro_def.params.len() {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: format!(
                    "!insertmacro: macro \"{name}\" requires {} parameter(s), passed {passed}",
                    macro_def.params.len()
                ),
            });
        }

        if self.pp.macro_depth >= MAX_MACRO_DEPTH {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: format!("!insertmacro: insert depth limited to {MAX_MACRO_DEPTH} macros"),
            });
        }
        if self.pp.macro_depth == 0 {
            self.pp.macro_invocations = 0;
        }
        self.pp.macro_invocations += 1;
        self.pp.total_macro_invocations += 1;
        if self.pp.macro_invocations > MAX_MACRO_INVOCATIONS {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: format!(
                    "!insertmacro: exceeded maximum nested macro invocations ({MAX_MACRO_INVOCATIONS})"
                ),
            });
        }
        if self.pp.total_macro_invocations > MAX_TOTAL_MACRO_INVOCATIONS {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: format!(
                    "!insertmacro: exceeded maximum total macro invocations ({MAX_TOTAL_MACRO_INVOCATIONS})"
                ),
            });
        }

        let mut saved_params: Vec<(String, Option<String>)> =
            Vec::with_capacity(macro_def.params.len());
        for (i, param_name) in macro_def.params.iter().enumerate() {
            let prev = self.pp.defines.get(param_name).map(str::to_owned);
            saved_params.push((param_name.clone(), prev));
            self.pp
                .defines
                .set(param_name.clone(), line.get_str(i + 2).to_string());
        }

        let old_inside_comment = self.inside_comment;
        self.inside_comment = false;
        let old_macro = self.pp.current_macro.replace(macro_def.name.clone());
        self.pp.defines.set("__MACRO__", macro_def.name.clone());
        self.pp.macro_depth += 1;
        self.pp.call_stack.push(CallFrame::new(
            span.file.clone(),
            span.line,
            Some(format!("!insertmacro {}", macro_def.name)),
        ));

        let macro_source_name = format!("macro:{}", macro_def.name);
        let res = self.process_line_stream(&macro_def.lines, &macro_source_name, true);

        self.pp.call_stack.pop();
        self.pp.macro_depth -= 1;
        self.inside_comment = old_inside_comment;
        self.pp.current_macro = old_macro;
        if let Some(ref prev_macro) = self.pp.current_macro {
            self.pp.defines.set("__MACRO__", prev_macro.clone());
        } else {
            self.pp.defines.remove("__MACRO__");
        }
        for (param_name, prev) in saved_params {
            if let Some(val) = prev {
                self.pp.defines.set(param_name, val);
            } else {
                self.pp.defines.remove(&param_name);
            }
        }

        res
    }
}
