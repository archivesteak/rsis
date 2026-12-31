//! Pages (`Page`, `UninstPage`, `PageEx`, `PageExEnd`, `PageCallbacks`),
//! Sections (`Section`, `SectionEnd`, `SectionIn`, `SectionInstType`, `AddSize`,
//! `SectionGroup`, `SectionGroupEnd`), and Functions (`Function`, `FunctionEnd`).

use indexmap::IndexSet;

use rsis_core::common::{
    NSIS_MAX_INST_TYPES, PF_PAGE_EX, SF_BOLD, SF_EXPAND, SF_RO, SF_SECGRP, SF_SELECTED,
};
use crate::ir::{FunctionIr, FunctionRef, IrBlockKey, PageIr, PageKind, SectionIr};
use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::LineParser;
use crate::preproc::ScopePredefine;

use super::jumps::resolve_relative_jumps;
use super::parse_helpers::{
    canonical_page_kind_name, parse_int_arg, parse_page_kind, starts_with_ignore_ascii_case,
    validate_page_callback_name,
};
use super::{ActiveCode, ActivePage, NsiCompiler};

impl NsiCompiler {
    pub(super) fn handle_page(
        &mut self,
        is_uninstall: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let mut effective_tokens = line.num_tokens();
        let enable_cancel = effective_tokens > 2
            && line
                .get_str(effective_tokens - 1)
                .eq_ignore_ascii_case("/ENABLECANCEL");
        if enable_cancel {
            effective_tokens -= 1;
        }
        if is_uninstall {
            self.ir.config.uninst_enable_last_page_cancel = enable_cancel;
        } else {
            self.ir.config.enable_last_page_cancel = enable_cancel;
        }

        let kind = parse_page_kind(line.get_str(1), span, "Page")?;
        let mut page = PageIr::new(kind);

        if kind == PageKind::Custom {
            if effective_tokens < 3 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "Page",
                    "custom page must have a creator function",
                ));
            }
            if effective_tokens > 5 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "Page".into(),
                    expected: "2..=4".into(),
                    actual: effective_tokens - 1,
                });
            }
            let creator = line.get_str(2);
            if !creator.is_empty() {
                validate_page_callback_name(creator, is_uninstall, span)?;
                page.pre_func = Some(FunctionRef::new(creator));
            }
            if effective_tokens >= 4 {
                let leave = line.get_str(3);
                if !leave.is_empty() {
                    validate_page_callback_name(leave, is_uninstall, span)?;
                    page.leave_func = Some(FunctionRef::new(leave));
                }
            }
            if effective_tokens >= 5 {
                let cap = line.get_str(4);
                if !cap.is_empty() {
                    page.caption = Some(cap.to_string());
                }
            }
        } else {
            if effective_tokens > 5 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "Page".into(),
                    expected: "1..=4".into(),
                    actual: effective_tokens - 1,
                });
            }
            if effective_tokens >= 3 && !line.get_str(2).is_empty() {
                let f = line.get_str(2);
                validate_page_callback_name(f, is_uninstall, span)?;
                page.pre_func = Some(FunctionRef::new(f));
            }
            if effective_tokens >= 4 && !line.get_str(3).is_empty() {
                let f = line.get_str(3);
                validate_page_callback_name(f, is_uninstall, span)?;
                page.show_func = Some(FunctionRef::new(f));
            }
            if effective_tokens >= 5 && !line.get_str(4).is_empty() {
                let f = line.get_str(4);
                validate_page_callback_name(f, is_uninstall, span)?;
                page.leave_func = Some(FunctionRef::new(f));
            }
        }

        self.target_locked = true;
        let prog = self.program_mut(is_uninstall);
        let page_idx = prog.pages.len();
        prog.pages.push(page);
        if kind == PageKind::InstFiles {
            prog.pages.push(PageIr::new(PageKind::Completed));
        }
        self.ir.spans.record_page(is_uninstall, page_idx, span.clone());
        Ok(())
    }

    pub(super) fn handle_page_ex(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let raw = line.get_str(1);
        let (is_uninstall, kind_str) = if starts_with_ignore_ascii_case(raw, "un.") {
            (true, &raw[3..])
        } else {
            (false, raw)
        };

        let kind = parse_page_kind(kind_str, span, "PageEx")?;
        if is_uninstall {
            let _ = self.program_mut(true);
        }
        let mut page = PageIr::new(kind);
        page.flags |= PF_PAGE_EX;

        self.target_locked = true;
        self.uninstall_mode = is_uninstall;
        self.pp.set_uninstall_predefine(is_uninstall);
        // H1: `__PAGEEX__` holds canonical unprefixed page kind (stripped of `un.`).
        self.pp.set_scope_predefine(ScopePredefine::PageEx(
            canonical_page_kind_name(kind).to_string(),
        ));
        self.active_page = Some(ActivePage {
            is_uninstall,
            page,
            open_span: span.clone(),
        });
        Ok(())
    }

    pub(super) fn handle_page_ex_end(&mut self, span: &SourceSpan) -> Result<()> {
        let Some(ap) = self.active_page.take() else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "PageExEnd without matching PageEx".into(),
            });
        };
        if ap.page.kind == PageKind::Custom && ap.page.pre_func.is_none() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PageExEnd",
                "custom pages must have a creator function",
            ));
        }
        let is_instfiles = ap.page.kind == PageKind::InstFiles;
        let is_uninstall = ap.is_uninstall;
        let open_span = ap.open_span;
        let prog = self.program_mut(is_uninstall);
        let page_idx = prog.pages.len();
        prog.pages.push(ap.page);
        if is_instfiles {
            prog.pages.push(PageIr::new(PageKind::Completed));
        }
        self.ir.spans.record_page(is_uninstall, page_idx, open_span);
        self.uninstall_mode = false;
        self.pp.set_uninstall_predefine(false);
        self.pp.set_scope_predefine(ScopePredefine::Global);
        Ok(())
    }

    pub(super) fn handle_page_callbacks(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let Some(ref mut ap) = self.active_page else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "PageCallbacks not valid outside PageEx".into(),
            });
        };
        let is_uninst = ap.is_uninstall;

        if ap.page.kind == PageKind::Custom {
            if line.num_tokens() > 3 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "PageCallbacks".into(),
                    expected: "0..=2".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            if line.num_tokens() >= 2 && !line.get_str(1).is_empty() {
                let f = line.get_str(1);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.pre_func = Some(FunctionRef::new(f));
            }
            if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                let f = line.get_str(2);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.leave_func = Some(FunctionRef::new(f));
            }
        } else {
            if line.num_tokens() >= 2 && !line.get_str(1).is_empty() {
                let f = line.get_str(1);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.pre_func = Some(FunctionRef::new(f));
            }
            if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                let f = line.get_str(2);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.show_func = Some(FunctionRef::new(f));
            }
            if line.num_tokens() >= 4 && !line.get_str(3).is_empty() {
                let f = line.get_str(3);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.leave_func = Some(FunctionRef::new(f));
            }
        }
        Ok(())
    }

    pub(super) fn handle_section(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut unselected = false;
        if line.num_tokens() > 1 && line.get_str(1).eq_ignore_ascii_case("/o") {
            unselected = true;
            idx = 2;
        }
        if line.num_tokens() > idx + 2 {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "Section".into(),
                expected: if unselected { "1..=3" } else { "0..=2" }.into(),
                actual: line.num_tokens() - 1,
            });
        }

        let raw_name = line.get_str(idx);
        let def_name = line.get_str(idx + 1);

        let mut name_slice = raw_name;
        let hidden = if let Some(rest) = name_slice.strip_prefix('-') {
            name_slice = rest;
            true
        } else {
            false
        };

        let mut flags = if unselected { 0 } else { SF_SELECTED };
        if let Some(rest) = name_slice.strip_prefix('!') {
            name_slice = rest;
            flags |= SF_BOLD;
        }

        let mut is_uninst = false;
        if starts_with_ignore_ascii_case(name_slice, "un.") {
            is_uninst = true;
            name_slice = &name_slice[3..];
        }
        if name_slice.eq_ignore_ascii_case("uninstall") {
            is_uninst = true;
        }

        if self.sectiongroup_open_cnt > 0 && is_uninst != self.sectiongroup_uninstall {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "cannot mix installer and uninstaller sections inside SectionGroup".into(),
            });
        }

        let display_name = if hidden {
            String::new()
        } else {
            name_slice.to_string()
        };
        let inst_types_mask = if !hidden && !name_slice.is_empty() {
            0
        } else {
            u32::MAX
        };

        let sec_index = self.program_mut(is_uninst).sections.len();

        let id = if !def_name.is_empty() {
            if !self.pp.defines.add(def_name, sec_index.to_string()) {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("\"{def_name}\" already defined, can't assign section index"),
                ));
            }
            Some(def_name.to_string())
        } else {
            None
        };

        let section = SectionIr {
            id,
            name: display_name,
            flags,
            inst_types_mask,
            extra_size_kb: 0,
            body: Vec::new(),
        };

        self.target_locked = true;
        self.uninstall_mode = is_uninst;
        self.pp.set_uninstall_predefine(is_uninst);
        // H1: `__SECTION__` has `-`, `!`, and `un.` prefixes stripped (`build.cpp:1365`).
        self.pp
            .set_scope_predefine(ScopePredefine::Section(name_slice.to_string()));
        self.active_code = Some(ActiveCode::Section {
            is_uninstall: is_uninst,
            section,
            stmts: Vec::new(),
            local_labels: IndexSet::new(),
            open_span: span.clone(),
        });
        Ok(())
    }

    pub(super) fn handle_section_end(&mut self, span: &SourceSpan) -> Result<()> {
        let Some(ActiveCode::Section {
            is_uninstall,
            mut section,
            stmts,
            mut local_labels,
            open_span,
        }) = self.active_code.take()
        else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "SectionEnd without matching Section".into(),
            });
        };

        let sec_idx = self.program_mut(is_uninstall).sections.len();
        let block = IrBlockKey::section(sec_idx);
        section.body = resolve_relative_jumps(
            stmts,
            &mut self.next_rel_label_id,
            &mut local_labels,
            span,
            &mut self.ir.spans,
            is_uninstall,
            &block,
        )?;
        self.program_mut(is_uninstall).sections.push(section);
        self.ir.spans.record_section(is_uninstall, sec_idx, open_span);

        if self.sectiongroup_open_cnt == 0 {
            self.uninstall_mode = false;
            self.pp.set_uninstall_predefine(false);
        } else {
            self.uninstall_mode = self.sectiongroup_uninstall;
            self.pp.set_uninstall_predefine(self.sectiongroup_uninstall);
        }
        self.pp.set_scope_predefine(ScopePredefine::Global);
        Ok(())
    }

    pub(super) fn handle_section_in(
        &mut self,
        zero_based: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd = if zero_based {
            "SectionInstType"
        } else {
            "SectionIn"
        };
        let Some(ActiveCode::Section {
            ref mut section, ..
        }) = self.active_code
        else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: format!("{cmd} not valid outside Section"),
            });
        };

        for ti in 1..line.num_tokens() {
            let p = line.get_str(ti);
            if p.eq_ignore_ascii_case("RO") {
                section.flags |= SF_RO;
            } else {
                let raw_val = parse_int_arg(line, ti, span, cmd)?;
                let idx = if zero_based { raw_val } else { raw_val - 1 };
                if idx < 0 || (idx as usize) >= NSIS_MAX_INST_TYPES {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        cmd,
                        format!("install type index '{p}' out of range"),
                    ));
                }
                // H5: Reset `u32::MAX` (hidden/unnamed default) to `0` before ORing bits.
                if section.inst_types_mask == u32::MAX {
                    section.inst_types_mask = 0;
                }
                section.inst_types_mask |= 1u32 << (idx as u32);
            }
        }
        Ok(())
    }

    pub(super) fn handle_add_size(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let kb = parse_int_arg(line, 1, span, "AddSize")?;
        if let Some(ActiveCode::Section {
            ref mut section, ..
        }) = self.active_code
        {
            section.extra_size_kb = section.extra_size_kb.saturating_add(kb);
        }
        Ok(())
    }

    pub(super) fn handle_section_group(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let mut idx = 1usize;
        let mut expanded = false;
        if line.get_str(1).eq_ignore_ascii_case("/e") {
            expanded = true;
            idx = 2;
        }
        if line.num_tokens() > idx + 2 {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "SectionGroup".into(),
                expected: if expanded { "2..=3" } else { "1..=2" }.into(),
                actual: line.num_tokens() - 1,
            });
        }

        let raw_name = line.get_str(idx);
        let def_name = line.get_str(idx + 1);
        if raw_name.is_empty() || raw_name.eq_ignore_ascii_case("un.") {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SectionGroup",
                "section group name cannot be empty",
            ));
        }

        // C7: Handle `-` hidden prefix before `!` bold and `un.`, setting `u32::MAX` mask when hidden.
        let mut name_slice = raw_name;
        let hidden = if let Some(rest) = name_slice.strip_prefix('-') {
            name_slice = rest;
            true
        } else {
            false
        };

        let mut flags = SF_SECGRP | SF_SELECTED;
        if expanded {
            flags |= SF_EXPAND;
        }
        if let Some(rest) = name_slice.strip_prefix('!') {
            name_slice = rest;
            flags |= SF_BOLD;
        }
        let mut is_uninst = false;
        if starts_with_ignore_ascii_case(name_slice, "un.") {
            is_uninst = true;
            name_slice = &name_slice[3..];
        }
        if name_slice.eq_ignore_ascii_case("uninstall") {
            is_uninst = true;
        }

        if self.sectiongroup_open_cnt > 0 && is_uninst != self.sectiongroup_uninstall {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "cannot nest mismatched install/uninstall SectionGroups".into(),
            });
        }

        let sec_index = self.program_mut(is_uninst).sections.len();

        let id = if !def_name.is_empty() {
            if !self.pp.defines.add(def_name, sec_index.to_string()) {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("\"{def_name}\" already defined, can't assign section group index"),
                ));
            }
            Some(def_name.to_string())
        } else {
            None
        };

        let display_name = if hidden { "" } else { name_slice };
        let mut sec = SectionIr::group_start(display_name, expanded);
        sec.id = id;
        sec.flags = flags;
        sec.inst_types_mask = if !hidden && !name_slice.is_empty() {
            0
        } else {
            u32::MAX
        };
        self.program_mut(is_uninst).sections.push(sec);
        self.ir.spans.record_section(is_uninst, sec_index, span.clone());

        self.target_locked = true;
        self.sectiongroup_open_cnt += 1;
        self.sectiongroup_spans.push(span.clone());
        self.sectiongroup_uninstall = is_uninst;
        self.uninstall_mode = is_uninst;
        self.pp.set_uninstall_predefine(is_uninst);
        Ok(())
    }

    pub(super) fn handle_section_group_end(&mut self, span: &SourceSpan) -> Result<()> {
        if self.sectiongroup_open_cnt == 0 {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "SectionGroupEnd: no SectionGroups are open".into(),
            });
        }
        let is_uninst = self.sectiongroup_uninstall;
        // C7: `SectionIr::group_end()` carries `SF_SELECTED | SF_SECGRPEND` and `u32::MAX`.
        let end_idx = self.program_mut(is_uninst).sections.len();
        self.program_mut(is_uninst)
            .sections
            .push(SectionIr::group_end());
        self.ir.spans.record_section(is_uninst, end_idx, span.clone());

        self.sectiongroup_open_cnt -= 1;
        self.sectiongroup_spans.pop();
        if self.sectiongroup_open_cnt == 0 {
            self.sectiongroup_uninstall = false;
            self.uninstall_mode = false;
            self.pp.set_uninstall_predefine(false);
        }
        Ok(())
    }

    pub(super) fn handle_function(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let name = line.get_str(1);
        if name.is_empty() || name.starts_with([':', '/']) {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Function",
                format!("invalid function name '{name}'"),
            ));
        }
        let (is_uninst, stripped_name) = if starts_with_ignore_ascii_case(name, "un.") {
            (true, &name[3..])
        } else {
            (false, name)
        };
        let prog = self.program_mut(is_uninst);
        if prog.get_function(name).is_some() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Function",
                format!("function named \"{name}\" already exists"),
            ));
        }

        let function = FunctionIr::new(name);
        self.target_locked = true;
        self.uninstall_mode = is_uninst;
        self.pp.set_uninstall_predefine(is_uninst);
        // H1: `__FUNCTION__` strips `un.` prefix (`build.cpp:1782-1811`).
        self.pp
            .set_scope_predefine(ScopePredefine::Function(stripped_name.to_string()));
        self.active_code = Some(ActiveCode::Function {
            is_uninstall: is_uninst,
            function,
            stmts: Vec::new(),
            local_labels: IndexSet::new(),
            open_span: span.clone(),
        });
        Ok(())
    }

    pub(super) fn handle_function_end(&mut self, span: &SourceSpan) -> Result<()> {
        let Some(ActiveCode::Function {
            is_uninstall,
            mut function,
            stmts,
            mut local_labels,
            open_span,
        }) = self.active_code.take()
        else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "FunctionEnd without matching Function".into(),
            });
        };

        let fn_name = function.name.clone();
        let block = IrBlockKey::function(&fn_name);
        function.body = resolve_relative_jumps(
            stmts,
            &mut self.next_rel_label_id,
            &mut local_labels,
            span,
            &mut self.ir.spans,
            is_uninstall,
            &block,
        )?;
        self.program_mut(is_uninstall)
            .functions
            .insert(fn_name.clone(), function);
        self.ir
            .spans
            .record_function(is_uninstall, &fn_name, open_span);

        self.uninstall_mode = false;
        self.pp.set_uninstall_predefine(false);
        self.pp.set_scope_predefine(ScopePredefine::Global);
        Ok(())
    }
}
