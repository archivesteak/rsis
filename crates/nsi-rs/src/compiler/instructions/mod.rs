//! Code-block instruction lowering (`Section` / `Function` bodies).
//!
//! Split into core control-flow/variables/arithmetic (`mod.rs`), filesystem/INI/registry/handle I/O
//! (`io_reg.rs`), and UI/dialogs/system/execution (`ui_sys.rs`).

mod io_reg;
mod ui_sys;

use rsis_core::common::ExecFlagId;
use crate::ir::{
    CallTarget, DetailsPrintMode, FlagValue, FunctionRef, InstTypeSetMode, IntFmtMode, IntOpKind,
    IntWidth, IrInstruction, JumpTarget, PushPopOp, RegView, SectionSetMode, ShellVarContext,
    StringExpr,
};
use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::{parse_int, LineParser};
use crate::tokens::TokenId;

use super::parse_helpers::{
    non_empty_opt, parse_bool_token, parse_enum, parse_on_off, parse_section_ref,
    starts_with_ignore_ascii_case,
};
use super::NsiCompiler;

impl NsiCompiler {
    pub(super) fn execute_instruction_token(
        &mut self,
        id: TokenId,
        line: &mut LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        match id {
            // ================================================================
            // Control Flow & Calls
            // ================================================================
            TokenId::Nop => {
                self.emit_inst(IrInstruction::Nop, false);
                Ok(())
            }
            TokenId::Ret => {
                self.emit_inst(IrInstruction::Ret, false);
                Ok(())
            }
            TokenId::Quit => {
                self.emit_inst(IrInstruction::Quit, false);
                Ok(())
            }
            TokenId::Abort => {
                let message = non_empty_opt(line.get_str(1)).map(StringExpr::new);
                self.emit_inst(IrInstruction::Abort { message }, false);
                Ok(())
            }
            TokenId::Goto => {
                let target = self.parse_jump_target(line, 1, span, "Goto")?;
                self.emit_inst(IrInstruction::Goto { target }, false);
                Ok(())
            }
            TokenId::Call => self.handle_call(line, span),
            TokenId::Reboot => {
                // C1: Emit a single `IrInstruction::Reboot` (compiler expands to `EW_REBOOT` + `EW_QUIT`).
                self.emit_inst(IrInstruction::Reboot, false);
                Ok(())
            }
            TokenId::Sleep => {
                self.emit_inst(
                    IrInstruction::Sleep {
                        duration_ms: StringExpr::new(line.get_str(1)),
                    },
                    false,
                );
                Ok(())
            }

            // ================================================================
            // Execution Flags & Conditional Flag Jumps
            // ================================================================
            TokenId::SetDetailsPrint => {
                let mode = parse_enum(
                    line,
                    1,
                    &[
                        ("both", DetailsPrintMode::Both),
                        ("textonly", DetailsPrintMode::TextOnly),
                        ("listonly", DetailsPrintMode::ListOnly),
                        ("none", DetailsPrintMode::None),
                        ("lastused", DetailsPrintMode::LastUsed),
                    ],
                    span,
                    "SetDetailsPrint",
                )?;
                let value = match mode.to_nsis_value() {
                    Some(v) => FlagValue::Set(StringExpr::from(v)),
                    None => FlagValue::RestoreLastUsed,
                };
                self.emit_set_flag(ExecFlagId::StatusUpdate, value);
                Ok(())
            }
            TokenId::SetAutoClose => {
                let b = parse_bool_token(line, 1, span, "SetAutoClose")?;
                self.emit_set_flag(ExecFlagId::AutoClose, FlagValue::Set(StringExpr::from(i32::from(b))));
                Ok(())
            }
            TokenId::ClearErrors => {
                self.emit_set_flag(ExecFlagId::ExecError, FlagValue::Set(StringExpr::from(0)));
                Ok(())
            }
            TokenId::SetErrors => {
                self.emit_set_flag(ExecFlagId::ExecError, FlagValue::Set(StringExpr::from(1)));
                Ok(())
            }
            TokenId::SetErrorLevel => {
                self.emit_set_flag(
                    ExecFlagId::ErrLvl,
                    FlagValue::Set(StringExpr::new(line.get_str(1))),
                );
                Ok(())
            }
            TokenId::GetErrorLevel => {
                self.emit_get_flag(ExecFlagId::ErrLvl, line, span, "GetErrorLevel")
            }
            TokenId::GetInstDirError => {
                self.emit_get_flag(ExecFlagId::InstDirError, line, span, "GetInstDirError")
            }
            TokenId::SetRebootFlag => {
                let b = parse_bool_token(line, 1, span, "SetRebootFlag")?;
                self.emit_set_flag(ExecFlagId::ExecReboot, FlagValue::Set(StringExpr::from(i32::from(b))));
                Ok(())
            }
            TokenId::SetSilent => {
                let silent = parse_enum(
                    line,
                    1,
                    &[("normal", 0i32), ("silent", 1)],
                    span,
                    "SetSilent",
                )?;
                self.emit_set_flag(ExecFlagId::Silent, FlagValue::Set(StringExpr::from(silent)));
                Ok(())
            }
            TokenId::SetRegView => {
                let rv = parse_enum(
                    line,
                    1,
                    &[
                        ("default", RegView::Default),
                        ("32", RegView::View32),
                        ("64", RegView::View64),
                        ("lastused", RegView::LastUsed),
                    ],
                    span,
                    "SetRegView",
                )?;
                let value = if rv == RegView::LastUsed {
                    FlagValue::RestoreLastUsed
                } else {
                    FlagValue::RegView(rv)
                };
                self.emit_set_flag(ExecFlagId::AlterRegView, value);
                Ok(())
            }
            TokenId::GetRegView => {
                self.emit_get_flag(ExecFlagId::AlterRegView, line, span, "GetRegView")
            }
            TokenId::SetShellVarContext => {
                let ctx = parse_enum(
                    line,
                    1,
                    &[
                        ("current", ShellVarContext::Current),
                        ("all", ShellVarContext::All),
                        ("lastused", ShellVarContext::LastUsed),
                    ],
                    span,
                    "SetShellVarContext",
                )?;
                let value = match ctx {
                    ShellVarContext::Current => FlagValue::Set(StringExpr::from(0)),
                    ShellVarContext::All => FlagValue::Set(StringExpr::from(1)),
                    ShellVarContext::LastUsed => FlagValue::RestoreLastUsed,
                };
                self.emit_set_flag(ExecFlagId::AllUserVar, value);
                Ok(())
            }
            TokenId::GetShellVarContext => {
                self.emit_get_flag(ExecFlagId::AllUserVar, line, span, "GetShellVarContext")
            }
            TokenId::IfErrors => {
                self.emit_if_flag(ExecFlagId::ExecError, 0, line, span, "IfErrors")
            }
            TokenId::IfAbort => self.emit_if_flag(ExecFlagId::Abort, -1, line, span, "IfAbort"),
            TokenId::IfRebootFlag => {
                self.emit_if_flag(ExecFlagId::ExecReboot, -1, line, span, "IfRebootFlag")
            }
            TokenId::IfSilent => self.emit_if_flag(ExecFlagId::Silent, -1, line, span, "IfSilent"),
            TokenId::IfRtlLang => {
                self.emit_if_flag(ExecFlagId::Rtl, -1, line, span, "IfRtlLanguage")
            }
            TokenId::IfAltRegView => {
                self.emit_if_flag(ExecFlagId::AlterRegView, -1, line, span, "IfAltRegView")
            }
            TokenId::IfShellVarContextAll => self.emit_if_flag(
                ExecFlagId::AllUserVar,
                -1,
                line,
                span,
                "IfShellVarContextAll",
            ),

            // ================================================================
            // Strings, Environment, Arithmetic, Stack
            // ================================================================
            TokenId::StrLen => {
                let output = self.parse_writable_var(line, 1, span, "StrLen")?;
                self.emit_inst(
                    IrInstruction::StrLen {
                        output,
                        input: StringExpr::new(line.get_str(2)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::StrCpy | TokenId::UnsafeStrCpy => {
                let unsafe_write = id == TokenId::UnsafeStrCpy;
                let cmd = if unsafe_write { "UnsafeStrCpy" } else { "StrCpy" };
                let target = if unsafe_write {
                    self.parse_any_var(line, 1, span, cmd)?
                } else {
                    self.parse_writable_var(line, 1, span, cmd)?
                };
                self.emit_inst(
                    IrInstruction::AssignVar {
                        target,
                        value: StringExpr::new(line.get_str(2)),
                        max_len: non_empty_opt(line.get_str(3)).map(StringExpr::new),
                        start_offset: non_empty_opt(line.get_str(4)).map(StringExpr::new),
                        unsafe_write,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::StrCmp | TokenId::StrCmpS => {
                let case_sensitive = id == TokenId::StrCmpS;
                let cmd = if case_sensitive { "StrCmpS" } else { "StrCmp" };
                let if_equal = self.parse_jump_target(line, 3, span, cmd)?;
                let if_not_equal = if line.num_tokens() >= 5 {
                    self.parse_jump_target(line, 4, span, cmd)?
                } else {
                    JumpTarget::Next
                };
                self.emit_inst(
                    IrInstruction::StrCmp {
                        lhs: StringExpr::new(line.get_str(1)),
                        rhs: StringExpr::new(line.get_str(2)),
                        if_equal,
                        if_not_equal,
                        case_sensitive,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ReadEnvStr | TokenId::ExpandEnvStrs => {
                let fail_if_unexpanded = id == TokenId::ReadEnvStr;
                let cmd = if fail_if_unexpanded {
                    "ReadEnvStr"
                } else {
                    "ExpandEnvStrings"
                };
                let output = self.parse_writable_var(line, 1, span, cmd)?;
                let raw_in = line.get_str(2);
                if fail_if_unexpanded && raw_in.is_empty() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "ReadEnvStr",
                        "environment variable name cannot be empty",
                    ));
                }
                self.emit_inst(
                    IrInstruction::ReadEnvStr {
                        output,
                        input: StringExpr::new(raw_in),
                        fail_if_unexpanded,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::IntCmp
            | TokenId::IntCmpU
            | TokenId::Int64Cmp
            | TokenId::Int64CmpU
            | TokenId::IntPtrCmp
            | TokenId::IntPtrCmpU => self.handle_int_cmp(id, line, span),
            TokenId::IntOp | TokenId::IntPtrOp => self.handle_int_op(id, line, span),
            TokenId::IntFmt | TokenId::Int64Fmt => {
                let is_64 = id == TokenId::Int64Fmt;
                let cmd = if is_64 { "Int64Fmt" } else { "IntFmt" };
                let output = self.parse_writable_var(line, 1, span, cmd)?;
                self.emit_inst(
                    IrInstruction::IntFmt {
                        output,
                        format: StringExpr::new(line.get_str(2)),
                        input: StringExpr::new(line.get_str(3)),
                        mode: if is_64 {
                            IntFmtMode::Int64
                        } else {
                            IntFmtMode::Int32
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::Push => {
                self.emit_inst(
                    IrInstruction::PushPop(PushPopOp::Push(StringExpr::new(line.get_str(1)))),
                    false,
                );
                Ok(())
            }
            TokenId::Pop => {
                let var = self.parse_writable_var(line, 1, span, "Pop")?;
                self.emit_inst(IrInstruction::PushPop(PushPopOp::Pop(var)), false);
                Ok(())
            }
            TokenId::Exch => {
                let op = if line.num_tokens() == 1 {
                    PushPopOp::ExchStack(1)
                } else if let Some(var) = self.try_parse_writable_var(line.get_str(1)) {
                    PushPopOp::ExchVar(var)
                } else if let Some(n) = line.get_int(1) {
                    if n < 0 {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "Exch",
                            format!("stack index {n} cannot be negative"),
                        ));
                    }
                    PushPopOp::ExchStack(n as u32)
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Exch",
                        format!("expected variable or stack index, got '{}'", line.get_str(1)),
                    ));
                };
                self.emit_inst(IrInstruction::PushPop(op), false);
                Ok(())
            }

            // ================================================================
            // Section & InstType Runtime Ops (C9)
            // ================================================================
            TokenId::SectionSetText => {
                self.emit_section_set(line, SectionSetMode::SetText(StringExpr::new(line.get_str(2))));
                Ok(())
            }
            TokenId::SectionGetText => {
                let out = self.parse_writable_var(line, 2, span, "SectionGetText")?;
                self.emit_section_set(line, SectionSetMode::GetText(out));
                Ok(())
            }
            TokenId::SectionSetFlags => {
                let val = self.parse_section_intx_or_var(line, 2, span, "SectionSetFlags")?;
                self.emit_section_set(line, SectionSetMode::SetFlags(val));
                Ok(())
            }
            TokenId::SectionGetFlags => {
                let out = self.parse_writable_var(line, 2, span, "SectionGetFlags")?;
                self.emit_section_set(line, SectionSetMode::GetFlags(out));
                Ok(())
            }
            TokenId::SectionSetInstTypes => {
                let val = self.parse_section_intx_or_var(line, 2, span, "SectionSetInstTypes")?;
                self.emit_section_set(line, SectionSetMode::SetInstTypes(val));
                Ok(())
            }
            TokenId::SectionGetInstTypes => {
                let out = self.parse_writable_var(line, 2, span, "SectionGetInstTypes")?;
                self.emit_section_set(line, SectionSetMode::GetInstTypes(out));
                Ok(())
            }
            TokenId::SectionSetSize => {
                self.emit_section_set(line, SectionSetMode::SetSize(StringExpr::new(line.get_str(2))));
                Ok(())
            }
            TokenId::SectionGetSize => {
                let out = self.parse_writable_var(line, 2, span, "SectionGetSize")?;
                self.emit_section_set(line, SectionSetMode::GetSize(out));
                Ok(())
            }
            TokenId::InstTypeSetText => {
                self.emit_inst(
                    IrInstruction::InstTypeSet {
                        mode: InstTypeSetMode::SetText {
                            index: StringExpr::new(line.get_str(1)),
                            text: StringExpr::new(line.get_str(2)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::InstTypeGetText => {
                let output = self.parse_writable_var(line, 2, span, "InstTypeGetText")?;
                self.emit_inst(
                    IrInstruction::InstTypeSet {
                        mode: InstTypeSetMode::GetText {
                            index: StringExpr::new(line.get_str(1)),
                            output,
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetCurInstType => {
                self.emit_inst(
                    IrInstruction::InstTypeSet {
                        mode: InstTypeSetMode::SetCurrent {
                            index: StringExpr::new(line.get_str(1)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetCurInstType => {
                let output = self.parse_writable_var(line, 1, span, "GetCurInstType")?;
                self.emit_inst(
                    IrInstruction::InstTypeSet {
                        mode: InstTypeSetMode::GetCurrent { output },
                    },
                    false,
                );
                Ok(())
            }

            // ================================================================
            // Address Pseudo-Instructions, Plugins, LockWindow, Log
            // ================================================================
            TokenId::GetFunctionAddr => {
                let output = self.parse_writable_var(line, 1, span, "GetFunctionAddress")?;
                self.emit_inst(
                    IrInstruction::GetFunctionAddr {
                        output,
                        function: FunctionRef::new(line.get_str(2)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetLabelAddr => {
                let output = self.parse_writable_var(line, 1, span, "GetLabelAddress")?;
                let target = self.parse_jump_target(line, 2, span, "GetLabelAddress")?;
                self.emit_inst(IrInstruction::GetLabelAddr { output, target }, false);
                Ok(())
            }
            TokenId::GetCurrentAddr => {
                let output = self.parse_writable_var(line, 1, span, "GetCurrentAddress")?;
                let lbl = {
                    let mut next_id = self.next_rel_label_id;
                    let chosen = match self.active_code.as_mut() {
                        Some(
                            super::ActiveCode::Section { local_labels, .. }
                            | super::ActiveCode::Function { local_labels, .. },
                        ) => loop {
                            let id = next_id;
                            next_id += 1;
                            let candidate = format!("__nsi_curaddr_{id}");
                            if !local_labels.contains(&crate::ascii_ci::AsciiCiRef(&candidate)) {
                                local_labels.insert(crate::ascii_ci::AsciiCi::new(&candidate));
                                break candidate;
                            }
                        },
                        None => {
                            let id = next_id;
                            next_id += 1;
                            format!("__nsi_curaddr_{id}")
                        }
                    };
                    self.next_rel_label_id = next_id;
                    chosen
                };
                self.emit_label(lbl.clone());
                self.emit_inst(
                    IrInstruction::GetLabelAddr {
                        output,
                        target: JumpTarget::Label(lbl),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::InitPluginsDir => {
                let fn_name = if self.uninstall_mode {
                    self.uninst_plugin_used = true;
                    "un.Initialize_____Plugins"
                } else {
                    self.plugin_used = true;
                    "Initialize_____Plugins"
                };
                self.emit_inst(
                    IrInstruction::Call {
                        target: CallTarget::Function(FunctionRef::new(fn_name)),
                    },
                    false,
                );
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::StatusUpdate,
                        value: FlagValue::RestoreLastUsed,
                    },
                    true,
                );
                Ok(())
            }
            TokenId::LockWindow => {
                let locked = parse_on_off(line, 1, span, "LockWindow")?;
                self.emit_inst(IrInstruction::LockWindow { locked }, false);
                Ok(())
            }
            TokenId::LogSet | TokenId::LogText => Err(NsiError::InvalidCommand {
                span: span.clone(),
                command: format!(
                    "{} is not supported in RSIS (install-log builds are disabled; use DetailPrint instead)",
                    line.get_str(0)
                ),
            }),

            // ================================================================
            // Filesystem, Registry, INI, File-Handle I/O (`io_reg.rs`)
            // ================================================================
            other if io_reg::is_io_reg_token(other) => {
                self.execute_io_reg_token(other, line, span)
            }

            // ================================================================
            // UI, Dialogs, Execution, OS Info (`ui_sys.rs`)
            // ================================================================
            other => self.execute_ui_sys_token(other, line, span),
        }
    }

    fn emit_set_flag(&mut self, flag: ExecFlagId, value: FlagValue) {
        self.emit_inst(IrInstruction::SetFlag { flag, value }, false);
    }

    fn emit_get_flag(
        &mut self,
        flag: ExecFlagId,
        line: &LineParser,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<()> {
        let output = self.parse_writable_var(line, 1, span, cmd)?;
        self.emit_inst(IrInstruction::GetFlag { output, flag }, false);
        Ok(())
    }

    fn emit_if_flag(
        &mut self,
        flag: ExecFlagId,
        new_value_mask: i32,
        line: &LineParser,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<()> {
        let if_set = self.parse_jump_target(line, 1, span, cmd)?;
        let if_not_set = if line.num_tokens() >= 3 {
            self.parse_jump_target(line, 2, span, cmd)?
        } else {
            JumpTarget::Next
        };
        self.emit_inst(
            IrInstruction::IfFlag {
                flag,
                if_set,
                if_not_set,
                new_value_mask,
            },
            false,
        );
        Ok(())
    }

    fn emit_section_set(&mut self, line: &LineParser, mode: SectionSetMode) {
        let section = parse_section_ref(line.get_str(1));
        self.emit_inst(IrInstruction::SectionSet { section, mode }, false);
    }

    /// C9: Evaluate compile-time bitwise integer expressions (`line.get_intx(idx)`) in
    /// `SectionSetFlags` and `SectionSetInstTypes` (`script.cpp:4759-4804`), else validate var.
    fn parse_section_intx_or_var(
        &self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<StringExpr> {
        if let Some(val) = line.get_intx(idx) {
            return Ok(StringExpr::from(val));
        }
        let raw = line.get_str(idx);
        if self.try_parse_any_var(raw).is_some() {
            return Ok(StringExpr::new(raw));
        }
        Err(NsiError::invalid_arg(
            span.clone(),
            cmd,
            format!("expected integer expression or variable, got '{raw}'"),
        ))
    }

    /// C6 & M-Call: `Call :label`, `Call :+N` / `:-N` (`CallTarget::Relative`), `Call $var` (writable check), `Call func`.
    fn handle_call(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg = line.get_str(1);
        if arg.is_empty() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Call",
                "call target cannot be empty",
            ));
        }
        let target = if let Some(lbl) = arg.strip_prefix(':') {
            if lbl.is_empty() {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "Call",
                    "empty label after ':'",
                ));
            }
            if let Some(rest) = lbl.strip_prefix('+').or_else(|| lbl.strip_prefix('-')) {
                let delta = parse_int(lbl).unwrap_or(0);
                if rest.is_empty() || delta == 0 {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Call",
                        format!("relative call target '{arg}' must be followed by a non-zero integer"),
                    ));
                }
                CallTarget::Relative(delta)
            } else {
                CallTarget::Label(lbl.to_string())
            }
        } else if arg.starts_with('$') {
            let var = self.try_parse_writable_var(arg).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    "Call",
                    format!("expected writable variable for dynamic call, got '{arg}'"),
                )
            })?;
            CallTarget::Var(var)
        } else {
            let starts_un = starts_with_ignore_ascii_case(arg, "un.");
            if self.uninstall_mode && !starts_un {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "Call",
                    format!("uninstall code cannot call install function '{arg}'"),
                ));
            }
            if !self.uninstall_mode && starts_un {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "Call",
                    format!("install code cannot call uninstall function '{arg}'"),
                ));
            }
            CallTarget::Function(FunctionRef::new(arg))
        };
        self.emit_inst(IrInstruction::Call { target }, false);
        Ok(())
    }

    fn handle_int_cmp(
        &mut self,
        id: TokenId,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let (unsigned, width, cmd) = match id {
            TokenId::IntCmp => (false, IntWidth::Bits32, "IntCmp"),
            TokenId::IntCmpU => (true, IntWidth::Bits32, "IntCmpU"),
            TokenId::Int64Cmp => (false, IntWidth::Bits64, "Int64Cmp"),
            TokenId::Int64CmpU => (true, IntWidth::Bits64, "Int64CmpU"),
            TokenId::IntPtrCmp => (false, IntWidth::Ptr, "IntPtrCmp"),
            TokenId::IntPtrCmpU => (true, IntWidth::Ptr, "IntPtrCmpU"),
            _ => unreachable!(),
        };
        let lhs = StringExpr::new(line.get_str(1));
        let rhs = StringExpr::new(line.get_str(2));
        let if_equal = self.parse_jump_target(line, 3, span, cmd)?;
        let if_less = if line.num_tokens() >= 5 {
            self.parse_jump_target(line, 4, span, cmd)?
        } else {
            JumpTarget::Next
        };
        let if_greater = if line.num_tokens() >= 6 {
            self.parse_jump_target(line, 5, span, cmd)?
        } else {
            JumpTarget::Next
        };
        self.emit_inst(
            IrInstruction::IntCmp {
                lhs,
                rhs,
                if_equal,
                if_less,
                if_greater,
                unsigned,
                width,
            },
            false,
        );
        Ok(())
    }

    fn handle_int_op(&mut self, id: TokenId, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let cmd = line.get_str(0);
        let output = self.parse_writable_var(line, 1, span, cmd)?;
        let lhs_str = line.get_str(2);
        let op_str = line.get_str(3);
        let op = match op_str {
            "+" => IntOpKind::Add,
            "-" => IntOpKind::Sub,
            "*" => IntOpKind::Mul,
            "/" => IntOpKind::Div,
            "|" => IntOpKind::BitOr,
            "&" => IntOpKind::BitAnd,
            "^" => IntOpKind::BitXor,
            "~" => IntOpKind::BitNot,
            "!" => IntOpKind::LogicalNot,
            "||" => IntOpKind::LogicalOr,
            "&&" => IntOpKind::LogicalAnd,
            "%" => IntOpKind::Mod,
            "<<" => IntOpKind::Shl,
            ">>" => IntOpKind::Sar,
            ">>>" => IntOpKind::Shr,
            _ => {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("unknown operator '{op_str}'"),
                ));
            }
        };

        let rhs_str = if op.is_unary() {
            if line.num_tokens() != 4 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: cmd.to_string(),
                    expected: "3".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            None
        } else {
            if line.num_tokens() != 5 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: cmd.to_string(),
                    expected: "4".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            Some(line.get_str(4))
        };

        let width = if id == TokenId::IntPtrOp {
            IntWidth::Ptr
        } else {
            IntWidth::Bits32
        };

        self.emit_inst(
            IrInstruction::IntOp {
                output,
                lhs: StringExpr::new(lhs_str),
                rhs: rhs_str.map(StringExpr::new),
                op,
                width,
            },
            false,
        );
        Ok(())
    }
}
