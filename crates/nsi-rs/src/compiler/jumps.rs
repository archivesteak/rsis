//! Relative jump/call resolution (`+N`/`-N`, `Call :+N` / `Call :-N`) and synthetic
//! `[un.]Initialize_____Plugins` function construction.

use std::collections::HashMap;

use indexmap::IndexSet;
use rsis_core::common::ExecFlagId;
use crate::ascii_ci::{AsciiCi, AsciiCiRef};
use crate::ir::{
    CallTarget, FlagValue, FunctionIr, IntOpKind, IntWidth, IrBlockKey, IrDebugSpans,
    IrInstruction, IrStmt, JumpTarget, MessageBoxFlags, MessageBoxReturn, PushPopOp, StringExpr,
    VarRef,
};
use crate::error::{NsiError, Result, SourceSpan};

use super::CodeStmt;

/// Build the exact `[un.]Initialize_____Plugins` helper function matching `build.cpp:3781-3879`.
pub(super) fn build_plugins_initializer_function(is_uninstall: bool) -> FunctionIr {
    let fn_name = if is_uninstall {
        "un.Initialize_____Plugins"
    } else {
        "Initialize_____Plugins"
    };
    let mut func = FunctionIr::new(fn_name);
    let done_lbl = "Initialize_____Plugins_done".to_string();
    let retry_lbl = "Initialize_____Plugins_retry".to_string();
    let err_lbl = "Initialize_____Plugins_error".to_string();

    func.body = vec![
        IrStmt::Instruction(IrInstruction::SetFlag {
            flag: ExecFlagId::StatusUpdate,
            value: FlagValue::SetWithHackSave(StringExpr::from(6)),
        }),
        IrStmt::Instruction(IrInstruction::StrCmp {
            lhs: StringExpr::new("$PLUGINSDIR"),
            rhs: StringExpr::empty(),
            if_equal: JumpTarget::Next,
            if_not_equal: JumpTarget::Label(done_lbl.clone()),
            case_sensitive: false,
        }),
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Push(StringExpr::new("$0")))),
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Push(StringExpr::new("$1")))),
        IrStmt::Instruction(IrInstruction::AssignVar {
            target: VarRef::v1(),
            value: StringExpr::empty(),
            max_len: None,
            start_offset: None,
            unsafe_write: false,
        }),
        IrStmt::Label(retry_lbl.clone()),
        IrStmt::Instruction(IrInstruction::SetFlag {
            flag: ExecFlagId::ExecError,
            value: FlagValue::Set(StringExpr::from(0)),
        }),
        IrStmt::Instruction(IrInstruction::GetTempFileName {
            output: VarRef::v0(),
            base_dir: StringExpr::new("$TEMP"),
        }),
        IrStmt::Instruction(IrInstruction::DeleteFile {
            path: StringExpr::new("$0"),
            reboot_ok: false,
        }),
        IrStmt::Instruction(IrInstruction::CreateDir {
            path: StringExpr::new("$0"),
            set_out_path: false,
            restrict_acl: true,
        }),
        IrStmt::Instruction(IrInstruction::IfFlag {
            flag: ExecFlagId::ExecError,
            if_set: JumpTarget::Label(err_lbl.clone()),
            if_not_set: JumpTarget::Next,
            new_value_mask: 0,
        }),
        IrStmt::Instruction(IrInstruction::AssignVar {
            target: VarRef::plugins_dir(),
            value: StringExpr::new("$0"),
            max_len: None,
            start_offset: None,
            unsafe_write: true,
        }),
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Pop(VarRef::v1()))),
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Pop(VarRef::v0()))),
        IrStmt::Label(done_lbl),
        IrStmt::Instruction(IrInstruction::Ret),
        IrStmt::Label(err_lbl),
        IrStmt::Instruction(IrInstruction::IntOp {
            output: VarRef::v1(),
            lhs: StringExpr::new("$1"),
            rhs: Some(StringExpr::new("1")),
            op: IntOpKind::Add,
            width: IntWidth::Bits32,
        }),
        IrStmt::Instruction(IrInstruction::StrCmp {
            lhs: StringExpr::new("$1"),
            rhs: StringExpr::new("9"),
            if_equal: JumpTarget::Next,
            if_not_equal: JumpTarget::Label(retry_lbl),
            case_sensitive: false,
        }),
        IrStmt::Instruction(IrInstruction::MessageBox {
            flags: MessageBoxFlags::MB_OK | MessageBoxFlags::MB_ICONSTOP,
            text: StringExpr::new(
                "Error! Can't initialize plug-ins directory. Please try again later.",
            ),
            silent_default: Some(MessageBoxReturn::IdOk),
            on_return1: None,
            on_return2: None,
        }),
        IrStmt::Instruction(IrInstruction::Quit),
    ];
    func
}

/// Resolve every `JumpTarget::Relative(+N/-N)` and `CallTarget::Relative(+N/-N)` (`C6`) in `stmts`
/// into synthetic local labels, respecting multi-instruction continuation markers (`is_continuation`)
/// so relative jumps/calls over `Plugin::Func`, `File /r`, `IntPtrOp`, etc. land on the exact NSIS target.
pub(super) fn resolve_relative_jumps(
    mut stmts: Vec<CodeStmt>,
    next_label_id: &mut usize,
    existing_labels: &mut IndexSet<AsciiCi>,
    fallback_span: &SourceSpan,
    spans: &mut IrDebugSpans,
    is_uninstall: bool,
    block: &IrBlockKey,
) -> Result<Vec<IrStmt>> {
    let mut logical_positions: Vec<usize> = Vec::new();
    let mut stmt_to_logical: Vec<Option<usize>> = vec![None; stmts.len()];

    for (idx, stmt) in stmts.iter().enumerate() {
        if let CodeStmt::Inst {
            is_continuation, ..
        } = stmt
        {
            if !is_continuation {
                let lidx = logical_positions.len();
                logical_positions.push(idx);
                stmt_to_logical[idx] = Some(lidx);
            } else if let Some(cur_lidx) = logical_positions.len().checked_sub(1) {
                stmt_to_logical[idx] = Some(cur_lidx);
            }
        }
    }

    let total_logical = logical_positions.len();
    let body_len = stmts.len();
    let mut labels_before: HashMap<usize, String> = HashMap::new();

    for (idx, stmt) in stmts.iter_mut().enumerate() {
        let CodeStmt::Inst {
            ref mut inst,
            ref span,
            ..
        } = stmt
        else {
            continue;
        };
        let Some(cur_logical) = stmt_to_logical[idx] else {
            continue;
        };
        let blame_span = span.as_ref().unwrap_or(fallback_span);

        let mut resolve_delta = |delta: i32| -> Result<String> {
            let dest_logical = (cur_logical as i64)
                .checked_add(delta as i64)
                .and_then(|d| if d < 0 { None } else { usize::try_from(d).ok() })
                .filter(|&d| d <= total_logical)
                .ok_or_else(|| {
                    NsiError::invalid_arg(
                        blame_span.clone(),
                        "relative jump",
                        format!(
                            "relative jump {delta:+} from instruction #{cur_logical} is out of bounds (0..={total_logical})"
                        ),
                    )
                })?;
            let dest_stmt_idx = if dest_logical == total_logical {
                body_len
            } else {
                logical_positions[dest_logical]
            };
            let lbl = labels_before
                .entry(dest_stmt_idx)
                .or_insert_with(|| loop {
                    let id = *next_label_id;
                    *next_label_id += 1;
                    let candidate = format!("__nsi_rel_{id}");
                    if !existing_labels.contains(&AsciiCiRef(&candidate)) {
                        existing_labels.insert(AsciiCi::new(&candidate));
                        break candidate;
                    }
                })
                .clone();
            Ok(lbl)
        };

        visit_jump_targets_mut(inst, &mut resolve_delta)?;
    }

    let mut out = Vec::with_capacity(stmts.len() + labels_before.len());
    let mut inst_idx = 0usize;
    for (idx, stmt) in stmts.into_iter().enumerate() {
        if let Some(lbl) = labels_before.get(&idx) {
            out.push(IrStmt::Label(lbl.clone()));
        }
        match stmt {
            CodeStmt::Label { name, span } => {
                if let Some(s) = span {
                    spans.record_label(is_uninstall, block.clone(), &name, s);
                }
                out.push(IrStmt::Label(name));
            }
            CodeStmt::Inst { inst, span, .. } => {
                if let Some(s) = span {
                    spans.record_instruction(is_uninstall, block.clone(), inst_idx, s);
                }
                inst_idx += 1;
                out.push(IrStmt::Instruction(inst));
            }
        }
    }
    if let Some(lbl) = labels_before.get(&body_len) {
        out.push(IrStmt::Label(lbl.clone()));
    }
    Ok(out)
}

fn rewrite_jump<F>(target: &mut JumpTarget, resolve_delta: &mut F) -> Result<()>
where
    F: FnMut(i32) -> Result<String>,
{
    if let JumpTarget::Relative(delta) = *target {
        *target = JumpTarget::Label(resolve_delta(delta)?);
    }
    Ok(())
}

fn visit_jump_targets_mut<F>(inst: &mut IrInstruction, resolve_delta: &mut F) -> Result<()>
where
    F: FnMut(i32) -> Result<String>,
{
    match inst {
        IrInstruction::Goto { target } => rewrite_jump(target, resolve_delta)?,
        IrInstruction::Call {
            target: target @ CallTarget::Relative(_),
        } => {
            if let CallTarget::Relative(delta) = *target {
                *target = CallTarget::Label(resolve_delta(delta)?);
            }
        }
        IrInstruction::IfFileExists {
            if_exists,
            if_not_exists,
            ..
        } => {
            rewrite_jump(if_exists, resolve_delta)?;
            rewrite_jump(if_not_exists, resolve_delta)?;
        }
        IrInstruction::IfFlag {
            if_set, if_not_set, ..
        } => {
            rewrite_jump(if_set, resolve_delta)?;
            rewrite_jump(if_not_set, resolve_delta)?;
        }
        IrInstruction::MessageBox {
            on_return1,
            on_return2,
            ..
        } => {
            if let Some((_, t)) = on_return1 {
                rewrite_jump(t, resolve_delta)?;
            }
            if let Some((_, t)) = on_return2 {
                rewrite_jump(t, resolve_delta)?;
            }
        }
        IrInstruction::StrCmp {
            if_equal,
            if_not_equal,
            ..
        } => {
            rewrite_jump(if_equal, resolve_delta)?;
            rewrite_jump(if_not_equal, resolve_delta)?;
        }
        IrInstruction::IntCmp {
            if_equal,
            if_less,
            if_greater,
            ..
        } => {
            rewrite_jump(if_equal, resolve_delta)?;
            rewrite_jump(if_less, resolve_delta)?;
            rewrite_jump(if_greater, resolve_delta)?;
        }
        IrInstruction::IsWindow {
            if_window,
            if_not_window,
            ..
        } => {
            rewrite_jump(if_window, resolve_delta)?;
            rewrite_jump(if_not_window, resolve_delta)?;
        }
        IrInstruction::GetLabelAddr { target, .. } => rewrite_jump(target, resolve_delta)?,
        _ => {}
    }
    Ok(())
}
