//! Jump, call, label-address, function-address, and variable resolution (`resolve_coderefs`).
//!
//! Mirrors `CEXEBuild::resolve_coderefs`, `resolve_instruction`, `resolve_jump_int`, and
//! `resolve_call_int` in `ref/nsis/Source/build.cpp`.

use std::collections::HashMap;

use crate::format::opcode::{Entry, Opcode};
use crate::ir::{CallTarget, FunctionRef, JumpTarget, VarRef, VariableTable};
use crate::lang::LangTablePlanner;

use crate::compiler::checked_i32;
use crate::compiler::error::CompileError;
use crate::compiler::strings::StringPool;

pub(crate) struct ScopeInfo {
    pub local_labels: HashMap<String, usize>,
    pub end_ret_idx: usize,
}

pub(crate) struct JumpFixup {
    pub entry_idx: usize,
    pub operand_idx: usize,
    pub target: JumpTarget,
    pub scope_idx: usize,
    pub context: String,
}

pub(crate) struct CallFixup {
    pub entry_idx: usize,
    pub target: CallTarget,
    pub scope_idx: usize,
    pub context: String,
}

pub(crate) struct GetLabelAddrFixup {
    pub entry_idx: usize,
    pub output_var: u16,
    pub target: JumpTarget,
    pub scope_idx: usize,
    pub context: String,
}

pub(crate) struct GetFunctionAddrFixup {
    pub entry_idx: usize,
    pub output_var: u16,
    pub function: FunctionRef,
    pub context: String,
}

/// Resolve all deferred jump, call, `GetLabelAddress`, and `GetFunctionAddress` fixups.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_all_fixups(
    entries: &mut [Entry],
    scopes: &[ScopeInfo],
    global_labels: &HashMap<String, usize>,
    function_addrs: &HashMap<String, usize>,
    skip_map: &[bool],
    vars: &VariableTable,
    pool: &mut StringPool,
    planner: &mut LangTablePlanner,
    jump_fixups: Vec<JumpFixup>,
    call_fixups: Vec<CallFixup>,
    label_addr_fixups: Vec<GetLabelAddrFixup>,
    fn_addr_fixups: Vec<GetFunctionAddrFixup>,
) -> Result<(), CompileError> {
    for fixup in jump_fixups {
        let resolved = resolve_jump_target(
            &fixup.target,
            fixup.entry_idx,
            fixup.scope_idx,
            scopes,
            global_labels,
            skip_map,
            vars,
            &fixup.context,
        )?;
        entries[fixup.entry_idx].offsets[fixup.operand_idx] = resolved;
    }

    for fixup in call_fixups {
        match fixup.target {
            CallTarget::Function(f) => {
                let addr = resolve_function_addr(function_addrs, f.as_str(), &fixup.context)?;
                entries[fixup.entry_idx].offsets[0] = checked_i32(addr + 1, "call target")?;
                entries[fixup.entry_idx].offsets[1] = 0;
            }
            CallTarget::Label(lbl) => {
                let addr = resolve_label_index(
                    &lbl,
                    fixup.scope_idx,
                    scopes,
                    global_labels,
                    &fixup.context,
                )?;
                entries[fixup.entry_idx].offsets[0] = checked_i32(addr + 1, "call label target")?;
                entries[fixup.entry_idx].offsets[1] = 1;
            }
            CallTarget::Relative(delta) => {
                let resolved = resolve_jump_target(
                    &JumpTarget::Relative(delta),
                    fixup.entry_idx,
                    fixup.scope_idx,
                    scopes,
                    global_labels,
                    skip_map,
                    vars,
                    &fixup.context,
                )?;
                entries[fixup.entry_idx].offsets[0] = resolved;
                entries[fixup.entry_idx].offsets[1] = 1;
            }
            CallTarget::Var(v) => {
                let var_idx = resolve_var(vars, &v, &fixup.context)?;
                entries[fixup.entry_idx].offsets[0] = -(var_idx as i32) - 1;
                entries[fixup.entry_idx].offsets[1] = 0;
            }
        }
    }

    for fixup in label_addr_fixups {
        let resolved = resolve_jump_target(
            &fixup.target,
            fixup.entry_idx,
            fixup.scope_idx,
            scopes,
            global_labels,
            skip_map,
            vars,
            &fixup.context,
        )?;
        let addr_str = pool.add_intstring(resolved, vars, planner)?;
        entries[fixup.entry_idx] = Entry::new(
            Opcode::AssignVar,
            [fixup.output_var as i32, addr_str, 0, 0, 0, 0],
        );
    }

    for fixup in fn_addr_fixups {
        let fn_start =
            resolve_function_addr(function_addrs, fixup.function.as_str(), &fixup.context)?;
        let addr_1based = checked_i32(fn_start + 1, "function address")?;
        let addr_str = pool.add_intstring(addr_1based, vars, planner)?;
        entries[fixup.entry_idx] = Entry::new(
            Opcode::AssignVar,
            [fixup.output_var as i32, addr_str, 0, 0, 0, 0],
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_jump_target(
    target: &JumpTarget,
    entry_idx: usize,
    scope_idx: usize,
    scopes: &[ScopeInfo],
    global_labels: &HashMap<String, usize>,
    skip_map: &[bool],
    vars: &VariableTable,
    context: &str,
) -> Result<i32, CompileError> {
    match target {
        JumpTarget::Next | JumpTarget::Nop => Ok(0),
        JumpTarget::Return => {
            let ret_idx = scopes[scope_idx].end_ret_idx;
            checked_i32(ret_idx + 1, "return jump target")
        }
        JumpTarget::Var(v) => {
            let var_idx = resolve_var(vars, v, context)?;
            Ok(-(var_idx as i32) - 1)
        }
        JumpTarget::Label(lbl) => {
            let addr = resolve_label_index(lbl, scope_idx, scopes, global_labels, context)?;
            checked_i32(addr + 1, "label jump target")
        }
        JumpTarget::Relative(delta) => {
            // Exact `build.cpp:1419-1439` relative jump stepping across `skip_map`
            let maxoffs = skip_map.len() as isize;
            let mut offs = entry_idx as isize;
            let dir: isize = if *delta < 0 { -1 } else { 1 };
            let mut remaining = delta.unsigned_abs();
            while remaining > 0 {
                offs += dir;
                while offs >= 0 && offs < maxoffs && skip_map[offs as usize] {
                    offs += dir;
                }
                remaining -= 1;
            }
            if offs < 0 || offs >= maxoffs {
                return Err(CompileError::InvalidRelativeJump {
                    offset: *delta,
                    entry_index: entry_idx,
                    resolved: offs,
                    entry_count: skip_map.len(),
                    context: context.to_string(),
                });
            }
            checked_i32((offs as usize) + 1, "relative jump target")
        }
    }
}

pub(crate) fn resolve_label_index(
    label: &str,
    scope_idx: usize,
    scopes: &[ScopeInfo],
    global_labels: &HashMap<String, usize>,
    context: &str,
) -> Result<usize, CompileError> {
    let lower = label.to_ascii_lowercase();
    let found = if label.starts_with('.') {
        global_labels.get(&lower).copied()
    } else {
        scopes[scope_idx].local_labels.get(&lower).copied()
    };
    found.ok_or_else(|| CompileError::UnresolvedSymbol {
        kind: "label",
        name: label.to_string(),
        context: context.to_string(),
    })
}

pub(crate) fn resolve_function_addr(
    function_addrs: &HashMap<String, usize>,
    name: &str,
    context: &str,
) -> Result<usize, CompileError> {
    function_addrs
        .get(&name.to_ascii_lowercase())
        .copied()
        .ok_or_else(|| CompileError::UnresolvedSymbol {
            kind: "function",
            name: name.to_string(),
            context: context.to_string(),
        })
}

pub(crate) fn resolve_var(
    vars: &VariableTable,
    var: &VarRef,
    context: &str,
) -> Result<u16, CompileError> {
    vars.resolve(var).ok_or_else(|| CompileError::UnresolvedSymbol {
        kind: "variable",
        name: var.to_nsis_token(),
        context: context.to_string(),
    })
}
