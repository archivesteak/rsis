//! NSIS VM instruction lowering (`IrStmt` / `IrInstruction` -> `Vec<Entry>`).
//!
//! Mirrors opcode operand packing in `ref/nsis/Source/script.cpp` and `Source/exehead/exec.c`.

use std::collections::HashMap;

use crate::format::opcode::{
    Entry, Opcode, ABI_OSINFOADDRESS, ABI_OSINFOOFFSET, CS_HK_SHIFT, CS_NWD, CS_SC_SHIFT,
    DELREGKEYFLAGSSHIFT, DELREGKEY_ONLYIFNOSUBKEYS, DELREGKEY_ONLYIFNOVALUES, DELREG_KEY,
    DELREG_VALUE, DEL_DIR, DEL_REBOOT, DEL_RECURSE, GETOSINFO_KNOWNFOLDER, GETOSINFO_READMEMORY,
    LASIF_EXERES, LASIF_FITCTLH, LASIF_FITCTLW, LASIF_HWND, LASIF_STRID, LASIM_IMAGE, LASIM_LR,
};
use crate::format::ui::{CTLCOLORS_SIZE_32, CTLCOLORS_SIZE_64};
use crate::ir::{
    DelRegAction, DllCallMode, FlagValue, GetOsInfoOp, ImageControlTarget, ImageId, IniWriteAction,
    InstTypeSetMode, IntCmpWidth, IntFmtMode, IntOpKind, IrInstruction, IrStmt, JumpTarget,
    MessageBoxFlags, MessageBoxReturn, ProgramIr, PushPopOp, RegBinaryData, RegView, RegWriteValue,
    SectionRef, SectionSetMode, SendMessageParam, ShowWindowState, VarRef, VariableTable,
    WinVerField,
};
use crate::lang::{LangTablePlanner, NlfStringId};
use crate::pe::IDC_BRANDIMAGE;

use crate::compiler::checked_i32;
use crate::compiler::codegen::resolve::{
    resolve_var, CallFixup, GetFunctionAddrFixup, GetLabelAddrFixup, JumpFixup,
};
use crate::compiler::datablock::DatablockPacker;
use crate::compiler::error::CompileError;
use crate::compiler::strings::StringPool;

// Win32 registry types (`Source/Platform.h` / `script.cpp`).
const REG_NONE: i32 = 0;
const REG_SZ: i32 = 1;
const REG_EXPAND_SZ: i32 = 2;
const REG_BINARY: i32 = 3;
const REG_DWORD: i32 = 4;
const REG_MULTI_SZ: i32 = 7;

// Win32 SHFileOperation flags (`EW_COPYFILES`, `script.cpp:3448-3470`).
const FOF_SILENT: i32 = 0x0004;
const FOF_NOCONFIRMATION: i32 = 0x0010;
const FOF_FILESONLY: i32 = 0x0080;
const FOF_SIMPLEPROGRESS: i32 = 0x0100;
const FOF_NOCONFIRMMKDIR: i32 = 0x0200;
const FOF_NOERRORUI: i32 = 0x0400;

// Win32 ShellExecuteEx mask flags (`EW_SHELLEXEC`, `script.cpp:3083-3090`).
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const SEE_MASK_FLAG_DDEWAIT: u32 = 0x0000_0100;
const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;

// Win32 WOW64 registry view flags (`EW_SETFLAG`, `script.cpp:4275`).
const KEY_WOW64_64KEY: i32 = 0x0100;
const KEY_WOW64_32KEY: i32 = 0x0200;

// `EW_REBOOT` magic sentinel (`script.cpp:4698`).
const REBOOT_MAGIC: i32 = 0x0BAD_F00D;

pub(crate) struct CodeEmitter<'a> {
    pub program: &'a ProgramIr,
    pub vars: &'a VariableTable,
    pub is_64bit: bool,
    pub packer: &'a mut DatablockPacker,
    pub pool: &'a mut StringPool,
    pub planner: &'a mut LangTablePlanner,
    pub entries: &'a mut Vec<Entry>,
    pub skip_map: &'a mut Vec<bool>,
    pub jump_fixups: &'a mut Vec<JumpFixup>,
    pub call_fixups: &'a mut Vec<CallFixup>,
    pub label_addr_fixups: &'a mut Vec<GetLabelAddrFixup>,
    pub fn_addr_fixups: &'a mut Vec<GetFunctionAddrFixup>,
    pub write_uninstaller_entries: &'a mut Vec<usize>,
    pub branding_image_entries: &'a mut Vec<usize>,
    pub scope_idx: usize,
    pub context: &'a str,
}

impl<'a> CodeEmitter<'a> {
    fn add_str(&mut self, s: &str) -> Result<i32, CompileError> {
        self.pool.add_string(s, self.vars, self.planner)
    }

    fn add_int(&mut self, v: i32) -> Result<i32, CompileError> {
        self.pool.add_intstring(v, self.vars, self.planner)
    }

    fn var_i32(&self, v: &VarRef) -> Result<i32, CompileError> {
        Ok(resolve_var(self.vars, v, self.context)? as i32)
    }

    fn push_entry(&mut self, entry: Entry, is_continuation: bool) -> usize {
        let idx = self.entries.len();
        self.entries.push(entry);
        self.skip_map.push(is_continuation);
        idx
    }

    fn record_jump(&mut self, entry_idx: usize, operand_idx: usize, target: &JumpTarget) {
        if matches!(target, JumpTarget::Next | JumpTarget::Nop) {
            return;
        }
        self.jump_fixups.push(JumpFixup {
            entry_idx,
            operand_idx,
            target: target.clone(),
            scope_idx: self.scope_idx,
            context: self.context.to_string(),
        });
    }

    pub(crate) fn emit_body(
        &mut self,
        body: &[IrStmt],
        local_labels: &mut HashMap<String, usize>,
        global_labels: &mut HashMap<String, usize>,
        added_size_kb: &mut i64,
    ) -> Result<(), CompileError> {
        for stmt in body {
            match stmt {
                IrStmt::Label(label) => {
                    let addr = self.entries.len();
                    let lower = label.to_ascii_lowercase();
                    if label.starts_with('.') {
                        global_labels.insert(lower, addr);
                    } else {
                        local_labels.insert(lower, addr);
                    }
                }
                IrStmt::Instruction(inst) => {
                    self.emit_instruction(inst, added_size_kb)?;
                }
            }
        }
        Ok(())
    }

    fn emit_instruction(
        &mut self,
        inst: &IrInstruction,
        added_size_kb: &mut i64,
    ) -> Result<(), CompileError> {
        match inst {
            IrInstruction::InvalidOpcode => {
                self.push_entry(Entry::new(Opcode::InvalidOpcode, [0; 6]), false);
            }

            IrInstruction::Ret => {
                self.push_entry(Entry::new(Opcode::Ret, [0; 6]), false);
            }

            IrInstruction::Nop => {
                self.push_entry(Entry::new(Opcode::Nop, [0; 6]), false);
            }

            IrInstruction::Goto { target } => {
                let idx = self.push_entry(Entry::new(Opcode::Nop, [0; 6]), false);
                self.record_jump(idx, 0, target);
            }

            IrInstruction::Abort { message } => {
                let msg = match message {
                    Some(m) => self.add_str(m.as_str())?,
                    None => 0,
                };
                self.push_entry(Entry::new(Opcode::Abort, [msg, 0, 0, 0, 0, 0]), false);
            }

            IrInstruction::Quit => {
                self.push_entry(Entry::new(Opcode::Quit, [0; 6]), false);
            }

            IrInstruction::Call { target } => {
                let idx = self.push_entry(Entry::new(Opcode::Call, [0; 6]), false);
                self.call_fixups.push(CallFixup {
                    entry_idx: idx,
                    target: target.clone(),
                    scope_idx: self.scope_idx,
                    context: self.context.to_string(),
                });
            }

            IrInstruction::DetailPrint { text, update_flag } => {
                let s = self.add_str(text.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::UpdateText,
                        [s, update_flag.unwrap_or(0), 0, 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::Sleep { duration_ms } => {
                let ms = self.add_str(duration_ms.as_str())?;
                self.push_entry(Entry::new(Opcode::Sleep, [ms, 0, 0, 0, 0, 0]), false);
            }

            IrInstruction::BringToFront => {
                // Exact `script.cpp:3529-3538`: ShowWindow($HWNDPARENT, SW_SHOW=5) + BringToFront
                let hwnd = self.add_str("$HWNDPARENT")?;
                let sw_show = self.add_int(5)?;
                self.push_entry(
                    Entry::new(Opcode::ShowWindow, [hwnd, sw_show, 0, 0, 0, 0]),
                    false,
                );
                self.push_entry(Entry::new(Opcode::BringToFront, [0; 6]), true);
            }

            IrInstruction::SetDetailsView {
                list_action,
                button_action,
            } => {
                self.push_entry(
                    Entry::new(
                        Opcode::ChDetailsView,
                        [list_action.to_i32(), button_action.to_i32(), 0, 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::SetFileAttributes { path, attributes } => {
                let p = self.add_str(path.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::SetFileAttributes,
                        [p, attributes.raw() as i32, 0, 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::CreateDir {
                path,
                set_out_path,
                restrict_acl,
            } => {
                let p = self.add_str(path.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::CreateDir,
                        [p, i32::from(*set_out_path), i32::from(*restrict_acl), 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::IfFileExists {
                path,
                if_exists,
                if_not_exists,
            } => {
                let p = self.add_str(path.as_str())?;
                let idx =
                    self.push_entry(Entry::new(Opcode::IfFileExists, [p, 0, 0, 0, 0, 0]), false);
                self.record_jump(idx, 1, if_exists);
                self.record_jump(idx, 2, if_not_exists);
            }

            IrInstruction::SetFlag { flag, value } => {
                let flag_id = flag.to_u32() as i32;
                let (o1, o2, o3) = match value {
                    FlagValue::Set(expr) => (self.add_str(expr.as_str())?, 0, 0),
                    FlagValue::RestoreLastUsed => (0, 1, 0),
                    FlagValue::RegView(rv) => match rv {
                        RegView::Default => (self.add_int(0)?, 0, 0),
                        RegView::View32 => {
                            let v = if self.is_64bit { KEY_WOW64_32KEY } else { 0 };
                            (self.add_int(v)?, 0, 0)
                        }
                        RegView::View64 => {
                            let v = if self.is_64bit { 0 } else { KEY_WOW64_64KEY };
                            (self.add_int(v)?, 0, 0)
                        }
                        RegView::LastUsed => (0, 1, 0),
                    },
                    FlagValue::SetWithHackSave(expr) => (self.add_str(expr.as_str())?, -1, 0),
                    FlagValue::RestoreHack => (0, 1, -1),
                };
                self.push_entry(
                    Entry::new(Opcode::SetFlag, [flag_id, o1, o2, o3, 0, 0]),
                    false,
                );
            }

            IrInstruction::IfFlag {
                flag,
                if_set,
                if_not_set,
                new_value_mask,
            } => {
                let idx = self.push_entry(
                    Entry::new(
                        Opcode::IfFlag,
                        [0, 0, flag.to_u32() as i32, *new_value_mask, 0, 0],
                    ),
                    false,
                );
                self.record_jump(idx, 0, if_set);
                self.record_jump(idx, 1, if_not_set);
            }

            IrInstruction::GetFlag { output, flag } => {
                let out_v = self.var_i32(output)?;
                self.push_entry(
                    Entry::new(Opcode::GetFlag, [out_v, flag.to_u32() as i32, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::Rename {
                source,
                dest,
                reboot_ok,
            } => {
                let s = self.add_str(source.as_str())?;
                let d = self.add_str(dest.as_str())?;
                let detail = self.add_str(&format!("{}->{}", source.as_str(), dest.as_str()))?;
                self.push_entry(
                    Entry::new(
                        Opcode::Rename,
                        [s, d, i32::from(*reboot_ok), detail, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::GetFullPathName {
                output,
                input,
                short_name,
            } => {
                // `script.cpp:4123-4125`: offsets[0]=input, offsets[1]=output_var, offsets[2]=!short
                let inp = self.add_str(input.as_str())?;
                let out_v = self.var_i32(output)?;
                self.push_entry(
                    Entry::new(
                        Opcode::GetFullPathName,
                        [inp, out_v, i32::from(!*short_name), 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::SearchPath { output, filename } => {
                let out_v = self.var_i32(output)?;
                let f = self.add_str(filename.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::SearchPath, [out_v, f, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::GetTempFileName { output, base_dir } => {
                let out_v = self.var_i32(output)?;
                let dir = if base_dir.is_empty() {
                    self.add_str("$TEMP")?
                } else {
                    self.add_str(base_dir.as_str())?
                };
                self.push_entry(
                    Entry::new(Opcode::GetTempFileName, [out_v, dir, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::ExtractFile {
                output_name,
                asset,
                overwrite,
                allow_skip_files,
                timestamp,
                add_size,
            } => {
                let db_offset = self.packer.asset_offset(*asset)?;
                if *add_size {
                    let file_size = self.packer.asset_size(*asset);
                    *added_size_kb += (file_size.saturating_add(1023) / 1024) as i64;
                }

                let mb_flags: u32 = if *allow_skip_files {
                    MessageBoxFlags::MB_ABORTRETRYIGNORE.raw()
                        | MessageBoxFlags::MB_ICONSTOP.raw()
                        | ((MessageBoxReturn::IdIgnore.to_i32() as u32) << 21)
                } else {
                    MessageBoxFlags::MB_RETRYCANCEL.raw()
                        | MessageBoxFlags::MB_ICONSTOP.raw()
                        | ((MessageBoxReturn::IdCancel.to_i32() as u32) << 21)
                };
                let o0 = (overwrite.to_nsis_flag() | (mb_flags << 3)) as i32;
                let o1 = self.add_str(output_name.as_str())?;
                let o2 = checked_i32(db_offset as usize, "extract datablock offset")?;
                let (ft_low, ft_high) = match timestamp {
                    Some(ts) => (ts.low as i32, ts.high as i32),
                    None => (-1, -1),
                };
                let err_str = self.planner.define_inner_lang_string(if *allow_skip_files {
                    NlfStringId::FileError
                } else {
                    NlfStringId::FileErrorNoIgnore
                })?;

                self.push_entry(
                    Entry::new(Opcode::ExtractFile, [o0, o1, o2, ft_low, ft_high, err_str]),
                    false,
                );
            }

            IrInstruction::DeleteFile { path, reboot_ok } => {
                let p = self.add_str(path.as_str())?;
                let flags = if *reboot_ok { DEL_REBOOT as i32 } else { 0 };
                self.push_entry(
                    Entry::new(Opcode::DeleteFile, [p, flags, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::MessageBox {
                flags,
                text,
                silent_default,
                on_return1,
                on_return2,
            } => {
                let mut packed_flags = flags.raw();
                if let Some(sd) = silent_default {
                    packed_flags |= (sd.to_i32() as u32) << 21;
                }
                let txt = self.add_str(text.as_str())?;
                let ret1 = on_return1.as_ref().map_or(0, |(r, _)| r.to_i32());
                let ret2 = on_return2.as_ref().map_or(0, |(r, _)| r.to_i32());

                let idx = self.push_entry(
                    Entry::new(
                        Opcode::MessageBox,
                        [packed_flags as i32, txt, ret1, 0, ret2, 0],
                    ),
                    false,
                );
                if let Some((_, ref t1)) = on_return1 {
                    self.record_jump(idx, 3, t1);
                }
                if let Some((_, ref t2)) = on_return2 {
                    self.record_jump(idx, 5, t2);
                }
            }

            IrInstruction::RmDir {
                path,
                recursive,
                reboot_ok,
            } => {
                let p = self.add_str(path.as_str())?;
                let mut flags = DEL_DIR;
                if *recursive {
                    flags |= DEL_RECURSE;
                }
                if *reboot_ok {
                    flags |= DEL_REBOOT;
                }
                self.push_entry(
                    Entry::new(Opcode::RmDir, [p, flags as i32, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::StrLen { output, input } => {
                let out_v = self.var_i32(output)?;
                let inp = self.add_str(input.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::StrLen, [out_v, inp, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::AssignVar {
                target,
                value,
                max_len,
                start_offset,
                ..
            } => {
                let dst = self.var_i32(target)?;
                let val = self.add_str(value.as_str())?;
                let ml = match max_len {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let so = match start_offset {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                self.push_entry(
                    Entry::new(Opcode::AssignVar, [dst, val, ml, so, 0, 0]),
                    false,
                );
            }

            IrInstruction::StrCmp {
                lhs,
                rhs,
                if_equal,
                if_not_equal,
                case_sensitive,
            } => {
                let a = self.add_str(lhs.as_str())?;
                let b = self.add_str(rhs.as_str())?;
                let idx = self.push_entry(
                    Entry::new(
                        Opcode::StrCmp,
                        [a, b, 0, 0, i32::from(*case_sensitive), 0],
                    ),
                    false,
                );
                self.record_jump(idx, 2, if_equal);
                self.record_jump(idx, 3, if_not_equal);
            }

            IrInstruction::ReadEnvStr {
                output,
                input,
                fail_if_unexpanded,
            } => {
                let out_v = self.var_i32(output)?;
                let raw = input.as_str();
                let inp = if *fail_if_unexpanded
                    && !(raw.len() >= 2 && raw.starts_with('%') && raw.ends_with('%'))
                {
                    self.add_str(&format!("%{raw}%"))?
                } else {
                    self.add_str(raw)?
                };
                self.push_entry(
                    Entry::new(
                        Opcode::ReadEnvStr,
                        [out_v, inp, i32::from(*fail_if_unexpanded), 0, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::IntCmp {
                lhs,
                rhs,
                if_equal,
                if_less,
                if_greater,
                unsigned,
                width,
            } => {
                let a = self.add_str(lhs.as_str())?;
                let b = self.add_str(rhs.as_str())?;
                let mut flags = i32::from(*unsigned);
                if self.is_64bit && *width != IntCmpWidth::Bits32 {
                    flags |= 0x8000;
                }
                let idx = self.push_entry(
                    Entry::new(Opcode::IntCmp, [a, b, 0, 0, 0, flags]),
                    false,
                );
                self.record_jump(idx, 2, if_equal);
                self.record_jump(idx, 3, if_less);
                self.record_jump(idx, 4, if_greater);
            }

            IrInstruction::IntOp {
                output,
                lhs,
                rhs,
                op,
            } => {
                let out_v = self.var_i32(output)?;
                let a = self.add_str(lhs.as_str())?;
                let (b, op_code) = match op {
                    IntOpKind::BitNot => {
                        let mask = if self.is_64bit {
                            "0xFFFFFFFFFFFFFFFF"
                        } else {
                            "0xFFFFFFFF"
                        };
                        (self.add_str(mask)?, 6)
                    }
                    IntOpKind::LogicalNot => (0, 7),
                    other => {
                        let rhs_s = match rhs {
                            Some(r) => self.add_str(r.as_str())?,
                            None => 0,
                        };
                        (rhs_s, other.to_nsis_op_code().unwrap_or(0))
                    }
                };
                self.push_entry(
                    Entry::new(Opcode::IntOp, [out_v, a, b, op_code, 0, 0]),
                    false,
                );
            }

            IrInstruction::IntFmt {
                output,
                format,
                input,
                mode,
            } => {
                let out_v = self.var_i32(output)?;
                let fmt = self.add_str(format.as_str())?;
                let inp = self.add_str(input.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::IntFmt,
                        [out_v, fmt, inp, i32::from(*mode == IntFmtMode::Int64), 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::PushPop(op) => match op {
                PushPopOp::Push(expr) => {
                    let s = self.add_str(expr.as_str())?;
                    self.push_entry(Entry::new(Opcode::PushPop, [s, 0, 0, 0, 0, 0]), false);
                }
                PushPopOp::Pop(var) => {
                    let v = self.var_i32(var)?;
                    self.push_entry(Entry::new(Opcode::PushPop, [v, 1, 0, 0, 0, 0]), false);
                }
                PushPopOp::ExchStack(depth) => {
                    self.push_entry(
                        Entry::new(Opcode::PushPop, [0, 0, *depth as i32, 0, 0, 0]),
                        false,
                    );
                }
                PushPopOp::ExchVar(var) => {
                    // Exact `script.cpp:4771-4784`: Push $var, Exch 1, Pop $var (2nd & 3rd skipped in relative jumps)
                    let var_token = var.to_nsis_token();
                    let s = self.add_str(&var_token)?;
                    let v = self.var_i32(var)?;
                    self.push_entry(Entry::new(Opcode::PushPop, [s, 0, 0, 0, 0, 0]), false);
                    self.push_entry(Entry::new(Opcode::PushPop, [0, 0, 1, 0, 0, 0]), true);
                    self.push_entry(Entry::new(Opcode::PushPop, [v, 1, 0, 0, 0, 0]), true);
                }
            },

            IrInstruction::FindWindow {
                output,
                class,
                title,
                parent,
                after,
            } => {
                let out_v = self.var_i32(output)?;
                let cls = self.add_str(class.as_str())?;
                let ttl = match title {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let par = match parent {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let aft = match after {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                self.push_entry(
                    Entry::new(Opcode::FindWindow, [out_v, cls, ttl, par, aft, 0]),
                    false,
                );
            }

            IrInstruction::SendMessage {
                output,
                hwnd,
                msg,
                wparam,
                lparam,
                timeout_ms,
            } => {
                let out_v = match output {
                    Some(v) => self.var_i32(v)?,
                    None => -1,
                };
                let h = self.add_str(hwnd.as_str())?;
                let m = self.add_str(msg.as_str())?;
                let mut flags_timeout: u32 = timeout_ms.unwrap_or(0) << 2;
                let wp = match wparam {
                    SendMessageParam::Int(e) => self.add_str(e.as_str())?,
                    SendMessageParam::Str(e) => {
                        flags_timeout |= 1;
                        self.add_str(e.as_str())?
                    }
                };
                let lp = match lparam {
                    SendMessageParam::Int(e) => self.add_str(e.as_str())?,
                    SendMessageParam::Str(e) => {
                        flags_timeout |= 2;
                        self.add_str(e.as_str())?
                    }
                };
                self.push_entry(
                    Entry::new(
                        Opcode::SendMessage,
                        [out_v, h, m, wp, lp, flags_timeout as i32],
                    ),
                    false,
                );
            }

            IrInstruction::IsWindow {
                hwnd,
                if_window,
                if_not_window,
            } => {
                let h = self.add_str(hwnd.as_str())?;
                let idx =
                    self.push_entry(Entry::new(Opcode::IsWindow, [h, 0, 0, 0, 0, 0]), false);
                self.record_jump(idx, 1, if_window);
                self.record_jump(idx, 2, if_not_window);
            }

            IrInstruction::GetDlgItem {
                output,
                dialog,
                item_id,
            } => {
                let out_v = self.var_i32(output)?;
                let dlg = self.add_str(dialog.as_str())?;
                let item = self.add_str(item_id.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::GetDlgItem, [out_v, dlg, item, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::SetCtlColors { hwnd, colors_index } => {
                let h = self.add_str(hwnd.as_str())?;
                let stride = if self.is_64bit {
                    CTLCOLORS_SIZE_64
                } else {
                    CTLCOLORS_SIZE_32
                };
                let byte_offset = checked_i32(
                    colors_index.saturating_mul(stride),
                    "SetCtlColors byte offset",
                )?;
                self.push_entry(
                    Entry::new(Opcode::SetCtlColors, [h, byte_offset, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::LoadAndSetImage {
                control,
                image_type,
                lr_flags,
                image_id,
                exe_resource,
                fit_width,
                fit_height,
                output,
            } => {
                // Exact `script.cpp:4860-4920`:
                // offsets[0]=outvar(-1 if none), offsets[1]=image_id/str, offsets[2]=hwnd/ctrl_id, offsets[3]=flags
                let out_v = match output {
                    Some(v) => self.var_i32(v)?,
                    None => -1,
                };
                let mut flags: u32 = (image_type.to_u32() & LASIM_IMAGE) | (*lr_flags & LASIM_LR);
                if *exe_resource {
                    flags |= LASIF_EXERES;
                }
                if *fit_width {
                    flags |= LASIF_FITCTLW;
                }
                if *fit_height {
                    flags |= LASIF_FITCTLH;
                }
                let o1 = match image_id {
                    ImageId::String(s) => {
                        flags |= LASIF_STRID;
                        self.add_str(s.as_str())?
                    }
                    ImageId::ResourceId(id) => *id as i32,
                };
                let mut needs_branding_fixup = false;
                let o2 = match control {
                    ImageControlTarget::Hwnd(h) => {
                        flags |= LASIF_HWND;
                        self.add_str(h.as_str())?
                    }
                    ImageControlTarget::DlgItemId(id) => *id as i32,
                    ImageControlTarget::DefaultBrandingImage => {
                        needs_branding_fixup = true;
                        IDC_BRANDIMAGE as i32
                    }
                };
                let idx = self.push_entry(
                    Entry::new(
                        Opcode::LoadAndSetImage,
                        [out_v, o1, o2, flags as i32, 0, 0],
                    ),
                    false,
                );
                if needs_branding_fixup {
                    self.branding_image_entries.push(idx);
                }
            }

            IrInstruction::CreateFont {
                output,
                face_name,
                height,
                weight,
                italic,
                underline,
                strike_out,
            } => {
                let out_v = self.var_i32(output)?;
                let face = self.add_str(face_name.as_str())?;
                let h = match height {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let w = match weight {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let flags = i32::from(*italic)
                    | (i32::from(*underline) << 1)
                    | (i32::from(*strike_out) << 2);
                self.push_entry(
                    Entry::new(Opcode::CreateFont, [out_v, face, h, w, flags, 0]),
                    false,
                );
            }

            IrInstruction::ShowWindow {
                hwnd,
                state,
                is_hide_window,
                enable_window,
            } => {
                let h = self.add_str(hwnd.as_str())?;
                let st = match state {
                    ShowWindowState::Cmd(c) => self.add_int(c.to_i32())?,
                    ShowWindowState::Expr(e) => self.add_str(e.as_str())?,
                };
                self.push_entry(
                    Entry::new(
                        Opcode::ShowWindow,
                        [h, st, i32::from(*is_hide_window), i32::from(*enable_window), 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::ShellExec {
                verb,
                file,
                parameters,
                show_cmd,
                wait,
                see_mask_flags,
                allow_error_ui,
            } => {
                let v = self.add_str(verb.as_str())?;
                let f = self.add_str(file.as_str())?;
                let p = match parameters {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let mut mask = SEE_MASK_FLAG_DDEWAIT | *see_mask_flags;
                if !*allow_error_ui {
                    mask |= SEE_MASK_FLAG_NO_UI;
                }
                if *wait {
                    mask |= SEE_MASK_NOCLOSEPROCESS;
                }
                let detail_str = if verb.is_empty() {
                    file.as_str().to_string()
                } else {
                    format!("{} {}", verb.as_str(), file.as_str())
                };
                let detail = self.add_str(&detail_str)?;
                self.push_entry(
                    Entry::new(
                        Opcode::ShellExec,
                        [v, f, p, show_cmd.to_i32(), mask as i32, detail],
                    ),
                    false,
                );
            }

            IrInstruction::Execute {
                command_line,
                wait,
                exit_code_output,
            } => {
                let cmd = self.add_str(command_line.as_str())?;
                let out_v = match exit_code_output {
                    Some(v) => self.var_i32(v)?,
                    None => -1,
                };
                let wait_flag = if *wait || exit_code_output.is_some() {
                    1
                } else {
                    0
                };
                self.push_entry(
                    Entry::new(Opcode::Execute, [cmd, out_v, wait_flag, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::GetFileTime {
                file,
                high_output,
                low_output,
            } => {
                let hi = self.var_i32(high_output)?;
                let lo = self.var_i32(low_output)?;
                let f = self.add_str(file.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::GetFileTime, [hi, lo, f, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::GetDllVersion {
                file,
                high_output,
                low_output,
                product_version,
            } => {
                let hi = self.var_i32(high_output)?;
                let lo = self.var_i32(low_output)?;
                let f = self.add_str(file.as_str())?;
                let pv = if *product_version { 2 } else { 0 };
                self.push_entry(
                    Entry::new(Opcode::GetDllVersion, [hi, lo, f, pv, 0, 0]),
                    false,
                );
            }

            IrInstruction::RegisterDll {
                dll_path,
                function,
                mode,
                no_unload,
                use_loaded_module,
            } => {
                let dll = self.add_str(dll_path.as_str())?;
                let func = self.add_str(function.as_str())?;
                let mode_param = match mode {
                    DllCallMode::Register => {
                        self.planner.define_inner_lang_string(NlfStringId::Registering)?
                    }
                    DllCallMode::Unregister => self
                        .planner
                        .define_inner_lang_string(NlfStringId::Unregistering)?,
                    DllCallMode::PluginCall => 0,
                };
                self.push_entry(
                    Entry::new(
                        Opcode::RegisterDll,
                        [
                            dll,
                            func,
                            mode_param,
                            i32::from(*no_unload),
                            i32::from(*use_loaded_module),
                            0,
                        ],
                    ),
                    false,
                );
            }

            IrInstruction::CreateShortcut {
                link_path,
                target_path,
                parameters,
                icon_file,
                icon_index,
                show_cmd,
                hotkey,
                description,
                no_working_dir,
            } => {
                let lnk = self.add_str(link_path.as_str())?;
                let tgt = self.add_str(target_path.as_str())?;
                let parms = match parameters {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let icon = match icon_file {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                let mut packed: u32 = u32::from(*icon_index);
                if *no_working_dir {
                    packed |= CS_NWD;
                }
                if let Some(sc) = show_cmd {
                    packed |= ((sc.to_i32() as u32) & 0x7) << CS_SC_SHIFT;
                }
                packed |= u32::from(*hotkey) << CS_HK_SHIFT;

                let desc = match description {
                    Some(s) => self.add_str(s.as_str())?,
                    None => 0,
                };
                self.push_entry(
                    Entry::new(
                        Opcode::CreateShortcut,
                        [lnk, tgt, parms, icon, packed as i32, desc],
                    ),
                    false,
                );
            }

            IrInstruction::CopyFiles {
                source,
                dest,
                silent,
                files_only,
                size_kb,
            } => {
                let s = self.add_str(source.as_str())?;
                let d = self.add_str(dest.as_str())?;
                let mut flags = FOF_NOCONFIRMATION | FOF_NOCONFIRMMKDIR | FOF_NOERRORUI;
                flags |= if *silent {
                    FOF_SILENT
                } else {
                    FOF_SIMPLEPROGRESS
                };
                if *files_only {
                    flags |= FOF_FILESONLY;
                }
                let detail = self.add_str(&format!("$(^CopyTo){}", dest.as_str()))?;
                if let Some(kb) = size_kb {
                    *added_size_kb += i64::from(*kb);
                }
                self.push_entry(
                    Entry::new(Opcode::CopyFiles, [s, d, flags, detail, 0, 0]),
                    false,
                );
            }

            IrInstruction::Reboot => {
                // Exact `script.cpp:4698-4706`: EW_REBOOT(0xbadf00d) + EW_QUIT
                self.push_entry(
                    Entry::new(Opcode::Reboot, [REBOOT_MAGIC, 0, 0, 0, 0, 0]),
                    false,
                );
                self.push_entry(Entry::new(Opcode::Quit, [0; 6]), true);
                self.planner
                    .define_inner_lang_string(NlfStringId::InstCorrupted)?;
            }

            IrInstruction::WriteIni { ini_file, action } => {
                let file = self.add_str(ini_file.as_str())?;
                let offsets = match action {
                    IniWriteAction::WriteStr {
                        section,
                        key,
                        value,
                    } => {
                        let sec = self.add_str(section.as_str())?;
                        let k = self.add_str(key.as_str())?;
                        let v = self.add_str(value.as_str())?;
                        [sec, k, v, file, 1, 0]
                    }
                    IniWriteAction::DeleteStr { section, key } => {
                        let sec = self.add_str(section.as_str())?;
                        let k = self.add_str(key.as_str())?;
                        [sec, k, 0, file, 0, 0]
                    }
                    IniWriteAction::DeleteSection { section } => {
                        let sec = self.add_str(section.as_str())?;
                        [sec, 0, 0, file, 0, 0]
                    }
                    IniWriteAction::Flush => [0, 0, 0, file, 0, 0],
                };
                self.push_entry(Entry::new(Opcode::WriteIni, offsets), false);
            }

            IrInstruction::ReadIniStr {
                output,
                ini_file,
                section,
                key,
            } => {
                let out_v = self.var_i32(output)?;
                let sec = self.add_str(section.as_str())?;
                let k = self.add_str(key.as_str())?;
                let f = self.add_str(ini_file.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::ReadIniStr, [out_v, sec, k, f, 0, 0]),
                    false,
                );
            }

            IrInstruction::DelReg {
                root,
                subkey,
                action,
            } => {
                let sk = self.add_str(subkey.as_str())?;
                let offsets = match action {
                    DelRegAction::Value(val_name) => {
                        let vn = self.add_str(val_name.as_str())?;
                        [0, root.to_nsis_i32(), sk, vn, DELREG_VALUE as i32, 0]
                    }
                    DelRegAction::Key {
                        only_if_no_subkeys,
                        only_if_no_values,
                    } => {
                        let mut flags = DELREG_KEY | (root.sam_view_bits() << DELREGKEYFLAGSSHIFT);
                        if *only_if_no_subkeys {
                            flags |= DELREGKEY_ONLYIFNOSUBKEYS << DELREGKEYFLAGSSHIFT;
                        }
                        if *only_if_no_values {
                            flags |= DELREGKEY_ONLYIFNOVALUES << DELREGKEYFLAGSSHIFT;
                        }
                        [0, root.base_raw() as i32, sk, 0, flags as i32, 0]
                    }
                };
                self.push_entry(Entry::new(Opcode::DelReg, offsets), false);
            }

            IrInstruction::WriteReg {
                root,
                subkey,
                value_name,
                value,
            } => {
                let sk = self.add_str(subkey.as_str())?;
                let vn = self.add_str(value_name.as_str())?;
                let (o3, reg_type, real_type) = match value {
                    RegWriteValue::Str(s) => (self.add_str(s.as_str())?, REG_SZ, REG_SZ),
                    RegWriteValue::ExpandStr(s) => {
                        (self.add_str(s.as_str())?, REG_SZ, REG_EXPAND_SZ)
                    }
                    RegWriteValue::Dword(s) => (self.add_str(s.as_str())?, REG_DWORD, REG_DWORD),
                    RegWriteValue::Binary(bin) => {
                        let off = self.pack_reg_binary(bin)?;
                        (off, REG_BINARY, REG_BINARY)
                    }
                    RegWriteValue::MultiStr(bin) => {
                        let off = self.pack_reg_binary(bin)?;
                        (off, REG_BINARY, REG_MULTI_SZ)
                    }
                    RegWriteValue::None(bin) => {
                        let off = self.pack_reg_binary(bin)?;
                        (off, REG_BINARY, REG_NONE)
                    }
                };
                self.push_entry(
                    Entry::new(
                        Opcode::WriteReg,
                        [root.to_nsis_i32(), sk, vn, o3, reg_type, real_type],
                    ),
                    false,
                );
            }

            IrInstruction::ReadRegStr {
                output,
                root,
                subkey,
                value_name,
                as_dword,
            } => {
                let out_v = self.var_i32(output)?;
                let sk = self.add_str(subkey.as_str())?;
                let vn = self.add_str(value_name.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::ReadRegStr,
                        [out_v, root.to_nsis_i32(), sk, vn, i32::from(*as_dword), 0],
                    ),
                    false,
                );
            }

            IrInstruction::RegEnum {
                output,
                root,
                subkey,
                index,
                enumerate_keys,
            } => {
                let out_v = self.var_i32(output)?;
                let sk = self.add_str(subkey.as_str())?;
                let idx_s = self.add_str(index.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::RegEnum,
                        [
                            out_v,
                            root.to_nsis_i32(),
                            sk,
                            idx_s,
                            i32::from(*enumerate_keys),
                            0,
                        ],
                    ),
                    false,
                );
            }

            IrInstruction::FileClose { handle } => {
                let h = self.var_i32(handle)?;
                self.push_entry(Entry::new(Opcode::FClose, [h, 0, 0, 0, 0, 0]), false);
            }

            IrInstruction::FileOpen {
                handle_output,
                path,
                mode,
            } => {
                let h = self.var_i32(handle_output)?;
                let (access, disposition) = mode.to_win32_modes();
                let p = self.add_str(path.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::FOpen,
                        [h, access as i32, disposition as i32, p, 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::FileWrite {
                handle,
                data,
                write_byte,
            } => {
                let h = self.var_i32(handle)?;
                let d = self.add_str(data.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::FPuts, [h, d, i32::from(*write_byte), 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::FileRead {
                handle,
                output,
                max_len,
                read_byte,
            } => {
                let h = self.var_i32(handle)?;
                let out_v = self.var_i32(output)?;
                let ml = if *read_byte {
                    self.add_int(1)?
                } else if let Some(s) = max_len {
                    self.add_str(s.as_str())?
                } else {
                    self.add_int(1023)?
                };
                self.push_entry(
                    Entry::new(Opcode::FGets, [h, out_v, ml, i32::from(*read_byte), 0, 0]),
                    false,
                );
            }

            IrInstruction::FileSeek {
                handle,
                offset,
                origin,
                position_output,
            } => {
                let h = self.var_i32(handle)?;
                let pos = match position_output {
                    Some(v) => self.var_i32(v)?,
                    None => -1,
                };
                let off = self.add_str(offset.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::FSeek, [h, pos, off, origin.to_i32(), 0, 0]),
                    false,
                );
            }

            IrInstruction::FindClose { handle } => {
                let h = self.var_i32(handle)?;
                self.push_entry(Entry::new(Opcode::FindClose, [h, 0, 0, 0, 0, 0]), false);
            }

            IrInstruction::FindNext {
                handle,
                filename_output,
            } => {
                // `script.cpp`: offsets[0]=filename_output, offsets[1]=handle
                let fname = self.var_i32(filename_output)?;
                let h = self.var_i32(handle)?;
                self.push_entry(
                    Entry::new(Opcode::FindNext, [fname, h, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::FindFirst {
                handle_output,
                filename_output,
                filespec,
            } => {
                // `script.cpp`: offsets[0]=filename_output, offsets[1]=handle_output, offsets[2]=filespec
                let fname = self.var_i32(filename_output)?;
                let h = self.var_i32(handle_output)?;
                let spec = self.add_str(filespec.as_str())?;
                self.push_entry(
                    Entry::new(Opcode::FindFirst, [fname, h, spec, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::WriteUninstaller { path } => {
                // `script.cpp:2583-2593`: offsets[0]=path, offsets[1..2] patched in uninstall_generate,
                // offsets[3]="$INSTDIR\\<path>"
                let p = self.add_str(path.as_str())?;
                let full = self.add_str(&format!("$INSTDIR\\{}", path.as_str()))?;
                self.planner
                    .define_inner_lang_string(NlfStringId::ErrCreating)?;
                self.planner
                    .define_inner_lang_string(NlfStringId::CreatedUninst)?;
                let idx = self.push_entry(
                    Entry::new(Opcode::WriteUninstaller, [p, 0, 0, full, 0, 0]),
                    false,
                );
                self.write_uninstaller_entries.push(idx);
            }

            IrInstruction::SectionSet { section, mode } => {
                let sec_str = match section {
                    SectionRef::Index(i) => self.add_int(checked_i32(*i, "section index")?)?,
                    SectionRef::Named(id) => {
                        let i = self.program.section_index_by_id(id).ok_or_else(|| {
                            CompileError::UnresolvedSymbol {
                                kind: "section",
                                name: id.clone(),
                                context: self.context.to_string(),
                            }
                        })?;
                        self.add_int(checked_i32(i, "section index")?)?
                    }
                    SectionRef::Dynamic(expr) => self.add_str(expr.as_str())?,
                };

                // Exact `script.cpp` SectionSet/Get encoding (`exec.c:1671-1695`):
                // offsets[0]=sec_idx_str, offsets[1]=val_str_or_out_var, offsets[2]=field_op,
                // offsets[3]=update_flags, offsets[4]=text_str
                let (o1, o2, o3, o4) = match mode {
                    SectionSetMode::GetText(v) => (self.var_i32(v)?, 0, 0, 0),
                    SectionSetMode::GetInstTypes(v) => (self.var_i32(v)?, 1, 0, 0),
                    SectionSetMode::GetFlags(v) => (self.var_i32(v)?, 2, 0, 0),
                    SectionSetMode::GetSize(v) => (self.var_i32(v)?, 5, 0, 0),
                    SectionSetMode::SetText(s) => (0, -1, 0, self.add_str(s.as_str())?),
                    SectionSetMode::SetInstTypes(s) => (self.add_str(s.as_str())?, -2, 0, 0),
                    SectionSetMode::SetFlags(s) => (self.add_str(s.as_str())?, -3, 1, 0),
                    SectionSetMode::SetSize(s) => (self.add_str(s.as_str())?, -6, 0, 0),
                };
                self.push_entry(
                    Entry::new(Opcode::SectionSet, [sec_str, o1, o2, o3, o4, 0]),
                    false,
                );
            }

            IrInstruction::InstTypeSet { mode } => {
                let offsets = match mode {
                    InstTypeSetMode::SetText { index, text } => {
                        let i = self.add_str(index.as_str())?;
                        let t = self.add_str(text.as_str())?;
                        [i, t, 1, 0, 0, 0]
                    }
                    InstTypeSetMode::GetText { index, output } => {
                        let i = self.add_str(index.as_str())?;
                        let v = self.var_i32(output)?;
                        [i, v, 0, 0, 0, 0]
                    }
                    InstTypeSetMode::SetCurrent { index } => {
                        let i = self.add_str(index.as_str())?;
                        [i, 0, 1, 1, 0, 0]
                    }
                    InstTypeSetMode::GetCurrent { output } => {
                        let v = self.var_i32(output)?;
                        [0, v, 0, 1, 0, 0]
                    }
                };
                self.push_entry(Entry::new(Opcode::InstTypeSet, offsets), false);
            }

            IrInstruction::GetOsInfo { output, op } => {
                let out_v = self.var_i32(output)?;
                let offsets = match op {
                    GetOsInfoOp::KnownFolderPath { folder_id } => {
                        let f = self.add_str(folder_id.as_str())?;
                        [0, out_v, f, GETOSINFO_KNOWNFOLDER, 0, 0]
                    }
                    GetOsInfoOp::WinVer(field) => {
                        // `script.cpp:4140-4156`: OsInfo layout = build@0(4), prod@4(1), sp@5(1), min@6(1), maj@7(1)
                        let (cb, field_ofs): (i32, usize) = match field {
                            WinVerField::Major => (1, 7),
                            WinVerField::Minor => (1, 6),
                            WinVerField::Build => (4, 0),
                            WinVerField::ServicePack => (1, 5),
                            WinVerField::Product => (1, 4),
                            WinVerField::NtddiMajMin => (2, 6),
                        };
                        let addr = self.add_int(ABI_OSINFOADDRESS as i32)?;
                        let spec =
                            self.add_int(cb | (((ABI_OSINFOOFFSET + field_ofs) as i32) << 24))?;
                        [0, out_v, addr, GETOSINFO_READMEMORY, spec, 0]
                    }
                    GetOsInfoOp::ReadMemory { address, spec } => {
                        let a = self.add_str(address.as_str())?;
                        let sp = self.add_str(spec.as_str())?;
                        [0, out_v, a, GETOSINFO_READMEMORY, sp, 0]
                    }
                };
                self.push_entry(Entry::new(Opcode::GetOsInfo, offsets), false);
            }

            IrInstruction::ReservedOpcode { operands } => {
                self.push_entry(Entry::new(Opcode::ReservedOpcode, *operands), false);
            }

            IrInstruction::LockWindow { locked } => {
                // `script.cpp:5038` & `exec.c:1785`: on (locked)=0, off (unlocked)=1
                self.push_entry(
                    Entry::new(Opcode::LockWindow, [i32::from(!*locked), 0, 0, 0, 0, 0]),
                    false,
                );
            }

            IrInstruction::FileWriteUtf16Le {
                handle,
                data,
                write_word,
                write_bom,
            } => {
                let h = self.var_i32(handle)?;
                let d = self.add_str(data.as_str())?;
                self.push_entry(
                    Entry::new(
                        Opcode::FPutWs,
                        [h, d, i32::from(*write_word), i32::from(*write_bom), 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::FileReadUtf16Le {
                handle,
                output,
                max_len,
                read_word,
            } => {
                let h = self.var_i32(handle)?;
                let out_v = self.var_i32(output)?;
                let ml = if *read_word {
                    self.add_int(1)?
                } else if let Some(s) = max_len {
                    self.add_str(s.as_str())?
                } else {
                    self.add_int(1023)?
                };
                self.push_entry(
                    Entry::new(
                        Opcode::FGetWs,
                        [h, out_v, ml, i32::from(*read_word), 0, 0],
                    ),
                    false,
                );
            }

            IrInstruction::GetLabelAddr { output, target } => {
                let out_v = resolve_var(self.vars, output, self.context)?;
                let idx = self.push_entry(Entry::new(Opcode::GetLabelAddr, [0; 6]), false);
                self.label_addr_fixups.push(GetLabelAddrFixup {
                    entry_idx: idx,
                    output_var: out_v,
                    target: target.clone(),
                    scope_idx: self.scope_idx,
                    context: self.context.to_string(),
                });
            }

            IrInstruction::GetFunctionAddr { output, function } => {
                let out_v = resolve_var(self.vars, output, self.context)?;
                let idx = self.push_entry(Entry::new(Opcode::GetFunctionAddr, [0; 6]), false);
                self.fn_addr_fixups.push(GetFunctionAddrFixup {
                    entry_idx: idx,
                    output_var: out_v,
                    function: function.clone(),
                    context: self.context.to_string(),
                });
            }
        }
        Ok(())
    }

    fn pack_reg_binary(&mut self, bin: &RegBinaryData) -> Result<i32, CompileError> {
        let off = match bin {
            RegBinaryData::Asset(asset_ref) => self.packer.asset_offset(*asset_ref)?,
            RegBinaryData::Inline(bytes) => self.packer.append_inline_bytes(bytes)?,
        };
        checked_i32(off as usize, "registry binary datablock offset")
    }
}
