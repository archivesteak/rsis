#![allow(dead_code, unused_imports)]
//! Pure-Rust typed stack VM for RSISPAK v1 bytecode, decomposed into mod, host_fs, host_reg, host_proc, host_ui, and host_sys.

mod host_fs;
mod host_proc;
mod host_reg;
mod host_sys;
mod host_ui;

use host_fs::*;
pub(crate) use host_proc::host_process_kill;
pub use host_proc::eval_int64_op;
use host_proc::*;
use host_reg::*;
pub use host_sys::read_native_machine_arch;
use host_sys::*;
#[cfg(test)]
pub(crate) use host_ui::is_safe_send_message;
pub(crate) use host_ui::{
    get_hwnd_class_name, is_allowed_set_window_long_index, is_same_process_hwnd,
    is_safe_send_message_for_class, validate_send_message_handles, validate_spi_buffer,
};
use host_ui::*;


use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::rc::Rc;

use rsis_core::common::{
    CallbackKind, CtlColorsSpec, ExecFlagId, IntWidth, OverwriteMode, RegRoot, RegValueKind,
    RegView, CC_BK, CC_BKB, CC_TEXT, LASIF_EXERES, LASIF_FITCTLH, LASIF_FITCTLW,
    LASIF_STRID, LASIM_IMAGE, LASIM_LR, SF_NAMECHG,
};
use rsis_core::vm::{
    BitOp, CmpOp, CodeTarget, ConstValue, EnvAction, FlagSetMode, HostOp, InstTypePropAction,
    KnownFolderId, ListOp, SectionPropAction, StrOp, SystemIntrinsicOp, UiStringId,
    UninstallerPayload, UserInfoOp, VmInstr, VmModule, WinVerField, FUNC_FLAG_THROW_ON_HOST_ERR,
};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, ERROR_CALL_NOT_IMPLEMENTED, ERROR_NO_MORE_ITEMS, FILETIME,
    GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE, LPARAM, POINT, RECT,
    SYSTEMTIME, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, DeleteObject, InvalidateRect, MapWindowPoints, HBITMAP, HFONT,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CheckTokenMembership, FreeSid, SID_IDENTIFIER_AUTHORITY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DeleteFileW, FileTimeToLocalFileTime, FindClose, FindFirstFileW, FindNextFileW,
    GetDiskFreeSpaceExW, GetDriveTypeW, GetFileAttributesExW, GetFileAttributesW, GetFileSizeEx,
    GetFullPathNameW, GetLogicalDriveStringsW, GetLongPathNameW, GetShortPathNameW, MoveFileW,
    ReadFile, SearchPathW, SetFilePointer, SetFilePointerEx, SetFileTime, CREATE_ALWAYS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN,
    FILE_CURRENT, FILE_END, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
    GET_FILEEX_INFO_LEVELS, INVALID_FILE_ATTRIBUTES, OPEN_ALWAYS, OPEN_EXISTING,
    TRUNCATE_EXISTING, WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Com::{CoCreateGuid, CoFreeUnusedLibraries};
use windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Environment::SetCurrentDirectoryW;
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetProcAddress};
use windows_sys::Win32::System::Time::FileTimeToSystemTime;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyW, RegEnumValueW, RegQueryInfoKeyW, RegSetValueExW, HKEY, KEY_READ,
    KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_NONE, REG_QWORD, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::{
    GetLocalTime, GetNativeSystemInfo, GetSystemTime, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, Sleep, TerminateProcess,
    WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Controls::{InitCommonControlsEx, INITCOMMONCONTROLSEX, PBM_SETPOS};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{
    SHChangeNotify, SHFileOperationW, FOF_FILESONLY, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
    FO_COPY, SHFILEOPSTRUCTW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyCursor, DestroyIcon, FindWindowExW, GetClassNameW, GetClientRect, GetDlgItem,
    GetSystemMetrics, GetWindowRect, GetWindowThreadProcessId, IsWindow, LoadImageW, PostMessageW,
    SendMessageTimeoutW, SendMessageW, SetForegroundWindow, SetWindowPos, SetWindowTextW,
    ShowWindow, SystemParametersInfoW, BM_SETIMAGE, HCURSOR, HICON, IDABORT, IDIGNORE, IDRETRY,
    IMAGE_BITMAP, IMAGE_CURSOR, IMAGE_ICON, LR_LOADFROMFILE, LR_SHARED, MB_ABORTRETRYIGNORE,
    MB_ICONSTOP, MB_RETRYCANCEL, SMTO_ABORTIFHUNG, STM_SETIMAGE, WM_GETFONT, WM_SETREDRAW,
};

use crate::container::{
    apply_uninstaller_icon_patches, strip_pe_authenticode_header, PeChecksum,
};
use crate::resource_ids::IDC_VERSTR;
use crate::state::{GlobalValue, SortedStrMap, StubState, INST_0};
use crate::tchar::{
    add_trailing_slash, char_is_alpha, char_is_lower, char_is_upper, format_int_64,
    format_nsis_int, from_wide, i64tostr, iptrtostr, myatoi, myitoa, replace_all_str,
    slice_utf16_str, str_cmp_ignore_case, str_contains_sub, str_eq_ignore_case, str_find_sub,
    str_to_lower, str_to_upper, strtoi64, strtoiptr, to_wide, validate_filename_str,
    validpathspec, WIN32_PATH_BUF_LEN,
};
use crate::ui::{
    get_window_long_ptr, get_window_text_unbounded, set_window_long_ptr, update_status_text_raw,
    update_status_ui_str,
};
use crate::win32_util::{
    create_directories_recursive, create_shortcut, decode_reg_multi_sz, encode_reg_multi_sz,
    env_delete_var, env_set_var, env_set_var_path, expand_env_unbounded, file_exists,
    get_dll_version_pair, get_env_unbounded, get_reg_root_key_from_enum, get_system_proc,
    has_parent_dir_segment, has_reparse_point_in_ancestors, load_dll_safe, move_file_on_reboot,
    my_create_process_with_app_and_dir, my_delete, my_get_temp_file_name, my_message_box,
    my_open_file_no_reparse, my_open_file_no_reparse_in_base, my_read_file, my_shell_execute_ex,
    my_write_file, reg_delete_script_key, reg_delete_value, reg_key_create, reg_key_open,
    reg_query_value_raw, remove_ro_attr, resolve_known_folder_by_guid, resolve_known_folder_id,
    set_file_attributes_no_reparse, system32_dir_path, user_is_admin_grp_member, utf16le_bom,
    validate_absolute_dest_path, validate_extract_path, ShortcutParams, DEL_DIR, DEL_REBOOT,
    DEL_RECURSE, KEY_FROMSCRIPT,
};

/// Maximum nested VM call stack depth.
pub const MAX_CALL_DEPTH: usize = 256;

/// Maximum VM operand stack height (defense-in-depth against runaway bytecode).
pub const MAX_OPERAND_STACK: usize = 65_536;

/// Maximum single `System::Alloc` / `ReadTextFile` buffer size (64 MiB).
pub(super) const MAX_MANAGED_ALLOC_BYTES: usize = 64 * 1024 * 1024;

/// Maximum graph traversal depth when converting `Value <-> GlobalValue`.
const MAX_VALUE_DEPTH: usize = 32;

// ============================================================================
// Pure-Rust Typed Runtime `Value`
// ============================================================================

/// Internal VM/host result type avoiding heap-allocated `String` error construction at every site.
pub(super) type VmRes<T = Value> = Result<T, &'static str>;

/// Runtime typed value on the VM operand stack and in function locals.
#[derive(Debug, Clone, Default)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Rc<RefCell<Vec<Value>>>),
    Map(Rc<RefCell<SortedStrMap<Value>>>),
}

impl Value {
    pub fn from_global(g: &GlobalValue) -> Self {
        Self::from_global_depth(g, 0)
    }

    fn from_global_depth(g: &GlobalValue, depth: usize) -> Self {
        if depth >= MAX_VALUE_DEPTH {
            return Self::Null;
        }
        match g {
            GlobalValue::Null => Self::Null,
            GlobalValue::Bool(b) => Self::Bool(*b),
            GlobalValue::Int(i) => Self::Int(*i),
            GlobalValue::Str(s) => Self::Str(s.clone()),
            GlobalValue::List(items) => Self::List(Rc::new(RefCell::new(
                items
                    .iter()
                    .map(|v| Self::from_global_depth(v, depth + 1))
                    .collect(),
            ))),
            GlobalValue::Map(map) => Self::Map(Rc::new(RefCell::new(
                SortedStrMap::from_sorted_vec(
                    map.iter()
                        .map(|(k, v)| (k.clone(), Self::from_global_depth(v, depth + 1)))
                        .collect(),
                ),
            ))),
        }
    }

    pub fn to_global(&self) -> GlobalValue {
        self.to_global_depth(0)
    }

    fn to_global_depth(&self, depth: usize) -> GlobalValue {
        if depth >= MAX_VALUE_DEPTH {
            return GlobalValue::Null;
        }
        match self {
            Self::Null => GlobalValue::Null,
            Self::Bool(b) => GlobalValue::Bool(*b),
            Self::Int(i) => GlobalValue::Int(*i),
            Self::Str(s) => GlobalValue::Str(s.clone()),
            Self::List(l) => GlobalValue::List(
                l.borrow()
                    .iter()
                    .map(|v| v.to_global_depth(depth + 1))
                    .collect(),
            ),
            Self::Map(m) => GlobalValue::Map(SortedStrMap::from_sorted_vec(
                m.borrow()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_global_depth(depth + 1)))
                    .collect(),
            )),
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(b) => *b,
            Self::Int(i) => *i != 0,
            Self::Str(s) => !s.is_empty() && s != "0",
            Self::List(l) => !l.borrow().is_empty(),
            Self::Map(m) => !m.borrow().is_empty(),
        }
    }

    pub fn to_i64(&self) -> i64 {
        match self {
            Self::Null => 0,
            Self::Bool(b) => i64::from(*b),
            Self::Int(i) => *i,
            Self::Str(s) => strtoi64(s),
            Self::List(l) => l.borrow().len() as i64,
            Self::Map(m) => m.borrow().len() as i64,
        }
    }

    pub fn to_i64_width(&self, w: IntWidth) -> i64 {
        let v = self.to_i64();
        match w {
            IntWidth::Bits32 => (v as i32) as i64,
            IntWidth::Bits64 => v,
            IntWidth::Ptr => (v as isize) as i64,
        }
    }

    pub fn to_string_val(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(b) => {
                if *b {
                    String::from("1")
                } else {
                    String::from("0")
                }
            }
            Self::Int(i) => i64tostr(*i),
            Self::Str(s) => s.clone(),
            Self::List(l) => {
                let mut out = String::new();
                for (i, v) in l.borrow().iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&v.to_string_val());
                }
                out
            }
            Self::Map(_) => String::from("[object]"),
        }
    }
}

fn parse_strict_i64(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body = trimmed.strip_prefix(['+', '-']).unwrap_or(trimmed);
    if body.is_empty() {
        return None;
    }
    let valid = if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        body.bytes().all(|b| b.is_ascii_digit())
    };
    if valid {
        Some(strtoi64(trimmed))
    } else {
        None
    }
}

pub(crate) fn value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Int(x), Value::Str(y)) | (Value::Str(y), Value::Int(x)) => {
            parse_strict_i64(y) == Some(*x)
        }
        (Value::Bool(x), Value::Int(y)) | (Value::Int(y), Value::Bool(x)) => i64::from(*x) == *y,
        (Value::List(x), Value::List(y)) => Rc::ptr_eq(x, y),
        (Value::Map(x), Value::Map(y)) => Rc::ptr_eq(x, y),
        _ => false,
    }
}

/// Strict type-checked equality (`===`): operands of different runtime types are never equal
/// (e.g., `false === 0`, `"" === 0`, and `null === ""` all evaluate to `false`).
pub(crate) fn value_strict_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::List(x), Value::List(y)) => Rc::ptr_eq(x, y),
        (Value::Map(x), Value::Map(y)) => Rc::ptr_eq(x, y),
        _ => false,
    }
}

// ============================================================================
// VM Execution Engine
// ============================================================================

#[inline(never)]
fn resolve_dynamic_code_target(vm: &VmModule, target_val: &Value) -> Option<CodeTarget> {
    // NSIS `Goto $var` / dynamic calls treat `"0"` or `""` as a no-op fallthrough.
    let target_str = target_val.to_string_val();
    let trimmed = target_str.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return None;
    }
    let addr = strtoi64(trimmed);
    if addr <= 0 {
        return None;
    }
    vm.code_targets.get((addr - 1) as usize).copied()
}

struct CallFrame {
    func_id: u32,
    pc: usize,
    locals: Vec<Value>,
    try_handlers: Vec<(usize, usize)>,
    throw_on_host_err: bool,
}

struct VmExec {
    stack: Vec<Value>,
    frames: Vec<CallFrame>,
    scratch_args: Vec<Value>,
    progress_hwnd: HWND,
    aborted: bool,
    quit: bool,
    uncaught_err: Option<String>,
}

impl VmExec {
    fn new(progress_hwnd: HWND) -> Self {
        Self {
            stack: Vec::with_capacity(64),
            frames: Vec::with_capacity(16),
            scratch_args: Vec::with_capacity(8),
            progress_hwnd,
            aborted: false,
            quit: false,
            uncaught_err: None,
        }
    }

    #[inline(never)]
    fn push(&mut self, v: Value) {
        if self.stack.len() >= MAX_OPERAND_STACK {
            self.uncaught_err = Some(String::from("VM operand stack overflow"));
            return;
        }
        self.stack.push(v);
    }

    #[inline(never)]
    fn pop(&mut self) -> Value {
        self.stack.pop().unwrap_or(Value::Null)
    }

    #[inline(never)]
    fn pop_n(&mut self, n: usize) -> Vec<Value> {
        let start = self.stack.len().saturating_sub(n);
        self.stack.drain(start..).collect()
    }

    #[inline(never)]
    fn push_frame(
        &mut self,
        state: &StubState,
        func_id: u32,
        start_pc: usize,
        args: Vec<Value>,
    ) -> VmRes<()> {
        if self.frames.len() >= MAX_CALL_DEPTH {
            self.uncaught_err = Some(String::from("VM call stack overflow"));
            return Err("VM call stack overflow");
        }
        let Some(func) = state.manifest.vm.functions.get(func_id as usize) else {
            self.uncaught_err = Some(String::from("invalid VM function id"));
            return Err("invalid VM function id");
        };
        let slot_count = (func.local_count as usize)
            .max(func.param_count as usize)
            .max(args.len());
        let mut locals = vec![Value::Null; slot_count];
        for (i, a) in args.into_iter().enumerate() {
            locals[i] = a;
        }
        self.frames.push(CallFrame {
            func_id,
            pc: start_pc,
            locals,
            try_handlers: Vec::new(),
            throw_on_host_err: (func.flags & FUNC_FLAG_THROW_ON_HOST_ERR) != 0,
        });
        Ok(())
    }

    /// Unwinds frames searching for the innermost `try` handler, recording `uncaught_err` if unhandled.
    #[inline(never)]
    fn throw_exception(&mut self, err_val: Value) {
        while let Some(frame) = self.frames.last_mut() {
            if let Some((catch_pc, stack_depth)) = frame.try_handlers.pop() {
                self.stack.truncate(stack_depth);
                self.stack.push(err_val);
                frame.pc = catch_pc;
                return;
            }
            self.frames.pop();
        }
        self.uncaught_err = Some(err_val.to_string_val());
    }

    fn update_progress(&self, state: &StubState) {
        if self.progress_hwnd.is_null() {
            return;
        }
        let pos = state.inc_progress_bar_pos();
        let len = state.progress_bar_len();
        if len > 0 {
            let scaled = ((pos.max(0) as u64) * 30000 / (len as u64)).min(30000) as usize;
            if state.swap_last_progress_scaled(scaled) != scaled {
                unsafe {
                    // Non-blocking PostMessageW prevents cross-thread deadlock if the GUI thread
                    // is waiting on the worker during teardown (STUB-016).
                    PostMessageW(self.progress_hwnd, PBM_SETPOS, scaled, 0);
                }
            }
        }
    }

    fn run(&mut self, state: &StubState) -> Result<Value, String> {
        let vm = &state.manifest.vm;
        while let Some(frame) = self.frames.last_mut() {
            if let Some(err) = self.uncaught_err.take() {
                return Err(err);
            }
            if self.aborted || self.quit || state.quit_flag() != 0 {
                return Ok(Value::Null);
            }
            let Some(func) = vm.functions.get(frame.func_id as usize) else {
                return Err(String::from("invalid VM function"));
            };
            if frame.pc >= func.code.len() {
                // Implicit return Null at end of function.
                self.frames.pop();
                if self.frames.is_empty() {
                    return Ok(Value::Null);
                }
                self.push(Value::Null);
                continue;
            }

            let instr = func.code[frame.pc];
            frame.pc += 1;

            match instr {
                VmInstr::Nop => {}
                VmInstr::PushNull => self.push(Value::Null),
                VmInstr::PushBool(b) => self.push(Value::Bool(b)),
                VmInstr::PushConst(idx) => {
                    let val = match vm.const_pool.get(idx as usize) {
                        Some(ConstValue::Int(i)) => Value::Int(*i),
                        Some(ConstValue::Str(s)) => Value::Str(s.clone()),
                        None => Value::Null,
                    };
                    self.push(val);
                }
                VmInstr::Pop => {
                    let _ = self.pop();
                }
                VmInstr::Dup => {
                    let top = self.stack.last().cloned().unwrap_or(Value::Null);
                    self.push(top);
                }
                VmInstr::Swap => {
                    let len = self.stack.len();
                    if len >= 2 {
                        self.stack.swap(len - 1, len - 2);
                    }
                }
                VmInstr::LoadLocal(slot) => {
                    let v = self
                        .frames
                        .last()
                        .and_then(|f| f.locals.get(slot as usize))
                        .cloned()
                        .unwrap_or(Value::Null);
                    self.push(v);
                }
                VmInstr::StoreLocal(slot) => {
                    let v = self.pop();
                    if let Some(f) = self.frames.last_mut() {
                        let idx = slot as usize;
                        if idx >= f.locals.len() {
                            f.locals.resize(idx + 1, Value::Null);
                        }
                        f.locals[idx] = v;
                    }
                }
                VmInstr::LoadGlobal(slot) => {
                    let g = state.get_global(slot as usize);
                    self.push(Value::from_global(&g));
                }
                VmInstr::StoreGlobal(slot) => {
                    let v = self.pop();
                    state.set_global(slot as usize, v.to_global());
                }
                VmInstr::LoadBuiltin(id) => {
                    let g = state.load_builtin(id);
                    self.push(Value::from_global(&g));
                }
                VmInstr::StoreBuiltin(id) => {
                    let v = self.pop();
                    state.store_builtin(id, v.to_global());
                }
                VmInstr::LoadKnownFolder(id) => {
                    let ef = state.exec_flags_snapshot();
                    let p = resolve_known_folder_id(
                        id,
                        state.hwnd_parent(),
                        ef.all_user_var != 0,
                        &state.os_info,
                        ef.reg_view_sam_bits(),
                    );
                    self.push(Value::Str(p));
                }
                VmInstr::Add => {
                    let rhs = self.pop();
                    let lhs = self.pop();
                    let res = if matches!(lhs, Value::Str(_)) || matches!(rhs, Value::Str(_)) {
                        let mut s = lhs.to_string_val();
                        s.push_str(&rhs.to_string_val());
                        Value::Str(s)
                    } else {
                        Value::Int(lhs.to_i64().wrapping_add(rhs.to_i64()))
                    };
                    self.push(res);
                }
                VmInstr::Sub => {
                    let rhs = self.pop().to_i64();
                    let lhs = self.pop().to_i64();
                    self.push(Value::Int(lhs.wrapping_sub(rhs)));
                }
                VmInstr::Mul => {
                    let rhs = self.pop().to_i64();
                    let lhs = self.pop().to_i64();
                    self.push(Value::Int(lhs.wrapping_mul(rhs)));
                }
                VmInstr::Div => {
                    let rhs = self.pop().to_i64();
                    let lhs = self.pop().to_i64();
                    if rhs == 0 {
                        state.add_exec_error(1);
                        if self.frames.last().is_some_and(|f| f.throw_on_host_err) {
                            self.throw_exception(Value::Str(String::from("division by zero")));
                        } else {
                            self.push(Value::Int(0));
                        }
                    } else {
                        self.push(Value::Int(lhs.wrapping_div(rhs)));
                    }
                }
                VmInstr::Mod => {
                    let rhs = self.pop().to_i64();
                    let lhs = self.pop().to_i64();
                    if rhs == 0 {
                        state.add_exec_error(1);
                        if self.frames.last().is_some_and(|f| f.throw_on_host_err) {
                            self.throw_exception(Value::Str(String::from("modulo by zero")));
                        } else {
                            self.push(Value::Int(0));
                        }
                    } else {
                        self.push(Value::Int(lhs.wrapping_rem(rhs)));
                    }
                }
                VmInstr::Neg => {
                    let v = self.pop().to_i64();
                    self.push(Value::Int(v.wrapping_neg()));
                }
                VmInstr::BitOp(op) => {
                    let res = match op {
                        BitOp::Not => !self.pop().to_i64(),
                        BitOp::And => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l & r
                        }
                        BitOp::Or => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l | r
                        }
                        BitOp::Xor => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l ^ r
                        }
                        BitOp::Shl => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l.wrapping_shl(r as u32)
                        }
                        BitOp::Sar => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l.wrapping_shr(r as u32)
                        }
                        BitOp::Shr => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            ((l as u64).wrapping_shr(r as u32)) as i64
                        }
                    };
                    self.push(Value::Int(res));
                }
                VmInstr::Not => {
                    let v = self.pop();
                    self.push(Value::Bool(!v.is_truthy()));
                }
                VmInstr::Cmp(op) => {
                    let rhs = self.pop();
                    let lhs = self.pop();
                    let res = match op {
                        CmpOp::Eq => value_eq(&lhs, &rhs),
                        CmpOp::Ne => !value_eq(&lhs, &rhs),
                        CmpOp::Lt => lhs.to_i64() < rhs.to_i64(),
                        CmpOp::Le => lhs.to_i64() <= rhs.to_i64(),
                        CmpOp::Gt => lhs.to_i64() > rhs.to_i64(),
                        CmpOp::Ge => lhs.to_i64() >= rhs.to_i64(),
                        CmpOp::Ult => (lhs.to_i64() as u64) < (rhs.to_i64() as u64),
                        CmpOp::Ule => (lhs.to_i64() as u64) <= (rhs.to_i64() as u64),
                        CmpOp::Ugt => (lhs.to_i64() as u64) > (rhs.to_i64() as u64),
                        CmpOp::Uge => (lhs.to_i64() as u64) >= (rhs.to_i64() as u64),
                        CmpOp::StrEqCi => {
                            str_eq_ignore_case(&lhs.to_string_val(), &rhs.to_string_val())
                        }
                        CmpOp::StrNeCi => {
                            !str_eq_ignore_case(&lhs.to_string_val(), &rhs.to_string_val())
                        }
                        CmpOp::StrEq => lhs.to_string_val() == rhs.to_string_val(),
                        CmpOp::StrNe => lhs.to_string_val() != rhs.to_string_val(),
                        CmpOp::StrictEq => value_strict_eq(&lhs, &rhs),
                        CmpOp::StrictNe => !value_strict_eq(&lhs, &rhs),
                    };
                    self.push(Value::Bool(res));
                }
                VmInstr::ToInt(w) => {
                    let v = self.pop();
                    self.push(Value::Int(v.to_i64_width(w)));
                }
                VmInstr::ToStr => {
                    let v = self.pop();
                    self.push(Value::Str(v.to_string_val()));
                }
                VmInstr::StrConcat(count) => {
                    let n = count as usize;
                    let start = self.stack.len().saturating_sub(n);
                    let mut out = String::new();
                    for v in self.stack.drain(start..) {
                        out.push_str(&v.to_string_val());
                    }
                    self.push(Value::Str(out));
                }
                VmInstr::StrOp(op) => {
                    let res = self.exec_str_op(op);
                    self.push(res);
                }
                VmInstr::NewList(count) => {
                    let items = self.pop_n(count as usize);
                    self.push(Value::List(Rc::new(RefCell::new(items))));
                }
                VmInstr::NewMap(pairs) => {
                    let raw = self.pop_n((pairs as usize) * 2);
                    let mut map = SortedStrMap::new();
                    let mut it = raw.into_iter();
                    while let (Some(k), Some(v)) = (it.next(), it.next()) {
                        map.insert(k.to_string_val(), v);
                    }
                    self.push(Value::Map(Rc::new(RefCell::new(map))));
                }
                VmInstr::GetIndex => {
                    let key = self.pop();
                    let container = self.pop();
                    let out = match container {
                        Value::List(l) => {
                            let idx = key.to_i64();
                            if idx >= 0 {
                                l.borrow().get(idx as usize).cloned().unwrap_or(Value::Null)
                            } else {
                                Value::Null
                            }
                        }
                        Value::Map(m) => m
                            .borrow()
                            .get(&key.to_string_val())
                            .cloned()
                            .unwrap_or(Value::Null),
                        Value::Str(s) => {
                            let idx = key.to_i64();
                            if idx >= 0 {
                                let slice = slice_utf16_str(&s, idx, Some(1));
                                if slice.is_empty() {
                                    Value::Null
                                } else {
                                    Value::Str(slice)
                                }
                            } else {
                                Value::Null
                            }
                        }
                        _ => Value::Null,
                    };
                    self.push(out);
                }
                VmInstr::SetIndex => {
                    let val = self.pop();
                    let key = self.pop();
                    let container = self.pop();
                    match container {
                        Value::List(l) => {
                            let idx = key.to_i64();
                            if idx >= 0 {
                                let i = idx as usize;
                                let mut vec = l.borrow_mut();
                                if i < vec.len() {
                                    vec[i] = val;
                                } else if i == vec.len() {
                                    vec.push(val);
                                }
                            }
                        }
                        Value::Map(m) => {
                            m.borrow_mut().insert(key.to_string_val(), val);
                        }
                        _ => {}
                    }
                }
                VmInstr::ListOp(op) => {
                    let res = self.exec_list_op(op);
                    self.push(res);
                }
                VmInstr::Jump(pc) => {
                    if let Some(f) = self.frames.last_mut() {
                        f.pc = pc as usize;
                    }
                }
                VmInstr::JumpIfFalse(pc) => {
                    let cond = self.pop();
                    if !cond.is_truthy() {
                        if let Some(f) = self.frames.last_mut() {
                            f.pc = pc as usize;
                        }
                    }
                }
                VmInstr::JumpIfTrue(pc) => {
                    let cond = self.pop();
                    if cond.is_truthy() {
                        if let Some(f) = self.frames.last_mut() {
                            f.pc = pc as usize;
                        }
                    }
                }
                VmInstr::JumpDynamic => {
                    let target_val = self.pop();
                    if let Some(ct) = resolve_dynamic_code_target(vm, &target_val) {
                        let (func_id, pc) = match ct {
                            CodeTarget::Label { func_id, pc } => (func_id, pc as usize),
                            CodeTarget::Function(func_id) => (func_id, 0),
                        };
                        if let Some(f) = self.frames.last_mut() {
                            if matches!(ct, CodeTarget::Label { .. }) && f.func_id == func_id {
                                f.pc = pc;
                            } else if let Some(nf) = vm.functions.get(func_id as usize) {
                                f.func_id = func_id;
                                f.pc = pc;
                                f.locals = vec![Value::Null; nf.local_count as usize];
                                f.try_handlers.clear();
                                f.throw_on_host_err =
                                    (nf.flags & FUNC_FLAG_THROW_ON_HOST_ERR) != 0;
                            }
                        }
                    }
                }
                VmInstr::Call(func_id, argc) => {
                    let args = self.pop_n(argc as usize);
                    let _ = self.push_frame(state, func_id, 0, args);
                }
                VmInstr::CallDynamic(argc) => {
                    let args = self.pop_n(argc as usize);
                    let target_val = self.pop();
                    if let Some(ct) = resolve_dynamic_code_target(vm, &target_val) {
                        let (fid, pc) = match ct {
                            CodeTarget::Function(fid) => (fid, 0),
                            CodeTarget::Label { func_id, pc } => (func_id, pc as usize),
                        };
                        let _ = self.push_frame(state, fid, pc, args);
                    } else {
                        self.push(Value::Null);
                    }
                }
                VmInstr::Return => {
                    let ret = self.pop();
                    self.frames.pop();
                    if self.frames.is_empty() {
                        return Ok(ret);
                    }
                    self.push(ret);
                }
                VmInstr::TryPush(catch_pc) => {
                    let depth = self.stack.len();
                    if let Some(f) = self.frames.last_mut() {
                        f.try_handlers.push((catch_pc as usize, depth));
                    }
                }
                VmInstr::TryPop => {
                    if let Some(f) = self.frames.last_mut() {
                        let _ = f.try_handlers.pop();
                    }
                }
                VmInstr::Throw => {
                    let err_val = self.pop();
                    self.throw_exception(err_val);
                }
                VmInstr::NsisPush => {
                    let v = self.pop();
                    state.nsis_push(v.to_string_val());
                }
                VmInstr::NsisPop => match state.nsis_pop() {
                    Some(s) => self.push(Value::Str(s)),
                    None => {
                        state.add_exec_error(1);
                        self.push(Value::Str(String::new()));
                    }
                },
                VmInstr::NsisExch(depth) => {
                    if state.nsis_exch(depth as usize).is_err() {
                        state.add_exec_error(1);
                    }
                }
                VmInstr::HostCall(op, argc) => {
                    let mut args = std::mem::take(&mut self.scratch_args);
                    args.clear();
                    let start = self.stack.len().saturating_sub(argc as usize);
                    args.extend(self.stack.drain(start..));
                    self.update_progress(state);

                    let throw_on_err = self.frames.last().is_some_and(|f| f.throw_on_host_err);
                    let res = self.dispatch_host_op(state, op, &args);
                    args.clear();
                    self.scratch_args = args;

                    match res {
                        Ok(val) => {
                            if self.aborted || self.quit {
                                return Ok(val);
                            }
                            self.push(val);
                        }
                        Err(err_msg) => {
                            state.add_exec_error(1);
                            if throw_on_err {
                                self.throw_exception(Value::Str(String::from(err_msg)));
                            } else {
                                self.push(Value::Null);
                            }
                        }
                    }
                }
            }
        }
        if let Some(err) = self.uncaught_err.take() {
            return Err(err);
        }
        Ok(Value::Null)
    }

    #[inline(never)]
    fn exec_str_op(&mut self, op: StrOp) -> Value {
        match op {
            StrOp::Len => {
                let s = self.pop().to_string_val();
                Value::Int(s.encode_utf16().count() as i64)
            }
            StrOp::Slice => {
                let start_v = self.pop();
                let len_v = self.pop();
                let s = self.pop().to_string_val();
                let max_len = match &len_v {
                    Value::Null => None,
                    Value::Str(st) if st.is_empty() => None,
                    other => Some(other.to_i64()),
                };
                let start = start_v.to_i64();
                Value::Str(slice_utf16_str(&s, start, max_len))
            }
            StrOp::Fmt32 => {
                let val = self.pop().to_i64();
                let fmt = self.pop().to_string_val();
                Value::Str(format_nsis_int(&fmt, val as i32 as isize, false))
            }
            StrOp::Fmt64 => {
                let val = self.pop().to_i64();
                let fmt = self.pop().to_string_val();
                Value::Str(format_int_64(&fmt, val, true))
            }
            StrOp::Lower => Value::Str(str_to_lower(&self.pop().to_string_val())),
            StrOp::Upper => Value::Str(str_to_upper(&self.pop().to_string_val())),
            StrOp::Trim => Value::Str(self.pop().to_string_val().trim().to_string()),
            StrOp::Contains => {
                let needle = self.pop().to_string_val();
                let hay = self.pop().to_string_val();
                Value::Bool(str_contains_sub(&hay, &needle))
            }
            StrOp::StartsWith => {
                let prefix = self.pop().to_string_val();
                let s = self.pop().to_string_val();
                Value::Bool(s.starts_with(&prefix))
            }
            StrOp::EndsWith => {
                let suffix = self.pop().to_string_val();
                let s = self.pop().to_string_val();
                Value::Bool(s.ends_with(&suffix))
            }
            StrOp::Replace => {
                let to = self.pop().to_string_val();
                let from = self.pop().to_string_val();
                let s = self.pop().to_string_val();
                Value::Str(replace_all_str(&s, &from, &to))
            }
            StrOp::Split => {
                let sep = self.pop().to_string_val();
                let s = self.pop().to_string_val();
                let mut parts: Vec<Value> = Vec::new();
                if sep.is_empty() {
                    for c in s.chars() {
                        let mut cs = String::with_capacity(c.len_utf8());
                        cs.push(c);
                        parts.push(Value::Str(cs));
                    }
                } else {
                    let mut rest = s.as_str();
                    while let Some(pos) = str_find_sub(rest, &sep) {
                        parts.push(Value::Str(String::from(&rest[..pos])));
                        rest = &rest[pos + sep.len()..];
                    }
                    parts.push(Value::Str(String::from(rest)));
                }
                Value::List(Rc::new(RefCell::new(parts)))
            }
            StrOp::IndexOf => {
                let needle = self.pop().to_string_val();
                let hay = self.pop().to_string_val();
                let idx = str_find_sub(&hay, &needle)
                    .map(|byte_idx| hay[..byte_idx].encode_utf16().count() as i64)
                    .unwrap_or(-1);
                Value::Int(idx)
            }
        }
    }

    #[inline(never)]
    fn exec_list_op(&mut self, op: ListOp) -> Value {
        match op {
            ListOp::Len => match self.pop() {
                Value::List(l) => Value::Int(l.borrow().len() as i64),
                Value::Map(m) => Value::Int(m.borrow().len() as i64),
                Value::Str(s) => Value::Int(s.encode_utf16().count() as i64),
                _ => Value::Int(0),
            },
            ListOp::Push => {
                let val = self.pop();
                match self.pop() {
                    Value::List(l) => {
                        let mut b = l.borrow_mut();
                        b.push(val);
                        Value::Int(b.len() as i64)
                    }
                    _ => Value::Int(0),
                }
            }
            ListOp::Pop => match self.pop() {
                Value::List(l) => l.borrow_mut().pop().unwrap_or(Value::Null),
                _ => Value::Null,
            },
            ListOp::Join => {
                let sep = self.pop().to_string_val();
                match self.pop() {
                    Value::List(l) => {
                        let mut out = String::new();
                        for (i, item) in l.borrow().iter().enumerate() {
                            if i > 0 {
                                out.push_str(&sep);
                            }
                            out.push_str(&item.to_string_val());
                        }
                        Value::Str(out)
                    }
                    other => Value::Str(other.to_string_val()),
                }
            }
            ListOp::Contains => {
                let needle = self.pop();
                match self.pop() {
                    Value::List(l) => Value::Bool(l.borrow().iter().any(|x| value_eq(x, &needle))),
                    Value::Str(s) => Value::Bool(str_contains_sub(&s, &needle.to_string_val())),
                    _ => Value::Bool(false),
                }
            }
            ListOp::MapKeys => match self.pop() {
                Value::Map(m) => {
                    let keys: Vec<Value> = m
                        .borrow()
                        .iter()
                        .map(|(k, _)| Value::Str(k.clone()))
                        .collect();
                    Value::List(Rc::new(RefCell::new(keys)))
                }
                _ => Value::List(Rc::new(RefCell::new(Vec::new()))),
            },
            ListOp::MapHas => {
                let key = self.pop().to_string_val();
                match self.pop() {
                    Value::Map(m) => Value::Bool(m.borrow().contains_key(&key)),
                    _ => Value::Bool(false),
                }
            }
            ListOp::MapDelete => {
                let key = self.pop().to_string_val();
                match self.pop() {
                    Value::Map(m) => Value::Bool(m.borrow_mut().remove(&key).is_some()),
                    _ => Value::Bool(false),
                }
            }
        }
    }
}

// ============================================================================
// Public Execution Entry Points
// ============================================================================

/// Executes VM function `func_id` with `args`, returning its typed result or an uncaught error.
#[cfg(test)]
pub fn execute_function(
    state: &StubState,
    func_id: u32,
    args: Vec<Value>,
    progress_hwnd: HWND,
) -> Result<Value, String> {
    let mut exec = VmExec::new(progress_hwnd);
    exec.push_frame(state, func_id, 0, args).map_err(String::from)?;
    exec.run(state)
}

/// Executes VM function `func_id` and returns `0` on normal completion or `1` if aborted/quit/failed.
pub fn execute_function_status(state: &StubState, func_id: u32, progress_hwnd: HWND) -> i32 {
    let mut exec = VmExec::new(progress_hwnd);
    if exec.push_frame(state, func_id, 0, Vec::new()).is_err() {
        return 1;
    }
    match exec.run(state) {
        Ok(_) => {
            if exec.aborted || exec.quit || state.quit_flag() != 0 {
                1
            } else {
                0
            }
        }
        Err(msg) => {
            if !msg.is_empty() && state.upgrade_auth_failure().is_none() {
                update_status_text_raw(state, &msg);
            }
            1
        }
    }
}

/// Executes a page lifecycle callback (`pre_func`, `leave_func`) where `Abort` cancels the page
/// transition (returning non-zero) without permanently poisoning global `exec_flags.abort`.
pub fn execute_page_callback_status(state: &StubState, func_id: u32, progress_hwnd: HWND) -> i32 {
    let saved_abort = state.exec_flags_snapshot().abort;
    let res = execute_function_status(state, func_id, progress_hwnd);
    if state.quit_flag() == 0 {
        state.with_exec_flags(|ef| ef.abort = saved_abort);
    }
    res
}

/// Executes an optional `CallbackKind` hook registered in `state.manifest.callbacks`.
pub fn execute_callback_function(state: &StubState, kind: CallbackKind) -> i32 {
    let Some(func_id) = state.manifest.callbacks[kind.as_index()] else {
        return 0;
    };
    execute_function_status(state, func_id, null_mut())
}

/// Executes a 1-based `code_targets` address (used by `nsDialogs` callbacks & `GetFunctionAddress`).
pub fn execute_code_target(state: &StubState, target_addr: i64, progress_hwnd: HWND) -> i32 {
    execute_code_target_with_args(state, target_addr, &[], progress_hwnd)
}

/// Executes a 1-based `code_targets` address, supplying typed VM arguments when the target function
/// declares parameters (`param_count > 0`, e.g. TypeScript `nsDialogs` callbacks `(ctx, hwnd)`),
/// or leaving arguments empty for 0-parameter `.nsi` callbacks that pop from the NSIS stack.
pub fn execute_code_target_with_args(
    state: &StubState,
    target_addr: i64,
    args: &[Value],
    progress_hwnd: HWND,
) -> i32 {
    if target_addr <= 0 {
        return 0;
    }
    let Some(&ct) = state
        .manifest
        .vm
        .code_targets
        .get((target_addr - 1) as usize)
    else {
        return 0;
    };
    let (func_id, start_pc) = match ct {
        CodeTarget::Function(fid) => (fid, 0usize),
        CodeTarget::Label { func_id, pc } => (func_id, pc as usize),
    };
    let param_count = state
        .manifest
        .vm
        .functions
        .get(func_id as usize)
        .map(|f| f.param_count as usize)
        .unwrap_or(0);
    let call_args = if param_count > 0 && !args.is_empty() {
        args.iter().take(param_count).cloned().collect()
    } else {
        Vec::new()
    };
    let mut exec = VmExec::new(progress_hwnd);
    if exec.push_frame(state, func_id, start_pc, call_args).is_err() {
        return 1;
    }
    match exec.run(state) {
        Ok(_) => i32::from(exec.aborted || exec.quit || state.quit_flag() != 0),
        Err(msg) => {
            if !msg.is_empty() && state.upgrade_auth_failure().is_none() {
                update_status_text_raw(state, &msg);
            }
            1
        }
    }
}

/// Returns `true` if a 1-based `code_targets` entry points to a VM function with `param_count > 0`.
pub fn code_target_takes_params(state: &StubState, target_addr: i64) -> bool {
    if target_addr <= 0 {
        return false;
    }
    let Some(&ct) = state
        .manifest
        .vm
        .code_targets
        .get((target_addr - 1) as usize)
    else {
        return false;
    };
    let func_id = match ct {
        CodeTarget::Function(fid) => fid,
        CodeTarget::Label { func_id, .. } => func_id,
    };
    state
        .manifest
        .vm
        .functions
        .get(func_id as usize)
        .is_some_and(|f| f.param_count > 0)
}

// ============================================================================
// Helper Argument Readers
// ============================================================================

#[inline(never)]
pub(super) fn arg_str(args: &[Value], i: usize) -> String {
    args.get(i).map(Value::to_string_val).unwrap_or_default()
}

#[inline(never)]
pub(super) fn arg_opt_nonempty_str(args: &[Value], i: usize) -> Option<String> {
    match args.get(i)? {
        Value::Null => None,
        other => {
            let s = other.to_string_val();
            if s.is_empty() { None } else { Some(s) }
        }
    }
}

#[inline(never)]
pub(super) fn arg_i64(args: &[Value], i: usize) -> i64 {
    args.get(i).map(Value::to_i64).unwrap_or(0)
}

#[inline(never)]
pub(super) fn arg_bool(args: &[Value], i: usize) -> bool {
    args.get(i).is_some_and(Value::is_truthy)
}

pub(crate) fn parse_reg_root_enum(v: Option<&Value>) -> RegRoot {
    let Some(val) = v else {
        return RegRoot::ShCtx;
    };
    match val {
        Value::Int(i) => RegRoot::from_u8(*i as u8).unwrap_or(RegRoot::ShCtx),
        Value::Str(s) => {
            if let Some(rr) = RegRoot::parse_nsis(s) {
                rr
            } else {
                let n = strtoi64(s);
                RegRoot::from_u8(n as u8).unwrap_or(RegRoot::ShCtx)
            }
        }
        _ => RegRoot::ShCtx,
    }
}

pub(super) fn parse_reg_root(v: Option<&Value>, all_user_var: i32) -> HKEY {
    let Some(val) = v else {
        return get_reg_root_key_from_enum(RegRoot::ShCtx, all_user_var);
    };
    match val {
        Value::Int(i) => {
            if let Some(rr) = RegRoot::from_u8(*i as u8) {
                return get_reg_root_key_from_enum(rr, all_user_var);
            }
            crate::win32_util::get_reg_root_key(*i as i32, all_user_var)
        }
        Value::Str(s) => {
            if let Some(rr) = RegRoot::parse_nsis(s) {
                get_reg_root_key_from_enum(rr, all_user_var)
            } else {
                let n = strtoi64(s);
                if let Some(rr) = RegRoot::from_u8(n as u8) {
                    get_reg_root_key_from_enum(rr, all_user_var)
                } else {
                    crate::win32_util::get_reg_root_key(n as i32, all_user_var)
                }
            }
        }
        _ => get_reg_root_key_from_enum(RegRoot::ShCtx, all_user_var),
    }
}

// ============================================================================
// `HostOp` Dispatcher (`0x00..=0x74`)
// ============================================================================

impl VmExec {
    #[inline(never)]
    fn dispatch_host_op(
        &mut self,
        state: &StubState,
        op: HostOp,
        args: &[Value],
    ) -> VmRes {
        match op {
            // ---- Lifecycle / flags / UI strings (0x00..=0x0C) ----
            HostOp::Abort => {
                let msg = arg_str(args, 0);
                // When `HostOp::UpgradePrevious` already recorded a structured auth failure and
                // logged the specific diagnostic reason, avoid overwriting it with a generic line.
                if !msg.is_empty() && state.upgrade_auth_failure().is_none() {
                    update_status_text_raw(state, &msg);
                }
                state.with_exec_flags(|ef| ef.abort = ef.abort.wrapping_add(1));
                self.aborted = true;
                Ok(Value::Null)
            }
            HostOp::Quit => {
                state.inc_quit_flag();
                self.quit = true;
                Ok(Value::Null)
            }
            HostOp::Reboot => {
                state.with_exec_flags(|ef| ef.reboot_called = ef.reboot_called.wrapping_add(1));
                state.inc_quit_flag();
                self.quit = true;
                Ok(Value::Null)
            }
            HostOp::Sleep => {
                let ms = arg_i64(args, 0).max(0).min(u32::MAX as i64) as u32;
                unsafe {
                    Sleep(ms);
                }
                Ok(Value::Null)
            }
            HostOp::GetFlag => {
                let raw = arg_i64(args, 0) as u8;
                let v = ExecFlagId::from_u8(raw)
                    .map(|id| state.get_flag_by_id(id))
                    .unwrap_or(0);
                Ok(Value::Int(v as i64))
            }
            HostOp::SetFlag => {
                let raw = arg_i64(args, 0) as u8;
                if let Some(id) = ExecFlagId::from_u8(raw) {
                    let mut vm_state = state.lock_vm();
                    // Canonical 3-arg ABI: `(flag_id, FlagSetMode, value)`.
                    let mode = FlagSetMode::from_u8(arg_i64(args, 1) as u8)
                        .unwrap_or(FlagSetMode::Set);
                    match mode {
                        FlagSetMode::RestoreLastUsed => {
                            let prev = vm_state.exec_flags_last_used.get_field(id);
                            vm_state.exec_flags.set_field(id, prev);
                        }
                        FlagSetMode::SetWithHackSave => {
                            let old = vm_state.exec_flags.get_field(id);
                            vm_state.exec_flags_hack.set_field(id, old);
                            vm_state.exec_flags.set_field(id, arg_i64(args, 2) as i32);
                        }
                        FlagSetMode::RestoreHack => {
                            let prev = vm_state.exec_flags_hack.get_field(id);
                            vm_state.exec_flags.set_field(id, prev);
                        }
                        FlagSetMode::Set => {
                            let val = arg_i64(args, 2) as i32;
                            if id == ExecFlagId::AlterRegView
                                && val == RegView::LastUsed.to_u8() as i32
                            {
                                vm_state.exec_flags.alter_reg_view =
                                    vm_state.exec_flags_last_used.alter_reg_view;
                            } else {
                                let old = vm_state.exec_flags.get_field(id);
                                vm_state.exec_flags_last_used.set_field(id, old);
                                vm_state.exec_flags.set_field(id, val);
                            }
                        }
                    }
                }
                Ok(Value::Null)
            }
            HostOp::TestAndMaskFlag => {
                let raw = arg_i64(args, 0) as u8;
                let mask = args.get(1).map(Value::to_i64).unwrap_or(0) as i32;
                let was_set = if let Some(id) = ExecFlagId::from_u8(raw) {
                    state.with_exec_flags(|ef| {
                        let old = ef.get_field(id);
                        ef.set_field(id, old & mask);
                        old != 0
                    })
                } else {
                    false
                };
                Ok(Value::Bool(was_set))
            }
            HostOp::ResolveKnownFolder => {
                let ef = state.exec_flags_snapshot();
                let kf = match args.first() {
                    Some(Value::Int(i)) => KnownFolderId::from_u8(*i as u8),
                    Some(Value::Str(s)) => KnownFolderId::from_nsis_name(s)
                        .or_else(|| KnownFolderId::from_u8(strtoi64(s) as u8)),
                    _ => None,
                };
                let path = kf
                    .map(|id| {
                        resolve_known_folder_id(
                            id,
                            state.hwnd_parent(),
                            ef.all_user_var != 0,
                            &state.os_info,
                            ef.reg_view_sam_bits(),
                        )
                    })
                    .unwrap_or_default();
                Ok(Value::Str(path))
            }
            HostOp::ResolveKnownFolderByGuid => {
                let guid = arg_str(args, 0);
                let flags = arg_i64(args, 1) as u32;
                let path = resolve_known_folder_by_guid(&guid, flags).unwrap_or_default();
                Ok(Value::Str(path))
            }
            HostOp::ResolveLangStr => {
                let slot = arg_i64(args, 0).max(0) as u32;
                Ok(Value::Str(state.resolve_lang_string(slot)))
            }
            HostOp::ResolveUiStr => {
                let raw = arg_i64(args, 0) as u8;
                let s = UiStringId::from_u8(raw)
                    .map(|id| state.resolve_ui_string(id))
                    .unwrap_or_default();
                Ok(Value::Str(s))
            }
            HostOp::WriteUninstaller => host_write_uninstaller(state, args),
            HostOp::WriteUninstallRegistry => host_write_uninstall_registry(state, args),
            HostOp::ReceiptRecord => crate::upgrade::host_receipt_record(state, args),
            HostOp::WriteInstallReceipt => crate::upgrade::host_write_install_receipt(state, args),
            HostOp::UpgradePrevious => crate::upgrade::host_upgrade_previous(state, args),

            // ---- Filesystem / assets (0x10..=0x29) ----
            HostOp::ExtractAsset => host_extract_asset(state, args, self.progress_hwnd),
            HostOp::CreateDir => host_create_dir(state, args),
            HostOp::DeleteFile => {
                let path = arg_str(args, 0);
                let flags = if matches!(args.get(1), Some(Value::Bool(_))) {
                    if arg_bool(args, 1) {
                        DEL_REBOOT
                    } else {
                        0
                    }
                } else {
                    arg_i64(args, 1) as u32
                };
                match my_delete(state, &path, flags) {
                    Ok(()) => Ok(Value::Bool(true)),
                    Err(_) => {
                        state.add_exec_error(1);
                        Ok(Value::Bool(false))
                    }
                }
            }
            HostOp::RmDir => {
                let path = arg_str(args, 0);
                let mut flags = DEL_DIR;
                if arg_bool(args, 1) {
                    flags |= DEL_RECURSE;
                }
                if arg_bool(args, 2) {
                    flags |= DEL_REBOOT;
                }
                match my_delete(state, &path, flags) {
                    Ok(()) => Ok(Value::Bool(true)),
                    Err(_) => {
                        state.add_exec_error(1);
                        Ok(Value::Bool(false))
                    }
                }
            }
            HostOp::Rename => host_rename(state, args),
            HostOp::CopyFiles => host_copy_files(state, args),
            HostOp::FileExists => {
                let path = arg_str(args, 0);
                Ok(Value::Bool(file_exists(&path).is_some()))
            }
            HostOp::DirExists => {
                let path = arg_str(args, 0);
                let is_dir = file_exists(&path)
                    .is_some_and(|fd| (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
                Ok(Value::Bool(is_dir))
            }
            HostOp::GetFileTime => host_get_file_time(state, args),
            HostOp::SetFileAttributes => host_set_file_attributes(args),
            HostOp::GetFileSize => host_get_file_size(args),
            HostOp::GetFullPathName => host_get_full_path_name(args),
            HostOp::SearchPath => host_search_path(args),
            HostOp::GetTempFileName => {
                let base = arg_str(args, 0);
                let dir = if base.is_empty() {
                    state.temp_dir_var()
                } else {
                    base
                };
                match my_get_temp_file_name(&dir) {
                    Some(p) => Ok(Value::Str(p)),
                    None => Err("failed to create temporary file"),
                }
            }
            HostOp::GetDllVersion => host_get_dll_version(args),
            HostOp::FileOpen => host_file_open(state, args),
            HostOp::FileClose => host_file_close(state, args),
            HostOp::FileRead => host_file_read(state, args),
            HostOp::FileWrite => host_file_write(state, args),
            HostOp::FileSeek => host_file_seek(state, args),
            HostOp::FindFirst => host_find_first(state, args),
            HostOp::FindNext => host_find_next(state, args),
            HostOp::FindClose => host_find_close(state, args),
            HostOp::ReadTextFile => host_read_text_file(args),
            HostOp::WriteTextFile => host_write_text_file(args),
            HostOp::ReadDir => host_read_dir(args),

            // ---- Registry / Env / INI (0x30..=0x38) ----
            HostOp::RegRead => host_reg_read(state, args),
            HostOp::RegWrite => host_reg_write(state, args),
            HostOp::RegDelete => host_reg_delete(state, args),
            HostOp::RegEnum => host_reg_enum(state, args),
            HostOp::GetEnv => {
                let name = arg_str(args, 0);
                match get_env_unbounded(&name) {
                    Some(v) => Ok(Value::Str(v)),
                    None => Err("environment variable not found"),
                }
            }
            HostOp::ExpandEnv => {
                let src = arg_str(args, 0);
                match expand_env_unbounded(&src) {
                    Some(v) => Ok(Value::Str(v)),
                    None => Err("ExpandEnvironmentStringsW failed"),
                }
            }
            HostOp::EnvSetPath => {
                // Compiler/spec ABI (4 args): `(scope_id, name, value, op_code)`
                // - `scope_id`: `0` = user, `1` = machine/all_users, `-1` = auto (`ef.all_user_var != 0`)
                // - `op_code`: `0` = set env var, `1` = append PATH, `2` = prepend PATH,
                //              `3` = remove PATH, `4` = delete env var
                let ef = state.exec_flags_snapshot();
                let scope_id = arg_i64(args, 0);
                let all_users = match scope_id {
                    0 => false,
                    -1 => ef.all_user_var != 0,
                    _ => true,
                };
                let name = arg_str(args, 1);
                let val_str = arg_str(args, 2);
                let action = u8::try_from(arg_i64(args, 3))
                    .ok()
                    .and_then(EnvAction::from_u8)
                    .ok_or("unsupported EnvSetPath action")?;
                let res = match action {
                    EnvAction::Set => env_set_var(
                        &state.os_info,
                        ef.reg_view_sam_bits(),
                        all_users,
                        &name,
                        &val_str,
                    )
                    .map(|()| Value::Bool(true)),
                    EnvAction::AppendPath => env_set_var_path(
                        &state.os_info,
                        ef.reg_view_sam_bits(),
                        all_users,
                        &name,
                        &val_str,
                        true,
                        false,
                    )
                    .map(|()| Value::Bool(true)),
                    EnvAction::PrependPath => env_set_var_path(
                        &state.os_info,
                        ef.reg_view_sam_bits(),
                        all_users,
                        &name,
                        &val_str,
                        true,
                        true,
                    )
                    .map(|()| Value::Bool(true)),
                    EnvAction::RemovePath => env_set_var_path(
                        &state.os_info,
                        ef.reg_view_sam_bits(),
                        all_users,
                        &name,
                        &val_str,
                        false,
                        false,
                    )
                    .map(|()| Value::Bool(true)),
                    EnvAction::Delete => {
                        env_delete_var(&state.os_info, ef.reg_view_sam_bits(), all_users, &name)
                            .map(Value::Bool)
                    }
                };
                res.map_err(|_| "failed to update environment variable")
            }
            HostOp::IniRead => host_ini_read(args),
            HostOp::IniWrite => host_ini_write(args),

            // ---- Process / OS / Shell (0x40..=0x4B) ----
            HostOp::Exec => host_exec(state, args),
            HostOp::ShellExec => host_shell_exec(state, args),
            HostOp::CreateShortcut => host_create_shortcut(state, args),
            HostOp::ProcessCheck => Ok(Value::Bool(host_process_check(&arg_str(args, 0)))),
            HostOp::ProcessKill => {
                let name = arg_str(args, 0);
                let timeout = args
                    .get(1)
                    .map(Value::to_i64)
                    .unwrap_or(5000)
                    .clamp(0, u32::MAX as i64) as u32;
                Ok(Value::Int(host_process_kill(&name, timeout) as i64))
            }
            HostOp::GetOsVersion => Ok(host_get_os_version(state, args)),
            HostOp::GetWinVer => Ok(host_get_win_ver(state, args)),
            HostOp::IsAdmin => Ok(Value::Bool(user_is_admin_grp_member())),
            HostOp::IsWow64 => Ok(Value::Bool((state.os_info.wv_prod & 0x80) != 0)),
            HostOp::DllRegister => host_dll_register(state, args),
            HostOp::Int64Op => {
                let lhs = arg_str(args, 0);
                let op_str = arg_str(args, 1);
                let rhs = args.get(2).map(Value::to_string_val);
                let res = eval_int64_op(&lhs, &op_str, rhs.as_deref())?;
                Ok(Value::Int(res))
            }
            HostOp::VerifySignature => crate::authenticode::host_verify_signature(state, args),

            // ---- Win32 UI & Classic/MUI2 Parity (0x50..=0x67) ----
            HostOp::DetailPrint => {
                let update_override = args
                    .get(1)
                    .map(Value::to_i64)
                    .filter(|&v| v >= 0)
                    .map(|v| v as i32);
                if let Some(uf) = update_override {
                    let prev = state.with_exec_flags(|ef| {
                        let old = ef.status_update;
                        ef.status_update = uf;
                        old
                    });
                    update_status_text_raw(state, &arg_str(args, 0));
                    state.with_exec_flags(|ef| ef.status_update = prev);
                } else {
                    update_status_text_raw(state, &arg_str(args, 0));
                }
                Ok(Value::Null)
            }
            HostOp::MessageBox => {
                let mut flags = arg_i64(args, 0) as u32;
                let text = arg_str(args, 1);
                if (flags >> 21) == 0 {
                    let sd = arg_i64(args, 2);
                    if sd > 0 {
                        flags = (flags & 0x001F_FFFF) | (((sd as u32) & 0x7FF) << 21);
                    }
                }
                let ret = my_message_box(state, &text, flags);
                Ok(Value::Int(ret as i64))
            }
            HostOp::SetDetailsView => {
                let show_list = arg_i64(args, 0) as i32;
                let show_btn = arg_i64(args, 1) as i32;
                let list = state.hwnd_inst_list();
                let btn = state.hwnd_inst_button();
                unsafe {
                    if !list.is_null() && is_same_process_hwnd(list) {
                        ShowWindow(list, show_list);
                    }
                    if !btn.is_null() && is_same_process_hwnd(btn) {
                        ShowWindow(btn, show_btn);
                    }
                }
                Ok(Value::Null)
            }
            HostOp::BringToFront => {
                let parent = state.hwnd_parent();
                if !parent.is_null() && is_same_process_hwnd(parent) {
                    unsafe {
                        SetForegroundWindow(parent);
                    }
                }
                Ok(Value::Null)
            }
            HostOp::LockWindow => {
                let lock = arg_bool(args, 0);
                let parent = state.hwnd_parent();
                if !parent.is_null() && is_same_process_hwnd(parent) {
                    unsafe {
                        if state.is_gui_thread() {
                            SendMessageW(parent, WM_SETREDRAW, usize::from(!lock), 0);
                        } else {
                            let mut _out = 0usize;
                            SendMessageTimeoutW(
                                parent,
                                WM_SETREDRAW,
                                usize::from(!lock),
                                0,
                                SMTO_ABORTIFHUNG,
                                2000,
                                &mut _out,
                            );
                        }
                        if !lock {
                            InvalidateRect(parent, null(), 1);
                        }
                    }
                }
                Ok(Value::Null)
            }
            HostOp::FindWindow => host_find_window(args),
            HostOp::SendMessage => host_send_message(state, args),
            HostOp::IsWindow => {
                let h = arg_i64(args, 0) as isize as HWND;
                Ok(Value::Bool(!h.is_null() && unsafe { IsWindow(h) != 0 }))
            }
            HostOp::GetDlgItem => {
                let parent = arg_i64(args, 0) as isize as HWND;
                let id = arg_i64(args, 1) as i32;
                if !is_same_process_hwnd(parent) {
                    return Ok(Value::Int(0));
                }
                let ctl = unsafe { GetDlgItem(parent, id) };
                Ok(Value::Int(ctl as isize as i64))
            }
            HostOp::ShowWindow => {
                let h = arg_i64(args, 0) as isize as HWND;
                let cmd = arg_i64(args, 1) as i32;
                if !h.is_null() && is_same_process_hwnd(h) {
                    unsafe {
                        ShowWindow(h, cmd);
                    }
                }
                Ok(Value::Null)
            }
            HostOp::EnableControl => {
                let h = arg_i64(args, 0) as isize as HWND;
                let en = i32::from(arg_bool(args, 1));
                if !h.is_null() && is_same_process_hwnd(h) {
                    unsafe {
                        EnableWindow(h, en);
                    }
                }
                Ok(Value::Null)
            }
            HostOp::SetControlText => {
                let h = arg_i64(args, 0) as isize as HWND;
                let text = arg_str(args, 1);
                if !h.is_null() && is_same_process_hwnd(h) {
                    let w = to_wide(&text);
                    unsafe {
                        SetWindowTextW(h, w.as_ptr());
                    }
                }
                Ok(Value::Null)
            }
            HostOp::GetControlText => {
                let h = arg_i64(args, 0) as isize as HWND;
                if !is_same_process_hwnd(h) {
                    return Ok(Value::Str(String::new()));
                }
                Ok(Value::Str(get_window_text_unbounded(h)))
            }
            HostOp::SetBrandingText => host_set_branding_text(state, args),
            HostOp::SetWindowTitle => {
                let title = arg_str(args, 0);
                state.lock_ui().caption = title.clone();
                let w = to_wide(&title);
                unsafe {
                    let parent = state.hwnd_parent();
                    if !parent.is_null() {
                        SetWindowTextW(parent, w.as_ptr());
                    }
                    let bg = state.hwnd_bg();
                    if !bg.is_null() {
                        SetWindowTextW(bg, w.as_ptr());
                    }
                }
                Ok(Value::Null)
            }
            HostOp::SetCtlColors => host_set_ctl_colors(state, args),
            HostOp::LoadAndSetImage => host_load_and_set_image(state, args),
            HostOp::CreateFont => host_create_font(state, args),
            HostOp::SectionProp => host_section_prop(state, args),
            HostOp::InstTypeProp => host_inst_type_prop(state, args),
            HostOp::UiCreatePage => Ok(Value::Null),
            HostOp::UiGetControl => Ok(crate::ui::native_custom_get_control(state, &arg_str(args, 0))),
            HostOp::UiSetControl => {
                crate::ui::native_custom_set_control(state, &arg_str(args, 0), args.get(1));
                Ok(Value::Null)
            }
            HostOp::UiSetNextEnabled => {
                let ok = state.hwnd_ok();
                if !ok.is_null() {
                    unsafe {
                        EnableWindow(ok, i32::from(arg_bool(args, 0)));
                    }
                }
                Ok(Value::Null)
            }
            HostOp::UiSetHeader => {
                let title = arg_str(args, 0);
                let subtitle = arg_str(args, 1);
                crate::ui::mui2_set_header_text(state, &title, &subtitle);
                Ok(Value::Null)
            }
            HostOp::UiControlState => Ok(crate::ui::ui_control_state_op(state, args)),
            HostOp::UiWizardButton => Ok(crate::ui::ui_wizard_button_op(state, args)),
            HostOp::UiCanvas => Ok(crate::ui::ui_canvas_op(state, args)),
            HostOp::UiSetTheme => Ok(crate::ui::ui_set_theme_op(state, args)),
            HostOp::UiSendMessage => Ok(crate::ui::ui_send_message_op(state, args)),
            HostOp::UiRunAsync => Ok(crate::ui::ui_run_async_op(state, args)),

            // ---- Built-in native plugin operations (0x70..=0x74) ----
            HostOp::NsDialogs(nsd_op) => {
                Ok(crate::nsdialogs::dispatch_nsdialogs(state, nsd_op, args))
            }
            HostOp::StartMenu(sm_op) => {
                Ok(crate::startmenu::dispatch_startmenu(state, sm_op, args))
            }
            HostOp::LangDllDialog => Ok(crate::langdlg::dispatch_langdlg(state, args)),
            HostOp::UserInfo(ui_op) => Ok(host_user_info(state, ui_op)),
            HostOp::SystemIntrinsic(sys_op) => host_system_intrinsic(state, sys_op, args),
        }
    }
}

