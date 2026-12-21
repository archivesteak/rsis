//! Pure-Rust typed stack VM for `RSISPAK` v1 bytecode (`VmModule`, `VmInstr`, `HostOp`).
//!
//! Matches `rsis_core::vm::isa`, `rsis_core::vm::manifest`, and `rsis_core::vm::ui_strings` 100%:
//! - Typed [`Value`] (`Null`, `Bool`, `Int(i64)`, `Str(String)`, `List`, `Map`)
//! - Unbounded UTF-8 strings, explicit call frames, `try`/`catch`/`throw`, `FUNC_FLAG_THROW_ON_HOST_ERR`
//! - Separate `nsis_stack` (`NsisPush` / `NsisPop` / `NsisExch`)
//! - 1-based `code_targets` (supporting arithmetic like `addr - 1` and `"0"`/`""` no-op fallthrough)
//! - Complete implementations of all `HostOp`s (`0x00..=0x74`), all 47 `KnownFolderId`s,
//!   `UninstallerPayload::{Compact, Standalone}`, and all 54 safe `SystemIntrinsicOp`s.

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
    CodeTarget, ConstValue, HostOp, KnownFolderId, SystemIntrinsicOp, UiStringId,
    UninstallerPayload, UserInfoOp, BIT_AND, BIT_NOT, BIT_OR, BIT_SAR, BIT_SHL, BIT_SHR, BIT_XOR,
    CMP_EQ, CMP_GE, CMP_GT, CMP_LE, CMP_LT, CMP_NE, CMP_STREQ, CMP_STREQ_CI, CMP_STRNE,
    CMP_STRNE_CI, CMP_UGE, CMP_UGT, CMP_ULE, CMP_ULT, FUNC_FLAG_THROW_ON_HOST_ERR, LIST_CONTAINS,
    LIST_JOIN, LIST_LEN, LIST_POP, LIST_PUSH, MAP_DELETE, MAP_HAS, MAP_KEYS, STR_CONTAINS,
    STR_ENDS_WITH, STR_FMT32, STR_FMT64, STR_INDEX_OF, STR_LEN, STR_LOWER, STR_REPLACE, STR_SLICE,
    STR_SPLIT, STR_STARTS_WITH, STR_TRIM, STR_UPPER, VmInstr, VmModule,
};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, ERROR_CALL_NOT_IMPLEMENTED, ERROR_NO_MORE_ITEMS, FILETIME,
    GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE, LPARAM, MAX_PATH,
    POINT, RECT, SYSTEMTIME, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, DeleteObject, InvalidateRect, MapWindowPoints, HFONT,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CheckTokenMembership, FreeSid, SID_IDENTIFIER_AUTHORITY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DeleteFileW, FileTimeToLocalFileTime, FindClose, FindFirstFileW, FindNextFileW,
    GetDiskFreeSpaceExW, GetDriveTypeW, GetFileAttributesExW, GetFileAttributesW, GetFileSizeEx,
    GetFullPathNameW, GetLogicalDriveStringsW, GetLongPathNameW, GetShortPathNameW, MoveFileW,
    ReadFile, SearchPathW, SetFileAttributesW, SetFilePointer, SetFilePointerEx, SetFileTime,
    CREATE_ALWAYS, CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN,
    FILE_CURRENT, FILE_END, FILE_SHARE_READ, FILE_SHARE_WRITE, GET_FILEEX_INFO_LEVELS,
    INVALID_FILE_ATTRIBUTES, OPEN_ALWAYS, OPEN_EXISTING, WIN32_FILE_ATTRIBUTE_DATA,
    WIN32_FIND_DATAW,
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
    DestroyIcon, FindWindowExW, GetClientRect, GetDlgItem, GetSystemMetrics, GetWindowRect,
    GetWindowThreadProcessId, IsWindow, LoadImageW, SendMessageTimeoutW, SendMessageW,
    SetForegroundWindow, SetWindowPos, SetWindowTextW, ShowWindow, SystemParametersInfoW,
    BM_SETIMAGE, GWLP_USERDATA, IDABORT, IDIGNORE, IDRETRY, IMAGE_BITMAP, LR_LOADFROMFILE,
    MB_ABORTRETRYIGNORE, MB_ICONSTOP, MB_RETRYCANCEL, SMTO_ABORTIFHUNG, STM_SETIMAGE,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SW_HIDE, SW_SHOWNA, WM_SETREDRAW,
};

use crate::container::{
    apply_uninstaller_icon_patches, strip_pe_authenticode_header, PeChecksum,
};
use crate::resource_ids::IDC_VERSTR;
use crate::state::{GlobalValue, SortedStrMap, StubState, INST_0};
use crate::tchar::{
    add_trailing_slash, char_is_alpha, char_is_lower, char_is_upper, format_int_64,
    format_nsis_int, from_wide, i64tostr, iptrtostr, myatoi, myitoa, push_u64_hex_upper_fixed,
    replace_all_str, slice_utf16_str, str_cmp_ignore_case, str_contains_sub, str_eq_ignore_case,
    str_find_sub, str_to_lower, str_to_upper, strtoi64, strtoiptr, to_wide, validate_filename_str,
    validpathspec, WIN32_PATH_BUF_LEN,
};
use crate::ui::{
    get_window_long_ptr, get_window_text_unbounded, set_window_long_ptr, update_caption,
    update_status_text_raw, update_status_ui_str,
};
use crate::win32_util::{
    create_directories_recursive, create_shortcut, decode_reg_multi_sz, encode_reg_multi_sz,
    env_delete_var, env_set_var, env_set_var_path, expand_env_unbounded, file_exists,
    get_dll_version_pair, get_env_unbounded, get_reg_root_key_from_enum, get_system_proc,
    load_dll_safe, move_file_on_reboot, my_create_process_with_app_and_dir, my_delete,
    my_get_temp_file_name, my_message_box, my_open_file_no_reparse, my_read_file,
    my_shell_execute_ex, my_write_file, reg_delete_script_key, reg_delete_value, reg_key_create,
    reg_key_open, reg_query_value_raw, remove_ro_attr, resolve_known_folder_by_guid,
    resolve_known_folder_id, user_is_admin_grp_member, utf16le_bom, validate_absolute_dest_path,
    validate_extract_path, ShortcutParams, DEL_DIR, DEL_REBOOT, DEL_RECURSE, KEY_FROMSCRIPT,
};

/// Maximum nested VM call stack depth.
pub const MAX_CALL_DEPTH: usize = 256;

/// Maximum VM operand stack height (defense-in-depth against runaway bytecode).
pub const MAX_OPERAND_STACK: usize = 65_536;

/// Maximum single `System::Alloc` / `ReadTextFile` buffer size (64 MiB).
const MAX_MANAGED_ALLOC_BYTES: usize = 64 * 1024 * 1024;

/// Maximum graph traversal depth when converting `Value <-> GlobalValue`.
const MAX_VALUE_DEPTH: usize = 32;

// ============================================================================
// Pure-Rust Typed Runtime `Value`
// ============================================================================

/// Internal VM/host result type avoiding heap-allocated `String` error construction at every site.
type VmRes<T = Value> = Result<T, &'static str>;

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
        let scaled_opt = {
            let mut core = state.lock_core();
            core.progress_bar_pos = core.progress_bar_pos.wrapping_add(1);
            let len = core.progress_bar_len;
            if len > 0 {
                let scaled = ((core.progress_bar_pos.max(0) as u64) * 30000 / (len as u64))
                    .min(30000) as usize;
                if scaled != core.last_progress_scaled {
                    core.last_progress_scaled = scaled;
                    Some(scaled)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(scaled) = scaled_opt {
            unsafe {
                SendMessageW(self.progress_hwnd, PBM_SETPOS, scaled, 0);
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
                VmInstr::PushBool(b) => self.push(Value::Bool(b != 0)),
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
                        BIT_NOT => !self.pop().to_i64(),
                        BIT_AND => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l & r
                        }
                        BIT_OR => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l | r
                        }
                        BIT_XOR => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l ^ r
                        }
                        BIT_SHL => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l.wrapping_shl(r as u32)
                        }
                        BIT_SAR => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            l.wrapping_shr(r as u32)
                        }
                        BIT_SHR => {
                            let r = self.pop().to_i64();
                            let l = self.pop().to_i64();
                            ((l as u64).wrapping_shr(r as u32)) as i64
                        }
                        _ => 0,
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
                        CMP_EQ => value_eq(&lhs, &rhs),
                        CMP_NE => !value_eq(&lhs, &rhs),
                        CMP_LT => lhs.to_i64() < rhs.to_i64(),
                        CMP_LE => lhs.to_i64() <= rhs.to_i64(),
                        CMP_GT => lhs.to_i64() > rhs.to_i64(),
                        CMP_GE => lhs.to_i64() >= rhs.to_i64(),
                        CMP_ULT => (lhs.to_i64() as u64) < (rhs.to_i64() as u64),
                        CMP_ULE => (lhs.to_i64() as u64) <= (rhs.to_i64() as u64),
                        CMP_UGT => (lhs.to_i64() as u64) > (rhs.to_i64() as u64),
                        CMP_UGE => (lhs.to_i64() as u64) >= (rhs.to_i64() as u64),
                        CMP_STREQ_CI => str_eq_ignore_case(&lhs.to_string_val(), &rhs.to_string_val()),
                        CMP_STRNE_CI => !str_eq_ignore_case(&lhs.to_string_val(), &rhs.to_string_val()),
                        CMP_STREQ => lhs.to_string_val() == rhs.to_string_val(),
                        CMP_STRNE => lhs.to_string_val() != rhs.to_string_val(),
                        _ => false,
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
                    let args = self.pop_n(argc as usize);
                    self.update_progress(state);

                    let throw_on_err = self.frames.last().is_some_and(|f| f.throw_on_host_err);
                    match self.dispatch_host_op(state, op, &args) {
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
    fn exec_str_op(&mut self, op: u8) -> Value {
        match op {
            STR_LEN => {
                let s = self.pop().to_string_val();
                Value::Int(s.encode_utf16().count() as i64)
            }
            STR_SLICE => {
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
            STR_FMT32 => {
                let val = self.pop().to_i64();
                let fmt = self.pop().to_string_val();
                Value::Str(format_nsis_int(&fmt, val as i32 as isize, false))
            }
            STR_FMT64 => {
                let val = self.pop().to_i64();
                let fmt = self.pop().to_string_val();
                Value::Str(format_int_64(&fmt, val, true))
            }
            STR_LOWER => Value::Str(str_to_lower(&self.pop().to_string_val())),
            STR_UPPER => Value::Str(str_to_upper(&self.pop().to_string_val())),
            STR_TRIM => Value::Str(self.pop().to_string_val().trim().to_string()),
            STR_CONTAINS => {
                let needle = self.pop().to_string_val();
                let hay = self.pop().to_string_val();
                Value::Bool(str_contains_sub(&hay, &needle))
            }
            STR_STARTS_WITH => {
                let prefix = self.pop().to_string_val();
                let s = self.pop().to_string_val();
                Value::Bool(s.starts_with(&prefix))
            }
            STR_ENDS_WITH => {
                let suffix = self.pop().to_string_val();
                let s = self.pop().to_string_val();
                Value::Bool(s.ends_with(&suffix))
            }
            STR_REPLACE => {
                let to = self.pop().to_string_val();
                let from = self.pop().to_string_val();
                let s = self.pop().to_string_val();
                Value::Str(replace_all_str(&s, &from, &to))
            }
            STR_SPLIT => {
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
            STR_INDEX_OF => {
                let needle = self.pop().to_string_val();
                let hay = self.pop().to_string_val();
                let idx = str_find_sub(&hay, &needle)
                    .map(|byte_idx| hay[..byte_idx].encode_utf16().count() as i64)
                    .unwrap_or(-1);
                Value::Int(idx)
            }
            _ => Value::Null,
        }
    }

    #[inline(never)]
    fn exec_list_op(&mut self, op: u8) -> Value {
        match op {
            LIST_LEN => match self.pop() {
                Value::List(l) => Value::Int(l.borrow().len() as i64),
                Value::Map(m) => Value::Int(m.borrow().len() as i64),
                Value::Str(s) => Value::Int(s.encode_utf16().count() as i64),
                _ => Value::Int(0),
            },
            LIST_PUSH => {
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
            LIST_POP => match self.pop() {
                Value::List(l) => l.borrow_mut().pop().unwrap_or(Value::Null),
                _ => Value::Null,
            },
            LIST_JOIN => {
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
            LIST_CONTAINS => {
                let needle = self.pop();
                match self.pop() {
                    Value::List(l) => Value::Bool(l.borrow().iter().any(|x| value_eq(x, &needle))),
                    _ => Value::Bool(false),
                }
            }
            MAP_KEYS => match self.pop() {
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
            MAP_HAS => {
                let key = self.pop().to_string_val();
                match self.pop() {
                    Value::Map(m) => Value::Bool(m.borrow().contains_key(&key)),
                    _ => Value::Bool(false),
                }
            }
            MAP_DELETE => {
                let key = self.pop().to_string_val();
                match self.pop() {
                    Value::Map(m) => Value::Bool(m.borrow_mut().remove(&key).is_some()),
                    _ => Value::Bool(false),
                }
            }
            _ => Value::Null,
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
        Err(_) => 1,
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
        Err(_) => 1,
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
fn arg_str(args: &[Value], i: usize) -> String {
    args.get(i).map(Value::to_string_val).unwrap_or_default()
}

#[inline(never)]
fn arg_opt_nonempty_str(args: &[Value], i: usize) -> Option<String> {
    match args.get(i)? {
        Value::Null => None,
        other => {
            let s = other.to_string_val();
            if s.is_empty() { None } else { Some(s) }
        }
    }
}

#[inline(never)]
fn arg_i64(args: &[Value], i: usize) -> i64 {
    args.get(i).map(Value::to_i64).unwrap_or(0)
}

#[inline(never)]
fn arg_bool(args: &[Value], i: usize) -> bool {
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

fn parse_reg_root(v: Option<&Value>, all_user_var: i32) -> HKEY {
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
                let val = arg_i64(args, 1) as i32;
                if let Some(id) = ExecFlagId::from_u8(raw) {
                    let mut core = state.lock_core();
                    if id == ExecFlagId::AlterRegView && val == RegView::LastUsed.to_u8() as i32 {
                        core.exec_flags.alter_reg_view = core.exec_flags_last_used.alter_reg_view;
                    } else if id == ExecFlagId::StatusUpdate && val < 0 {
                        core.exec_flags.status_update = core.exec_flags_last_used.status_update;
                    } else {
                        let old = core.exec_flags.get_field(id);
                        core.exec_flags_last_used.set_field(id, old);
                        core.exec_flags.set_field(id, val);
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
                my_delete(state, &path, flags);
                Ok(Value::Bool(state.exec_flags_snapshot().exec_error == 0))
            }
            HostOp::RmDir => {
                let path = arg_str(args, 0);
                let flags = if args.len() >= 3 {
                    let mut f = DEL_DIR;
                    if arg_bool(args, 1) {
                        f |= DEL_RECURSE;
                    }
                    if arg_bool(args, 2) {
                        f |= DEL_REBOOT;
                    }
                    f
                } else {
                    DEL_DIR | (arg_i64(args, 1) as u32)
                };
                my_delete(state, &path, flags);
                Ok(Value::Bool(state.exec_flags_snapshot().exec_error == 0))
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
                let op_code = arg_i64(args, 3);
                let res = match op_code {
                    0 => env_set_var(&state.os_info, ef.reg_view_sam_bits(), all_users, &name, &val_str)
                        .map(|()| Value::Bool(true)),
                    1 => env_set_var_path(
                        &state.os_info,
                        ef.reg_view_sam_bits(),
                        all_users,
                        &name,
                        &val_str,
                        true,
                        false,
                    )
                    .map(|()| Value::Bool(true)),
                    2 => env_set_var_path(
                        &state.os_info,
                        ef.reg_view_sam_bits(),
                        all_users,
                        &name,
                        &val_str,
                        true,
                        true,
                    )
                    .map(|()| Value::Bool(true)),
                    3 => env_set_var_path(
                        &state.os_info,
                        ef.reg_view_sam_bits(),
                        all_users,
                        &name,
                        &val_str,
                        false,
                        false,
                    )
                    .map(|()| Value::Bool(true)),
                    4 => env_delete_var(&state.os_info, ef.reg_view_sam_bits(), all_users, &name)
                        .map(Value::Bool),
                    _ => return Err("unsupported EnvSetPath op_code"),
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
                update_status_text_raw(state, &arg_str(args, 0));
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
                    if !list.is_null() {
                        ShowWindow(list, show_list);
                    }
                    if !btn.is_null() {
                        ShowWindow(btn, show_btn);
                    }
                }
                Ok(Value::Null)
            }
            HostOp::BringToFront => {
                let parent = state.hwnd_parent();
                if !parent.is_null() {
                    unsafe {
                        SetForegroundWindow(parent);
                    }
                }
                Ok(Value::Null)
            }
            HostOp::LockWindow => {
                let lock = arg_bool(args, 0);
                let parent = state.hwnd_parent();
                if !parent.is_null() {
                    unsafe {
                        SendMessageW(parent, WM_SETREDRAW, usize::from(!lock), 0);
                        if !lock {
                            InvalidateRect(parent, null(), 1);
                        }
                    }
                }
                Ok(Value::Null)
            }
            HostOp::FindWindow => host_find_window(args),
            HostOp::SendMessage => host_send_message(args),
            HostOp::IsWindow => {
                let h = arg_i64(args, 0) as isize as HWND;
                Ok(Value::Bool(!h.is_null() && unsafe { IsWindow(h) != 0 }))
            }
            HostOp::GetDlgItem => {
                let parent = arg_i64(args, 0) as isize as HWND;
                let id = arg_i64(args, 1) as i32;
                let ctl = unsafe { GetDlgItem(parent, id) };
                Ok(Value::Int(ctl as isize as i64))
            }
            HostOp::ShowWindow => {
                let h = arg_i64(args, 0) as isize as HWND;
                let cmd = arg_i64(args, 1) as i32;
                if !h.is_null() {
                    unsafe {
                        ShowWindow(h, cmd);
                    }
                }
                Ok(Value::Null)
            }
            HostOp::EnableControl => {
                let h = arg_i64(args, 0) as isize as HWND;
                let en = i32::from(arg_bool(args, 1));
                if !h.is_null() {
                    unsafe {
                        EnableWindow(h, en);
                    }
                }
                Ok(Value::Null)
            }
            HostOp::SetControlText => {
                let h = arg_i64(args, 0) as isize as HWND;
                let text = arg_str(args, 1);
                if !h.is_null() {
                    let w = to_wide(&text);
                    unsafe {
                        SetWindowTextW(h, w.as_ptr());
                    }
                }
                Ok(Value::Null)
            }
            HostOp::GetControlText => {
                let h = arg_i64(args, 0) as isize as HWND;
                Ok(Value::Str(get_window_text_unbounded(h)))
            }
            HostOp::SetBrandingText => host_set_branding_text(state, args),
            HostOp::SetWindowTitle => {
                let title = arg_str(args, 0);
                state.lock_core().caption = title.clone();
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

// ============================================================================
// Uninstaller Generation & Add/Remove Programs Registry
// ============================================================================

#[inline(never)]
fn host_write_uninstaller(state: &StubState, args: &[Value]) -> VmRes {
    let raw_dest = arg_str(args, 0);
    let out_path = if validpathspec(&raw_dest) {
        validate_absolute_dest_path(&raw_dest)
            .map_err(|_| "invalid or unsafe uninstaller destination path")?
    } else {
        let mut base = state.instdir();
        if base.is_empty() {
            base = state.outdir();
        }
        validate_extract_path(&base, &raw_dest)
            .map_err(|_| "path traversal blocked in WriteUninstaller")?
    };

    let Some(uninst_payload) = state.manifest.uninstaller else {
        update_status_ui_str(state, UiStringId::ErrCreating, Some(&out_path));
        return Err("no uninstaller payload in manifest");
    };

    remove_ro_attr(&out_path);
    let h_file = my_open_file_no_reparse(&out_path, GENERIC_WRITE, CREATE_ALWAYS);
    let mut ok = false;

    if h_file != INVALID_HANDLE_VALUE {
        let verify = state.solid_verify_ctx();
        if let Some(mut container) = state.take_container() {
            match uninst_payload {
                UninstallerPayload::Compact {
                    icon_patch_asset,
                    overlay_asset,
                } => {
                    if let Ok(mut prefix) = container.read_stub_pe_prefix() {
                        let mut patch_ok = true;
                        if let Some(patch_id) = icon_patch_asset {
                            // Cap icon patch stream size strictly to stub PE prefix length.
                            match container.extract_asset_to_vec(patch_id, prefix.len(), verify) {
                                Ok(patch_bytes) => {
                                    apply_uninstaller_icon_patches(&mut prefix, &patch_bytes);
                                }
                                Err(_) => {
                                    patch_ok = false;
                                }
                            }
                        }
                        if patch_ok {
                            let csum_off = strip_pe_authenticode_header(&mut prefix);
                            let mut pe_csum = PeChecksum::new();
                            if csum_off.is_some() {
                                pe_csum.update(&prefix);
                            }
                            if my_write_file(h_file, &prefix) {
                                let csum_arg = csum_off.map(|_| &mut pe_csum);
                                if container
                                    .extract_asset_to_handle_with_checksum(
                                        overlay_asset,
                                        h_file,
                                        verify,
                                        None,
                                        csum_arg,
                                    )
                                    .is_ok()
                                {
                                    if let Some(off) = csum_off {
                                        if off.checked_add(4).is_some_and(|e| e <= prefix.len()) {
                                            let final_csum = pe_csum.finalize().to_le_bytes();
                                            unsafe {
                                                SetFilePointer(
                                                    h_file,
                                                    off as i32,
                                                    null_mut(),
                                                    FILE_BEGIN,
                                                );
                                            }
                                            let _ = my_write_file(h_file, &final_csum);
                                        }
                                    }
                                    ok = true;
                                }
                            }
                        }
                    }
                }
                UninstallerPayload::Standalone { exe_asset } => {
                    if container
                        .extract_asset_to_handle(exe_asset, h_file, verify, None)
                        .is_ok()
                    {
                        ok = true;
                    }
                }
            }
        }
        unsafe {
            CloseHandle(h_file);
        }
    }

    if ok {
        crate::upgrade::record_uninstaller_in_receipt(state, &out_path);
        update_status_ui_str(state, UiStringId::CreatedUninst, Some(&out_path));
        Ok(Value::Bool(true))
    } else {
        let w = to_wide(&out_path);
        unsafe {
            DeleteFileW(w.as_ptr());
        }
        update_status_ui_str(state, UiStringId::ErrCreating, Some(&out_path));
        Err("failed to write uninstaller")
    }
}

fn canonical_arp_value_name(k: &str) -> &str {
    match k {
        "displayName" => "DisplayName",
        "displayVersion" => "DisplayVersion",
        "publisher" => "Publisher",
        "installLocation" => "InstallLocation",
        "displayIcon" => "DisplayIcon",
        "uninstallString" => "UninstallString",
        "quietUninstallString" => "QuietUninstallString",
        "urlInfoAbout" => "URLInfoAbout",
        "helpLink" => "HelpLink",
        "urlUpdateInfo" => "URLUpdateInfo",
        "contact" => "Contact",
        "comments" => "Comments",
        "estimatedSize" => "EstimatedSize",
        "noModify" => "NoModify",
        "noRepair" => "NoRepair",
        other => other,
    }
}

#[inline(never)]
fn host_write_uninstall_registry(state: &StubState, args: &[Value]) -> VmRes {
    let ef = state.exec_flags_snapshot();

    // Support both calling conventions:
    // 1. 1-arg Map `{ root, key, displayName, displayVersion, ... }` emitted by `spec::lower`.
    // 2. 2+-arg `(key_name, map_or_positional_fields...)`.
    let (root, subkey, single_arg_map) = if args.len() == 1 {
        let Some(Value::Map(map)) = args.first() else {
            return Err("missing uninstall registry key name");
        };
        let borrowed = map.borrow();
        let root_val = borrowed.iter().find(|(k, _)| k == "root").map(|(_, v)| v);
        let root = parse_reg_root(root_val, ef.all_user_var);
        let key_raw = borrowed
            .iter()
            .find(|(k, _)| k == "key")
            .map(|(_, v)| v.to_string_val())
            .unwrap_or_default();
        if key_raw.is_empty() {
            return Err("missing uninstall registry key name");
        }
        let subkey = if key_raw.contains('\\') {
            key_raw
        } else {
            let mut s = String::from(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\");
            s.push_str(&key_raw);
            s
        };
        (root, subkey, Some(map.clone()))
    } else {
        let root = get_reg_root_key_from_enum(RegRoot::ShCtx, ef.all_user_var);
        let key_name = arg_str(args, 0);
        if key_name.is_empty() {
            return Err("missing uninstall registry key name");
        }
        let subkey = if key_name.contains('\\') {
            key_name
        } else {
            let mut s = String::from(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\");
            s.push_str(&key_name);
            s
        };
        (root, subkey, None)
    };

    let hkey = reg_key_create(
        &state.os_info,
        ef.reg_view_sam_bits(),
        root,
        &subkey,
        KEY_WRITE | KEY_FROMSCRIPT,
    )
    .map_err(|_| "failed to create uninstall registry key")?;

    let write_sz = |name: &str, val: &str| {
        if val.is_empty() {
            return;
        }
        let nw = to_wide(name);
        let vw = to_wide(val);
        unsafe {
            RegSetValueExW(
                hkey,
                nw.as_ptr(),
                0,
                REG_SZ,
                vw.as_ptr() as *const u8,
                (vw.len() * 2) as u32,
            );
        }
    };
    let write_dw = |name: &str, val: u32| {
        let nw = to_wide(name);
        let bytes = val.to_le_bytes();
        unsafe {
            RegSetValueExW(hkey, nw.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4);
        }
    };

    if let Some(map) = single_arg_map {
        for (k, v) in map.borrow().iter() {
            if k == "root" || k == "key" {
                continue;
            }
            let reg_name = canonical_arp_value_name(k);
            match v {
                Value::Int(i) => write_dw(reg_name, (*i).max(0) as u32),
                Value::Bool(b) => write_dw(reg_name, u32::from(*b)),
                other => write_sz(reg_name, &other.to_string_val()),
            }
        }
    } else if let Some(Value::Map(map)) = args.get(1) {
        for (k, v) in map.borrow().iter() {
            let reg_name = canonical_arp_value_name(k);
            match v {
                Value::Int(i) => write_dw(reg_name, (*i).max(0) as u32),
                Value::Bool(b) => write_dw(reg_name, u32::from(*b)),
                other => write_sz(reg_name, &other.to_string_val()),
            }
        }
    } else {
        write_sz("DisplayName", &arg_str(args, 1));
        write_sz("UninstallString", &arg_str(args, 2));
        write_sz("DisplayVersion", &arg_str(args, 3));
        write_sz("Publisher", &arg_str(args, 4));
        write_sz("InstallLocation", &arg_str(args, 5));
        write_sz("DisplayIcon", &arg_str(args, 6));
        if let Some(sz) = args.get(7) {
            write_dw("EstimatedSize", sz.to_i64().max(0) as u32);
        }
        write_dw("NoModify", 1);
        write_dw("NoRepair", 1);
    }

    unsafe {
        RegCloseKey(hkey);
    }
    Ok(Value::Bool(true))
}

// ============================================================================
// Filesystem / Asset Extraction Host Ops
// ============================================================================

#[inline(never)]
fn host_extract_asset(
    state: &StubState,
    args: &[Value],
    progress_hwnd: HWND,
) -> VmRes {
    let asset_id = arg_i64(args, 0).max(0) as u32;
    let raw_dest = arg_str(args, 1);
    let overwrite = args
        .get(2)
        .and_then(|v| OverwriteMode::from_u8(v.to_i64() as u8))
        .unwrap_or_else(|| state.exec_flags_snapshot().overwrite_mode);
    let allow_skip = args
        .get(3)
        .map(Value::is_truthy)
        .unwrap_or_else(|| state.exec_flags_snapshot().skip_files != 0);
    let ft_low = args.get(4).map(Value::to_i64).unwrap_or(0) as u32;
    let ft_high = args.get(5).map(Value::to_i64).unwrap_or(0) as u32;
    let attrs = args.get(6).map(Value::to_i64).unwrap_or(0) as u32;

    let outdir = state.outdir();
    let dest_path = if validpathspec(&raw_dest) {
        validate_absolute_dest_path(&raw_dest)
            .map_err(|_| "path traversal or reparse point blocked in ExtractAsset")?
    } else {
        validate_extract_path(&outdir, &raw_dest)
            .map_err(|_| "path traversal blocked in ExtractAsset")?
    };

    // Check overwrite policy against existing file.
    let existing_opt = file_exists(&dest_path);
    let existed_before = existing_opt.is_some();
    if let Some(existing) = existing_opt {
        let should_skip = match overwrite {
            OverwriteMode::Off => true,
            OverwriteMode::IfNewer => {
                let new_t = ((ft_high as u64) << 32) | (ft_low as u64);
                let old_t = ((existing.ftLastWriteTime.dwHighDateTime as u64) << 32)
                    | (existing.ftLastWriteTime.dwLowDateTime as u64);
                new_t <= old_t
            }
            OverwriteMode::IfDiff => {
                let new_t = ((ft_high as u64) << 32) | (ft_low as u64);
                let old_t = ((existing.ftLastWriteTime.dwHighDateTime as u64) << 32)
                    | (existing.ftLastWriteTime.dwLowDateTime as u64);
                new_t == old_t
            }
            OverwriteMode::On | OverwriteMode::Try => false,
        };
        if should_skip {
            update_status_ui_str(state, UiStringId::Skipped, Some(&raw_dest));
            return Ok(Value::Bool(false));
        }
    }

    // Open target file with Retry / Abort / Ignore handling per `AllowSkipFiles`.
    let h_out = loop {
        remove_ro_attr(&dest_path);
        let h = my_open_file_no_reparse(&dest_path, GENERIC_WRITE, CREATE_ALWAYS);
        if h != INVALID_HANDLE_VALUE {
            break h;
        }
        if overwrite == OverwriteMode::Try {
            update_status_ui_str(state, UiStringId::Skipped, Some(&raw_dest));
            return Err("locked file skipped (OverwriteMode::Try)");
        }
        let ef = state.exec_flags_snapshot();
        if ef.silent != 0 {
            update_status_ui_str(state, UiStringId::ErrWriting, Some(&dest_path));
            return Err("failed to open destination file");
        }
        let saved_v0 = state.get_var_str(INST_0 as usize);
        state.set_var_str(INST_0 as usize, &dest_path);
        let (msg_id, mb_flags) = if allow_skip {
            (
                UiStringId::FileError,
                MB_ABORTRETRYIGNORE | MB_ICONSTOP | ((IDIGNORE as u32) << 21),
            )
        } else {
            (
                UiStringId::FileErrorNoIgnore,
                MB_RETRYCANCEL | MB_ICONSTOP | ((IDABORT as u32) << 21),
            )
        };
        let msg = state.resolve_ui_string(msg_id);
        state.set_var_str(INST_0 as usize, &saved_v0);
        let choice = my_message_box(state, &msg, mb_flags);
        if choice == IDRETRY {
            continue;
        }
        if choice == IDIGNORE && allow_skip {
            update_status_ui_str(state, UiStringId::Skipped, Some(&raw_dest));
            return Ok(Value::Bool(false));
        }
        state.with_exec_flags(|f| f.abort = f.abort.wrapping_add(1));
        return Err("user aborted extraction");
    };

    update_status_ui_str(state, UiStringId::Extract, Some(&raw_dest));
    let verify = state.solid_verify_ctx();
    let _ = progress_hwnd;
    let res = if let Some(mut container) = state.take_container() {
        container.extract_asset_to_handle(asset_id, h_out, verify, None)
    } else {
        Err(-3)
    };

    if res.is_ok() && (ft_low != 0 || ft_high != 0) {
        let ft = FILETIME {
            dwLowDateTime: ft_low,
            dwHighDateTime: ft_high,
        };
        unsafe {
            SetFileTime(h_out, null(), null(), &ft);
        }
    }
    unsafe {
        CloseHandle(h_out);
    }

    match res {
        Ok(bytes_written) => {
            if attrs != 0 {
                let w = to_wide(&dest_path);
                unsafe {
                    SetFileAttributesW(w.as_ptr(), attrs);
                }
            }
            Ok(Value::Int(bytes_written as i64))
        }
        Err(_) => {
            if !existed_before {
                let w = to_wide(&dest_path);
                unsafe {
                    DeleteFileW(w.as_ptr());
                }
            }
            update_status_ui_str(state, UiStringId::ErrDecompressing, None);
            Err("failed to extract asset")
        }
    }
}

#[inline(never)]
fn host_create_dir(state: &StubState, args: &[Value]) -> VmRes {
    let raw = arg_str(args, 0);
    let set_outdir = arg_bool(args, 1);
    let restrict_acl = arg_bool(args, 2);
    let path = validate_filename_str(&raw);

    let err = create_directories_recursive(&path, restrict_acl);
    if !err && set_outdir {
        state.set_outdir(&path);
        if args.get(3).is_some_and(Value::is_truthy) {
            state.set_orig_outdir(&path);
        }
        let w = to_wide(&path);
        unsafe {
            SetCurrentDirectoryW(w.as_ptr());
        }
        update_status_ui_str(state, UiStringId::OutputDir, Some(&path));
    } else if !err {
        update_status_ui_str(state, UiStringId::CreateDir, Some(&path));
    }
    if err {
        Err("failed to create directory")
    } else {
        Ok(Value::Bool(true))
    }
}

#[inline(never)]
fn host_rename(state: &StubState, args: &[Value]) -> VmRes {
    let src = arg_str(args, 0);
    let dst = arg_str(args, 1);
    let reboot_ok = arg_bool(args, 2);
    let src_w = to_wide(&src);
    let dst_w = to_wide(&dst);
    if unsafe { MoveFileW(src_w.as_ptr(), dst_w.as_ptr()) } != 0 {
        let mut msg = src;
        msg.push_str("->");
        msg.push_str(&dst);
        update_status_ui_str(state, UiStringId::Rename, Some(&msg));
        Ok(Value::Bool(true))
    } else if reboot_ok {
        move_file_on_reboot(&src, Some(&dst), state);
        let mut msg = src;
        msg.push_str("->");
        msg.push_str(&dst);
        update_status_ui_str(state, UiStringId::RenameOnReboot, Some(&msg));
        Ok(Value::Bool(true))
    } else {
        Err("MoveFileW failed")
    }
}

#[inline(never)]
fn host_copy_files(state: &StubState, args: &[Value]) -> VmRes {
    let src = arg_str(args, 0);
    let dst = arg_str(args, 1);
    let flags = arg_i64(args, 2) as u32;

    let mut from_w = to_wide(&src);
    from_w.push(0); // double-NUL terminated
    let mut to_w = to_wide(&dst);
    to_w.push(0);

    let mut fof = (flags & 0xFFFF) as u16;
    if state.exec_flags_snapshot().silent != 0 {
        fof |= (FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI) as u16;
    }
    if (flags & 0x1_0000) != 0 {
        fof |= FOF_FILESONLY as u16;
    }

    let mut op: SHFILEOPSTRUCTW = unsafe { zeroed() };
    op.hwnd = state.hwnd_parent();
    op.wFunc = FO_COPY;
    op.pFrom = from_w.as_ptr();
    op.pTo = to_w.as_ptr();
    op.fFlags = fof;

    update_status_ui_str(state, UiStringId::CopyTo, Some(&dst));
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc == 0 && op.fAnyOperationsAborted == 0 {
        Ok(Value::Bool(true))
    } else {
        update_status_ui_str(state, UiStringId::CopyFailed, None);
        Err("SHFileOperationW failed")
    }
}

#[inline(never)]
fn host_get_file_time(_state: &StubState, args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let Some(fd) = file_exists(&path) else {
        return Err("file not found");
    };
    Ok(Value::List(Rc::new(RefCell::new(vec![
        Value::Int(fd.ftLastWriteTime.dwHighDateTime as i64),
        Value::Int(fd.ftLastWriteTime.dwLowDateTime as i64),
    ]))))
}

#[inline(never)]
fn host_set_file_attributes(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let attrs = arg_i64(args, 1) as u32;
    let w = to_wide(&path);
    if unsafe { SetFileAttributesW(w.as_ptr(), attrs) } != 0 {
        Ok(Value::Bool(true))
    } else {
        Err("SetFileAttributesW failed")
    }
}

#[inline(never)]
fn host_get_file_size(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let w = to_wide(&path);
    let mut info: WIN32_FILE_ATTRIBUTE_DATA = unsafe { zeroed() };
    let ok = unsafe {
        GetFileAttributesExW(
            w.as_ptr(),
            0 as GET_FILEEX_INFO_LEVELS,
            &mut info as *mut _ as *mut c_void,
        )
    };
    if ok != 0 {
        let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        Ok(Value::Int(size as i64))
    } else {
        Err("GetFileAttributesExW failed")
    }
}

#[inline(never)]
fn host_get_full_path_name(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let short = arg_bool(args, 1);
    let w = to_wide(&path);
    let needed = unsafe { GetFullPathNameW(w.as_ptr(), 0, null_mut(), null_mut()) };
    if needed == 0 {
        return Err("GetFullPathNameW failed");
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let n = unsafe { GetFullPathNameW(w.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), null_mut()) };
    if n == 0 {
        return Err("GetFullPathNameW failed");
    }
    if short {
        let sn = unsafe { GetShortPathNameW(buf.as_ptr(), null_mut(), 0) };
        if sn > 0 {
            let mut sbuf = vec![0u16; sn as usize + 1];
            if unsafe { GetShortPathNameW(buf.as_ptr(), sbuf.as_mut_ptr(), sbuf.len() as u32) } > 0 {
                return Ok(Value::Str(from_wide(&sbuf)));
            }
        }
    }
    Ok(Value::Str(from_wide(&buf)))
}

#[inline(never)]
fn host_search_path(args: &[Value]) -> VmRes {
    let name = arg_str(args, 0);
    let w = to_wide(&name);
    let needed = unsafe { SearchPathW(null(), w.as_ptr(), null(), 0, null_mut(), null_mut()) };
    if needed == 0 {
        return Err("SearchPathW failed");
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let n = unsafe {
        SearchPathW(
            null(),
            w.as_ptr(),
            null(),
            buf.len() as u32,
            buf.as_mut_ptr(),
            null_mut(),
        )
    };
    if n == 0 {
        return Err("SearchPathW failed");
    }
    Ok(Value::Str(from_wide(&buf)))
}

#[inline(never)]
fn host_get_dll_version(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let Some((high, low)) = get_dll_version_pair(&path, 0) else {
        return Err("GetDllVersion failed");
    };
    Ok(Value::List(Rc::new(RefCell::new(vec![
        Value::Int(high as i64),
        Value::Int(low as i64),
    ]))))
}

#[inline(never)]
fn host_file_open(state: &StubState, args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let (access, disp) = match (args.get(1), args.get(2)) {
        (Some(Value::Str(mode)), _) => match mode.trim() {
            "r" | "R" => (GENERIC_READ, OPEN_EXISTING),
            "w" | "W" => (GENERIC_WRITE, CREATE_ALWAYS),
            "a" | "A" => (GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS),
            "rw" | "r+" => (GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING),
            _ => (strtoi64(mode) as u32, arg_i64(args, 2) as u32),
        },
        (Some(Value::Int(0)), None) => (GENERIC_READ, OPEN_EXISTING),
        (Some(Value::Int(1)), None) => (GENERIC_WRITE, CREATE_ALWAYS),
        (Some(Value::Int(2)), None) => (GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS),
        _ => {
            let a = arg_i64(args, 1) as u32;
            let d = arg_i64(args, 2) as u32;
            (
                if a == 0 { GENERIC_READ } else { a },
                if d == 0 { OPEN_EXISTING } else { d },
            )
        }
    };

    let w = to_wide(&path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            disp,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err("FileOpen failed");
    }
    let mut core = state.lock_core();
    let id = core.resources.next_file_id;
    core.resources.next_file_id = id.wrapping_add(1);
    core.resources.open_files.insert(id, h);
    Ok(Value::Int(id))
}

#[inline(never)]
fn host_file_close(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let h = state.lock_core().resources.open_files.remove(id);
    if let Some(handle) = h {
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(handle);
            }
        }
        Ok(Value::Bool(true))
    } else {
        Ok(Value::Bool(false))
    }
}

#[inline(never)]
fn lookup_open_file(state: &StubState, id: i64) -> Option<HANDLE> {
    state.lock_core().resources.open_files.get(id).copied()
}

#[inline(never)]
fn host_file_read(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let Some(h) = lookup_open_file(state, id) else {
        return Err("invalid file handle");
    };
    let max_len = match args.get(1) {
        None | Some(Value::Null) => 4096usize,
        Some(v) => v.to_i64().clamp(0, MAX_MANAGED_ALLOC_BYTES as i64) as usize,
    };
    let (is_utf16, is_getchar) = if args.len() >= 4 {
        (arg_bool(args, 3), arg_bool(args, 2))
    } else {
        let mode = arg_i64(args, 2) as u32; // bit 0 = utf16, bit 1 = single char/byte
        ((mode & 1) != 0, (mode & 2) != 0)
    };

    if max_len == 0 && !is_getchar {
        return Ok(Value::Str(String::new()));
    }

    if is_utf16 {
        let mut units = Vec::new();
        let mut lc: u16 = 0;
        while units.len() < max_len || is_getchar {
            if !is_getchar && units.is_empty() && utf16le_bom(h, false).is_err() {
                break;
            }
            let mut wbuf = [0u8; 2];
            if !my_read_file(h, &mut wbuf) {
                break;
            }
            let c = u16::from_le_bytes(wbuf);
            if is_getchar {
                return Ok(Value::Int(c as i64));
            }
            if lc == b'\r' as u16 || lc == b'\n' as u16 {
                if lc == c || (c != b'\r' as u16 && c != b'\n' as u16) {
                    unsafe {
                        let mut _p: i64 = 0;
                        SetFilePointerEx(h, -2, &mut _p, FILE_CURRENT);
                    }
                } else {
                    units.push(c);
                }
                break;
            }
            units.push(c);
            lc = c;
            if c == 0 {
                break;
            }
        }
        if units.is_empty() {
            return Err("EOF");
        }
        Ok(Value::Str(String::from_utf16_lossy(&units)))
    } else if is_getchar {
        let mut b = [0u8; 1];
        let mut read = 0u32;
        let ok = unsafe { ReadFile(h, b.as_mut_ptr(), 1, &mut read, null_mut()) };
        if ok == 0 || read == 0 {
            return Err("EOF");
        }
        Ok(Value::Int(b[0] as i64))
    } else {
        let mut bytes = Vec::new();
        let mut lc: u8 = 0;
        let mut hit_max = false;
        let mut chunk = [0u8; 512];
        let mut cpos = 0usize;
        let mut clen = 0usize;
        let mut eof = false;

        let next_byte = |h: HANDLE,
                         chunk: &mut [u8; 512],
                         cpos: &mut usize,
                         clen: &mut usize,
                         eof: &mut bool|
         -> Option<u8> {
            if *cpos < *clen {
                let b = chunk[*cpos];
                *cpos += 1;
                return Some(b);
            }
            if *eof {
                return None;
            }
            let mut read = 0u32;
            let ok = unsafe { ReadFile(h, chunk.as_mut_ptr(), chunk.len() as u32, &mut read, null_mut()) };
            if ok == 0 || read == 0 {
                *eof = true;
                return None;
            }
            *clen = read as usize;
            *cpos = 1;
            Some(chunk[0])
        };

        loop {
            if bytes.len() >= max_len {
                hit_max = true;
                break;
            }
            let Some(c) = next_byte(h, &mut chunk, &mut cpos, &mut clen, &mut eof) else {
                break;
            };
            if lc == b'\r' || lc == b'\n' {
                if lc == c || (c != b'\r' && c != b'\n') {
                    // Put back `c` logically into the chunk cursor.
                    cpos -= 1;
                } else {
                    bytes.push(c);
                }
                break;
            }
            bytes.push(c);
            lc = c;
            if c == 0 {
                break;
            }
        }

        // Avoid splitting a valid multibyte UTF-8 sequence when stopping strictly at `max_len`.
        if hit_max && lc != b'\r' && lc != b'\n' && lc != 0 && !bytes.is_empty() {
            let tail_start = bytes.len().saturating_sub(4);
            if let Some(rel) = bytes[tail_start..].iter().rposition(|&b| (b & 0xC0) != 0x80) {
                let lead_idx = tail_start + rel;
                let lead = bytes[lead_idx];
                let expected_len = if (0xC2..=0xDF).contains(&lead) {
                    2
                } else if (0xE0..=0xEF).contains(&lead) {
                    3
                } else if (0xF0..=0xF4).contains(&lead) {
                    4
                } else {
                    1
                };
                let have = bytes.len() - lead_idx;
                if have < expected_len {
                    let need = expected_len - have;
                    let saved_cpos = cpos;
                    let mut extra = [0u8; 3];
                    let mut got = 0usize;
                    let mut all_cont = true;
                    while got < need {
                        let Some(b) = next_byte(h, &mut chunk, &mut cpos, &mut clen, &mut eof) else {
                            all_cont = false;
                            break;
                        };
                        if (b & 0xC0) != 0x80 {
                            all_cont = false;
                            break;
                        }
                        extra[got] = b;
                        got += 1;
                    }
                    if all_cont && got == need {
                        bytes.extend_from_slice(&extra[..need]);
                    } else if cpos >= saved_cpos && clen >= cpos {
                        // Only rewind cleanly when still within the same buffered chunk.
                        cpos = saved_cpos;
                    }
                }
            }
        }

        // Seek file handle back to exact consumed position (64-bit safe).
        let unconsumed = (clen - cpos) as i64;
        if unconsumed > 0 {
            unsafe {
                let mut _p: i64 = 0;
                SetFilePointerEx(h, -unconsumed, &mut _p, FILE_CURRENT);
            }
        }

        if bytes.is_empty() {
            return Err("EOF");
        }
        Ok(Value::Str(String::from_utf8_lossy(&bytes).into_owned()))
    }
}

#[inline(never)]
fn host_file_write(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let Some(h) = lookup_open_file(state, id) else {
        return Err("invalid file handle");
    };
    let (is_utf16, is_raw, write_bom) = if args.len() >= 4 {
        (
            arg_bool(args, 3),
            arg_bool(args, 2),
            args.get(4).is_none_or(Value::is_truthy),
        )
    } else {
        let mode = arg_i64(args, 2) as u32; // bit 0 = utf16, bit 1 = raw byte/word int
        let utf16 = (mode & 1) != 0;
        (utf16, (mode & 2) != 0, utf16)
    };

    let ok = if is_raw {
        let v = arg_i64(args, 1);
        if is_utf16 {
            my_write_file(h, &(v as u16).to_le_bytes())
        } else {
            my_write_file(h, &[v as u8])
        }
    } else if is_utf16 {
        let text = arg_str(args, 1);
        if write_bom && utf16le_bom(h, true).is_err() {
            return Err("failed to write UTF-16 BOM");
        }
        let mut bytes = Vec::with_capacity(text.len() * 2);
        for cu in text.encode_utf16() {
            bytes.extend_from_slice(&cu.to_le_bytes());
        }
        my_write_file(h, &bytes)
    } else {
        let text = arg_str(args, 1);
        my_write_file(h, text.as_bytes())
    };
    if ok {
        Ok(Value::Bool(true))
    } else {
        Err("FileWrite failed")
    }
}

#[inline(never)]
fn host_file_seek(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let Some(h) = lookup_open_file(state, id) else {
        return Err("invalid file handle");
    };
    let offset = arg_i64(args, 1);
    let method = match args.get(2) {
        Some(Value::Str(s)) => {
            if s.eq_ignore_ascii_case("CUR") {
                FILE_CURRENT
            } else if s.eq_ignore_ascii_case("END") {
                FILE_END
            } else {
                FILE_BEGIN
            }
        }
        Some(v) => v.to_i64() as u32,
        None => FILE_BEGIN,
    };
    let mut new_pos: i64 = 0;
    if unsafe { SetFilePointerEx(h, offset, &mut new_pos, method) } != 0 {
        Ok(Value::Int(new_pos))
    } else {
        Err("FileSeek failed")
    }
}

#[inline(never)]
fn host_find_first(state: &StubState, args: &[Value]) -> VmRes {
    let spec = arg_str(args, 0);
    let w = to_wide(&spec);
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    let h = unsafe { FindFirstFileW(w.as_ptr(), &mut fd) };
    if h == INVALID_HANDLE_VALUE {
        return Err("FindFirstFileW failed");
    }
    let id = {
        let mut core = state.lock_core();
        let id = core.resources.next_find_id;
        core.resources.next_find_id = id.wrapping_add(1);
        core.resources.open_finds.insert(id, h);
        id
    };
    Ok(Value::List(Rc::new(RefCell::new(vec![
        Value::Int(id),
        Value::Str(from_wide(&fd.cFileName)),
    ]))))
}

#[inline(never)]
fn host_find_next(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    let Some(h) = state.lock_core().resources.open_finds.get(id).copied() else {
        return Err("invalid find handle");
    };
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    if unsafe { FindNextFileW(h, &mut fd) } != 0 {
        Ok(Value::Str(from_wide(&fd.cFileName)))
    } else {
        Err("no more files")
    }
}

#[inline(never)]
fn host_find_close(state: &StubState, args: &[Value]) -> VmRes {
    let id = arg_i64(args, 0);
    if let Some(h) = state.lock_core().resources.open_finds.remove(id) {
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            unsafe {
                FindClose(h);
            }
        }
        Ok(Value::Bool(true))
    } else {
        Ok(Value::Bool(false))
    }
}

#[inline(never)]
fn host_read_text_file(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let w = to_wide(&path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err("ReadTextFile failed");
    }
    let mut size: i64 = 0;
    let ok_sz = unsafe { GetFileSizeEx(h, &mut size) != 0 };
    if !ok_sz || size < 0 || (size as u64) > (MAX_MANAGED_ALLOC_BYTES as u64) {
        unsafe {
            CloseHandle(h);
        }
        return Err(if ok_sz && size >= 0 {
            "file exceeds maximum text read cap"
        } else {
            "ReadTextFile failed"
        });
    }
    let len = size as usize;
    let mut data = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let chunk = (len - off).min(65536) as u32;
        let mut read = 0u32;
        if unsafe { ReadFile(h, data[off..].as_mut_ptr(), chunk, &mut read, null_mut()) } == 0 {
            unsafe {
                CloseHandle(h);
            }
            return Err("ReadTextFile failed");
        }
        if read == 0 {
            data.truncate(off);
            break;
        }
        off += read as usize;
    }
    unsafe {
        CloseHandle(h);
    }

    if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Ok(Value::Str(String::from_utf16_lossy(&units)))
    } else if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Ok(Value::Str(String::from_utf8_lossy(&data[3..]).into_owned()))
    } else {
        Ok(Value::Str(String::from_utf8_lossy(&data).into_owned()))
    }
}

#[inline(never)]
fn host_write_text_file(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let content = arg_str(args, 1);
    let w = to_wide(&path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err("WriteTextFile failed");
    }
    let mut ok = true;
    for chunk in content.as_bytes().chunks(65536) {
        if !my_write_file(h, chunk) {
            ok = false;
            break;
        }
    }
    unsafe {
        CloseHandle(h);
    }
    if ok {
        Ok(Value::Bool(true))
    } else {
        Err("WriteTextFile failed")
    }
}

#[inline(never)]
fn host_read_dir(args: &[Value]) -> VmRes {
    let mut spec = arg_str(args, 0);
    if !spec.ends_with('*') {
        add_trailing_slash(&mut spec);
        spec.push('*');
    }
    let w = to_wide(&spec);
    let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
    let h = unsafe { FindFirstFileW(w.as_ptr(), &mut fd) };
    if h == INVALID_HANDLE_VALUE {
        return Err("ReadDir failed");
    }
    let mut out = Vec::new();
    loop {
        let name = from_wide(&fd.cFileName);
        if name != "." && name != ".." {
            out.push(Value::Str(name));
        }
        if unsafe { FindNextFileW(h, &mut fd) } == 0 {
            break;
        }
    }
    unsafe {
        FindClose(h);
    }
    Ok(Value::List(Rc::new(RefCell::new(out))))
}

// ============================================================================
// Registry & INI Host Ops
// ============================================================================

#[inline(never)]
fn host_reg_read(state: &StubState, args: &[Value]) -> VmRes {
    let ef = state.exec_flags_snapshot();
    let root = parse_reg_root(args.first(), ef.all_user_var);
    let subkey = arg_str(args, 1);
    let value_name = arg_str(args, 2);
    let expect_dword = args
        .get(3)
        .is_some_and(|v| v.to_i64() == RegValueKind::Dword.to_u8() as i64);

    let hkey = reg_key_open(
        &state.os_info,
        ef.reg_view_sam_bits(),
        root,
        &subkey,
        KEY_READ | KEY_FROMSCRIPT,
    )
    .map_err(|_| "RegOpenKeyExW failed")?;

    let res = reg_query_value_raw(hkey, &value_name);
    unsafe {
        RegCloseKey(hkey);
    }

    let Ok((reg_type, bytes)) = res else {
        return Err("RegQueryValueExW failed");
    };

    if expect_dword && reg_type != REG_DWORD {
        return Err("registry value is not REG_DWORD");
    }

    match reg_type {
        REG_DWORD => {
            let v = if bytes.len() >= 4 {
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
            } else {
                0
            };
            Ok(Value::Int(v as i64))
        }
        REG_QWORD => {
            let v = if bytes.len() >= 8 {
                u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ])
            } else {
                0
            };
            Ok(Value::Int(v as i64))
        }
        REG_MULTI_SZ => {
            let entries = decode_reg_multi_sz(&bytes);
            Ok(Value::List(Rc::new(RefCell::new(
                entries.into_iter().map(Value::Str).collect(),
            ))))
        }
        REG_BINARY => {
            let mut hex = String::with_capacity(bytes.len() * 2);
            for &b in &bytes {
                push_hex_u8(&mut hex, b);
            }
            Ok(Value::Str(hex))
        }
        _ => Ok(Value::Str(crate::win32_util::decode_reg_utf16_str(&bytes))),
    }
}

#[inline(never)]
fn host_reg_write(state: &StubState, args: &[Value]) -> VmRes {
    const MAX_REG_ASSET_BYTES: usize = 16 * 1024 * 1024;
    let ef = state.exec_flags_snapshot();
    let root = parse_reg_root(args.first(), ef.all_user_var);
    let subkey = arg_str(args, 1);
    let value_name = arg_str(args, 2);
    let kind = RegValueKind::from_u8(arg_i64(args, 3) as u8).unwrap_or(RegValueKind::Sz);
    let val = args.get(4).cloned().unwrap_or(Value::Null);

    // Prepare payload before opening/creating the registry key so asset read errors fail cleanly.
    let (reg_type, data_bytes): (u32, Vec<u8>) = match kind {
        RegValueKind::Sz | RegValueKind::ExpandSz => {
            let w = to_wide(&val.to_string_val());
            let mut b = Vec::with_capacity(w.len() * 2);
            for cu in w {
                b.extend_from_slice(&cu.to_le_bytes());
            }
            (
                if kind == RegValueKind::ExpandSz {
                    REG_EXPAND_SZ
                } else {
                    REG_SZ
                },
                b,
            )
        }
        RegValueKind::Dword => (REG_DWORD, (val.to_i64() as u32).to_le_bytes().to_vec()),
        RegValueKind::Qword => (REG_QWORD, (val.to_i64() as u64).to_le_bytes().to_vec()),
        RegValueKind::Binary => {
            let bytes = match &val {
                Value::Int(asset_id) if *asset_id >= 0 => state
                    .extract_asset_bytes(*asset_id as u32, MAX_REG_ASSET_BYTES)
                    .ok_or("failed to extract REG_BINARY asset payload")?,
                _ => decode_hex_bytes(&val.to_string_val()),
            };
            (REG_BINARY, bytes)
        }
        RegValueKind::MultiSz => {
            let bytes = match &val {
                Value::Int(asset_id) if *asset_id >= 0 => state
                    .extract_asset_bytes(*asset_id as u32, MAX_REG_ASSET_BYTES)
                    .ok_or("failed to extract REG_MULTI_SZ asset payload")?,
                Value::List(l) => {
                    let entries: Vec<String> = l.borrow().iter().map(Value::to_string_val).collect();
                    encode_reg_multi_sz(&entries)
                }
                _ => {
                    let entries: Vec<String> = val
                        .to_string_val()
                        .split('\0')
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                    encode_reg_multi_sz(&entries)
                }
            };
            (REG_MULTI_SZ, bytes)
        }
        RegValueKind::None => {
            let bytes = match &val {
                Value::Int(asset_id) if *asset_id >= 0 => state
                    .extract_asset_bytes(*asset_id as u32, MAX_REG_ASSET_BYTES)
                    .ok_or("failed to extract REG_NONE asset payload")?,
                Value::Str(s) if !s.is_empty() => decode_hex_bytes(s),
                _ => Vec::new(),
            };
            (REG_NONE, bytes)
        }
    };

    let hkey = reg_key_create(
        &state.os_info,
        ef.reg_view_sam_bits(),
        root,
        &subkey,
        KEY_WRITE | KEY_FROMSCRIPT,
    )
    .map_err(|_| "RegCreateKeyExW failed")?;

    let vn_w = to_wide(&value_name);

    let ec = unsafe {
        RegSetValueExW(
            hkey,
            vn_w.as_ptr(),
            0,
            reg_type,
            data_bytes.as_ptr(),
            data_bytes.len() as u32,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if ec == 0 {
        Ok(Value::Bool(true))
    } else {
        Err("RegSetValueExW failed")
    }
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut nib: Option<u8> = None;
    for b in hex.bytes() {
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => continue,
        };
        if let Some(hi) = nib.take() {
            out.push((hi << 4) | v);
        } else {
            nib = Some(v);
        }
    }
    if let Some(hi) = nib {
        out.push(hi << 4);
    }
    out
}

#[inline(never)]
fn host_reg_delete(state: &StubState, args: &[Value]) -> VmRes {
    let ef = state.exec_flags_snapshot();
    let root = parse_reg_root(args.first(), ef.all_user_var);
    let subkey = arg_str(args, 1);
    let val_opt = args.get(2).and_then(|v| match v {
        Value::Null => None,
        other => Some(other.to_string_val()),
    });
    let flags = arg_i64(args, 3) as u32;

    let ok = if let Some(val_name) = val_opt {
        reg_delete_value(&state.os_info, ef.reg_view_sam_bits(), root, &subkey, &val_name)
    } else {
        reg_delete_script_key(
            &state.os_info,
            ef.reg_view_sam_bits(),
            ef.all_user_var,
            root,
            &subkey,
            flags,
        ) == 0
    };
    if ok {
        Ok(Value::Bool(true))
    } else {
        Err("RegDelete failed")
    }
}

#[inline(never)]
fn host_reg_enum(state: &StubState, args: &[Value]) -> VmRes {
    let ef = state.exec_flags_snapshot();
    let root = parse_reg_root(args.first(), ef.all_user_var);
    let subkey = arg_str(args, 1);
    let idx = arg_i64(args, 2).max(0) as u32;
    let is_key = arg_bool(args, 3);

    let hkey = reg_key_open(
        &state.os_info,
        ef.reg_view_sam_bits(),
        root,
        &subkey,
        KEY_READ | KEY_FROMSCRIPT,
    )
    .map_err(|_| "RegOpenKeyExW failed")?;

    let mut max_subkey_len = 0u32;
    let mut max_val_len = 0u32;
    unsafe {
        RegQueryInfoKeyW(
            hkey,
            null_mut(),
            null_mut(),
            null(),
            null_mut(),
            &mut max_subkey_len,
            null_mut(),
            null_mut(),
            &mut max_val_len,
            null_mut(),
            null_mut(),
            null_mut(),
        );
    }

    let cap = (if is_key { max_subkey_len } else { max_val_len }).max(260) as usize + 2;
    let mut buf = vec![0u16; cap];
    let res = if is_key {
        let ec = unsafe { RegEnumKeyW(hkey, idx, buf.as_mut_ptr(), cap as u32) };
        if ec == 0 {
            Ok(Value::Str(from_wide(&buf)))
        } else if ec == ERROR_NO_MORE_ITEMS {
            Ok(Value::Str(String::new()))
        } else {
            Err("RegEnumKeyW failed")
        }
    } else {
        let mut cch = cap as u32;
        let ec = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                buf.as_mut_ptr(),
                &mut cch,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if ec == 0 {
            Ok(Value::Str(from_wide(&buf[..cch.min(cap as u32) as usize])))
        } else {
            Err("RegEnumValueW failed")
        }
    };
    unsafe {
        RegCloseKey(hkey);
    }
    res
}

#[inline(never)]
fn read_ini_with_default(
    sec_w: &[u16],
    key_w: &[u16],
    default_w: &[u16],
    path_w: &[u16],
) -> String {
    use windows_sys::Win32::System::WindowsProgramming::GetPrivateProfileStringW;
    let mut cap = 1024usize;
    loop {
        let mut buf = vec![0u16; cap];
        let n = unsafe {
            GetPrivateProfileStringW(
                sec_w.as_ptr(),
                key_w.as_ptr(),
                default_w.as_ptr(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                path_w.as_ptr(),
            )
        } as usize;
        if n + 2 < cap || cap >= 1024 * 1024 {
            return from_wide(&buf);
        }
        cap *= 2;
    }
}

#[inline(never)]
fn host_ini_read(args: &[Value]) -> VmRes {
    let path = arg_str(args, 0);
    let section = arg_str(args, 1);
    let key = arg_str(args, 2);
    let path_w = to_wide(&path);
    let sec_w = to_wide(&section);
    let key_w = to_wide(&key);
    // Two distinct sentinels eliminate false-missing collisions even if a stored value matches one.
    const SENTINEL_A: &str = "__RSIS_INI_MISSING_A_7F3E9C__";
    const SENTINEL_B: &str = "__RSIS_INI_MISSING_B_1A8D4E__";
    let def_a = to_wide(SENTINEL_A);
    let s1 = read_ini_with_default(&sec_w, &key_w, &def_a, &path_w);
    if s1 == SENTINEL_A {
        let def_b = to_wide(SENTINEL_B);
        let s2 = read_ini_with_default(&sec_w, &key_w, &def_b, &path_w);
        if s2 == SENTINEL_B {
            return Err("INI key not found");
        }
    }
    Ok(Value::Str(s1))
}

#[inline(never)]
fn host_ini_write(args: &[Value]) -> VmRes {
    use windows_sys::Win32::System::WindowsProgramming::WritePrivateProfileStringW;
    let path = arg_str(args, 0);
    let path_w = to_wide(&path);
    let sec_w = arg_opt_nonempty_str(args, 1).map(|s| to_wide(&s));
    let key_w = args.get(2).and_then(|v| match v {
        Value::Null => None,
        o => Some(to_wide(&o.to_string_val())),
    });
    let val_w = args.get(3).and_then(|v| match v {
        Value::Null => None,
        o => Some(to_wide(&o.to_string_val())),
    });
    // Deleting a key or section on a missing file must be a no-op; otherwise
    // WritePrivateProfileStringW can create an empty 0-byte `.ini` file on Windows.
    if sec_w.is_some() && matches!(args.get(3), Some(Value::Null)) && file_exists(&path).is_none() {
        return Ok(Value::Bool(true));
    }
    let ok = unsafe {
        WritePrivateProfileStringW(
            sec_w.as_ref().map_or(null(), |v| v.as_ptr()),
            key_w.as_ref().map_or(null(), |v| v.as_ptr()),
            val_w.as_ref().map_or(null(), |v| v.as_ptr()),
            path_w.as_ptr(),
        )
    };
    if ok != 0 {
        Ok(Value::Bool(true))
    } else {
        Err("WritePrivateProfileStringW failed")
    }
}

// ============================================================================
// Process, OS, Shortcut, DLL Registration, and Int64Op
// ============================================================================

#[inline(never)]
fn host_exec(state: &StubState, args: &[Value]) -> VmRes {
    let cmd = arg_str(args, 0);
    let wait = arg_bool(args, 1);
    let explicit_app = arg_opt_nonempty_str(args, 2);
    let outdir = state.outdir();
    let safe_cwd = (!outdir.trim().is_empty() && file_exists(&outdir).is_some())
        .then_some(outdir.as_str());

    update_status_ui_str(state, UiStringId::Exec, Some(&cmd));
    let Some(h_proc) = my_create_process_with_app_and_dir(explicit_app.as_deref(), &cmd, safe_cwd)
    else {
        return Err("CreateProcessW failed");
    };

    let mut exit_code = 0u32;
    if wait {
        unsafe {
            WaitForSingleObject(h_proc, windows_sys::Win32::System::Threading::INFINITE);
            windows_sys::Win32::System::Threading::GetExitCodeProcess(h_proc, &mut exit_code);
        }
    }
    unsafe {
        CloseHandle(h_proc);
    }
    Ok(Value::Int(exit_code as i32 as i64))
}

#[inline(never)]
fn host_shell_exec(state: &StubState, args: &[Value]) -> VmRes {
    let verb = arg_opt_nonempty_str(args, 0);
    let file = arg_str(args, 1);
    let params = arg_opt_nonempty_str(args, 2);
    let show = args.get(3).map(Value::to_i64).unwrap_or(1) as i32;
    let wait = arg_bool(args, 4);

    update_status_ui_str(state, UiStringId::ExecShell, Some(&file));
    let mask = windows_sys::Win32::UI::Shell::SEE_MASK_FLAG_NO_UI
        | windows_sys::Win32::UI::Shell::SEE_MASK_FLAG_DDEWAIT
        | if wait {
            windows_sys::Win32::UI::Shell::SEE_MASK_NOCLOSEPROCESS
        } else {
            0
        };
    let Some(h_proc) = my_shell_execute_ex(
        state.hwnd_parent(),
        mask,
        verb.as_deref(),
        &file,
        params.as_deref(),
        None,
        show,
    ) else {
        return Err("ShellExecuteExW failed");
    };
    let mut exit_code = 0u32;
    if wait && !h_proc.is_null() {
        unsafe {
            WaitForSingleObject(h_proc, windows_sys::Win32::System::Threading::INFINITE);
            windows_sys::Win32::System::Threading::GetExitCodeProcess(h_proc, &mut exit_code);
            CloseHandle(h_proc);
        }
    }
    Ok(Value::Int(exit_code as i32 as i64))
}

#[inline(never)]
fn host_create_shortcut(state: &StubState, args: &[Value]) -> VmRes {
    let link = arg_str(args, 0);
    let target = arg_str(args, 1);
    let params = arg_str(args, 2);
    let icon_file = arg_str(args, 3);
    let icon_idx = arg_i64(args, 4) as i32;
    let show_cmd = arg_i64(args, 5) as i32;
    let hotkey = arg_i64(args, 6) as u16;
    let desc = arg_str(args, 7);
    let workdir = state.outdir();
    let hr = create_shortcut(&ShortcutParams {
        link_file: &link,
        target_file: &target,
        args: &params,
        icon_file: &icon_file,
        icon_index: icon_idx,
        show_cmd,
        hotkey,
        working_dir: (!workdir.is_empty()).then_some(workdir.as_str()),
        description: &desc,
    });
    if hr >= 0 {
        update_status_ui_str(state, UiStringId::CreateShortcut, Some(&link));
        Ok(Value::Bool(true))
    } else {
        update_status_ui_str(state, UiStringId::ErrCreatingShortcut, Some(&link));
        Err("CreateShortcut failed")
    }
}

#[inline(never)]
fn scan_matching_processes(exe_name: &str, kill_timeout_ms: Option<u32>) -> u32 {
    if exe_name.is_empty() {
        return 0;
    }
    let self_pid = unsafe { GetCurrentProcessId() };
    let mut count = 0u32;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut pe: PROCESSENTRY32W = zeroed();
        pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let name = from_wide(&pe.szExeFile);
                if str_eq_ignore_case(&name, exe_name) {
                    if let Some(timeout_ms) = kill_timeout_ms {
                        if pe.th32ProcessID != self_pid {
                            let hp = OpenProcess(
                                PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                                0,
                                pe.th32ProcessID,
                            );
                            if !hp.is_null() {
                                if TerminateProcess(hp, 1) != 0 {
                                    WaitForSingleObject(hp, timeout_ms);
                                    count += 1;
                                }
                                CloseHandle(hp);
                            }
                        }
                    } else {
                        count = 1;
                        break;
                    }
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    count
}

fn host_process_check(exe_name: &str) -> bool {
    scan_matching_processes(exe_name, None) != 0
}

pub(crate) fn host_process_kill(exe_name: &str, timeout_ms: u32) -> u32 {
    scan_matching_processes(exe_name, Some(timeout_ms))
}

#[inline(never)]
fn host_get_os_version(state: &StubState, args: &[Value]) -> Value {
    let osi = state.os_info;
    let is_server = (osi.wv_prod & 0x0F) > 1;
    let is_wow64 = (osi.wv_prod & 0x80) != 0;
    if let Some(q) = args.first() {
        let key = q.to_string_val();
        if key.eq_ignore_ascii_case("major") {
            return Value::Int(osi.wv_maj as i64);
        } else if key.eq_ignore_ascii_case("minor") {
            return Value::Int(osi.wv_min as i64);
        } else if key.eq_ignore_ascii_case("build") {
            return Value::Int(osi.wv_build as i64);
        } else if key.eq_ignore_ascii_case("sp") {
            return Value::Int(osi.wv_sp as i64);
        } else if key.eq_ignore_ascii_case("server") {
            return Value::Bool(is_server);
        } else if key.eq_ignore_ascii_case("wow64") {
            return Value::Bool(is_wow64);
        } else if key.eq_ignore_ascii_case("arch") {
            return Value::Int(read_native_machine_arch() as i64);
        }
    }
    // Strictly ascending key order matching `BTreeMap<String, Value>`.
    let entries = vec![
        (String::from("arch"), Value::Int(read_native_machine_arch() as i64)),
        (String::from("build"), Value::Int(osi.wv_build as i64)),
        (String::from("isServer"), Value::Bool(is_server)),
        (String::from("isWow64"), Value::Bool(is_wow64)),
        (String::from("major"), Value::Int(osi.wv_maj as i64)),
        (String::from("minor"), Value::Int(osi.wv_min as i64)),
        (String::from("sp"), Value::Int(osi.wv_sp as i64)),
    ];
    Value::Map(Rc::new(RefCell::new(SortedStrMap::from_sorted_vec(entries))))
}

fn host_get_win_ver(state: &StubState, args: &[Value]) -> Value {
    let osi = state.os_info;
    let query = arg_str(args, 0);
    if query.is_empty() {
        let mut s = myitoa(osi.wv_maj as i32);
        s.push('.');
        s.push_str(&myitoa(osi.wv_min as i32));
        s.push('.');
        s.push_str(&i64tostr(osi.wv_build as i64));
        return Value::Str(s);
    }
    host_get_os_version(state, args)
}

#[inline(never)]
fn host_dll_register(state: &StubState, args: &[Value]) -> VmRes {
    let dll_path = arg_str(args, 0);
    let is_abs = crate::tchar::skip_root_index(&dll_path).is_some() || dll_path.starts_with(r"\\?\");
    if !is_abs || dll_path.contains('\0') {
        update_status_ui_str(state, UiStringId::CouldNotLoad, Some(&dll_path));
        return Err("DLL registration requires an absolute path");
    }

    // Handle both the 5-arg compiler/spec ABI `(dll_path, func, mode_id, no_unload, _use_loaded)`
    // and legacy 2-arg `(dll_path, unregister)` calls. Only standard COM registration exports
    // (`DllRegisterServer` / `DllUnregisterServer`) are permitted.
    let (unregister, func_name, no_unload) = if args.len() >= 3 {
        let req_func = arg_str(args, 1);
        if req_func.contains('\0') {
            return Err("invalid DLL export name");
        }
        let mode_id = arg_i64(args, 2);
        let expected = match mode_id {
            0 => "DllRegisterServer",
            1 => "DllUnregisterServer",
            _ => return Err("unsupported DLL registration mode"),
        };
        if !req_func.is_empty() && req_func != expected {
            return Err("unsupported DLL registration export");
        }
        (mode_id == 1, expected, arg_bool(args, 3))
    } else {
        let unreg = arg_bool(args, 1);
        (
            unreg,
            if unreg {
                "DllUnregisterServer"
            } else {
                "DllRegisterServer"
            },
            false,
        )
    };

    let status_id = if unregister {
        UiStringId::Unregistering
    } else {
        UiStringId::Registering
    };
    update_status_ui_str(state, status_id, Some(&dll_path));

    let hmod = load_dll_safe(&dll_path);
    if hmod.is_null() {
        update_status_ui_str(state, UiStringId::CouldNotLoad, Some(&dll_path));
        return Err("Could not load DLL");
    }

    let mut fname_c = func_name.as_bytes().to_vec();
    fname_c.push(0);
    let proc = unsafe { GetProcAddress(hmod, fname_c.as_ptr()) };
    let res = if let Some(fp) = proc {
        type DllRegFn = unsafe extern "system" fn() -> i32;
        let f: DllRegFn = unsafe { std::mem::transmute(fp) };
        let hr = unsafe { f() };
        if hr >= 0 {
            Ok(Value::Bool(true))
        } else {
            update_status_ui_str(state, UiStringId::ErrRegDll, None);
            Err("DLL registration returned failure HRESULT")
        }
    } else {
        update_status_ui_str(state, UiStringId::SymbolNotFound, Some(func_name));
        Err("DLL registration symbol not found")
    };

    if !(no_unload && res.is_ok()) {
        unsafe {
            FreeLibrary(hmod);
        }
    }
    res
}

/// Evaluates `System::Int64Op` / `HostOp::Int64Op` 64-bit integer expressions cleanly in Rust.
#[inline(never)]
pub fn eval_int64_op(lhs_str: &str, op: &str, rhs_str: Option<&str>) -> Result<i64, &'static str> {
    let a = strtoi64(lhs_str);
    let op = op.trim();
    match op {
        "~" => return Ok(!a),
        "!" => return Ok(i64::from(a == 0)),
        _ => {}
    }
    let b = rhs_str.map(strtoi64).unwrap_or(0);
    match op {
        "+" => Ok(a.wrapping_add(b)),
        "-" => Ok(a.wrapping_sub(b)),
        "*" => Ok(a.wrapping_mul(b)),
        "/" => {
            if b == 0 {
                Err("division by zero")
            } else {
                Ok(a.wrapping_div(b))
            }
        }
        "%" => {
            if b == 0 {
                Err("modulo by zero")
            } else {
                Ok(a.wrapping_rem(b))
            }
        }
        "&" => Ok(a & b),
        "|" => Ok(a | b),
        "^" => Ok(a ^ b),
        "<<" => Ok(a.wrapping_shl(b as u32)),
        ">>" => Ok(a.wrapping_shr(b as u32)),
        ">>>" => Ok(((a as u64).wrapping_shr(b as u32)) as i64),
        "=" | "==" => Ok(i64::from(a == b)),
        "!=" => Ok(i64::from(a != b)),
        "<" => Ok(i64::from(a < b)),
        "<=" => Ok(i64::from(a <= b)),
        ">" => Ok(i64::from(a > b)),
        ">=" => Ok(i64::from(a >= b)),
        "&&" => Ok(i64::from(a != 0 && b != 0)),
        "||" => Ok(i64::from(a != 0 || b != 0)),
        _ => Err("unsupported Int64Op operator"),
    }
}

// ============================================================================
// Win32 UI Parity Host Ops
// ============================================================================

#[inline(never)]
fn host_find_window(args: &[Value]) -> VmRes {
    let class_w = arg_opt_nonempty_str(args, 0).map(|s| to_wide(&s));
    let title_w = arg_opt_nonempty_str(args, 1).map(|s| to_wide(&s));
    let parent = arg_i64(args, 2) as isize as HWND;
    let after = arg_i64(args, 3) as isize as HWND;
    let h = unsafe {
        FindWindowExW(
            parent,
            after,
            class_w.as_ref().map_or(null(), |v| v.as_ptr()),
            title_w.as_ref().map_or(null(), |v| v.as_ptr()),
        )
    };
    Ok(Value::Int(h as isize as i64))
}

/// Returns `true` iff `index` is safe for `SystemIntrinsicOp::User32SetWindowLong`
/// (forbids `GWLP_WNDPROC`, `DWLP_DLGPROC`, `GWLP_USERDATA`, `GWLP_HINSTANCE`, `GWLP_HWNDPARENT`).
pub(crate) fn is_allowed_set_window_long_index(index: i32) -> bool {
    matches!(index, -16 | -20 | -12) // GWL_STYLE, GWL_EXSTYLE, GWL_ID
}

/// Validates a `SendMessageW` call against raw pointer writes and unsafe cross-process calls.
pub(crate) fn is_safe_send_message(
    msg: u32,
    wp_is_str: bool,
    wp_raw: usize,
    lp_is_str: bool,
    lp_raw: usize,
    same_process: bool,
) -> bool {
    // Allow WM_CLOSE with zero args on external windows (common installer pre-close pattern).
    if msg == 0x0010 {
        return !wp_is_str && wp_raw == 0 && !lp_is_str && lp_raw == 0;
    }
    // Allow WM_SETTINGCHANGE broadcast strictly with scalar wParam=0 and STR:/null lParam.
    if msg == 0x001A {
        return !wp_is_str && wp_raw == 0 && (lp_is_str || lp_raw == 0);
    }
    if !same_process {
        return false;
    }
    // String-pointer input messages: require safe owned UTF-16 buffer (`STR:` / `t` / `w`) or 0.
    match msg {
        0x000C /* WM_SETTEXT */
        | 0x00C2 /* EM_REPLACESEL */
        | 0x0143 /* CB_ADDSTRING */
        | 0x014A /* CB_INSERTSTRING */
        | 0x014C /* CB_FINDSTRING */
        | 0x0158 /* CB_FINDSTRINGEXACT */
        | 0x0180 /* LB_ADDSTRING */
        | 0x0181 /* LB_INSERTSTRING */
        | 0x018F /* LB_FINDSTRING */
        | 0x01A2 /* LB_FINDSTRINGEXACT */ => !wp_is_str && (lp_is_str || lp_raw == 0),
        // Strictly scalar / handle-based messages on current-process windows only.
        0x0000 /* WM_NULL */
        | 0x000E /* WM_GETTEXTLENGTH */
        | 0x000B /* WM_SETREDRAW */
        | 0x0030 /* WM_SETFONT */
        | 0x000A /* WM_ENABLE */
        | 0x0007 /* WM_SETFOCUS */
        | 0x0008 /* WM_KILLFOCUS */
        | 0x0028 /* WM_NEXTDLGCTL */
        | 0x0111 /* WM_COMMAND */
        | 0x0112 /* WM_SYSCOMMAND */
        | 0x00F0 /* BM_GETCHECK */
        | 0x00F1 /* BM_SETCHECK */
        | 0x00F2 /* BM_GETSTATE */
        | 0x00F3 /* BM_SETSTATE */
        | 0x00F5 /* BM_CLICK */
        | 0x00F6 /* BM_GETIMAGE */
        | 0x00F7 /* BM_SETIMAGE */
        | 0x0172 /* STM_SETIMAGE */
        | 0x0173 /* STM_GETIMAGE */
        | 0x00B1 /* EM_SETSEL */
        | 0x00B8 /* EM_GETMODIFY */
        | 0x00B9 /* EM_SETMODIFY */
        | 0x00BA /* EM_GETLINECOUNT */
        | 0x00BB /* EM_LINEINDEX */
        | 0x00C1 /* EM_LINELENGTH */
        | 0x00C5 /* EM_LIMITTEXT */
        | 0x00CC /* EM_SETPASSWORDCHAR */
        | 0x00CF /* EM_SETREADONLY */
        | 0x0144 /* CB_DELETESTRING */
        | 0x0146 /* CB_GETCOUNT */
        | 0x0147 /* CB_GETCURSEL */
        | 0x014B /* CB_RESETCONTENT */
        | 0x014E /* CB_SETCURSEL */
        | 0x0182 /* LB_DELETESTRING */
        | 0x0184 /* LB_RESETCONTENT */
        | 0x0186 /* LB_SETCURSEL */
        | 0x0188 /* LB_GETCURSEL */
        | 0x018B /* LB_GETCOUNT */
        | 0x0400 /* DM_GETDEFID */
        | 0x0401 /* DM_SETDEFID */
        | 0x0402 /* PBM_SETPOS */
        | 0x0403 /* PBM_DELTAPOS */
        | 0x0404 /* PBM_SETSTEP */
        | 0x0405 /* PBM_STEPIT */
        | 0x0406 /* PBM_SETRANGE32 */
        | 0x0408 /* PBM_GETPOS */
        | 0x040A /* PBM_SETMARQUEE */
        | 0x1004 /* LVM_GETITEMCOUNT */
        | 0x100C /* LVM_GETNEXTITEM */
        | 0x1032 /* LVM_GETSELECTEDCOUNT */
        | 0x1105 /* TVM_GETCOUNT */
        | 0x130B /* TCM_GETCURSEL */
        | 0x130C /* TCM_SETCURSEL */ => !wp_is_str && !lp_is_str,
        _ => false,
    }
}

/// Validates allowlisted `SystemParametersInfoW` actions and exact output buffer sizes.
pub(crate) fn validate_spi_buffer(ui_action: u32, ui_param: u32, buf_len: usize) -> bool {
    match ui_action {
        0x0030 /* SPI_GETWORKAREA */ => buf_len >= size_of::<RECT>(),
        0x0073 /* SPI_GETDESKWALLPAPER */ => {
            ui_param >= 1 && (ui_param as usize).checked_mul(2).is_some_and(|need| buf_len >= need)
        }
        0x0003 /* SPI_GETMOUSE */ => buf_len >= 12,
        0x0042 /* SPI_GETHIGHCONTRAST */ => ui_param >= 12 && buf_len >= ui_param as usize,
        0x0029 /* SPI_GETNONCLIENTMETRICS */ | 0x002D /* SPI_GETICONMETRICS */ => {
            ui_param >= 4 && buf_len >= ui_param as usize
        }
        0x0001 /* SPI_GETBEEP */
        | 0x0005 /* SPI_GETBORDER */
        | 0x000A /* SPI_GETKEYBOARDSPEED */
        | 0x000E /* SPI_GETSCREENSAVETIMEOUT */
        | 0x0010 /* SPI_GETSCREENSAVEACTIVE */
        | 0x0016 /* SPI_GETKEYBOARDDELAY */
        | 0x0019 /* SPI_GETICONTITLEWRAP */
        | 0x001B /* SPI_GETMENUDROPALIGNMENT */
        | 0x0026 /* SPI_GETDRAGFULLWINDOWS */
        | 0x004A /* SPI_GETFONTSMOOTHING */
        | 0x0068 /* SPI_GETWHEELSCROLLLINES */
        | 0x100A /* SPI_GETKEYBOARDCUES */
        | 0x1022 /* SPI_GETFLATMENU */
        | 0x1024 /* SPI_GETDROPSHADOW */
        | 0x1042 /* SPI_GETCLIENTAREAANIMATION */
        | 0x200A /* SPI_GETFONTSMOOTHINGTYPE */
        | 0x200E /* SPI_GETFOCUSBORDERWIDTH */
        | 0x2010 /* SPI_GETFOCUSBORDERHEIGHT */ => buf_len >= size_of::<u32>(),
        _ => false,
    }
}

fn is_same_process_hwnd(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
        pid != 0 && pid == GetCurrentProcessId()
    }
}

#[inline(never)]
fn host_send_message(args: &[Value]) -> VmRes {
    let hwnd = arg_i64(args, 0) as isize as HWND;
    let msg = arg_i64(args, 1) as u32;
    let mut wp_buf: Option<Vec<u16>> = None;
    let (wp_is_str, wp_raw, wp) = match args.get(2) {
        Some(Value::Str(s)) if s.starts_with("STR:") => {
            let w = to_wide(&s[4..]);
            let p = w.as_ptr() as WPARAM;
            wp_buf = Some(w);
            (true, 0usize, p)
        }
        Some(v) => {
            let raw = v.to_i64() as isize as usize;
            (false, raw, raw as WPARAM)
        }
        None => (false, 0usize, 0),
    };
    let mut lp_buf: Option<Vec<u16>> = None;
    let (lp_is_str, lp_raw, lp) = match args.get(3) {
        Some(Value::Str(s)) if s.starts_with("STR:") => {
            let w = to_wide(&s[4..]);
            let p = w.as_ptr() as LPARAM;
            lp_buf = Some(w);
            (true, 0usize, p)
        }
        Some(v) => {
            let raw = v.to_i64() as isize as usize;
            (false, raw, raw as LPARAM)
        }
        None => (false, 0usize, 0),
    };
    let same_proc = is_same_process_hwnd(hwnd);
    let is_broadcast_setting = msg == 0x001A && hwnd == (0xFFFFusize as HWND);
    if !is_safe_send_message(msg, wp_is_str, wp_raw, lp_is_str, lp_raw, same_proc)
        || (msg == 0x001A && !same_proc && !is_broadcast_setting)
    {
        return Err("disallowed SendMessage operation");
    }
    let timeout = arg_i64(args, 4).clamp(0, u32::MAX as i64) as u32;

    let res = if timeout > 0 {
        let mut out: usize = 0;
        let ok = unsafe {
            SendMessageTimeoutW(hwnd, msg, wp, lp, SMTO_ABORTIFHUNG, timeout, &mut out)
        };
        if ok == 0 {
            return Err("SendMessageTimeoutW timed out");
        }
        out as isize
    } else {
        unsafe { SendMessageW(hwnd, msg, wp, lp) }
    };
    let _ = (&wp_buf, &lp_buf);
    Ok(Value::Int(res as i64))
}

#[inline(never)]
fn host_set_branding_text(state: &StubState, args: &[Value]) -> VmRes {
    let text = arg_str(args, 0);
    let parent = state.hwnd_parent();
    if !parent.is_null() {
        let w = to_wide(&text);
        let mut strip = String::with_capacity(text.len() + 1);
        strip.push_str(&text);
        strip.push(' ');
        let sw = to_wide(&strip);
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::SetDlgItemTextW(
                parent,
                IDC_VERSTR,
                w.as_ptr(),
            );
            windows_sys::Win32::UI::WindowsAndMessaging::SetDlgItemTextW(
                parent,
                crate::resource_ids::IDC_MUI_BRANDING_BG,
                sw.as_ptr(),
            );
        }
    }
    Ok(Value::Null)
}

#[inline(never)]
fn host_set_ctl_colors(state: &StubState, args: &[Value]) -> VmRes {
    let hwnd = arg_i64(args, 0) as isize as HWND;
    if hwnd.is_null() {
        return Ok(Value::Null);
    }
    let ptr = if args.len() == 2 {
        let idx = arg_i64(args, 1);
        if idx >= 0 {
            state.ctl_colors_ptr(idx as usize)
        } else {
            null_mut()
        }
    } else {
        let fg = arg_i64(args, 1) as u32;
        let bg = arg_i64(args, 2) as u32;
        let flags = args
            .get(3)
            .map(|v| v.to_i64() as u32)
            .unwrap_or(CC_TEXT | CC_BK | CC_BKB);
        let spec = CtlColorsSpec {
            text: fg,
            background: bg,
            brush_style: if (flags & CC_BK) != 0 { 0 } else { 1 },
            bk_mode: if (flags & CC_BK) != 0 { 2 } else { 1 },
            flags,
        };
        state.alloc_dynamic_ctl_color(spec)
    };
    unsafe {
        set_window_long_ptr(hwnd, GWLP_USERDATA, ptr as isize);
        InvalidateRect(hwnd, null(), 1);
    }
    Ok(Value::Null)
}

#[inline(never)]
fn host_load_and_set_image(state: &StubState, args: &[Value]) -> VmRes {
    let flags = arg_i64(args, 0) as u32;
    let hwnd = arg_i64(args, 1) as isize as HWND;
    let img_src = arg_str(args, 2);
    let mut cx = arg_i64(args, 3) as i32;
    let mut cy = arg_i64(args, 4) as i32;

    if !hwnd.is_null() && ((flags & LASIF_FITCTLW) != 0 || (flags & LASIF_FITCTLH) != 0) {
        let mut r: RECT = unsafe { zeroed() };
        unsafe {
            GetClientRect(hwnd, &mut r);
        }
        if (flags & LASIF_FITCTLW) != 0 {
            cx = r.right - r.left;
        }
        if (flags & LASIF_FITCTLH) != 0 {
            cy = r.bottom - r.top;
        }
    }

    let img_type = flags & LASIM_IMAGE;
    let mut lr = flags & LASIM_LR;
    let hinst: HMODULE = if (flags & LASIF_EXERES) != 0 {
        state.hinstance
    } else {
        lr |= LR_LOADFROMFILE;
        null_mut()
    };

    let name_w = to_wide(&img_src);
    let name_ptr = if (flags & LASIF_EXERES) != 0 && (flags & LASIF_STRID) == 0 {
        (myatoi(&img_src) as u16) as usize as *const u16
    } else {
        name_w.as_ptr()
    };

    let h_img = unsafe { LoadImageW(hinst, name_ptr, img_type, cx, cy, lr) };
    if h_img.is_null() {
        return Err("LoadImageW failed");
    }

    if !hwnd.is_null() {
        let prev = unsafe { SendMessageW(hwnd, STM_SETIMAGE, img_type as usize, h_img as LPARAM) };
        let used_bm = if prev == 0 && img_type == IMAGE_BITMAP {
            let prev_bm =
                unsafe { SendMessageW(hwnd, BM_SETIMAGE, img_type as usize, h_img as LPARAM) };
            Some(prev_bm)
        } else {
            None
        };
        if img_type == IMAGE_BITMAP {
            let mut core = state.lock_core();
            core.resources.created_bitmaps.push(h_img as _);
            let old_h = used_bm.unwrap_or(prev) as isize as windows_sys::Win32::Graphics::Gdi::HBITMAP;
            if !old_h.is_null() {
                if let Some(pos) = core
                    .resources
                    .created_bitmaps
                    .iter()
                    .position(|&b| b == old_h)
                {
                    core.resources.created_bitmaps.swap_remove(pos);
                    unsafe {
                        DeleteObject(old_h as _);
                    }
                }
            }
        }
    } else if img_type == IMAGE_BITMAP {
        state
            .lock_core()
            .resources
            .created_bitmaps
            .push(h_img as _);
    }
    Ok(Value::Int(h_img as isize as i64))
}

#[inline(never)]
fn host_create_font(state: &StubState, args: &[Value]) -> VmRes {
    let face = arg_str(args, 0);
    let height = arg_i64(args, 1) as i32;
    let weight = arg_i64(args, 2) as i32;
    let flags = arg_i64(args, 3) as u32;
    let italic = u32::from((flags & 1) != 0);
    let underline = u32::from((flags & 2) != 0);
    let strikeout = u32::from((flags & 4) != 0);
    let face_w = to_wide(&face);
    let hfont: HFONT = unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            italic,
            underline,
            strikeout,
            1, // DEFAULT_CHARSET
            0,
            0,
            0,
            0,
            face_w.as_ptr(),
        )
    };
    if !hfont.is_null() {
        state.lock_core().resources.created_fonts.push(hfont);
    }
    Ok(Value::Int(hfont as isize as i64))
}

#[inline(never)]
fn host_section_prop(state: &StubState, args: &[Value]) -> VmRes {
    let action = arg_i64(args, 0) as i32;
    let idx = arg_i64(args, 1);
    if idx < 0 {
        return Err("invalid section index");
    }
    let idx = idx as usize;
    let mut core = state.lock_core();
    let Some(sec) = core.sections.get_mut(idx) else {
        return Err("section index out of range");
    };
    match action {
        0 => Ok(Value::Int(sec.meta.flags as i64)),
        1 => {
            sec.meta.flags = arg_i64(args, 2) as u32;
            Ok(Value::Null)
        }
        2 => Ok(Value::Str(sec.name.clone())),
        3 => {
            sec.name = arg_str(args, 2);
            sec.meta.flags |= SF_NAMECHG;
            Ok(Value::Null)
        }
        4 => Ok(Value::Int(sec.meta.inst_types_mask as i64)),
        5 => {
            sec.meta.inst_types_mask = arg_i64(args, 2) as u32;
            Ok(Value::Null)
        }
        6 => Ok(Value::Int(sec.meta.size_kb)),
        7 => {
            sec.meta.size_kb = arg_i64(args, 2);
            Ok(Value::Null)
        }
        8 => {
            sec.meta.size_kb = sec.meta.size_kb.saturating_add(arg_i64(args, 2));
            Ok(Value::Null)
        }
        _ => Err("unknown SectionProp action"),
    }
}

#[inline(never)]
fn host_inst_type_prop(state: &StubState, args: &[Value]) -> VmRes {
    let action = arg_i64(args, 0) as i32;
    let mut core = state.lock_core();
    match action {
        0 => {
            let cur = crate::components::get_inst_type(&core.inst_types, &core.sections, None);
            Ok(Value::Int(cur as i64))
        }
        1 => {
            let it = arg_i64(args, 1).max(0) as usize;
            crate::components::set_inst_type(&mut core.sections, it);
            crate::components::refresh_section_groups(&mut core.sections);
            core.exec_flags.cur_insttype = it as i32;
            Ok(Value::Null)
        }
        2 => {
            let idx = arg_i64(args, 1).max(0) as usize;
            Ok(Value::Str(
                core.inst_types.get(idx).cloned().unwrap_or_default(),
            ))
        }
        3 => {
            let idx = arg_i64(args, 1).max(0) as usize;
            let text = arg_str(args, 2);
            if idx < rsis_core::common::NSIS_MAX_INST_TYPES {
                if idx >= core.inst_types.len() {
                    core.inst_types.resize(idx + 1, String::new());
                }
                core.inst_types[idx] = text;
            }
            Ok(Value::Null)
        }
        _ => Err("unknown InstTypeProp action"),
    }
}

// ============================================================================
// Built-in `UserInfo::*` Native Implementation
// ============================================================================

fn check_well_known_rid(rid: u32) -> bool {
    const SECURITY_NT_AUTHORITY: SID_IDENTIFIER_AUTHORITY = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 5],
    };
    const SECURITY_BUILTIN_DOMAIN_RID: u32 = 0x20;
    unsafe {
        let mut sid: *mut c_void = null_mut();
        if AllocateAndInitializeSid(
            &SECURITY_NT_AUTHORITY,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            rid,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut sid,
        ) == 0
        {
            return false;
        }
        let mut is_member: i32 = 0;
        let ok = CheckTokenMembership(null_mut(), sid, &mut is_member) != 0 && is_member != 0;
        FreeSid(sid);
        ok
    }
}

fn current_win32_user_name() -> String {
    type GetUserNameWFn = unsafe extern "system" fn(*mut u16, *mut u32) -> i32;
    let Some(fp) = get_system_proc("ADVAPI32", "GetUserNameW") else {
        return String::new();
    };
    let func: GetUserNameWFn = unsafe { std::mem::transmute(fp) };
    let mut len: u32 = 256;
    let mut buf = vec![0u16; len as usize];
    if unsafe { func(buf.as_mut_ptr(), &mut len) } != 0 {
        from_wide(&buf)
    } else if len > buf.len() as u32 && len <= 4096 {
        buf.resize(len as usize, 0);
        if unsafe { func(buf.as_mut_ptr(), &mut len) } != 0 {
            from_wide(&buf)
        } else {
            String::new()
        }
    } else {
        String::new()
    }
}

fn host_user_info(state: &StubState, op: UserInfoOp) -> Value {
    let result = match op {
        UserInfoOp::GetAccountType | UserInfoOp::GetOriginalAccountType => {
            if check_well_known_rid(544) {
                String::from("Admin")
            } else if check_well_known_rid(547) {
                String::from("Power")
            } else if check_well_known_rid(545) {
                String::from("User")
            } else if check_well_known_rid(546) {
                String::from("Guest")
            } else {
                String::new()
            }
        }
        UserInfoOp::GetName => current_win32_user_name(),
    };
    state.nsis_push(result.clone());
    Value::Str(result)
}

// ============================================================================
// Built-in Safe `System::*` Intrinsics (All 54 `SystemIntrinsicOp`s)
// ============================================================================

/// Safe query for native OS CPU architecture (`IMAGE_FILE_MACHINE_*`: `0x8664` AMD64, `0x014C` x86,
/// `0xAA64` ARM64) replacing `x64.nsh`'s raw `*0x7FFE002E` read.
pub fn read_native_machine_arch() -> u16 {
    type IsWow64Process2Fn = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> i32;
    if let Some(fp) = get_system_proc("KERNEL32", "IsWow64Process2") {
        let func: IsWow64Process2Fn = unsafe { std::mem::transmute(fp) };
        let mut proc_mach = 0u16;
        let mut native_mach = 0u16;
        if unsafe { func(GetCurrentProcess(), &mut proc_mach, &mut native_mach) } != 0
            && native_mach != 0
        {
            return native_mach;
        }
    }
    let mut si: SYSTEM_INFO = unsafe { zeroed() };
    unsafe {
        GetNativeSystemInfo(&mut si);
    }
    let arch = unsafe { si.Anonymous.Anonymous.wProcessorArchitecture };
    match arch {
        9 => 0x8664,  // PROCESSOR_ARCHITECTURE_AMD64
        12 => 0xAA64, // PROCESSOR_ARCHITECTURE_ARM64
        0 => 0x014C,  // PROCESSOR_ARCHITECTURE_INTEL
        _ => 0x014C,
    }
}

/// Parses a single `System::Call` argument entry: `[type_token] [in_val][.out_dest]`.
struct SysParam {
    ty: String,
    in_val: Option<String>,
    out_dest: Option<String>,
}

fn parse_sys_call_spec(spec: &str) -> (String, Vec<SysParam>, Option<SysParam>) {
    let trimmed = spec.trim();
    let Some(open) = trimmed.find('(') else {
        return (trimmed.to_string(), Vec::new(), None);
    };
    let callee = trimmed[..open].trim().to_string();
    // Find matching closing paren outside quotes.
    let bytes = trimmed.as_bytes();
    let mut depth = 0i32;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut close = trimmed.len();
    for (i, &b) in bytes[open..].iter().enumerate() {
        match b {
            b'\'' if !in_dq => in_sq = !in_sq,
            b'"' if !in_sq => in_dq = !in_dq,
            b'(' if !in_sq && !in_dq => depth += 1,
            b')' if !in_sq && !in_dq => {
                depth -= 1;
                if depth == 0 {
                    close = open + i;
                    break;
                }
            }
            _ => {}
        }
    }
    let inner = &trimmed[open + 1..close];
    let ret_part = if close + 1 < trimmed.len() {
        trimmed[close + 1..].trim()
    } else {
        ""
    };

    let mut params = Vec::new();
    for raw_item in split_top_level_commas(inner) {
        if let Some(p) = parse_sys_param(raw_item) {
            params.push(p);
        }
    }
    let ret_param = parse_sys_param(ret_part);
    (callee, params, ret_param)
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'\'' if !in_dq => in_sq = !in_sq,
            b'"' if !in_sq => in_dq = !in_dq,
            b',' if !in_sq && !in_dq => {
                out.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn parse_sys_param(raw: &str) -> Option<SysParam> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // Split first whitespace-delimited token (type), remainder is `[in][.out]`.
    let (ty, rest) = match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&s[..idx], s[idx..].trim()),
        None => {
            // Check compact `i.r0` or `&i2.s` with no space!
            if let Some(dot) = s.find('.') {
                return Some(SysParam {
                    ty: s[..dot].to_string(),
                    in_val: None,
                    out_dest: Some(s[dot + 1..].trim().to_string()),
                });
            }
            return Some(SysParam {
                ty: s.to_string(),
                in_val: None,
                out_dest: None,
            });
        }
    };

    let (in_val, out_dest) = if rest.is_empty() {
        (None, None)
    } else if let Some(out) = rest.strip_prefix('.') {
        (None, Some(out.trim().to_string()))
    } else if let Some(dot) = find_unquoted_dot(rest) {
        let lhs = rest[..dot].trim();
        let rhs = rest[dot + 1..].trim();
        (
            if lhs.is_empty() {
                None
            } else {
                Some(unquote_sys_str(lhs))
            },
            if rhs.is_empty() {
                None
            } else {
                Some(rhs.to_string())
            },
        )
    } else {
        (Some(unquote_sys_str(rest)), None)
    };

    Some(SysParam {
        ty: ty.to_string(),
        in_val,
        out_dest,
    })
}

fn find_unquoted_dot(s: &str) -> Option<usize> {
    let mut in_sq = false;
    let mut in_dq = false;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'\'' if !in_dq => in_sq = !in_sq,
            b'"' if !in_sq => in_dq = !in_dq,
            b'.' if !in_sq && !in_dq => return Some(i),
            _ => {}
        }
    }
    None
}

fn unquote_sys_str(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2 && ((b[0] == b'"' && b[b.len() - 1] == b'"') || (b[0] == b'\'' && b[b.len() - 1] == b'\'')) {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn sys_read_in(state: &StubState, p: Option<&SysParam>) -> String {
    let Some(p) = p else {
        return String::new();
    };
    let Some(ref raw) = p.in_val else {
        return String::new();
    };
    if raw.eq_ignore_ascii_case("s") {
        return state.nsis_pop().unwrap_or_default();
    }
    if let Some(slot) = parse_sys_reg_slot(raw) {
        return state.get_var_str(slot);
    }
    raw.clone()
}

fn sys_write_out(state: &StubState, dest: Option<&str>, val: &str) {
    let Some(dest) = dest else {
        return;
    };
    let d = dest.trim();
    if d.is_empty() || d == "n" {
        return;
    }
    if d.eq_ignore_ascii_case("s") {
        state.nsis_push(val.to_string());
    } else if let Some(slot) = parse_sys_reg_slot(d) {
        state.set_var_str(slot, val);
    }
}

fn parse_sys_reg_slot(tok: &str) -> Option<usize> {
    let b = tok.as_bytes();
    if b.len() == 2 && b[1].is_ascii_digit() {
        let d = (b[1] - b'0') as usize;
        if b[0] == b'r' {
            return Some(d); // r0..r9 -> $0..$9
        }
        if b[0] == b'R' {
            return Some(10 + d); // R0..R9 -> $R0..$R9
        }
    }
    None
}

fn struct_field_byte_size(ty: &str) -> usize {
    let t = ty.trim_start_matches('*');
    if let Some(rest) = t.strip_prefix('&') {
        let b = rest.as_bytes();
        if b.len() >= 2 {
            let n = myatoi(&rest[1..]).max(1) as usize;
            return match b[0] {
                b'i' | b'I' => n.min(8),
                b'w' | b'W' | b't' | b'T' => n.saturating_mul(2),
                b'm' | b'M' => n,
                _ => n,
            };
        }
    }
    match t {
        "i1" | "c" => 1,
        "i2" => 2,
        "i" | "i4" | "u" | "b" => 4,
        "l" | "i8" => 8,
        "p" | "k" | "t" | "w" | "m" => size_of::<usize>(),
        "g" => 16,
        _ => 4,
    }
}

fn exec_system_store(state: &StubState, spec: &str) {
    let bytes = spec.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'S' => {
                // Save all 20 registers ($0..$9, $R0..$R9) onto system_reg_stack.
                let mut regs = Vec::with_capacity(20);
                for slot in 0..20 {
                    regs.push(state.get_var_str(slot));
                }
                state.lock_core().resources.system_reg_stack.extend(regs);
                i += 1;
            }
            b'L' => {
                // Restore all 20 registers from system_reg_stack.
                let restored: Option<Vec<String>> = {
                    let mut core = state.lock_core();
                    let len = core.resources.system_reg_stack.len();
                    if len >= 20 {
                        Some(core.resources.system_reg_stack.drain(len - 20..).collect())
                    } else {
                        None
                    }
                };
                if let Some(regs) = restored {
                    for (slot, val) in regs.into_iter().enumerate() {
                        state.set_var_str(slot, &val);
                    }
                }
                i += 1;
            }
            b'P' | b'p' => {
                let is_push = bytes[i] == b'P';
                i += 1;
                if i < bytes.len() {
                    let slot = if (bytes[i] == b'R' || bytes[i] == b'r')
                        && i + 1 < bytes.len()
                        && bytes[i + 1].is_ascii_digit()
                    {
                        let base = if bytes[i] == b'R' { 10 } else { 0 };
                        let d = (bytes[i + 1] - b'0') as usize;
                        i += 2;
                        Some(base + d)
                    } else if bytes[i].is_ascii_digit() {
                        let d = (bytes[i] - b'0') as usize;
                        i += 1;
                        Some(d)
                    } else {
                        None
                    };
                    if let Some(s) = slot {
                        if is_push {
                            let val = state.get_var_str(s);
                            state.lock_core().resources.system_reg_stack.push(val);
                        } else if let Some(val) = state.lock_core().resources.system_reg_stack.pop()
                        {
                            state.set_var_str(s, &val);
                        }
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
}

struct SysCtx<'a> {
    state: &'a StubState,
    callee: String,
    params: Vec<SysParam>,
    ret_p: Option<SysParam>,
}

impl<'a> SysCtx<'a> {
    #[inline(never)]
    fn parse(state: &'a StubState, spec: &str) -> Self {
        let (callee, params, ret_p) = parse_sys_call_spec(spec);
        Self {
            state,
            callee,
            params,
            ret_p,
        }
    }

    #[inline(never)]
    fn in_str(&self, idx: usize) -> String {
        sys_read_in(self.state, self.params.get(idx))
    }

    #[inline(never)]
    fn in_i64(&self, idx: usize) -> i64 {
        strtoi64(&self.in_str(idx))
    }

    #[inline(never)]
    fn in_ptr(&self, idx: usize) -> isize {
        strtoiptr(&self.in_str(idx))
    }

    #[inline(never)]
    fn out_str(&self, idx: usize, val: &str) {
        if let Some(p) = self.params.get(idx) {
            sys_write_out(self.state, p.out_dest.as_deref(), val);
        }
    }

    #[inline(never)]
    fn out_i64(&self, idx: usize, val: i64) {
        if let Some(p) = self.params.get(idx) {
            sys_write_out(self.state, p.out_dest.as_deref(), &i64tostr(val));
        }
    }

    #[inline(never)]
    fn write_ret(&self, val: &str) {
        if let Some(ref rp) = self.ret_p {
            sys_write_out(self.state, rp.out_dest.as_deref(), val);
        }
    }

    #[inline(never)]
    fn ret_bool(&self, ok: bool) -> VmRes {
        self.write_ret(if ok { "1" } else { "0" });
        Ok(Value::Bool(ok))
    }

    #[inline(never)]
    fn ret_i64(&self, v: i64) -> VmRes {
        self.write_ret(&i64tostr(v));
        Ok(Value::Int(v))
    }

    #[inline(never)]
    fn ret_ptr(&self, v: isize) -> VmRes {
        self.write_ret(&iptrtostr(v));
        Ok(Value::Int(v as i64))
    }
}

#[inline(never)]
fn sys_heap_alloc(state: &StubState, buf: Vec<u8>) -> i64 {
    const MAX_SYSTEM_HEAP_ENTRIES: usize = 65_536;
    let mut core = state.lock_core();
    let mut count = 0usize;
    for _ in core.resources.system_heap.iter() {
        count += 1;
        if count >= MAX_SYSTEM_HEAP_ENTRIES {
            return 0;
        }
    }
    let id = core.resources.next_heap_id;
    core.resources.next_heap_id = id.wrapping_add(1);
    core.resources.system_heap.insert(id, buf);
    id
}

/// Dispatches all 54 built-in safe `System::*` intrinsics (`SystemIntrinsicOp`, `0..=53`).
#[inline(never)]
fn host_system_intrinsic(
    state: &StubState,
    op: SystemIntrinsicOp,
    args: &[Value],
) -> VmRes {
    let pop_or_arg = |idx: usize| -> String {
        if let Some(v) = args.get(idx) {
            v.to_string_val()
        } else {
            state.nsis_pop().unwrap_or_default()
        }
    };

    match op {
        SystemIntrinsicOp::Int64Op => {
            let lhs = pop_or_arg(0);
            let op_str = pop_or_arg(1);
            let unary = matches!(op_str.trim(), "~" | "!");
            let rhs = if unary { None } else { Some(pop_or_arg(2)) };
            let res = eval_int64_op(&lhs, &op_str, rhs.as_deref())?;
            state.nsis_push(i64tostr(res));
            return Ok(Value::Int(res));
        }
        SystemIntrinsicOp::Alloc | SystemIntrinsicOp::StrAlloc => {
            let is_str = op == SystemIntrinsicOp::StrAlloc;
            let cap = if is_str {
                MAX_MANAGED_ALLOC_BYTES / 2
            } else {
                MAX_MANAGED_ALLOC_BYTES
            };
            let n = strtoi64(&pop_or_arg(0)).clamp(0, cap as i64) as usize;
            let bytes = if is_str { n * 2 } else { n };
            let id = sys_heap_alloc(state, vec![0u8; bytes]);
            state.nsis_push(i64tostr(id));
            return Ok(Value::Int(id));
        }
        SystemIntrinsicOp::Free => {
            let id = strtoi64(&pop_or_arg(0));
            let removed = state.lock_core().resources.system_heap.remove(id).is_some();
            return Ok(Value::Bool(removed));
        }
        SystemIntrinsicOp::Store => {
            let spec = pop_or_arg(0);
            exec_system_store(state, &spec);
            return Ok(Value::Null);
        }
        SystemIntrinsicOp::Ole32CoFreeUnusedLibraries => {
            unsafe {
                CoFreeUnusedLibraries();
            }
            return Ok(Value::Null);
        }
        _ => {}
    }

    let spec = pop_or_arg(0);
    if op == SystemIntrinsicOp::ReadNativeMachineArch {
        let arch = read_native_machine_arch();
        let arch_s = myitoa(arch as i32);
        if spec.contains('(') {
            let ctx = SysCtx::parse(state, &spec);
            let mut wrote = false;
            for p in &ctx.params {
                if p.out_dest.is_some() {
                    sys_write_out(state, p.out_dest.as_deref(), &arch_s);
                    wrote = true;
                }
            }
            if !wrote {
                if ctx.ret_p.is_some() {
                    ctx.write_ret(&arch_s);
                } else {
                    state.nsis_push(arch_s);
                }
            }
        } else {
            state.nsis_push(arch_s);
        }
        return Ok(Value::Int(arch as i64));
    }

    let ctx = SysCtx::parse(state, &spec);
    match op {
        SystemIntrinsicOp::StructAlloc => {
            let total: usize = ctx
                .params
                .iter()
                .map(|p| struct_field_byte_size(&p.ty))
                .fold(0usize, usize::saturating_add)
                .min(MAX_MANAGED_ALLOC_BYTES);
            let mut buf = vec![0u8; total];
            let mut off = 0usize;
            for p in &ctx.params {
                let sz = struct_field_byte_size(&p.ty);
                if off.checked_add(sz).is_some_and(|e| e <= buf.len()) && p.in_val.is_some() {
                    let val_s = sys_read_in(state, Some(p));
                    write_struct_field(&mut buf[off..off + sz], &p.ty, &val_s);
                }
                off = off.saturating_add(sz);
            }
            let id = sys_heap_alloc(state, buf);
            ctx.ret_i64(id)
        }
        SystemIntrinsicOp::StructAccess => {
            let target = ctx.callee.trim().trim_start_matches('*').trim();
            let handle_id = if target.eq_ignore_ascii_case("s") {
                strtoi64(&state.nsis_pop().unwrap_or_default())
            } else if let Some(slot) = parse_sys_reg_slot(target) {
                strtoi64(&state.get_var_str(slot))
            } else {
                strtoi64(target)
            };

            let Some(mut buf) = state.lock_core().resources.system_heap.get(handle_id).cloned()
            else {
                return Err("invalid managed struct handle");
            };

            let mut off = 0usize;
            let mut wrote = false;
            for p in &ctx.params {
                let sz = struct_field_byte_size(&p.ty);
                if off.checked_add(sz).is_some_and(|e| e <= buf.len()) {
                    if p.in_val.is_some() {
                        let val_s = sys_read_in(state, Some(p));
                        write_struct_field(&mut buf[off..off + sz], &p.ty, &val_s);
                        wrote = true;
                    }
                    if p.out_dest.is_some() {
                        let out_s = read_struct_field(&buf[off..off + sz], &p.ty);
                        sys_write_out(state, p.out_dest.as_deref(), &out_s);
                    }
                }
                off = off.saturating_add(sz);
            }
            if wrote {
                state.lock_core().resources.system_heap.insert(handle_id, buf);
            }
            Ok(Value::Int(handle_id))
        }
        SystemIntrinsicOp::Kernel32GetCurrentProcess => {
            ctx.ret_i64(unsafe { GetCurrentProcess() } as isize as i64)
        }
        SystemIntrinsicOp::Kernel32IsWow64Process => {
            let is_wow64 = i64::from((state.os_info.wv_prod & 0x80) != 0);
            ctx.out_i64(1, is_wow64);
            ctx.write_ret("1");
            Ok(Value::Int(is_wow64))
        }
        SystemIntrinsicOp::Kernel32IsWow64Process2 => {
            type IsWow64Process2Fn = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> i32;
            let mut pm = 0u16;
            let mut nm = read_native_machine_arch();
            let ok = if let Some(fp) = get_system_proc("KERNEL32", "IsWow64Process2") {
                let func: IsWow64Process2Fn = unsafe { std::mem::transmute(fp) };
                unsafe { func(GetCurrentProcess(), &mut pm, &mut nm) != 0 }
            } else {
                false
            };
            ctx.out_i64(1, pm as i64);
            ctx.out_i64(2, nm as i64);
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::Kernel32Wow64EnableWow64FsRedirection => {
            let enable = ctx.in_i64(0) != 0;
            type FnType = unsafe extern "system" fn(u8) -> u8;
            let ok = if let Some(fp) = get_system_proc("KERNEL32", "Wow64EnableWow64FsRedirection")
            {
                let func: FnType = unsafe { std::mem::transmute(fp) };
                unsafe { func(u8::from(enable)) != 0 }
            } else {
                false
            };
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::Kernel32GetVersionEx => {
            let handle_id = ctx.in_i64(0);
            let osi = state.os_info;
            let mut ok = false;
            if let Some(buf) = state.lock_core().resources.system_heap.get_mut(handle_id) {
                if buf.len() >= 20 {
                    buf[4..8].copy_from_slice(&(osi.wv_maj as u32).to_le_bytes());
                    buf[8..12].copy_from_slice(&(osi.wv_min as u32).to_le_bytes());
                    buf[12..16].copy_from_slice(&osi.wv_build.to_le_bytes());
                    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // VER_PLATFORM_WIN32_NT
                    if buf.len() >= 284 {
                        buf[276..278].copy_from_slice(&(osi.wv_sp as u16).to_le_bytes());
                        buf[282] = osi.wv_prod & 0x0F;
                    }
                    ok = true;
                }
            }
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::Kernel32GetDiskFreeSpaceEx => {
            let dir = ctx.in_str(0);
            let w = to_wide(&dir);
            let (mut free_avail, mut total_bytes, mut total_free) = (0u64, 0u64, 0u64);
            let ok = unsafe {
                GetDiskFreeSpaceExW(
                    if dir.is_empty() { null() } else { w.as_ptr() },
                    &mut free_avail,
                    &mut total_bytes,
                    &mut total_free,
                ) != 0
            };
            ctx.out_i64(1, free_avail as i64);
            ctx.out_i64(2, total_bytes as i64);
            ctx.out_i64(3, total_free as i64);
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::Kernel32GetLogicalDriveStrings => {
            let handle_id = ctx.in_i64(1);
            let mut buf = [0u16; 512];
            let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
            let clamped = (n as usize).min(buf.len());
            if handle_id != 0 {
                if let Some(heap_buf) = state.lock_core().resources.system_heap.get_mut(handle_id) {
                    let byte_len = (clamped * 2).min(heap_buf.len());
                    for (i, cu) in buf[..byte_len / 2].iter().enumerate() {
                        heap_buf[i * 2..i * 2 + 2].copy_from_slice(&cu.to_le_bytes());
                    }
                }
            }
            ctx.ret_i64(clamped as i64)
        }
        SystemIntrinsicOp::Kernel32GetDriveType => {
            let root = ctx.in_str(0);
            let w = to_wide(&root);
            let dt = unsafe { GetDriveTypeW(if root.is_empty() { null() } else { w.as_ptr() }) };
            ctx.ret_i64(dt as i64)
        }
        SystemIntrinsicOp::Kernel32GetFileAttributes => {
            let w = to_wide(&ctx.in_str(0));
            let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
            let v = if attr == INVALID_FILE_ATTRIBUTES {
                -1i64
            } else {
                attr as i64
            };
            ctx.ret_i64(v)
        }
        SystemIntrinsicOp::Kernel32GetModuleFileName => {
            let hmod = ctx.in_ptr(0) as HMODULE;
            let mut buf = [0u16; WIN32_PATH_BUF_LEN];
            let n = unsafe { GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) };
            let s = from_wide(&buf);
            ctx.out_str(1, &s);
            ctx.write_ret(&myitoa(n as i32));
            Ok(Value::Str(s))
        }
        SystemIntrinsicOp::Kernel32GetLongPathName => {
            let src = ctx.in_str(0);
            let w = to_wide(&src);
            let mut buf = [0u16; WIN32_PATH_BUF_LEN];
            let n = unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            let out = if n > 0 { from_wide(&buf) } else { src };
            ctx.out_str(1, &out);
            ctx.write_ret(&myitoa(n as i32));
            Ok(Value::Str(out))
        }
        SystemIntrinsicOp::Kernel32GetLocalTime | SystemIntrinsicOp::Kernel32GetSystemTime => {
            let mut st: SYSTEMTIME = unsafe { zeroed() };
            unsafe {
                if op == SystemIntrinsicOp::Kernel32GetLocalTime {
                    GetLocalTime(&mut st);
                } else {
                    GetSystemTime(&mut st);
                }
            }
            let handle_id = ctx.in_i64(0);
            if handle_id != 0 {
                if let Some(buf) = state.lock_core().resources.system_heap.get_mut(handle_id) {
                    write_systemtime_to_buf(buf, &st);
                }
            }
            Ok(Value::Null)
        }
        SystemIntrinsicOp::Kernel32FileTimeToLocalFileTime
        | SystemIntrinsicOp::Kernel32FileTimeToSystemTime => {
            let src_id = ctx.in_i64(0);
            let dst_id = ctx.in_i64(1);
            let mut ok = false;
            let src_ft = state
                .lock_core()
                .resources
                .system_heap
                .get(src_id)
                .and_then(|b| read_filetime_from_buf(b));
            if let Some(ft_in) = src_ft {
                if op == SystemIntrinsicOp::Kernel32FileTimeToLocalFileTime {
                    let mut ft_out: FILETIME = unsafe { zeroed() };
                    if unsafe { FileTimeToLocalFileTime(&ft_in, &mut ft_out) } != 0 {
                        if let Some(buf) = state.lock_core().resources.system_heap.get_mut(dst_id) {
                            write_filetime_to_buf(buf, &ft_out);
                            ok = true;
                        }
                    }
                } else {
                    let mut st_out: SYSTEMTIME = unsafe { zeroed() };
                    if unsafe { FileTimeToSystemTime(&ft_in, &mut st_out) } != 0 {
                        if let Some(buf) = state.lock_core().resources.system_heap.get_mut(dst_id) {
                            write_systemtime_to_buf(buf, &st_out);
                            ok = true;
                        }
                    }
                }
            }
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::Kernel32GetDateFormat => {
            use windows_sys::Win32::Globalization::GetDateFormatW;
            let lcid = ctx.in_i64(0) as u32;
            let flags = ctx.in_i64(1) as u32;
            let st_id = ctx.in_i64(2);
            let fmt = ctx.in_str(3);
            let fmt_w = to_wide(&fmt);
            let st_opt = state
                .lock_core()
                .resources
                .system_heap
                .get(st_id)
                .and_then(|b| read_systemtime_from_buf(b));
            let mut out_buf = [0u16; 256];
            let n = unsafe {
                GetDateFormatW(
                    lcid,
                    flags,
                    st_opt.as_ref().map_or(null(), |s| s as *const SYSTEMTIME),
                    if fmt.is_empty() { null() } else { fmt_w.as_ptr() },
                    out_buf.as_mut_ptr(),
                    out_buf.len() as i32,
                )
            };
            let out_s = from_wide(&out_buf);
            ctx.out_str(4, &out_s);
            ctx.write_ret(&myitoa(n));
            Ok(Value::Str(out_s))
        }
        SystemIntrinsicOp::Kernel32Lstrcmp => {
            let a = ctx.in_str(0);
            let b = ctx.in_str(1);
            let ci = str_contains_sub(&ctx.callee.to_ascii_lowercase(), "lstrcmpi");
            let cmp = if ci {
                str_cmp_ignore_case(&a, &b).signum()
            } else {
                a.cmp(&b) as i32
            };
            ctx.ret_i64(cmp as i64)
        }
        SystemIntrinsicOp::Kernel32Lstrlen => {
            ctx.ret_i64(ctx.in_str(0).encode_utf16().count() as i64)
        }
        SystemIntrinsicOp::Kernel32Lstrcpyn => {
            let src = ctx.in_str(1);
            let max_cch = ctx.in_i64(2).max(1) as usize;
            let sliced = slice_utf16_str(&src, 0, Some((max_cch - 1) as i64));
            ctx.out_str(0, &sliced);
            ctx.write_ret(&sliced);
            Ok(Value::Str(sliced))
        }
        SystemIntrinsicOp::Kernel32OutputDebugString => {
            let msg = if ctx.params.is_empty() {
                spec
            } else {
                ctx.in_str(0)
            };
            let w = to_wide(&msg);
            unsafe {
                OutputDebugStringW(w.as_ptr());
            }
            Ok(Value::Null)
        }
        SystemIntrinsicOp::Kernel32FindFirstFile => {
            let pat = ctx.in_str(0);
            let buf_id = ctx.in_i64(1);
            let w = to_wide(&pat);
            let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
            let h = unsafe { FindFirstFileW(w.as_ptr(), &mut fd) };
            let ret_id = if h == INVALID_HANDLE_VALUE {
                -1i64
            } else {
                let mut core = state.lock_core();
                if let Some(hbuf) = core.resources.system_heap.get_mut(buf_id) {
                    let raw = unsafe {
                        std::slice::from_raw_parts(
                            &fd as *const WIN32_FIND_DATAW as *const u8,
                            size_of::<WIN32_FIND_DATAW>(),
                        )
                    };
                    let n = hbuf.len().min(raw.len());
                    hbuf[..n].copy_from_slice(&raw[..n]);
                }
                let id = core.resources.next_find_id;
                core.resources.next_find_id = id.wrapping_add(1);
                core.resources.open_finds.insert(id, h);
                id
            };
            ctx.ret_i64(ret_id)
        }
        SystemIntrinsicOp::Kernel32FindClose => {
            let id = ctx.in_i64(0);
            let ok = if let Some(h) = state.lock_core().resources.open_finds.remove(id) {
                unsafe { FindClose(h) != 0 }
            } else {
                false
            };
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::User32GetSystemMetrics => {
            ctx.ret_i64(unsafe { GetSystemMetrics(ctx.in_i64(0) as i32) } as i64)
        }
        SystemIntrinsicOp::User32GetWindowLong => {
            ctx.ret_ptr(unsafe { get_window_long_ptr(ctx.in_ptr(0) as HWND, ctx.in_i64(1) as i32) })
        }
        SystemIntrinsicOp::User32SetWindowLong => {
            let h = ctx.in_ptr(0) as HWND;
            let index = ctx.in_i64(1) as i32;
            if !is_allowed_set_window_long_index(index) || !is_same_process_hwnd(h) {
                return ctx.ret_ptr(0);
            }
            ctx.ret_ptr(unsafe { set_window_long_ptr(h, index, ctx.in_ptr(2)) })
        }
        SystemIntrinsicOp::User32SetFocus => {
            ctx.ret_ptr(unsafe { SetFocus(ctx.in_ptr(0) as HWND) } as isize)
        }
        SystemIntrinsicOp::User32GetWindowText => {
            let h = ctx.in_ptr(0) as HWND;
            let text = get_window_text_unbounded(h);
            let n = text.encode_utf16().count() as i32;
            ctx.out_str(1, &text);
            ctx.write_ret(&myitoa(n));
            Ok(Value::Str(text))
        }
        SystemIntrinsicOp::User32SendMessage => {
            let h = ctx.in_ptr(0) as HWND;
            let msg = ctx.in_i64(1) as u32;
            let wp_raw = ctx.in_ptr(2) as usize;
            let wp = wp_raw as WPARAM;
            let lp_str = ctx.in_str(3);
            let is_str_lp = ctx
                .params
                .get(3)
                .is_some_and(|p| matches!(p.ty.as_str(), "t" | "w"));
            let lp_raw = if is_str_lp {
                0usize
            } else {
                strtoiptr(&lp_str) as usize
            };
            let same_proc = is_same_process_hwnd(h);
            let is_broadcast_setting = msg == 0x001A && h == (0xFFFFusize as HWND);
            if !is_safe_send_message(msg, false, wp_raw, is_str_lp, lp_raw, same_proc)
                || (msg == 0x001A && !same_proc && !is_broadcast_setting)
            {
                return ctx.ret_ptr(0);
            }
            let lp_w = is_str_lp.then(|| to_wide(&lp_str));
            let lp = match lp_w {
                Some(ref w) => w.as_ptr() as LPARAM,
                None => lp_raw as isize as LPARAM,
            };
            ctx.ret_ptr(unsafe { SendMessageW(h, msg, wp, lp) })
        }
        SystemIntrinsicOp::User32GetWindowRect | SystemIntrinsicOp::User32GetClientRect => {
            let h = ctx.in_ptr(0) as HWND;
            let rect_id = ctx.in_i64(1);
            let mut r: RECT = unsafe { zeroed() };
            let ok = unsafe {
                if op == SystemIntrinsicOp::User32GetWindowRect {
                    GetWindowRect(h, &mut r) != 0
                } else {
                    GetClientRect(h, &mut r) != 0
                }
            };
            if ok && rect_id != 0 {
                if let Some(buf) = state.lock_core().resources.system_heap.get_mut(rect_id) {
                    write_rect_to_buf(buf, &r);
                }
            }
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::User32MapWindowPoints => {
            let h_from = ctx.in_ptr(0) as HWND;
            let h_to = ctx.in_ptr(1) as HWND;
            let pts_id = ctx.in_i64(2);
            let count = ctx.in_i64(3).clamp(0, 1024) as u32;
            let mut res = 0i32;
            if count > 0 {
                if let Some(mut buf) = state.lock_core().resources.system_heap.get(pts_id).cloned()
                {
                    let needed = (count as usize) * size_of::<POINT>();
                    if buf.len() >= needed {
                        let mut pts = vec![POINT { x: 0, y: 0 }; count as usize];
                        for (i, pt) in pts.iter_mut().enumerate() {
                            let o = i * 8;
                            pt.x = i32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
                            pt.y = i32::from_le_bytes([
                                buf[o + 4],
                                buf[o + 5],
                                buf[o + 6],
                                buf[o + 7],
                            ]);
                        }
                        res = unsafe { MapWindowPoints(h_from, h_to, pts.as_mut_ptr(), count) };
                        for (i, pt) in pts.iter().enumerate() {
                            let o = i * 8;
                            buf[o..o + 4].copy_from_slice(&pt.x.to_le_bytes());
                            buf[o + 4..o + 8].copy_from_slice(&pt.y.to_le_bytes());
                        }
                        state.lock_core().resources.system_heap.insert(pts_id, buf);
                    }
                }
            }
            ctx.ret_i64(res as i64)
        }
        SystemIntrinsicOp::User32SetWindowPos => ctx.ret_bool(unsafe {
            SetWindowPos(
                ctx.in_ptr(0) as HWND,
                ctx.in_ptr(1) as HWND,
                ctx.in_i64(2) as i32,
                ctx.in_i64(3) as i32,
                ctx.in_i64(4) as i32,
                ctx.in_i64(5) as i32,
                ctx.in_i64(6) as u32,
            ) != 0
        }),
        SystemIntrinsicOp::User32LoadImage => {
            let hinst = ctx.in_ptr(0) as HMODULE;
            let name_w = to_wide(&ctx.in_str(1));
            let h = unsafe {
                LoadImageW(
                    hinst,
                    name_w.as_ptr(),
                    ctx.in_i64(2) as u32,
                    ctx.in_i64(3) as i32,
                    ctx.in_i64(4) as i32,
                    ctx.in_i64(5) as u32,
                )
            } as isize;
            ctx.ret_ptr(h)
        }
        SystemIntrinsicOp::User32DestroyIcon => {
            ctx.ret_bool(unsafe { DestroyIcon(ctx.in_ptr(0) as _) != 0 })
        }
        SystemIntrinsicOp::User32SystemParametersInfo => {
            let ui_action = ctx.in_i64(0) as u32;
            let ui_param = ctx.in_i64(1) as u32;
            let buf_id = ctx.in_i64(2);
            let f_win_ini = ctx.in_i64(3) as u32;
            let mut ok = false;
            if buf_id != 0 {
                if let Some(mut buf) = state.lock_core().resources.system_heap.get(buf_id).cloned()
                {
                    if validate_spi_buffer(ui_action, ui_param, buf.len()) {
                        // Initialize cbSize for struct-bearing actions requiring caller-provided size.
                        if matches!(ui_action, 0x0029 | 0x002D | 0x0042) && buf.len() >= 4 {
                            let cur_cb = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                            if cur_cb == 0 || cur_cb as usize > buf.len() {
                                buf[0..4].copy_from_slice(&ui_param.to_le_bytes());
                            }
                        }
                        ok = unsafe {
                            SystemParametersInfoW(
                                ui_action,
                                ui_param,
                                buf.as_mut_ptr() as *mut c_void,
                                f_win_ini,
                            ) != 0
                        };
                        state.lock_core().resources.system_heap.insert(buf_id, buf);
                    }
                }
            }
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::User32CharTransform => {
            let func = ctx.callee.to_ascii_lowercase();
            let s = ctx.in_str(0);
            let ch = s.chars().next().unwrap_or('\0');
            let out = if str_contains_sub(&func, "charupper") {
                str_to_upper(&s)
            } else if str_contains_sub(&func, "charlower") {
                str_to_lower(&s)
            } else if str_contains_sub(&func, "ischaralpha") {
                String::from(if char_is_alpha(ch) { "1" } else { "0" })
            } else if str_contains_sub(&func, "ischarupper") {
                String::from(if char_is_upper(ch) { "1" } else { "0" })
            } else if str_contains_sub(&func, "ischarlower") {
                String::from(if char_is_lower(ch) { "1" } else { "0" })
            } else {
                let mut it = s.chars();
                let _ = it.next();
                String::from(it.as_str())
            };
            ctx.out_str(0, &out);
            ctx.write_ret(&out);
            Ok(Value::Str(out))
        }
        SystemIntrinsicOp::Gdi32DeleteObject => {
            let h = ctx.in_ptr(0) as *mut c_void;
            ctx.ret_bool(!h.is_null() && unsafe { DeleteObject(h) != 0 })
        }
        SystemIntrinsicOp::UxThemeSetWindowTheme => {
            let h = ctx.in_ptr(0) as HWND;
            let sub_app = ctx.in_str(1);
            let sub_id = ctx.in_str(2);
            let hr = if let Some(fp) = get_system_proc("UXTHEME", "SetWindowTheme") {
                type FnType = unsafe extern "system" fn(HWND, *const u16, *const u16) -> i32;
                let func: FnType = unsafe { std::mem::transmute(fp) };
                let a_w = to_wide(&sub_app);
                let i_w = to_wide(&sub_id);
                unsafe {
                    func(
                        h,
                        if sub_app.is_empty() { null() } else { a_w.as_ptr() },
                        if sub_id.is_empty() { null() } else { i_w.as_ptr() },
                    )
                }
            } else {
                -1
            };
            ctx.ret_i64(hr as i64)
        }
        SystemIntrinsicOp::Comctl32InitCommonControlsEx => {
            let icc_flags = ctx.in_i64(0) as u32;
            let icc = INITCOMMONCONTROLSEX {
                dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: if icc_flags == 0 { 0xFFFF } else { icc_flags },
            };
            ctx.ret_bool(unsafe { InitCommonControlsEx(&icc) != 0 })
        }
        SystemIntrinsicOp::Shell32SHChangeNotify => {
            unsafe {
                SHChangeNotify(ctx.in_i64(0) as i32, ctx.in_i64(1) as u32, null(), null());
            }
            Ok(Value::Null)
        }
        SystemIntrinsicOp::Shell32InitNetworkAddressControl => {
            let ok = if let Some(fp) = get_system_proc("SHELL32", "InitNetworkAddressControl") {
                type FnType = unsafe extern "system" fn() -> i32;
                let func: FnType = unsafe { std::mem::transmute(fp) };
                unsafe { func() != 0 }
            } else {
                false
            };
            ctx.ret_bool(ok)
        }
        SystemIntrinsicOp::Advapi32GetUserName => {
            let name = current_win32_user_name();
            let ok = !name.is_empty();
            ctx.out_str(0, &name);
            ctx.write_ret(if ok { "1" } else { "0" });
            Ok(Value::Str(name))
        }
        SystemIntrinsicOp::Ole32CoCreateGuid => {
            let mut guid: GUID = unsafe { zeroed() };
            let hr = unsafe { CoCreateGuid(&mut guid) };
            let guid_str = format_guid(&guid);
            ctx.out_str(0, &guid_str);
            ctx.write_ret(&myitoa(hr));
            Ok(Value::Str(guid_str))
        }
        SystemIntrinsicOp::SfcIsFileProtected => {
            let path_w = to_wide(&ctx.in_str(1));
            let protected = if let Some(fp) = get_system_proc("SFC", "SfcIsFileProtected") {
                type FnType = unsafe extern "system" fn(HANDLE, *const u16) -> i32;
                let func: FnType = unsafe { std::mem::transmute(fp) };
                unsafe { func(null_mut(), path_w.as_ptr()) != 0 }
            } else {
                false
            };
            ctx.ret_bool(protected)
        }
        SystemIntrinsicOp::RestartManagerOp => {
            let func = ctx.callee.to_ascii_lowercase();
            let err_code = exec_restart_manager(state, &func, &ctx.params);
            ctx.ret_i64(err_code as i64)
        }
        _ => Ok(Value::Null),
    }
}

fn write_struct_field(dst: &mut [u8], ty: &str, val_str: &str) {
    let t = ty.trim_start_matches('*');
    if let Some(rest) = t.strip_prefix('&') {
        let b = rest.as_bytes();
        if let Some(&kind) = b.first() {
            match kind {
                b'i' | b'I' => {
                    let v = strtoi64(val_str).to_le_bytes();
                    let n = dst.len().min(8);
                    dst[..n].copy_from_slice(&v[..n]);
                    return;
                }
                b'w' | b'W' | b't' | b'T' => {
                    dst.fill(0);
                    let mut off = 0usize;
                    for cu in val_str.encode_utf16() {
                        if off + 4 > dst.len() {
                            break;
                        }
                        dst[off..off + 2].copy_from_slice(&cu.to_le_bytes());
                        off += 2;
                    }
                    return;
                }
                b'm' | b'M' => {
                    dst.fill(0);
                    let bytes = val_str.as_bytes();
                    let n = bytes.len().min(dst.len().saturating_sub(1));
                    dst[..n].copy_from_slice(&bytes[..n]);
                    return;
                }
                _ => {}
            }
        }
    }
    let v = strtoi64(val_str).to_le_bytes();
    let n = dst.len().min(8);
    dst[..n].copy_from_slice(&v[..n]);
}

fn read_struct_field(src: &[u8], ty: &str) -> String {
    let t = ty.trim_start_matches('*');
    if let Some(rest) = t.strip_prefix('&') {
        if let Some(&kind) = rest.as_bytes().first() {
            match kind {
                b'w' | b'W' | b't' | b'T' => {
                    let mut units = Vec::with_capacity(src.len() / 2);
                    for c in src.as_chunks::<2>().0 {
                        let cu = u16::from_le_bytes(*c);
                        if cu == 0 {
                            break;
                        }
                        units.push(cu);
                    }
                    return String::from_utf16_lossy(&units);
                }
                b'm' | b'M' => {
                    let nul = src.iter().position(|&b| b == 0).unwrap_or(src.len());
                    return String::from_utf8_lossy(&src[..nul]).into_owned();
                }
                _ => {}
            }
        }
    }
    let mut tmp = [0u8; 8];
    let n = src.len().min(8);
    tmp[..n].copy_from_slice(&src[..n]);
    let val = match n {
        1 => tmp[0] as i8 as i64,
        2 => i16::from_le_bytes([tmp[0], tmp[1]]) as i64,
        4 => i32::from_le_bytes([tmp[0], tmp[1], tmp[2], tmp[3]]) as i64,
        _ => i64::from_le_bytes(tmp),
    };
    i64tostr(val)
}

fn write_systemtime_to_buf(buf: &mut [u8], st: &SYSTEMTIME) {
    if buf.len() < 16 {
        return;
    }
    let fields = [
        st.wYear,
        st.wMonth,
        st.wDayOfWeek,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond,
        st.wMilliseconds,
    ];
    for (i, f) in fields.iter().enumerate() {
        buf[i * 2..i * 2 + 2].copy_from_slice(&f.to_le_bytes());
    }
}

fn read_systemtime_from_buf(buf: &[u8]) -> Option<SYSTEMTIME> {
    if buf.len() < 16 {
        return None;
    }
    let g = |i: usize| u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]);
    Some(SYSTEMTIME {
        wYear: g(0),
        wMonth: g(1),
        wDayOfWeek: g(2),
        wDay: g(3),
        wHour: g(4),
        wMinute: g(5),
        wSecond: g(6),
        wMilliseconds: g(7),
    })
}

fn read_filetime_from_buf(buf: &[u8]) -> Option<FILETIME> {
    if buf.len() < 8 {
        return None;
    }
    Some(FILETIME {
        dwLowDateTime: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
        dwHighDateTime: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
    })
}

fn write_filetime_to_buf(buf: &mut [u8], ft: &FILETIME) {
    if buf.len() < 8 {
        return;
    }
    buf[0..4].copy_from_slice(&ft.dwLowDateTime.to_le_bytes());
    buf[4..8].copy_from_slice(&ft.dwHighDateTime.to_le_bytes());
}

fn write_rect_to_buf(buf: &mut [u8], r: &RECT) {
    if buf.len() < 16 {
        return;
    }
    buf[0..4].copy_from_slice(&r.left.to_le_bytes());
    buf[4..8].copy_from_slice(&r.top.to_le_bytes());
    buf[8..12].copy_from_slice(&r.right.to_le_bytes());
    buf[12..16].copy_from_slice(&r.bottom.to_le_bytes());
}

fn format_guid(g: &GUID) -> String {
    let mut s = String::with_capacity(38);
    s.push('{');
    push_hex_u32(&mut s, g.data1);
    s.push('-');
    push_hex_u16(&mut s, g.data2);
    s.push('-');
    push_hex_u16(&mut s, g.data3);
    s.push('-');
    push_hex_u8(&mut s, g.data4[0]);
    push_hex_u8(&mut s, g.data4[1]);
    s.push('-');
    for &b in &g.data4[2..8] {
        push_hex_u8(&mut s, b);
    }
    s.push('}');
    s
}

#[inline]
fn push_hex_u8(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0x0F) as usize] as char);
}

#[inline]
fn push_hex_u16(out: &mut String, v: u16) {
    push_hex_u8(out, (v >> 8) as u8);
    push_hex_u8(out, (v & 0xFF) as u8);
}

#[inline]
fn push_hex_u32(out: &mut String, v: u32) {
    push_hex_u16(out, (v >> 16) as u16);
    push_hex_u16(out, (v & 0xFFFF) as u16);
}

#[inline(never)]
fn exec_restart_manager(state: &StubState, func: &str, params: &[SysParam]) -> u32 {
    if str_contains_sub(func, "rmstartsession") {
        let Some(fp) = get_system_proc("RSTRTMGR", "RmStartSession") else {
            return 1;
        };
        type FnType = unsafe extern "system" fn(*mut u32, u32, *mut u16) -> u32;
        let f: FnType = unsafe { std::mem::transmute(fp) };
        let mut handle = 0u32;
        let mut key_buf = [0u16; 64];
        let rc = unsafe { f(&mut handle, 0, key_buf.as_mut_ptr()) };
        if rc == 0 {
            let key_s = from_wide(&key_buf);
            state
                .lock_core()
                .resources
                .restart_manager_sessions
                .insert(handle, key_s.clone());
            if let Some(p0) = params.first() {
                sys_write_out(state, p0.out_dest.as_deref(), &myitoa(handle as i32));
            }
            if let Some(p2) = params.get(2) {
                sys_write_out(state, p2.out_dest.as_deref(), &key_s);
            }
        }
        return rc;
    }
    if str_contains_sub(func, "rmendsession") {
        let Some(fp) = get_system_proc("RSTRTMGR", "RmEndSession") else {
            return 1;
        };
        type FnType = unsafe extern "system" fn(u32) -> u32;
        let f: FnType = unsafe { std::mem::transmute(fp) };
        let handle = strtoi64(&sys_read_in(state, params.first())) as u32;
        state
            .lock_core()
            .resources
            .restart_manager_sessions
            .remove(handle);
        return unsafe { f(handle) };
    }
    if str_contains_sub(func, "rmshutdown") {
        let Some(fp) = get_system_proc("RSTRTMGR", "RmShutdown") else {
            return 1;
        };
        type FnType = unsafe extern "system" fn(u32, u32, *const c_void) -> u32;
        let f: FnType = unsafe { std::mem::transmute(fp) };
        let handle = strtoi64(&sys_read_in(state, params.first())) as u32;
        let flags = strtoi64(&sys_read_in(state, params.get(1))) as u32;
        return unsafe { f(handle, flags, null()) };
    }
    if str_contains_sub(func, "rmrestart") {
        let Some(fp) = get_system_proc("RSTRTMGR", "RmRestart") else {
            return 1;
        };
        type FnType = unsafe extern "system" fn(u32, u32, *const c_void) -> u32;
        let f: FnType = unsafe { std::mem::transmute(fp) };
        let handle = strtoi64(&sys_read_in(state, params.first())) as u32;
        return unsafe { f(handle, 0, null()) };
    }
    // RmRegisterResources / RmGetList are not implemented; fail explicitly instead of
    // returning ERROR_SUCCESS and misleading callers into assuming zero locking processes.
    let _ = (MAX_PATH, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SW_HIDE, SW_SHOWNA, update_caption, push_u64_hex_upper_fixed, CREATE_NEW);
    ERROR_CALL_NOT_IMPLEMENTED
}
