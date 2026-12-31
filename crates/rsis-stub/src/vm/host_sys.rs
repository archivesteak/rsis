#![allow(dead_code, unused_imports)]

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
    CodeTarget, ConstValue, HostOp, InstTypePropAction, KnownFolderId, SectionPropAction,
    SystemIntrinsicOp, UiStringId, UninstallerPayload, UserInfoOp, WinVerField, BIT_AND, BIT_NOT,
    BIT_OR, BIT_SAR, BIT_SHL, BIT_SHR, BIT_XOR, CMP_EQ, CMP_GE, CMP_GT, CMP_LE, CMP_LT, CMP_NE,
    CMP_STREQ, CMP_STREQ_CI, CMP_STRNE, CMP_STRNE_CI, CMP_UGE, CMP_UGT, CMP_ULE, CMP_ULT,
    FUNC_FLAG_THROW_ON_HOST_ERR, LIST_CONTAINS, LIST_JOIN, LIST_LEN, LIST_POP, LIST_PUSH,
    MAP_DELETE, MAP_HAS, MAP_KEYS, STR_CONTAINS, STR_ENDS_WITH, STR_FMT32, STR_FMT64, STR_INDEX_OF,
    STR_LEN, STR_LOWER, STR_REPLACE, STR_SLICE, STR_SPLIT, STR_STARTS_WITH, STR_TRIM, STR_UPPER,
    VmInstr, VmModule,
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

use super::*;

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

pub(super) fn host_user_info(state: &StubState, op: UserInfoOp) -> Value {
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
                state.lock_vm().resources.system_reg_stack.extend(regs);
                i += 1;
            }
            b'L' => {
                // Restore all 20 registers from system_reg_stack.
                let restored: Option<Vec<String>> = {
                    let mut core = state.lock_vm();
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
                            state.lock_vm().resources.system_reg_stack.push(val);
                        } else if let Some(val) = state.lock_vm().resources.system_reg_stack.pop()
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
    let mut core = state.lock_vm();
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
pub(super) fn host_system_intrinsic(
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
            let removed = state.lock_vm().resources.system_heap.remove(id).is_some();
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

            let Some(mut buf) = state.lock_vm().resources.system_heap.get(handle_id).cloned()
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
                state.lock_vm().resources.system_heap.insert(handle_id, buf);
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
            if let Some(buf) = state.lock_vm().resources.system_heap.get_mut(handle_id) {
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
                if let Some(heap_buf) = state.lock_vm().resources.system_heap.get_mut(handle_id) {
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
                if let Some(buf) = state.lock_vm().resources.system_heap.get_mut(handle_id) {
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
                .lock_vm()
                .resources
                .system_heap
                .get(src_id)
                .and_then(|b| read_filetime_from_buf(b));
            if let Some(ft_in) = src_ft {
                if op == SystemIntrinsicOp::Kernel32FileTimeToLocalFileTime {
                    let mut ft_out: FILETIME = unsafe { zeroed() };
                    if unsafe { FileTimeToLocalFileTime(&ft_in, &mut ft_out) } != 0 {
                        if let Some(buf) = state.lock_vm().resources.system_heap.get_mut(dst_id) {
                            write_filetime_to_buf(buf, &ft_out);
                            ok = true;
                        }
                    }
                } else {
                    let mut st_out: SYSTEMTIME = unsafe { zeroed() };
                    if unsafe { FileTimeToSystemTime(&ft_in, &mut st_out) } != 0 {
                        if let Some(buf) = state.lock_vm().resources.system_heap.get_mut(dst_id) {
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
                .lock_vm()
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
                let mut core = state.lock_vm();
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
            let ok = if let Some(h) = state.lock_vm().resources.open_finds.remove(id) {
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
            let h = ctx.in_ptr(0) as HWND;
            if !is_same_process_hwnd(h) {
                return ctx.ret_ptr(0);
            }
            ctx.ret_ptr(unsafe { SetFocus(h) } as isize)
        }
        SystemIntrinsicOp::User32GetWindowText => {
            let h = ctx.in_ptr(0) as HWND;
            if !is_same_process_hwnd(h) {
                ctx.out_str(1, "");
                ctx.write_ret("0");
                return Ok(Value::Str(String::new()));
            }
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
            let cls_opt = same_proc.then(|| get_hwnd_class_name(h));
            if !is_safe_send_message_for_class(
                msg,
                cls_opt.as_deref(),
                false,
                wp_raw,
                is_str_lp,
                lp_raw,
                same_proc,
            ) || (msg == 0x001A && !same_proc && !is_broadcast_setting)
                || (same_proc && !validate_send_message_handles(state, h, msg, wp_raw, lp_raw))
            {
                return ctx.ret_ptr(0);
            }
            let lp_w = is_str_lp.then(|| to_wide(&lp_str));
            let lp = match lp_w {
                Some(ref w) => w.as_ptr() as LPARAM,
                None => lp_raw as isize as LPARAM,
            };
            let ret = if state.is_gui_thread() {
                unsafe { SendMessageW(h, msg, wp, lp) }
            } else {
                let mut out = 0usize;
                let ok = unsafe {
                    SendMessageTimeoutW(h, msg, wp, lp, SMTO_ABORTIFHUNG, 5000, &mut out)
                };
                if ok != 0 {
                    out as isize
                } else {
                    0
                }
            };
            ctx.ret_ptr(ret)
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
                if let Some(buf) = state.lock_vm().resources.system_heap.get_mut(rect_id) {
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
                if let Some(mut buf) = state.lock_vm().resources.system_heap.get(pts_id).cloned()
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
                        state.lock_vm().resources.system_heap.insert(pts_id, buf);
                    }
                }
            }
            ctx.ret_i64(res as i64)
        }
        SystemIntrinsicOp::User32SetWindowPos => {
            let h = ctx.in_ptr(0) as HWND;
            if !is_same_process_hwnd(h) {
                return ctx.ret_bool(false);
            }
            ctx.ret_bool(unsafe {
                SetWindowPos(
                    h,
                    ctx.in_ptr(1) as HWND,
                    ctx.in_i64(2) as i32,
                    ctx.in_i64(3) as i32,
                    ctx.in_i64(4) as i32,
                    ctx.in_i64(5) as i32,
                    ctx.in_i64(6) as u32,
                ) != 0
            })
        }
        SystemIntrinsicOp::User32LoadImage => {
            let hinst = ctx.in_ptr(0) as HMODULE;
            let img_type = ctx.in_i64(2) as u32;
            let cx = ctx.in_i64(3) as i32;
            let cy = ctx.in_i64(4) as i32;
            let lr_flags = ctx.in_i64(5) as u32;
            // Restrict hinst to NULL (with LR_LOADFROMFILE) or self hinstance (STUB-010).
            if hinst.is_null() {
                if (lr_flags & LR_LOADFROMFILE) == 0 {
                    return ctx.ret_ptr(0);
                }
            } else if hinst != state.hinstance {
                return ctx.ret_ptr(0);
            }
            let is_int_res = ctx
                .params
                .get(1)
                .is_some_and(|p| matches!(p.ty.as_str(), "i" | "p"));
            let name_w = (!is_int_res).then(|| to_wide(&ctx.in_str(1)));
            let name_ptr = if is_int_res {
                if hinst.is_null() {
                    return ctx.ret_ptr(0);
                }
                (ctx.in_i64(1) as u16) as usize as *const u16
            } else {
                name_w.as_ref().map_or(null(), |w| w.as_ptr())
            };
            let h = unsafe { LoadImageW(hinst, name_ptr, img_type, cx, cy, lr_flags) };
            if !h.is_null() && (lr_flags & LR_SHARED) == 0 {
                let mut core = state.lock_vm();
                match img_type {
                    IMAGE_BITMAP => core.resources.created_bitmaps.push(h as HBITMAP),
                    IMAGE_ICON => core.resources.created_icons.push(h as HICON),
                    IMAGE_CURSOR => core.resources.created_cursors.push(h as HCURSOR),
                    _ => {}
                }
            }
            ctx.ret_ptr(h as isize)
        }
        SystemIntrinsicOp::User32DestroyIcon => {
            let h = ctx.in_ptr(0) as HICON;
            ctx.ret_bool(state.destroy_tracked_icon(h))
        }
        SystemIntrinsicOp::User32SystemParametersInfo => {
            let ui_action = ctx.in_i64(0) as u32;
            let ui_param = ctx.in_i64(1) as u32;
            let buf_id = ctx.in_i64(2);
            let f_win_ini = ctx.in_i64(3) as u32;
            let mut ok = false;
            if buf_id != 0 {
                if let Some(mut buf) = state.lock_vm().resources.system_heap.get(buf_id).cloned()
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
                        state.lock_vm().resources.system_heap.insert(buf_id, buf);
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
            ctx.ret_bool(state.delete_tracked_gdi_object(h))
        }
        SystemIntrinsicOp::UxThemeSetWindowTheme => {
            let h = ctx.in_ptr(0) as HWND;
            if !is_same_process_hwnd(h) {
                return ctx.ret_i64(-1);
            }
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
pub(super) fn push_hex_u8(out: &mut String, b: u8) {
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
                .lock_vm()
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
            .lock_vm()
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
    ERROR_CALL_NOT_IMPLEMENTED
}
