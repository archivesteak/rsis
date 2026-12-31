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
// Process, OS, Shortcut, DLL Registration, and Int64Op
// ============================================================================

#[inline(never)]
pub(super) fn host_exec(state: &StubState, args: &[Value]) -> VmRes {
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
pub(super) fn host_shell_exec(state: &StubState, args: &[Value]) -> VmRes {
    let verb = arg_opt_nonempty_str(args, 0);
    let file = arg_str(args, 1);
    let params = arg_opt_nonempty_str(args, 2);
    let show = args.get(3).map(Value::to_i64).unwrap_or(1) as i32;
    let wait = arg_bool(args, 4);
    let extra_mask = args.get(5).map(|v| v.to_i64() as u32).unwrap_or(0);
    let allow_error_ui = arg_bool(args, 6);

    // Safe subset of SEE_MASK_* flags: FLAG_NO_UI, NO_CONSOLE, ASYNCOK, UNICODE.
    const SAFE_SEE_MASK_BITS: u32 = 0x0000_0400 | 0x0000_4000 | 0x0000_8000 | 0x0010_0000;
    let ef = state.exec_flags_snapshot();
    let mut mask = windows_sys::Win32::UI::Shell::SEE_MASK_FLAG_DDEWAIT
        | (extra_mask & SAFE_SEE_MASK_BITS);
    if !allow_error_ui || ef.silent != 0 {
        mask |= windows_sys::Win32::UI::Shell::SEE_MASK_FLAG_NO_UI;
    }
    if wait {
        mask |= windows_sys::Win32::UI::Shell::SEE_MASK_NOCLOSEPROCESS;
    }

    // Pass an explicit safe working directory so ShellExecuteExW never searches the
    // installer's untrusted launch directory (e.g. Downloads) for relative files/DLLs (STUB-014).
    let outdir = state.outdir();
    let safe_dir = if !outdir.trim().is_empty()
        && file_exists(&outdir).is_some()
        && !has_reparse_point_in_ancestors(&outdir)
    {
        outdir
    } else {
        system32_dir_path()
    };

    update_status_ui_str(state, UiStringId::ExecShell, Some(&file));
    let Some(h_proc) = my_shell_execute_ex(
        state.hwnd_parent(),
        mask,
        verb.as_deref(),
        &file,
        params.as_deref(),
        (!safe_dir.is_empty()).then_some(safe_dir.as_str()),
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
pub(super) fn host_create_shortcut(state: &StubState, args: &[Value]) -> VmRes {
    let link = arg_str(args, 0);
    let target = arg_str(args, 1);
    if link.is_empty()
        || link.contains('\0')
        || target.contains('\0')
        || has_reparse_point_in_ancestors(&link)
    {
        update_status_ui_str(state, UiStringId::ErrCreatingShortcut, Some(&link));
        return Err("invalid or reparse-traversed shortcut path");
    }
    let link_w = to_wide(&link);
    let link_attr = unsafe { GetFileAttributesW(link_w.as_ptr()) };
    if link_attr != INVALID_FILE_ATTRIBUTES && (link_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        update_status_ui_str(state, UiStringId::ErrCreatingShortcut, Some(&link));
        return Err("shortcut destination is a reparse point");
    }
    let params = arg_str(args, 2);
    let icon_file = arg_str(args, 3);
    let icon_idx = arg_i64(args, 4) as i32;
    let show_cmd = arg_i64(args, 5) as i32;
    let hotkey = arg_i64(args, 6) as u16;
    let desc = arg_str(args, 7);
    let no_working_dir = arg_bool(args, 8);
    let workdir = state.outdir();
    let hr = create_shortcut(&ShortcutParams {
        link_file: &link,
        target_file: &target,
        args: &params,
        icon_file: &icon_file,
        icon_index: icon_idx,
        show_cmd,
        hotkey,
        working_dir: (!no_working_dir && !workdir.is_empty()).then_some(workdir.as_str()),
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

pub(super) fn host_process_check(exe_name: &str) -> bool {
    scan_matching_processes(exe_name, None) != 0
}

pub(crate) fn host_process_kill(exe_name: &str, timeout_ms: u32) -> u32 {
    scan_matching_processes(exe_name, Some(timeout_ms))
}

#[inline(never)]
pub(super) fn host_get_os_version(state: &StubState, args: &[Value]) -> Value {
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

pub(super) fn host_get_win_ver(state: &StubState, args: &[Value]) -> Value {
    let osi = state.os_info;
    // Handle numeric `WinVerField` discriminants (`0..=5`) emitted by the compiler/spec (COMP-006).
    let numeric_field = match args.first() {
        Some(Value::Int(i)) if (0..=5).contains(i) => WinVerField::from_u8(*i as u8),
        Some(Value::Str(s)) => {
            let t = s.trim();
            if t.len() == 1 && matches!(t.as_bytes()[0], b'0'..=b'5') {
                WinVerField::from_u8(t.as_bytes()[0] - b'0')
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(field) = numeric_field {
        let v = match field {
            WinVerField::Major => osi.wv_maj as i64,
            WinVerField::Minor => osi.wv_min as i64,
            WinVerField::Build => osi.wv_build as i64,
            WinVerField::ServicePack => osi.wv_sp as i64,
            WinVerField::Product => osi.wv_prod as i64,
            WinVerField::NtddiMajMin => {
                ((((osi.wv_maj as u32) << 8) | (osi.wv_min as u32)) << 16) as i64
            }
        };
        return Value::Int(v);
    }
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
pub(super) fn host_dll_register(state: &StubState, args: &[Value]) -> VmRes {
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

