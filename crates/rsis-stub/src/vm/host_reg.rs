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
// Registry & INI Host Ops
// ============================================================================

#[inline(never)]
pub(super) fn host_reg_read(state: &StubState, args: &[Value]) -> VmRes {
    let ef = state.exec_flags_snapshot();
    let root = parse_reg_root(args.first(), ef.all_user_var);
    let subkey = arg_str(args, 1);
    let value_name = arg_str(args, 2);
    let expect_dword = args.get(3).is_some_and(|v| {
        matches!(v, Value::Bool(true)) || v.to_i64() == RegValueKind::Dword.to_u8() as i64
    });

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
pub(super) fn host_reg_write(state: &StubState, args: &[Value]) -> VmRes {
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
pub(super) fn host_reg_delete(state: &StubState, args: &[Value]) -> VmRes {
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
pub(super) fn host_reg_enum(state: &StubState, args: &[Value]) -> VmRes {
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
        } else if ec == ERROR_NO_MORE_ITEMS {
            Ok(Value::Str(String::new()))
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
pub(super) fn host_ini_read(args: &[Value]) -> VmRes {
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
pub(super) fn host_ini_write(args: &[Value]) -> VmRes {
    use windows_sys::Win32::System::WindowsProgramming::WritePrivateProfileStringW;
    let path = arg_str(args, 0);
    if path.is_empty() || path.contains('\0') || has_reparse_point_in_ancestors(&path) {
        return Err("invalid or reparse-traversed INI path");
    }
    let path_w = to_wide(&path);
    let existing_attr = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if existing_attr != INVALID_FILE_ATTRIBUTES {
        if (existing_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("INI target is a reparse point");
        }
        // Reject hardlinked targets before WritePrivateProfileStringW modifies in place.
        let h_chk = my_open_file_no_reparse(&path, GENERIC_WRITE, OPEN_EXISTING);
        if h_chk == INVALID_HANDLE_VALUE {
            return Err("INI target rejected (hardlink/reparse/access)");
        }
        unsafe {
            CloseHandle(h_chk);
        }
    }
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

