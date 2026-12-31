#![allow(unused_imports)]
use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ops::{Deref, DerefMut};
use std::ptr::{null, null_mut};
#[cfg(test)]
use std::sync::atomic::{AtomicU32, Ordering};

use rsis_core::common::{RegRoot, CH_FLAGS_NO_ROOT_DIR, REGROOTVIEW32, REGROOTVIEW64};
use rsis_core::vm::{KnownFolderId, UiStringId};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, BOOL, ERROR_ALREADY_EXISTS, ERROR_CAN_NOT_COMPLETE,
    ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, GENERIC_WRITE, HANDLE, HMODULE, HWND,
    INVALID_HANDLE_VALUE, LPARAM, MAX_PATH, S_OK, WPARAM,
};
use windows_sys::Win32::Security::{
    ACL, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SE_DACL_PRESENT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, DeleteFileW, FindClose, FindFirstFileW, FindNextFileW,
    FileBasicInfo, FileDispositionInfo, GetFileAttributesW, GetFileInformationByHandle,
    GetFullPathNameW, GetTempPathW, MoveFileExW, ReadFile, RemoveDirectoryW, SetFileAttributesW,
    SetFileInformationByHandle, SetFilePointerEx, WriteFile, BY_HANDLE_FILE_INFORMATION,
    CREATE_ALWAYS, CREATE_NEW, DELETE, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY,
    FILE_BASIC_INFO, FILE_BEGIN, FILE_CURRENT, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, INVALID_FILE_ATTRIBUTES,
    MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING, OPEN_EXISTING, SYNCHRONIZE,
    TRUNCATE_EXISTING, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoTaskMemFree, IIDFromString, CLSCTX_INPROC_SERVER,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleA, GetModuleHandleW, GetProcAddress, LoadLibraryExW,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_WITH_ALTERED_SEARCH_PATH,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteValueW, RegEnumKeyW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_CREATE_LINK, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemDirectoryW, GetVersionExW, GetWindowsDirectoryW, OSVERSIONINFOEXW,
};
use windows_sys::Win32::System::Threading::{
    AcquireSRWLockExclusive, CreateProcessW, ReleaseSRWLockExclusive, CREATE_DEFAULT_ERROR_MODE,
    PROCESS_INFORMATION, SRWLOCK, SRWLOCK_INIT, STARTUPINFOW,
};
#[cfg(test)]
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
#[cfg(target_pointer_width = "32")]
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::Shell::{
    SHGetFolderPathW, SHGetPathFromIDListW, ShellExecuteExW, CSIDL_ADMINTOOLS, CSIDL_APPDATA,
    CSIDL_CDBURN_AREA, CSIDL_COMMON_ADMINTOOLS, CSIDL_COMMON_APPDATA,
    CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_DOCUMENTS, CSIDL_COMMON_FAVORITES,
    CSIDL_COMMON_MUSIC, CSIDL_COMMON_PICTURES, CSIDL_COMMON_PROGRAMS, CSIDL_COMMON_STARTMENU,
    CSIDL_COMMON_STARTUP, CSIDL_COMMON_TEMPLATES, CSIDL_COMMON_VIDEO, CSIDL_COOKIES,
    CSIDL_DESKTOPDIRECTORY, CSIDL_FAVORITES, CSIDL_FLAG_CREATE, CSIDL_FONTS, CSIDL_HISTORY,
    CSIDL_INTERNET_CACHE, CSIDL_LOCAL_APPDATA, CSIDL_MYMUSIC, CSIDL_MYPICTURES, CSIDL_MYVIDEO,
    CSIDL_NETHOOD, CSIDL_PERSONAL, CSIDL_PRINTHOOD, CSIDL_PROFILE, CSIDL_PROGRAMS, CSIDL_RECENT,
    CSIDL_RESOURCES, CSIDL_RESOURCES_LOCALIZED, CSIDL_SENDTO, CSIDL_STARTMENU, CSIDL_STARTUP,
    CSIDL_TEMPLATES, SHELLEXECUTEINFOW, SHGFP_TYPE_CURRENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MessageBoxIndirectW, PeekMessageW, SendMessageTimeoutW, MB_RIGHT,
    MB_RTLREADING, MB_USERICON, MSG, MSGBOXPARAMSW, PM_REMOVE, SMTO_ABORTIFHUNG,
    WM_SETTINGCHANGE,
};

use crate::resource_ids::IDI_ICON2;
use crate::state::StubState;
use crate::tchar::{
    add_trailing_slash, from_wide, from_wide_ptr, push_u64_hex_upper_fixed, skip_root_index,
    str_eq_ignore_case, to_wide, trim_slash_to_end, validate_filename_str, WIN32_PATH_BUF_LEN,
};

// Delete flags (`my_delete`)
use super::*;

/// Resolves registry `HKEY` and WOW64 SAM view flags.
pub fn get_reg_key_and_sam(
    osi: &OsInfo,
    alter_reg_view: i32,
    mut hkey: HKEY,
    sam_in: u32,
) -> Option<(HKEY, u32)> {
    const SAM_VIEW_MASK: u32 = KEY_WOW64_32KEY | KEY_WOW64_64KEY;
    let incompat_sam_view = if system_supports_alt_reg_view(osi) {
        0
    } else {
        alt_view_regsam()
    };

    let mut sam = sam_in;
    let hkey_bits = hkey as usize;
    let forced_view = hkey_bits & ((REGROOTVIEW32 | REGROOTVIEW64) as usize);

    if (sam & KEY_FORCEVIEW) != 0 && forced_view != 0 {
        let mut key_sam_view = (forced_view >> 21) as u32;
        if key_sam_view == SAM_VIEW_MASK {
            key_sam_view = (alter_reg_view as u32) & !incompat_sam_view;
        }
        sam &= !SAM_VIEW_MASK;
        let strip_32 = if cfg!(target_pointer_width = "64") {
            0
        } else {
            KEY_WOW64_32KEY
        };
        sam |= key_sam_view & !strip_32;
        hkey = (hkey_bits & !((REGROOTVIEW32 | REGROOTVIEW64) as usize)) as HKEY;
    } else if (sam & KEY_ALTERVIEW) != 0 {
        sam |= alter_reg_view as u32;
    }

    let cleaned_sam = sam & !RSIS_REGSAM_PRIVATEMASK;
    if (incompat_sam_view & cleaned_sam) != 0 {
        None
    } else {
        Some((hkey, cleaned_sam))
    }
}

/// Converts a raw 32-bit registry root key (with optional forced-view bits or `SHCTX`) to `HKEY`,
/// properly sign-extending predefined `0x80000000..` handles on 64-bit Windows.
///
/// Normalizes `all_user_var` to `0` or `1` and restricts non-negative values strictly to `0` (`SHCTX`).
pub fn get_reg_root_key(root_key: i32, all_user_var: i32) -> HKEY {
    if root_key < 0 {
        (root_key as isize) as HKEY
    } else if root_key == 0 {
        let base = HKEY_CURRENT_USER as usize;
        base.wrapping_add(usize::from(all_user_var != 0)) as HKEY
    } else {
        HKEY_CURRENT_USER
    }
}

pub fn reg_key_open(
    osi: &OsInfo,
    alter_reg_view: i32,
    h_base: HKEY,
    sub_key: &str,
    sam: u32,
) -> Result<HKEY, u32> {
    let (base, real_sam) =
        get_reg_key_and_sam(osi, alter_reg_view, h_base, sam).ok_or(ERROR_INVALID_HANDLE)?;
    let sub_w = to_wide(sub_key);
    let mut out_key: HKEY = null_mut();
    let res = unsafe { RegOpenKeyExW(base, sub_w.as_ptr(), 0, real_sam, &mut out_key) };
    if res == ERROR_SUCCESS {
        Ok(out_key)
    } else {
        Err(res)
    }
}

pub fn reg_key_create(
    osi: &OsInfo,
    alter_reg_view: i32,
    h_base: HKEY,
    sub_key: &str,
    sam: u32,
) -> Result<HKEY, u32> {
    let (base, real_sam) =
        get_reg_key_and_sam(osi, alter_reg_view, h_base, sam).ok_or(ERROR_INVALID_HANDLE)?;
    let sub_w = to_wide(sub_key);
    let mut out_key: HKEY = null_mut();
    let res = unsafe {
        RegCreateKeyExW(
            base,
            sub_w.as_ptr(),
            0,
            null(),
            0,
            real_sam,
            null(),
            &mut out_key,
            null_mut(),
        )
    };
    if res == ERROR_SUCCESS {
        Ok(out_key)
    } else {
        Err(res)
    }
}

/// Unbounded registry raw value query (`(reg_type, bytes)`) with `ERROR_MORE_DATA` retry loop.
pub fn reg_query_value_raw(hkey: HKEY, name: &str) -> Result<(u32, Vec<u8>), u32> {
    const MAX_REG_VALUE_BYTES: usize = 16 * 1024 * 1024;
    let name_w = to_wide(name);
    let mut reg_type = 0u32;
    let mut cb = 0u32;
    let ec = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null(),
            &mut reg_type,
            null_mut(),
            &mut cb,
        )
    };
    if ec != ERROR_SUCCESS && ec != ERROR_MORE_DATA {
        return Err(ec);
    }
    let mut len = cb as usize;
    for _ in 0..4 {
        if len > MAX_REG_VALUE_BYTES {
            return Err(ERROR_MORE_DATA);
        }
        let mut buf = vec![0u8; len];
        let mut cb2 = len as u32;
        let ec2 = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut cb2,
            )
        };
        if ec2 == ERROR_SUCCESS {
            buf.truncate((cb2 as usize).min(buf.len()));
            return Ok((reg_type, buf));
        }
        if ec2 == ERROR_MORE_DATA {
            len = (cb2 as usize).max(len.saturating_add(256));
            continue;
        }
        return Err(ec2);
    }
    Err(ERROR_MORE_DATA)
}

/// Decodes a UTF-16LE registry string byte slice (`REG_SZ` / `REG_EXPAND_SZ`) stopping at NUL.
pub fn decode_reg_utf16_str(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len() / 2);
    for &[lo, hi] in raw.as_chunks::<2>().0 {
        let cu = u16::from_le_bytes([lo, hi]);
        if cu == 0 {
            break;
        }
        units.push(cu);
    }
    String::from_utf16_lossy(&units)
}

/// Decodes a UTF-16LE `REG_MULTI_SZ` byte slice into a list of strings.
pub fn decode_reg_multi_sz(raw: &[u8]) -> Vec<String> {
    let mut result = Vec::new();
    let mut cur = Vec::new();
    for &[lo, hi] in raw.as_chunks::<2>().0 {
        let cu = u16::from_le_bytes([lo, hi]);
        if cu == 0 {
            if cur.is_empty() {
                break;
            }
            result.push(String::from_utf16_lossy(&cur));
            cur.clear();
        } else {
            cur.push(cu);
        }
    }
    if !cur.is_empty() {
        result.push(String::from_utf16_lossy(&cur));
    }
    result
}

/// Encodes a slice of strings into properly double-NUL-terminated UTF-16LE `REG_MULTI_SZ` bytes.
pub fn encode_reg_multi_sz(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in items {
        if s.is_empty() {
            continue;
        }
        for cu in s.encode_utf16() {
            if cu != 0 {
                out.extend_from_slice(&cu.to_le_bytes());
            }
        }
        out.extend_from_slice(&[0, 0]);
    }
    if out.is_empty() {
        out.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        out.extend_from_slice(&[0, 0]);
    }
    out
}

/// Unbounded registry string read (`REG_SZ` / `REG_EXPAND_SZ`).
pub fn my_reg_get_str(
    osi: &OsInfo,
    alter_reg_view: i32,
    root: HKEY,
    sub: &str,
    name: &str,
    alt_view: bool,
) -> String {
    let sam = KEY_READ | if alt_view { alt_view_regsam() } else { 0 };
    let Ok(hkey) = reg_key_open(osi, alter_reg_view, root, sub, sam) else {
        return String::new();
    };
    let res = reg_query_value_raw(hkey, name);
    unsafe {
        RegCloseKey(hkey);
    }
    match res {
        Ok((rt, buf)) if rt == REG_SZ || rt == REG_EXPAND_SZ => decode_reg_utf16_str(&buf),
        _ => String::new(),
    }
}

/// Recursively deletes a registry key tree (respecting `/ifnosubkeys` and `/ifnovalues`).
pub fn delete_reg_tree(
    osi: &OsInfo,
    alter_reg_view: i32,
    h_this_key: HKEY,
    sub_key: &str,
    sam_and_flags: u32,
) -> u32 {
    let only_if_no_subkeys = (sam_and_flags & DELREGKEY_ONLYIFNOSUBKEYS) != 0;
    let only_if_no_values = (sam_and_flags & DELREGKEY_ONLYIFNOVALUES) != 0;
    let sam_view = sam_and_flags & (KEY_WOW64_32KEY | KEY_WOW64_64KEY);

    let hkey = match reg_key_open(
        osi,
        alter_reg_view,
        h_this_key,
        sub_key,
        KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | sam_view,
    ) {
        Ok(k) => k,
        Err(ec) => return ec,
    };

    let mut child = [0u16; MAX_PATH as usize + 1];
    if only_if_no_values {
        let mut cch_name = 0u32;
        let rv = unsafe {
            RegEnumValueW(
                hkey,
                0,
                child.as_mut_ptr(),
                &mut cch_name,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rv != ERROR_NO_MORE_ITEMS {
            unsafe {
                RegCloseKey(hkey);
            }
            return ERROR_CAN_NOT_COMPLETE;
        }
    }

    let mut retval = ERROR_SUCCESS;
    loop {
        let er = unsafe { RegEnumKeyW(hkey, 0, child.as_mut_ptr(), child.len() as u32) };
        if er != ERROR_SUCCESS {
            break;
        }
        if only_if_no_subkeys {
            unsafe {
                RegCloseKey(hkey);
            }
            return ERROR_CAN_NOT_COMPLETE;
        }
        let child_name = from_wide(&child);
        retval = delete_reg_tree(osi, alter_reg_view, hkey, &child_name, sam_and_flags);
        if retval != ERROR_SUCCESS {
            break;
        }
    }

    unsafe {
        RegCloseKey(hkey);
    }
    if retval != ERROR_SUCCESS {
        return retval;
    }

    let sub_w = to_wide(sub_key);
    unsafe { RegDeleteKeyExW(h_this_key, sub_w.as_ptr(), sam_view, 0) }
}

/// Deletes a script-specified registry key with forced/alter view resolution.
pub fn reg_delete_script_key(
    osi: &OsInfo,
    alter_reg_view: i32,
    all_user_var: i32,
    root: HKEY,
    sub_key: &str,
    flags: u32,
) -> u32 {
    if sub_key.is_empty() {
        return ERROR_CAN_NOT_COMPLETE;
    }
    let _ = all_user_var;
    match get_reg_key_and_sam(osi, alter_reg_view, root, flags | KEY_FROMSCRIPT) {
        Some((hkey, sam_and_flags)) => {
            delete_reg_tree(osi, alter_reg_view, hkey, sub_key, sam_and_flags)
        }
        None => ERROR_INVALID_HANDLE,
    }
}

#[inline]
fn norm_path_entry(s: &str) -> &str {
    let mut t = s.trim();
    while let Some(b) = t.as_bytes().last() {
        if *b == b'\\' || *b == b'/' {
            t = &t[..t.len() - 1];
        } else {
            break;
        }
    }
    t
}

/// Resolves a [`RegRoot`] enum to a Win32 `HKEY` (mapping `SHCTX` via `all_user_var`).
#[inline]
pub fn get_reg_root_key_from_enum(root: RegRoot, all_user_var: i32) -> HKEY {
    get_reg_root_key(root.to_raw_with_view() as i32, all_user_var)
}

/// Deletes a single registry value under `root\sub_key`.
pub fn reg_delete_value(
    osi: &OsInfo,
    alter_reg_view: i32,
    root: HKEY,
    sub_key: &str,
    value_name: &str,
) -> bool {
    use windows_sys::Win32::System::Registry::RegDeleteValueW;
    let Ok(hkey) = reg_key_open(osi, alter_reg_view, root, sub_key, KEY_SET_VALUE | KEY_FROMSCRIPT)
    else {
        return false;
    };
    let vn_w = to_wide(value_name);
    let ec = unsafe { RegDeleteValueW(hkey, vn_w.as_ptr()) };
    unsafe {
        RegCloseKey(hkey);
    }
    ec == ERROR_SUCCESS
}

/// Updates an unbounded `PATH` string by adding or removing `dir` (deduplicating case-insensitively
/// while ignoring trailing backslashes).
pub fn mutate_path_entries(existing: &str, dir: &str, add: bool, prepend: bool) -> String {
    let target = norm_path_entry(dir);
    if target.is_empty() {
        return existing.to_string();
    }

    let mut parts: Vec<String> = Vec::new();
    let mut found = false;
    for seg in existing.split(';') {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        if str_eq_ignore_case(norm_path_entry(trimmed), target) {
            if add && !found {
                parts.push(trimmed.to_string());
                found = true;
            }
            // If removing, omit matching entries.
        } else {
            parts.push(trimmed.to_string());
        }
    }

    if add && !found {
        if prepend {
            parts.insert(0, dir.trim().to_string());
        } else {
            parts.push(dir.trim().to_string());
        }
    }

    parts.join(";")
}

/// Broadcasts `WM_SETTINGCHANGE` (`"Environment"`) so shells refresh environment variables.
pub fn broadcast_env_change() {
    let env_w = to_wide("Environment");
    let mut _res = 0usize;
    unsafe {
        const HWND_BROADCAST: HWND = 0xFFFFusize as HWND;
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_w.as_ptr() as LPARAM,
            SMTO_ABORTIFHUNG,
            500,
            &mut _res,
        );
    }
}

fn env_scope_root_and_subkey(all_users: bool) -> (HKEY, &'static str) {
    if all_users {
        (
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        )
    } else {
        (HKEY_CURRENT_USER, "Environment")
    }
}

/// Sets a User or Machine environment variable in the registry (`REG_EXPAND_SZ` if value contains
/// `%`, otherwise `REG_SZ`) and broadcasts `WM_SETTINGCHANGE`.
pub fn env_set_var(
    osi: &OsInfo,
    alter_reg_view: i32,
    all_users: bool,
    name: &str,
    value: &str,
) -> Result<(), u32> {
    if name.trim().is_empty() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let (root, subkey) = env_scope_root_and_subkey(all_users);
    let hkey = reg_key_create(osi, alter_reg_view, root, subkey, KEY_READ | KEY_SET_VALUE)?;
    let reg_type = if value.contains('%') {
        REG_EXPAND_SZ
    } else {
        REG_SZ
    };
    let mut wide_bytes = Vec::with_capacity((value.len() + 1) * 2);
    for cu in value.encode_utf16() {
        wide_bytes.extend_from_slice(&cu.to_le_bytes());
    }
    wide_bytes.extend_from_slice(&[0, 0]);
    let val_w = to_wide(name);
    let ec = unsafe {
        RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            reg_type,
            wide_bytes.as_ptr(),
            wide_bytes.len() as u32,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if ec != ERROR_SUCCESS {
        return Err(ec);
    }
    broadcast_env_change();
    Ok(())
}

/// Deletes a User or Machine environment variable from the registry and broadcasts
/// `WM_SETTINGCHANGE` when a value was removed.
pub fn env_delete_var(
    osi: &OsInfo,
    alter_reg_view: i32,
    all_users: bool,
    name: &str,
) -> Result<bool, u32> {
    if name.trim().is_empty() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let (root, subkey) = env_scope_root_and_subkey(all_users);
    let hkey = match reg_key_open(osi, alter_reg_view, root, subkey, KEY_SET_VALUE) {
        Ok(k) => k,
        Err(ERROR_FILE_NOT_FOUND) => return Ok(false),
        Err(ec) => return Err(ec),
    };
    let val_w = to_wide(name);
    let ec = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
    unsafe {
        RegCloseKey(hkey);
    }
    match ec {
        ERROR_SUCCESS => {
            broadcast_env_change();
            Ok(true)
        }
        ERROR_FILE_NOT_FOUND => Ok(false),
        other => Err(other),
    }
}

/// Unbounded `PATH`-style list update modifying any named User or Machine environment variable
/// (e.g. `"Path"`), writing back as `REG_EXPAND_SZ` and broadcasting `WM_SETTINGCHANGE`.
pub fn env_set_var_path(
    osi: &OsInfo,
    alter_reg_view: i32,
    all_users: bool,
    var_name: &str,
    dir: &str,
    add: bool,
    prepend: bool,
) -> Result<(), u32> {
    let name = if var_name.trim().is_empty() {
        "Path"
    } else {
        var_name.trim()
    };
    let (root, subkey) = env_scope_root_and_subkey(all_users);
    let hkey = reg_key_create(osi, alter_reg_view, root, subkey, KEY_READ | KEY_SET_VALUE)?;
    let existing = match reg_query_value_raw(hkey, name) {
        Ok((rt, buf)) if rt == REG_SZ || rt == REG_EXPAND_SZ => decode_reg_utf16_str(&buf),
        Ok(_) => {
            unsafe {
                RegCloseKey(hkey);
            }
            return Err(ERROR_INVALID_PARAMETER);
        }
        Err(ERROR_FILE_NOT_FOUND) => String::new(),
        Err(ec) => {
            unsafe {
                RegCloseKey(hkey);
            }
            return Err(ec);
        }
    };

    let updated = mutate_path_entries(&existing, dir, add, prepend);
    let mut wide_bytes = Vec::with_capacity((updated.len() + 1) * 2);
    for cu in updated.encode_utf16() {
        wide_bytes.extend_from_slice(&cu.to_le_bytes());
    }
    wide_bytes.extend_from_slice(&[0, 0]);

    let val_w = to_wide(name);
    let ec = unsafe {
        RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            REG_EXPAND_SZ,
            wide_bytes.as_ptr(),
            wide_bytes.len() as u32,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if ec != ERROR_SUCCESS {
        return Err(ec);
    }

    broadcast_env_change();
    Ok(())
}

/// Unbounded `EnvSetPath` helper modifying User or Machine `PATH`.
#[allow(dead_code)]
pub fn env_set_path(
    osi: &OsInfo,
    alter_reg_view: i32,
    all_users: bool,
    dir: &str,
    add: bool,
    prepend: bool,
) -> Result<(), u32> {
    env_set_var_path(osi, alter_reg_view, all_users, "Path", dir, add, prepend)
}

/// Resolves a shell folder CSIDL via `SHGetFolderPathW` (with `SHCloneSpecialIDList` fallback).
pub fn resolve_shell_folder(hwnd: HWND, csidl: i32) -> Option<String> {
    let mut buf = [0u16; MAX_PATH as usize + 1];
    let hr = unsafe {
        SHGetFolderPathW(
            hwnd,
            csidl,
            null_mut(),
            SHGFP_TYPE_CURRENT as u32,
            buf.as_mut_ptr(),
        )
    };
    if hr == S_OK {
        return Some(from_wide(&buf));
    }

    if let Some(fp) = get_system_proc_ordinal("SHELL32", 89) {
        unsafe {
            let func: unsafe extern "system" fn(HWND, i32, BOOL) -> *mut c_void =
                std::mem::transmute(fp);
            let create = if (csidl as u32 & 0x8000) != 0 { 1 } else { 0 };
            let idl = func(hwnd, csidl & 0xFF, create);
            if !idl.is_null() {
                let ok = SHGetPathFromIDListW(idl as _, buf.as_mut_ptr());
                CoTaskMemFree(idl);
                if ok != 0 {
                    return Some(from_wide(&buf));
                }
            }
        }
    }

    None
}

/// Resolves a Known Folder GUID string via `SHGetKnownFolderPath`.
pub fn resolve_known_folder_by_guid(guid_str: &str, flags: u32) -> Option<String> {
    let fp = get_system_proc("SHELL32", "SHGetKnownFolderPath")?;
    let wide = to_wide(guid_str);
    unsafe {
        let mut guid: GUID = zeroed();
        if IIDFromString(wide.as_ptr(), &mut guid) < 0 {
            return None;
        }
        let func: unsafe extern "system" fn(*const GUID, u32, HANDLE, *mut *mut u16) -> HRESULT =
            std::mem::transmute(fp);
        let mut path_ptr: *mut u16 = null_mut();
        let hr = func(&guid, flags, null_mut(), &mut path_ptr);
        if hr >= 0 && !path_ptr.is_null() {
            let s = from_wide_ptr(path_ptr, 32768);
            CoTaskMemFree(path_ptr as *const c_void);
            Some(s)
        } else {
            None
        }
    }
}

/// Resolves any of the 47 standard [`KnownFolderId`] values respecting `all_users` context.
pub fn resolve_known_folder_id(
    id: KnownFolderId,
    hwnd: HWND,
    all_users: bool,
    osi: &OsInfo,
    alter_reg_view: i32,
) -> String {
    const SYS_REG_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion";
    const QUICK_LAUNCH_SUFFIX: &str = r"\Microsoft\Internet Explorer\Quick Launch";
    const FOLDERID_DOWNLOADS: &str = "{374DE290-123F-4565-9164-39C4925E467B}";

    let try_csidl = |cu: u32, au: Option<u32>| -> String {
        let mut order = [0u32; 4];
        let mut count = 0usize;
        if all_users {
            if let Some(a) = au {
                order[count] = a | CSIDL_FLAG_CREATE;
                order[count + 1] = a;
                count += 2;
            }
        }
        order[count] = cu | CSIDL_FLAG_CREATE;
        order[count + 1] = cu;
        count += 2;
        for &c in &order[..count] {
            if let Some(p) = resolve_shell_folder(hwnd, c as i32) {
                if !p.is_empty() {
                    return p;
                }
            }
        }
        String::new()
    };

    let reg_pf = |val_name: &str, force_view: u32, fallback: &str| -> String {
        let sam = KEY_READ | force_view;
        if let Ok(hkey) = reg_key_open(osi, alter_reg_view, HKEY_LOCAL_MACHINE, SYS_REG_KEY, sam) {
            let res = reg_query_value_raw(hkey, val_name);
            unsafe {
                RegCloseKey(hkey);
            }
            if let Ok((rt, buf)) = res {
                if rt == REG_SZ || rt == REG_EXPAND_SZ {
                    let s = decode_reg_utf16_str(&buf);
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
        }
        fallback.to_string()
    };

    let csidl_pair: Option<(u32, Option<u32>)> = match id {
        KnownFolderId::SmPrograms => Some((CSIDL_PROGRAMS, Some(CSIDL_COMMON_PROGRAMS))),
        KnownFolderId::SmStartup => Some((CSIDL_STARTUP, Some(CSIDL_COMMON_STARTUP))),
        KnownFolderId::Desktop => Some((CSIDL_DESKTOPDIRECTORY, Some(CSIDL_COMMON_DESKTOPDIRECTORY))),
        KnownFolderId::StartMenu => Some((CSIDL_STARTMENU, Some(CSIDL_COMMON_STARTMENU))),
        KnownFolderId::Documents => Some((CSIDL_PERSONAL, Some(CSIDL_COMMON_DOCUMENTS))),
        KnownFolderId::SendTo => Some((CSIDL_SENDTO, None)),
        KnownFolderId::Recent => Some((CSIDL_RECENT, None)),
        KnownFolderId::Favorites => Some((CSIDL_FAVORITES, Some(CSIDL_COMMON_FAVORITES))),
        KnownFolderId::Music => Some((CSIDL_MYMUSIC, Some(CSIDL_COMMON_MUSIC))),
        KnownFolderId::Pictures => Some((CSIDL_MYPICTURES, Some(CSIDL_COMMON_PICTURES))),
        KnownFolderId::Videos => Some((CSIDL_MYVIDEO, Some(CSIDL_COMMON_VIDEO))),
        KnownFolderId::NetHood => Some((CSIDL_NETHOOD, None)),
        KnownFolderId::Fonts => Some((CSIDL_FONTS, None)),
        KnownFolderId::Templates => Some((CSIDL_TEMPLATES, Some(CSIDL_COMMON_TEMPLATES))),
        KnownFolderId::AppData => Some((CSIDL_APPDATA, Some(CSIDL_COMMON_APPDATA))),
        KnownFolderId::LocalAppData => Some((CSIDL_LOCAL_APPDATA, Some(CSIDL_COMMON_APPDATA))),
        KnownFolderId::PrintHood => Some((CSIDL_PRINTHOOD, None)),
        KnownFolderId::InternetCache => Some((CSIDL_INTERNET_CACHE, None)),
        KnownFolderId::Cookies => Some((CSIDL_COOKIES, None)),
        KnownFolderId::History => Some((CSIDL_HISTORY, None)),
        KnownFolderId::Profile => Some((CSIDL_PROFILE, None)),
        KnownFolderId::AdminTools => Some((CSIDL_ADMINTOOLS, Some(CSIDL_COMMON_ADMINTOOLS))),
        KnownFolderId::Resources => Some((CSIDL_RESOURCES, None)),
        KnownFolderId::ResourcesLocalized => Some((CSIDL_RESOURCES_LOCALIZED, None)),
        KnownFolderId::CdBurnArea => Some((CSIDL_CDBURN_AREA, None)),
        KnownFolderId::UserAppData => Some((CSIDL_APPDATA, None)),
        KnownFolderId::UserLocalAppData => Some((CSIDL_LOCAL_APPDATA, None)),
        KnownFolderId::UserTemplates => Some((CSIDL_TEMPLATES, None)),
        KnownFolderId::UserStartMenu => Some((CSIDL_STARTMENU, None)),
        KnownFolderId::UserSmPrograms => Some((CSIDL_PROGRAMS, None)),
        KnownFolderId::UserDesktop => Some((CSIDL_DESKTOPDIRECTORY, None)),
        KnownFolderId::CommonLocalAppData | KnownFolderId::CommonProgramData => {
            Some((CSIDL_COMMON_APPDATA, None))
        }
        KnownFolderId::CommonTemplates => Some((CSIDL_COMMON_TEMPLATES, None)),
        KnownFolderId::CommonStartMenu => Some((CSIDL_COMMON_STARTMENU, None)),
        KnownFolderId::CommonSmPrograms => Some((CSIDL_COMMON_PROGRAMS, None)),
        KnownFolderId::CommonDesktop => Some((CSIDL_COMMON_DESKTOPDIRECTORY, None)),
        _ => None,
    };

    let raw = if let Some((cu, au)) = csidl_pair {
        try_csidl(cu, au)
    } else {
        match id {
            KnownFolderId::WinDir | KnownFolderId::SysDir => {
                let mut buf = [0u16; WIN32_PATH_BUF_LEN];
                let n = unsafe {
                    if id == KnownFolderId::WinDir {
                        GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32)
                    } else {
                        GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32)
                    }
                };
                from_wide(&buf[..n.min(buf.len() as u32) as usize])
            }
            KnownFolderId::QuickLaunch => {
                let mut p = try_csidl(CSIDL_APPDATA, None);
                if !p.is_empty() {
                    p.push_str(QUICK_LAUNCH_SUFFIX);
                }
                p
            }
            KnownFolderId::ProgramFiles
            | KnownFolderId::ProgramFiles32
            | KnownFolderId::ProgramFiles64
            | KnownFolderId::CommonFiles
            | KnownFolderId::CommonFiles32
            | KnownFolderId::CommonFiles64 => {
                let (val_name, fallback) = match id {
                    KnownFolderId::CommonFiles
                    | KnownFolderId::CommonFiles32
                    | KnownFolderId::CommonFiles64 => {
                        ("CommonFilesDir", r"C:\Program Files\Common Files")
                    }
                    _ => ("ProgramFilesDir", r"C:\Program Files"),
                };
                let view = match id {
                    KnownFolderId::ProgramFiles32 | KnownFolderId::CommonFiles32 => {
                        if cfg!(target_pointer_width = "64") {
                            KEY_WOW64_32KEY
                        } else {
                            0
                        }
                    }
                    KnownFolderId::ProgramFiles64 | KnownFolderId::CommonFiles64
                        if system_supports_alt_reg_view(osi) =>
                    {
                        KEY_WOW64_64KEY
                    }
                    _ => 0,
                };
                reg_pf(val_name, view, fallback)
            }
            KnownFolderId::Downloads => resolve_known_folder_by_guid(FOLDERID_DOWNLOADS, 0)
                .unwrap_or_else(|| {
                    let mut p = try_csidl(CSIDL_PROFILE, None);
                    if !p.is_empty() {
                        p.push_str(r"\Downloads");
                    }
                    p
                }),
            _ => String::new(),
        }
    };

    validate_filename_str(&raw)
}

/// Calls `SHAutoComplete(hwnd, SHACF_FILESYSTEM)` dynamically.
pub fn enable_sh_autocomplete(hwnd: HWND) {
    if let Some(fp) = get_system_proc("SHLWAPI", "SHAutoComplete") {
        unsafe {
            let func: unsafe extern "system" fn(HWND, u32) -> HRESULT = std::mem::transmute(fp);
            let _ = func(hwnd, 0x0000_0001);
        }
    }
}

/// Quotes a single Windows command-line argument safely (`CommandLineToArgvW` rules).

/// Queries an environment variable without a 1024-char cap (retry loop if value grows).
pub fn get_env_unbounded(name: &str) -> Option<String> {
    use windows_sys::Win32::System::Environment::GetEnvironmentVariableW;
    let name_w = to_wide(name);
    let mut needed = unsafe { GetEnvironmentVariableW(name_w.as_ptr(), null_mut(), 0) };
    for _ in 0..4 {
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u16; needed as usize];
        let written = unsafe { GetEnvironmentVariableW(name_w.as_ptr(), buf.as_mut_ptr(), needed) };
        if written == 0 {
            return None;
        }
        if written < needed {
            return Some(from_wide(&buf[..written as usize]));
        }
        needed = written.saturating_add(1);
    }
    None
}

/// Expands `%VAR%` environment strings without a 1024-char cap (retry loop if value grows).
pub fn expand_env_unbounded(src: &str) -> Option<String> {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    let src_w = to_wide(src);
    let mut needed = unsafe { ExpandEnvironmentStringsW(src_w.as_ptr(), null_mut(), 0) };
    for _ in 0..4 {
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u16; needed as usize];
        let written =
            unsafe { ExpandEnvironmentStringsW(src_w.as_ptr(), buf.as_mut_ptr(), needed) };
        if written == 0 {
            return None;
        }
        if written <= needed {
            return Some(from_wide(&buf));
        }
        needed = written;
    }
    None
}
