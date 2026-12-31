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
use super::raii::{OwnedFindHandle, OwnedHandle};

pub fn user_is_admin_grp_member() -> bool {
    if let Some(fp) = get_system_proc_ordinal("SHELL32", 680) {
        unsafe {
            let func: unsafe extern "system" fn() -> BOOL = std::mem::transmute(fp);
            return func() != 0;
        }
    }
    false
}

/// Creates a directory with a protected restricted DACL (`SE_DACL_PROTECTED`).
pub fn create_restricted_directory(path: &str) -> u32 {
    let wide = to_wide(path);
    unsafe {
        let mut sd = restricted_security_descriptor();
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&mut sd as *mut SECURITY_DESCRIPTOR) as PSECURITY_DESCRIPTOR,
            bInheritHandle: 0,
        };
        if CreateDirectoryW(wide.as_ptr(), &sa) != 0 {
            ERROR_SUCCESS
        } else {
            GetLastError()
        }
    }
}

/// Creates a directory with default security descriptor.
pub fn create_normal_directory(path: &str) -> u32 {
    let wide = to_wide(path);
    unsafe {
        if CreateDirectoryW(wide.as_ptr(), null()) != 0 {
            ERROR_SUCCESS
        } else {
            GetLastError()
        }
    }
}

/// Checks if a file or directory exists via `FindFirstFileW`.
pub fn file_exists(path: &str) -> Option<WIN32_FIND_DATAW> {
    if path.is_empty() {
        return None;
    }
    let wide = to_wide(path);
    unsafe {
        let mut fd: WIN32_FIND_DATAW = zeroed();
        let h = FindFirstFileW(wide.as_ptr(), &mut fd);
        if h != INVALID_HANDLE_VALUE {
            FindClose(h);
            Some(fd)
        } else {
            None
        }
    }
}

/// Clears `FILE_ATTRIBUTE_READONLY` only when actually set AND the path is NOT a reparse point
/// (on Windows, `SetFileAttributesW` follows symlinks and would mutate the target).
pub fn remove_ro_attr(path: &str) -> u32 {
    let wide = to_wide(path);
    unsafe {
        let attr = GetFileAttributesW(wide.as_ptr());
        if attr != INVALID_FILE_ATTRIBUTES
            && (attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && (attr & FILE_ATTRIBUTE_READONLY) != 0
        {
            SetFileAttributesW(wide.as_ptr(), attr & !FILE_ATTRIBUTE_READONLY);
        }
        attr
    }
}

/// Returns `true` if `path` contains any `..` path traversal segment (split on `\` or `/`).
pub fn has_parent_dir_segment(path: &str) -> bool {
    path.split(['\\', '/']).any(|seg| seg == "..")
}

/// Returns `true` if a single path segment matches a reserved Windows DOS device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, `CONIN$`, `CONOUT$`).
fn is_reserved_dos_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_end_matches(' ');
    for reserved in [
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM1", "COM2", "COM3", "COM4", "COM5",
        "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7",
        "LPT8", "LPT9",
    ] {
        if stem.eq_ignore_ascii_case(reserved) {
            return true;
        }
    }
    false
}

/// Resolves `path` via `GetFullPathNameW` (normalizing `/` -> `\`, relative paths against CWD,
/// and `.`/`..`), returning `None` on empty, embedded NUL, or Win32 error.
pub fn canonicalize_full_path(path: &str) -> Option<String> {
    if path.is_empty() || path.contains('\0') {
        return None;
    }
    let wide = to_wide(path);
    let mut cap = WIN32_PATH_BUF_LEN;
    loop {
        let mut buf = vec![0u16; cap];
        let n = unsafe {
            GetFullPathNameW(wide.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), null_mut())
        } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            return Some(from_wide(&buf[..n]));
        }
        if n > 32_768 {
            return None;
        }
        cap = n + 1;
    }
}

/// Normalizes a `GetFinalPathNameByHandleW` result by stripping `\\?\UNC\` -> `\\` and
/// `\\?\X:\` -> `X:\` and trimming non-root trailing `\`.
fn strip_extended_final_prefix(raw: &str) -> String {
    let mut s = if raw.len() >= 8 && raw.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\UNC\") {
        let mut out = String::with_capacity(raw.len() - 6);
        out.push_str(r"\\");
        out.push_str(&raw[8..]);
        out
    } else if raw.starts_with(r"\\?\")
        && raw.as_bytes().get(4).is_some_and(|b| b.is_ascii_alphabetic())
        && raw.as_bytes().get(5) == Some(&b':')
    {
        raw[4..].to_string()
    } else {
        raw.to_string()
    };
    let min_len = skip_root_index(&s).unwrap_or(0);
    while s.len() > min_len && s.ends_with('\\') {
        s.pop();
    }
    s
}

/// Queries `GetFinalPathNameByHandleW(h, ..., FILE_NAME_NORMALIZED)` dynamically from `kernel32`.
pub fn get_final_path_by_handle(h: HANDLE) -> Option<String> {
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return None;
    }
    let fp = get_kernel32_proc("GetFinalPathNameByHandleW")?;
    type GetFinalPathFn = unsafe extern "system" fn(HANDLE, *mut u16, u32, u32) -> u32;
    let func: GetFinalPathFn = unsafe { std::mem::transmute(fp) };
    let mut cap = WIN32_PATH_BUF_LEN;
    loop {
        let mut buf = vec![0u16; cap];
        let n = unsafe { func(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            return Some(strip_extended_final_prefix(&from_wide(&buf[..n])));
        }
        if n > 32_768 {
            return None;
        }
        cap = n + 1;
    }
}

/// Opens an existing directory with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`,
/// verifies it is a non-reparse directory, and returns its normalized final path.
fn resolve_existing_dir_final_path(dir: &str) -> Option<String> {
    if dir.is_empty() || dir.contains('\0') {
        return None;
    }
    let wide = to_wide(dir);
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    let ok = unsafe { GetFileInformationByHandle(h, &mut info) != 0 }
        && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    let final_path = if ok {
        get_final_path_by_handle(h)
    } else {
        None
    };
    unsafe {
        CloseHandle(h);
    }
    final_path
}

fn is_path_equal_or_under_ci(base: &str, candidate: &str) -> bool {
    if str_eq_ignore_case(base, candidate) {
        return true;
    }
    if base.ends_with('\\') {
        candidate.len() > base.len() && str_eq_ignore_case(&candidate[..base.len()], base)
    } else {
        candidate.len() > base.len()
            && candidate.as_bytes()[base.len()] == b'\\'
            && str_eq_ignore_case(&candidate[..base.len()], base)
    }
}

/// Returns `true` if `base_dir`, any ancestor of `base_dir`, or any path segment between
/// `base_dir` and `target_path` (inclusive of target) is an NTFS reparse point.
pub fn has_reparse_point_between(base_dir: &str, target_path: &str) -> bool {
    let clean_base = validate_filename_str(base_dir);
    let clean_target = validate_filename_str(target_path);
    if clean_base.is_empty() || clean_target.is_empty() {
        return true;
    }
    // Check `base_dir` itself AND all of its ancestors first!
    if has_reparse_point_in_ancestors(&clean_base) {
        return true;
    }
    let rel = if clean_target.len() > clean_base.len()
        && clean_target.as_bytes().get(clean_base.len()) == Some(&b'\\')
        && str_eq_ignore_case(&clean_target[..clean_base.len()], &clean_base)
    {
        &clean_target[clean_base.len() + 1..]
    } else if clean_base.ends_with('\\')
        && clean_target.len() > clean_base.len()
        && str_eq_ignore_case(&clean_target[..clean_base.len()], &clean_base)
    {
        &clean_target[clean_base.len()..]
    } else if str_eq_ignore_case(&clean_target, &clean_base) {
        ""
    } else {
        return has_reparse_point_in_ancestors(&clean_target);
    };

    let mut cur = clean_base;
    for seg in rel.split('\\').filter(|s| !s.is_empty()) {
        if !cur.ends_with('\\') {
            cur.push('\\');
        }
        cur.push_str(seg);
        let w = to_wide(&cur);
        let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
        if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Checks every path component after the drive/UNC root (inclusive of the leaf) for reparse points.
/// Canonicalizes relative/slash paths via `GetFullPathNameW` and fails closed (`true`) on
/// unparseable/unrooted paths.
pub fn has_reparse_point_in_ancestors(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return true;
    }
    let owned: String;
    let effective = if skip_root_index(path).is_some() && !path.contains('/') {
        path
    } else {
        match canonicalize_full_path(path) {
            Some(full) => {
                owned = full;
                owned.as_str()
            }
            None => return true,
        }
    };
    let Some(root_idx) = skip_root_index(effective) else {
        return true;
    };
    let mut cur = String::from(&effective[..root_idx]);
    for seg in effective[root_idx..].split('\\').filter(|s| !s.is_empty()) {
        if !cur.ends_with('\\') {
            cur.push('\\');
        }
        cur.push_str(seg);
        let w = to_wide(&cur);
        let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
        if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Validates and resolves a relative asset extraction path under `base_dir`, enforcing
/// strict containment (rejecting absolute paths, drive/UNC/device prefixes, ADS `:`, `/`,
/// invalid filename chars, reserved DOS device names, trailing dots/spaces, `..` traversal
/// both before AND after sanitization) and NTFS symlink/junction escape guards.
pub fn validate_extract_path(base_dir: &str, dest_name: &str) -> Result<String, ()> {
    if base_dir.is_empty() || dest_name.is_empty() || dest_name.contains('\0') {
        return Err(());
    }
    if dest_name.starts_with('\\')
        || dest_name.starts_with('/')
        || dest_name.contains('/')
        || dest_name.contains(':')
        || crate::tchar::validpathspec(dest_name)
        || has_parent_dir_segment(dest_name)
    {
        return Err(());
    }
    // Reject invalid Windows filename chars instead of silently stripping them (prevents `.*.\`).
    if dest_name.chars().any(|ch| {
        (ch as u32) <= 31 || matches!(ch, '*' | '?' | '|' | '<' | '>' | '"' | '/' | ':')
    }) {
        return Err(());
    }
    for seg in dest_name.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(());
        }
        if seg.ends_with('.') || seg.ends_with(' ') || is_reserved_dos_device_name(seg) {
            return Err(());
        }
    }

    let clean_base = validate_filename_str(base_dir);
    if clean_base.is_empty() {
        return Err(());
    }
    let mut raw_full = clean_base.clone();
    add_trailing_slash(&mut raw_full);
    raw_full.push_str(dest_name);

    let full = validate_filename_str(&raw_full);
    if full.is_empty() || has_parent_dir_segment(&full) {
        return Err(());
    }

    // Verify canonical prefix containment under `clean_base`.
    let rel_part = match full.strip_prefix(&clean_base) {
        Some(rest) if rest.starts_with('\\') || clean_base.ends_with('\\') => {
            rest.trim_start_matches('\\')
        }
        _ => return Err(()),
    };
    if rel_part.is_empty() || has_parent_dir_segment(rel_part) {
        return Err(());
    }

    if has_reparse_point_between(&clean_base, &full) {
        return Err(());
    }

    Ok(full)
}

/// Validates an absolute extraction/write destination path against `\0`, `..`, invalid chars,
/// trailing dots/spaces, reserved DOS device names, and reparse points along ancestors/target.
pub fn validate_absolute_dest_path(path: &str) -> Result<String, ()> {
    if path.is_empty() || path.contains('\0') || path.contains('/') {
        return Err(());
    }
    let Some(root_idx) = skip_root_index(path) else {
        return Err(());
    };
    let rest = &path[root_idx..];
    if rest.is_empty() || has_parent_dir_segment(rest) {
        return Err(());
    }
    if rest.chars().any(|ch| {
        (ch as u32) <= 31 || matches!(ch, '*' | '?' | '|' | '<' | '>' | '"' | '/' | ':')
    }) {
        return Err(());
    }
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(());
        }
        if seg.ends_with('.') || seg.ends_with(' ') || is_reserved_dos_device_name(seg) {
            return Err(());
        }
    }
    let cleaned = validate_filename_str(path);
    if cleaned.is_empty() || has_parent_dir_segment(&cleaned) {
        return Err(());
    }
    if has_reparse_point_in_ancestors(&cleaned) {
        return Err(());
    }
    Ok(cleaned)
}

/// Valid `dwFlagsAndAttributes` file-attribute subset accepted by `CreateFileW`.
const VALID_CREATE_FILE_ATTRS: u32 = FILE_ATTRIBUTE_ARCHIVE
    | FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_NORMAL
    | FILE_ATTRIBUTE_READONLY
    | FILE_ATTRIBUTE_SYSTEM
    | FILE_ATTRIBUTE_TEMPORARY;

/// Opens a file with `FILE_FLAG_OPEN_REPARSE_POINT`, verifying via `GetFileInformationByHandle`
/// and `GetFinalPathNameByHandleW` that:
/// - neither the file nor any ancestor is a reparse point (closing intermediate-junction TOCTOU),
/// - write/modify/overwrite opens reject multi-hardlink targets (`nNumberOfLinks > 1`),
/// - when `base_dir` is provided, the opened handle's final normalized path resides strictly
///   within `base_dir`'s final normalized path, and
/// - `CreateFileW` receives only valid attribute bits.
pub fn my_open_file_no_reparse_in_base(
    base_dir: Option<&str>,
    path: &str,
    desired_access: u32,
    creation_disposition: u32,
) -> HANDLE {
    if path.is_empty() || path.contains('\0') {
        return INVALID_HANDLE_VALUE;
    }
    let Some(canon_path) = canonicalize_full_path(path) else {
        return INVALID_HANDLE_VALUE;
    };
    if has_reparse_point_in_ancestors(&canon_path) {
        return INVALID_HANDLE_VALUE;
    }
    let expected_parent_final = if let Some(base) = base_dir {
        if has_reparse_point_in_ancestors(base) {
            return INVALID_HANDLE_VALUE;
        }
        match resolve_existing_dir_final_path(base) {
            Some(p) => Some(p),
            None => return INVALID_HANDLE_VALUE,
        }
    } else {
        let parent = trim_slash_to_end(&canon_path).0;
        if !parent.is_empty() {
            let parent_dir = if parent.len() == 2 && parent.as_bytes()[1] == b':' {
                let mut root = String::from(parent);
                root.push('\\');
                root
            } else {
                parent.to_string()
            };
            resolve_existing_dir_final_path(&parent_dir)
        } else {
            None
        }
    };

    let wide = to_wide(&canon_path);
    unsafe {
        let attr = GetFileAttributesW(wide.as_ptr());
        if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return INVALID_HANDLE_VALUE;
        }
        let base_attrs = if attr == INVALID_FILE_ATTRIBUTES {
            FILE_ATTRIBUTE_NORMAL
        } else {
            let masked = attr & VALID_CREATE_FILE_ATTRS;
            if masked == 0 {
                FILE_ATTRIBUTE_NORMAL
            } else {
                masked
            }
        };
        let is_write = (desired_access & (GENERIC_WRITE | FILE_WRITE_DATA | DELETE)) != 0
            || matches!(creation_disposition, CREATE_ALWAYS | TRUNCATE_EXISTING);

        let h = CreateFileW(
            wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ,
            null(),
            creation_disposition,
            base_attrs | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return INVALID_HANDLE_VALUE;
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
        if GetFileInformationByHandle(h, &mut info) == 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (is_write && info.nNumberOfLinks > 1)
        {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        if let Some(ref exp_dir) = expected_parent_final {
            let Some(final_path) = get_final_path_by_handle(h) else {
                CloseHandle(h);
                return INVALID_HANDLE_VALUE;
            };
            if !is_path_equal_or_under_ci(exp_dir, &final_path) {
                CloseHandle(h);
                return INVALID_HANDLE_VALUE;
            }
        }
        h
    }
}

/// Opens a file with `FILE_FLAG_OPEN_REPARSE_POINT` and post-open handle verification.
pub fn my_open_file_no_reparse(path: &str, desired_access: u32, creation_disposition: u32) -> HANDLE {
    my_open_file_no_reparse_in_base(None, path, desired_access, creation_disposition)
}

/// Sets file attributes on a non-reparse target via `SetFileInformationByHandle(FileBasicInfo)`
/// on a `FILE_FLAG_OPEN_REPARSE_POINT` handle (preventing symlink target attribute modification).
pub fn set_file_attributes_no_reparse(path: &str, attrs: u32) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let Some(canon) = canonicalize_full_path(path) else {
        return false;
    };
    if has_reparse_point_in_ancestors(&canon) {
        return false;
    }
    let wide = to_wide(&canon);
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    let ok = if unsafe { GetFileInformationByHandle(h, &mut info) != 0 }
        && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    {
        let masked = attrs & VALID_CREATE_FILE_ATTRS;
        let basic = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: if masked == 0 {
                FILE_ATTRIBUTE_NORMAL
            } else {
                masked
            },
        };
        unsafe {
            SetFileInformationByHandle(
                h,
                FileBasicInfo,
                &basic as *const _ as *const c_void,
                size_of::<FILE_BASIC_INFO>() as u32,
            ) != 0
        }
    } else {
        false
    };
    unsafe {
        CloseHandle(h);
    }
    ok
}

/// Reads an exact byte slice from a Win32 file handle.
pub fn my_read_file(h: HANDLE, buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let mut read = 0u32;
    let ok = unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut read, null_mut()) };
    ok != 0 && read == buf.len() as u32
}

/// Writes an exact byte slice to a Win32 file handle.
pub fn my_write_file(h: HANDLE, buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let mut written = 0u32;
    let ok = unsafe { WriteFile(h, buf.as_ptr(), buf.len() as u32, &mut written, null_mut()) };
    ok != 0 && written == buf.len() as u32
}

/// Skips UTF-16LE BOM on read, or writes BOM to empty file on write (64-bit safe).
pub fn utf16le_bom(h: HANDLE, for_write: bool) -> Result<bool, ()> {
    unsafe {
        let mut orgpos: i64 = 0;
        if SetFilePointerEx(h, 0, &mut orgpos, FILE_CURRENT) == 0 {
            return Err(());
        }
        if orgpos == 0 {
            let mut bom = [0u8; 2];
            if my_read_file(h, &mut bom) && u16::from_le_bytes(bom) == 0xFEFF {
                return Ok(true);
            } else {
                let mut cur: i64 = 0;
                if for_write
                    && SetFilePointerEx(h, 0, &mut cur, FILE_CURRENT) != 0
                    && cur == 0
                {
                    return if my_write_file(h, &[0xFF, 0xFE]) {
                        Ok(true)
                    } else {
                        Err(())
                    };
                }
            }
            let mut _ignored: i64 = 0;
            SetFilePointerEx(h, 0, &mut _ignored, FILE_BEGIN);
        }
        Ok(false)
    }
}

/// Atomically creates a CSPRNG-named temporary file in `dir` with `CREATE_NEW` and
/// `FILE_SHARE_NONE` (`0`), applying the protected restricted DACL when running elevated.
pub fn create_unique_temp_file(
    dir: &str,
    desired_access: u32,
    flags_and_attrs: u32,
) -> Option<(String, HANDLE)> {
    if dir.is_empty() {
        return None;
    }
    let mut base = String::from(dir);
    add_trailing_slash(&mut base);

    let admin = user_is_admin_grp_member();
    let mut sd = restricted_security_descriptor();
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (&mut sd as *mut SECURITY_DESCRIPTOR) as PSECURITY_DESCRIPTOR,
        bInheritHandle: 0,
    };
    let sa_ptr = if admin { &sa as *const _ } else { null() };

    for _ in 0..128 {
        let rand = random_u64()?;
        let mut path = String::with_capacity(base.len() + 24);
        path.push_str(&base);
        path.push_str("rs");
        push_u64_hex_upper_fixed(&mut path, rand);
        path.push_str(".tmp");
        let wide = to_wide(&path);

        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                0, // FILE_SHARE_NONE
                sa_ptr,
                CREATE_NEW,
                flags_and_attrs,
                null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            return Some((path, h));
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS {
            continue;
        }
        return None;
    }
    None
}

/// Atomically creates a uniquely named temporary file in `dir` via CSPRNG + `CREATE_NEW`.
pub fn my_get_temp_file_name(dir: &str) -> Option<String> {
    let (path, h) = create_unique_temp_file(dir, GENERIC_WRITE, FILE_ATTRIBUTE_NORMAL)?;
    unsafe {
        CloseHandle(h);
    }
    Some(path)
}

/// Schedules a file or directory for move/deletion on reboot, returning `Ok(())` on success
/// (and incrementing `exec_reboot`) or `Err(win32_err)` on failure without mutating `exec_error`.
pub fn move_file_on_reboot(
    existing: &str,
    new_name: Option<&str>,
    state: &StubState,
) -> Result<(), u32> {
    if existing.is_empty() || existing.contains('\0') {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if new_name.is_some_and(|n| n.contains('\0')) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let existing_w = to_wide(existing);
    let new_w = new_name.map(to_wide);
    let new_ptr = new_w.as_ref().map_or(null(), |v| v.as_ptr());
    let mut flags = MOVEFILE_DELAY_UNTIL_REBOOT;
    if new_name.is_some() {
        let attr = unsafe { GetFileAttributesW(existing_w.as_ptr()) };
        if attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            flags |= MOVEFILE_REPLACE_EXISTING;
        }
    }
    let ok = unsafe { MoveFileExW(existing_w.as_ptr(), new_ptr, flags) != 0 };
    if ok {
        state.add_exec_reboot(1);
        Ok(())
    } else {
        let code = unsafe { GetLastError() };
        Err(if code != 0 { code } else { ERROR_CAN_NOT_COMPLETE })
    }
}

/// Validates whether `path` is a legal installation directory path (rejecting `..` and reparse
/// points on existing directory segments).
pub fn is_valid_instpath(ch_flags: u32, path: &str) -> bool {
    let Some(root_idx) = skip_root_index(path) else {
        return false;
    };

    let (root_prefix, rest) = path.split_at(root_idx);
    if has_parent_dir_segment(rest) {
        return false;
    }
    let validated_rest = validate_filename_str(rest);
    if has_parent_dir_segment(&validated_rest) {
        return false;
    }
    if (ch_flags & CH_FLAGS_NO_ROOT_DIR) != 0
        && (validated_rest.is_empty() || validated_rest.starts_with('\\'))
    {
        return false;
    }

    let mut tmp = String::with_capacity(root_prefix.len() + validated_rest.len() + 1);
    tmp.push_str(root_prefix);
    tmp.push_str(&validated_rest);
    while tmp.len() > root_prefix.len() {
        if let Some(fd) = file_exists(&tmp) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
                || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return false;
            }
        }
        let dir_len = trim_slash_to_end(&tmp).0.len();
        tmp.truncate(dir_len);
    }

    add_trailing_slash(&mut tmp);
    let wide = to_wide(&tmp);
    unsafe { GetFileAttributesW(wide.as_ptr()) != INVALID_FILE_ATTRIBUTES }
}

fn strip_trailing_slashes_preserve_root(path: &str) -> &str {
    let min_len = skip_root_index(path).unwrap_or(0);
    let mut s = path;
    while s.len() > min_len && s.ends_with('\\') {
        s = &s[..s.len() - 1];
    }
    s
}

/// Handle-based deletion using `FILE_FLAG_OPEN_REPARSE_POINT` + `FileDispositionInfo`
/// to eliminate check-then-delete TOCTOU races and avoid following symlinks/junctions.
fn delete_with_ro_attr_handling(file_or_dir: &str, flags: u32) -> Result<(), u32> {
    let is_dir_flag = (flags & DEL_DIR) != 0;
    let wide = to_wide(file_or_dir);
    let open_flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if is_dir_flag {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    let raw_h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            open_flags,
            null_mut(),
        )
    };
    let Some(h) = OwnedHandle::from_raw(raw_h) else {
        let err = unsafe { GetLastError() };
        return Err(if err != 0 { err } else { ERROR_FILE_NOT_FOUND });
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    let got_info = unsafe { GetFileInformationByHandle(h.as_raw(), &mut info) != 0 };
    if !got_info {
        let err = unsafe { GetLastError() };
        return Err(if err != 0 { err } else { ERROR_CAN_NOT_COMPLETE });
    }
    let is_reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    let is_ro = (info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;
    let cleared_ro = if !is_reparse && is_ro {
        let basic = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: info.dwFileAttributes & !FILE_ATTRIBUTE_READONLY,
        };
        unsafe {
            SetFileInformationByHandle(
                h.as_raw(),
                FileBasicInfo,
                &basic as *const _ as *const c_void,
                size_of::<FILE_BASIC_INFO>() as u32,
            ) != 0
        }
    } else {
        false
    };

    let disp = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            h.as_raw(),
            FileDispositionInfo,
            &disp as *const _ as *const c_void,
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        ) != 0
    };
    let disp_err = if ok { 0 } else { unsafe { GetLastError() } };
    if !ok && cleared_ro && (flags & DEL_REBOOT) == 0 {
        let restore = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            FileAttributes: info.dwFileAttributes,
        };
        unsafe {
            let _ = SetFileInformationByHandle(
                h.as_raw(),
                FileBasicInfo,
                &restore as *const _ as *const c_void,
                size_of::<FILE_BASIC_INFO>() as u32,
            );
        }
    }
    drop(h);
    if ok {
        return Ok(());
    }
    // Fallback for filesystems/OS versions rejecting FileDispositionInfo on certain reparse points.
    if is_reparse {
        let fb_ok = unsafe {
            if is_dir_flag {
                RemoveDirectoryW(wide.as_ptr()) != 0
            } else {
                DeleteFileW(wide.as_ptr()) != 0
            }
        };
        if fb_ok {
            return Ok(());
        }
    }
    Err(if disp_err != 0 {
        disp_err
    } else {
        ERROR_CAN_NOT_COMPLETE
    })
}

fn try_delete_and_report(
    state: &StubState,
    target: &str,
    is_dir: bool,
    reboot_flag: u32,
) -> Result<(), u32> {
    let del_flags = if is_dir {
        DEL_DIR | reboot_flag
    } else {
        reboot_flag
    };
    match delete_with_ro_attr_handling(target, del_flags) {
        Ok(()) => {
            let sid = if is_dir {
                UiStringId::RemoveDir
            } else {
                UiStringId::DelFile
            };
            crate::ui::update_status_ui_str(state, sid, Some(target));
            Ok(())
        }
        Err(err) => {
            if reboot_flag != 0 {
                crate::ui::update_status_ui_str(state, UiStringId::DelOnReboot, Some(target));
                move_file_on_reboot(target, None, state)
            } else {
                Err(err)
            }
        }
    }
}

/// Reparse-point-safe file and recursive directory deletion (`Delete`, `RMDir`, `/r`, `/REBOOTOK`).
///
/// Returns `Ok(())` if deletion succeeded (or was queued for reboot when `DEL_REBOOT` is set),
/// or `Err(win32_error)` on the first failure without mutating global `exec_error`.
pub fn my_delete(state: &StubState, path: &str, flags: u32) -> Result<(), u32> {
    let reboot_flag = flags & DEL_REBOOT;
    if path.is_empty() || path.contains('\0') {
        return Err(ERROR_INVALID_PARAMETER);
    }

    // Canonicalize before ancestor reparse-point checks so relative paths and `/` separators
    // cannot bypass ancestor traversal guards (including for `DEL_SIMPLE`).
    let Some(canon_path) = canonicalize_full_path(path) else {
        return Err(ERROR_INVALID_PARAMETER);
    };
    let clean_root = strip_trailing_slashes_preserve_root(&canon_path);
    let parent = trim_slash_to_end(clean_root).0;
    if !parent.is_empty() {
        let parent_check = if parent.len() == 2 && parent.as_bytes()[1] == b':' {
            let mut r = String::from(parent);
            r.push('\\');
            r
        } else {
            parent.to_string()
        };
        if has_reparse_point_in_ancestors(&parent_check) {
            return Err(ERROR_CAN_NOT_COMPLETE);
        }
    }

    if (flags & DEL_SIMPLE) != 0 {
        let wide = to_wide(clean_root);
        if unsafe { DeleteFileW(wide.as_ptr()) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(if err != 0 { err } else { ERROR_CAN_NOT_COMPLETE });
        }
        return Ok(());
    }

    let valid_dir = is_valid_instpath(state.ui_flags(), clean_root);

    // Check root path for reparse point BEFORE any recursion or directory traversal.
    if (flags & DEL_DIR) != 0 {
        let root_w = to_wide(clean_root);
        let root_attr = unsafe { GetFileAttributesW(root_w.as_ptr()) };
        if root_attr != INVALID_FILE_ATTRIBUTES && (root_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            if (root_attr & FILE_ATTRIBUTE_DIRECTORY) != 0 && skip_root_index(clean_root).is_some()
            {
                return try_delete_and_report(state, clean_root, true, reboot_flag);
            }
            return Err(ERROR_CAN_NOT_COMPLETE);
        }
    }

    let mut first_err: Option<u32> = None;

    if (flags & DEL_DIR) == 0 || (valid_dir && (flags & DEL_RECURSE) != 0) {
        let (base_prefix, search_pattern) = if (flags & DEL_DIR) != 0 {
            let mut pat = String::with_capacity(clean_root.len() + 4);
            pat.push_str(clean_root);
            if !pat.ends_with('\\') {
                pat.push('\\');
            }
            let prefix = pat.clone();
            pat.push_str("*.*");
            (prefix, pat)
        } else {
            let orig = canon_path.clone();
            let dir_len = trim_slash_to_end(&orig).0.len();
            let mut prefix = orig[..dir_len].to_string();
            if !prefix.is_empty() || orig.starts_with('\\') {
                prefix.push('\\');
            }
            (prefix, orig)
        };

        let search_w = to_wide(&search_pattern);
        let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
        let raw_h = unsafe { FindFirstFileW(search_w.as_ptr(), &mut fd) };
        if let Some(h) = OwnedFindHandle::from_raw(raw_h) {
            loop {
                let name = from_wide(&fd.cFileName);
                if name != "." && name != ".." {
                    let mut full = String::with_capacity(base_prefix.len() + name.len());
                    full.push_str(&base_prefix);
                    full.push_str(&name);
                    let is_reparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                    let is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    if is_dir {
                        if (flags & (DEL_DIR | DEL_RECURSE)) == (DEL_DIR | DEL_RECURSE) {
                            let res = if is_reparse {
                                // Never recurse into junctions / directory symlinks / mount points!
                                try_delete_and_report(state, &full, true, reboot_flag)
                            } else {
                                my_delete(state, &full, flags)
                            };
                            if let Err(e) = res {
                                first_err.get_or_insert(e);
                            }
                        }
                    } else if let Err(e) = try_delete_and_report(state, &full, false, reboot_flag) {
                        first_err.get_or_insert(e);
                    }
                }
                if unsafe { FindNextFileW(h.as_raw(), &mut fd) } == 0 {
                    break;
                }
            }
        }
    }

    if (flags & DEL_DIR) != 0 {
        if !valid_dir {
            first_err.get_or_insert(ERROR_INVALID_PARAMETER);
        } else if file_exists(clean_root).is_some() {
            if let Err(e) = try_delete_and_report(state, clean_root, true, reboot_flag) {
                first_err.get_or_insert(e);
            }
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}


/// Applies the protected restricted DACL to an existing non-reparse directory via `SetSecurityInfo`,
/// verifying `GetFinalPathNameByHandleW` containment against the parent directory first.
fn apply_restricted_dacl_to_existing_dir(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') || has_reparse_point_in_ancestors(path) {
        return false;
    }
    let Some(canon) = canonicalize_full_path(path) else {
        return false;
    };
    let parent = trim_slash_to_end(&canon).0;
    let parent_final = if !parent.is_empty() {
        let pdir = if parent.len() == 2 && parent.as_bytes()[1] == b':' {
            let mut r = String::from(parent);
            r.push('\\');
            r
        } else {
            parent.to_string()
        };
        resolve_existing_dir_final_path(&pdir)
    } else {
        None
    };

    let wide = to_wide(&canon);
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0x0004_0000 | FILE_READ_ATTRIBUTES, // WRITE_DAC | FILE_READ_ATTRIBUTES
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return false;
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    let is_plain_dir = unsafe { GetFileInformationByHandle(h, &mut info) != 0 }
        && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        && (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    let path_verified = if is_plain_dir {
        if let Some(ref pfinal) = parent_final {
            get_final_path_by_handle(h)
                .is_some_and(|fp| is_path_equal_or_under_ci(pfinal, &fp))
        } else {
            true
        }
    } else {
        false
    };
    let ok = if is_plain_dir && path_verified {
        if let Some(fp) = get_system_proc("ADVAPI32", "SetSecurityInfo") {
            type SetSecurityInfoFn = unsafe extern "system" fn(
                HANDLE,
                u32,
                u32,
                *mut c_void,
                *mut c_void,
                *const ACL,
                *mut c_void,
            ) -> u32;
            let set_sec: SetSecurityInfoFn = unsafe { std::mem::transmute(fp) };
            const SE_FILE_OBJECT: u32 = 1;
            const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
            const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
            let rc = unsafe {
                set_sec(
                    h,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    G_RESTRICTED_ACL.as_ptr() as *const ACL,
                    null_mut(),
                )
            };
            rc == ERROR_SUCCESS
        } else {
            false
        }
    } else {
        false
    };
    unsafe {
        CloseHandle(h);
    }
    ok
}

/// Ensures every directory component along `path` exists. Returns `true` if any error occurred.
///
/// Fails closed (returns `true`) on unrooted paths, `..` traversal, embedded NUL, or ANY
/// intermediate segment failure / non-directory / reparse point, aborting immediately without
/// descending into child segments.
pub fn create_directories_recursive(path: &str, restrict_final_acl: bool) -> bool {
    if path.is_empty() || path.contains('\0') || has_parent_dir_segment(path) {
        return true;
    }
    let Some(root_idx) = skip_root_index(path) else {
        return true;
    };
    let is_admin = if restrict_final_acl {
        user_is_admin_grp_member()
    } else {
        false
    };

    let bytes = path.as_bytes();
    let mut pos = root_idx;
    if pos >= bytes.len() {
        // Bare root (`C:\`) -- verify the root itself exists.
        let w = to_wide(path);
        let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
        return attr == INVALID_FILE_ATTRIBUTES
            || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0
            || (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    loop {
        let next_slash = path.as_bytes()[pos..]
            .iter()
            .position(|&b| b == b'\\')
            .map(|rel| pos + rel);
        let (sub_end, is_final) = match next_slash {
            Some(idx) => (idx, false),
            None => (bytes.len(), true),
        };
        let sub_path = &path[..sub_end];
        if sub_end > pos {
            let want_restricted = is_final && restrict_final_acl && is_admin;
            let ec = if want_restricted {
                create_restricted_directory(sub_path)
            } else {
                create_normal_directory(sub_path)
            };

            if ec != ERROR_SUCCESS {
                if ec != ERROR_ALREADY_EXISTS {
                    return true;
                }
                if want_restricted {
                    if !apply_restricted_dacl_to_existing_dir(sub_path) {
                        return true;
                    }
                } else {
                    let w = to_wide(sub_path);
                    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
                    if attr == INVALID_FILE_ATTRIBUTES
                        || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0
                        || (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    {
                        return true;
                    }
                }
            }
        }

        if is_final {
            break;
        }
        pos = sub_end + 1;
        if pos >= bytes.len() {
            break;
        }
    }
    false
}

