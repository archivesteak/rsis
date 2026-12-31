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

/// Quotes a single Windows command-line argument safely (`CommandLineToArgvW` rules,
/// delegated to `rsis_win32_sec`).
pub fn quote_cmdline_arg(arg: &str) -> String {
    rsis_win32_sec::quote_win32_arg(arg)
}

/// Resolves the trusted system `cmd.exe` path (`%SystemRoot%\System32\cmd.exe`), never trusting
/// an attacker-controlled `COMSPEC` outside `System32`.
pub fn trusted_comspec_path() -> String {
    let mut sys_dir = [0u16; MAX_PATH as usize + 1];
    let cch = unsafe { GetSystemDirectoryW(sys_dir.as_mut_ptr(), MAX_PATH) } as usize;
    if cch > 0 && cch <= MAX_PATH as usize {
        let mut p = from_wide(&sys_dir[..cch]);
        add_trailing_slash(&mut p);
        p.push_str("cmd.exe");
        return p;
    }
    r"C:\Windows\System32\cmd.exe".to_string()
}

/// Extracts an explicit executable path when `cmd` begins with a quoted absolute path
/// (`"C:\path\app.exe" args...`) or quoted bare `cmd`/`cmd.exe`, preventing CreateProcessW
/// unquoted-path ambiguity.
pub fn extract_quoted_app_name(cmd: &str) -> Option<&str> {
    let trimmed = cmd.trim_start();
    let rest = trimmed.strip_prefix('"')?;
    let end = rest.find('"')?;
    let app = &rest[..end];
    if skip_root_index(app).is_some()
        || app.eq_ignore_ascii_case("cmd")
        || app.eq_ignore_ascii_case("cmd.exe")
    {
        Some(app)
    } else {
        None
    }
}

pub(crate) fn system32_dir_path() -> String {
    let mut sys_dir = [0u16; MAX_PATH as usize + 1];
    let cch = unsafe { GetSystemDirectoryW(sys_dir.as_mut_ptr(), MAX_PATH) } as usize;
    if cch > 0 && cch <= MAX_PATH as usize {
        return from_wide(&sys_dir[..cch]);
    }
    r"C:\Windows\System32".to_string()
}

fn regular_file_exists(path: &str) -> bool {
    if path.is_empty() || path.contains('*') || path.contains('?') || path.contains('\0') {
        return false;
    }
    file_exists(path).is_some_and(|fd| (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
}

/// Resolves a bare well-known Windows system utility name (e.g. `cmd`, `powershell.exe`,
/// `msiexec`, `sc.exe`, `reg.exe`, `icacls.exe`, etc.) strictly inside `%SystemRoot%\System32`.
fn resolve_bare_system_binary(token: &str) -> Option<String> {
    if token.contains('\\') || token.contains('/') || token.contains(':') {
        return None;
    }
    let lower = token.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    let sys32 = system32_dir_path();
    let rel: &str = match stem {
        "cmd" => "cmd.exe",
        "powershell" => r"WindowsPowerShell\v1.0\powershell.exe",
        "msiexec" => "msiexec.exe",
        "sc" => "sc.exe",
        "reg" => "reg.exe",
        "regsvr32" => "regsvr32.exe",
        "net" => "net.exe",
        "netsh" => "netsh.exe",
        "icacls" => "icacls.exe",
        "taskkill" => "taskkill.exe",
        "schtasks" => "schtasks.exe",
        "rundll32" => "rundll32.exe",
        "wscript" => "wscript.exe",
        "cscript" => "cscript.exe",
        "certutil" => "certutil.exe",
        "attrib" => "attrib.exe",
        "xcopy" => "xcopy.exe",
        "robocopy" => "robocopy.exe",
        "where" => "where.exe",
        _ => return None,
    };
    let mut full = sys32;
    add_trailing_slash(&mut full);
    full.push_str(rel);
    if regular_file_exists(&full) {
        Some(full)
    } else if stem == "cmd" {
        Some(trusted_comspec_path())
    } else {
        None
    }
}

/// Resolves an unquoted command line prefix to an existing regular file path (rejecting
/// directories and wildcards) so `CreateProcessW` receives an explicit `lpApplicationName`.
fn resolve_unquoted_app_name(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('"') {
        return None;
    }
    let first_tok = trimmed.split_whitespace().next()?;
    if let Some(sys_bin) = resolve_bare_system_binary(first_tok) {
        return Some(sys_bin);
    }
    if skip_root_index(trimmed).is_none() {
        return None;
    }
    if regular_file_exists(trimmed) {
        return Some(trimmed.to_string());
    }
    let mut with_exe = String::with_capacity(trimmed.len() + 4);
    with_exe.push_str(trimmed);
    with_exe.push_str(".exe");
    if regular_file_exists(&with_exe) {
        return Some(with_exe);
    }
    let bytes = trimmed.as_bytes();
    for i in (1..bytes.len()).rev() {
        if bytes[i].is_ascii_whitespace() {
            let cand = trimmed[..i].trim();
            if cand.is_empty() {
                continue;
            }
            if regular_file_exists(cand) {
                return Some(cand.to_string());
            }
            let mut cand_exe = String::with_capacity(cand.len() + 4);
            cand_exe.push_str(cand);
            cand_exe.push_str(".exe");
            if regular_file_exists(&cand_exe) {
                return Some(cand_exe);
            }
        }
    }
    None
}

fn resolve_explicit_or_quoted_app(app: &str) -> String {
    if let Some(sys_bin) = resolve_bare_system_binary(app) {
        return sys_bin;
    }
    if !regular_file_exists(app) {
        let mut with_exe = String::with_capacity(app.len() + 4);
        with_exe.push_str(app);
        with_exe.push_str(".exe");
        if regular_file_exists(&with_exe) {
            return with_exe;
        }
    }
    app.to_string()
}

/// Spawns a child process via `CreateProcessW`, resolving explicit `lpApplicationName` and
/// passing a safe explicit `lpCurrentDirectory` (defaulting to `System32`, never inheriting
/// an attacker-writable launch CWD).
pub fn my_create_process_with_app_and_dir(
    app_name: Option<&str>,
    cmd: &str,
    current_dir: Option<&str>,
) -> Option<HANDLE> {
    let resolved_owned = match app_name {
        Some(a) => Some(resolve_explicit_or_quoted_app(a)),
        None => match extract_quoted_app_name(cmd) {
            Some(a) => Some(resolve_explicit_or_quoted_app(a)),
            None => resolve_unquoted_app_name(cmd),
        },
    };
    let app_w = resolved_owned.as_deref().map(to_wide);
    let mut cmd_w = to_wide(cmd);
    let safe_dir = current_dir
        .filter(|d| !d.trim().is_empty())
        .map(String::from)
        .unwrap_or_else(system32_dir_path);
    let dir_w = to_wide(&safe_dir);
    unsafe {
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = zeroed();
        let ok = CreateProcessW(
            app_w.as_ref().map_or(null(), |v| v.as_ptr()),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_DEFAULT_ERROR_MODE,
            null(),
            dir_w.as_ptr(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return None;
        }
        CloseHandle(pi.hThread);
        Some(pi.hProcess)
    }
}

/// Spawns a child process via `CreateProcessW`, optionally passing an explicit `lpApplicationName`
/// and defaulting `lpCurrentDirectory` to `System32`.
pub fn my_create_process_with_app(app_name: Option<&str>, cmd: &str) -> Option<HANDLE> {
    my_create_process_with_app_and_dir(app_name, cmd, None)
}

/// Pumps pending messages matching `checked_msg` (or all messages when `0`).
pub fn message_loop(checked_msg: u32) {
    unsafe {
        let mut msg: MSG = zeroed();
        while PeekMessageW(&mut msg, null_mut(), checked_msg, checked_msg, PM_REMOVE) != 0 {
            DispatchMessageW(&msg);
        }
    }
}

/// Invokes `ShellExecuteExW`.
pub fn my_shell_execute_ex(
    hwnd: HWND,
    mask: u32,
    verb: Option<&str>,
    file: &str,
    params: Option<&str>,
    dir: Option<&str>,
    show: i32,
) -> Option<HANDLE> {
    let verb_w = verb.filter(|s| !s.is_empty()).map(to_wide);
    let file_w = to_wide(file);
    let params_w = params.filter(|s| !s.is_empty()).map(to_wide);
    let dir_w = dir.filter(|s| !s.is_empty()).map(to_wide);

    unsafe {
        let mut sei: SHELLEXECUTEINFOW = zeroed();
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = mask;
        sei.hwnd = hwnd;
        sei.lpVerb = verb_w.as_ref().map_or(null(), |v| v.as_ptr());
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = params_w.as_ref().map_or(null(), |v| v.as_ptr());
        sei.lpDirectory = dir_w.as_ref().map_or(null(), |v| v.as_ptr());
        sei.nShow = show;
        sei.lpIDList = null_mut();
        if ShellExecuteExW(&mut sei) != 0 {
            Some(sei.hProcess)
        } else {
            None
        }
    }
}

/// Displays a Win32 message box respecting silent default (`flags >> 21`) and RTL flags.
pub fn my_message_box(state: &StubState, text: &str, flags: u32) -> i32 {
    let ef = state.exec_flags_snapshot();
    let silent_default = (flags >> 21) as i32;
    if ef.silent != 0 && silent_default != 0 {
        return silent_default;
    }

    let mut style = flags & 0x001F_FFFF;
    if ef.rtl != 0 {
        style ^= MB_RIGHT | MB_RTLREADING;
    }

    let text_w = to_wide(text);
    let caption = state.caption();
    let caption_w = to_wide(&caption);
    unsafe {
        let mut mbp: MSGBOXPARAMSW = zeroed();
        mbp.cbSize = size_of::<MSGBOXPARAMSW>() as u32;
        mbp.hwndOwner = state.hwnd_parent();
        mbp.hInstance = state.hinstance;
        mbp.lpszText = text_w.as_ptr();
        mbp.lpszCaption = caption_w.as_ptr();
        mbp.dwStyle = style;
        if (style & MB_USERICON) != 0 || !state.hinstance.is_null() {
            mbp.lpszIcon = IDI_ICON2 as usize as *const u16;
        }
        MessageBoxIndirectW(&mbp)
    }
}

/// Dynamically loads `VERSION.dll` from `System32` and reads `(high, low)` version dwords.
pub fn get_dll_version_pair(file: &str, fixed_offset: usize) -> Option<(u32, u32)> {
    let get_size_fp = get_system_proc("VERSION", "GetFileVersionInfoSizeW")?;
    let get_info_fp = get_system_proc("VERSION", "GetFileVersionInfoW")?;
    let query_fp = get_system_proc("VERSION", "VerQueryValueW")?;

    let file_w = to_wide(file);
    let root_w = to_wide("\\");

    unsafe {
        let get_size: unsafe extern "system" fn(*const u16, *mut u32) -> u32 =
            std::mem::transmute(get_size_fp);
        let get_info: unsafe extern "system" fn(*const u16, u32, u32, *mut c_void) -> BOOL =
            std::mem::transmute(get_info_fp);
        let ver_query: unsafe extern "system" fn(
            *const c_void,
            *const u16,
            *mut *mut c_void,
            *mut u32,
        ) -> BOOL = std::mem::transmute(query_fp);

        let mut handle = 0u32;
        let sz = get_size(file_w.as_ptr(), &mut handle);
        if sz == 0 || sz > 4 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; sz as usize];
        if get_info(file_w.as_ptr(), 0, sz, buf.as_mut_ptr() as *mut c_void) == 0 {
            return None;
        }
        let needed_bytes = fixed_offset
            .checked_add(4)?
            .checked_mul(size_of::<u32>())?;
        let mut ffi_ptr: *mut c_void = null_mut();
        let mut ffi_len = 0u32;
        if ver_query(
            buf.as_ptr() as *const c_void,
            root_w.as_ptr(),
            &mut ffi_ptr,
            &mut ffi_len,
        ) == 0
            || ffi_ptr.is_null()
            || (ffi_len as usize) < needed_bytes
        {
            return None;
        }
        let dwords = ffi_ptr as *const u32;
        let high = std::ptr::read_unaligned(dwords.add(2 + fixed_offset));
        let low = std::ptr::read_unaligned(dwords.add(3 + fixed_offset));
        Some((high, low))
    }
}

// Raw COM vtables for `IShellLinkW` and `IPersistFile`.

const CLSID_SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_C000_000000000046);
const IID_ISHELL_LINK_W: GUID = GUID::from_u128(0x000214F9_0000_0000_C000_000000000046);
const IID_IPERSIST_FILE: GUID = GUID::from_u128(0x0000010B_0000_0000_C000_000000000046);

#[repr(C)]
struct IShellLinkW {
    vtbl: *const IShellLinkWVtbl,
}

#[repr(C)]
struct IShellLinkWVtbl {
    query_interface:
        unsafe extern "system" fn(*mut IShellLinkW, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IShellLinkW) -> u32,
    release: unsafe extern "system" fn(*mut IShellLinkW) -> u32,
    get_path: unsafe extern "system" fn(
        *mut IShellLinkW,
        *mut u16,
        i32,
        *mut WIN32_FIND_DATAW,
        u32,
    ) -> HRESULT,
    get_id_list: unsafe extern "system" fn(*mut IShellLinkW, *mut *mut c_void) -> HRESULT,
    set_id_list: unsafe extern "system" fn(*mut IShellLinkW, *const c_void) -> HRESULT,
    get_description: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> HRESULT,
    set_description: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> HRESULT,
    get_working_directory: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> HRESULT,
    set_working_directory: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> HRESULT,
    get_arguments: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> HRESULT,
    set_arguments: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> HRESULT,
    get_hotkey: unsafe extern "system" fn(*mut IShellLinkW, *mut u16) -> HRESULT,
    set_hotkey: unsafe extern "system" fn(*mut IShellLinkW, u16) -> HRESULT,
    get_show_cmd: unsafe extern "system" fn(*mut IShellLinkW, *mut i32) -> HRESULT,
    set_show_cmd: unsafe extern "system" fn(*mut IShellLinkW, i32) -> HRESULT,
    get_icon_location:
        unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32, *mut i32) -> HRESULT,
    set_icon_location: unsafe extern "system" fn(*mut IShellLinkW, *const u16, i32) -> HRESULT,
    set_relative_path: unsafe extern "system" fn(*mut IShellLinkW, *const u16, u32) -> HRESULT,
    resolve: unsafe extern "system" fn(*mut IShellLinkW, HWND, u32) -> HRESULT,
    set_path: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> HRESULT,
}

#[repr(C)]
struct IPersistFile {
    vtbl: *const IPersistFileVtbl,
}

#[repr(C)]
struct IPersistFileVtbl {
    query_interface:
        unsafe extern "system" fn(*mut IPersistFile, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IPersistFile) -> u32,
    release: unsafe extern "system" fn(*mut IPersistFile) -> u32,
    get_class_id: unsafe extern "system" fn(*mut IPersistFile, *mut GUID) -> HRESULT,
    is_dirty: unsafe extern "system" fn(*mut IPersistFile) -> HRESULT,
    load: unsafe extern "system" fn(*mut IPersistFile, *const u16, u32) -> HRESULT,
    save: unsafe extern "system" fn(*mut IPersistFile, *const u16, BOOL) -> HRESULT,
    save_completed: unsafe extern "system" fn(*mut IPersistFile, *const u16) -> HRESULT,
    get_cur_file: unsafe extern "system" fn(*mut IPersistFile, *mut *mut u16) -> HRESULT,
}

/// Parameters for creating a `.lnk` shortcut.
pub struct ShortcutParams<'a> {
    pub link_file: &'a str,
    pub target_file: &'a str,
    pub args: &'a str,
    pub icon_file: &'a str,
    pub icon_index: i32,
    pub show_cmd: i32,
    pub hotkey: u16,
    pub working_dir: Option<&'a str>,
    pub description: &'a str,
}

/// Creates a Windows shell shortcut using `IShellLinkW` + `IPersistFile`.
pub fn create_shortcut(params: &ShortcutParams<'_>) -> HRESULT {
    let link_w = to_wide(params.link_file);
    let target_w = to_wide(params.target_file);
    let args_w = to_wide(params.args);
    let icon_w = to_wide(params.icon_file);
    let desc_w = to_wide(params.description);
    let wd_w = params.working_dir.map(to_wide);

    unsafe {
        let mut psl_raw: *mut c_void = null_mut();
        let mut hr = CoCreateInstance(
            &CLSID_SHELL_LINK,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELL_LINK_W,
            &mut psl_raw,
        );
        if hr < 0 || psl_raw.is_null() {
            return hr;
        }
        let psl = psl_raw as *mut IShellLinkW;
        let vtbl = &*(*psl).vtbl;

        let mut ppf_raw: *mut c_void = null_mut();
        hr = (vtbl.query_interface)(psl, &IID_IPERSIST_FILE, &mut ppf_raw);
        if hr >= 0 && !ppf_raw.is_null() {
            let ppf = ppf_raw as *mut IPersistFile;
            let pf_vtbl = &*(*ppf).vtbl;

            hr = (vtbl.set_path)(psl, target_w.as_ptr());
            if let Some(ref wd) = wd_w {
                let _ = (vtbl.set_working_directory)(psl, wd.as_ptr());
            }
            if params.show_cmd != 0 {
                let _ = (vtbl.set_show_cmd)(psl, params.show_cmd);
            }
            let _ = (vtbl.set_hotkey)(psl, params.hotkey);
            if !params.icon_file.is_empty() {
                let _ = (vtbl.set_icon_location)(psl, icon_w.as_ptr(), params.icon_index);
            }
            let _ = (vtbl.set_arguments)(psl, args_w.as_ptr());
            let _ = (vtbl.set_description)(psl, desc_w.as_ptr());

            if hr >= 0 {
                hr = (pf_vtbl.save)(ppf, link_w.as_ptr(), 1);
            }
            (pf_vtbl.release)(ppf);
        }
        (vtbl.release)(psl);
        hr
    }
}


#[allow(dead_code)]
pub fn send_window_message_w(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    unsafe { windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW(hwnd, msg, wp, lp) }
}
