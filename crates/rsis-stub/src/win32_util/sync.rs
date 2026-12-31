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

/// Detected Windows OS version information (`RtlGetVersion` preferred, fallback `GetVersionExW`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OsInfo {
    pub wv_build: u32,
    pub wv_prod: u8,
    pub wv_sp: u8,
    pub wv_min: u8,
    pub wv_maj: u8,
}

/// Lightweight non-reentrant Win32 `SRWLOCK` mutex without `std::sync::Mutex` poisoning bloat.
///
/// In test builds, tracks the owning thread ID to panic immediately on accidental same-thread
/// re-entrancy instead of deadlocking.
pub struct Win32Mutex<T> {
    lock: UnsafeCell<SRWLOCK>,
    data: UnsafeCell<T>,
    #[cfg(test)]
    owner_tid: AtomicU32,
}

// SAFETY: Access to `data` is serialized exclusively by the Win32 `SRWLOCK`.
unsafe impl<T: Send> Send for Win32Mutex<T> {}
unsafe impl<T: Send> Sync for Win32Mutex<T> {}

/// RAII lock guard for [`Win32Mutex`].
pub struct Win32MutexGuard<'a, T> {
    mutex: &'a Win32Mutex<T>,
}

impl<T> Win32Mutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            lock: UnsafeCell::new(SRWLOCK_INIT),
            data: UnsafeCell::new(value),
            #[cfg(test)]
            owner_tid: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn lock(&self) -> Win32MutexGuard<'_, T> {
        #[cfg(test)]
        let tid = unsafe { GetCurrentThreadId() };
        #[cfg(test)]
        assert_ne!(
            self.owner_tid.load(Ordering::Acquire),
            tid,
            "re-entrant Win32Mutex::lock() on same thread"
        );
        unsafe {
            AcquireSRWLockExclusive(self.lock.get());
        }
        #[cfg(test)]
        self.owner_tid.store(tid, Ordering::Release);
        Win32MutexGuard { mutex: self }
    }

    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

impl<T> Deref for Win32MutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for Win32MutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for Win32MutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(test)]
        self.mutex.owner_tid.store(0, Ordering::Release);
        unsafe {
            ReleaseSRWLockExclusive(self.mutex.lock.get());
        }
    }
}

// Private registry SAM view markers
pub const KEY_FORCEVIEW: u32 = KEY_CREATE_LINK;
pub const KEY_ALTERVIEW: u32 = SYNCHRONIZE;
pub const KEY_FROMSCRIPT: u32 = KEY_FORCEVIEW | KEY_ALTERVIEW;
pub const RSIS_REGSAM_PRIVATEMASK: u32 = KEY_FROMSCRIPT;

#[cfg(target_pointer_width = "32")]
const OSINFO_PROD_WOW64FLAG: u8 = 0x80;

/// `SE_DACL_PROTECTED` security descriptor control flag (`0x1000`).
pub(crate) const SE_DACL_PROTECTED_FLAG: u16 = 0x1000;

/// Protected 3-ACE restricted DACL for admin temp/uninstaller directories and temp files:
/// - `NT AUTHORITY\SYSTEM` (`S-1-5-18`) = `GENERIC_ALL` (`0x1000_0000`)
/// - `BUILTIN\Administrators` (`S-1-5-32-544`) = `GENERIC_ALL` (`0x1000_0000`)
/// - `WORLD\Everyone` (`S-1-1-0`) = `0x0012_00A9` (read + exec only; ZERO `FILE_DELETE_CHILD` / write)
pub(crate) const G_RESTRICTED_ACL: [u32; 18] = [
    // ACL header: AclRevision=2, Sbz1=0, AclSize=72 (0x0048), AceCount=3, Sbz2=0
    0x0048_0002,
    0x0000_0003,
    // ACE 1: NT AUTHORITY\SYSTEM (S-1-5-18), OI|CI, AceSize=20 (0x0014), GENERIC_ALL
    0x0014_0300,
    0x1000_0000,
    0x0000_0101,
    0x0500_0000,
    0x0000_0012,
    // ACE 2: BUILTIN\Administrators (S-1-5-32-544), OI|CI, AceSize=24 (0x0018), GENERIC_ALL
    0x0018_0300,
    0x1000_0000,
    0x0000_0201,
    0x0500_0000,
    0x0000_0020,
    0x0000_0220,
    // ACE 3: WORLD\Everyone (S-1-1-0), OI|CI, AceSize=20 (0x0014), RX (no FILE_DELETE_CHILD/write)
    0x0014_0300,
    0x0012_00A9,
    0x0000_0101,
    0x0100_0000,
    0x0000_0000,
];

/// Builds a protected `SECURITY_DESCRIPTOR` (`SE_DACL_PRESENT | SE_DACL_PROTECTED`, `0x1004`)
/// backed by [`G_RESTRICTED_ACL`] with `Owner` and `Group` left `null_mut()`.
pub(crate) fn restricted_security_descriptor() -> SECURITY_DESCRIPTOR {
    SECURITY_DESCRIPTOR {
        Revision: 1,
        Sbz1: 0,
        Control: SE_DACL_PRESENT | SE_DACL_PROTECTED_FLAG,
        Owner: null_mut(),
        Group: null_mut(),
        Sacl: null_mut(),
        Dacl: G_RESTRICTED_ACL.as_ptr() as *mut ACL,
    }
}

fn copy_ascii_cstr(s: &str, buf: &mut [u8; 64]) -> Option<*const u8> {
    let b = s.as_bytes();
    if b.len() >= buf.len() {
        return None;
    }
    buf[..b.len()].copy_from_slice(b);
    buf[b.len()] = 0;
    Some(buf.as_ptr())
}

/// Resolves an export strictly from already-loaded `kernel32.dll` (never loads any DLL).
pub(crate) fn get_kernel32_proc(func: &str) -> Option<*const c_void> {
    const KERNEL32_W: [u16; 13] = [
        b'k' as u16,
        b'e' as u16,
        b'r' as u16,
        b'n' as u16,
        b'e' as u16,
        b'l' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let mut func_buf = [0u8; 64];
    let func_ptr = copy_ascii_cstr(func, &mut func_buf)?;
    unsafe {
        let hmod = GetModuleHandleW(KERNEL32_W.as_ptr());
        if hmod.is_null() {
            return None;
        }
        GetProcAddress(hmod, func_ptr).map(|f| f as *const c_void)
    }
}

/// Hardens the process DLL search order immediately on startup:
/// 1. Calls `kernel32!SetDllDirectoryW(L"")` to remove CWD from the search path.
/// 2. Calls `kernel32!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`.
pub fn harden_dll_search_order() -> bool {
    if let Some(fp) = get_kernel32_proc("SetDllDirectoryW") {
        unsafe {
            let set_dll_dir: unsafe extern "system" fn(*const u16) -> BOOL =
                std::mem::transmute(fp);
            let empty = [0u16; 1];
            let _ = set_dll_dir(empty.as_ptr());
        }
    }
    if let Some(fp) = get_kernel32_proc("SetDefaultDllDirectories") {
        unsafe {
            let set_default: unsafe extern "system" fn(u32) -> BOOL = std::mem::transmute(fp);
            if set_default(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 {
                return true;
            }
        }
    }
    false
}

/// Initializes `OsInfo` via `ntdll!RtlGetVersion` (accurate on Win10/11 without manifest lies),
/// falling back to `GetVersionExW`, plus `IsWow64Process` on 32-bit targets.
pub fn init_os_info() -> OsInfo {
    unsafe {
        let mut ovi: OSVERSIONINFOEXW = zeroed();
        ovi.dwOSVersionInfoSize = size_of::<OSVERSIONINFOEXW>() as u32;

        let mut got_version = false;
        if let Some(fp) = get_system_proc("NTDLL", "RtlGetVersion") {
            let rtl_get_ver: unsafe extern "system" fn(*mut OSVERSIONINFOEXW) -> i32 =
                std::mem::transmute(fp);
            if rtl_get_ver(&mut ovi) == 0 {
                got_version = true;
            }
        }
        if !got_version {
            let _ = GetVersionExW(&mut ovi as *mut OSVERSIONINFOEXW as *mut _);
        }

        let mut build = ovi.dwBuildNumber;
        if cfg!(target_pointer_width = "32") && ovi.dwMajorVersion < 10 {
            build &= 0xFFFF;
        }
        #[allow(unused_mut)]
        let mut prod = ovi.wProductType;

        #[cfg(target_pointer_width = "32")]
        {
            if let Some(fp) = get_kernel32_proc("IsWow64Process") {
                let is_wow64_proc: unsafe extern "system" fn(HANDLE, *mut BOOL) -> BOOL =
                    std::mem::transmute(fp);
                let mut wow64: BOOL = 0;
                if is_wow64_proc(GetCurrentProcess(), &mut wow64) != 0 && wow64 != 0 {
                    prod |= OSINFO_PROD_WOW64FLAG;
                }
            }
        }

        OsInfo {
            wv_build: build,
            wv_prod: prod,
            wv_sp: ovi.wServicePackMajor as u8,
            wv_min: ovi.dwMinorVersion as u8,
            wv_maj: ovi.dwMajorVersion as u8,
        }
    }
}

#[inline]
pub fn is_wow64(osi: &OsInfo) -> bool {
    if cfg!(target_pointer_width = "64") {
        false
    } else {
        (osi.wv_prod as i8) < 0
    }
}

#[inline]
pub fn system_supports_alt_reg_view(osi: &OsInfo) -> bool {
    cfg!(target_pointer_width = "64") || is_wow64(osi)
}

#[inline]
pub const fn alt_view_regsam() -> u32 {
    if cfg!(target_pointer_width = "64") {
        KEY_WOW64_32KEY
    } else {
        KEY_WOW64_64KEY
    }
}

/// Loads a DLL strictly from `System32` using `LOAD_LIBRARY_SEARCH_SYSTEM32` (delegated to `rsis_win32_sec`).
pub fn load_system_library(name: &str) -> HMODULE {
    rsis_win32_sec::load_system_dll(name) as HMODULE
}

/// Safely loads a registration DLL with search-order hardening (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
///
/// Rejects relative paths (preventing CWD/PATH DLL hijacking). For absolute paths (`X:\...`,
/// `\\host\share\...`, or `\\?\...`), uses
/// `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`, falling back to
/// `LOAD_WITH_ALTERED_SEARCH_PATH` only on `ERROR_INVALID_PARAMETER` (pre-KB2533623 Windows).
pub fn load_dll_safe(dll_path: &str) -> HMODULE {
    let is_abs = skip_root_index(dll_path).is_some() || dll_path.starts_with(r"\\?\");
    if !is_abs || dll_path.contains('\0') {
        return null_mut();
    }
    let dll_w = to_wide(dll_path);
    unsafe {
        let h = LoadLibraryExW(
            dll_w.as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if !h.is_null() {
            return h;
        }
        if GetLastError() == ERROR_INVALID_PARAMETER {
            return LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
        }
        null_mut()
    }
}

fn resolve_system_module(dll: &str) -> HMODULE {
    let mut dll_buf = [0u8; 64];
    let Some(dll_ptr) = copy_ascii_cstr(dll, &mut dll_buf) else {
        return null_mut();
    };
    unsafe {
        let hmod = GetModuleHandleA(dll_ptr);
        if !hmod.is_null() {
            return hmod;
        }
    }
    load_system_library(dll)
}

/// Resolves a named export from a system DLL (delegated to `rsis_win32_sec`).
pub fn get_system_proc(dll: &str, func: &str) -> Option<*const c_void> {
    rsis_win32_sec::get_system_proc(dll, func)
}

/// Resolves an export by ordinal from a system DLL.
pub fn get_system_proc_ordinal(dll: &str, ordinal: u16) -> Option<*const c_void> {
    let hmod = resolve_system_module(dll);
    if hmod.is_null() {
        return None;
    }
    unsafe { GetProcAddress(hmod, ordinal as usize as *const u8).map(|f| f as *const c_void) }
}

/// Preloads legacy Windows system DLLs when `SetDefaultDllDirectories` is unavailable.
pub fn preload_security_dlls() {
    for dll in [
        "UXTHEME",
        "USERENV",
        "SETUPAPI",
        "APPHELP",
        "PROPSYS",
        "DWMAPI",
        "CRYPTBASE",
        "OLEACC",
        "CLBCATQ",
        "NTMARTA",
        "VERSION",
    ] {
        let _ = load_system_library(dll);
    }
}

/// Queries the temp directory path, preferring `kernel32!GetTempPath2W` (Win10/11 SYSTEM-safe)
/// and falling back cleanly to `GetTempPathW`.
pub fn get_temp_path_secure(buf: &mut [u16]) -> u32 {
    if let Some(fp) = get_kernel32_proc("GetTempPath2W") {
        unsafe {
            let func: unsafe extern "system" fn(u32, *mut u16) -> u32 = std::mem::transmute(fp);
            let n = func(buf.len() as u32, buf.as_mut_ptr());
            if n > 0 {
                return n;
            }
        }
    }
    unsafe { GetTempPathW(buf.len() as u32, buf.as_mut_ptr()) }
}

/// Fills `buf` with cryptographically strong random bytes (delegated to `rsis_win32_sec`).
#[allow(dead_code)]
pub fn fill_random_bytes(buf: &mut [u8]) -> bool {
    rsis_win32_sec::fill_random_bytes(buf).is_ok()
}

/// Returns a random `u64` from [`fill_random_bytes`], or `None` if CSPRNG failed.
pub fn random_u64() -> Option<u64> {
    rsis_win32_sec::random_u64()
}
