//! Hardened Win32 runtime helpers for `stub`.
//!
//! Includes:
//! - Non-reentrant `Win32Mutex` (`SRWLOCK`, zero `std::sync::Mutex` poisoning bloat)
//! - Process DLL search-order hardening (`SetDllDirectoryW("")` + `SetDefaultDllDirectories`)
//! - Strict System32-only `load_system_library` and hardened `load_dll_safe`
//! - Protected 3-ACE restricted DACL (`SE_DACL_PROTECTED`, zero `FILE_DELETE_CHILD` for Everyone)
//! - CSPRNG atomic temp file creation (`BCryptGenRandom` + `CREATE_NEW` + `FILE_SHARE_NONE`)
//! - Reparse-point-safe recursive delete (`my_delete` never recurses into NTFS junctions/symlinks)
//! - Canonical path traversal & symlink-escape guard (`validate_extract_path`)
//! - Unbounded registry, environment, and `EnvSetPath` (`PATH` + `WM_SETTINGCHANGE`) helpers
//! - All 47 `KnownFolderId` resolvers + GUID `SHGetKnownFolderPath`
//! - Safe `CreateProcessW` / `COMSPEC` / `ShellExecuteExW` / COM `IShellLinkW` wrappers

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
    GetTempPathW, MoveFileExW, ReadFile, RemoveDirectoryW, SetFileAttributesW,
    SetFileInformationByHandle, SetFilePointerEx, WriteFile, BY_HANDLE_FILE_INFORMATION,
    CREATE_NEW, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_BEGIN, FILE_CURRENT,
    FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, INVALID_FILE_ATTRIBUTES, MOVEFILE_DELAY_UNTIL_REBOOT,
    MOVEFILE_REPLACE_EXISTING, OPEN_EXISTING, SYNCHRONIZE, WIN32_FIND_DATAW,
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
pub const DEL_DIR: u32 = 1 << 0;
pub const DEL_RECURSE: u32 = 1 << 1;
pub const DEL_REBOOT: u32 = 1 << 2;
pub const DEL_SIMPLE: u32 = 1 << 3;

// Registry delete flags
pub const DELREGKEY_ONLYIFNOSUBKEYS: u32 = 0x01;
pub const DELREGKEY_ONLYIFNOVALUES: u32 = 0x02;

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

/// Loads a DLL strictly from `System32` using `LOAD_LIBRARY_SEARCH_SYSTEM32`.
pub fn load_system_library(name: &str) -> HMODULE {
    let mut sys_dir = [0u16; MAX_PATH as usize + 1];
    let cch = unsafe { GetSystemDirectoryW(sys_dir.as_mut_ptr(), MAX_PATH) } as usize;
    if cch == 0 || cch > MAX_PATH as usize {
        return null_mut();
    }
    let mut path = from_wide(&sys_dir[..cch]);
    if !path.ends_with('\\') {
        path.push('\\');
    }
    path.push_str(name);
    path.push_str(".dll");
    let wide = to_wide(&path);
    unsafe {
        let h = LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if !h.is_null() {
            return h;
        }
        if GetLastError() == ERROR_INVALID_PARAMETER {
            return LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
        }
        null_mut()
    }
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

/// Resolves a named export from a system DLL (checking `GetModuleHandleA` first).
pub fn get_system_proc(dll: &str, func: &str) -> Option<*const c_void> {
    let mut func_buf = [0u8; 64];
    let func_ptr = copy_ascii_cstr(func, &mut func_buf)?;
    let hmod = resolve_system_module(dll);
    if hmod.is_null() {
        return None;
    }
    unsafe { GetProcAddress(hmod, func_ptr).map(|f| f as *const c_void) }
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

/// Fills `buf` with cryptographically strong random bytes via `bcrypt!BCryptGenRandom`,
/// falling back strictly to `advapi32!SystemFunction036` (`RtlGenRandom`).
/// Fails closed (`false`) if neither OS CSPRNG is available or succeeds.
pub fn fill_random_bytes(buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    if let Some(fp) = get_system_proc("BCRYPT", "BCryptGenRandom") {
        unsafe {
            let func: unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32 =
                std::mem::transmute(fp);
            if func(
                null_mut(),
                buf.as_mut_ptr(),
                buf.len().min(u32::MAX as usize) as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            ) >= 0
            {
                return true;
            }
        }
    }

    if let Some(fp) = get_system_proc("ADVAPI32", "SystemFunction036") {
        unsafe {
            let func: unsafe extern "system" fn(*mut u8, u32) -> u8 = std::mem::transmute(fp);
            if func(buf.as_mut_ptr(), buf.len().min(u32::MAX as usize) as u32) != 0 {
                return true;
            }
        }
    }

    false
}

/// Returns a random `u64` from [`fill_random_bytes`], or `None` if CSPRNG failed.
pub fn random_u64() -> Option<u64> {
    let mut bytes = [0u8; 8];
    if !fill_random_bytes(&mut bytes) {
        return None;
    }
    Some(u64::from_le_bytes(bytes))
}

/// Returns true if the current user is a member of the Administrators group (`IsUserAnAdmin`).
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

/// Returns `true` if any path segment between `base_dir` and `target_path` (inclusive of target)
/// is an NTFS reparse point (junction/symlink/mount point).
pub fn has_reparse_point_between(base_dir: &str, target_path: &str) -> bool {
    let clean_base = validate_filename_str(base_dir);
    let clean_target = validate_filename_str(target_path);
    if clean_base.is_empty() || clean_target.is_empty() {
        return false;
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
    if rel.is_empty() {
        let w = to_wide(&clean_target);
        let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
        if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Checks every path component after the drive/UNC root (inclusive of the leaf) for reparse points.
pub fn has_reparse_point_in_ancestors(path: &str) -> bool {
    let Some(root_idx) = skip_root_index(path) else {
        return false;
    };
    let mut cur = String::from(&path[..root_idx]);
    for seg in path[root_idx..].split('\\').filter(|s| !s.is_empty()) {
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

/// Opens a file with `FILE_FLAG_OPEN_REPARSE_POINT` and verifies via `GetFileInformationByHandle`
/// that the opened handle is NOT a reparse point (eliminating check-then-open symlink TOCTOU).
pub fn my_open_file_no_reparse(path: &str, desired_access: u32, creation_disposition: u32) -> HANDLE {
    let wide = to_wide(path);
    unsafe {
        let attr = GetFileAttributesW(wide.as_ptr());
        if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return INVALID_HANDLE_VALUE;
        }
        let base_attrs = if attr == INVALID_FILE_ATTRIBUTES {
            0
        } else {
            attr
        };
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
        {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        h
    }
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

/// Schedules a file or directory for move/deletion on reboot and increments reboot flag.
pub fn move_file_on_reboot(existing: &str, new_name: Option<&str>, state: &StubState) {
    let existing_w = to_wide(existing);
    let new_w = new_name.map(to_wide);
    let new_ptr = new_w.as_ref().map_or(null(), |v| v.as_ptr());
    unsafe {
        MoveFileExW(
            existing_w.as_ptr(),
            new_ptr,
            MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING,
        );
    }
    state.add_exec_reboot(1);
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
fn delete_with_ro_attr_handling(file_or_dir: &str, flags: u32) -> bool {
    let is_dir_flag = (flags & DEL_DIR) != 0;
    let wide = to_wide(file_or_dir);
    let open_flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if is_dir_flag {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    let h = unsafe {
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
    if h == INVALID_HANDLE_VALUE {
        return false;
    }

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    let got_info = unsafe { GetFileInformationByHandle(h, &mut info) != 0 };
    if !got_info {
        unsafe {
            CloseHandle(h);
        }
        return false;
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
                h,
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
            h,
            FileDispositionInfo,
            &disp as *const _ as *const c_void,
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        ) != 0
    };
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
                h,
                FileBasicInfo,
                &restore as *const _ as *const c_void,
                size_of::<FILE_BASIC_INFO>() as u32,
            );
        }
    }
    unsafe {
        CloseHandle(h);
    }
    if ok {
        return true;
    }
    // Fallback for filesystems/OS versions rejecting FileDispositionInfo on certain reparse points.
    if is_reparse {
        return unsafe {
            if is_dir_flag {
                RemoveDirectoryW(wide.as_ptr()) != 0
            } else {
                DeleteFileW(wide.as_ptr()) != 0
            }
        };
    }
    false
}

fn try_delete_and_report(state: &StubState, target: &str, is_dir: bool, reboot_flag: u32) {
    let del_flags = if is_dir {
        DEL_DIR | reboot_flag
    } else {
        reboot_flag
    };
    if !delete_with_ro_attr_handling(target, del_flags) {
        if reboot_flag != 0 {
            crate::ui::update_status_ui_str(state, UiStringId::DelOnReboot, Some(target));
            move_file_on_reboot(target, None, state);
        } else {
            state.add_exec_error(1);
        }
    } else {
        let sid = if is_dir {
            UiStringId::RemoveDir
        } else {
            UiStringId::DelFile
        };
        crate::ui::update_status_ui_str(state, sid, Some(target));
    }
}

/// Reparse-point-safe file and recursive directory deletion (`Delete`, `RMDir`, `/r`, `/REBOOTOK`).
///
/// Checks `FILE_ATTRIBUTE_REPARSE_POINT` on both the root path (with trailing `\` stripped) and
/// every enumerated child; reparse points (junctions, symlinks, mount points) are unlinked
/// directly (`RemoveDirectoryW` if directory else `DeleteFileW`) and NEVER recursed into.
/// Never appends a trailing `\` before `RemoveDirectoryW`.
pub fn my_delete(state: &StubState, path: &str, flags: u32) {
    let reboot_flag = flags & DEL_REBOOT;
    let valid_dir = is_valid_instpath(state.ui_flags(), path);

    if (flags & DEL_SIMPLE) != 0 {
        let wide = to_wide(path);
        if unsafe { DeleteFileW(wide.as_ptr()) } == 0 {
            state.add_exec_error(1);
        }
        return;
    }

    // Check ancestor directories (excluding the target itself, which may legitimately be a
    // reparse point we intend to unlink) so we never traverse through a parent junction/symlink.
    let clean_root = strip_trailing_slashes_preserve_root(path);
    let parent = trim_slash_to_end(clean_root).0;
    if !parent.is_empty() && has_reparse_point_in_ancestors(parent) {
        state.add_exec_error(1);
        return;
    }

    // Check root path for reparse point BEFORE any recursion or directory traversal.
    if (flags & DEL_DIR) != 0 {
        let root_w = to_wide(clean_root);
        let root_attr = unsafe { GetFileAttributesW(root_w.as_ptr()) };
        if root_attr != INVALID_FILE_ATTRIBUTES && (root_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            if !valid_dir {
                // Still unlink a symlink/junction directly rather than refusing if parent is valid.
                if (root_attr & FILE_ATTRIBUTE_DIRECTORY) != 0 && skip_root_index(clean_root).is_some()
                {
                    try_delete_and_report(state, clean_root, true, reboot_flag);
                    return;
                }
                state.add_exec_error(1);
                return;
            }
            let is_dir = (root_attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
            try_delete_and_report(state, clean_root, is_dir, reboot_flag);
            return;
        }
    }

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
            let orig = String::from(path);
            let dir_len = trim_slash_to_end(&orig).0.len();
            let mut prefix = orig[..dir_len].to_string();
            if !prefix.is_empty() || orig.starts_with('\\') {
                prefix.push('\\');
            }
            (prefix, orig)
        };

        let search_w = to_wide(&search_pattern);
        let mut fd: WIN32_FIND_DATAW = unsafe { zeroed() };
        let h = unsafe { FindFirstFileW(search_w.as_ptr(), &mut fd) };
        if h != INVALID_HANDLE_VALUE {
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
                            if is_reparse {
                                // Never recurse into junctions / directory symlinks / mount points!
                                try_delete_and_report(state, &full, true, reboot_flag);
                            } else {
                                my_delete(state, &full, flags);
                            }
                        }
                    } else {
                        try_delete_and_report(state, &full, false, reboot_flag);
                    }
                }
                if unsafe { FindNextFileW(h, &mut fd) } == 0 {
                    break;
                }
            }
            unsafe {
                FindClose(h);
            }
        }
    }

    if (flags & DEL_DIR) != 0 {
        if !valid_dir {
            state.add_exec_error(1);
        } else if file_exists(clean_root).is_some() {
            try_delete_and_report(state, clean_root, true, reboot_flag);
        }
    }
}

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

/// Unbounded two-pass registry raw value query (`(reg_type, bytes)`).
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
    let len = (cb as usize).min(MAX_REG_VALUE_BYTES);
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
    if ec2 != ERROR_SUCCESS {
        return Err(ec2);
    }
    buf.truncate((cb2 as usize).min(buf.len()));
    Ok((reg_type, buf))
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
            5000,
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
        _ => String::new(),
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
pub fn quote_cmdline_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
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

fn system32_dir_path() -> String {
    let mut sys_dir = [0u16; MAX_PATH as usize + 1];
    let cch = unsafe { GetSystemDirectoryW(sys_dir.as_mut_ptr(), MAX_PATH) } as usize;
    if cch > 0 && cch <= MAX_PATH as usize {
        return from_wide(&sys_dir[..cch]);
    }
    r"C:\Windows\System32".to_string()
}

/// Resolves an unquoted command line prefix to an existing file path so `CreateProcessW`
/// receives an explicit `lpApplicationName` (defeating unquoted-space search hijacking).
fn resolve_unquoted_app_name(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('"') {
        return None;
    }
    let first_tok = trimmed.split_whitespace().next()?;
    if first_tok.eq_ignore_ascii_case("cmd") || first_tok.eq_ignore_ascii_case("cmd.exe") {
        return Some(trusted_comspec_path());
    }
    if skip_root_index(trimmed).is_none() {
        return None;
    }
    if file_exists(trimmed).is_some() {
        return Some(trimmed.to_string());
    }
    let bytes = trimmed.as_bytes();
    for i in (1..bytes.len()).rev() {
        if bytes[i].is_ascii_whitespace() {
            let cand = trimmed[..i].trim();
            if !cand.is_empty() && file_exists(cand).is_some() {
                return Some(cand.to_string());
            }
        }
    }
    None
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
        Some(a) if a.eq_ignore_ascii_case("cmd") || a.eq_ignore_ascii_case("cmd.exe") => {
            Some(trusted_comspec_path())
        }
        Some(a) => Some(a.to_string()),
        None => match extract_quoted_app_name(cmd) {
            Some(a) if a.eq_ignore_ascii_case("cmd") || a.eq_ignore_ascii_case("cmd.exe") => {
                Some(trusted_comspec_path())
            }
            Some(a) => Some(a.to_string()),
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

/// Applies the protected restricted DACL to an existing non-reparse directory via `SetSecurityInfo`.
fn apply_restricted_dacl_to_existing_dir(path: &str) -> bool {
    let wide = to_wide(path);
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
    let ok = if is_plain_dir {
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
pub fn create_directories_recursive(path: &str, restrict_final_acl: bool) -> bool {
    let Some(root_idx) = skip_root_index(path) else {
        return false;
    };
    let mut had_error = false;
    let is_admin = if restrict_final_acl {
        user_is_admin_grp_member()
    } else {
        false
    };

    let bytes = path.as_bytes();
    let mut pos = root_idx;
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
        let want_restricted = is_final && restrict_final_acl && is_admin;
        let ec = if want_restricted {
            create_restricted_directory(sub_path)
        } else {
            create_normal_directory(sub_path)
        };

        if ec != ERROR_SUCCESS {
            if ec != ERROR_ALREADY_EXISTS {
                had_error = true;
            } else if want_restricted {
                if !apply_restricted_dacl_to_existing_dir(sub_path) {
                    had_error = true;
                }
            } else {
                let w = to_wide(sub_path);
                let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
                if attr == INVALID_FILE_ATTRIBUTES
                    || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0
                    || (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    had_error = true;
                }
            }
        }

        if is_final {
            break;
        }
        pos = sub_end + 1;
        if pos > bytes.len() {
            break;
        }
    }
    had_error
}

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

/// Helper to send a message with optional WPARAM/LPARAM wide string buffers.
#[allow(dead_code)]
pub fn send_window_message_w(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    unsafe { windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW(hwnd, msg, wp, lp) }
}
