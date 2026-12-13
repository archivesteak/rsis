//! Win32 runtime helpers ported from `ref/nsis/Source/exehead/util.c` and `Main.c`.

use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ops::{Deref, DerefMut};
use std::ptr::{null, null_mut};
#[cfg(test)]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicU64, Ordering};

use rsis::format::{
    CH_FLAGS_NO_ROOT_DIR, DELREGKEY_ONLYIFNOSUBKEYS, DELREGKEY_ONLYIFNOVALUES, DEL_DIR, DEL_REBOOT,
    DEL_RECURSE, DEL_SIMPLE, LANG_DELETEFILE, LANG_DELETEONREBOOT, LANG_REMOVEDIR, NSIS_MAX_STRLEN,
    OsInfo, REGROOTVIEW32, REGROOTVIEW64,
};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, BOOL, ERROR_ALREADY_EXISTS, ERROR_CAN_NOT_COMPLETE,
    ERROR_FILE_EXISTS, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_ITEMS,
    ERROR_SUCCESS, FILETIME, GENERIC_WRITE, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE, MAX_PATH,
    S_OK, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    ACL, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SE_DACL_PRESENT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, DeleteFileW, FindClose, FindFirstFileW, FindNextFileW,
    GetFileAttributesW, GetTempPathW, MoveFileExW, ReadFile, RemoveDirectoryW, SetFileAttributesW,
    SetFilePointer, WriteFile, CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BEGIN, FILE_CURRENT,
    FILE_SHARE_READ, INVALID_FILE_ATTRIBUTES, MOVEFILE_DELAY_UNTIL_REBOOT,
    MOVEFILE_REPLACE_EXISTING, SYNCHRONIZE, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoTaskMemFree, IIDFromString, CLSCTX_INPROC_SERVER,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleA, GetModuleHandleW, GetProcAddress, LoadLibraryExW,
    LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_LIBRARY_SEARCH_USER_DIRS, LOAD_WITH_ALTERED_SEARCH_PATH,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegEnumKeyW, RegEnumValueW, RegOpenKeyExW,
    RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_CREATE_LINK, KEY_ENUMERATE_SUB_KEYS,
    KEY_QUERY_VALUE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemDirectoryW, GetSystemTimeAsFileTime, GetTickCount, GetVersionExW, OSVERSIONINFOEXW,
};
use windows_sys::Win32::System::Threading::{
    AcquireSRWLockExclusive, CreateProcessW, GetCurrentProcessId, GetCurrentThreadId,
    GetExitCodeProcess, ReleaseSRWLockExclusive, WaitForSingleObject, CREATE_DEFAULT_ERROR_MODE,
    PROCESS_INFORMATION, SRWLOCK, SRWLOCK_INIT, STARTUPINFOW,
};
#[cfg(target_pointer_width = "32")]
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::Shell::{
    SHGetFolderPathW, SHGetPathFromIDListW, ShellExecuteExW, SHELLEXECUTEINFOW,
    SHGFP_TYPE_CURRENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MessageBoxIndirectW, PeekMessageW, MB_RIGHT, MB_RTLREADING, MB_USERICON,
    MSG, MSGBOXPARAMSW, PM_REMOVE, WM_PAINT,
};

use crate::resource_ids::IDI_ICON2;
use crate::state::StubState;
use crate::tchar::{
    add_trailing_slash, from_wide, from_wide_ptr, push_u64_hex_upper_fixed, skip_root_index,
    to_wide, trim_slash_to_end, validate_filename_str,
};

/// Lightweight non-reentrant Win32 `SRWLOCK` mutex without `std::sync::Mutex` poisoning bloat.
///
/// In test builds, tracks the owning thread ID to panic immediately on accidental same-thread
/// re-entrancy instead of hanging.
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
        // SAFETY: Exclusive SRWLOCK is held by this guard.
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for Win32MutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Exclusive SRWLOCK is held by this guard.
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

// Private registry SAM markers matching `util.h` lines 61-64
pub const KEY_FORCEVIEW: u32 = KEY_CREATE_LINK;
pub const KEY_ALTERVIEW: u32 = SYNCHRONIZE;
pub const KEY_FROMSCRIPT: u32 = KEY_FORCEVIEW | KEY_ALTERVIEW;
pub const NSIS_REGSAM_PRIVATEMASK: u32 = KEY_FROMSCRIPT;

#[cfg(target_pointer_width = "32")]
const NSIS_OSINFO_PROD_WOW64FLAG: u8 = 0x80;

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
    let mut func_c = func.as_bytes().to_vec();
    func_c.push(0);
    unsafe {
        let hmod = GetModuleHandleW(KERNEL32_W.as_ptr());
        if hmod.is_null() {
            return None;
        }
        GetProcAddress(hmod, func_c.as_ptr()).map(|f| f as *const c_void)
    }
}

/// Hardens the process DLL search order immediately on startup:
/// 1. Calls `kernel32!SetDllDirectoryW(L"")` to remove CWD from the search path.
/// 2. Calls `kernel32!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS)`.
///
/// Returns `true` if `SetDefaultDllDirectories` succeeded (allowing the legacy 11-DLL preload loop
/// to be skipped).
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
            if set_default(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS) != 0 {
                return true;
            }
        }
    }
    false
}

/// Initializes `OsInfo` matching `Main.c` lines 102-196 (using `kernel32!IsWow64Process` on x86
/// instead of loading `SHLWAPI` ordinal 437).
pub fn init_os_info() -> OsInfo {
    unsafe {
        let mut ovi: OSVERSIONINFOEXW = zeroed();
        ovi.dwOSVersionInfoSize = size_of::<OSVERSIONINFOEXW>() as u32;
        let _ = GetVersionExW(&mut ovi as *mut OSVERSIONINFOEXW as *mut _);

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
                    prod |= NSIS_OSINFO_PROD_WOW64FLAG;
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

/// Loads a DLL strictly from `System32` (`LoadSystemLibrary` in `util.c`).
///
/// Returns `null_mut()` if `GetSystemDirectoryW` fails or exceeds `MAX_PATH`, and prefers
/// `LOAD_LIBRARY_SEARCH_SYSTEM32` (falling back to `LOAD_WITH_ALTERED_SEARCH_PATH` only on
/// `ERROR_INVALID_PARAMETER` for unpatched pre-KB2533623 systems).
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

/// Resolves a named export from a system DLL (checking `GetModuleHandleA` first).
pub fn get_system_proc(dll: &str, func: &str) -> Option<*const c_void> {
    let mut dll_c = dll.as_bytes().to_vec();
    dll_c.push(0);
    let mut func_c = func.as_bytes().to_vec();
    func_c.push(0);
    unsafe {
        let mut hmod = GetModuleHandleA(dll_c.as_ptr());
        if hmod.is_null() {
            hmod = load_system_library(dll);
        }
        if hmod.is_null() {
            return None;
        }
        GetProcAddress(hmod, func_c.as_ptr()).map(|f| f as *const c_void)
    }
}

/// Resolves an export by ordinal from a system DLL.
pub fn get_system_proc_ordinal(dll: &str, ordinal: u16) -> Option<*const c_void> {
    let mut dll_c = dll.as_bytes().to_vec();
    dll_c.push(0);
    unsafe {
        let mut hmod = GetModuleHandleA(dll_c.as_ptr());
        if hmod.is_null() {
            hmod = load_system_library(dll);
        }
        if hmod.is_null() {
            return None;
        }
        GetProcAddress(hmod, ordinal as usize as *const u8).map(|f| f as *const c_void)
    }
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
/// falling back to `advapi32!SystemFunction036` (`RtlGenRandom`) and a SplitMix64 entropy mix.
pub fn fill_random_bytes(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }

    // 1. Preferred: bcrypt!BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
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
                return;
            }
        }
    }

    // 2. Fallback: advapi32!SystemFunction036 (RtlGenRandom)
    if let Some(fp) = get_system_proc("ADVAPI32", "SystemFunction036") {
        unsafe {
            let func: unsafe extern "system" fn(*mut u8, u32) -> u8 = std::mem::transmute(fp);
            if func(buf.as_mut_ptr(), buf.len().min(u32::MAX as usize) as u32) != 0 {
                return;
            }
        }
    }

    // 3. Last-resort entropy fallback (SplitMix64 seeded with OS time, PID, TID, stack ptr, counter)
    static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
    let mut ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (pid, tid, tick) = unsafe {
        GetSystemTimeAsFileTime(&mut ft);
        (GetCurrentProcessId(), GetCurrentThreadId(), GetTickCount())
    };
    let ft64 = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    let ctr = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stack_addr = (&ft as *const FILETIME) as usize as u64;
    let mut state = ft64
        ^ ((pid as u64) << 32)
        ^ (tid as u64)
        ^ ((tick as u64).rotate_left(17))
        ^ stack_addr
        ^ ctr.wrapping_mul(0xBF58_476D_1CE4_E5B9);

    for chunk in buf.chunks_mut(8) {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

/// Returns a random `u64` from [`fill_random_bytes`].
pub fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    fill_random_bytes(&mut bytes);
    u64::from_le_bytes(bytes)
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

/// Creates a directory with a protected restricted DACL (`CreateRestrictedDirectory`).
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

/// Creates a directory with default security descriptor (`CreateNormalDirectory`).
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

/// Exact port of `util.c::file_exists`.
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

/// Clears `FILE_ATTRIBUTE_READONLY` only when actually set (`util.c::remove_ro_attr`).
pub fn remove_ro_attr(path: &str) -> u32 {
    let wide = to_wide(path);
    unsafe {
        let attr = GetFileAttributesW(wide.as_ptr());
        if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY) != 0 {
            SetFileAttributesW(wide.as_ptr(), attr & !FILE_ATTRIBUTE_READONLY);
        }
        attr
    }
}

/// Exact port of `util.c::myOpenFile`.
pub fn my_open_file(path: &str, desired_access: u32, creation_disposition: u32) -> HANDLE {
    let wide = to_wide(path);
    unsafe {
        let attr = GetFileAttributesW(wide.as_ptr());
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ,
            null(),
            creation_disposition,
            if attr == INVALID_FILE_ATTRIBUTES {
                0
            } else {
                attr
            },
            null_mut(),
        )
    }
}

/// Exact port of `util.c::myReadFile`.
pub fn my_read_file(h: HANDLE, buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let mut read = 0u32;
    let ok = unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut read, null_mut()) };
    ok != 0 && read == buf.len() as u32
}

/// Exact port of `util.c::myWriteFile`.
pub fn my_write_file(h: HANDLE, buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let mut written = 0u32;
    let ok = unsafe { WriteFile(h, buf.as_ptr(), buf.len() as u32, &mut written, null_mut()) };
    ok != 0 && written == buf.len() as u32
}

/// Exact port of `util.c::UTF16LEBOM`: skips BOM on read, writes BOM to empty file on write.
/// Returns `Ok(true)` if BOM handled, `Ok(false)` if not at offset 0 or no BOM, `Err(())` on write failure.
pub fn utf16le_bom(h: HANDLE, for_write: bool) -> Result<bool, ()> {
    unsafe {
        let orgpos = SetFilePointer(h, 0, null_mut(), FILE_CURRENT);
        if orgpos == 0 {
            let mut bom = [0u8; 2];
            if my_read_file(h, &mut bom) && u16::from_le_bytes(bom) == 0xFEFF {
                return Ok(true);
            } else if for_write && SetFilePointer(h, 0, null_mut(), FILE_CURRENT) == 0 {
                return if my_write_file(h, &[0xFF, 0xFE]) {
                    Ok(true)
                } else {
                    Err(())
                };
            }
            SetFilePointer(h, 0, null_mut(), FILE_BEGIN);
        }
        Ok(false)
    }
}

/// Atomically creates a CSPRNG-named temporary file in `dir` with `CREATE_NEW` and
/// `FILE_SHARE_NONE` (`0`), applying the protected restricted DACL when running elevated.
/// Returns `(full_path, open_handle)` with zero TOCTOU window.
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
        let mut path = String::with_capacity(base.len() + 22);
        path.push_str(&base);
        path.push_str("ns");
        push_u64_hex_upper_fixed(&mut path, random_u64());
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

/// Exact port of `util.c::MoveFileOnReboot`.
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

/// Exact port of `util.c::is_valid_instpath`.
pub fn is_valid_instpath(ch_flags: u32, path: &str) -> bool {
    let root_idx = match crate::tchar::skip_root_index(path) {
        Some(idx) => idx,
        None => return false,
    };

    let (root_prefix, rest) = path.split_at(root_idx);
    let validated_rest = validate_filename_str(rest);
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
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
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

fn delete_with_ro_attr_handling(file_or_dir: &str, flags: u32) -> bool {
    let attr = remove_ro_attr(file_or_dir);
    if attr != INVALID_FILE_ATTRIBUTES {
        let wide = to_wide(file_or_dir);
        let ok = unsafe {
            if (flags & DEL_DIR) != 0 {
                RemoveDirectoryW(wide.as_ptr()) != 0
            } else {
                DeleteFileW(wide.as_ptr()) != 0
            }
        };
        if ok {
            return true;
        }
        if (flags & DEL_REBOOT) == 0 && (attr & FILE_ATTRIBUTE_READONLY) != 0 {
            unsafe {
                SetFileAttributesW(wide.as_ptr(), attr);
            }
        }
    }
    false
}

/// Reparse-point-safe port of `util.c::myDelete` (`Delete`, `RMDir`, `/r`, `/REBOOTOK`, `DEL_SIMPLE`).
///
/// Checks `FILE_ATTRIBUTE_REPARSE_POINT` on both the root path (with trailing `\` stripped) and
/// every enumerated child; reparse points (junctions, symlinks, mount points) are unlinked
/// directly (`RemoveDirectoryW` if directory else `DeleteFileW`) and NEVER recursed into.
/// Never appends a trailing `\` before `RemoveDirectoryW`.
pub fn my_delete(state: &StubState, path: &str, flags: u32) {
    let reboot_flag = flags & DEL_REBOOT;
    let valid_dir = is_valid_instpath(state.header_flags(), path);

    if (flags & DEL_SIMPLE) != 0 {
        let wide = to_wide(path);
        if unsafe { DeleteFileW(wide.as_ptr()) } == 0 {
            state.add_exec_error(1);
        }
        return;
    }

    let clean_root = strip_trailing_slashes_preserve_root(path);

    // Check root path for reparse point BEFORE any recursion or directory traversal.
    if (flags & DEL_DIR) != 0 {
        let root_w = to_wide(clean_root);
        let root_attr = unsafe { GetFileAttributesW(root_w.as_ptr()) };
        if root_attr != INVALID_FILE_ATTRIBUTES && (root_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            if !valid_dir {
                state.add_exec_error(1);
                return;
            }
            let is_dir = (root_attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let del_flags = if is_dir {
                DEL_DIR | reboot_flag
            } else {
                reboot_flag
            };
            if !delete_with_ro_attr_handling(clean_root, del_flags) {
                if reboot_flag != 0 {
                    crate::ui::update_status_text(state, LANG_DELETEONREBOOT, Some(clean_root));
                    move_file_on_reboot(clean_root, None, state);
                } else {
                    state.add_exec_error(1);
                }
            } else {
                let lang = if is_dir {
                    LANG_REMOVEDIR
                } else {
                    LANG_DELETEFILE
                };
                crate::ui::update_status_text(state, lang, Some(clean_root));
            }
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
                    if is_reparse {
                        // Never recurse into junctions / directory symlinks / mount points!
                        if is_dir {
                            if (flags & (DEL_DIR | DEL_RECURSE)) == (DEL_DIR | DEL_RECURSE) {
                                if !delete_with_ro_attr_handling(&full, DEL_DIR | reboot_flag) {
                                    if reboot_flag != 0 {
                                        crate::ui::update_status_text(
                                            state,
                                            LANG_DELETEONREBOOT,
                                            Some(&full),
                                        );
                                        move_file_on_reboot(&full, None, state);
                                    } else {
                                        state.add_exec_error(1);
                                    }
                                } else {
                                    crate::ui::update_status_text(
                                        state,
                                        LANG_REMOVEDIR,
                                        Some(&full),
                                    );
                                }
                            }
                        } else if !delete_with_ro_attr_handling(&full, reboot_flag) {
                            if reboot_flag != 0 {
                                crate::ui::update_status_text(
                                    state,
                                    LANG_DELETEONREBOOT,
                                    Some(&full),
                                );
                                move_file_on_reboot(&full, None, state);
                            } else {
                                state.add_exec_error(1);
                            }
                        } else {
                            crate::ui::update_status_text(state, LANG_DELETEFILE, Some(&full));
                        }
                    } else if is_dir {
                        if (flags & (DEL_DIR | DEL_RECURSE)) == (DEL_DIR | DEL_RECURSE) {
                            my_delete(state, &full, flags);
                        }
                    } else if !delete_with_ro_attr_handling(&full, reboot_flag) {
                        if reboot_flag != 0 {
                            crate::ui::update_status_text(state, LANG_DELETEONREBOOT, Some(&full));
                            move_file_on_reboot(&full, None, state);
                        } else {
                            state.add_exec_error(1);
                        }
                    } else {
                        crate::ui::update_status_text(state, LANG_DELETEFILE, Some(&full));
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
            // Never append a trailing `\` before RemoveDirectoryW.
            if !delete_with_ro_attr_handling(clean_root, DEL_DIR | reboot_flag) {
                if reboot_flag != 0 {
                    crate::ui::update_status_text(state, LANG_DELETEONREBOOT, Some(clean_root));
                    move_file_on_reboot(clean_root, None, state);
                } else {
                    state.add_exec_error(1);
                }
            } else {
                crate::ui::update_status_text(state, LANG_REMOVEDIR, Some(clean_root));
            }
        }
    }
}

/// Exact port of `util.c::GetRegKeyAndSAM`.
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

    let cleaned_sam = sam & !NSIS_REGSAM_PRIVATEMASK;
    if (incompat_sam_view & cleaned_sam) != 0 {
        None
    } else {
        Some((hkey, cleaned_sam))
    }
}

/// Converts NSIS rootkey operand (including `HKSHCTX` / `HKSHCTX32` / `HKSHCTX64` / `HKSHCTXANY`)
/// to an `HKEY` matching `exec.c::GetRegRootKey`.
///
/// Sign-extends negative predefined 32-bit `HKEY_*` handles (`0x80000000..`) to 64-bit
/// (`0xFFFFFFFF80000000..`) on 64-bit targets via `(root_key as isize) as HKEY`.
pub fn get_reg_root_key(root_key: i32, all_user_var: i32) -> HKEY {
    if root_key < 0 {
        (root_key as isize) as HKEY
    } else {
        let base = HKEY_CURRENT_USER as usize;
        base.wrapping_add(root_key as usize)
            .wrapping_add(all_user_var as usize) as HKEY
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

/// Exact port of `util.c::myRegGetStr`.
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
    let name_w = to_wide(name);
    let mut buf = [0u16; NSIS_MAX_STRLEN];
    let mut cb = (buf.len() * size_of::<u16>()) as u32;
    let mut reg_type = 0u32;
    let ec = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut cb,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if ec != ERROR_SUCCESS || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return String::new();
    }
    buf[NSIS_MAX_STRLEN - 1] = 0;
    from_wide(&buf)
}

/// Exact recursive port of `exec.c::DeleteRegTree`.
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

/// Exact port of `exec.c::RegDeleteScriptKey`.
pub fn reg_delete_script_key(
    osi: &OsInfo,
    alter_reg_view: i32,
    all_user_var: i32,
    root_key: i32,
    sub_key: &str,
    flags: u32,
) -> u32 {
    if sub_key.is_empty() {
        return ERROR_CAN_NOT_COMPLETE;
    }
    let root = get_reg_root_key(root_key, all_user_var);
    match get_reg_key_and_sam(osi, alter_reg_view, root, flags | KEY_FROMSCRIPT) {
        Some((hkey, sam_and_flags)) => {
            delete_reg_tree(osi, alter_reg_view, hkey, sub_key, sam_and_flags)
        }
        None => ERROR_INVALID_HANDLE,
    }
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

    // Fallback: SHCloneSpecialIDList (SHELL32 ordinal 89)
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

/// Resolves a Known Folder GUID via `SHGetKnownFolderPath` (`EW_GETOSINFO` `GETOSINFO_KNOWNFOLDER`).
pub fn resolve_known_folder(guid_str: &str, flags: u32) -> Option<String> {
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
            let s = from_wide_ptr(path_ptr, NSIS_MAX_STRLEN);
            CoTaskMemFree(path_ptr as *const c_void);
            Some(s)
        } else {
            None
        }
    }
}

/// Calls `SHAutoComplete(hwnd, SHACF_FILESYSTEM)` dynamically.
pub fn enable_sh_autocomplete(hwnd: HWND) {
    if let Some(fp) = get_system_proc("SHLWAPI", "SHAutoComplete") {
        unsafe {
            let func: unsafe extern "system" fn(HWND, u32) -> HRESULT = std::mem::transmute(fp);
            // SHACF_FILESYSTEM = 0x00000001
            let _ = func(hwnd, 0x0000_0001);
        }
    }
}

/// Spawns a child process via `CreateProcessW`, optionally passing an explicit `lpApplicationName`.
pub fn my_create_process_with_app(app_name: Option<&str>, cmd: &str) -> Option<HANDLE> {
    let app_w = app_name.map(to_wide);
    let mut cmd_w = to_wide(cmd);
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
            null(),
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

/// Exact port of `util.c::myCreateProcess`.
pub fn my_create_process(cmd: &str) -> Option<HANDLE> {
    my_create_process_with_app(None, cmd)
}

/// Exact port of `util.c::MessageLoop`.
pub fn message_loop(checked_msg: u32) {
    unsafe {
        let mut msg: MSG = zeroed();
        while PeekMessageW(&mut msg, null_mut(), checked_msg, checked_msg, PM_REMOVE) != 0 {
            DispatchMessageW(&msg);
        }
    }
}

/// Exact port of `util.c::WaitForProcess`.
pub fn wait_for_process(h_proc: HANDLE) -> u32 {
    unsafe {
        while WaitForSingleObject(h_proc, 100) == WAIT_TIMEOUT {
            message_loop(WM_PAINT);
        }
        let mut exit_code = 0u32;
        GetExitCodeProcess(h_proc, &mut exit_code);
        exit_code
    }
}

/// Exact port of `util.c::myShellExecuteEx`.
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

/// Exact port of `util.c::my_MessageBox` (respects silent default `flags >> 21` and RTL flags).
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

/// Dynamically loads `VERSION.dll` and reads `(high, low)` version dwords at `fixed_offset`
/// (`EW_GETDLLVERSION` in `exec.c`).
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
        if sz == 0 {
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
        // VS_FIXEDFILEINFO: dwSignature(0), dwStrucVersion(1), dwFileVersionMS(2), dwFileVersionLS(3),
        // dwProductVersionMS(4), dwProductVersionLS(5)...
        let dwords = ffi_ptr as *const u32;
        let high = std::ptr::read_unaligned(dwords.add(2 + fixed_offset));
        let low = std::ptr::read_unaligned(dwords.add(3 + fixed_offset));
        Some((high, low))
    }
}

// Raw COM vtables for `IShellLinkW` and `IPersistFile` (`EW_CREATESHORTCUT`).

const CLSID_SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_C000_000000000046);
const IID_ISHELL_LINK_W: GUID = GUID::from_u128(0x000214F9_0000_0000_C000_000000000046);
const IID_IPERSIST_FILE: GUID = GUID::from_u128(0x0000010B_0000_0000_C000_000000000046);

#[repr(C)]
struct IShellLinkW {
    vtbl: *const IShellLinkWVtbl,
}

#[repr(C)]
struct IShellLinkWVtbl {
    query_interface: unsafe extern "system" fn(*mut IShellLinkW, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IShellLinkW) -> u32,
    release: unsafe extern "system" fn(*mut IShellLinkW) -> u32,
    get_path: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32, *mut WIN32_FIND_DATAW, u32) -> HRESULT,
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
    get_icon_location: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32, *mut i32) -> HRESULT,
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
    query_interface: unsafe extern "system" fn(*mut IPersistFile, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IPersistFile) -> u32,
    release: unsafe extern "system" fn(*mut IPersistFile) -> u32,
    get_class_id: unsafe extern "system" fn(*mut IPersistFile, *mut GUID) -> HRESULT,
    is_dirty: unsafe extern "system" fn(*mut IPersistFile) -> HRESULT,
    load: unsafe extern "system" fn(*mut IPersistFile, *const u16, u32) -> HRESULT,
    save: unsafe extern "system" fn(*mut IPersistFile, *const u16, BOOL) -> HRESULT,
    save_completed: unsafe extern "system" fn(*mut IPersistFile, *const u16) -> HRESULT,
    get_cur_file: unsafe extern "system" fn(*mut IPersistFile, *mut *mut u16) -> HRESULT,
}

/// Parameters for creating a `.lnk` shortcut (`EW_CREATESHORTCUT`).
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

/// Ensures every directory component along `path` exists (`EW_CREATEDIR`).
/// Returns `true` if any error occurred.
pub fn create_directories_recursive(path: &str, restrict_final_acl: bool) -> bool {
    let Some(root_idx) = crate::tchar::skip_root_index(path) else {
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
        let ec = if is_final && restrict_final_acl && is_admin {
            let e = create_restricted_directory(sub_path);
            if e != ERROR_SUCCESS {
                had_error = true;
            }
            e
        } else {
            create_normal_directory(sub_path)
        };

        if ec != ERROR_SUCCESS {
            if ec != ERROR_ALREADY_EXISTS {
                had_error = true;
            } else {
                let w = to_wide(sub_path);
                let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
                if attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0 {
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
