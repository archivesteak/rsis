//! Security helpers for `rsis-updater`:
//! - Memory zeroization for secret seeds/keys (callable from `#![forbid(unsafe_code)]` crates)
//! - Strict 64-char SHA-256 hex check (rejects colons, hyphens, and whitespace)
//! - Strict duplicate-key-rejecting JSON deserialization
//! - Handle-locked file opening (`FILE_SHARE_READ`, reparse-point & device rejection,
//!   handle-based path canonicalization) to eliminate TOCTOU races
//! - Private file creation (`0o600` on Unix, protected current-user-only DACL on Windows)
//! - Atomic temp-file write + rename (with exclusive `create_new` and optional no-overwrite)

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;

use crate::{generate_random_seed, UpdaterError};

/// Overwrite `bytes` with zeros using `black_box` to inhibit dead-store elimination.
#[inline]
pub fn zeroize_bytes(bytes: &mut [u8]) {
    rsis_core::common::zeroize_bytes(bytes);
}

/// Overwrite the backing buffer of a `String` with zeros and clear it.
///
/// Safe to call from `#![forbid(unsafe_code)]` crates such as `rsis`.
#[inline]
pub fn zeroize_string(s: &mut String) {
    // SAFETY: writing ASCII `0x00` bytes preserves valid UTF-8.
    unsafe {
        zeroize_bytes(s.as_bytes_mut());
    }
    s.clear();
}

/// Strictly validate a 64-character ASCII hexadecimal SHA-256 digest (rejecting colons,
/// hyphens, and whitespace) and normalize it to lowercase.
pub fn is_strict_sha256_hex(raw: &str) -> Option<String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

/// Deserialize JSON into `T`, rejecting duplicate object keys anywhere in the input document.
pub fn parse_strict_json<T: DeserializeOwned>(json: &str) -> Result<T, String> {
    let val = rsis_core::update::parse_strict_json(json).map_err(|e| e.to_string())?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

/// Check whether `path` is a symlink/reparse point via `symlink_metadata` (without following it).
pub fn is_symlink_or_reparse(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            }
            #[cfg(not(windows))]
            {
                meta.file_type().is_symlink()
            }
        }
        Err(_) => false,
    }
}

/// Returns `true` if `raw` is a canonical Windows extended-length drive path (`\\?\X:\...`)
/// with no forward slashes, NUL bytes, or `.`/`..` traversal segments (excluding device
/// namespaces like `\\?\Volume{...}`, `\\?\GLOBALROOT\...`, `\\?\Pipe\...`, `\\?\UNC\...`).
pub fn is_canonical_extended_drive_path(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix(r"\\?\") else {
        return false;
    };
    let b = rest.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    let tail = &rest[3..];
    if tail.is_empty() || tail.contains('/') || tail.contains('\0') {
        return false;
    }
    !tail
        .split('\\')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// Check whether `path` starts with a Windows device prefix (`\\.\` or `\\?\`).
pub fn is_windows_device_path(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with(r"\\.\")
        || lower.starts_with(r"\\?\")
        || lower.starts_with("//./")
        || lower.starts_with("//?/")
}

/// Check whether `raw` is a UNC path (`\\server\share` or `//server/share`, excluding device paths).
pub fn is_unc_path(raw: &str) -> bool {
    if is_windows_device_path(raw) {
        return false;
    }
    raw.starts_with(r"\\") || raw.starts_with("//")
}

/// Open a regular file for reading, rejecting symlinks/reparse points and non-disk devices.
///
/// On Windows, opens with `FILE_SHARE_READ` (denying concurrent write and delete/rename sharing)
/// and resolves the canonical absolute path directly from the open `HANDLE` via
/// `GetFinalPathNameByHandleW` to prevent TOCTOU swaps and bare-filename search ambiguity.
pub fn open_pinned_read_file(path: &Path) -> Result<(File, PathBuf), UpdaterError> {
    let raw_s = path.to_string_lossy();
    if raw_s.is_empty() {
        return Err(UpdaterError::InvalidConfig("empty file path".into()));
    }
    if is_windows_device_path(&raw_s) && !is_canonical_extended_drive_path(&raw_s) {
        return Err(UpdaterError::InvalidConfig(format!(
            "refusing device path '{}'",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        open_pinned_read_file_win(path)
    }
    #[cfg(not(windows))]
    {
        open_pinned_read_file_unix(path)
    }
}

#[cfg(windows)]
fn open_pinned_read_file_win(path: &Path) -> Result<(File, PathBuf), UpdaterError> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, GetFileType, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_TYPE_DISK,
    };

    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| UpdaterError::Io(format!("open '{}': {e}", path.display())))?;

    let handle = file.as_raw_handle() as HANDLE;

    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return Err(UpdaterError::InvalidConfig(format!(
            "refusing non-disk file '{}'",
            path.display()
        )));
    }

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(UpdaterError::Io(format!(
            "GetFileInformationByHandle failed for '{}': {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(UpdaterError::InvalidConfig(format!(
            "refusing symlink/reparse point '{}'",
            path.display()
        )));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(UpdaterError::InvalidConfig(format!(
            "expected regular file, got directory '{}'",
            path.display()
        )));
    }

    let final_str = final_path_from_handle(&file)?;
    Ok((file, final_str))
}

/// Resolve the canonical OS path directly from an already-opened pinned `File` handle via
/// `GetFinalPathNameByHandleW` (eliminating path/handle mismatch on launch).
#[cfg(windows)]
pub(crate) fn final_path_from_handle(file: &File) -> Result<PathBuf, UpdaterError> {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

    let handle = file.as_raw_handle() as HANDLE;
    let needed = unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, 0) };
    if needed == 0 {
        return Err(UpdaterError::Io(format!(
            "GetFinalPathNameByHandleW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let written =
        unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
    if written == 0 || (written as usize) >= buf.len() {
        return Err(UpdaterError::Io(format!(
            "GetFinalPathNameByHandleW read failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let final_str = String::from_utf16_lossy(&buf[..written as usize]);
    Ok(PathBuf::from(strip_verbatim_prefix(&final_str)))
}

#[cfg(windows)]
fn strip_verbatim_prefix(p: &str) -> String {
    if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = p.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
        {
            if rest.len() < 248 {
                return rest.to_string();
            }
        }
        p.to_string()
    } else {
        p.to_string()
    }
}

#[cfg(not(windows))]
fn open_pinned_read_file_unix(path: &Path) -> Result<(File, PathBuf), UpdaterError> {
    use std::os::unix::fs::MetadataExt;

    let sym = fs::symlink_metadata(path)
        .map_err(|e| UpdaterError::Io(format!("lstat '{}': {e}", path.display())))?;
    if sym.file_type().is_symlink() {
        return Err(UpdaterError::InvalidConfig(format!(
            "refusing symlink '{}'",
            path.display()
        )));
    }
    if !sym.file_type().is_file() {
        return Err(UpdaterError::InvalidConfig(format!(
            "refusing non-regular file '{}'",
            path.display()
        )));
    }
    let file = File::open(path)
        .map_err(|e| UpdaterError::Io(format!("open '{}': {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| UpdaterError::Io(format!("fstat '{}': {e}", path.display())))?;
    if !meta.file_type().is_file() || meta.dev() != sym.dev() || meta.ino() != sym.ino() {
        return Err(UpdaterError::InvalidConfig(format!(
            "file changed while opening '{}'",
            path.display()
        )));
    }
    let canon = fs::canonicalize(path)
        .map_err(|e| UpdaterError::Io(format!("canonicalize '{}': {e}", path.display())))?;
    Ok((file, canon))
}

/// Generate a random filename suffix from the OS CSPRNG.
fn random_hex_suffix() -> Result<String, UpdaterError> {
    let seed = generate_random_seed()
        .map_err(|e| UpdaterError::Io(format!("CSPRNG failed for temp file name: {e}")))?;
    Ok(rsis_core::identity::hex_encode_32(&seed)[..24].to_string())
}

/// Create a brand-new temporary file in `dir` with `create_new(true)` and restrictive
/// permissions suitable for staging downloaded installer executables: protected DACL granting
/// access to the current user SID, `NT AUTHORITY\SYSTEM`, and `BUILTIN\Administrators` on
/// Windows (preventing tampering by other unprivileged users while allowing UAC / AppInfo /
/// Over-the-Shoulder elevation), and `0o600` on Unix.
pub fn create_staged_installer_temp_file(
    dir: &Path,
    prefix: &str,
) -> Result<(File, PathBuf), UpdaterError> {
    let base_dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    fs::create_dir_all(base_dir)
        .map_err(|e| UpdaterError::Io(format!("create_dir_all '{}': {e}", base_dir.display())))?;

    for _ in 0..16 {
        let suffix = random_hex_suffix()?;
        let candidate = base_dir.join(format!("{prefix}-{suffix}.tmp"));
        #[cfg(windows)]
        let res = win_acl::create_protected_new_file_win(&candidate, true);
        #[cfg(not(windows))]
        let res = create_private_new_file(&candidate);
        match res {
            Ok(f) => return Ok((f, candidate)),
            Err(UpdaterError::Io(ref msg)) if msg.contains("AlreadyExists") => continue,
            Err(e) => return Err(e),
        }
    }
    Err(UpdaterError::Io(
        "failed to create unique temporary file after 16 attempts".into(),
    ))
}

/// Create a brand-new temporary file in `dir` with `create_new(true)` and restrictive
/// permissions (current-user-only protected DACL on Windows, `0o600` on Unix).
pub fn create_private_temp_file(dir: &Path, prefix: &str) -> Result<(File, PathBuf), UpdaterError> {
    let base_dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    fs::create_dir_all(base_dir)
        .map_err(|e| UpdaterError::Io(format!("create_dir_all '{}': {e}", base_dir.display())))?;

    for _ in 0..16 {
        let suffix = random_hex_suffix()?;
        let candidate = base_dir.join(format!("{prefix}-{suffix}.tmp"));
        match create_private_new_file(&candidate) {
            Ok(f) => return Ok((f, candidate)),
            Err(UpdaterError::Io(ref msg)) if msg.contains("AlreadyExists") => continue,
            Err(e) => return Err(e),
        }
    }
    Err(UpdaterError::Io(
        "failed to create unique temporary file after 16 attempts".into(),
    ))
}

/// Create a brand-new temporary file in `dir` with `create_new(true)` and default directory
/// permissions (for non-secret public artifacts like `root.json` / `release.json`).
fn create_public_temp_file(dir: &Path, prefix: &str) -> Result<(File, PathBuf), UpdaterError> {
    let base_dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    fs::create_dir_all(base_dir)
        .map_err(|e| UpdaterError::Io(format!("create_dir_all '{}': {e}", base_dir.display())))?;

    for _ in 0..16 {
        let suffix = random_hex_suffix()?;
        let candidate = base_dir.join(format!("{prefix}-{suffix}.tmp"));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => return Ok((f, candidate)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(UpdaterError::Io(format!(
                    "create '{}': {e}",
                    candidate.display()
                )))
            }
        }
    }
    Err(UpdaterError::Io(
        "failed to create unique temporary file after 16 attempts".into(),
    ))
}

/// Atomically create a brand-new file at `path` (`CREATE_NEW`) with restrictive current-user-only
/// permissions (`0o600` on Unix; protected DACL `D:P(A;;FA;;;<user_sid>)` on Windows).
pub fn create_private_new_file(path: &Path) -> Result<File, UpdaterError> {
    #[cfg(windows)]
    {
        win_acl::create_private_new_file_win(path)
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                UpdaterError::Io(format!(
                    "create private '{}' ({:?}): {e}",
                    path.display(),
                    e.kind()
                ))
            })
    }
}

/// Atomically commit `tmp_path` to `dest`. When `overwrite == false`, fails without replacing
/// any existing file at `dest`.
pub fn rename_atomic(tmp_path: &Path, dest: &Path, overwrite: bool) -> Result<(), UpdaterError> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let src_w: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dest
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let flags = MOVEFILE_WRITE_THROUGH
            | if overwrite {
                MOVEFILE_REPLACE_EXISTING
            } else {
                0
            };
        if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), flags) } == 0 {
            let err = std::io::Error::last_os_error();
            return Err(UpdaterError::Io(format!(
                "atomic move '{}' -> '{}': {err}",
                tmp_path.display(),
                dest.display()
            )));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if overwrite {
            fs::rename(tmp_path, dest).map_err(|e| {
                UpdaterError::Io(format!(
                    "rename '{}' -> '{}': {e}",
                    tmp_path.display(),
                    dest.display()
                ))
            })?;
        } else {
            fs::hard_link(tmp_path, dest).map_err(|e| {
                UpdaterError::Io(format!(
                    "commit '{}' -> '{}': {e}",
                    tmp_path.display(),
                    dest.display()
                ))
            })?;
            let _ = fs::remove_file(tmp_path);
        }
        Ok(())
    }
}

/// Atomically write `bytes` to `dest` via a unique temporary file + `sync_all()` + atomic commit.
///
/// - When `overwrite == false`, fails cleanly if `dest` already exists (even under a race).
/// - When `secret == true`, creates the temp file with a protected current-user-only DACL
///   (Windows) or mode `0o600` (Unix) before any secret bytes are written.
/// - On any failure, deletes only the temporary file, leaving any existing `dest` untouched.
pub fn write_file_atomic(
    dest: &Path,
    bytes: &[u8],
    overwrite: bool,
    secret: bool,
) -> Result<(), UpdaterError> {
    if !overwrite && fs::symlink_metadata(dest).is_ok() {
        return Err(UpdaterError::Io(format!(
            "refusing to overwrite existing file '{}' (pass --force to replace)",
            dest.display()
        )));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (mut tmp_file, tmp_path) = if secret {
        create_private_temp_file(parent, ".rsis-key")?
    } else {
        create_public_temp_file(parent, ".rsis-tmp")?
    };

    let commit_res = (|| -> Result<(), UpdaterError> {
        tmp_file
            .write_all(bytes)
            .map_err(|e| UpdaterError::Io(format!("write '{}': {e}", tmp_path.display())))?;
        tmp_file
            .sync_all()
            .map_err(|e| UpdaterError::Io(format!("sync '{}': {e}", tmp_path.display())))?;
        drop(tmp_file);
        rename_atomic(&tmp_path, dest, overwrite)
    })();

    if commit_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    commit_res
}

#[cfg(windows)]
mod win_acl {
    use std::ffi::c_void;
    use std::fs::File;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::path::Path;
    use std::ptr::null_mut;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;

    type FarProc = unsafe extern "system" fn() -> isize;
    type OpenProcessTokenFn = unsafe extern "system" fn(HANDLE, u32, *mut HANDLE) -> i32;
    type GetTokenInformationFn =
        unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
    type ConvertSidToStringSidWFn = unsafe extern "system" fn(*const c_void, *mut *mut u16) -> i32;
    type ConvertStringSecurityDescriptorToSecurityDescriptorWFn =
        unsafe extern "system" fn(*const u16, u32, *mut *mut c_void, *mut u32) -> i32;

    struct Advapi32Api {
        open_process_token: OpenProcessTokenFn,
        get_token_information: GetTokenInformationFn,
        convert_sid_to_string: ConvertSidToStringSidWFn,
        convert_sddl_to_sd: ConvertStringSecurityDescriptorToSecurityDescriptorWFn,
    }

    static ADVAPI_CACHE: OnceLock<Option<Advapi32Api>> = OnceLock::new();

    fn load_advapi32() -> Option<&'static Advapi32Api> {
        ADVAPI_CACHE
            .get_or_init(|| {
                let dll_w: Vec<u16> = "advapi32.dll\0".encode_utf16().collect();
                let hmod = unsafe {
                    LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
                };
                if hmod.is_null() {
                    return None;
                }
                let get = |name: &[u8]| unsafe { GetProcAddress(hmod, name.as_ptr()) };
                let f1 = get(b"OpenProcessToken\0")?;
                let f2 = get(b"GetTokenInformation\0")?;
                let f3 = get(b"ConvertSidToStringSidW\0")?;
                let f4 = get(b"ConvertStringSecurityDescriptorToSecurityDescriptorW\0")?;
                unsafe {
                    Some(Advapi32Api {
                        open_process_token: std::mem::transmute::<FarProc, OpenProcessTokenFn>(f1),
                        get_token_information: std::mem::transmute::<
                            FarProc,
                            GetTokenInformationFn,
                        >(f2),
                        convert_sid_to_string: std::mem::transmute::<
                            FarProc,
                            ConvertSidToStringSidWFn,
                        >(f3),
                        convert_sddl_to_sd: std::mem::transmute::<
                            FarProc,
                            ConvertStringSecurityDescriptorToSecurityDescriptorWFn,
                        >(f4),
                    })
                }
            })
            .as_ref()
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    struct LocalMemGuard(*mut c_void);

    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn build_protected_sd(include_system_and_admins: bool) -> Result<LocalMemGuard, super::UpdaterError> {
        let api = load_advapi32().ok_or_else(|| {
            super::UpdaterError::Io("failed to load advapi32.dll security APIs".into())
        })?;

        let mut token: HANDLE = null_mut();
        if unsafe { (api.open_process_token)(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(super::UpdaterError::Io(format!(
                "OpenProcessToken failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _tok_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        let _ = unsafe {
            (api.get_token_information)(token, TOKEN_USER_CLASS, null_mut(), 0, &mut needed)
        };
        if needed < size_of::<SidAndAttributes>() as u32 {
            return Err(super::UpdaterError::Io(
                "GetTokenInformation(TokenUser) returned invalid buffer size".into(),
            ));
        }

        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        if unsafe {
            (api.get_token_information)(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 8) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(super::UpdaterError::Io(format!(
                "GetTokenInformation(TokenUser) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let sid_ptr = unsafe { (*(buf.as_ptr() as *const SidAndAttributes)).sid };
        if sid_ptr.is_null() {
            return Err(super::UpdaterError::Io("TokenUser SID was null".into()));
        }

        let mut sid_str_ptr: *mut u16 = null_mut();
        if unsafe { (api.convert_sid_to_string)(sid_ptr, &mut sid_str_ptr) } == 0
            || sid_str_ptr.is_null()
        {
            return Err(super::UpdaterError::Io(format!(
                "ConvertSidToStringSidW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _sid_str_guard = LocalMemGuard(sid_str_ptr as *mut c_void);

        let mut len = 0usize;
        unsafe {
            while *sid_str_ptr.add(len) != 0 {
                len += 1;
            }
        }
        let sid_str = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_str_ptr, len) });
        let sddl = if include_system_and_admins {
            // Protected DACL granting full access to current user + SYSTEM + Administrators
            // (blocks tampering by other unprivileged users while allowing UAC/AppInfo/OTS elevation).
            format!("D:P(A;;FA;;;{sid_str})(A;;FA;;;SY)(A;;FA;;;BA)")
        } else {
            // Protected DACL granting full access exclusively to the current process user SID.
            format!("D:P(A;;FA;;;{sid_str})")
        };
        let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

        let mut sd_ptr: *mut c_void = null_mut();
        if unsafe {
            (api.convert_sddl_to_sd)(sddl_w.as_ptr(), SDDL_REVISION_1, &mut sd_ptr, null_mut())
        } == 0
            || sd_ptr.is_null()
        {
            return Err(super::UpdaterError::Io(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(LocalMemGuard(sd_ptr))
    }

    pub fn create_private_new_file_win(path: &Path) -> Result<File, super::UpdaterError> {
        create_protected_new_file_win(path, false)
    }

    pub fn create_protected_new_file_win(
        path: &Path,
        include_system_and_admins: bool,
    ) -> Result<File, super::UpdaterError> {
        let sd = build_protected_sd(include_system_and_admins)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let path_w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0, // exclusive while writing private file
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            return Err(super::UpdaterError::Io(format!(
                "create private '{}' ({:?}): {err}",
                path.display(),
                err.kind()
            )));
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_sha256_and_json_helpers() {
        let good = "aB".repeat(32);
        assert_eq!(is_strict_sha256_hex(&good), Some("ab".repeat(32)));
        assert_eq!(is_strict_sha256_hex(&format!("{} ", &good[..63])), None);
        let colons = "ab:".repeat(31) + "ab";
        assert_eq!(is_strict_sha256_hex(&colons), None);
        assert_eq!(is_strict_sha256_hex("deadbeef"), None);

        let parsed: serde_json::Value = parse_strict_json(r#"{"a":1,"b":{"c":2}}"#).unwrap();
        assert_eq!(parsed["b"]["c"], 2);
        assert!(parse_strict_json::<serde_json::Value>(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict_json::<serde_json::Value>(r#"{"nested":{"x":1,"x":2}}"#).is_err());
    }

    #[test]
    fn zeroize_clears_string_and_bytes() {
        let mut s = String::from("super-secret-seed-hex");
        zeroize_string(&mut s);
        assert!(s.is_empty());

        let mut b = [0xAAu8; 32];
        zeroize_bytes(&mut b);
        assert_eq!(b, [0u8; 32]);
    }
}
