//! Unified zero-CRT Win32 security primitives shared by `rsis-stub` and `rsis-updater`.
//!
//! Provides a single audited implementation of:
//! - Windows `WinVerifyTrust` Authenticode verification (`authenticode`), including both
//!   `SGNR_TYPE_TIMESTAMP` + nested dual-signature (SHA-1/SHA-256) timestamp inspection AND
//!   `X509_ASN_ENCODING` + `cb_struct` bounds validation.
//! - OS CSPRNG (`random`: `bcrypt!BCryptGenRandom` with `advapi32!SystemFunction036` fallback on
//!   Windows, `/dev/urandom` on Unix).
//! - Exact Windows `CommandLineToArgvW` argument quoting (`quote_win32_arg`).
//! - Hardened System32-only DLL loader (`load_system_dll` / `get_system_proc`).

pub mod authenticode;
pub mod random;

pub use authenticode::{
    verify_authenticode_handle_with_hasher, AuthenticodeOptions, AuthenticodeVerifyResult,
    E_FAIL, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
pub use random::{fill_random_bytes, generate_random_seed, random_u64};
#[cfg(windows)]
pub use sys_dll::{get_system_proc, load_system_dll};

/// Quotes a single Windows command-line argument according to `CommandLineToArgvW` rules.
///
/// Shared across `rsis-stub` and `rsis-updater` so argument escaping can never diverge.
pub fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Joins a slice of arguments into a single `CommandLineToArgvW`-quoted parameter string.
pub fn format_win32_cmdline(args: &[&str]) -> String {
    let mut out = String::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&quote_win32_arg(arg));
    }
    out
}

#[cfg(windows)]
pub mod sys_dll {
    //! Hardened `System32`-only DLL loading (`LOAD_LIBRARY_SEARCH_SYSTEM32` with legacy
    //! `LOAD_WITH_ALTERED_SEARCH_PATH` fallback for pre-KB2533623 Windows).

    use std::ffi::c_void;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PARAMETER, HMODULE, MAX_PATH};
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleA, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LOAD_WITH_ALTERED_SEARCH_PATH,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    fn copy_ascii_cstr(s: &str, buf: &mut [u8; 64]) -> Option<*const u8> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() >= buf.len() || bytes.contains(&0) {
            return None;
        }
        buf[..bytes.len()].copy_from_slice(bytes);
        buf[bytes.len()] = 0;
        Some(buf.as_ptr())
    }

    /// Loads `<System32>\<stem>.dll` strictly from `System32` (never searching CWD or `PATH`).
    pub fn load_system_dll(stem: &str) -> HMODULE {
        let mut sys_dir = [0u16; MAX_PATH as usize + 1];
        let cch = unsafe { GetSystemDirectoryW(sys_dir.as_mut_ptr(), MAX_PATH) } as usize;
        if cch == 0 || cch > MAX_PATH as usize {
            return null_mut();
        }
        let mut wide = Vec::with_capacity(cch + stem.len() + 6);
        wide.extend_from_slice(&sys_dir[..cch]);
        if *wide.last().unwrap_or(&0) != b'\\' as u16 {
            wide.push(b'\\' as u16);
        }
        for u in stem.encode_utf16() {
            wide.push(u);
        }
        if !stem.to_ascii_lowercase().ends_with(".dll") {
            for u in ".dll".encode_utf16() {
                wide.push(u);
            }
        }
        wide.push(0);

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

    /// Resolves a named export from a system DLL (checking `GetModuleHandleA` first, then
    /// loading strictly from `System32`).
    pub fn get_system_proc(dll_stem: &str, proc_name: &str) -> Option<*const c_void> {
        let mut dll_buf = [0u8; 64];
        let mut fn_buf = [0u8; 64];
        let dll_ptr = copy_ascii_cstr(dll_stem, &mut dll_buf)?;
        let fn_ptr = copy_ascii_cstr(proc_name, &mut fn_buf)?;
        let mut hmod = unsafe { GetModuleHandleA(dll_ptr) };
        if hmod.is_null() {
            hmod = load_system_dll(dll_stem);
        }
        if hmod.is_null() {
            return None;
        }
        unsafe { GetProcAddress(hmod, fn_ptr).map(|f| f as *const c_void) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_win32_arg_matches_commandline_to_argv_rules() {
        assert_eq!(quote_win32_arg("simple"), "simple");
        assert_eq!(quote_win32_arg(""), "\"\"");
        assert_eq!(quote_win32_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_win32_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_win32_arg(r"C:\Program Files\"), r#""C:\Program Files\\""#);
        assert_eq!(quote_win32_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(
            format_win32_cmdline(&["/S", r"/D=C:\My App\"]),
            r#"/S "/D=C:\My App\\""#
        );
    }

    #[test]
    fn random_seed_generates_distinct_entropy() {
        let a = generate_random_seed().expect("seed a");
        let b = generate_random_seed().expect("seed b");
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
        assert!(random_u64().is_some());
    }
}
