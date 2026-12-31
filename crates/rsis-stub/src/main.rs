//! `stub`: Modernized Win32 Rust `RSISPAK` v1 installer/uninstaller stub executable.
//!
//! Lifecycle:
//! 1. Error mode, DLL search-order hardening, OS version detection (`RtlGetVersion`), security preloads
//! 2. Command-line parsing (`/S`, `/NCRC`, `/D=...`)
//! 3. Temp directory discovery and validation (`GetTempPath2W` -> `%WINDIR%\Temp` -> Low IL `%TEMP%\Low`)
//! 4. `RSISPAK` v1 overlay discovery (O(1) PE hint + 512 B scan), CNG SHA-256 verification (`IDD_VERIFY`),
//!    manifest decode, and solid/non-solid stream initialization
//! 5. Hardened uninstaller self-copy (`%TEMP%\~nsu<CSPRNG>.tmp\Un.exe` + `_?=<dir>` re-exec + reboot cleanup)
//! 6. `ui_doinstall` (language selection, `InstallDirRegKey`, `.onInit`, GUI/silent install, callbacks)
//! 7. Cleanup (close managed handles, remove `$PLUGINSDIR`, `OleUninitialize`, reboot trigger, exit code)

#![cfg_attr(not(test), windows_subsystem = "windows")]
#![cfg_attr(all(not(test), rsis_minimal_entry), no_main)]

mod authenticode;
mod bgbg;
mod cmdline;
mod components;
mod container;
mod d2d;
mod langdlg;
mod nsdialogs;
mod resource_ids;
mod startmenu;
mod state;
mod tchar;
mod ui;
mod upgrade;
mod upgrade_error_ui;
mod vm;
mod win32_util;

#[cfg(test)]
mod tests;

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::Arc;

use rsis_core::common::CallbackKind;
use rsis_core::pak::FLAG_SILENT;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{CopyFileW, DeleteFileW, RemoveDirectoryW};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX,
};
use windows_sys::Win32::System::Environment::{SetCurrentDirectoryW, SetEnvironmentVariableW};
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
use windows_sys::Win32::System::Ole::{OleInitialize, OleUninitialize};
use windows_sys::Win32::System::Shutdown::{
    ExitWindowsEx, EWX_REBOOT, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION,
    SHTDN_REASON_MINOR_INSTALLATION,
};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, ExitProcess, GetCurrentProcess, OpenProcessToken, CREATE_DEFAULT_ERROR_MODE,
    CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::{IDOK, MB_ICONSTOP, MB_OK};

use crate::cmdline::{extract_uninstaller_orig_dir, parse_command_line};
use crate::container::load_container_from_exe;
use crate::resource_ids::{MSG_ERROR_WRITING_TEMP, MSG_UNINST_INIT_ERROR};
use crate::state::{ActiveStateGuard, StubState};
use crate::tchar::{
    add_trailing_slash, from_wide, from_wide_ptr, push_u64_hex_upper_fixed, str_eq_ignore_case,
    to_wide, trim_slash_to_end, validate_filename_str, validpathspec, WIN32_PATH_BUF_LEN,
};
use crate::ui::ui_doinstall;
use crate::vm::execute_callback_function;
use crate::win32_util::{
    create_normal_directory, create_restricted_directory, file_exists, get_system_proc,
    get_temp_path_secure, harden_dll_search_order, has_reparse_point_in_ancestors, init_os_info,
    is_valid_instpath, move_file_on_reboot, my_create_process_with_app, my_get_temp_file_name,
    my_message_box, preload_security_dlls, quote_cmdline_arg, random_u64, system32_dir_path,
    trusted_comspec_path, user_is_admin_grp_member,
};

/// Validates, creates if needed, and probes a candidate temp directory (deleting the probe file).
fn try_temp_dir(mut dir: String) -> Option<String> {
    dir = validate_filename_str(&dir);
    if !validpathspec(&dir) {
        return None;
    }
    add_trailing_slash(&mut dir);
    let _ = create_normal_directory(&dir);
    let probe_file = my_get_temp_file_name(&dir)?;
    let w = to_wide(&probe_file);
    unsafe {
        DeleteFileW(w.as_ptr());
    }
    Some(dir)
}

/// Discovers a writable temp directory (`GetTempPath2W`/`%TEMP%` -> `%WINDIR%\Temp` -> Low IL `%TEMP%\Low`).
fn resolve_temp_dir() -> Option<String> {
    let mut buf = [0u16; WIN32_PATH_BUF_LEN];
    let n = get_temp_path_secure(&mut buf);
    if n > 0 && (n as usize) < buf.len() {
        if let Some(temp) = try_temp_dir(from_wide(&buf[..n as usize])) {
            return Some(temp);
        }
    }

    // Fallback 1: %WINDIR%\Temp
    let mut win_buf = [0u16; WIN32_PATH_BUF_LEN];
    let win_n = unsafe { GetWindowsDirectoryW(win_buf.as_mut_ptr(), (WIN32_PATH_BUF_LEN - 5) as u32) };
    if win_n > 0 && (win_n as usize) < win_buf.len() - 5 {
        let mut win_temp = from_wide(&win_buf[..win_n as usize]);
        win_temp.push_str("\\Temp");
        if let Some(temp) = try_temp_dir(win_temp) {
            return Some(temp);
        }
    }

    // Fallback 2 (non-admin Low IL): %TEMP%\Low
    if user_is_admin_grp_member() {
        return None;
    }
    let mut low_buf = [0u16; WIN32_PATH_BUF_LEN];
    let low_cap = WIN32_PATH_BUF_LEN - 4;
    let low_n = get_temp_path_secure(&mut low_buf[..low_cap]);
    if low_n == 0 || (low_n as usize) >= low_cap {
        return None;
    }
    let mut low_temp = from_wide(&low_buf[..low_n as usize]);
    low_temp.push_str("Low");
    // Validate and create BEFORE mutating process-wide TEMP/TMP.
    let validated = try_temp_dir(low_temp)?;
    let k_temp = to_wide("TEMP");
    let k_tmp = to_wide("TMP");
    let v_low = to_wide(&validated);
    unsafe {
        SetEnvironmentVariableW(k_temp.as_ptr(), v_low.as_ptr());
        SetEnvironmentVariableW(k_tmp.as_ptr(), v_low.as_ptr());
    }
    Some(validated)
}

/// Handles hardened uninstaller self-copy to `%TEMP%\~nsu<CSPRNG>.tmp\Un.exe` + `_?=<dir>` re-exec.
///
/// Returns:
/// - `Ok(true)` if `_?=` was present and uninstaller UI/logic should proceed
/// - `Ok(false)` if the temporary copy was spawned and this bootstrapper should exit cleanly
/// - `Err(msg)` on fatal uninstaller initialization error
fn handle_uninstaller_bootstrap(state: &StubState) -> Result<bool, &'static str> {
    let cmdline = state.cmdline();
    if let Some((prefix, orig_dir)) = extract_uninstaller_orig_dir(&cmdline) {
        let prefix_owned = String::from(prefix);
        let orig_dir_owned = String::from(orig_dir);
        state.set_cmdline(&prefix_owned);
        if is_valid_instpath(state.ui_flags(), &orig_dir_owned) {
            state.set_instdir(&orig_dir_owned);
            state.set_outdir(&orig_dir_owned);
            return Ok(true);
        }
        return Err(MSG_UNINST_INIT_ERROR);
    }

    let admin = user_is_admin_grp_member();
    let base_temp = state.temp_dir_var();
    if state.instdir().is_empty() {
        let exedir = state.exedir();
        state.set_instdir(&exedir);
    }
    let orig_instdir = state.instdir();
    let exe_path = state.exe_path();
    let exe_path_w = to_wide(&exe_path);
    let mut av_retries = 0u32;

    for _ in 0..1024u32 {
        let Some(rand) = random_u64() else {
            return Err(MSG_UNINST_INIT_ERROR);
        };
        let mut sub_temp = String::with_capacity(base_temp.len() + 25);
        sub_temp.push_str(&base_temp);
        sub_temp.push_str("~nsu");
        push_u64_hex_upper_fixed(&mut sub_temp, rand);
        sub_temp.push_str(".tmp");

        let ec = if admin {
            create_restricted_directory(&sub_temp)
        } else {
            create_normal_directory(&sub_temp)
        };

        if ec != 0 {
            if ec == ERROR_ALREADY_EXISTS {
                // Retry with a fresh CSPRNG name; NEVER delete pre-existing paths (TOCTOU CVE).
                continue;
            }
            return Err(MSG_UNINST_INIT_ERROR);
        }

        let mut unexe = String::with_capacity(sub_temp.len() + 8);
        unexe.push_str(&sub_temp);
        unexe.push_str("\\Un.exe");
        let unexe_w = to_wide(&unexe);
        let sub_w = to_wide(&sub_temp);

        // bFailIfExists = 1 prevents symlink overwrite races.
        if unsafe { CopyFileW(exe_path_w.as_ptr(), unexe_w.as_ptr(), 1) } != 0 {
            let mut unexecmd = quote_cmdline_arg(&unexe);
            let trimmed_cmds = state.real_cmds.trim();
            if !trimmed_cmds.is_empty() {
                unexecmd.push(' ');
                unexecmd.push_str(trimmed_cmds);
            }
            unexecmd.push_str(" _?=");
            unexecmd.push_str(&orig_instdir);

            if let Some(h_proc) = my_create_process_with_app(Some(&unexe), &unexecmd) {
                state.set_temp_dir_var(&sub_temp);
                unsafe {
                    SetCurrentDirectoryW(sub_w.as_ptr());
                }
                if admin {
                    // Queue child EXE deletion BEFORE parent directory removal so reboot cleanup succeeds.
                    let _ = move_file_on_reboot(&unexe, None, state);
                    let _ = move_file_on_reboot(&sub_temp, None, state);
                }
                unsafe {
                    CloseHandle(h_proc);
                }
                return Ok(false);
            }
            let av_vanished = file_exists(&unexe).is_none();
            unsafe {
                if !av_vanished {
                    DeleteFileW(unexe_w.as_ptr());
                }
                RemoveDirectoryW(sub_w.as_ptr());
            }
            if av_retries == 0 && av_vanished {
                av_retries += 1;
                continue;
            }
        } else {
            unsafe {
                RemoveDirectoryW(sub_w.as_ptr());
            }
        }
        return Err(MSG_UNINST_INIT_ERROR);
    }

    Err(MSG_UNINST_INIT_ERROR)
}

/// For non-admin uninstallers running from a self-copied `%TEMP%\~nsu<16HEX>.tmp\Un.exe`,
/// spawns a short-lived hidden `System32\cmd.exe` right before process exit to delete `Un.exe`
/// and its empty `~nsu*.tmp` directory cleanly without requiring reboot-delete privileges.
fn schedule_non_admin_uninst_temp_cleanup(state: &StubState) {
    if !state.is_uninstaller || user_is_admin_grp_member() {
        return;
    }
    let exe_path = state.exe_path();
    let (parent_dir, file_name) = trim_slash_to_end(&exe_path);
    if !str_eq_ignore_case(file_name, "Un.exe") || parent_dir.is_empty() {
        return;
    }
    let (_, dir_leaf) = trim_slash_to_end(parent_dir);
    let bytes = dir_leaf.as_bytes();
    // Require exact `~nsu<16-HEX>.tmp` format (24 ASCII chars).
    if bytes.len() != 24
        || !bytes[0..4].eq_ignore_ascii_case(b"~nsu")
        || !bytes[20..24].eq_ignore_ascii_case(b".tmp")
        || !bytes[4..20].iter().all(|b| b.is_ascii_hexdigit())
    {
        return;
    }
    // Reject any shell metacharacters or reparse points along the path.
    if exe_path
        .bytes()
        .any(|b| matches!(b, b'&' | b'|' | b'<' | b'>' | b'^' | b'%' | b'"' | b'!' | b';' | b'\r' | b'\n'))
        || has_reparse_point_in_ancestors(&exe_path)
    {
        return;
    }

    let comspec = trusted_comspec_path();
    let sys32 = system32_dir_path();
    let cmd = format!(
        "\"{comspec}\" /D /C ping -n 2 127.0.0.1 >NUL & del /F /Q \"{exe_path}\" >NUL 2>&1 & rd \"{parent_dir}\" >NUL 2>&1"
    );
    let app_w = to_wide(&comspec);
    let mut cmd_w = to_wide(&cmd);
    let dir_w = to_wide(&sys32);
    unsafe {
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = zeroed();
        if CreateProcessW(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_DEFAULT_ERROR_MODE | CREATE_NO_WINDOW,
            null(),
            dir_w.as_ptr(),
            &si,
            &mut pi,
        ) != 0
        {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

/// Triggers system reboot when `HostOp::Reboot` was invoked.
fn perform_reboot_if_requested(state: &StubState) {
    if state.exec_flags_snapshot().reboot_called == 0 {
        return;
    }

    const SHUTDOWN_RESTART: u32 = 0x0000_0004;

    let reason = SHTDN_REASON_FLAG_PLANNED
        | SHTDN_REASON_MAJOR_APPLICATION
        | SHTDN_REASON_MINOR_INSTALLATION;

    unsafe {
        let mut h_token = null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut h_token,
        ) != 0
        {
            let priv_name = to_wide("SeShutdownPrivilege");
            let mut luid: LUID = zeroed();
            if LookupPrivilegeValueW(null(), priv_name.as_ptr(), &mut luid) != 0 {
                let mut tkp: TOKEN_PRIVILEGES = zeroed();
                tkp.PrivilegeCount = 1;
                tkp.Privileges[0].Luid = luid;
                tkp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                AdjustTokenPrivileges(h_token, 0, &tkp, 0, null_mut(), null_mut());
            }
            CloseHandle(h_token);
        }

        let mut succeeded = false;
        if let Some(fp) = get_system_proc("ADVAPI32", "InitiateShutdownW") {
            let initiate: unsafe extern "system" fn(
                *const u16,
                *const u16,
                u32,
                u32,
                u32,
            ) -> u32 = std::mem::transmute(fp);
            // InitiateShutdownW returns ERROR_SUCCESS (0) on success!
            // Avoid forcing termination of other users/apps' unsaved work.
            let flags = SHUTDOWN_RESTART;
            if initiate(null(), null(), 0, flags, reason) == 0 {
                succeeded = true;
            }
        }
        if !succeeded && ExitWindowsEx(EWX_REBOOT, reason) != 0 {
            succeeded = true;
        }
        if !succeeded {
            let _ = execute_callback_function(state, CallbackKind::OnRebootFailed);
        }
    }
}

fn run_stub() -> u32 {
    unsafe {
        SetErrorMode(SEM_NOOPENFILEERRORBOX | SEM_FAILCRITICALERRORS);
    }

    // Harden DLL search order BEFORE init_os_info() or any dynamic DLL loads.
    let dll_dirs_hardened = harden_dll_search_order();
    let os_info = init_os_info();
    if !dll_dirs_hardened {
        preload_security_dlls();
    }

    if os_info.wv_maj < 6 {
        unsafe {
            let empty = [0u16; 1];
            let mut shfi: SHFILEINFOW = zeroed();
            SHGetFileInfoW(
                empty.as_ptr(),
                0,
                &mut shfi,
                size_of::<SHFILEINFOW>() as u32,
                0,
            );
        }
    }

    let hinstance = unsafe { GetModuleHandleW(null()) };
    let mut state = StubState::new(hinstance, os_info);

    // Parse raw Windows command line (unbounded up to 32 KiB)
    let raw_cmdline = unsafe {
        let ptr = windows_sys::Win32::System::Environment::GetCommandLineW();
        from_wide_ptr(ptr, 32768)
    };
    let parsed_cmd = parse_command_line(&raw_cmdline);
    state.set_cmdline(&parsed_cmd.state_command_line);
    state.real_cmds = parsed_cmd.real_cmds;
    if parsed_cmd.silent {
        state.with_exec_flags(|ef| ef.silent = 1);
    }
    if let Some(ref d) = parsed_cmd.install_dir {
        state.set_instdir(d);
    }

    // Resolve self executable path (`$EXEPATH`, `$EXEDIR`, `$EXEFILE`), growing on truncation.
    let mut exe_buf = vec![0u16; WIN32_PATH_BUF_LEN];
    let exe_path = loop {
        let n = unsafe { GetModuleFileNameW(null_mut(), exe_buf.as_mut_ptr(), exe_buf.len() as u32) }
            as usize;
        if n == 0 {
            break String::new();
        }
        if n < exe_buf.len() {
            break from_wide(&exe_buf[..n]);
        }
        if exe_buf.len() >= 32_768 {
            break from_wide(&exe_buf[..n.min(exe_buf.len())]);
        }
        exe_buf.resize((exe_buf.len() * 2).min(32_768), 0);
    };
    let (exe_dir, exe_file) = trim_slash_to_end(&exe_path);
    state.set_exe_path(&exe_path);
    state.set_exedir(exe_dir);
    state.set_exe_file(exe_file);

    // Resolve and validate temp directory (`$TEMP`)
    let mut fatal_err: Option<&'static str> = None;
    let mut ret: i32 = 0;

    let temp_dir = match resolve_temp_dir() {
        Some(t) => {
            state.set_temp_dir_var(&t);
            t
        }
        None => {
            fatal_err = Some(MSG_ERROR_WRITING_TEMP);
            String::new()
        }
    };

    if fatal_err.is_none() {
        match load_container_from_exe(
            &exe_path,
            parsed_cmd.cl_flags,
            hinstance,
            &temp_dir,
            parsed_cmd.silent,
        ) {
            Ok(loaded) => {
                if (loaded.effective_flags & FLAG_SILENT) != 0 {
                    state.with_exec_flags(|ef| ef.silent |= FLAG_SILENT as i32);
                }
                state.apply_loaded_container(loaded);
            }
            Err(e) => {
                fatal_err = Some(e.user_message());
            }
        }
    }

    // From this point on, `state` lives in a reference-counted `Arc<StubState>` so background
    // worker threads can hold strong ownership even if shutdown times out (zero stack UAF).
    let state = Arc::new(state);
    let _guard = ActiveStateGuard::install_arc(&state);

    let mut ole_initialized = false;
    if fatal_err.is_none() {
        let should_run_ui = if state.is_uninstaller {
            match handle_uninstaller_bootstrap(&state) {
                Ok(proceed) => proceed,
                Err(msg) => {
                    fatal_err = Some(msg);
                    false
                }
            }
        } else {
            true
        };

        if should_run_ui {
            let ole_hr = unsafe { OleInitialize(null()) };
            ole_initialized = ole_hr >= 0;

            state.with_exec_flags(|ef| ef.errlvl = -1);
            ret = ui_doinstall(&state);
        }
    }

    state.cleanup();
    if ole_initialized {
        unsafe {
            OleUninitialize();
        }
    }

    if let Some(err_msg) = fatal_err {
        my_message_box(
            &state,
            err_msg,
            MB_OK | MB_ICONSTOP | ((IDOK as u32) << 21),
        );
        return 2;
    }

    perform_reboot_if_requested(&state);
    schedule_non_admin_uninst_temp_cleanup(&state);

    let errlvl = state.exec_flags_snapshot().errlvl;
    if errlvl != -1 {
        errlvl as u32
    } else {
        ret as u32
    }
}

#[cfg(all(not(test), rsis_minimal_entry))]
extern "C" {
    fn __security_init_cookie();
}

/// Fail-closed C++ EH personality stub for `panic = "abort"` builds.
///
/// Prebuilt `libstd` objects reference `__CxxFrameHandler3` in unwind tables even under
/// `panic = "abort"`, which would otherwise pull in ~75 KiB of static `libvcruntime` C++ EH +
/// `libucrt` locale/stdio/math machinery that relies on CRT startup initialization. Since no Rust
/// code throws C++ exceptions under `panic = "abort"`, any unexpected dispatch aborts fail-closed.
#[cfg(all(not(test), rsis_minimal_entry))]
#[no_mangle]
#[allow(non_snake_case)]
pub unsafe extern "C" fn __CxxFrameHandler3() -> ! {
    std::process::abort()
}

/// Minimal `wcslen` avoiding a static `libucrt` dependency (referenced only by `libstd` backtrace).
#[cfg(all(not(test), rsis_minimal_entry))]
#[no_mangle]
pub unsafe extern "C" fn wcslen(s: *const u16) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while *s.add(len) != 0 {
        len += 1;
    }
    len
}

#[cfg(all(not(test), rsis_minimal_entry))]
#[inline(never)]
fn rsis_stub_main() -> ! {
    let code = run_stub();
    unsafe {
        ExitProcess(code);
    }
}

#[cfg(all(not(test), rsis_minimal_entry))]
#[no_mangle]
pub unsafe extern "C" fn rsis_stub_entry() -> ! {
    __security_init_cookie();
    rsis_stub_main();
}

#[cfg(not(all(not(test), rsis_minimal_entry)))]
fn main() {
    let code = run_stub();
    unsafe {
        ExitProcess(code);
    }
}
