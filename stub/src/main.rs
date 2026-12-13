//! `stub`: Modular Win32 Rust NSIS v3.12 installer/uninstaller stub executable.
//!
//! Faithful Rust port of `ref/nsis/Source/exehead/Main.c` lifecycle:
//! 1. Error mode, OS version detection, DLL search-order hardening, Common Controls & OLE init
//! 2. Command-line parsing (`/S`, `/NCRC`, `/D=...`)
//! 3. Temp directory discovery and validation (`%TEMP%` -> `%WINDIR%\Temp` -> Low IL `%TEMP%\Low`)
//! 4. Overlay discovery, CRC32 verification (`IDD_VERIFY`), header decompression & block parsing
//! 5. Uninstaller self-copy (`%TEMP%\~nsu%X.tmp\Un.exe` + `_?=<dir>` re-exec + reboot cleanup)
//! 6. `ui_doinstall` (language selection, `InstallDirRegKey`, `.onInit`, GUI/silent install, callbacks)
//! 7. Cleanup (`Plugins_UnloadAll`, `$PLUGINSDIR` removal, OLE uninit, reboot trigger, exit code)

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod bgbg;
mod cmdline;
mod components;
mod exec;
mod fileform;
mod plugin;
mod resource_ids;
mod state;
mod string_eval;
mod tchar;
mod ui;
mod win32_util;

#[cfg(test)]
mod tests;

use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use rsis::format::{CallbackKind, DEL_DIR, FH_FLAGS_SILENT, NSIS_MAX_STRLEN};
use windows_sys::Win32::Foundation::{CloseHandle, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileW, DeleteFileW, GetFileAttributesW, GetTempPathW, FILE_ATTRIBUTE_REPARSE_POINT,
};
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
    ExitProcess, GetCurrentProcess, OpenProcessToken,
};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, ICC_LISTVIEW_CLASSES, ICC_PROGRESS_CLASS, ICC_STANDARD_CLASSES,
    ICC_TREEVIEW_CLASSES, INITCOMMONCONTROLSEX,
};
use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::{IDOK, MB_ICONSTOP, MB_OK};

use crate::cmdline::{extract_uninstaller_orig_dir, parse_command_line};
use crate::exec::execute_callback_function;
use crate::fileform::load_headers_from_exe;
use crate::resource_ids::{MSG_ERROR_WRITING_TEMP, MSG_UNINST_INIT_ERROR};
use crate::state::{ActiveStateGuard, StubState};
use crate::string_eval::get_nsis_string;
use crate::tchar::{
    add_trailing_slash, from_wide, from_wide_ptr, push_u16_hex_upper, to_wide, trim_slash_to_end,
    validate_filename_str, validpathspec,
};
use crate::ui::ui_doinstall;
use crate::win32_util::{
    create_normal_directory, create_restricted_directory, file_exists, get_system_proc,
    init_os_info, is_valid_instpath, move_file_on_reboot, my_create_process, my_delete,
    my_get_temp_file_name, my_message_box, preload_security_dlls, user_is_admin_grp_member,
};

/// Validates and initializes a candidate temp directory (matching `ValidateTempDir` in `Main.c`).
fn validate_temp_dir(dir: &mut String) -> Option<String> {
    *dir = validate_filename_str(dir);
    if !validpathspec(dir) {
        return None;
    }
    add_trailing_slash(dir);
    let _ = create_normal_directory(dir);
    my_get_temp_file_name(dir)
}

/// Discovers a writable temp directory (`%TEMP%` -> `%WINDIR%\Temp` -> Low IL `%TEMP%\Low`).
fn resolve_temp_dir() -> Option<String> {
    let mut buf = [0u16; NSIS_MAX_STRLEN];
    unsafe {
        GetTempPathW(buf.len() as u32, buf.as_mut_ptr());
    }
    let mut temp = from_wide(&buf);
    if let Some(probe_file) = validate_temp_dir(&mut temp) {
        let w = to_wide(&probe_file);
        unsafe {
            DeleteFileW(w.as_ptr());
        }
        return Some(temp);
    }

    // Fallback 1: %WINDIR%\Temp
    let mut win_buf = [0u16; NSIS_MAX_STRLEN];
    unsafe {
        GetWindowsDirectoryW(win_buf.as_mut_ptr(), (NSIS_MAX_STRLEN - 5) as u32);
    }
    let mut win_temp = from_wide(&win_buf);
    win_temp.push_str("\\Temp");
    if let Some(probe_file) = validate_temp_dir(&mut win_temp) {
        let w = to_wide(&probe_file);
        unsafe {
            DeleteFileW(w.as_ptr());
        }
        return Some(win_temp);
    }

    // Fallback 2 (non-admin Low IL): %TEMP%\Low
    if user_is_admin_grp_member() {
        return None;
    }
    let mut low_buf = [0u16; NSIS_MAX_STRLEN];
    unsafe {
        GetTempPathW((NSIS_MAX_STRLEN - 4) as u32, low_buf.as_mut_ptr());
    }
    let mut low_temp = from_wide(&low_buf);
    low_temp.push_str("Low");
    let k_temp = to_wide("TEMP");
    let k_tmp = to_wide("TMP");
    let v_low = to_wide(&low_temp);
    unsafe {
        SetEnvironmentVariableW(k_temp.as_ptr(), v_low.as_ptr());
        SetEnvironmentVariableW(k_tmp.as_ptr(), v_low.as_ptr());
    }
    if let Some(probe_file) = validate_temp_dir(&mut low_temp) {
        let w = to_wide(&probe_file);
        unsafe {
            DeleteFileW(w.as_ptr());
        }
        return Some(low_temp);
    }
    None
}

/// Handles uninstaller self-copy to `%TEMP%\~nsu%X.tmp\Un.exe` + `_?=<dir>` re-exec (`Main.c` lines 328-422).
/// Returns:
/// - `Ok(true)` if we should continue running the uninstaller UI/logic (`_?=` was present)
/// - `Ok(false)` if we spawned the temporary copy and should exit cleanly
/// - `Err(msg)` on fatal uninstaller initialization error
fn handle_uninstaller_bootstrap(state: &StubState) -> Result<bool, &'static str> {
    let cmdline = state.cmdline();
    if let Some((prefix, orig_dir)) = extract_uninstaller_orig_dir(&cmdline) {
        let prefix_owned = String::from(prefix);
        let orig_dir_owned = String::from(orig_dir);
        state.set_cmdline(&prefix_owned);
        if is_valid_instpath(state.header_flags(), &orig_dir_owned) {
            state.set_instdir(&orig_dir_owned);
            state.set_outdir(&orig_dir_owned);
            return Ok(true);
        }
        return Err(MSG_UNINST_INIT_ERROR);
    }

    // Copy self to %TEMP%\~nsu%X.tmp\Un.exe and re-launch with _?=<orig_dir>
    let admin = user_is_admin_grp_member();
    let base_temp = state.temp_dir_var();
    state.set_var(0, &state.real_cmds);

    if state.instdir().is_empty() {
        let exedir = state.exedir();
        state.set_instdir(&exedir);
    }

    let (str_uninstchild, str_uninstcmd) = {
        let core = state.lock_core();
        (core.header.str_uninstchild, core.header.str_uninstcmd)
    };

    let exe_path = state.exe_path();
    let exe_path_w = to_wide(&exe_path);

    for tries in 1u16..=u16::MAX {
        let mut retry = 0u32;
        loop {
            let mut sub_temp = String::with_capacity(base_temp.len() + 14);
            sub_temp.push_str(&base_temp);
            sub_temp.push_str("~nsu");
            push_u16_hex_upper(&mut sub_temp, tries);
            sub_temp.push_str(".tmp");

            state.set_temp_dir_var(&sub_temp);
            let unexe = get_nsis_string(state, str_uninstchild);
            let unexe_w = to_wide(&unexe);

            let ec = if admin {
                create_restricted_directory(&sub_temp)
            } else {
                create_normal_directory(&sub_temp)
            };

            if ec != 0 {
                // Safe cleanup of stale previous uninstaller (Bug #1296)
                let attr = unsafe { GetFileAttributesW(unexe_w.as_ptr()) };
                if (attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                    && unsafe { DeleteFileW(unexe_w.as_ptr()) } != 0
                {
                    my_delete(state, &sub_temp, DEL_DIR);
                    if retry == 0 {
                        retry += 1;
                        continue;
                    }
                }
                break; // Try next ~nsuX.tmp number
            }

            let sub_w = to_wide(&sub_temp);
            unsafe {
                SetCurrentDirectoryW(sub_w.as_ptr());
            }
            move_file_on_reboot(&sub_temp, None, state);

            if unsafe { CopyFileW(exe_path_w.as_ptr(), unexe_w.as_ptr(), 1) } != 0 {
                move_file_on_reboot(&unexe, None, state);
                let unexecmd = get_nsis_string(state, str_uninstcmd);
                if let Some(h_proc) = my_create_process(&unexecmd) {
                    unsafe {
                        CloseHandle(h_proc);
                    }
                    return Ok(false);
                } else if retry == 0 && file_exists(&unexe).is_none() {
                    retry += 1;
                    continue;
                }
            }
            return Err(MSG_UNINST_INIT_ERROR);
        }
    }

    Err(MSG_UNINST_INIT_ERROR)
}

/// Triggers system reboot when `EW_REBOOT` was invoked (`Main.c` lines 447-466).
fn perform_reboot_if_requested(state: &StubState) {
    if state.exec_flags_snapshot().reboot_called == 0 {
        return;
    }

    const SHUTDOWN_FORCE_OTHERS: u32 = 0x0000_0001;
    const SHUTDOWN_RESTART: u32 = 0x0000_0004;
    const SHUTDOWN_GRACE_OVERRIDE: u32 = 0x0000_0020;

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
            let flags = SHUTDOWN_RESTART | SHUTDOWN_FORCE_OTHERS | SHUTDOWN_GRACE_OVERRIDE;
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

    let os_info = init_os_info();
    preload_security_dlls(&os_info);

    // Initialize Common Controls (TreeView, ListView, ProgressBar, Standard classes)
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_TREEVIEW_CLASSES
                | ICC_LISTVIEW_CLASSES
                | ICC_PROGRESS_CLASS
                | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);
    }

    let ole_hr = unsafe { OleInitialize(null()) };

    // Bug #1008632 workaround: warm up special folder IDLs via SHGetFileInfo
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

    let hinstance = unsafe { GetModuleHandleW(null()) };
    let mut state = StubState::new(hinstance, os_info);
    state.set_ole_hr(ole_hr);

    // Parse raw Windows command line
    let raw_cmdline = unsafe {
        let ptr = windows_sys::Win32::System::Environment::GetCommandLineW();
        from_wide_ptr(ptr, NSIS_MAX_STRLEN * 4)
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

    // Resolve self executable path (`$EXEPATH`, `$EXEDIR`, `$EXEFILE`)
    let mut exe_buf = [0u16; NSIS_MAX_STRLEN];
    unsafe {
        GetModuleFileNameW(null_mut(), exe_buf.as_mut_ptr(), exe_buf.len() as u32);
    }
    let exe_path = from_wide(&exe_buf);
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
        match load_headers_from_exe(
            &exe_path,
            parsed_cmd.cl_flags,
            hinstance,
            &temp_dir,
            parsed_cmd.silent,
        ) {
            Ok(loaded) => {
                if (loaded.effective_flags & FH_FLAGS_SILENT) != 0 {
                    state.with_exec_flags(|ef| ef.silent |= FH_FLAGS_SILENT as i32);
                }
                state.apply_parsed_headers(
                    loaded.first_header,
                    loaded.blocks,
                    loaded.datablock,
                );
            }
            Err(e) => {
                fatal_err = Some(e.nsis_message());
            }
        }
    }

    // From this point on, `state` is strictly shared (`&StubState`); no `&mut StubState` exists.
    let state = state;
    let _guard = ActiveStateGuard::install(&state);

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
            state.with_exec_flags(|ef| ef.errlvl = -1);
            ret = ui_doinstall(&state);
        }
    }

    state.cleanup();
    unsafe {
        OleUninitialize();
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

    let errlvl = state.exec_flags_snapshot().errlvl;
    if errlvl != -1 {
        errlvl as u32
    } else {
        ret as u32
    }
}

fn main() {
    let code = run_stub();
    unsafe {
        ExitProcess(code);
    }
}
