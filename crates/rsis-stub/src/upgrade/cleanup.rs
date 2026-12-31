#![allow(dead_code, unused_imports)]
use std::ptr::{null, null_mut};

use rsis_core::common::RegRoot;
use rsis_core::identity::{
    constant_time_eq_ascii, evaluate_upgrade_auth, normalize_sha256_hex, upgrade_auth_error_message,
    BinarySignatureState, UpgradeAuthOutcome, UpgradeAuthRequest, LEGACY_MIGRATION_AUTO,
    UPGRADE_ERR_AUTH_LEGACY_BLOCKED, UPGRADE_ERR_AUTH_SIGNATURE_INVALID,
    UPGRADE_ERR_AUTH_TARGET_MISSING,
};
use rsis_core::pak::is_valid_magic;
use rsis_core::vm::{
    parse_receipt_footer, resolve_concrete_reg_root, ConstValue, HostOp, KnownFolderId,
    ReceiptEnvRemoval, RsisInstallReceipt, UiStringId, VmInstr, MAX_RECEIPT_BYTES,
    RECEIPT_FLAG_CUSTOM_UNINSTALL, RECEIPT_FLAG_DELETE_INSTDIR, RECEIPT_FOOTER_SIZE,
    RECEIPT_MAGIC, RECEIPT_REC_DIR, RECEIPT_REC_ENV, RECEIPT_REC_FILE, RECEIPT_REC_INI,
    RECEIPT_REC_REG_KEY_IF_EMPTY, RECEIPT_REC_REG_VALUE, RECEIPT_REC_SHORTCUT,
    RECEIPT_REC_UNINSTALLER, UPGRADE_MODE_IN_PLACE, UPGRADE_MODE_NONE,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BAD_PATHNAME, ERROR_FILE_NOT_FOUND,
    ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HWND, INVALID_HANDLE_VALUE, LPARAM,
};
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileSizeEx, GetFullPathNameW, SetFilePointerEx, FILE_BEGIN, FILE_END, OPEN_EXISTING,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::WindowsProgramming::WritePrivateProfileStringW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, IDNO, IDYES, MB_ICONEXCLAMATION, MB_YESNO, SMTO_ABORTIFHUNG,
    WM_SETTINGCHANGE,
};

use crate::authenticode::{
    verify_authenticode_state, verify_authenticode_state_with_handle,
    verify_self_authenticode_state,
};
use crate::container::{
    probe_rsis_container_from_source, ImageSource, PeChecksum, RsisContainerProbe,
};
use crate::state::{StubState, UpgradeAuthFailureInfo};
use crate::tchar::{
    from_wide, str_contains_sub, str_eq_ignore_case, to_wide, validate_filename_str,
    WIN32_PATH_BUF_LEN,
};
use crate::ui::update_status_text_raw;
use crate::vm::{host_process_kill, parse_reg_root_enum, Value};
use crate::win32_util::{
    decode_reg_utf16_str, env_set_var_path, file_exists, get_reg_root_key_from_enum,
    get_system_proc, has_parent_dir_segment, has_reparse_point_between,
    my_create_process_with_app_and_dir, my_delete, my_message_box, my_open_file_no_reparse,
    my_read_file, my_write_file, quote_cmdline_arg, reg_delete_script_key, reg_delete_value,
    reg_key_open, reg_query_value_raw, resolve_known_folder_id, user_is_admin_grp_member, DEL_DIR,
    DELREGKEY_ONLYIFNOSUBKEYS, DELREGKEY_ONLYIFNOVALUES,
};

/// XOR-obfuscated legacy NSIS firstheader signature (`\xEF\xBE\xAD\xDE` + 12-byte magic) XORed
/// with `0x5A` so zero legacy branding literals appear anywhere in compiled stub binaries.
const LEGACY_NSIS_SIG_KEY: u8 = 0x5A;
const LEGACY_NSIS_SIG_XOR: [u8; 16] = [
    0xB5, 0xE4, 0xF7, 0x84, 0x14, 0x2F, 0x36, 0x36, 0x29, 0x35, 0x3C, 0x2E, 0x13, 0x34, 0x29,
    0x2E,
];

/// Maximum prefix bytes scanned when probing whether a legacy uninstaller is RSIS/NSIS.
const MAX_UNINST_PROBE_BYTES: u64 = 16 * 1024 * 1024;

use super::paths::*;
use super::receipt::*;

// ============================================================================
// In-Process Receipt Cleanup & Diff-Pruning Engine
// ============================================================================

/// Removes artifacts tracked in `prev`.
///
/// When `keep` is `None` (`reinstall` or moved directory), removes all tracked artifacts from
/// `prev` (including `prev.uninstaller_path` and non-recursive `prev.install_dir` if flagged).
/// When `keep` is `Some(new_rec)` (`inPlace` same-directory upgrade), removes **only** artifacts
/// that were present in `prev` and are NOT present in `new_rec`.
///
/// Returns `0` on success, or a non-zero Win32 error code if an existing tracked file refused
/// deletion (e.g. still locked by another process).
pub(super) fn execute_receipt_cleanup(
    state: &StubState,
    prev: &RsisInstallReceipt,
    keep: Option<&RsisInstallReceipt>,
    arp_key: Option<&(RegRoot, String)>,
) -> u32 {
    let ef = state.exec_flags_snapshot();
    let mut first_error: u32 = 0;
    let allowed_shortcut_roots = collect_allowed_shortcut_roots(state);
    let scanned_scopes = scan_declared_vm_scopes(state);
    let allowed_reg_prefixes = collect_allowed_reg_prefixes(state, arp_key, keep, &scanned_scopes);
    let declared_env_names = collect_declared_env_names(keep, &scanned_scopes);

    // 1. Files (reverse order -- strictly constrained beneath authorized `prev.install_dir`)
    for path in prev.files.iter().rev() {
        if !is_within_dir(&prev.install_dir, path)
            || has_reparse_point_between(&prev.install_dir, path)
        {
            continue;
        }
        if let Some(new_rec) = keep {
            if contains_path_ci(&new_rec.files, path) {
                continue;
            }
        }
        if file_exists(path).is_some() {
            let _ = my_delete(state, path, 0);
            if file_exists(path).is_some() && first_error == 0 {
                let gle = unsafe { GetLastError() };
                first_error = if gle != 0 { gle } else { ERROR_SHARING_VIOLATION };
            }
        }
    }

    // 2. Shortcuts (reverse order -- strictly `.lnk` / `.url` beneath install_dir or known roots)
    for link in prev.shortcuts.iter().rev() {
        if !is_safe_receipt_shortcut_path(link, &prev.install_dir, &allowed_shortcut_roots) {
            continue;
        }
        let sc_base = if is_within_dir(&prev.install_dir, link) {
            Some(prev.install_dir.as_str())
        } else {
            allowed_shortcut_roots
                .iter()
                .find(|r| is_within_dir(r, link))
                .map(String::as_str)
        };
        if sc_base.is_some_and(|b| has_reparse_point_between(b, link)) {
            continue;
        }
        if let Some(new_rec) = keep {
            if contains_path_ci(&new_rec.shortcuts, link) {
                continue;
            }
        }
        if file_exists(link).is_some() {
            let _ = my_delete(state, link, 0);
        }
    }

    // 3. INI keys (reverse order -- strictly inside `prev.install_dir` with zero reparse points)
    for (file, section, key) in prev.ini_keys.iter().rev() {
        if !is_within_dir(&prev.install_dir, file)
            || has_reparse_point_between(&prev.install_dir, file)
            || section.is_empty()
            || key.is_empty()
        {
            continue;
        }
        if let Some(new_rec) = keep {
            if new_rec.ini_keys.iter().any(|(f, s, k)| {
                same_win_path(f, file)
                    && str_eq_ignore_case(s, section)
                    && str_eq_ignore_case(k, key)
            }) {
                continue;
            }
        }
        if file_exists(file).is_some() {
            let path_w = to_wide(file);
            let sec_w = to_wide(section);
            let key_w = to_wide(key);
            unsafe {
                WritePrivateProfileStringW(sec_w.as_ptr(), key_w.as_ptr(), null(), path_w.as_ptr());
            }
        }
    }

    // 4. Registry values (reverse order -- strictly app-declared prefixes / uninstall key)
    for (root_enum, subkey, name) in prev.reg_values.iter().rev() {
        let concrete_root = resolve_concrete_reg_root(*root_enum, ef.all_user_var != 0);
        if !is_reg_removal_allowed(concrete_root, subkey, &allowed_reg_prefixes) {
            continue;
        }
        if let Some(new_rec) = keep {
            if new_rec.reg_values.iter().any(|(r, sk, n)| {
                *r == *root_enum
                    && str_eq_ignore_case(sk, subkey)
                    && str_eq_ignore_case(n, name)
            }) {
                continue;
            }
        }
        let hroot = get_reg_root_key_from_enum(concrete_root, ef.all_user_var);
        let _ = reg_delete_value(&state.os_info, ef.reg_view_sam_bits(), hroot, subkey, name);
    }

    // 5. Environment / PATH removals (reverse order -- strictly scoped)
    for ev in prev.env_removals.iter().rev() {
        if !is_env_removal_allowed(ev, &prev.install_dir, &declared_env_names) {
            continue;
        }
        if let Some(new_rec) = keep {
            if new_rec.env_removals.iter().any(|n| {
                n.scope == ev.scope
                    && n.mode == ev.mode
                    && str_eq_ignore_case(&n.name, &ev.name)
                    && str_eq_ignore_case(&n.value, &ev.value)
            }) {
                continue;
            }
        }
        remove_receipt_env_entry(state, &ef, ev);
    }

    // 6. Registry keys removed only if empty (reverse order -- strictly app-declared prefixes)
    let only_if_empty_flags = DELREGKEY_ONLYIFNOSUBKEYS | DELREGKEY_ONLYIFNOVALUES;
    for (root_enum, subkey) in prev.reg_keys_if_empty.iter().rev() {
        let concrete_root = resolve_concrete_reg_root(*root_enum, ef.all_user_var != 0);
        if !is_reg_removal_allowed(concrete_root, subkey, &allowed_reg_prefixes) {
            continue;
        }
        if let Some(new_rec) = keep {
            if new_rec
                .reg_keys_if_empty
                .iter()
                .any(|(r, sk)| *r == *root_enum && str_eq_ignore_case(sk, subkey))
            {
                continue;
            }
        }
        let hroot = get_reg_root_key_from_enum(concrete_root, ef.all_user_var);
        let _ = reg_delete_script_key(
            &state.os_info,
            ef.reg_view_sam_bits(),
            ef.all_user_var,
            hroot,
            subkey,
            only_if_empty_flags,
        );
    }

    // 7. Previous uninstaller binary (strictly inside `prev.install_dir`; skipped in same-path `inPlace`)
    if is_within_dir(&prev.install_dir, &prev.uninstaller_path)
        && !has_reparse_point_between(&prev.install_dir, &prev.uninstaller_path)
    {
        let keep_uninstaller = keep
            .is_some_and(|new_rec| same_win_path(&prev.uninstaller_path, &new_rec.uninstaller_path));
        if !keep_uninstaller && file_exists(&prev.uninstaller_path).is_some() {
            let _ = my_delete(state, &prev.uninstaller_path, 0);
            if file_exists(&prev.uninstaller_path).is_some() && first_error == 0 {
                let gle = unsafe { GetLastError() };
                first_error = if gle != 0 { gle } else { ERROR_SHARING_VIOLATION };
            }
        }
    }

    // 8. Subdirectories deepest-first (STRICTLY non-recursive, constrained to `prev.install_dir`
    //    or parents of tracked safe shortcuts beneath known roots)
    let mut dirs_sorted: Vec<&String> = prev.dirs.iter().collect();
    dirs_sorted.sort_by(|a, b| {
        let da = a.matches('\\').count();
        let db = b.matches('\\').count();
        db.cmp(&da).then_with(|| b.cmp(a))
    });
    for dir in dirs_sorted {
        let allowed_dir = (is_within_dir(&prev.install_dir, dir)
            && !has_reparse_point_between(&prev.install_dir, dir))
            || (is_safe_receipt_path(dir)
                && prev.shortcuts.iter().any(|s| {
                    is_safe_receipt_shortcut_path(s, &prev.install_dir, &allowed_shortcut_roots)
                        && is_within_dir(dir, s)
                        && !has_reparse_point_between(dir, s)
                }));
        if !allowed_dir {
            continue;
        }
        if let Some(new_rec) = keep {
            if contains_path_ci(&new_rec.dirs, dir) {
                continue;
            }
        }
        let _ = my_delete(state, dir, DEL_DIR);
    }

    // 9. Previous `$INSTDIR` itself if empty (never deleted in same-dir `inPlace` mode)
    if keep.is_none()
        && (prev.flags & RECEIPT_FLAG_DELETE_INSTDIR) != 0
        && is_safe_receipt_path(&prev.install_dir)
    {
        let _ = my_delete(state, &prev.install_dir, DEL_DIR);
    }

    first_error
}

fn remove_receipt_env_entry(
    state: &StubState,
    ef: &crate::state::ExecFlags,
    ev: &ReceiptEnvRemoval,
) {
    let all_users = ev.scope != 0;
    if ev.mode == 3 {
        let _ = env_set_var_path(
            &state.os_info,
            ef.reg_view_sam_bits(),
            all_users,
            &ev.name,
            &ev.value,
            false,
            false,
        );
    } else {
        let (root, subkey) = if all_users {
            (
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            )
        } else {
            (HKEY_CURRENT_USER, "Environment")
        };
        if reg_delete_value(
            &state.os_info,
            ef.reg_view_sam_bits(),
            root,
            subkey,
            &ev.name,
        ) {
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
    }
}

// ============================================================================
// External Uninstaller Fallback (Legacy NSIS/Inno/MSI & Custom Uninstall Hooks)
// ============================================================================

/// Extracts the executable path from an ARP `QuietUninstallString` / `UninstallString` command.
///
/// Handles:
/// - Quoted commands: `"C:\Program Files\App\uninstall.exe" /S`
/// - Unquoted full paths containing spaces (verified via `exists_fn`)
/// - Unquoted paths with spaces + trailing arguments (`C:\Program Files\App\uninstall.exe /S`)
/// - Simple unquoted `exe args...`
pub(crate) fn parse_uninstall_exe_path<F: Fn(&str) -> bool>(
    raw_cmd: &str,
    exists_fn: F,
) -> String {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if let Some(rest) = trimmed.strip_prefix('"') {
        return match rest.find('"') {
            Some(end) => rest[..end].trim().to_string(),
            None => rest.trim().to_string(),
        };
    }

    if exists_fn(trimmed) {
        return trimmed.to_string();
    }

    // Try progressively shorter prefixes ending at whitespace (handles unquoted paths with spaces).
    let bytes = trimmed.as_bytes();
    for i in (1..bytes.len()).rev() {
        if bytes[i].is_ascii_whitespace() {
            let candidate = trimmed[..i].trim();
            if !candidate.is_empty() && exists_fn(candidate) {
                return candidate.to_string();
            }
        }
    }

    // Fall back to the first whitespace-delimited token so missing-exe reporting returns the exe.
    match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => trimmed[..idx].to_string(),
        None => trimmed.to_string(),
    }
}

pub(super) fn resolve_parent_full_path(exe_path: &str) -> String {
    let mut query = String::with_capacity(exe_path.len() + 3);
    query.push_str(exe_path);
    query.push_str("\\..");
    let q_w = to_wide(&query);
    let mut buf = [0u16; WIN32_PATH_BUF_LEN];
    let n = unsafe { GetFullPathNameW(q_w.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), null_mut()) };
    if n > 0 && (n as usize) < buf.len() {
        normalize_win_path(&from_wide(&buf[..n as usize]))
    } else {
        match exe_path.rfind('\\') {
            Some(pos) => normalize_win_path(&exe_path[..pos]),
            None => String::new(),
        }
    }
}

fn has_in_place_flag(cmd: &str) -> bool {
    str_contains_sub(cmd, " _?=") || str_contains_sub(cmd, "\t_?=")
}

/// Checks a 512-byte-aligned block for either `RSISPAK` v1 magic or legacy NSIS firstheader magic.
pub(crate) fn matches_rsis_or_legacy_nsis_block(block: &[u8]) -> bool {
    if block.len() >= 8 {
        let mut hdr = [0u8; 8];
        hdr.copy_from_slice(&block[..8]);
        if is_valid_magic(&hdr) {
            return true;
        }
    }
    if block.len() >= 4 + LEGACY_NSIS_SIG_XOR.len() {
        let mut nsis_match = true;
        for (i, &enc) in LEGACY_NSIS_SIG_XOR.iter().enumerate() {
            if (block[4 + i] ^ LEGACY_NSIS_SIG_KEY) != enc {
                nsis_match = false;
                break;
            }
        }
        if nsis_match {
            return true;
        }
    }
    false
}

/// Inspects an already-open [`ImageSource`] to determine if it is an RSIS or legacy NSIS
/// uninstaller (which supports the `_?=<dir>` synchronous in-place flag).
pub(super) fn is_rsis_or_nsis_uninstaller_from_source(source: &ImageSource) -> bool {
    let Ok(file_size) = source.len() else {
        return false;
    };
    if file_size < 512 {
        return false;
    }

    let total = file_size.min(MAX_UNINST_PROBE_BYTES);
    let mut found = false;
    let mut buf = [0u8; 64 * 1024];

    let mut pos: u64 = 0;
    while pos < total && !found {
        let to_read = (total - pos).min(buf.len() as u64) as usize;
        if source.read_exact_at(pos, &mut buf[..to_read]).is_err() || to_read < 32 {
            break;
        }
        let mut off = 0usize;
        while off + 32 <= to_read {
            if matches_rsis_or_legacy_nsis_block(&buf[off..]) {
                found = true;
                break;
            }
            off += 512;
        }
        pos += to_read as u64;
    }
    found
}

fn has_silent_switch(cmd: &str) -> bool {
    cmd.split_whitespace()
        .any(|tok| tok == "/S" || tok == "\"/S\"")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_external_uninstaller(
    state: &StubState,
    uninst_cmd: &str,
    required_sig: Option<(&str, &[String])>,
    mut pinned_source: Option<ImageSource>,
    already_verified: bool,
    already_probed_rsis_or_nsis: bool,
    want_silent: bool,
) -> u32 {
    let trimmed = uninst_cmd.trim();
    if trimmed.is_empty() {
        return 0;
    }

    let exe_path = parse_uninstall_exe_path(trimmed, |p| file_exists(p).is_some());
    if exe_path.is_empty() || file_exists(&exe_path).is_none() {
        return ERROR_BAD_PATHNAME;
    }

    // Open and pin the executable with `FILE_SHARE_READ` (no write/delete sharing) across
    // verification AND `CreateProcessW`, preventing binary swap TOCTOU before launch.
    if pinned_source.is_none() {
        let h = my_open_file_no_reparse(&exe_path, GENERIC_READ, OPEN_EXISTING);
        if h == INVALID_HANDLE_VALUE {
            return if required_sig.is_some() {
                UPGRADE_ERR_AUTH_SIGNATURE_INVALID
            } else {
                ERROR_BAD_PATHNAME
            };
        }
        pinned_source = Some(ImageSource::from_handle(h));
    }

    // When `verifyPublisher` is enabled and `verifyTarget` differs from the external uninstaller
    // being executed, verify the pinned binary's Authenticode signature before spawning it.
    if let Some((expected_spki, auth_keys)) = required_sig {
        if !already_verified {
            let sig = pinned_source
                .as_ref()
                .and_then(|src| {
                    src.with_raw_handle(|h| verify_authenticode_state_with_handle(&exe_path, h))
                })
                .unwrap_or(BinarySignatureState::Unsigned);
            let ok = match sig {
                BinarySignatureState::Valid { spki_sha256, .. } => {
                    constant_time_eq_ascii(&spki_sha256, expected_spki)
                        || auth_keys.iter().any(|raw| {
                            normalize_sha256_hex(raw)
                                .is_some_and(|n| constant_time_eq_ascii(&n, &spki_sha256))
                        })
                }
                _ => false,
            };
            if !ok {
                return UPGRADE_ERR_AUTH_SIGNATURE_INVALID;
            }
        }
    }

    let old_inst_dir = resolve_parent_full_path(&exe_path);
    let is_rsis_or_nsis = if already_verified {
        already_probed_rsis_or_nsis
    } else {
        pinned_source
            .as_ref()
            .is_some_and(is_rsis_or_nsis_uninstaller_from_source)
    };

    // For verified RSIS/NSIS uninstallers, construct a clean command line directly from `exe_path`
    // (never forwarding arbitrary untrusted trailing HKCU ARP arguments) and always pass `/S`
    // when running silently.
    let exec_cmd = if is_rsis_or_nsis {
        let mut s = quote_cmdline_arg(&exe_path);
        if want_silent || has_silent_switch(trimmed) {
            s.push_str(" /S");
        }
        if !old_inst_dir.is_empty() {
            s.push_str(" _?=");
            s.push_str(&old_inst_dir);
        }
        s
    } else {
        let _ = has_in_place_flag(trimmed);
        trimmed.to_string()
    };

    update_status_text_raw(state, "Uninstalling previous version...");
    let workdir = (!old_inst_dir.is_empty()).then_some(old_inst_dir.as_str());
    // Keep `pinned_source` open (FILE_SHARE_READ) across CreateProcessW so the verified executable
    // cannot be swapped or overwritten before the OS maps it!
    let Some(h_proc) = my_create_process_with_app_and_dir(Some(&exe_path), &exec_cmd, workdir) else {
        let gle = unsafe { GetLastError() };
        return if gle != 0 { gle } else { ERROR_BAD_PATHNAME };
    };

    let mut exit_code: u32 = 0;
    unsafe {
        WaitForSingleObject(h_proc, INFINITE);
        GetExitCodeProcess(h_proc, &mut exit_code);
        CloseHandle(h_proc);
    }
    // Release pinned handle only AFTER the child uninstaller exits and before unlinking it.
    drop(pinned_source);

    // Only clean up executable + parent directory when the executed binary is a verified
    // RSIS/NSIS uninstaller that ran synchronously in-place (`_?=`).
    if exit_code == 0 && is_rsis_or_nsis {
        if is_safe_receipt_path(&exe_path) && file_exists(&exe_path).is_some() {
            let _ = my_delete(state, &exe_path, 0);
        }
        if is_safe_receipt_path(&old_inst_dir) {
            let _ = my_delete(state, &old_inst_dir, DEL_DIR);
        }
    }

    exit_code
}
