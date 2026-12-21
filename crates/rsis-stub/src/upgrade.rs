//! RSIS-native structured install receipt (bundled inside `uninstall.exe`) & in-process upgrade engine.
//!
//! Eliminates legacy NSIS reinstall workarounds (`_?=` string splicing, hidden uninstall
//! sections, child-process races) AND keeps the Windows Registry free of binary blobs:
//! - On install, `HostOp::WriteInstallReceipt` appends a self-delimiting `RSISREC\x01` +
//!   `RSISRFT1` trailer directly to `uninstall.exe` (preserving valid `RSISPAK` SHA-256
//!   verification and updating the PE CheckSum).
//! - On upgrade, `HostOp::UpgradePrevious` reads the receipt trailer directly from the previous
//!   `uninstall.exe` (read-only, zero subprocess) — located via ARP `InstallLocation` /
//!   `UninstallString` when ARP is enabled, or directly in `$INSTDIR` for zero-registry installs —
//!   and cleans or diff-prunes tracked artifacts in-process while preserving user files.
//! - Automatically falls back to synchronous external uninstaller execution when upgrading over
//!   a non-RSIS installer (legacy NSIS/Inno/MSI) or an RSIS install with custom imperative
//!   uninstall hooks (`RECEIPT_FLAG_CUSTOM_UNINSTALL`).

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
    CloseHandle, GetLastError, ERROR_BAD_PATHNAME, ERROR_SHARING_VIOLATION, GENERIC_READ,
    GENERIC_WRITE, HWND, INVALID_HANDLE_VALUE, LPARAM,
};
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

use crate::authenticode::{verify_authenticode_state, verify_authenticode_state_with_handle};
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
    has_parent_dir_segment, has_reparse_point_between, my_create_process_with_app_and_dir,
    my_delete, my_message_box, my_open_file_no_reparse, my_read_file, my_write_file,
    quote_cmdline_arg, reg_delete_script_key, reg_delete_value, reg_key_open, reg_query_value_raw,
    resolve_known_folder_id, user_is_admin_grp_member, DEL_DIR, DELREGKEY_ONLYIFNOSUBKEYS,
    DELREGKEY_ONLYIFNOVALUES,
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

// ============================================================================
// Path & Deduplication Helpers (zero HashSet/BTreeMap binary bloat)
// ============================================================================

pub(crate) fn normalize_win_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Convert forward slashes before `validate_filename_str` (which strips `/`).
    let mut slashed = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        slashed.push(if ch == '/' { '\\' } else { ch });
    }
    let validated = validate_filename_str(&slashed);

    // Preserve UNC (`\\server\...`) or extended (`\\?\...`) leading double-backslash,
    // collapsing any repeated `\\` separators in the path body.
    let preserve_prefix = if validated.starts_with(r"\\?\") {
        4
    } else if validated.starts_with(r"\\") {
        2
    } else {
        0
    };
    let mut collapsed = String::with_capacity(validated.len());
    collapsed.push_str(&validated[..preserve_prefix]);
    let mut prev_bs = false;
    for ch in validated[preserve_prefix..].chars() {
        if ch == '\\' {
            if !prev_bs {
                collapsed.push('\\');
                prev_bs = true;
            }
        } else {
            collapsed.push(ch);
            prev_bs = false;
        }
    }

    while collapsed.len() > 3 && collapsed.ends_with('\\') {
        collapsed.pop();
    }
    collapsed
}

#[inline]
fn is_drive_root(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() == 2 && b[1] == b':')
        || (b.len() == 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
}

pub(crate) fn is_safe_receipt_path(path: &str) -> bool {
    if path.is_empty() || is_drive_root(path) || has_parent_dir_segment(path) {
        return false;
    }
    // Must be an absolute path (`X:\...` or `\\server\share\...`).
    let b = path.as_bytes();
    (b.len() > 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || (b.len() > 4 && b[0] == b'\\' && b[1] == b'\\')
}

/// Returns `true` iff `candidate` is a safe path located strictly beneath `base_dir`
/// (case-insensitive boundary check with `..` traversal rejection).
pub(crate) fn is_within_dir(base_dir: &str, candidate: &str) -> bool {
    let base = normalize_win_path(base_dir);
    let cand = normalize_win_path(candidate);
    if base.is_empty()
        || !is_safe_receipt_path(&base)
        || !is_safe_receipt_path(&cand)
        || cand.len() <= base.len() + 1
    {
        return false;
    }
    cand.as_bytes()[base.len()] == b'\\' && str_eq_ignore_case(&cand[..base.len()], &base)
}

/// Returns `true` iff `rec_install_dir` exactly equals BOTH `prev_install_dir` and the immediate
/// parent directory of `prev_uninst_exe` (blocking ancestor-directory widening attacks).
pub(crate) fn is_receipt_install_dir_trusted(
    rec_install_dir: &str,
    prev_install_dir: &str,
    prev_uninst_exe: &str,
) -> bool {
    let rec_norm = normalize_win_path(rec_install_dir);
    let prev_norm = normalize_win_path(prev_install_dir);
    let uninst_norm = normalize_win_path(prev_uninst_exe);
    if !is_safe_receipt_path(&rec_norm)
        || !is_safe_receipt_path(&prev_norm)
        || !is_safe_receipt_path(&uninst_norm)
    {
        return false;
    }
    let Some(slash_pos) = uninst_norm.rfind('\\') else {
        return false;
    };
    let uninst_parent = normalize_win_path(&uninst_norm[..slash_pos]);
    same_win_path(&rec_norm, &prev_norm) && same_win_path(&rec_norm, &uninst_parent)
}

/// Returns `true` iff `path` is a safe absolute `.lnk` or `.url` shortcut path.
pub(crate) fn is_safe_shortcut_path(path: &str) -> bool {
    let norm = normalize_win_path(path);
    if !is_safe_receipt_path(&norm) || norm.len() < 5 {
        return false;
    }
    let tail = &norm[norm.len() - 4..];
    str_eq_ignore_case(tail, ".lnk") || str_eq_ignore_case(tail, ".url")
}

/// Returns `true` iff `path` is a safe `.lnk`/`.url` shortcut strictly beneath `install_dir`
/// or one of the caller-supplied known Desktop / Start Menu / Quick Launch roots.
pub(crate) fn is_safe_receipt_shortcut_path(
    path: &str,
    install_dir: &str,
    allowed_shortcut_roots: &[String],
) -> bool {
    if !is_safe_shortcut_path(path) {
        return false;
    }
    if is_within_dir(install_dir, path) {
        return true;
    }
    allowed_shortcut_roots
        .iter()
        .any(|root| !root.is_empty() && is_within_dir(root, path))
}

/// Returns `true` iff `subkey` is a safe nested registry subkey (never bare root hives like
/// `"Software"` or `"SYSTEM"`).
pub(crate) fn is_safe_receipt_reg_subkey(subkey: &str) -> bool {
    let trimmed = subkey.trim();
    if trimmed.is_empty() || trimmed.starts_with('\\') || trimmed.ends_with('\\') {
        return false;
    }
    if has_parent_dir_segment(trimmed) {
        return false;
    }
    trimmed.contains('\\')
}

fn is_broad_system_reg_prefix(subkey: &str) -> bool {
    let norm = subkey.trim().trim_matches('\\');
    for broad in [
        "Software",
        r"Software\Microsoft",
        r"Software\Microsoft\Windows",
        r"Software\Microsoft\Windows\CurrentVersion",
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        r"Software\Classes",
        r"Software\Policies",
        r"Software\WOW6432Node",
        "SYSTEM",
        r"SYSTEM\CurrentControlSet",
        r"SYSTEM\CurrentControlSet\Control",
        r"SYSTEM\CurrentControlSet\Services",
    ] {
        if str_eq_ignore_case(norm, broad) {
            return true;
        }
    }
    false
}

/// Returns `true` iff `(root, subkey)` matches or lies beneath an app-declared safe prefix.
pub(crate) fn is_reg_removal_allowed(
    root: RegRoot,
    subkey: &str,
    allowed_prefixes: &[(RegRoot, String)],
) -> bool {
    let norm = subkey.trim().trim_matches('\\');
    if !is_safe_receipt_reg_subkey(norm) || is_broad_system_reg_prefix(norm) {
        return false;
    }
    for (aroot, prefix_raw) in allowed_prefixes {
        if *aroot != root {
            continue;
        }
        let prefix = prefix_raw.trim().trim_matches('\\');
        if !is_safe_receipt_reg_subkey(prefix) || is_broad_system_reg_prefix(prefix) {
            continue;
        }
        if str_eq_ignore_case(norm, prefix) {
            return true;
        }
        if norm.len() > prefix.len() + 1
            && norm.as_bytes()[prefix.len()] == b'\\'
            && str_eq_ignore_case(&norm[..prefix.len()], prefix)
        {
            return true;
        }
    }
    false
}

fn is_protected_env_var_name(name: &str) -> bool {
    for prot in [
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SYSTEMROOT",
        "WINDIR",
        "SYSTEMDRIVE",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "COMMONPROGRAMW6432",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "USERNAME",
        "USERDOMAIN",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PUBLIC",
        "ALLUSERSPROFILE",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_IDENTIFIER",
        "PSMODULEPATH",
        "COMPUTERNAME",
        "LOGONSERVER",
        "SESSIONNAME",
    ] {
        if str_eq_ignore_case(name.trim(), prot) {
            return true;
        }
    }
    false
}

/// Returns `true` iff an untrusted receipt `env_removals` entry is strictly scoped:
/// - `mode == 3` (`PATH` segment removal): variable is `"PATH"` (or explicitly declared) AND
///   segment equals or resides strictly within `prev_install_dir`.
/// - `mode == 4` (delete env var): variable is NOT a critical system env var AND matches an
///   explicitly manifest-declared variable name.
pub(crate) fn is_env_removal_allowed(
    ev: &ReceiptEnvRemoval,
    prev_install_dir: &str,
    declared_env_names: &[String],
) -> bool {
    let name = ev.name.trim();
    if name.is_empty() {
        return false;
    }
    let is_declared = declared_env_names
        .iter()
        .any(|d| str_eq_ignore_case(d.trim(), name));
    match ev.mode {
        3 => {
            if !str_eq_ignore_case(name, "PATH") && !is_declared {
                return false;
            }
            same_win_path(prev_install_dir, &ev.value) || is_within_dir(prev_install_dir, &ev.value)
        }
        4 => !is_protected_env_var_name(name) && is_declared,
        _ => false,
    }
}

/// Decides whether an untrusted EOF install receipt may be used for in-process cleanup.
pub(crate) fn should_trust_receipt_cleanup(
    is_admin: bool,
    existing_sig: &BinarySignatureState,
    container_probe: &RsisContainerProbe,
    prev_install_dir: &str,
    user_writable_roots: &[String],
) -> bool {
    if matches!(container_probe, RsisContainerProbe::Tampered) {
        return false;
    }
    if is_admin && !matches!(existing_sig, BinarySignatureState::Valid { .. }) {
        for root in user_writable_roots {
            if !root.is_empty()
                && (same_win_path(prev_install_dir, root) || is_within_dir(root, prev_install_dir))
            {
                return false;
            }
        }
    }
    true
}

fn collect_allowed_shortcut_roots(state: &StubState) -> Vec<String> {
    let ef = state.exec_flags_snapshot();
    let rv = ef.reg_view_sam_bits();
    let hwnd = state.hwnd_parent();
    let mut roots = Vec::new();
    for kf in [
        KnownFolderId::UserDesktop,
        KnownFolderId::CommonDesktop,
        KnownFolderId::UserStartMenu,
        KnownFolderId::CommonStartMenu,
        KnownFolderId::UserSmPrograms,
        KnownFolderId::CommonSmPrograms,
        KnownFolderId::SmStartup,
        KnownFolderId::QuickLaunch,
    ] {
        let p = resolve_known_folder_id(kf, hwnd, ef.all_user_var != 0, &state.os_info, rv);
        push_unique_path(&mut roots, normalize_win_path(&p));
    }
    roots
}

fn collect_user_writable_roots(state: &StubState) -> Vec<String> {
    let ef = state.exec_flags_snapshot();
    let rv = ef.reg_view_sam_bits();
    let hwnd = state.hwnd_parent();
    let mut roots = Vec::new();
    for kf in [
        KnownFolderId::Profile,
        KnownFolderId::UserLocalAppData,
        KnownFolderId::UserAppData,
        KnownFolderId::Downloads,
        KnownFolderId::UserDesktop,
    ] {
        let p = resolve_known_folder_id(kf, hwnd, false, &state.os_info, rv);
        push_unique_path(&mut roots, normalize_win_path(&p));
    }
    let temp = normalize_win_path(&state.temp_dir_var());
    push_unique_path(&mut roots, temp);
    roots
}

fn push_unique_reg_prefix(out: &mut Vec<(RegRoot, String)>, root: RegRoot, subkey: &str) {
    let norm = subkey.trim().trim_matches('\\');
    if !is_safe_receipt_reg_subkey(norm) || is_broad_system_reg_prefix(norm) {
        return;
    }
    if !out
        .iter()
        .any(|(r, sk)| *r == root && str_eq_ignore_case(sk, norm))
    {
        out.push((root, norm.to_string()));
    }
}

fn collect_allowed_reg_prefixes(
    state: &StubState,
    arp_key: Option<&(RegRoot, String)>,
    keep: Option<&RsisInstallReceipt>,
) -> Vec<(RegRoot, String)> {
    let all_users = state.exec_flags_snapshot().all_user_var != 0;
    let mut out = Vec::new();
    if let Some((r, sk)) = arp_key {
        let concrete = resolve_concrete_reg_root(*r, all_users);
        push_unique_reg_prefix(&mut out, concrete, sk);
    }
    if let Some(ref idr) = state.manifest.install_dir_reg {
        let concrete = resolve_concrete_reg_root(idr.root, all_users);
        push_unique_reg_prefix(&mut out, concrete, &idr.subkey);
    }
    if let Some(new_rec) = keep {
        for (r, sk, _) in &new_rec.reg_values {
            push_unique_reg_prefix(&mut out, *r, sk);
        }
        for (r, sk) in &new_rec.reg_keys_if_empty {
            push_unique_reg_prefix(&mut out, *r, sk);
        }
    }
    // Extract literal app-declared registry subkeys emitted by this installer's own VM bytecode.
    let pool = &state.manifest.vm.const_pool;
    for func in &state.manifest.vm.functions {
        let code = &func.code;
        for (idx, instr) in code.iter().enumerate() {
            if matches!(instr, VmInstr::HostCall(HostOp::RegWrite, 5)) && idx >= 5 {
                if let (VmInstr::PushConst(rc), VmInstr::PushConst(sc)) =
                    (code[idx - 5], code[idx - 4])
                {
                    if let (Some(ConstValue::Int(ri)), Some(ConstValue::Str(sk))) =
                        (pool.get(rc as usize), pool.get(sc as usize))
                    {
                        let r = RegRoot::from_u8(*ri as u8).unwrap_or(RegRoot::Hkcu);
                        push_unique_reg_prefix(&mut out, resolve_concrete_reg_root(r, all_users), sk);
                    }
                }
            }
            if matches!(instr, VmInstr::HostCall(HostOp::ReceiptRecord, 4)) && idx >= 4 {
                if let (
                    VmInstr::PushConst(kc),
                    VmInstr::PushConst(rc),
                    VmInstr::PushConst(sc),
                ) = (code[idx - 4], code[idx - 3], code[idx - 2])
                {
                    if let (
                        Some(ConstValue::Int(kind)),
                        Some(ConstValue::Int(ri)),
                        Some(ConstValue::Str(sk)),
                    ) = (
                        pool.get(kc as usize),
                        pool.get(rc as usize),
                        pool.get(sc as usize),
                    ) {
                        if *kind == RECEIPT_REC_REG_VALUE {
                            let r = RegRoot::from_u8(*ri as u8).unwrap_or(RegRoot::Hkcu);
                            push_unique_reg_prefix(
                                &mut out,
                                resolve_concrete_reg_root(r, all_users),
                                sk,
                            );
                        }
                    }
                }
            }
        }
    }
    out
}

fn collect_declared_env_names(
    state: &StubState,
    keep: Option<&RsisInstallReceipt>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_name = |name: &str| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !out.iter().any(|e: &String| str_eq_ignore_case(e, trimmed)) {
            out.push(trimmed.to_string());
        }
    };
    if let Some(new_rec) = keep {
        for ev in &new_rec.env_removals {
            push_name(&ev.name);
        }
    }
    let pool = &state.manifest.vm.const_pool;
    for func in &state.manifest.vm.functions {
        let code = &func.code;
        for (idx, instr) in code.iter().enumerate() {
            if matches!(instr, VmInstr::HostCall(HostOp::EnvSetPath, 4)) && idx >= 3 {
                if let VmInstr::PushConst(nc) = code[idx - 3] {
                    if let Some(ConstValue::Str(name)) = pool.get(nc as usize) {
                        push_name(name);
                    }
                }
            }
            if matches!(instr, VmInstr::HostCall(HostOp::ReceiptRecord, 5)) && idx >= 5 {
                if let (VmInstr::PushConst(kc), VmInstr::PushConst(nc)) =
                    (code[idx - 5], code[idx - 3])
                {
                    if let (Some(ConstValue::Int(kind)), Some(ConstValue::Str(name))) =
                        (pool.get(kc as usize), pool.get(nc as usize))
                    {
                        if *kind == RECEIPT_REC_ENV {
                            push_name(name);
                        }
                    }
                }
            }
        }
    }
    out
}

fn same_win_path(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    str_eq_ignore_case(&normalize_win_path(a), &normalize_win_path(b))
}

fn push_unique_path(list: &mut Vec<String>, path: String) {
    if path.is_empty() {
        return;
    }
    if !list.iter().any(|existing| str_eq_ignore_case(existing, &path)) {
        list.push(path);
    }
}

fn contains_path_ci(list: &[String], target: &str) -> bool {
    let norm = normalize_win_path(target);
    list.iter()
        .any(|item| str_eq_ignore_case(&normalize_win_path(item), &norm))
}

/// Record ancestor subdirectories strictly beneath `base_root` (never recording `base_root` itself).
fn record_parent_dirs_under(dirs: &mut Vec<String>, base_root: &str, full_path: &str) {
    let norm_root = normalize_win_path(base_root);
    if norm_root.is_empty() {
        return;
    }
    let mut cur = full_path;
    while let Some(pos) = cur.rfind('\\') {
        let parent = &cur[..pos];
        if parent.len() <= norm_root.len() || str_eq_ignore_case(parent, &norm_root) {
            break;
        }
        if parent.len() > norm_root.len()
            && parent.as_bytes()[norm_root.len()] == b'\\'
            && str_eq_ignore_case(&parent[..norm_root.len()], &norm_root)
        {
            push_unique_path(dirs, parent.to_string());
            cur = parent;
        } else {
            break;
        }
    }
}

/// Records the written uninstaller executable path into `StubState`'s pending install receipt.
pub(crate) fn record_uninstaller_in_receipt(state: &StubState, out_path: &str) {
    let norm = normalize_win_path(out_path);
    if norm.is_empty() {
        return;
    }
    state.with_pending_receipt(|rec| {
        rec.uninstaller_path = norm;
    });
}

// ============================================================================
// HostOp::ReceiptRecord (0x0D)
// ============================================================================

#[inline(never)]
pub(crate) fn host_receipt_record(state: &StubState, args: &[Value]) -> Result<Value, &'static str> {
    let kind = args.first().map(Value::to_i64).unwrap_or(-1);
    let ef = state.exec_flags_snapshot();
    let all_users = ef.all_user_var != 0;
    let instdir = state.instdir();

    match kind {
        RECEIPT_REC_FILE => {
            let path = normalize_win_path(&args.get(1).map(Value::to_string_val).unwrap_or_default());
            if !path.is_empty() {
                state.with_pending_receipt(|rec| {
                    record_parent_dirs_under(&mut rec.dirs, &instdir, &path);
                    push_unique_path(&mut rec.files, path);
                });
            }
        }
        RECEIPT_REC_SHORTCUT => {
            let link = normalize_win_path(&args.get(1).map(Value::to_string_val).unwrap_or_default());
            if !link.is_empty() {
                // Also track any custom subfolder inside Start Menu Programs (`$SMPROGRAMS\App\...`)
                // without ever tracking `$SMPROGRAMS` itself.
                let sm_root = crate::win32_util::resolve_known_folder_id(
                    rsis_core::vm::KnownFolderId::SmPrograms,
                    state.hwnd_parent(),
                    all_users,
                    &state.os_info,
                    ef.reg_view_sam_bits(),
                );
                state.with_pending_receipt(|rec| {
                    record_parent_dirs_under(&mut rec.dirs, &instdir, &link);
                    if !sm_root.is_empty() {
                        record_parent_dirs_under(&mut rec.dirs, &sm_root, &link);
                    }
                    push_unique_path(&mut rec.shortcuts, link);
                });
            }
        }
        RECEIPT_REC_DIR => {
            let dir = normalize_win_path(&args.get(1).map(Value::to_string_val).unwrap_or_default());
            if !dir.is_empty() && !same_win_path(&dir, &instdir) {
                state.with_pending_receipt(|rec| {
                    record_parent_dirs_under(&mut rec.dirs, &instdir, &dir);
                    push_unique_path(&mut rec.dirs, dir);
                });
            }
        }
        RECEIPT_REC_INI => {
            let file = normalize_win_path(&args.get(1).map(Value::to_string_val).unwrap_or_default());
            let section = args.get(2).map(Value::to_string_val).unwrap_or_default();
            let key = args.get(3).map(Value::to_string_val).unwrap_or_default();
            if !file.is_empty() && !section.is_empty() && !key.is_empty() {
                state.with_pending_receipt(|rec| {
                    if !rec.ini_keys.iter().any(|(f, s, k)| {
                        str_eq_ignore_case(f, &file)
                            && str_eq_ignore_case(s, &section)
                            && str_eq_ignore_case(k, &key)
                    }) {
                        rec.ini_keys.push((file, section, key));
                    }
                });
            }
        }
        RECEIPT_REC_REG_VALUE => {
            let root = resolve_concrete_reg_root(parse_reg_root_enum(args.get(1)), all_users);
            let subkey = args.get(2).map(Value::to_string_val).unwrap_or_default();
            let name = args.get(3).map(Value::to_string_val).unwrap_or_default();
            if !subkey.is_empty() {
                state.with_pending_receipt(|rec| {
                    if !rec.reg_values.iter().any(|(r, sk, n)| {
                        *r == root
                            && str_eq_ignore_case(sk, &subkey)
                            && str_eq_ignore_case(n, &name)
                    }) {
                        rec.reg_values.push((root, subkey, name));
                    }
                });
            }
        }
        RECEIPT_REC_REG_KEY_IF_EMPTY => {
            let root = resolve_concrete_reg_root(parse_reg_root_enum(args.get(1)), all_users);
            let subkey = args.get(2).map(Value::to_string_val).unwrap_or_default();
            if !subkey.is_empty() {
                state.with_pending_receipt(|rec| {
                    if !rec
                        .reg_keys_if_empty
                        .iter()
                        .any(|(r, sk)| *r == root && str_eq_ignore_case(sk, &subkey))
                    {
                        rec.reg_keys_if_empty.push((root, subkey));
                    }
                });
            }
        }
        RECEIPT_REC_ENV => {
            let scope = args.get(1).map(Value::to_i64).unwrap_or(0) as u8;
            let name = args.get(2).map(Value::to_string_val).unwrap_or_default();
            let value = args.get(3).map(Value::to_string_val).unwrap_or_default();
            let mode = args.get(4).map(Value::to_i64).unwrap_or(4) as u8;
            if !name.is_empty() {
                state.with_pending_receipt(|rec| {
                    if !rec.env_removals.iter().any(|e| {
                        e.scope == scope
                            && e.mode == mode
                            && str_eq_ignore_case(&e.name, &name)
                            && str_eq_ignore_case(&e.value, &value)
                    }) {
                        rec.env_removals.push(ReceiptEnvRemoval {
                            scope,
                            name,
                            value,
                            mode,
                        });
                    }
                });
            }
        }
        RECEIPT_REC_UNINSTALLER => {
            let path = args.get(1).map(Value::to_string_val).unwrap_or_default();
            record_uninstaller_in_receipt(state, &path);
        }
        _ => {}
    }

    Ok(Value::Bool(true))
}

// ============================================================================
// HostOp::WriteInstallReceipt (0x0E) — Bundles Receipt Trailer into uninstall.exe
// ============================================================================

/// Inspects PE header bytes to locate `OptionalHeader.CheckSum` offset and detect whether an
/// Authenticode signature (`DataDirectory[4]`) is present.
pub(crate) fn inspect_pe_checksum_and_auth(hdr: &[u8]) -> (Option<usize>, bool) {
    if hdr.len() < 64 || &hdr[0..2] != b"MZ" {
        return (None, false);
    }
    let e_lfanew = u32::from_le_bytes([hdr[60], hdr[61], hdr[62], hdr[63]]) as usize;
    let Some(opt_off) = e_lfanew.checked_add(24) else {
        return (None, false);
    };
    if opt_off + 2 > hdr.len() || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return (None, false);
    }
    let size_of_opt = u16::from_le_bytes([hdr[e_lfanew + 20], hdr[e_lfanew + 21]]) as usize;
    let Some(opt_end) = opt_off.checked_add(size_of_opt) else {
        return (None, false);
    };
    if opt_end > hdr.len() || size_of_opt < 68 {
        return (None, false);
    }
    let magic = u16::from_le_bytes([hdr[opt_off], hdr[opt_off + 1]]);
    let (num_rva_rel, dd_base_rel) = match magic {
        0x010B => (92usize, 96usize),   // PE32
        0x020B => (108usize, 112usize), // PE32+
        _ => return (None, false),
    };
    let csum_off = opt_off + 64;
    let mut has_authenticode = false;
    if size_of_opt >= num_rva_rel + 4 {
        let num_rva_off = opt_off + num_rva_rel;
        let num_rva = u32::from_le_bytes([
            hdr[num_rva_off],
            hdr[num_rva_off + 1],
            hdr[num_rva_off + 2],
            hdr[num_rva_off + 3],
        ]);
        if num_rva > 4 && size_of_opt >= dd_base_rel + 5 * 8 {
            let dd4_off = opt_off + dd_base_rel + 4 * 8;
            let dd4_rva = u32::from_le_bytes([
                hdr[dd4_off],
                hdr[dd4_off + 1],
                hdr[dd4_off + 2],
                hdr[dd4_off + 3],
            ]);
            let dd4_size = u32::from_le_bytes([
                hdr[dd4_off + 4],
                hdr[dd4_off + 5],
                hdr[dd4_off + 6],
                hdr[dd4_off + 7],
            ]);
            has_authenticode = dd4_rva != 0 || dd4_size != 0;
        }
    }
    (Some(csum_off), has_authenticode)
}

/// Appends the self-delimiting receipt trailer to `uninst_path` and refreshes the PE CheckSum.
fn append_receipt_to_uninstaller(uninst_path: &str, receipt: &RsisInstallReceipt) -> bool {
    if uninst_path.is_empty() || !is_safe_receipt_path(uninst_path) {
        return false;
    }
    let trailer = receipt.encode_trailer();
    if trailer.len() > MAX_RECEIPT_BYTES + RECEIPT_FOOTER_SIZE {
        return false;
    }

    let h = my_open_file_no_reparse(uninst_path, GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING);
    if h == INVALID_HANDLE_VALUE {
        return false;
    }

    let mut file_size: i64 = 0;
    if unsafe { GetFileSizeEx(h, &mut file_size) == 0 } || file_size < 64 {
        unsafe {
            CloseHandle(h);
        }
        return false;
    }

    // Read initial DOS header to compute full PE header size (`e_lfanew + 24 + size_of_opt`),
    // supporting PE headers larger than 4 KiB (capped at 1 MiB).
    const MAX_PE_HDR_READ: u64 = 1024 * 1024;
    let initial_len = (file_size as u64).min(4096) as usize;
    let mut hdr_buf = vec![0u8; initial_len];
    if !my_read_file(h, &mut hdr_buf) {
        unsafe {
            CloseHandle(h);
        }
        return false;
    }
    if hdr_buf.len() >= 64 && &hdr_buf[0..2] == b"MZ" {
        let e_lfanew =
            u32::from_le_bytes([hdr_buf[60], hdr_buf[61], hdr_buf[62], hdr_buf[63]]) as u64;
        if let Some(opt_hdr_min) = e_lfanew.checked_add(24) {
            if opt_hdr_min > hdr_buf.len() as u64 && opt_hdr_min <= MAX_PE_HDR_READ.min(file_size as u64)
            {
                let mut pos: i64 = 0;
                if unsafe { SetFilePointerEx(h, 0, &mut pos, FILE_BEGIN) != 0 } {
                    hdr_buf.resize(opt_hdr_min as usize, 0);
                    if !my_read_file(h, &mut hdr_buf) {
                        unsafe {
                            CloseHandle(h);
                        }
                        return false;
                    }
                }
            }
            if hdr_buf.len() as u64 >= opt_hdr_min {
                let lf = e_lfanew as usize;
                if &hdr_buf[lf..lf + 4] == b"PE\0\0" {
                    let size_of_opt =
                        u16::from_le_bytes([hdr_buf[lf + 20], hdr_buf[lf + 21]]) as u64;
                    if let Some(needed) = opt_hdr_min.checked_add(size_of_opt) {
                        if needed > hdr_buf.len() as u64
                            && needed <= MAX_PE_HDR_READ.min(file_size as u64)
                        {
                            let mut pos: i64 = 0;
                            if unsafe { SetFilePointerEx(h, 0, &mut pos, FILE_BEGIN) != 0 } {
                                hdr_buf.resize(needed as usize, 0);
                                if !my_read_file(h, &mut hdr_buf) {
                                    unsafe {
                                        CloseHandle(h);
                                    }
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let (csum_off, has_authenticode) = inspect_pe_checksum_and_auth(&hdr_buf);
    if has_authenticode {
        // Never invalidate a build-time signed standalone uninstaller's Authenticode signature.
        unsafe {
            CloseHandle(h);
        }
        return false;
    }

    // Append receipt trailer at exact EOF (after RSISPAK overlay_end so body_sha256 stays valid).
    let mut end_pos: i64 = 0;
    let seek_end = unsafe { SetFilePointerEx(h, 0, &mut end_pos, FILE_END) != 0 };
    if !seek_end || !my_write_file(h, &trailer) {
        unsafe {
            CloseHandle(h);
        }
        return false;
    }

    // Refresh PE OptionalHeader.CheckSum over the full image (excluding the 4 checksum bytes).
    if let Some(off) = csum_off {
        let total_len = end_pos as u64 + trailer.len() as u64;
        let mut new_pos: i64 = 0;
        if unsafe { SetFilePointerEx(h, 0, &mut new_pos, FILE_BEGIN) != 0 } {
            let mut pe_csum = PeChecksum::new();
            let mut buf = [0u8; 64 * 1024];
            let mut pos: u64 = 0;
            let mut read_ok = true;
            while pos < total_len {
                let to_read = (total_len - pos).min(buf.len() as u64) as usize;
                if !my_read_file(h, &mut buf[..to_read]) {
                    read_ok = false;
                    break;
                }
                // Zero the 4 CheckSum bytes while hashing.
                let chunk_start = pos;
                let chunk_end = pos + to_read as u64;
                let cs_start = off as u64;
                let cs_end = cs_start + 4;
                if cs_start < chunk_end && cs_end > chunk_start {
                    let lo = cs_start.saturating_sub(chunk_start) as usize;
                    let hi = (cs_end.min(chunk_end) - chunk_start) as usize;
                    buf[lo..hi].fill(0);
                }
                pe_csum.update(&buf[..to_read]);
                pos += to_read as u64;
            }
            if read_ok {
                let final_csum = pe_csum.finalize().to_le_bytes();
                let mut seek_pos: i64 = 0;
                if unsafe { SetFilePointerEx(h, off as i64, &mut seek_pos, FILE_BEGIN) != 0 } {
                    let _ = my_write_file(h, &final_csum);
                }
            }
        }
    }

    unsafe {
        CloseHandle(h);
    }
    true
}

/// Reads an embedded [`RsisInstallReceipt`] trailer in O(1) from EOF of an already-open
/// [`ImageSource`] (read-only, single-handle, zero TOCTOU).
pub(crate) fn read_receipt_from_source(source: &ImageSource) -> Option<RsisInstallReceipt> {
    let file_size = source.len().ok()?;
    let min_size = (RECEIPT_FOOTER_SIZE + RECEIPT_MAGIC.len()) as u64;
    if file_size < min_size {
        return None;
    }

    let footer_off = file_size - RECEIPT_FOOTER_SIZE as u64;
    let mut footer = [0u8; RECEIPT_FOOTER_SIZE];
    if source.read_exact_at(footer_off, &mut footer).is_err() {
        return None;
    }
    let payload_len = parse_receipt_footer(&footer)?;
    let payload_off = footer_off.checked_sub(payload_len as u64)?;
    let payload = source.read_vec_at(payload_off, payload_len).ok()?;
    RsisInstallReceipt::decode(&payload).ok()
}

/// Reads an embedded [`RsisInstallReceipt`] trailer in O(1) from EOF of `exe_path` (read-only,
/// never executing the binary). Returns `None` if no valid receipt trailer is present.
#[allow(dead_code)]
pub(crate) fn read_receipt_from_uninstaller(exe_path: &str) -> Option<RsisInstallReceipt> {
    if exe_path.is_empty() || !is_safe_receipt_path(exe_path) {
        return None;
    }
    let h = my_open_file_no_reparse(exe_path, GENERIC_READ, OPEN_EXISTING);
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let source = ImageSource::from_handle(h);
    read_receipt_from_source(&source)
}

#[inline(never)]
pub(crate) fn host_write_install_receipt(
    state: &StubState,
    args: &[Value],
) -> Result<Value, &'static str> {
    let version = args.first().map(Value::to_string_val).unwrap_or_default();
    let flags = args.get(1).map(Value::to_i64).unwrap_or(0) as u32;

    let instdir = normalize_win_path(&state.instdir());
    let mut receipt = state.snapshot_pending_receipt();
    receipt.flags = flags;
    receipt.version = version;
    receipt.install_dir = instdir;
    receipt.app_id = state
        .manifest
        .identity
        .as_ref()
        .map(|id| id.app_id.clone())
        .unwrap_or_default();

    // If `UpgradePrevious` deferred an in-place RSIS -> RSIS upgrade, prune strictly obsolete
    // artifacts now that all new sections have extracted and recorded their own entries.
    let deferred_arp = state.take_deferred_inplace_arp_key();
    if let Some(prev) = state.take_deferred_inplace_receipt() {
        update_status_text_raw(state, "Cleaning obsolete files from previous installation...");
        let _ = execute_receipt_cleanup(state, &prev, Some(&receipt), deferred_arp.as_ref());
        state.with_exec_flags(|f| f.exec_error = 0);
    }

    let ok = append_receipt_to_uninstaller(&receipt.uninstaller_path, &receipt);
    Ok(Value::Bool(ok))
}

// ============================================================================
// HostOp::UpgradePrevious (0x0F)
// ============================================================================

fn join_dir_and_filename(dir: &str, filename: &str) -> String {
    let norm_dir = normalize_win_path(dir);
    let clean_name = filename.trim().trim_start_matches(['\\', '/']);
    if norm_dir.is_empty() || clean_name.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(norm_dir.len() + 1 + clean_name.len());
    out.push_str(&norm_dir);
    if !out.ends_with('\\') {
        out.push('\\');
    }
    out.push_str(clean_name);
    normalize_win_path(&out)
}

fn stop_declared_processes(args: &[Value], timeout_ms: u32) {
    if let Some(Value::List(procs)) = args.get(3) {
        let names: Vec<String> = procs.borrow().iter().map(Value::to_string_val).collect();
        for name in names {
            if !name.is_empty() {
                let _ = host_process_kill(&name, timeout_ms);
            }
        }
    }
}

fn sig_state_summary(sig: &BinarySignatureState) -> (&'static str, String) {
    match sig {
        BinarySignatureState::Unsigned => ("Unsigned", String::new()),
        BinarySignatureState::Valid { spki_sha256, .. } => {
            ("Signed (trusted)", spki_sha256.clone())
        }
        BinarySignatureState::Invalid(_) => ("Invalid / untrusted", String::new()),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_upgrade_auth_failure(
    state: &StubState,
    code: u32,
    existing_version: &str,
    existing_app_id: &str,
    existing_path: &str,
    existing_sig: Option<&BinarySignatureState>,
    incoming_sig: Option<&BinarySignatureState>,
) {
    let incoming_id = state.manifest.identity.as_ref();
    let incoming_version = incoming_id.map(|i| i.version.as_str()).unwrap_or("");
    let incoming_app_id = incoming_id.map(|i| i.app_id.as_str()).unwrap_or("");
    let (ex_sig_label, ex_spki) = existing_sig
        .map(sig_state_summary)
        .unwrap_or(("Not checked", String::new()));
    let (in_sig_label, in_spki) = incoming_sig
        .map(sig_state_summary)
        .unwrap_or(("Not checked", String::new()));
    let info = UpgradeAuthFailureInfo {
        code,
        app_name: state.resolve_ui_string(UiStringId::Name),
        existing_version: existing_version.to_string(),
        incoming_version: incoming_version.to_string(),
        existing_app_id: existing_app_id.to_string(),
        incoming_app_id: incoming_app_id.to_string(),
        existing_path: existing_path.to_string(),
        existing_sig: ex_sig_label,
        incoming_sig: in_sig_label,
        existing_spki: ex_spki,
        incoming_spki: in_spki,
    };
    state.set_upgrade_auth_failure(Some(info));
    update_status_text_raw(state, upgrade_auth_error_message(code));
}

#[inline(never)]
pub(crate) fn host_upgrade_previous(
    state: &StubState,
    args: &[Value],
) -> Result<Value, &'static str> {
    state.set_upgrade_auth_failure(None);
    let mode = args.first().map(Value::to_i64).unwrap_or(UPGRADE_MODE_NONE);
    let ef = state.exec_flags_snapshot();
    let root_enum = parse_reg_root_enum(args.get(1));
    let root = get_reg_root_key_from_enum(root_enum, ef.all_user_var);
    let arp_subkey = args.get(2).map(Value::to_string_val).unwrap_or_default();
    let timeout_ms = args
        .get(4)
        .map(Value::to_i64)
        .unwrap_or(5000)
        .clamp(0, u32::MAX as i64) as u32;
    let uninst_filename = args
        .get(5)
        .map(Value::to_string_val)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| String::from("uninstall.exe"));
    let verify_publisher = args.get(6).is_some_and(Value::is_truthy);
    let legacy_migration = args
        .get(7)
        .map(Value::to_i64)
        .unwrap_or(LEGACY_MIGRATION_AUTO);
    let allow_downgrade = args.get(8).is_some_and(Value::is_truthy);
    let authorized_keys: Vec<String> = match args.get(9) {
        Some(Value::List(list)) => list.borrow().iter().map(Value::to_string_val).collect(),
        _ => Vec::new(),
    };
    let verify_target = args.get(10).map(Value::to_string_val).unwrap_or_default();

    if mode == UPGRADE_MODE_NONE {
        stop_declared_processes(args, timeout_ms);
        return Ok(Value::Int(0));
    }

    // 1. Query ARP metadata when configured & present (contains ONLY standard Windows strings).
    let mut arp_key_existed = false;
    let mut install_location = String::new();
    let mut display_version = String::new();
    let mut quiet_cmd = String::new();
    let mut normal_cmd = String::new();

    if !arp_subkey.is_empty() {
        if let Ok(hkey) = reg_key_open(
            &state.os_info,
            ef.reg_view_sam_bits(),
            root,
            &arp_subkey,
            KEY_READ,
        ) {
            arp_key_existed = true;
            if let Ok((rt, buf)) = reg_query_value_raw(hkey, "InstallLocation") {
                if rt == REG_SZ || rt == REG_EXPAND_SZ {
                    install_location = decode_reg_utf16_str(&buf);
                }
            }
            if let Ok((rt, buf)) = reg_query_value_raw(hkey, "DisplayVersion") {
                if rt == REG_SZ || rt == REG_EXPAND_SZ {
                    display_version = decode_reg_utf16_str(&buf);
                }
            }
            if let Ok((rt, buf)) = reg_query_value_raw(hkey, "QuietUninstallString") {
                if rt == REG_SZ || rt == REG_EXPAND_SZ {
                    quiet_cmd = decode_reg_utf16_str(&buf);
                }
            }
            if quiet_cmd.trim().is_empty() {
                if let Ok((rt, buf)) = reg_query_value_raw(hkey, "UninstallString") {
                    if rt == REG_SZ || rt == REG_EXPAND_SZ {
                        normal_cmd = decode_reg_utf16_str(&buf);
                    }
                }
            }
            unsafe {
                RegCloseKey(hkey);
            }
        }
    }

    let uninst_cmd = if !quiet_cmd.trim().is_empty() {
        quiet_cmd
    } else {
        normal_cmd
    };

    // 2. Discover candidate existing `uninstall.exe` (read-only, zero execution).
    let cur_instdir = normalize_win_path(&state.instdir());
    let mut prev_uninst_exe = String::new();

    if !uninst_cmd.trim().is_empty() {
        let parsed = parse_uninstall_exe_path(&uninst_cmd, |p| file_exists(p).is_some());
        if !parsed.is_empty() && file_exists(&parsed).is_some() {
            prev_uninst_exe = normalize_win_path(&parsed);
        }
    }
    if prev_uninst_exe.is_empty() && !install_location.trim().is_empty() {
        let candidate = join_dir_and_filename(&install_location, &uninst_filename);
        if !candidate.is_empty() && file_exists(&candidate).is_some() {
            prev_uninst_exe = candidate;
        }
    }
    if prev_uninst_exe.is_empty() && !cur_instdir.is_empty() {
        let candidate = join_dir_and_filename(&cur_instdir, &uninst_filename);
        if !candidate.is_empty() && file_exists(&candidate).is_some() {
            prev_uninst_exe = candidate;
        }
    }

    let prev_install_dir = if !install_location.trim().is_empty() {
        normalize_win_path(&install_location)
    } else if !prev_uninst_exe.is_empty() {
        resolve_parent_full_path(&prev_uninst_exe)
    } else {
        cur_instdir.clone()
    };

    // 3. Open `prev_uninst_exe` ONCE with `FILE_SHARE_READ | FILE_FLAG_OPEN_REPARSE_POINT`
    //    to eliminate multi-open TOCTOU races across container probe, receipt read, and
    //    Authenticode verification.
    let prev_source = if !prev_uninst_exe.is_empty() && is_safe_receipt_path(&prev_uninst_exe) {
        let h = my_open_file_no_reparse(&prev_uninst_exe, GENERIC_READ, OPEN_EXISTING);
        if h != INVALID_HANDLE_VALUE {
            Some(ImageSource::from_handle(h))
        } else {
            None
        }
    } else {
        None
    };
    let prev_is_rsis_or_nsis = prev_source
        .as_ref()
        .is_some_and(is_rsis_or_nsis_uninstaller_from_source);

    let container_probe = match prev_source.as_ref() {
        Some(src) => probe_rsis_container_from_source(src),
        None => RsisContainerProbe::NonRsis,
    };

    let (existing_identity, existing_is_legacy_non_rsis) = match &container_probe {
        RsisContainerProbe::Rsis(id) => (id.as_ref(), false),
        RsisContainerProbe::Tampered => {
            if verify_publisher {
                record_upgrade_auth_failure(
                    state,
                    UPGRADE_ERR_AUTH_SIGNATURE_INVALID,
                    &display_version,
                    "",
                    &prev_uninst_exe,
                    Some(&BinarySignatureState::Invalid(0)),
                    None,
                );
                return Ok(Value::Int(UPGRADE_ERR_AUTH_SIGNATURE_INVALID as i64));
            }
            (None, false)
        }
        RsisContainerProbe::NonRsis => (None, !prev_uninst_exe.is_empty() || arp_key_existed),
    };

    // 4. Cryptographic publisher, application identity, downgrade, and legacy-migration gate
    //    (runs BEFORE killing any running processes or deleting/extracting any files!).
    let mut sig_target_exe = prev_uninst_exe.clone();
    let mut sig_target_uses_prev_handle = !prev_uninst_exe.is_empty();
    let explicit_target_trimmed = verify_target.trim();
    if !explicit_target_trimmed.is_empty() {
        if has_parent_dir_segment(explicit_target_trimmed) {
            record_upgrade_auth_failure(
                state,
                UPGRADE_ERR_AUTH_TARGET_MISSING,
                existing_identity
                    .map(|i| i.version.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&display_version),
                existing_identity.map(|i| i.app_id.as_str()).unwrap_or(""),
                &prev_install_dir,
                None,
                None,
            );
            return Ok(Value::Int(UPGRADE_ERR_AUTH_TARGET_MISSING as i64));
        }
        let candidate = join_dir_and_filename(&prev_install_dir, explicit_target_trimmed);
        if !candidate.is_empty()
            && !has_reparse_point_between(&prev_install_dir, &candidate)
            && file_exists(&candidate).is_some()
        {
            sig_target_uses_prev_handle = same_win_path(&candidate, &prev_uninst_exe);
            sig_target_exe = candidate;
        } else if (arp_key_existed || !prev_uninst_exe.is_empty()) && verify_publisher {
            record_upgrade_auth_failure(
                state,
                UPGRADE_ERR_AUTH_TARGET_MISSING,
                existing_identity
                    .map(|i| i.version.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&display_version),
                existing_identity.map(|i| i.app_id.as_str()).unwrap_or(""),
                &candidate,
                None,
                None,
            );
            return Ok(Value::Int(UPGRADE_ERR_AUTH_TARGET_MISSING as i64));
        } else {
            sig_target_exe.clear();
            sig_target_uses_prev_handle = false;
        }
    }

    let existing_sig = if !sig_target_exe.is_empty() {
        if sig_target_uses_prev_handle {
            if let Some(ref src) = prev_source {
                src.with_raw_handle(|h| verify_authenticode_state_with_handle(&sig_target_exe, h))
                    .unwrap_or_else(|| verify_authenticode_state(&sig_target_exe))
            } else {
                verify_authenticode_state(&sig_target_exe)
            }
        } else {
            verify_authenticode_state(&sig_target_exe)
        }
    } else {
        BinarySignatureState::Unsigned
    };

    // Untrusted install-time receipt: accept cleanup paths ONLY when:
    // - container probe is NOT `Tampered`
    // - NOT escalating privilege (admin) over an unsigned install in a user-writable dir
    // - `rec.install_dir` exactly equals `prev_install_dir` AND parent of `prev_uninst_exe`
    let is_admin = user_is_admin_grp_member();
    let user_writable_roots = collect_user_writable_roots(state);
    let mut receipt_opt: Option<RsisInstallReceipt> = None;
    let mut receipt_source_exe = String::new();
    if let Some(ref src) = prev_source {
        if should_trust_receipt_cleanup(
            is_admin,
            &existing_sig,
            &container_probe,
            &prev_install_dir,
            &user_writable_roots,
        ) {
            if let Some(rec) = read_receipt_from_source(src) {
                if is_receipt_install_dir_trusted(
                    &rec.install_dir,
                    &prev_install_dir,
                    &prev_uninst_exe,
                ) {
                    receipt_source_exe = prev_uninst_exe.clone();
                    receipt_opt = Some(rec);
                }
            }
        }
    }

    let existing_detected =
        !sig_target_exe.is_empty() || existing_identity.is_some() || receipt_opt.is_some();

    if existing_detected {
        let incoming_sig = verify_authenticode_state(&state.exe_path());

        let fallback_version = if !display_version.trim().is_empty() {
            display_version.as_str()
        } else {
            receipt_opt
                .as_ref()
                .map(|r| r.version.as_str())
                .unwrap_or("")
        };
        let fallback_app_id = receipt_opt
            .as_ref()
            .map(|r| r.app_id.as_str())
            .unwrap_or("");

        let effective_allow_downgrade = allow_downgrade
            || state
                .manifest
                .identity
                .as_ref()
                .is_some_and(|id| id.allow_downgrade);

        let auth_outcome = evaluate_upgrade_auth(&UpgradeAuthRequest {
            verify_publisher,
            existing_is_legacy_non_rsis,
            legacy_migration,
            existing_sig: &existing_sig,
            incoming_sig: &incoming_sig,
            existing_identity,
            existing_fallback_version: fallback_version,
            existing_fallback_app_id: fallback_app_id,
            incoming_identity: state.manifest.identity.as_ref(),
            incoming_authorized_keys: &authorized_keys,
            allow_downgrade: effective_allow_downgrade,
        });

        let resolved_ex_version = existing_identity
            .map(|i| i.version.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_version);
        let resolved_ex_app_id = existing_identity
            .map(|i| i.app_id.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback_app_id);
        let resolved_ex_path = if !sig_target_exe.is_empty() {
            sig_target_exe.as_str()
        } else {
            prev_install_dir.as_str()
        };

        match auth_outcome {
            UpgradeAuthOutcome::Allow => {}
            UpgradeAuthOutcome::Block(code) => {
                record_upgrade_auth_failure(
                    state,
                    code,
                    resolved_ex_version,
                    resolved_ex_app_id,
                    resolved_ex_path,
                    Some(&existing_sig),
                    Some(&incoming_sig),
                );
                return Ok(Value::Int(code as i64));
            }
            UpgradeAuthOutcome::PromptLegacyMigration => {
                if ef.silent != 0 {
                    record_upgrade_auth_failure(
                        state,
                        UPGRADE_ERR_AUTH_LEGACY_BLOCKED,
                        resolved_ex_version,
                        resolved_ex_app_id,
                        resolved_ex_path,
                        Some(&existing_sig),
                        Some(&incoming_sig),
                    );
                    return Ok(Value::Int(UPGRADE_ERR_AUTH_LEGACY_BLOCKED as i64));
                }
                let flags = MB_YESNO | MB_ICONEXCLAMATION | (((IDNO as u32) & 0x7FF) << 21);
                let ret = my_message_box(
                    state,
                    "An existing unsigned or legacy installation was detected.\n\nDo you want to migrate and replace it?",
                    flags,
                );
                if ret != IDYES {
                    record_upgrade_auth_failure(
                        state,
                        UPGRADE_ERR_AUTH_LEGACY_BLOCKED,
                        resolved_ex_version,
                        resolved_ex_app_id,
                        resolved_ex_path,
                        Some(&existing_sig),
                        Some(&incoming_sig),
                    );
                    return Ok(Value::Int(UPGRADE_ERR_AUTH_LEGACY_BLOCKED as i64));
                }
            }
        }
    }

    // 5. Authorization passed — now safely stop declared processes before cleanup/extraction.
    stop_declared_processes(args, timeout_ms);

    // 6. RSIS-native fast path: embedded receipt without custom imperative uninstall hooks.
    let arp_key_pair = (!arp_subkey.is_empty()).then(|| (root_enum, arp_subkey.clone()));
    if let Some(ref receipt) = receipt_opt {
        if (receipt.flags & RECEIPT_FLAG_CUSTOM_UNINSTALL) == 0 {
            if mode == UPGRADE_MODE_IN_PLACE && same_win_path(&receipt.install_dir, &cur_instdir) {
                // Defer pruning until post-install so shared files overwrite cleanly in place
                // and only truly obsolete files/shortcuts/registry/env items are removed.
                state.set_deferred_inplace_receipt(Some(receipt.clone()));
                state.set_deferred_inplace_arp_key(arp_key_pair);
                return Ok(Value::Int(0));
            }

            update_status_text_raw(state, "Removing previous installation...");
            // Close the single probe handle before in-process cleanup so `my_delete` can delete
            // `prev.uninstaller_path` without hitting `ERROR_SHARING_VIOLATION`.
            drop(prev_source);
            let exit_code = execute_receipt_cleanup(state, receipt, None, arp_key_pair.as_ref());

            // Remove old ARP key when in-process cleanup succeeded cleanly.
            if exit_code == 0 && arp_key_existed {
                let _ = reg_delete_script_key(
                    &state.os_info,
                    ef.reg_view_sam_bits(),
                    ef.all_user_var,
                    root,
                    &arp_subkey,
                    0,
                );
            }
            state.with_exec_flags(|f| f.exec_error = 0);
            return Ok(Value::Int(exit_code as i64));
        }
    }

    // 7. Fallback path: non-RSIS installer (legacy NSIS/Inno/MSI), missing uninstaller, OR RSIS
    //    install with custom imperative uninstall hooks (`RECEIPT_FLAG_CUSTOM_UNINSTALL`).
    let required_uninst_spki = match &existing_sig {
        BinarySignatureState::Valid { spki_sha256, .. } if verify_publisher => {
            Some((spki_sha256.as_str(), authorized_keys.as_slice()))
        }
        _ => None,
    };
    if !uninst_cmd.trim().is_empty() {
        let already_verified = same_win_path(&prev_uninst_exe, &sig_target_exe)
            && prev_source.is_some();
        drop(prev_source);
        let exit_code = run_external_uninstaller(
            state,
            &uninst_cmd,
            required_uninst_spki,
            already_verified,
            prev_is_rsis_or_nsis,
        );
        state.with_exec_flags(|f| f.exec_error = 0);
        return Ok(Value::Int(exit_code as i64));
    }

    // Zero-registry custom-uninstall fallback: invoke the discovered `uninstall.exe` directly.
    if !receipt_source_exe.is_empty() {
        let mut synth_cmd = quote_cmdline_arg(&receipt_source_exe);
        synth_cmd.push_str(" /S");
        let already_verified = prev_source.is_some();
        drop(prev_source);
        let exit_code = run_external_uninstaller(
            state,
            &synth_cmd,
            required_uninst_spki,
            already_verified,
            prev_is_rsis_or_nsis,
        );
        state.with_exec_flags(|f| f.exec_error = 0);
        return Ok(Value::Int(exit_code as i64));
    }

    Ok(Value::Int(0))
}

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
fn execute_receipt_cleanup(
    state: &StubState,
    prev: &RsisInstallReceipt,
    keep: Option<&RsisInstallReceipt>,
    arp_key: Option<&(RegRoot, String)>,
) -> u32 {
    let ef = state.exec_flags_snapshot();
    let mut first_error: u32 = 0;
    let allowed_shortcut_roots = collect_allowed_shortcut_roots(state);
    let allowed_reg_prefixes = collect_allowed_reg_prefixes(state, arp_key, keep);
    let declared_env_names = collect_declared_env_names(state, keep);

    // 1. Files (reverse order — strictly constrained beneath authorized `prev.install_dir`)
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
            my_delete(state, path, 0);
            if file_exists(path).is_some() && first_error == 0 {
                let gle = unsafe { GetLastError() };
                first_error = if gle != 0 { gle } else { ERROR_SHARING_VIOLATION };
            }
        }
    }

    // 2. Shortcuts (reverse order — strictly `.lnk` / `.url` beneath install_dir or known roots)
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
            my_delete(state, link, 0);
        }
    }

    // 3. INI keys (reverse order — strictly inside `prev.install_dir` with zero reparse points)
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

    // 4. Registry values (reverse order — strictly app-declared prefixes / uninstall key)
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

    // 5. Environment / PATH removals (reverse order — strictly scoped)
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

    // 6. Registry keys removed only if empty (reverse order — strictly app-declared prefixes)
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
            my_delete(state, &prev.uninstaller_path, 0);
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
        my_delete(state, dir, DEL_DIR);
    }

    // 9. Previous `$INSTDIR` itself if empty (never deleted in same-dir `inPlace` mode)
    if keep.is_none()
        && (prev.flags & RECEIPT_FLAG_DELETE_INSTDIR) != 0
        && is_safe_receipt_path(&prev.install_dir)
    {
        my_delete(state, &prev.install_dir, DEL_DIR);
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

fn resolve_parent_full_path(exe_path: &str) -> String {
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
fn is_rsis_or_nsis_uninstaller_from_source(source: &ImageSource) -> bool {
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

fn run_external_uninstaller(
    state: &StubState,
    uninst_cmd: &str,
    required_sig: Option<(&str, &[String])>,
    already_verified: bool,
    already_probed_rsis_or_nsis: bool,
) -> u32 {
    let trimmed = uninst_cmd.trim();
    if trimmed.is_empty() {
        return 0;
    }

    let exe_path = parse_uninstall_exe_path(trimmed, |p| file_exists(p).is_some());
    if exe_path.is_empty() || file_exists(&exe_path).is_none() {
        return ERROR_BAD_PATHNAME;
    }

    // When `verifyPublisher` is enabled and `verifyTarget` differs from the external uninstaller
    // being executed, verify the executed binary's Authenticode signature before spawning it.
    if let Some((expected_spki, auth_keys)) = required_sig {
        if !already_verified {
            let h = my_open_file_no_reparse(&exe_path, GENERIC_READ, OPEN_EXISTING);
            if h == INVALID_HANDLE_VALUE {
                return UPGRADE_ERR_AUTH_SIGNATURE_INVALID;
            }
            let sig = verify_authenticode_state_with_handle(&exe_path, h);
            unsafe {
                CloseHandle(h);
            }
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
        let h = my_open_file_no_reparse(&exe_path, GENERIC_READ, OPEN_EXISTING);
        if h == INVALID_HANDLE_VALUE {
            false
        } else {
            let src = ImageSource::from_handle(h);
            is_rsis_or_nsis_uninstaller_from_source(&src)
        }
    };
    let already_in_place = is_rsis_or_nsis && has_in_place_flag(trimmed);

    let exec_cmd = if is_rsis_or_nsis && !already_in_place && !old_inst_dir.is_empty() {
        let mut s = String::with_capacity(trimmed.len() + old_inst_dir.len() + 5);
        s.push_str(trimmed);
        s.push_str(" _?=");
        s.push_str(&old_inst_dir);
        s
    } else {
        trimmed.to_string()
    };

    update_status_text_raw(state, "Uninstalling previous version...");
    let workdir = (!old_inst_dir.is_empty()).then_some(old_inst_dir.as_str());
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

    // Only clean up executable + parent directory when the executed binary is a verified
    // RSIS/NSIS uninstaller that ran synchronously in-place (`_?=`).
    if exit_code == 0 && is_rsis_or_nsis {
        if is_safe_receipt_path(&exe_path) && file_exists(&exe_path).is_some() {
            my_delete(state, &exe_path, 0);
        }
        if is_safe_receipt_path(&old_inst_dir) {
            my_delete(state, &old_inst_dir, DEL_DIR);
        }
    }

    exit_code
}
