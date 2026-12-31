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

pub(super) fn collect_allowed_shortcut_roots(state: &StubState) -> Vec<String> {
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

pub(super) fn collect_user_writable_roots(state: &StubState) -> Vec<String> {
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

/// Checks via Win32 `GetNamedSecurityInfoW` whether `dir` is owned by a privileged system
/// principal (SYSTEM, Administrators, or TrustedInstaller) AND its DACL grants write/modify/
/// delete/ownership permissions ONLY to those privileged principals (failing closed to `false`
/// on any error or null DACL).
///
/// Closes user-writable directory bypasses (`C:\Users\Public`, `C:\ProgramData\...`, `C:\MyApp`,
/// Over-The-Shoulder UAC elevation) that a static folder denylist cannot cover.
pub(crate) fn is_directory_protected_for_admin(dir: &str) -> bool {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    if dir.is_empty() || dir.contains('\0') {
        return false;
    }

    let Some(get_sec_fp) = get_system_proc("ADVAPI32", "GetNamedSecurityInfoW") else {
        return false;
    };
    let Some(is_wk_fp) = get_system_proc("ADVAPI32", "IsWellKnownSid") else {
        return false;
    };
    let Some(get_acl_info_fp) = get_system_proc("ADVAPI32", "GetAclInformation") else {
        return false;
    };
    let Some(get_ace_fp) = get_system_proc("ADVAPI32", "GetAce") else {
        return false;
    };
    let Some(conv_sid_fp) = get_system_proc("ADVAPI32", "ConvertSidToStringSidW") else {
        return false;
    };

    type GetNamedSecInfoFn = unsafe extern "system" fn(
        *const u16,
        u32,
        u32,
        *mut *mut c_void,
        *mut *mut c_void,
        *mut *mut ACL,
        *mut *mut ACL,
        *mut *mut c_void,
    ) -> u32;
    type IsWellKnownSidFn = unsafe extern "system" fn(*const c_void, i32) -> i32;
    type GetAclInfoFn = unsafe extern "system" fn(*const ACL, *mut c_void, u32, u32) -> i32;
    type GetAceFn = unsafe extern "system" fn(*const ACL, u32, *mut *mut c_void) -> i32;
    type ConvertSidToStrFn = unsafe extern "system" fn(*const c_void, *mut *mut u16) -> i32;

    let get_named_sec: GetNamedSecInfoFn = unsafe { std::mem::transmute(get_sec_fp) };
    let is_wk_sid: IsWellKnownSidFn = unsafe { std::mem::transmute(is_wk_fp) };
    let get_acl_info: GetAclInfoFn = unsafe { std::mem::transmute(get_acl_info_fp) };
    let get_ace: GetAceFn = unsafe { std::mem::transmute(get_ace_fp) };
    let conv_sid: ConvertSidToStrFn = unsafe { std::mem::transmute(conv_sid_fp) };

    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const WIN_LOCAL_SYSTEM_SID: i32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;
    const TRUSTED_INSTALLER_SID: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    // FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES
    // | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE
    const WRITE_MASK: u32 = 0x0000_0002
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0040
        | 0x0000_0100
        | 0x0001_0000
        | 0x0004_0000
        | 0x0008_0000
        | 0x1000_0000
        | 0x4000_0000;

    #[repr(C)]
    struct AclSizeInfo {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }
    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }
    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    let is_privileged_sid = |sid: *const c_void| -> bool {
        if sid.is_null() {
            return false;
        }
        unsafe {
            if is_wk_sid(sid, WIN_LOCAL_SYSTEM_SID) != 0
                || is_wk_sid(sid, WIN_BUILTIN_ADMINISTRATORS_SID) != 0
            {
                return true;
            }
            let mut str_ptr: *mut u16 = null_mut();
            if conv_sid(sid, &mut str_ptr) != 0 && !str_ptr.is_null() {
                let s = crate::tchar::from_wide_ptr(str_ptr, 256);
                LocalFree(str_ptr as _);
                return str_eq_ignore_case(&s, TRUSTED_INSTALLER_SID);
            }
        }
        false
    };

    let dir_w = to_wide(dir);
    let mut owner_sid: *mut c_void = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: *mut c_void = null_mut();
    let rc = unsafe {
        get_named_sec(
            dir_w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 || sd.is_null() {
        return false;
    }

    let mut protected = false;
    if is_privileged_sid(owner_sid) && !dacl.is_null() {
        let mut info: AclSizeInfo = unsafe { zeroed() };
        if unsafe {
            get_acl_info(
                dacl,
                &mut info as *mut _ as *mut c_void,
                size_of::<AclSizeInfo>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            )
        } != 0
        {
            protected = true;
            for i in 0..info.ace_count {
                let mut ace_ptr: *mut c_void = null_mut();
                if unsafe { get_ace(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    protected = false;
                    break;
                }
                let hdr = unsafe { &*(ace_ptr as *const AceHeader) };
                if hdr.ace_type == ACCESS_ALLOWED_ACE_TYPE
                    && (hdr.ace_size as usize) >= size_of::<AccessAllowedAce>()
                {
                    let ace = unsafe { &*(ace_ptr as *const AccessAllowedAce) };
                    if (ace.mask & WRITE_MASK) != 0 {
                        let sid_ptr = (&ace.sid_start as *const u32) as *const c_void;
                        if !is_privileged_sid(sid_ptr) {
                            protected = false;
                            break;
                        }
                    }
                }
            }
        }
    }

    unsafe {
        LocalFree(sd as _);
    }
    protected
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

#[derive(Clone)]
enum AbsVal {
    Int(i64),
    Str(String),
    Unknown,
}

impl AbsVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Str(s) => Some(crate::tchar::strtoi64(s)),
            Self::Unknown => None,
        }
    }
}

pub(crate) struct DeclaredScopes {
    pub(crate) reg_prefixes: Vec<(RegRoot, String)>,
    pub(crate) env_names: Vec<String>,
}

/// Abstract stack/dataflow scanner over the incoming installer's own authenticated VM bytecode
/// that discovers declared registry subkey prefixes (`RegWrite`, `WriteUninstallRegistry`,
/// `ReceiptRecord(REG_VALUE | REG_KEY_IF_EMPTY)`) and declared environment variable names
/// (`EnvSetPath`, `ReceiptRecord(ENV)`), resolving `StrConcat`, locals, globals, builtins, and
/// helper calls.
pub(crate) fn scan_declared_vm_scopes(state: &StubState) -> DeclaredScopes {
    let mut scopes = DeclaredScopes {
        reg_prefixes: Vec::new(),
        env_names: Vec::new(),
    };
    let all_users = state.exec_flags_snapshot().all_user_var != 0;
    let vm = &state.manifest.vm;
    let max_globals = (state.manifest.num_globals as usize).min(256);
    let mut globals = vec![AbsVal::Unknown; max_globals];

    fn eval_func(
        state: &StubState,
        all_users: bool,
        fid: u32,
        arg_vals: &[AbsVal],
        globals: &mut [AbsVal],
        scopes: &mut DeclaredScopes,
        depth: usize,
    ) {
        if depth > 4 {
            return;
        }
        let vm = &state.manifest.vm;
        let Some(func) = vm.functions.get(fid as usize) else {
            return;
        };
        let mut stack: Vec<AbsVal> = Vec::with_capacity(16);
        let num_locals = ((func.param_count as usize) + (func.local_count as usize)).min(128);
        let mut locals = vec![AbsVal::Unknown; num_locals];
        for (i, v) in arg_vals.iter().take(num_locals).enumerate() {
            locals[i] = v.clone();
        }
        let push_env = |name: &str, out: &mut Vec<String>| {
            let trimmed = name.trim();
            if !trimmed.is_empty() && !out.iter().any(|e| str_eq_ignore_case(e, trimmed)) {
                out.push(trimmed.to_string());
            }
        };

        for instr in &func.code {
            match *instr {
                VmInstr::Nop => {}
                VmInstr::PushNull => stack.push(AbsVal::Unknown),
                VmInstr::PushBool(b) => stack.push(AbsVal::Int(i64::from(b))),
                VmInstr::PushConst(idx) => {
                    let v = match vm.const_pool.get(idx as usize) {
                        Some(ConstValue::Int(n)) => AbsVal::Int(*n),
                        Some(ConstValue::Str(s)) => AbsVal::Str(s.clone()),
                        None => AbsVal::Unknown,
                    };
                    stack.push(v);
                }
                VmInstr::Pop => {
                    let _ = stack.pop();
                }
                VmInstr::Dup => {
                    let top = stack.last().cloned().unwrap_or(AbsVal::Unknown);
                    stack.push(top);
                }
                VmInstr::Swap => {
                    let n = stack.len();
                    if n >= 2 {
                        stack.swap(n - 1, n - 2);
                    }
                }
                VmInstr::LoadLocal(slot) => {
                    let v = locals
                        .get(slot as usize)
                        .cloned()
                        .unwrap_or(AbsVal::Unknown);
                    stack.push(v);
                }
                VmInstr::StoreLocal(slot) => {
                    let v = stack.pop().unwrap_or(AbsVal::Unknown);
                    if let Some(dst) = locals.get_mut(slot as usize) {
                        *dst = v;
                    }
                }
                VmInstr::LoadGlobal(slot) => {
                    let v = globals
                        .get(slot as usize)
                        .cloned()
                        .unwrap_or(AbsVal::Unknown);
                    stack.push(v);
                }
                VmInstr::StoreGlobal(slot) => {
                    let v = stack.pop().unwrap_or(AbsVal::Unknown);
                    if let Some(dst) = globals.get_mut(slot as usize) {
                        *dst = v;
                    }
                }
                VmInstr::LoadBuiltin(bid) => {
                    let v = match bid {
                        rsis_core::vm::BuiltinId::AppName => {
                            AbsVal::Str(state.resolve_ui_string(UiStringId::Name))
                        }
                        rsis_core::vm::BuiltinId::InstDir => AbsVal::Str(state.instdir()),
                        _ => AbsVal::Unknown,
                    };
                    stack.push(v);
                }
                VmInstr::StoreBuiltin(_) => {
                    let _ = stack.pop();
                }
                VmInstr::LoadKnownFolder(_) => stack.push(AbsVal::Unknown),
                VmInstr::ToStr => {
                    let v = match stack.pop().unwrap_or(AbsVal::Unknown) {
                        AbsVal::Str(s) => AbsVal::Str(s),
                        AbsVal::Int(n) => AbsVal::Str(crate::tchar::i64tostr(n)),
                        AbsVal::Unknown => AbsVal::Unknown,
                    };
                    stack.push(v);
                }
                VmInstr::ToInt(_) => {
                    let v = match stack.pop().unwrap_or(AbsVal::Unknown) {
                        AbsVal::Int(n) => AbsVal::Int(n),
                        AbsVal::Str(s) => AbsVal::Int(crate::tchar::strtoi64(&s)),
                        AbsVal::Unknown => AbsVal::Unknown,
                    };
                    stack.push(v);
                }
                VmInstr::StrConcat(count) => {
                    let n = count as usize;
                    let start = stack.len().saturating_sub(n);
                    let parts: Vec<AbsVal> = stack.drain(start..).collect();
                    if parts.len() == n && parts.iter().all(|p| p.as_str().is_some()) {
                        let mut joined = String::new();
                        for p in parts {
                            if let Some(s) = p.as_str() {
                                joined.push_str(s);
                            }
                        }
                        stack.push(AbsVal::Str(joined));
                    } else {
                        stack.push(AbsVal::Unknown);
                    }
                }
                VmInstr::Call(callee, argc) => {
                    let n = argc as usize;
                    let start = stack.len().saturating_sub(n);
                    let args: Vec<AbsVal> = stack.drain(start..).collect();
                    eval_func(state, all_users, callee, &args, globals, scopes, depth + 1);
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::HostCall(op, argc) => {
                    let n = argc as usize;
                    let start = stack.len().saturating_sub(n);
                    let args: Vec<AbsVal> = stack.drain(start..).collect();
                    match op {
                        HostOp::RegWrite if args.len() >= 2 => {
                            if let (Some(ri), Some(sk)) = (args[0].as_i64(), args[1].as_str()) {
                                let r = RegRoot::from_u8(ri as u8).unwrap_or(RegRoot::Hkcu);
                                push_unique_reg_prefix(
                                    &mut scopes.reg_prefixes,
                                    resolve_concrete_reg_root(r, all_users),
                                    sk,
                                );
                            }
                        }
                        HostOp::WriteUninstallRegistry if args.len() >= 2 => {
                            if let (Some(ri), Some(sk)) = (args[0].as_i64(), args[1].as_str()) {
                                let r = RegRoot::from_u8(ri as u8).unwrap_or(RegRoot::Hkcu);
                                push_unique_reg_prefix(
                                    &mut scopes.reg_prefixes,
                                    resolve_concrete_reg_root(r, all_users),
                                    sk,
                                );
                            }
                        }
                        HostOp::ReceiptRecord if args.len() >= 3 => {
                            if let Some(kind) = args[0].as_i64() {
                                if kind == RECEIPT_REC_REG_VALUE
                                    || kind == RECEIPT_REC_REG_KEY_IF_EMPTY
                                {
                                    if let (Some(ri), Some(sk)) =
                                        (args[1].as_i64(), args[2].as_str())
                                    {
                                        let r = RegRoot::from_u8(ri as u8).unwrap_or(RegRoot::Hkcu);
                                        push_unique_reg_prefix(
                                            &mut scopes.reg_prefixes,
                                            resolve_concrete_reg_root(r, all_users),
                                            sk,
                                        );
                                    }
                                } else if kind == RECEIPT_REC_ENV {
                                    if let Some(name) = args[2].as_str() {
                                        push_env(name, &mut scopes.env_names);
                                    }
                                }
                            }
                        }
                        HostOp::EnvSetPath if args.len() >= 2 => {
                            if let Some(name) = args[1].as_str() {
                                push_env(name, &mut scopes.env_names);
                            }
                        }
                        _ => {}
                    }
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::Jump(_)
                | VmInstr::JumpIfTrue(_)
                | VmInstr::JumpIfFalse(_)
                | VmInstr::JumpDynamic
                | VmInstr::TryPush(_)
                | VmInstr::TryPop => {
                    if matches!(instr, VmInstr::JumpIfTrue(_) | VmInstr::JumpIfFalse(_) | VmInstr::JumpDynamic) {
                        let _ = stack.pop();
                    }
                }
                VmInstr::Add
                | VmInstr::Sub
                | VmInstr::Mul
                | VmInstr::Div
                | VmInstr::Mod
                | VmInstr::Cmp(_)
                | VmInstr::GetIndex => {
                    let _ = stack.pop();
                    let _ = stack.pop();
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::SetIndex => {
                    let _ = stack.pop();
                    let _ = stack.pop();
                    let _ = stack.pop();
                }
                VmInstr::Neg | VmInstr::Not => {
                    let _ = stack.pop();
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::BitOp(bop) => {
                    let _ = stack.pop();
                    if bop != rsis_core::vm::BIT_NOT {
                        let _ = stack.pop();
                    }
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::StrOp(_) | VmInstr::ListOp(_) => {
                    // Pop conservative arity and push unknown.
                    let _ = stack.pop();
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::NewList(n) => {
                    let start = stack.len().saturating_sub(n as usize);
                    stack.truncate(start);
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::NewMap(n) => {
                    let start = stack.len().saturating_sub((n as usize) * 2);
                    stack.truncate(start);
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::CallDynamic(argc) => {
                    let start = stack.len().saturating_sub((argc as usize) + 1);
                    stack.truncate(start);
                    stack.push(AbsVal::Unknown);
                }
                VmInstr::NsisPush | VmInstr::Throw => {
                    let _ = stack.pop();
                }
                VmInstr::NsisPop => stack.push(AbsVal::Unknown),
                VmInstr::NsisExch(_) | VmInstr::Return => {}
            }
        }
    }

    for fid in 0..vm.functions.len() as u32 {
        eval_func(state, all_users, fid, &[], &mut globals, &mut scopes, 0);
    }
    scopes
}

pub(super) fn collect_allowed_reg_prefixes(
    state: &StubState,
    arp_key: Option<&(RegRoot, String)>,
    keep: Option<&RsisInstallReceipt>,
    scanned: &DeclaredScopes,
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
    for (r, sk) in &scanned.reg_prefixes {
        push_unique_reg_prefix(&mut out, *r, sk);
    }
    out
}

pub(super) fn collect_declared_env_names(
    keep: Option<&RsisInstallReceipt>,
    scanned: &DeclaredScopes,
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
    for name in &scanned.env_names {
        push_name(name);
    }
    out
}

pub(super) fn same_win_path(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    str_eq_ignore_case(&normalize_win_path(a), &normalize_win_path(b))
}

pub(super) fn push_unique_path(list: &mut Vec<String>, path: String) {
    if path.is_empty() {
        return;
    }
    if !list.iter().any(|existing| str_eq_ignore_case(existing, &path)) {
        list.push(path);
    }
}

pub(super) fn contains_path_ci(list: &[String], target: &str) -> bool {
    let norm = normalize_win_path(target);
    list.iter()
        .any(|item| str_eq_ignore_case(&normalize_win_path(item), &norm))
}

/// Record ancestor subdirectories strictly beneath `base_root` (never recording `base_root` itself).
pub(super) fn record_parent_dirs_under(dirs: &mut Vec<String>, base_root: &str, full_path: &str) {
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

