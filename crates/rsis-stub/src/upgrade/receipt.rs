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
use super::cleanup::*;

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
// HostOp::WriteInstallReceipt (0x0E) -- Bundles Receipt Trailer into uninstall.exe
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
    let Ok(trailer) = receipt.encode_trailer() else {
        return false;
    };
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
    }

    let ok = append_receipt_to_uninstaller(&receipt.uninstaller_path, &receipt);
    Ok(Value::Bool(ok))
}

