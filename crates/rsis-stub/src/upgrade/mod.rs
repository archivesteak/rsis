#![allow(dead_code, unused_imports)]
//! RSIS-native install receipt & in-process upgrade engine (decomposed into paths, receipt, cleanup, and mod).

mod cleanup;
mod paths;
mod receipt;

pub(crate) use cleanup::*;
pub(crate) use paths::*;
pub(crate) use receipt::*;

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
    ReceiptEnvRemoval, RsisInstallReceipt, UiStringId, UpgradeMode, VmInstr, MAX_RECEIPT_BYTES,
    RECEIPT_FLAG_CUSTOM_UNINSTALL, RECEIPT_FLAG_DELETE_INSTDIR, RECEIPT_FOOTER_SIZE,
    RECEIPT_MAGIC, RECEIPT_REC_DIR, RECEIPT_REC_ENV, RECEIPT_REC_FILE, RECEIPT_REC_INI,
    RECEIPT_REC_REG_KEY_IF_EMPTY, RECEIPT_REC_REG_VALUE, RECEIPT_REC_SHORTCUT,
    RECEIPT_REC_UNINSTALLER,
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

fn stop_declared_processes(names: &[String], timeout_ms: u32) {
    for name in names {
        if !name.is_empty() {
            let _ = host_process_kill(name, timeout_ms);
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
    let plan_idx = args.first().map(Value::to_i64).unwrap_or(-1);
    let Some(plan) = usize::try_from(plan_idx)
        .ok()
        .and_then(|idx| state.manifest.upgrade_plans.get(idx))
    else {
        return Err("invalid upgrade plan index");
    };

    let mode = plan.mode;
    let ef = state.exec_flags_snapshot();
    let root_enum = plan.registry_root;
    let root = get_reg_root_key_from_enum(root_enum, ef.all_user_var);
    let arp_subkey = state.eval_string_template(&plan.registry_subkey);
    let close_procs: Vec<String> = plan
        .close_processes
        .iter()
        .map(|t| state.eval_string_template(t))
        .collect();
    let timeout_ms = plan.process_close_timeout_ms;
    let uninst_filename = if plan.uninstaller_rel_path.trim().is_empty() {
        String::from("uninstall.exe")
    } else {
        plan.uninstaller_rel_path.clone()
    };
    let verify_publisher = plan.verify_publisher;
    let legacy_migration = i64::from(plan.legacy_migration.to_u8());
    let allow_downgrade = plan.allow_downgrade;
    let authorized_keys = &plan.authorized_spki_sha256;
    let verify_target = &plan.verify_target;

    if mode == UpgradeMode::None {
        stop_declared_processes(&close_procs, timeout_ms);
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

    let used_quiet_cmd = !quiet_cmd.trim().is_empty();
    let uninst_cmd = if used_quiet_cmd {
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
    // - NOT escalating privilege (admin) over an unsigned install in a non-admin-protected dir
    //   (checked via BOTH real Win32 DACL/owner inspection AND known user-writable roots)
    // - `rec.install_dir` exactly equals `prev_install_dir` AND parent of `prev_uninst_exe`
    let is_admin = user_is_admin_grp_member();
    let user_writable_roots = collect_user_writable_roots(state);
    let mut receipt_opt: Option<RsisInstallReceipt> = None;
    let mut receipt_source_exe = String::new();
    if let Some(ref src) = prev_source {
        let acl_trusted = !is_admin
            || matches!(existing_sig, BinarySignatureState::Valid { .. })
            || is_directory_protected_for_admin(&prev_install_dir);
        if acl_trusted
            && should_trust_receipt_cleanup(
                is_admin,
                &existing_sig,
                &container_probe,
                &prev_install_dir,
                &user_writable_roots,
            )
        {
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
        let incoming_sig = verify_self_authenticode_state(state);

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

    // 5. Authorization passed -- now safely stop declared processes before cleanup/extraction.
    stop_declared_processes(&close_procs, timeout_ms);

    // 6. RSIS-native fast path: embedded receipt without custom imperative uninstall hooks.
    let arp_key_pair = (!arp_subkey.is_empty()).then(|| (root_enum, arp_subkey.clone()));
    if let Some(ref receipt) = receipt_opt {
        if (receipt.flags & RECEIPT_FLAG_CUSTOM_UNINSTALL) == 0 {
            if mode == UpgradeMode::InPlace && same_win_path(&receipt.install_dir, &cur_instdir) {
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
    let want_silent = ef.silent != 0 || used_quiet_cmd;
    if !uninst_cmd.trim().is_empty() {
        let already_verified = same_win_path(&prev_uninst_exe, &sig_target_exe)
            && prev_source.is_some();
        let pinned = if already_verified { prev_source } else { None };
        let exit_code = run_external_uninstaller(
            state,
            &uninst_cmd,
            required_uninst_spki,
            pinned,
            already_verified,
            prev_is_rsis_or_nsis,
            want_silent,
        );
        return Ok(Value::Int(exit_code as i64));
    }

    // Zero-registry custom-uninstall fallback: invoke the discovered `uninstall.exe` directly.
    if !receipt_source_exe.is_empty() {
        let mut synth_cmd = quote_cmdline_arg(&receipt_source_exe);
        synth_cmd.push_str(" /S");
        let already_verified = prev_source.is_some();
        let exit_code = run_external_uninstaller(
            state,
            &synth_cmd,
            required_uninst_spki,
            prev_source,
            already_verified,
            prev_is_rsis_or_nsis,
            true,
        );
        return Ok(Value::Int(exit_code as i64));
    }

    Ok(Value::Int(0))
}

