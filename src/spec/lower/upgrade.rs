//! Upgrade, reinstall, cryptographic publisher verification, and process-shutdown bytecode lowering.

use rsis_core::common::RegRoot;
use rsis_core::identity::{normalize_sha256_hex, UPGRADE_ERR_AUTH_BASE, UPGRADE_ERR_AUTH_MAX};
use rsis_core::vm::{
    HostOp, LegacyMigrationPolicy, ManifestUpgradePlan, UpgradeMode, VmInstr, CMP_GE, CMP_LE,
    CMP_NE,
};

use crate::spec::error::SpecError;
use crate::spec::lower::arp_uninstall::normalize_arp_subkey;
use crate::spec::lower::vm_emit::FnEmitter;
use crate::spec::model::{
    InstallerSpec, LegacyMigrationPolicySpec, RegRootSpec, SpecCallbacks, UpgradeFailurePolicySpec,
    UpgradeModeSpec, UpgradeSpec,
};

pub(super) fn callbacks_has_any(cb: &SpecCallbacks) -> bool {
    cb.on_init.is_some()
        || cb.on_inst_success.is_some()
        || cb.on_inst_failed.is_some()
        || cb.on_user_abort.is_some()
        || cb.on_gui_init.is_some()
        || cb.on_gui_end.is_some()
        || cb.on_mouse_over_section.is_some()
        || cb.on_verify_inst_dir.is_some()
        || cb.on_sel_change.is_some()
        || cb.on_reboot_failed.is_some()
}

pub(super) fn emit_upgrade_previous_section(
    emitter: &mut FnEmitter<'_, '_, '_>,
    spec: &InstallerSpec,
    upg: &UpgradeSpec,
    arp_target: Option<&(RegRootSpec, String)>,
    uninst_filename: &str,
) -> Result<(), SpecError> {
    let mode = match upg.mode {
        UpgradeModeSpec::None => UpgradeMode::None,
        UpgradeModeSpec::Reinstall => UpgradeMode::Reinstall,
        UpgradeModeSpec::InPlace => UpgradeMode::InPlace,
    };
    let upg_root = upg
        .registry_root
        .or_else(|| arp_target.map(|(r, _)| *r))
        .unwrap_or(RegRootSpec::ShCtx);
    let upg_subkey = upg
        .registry_key
        .as_ref()
        .map(|k| normalize_arp_subkey(k))
        .or_else(|| arp_target.map(|(_, s)| s.clone()))
        .unwrap_or_default();
    let timeout_ms = upg.process_close_timeout_ms.unwrap_or(5000);
    let norm_uninst = uninst_filename.replace('/', "\\");
    let uninst_rel = if norm_uninst.len() >= 9
        && norm_uninst.is_char_boundary(9)
        && norm_uninst[..9].eq_ignore_ascii_case("$INSTDIR\\")
    {
        &norm_uninst[9..]
    } else {
        &norm_uninst
    };
    let uninst_rel = if uninst_rel.is_empty() {
        "uninstall.exe"
    } else {
        uninst_rel
    };
    let legacy_migration = match upg.legacy_migration {
        LegacyMigrationPolicySpec::Auto => LegacyMigrationPolicy::Auto,
        LegacyMigrationPolicySpec::Block => LegacyMigrationPolicy::Block,
        LegacyMigrationPolicySpec::Prompt => LegacyMigrationPolicy::Prompt,
        LegacyMigrationPolicySpec::Allow => LegacyMigrationPolicy::Allow,
    };

    let registry_subkey = emitter.vm.parse_template(&upg_subkey);
    let close_processes = upg
        .close_processes
        .iter()
        .map(|p| emitter.vm.parse_template(p))
        .collect();
    let authorized_spki_sha256: Vec<String> = upg
        .authorized_keys
        .iter()
        .filter_map(|raw_key| normalize_sha256_hex(raw_key))
        .collect();

    let plan_idx = emitter.vm.upgrade_plans.len() as i64;
    emitter.vm.upgrade_plans.push(ManifestUpgradePlan {
        mode,
        registry_root: RegRoot::from(upg_root),
        registry_subkey,
        close_processes,
        process_close_timeout_ms: timeout_ms,
        uninstaller_rel_path: uninst_rel.to_string(),
        verify_publisher: upg.verify_publisher,
        legacy_migration,
        allow_downgrade: upg.allow_downgrade,
        authorized_spki_sha256,
        verify_target: upg.verify_target.clone().unwrap_or_default(),
    });
    emitter.emit_const_int(plan_idx);
    emitter.emit(VmInstr::HostCall(HostOp::UpgradePrevious, 1));

    if upg.mode == UpgradeModeSpec::None {
        emitter.emit(VmInstr::Pop);
        return Ok(());
    }

    let rc_slot = emitter.alloc_local(None)?;
    emitter.emit(VmInstr::StoreLocal(rc_slot));

    // If exit_code == 0, jump past failure handler.
    emitter.emit(VmInstr::LoadLocal(rc_slot));
    emitter.emit_const_int(0);
    emitter.emit(VmInstr::Cmp(CMP_NE));
    let jmp_ok = emitter.emit(VmInstr::JumpIfFalse(0));

    // Security invariant: authentication, publisher, app-ID, and downgrade failures
    // (`UPGRADE_ERR_AUTH_BASE..=UPGRADE_ERR_AUTH_MAX`) MUST ALWAYS abort and are NEVER
    // bypassed by `onFailure: "ignore"` or `"prompt"`.
    emitter.emit(VmInstr::LoadLocal(rc_slot));
    emitter.emit_const_int(UPGRADE_ERR_AUTH_BASE as i64);
    emitter.emit(VmInstr::Cmp(CMP_GE));
    let jmp_not_auth_lo = emitter.emit(VmInstr::JumpIfFalse(0));

    emitter.emit(VmInstr::LoadLocal(rc_slot));
    emitter.emit_const_int(UPGRADE_ERR_AUTH_MAX as i64);
    emitter.emit(VmInstr::Cmp(CMP_LE));
    let jmp_not_auth_hi = emitter.emit(VmInstr::JumpIfFalse(0));

    emitter.emit_const_str(&format!(
        "Upgrade blocked for {}: verification failed.",
        spec.name
    ));
    emitter.emit(VmInstr::HostCall(HostOp::Abort, 1));
    emitter.emit(VmInstr::Pop);

    let non_auth_pc = emitter.code.len();
    emitter.patch_jump(jmp_not_auth_lo, non_auth_pc);
    emitter.patch_jump(jmp_not_auth_hi, non_auth_pc);

    match upg.on_failure {
        UpgradeFailurePolicySpec::Abort => {
            let msg = upg.failure_prompt.clone().unwrap_or_else(|| {
                format!(
                    "Failed to uninstall previous {}. Installation aborted.",
                    spec.name
                )
            });
            emitter.emit_template_str(&msg);
            emitter.emit_const_int(-1);
            emitter.emit(VmInstr::HostCall(HostOp::DetailPrint, 2));
            emitter.emit(VmInstr::Pop);

            emitter.emit_template_str(&msg);
            emitter.emit(VmInstr::HostCall(HostOp::Abort, 1));
            emitter.emit(VmInstr::Pop);
        }
        UpgradeFailurePolicySpec::Ignore => {
            let msg = format!(
                "Warning: previous {} cleanup returned non-zero exit code; continuing installation.",
                spec.name
            );
            emitter.emit_const_str(&msg);
            emitter.emit_const_int(-1);
            emitter.emit(VmInstr::HostCall(HostOp::DetailPrint, 2));
            emitter.emit(VmInstr::Pop);
        }
        UpgradeFailurePolicySpec::Prompt => {
            const MB_YESNO_ICONSTOP: u32 = 0x0004 | 0x0010;
            const IDYES: u32 = 6;
            let packed_flags = MB_YESNO_ICONSTOP | ((IDYES & 0x7FF) << 21);

            emitter.emit_const_int(packed_flags as i64);
            if let Some(ref custom_prompt) = upg.failure_prompt {
                emitter.emit_template_str(custom_prompt);
            } else {
                emitter.emit_const_str(&format!(
                    "Failed to uninstall previous {} (exit code ",
                    spec.name
                ));
                emitter.emit(VmInstr::LoadLocal(rc_slot));
                emitter.emit(VmInstr::ToStr);
                emitter.emit_const_str(").\n\nContinue installation anyway?");
                emitter.emit(VmInstr::StrConcat(3));
            }
            emitter.emit_const_int(IDYES as i64);
            emitter.emit(VmInstr::HostCall(HostOp::MessageBox, 3));

            emitter.emit_const_int(IDYES as i64);
            emitter.emit(VmInstr::Cmp(CMP_NE));
            let jmp_continue = emitter.emit(VmInstr::JumpIfFalse(0));

            emitter.emit_const_str(
                "Installation cancelled because previous version could not be uninstalled.",
            );
            emitter.emit(VmInstr::HostCall(HostOp::Abort, 1));
            emitter.emit(VmInstr::Pop);

            let cont_pc = emitter.code.len();
            emitter.patch_jump(jmp_continue, cont_pc);
        }
    }

    let ok_pc = emitter.code.len();
    emitter.patch_jump(jmp_ok, ok_pc);
    Ok(())
}
