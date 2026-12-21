//! Direct lowering from [`InstallerSpec`] into [`BuildUnit`] (`RsisManifest` + `VmModule` +
//! `DatablockAsset`s + PE `ResourceConfig`).
//!
//! Zero `.nsi` text generation: compiles typed [`Stmt`] / [`Expr`] AST directly into
//! [`rsis_core::vm::VmInstr`], expands globs deterministically, and synthesizes Add/Remove Programs
//! (ARP) + `autoUninstall` cleanup bytecode.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use rsis_core::common::{
    colorref_from_nsis_rgb, CallbackKind, CustomControlKind, LayoutAlign, LayoutJustify,
    LayoutKind, LayoutNode, OverwriteMode, PageKind, RegRoot, RegValueKind, ShowWindowCmd,
    CH_FLAGS_AUTO_CLOSE, CH_FLAGS_COMP_ONLY_ON_CUSTOM, CH_FLAGS_DETAILS_NEVERSHOW,
    CH_FLAGS_DETAILS_SHOWDETAILS, CH_FLAGS_MUI2, CH_FLAGS_NO_CUSTOM, CH_FLAGS_NO_ROOT_DIR,
    CH_FLAGS_PROGRESS_COLORED, CH_FLAGS_SILENT, CH_FLAGS_SILENT_LOG, COLOR_BTNFACE, COLOR_WINDOW,
    PF_BACK_ENABLE, PF_BACK_SHOW, PF_CANCEL_ENABLE, PF_LICENSE_FORCE_SELECTION,
    PF_LICENSE_NO_FORCE_SELECTION, PF_LICENSE_SELECTED, PF_NEXT_ENABLE, SF_BOLD, SF_EXPAND, SF_RO,
    SF_SECGRP, SF_SECGRPEND, SF_SELECTED,
};
use rsis_core::compress::CompressionMethod;
use rsis_core::identity::{
    normalize_sha256_hex, RsisAppIdentity, LEGACY_MIGRATION_ALLOW, LEGACY_MIGRATION_AUTO,
    LEGACY_MIGRATION_BLOCK, LEGACY_MIGRATION_PROMPT, UPGRADE_ERR_AUTH_BASE, UPGRADE_ERR_AUTH_MAX,
    VERIFY_SIG_CERT_THUMBPRINTS, VERIFY_SIG_FLAG_REQUIRE_TIMESTAMP, VERIFY_SIG_GET_IDENTITY,
    VERIFY_SIG_GET_SPKI, VERIFY_SIG_GET_THUMBPRINT, VERIFY_SIG_SAME_PUBLISHER,
    VERIFY_SIG_SPKI_LIST, VERIFY_SIG_TRUSTED,
};
use nsi_rs::ir::variable::{BuiltinVar, INST_BASE_VARS_NUM, INST_INSTDIR};
use nsi_rs::ir::{
    AddResourceMode, BgGradientSpec, BrandingImageSpec, CompressMode, CrcCheckMode, DatablockAsset,
    ExtraIconSpec, FileTimestamp, FontSpec, InstallColorsSpec, InstallDirRegKey, InstallerConfig,
    LayoutUnit, LicenseBgColor, ManifestCustomAppend, ManifestSpec, ResourceConfig, ResourcePatch,
    ResourcePatchData, ResourcePatchId, ShowDetailsMode, SilentInstallMode, SilentUninstallMode,
    SupportedOsSpec, TargetArch, VersionInfoSpec,
};
use nsi_rs::lang::{
    BuiltinStringId, JsonLanguageSource, LangWarning, LanguageCatalog, LanguageSpec, NlfFileSource,
    PlannedManifestLanguages, TableMode,
};
use pe_rs::{
    BitmapEditor, Mui2HeaderMode, SupportedOs, DEFAULT_LANG_ID, IDD_DIR, IDD_INSTFILES,
    IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST, RT_BITMAP,
};
use crate::spec::ast::{BinaryOp, Expr, Stmt, UnaryOp};
use crate::spec::build_unit::{
    BuildUnit, Mui2PePreset, PlannedLanguageInfo, UninstallerPayloadMode, UsedDialogs,
};
use crate::spec::error::SpecError;
use crate::spec::model::{
    ArpSpec, CallbackAction, EnvVarSpec, FileEntrySpec, FileGlobSpec, FinishPageSpec,
    IniEntrySpec, InstallerSpec, LayoutNodeKindSpec, LegacyMigrationPolicySpec,
    LicenseForceSelectionSpec, PageKindSpec, RegEntrySpec, RegRootSpec, RegValueKindSpec,
    ShortcutSpec, SilentInstallSpec, SpecCallbacks, SpecCustomControl, SpecInstallColors,
    SpecLayoutNode, SpecLicenseBg, SpecPage, SpecSection, StartMenuSpec, SupportedOsListSpec,
    UiBackdropSpec, UiColorSchemeSpec, UiCornerPreferenceSpec, UiTheme, UninstallSpec,
    UpgradeFailurePolicySpec, UpgradeModeSpec, UpgradeSpec, IDD_NATIVE_CUSTOM, IDD_NATIVE_FINISH,
    IDD_NATIVE_WELCOME,
};
use crate::spec::resolve::{
    expand_file_glob, join_win_dest, normalize_win_dest_path, resolve_file_timestamp,
    resolve_host_path,
};
use rsis_core::vm::{
    BuiltinId, CodeTarget, ConstValue, ControlStyleMeta, CustomControlLayout, HostOp, ImageFit,
    KnownFolderId, LicenseBody, ManifestBgGradient, ManifestInstallColors, ManifestInstallDirReg,
    ManifestLanguage, ManifestMui2Meta, ManifestMui2PageMeta, ManifestPage, ManifestSection,
    NsDialogOp, RsisManifest, StartMenuOp, StringTemplate, TemplatePart, UiBackdrop, UiColorScheme,
    UiCornerPreference, UserInfoOp, VmFunction, VmInstr, VmModule, BIT_AND, BIT_NOT, BIT_OR,
    BIT_SAR, BIT_SHL, BIT_SHR, BIT_XOR, CMP_EQ, CMP_GE, CMP_GT, CMP_LE, CMP_LT, CMP_NE, CMP_STREQ,
    CMP_STREQ_CI, CMP_STRNE, CMP_STRNE_CI, FUNC_FLAG_THROW_ON_HOST_ERR, LIST_LEN,
    RECEIPT_FLAG_CUSTOM_UNINSTALL, RECEIPT_FLAG_DELETE_INSTDIR, RECEIPT_REC_DIR, RECEIPT_REC_ENV,
    RECEIPT_REC_FILE, RECEIPT_REC_INI, RECEIPT_REC_REG_KEY_IF_EMPTY, RECEIPT_REC_REG_VALUE,
    RECEIPT_REC_SHORTCUT, UPGRADE_MODE_IN_PLACE, UPGRADE_MODE_NONE, UPGRADE_MODE_REINSTALL,
};

/// Lower a validated [`InstallerSpec`] directly into a [`BuildUnit`], honoring
/// [`crate::compiler::CompileOptions::base_dir`] (falling back to `spec.base_dir`).
#[cfg(feature = "compiler")]
pub fn lower_spec(
    spec: &InstallerSpec,
    opts: &crate::compiler::CompileOptions,
) -> Result<BuildUnit, SpecError> {
    let base = opts.base_dir.as_deref().or(spec.base_dir.as_deref());
    lower_spec_with_base_dir(spec, base)
}

/// Lower a validated [`InstallerSpec`] directly into a [`BuildUnit`] using `base_dir` to resolve
/// relative host file paths (falling back to `spec.base_dir` when `base_dir` is `None`).
pub fn lower_spec_with_base_dir(
    spec: &InstallerSpec,
    base_dir: Option<&Path>,
) -> Result<BuildUnit, SpecError> {
    spec.validate()?;

    let effective_base = base_dir.or(spec.base_dir.as_deref());
    let mut warnings: Vec<String> = Vec::new();

    // 1. Build InstallerConfig & ResourceConfig
    let config = build_installer_config(spec);
    let resources = build_resource_config(spec, effective_base)?;

    // 2. Prepare LanguageCatalog & plan dense manifest language tables
    let catalog = build_language_catalog(spec, effective_base)?;
    let install_planned = catalog.plan_all_manifest_languages(TableMode::Install)?;

    let planned_languages: Vec<PlannedLanguageInfo> = install_planned
        .languages
        .iter()
        .map(|l| PlannedLanguageInfo {
            lang_id: l.lang_id,
            font_name: l.font_name.clone(),
            font_size: l.font_size,
            rtl: l.rtl,
            dlg_offset: l.dlg_offset,
        })
        .collect();
    let mut lang_warnings = install_planned.warnings.clone();

    // 3. Allocate canonical global symbol table (0..32 built-ins, 32.. user variables)
    let mut globals = GlobalTable::new();
    for var_name in spec.variables.keys() {
        globals.intern(var_name);
    }
    if let Some(ref sm) = spec.ui.start_menu {
        let var = sm.var_name.as_deref().unwrap_or("STARTMENU_FOLDER");
        globals.intern(var);
    }
    for page in &spec.ui.pages {
        if let Some(ref dv) = page.dir_var {
            globals.intern(dv);
        }
        for ctrl in &page.controls {
            if let Some(ref bv) = ctrl.bind_var {
                globals.intern(bv);
            }
        }
        if let Some(ref layout) = page.layout {
            intern_layout_bind_vars(layout, &mut globals);
        }
    }
    if let Some(ref u) = spec.uninstall {
        for page in &u.pages {
            if let Some(ref dv) = page.dir_var {
                globals.intern(dv);
            }
            for ctrl in &page.controls {
                if let Some(ref bv) = ctrl.bind_var {
                    globals.intern(bv);
                }
            }
            if let Some(ref layout) = page.layout {
                intern_layout_bind_vars(layout, &mut globals);
            }
        }
    }

    // 4. Lower installer program (functions, sections, assets, auto-uninstall inventory, pages)
    let mut install_assets: Vec<DatablockAsset> = Vec::new();
    let mut install_vm = VmBuilder::new(&globals, &install_planned);
    let mut auto_uninst = AutoUninstallInventory::default();
    let mut total_installed_bytes: u64 = 0;

    // Pre-declare user functions so mutual recursion works cleanly.
    let mut user_fn_ids: HashMap<String, u32> = HashMap::new();
    for f in &spec.functions {
        let fid = install_vm.reserve_function(&f.name, f.params.len() as u8);
        user_fn_ids.insert(f.name.to_ascii_lowercase(), fid);
    }
    for f in &spec.functions {
        let fid = user_fn_ids[&f.name.to_ascii_lowercase()];
        let mut emitter = FnEmitter::new(
            &mut install_vm,
            &mut install_assets,
            &user_fn_ids,
            effective_base,
            config.source_date_epoch,
            false,
            &f.params,
        );
        emitter.emit_stmts(&f.body)?;
        emitter.finish_into(fid, FUNC_FLAG_THROW_ON_HOST_ERR);
    }

    // Resolve effective uninstaller, ARP, and upgrade targets up front so sections record
    // runtime artifacts into the receipt bundled inside `uninstall.exe` whenever an uninstaller
    // is enabled (supporting both ARP and zero-registry installs).
    let explicit_write_uninstaller = spec_has_write_uninstaller(spec);
    let mut eff_uninst = spec.effective_uninstall();
    let synthesized_uninst_only = if eff_uninst.is_none() && explicit_write_uninstaller {
        if spec.uninstall.as_ref().is_some_and(|u| !u.enabled) {
            warnings.push(
                "Stmt::WriteUninstaller is present while `uninstall.enabled = false`; embedding a minimal uninstaller payload so WriteUninstaller succeeds at runtime."
                    .to_string(),
            );
        }
        let mut u = UninstallSpec::default();
        u.auto_uninstall = false;
        eff_uninst = Some(u);
        true
    } else {
        false
    };
    let eff_arp = if synthesized_uninst_only {
        spec.arp.as_ref().filter(|a| a.enabled).cloned()
    } else {
        spec.effective_arp()
    };
    let arp_target: Option<(RegRootSpec, String)> = eff_arp.as_ref().map(|arp| {
        let root = arp.registry_root.unwrap_or(RegRootSpec::ShCtx);
        let subkey = resolve_arp_subkey(spec, arp);
        (root, subkey)
    });
    let emit_receipt = eff_uninst.is_some();
    let uninst_filename = eff_uninst
        .as_ref()
        .map_or("uninstall.exe", |u| u.filename.as_str());

    // Synthesize effective sections list (combining top-level items + declared sections)
    let effective_sections = collect_effective_sections(spec);
    let mut manifest_sections: Vec<ManifestSection> = Vec::new();
    let mut section_descriptions: Vec<Option<StringTemplate>> = Vec::new();

    // Prepend synthesized hidden upgrade/reinstall & process-shutdown phase before extraction.
    if let Some(ref upg) = spec.upgrade {
        if upg.mode != UpgradeModeSpec::None || !upg.close_processes.is_empty() {
            let upg_fid = install_vm.reserve_function("__rsis_upgrade_previous", 0);
            let mut emitter = FnEmitter::new(
                &mut install_vm,
                &mut install_assets,
                &user_fn_ids,
                effective_base,
                config.source_date_epoch,
                false,
                &[],
            );
            emit_upgrade_previous_section(
                &mut emitter,
                spec,
                upg,
                arp_target.as_ref(),
                uninst_filename,
            )?;
            emitter.finish_into(upg_fid, 0);
            manifest_sections.push(ManifestSection {
                name: StringTemplate::empty(),
                flags: SF_SELECTED,
                inst_types_mask: u32::MAX,
                size_kb: 0,
                func_id: Some(upg_fid),
            });
            section_descriptions.push(None);
        }
    }

    for (sec_idx, sec) in effective_sections.iter().enumerate() {
        lower_section_tree(
            sec,
            &format!("sections[{sec_idx}]"),
            effective_base,
            config.source_date_epoch,
            &mut install_vm,
            &mut install_assets,
            &user_fn_ids,
            &mut manifest_sections,
            &mut section_descriptions,
            &mut auto_uninst,
            &mut total_installed_bytes,
            false,
            emit_receipt,
        )?;
    }

    let uninstaller_mode = eff_uninst
        .as_ref()
        .map_or(UninstallerPayloadMode::Compact, |u| u.payload);

    let uninst_path_template = if synthesized_uninst_only {
        None
    } else {
        eff_uninst.as_ref().map(|u| {
            let is_drive_abs = u.filename.len() >= 2
                && u.filename.as_bytes()[0].is_ascii_alphabetic()
                && u.filename.as_bytes()[1] == b':';
            if u.filename.starts_with('$') || u.filename.starts_with("\\\\") || is_drive_abs {
                u.filename.replace('/', "\\")
            } else {
                join_win_dest("$INSTDIR", &u.filename)
            }
        })
    };

    let auto_write_instdir_reg = spec
        .install_dir_reg_key
        .as_ref()
        .filter(|r| r.auto_write);

    // If uninstaller, ARP, or auto-persisted `installDirRegKey` is enabled, append a hidden
    // post-install section emitting `InstallDir` persistence, `WriteUninstaller`,
    // `WriteUninstallRegistry`, and `WriteInstallReceipt` (including deferred `inPlace` diff prune).
    let arp_cleanup_key: Option<(RegRoot, String)> =
        if eff_uninst.is_some() || eff_arp.is_some() || auto_write_instdir_reg.is_some() {
            let post_fid = install_vm.reserve_function("__rsis_post_install", 0);
            let mut emitter = FnEmitter::new(
                &mut install_vm,
                &mut install_assets,
                &user_fn_ids,
                effective_base,
                config.source_date_epoch,
                false,
                &[],
            );

            if let Some(reg) = auto_write_instdir_reg {
                let root = RegRoot::from(reg.root);
                emitter.emit_const_int(root.to_u8() as i64);
                emitter.emit_template_str(&reg.subkey);
                emitter.emit_template_str(&reg.value_name);
                emitter.emit_const_int(RegValueKind::Sz.to_u8() as i64);
                emitter.emit(VmInstr::LoadBuiltin(BuiltinId::InstDir));
                emitter.emit(VmInstr::HostCall(HostOp::RegWrite, 5));
                emitter.emit(VmInstr::Pop);

                if !auto_uninst.reg_values.iter().any(|(r, sk, vn)| {
                    *r == root
                        && sk.eq_ignore_ascii_case(&reg.subkey)
                        && vn.eq_ignore_ascii_case(&reg.value_name)
                }) {
                    auto_uninst
                        .reg_values
                        .push((root, reg.subkey.clone(), reg.value_name.clone()));
                }
                if !auto_uninst
                    .reg_keys_if_empty
                    .iter()
                    .any(|(r, sk)| *r == root && sk.eq_ignore_ascii_case(&reg.subkey))
                {
                    auto_uninst.reg_keys_if_empty.push((root, reg.subkey.clone()));
                }
                if emit_receipt {
                    emit_receipt_record_reg_value(&mut emitter, root, &reg.subkey, &reg.value_name);
                    emit_receipt_record_reg_key_if_empty(&mut emitter, root, &reg.subkey);
                }
            }

            if let Some(ref upath) = uninst_path_template {
                emit_ensure_parent_dir(&mut emitter, upath);
                emitter.emit_template_str(upath);
                emitter.emit(VmInstr::HostCall(HostOp::WriteUninstaller, 1));
                emitter.emit(VmInstr::Pop);
            }

            let cleanup_arp = if let (Some(ref arp), Some((root, ref subkey))) =
                (&eff_arp, &arp_target)
            {
                let est_kb = arp
                    .estimated_size_kb
                    .unwrap_or_else(|| total_installed_bytes.div_ceil(1024));
                emit_arp_registration(
                    &mut emitter,
                    spec,
                    arp,
                    *root,
                    subkey,
                    uninst_path_template.as_deref(),
                    est_kb,
                );
                Some((RegRoot::from(*root), subkey.clone()))
            } else {
                None
            };

            // Bundle the structured `RSISREC\x01` install receipt directly into `uninstall.exe`
            // (and finalize any deferred in-place diff pruning from `UpgradePrevious`).
            if eff_uninst.is_some() {
                let mut receipt_flags: u32 = 0;
                if eff_uninst.as_ref().is_none_or(|u| u.delete_install_dir) {
                    receipt_flags |= RECEIPT_FLAG_DELETE_INSTDIR;
                }
                let has_custom_uninst = eff_uninst
                    .as_ref()
                    .is_some_and(|u| !u.steps.is_empty() || !u.sections.is_empty())
                    || callbacks_has_any(&spec.uninstall_callbacks);
                if has_custom_uninst {
                    receipt_flags |= RECEIPT_FLAG_CUSTOM_UNINSTALL;
                }

                emitter.emit_template_str(spec.version.as_deref().unwrap_or(""));
                emitter.emit_const_int(receipt_flags as i64);
                emitter.emit(VmInstr::HostCall(HostOp::WriteInstallReceipt, 2));
                emitter.emit(VmInstr::Pop);
            }

            emitter.finish_into(post_fid, 0);
            manifest_sections.push(ManifestSection {
                name: StringTemplate::empty(),
                flags: SF_SELECTED,
                inst_types_mask: u32::MAX,
                size_kb: 0,
                func_id: Some(post_fid),
            });
            section_descriptions.push(None);
            cleanup_arp
        } else {
            None
        };

    // Normalize InstType masks & initial selection matching NSIS/RSIS rules
    normalize_section_inst_types(&mut manifest_sections, !spec.install_types.is_empty());

    // Build installer callbacks (prepending variable default initializers to onInit when needed)
    let mut install_callbacks = compile_callbacks(
        &spec.callbacks,
        &mut install_vm,
        &mut install_assets,
        &user_fn_ids,
        effective_base,
        config.source_date_epoch,
        false,
    )?;

    if !spec.variables.is_empty() {
        let init_stmts: Vec<Stmt> = spec
            .variables
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| Stmt::Set {
                name: k.clone(),
                value: Expr::template(v.clone()),
            })
            .collect();
        if !init_stmts.is_empty() {
            let prev_init = install_callbacks[CallbackKind::OnInit.as_index()];
            let wrapper_fid = install_vm.reserve_function("__rsis_on_init", 0);
            let mut emitter = FnEmitter::new(
                &mut install_vm,
                &mut install_assets,
                &user_fn_ids,
                effective_base,
                config.source_date_epoch,
                false,
                &[],
            );
            emitter.emit_stmts(&init_stmts)?;
            if let Some(prev) = prev_init {
                emitter.emit(VmInstr::Call(prev, 0));
                emitter.emit(VmInstr::Pop);
            }
            emitter.finish_into(wrapper_fid, 0);
            install_callbacks[CallbackKind::OnInit.as_index()] = Some(wrapper_fid);
        }
    }

    // Build installer pages
    let mut used_dialogs = UsedDialogs::default();
    let (install_pages, install_page_metas) = build_install_pages(
        spec,
        &manifest_sections,
        effective_base,
        &globals,
        &install_planned,
        &mut install_vm,
        &mut install_assets,
        &user_fn_ids,
        config.source_date_epoch,
        &mut used_dialogs,
    )?;

    // Bundle non-BMP (PNG/JPEG/etc.) welcome/header images as reserved datablock assets for WIC decoding.
    let install_welcome_image_asset = bundle_optional_non_bmp_image(
        spec.ui.welcome_bitmap.as_deref(),
        effective_base,
        &mut install_assets,
        false,
    )?;
    let install_header_image_asset = bundle_optional_non_bmp_image(
        spec.ui.header_bitmap.as_deref(),
        effective_base,
        &mut install_assets,
        false,
    )?;

    lang_warnings.extend(std::mem::take(&mut install_vm.lang_warnings));
    warnings.extend(std::mem::take(&mut install_vm.warnings));

    // Assemble install RsisManifest
    let install_manifest = assemble_manifest(
        spec,
        &config,
        &globals,
        &install_planned,
        install_callbacks,
        install_pages,
        install_page_metas,
        manifest_sections,
        section_descriptions,
        install_vm.into_module(),
        false,
        install_welcome_image_asset,
        install_header_image_asset,
    );

    // 5. Lower optional uninstaller program
    let mut uninstall_assets: Vec<DatablockAsset> = Vec::new();
    let uninstall_manifest = if let Some(ref uninst) = eff_uninst {
        let uninst_planned = catalog.plan_all_manifest_languages(TableMode::Uninstall)?;
        lang_warnings.extend(uninst_planned.warnings.iter().cloned());

        let mut uninst_vm = VmBuilder::new(&globals, &uninst_planned);
        let mut un_fn_ids: HashMap<String, u32> = HashMap::new();
        for f in &spec.uninstall_functions {
            let fid = uninst_vm.reserve_function(&f.name, f.params.len() as u8);
            un_fn_ids.insert(f.name.to_ascii_lowercase(), fid);
        }
        for f in &spec.uninstall_functions {
            let fid = un_fn_ids[&f.name.to_ascii_lowercase()];
            let mut emitter = FnEmitter::new(
                &mut uninst_vm,
                &mut uninstall_assets,
                &un_fn_ids,
                effective_base,
                config.source_date_epoch,
                true,
                &f.params,
            );
            emitter.emit_stmts(&f.body)?;
            emitter.finish_into(fid, FUNC_FLAG_THROW_ON_HOST_ERR);
        }

        let mut un_sections: Vec<ManifestSection> = Vec::new();
        let mut un_sec_descs: Vec<Option<StringTemplate>> = Vec::new();
        let mut dummy_inv = AutoUninstallInventory::default();
        let mut dummy_bytes = 0u64;

        for (i, sec) in uninst.sections.iter().enumerate() {
            lower_section_tree(
                sec,
                &format!("uninstall.sections[{i}]"),
                effective_base,
                config.source_date_epoch,
                &mut uninst_vm,
                &mut uninstall_assets,
                &un_fn_ids,
                &mut un_sections,
                &mut un_sec_descs,
                &mut dummy_inv,
                &mut dummy_bytes,
                true,
                false,
            )?;
        }

        let uninst_close_procs: &[String] = spec
            .upgrade
            .as_ref()
            .map_or(&[], |u| u.close_processes.as_slice());
        let uninst_close_timeout = spec
            .upgrade
            .as_ref()
            .and_then(|u| u.process_close_timeout_ms)
            .unwrap_or(5000);

        // Synthesize main uninstall section (declarative closeProcesses + custom steps + autoUninstall cleanup)
        if !uninst_close_procs.is_empty()
            || !uninst.steps.is_empty()
            || uninst.auto_uninstall
            || un_sections.is_empty()
        {
            let fid = uninst_vm.reserve_function("__rsis_uninstall_main", 0);
            let mut emitter = FnEmitter::new(
                &mut uninst_vm,
                &mut uninstall_assets,
                &un_fn_ids,
                effective_base,
                config.source_date_epoch,
                true,
                &[],
            );
            for proc_name in uninst_close_procs {
                emitter.emit_template_str(proc_name);
                emitter.emit_const_int(uninst_close_timeout as i64);
                emitter.emit(VmInstr::HostCall(HostOp::ProcessKill, 2));
                emitter.emit(VmInstr::Pop);
            }
            if !uninst.steps.is_empty() {
                emitter.emit_stmts(&uninst.steps)?;
            }
            if uninst.auto_uninstall {
                emit_auto_uninstall_cleanup(
                    &mut emitter,
                    &auto_uninst,
                    uninst_path_template.as_deref(),
                    arp_cleanup_key.as_ref(),
                    uninst.delete_install_dir,
                );
            }
            emitter.finish_into(fid, 0);
            un_sections.push(ManifestSection {
                name: StringTemplate::literal("Uninstall"),
                flags: SF_SELECTED,
                inst_types_mask: u32::MAX,
                size_kb: 0,
                func_id: Some(fid),
            });
            un_sec_descs.push(None);
        }

        let uninst_callbacks = compile_callbacks(
            &spec.uninstall_callbacks,
            &mut uninst_vm,
            &mut uninstall_assets,
            &un_fn_ids,
            effective_base,
            config.source_date_epoch,
            true,
        )?;

        let (uninst_pages, uninst_page_metas) = build_uninstall_pages(
            spec,
            uninst,
            effective_base,
            &globals,
            &uninst_planned,
            &mut uninst_vm,
            &mut uninstall_assets,
            &un_fn_ids,
            config.source_date_epoch,
            &mut used_dialogs,
        )?;

        let uninst_welcome_image_asset = bundle_optional_non_bmp_image(
            spec.ui
                .unwelcome_bitmap
                .as_deref()
                .or(spec.ui.welcome_bitmap.as_deref()),
            effective_base,
            &mut uninstall_assets,
            true,
        )?;
        let uninst_header_image_asset = bundle_optional_non_bmp_image(
            spec.ui.header_bitmap.as_deref(),
            effective_base,
            &mut uninstall_assets,
            true,
        )?;

        lang_warnings.extend(std::mem::take(&mut uninst_vm.lang_warnings));
        warnings.extend(std::mem::take(&mut uninst_vm.warnings));

        Some(assemble_manifest(
            spec,
            &config,
            &globals,
            &uninst_planned,
            uninst_callbacks,
            uninst_pages,
            uninst_page_metas,
            un_sections,
            un_sec_descs,
            uninst_vm.into_module(),
            true,
            uninst_welcome_image_asset,
            uninst_header_image_asset,
        ))
    } else {
        None
    };

    if config.solid && config.compress_mode == CompressMode::Off {
        warnings.push(
            "compression.mode='off' has no effect when compression.solid=true (solid stream uses selected codec)"
                .to_string(),
        );
    }
    if !spec.ui.pages.is_empty()
        && !spec.ui.pages.iter().any(|p| p.kind == PageKindSpec::InstFiles)
        && !effective_sections.is_empty()
    {
        warnings.push(
            "ui.pages is explicitly set without an `instFiles` page; declared sections/files will not execute unless an `instFiles` page is included"
                .to_string(),
        );
    }

    let mui2_preset = if spec.ui.theme == UiTheme::Mui2 {
        let header_mode = if spec.ui.header_bitmap.is_some() {
            if spec.ui.header_bitmap_right {
                Mui2HeaderMode::BitmapRight
            } else {
                Mui2HeaderMode::BitmapLeft
            }
        } else {
            Mui2HeaderMode::Icon
        };
        Some(Mui2PePreset {
            header_mode,
            window_size: spec.ui.window_size.map(|s| (s.width, s.height)),
            resizable: spec.ui.resizable,
            dark_theme: spec.ui.color_scheme == UiColorSchemeSpec::Dark,
        })
    } else {
        None
    };

    Ok(BuildUnit {
        config,
        resources,
        mui2_preset,
        install_manifest,
        uninstall_manifest,
        install_assets,
        uninstall_assets,
        uninstaller_mode,
        used_dialogs,
        planned_languages,
        branding_image_const_slots: Vec::new(),
        uninstall_branding_image_const_slots: Vec::new(),
        lang_warnings,
        warnings,
    })
}

// ============================================================================
// InstallerConfig & ResourceConfig Construction
// ============================================================================

fn build_installer_config(spec: &InstallerSpec) -> InstallerConfig {
    let silent_install = if spec.ui.theme == UiTheme::Silent {
        SilentInstallMode::Silent
    } else {
        spec.silent_install.into()
    };
    let silent_uninstall = if spec.ui.theme == UiTheme::Silent {
        SilentUninstallMode::Silent
    } else {
        spec.silent_uninstall.into()
    };

    let bg_gradient = spec.ui.bg_gradient.map(|bg| BgGradientSpec {
        top_color: colorref_from_nsis_rgb(bg.top_rgb),
        bottom_color: colorref_from_nsis_rgb(bg.bottom_rgb),
        text_color: bg.text_rgb.map(colorref_from_nsis_rgb),
    });

    let install_colors = spec.ui.install_colors.map(|ic| match ic {
        SpecInstallColors::Windows => InstallColorsSpec::Windows,
        SpecInstallColors::Custom {
            foreground_rgb,
            background_rgb,
        } => InstallColorsSpec::Custom {
            foreground: colorref_from_nsis_rgb(foreground_rgb),
            background: colorref_from_nsis_rgb(background_rgb),
        },
    });

    let license_bg = spec.ui.license_bg.map(|lb| match lb {
        SpecLicenseBg::Gray => LicenseBgColor::SysColor(COLOR_BTNFACE),
        SpecLicenseBg::Windows => LicenseBgColor::SysColor(COLOR_WINDOW),
        SpecLicenseBg::Rgb(rgb) => LicenseBgColor::Rgb(colorref_from_nsis_rgb(rgb)),
    });

    let install_dir_reg_key = spec
        .install_dir_reg_key
        .as_ref()
        .map(|r| InstallDirRegKey {
            root: r.root.into(),
            subkey: r.subkey.clone(),
            value_name: r.value_name.clone(),
        })
        .or_else(|| {
            // When ARP is enabled and no explicit `installDirRegKey` is declared, reuse ARP's
            // own `InstallLocation` value so upgrades remember the previous directory without
            // creating a redundant `Software\<App>` registry key.
            spec.install_dir.as_ref()?;
            let arp = spec.effective_arp()?;
            Some(InstallDirRegKey {
                root: arp.registry_root.unwrap_or(RegRootSpec::ShCtx).into(),
                subkey: resolve_arp_subkey(spec, &arp),
                value_name: "InstallLocation".to_string(),
            })
        });

    let auto_append = spec.install_dir_auto_append.clone().or_else(|| {
        spec.install_dir.as_deref().and_then(derive_install_dir_auto_append)
    });

    let (branding_text, branding_text_trim) = match &spec.pe.branding {
        Some(b) => (b.text.clone(), b.trim.into()),
        None => (None, nsi_rs::ir::BrandingTrimMode::None),
    };

    InstallerConfig {
        name: spec.name.clone(),
        name_da: spec.name_da.clone(),
        caption: spec.ui.caption.clone(),
        out_file: spec.out_file.clone(),
        unicode: true,
        target_arch: TargetArch::from(spec.arch),
        compression: CompressionMethod::from(spec.compression.codec),
        solid: spec.compression.solid,
        compress_mode: CompressMode::from(spec.compression.mode),
        compress_level: spec.compression.effective_level(),
        dict_size_mb: spec.compression.dict_size_mb,
        datablock_optimize: spec.compression.datablock_optimize,
        crc_check: CrcCheckMode::from(spec.pe.crc_check),
        file_buf_size_mb: spec.file_buf_size_mb,
        source_date_epoch: spec.source_date_epoch,
        silent_install,
        silent_uninstall,
        auto_close: spec.auto_close,
        show_inst_details: ShowDetailsMode::from(spec.show_inst_details),
        show_uninst_details: ShowDetailsMode::from(spec.show_uninst_details),
        allow_root_dir: spec.allow_root_dir,
        allow_skip_files: spec.pe.allow_skip_files,
        install_dir: spec.install_dir.clone(),
        install_dir_auto_append: auto_append,
        install_dir_reg_key,
        bg_gradient,
        bg_font: spec.ui.bg_font.as_ref().map(Into::into),
        install_colors,
        license_bg,
        inst_progress_flags: nsi_rs::ir::InstProgressFlags {
            smooth: spec.ui.progress_smooth,
            colored: spec.ui.progress_colored,
        },
        window_icon: spec.ui.window_icon,
        xp_style: spec.pe.xp_style,
        set_font: spec.ui.font.as_ref().map(|f| FontSpec {
            face_name: f.face_name.clone(),
            size: f.size,
        }),
        branding_text,
        branding_text_trim,
        pe_dll_characteristics_add: spec.pe.dll_characteristics_add,
        pe_dll_characteristics_remove: spec.pe.dll_characteristics_remove,
        pe_subsys_version: spec.pe.subsystem_version,
        enable_last_page_cancel: spec.ui.enable_last_page_cancel,
        uninst_enable_last_page_cancel: spec.ui.uninst_enable_last_page_cancel,
        no_custom_inst_type: spec.no_custom_install_type,
        components_only_on_custom: spec.components_only_on_custom,
        ..InstallerConfig::default()
    }
}

fn build_resource_config(
    spec: &InstallerSpec,
    base_dir: Option<&Path>,
) -> Result<ResourceConfig, SpecError> {
    let supported_os = match &spec.pe.supported_os {
        SupportedOsListSpec::Default => SupportedOsSpec::Default,
        SupportedOsListSpec::None => SupportedOsSpec::None,
        SupportedOsListSpec::All => SupportedOsSpec::All,
        SupportedOsListSpec::Explicit(tokens) => {
            let mut list = Vec::with_capacity(tokens.len());
            for tok in tokens {
                list.push(SupportedOs::parse(tok)?);
            }
            SupportedOsSpec::Explicit(list)
        }
    };

    let manifest = ManifestSpec {
        xp_style: spec.pe.xp_style,
        execution_level: spec.pe.request_execution_level.into(),
        dpi_aware: spec.pe.dpi_aware.into(),
        dpi_awareness: spec.pe.dpi_awareness.clone(),
        long_path_aware: spec.pe.long_path_aware.into(),
        supported_os,
        max_version_tested: spec.pe.max_version_tested.clone(),
        gdi_scaling: spec.pe.gdi_scaling,
        disable_window_filtering: spec.pe.disable_window_filtering,
        segment_heap: spec.pe.segment_heap,
        active_code_page: spec.pe.active_code_page.clone(),
        custom_appends: spec
            .pe
            .custom_manifest_appends
            .iter()
            .map(|a| ManifestCustomAppend {
                xpath: a.xpath.clone(),
                xml: a.xml.clone(),
            })
            .collect(),
        ..ManifestSpec::default()
    };

    let version_info = build_version_info(spec);

    let branding_images = spec
        .pe
        .branding
        .as_ref()
        .map(|b| {
            b.images
                .iter()
                .map(|img| BrandingImageSpec {
                    position: img.position.into(),
                    size: img.size,
                    padding: img.padding,
                    unit: if img.dialog_units {
                        LayoutUnit::DialogUnits
                    } else {
                        LayoutUnit::Pixels
                    },
                })
                .collect()
        })
        .unwrap_or_default();

    let extra_icons = spec
        .pe
        .extra_icons
        .iter()
        .map(|ic| ExtraIconSpec {
            resource_id: ic.resource_id,
            path: resolve_host_path(&ic.path, base_dir),
            lang_id: ic.lang_id,
        })
        .collect();

    let mut resource_patches = Vec::new();
    for (bmp_opt, res_name) in [
        (&spec.ui.header_bitmap, "MUI_HEADER"),
        (&spec.ui.welcome_bitmap, "MUI_WELCOME"),
        (&spec.ui.unwelcome_bitmap, "MUI_UNWELCOME"),
    ] {
        if let Some(ref bmp_path) = bmp_opt {
            let resolved = resolve_host_path(bmp_path, base_dir);
            let raw = std::fs::read(&resolved).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    SpecError::MissingFile {
                        kind: "UI bitmap",
                        path: resolved.clone(),
                    }
                } else {
                    SpecError::io(format!("reading UI bitmap '{}'", resolved.display()), err)
                }
            })?;
            if raw.starts_with(b"BM") {
                let dib = BitmapEditor::bmp_to_resource(&raw)?;
                resource_patches.push(ResourcePatch::Add {
                    res_type: ResourcePatchId::Id(RT_BITMAP),
                    res_name: ResourcePatchId::Name(res_name.to_string()),
                    lang_id: DEFAULT_LANG_ID,
                    data: ResourcePatchData::Bytes(dib),
                    mode: AddResourceMode::Overwrite,
                });
            }
        }
    }

    Ok(ResourceConfig {
        ui_file: spec
            .ui
            .ui_file
            .as_ref()
            .map(|p| resolve_host_path(p, base_dir)),
        ui_dialog_overrides: Vec::new(),
        icon: spec
            .pe
            .icon
            .as_ref()
            .map(|p| resolve_host_path(p, base_dir)),
        uninstall_icon: spec
            .pe
            .uninstall_icon
            .as_ref()
            .map(|p| resolve_host_path(p, base_dir)),
        check_bitmap: spec
            .ui
            .check_bitmap
            .as_ref()
            .map(|p| resolve_host_path(p, base_dir)),
        version_info,
        manifest,
        branding_images,
        license_data: None,
        extra_icons,
        resource_patches,
    })
}

fn build_version_info(spec: &InstallerSpec) -> Option<VersionInfoSpec> {
    if let Some(ref vi) = spec.pe.version_info {
        let mut out = VersionInfoSpec {
            product_version: vi
                .product_version
                .clone()
                .or_else(|| spec.version.as_deref().and_then(normalize_version_quad)),
            file_version: vi.file_version.clone(),
            ..VersionInfoSpec::default()
        };
        let pairs: [(&str, Option<&str>); 6] = [
            (
                "ProductName",
                vi.product_name.as_deref().or(Some(spec.name.as_str())),
            ),
            (
                "CompanyName",
                vi.company_name.as_deref().or(spec.publisher.as_deref()),
            ),
            (
                "FileDescription",
                vi.file_description
                    .as_deref()
                    .or(spec.description.as_deref()),
            ),
            ("LegalCopyright", vi.legal_copyright.as_deref()),
            ("OriginalFilename", vi.original_filename.as_deref()),
            ("Comments", vi.comments.as_deref()),
        ];
        for (k, v) in pairs {
            if let Some(val) = v {
                if !val.is_empty() {
                    out = out.with_key_default(k, val);
                }
            }
        }
        for (k, v) in &vi.extra_keys {
            out = out.with_key_default(k, v);
        }
        return Some(out);
    }

    // Auto-synthesize basic version info when top-level version/publisher/description is set
    let quad = spec.version.as_deref().and_then(normalize_version_quad);
    if quad.is_none() && spec.publisher.is_none() && spec.description.is_none() {
        return None;
    }
    let mut out = VersionInfoSpec {
        product_version: quad,
        ..VersionInfoSpec::default()
    };
    out = out.with_key_default("ProductName", &spec.name);
    if let Some(ref ver) = spec.version {
        out = out.with_key_default("ProductVersion", ver);
    }
    if let Some(ref pub_name) = spec.publisher {
        out = out.with_key_default("CompanyName", pub_name);
    }
    if let Some(ref desc) = spec.description {
        out = out.with_key_default("FileDescription", desc);
    }
    Some(out)
}

/// Normalize `"1.2"`, `"1.2.3"`, `"1.2.3.4"`, or `"1.2.3-beta"` into a Win32 `"A.B.C.D"` quad.
pub(crate) fn normalize_version_quad(raw: &str) -> Option<String> {
    let core = raw.trim().split(['-', '+']).next().unwrap_or("").trim();
    if core.is_empty() {
        return None;
    }
    let mut nums = [0u16; 4];
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    for (i, part) in parts.iter().enumerate() {
        nums[i] = part.trim().parse::<u16>().ok()?;
    }
    Some(format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]))
}

fn derive_install_dir_auto_append(install_dir: &str) -> Option<String> {
    let trimmed = install_dir.trim_end_matches(['\\', '/']);
    let idx = trimmed.rfind(['\\', '/'])?;
    let tail = &trimmed[idx + 1..];
    if tail.is_empty() || tail.starts_with('$') {
        None
    } else {
        Some(tail.to_string())
    }
}

// ============================================================================
// LanguageCatalog Preparation
// ============================================================================

fn build_language_catalog(
    spec: &InstallerSpec,
    base_dir: Option<&Path>,
) -> Result<LanguageCatalog, SpecError> {
    let mut catalog = if spec.languages.is_empty() {
        LanguageCatalog::default_english()
    } else {
        let mut cat = LanguageCatalog::new();
        for lang in &spec.languages {
            let mut lspec = if let Some(ref file) = lang.file {
                let resolved = resolve_host_path(file, base_dir);
                let is_nlf = resolved
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("nlf"));
                let mut loaded = if is_nlf {
                    nsi_rs::lang::LanguageSource::load(&NlfFileSource::from_path(&resolved))?
                } else {
                    nsi_rs::lang::LanguageSource::load(&JsonLanguageSource::from_path(&resolved))?
                };
                loaded.lang_id = lang.lang_id;
                loaded
            } else if lang.lang_id == DEFAULT_LANG_ID {
                LanguageSpec::default_english()
            } else {
                LanguageSpec::new(lang.lang_id)
            };

            if let Some(ref n) = lang.name {
                lspec.name = Some(n.clone());
            }
            if let Some(ref fnm) = lang.font_name {
                lspec.font_name = Some(fnm.clone());
            }
            if let Some(fsz) = lang.font_size {
                lspec.font_size = Some(fsz);
            }
            if lang.rtl {
                lspec.rtl = true;
            }
            for (k, v) in &lang.strings {
                if let Some(id) = BuiltinStringId::from_lang_string_name(k).or_else(|| {
                    serde_json::from_value::<BuiltinStringId>(serde_json::Value::String(k.clone()))
                        .ok()
                }) {
                    lspec.set_string(id, v.clone());
                } else {
                    cat.define_lang_string(k.clone(), lang.lang_id, v.clone());
                }
            }
            cat.upsert_language(lspec)?;
        }
        cat
    };

    catalog.set_app_name(spec.name.clone(), spec.name_da.clone());

    if let Some(ref cap) = spec.ui.caption {
        catalog.set_inner_string(BuiltinStringId::Caption, cap.clone());
    }
    if let Some(ref ucap) = spec.ui.uninstall_caption {
        catalog.set_inner_string(BuiltinStringId::UninstallCaption, ucap.clone());
    }
    if let Some(ref comp) = spec.ui.completed_text {
        catalog.set_inner_string(BuiltinStringId::Completed, comp.clone());
    }
    if let Some(ref branding) = spec.pe.branding {
        if let Some(ref text) = branding.text {
            catalog.set_inner_string(BuiltinStringId::Branding, text.clone());
        }
    }
    if let Some(ref font) = spec.ui.font {
        catalog.set_global_font(&font.face_name, font.size);
    }
    if let Some(ref btns) = spec.ui.button_texts {
        if let Some(ref v) = btns.back {
            catalog.set_inner_string(BuiltinStringId::BtnBack, v.clone());
        }
        if let Some(ref v) = btns.next {
            catalog.set_inner_string(BuiltinStringId::BtnNext, v.clone());
        }
        if let Some(ref v) = btns.cancel {
            catalog.set_inner_string(BuiltinStringId::BtnCancel, v.clone());
        }
        if let Some(ref v) = btns.close {
            catalog.set_inner_string(BuiltinStringId::BtnClose, v.clone());
        }
        if let Some(ref v) = btns.install {
            catalog.set_inner_string(BuiltinStringId::BtnInstall, v.clone());
        }
        if let Some(ref v) = btns.uninstall {
            catalog.set_inner_string(BuiltinStringId::BtnUninstall, v.clone());
        }
        if let Some(ref v) = btns.details {
            catalog.set_inner_string(BuiltinStringId::BtnDetails, v.clone());
        }
    }
    if let Some(ref sp) = spec.ui.space_texts {
        match sp {
            crate::spec::model::SpecSpaceTexts::Disabled => catalog.set_no_space_texts(true),
            crate::spec::model::SpecSpaceTexts::Custom {
                required,
                available,
            } => {
                if let Some(ref r) = required {
                    catalog.set_inner_string(BuiltinStringId::SpaceReq, r.clone());
                }
                if let Some(ref a) = available {
                    catalog.set_inner_string(BuiltinStringId::SpaceAvail, a.clone());
                }
            }
        }
    }
    if let Some(ref fe) = spec.ui.file_error_text {
        if let Some(ref v) = fe.with_ignore {
            catalog.set_inner_string(BuiltinStringId::FileError, v.clone());
        }
        if let Some(ref v) = fe.without_ignore {
            catalog.set_inner_string(BuiltinStringId::FileErrorNoIgnore, v.clone());
        }
    }
    for (name, per_lang) in &spec.lang_strings {
        for (&lid, text) in per_lang {
            catalog.define_lang_string(name.clone(), lid, text.clone());
        }
    }
    for (name, per_lang) in &spec.license_lang_strings {
        for (&lid, data) in per_lang {
            catalog.define_license_lang_string(name.clone(), lid, data.clone());
        }
    }

    Ok(catalog)
}

// ============================================================================
// Global Variable Table & Template Parsing
// ============================================================================

#[derive(Debug, Default)]
struct GlobalTable {
    user_vars: Vec<String>,
    by_lower: HashMap<String, u16>,
}

impl GlobalTable {
    fn new() -> Self {
        Self::default()
    }

    fn intern(&mut self, name: &str) -> u16 {
        let clean = name.strip_prefix('$').unwrap_or(name);
        if let Some(b) = BuiltinVar::from_name(clean) {
            return b.index();
        }
        let lower = clean.to_ascii_lowercase();
        if let Some(&slot) = self.by_lower.get(&lower) {
            return slot;
        }
        let slot = INST_BASE_VARS_NUM + self.user_vars.len() as u16;
        self.user_vars.push(clean.to_string());
        self.by_lower.insert(lower, slot);
        slot
    }

    fn lookup(&self, name: &str) -> Option<u16> {
        let clean = name.strip_prefix('$').unwrap_or(name);
        if let Some(b) = BuiltinVar::from_name(clean) {
            return Some(b.index());
        }
        self.by_lower.get(&clean.to_ascii_lowercase()).copied()
    }

    fn total_count(&self) -> u16 {
        INST_BASE_VARS_NUM + self.user_vars.len() as u16
    }

    fn longest_user_var_match(&self, rest: &str) -> Option<(usize, u16)> {
        let mut best: Option<(usize, u16)> = None;
        for (i, name) in self.user_vars.iter().enumerate() {
            let nlen = name.len();
            if nlen <= rest.len()
                && rest.is_char_boundary(nlen)
                && rest[..nlen].eq_ignore_ascii_case(name)
                && best.is_none_or(|(blen, _)| nlen > blen)
            {
                best = Some((nlen, INST_BASE_VARS_NUM + i as u16));
            }
        }
        best
    }
}

/// Map built-in global slot (`20..32`) to VM `BuiltinId`, if applicable.
pub(crate) const fn global_slot_to_builtin_id(slot: u16) -> Option<BuiltinId> {
    match slot {
        20 => Some(BuiltinId::CmdLine),
        21 => Some(BuiltinId::InstDir),
        22 => Some(BuiltinId::OutDir),
        23 => Some(BuiltinId::ExeDir),
        24 => Some(BuiltinId::Language),
        25 => Some(BuiltinId::TempDir),
        26 => Some(BuiltinId::PluginsDir),
        27 => Some(BuiltinId::ExePath),
        28 => Some(BuiltinId::ExeFile),
        29 => Some(BuiltinId::HwndParent),
        30 => Some(BuiltinId::ClickText),
        31 => Some(BuiltinId::OrigOutDir),
        _ => None,
    }
}

fn parse_template(
    raw: &str,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
) -> StringTemplate {
    let mut parts: Vec<TemplatePart> = Vec::new();
    let mut lit = String::new();
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    let flush_lit = |lit: &mut String, parts: &mut Vec<TemplatePart>| {
        if !lit.is_empty() {
            parts.push(TemplatePart::Literal(std::mem::take(lit)));
        }
    };

    while i < len {
        if bytes[i] == b'$' && i + 1 < len {
            let next = bytes[i + 1];
            // `$$` escape -> literal `$`
            if next == b'$' {
                lit.push('$');
                i += 2;
                continue;
            }
            // `$\r`, `$\n`, `$\t`
            if next == b'\\' && i + 2 < len {
                match bytes[i + 2] {
                    b'r' => {
                        lit.push('\r');
                        i += 3;
                        continue;
                    }
                    b'n' => {
                        lit.push('\n');
                        i += 3;
                        continue;
                    }
                    b't' => {
                        lit.push('\t');
                        i += 3;
                        continue;
                    }
                    _ => {}
                }
            }
            // `$(LangString)` reference
            if next == b'(' {
                if let Some(rel_close) = raw[i + 2..].find(')') {
                    let ref_name = &raw[i + 2..i + 2 + rel_close];
                    if let Some(slot) = planned.slot_index(ref_name) {
                        flush_lit(&mut lit, &mut parts);
                        parts.push(TemplatePart::LangStr(slot));
                        i = i + 2 + rel_close + 1;
                        continue;
                    }
                }
            }
            // `${VarName}` braced interpolation
            if next == b'{' {
                if let Some(rel_close) = raw[i + 2..].find('}') {
                    let name = &raw[i + 2..i + 2 + rel_close];
                    if let Some(kf) = KnownFolderId::from_nsis_name(name) {
                        flush_lit(&mut lit, &mut parts);
                        parts.push(TemplatePart::KnownFolder(kf));
                        i = i + 2 + rel_close + 1;
                        continue;
                    }
                    if let Some(slot) = globals.lookup(name) {
                        flush_lit(&mut lit, &mut parts);
                        parts.push(TemplatePart::Global(slot));
                        i = i + 2 + rel_close + 1;
                        continue;
                    }
                }
            }
            // Unbraced `$NAME`: longest match among known folders, built-ins, and user globals
            let rest = &raw[i + 1..];
            if let Some((mlen, part)) = match_unbraced_token(rest, globals) {
                flush_lit(&mut lit, &mut parts);
                parts.push(part);
                i += 1 + mlen;
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        lit.push(ch);
        i += ch.len_utf8();
    }

    flush_lit(&mut lit, &mut parts);
    StringTemplate(parts)
}

fn match_unbraced_token(rest: &str, globals: &GlobalTable) -> Option<(usize, TemplatePart)> {
    let mut best_len = 0usize;
    let mut best_part: Option<TemplatePart> = None;

    // 1. KnownFolderId (check all 47 + PROGRAMDATA alias)
    if rest.len() >= 11
        && rest.is_char_boundary(11)
        && rest[..11].eq_ignore_ascii_case("PROGRAMDATA")
    {
        best_len = 11;
        best_part = Some(TemplatePart::KnownFolder(KnownFolderId::CommonProgramData));
    }
    for idx in 0..KnownFolderId::COUNT as u8 {
        if let Some(kf) = KnownFolderId::from_u8(idx) {
            let n = kf.nsis_name();
            if n.len() > best_len
                && n.len() <= rest.len()
                && rest.is_char_boundary(n.len())
                && rest[..n.len()].eq_ignore_ascii_case(n)
            {
                best_len = n.len();
                best_part = Some(TemplatePart::KnownFolder(kf));
            }
        }
    }

    // 2. BuiltinVar (all 32)
    for b in BuiltinVar::ALL {
        let n = b.name();
        if n.len() > best_len
            && n.len() <= rest.len()
            && rest.is_char_boundary(n.len())
            && rest[..n.len()].eq_ignore_ascii_case(n)
        {
            best_len = n.len();
            best_part = Some(TemplatePart::Global(b.index()));
        }
    }

    // 3. Declared user globals
    if let Some((ulen, slot)) = globals.longest_user_var_match(rest) {
        if ulen > best_len {
            best_len = ulen;
            best_part = Some(TemplatePart::Global(slot));
        }
    }

    best_part.map(|p| (best_len, p))
}

// ============================================================================
// Auto-Uninstall Inventory & Cleanup Synthesis
// ============================================================================

#[derive(Debug, Default)]
struct AutoUninstallInventory {
    files: Vec<String>,
    dirs: BTreeSet<String>,
    shortcuts: Vec<String>,
    reg_values: Vec<(RegRoot, String, String)>,
    reg_keys_if_empty: Vec<(RegRoot, String)>,
    ini_keys: Vec<(String, String, String)>,
    env_removals: Vec<EnvVarSpec>,
}

impl AutoUninstallInventory {
    fn record_file(&mut self, dest_path: &str) {
        self.files.push(dest_path.to_string());
        self.record_parent_dirs(dest_path);
    }

    fn record_dir(&mut self, dir_path: &str) {
        let clean = dir_path.trim_end_matches('\\').to_string();
        if !clean.is_empty() && !clean.eq_ignore_ascii_case("$INSTDIR") {
            self.dirs.insert(clean.clone());
            self.record_parent_dirs(&clean);
        }
    }

    fn record_parent_dirs(&mut self, path: &str) {
        let mut cur = path;
        while let Some(pos) = cur.rfind('\\') {
            cur = &cur[..pos];
            if cur.is_empty()
                || cur.eq_ignore_ascii_case("$INSTDIR")
                || cur.eq_ignore_ascii_case("$STARTMENU\\Programs")
                || cur.eq_ignore_ascii_case("$SMPROGRAMS")
                || cur.eq_ignore_ascii_case("$DESKTOP")
                || cur.eq_ignore_ascii_case("$QUICKLAUNCH")
                || cur.ends_with(':')
                || (cur.starts_with('$') && !cur.contains('\\'))
            {
                break;
            }
            self.dirs.insert(cur.to_string());
        }
    }
}

fn emit_auto_uninstall_cleanup(
    emitter: &mut FnEmitter<'_, '_>,
    inv: &AutoUninstallInventory,
    uninst_path: Option<&str>,
    arp_key: Option<&(RegRoot, String)>,
    delete_install_dir: bool,
) {
    // 1. Delete extracted files in reverse order
    for path in inv.files.iter().rev() {
        emitter.emit_template_str(path);
        emitter.emit(VmInstr::PushBool(0)); // reboot_ok = false
        emitter.emit(VmInstr::HostCall(HostOp::DeleteFile, 2));
        emitter.emit(VmInstr::Pop);
    }

    // 2. Delete created shortcuts in reverse order
    for link in inv.shortcuts.iter().rev() {
        emitter.emit_template_str(link);
        emitter.emit(VmInstr::PushBool(0));
        emitter.emit(VmInstr::HostCall(HostOp::DeleteFile, 2));
        emitter.emit(VmInstr::Pop);
    }

    // 3. Delete INI keys in reverse order
    for (file, section, key) in inv.ini_keys.iter().rev() {
        emitter.emit_template_str(file);
        emitter.emit_template_str(section);
        emitter.emit_template_str(key);
        emitter.emit(VmInstr::PushNull);
        emitter.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
        emitter.emit(VmInstr::Pop);
    }

    // 4. Delete registry values in reverse order
    for (root, subkey, name) in inv.reg_values.iter().rev() {
        emitter.emit_const_int(root.to_u8() as i64);
        emitter.emit_template_str(subkey);
        emitter.emit_template_str(name);
        emitter.emit_const_int(0);
        emitter.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
        emitter.emit(VmInstr::Pop);
    }

    // 4b. Delete tracked parent registry keys only if empty (e.g. `installDirRegKey` parent)
    for (root, subkey) in inv.reg_keys_if_empty.iter().rev() {
        emitter.emit_const_int(root.to_u8() as i64);
        emitter.emit_template_str(subkey);
        emitter.emit(VmInstr::PushNull); // null value_name => delete key
        emitter.emit_const_int(3); // DELREGKEY_ONLYIFNOSUBKEYS | DELREGKEY_ONLYIFNOVALUES
        emitter.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
        emitter.emit(VmInstr::Pop);
    }

    // 5. Undo environment variable / PATH entries
    for ev in inv.env_removals.iter().rev() {
        if ev.append_path || ev.prepend_path {
            // EnvSetPath(scope, name, value, mode=3 remove_path)
            emitter.emit_const_int(ev.scope.to_id());
            emitter.emit_const_str(&ev.name);
            emitter.emit_template_str(&ev.value);
            emitter.emit_const_int(3);
            emitter.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
            emitter.emit(VmInstr::Pop);
        } else {
            // EnvSetPath(scope, name, null, mode=4 delete)
            emitter.emit_const_int(ev.scope.to_id());
            emitter.emit_const_str(&ev.name);
            emitter.emit(VmInstr::PushNull);
            emitter.emit_const_int(4);
            emitter.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
            emitter.emit(VmInstr::Pop);
        }
    }

    // 6. Delete Add/Remove Programs registry key
    if let Some((root, subkey)) = arp_key {
        emitter.emit_const_int(root.to_u8() as i64);
        emitter.emit_template_str(subkey);
        emitter.emit(VmInstr::PushNull); // null value_name => delete key
        emitter.emit_const_int(0); // unconditional key delete
        emitter.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
        emitter.emit(VmInstr::Pop);
    }

    // 7. Delete uninstaller executable itself
    if let Some(upath) = uninst_path {
        emitter.emit_template_str(upath);
        emitter.emit(VmInstr::PushBool(0));
        emitter.emit(VmInstr::HostCall(HostOp::DeleteFile, 2));
        emitter.emit(VmInstr::Pop);
    }

    // 8. Remove subdirectories deepest-first (non-recursive so user files stay safe)
    let mut dirs_sorted: Vec<&String> = inv.dirs.iter().collect();
    dirs_sorted.sort_by(|a, b| {
        let da = a.matches('\\').count();
        let db = b.matches('\\').count();
        db.cmp(&da).then_with(|| b.cmp(a))
    });
    for dir in dirs_sorted {
        emitter.emit_template_str(dir);
        emitter.emit(VmInstr::PushBool(0)); // recursive = false
        emitter.emit(VmInstr::PushBool(0)); // reboot_ok = false
        emitter.emit(VmInstr::HostCall(HostOp::RmDir, 3));
        emitter.emit(VmInstr::Pop);
    }

    // 9. Remove `$INSTDIR` itself if empty
    if delete_install_dir {
        emitter.emit(VmInstr::LoadBuiltin(BuiltinId::InstDir));
        emitter.emit(VmInstr::PushBool(0));
        emitter.emit(VmInstr::PushBool(0));
        emitter.emit(VmInstr::HostCall(HostOp::RmDir, 3));
        emitter.emit(VmInstr::Pop);
    }
}

fn normalize_arp_subkey(key: &str) -> String {
    if key.contains('\\') || key.contains('/') {
        key.replace('/', "\\")
    } else {
        format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{key}")
    }
}

fn resolve_arp_subkey(spec: &InstallerSpec, arp: &ArpSpec) -> String {
    if let Some(ref key) = arp.registry_key {
        normalize_arp_subkey(key)
    } else {
        format!(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{}",
            spec.name
        )
    }
}

fn callbacks_has_any(cb: &SpecCallbacks) -> bool {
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

fn emit_upgrade_previous_section(
    emitter: &mut FnEmitter<'_, '_>,
    spec: &InstallerSpec,
    upg: &UpgradeSpec,
    arp_target: Option<&(RegRootSpec, String)>,
    uninst_filename: &str,
) -> Result<(), SpecError> {
    let mode_id = match upg.mode {
        UpgradeModeSpec::None => UPGRADE_MODE_NONE,
        UpgradeModeSpec::Reinstall => UPGRADE_MODE_REINSTALL,
        UpgradeModeSpec::InPlace => UPGRADE_MODE_IN_PLACE,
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
    let uninst_rel = norm_uninst
        .strip_prefix("$INSTDIR\\")
        .or_else(|| norm_uninst.strip_prefix("$instdir\\"))
        .unwrap_or(&norm_uninst);
    let uninst_rel = if uninst_rel.is_empty() {
        "uninstall.exe"
    } else {
        uninst_rel
    };
    let legacy_policy_id = match upg.legacy_migration {
        LegacyMigrationPolicySpec::Auto => LEGACY_MIGRATION_AUTO,
        LegacyMigrationPolicySpec::Block => LEGACY_MIGRATION_BLOCK,
        LegacyMigrationPolicySpec::Prompt => LEGACY_MIGRATION_PROMPT,
        LegacyMigrationPolicySpec::Allow => LEGACY_MIGRATION_ALLOW,
    };

    emitter.emit_const_int(mode_id);
    emitter.emit_const_int(RegRoot::from(upg_root).to_u8() as i64);
    emitter.emit_template_str(&upg_subkey);
    for proc_name in &upg.close_processes {
        emitter.emit_template_str(proc_name);
    }
    let proc_count = u16::try_from(upg.close_processes.len()).map_err(|_| {
        SpecError::Lower("upgrade.closeProcesses exceeds u16::MAX entries".into())
    })?;
    emitter.emit(VmInstr::NewList(proc_count));
    emitter.emit_const_int(timeout_ms as i64);
    emitter.emit_const_str(uninst_rel);
    emitter.emit(VmInstr::PushBool(u8::from(upg.verify_publisher)));
    emitter.emit_const_int(legacy_policy_id);
    emitter.emit(VmInstr::PushBool(u8::from(upg.allow_downgrade)));
    let mut norm_keys = Vec::with_capacity(upg.authorized_keys.len());
    for raw_key in &upg.authorized_keys {
        if let Some(norm) = normalize_sha256_hex(raw_key) {
            norm_keys.push(norm);
        }
    }
    for k in &norm_keys {
        emitter.emit_const_str(k);
    }
    let key_count = u16::try_from(norm_keys.len()).map_err(|_| {
        SpecError::Lower("upgrade.authorizedKeys exceeds u16::MAX entries".into())
    })?;
    emitter.emit(VmInstr::NewList(key_count));
    emitter.emit_const_str(upg.verify_target.as_deref().unwrap_or(""));
    emitter.emit(VmInstr::HostCall(HostOp::UpgradePrevious, 11));

    if upg.mode == UpgradeModeSpec::None {
        emitter.emit(VmInstr::Pop);
        return Ok(());
    }

    let rc_slot = emitter.alloc_local(None);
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

    // Unconditionally abort without popping a redundant modal MessageBox: the stub records
    // structured `UpgradeAuthFailureInfo`, logs the exact diagnostic reason, and renders a
    // dedicated Upgrade Blocked screen on GUI installs (silent `/S` exits cleanly with code 2).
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
            // MB_YESNO (0x04) | MB_ICONSTOP (0x10) with silentDefault = IDYES (6) packed into bits 21..31.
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

            emitter.emit_const_str("Installation cancelled because previous version could not be uninstalled.");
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

fn spec_has_write_uninstaller(spec: &InstallerSpec) -> bool {
    if stmts_have_write_uninstaller(&spec.steps) {
        return true;
    }
    if spec.functions.iter().any(|f| stmts_have_write_uninstaller(&f.body)) {
        return true;
    }
    if callbacks_have_write_uninstaller(&spec.callbacks) {
        return true;
    }
    if spec.ui.pages.iter().any(|p| {
        stmts_have_write_uninstaller(&p.on_create) || stmts_have_write_uninstaller(&p.on_leave)
    }) {
        return true;
    }
    sections_have_write_uninstaller(&spec.sections)
}

fn sections_have_write_uninstaller(sections: &[SpecSection]) -> bool {
    sections.iter().any(|s| {
        stmts_have_write_uninstaller(&s.steps) || sections_have_write_uninstaller(&s.children)
    })
}

fn callbacks_have_write_uninstaller(cb: &SpecCallbacks) -> bool {
    [
        cb.on_init.as_ref(),
        cb.on_inst_success.as_ref(),
        cb.on_inst_failed.as_ref(),
        cb.on_user_abort.as_ref(),
        cb.on_gui_init.as_ref(),
        cb.on_gui_end.as_ref(),
        cb.on_mouse_over_section.as_ref(),
        cb.on_verify_inst_dir.as_ref(),
        cb.on_sel_change.as_ref(),
        cb.on_reboot_failed.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|action| match action {
        CallbackAction::Statements(stmts) => stmts_have_write_uninstaller(stmts),
        CallbackAction::FunctionName(_) => false,
    })
}

fn stmts_have_write_uninstaller(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        Stmt::WriteUninstaller { .. } => true,
        Stmt::If {
            then_body,
            else_body,
            ..
        } => stmts_have_write_uninstaller(then_body) || stmts_have_write_uninstaller(else_body),
        Stmt::ForEach { body, .. } | Stmt::While { body, .. } => {
            stmts_have_write_uninstaller(body)
        }
        Stmt::Try {
            try_body,
            catch_body,
            ..
        } => stmts_have_write_uninstaller(try_body) || stmts_have_write_uninstaller(catch_body),
        _ => false,
    })
}

fn emit_receipt_record_path(emitter: &mut FnEmitter<'_, '_>, kind: i64, path: &str) {
    emitter.emit_const_int(kind);
    emitter.emit_template_str(path);
    emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 2));
    emitter.emit(VmInstr::Pop);
}

fn emit_receipt_record_reg_value(
    emitter: &mut FnEmitter<'_, '_>,
    root: RegRoot,
    subkey: &str,
    name: &str,
) {
    emitter.emit_const_int(RECEIPT_REC_REG_VALUE);
    emitter.emit_const_int(root.to_u8() as i64);
    emitter.emit_template_str(subkey);
    emitter.emit_template_str(name);
    emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 4));
    emitter.emit(VmInstr::Pop);
}

fn emit_receipt_record_reg_key_if_empty(
    emitter: &mut FnEmitter<'_, '_>,
    root: RegRoot,
    subkey: &str,
) {
    emitter.emit_const_int(RECEIPT_REC_REG_KEY_IF_EMPTY);
    emitter.emit_const_int(root.to_u8() as i64);
    emitter.emit_template_str(subkey);
    emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 3));
    emitter.emit(VmInstr::Pop);
}

#[allow(clippy::too_many_arguments)]
fn emit_arp_registration(
    emitter: &mut FnEmitter<'_, '_>,
    spec: &InstallerSpec,
    arp: &ArpSpec,
    root: RegRootSpec,
    subkey: &str,
    uninst_path: Option<&str>,
    estimated_size_kb: u64,
) {
    let mut pairs: u16 = 0;

    let mut push_pair = |emitter: &mut FnEmitter<'_, '_>, key: &str, push_val: &dyn Fn(&mut FnEmitter<'_, '_>)| {
        emitter.emit_const_str(key);
        push_val(emitter);
        pairs += 1;
    };

    let root_u8 = RegRoot::from(root).to_u8() as i64;
    push_pair(emitter, "root", &|e| e.emit_const_int(root_u8));
    push_pair(emitter, "key", &|e| e.emit_template_str(subkey));

    let display_name = arp.display_name.as_deref().unwrap_or(&spec.name);
    push_pair(emitter, "displayName", &|e| e.emit_template_str(display_name));

    if let Some(ver) = arp.display_version.as_deref().or(spec.version.as_deref()) {
        push_pair(emitter, "displayVersion", &|e| e.emit_template_str(ver));
    }
    if let Some(pub_name) = arp.publisher.as_deref().or(spec.publisher.as_deref()) {
        push_pair(emitter, "publisher", &|e| e.emit_template_str(pub_name));
    }
    let install_loc = arp.install_location.as_deref().unwrap_or("$INSTDIR");
    push_pair(emitter, "installLocation", &|e| {
        e.emit_template_str(install_loc)
    });

    if let Some(icon) = arp.display_icon.as_deref().or(uninst_path) {
        push_pair(emitter, "displayIcon", &|e| e.emit_template_str(icon));
    }
    if let Some(ustr) = arp
        .uninstall_string
        .clone()
        .or_else(|| uninst_path.map(|p| format!("\"{p}\"")))
    {
        push_pair(emitter, "uninstallString", &|e| e.emit_template_str(&ustr));
    }
    if let Some(qstr) = arp
        .quiet_uninstall_string
        .clone()
        .or_else(|| uninst_path.map(|p| format!("\"{p}\" /S")))
    {
        push_pair(emitter, "quietUninstallString", &|e| {
            e.emit_template_str(&qstr)
        });
    }
    if let Some(ref url) = arp.url_info_about {
        push_pair(emitter, "urlInfoAbout", &|e| e.emit_template_str(url));
    }
    if let Some(ref help) = arp.help_link {
        push_pair(emitter, "helpLink", &|e| e.emit_template_str(help));
    }
    if let Some(ref upd) = arp.url_update_info {
        push_pair(emitter, "urlUpdateInfo", &|e| e.emit_template_str(upd));
    }
    if let Some(ref contact) = arp.contact {
        push_pair(emitter, "contact", &|e| e.emit_template_str(contact));
    }
    if let Some(ref comments) = arp.comments {
        push_pair(emitter, "comments", &|e| e.emit_template_str(comments));
    }
    push_pair(emitter, "estimatedSize", &|e| {
        e.emit_const_int(estimated_size_kb as i64)
    });
    push_pair(emitter, "noModify", &|e| {
        e.emit_const_int(i64::from(arp.no_modify))
    });
    push_pair(emitter, "noRepair", &|e| {
        e.emit_const_int(i64::from(arp.no_repair))
    });

    emitter.emit(VmInstr::NewMap(pairs));
    emitter.emit(VmInstr::HostCall(HostOp::WriteUninstallRegistry, 1));
    emitter.emit(VmInstr::Pop);
}

// ============================================================================
// Section Lowering
// ============================================================================

fn collect_effective_sections(spec: &InstallerSpec) -> Vec<SpecSection> {
    let has_top_level = !spec.files.is_empty()
        || !spec.files_glob.is_empty()
        || !spec.dirs.is_empty()
        || !spec.registry.is_empty()
        || !spec.ini.is_empty()
        || !spec.shortcuts.is_empty()
        || !spec.env_vars.is_empty()
        || !spec.steps.is_empty();

    let mut out = Vec::with_capacity(spec.sections.len() + usize::from(has_top_level));
    if has_top_level {
        out.push(SpecSection {
            id: Some("MAIN".to_string()),
            name: spec.name.clone(),
            description: spec.description.clone(),
            selected: true,
            read_only: spec.sections.is_empty(),
            bold: false,
            hidden: spec.sections.is_empty(),
            expanded: false,
            group: false,
            children: Vec::new(),
            install_types: Vec::new(),
            extra_size_kb: 0,
            files: spec.files.clone(),
            files_glob: spec.files_glob.clone(),
            dirs: spec.dirs.clone(),
            registry: spec.registry.clone(),
            ini: spec.ini.clone(),
            shortcuts: spec.shortcuts.clone(),
            env_vars: spec.env_vars.clone(),
            steps: spec.steps.clone(),
        });
    }
    out.extend(spec.sections.iter().cloned());
    if out.is_empty() {
        out.push(SpecSection {
            hidden: true,
            ..SpecSection::new(spec.name.clone())
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn lower_section_tree(
    sec: &SpecSection,
    field_path: &str,
    base_dir: Option<&Path>,
    source_date_epoch: Option<i64>,
    vm: &mut VmBuilder<'_>,
    assets: &mut Vec<DatablockAsset>,
    fn_ids: &HashMap<String, u32>,
    out_sections: &mut Vec<ManifestSection>,
    out_descriptions: &mut Vec<Option<StringTemplate>>,
    inv: &mut AutoUninstallInventory,
    total_installed_bytes: &mut u64,
    is_uninstall: bool,
    emit_receipt: bool,
) -> Result<(), SpecError> {
    let name_tpl = if sec.hidden {
        StringTemplate::empty()
    } else {
        vm.parse_template(&sec.name)
    };
    let desc_tpl = sec
        .description
        .as_deref()
        .filter(|d| !d.is_empty())
        .map(|d| vm.parse_template(d));

    if sec.is_group() {
        let mut flags = SF_SECGRP | SF_SELECTED;
        if sec.expanded {
            flags |= SF_EXPAND;
        }
        if sec.bold {
            flags |= SF_BOLD;
        }
        out_sections.push(ManifestSection {
            name: name_tpl,
            flags,
            inst_types_mask: 0,
            size_kb: 0,
            func_id: None,
        });
        out_descriptions.push(desc_tpl);
        for (ci, child) in sec.children.iter().enumerate() {
            lower_section_tree(
                child,
                &format!("{field_path}.children[{ci}]"),
                base_dir,
                source_date_epoch,
                vm,
                assets,
                fn_ids,
                out_sections,
                out_descriptions,
                inv,
                total_installed_bytes,
                is_uninstall,
                emit_receipt,
            )?;
        }
        out_sections.push(ManifestSection {
            name: StringTemplate::empty(),
            flags: SF_SELECTED | SF_SECGRPEND,
            inst_types_mask: 0,
            size_kb: 0,
            func_id: None,
        });
        out_descriptions.push(None);
        return Ok(());
    }

    let mut flags = 0u32;
    if sec.selected || sec.hidden {
        flags |= SF_SELECTED;
    }
    if sec.read_only {
        flags |= SF_RO;
    }
    if sec.bold {
        flags |= SF_BOLD;
    }

    let mut inst_types_mask = 0u32;
    if sec.hidden || sec.read_only {
        inst_types_mask = u32::MAX;
    }
    for &it in &sec.install_types {
        if (1..=32).contains(&it) {
            inst_types_mask |= 1u32 << (it - 1);
        }
    }

    let sec_fn_name = format!(
        "__rsis_sec_{}_{}",
        if is_uninstall { "un" } else { "in" },
        out_sections.len()
    );
    let fid = vm.reserve_function(&sec_fn_name, 0);
    let mut section_bytes: u64 = 0;

    let mut emitter = FnEmitter::new(
        vm,
        assets,
        fn_ids,
        base_dir,
        source_date_epoch,
        is_uninstall,
        &[],
    )
    .with_receipt(emit_receipt && !is_uninstall);

    // Default `$OUTDIR = $INSTDIR` at start of installer section
    if !is_uninstall {
        emitter.emit(VmInstr::LoadBuiltin(BuiltinId::InstDir));
        emitter.emit(VmInstr::PushBool(1)); // set_out_path = true
        emitter.emit(VmInstr::PushBool(0)); // restrict_acl = false
        emitter.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
        emitter.emit(VmInstr::Pop);
    }

    // 1. Explicit dirs
    for dir in &sec.dirs {
        let norm = normalize_win_dest_path(dir);
        emitter.emit_template_str(&norm);
        emitter.emit(VmInstr::PushBool(0));
        emitter.emit(VmInstr::PushBool(0));
        emitter.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
        emitter.emit(VmInstr::Pop);
        if !is_uninstall {
            inv.record_dir(&norm);
            if emit_receipt {
                emit_receipt_record_path(&mut emitter, RECEIPT_REC_DIR, &norm);
            }
        }
    }

    // 2. Explicit files
    for (fi, file) in sec.files.iter().enumerate() {
        let size = emit_file_entry(
            &mut emitter,
            file,
            &format!("{field_path}.files[{fi}]"),
            inv,
            is_uninstall,
            emit_receipt,
        )?;
        section_bytes = section_bytes.saturating_add(size);
    }

    // 3. Deterministic file globs
    for (gi, glob) in sec.files_glob.iter().enumerate() {
        let size = emit_file_glob(
            &mut emitter,
            glob,
            &format!("{field_path}.filesGlob[{gi}]"),
            inv,
            is_uninstall,
            emit_receipt,
        )?;
        section_bytes = section_bytes.saturating_add(size);
    }

    // 4. Registry entries
    for reg in &sec.registry {
        emit_reg_entry(&mut emitter, reg, inv, is_uninstall, emit_receipt)?;
    }

    // 5. INI entries
    for ini in &sec.ini {
        emit_ini_entry(&mut emitter, ini, inv, is_uninstall, emit_receipt);
    }

    // 6. Shortcuts
    for sc in &sec.shortcuts {
        emit_shortcut_entry(&mut emitter, sc, inv, is_uninstall, emit_receipt);
    }

    // 7. Environment / PATH entries
    for ev in &sec.env_vars {
        emit_env_var_entry(&mut emitter, ev, inv, is_uninstall, emit_receipt);
    }

    // 8. Declarative statements
    emitter.emit_stmts(&sec.steps)?;
    section_bytes = section_bytes.saturating_add(emitter.extracted_bytes);

    emitter.finish_into(fid, 0);

    *total_installed_bytes = total_installed_bytes.saturating_add(section_bytes);
    let size_kb = (section_bytes.div_ceil(1024) as i64).saturating_add(sec.extra_size_kb);

    out_sections.push(ManifestSection {
        name: name_tpl,
        flags,
        inst_types_mask,
        size_kb,
        func_id: Some(fid),
    });
    out_descriptions.push(desc_tpl);

    Ok(())
}

fn emit_file_entry(
    emitter: &mut FnEmitter<'_, '_>,
    file: &FileEntrySpec,
    field_path: &str,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) -> Result<u64, SpecError> {
    let dest = normalize_win_dest_path(&file.dest);
    let (asset, size, ts) = if let Some(ref bytes) = file.inline_bytes {
        let ts = emitter
            .source_date_epoch
            .map(|e| rsis_core::common::unix_secs_to_filetime(e, true));
        let mut a = DatablockAsset::from_bytes(bytes.clone());
        a.reserve = file.reserve;
        a.no_compress = file.no_compress;
        if file.no_compress {
            a.compress_mode = Some(CompressMode::Off);
        }
        a.compress_level = file.compress_level;
        a.for_uninstaller = is_uninstall;
        a.timestamp = ts;
        (a, bytes.len() as u64, ts)
    } else if let Some(ref src) = file.source {
        let host = resolve_host_path(src, emitter.base_dir);
        let meta = std::fs::metadata(&host).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                SpecError::MissingFile {
                    kind: "section file",
                    path: host.clone(),
                }
            } else {
                SpecError::io(
                    format!("reading file metadata at {field_path} ('{}')", host.display()),
                    err,
                )
            }
        })?;
        let ts = resolve_file_timestamp(&host, emitter.source_date_epoch);
        let mut a = DatablockAsset::from_path(&host);
        a.reserve = file.reserve;
        a.no_compress = file.no_compress;
        if file.no_compress {
            a.compress_mode = Some(CompressMode::Off);
        }
        a.compress_level = file.compress_level;
        a.for_uninstaller = is_uninstall;
        a.timestamp = ts;
        a.file_size = Some(meta.len());
        (a, meta.len(), ts)
    } else {
        return Err(SpecError::validation(
            field_path,
            "file entry requires 'source' or 'inlineBytes'",
        ));
    };

    let asset_id = emitter.add_asset(asset);
    emit_ensure_parent_dir(emitter, &dest);
    emit_extract_asset_call(emitter, asset_id, &dest, file.overwrite.into(), true, ts);

    if let Some(attrs) = file.attributes {
        emitter.emit_template_str(&dest);
        emitter.emit_const_int(attrs as i64);
        emitter.emit(VmInstr::HostCall(HostOp::SetFileAttributes, 2));
        emitter.emit(VmInstr::Pop);
    }

    if !is_uninstall {
        inv.record_file(&dest);
        if emit_receipt {
            emit_receipt_record_path(emitter, RECEIPT_REC_FILE, &dest);
        }
    }
    Ok(size)
}

fn emit_file_glob(
    emitter: &mut FnEmitter<'_, '_>,
    glob: &FileGlobSpec,
    field_path: &str,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) -> Result<u64, SpecError> {
    let resolved = expand_file_glob(glob, emitter.base_dir, field_path, emitter.source_date_epoch)?;
    let mut total = 0u64;
    let mut created_dirs: BTreeSet<String> = BTreeSet::new();

    for rf in resolved {
        let mut a = DatablockAsset::from_path(&rf.host_path);
        a.reserve = rf.reserve;
        a.no_compress = rf.no_compress;
        if rf.no_compress {
            a.compress_mode = Some(CompressMode::Off);
        }
        a.for_uninstaller = is_uninstall;
        a.timestamp = rf.timestamp;
        a.file_size = Some(rf.size);
        let asset_id = emitter.add_asset(a);

        if let Some(pos) = rf.dest_path.rfind('\\') {
            let parent = &rf.dest_path[..pos];
            if !parent.is_empty() && created_dirs.insert(parent.to_string()) {
                emitter.emit_template_str(parent);
                emitter.emit(VmInstr::PushBool(0));
                emitter.emit(VmInstr::PushBool(0));
                emitter.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
                emitter.emit(VmInstr::Pop);
            }
        }

        emit_extract_asset_call(
            emitter,
            asset_id,
            &rf.dest_path,
            rf.overwrite.into(),
            true,
            rf.timestamp,
        );
        if !is_uninstall {
            inv.record_file(&rf.dest_path);
            if emit_receipt {
                emit_receipt_record_path(emitter, RECEIPT_REC_FILE, &rf.dest_path);
            }
        }
        total = total.saturating_add(rf.size);
    }
    Ok(total)
}

fn emit_ensure_parent_dir(emitter: &mut FnEmitter<'_, '_>, dest: &str) {
    if let Some(pos) = dest.rfind('\\') {
        let parent = &dest[..pos];
        if !parent.is_empty() && !parent.eq_ignore_ascii_case("$INSTDIR") {
            emitter.emit_template_str(parent);
            emitter.emit(VmInstr::PushBool(0));
            emitter.emit(VmInstr::PushBool(0));
            emitter.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
            emitter.emit(VmInstr::Pop);
        }
    }
}

fn emit_extract_asset_call(
    emitter: &mut FnEmitter<'_, '_>,
    asset_id: u32,
    dest: &str,
    overwrite: OverwriteMode,
    allow_skip: bool,
    ts: Option<FileTimestamp>,
) {
    let (ft_low, ft_high) = ts.map_or((0i64, 0i64), |t| (t.low as i64, t.high as i64));
    emitter.emit_const_int(asset_id as i64);
    emitter.emit_template_str(dest);
    emitter.emit_const_int(overwrite.to_u8() as i64);
    emitter.emit(VmInstr::PushBool(u8::from(allow_skip)));
    emitter.emit_const_int(ft_low);
    emitter.emit_const_int(ft_high);
    emitter.emit(VmInstr::HostCall(HostOp::ExtractAsset, 6));
    emitter.emit(VmInstr::Pop);
}

fn emit_reg_entry(
    emitter: &mut FnEmitter<'_, '_>,
    reg: &RegEntrySpec,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) -> Result<(), SpecError> {
    let root = RegRoot::from(reg.root);
    let kind = RegValueKind::from(reg.kind);
    emitter.emit_const_int(root.to_u8() as i64);
    emitter.emit_template_str(&reg.subkey);
    emitter.emit_template_str(&reg.name);
    emitter.emit_const_int(kind.to_u8() as i64);

    match reg.kind {
        RegValueKindSpec::Binary | RegValueKindSpec::None => {
            let bytes = decode_hex_or_utf8(&reg.value);
            let mut asset = DatablockAsset::from_bytes(bytes);
            asset.for_uninstaller = is_uninstall;
            let asset_id = emitter.add_asset(asset);
            emitter.emit_const_int(asset_id as i64);
        }
        RegValueKindSpec::MultiSz => {
            let bytes = encode_reg_multi_sz_bytes(&reg.value);
            let mut asset = DatablockAsset::from_bytes(bytes);
            asset.for_uninstaller = is_uninstall;
            let asset_id = emitter.add_asset(asset);
            emitter.emit_const_int(asset_id as i64);
        }
        RegValueKindSpec::Dword | RegValueKindSpec::Qword => {
            emitter.emit_template_str(&reg.value);
            emitter.emit(VmInstr::ToInt(rsis_core::common::IntWidth::Bits64));
        }
        RegValueKindSpec::Sz | RegValueKindSpec::ExpandSz => {
            emitter.emit_template_str(&reg.value);
        }
    }

    emitter.emit(VmInstr::HostCall(HostOp::RegWrite, 5));
    emitter.emit(VmInstr::Pop);

    if !is_uninstall && reg.remove_on_uninstall {
        inv.reg_values
            .push((root, reg.subkey.clone(), reg.name.clone()));
        if emit_receipt {
            emit_receipt_record_reg_value(emitter, root, &reg.subkey, &reg.name);
        }
    }
    Ok(())
}

fn emit_ini_entry(
    emitter: &mut FnEmitter<'_, '_>,
    ini: &IniEntrySpec,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) {
    emitter.emit_template_str(&ini.file);
    emitter.emit_template_str(&ini.section);
    emitter.emit_template_str(&ini.key);
    emitter.emit_template_str(&ini.value);
    emitter.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
    emitter.emit(VmInstr::Pop);

    if !is_uninstall && ini.remove_on_uninstall {
        inv.ini_keys
            .push((ini.file.clone(), ini.section.clone(), ini.key.clone()));
        if emit_receipt {
            emitter.emit_const_int(RECEIPT_REC_INI);
            emitter.emit_template_str(&ini.file);
            emitter.emit_template_str(&ini.section);
            emitter.emit_template_str(&ini.key);
            emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 4));
            emitter.emit(VmInstr::Pop);
        }
    }
}

fn emit_shortcut_entry(
    emitter: &mut FnEmitter<'_, '_>,
    sc: &ShortcutSpec,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) {
    emit_ensure_parent_dir(emitter, &sc.link);
    emitter.emit_template_str(&sc.link);
    emitter.emit_template_str(&sc.target);
    emitter.emit_template_str(sc.parameters.as_deref().unwrap_or(""));
    emitter.emit_template_str(sc.icon_file.as_deref().unwrap_or(""));
    emitter.emit_const_int(sc.icon_index as i64);
    let show = sc
        .show_cmd
        .map(ShowWindowCmd::from)
        .unwrap_or(ShowWindowCmd::ShowNormal);
    emitter.emit_const_int(show.to_i32() as i64);
    emitter.emit_const_int(sc.hotkey as i64);
    emitter.emit_template_str(sc.description.as_deref().unwrap_or(""));
    emitter.emit(VmInstr::PushBool(u8::from(sc.no_working_dir)));
    emitter.emit(VmInstr::HostCall(HostOp::CreateShortcut, 9));
    emitter.emit(VmInstr::Pop);

    if !is_uninstall && sc.remove_on_uninstall {
        inv.shortcuts.push(sc.link.clone());
        inv.record_parent_dirs(&sc.link);
        if emit_receipt {
            emit_receipt_record_path(emitter, RECEIPT_REC_SHORTCUT, &sc.link);
        }
    }
}

fn emit_env_var_entry(
    emitter: &mut FnEmitter<'_, '_>,
    ev: &EnvVarSpec,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) {
    let mode: i64 = if ev.prepend_path {
        2
    } else if ev.append_path {
        1
    } else {
        0
    };
    emitter.emit_const_int(ev.scope.to_id());
    emitter.emit_const_str(&ev.name);
    emitter.emit_template_str(&ev.value);
    emitter.emit_const_int(mode);
    emitter.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
    emitter.emit(VmInstr::Pop);

    if !is_uninstall && ev.remove_on_uninstall {
        inv.env_removals.push(ev.clone());
        if emit_receipt {
            let removal_mode: i64 = if ev.append_path || ev.prepend_path { 3 } else { 4 };
            emitter.emit_const_int(RECEIPT_REC_ENV);
            emitter.emit_const_int(ev.scope.to_id());
            emitter.emit_const_str(&ev.name);
            if removal_mode == 3 {
                emitter.emit_template_str(&ev.value);
            } else {
                emitter.emit_const_str("");
            }
            emitter.emit_const_int(removal_mode);
            emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 5));
            emitter.emit(VmInstr::Pop);
        }
    }
}

fn decode_hex_or_utf8(raw: &str) -> Vec<u8> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len().is_multiple_of(2) && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Vec::with_capacity(clean.len() / 2);
        for chunk in clean.as_bytes().as_chunks::<2>().0 {
            if let Ok(s) = std::str::from_utf8(chunk) {
                if let Ok(byte) = u8::from_str_radix(s, 16) {
                    out.push(byte);
                }
            }
        }
        return out;
    }
    raw.as_bytes().to_vec()
}

fn encode_reg_multi_sz_bytes(raw: &str) -> Vec<u8> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() >= 4
        && clean.len().is_multiple_of(2)
        && clean.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut bytes = Vec::with_capacity(clean.len() / 2);
        for chunk in clean.as_bytes().as_chunks::<2>().0 {
            if let Ok(s) = std::str::from_utf8(chunk) {
                if let Ok(byte) = u8::from_str_radix(s, 16) {
                    bytes.push(byte);
                }
            }
        }
        if bytes.len() >= 4
            && bytes.len().is_multiple_of(2)
            && bytes[bytes.len() - 4..] == [0, 0, 0, 0]
        {
            return bytes;
        }
    }
    let mut out = Vec::new();
    for entry in raw.split('\0').filter(|s| !s.is_empty()) {
        for cu in entry.encode_utf16() {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    if out.is_empty() {
        out.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        out.extend_from_slice(&[0, 0]);
    }
    out
}

fn decode_license_bytes_bom_aware(raw: &[u8]) -> LicenseBody {
    if raw.starts_with(b"{\\rtf") {
        return LicenseBody::Rtf(raw.to_vec());
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let s = String::from_utf8_lossy(&raw[3..]).into_owned();
        return if s.starts_with("{\\rtf") {
            LicenseBody::Rtf(s.into_bytes())
        } else {
            LicenseBody::Text(s)
        };
    }
    if raw.starts_with(&[0xFF, 0xFE]) {
        let (cow, _) = encoding_rs::UTF_16LE.decode_without_bom_handling(&raw[2..]);
        let s = cow.into_owned();
        return if s.starts_with("{\\rtf") {
            LicenseBody::Rtf(s.into_bytes())
        } else {
            LicenseBody::Text(s)
        };
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        let (cow, _) = encoding_rs::UTF_16BE.decode_without_bom_handling(&raw[2..]);
        let s = cow.into_owned();
        return if s.starts_with("{\\rtf") {
            LicenseBody::Rtf(s.into_bytes())
        } else {
            LicenseBody::Text(s)
        };
    }
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(raw);
            cow.into_owned()
        }
    };
    if text.starts_with("{\\rtf") {
        LicenseBody::Rtf(text.into_bytes())
    } else {
        LicenseBody::Text(text)
    }
}

fn normalize_section_inst_types(sections: &mut [ManifestSection], has_inst_types: bool) {
    for sec in sections.iter_mut() {
        if (sec.flags & SF_SECGRPEND) == 0
            && (sec.name.is_empty() || (sec.flags & SF_RO) != 0)
            && sec.inst_types_mask == 0
        {
            sec.inst_types_mask = u32::MAX;
        }
    }
    if has_inst_types
        && sections
            .iter()
            .all(|s| (s.flags & SF_SECGRPEND) != 0 || (s.flags & SF_SELECTED) != 0)
    {
        for sec in sections.iter_mut() {
            if (sec.inst_types_mask & 1) == 0 {
                sec.flags &= !SF_SELECTED;
            }
        }
    }
}

// ============================================================================
// Callbacks & Pages Lowering
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn compile_callbacks(
    cbs: &SpecCallbacks,
    vm: &mut VmBuilder<'_>,
    assets: &mut Vec<DatablockAsset>,
    fn_ids: &HashMap<String, u32>,
    base_dir: Option<&Path>,
    source_date_epoch: Option<i64>,
    is_uninstall: bool,
) -> Result<[Option<u32>; CallbackKind::COUNT], SpecError> {
    let mut out = [None; CallbackKind::COUNT];
    let entries: [(CallbackKind, Option<&CallbackAction>); CallbackKind::COUNT] = [
        (CallbackKind::OnInit, cbs.on_init.as_ref()),
        (CallbackKind::OnInstSuccess, cbs.on_inst_success.as_ref()),
        (CallbackKind::OnInstFailed, cbs.on_inst_failed.as_ref()),
        (CallbackKind::OnUserAbort, cbs.on_user_abort.as_ref()),
        (CallbackKind::OnGuiInit, cbs.on_gui_init.as_ref()),
        (CallbackKind::OnGuiEnd, cbs.on_gui_end.as_ref()),
        (
            CallbackKind::OnMouseOverSection,
            cbs.on_mouse_over_section.as_ref(),
        ),
        (
            CallbackKind::OnVerifyInstDir,
            cbs.on_verify_inst_dir.as_ref(),
        ),
        (CallbackKind::OnSelChange, cbs.on_sel_change.as_ref()),
        (CallbackKind::OnRebootFailed, cbs.on_reboot_failed.as_ref()),
    ];

    for (kind, action) in entries {
        let Some(action) = action else { continue };
        let fid = match action {
            CallbackAction::FunctionName(name) => *fn_ids
                .get(&name.to_ascii_lowercase())
                .ok_or_else(|| SpecError::Lower(format!("undefined callback function '{name}'")))?,
            CallbackAction::Statements(stmts) => {
                let name = kind.nsis_name(is_uninstall);
                let fid = vm.reserve_function(name, 0);
                let mut emitter = FnEmitter::new(
                    vm,
                    assets,
                    fn_ids,
                    base_dir,
                    source_date_epoch,
                    is_uninstall,
                    &[],
                );
                emitter.emit_stmts(stmts)?;
                emitter.finish_into(fid, FUNC_FLAG_THROW_ON_HOST_ERR);
                fid
            }
        };
        out[kind.as_index()] = Some(fid);
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_install_pages(
    spec: &InstallerSpec,
    sections: &[ManifestSection],
    base_dir: Option<&Path>,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
    vm: &mut VmBuilder<'_>,
    assets: &mut Vec<DatablockAsset>,
    fn_ids: &HashMap<String, u32>,
    source_date_epoch: Option<i64>,
    used_dialogs: &mut UsedDialogs,
) -> Result<(Vec<ManifestPage>, Vec<ManifestMui2PageMeta>), SpecError> {
    if spec.ui.theme == UiTheme::Silent
        || matches!(
            spec.silent_install,
            SilentInstallSpec::Silent | SilentInstallSpec::SilentLog
        )
    {
        return Ok((Vec::new(), Vec::new()));
    }

    used_dialogs.main = true;

    let raw_pages: Vec<SpecPage> = if !spec.ui.pages.is_empty() {
        let mut expanded = Vec::with_capacity(spec.ui.pages.len() + 1);
        for (i, p) in spec.ui.pages.iter().enumerate() {
            let mut page = p.clone();
            if page.kind == PageKindSpec::Finish {
                if let Some(ref f) = spec.ui.finish {
                    if page.controls.is_empty() && page.layout.is_none() {
                        populate_finish_page_controls(spec, f, &mut page);
                    } else if page.on_leave.is_empty() && page.leave_func.is_none() {
                        append_finish_leave_stmts(f, &mut page.on_leave);
                    }
                    if f.reboot_support {
                        vm.warnings.push(
                            "ui.finish.rebootSupport is not yet supported by the runtime Finish page dialog"
                                .to_string(),
                        );
                    }
                }
            }
            expanded.push(page);
            if p.kind == PageKindSpec::InstFiles {
                let next_is_completed = spec
                    .ui
                    .pages
                    .get(i + 1)
                    .is_some_and(|np| np.kind == PageKindSpec::Completed);
                if !next_is_completed {
                    expanded.push(SpecPage::new(PageKindSpec::Completed));
                }
            }
        }
        expanded
    } else {
        synthesize_default_install_pages(spec, sections)
    };

    lower_pages(
        &raw_pages,
        spec,
        base_dir,
        globals,
        planned,
        vm,
        assets,
        fn_ids,
        source_date_epoch,
        false,
        used_dialogs,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_uninstall_pages(
    spec: &InstallerSpec,
    uninst: &UninstallSpec,
    base_dir: Option<&Path>,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
    vm: &mut VmBuilder<'_>,
    assets: &mut Vec<DatablockAsset>,
    fn_ids: &HashMap<String, u32>,
    source_date_epoch: Option<i64>,
    used_dialogs: &mut UsedDialogs,
) -> Result<(Vec<ManifestPage>, Vec<ManifestMui2PageMeta>), SpecError> {
    if spec.ui.theme == UiTheme::Silent
        || spec.silent_uninstall == crate::spec::model::SilentUninstallSpec::Silent
    {
        return Ok((Vec::new(), Vec::new()));
    }

    used_dialogs.main = true;

    let raw_pages: Vec<SpecPage> = if !uninst.pages.is_empty() {
        let mut expanded = Vec::with_capacity(uninst.pages.len() + 1);
        for (i, p) in uninst.pages.iter().enumerate() {
            expanded.push(p.clone());
            if p.kind == PageKindSpec::InstFiles {
                let next_is_completed = uninst
                    .pages
                    .get(i + 1)
                    .is_some_and(|np| np.kind == PageKindSpec::Completed);
                if !next_is_completed {
                    expanded.push(SpecPage::new(PageKindSpec::Completed));
                }
            }
        }
        expanded
    } else {
        vec![
            SpecPage::new(PageKindSpec::UninstConfirm),
            SpecPage::new(PageKindSpec::InstFiles),
            SpecPage::new(PageKindSpec::Completed),
        ]
    };

    lower_pages(
        &raw_pages,
        spec,
        base_dir,
        globals,
        planned,
        vm,
        assets,
        fn_ids,
        source_date_epoch,
        true,
        used_dialogs,
    )
}

fn default_welcome_body(name: &str) -> String {
    format!(
        "Setup will guide you through the installation of {name}.\r\n\r\n\
        It is recommended that you close all other applications before starting Setup. \
        This will make it possible to update relevant system files without having to reboot your computer.\r\n\r\n\
        Click Next to continue."
    )
}

fn default_finish_body(name: &str) -> String {
    format!(
        "{name} has been installed on your computer.\r\n\r\nClick Finish to close Setup."
    )
}

fn populate_finish_page_controls(
    spec: &InstallerSpec,
    f: &FinishPageSpec,
    p: &mut SpecPage,
) {
    if p.finish_run_checked.is_none() {
        p.finish_run_checked = Some(f.run_checked);
    }
    if p.finish_readme_checked.is_none() {
        p.finish_readme_checked = Some(f.show_readme_checked);
    }
    if p.finish_link_url.is_none() {
        p.finish_link_url = f.link_location.clone();
    }
    let mut y = 100i16;
    let add_leave = p.on_leave.is_empty() && p.leave_func.is_none();
    if let Some(ref run_cmd) = f.run {
        let label = f
            .run_text
            .clone()
            .unwrap_or_else(|| format!("&Run {}", spec.name));
        p.controls.push(SpecCustomControl {
            id: "finish_run".to_string(),
            kind: crate::spec::model::CustomControlKindSpec::Checkbox,
            x: 120,
            y,
            width: 195,
            height: 12,
            text: label,
            checked: f.run_checked,
            flags: u32::from(f.run_checked),
            ..SpecCustomControl::default()
        });
        y += 18;
        if add_leave {
            p.on_leave.push(Stmt::If {
                cond: Expr::UiGetControl {
                    id: Box::new(Expr::str("finish_run")),
                },
                then_body: vec![Stmt::ShellExec {
                    verb: Expr::str("open"),
                    file: Expr::template(run_cmd.clone()),
                    params: f.run_parameters.clone().map(Expr::template),
                    show_cmd: crate::spec::model::ShowWindowCmdSpec::ShowNormal,
                    wait: false,
                }],
                else_body: Vec::new(),
            });
        }
    }
    if let Some(ref readme) = f.show_readme {
        let label = f
            .show_readme_text
            .clone()
            .unwrap_or_else(|| "&Show Readme".to_string());
        p.controls.push(SpecCustomControl {
            id: "finish_readme".to_string(),
            kind: crate::spec::model::CustomControlKindSpec::Checkbox,
            x: 120,
            y,
            width: 195,
            height: 12,
            text: label,
            checked: f.show_readme_checked,
            flags: u32::from(f.show_readme_checked),
            ..SpecCustomControl::default()
        });
        if add_leave {
            p.on_leave.push(Stmt::If {
                cond: Expr::UiGetControl {
                    id: Box::new(Expr::str("finish_readme")),
                },
                then_body: vec![Stmt::ShellExec {
                    verb: Expr::str("open"),
                    file: Expr::template(readme.clone()),
                    params: None,
                    show_cmd: crate::spec::model::ShowWindowCmdSpec::ShowNormal,
                    wait: false,
                }],
                else_body: Vec::new(),
            });
        }
    }
}

fn append_finish_leave_stmts(f: &crate::spec::model::FinishPageSpec, out: &mut Vec<Stmt>) {
    if let Some(ref run_cmd) = f.run {
        out.push(Stmt::If {
            cond: Expr::UiGetControl {
                id: Box::new(Expr::str("finish_run")),
            },
            then_body: vec![Stmt::ShellExec {
                verb: Expr::str("open"),
                file: Expr::template(run_cmd.clone()),
                params: f.run_parameters.clone().map(Expr::template),
                show_cmd: crate::spec::model::ShowWindowCmdSpec::ShowNormal,
                wait: false,
            }],
            else_body: Vec::new(),
        });
    }
    if let Some(ref readme) = f.show_readme {
        out.push(Stmt::If {
            cond: Expr::UiGetControl {
                id: Box::new(Expr::str("finish_readme")),
            },
            then_body: vec![Stmt::ShellExec {
                verb: Expr::str("open"),
                file: Expr::template(readme.clone()),
                params: None,
                show_cmd: crate::spec::model::ShowWindowCmdSpec::ShowNormal,
                wait: false,
            }],
            else_body: Vec::new(),
        });
    }
}

fn synthesize_default_install_pages(
    spec: &InstallerSpec,
    sections: &[ManifestSection],
) -> Vec<SpecPage> {
    let mut pages = Vec::new();

    // Welcome page (112) when explicitly configured or MUI2 theme
    if spec.ui.welcome.is_some() || spec.ui.theme == UiTheme::Mui2 {
        let mut p = SpecPage::new(PageKindSpec::Welcome);
        p.dlg_id = Some(IDD_NATIVE_WELCOME);
        p.full_window = spec.ui.theme == UiTheme::Mui2;
        if let Some(ref w) = spec.ui.welcome {
            if let Some(ref title) = w.title {
                p.parms.push(title.clone());
            } else {
                p.parms.push(format!("Welcome to {} Setup", spec.name));
            }
            if let Some(ref text) = w.text {
                p.parms.push(text.clone());
            } else {
                p.parms.push(default_welcome_body(&spec.name));
            }
            p.next_text = w.next_button_text.clone();
        } else {
            p.parms.push(format!("Welcome to {} Setup", spec.name));
            p.parms.push(default_welcome_body(&spec.name));
        }
        pages.push(p);
    }

    // License page (102/108/109)
    if let Some(ref lic) = spec.ui.license {
        let mut p = SpecPage::new(PageKindSpec::License);
        p.license = Some(lic.clone());
        pages.push(p);
    }

    // Components page (104) when >= 2 visible sections or install types exist
    let visible_sections = sections
        .iter()
        .filter(|s| !s.name.is_empty() && (s.flags & SF_SECGRPEND) == 0)
        .count();
    if visible_sections > 1 || !spec.install_types.is_empty() {
        pages.push(SpecPage::new(PageKindSpec::Components));
    }

    // Directory page (103)
    if spec.install_dir.is_some() {
        pages.push(SpecPage::new(PageKindSpec::Directory));
    }

    // StartMenu custom page when configured
    if let Some(ref sm) = spec.ui.start_menu {
        pages.push(build_start_menu_page(spec, sm));
    }

    // InstFiles (106) + Completed (-1)
    pages.push(SpecPage::new(PageKindSpec::InstFiles));
    pages.push(SpecPage::new(PageKindSpec::Completed));

    // Finish page (113)
    if spec.ui.finish.is_some() || spec.ui.theme == UiTheme::Mui2 {
        pages.push(build_finish_page(spec, spec.ui.finish.as_ref()));
    }

    pages
}

fn build_start_menu_page(spec: &InstallerSpec, sm: &StartMenuSpec) -> SpecPage {
    let var_name = sm
        .var_name
        .clone()
        .unwrap_or_else(|| "STARTMENU_FOLDER".to_string());
    let default_folder = sm
        .default_folder
        .clone()
        .unwrap_or_else(|| spec.name.clone());

    let mut args = Vec::new();
    if sm.disable_checkbox {
        args.push(Expr::str("/noicon"));
    }
    args.push(Expr::template(default_folder));

    let mut page = SpecPage::new(PageKindSpec::Custom);
    page.caption = Some(format!("{} Setup: Start Menu Folder", spec.name));
    page.on_create = vec![
        Stmt::StartMenu {
            menu_op: crate::spec::model::StartMenuOpSpec::Init,
            args,
            result_var: None,
        },
        Stmt::StartMenu {
            menu_op: crate::spec::model::StartMenuOpSpec::Show,
            args: Vec::new(),
            result_var: Some(var_name.clone()),
        },
    ];
    if let (Some(root), Some(ref key), Some(ref val)) =
        (sm.registry_root, &sm.registry_key, &sm.registry_value)
    {
        page.on_leave = vec![Stmt::RegWrite {
            root,
            subkey: Expr::template(key.clone()),
            name: Expr::template(val.clone()),
            kind: RegValueKindSpec::Sz,
            value: Expr::var(var_name),
        }];
    }
    page
}

fn build_finish_page(spec: &InstallerSpec, finish: Option<&FinishPageSpec>) -> SpecPage {
    let mut p = SpecPage::new(PageKindSpec::Finish);
    p.dlg_id = Some(IDD_NATIVE_FINISH);
    p.full_window = spec.ui.theme == UiTheme::Mui2;
    p.next_text = Some("&Finish".to_string());

    let title = finish
        .and_then(|f| f.title.clone())
        .unwrap_or_else(|| format!("Completing {} Setup", spec.name));
    let text = finish
        .and_then(|f| f.text.clone())
        .unwrap_or_else(|| default_finish_body(&spec.name));
    let run_lbl = finish
        .and_then(|f| {
            f.run_text
                .clone()
                .or_else(|| f.run.as_ref().map(|_| format!("&Run {}", spec.name)))
        })
        .unwrap_or_default();
    let readme_lbl = finish
        .and_then(|f| {
            f.show_readme_text
                .clone()
                .or_else(|| f.show_readme.as_ref().map(|_| "&Show Readme".to_string()))
        })
        .unwrap_or_default();
    let link_lbl = finish
        .and_then(|f| f.link_text.clone().or_else(|| f.link_location.clone()))
        .unwrap_or_default();
    p.parms.push(title);
    p.parms.push(text);
    if !run_lbl.is_empty() || !readme_lbl.is_empty() || !link_lbl.is_empty() {
        p.parms.push(run_lbl);
        p.parms.push(readme_lbl);
        p.parms.push(link_lbl);
    }

    if let Some(f) = finish {
        p.finish_run_checked = Some(f.run_checked);
        p.finish_readme_checked = Some(f.show_readme_checked);
        p.finish_link_url = f.link_location.clone();
        let mut y = 100i16;
        if let Some(ref run_cmd) = f.run {
            let label = f
                .run_text
                .clone()
                .unwrap_or_else(|| format!("&Run {}", spec.name));
            p.controls.push(SpecCustomControl {
                id: "finish_run".to_string(),
                kind: crate::spec::model::CustomControlKindSpec::Checkbox,
                x: 120,
                y,
                width: 195,
                height: 12,
                text: label,
                checked: f.run_checked,
                flags: u32::from(f.run_checked),
                ..SpecCustomControl::default()
            });
            y += 18;
            p.on_leave.push(Stmt::If {
                cond: Expr::UiGetControl {
                    id: Box::new(Expr::str("finish_run")),
                },
                then_body: vec![Stmt::ShellExec {
                    verb: Expr::str("open"),
                    file: Expr::template(run_cmd.clone()),
                    params: f.run_parameters.clone().map(Expr::template),
                    show_cmd: crate::spec::model::ShowWindowCmdSpec::ShowNormal,
                    wait: false,
                }],
                else_body: Vec::new(),
            });
        }
        if let Some(ref readme) = f.show_readme {
            let label = f
                .show_readme_text
                .clone()
                .unwrap_or_else(|| "&Show Readme".to_string());
            p.controls.push(SpecCustomControl {
                id: "finish_readme".to_string(),
                kind: crate::spec::model::CustomControlKindSpec::Checkbox,
                x: 120,
                y,
                width: 195,
                height: 12,
                text: label,
                checked: f.show_readme_checked,
                flags: u32::from(f.show_readme_checked),
                ..SpecCustomControl::default()
            });
            y += 18;
            p.on_leave.push(Stmt::If {
                cond: Expr::UiGetControl {
                    id: Box::new(Expr::str("finish_readme")),
                },
                then_body: vec![Stmt::ShellExec {
                    verb: Expr::str("open"),
                    file: Expr::template(readme.clone()),
                    params: None,
                    show_cmd: crate::spec::model::ShowWindowCmdSpec::ShowNormal,
                    wait: false,
                }],
                else_body: Vec::new(),
            });
        }
        if let (Some(ref link_text), Some(ref link_loc)) = (&f.link_text, &f.link_location) {
            p.controls.push(SpecCustomControl {
                id: "finish_link".to_string(),
                kind: crate::spec::model::CustomControlKindSpec::Link,
                x: 120,
                y,
                width: 195,
                height: 12,
                text: link_text.clone(),
                options: vec![link_loc.clone()],
                ..SpecCustomControl::default()
            });
        }
    }

    p
}

#[allow(clippy::too_many_arguments)]
fn lower_pages(
    raw_pages: &[SpecPage],
    spec: &InstallerSpec,
    base_dir: Option<&Path>,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
    vm: &mut VmBuilder<'_>,
    assets: &mut Vec<DatablockAsset>,
    fn_ids: &HashMap<String, u32>,
    source_date_epoch: Option<i64>,
    is_uninstall: bool,
    used_dialogs: &mut UsedDialogs,
) -> Result<(Vec<ManifestPage>, Vec<ManifestMui2PageMeta>), SpecError> {
    let mut out = Vec::with_capacity(raw_pages.len());
    let mut page_metas = Vec::with_capacity(raw_pages.len());

    for (idx, p) in raw_pages.iter().enumerate() {
        let kind = PageKind::from(p.kind);
        let lic_spec = p.license.as_ref().or(spec.ui.license.as_ref());

        let dlg_id = if let Some(explicit) = p.dlg_id {
            explicit
        } else {
            match kind {
                PageKind::License => match lic_spec.map(|l| &l.force_selection) {
                    Some(LicenseForceSelectionSpec::Checkbox { .. }) => IDD_LICENSE_FSCB as i32,
                    Some(LicenseForceSelectionSpec::RadioButtons { .. }) => IDD_LICENSE_FSRB as i32,
                    _ => IDD_LICENSE as i32,
                },
                PageKind::Welcome => IDD_NATIVE_WELCOME,
                PageKind::Finish => IDD_NATIVE_FINISH,
                PageKind::NativeCustom => IDD_NATIVE_CUSTOM,
                _ => kind.default_dlg_id(),
            }
        };

        let mut flags = p.flags | PF_NEXT_ENABLE | PF_CANCEL_ENABLE;
        if idx > 0 && kind != PageKind::Completed {
            flags |= PF_BACK_SHOW;
            if kind != PageKind::Finish {
                flags |= PF_BACK_ENABLE;
            }
        }
        if kind == PageKind::Finish {
            // Match NSIS MUI2 Finish page: Cancel is visible & disabled unless explicitly enabled,
            // Back is visible & disabled, Finish (IDOK) is enabled.
            flags &= !PF_CANCEL_ENABLE;
        }
        if kind == PageKind::License {
            match lic_spec.map(|l| &l.force_selection) {
                Some(LicenseForceSelectionSpec::Checkbox { .. })
                | Some(LicenseForceSelectionSpec::RadioButtons { .. }) => {
                    flags |= PF_LICENSE_FORCE_SELECTION;
                }
                _ => {
                    flags |= PF_LICENSE_NO_FORCE_SELECTION | PF_LICENSE_SELECTED;
                }
            }
        }

        // Track used dialogs for PE resource pruning
        match dlg_id {
            x if x == IDD_LICENSE as i32 => used_dialogs.license_normal = true,
            x if x == IDD_LICENSE_FSRB as i32 => used_dialogs.license_fsrb = true,
            x if x == IDD_LICENSE_FSCB as i32 => used_dialogs.license_fscb = true,
            x if x == IDD_SELCOM as i32 => used_dialogs.selcom = true,
            x if x == IDD_DIR as i32 => used_dialogs.dir = true,
            x if x == IDD_UNINST as i32 => used_dialogs.uninstconfirm = true,
            x if x == IDD_INSTFILES as i32 => used_dialogs.instlog = true,
            IDD_NATIVE_WELCOME => used_dialogs.welcome = true,
            IDD_NATIVE_FINISH => used_dialogs.finish = true,
            IDD_NATIVE_CUSTOM => used_dialogs.native_custom = true,
            _ => {}
        }

        let pre_func = resolve_or_compile_page_hook(
            p.pre_func.as_deref(),
            &p.on_create,
            &format!("__rsis_page_{idx}_pre"),
            vm,
            assets,
            fn_ids,
            base_dir,
            source_date_epoch,
            is_uninstall,
        )?;
        let show_func = p
            .show_func
            .as_deref()
            .and_then(|n| fn_ids.get(&n.to_ascii_lowercase()).copied());
        let leave_func = resolve_or_compile_page_hook(
            p.leave_func.as_deref(),
            &p.on_leave,
            &format!("__rsis_page_{idx}_leave"),
            vm,
            assets,
            fn_ids,
            base_dir,
            source_date_epoch,
            is_uninstall,
        )?;

        let mut parms: [Option<StringTemplate>; 5] = Default::default();
        for (i, raw_parm) in p.parms.iter().take(5).enumerate() {
            parms[i] = Some(parse_template(raw_parm, globals, planned));
        }

        // Populate default Welcome / Finish page templates from `spec.ui.welcome` / `spec.ui.finish`
        // when explicit `spec.ui.pages` entries omit explicit `parms`.
        if kind == PageKind::Welcome {
            let w = spec.ui.welcome.as_ref();
            if parms[0].is_none() {
                let title = w
                    .and_then(|x| x.title.as_deref())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("Welcome to {} Setup", spec.name));
                parms[0] = Some(parse_template(&title, globals, planned));
            }
            if parms[1].is_none() {
                let text = w
                    .and_then(|x| x.text.as_deref())
                    .map(str::to_owned)
                    .unwrap_or_else(|| default_welcome_body(&spec.name));
                parms[1] = Some(parse_template(&text, globals, planned));
            }
        } else if kind == PageKind::Finish {
            let f = spec.ui.finish.as_ref();
            if parms[0].is_none() {
                let title = f
                    .and_then(|x| x.title.as_deref())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("Completing {} Setup", spec.name));
                parms[0] = Some(parse_template(&title, globals, planned));
            }
            if parms[1].is_none() {
                let text = f
                    .and_then(|x| x.text.as_deref())
                    .map(str::to_owned)
                    .unwrap_or_else(|| default_finish_body(&spec.name));
                parms[1] = Some(parse_template(&text, globals, planned));
            }
            if let Some(fin) = f {
                if parms[2].is_none() {
                    if let Some(run_lbl) = fin
                        .run_text
                        .clone()
                        .or_else(|| fin.run.as_ref().map(|_| format!("Run {}", spec.name)))
                    {
                        parms[2] = Some(parse_template(&run_lbl, globals, planned));
                    }
                }
                if parms[3].is_none() {
                    if let Some(readme_lbl) = fin
                        .show_readme_text
                        .clone()
                        .or_else(|| fin.show_readme.as_ref().map(|_| "Show Readme".to_string()))
                    {
                        parms[3] = Some(parse_template(&readme_lbl, globals, planned));
                    }
                }
                if parms[4].is_none() {
                    if let Some(link_lbl) =
                        fin.link_text.clone().or_else(|| fin.link_location.clone())
                    {
                        parms[4] = Some(parse_template(&link_lbl, globals, planned));
                    }
                }
            }
        }

        let mut license_body = None;
        if kind == PageKind::License {
            if let Some(lic) = lic_spec {
                if let Some(ref lang_str) = lic.lang_string {
                    if let Some(slot) = planned.slot_index(lang_str) {
                        parms[1] = Some(StringTemplate(vec![TemplatePart::LangStr(slot)]));
                    } else {
                        vm.lang_warnings.push(LangWarning::UndefinedLangString {
                            name: lang_str.clone(),
                        });
                    }
                } else if let Some(ref rtf) = lic.rtf {
                    license_body = Some(LicenseBody::Rtf(rtf.as_bytes().to_vec()));
                } else if let Some(ref text) = lic.text {
                    if text.starts_with("{\\rtf") {
                        license_body = Some(LicenseBody::Rtf(text.as_bytes().to_vec()));
                    } else {
                        license_body = Some(LicenseBody::Text(text.clone()));
                    }
                } else if let Some(ref path) = lic.file {
                    let resolved = resolve_host_path(path, base_dir);
                    let bytes = std::fs::read(&resolved).map_err(|err| {
                        if err.kind() == std::io::ErrorKind::NotFound {
                            SpecError::MissingFile {
                                kind: "license file",
                                path: resolved.clone(),
                            }
                        } else {
                            SpecError::io(
                                format!("reading license file '{}'", resolved.display()),
                                err,
                            )
                        }
                    })?;
                    license_body = Some(decode_license_bytes_bom_aware(&bytes));
                }
                if parms[0].is_none() {
                    if let Some(ref ht) = lic.header_text {
                        parms[0] = Some(parse_template(ht, globals, planned));
                    }
                }
            }
        }

        let dir_var_global = p
            .dir_var
            .as_deref()
            .and_then(|v| globals.lookup(v))
            .unwrap_or(INST_INSTDIR);

        let mut controls: Vec<CustomControlLayout> = Vec::new();
        let mut control_styles: Vec<ControlStyleMeta> = Vec::new();
        let layout_tree = if let Some(ref root) = p.layout {
            let mut auto_card_id = 0u32;
            Some(flatten_layout_node(
                root,
                &mut controls,
                &mut control_styles,
                &mut auto_card_id,
                globals,
                planned,
                fn_ids,
                base_dir,
                assets,
                is_uninstall,
                &mut vm.warnings,
            )?)
        } else {
            for c in &p.controls {
                let (cl, cs) = lower_control_and_style(
                    c,
                    globals,
                    planned,
                    fn_ids,
                    base_dir,
                    assets,
                    is_uninstall,
                )?;
                controls.push(cl);
                control_styles.push(cs);
            }
            None
        };

        let next_is_instfiles = raw_pages
            .get(idx + 1)
            .is_some_and(|np| PageKind::from(np.kind) == PageKind::InstFiles);

        let next_text = p
            .next_text
            .as_deref()
            .map(|s| parse_template(s, globals, planned))
            .or_else(|| {
                if kind == PageKind::Welcome {
                    spec.ui
                        .welcome
                        .as_ref()
                        .and_then(|w| w.next_button_text.as_deref())
                        .map(|s| parse_template(s, globals, planned))
                } else if kind == PageKind::License {
                    if let Some(btn) = lic_spec.and_then(|l| l.button_text.as_deref()) {
                        Some(parse_template(btn, globals, planned))
                    } else if (flags & PF_LICENSE_FORCE_SELECTION) == 0 {
                        Some(StringTemplate::literal("I &Agree"))
                    } else {
                        None
                    }
                } else if kind == PageKind::Finish && spec.ui.theme == UiTheme::Mui2 {
                    Some(StringTemplate::literal("&Finish"))
                } else if next_is_instfiles {
                    Some(StringTemplate::literal(if is_uninstall {
                        "&Uninstall"
                    } else {
                        "&Install"
                    }))
                } else {
                    None
                }
            });

        let click_next_text = p
            .click_next_text
            .as_deref()
            .map(|s| parse_template(s, globals, planned))
            .or_else(|| {
                next_is_instfiles.then(|| {
                    StringTemplate::literal(if is_uninstall {
                        "Click Uninstall to start the uninstallation."
                    } else {
                        "Click Install to start the installation."
                    })
                })
            });

        let finish_run_checked = p
            .finish_run_checked
            .or_else(|| {
                (kind == PageKind::Finish)
                    .then(|| spec.ui.finish.as_ref().is_none_or(|f| f.run_checked))
            })
            .unwrap_or(true);
        let finish_readme_checked = p
            .finish_readme_checked
            .or_else(|| (kind == PageKind::Finish).then(|| spec.ui.finish.as_ref().is_some_and(|f| f.show_readme_checked)))
            .unwrap_or(false);
        let finish_link_url = p
            .finish_link_url
            .as_deref()
            .or_else(|| {
                (kind == PageKind::Finish)
                    .then(|| spec.ui.finish.as_ref().and_then(|f| f.link_location.as_deref()))
                    .flatten()
            })
            .map(|s| parse_template(s, globals, planned));

        page_metas.push(ManifestMui2PageMeta {
            header_title: p
                .header_title
                .as_deref()
                .map(|s| parse_template(s, globals, planned)),
            header_subtitle: p
                .header_subtitle
                .as_deref()
                .map(|s| parse_template(s, globals, planned)),
            full_window: p.full_window
                || (spec.ui.theme == UiTheme::Mui2
                    && matches!(kind, PageKind::Welcome | PageKind::Finish)),
            finish_run_checked,
            finish_readme_checked,
            finish_link_url,
            layout: layout_tree,
            control_styles,
        });

        out.push(ManifestPage {
            kind,
            dlg_id,
            flags,
            pre_func,
            show_func,
            leave_func,
            caption: p
                .caption
                .as_deref()
                .map(|s| parse_template(s, globals, planned)),
            back_text: p
                .back_text
                .as_deref()
                .map(|s| parse_template(s, globals, planned)),
            next_text,
            click_next_text,
            cancel_text: p
                .cancel_text
                .as_deref()
                .map(|s| parse_template(s, globals, planned)),
            parms,
            license_body,
            dir_var_global,
            controls,
        });
    }

    // Finalize last page cancel button flag
    if let Some(last) = out.last_mut() {
        let enable_cancel = if is_uninstall {
            spec.ui.uninst_enable_last_page_cancel
        } else {
            spec.ui.enable_last_page_cancel
        };
        if !enable_cancel {
            last.flags &= !PF_CANCEL_ENABLE;
        }
    }

    Ok((out, page_metas))
}

#[allow(clippy::too_many_arguments)]
fn resolve_or_compile_page_hook(
    named: Option<&str>,
    inline: &[Stmt],
    synth_name: &str,
    vm: &mut VmBuilder<'_>,
    assets: &mut Vec<DatablockAsset>,
    fn_ids: &HashMap<String, u32>,
    base_dir: Option<&Path>,
    source_date_epoch: Option<i64>,
    is_uninstall: bool,
) -> Result<Option<u32>, SpecError> {
    if !inline.is_empty() {
        let fid = vm.reserve_function(synth_name, 0);
        let mut emitter = FnEmitter::new(
            vm,
            assets,
            fn_ids,
            base_dir,
            source_date_epoch,
            is_uninstall,
            &[],
        );
        emitter.emit_stmts(inline)?;
        if let Some(n) = named {
            if let Some(&target_fid) = fn_ids.get(&n.to_ascii_lowercase()) {
                emitter.emit(VmInstr::Call(target_fid, 0));
                emitter.emit(VmInstr::Pop);
            }
        }
        emitter.finish_into(fid, FUNC_FLAG_THROW_ON_HOST_ERR);
        Ok(Some(fid))
    } else if let Some(n) = named {
        Ok(fn_ids.get(&n.to_ascii_lowercase()).copied())
    } else {
        Ok(None)
    }
}

fn intern_layout_bind_vars(node: &SpecLayoutNode, globals: &mut GlobalTable) {
    match node {
        SpecLayoutNode::Container(c) => {
            for child in &c.children {
                intern_layout_bind_vars(child, globals);
            }
        }
        SpecLayoutNode::Control(ctrl) => {
            if let Some(ref bv) = ctrl.bind_var {
                globals.intern(bv);
            }
        }
    }
}

fn bundle_ui_image_asset(
    path: &Path,
    base_dir: Option<&Path>,
    assets: &mut Vec<DatablockAsset>,
    is_uninstall: bool,
) -> Result<u32, SpecError> {
    let resolved = resolve_host_path(path, base_dir);
    let raw = std::fs::read(&resolved).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SpecError::MissingFile {
                kind: "UI image",
                path: resolved.clone(),
            }
        } else {
            SpecError::io(format!("reading UI image '{}'", resolved.display()), err)
        }
    })?;
    let mut a = DatablockAsset::from_bytes(raw);
    a.reserve = true;
    a.for_uninstaller = is_uninstall;
    let id = assets.len() as u32;
    assets.push(a);
    Ok(id)
}

fn bundle_optional_non_bmp_image(
    path_opt: Option<&Path>,
    base_dir: Option<&Path>,
    assets: &mut Vec<DatablockAsset>,
    is_uninstall: bool,
) -> Result<Option<u32>, SpecError> {
    let Some(path) = path_opt else {
        return Ok(None);
    };
    let resolved = resolve_host_path(path, base_dir);
    let raw = std::fs::read(&resolved).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SpecError::MissingFile {
                kind: "UI bitmap",
                path: resolved.clone(),
            }
        } else {
            SpecError::io(format!("reading UI bitmap '{}'", resolved.display()), err)
        }
    })?;
    if raw.starts_with(b"BM") {
        // Classic BMP is already embedded into PE `RT_BITMAP`.
        return Ok(None);
    }
    let mut a = DatablockAsset::from_bytes(raw);
    a.reserve = true;
    a.for_uninstaller = is_uninstall;
    let id = assets.len() as u32;
    assets.push(a);
    Ok(Some(id))
}

#[allow(clippy::too_many_arguments)]
fn lower_control_and_style(
    c: &SpecCustomControl,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
    fn_ids: &HashMap<String, u32>,
    base_dir: Option<&Path>,
    assets: &mut Vec<DatablockAsset>,
    is_uninstall: bool,
) -> Result<(CustomControlLayout, ControlStyleMeta), SpecError> {
    let mut cflags = c.flags;
    if c.checked {
        cflags |= 1;
    }
    let image_asset = match c.src.as_deref() {
        Some(path) => Some(bundle_ui_image_asset(path, base_dir, assets, is_uninstall)?),
        None => None,
    };
    let layout = CustomControlLayout {
        id: c.id.clone(),
        kind: CustomControlKind::from(c.kind),
        x: c.x,
        y: c.y,
        width: c.width,
        height: c.height,
        text: parse_template(&c.text, globals, planned),
        bind_global: c.bind_var.as_deref().and_then(|v| globals.lookup(v)),
        options: c
            .options
            .iter()
            .map(|o| parse_template(o, globals, planned))
            .collect(),
        flags: cflags,
        on_change_func: c
            .on_change
            .as_deref()
            .and_then(|n| fn_ids.get(&n.to_ascii_lowercase()).copied()),
        on_click_func: c
            .on_click
            .as_deref()
            .and_then(|n| fn_ids.get(&n.to_ascii_lowercase()).copied()),
    };
    let style = ControlStyleMeta {
        font_name: c.font_name.clone(),
        font_size: c.font_size,
        bold: c.bold,
        color: c.color,
        bg_color: c.bg_color,
        bg_transparent: c.bg_transparent,
        placeholder: c
            .placeholder
            .as_deref()
            .map(|s| parse_template(s, globals, planned)),
        tooltip: c
            .tooltip
            .as_deref()
            .map(|s| parse_template(s, globals, planned)),
        border_radius: c.border_radius,
        border_color: c.border_color,
        gradient_to: c.gradient_to,
        gradient_angle: c.gradient_angle,
        image_asset,
        image_fit: ImageFit::from(c.fit),
        value: c.value,
        min_val: c.min,
        max_val: c.max,
        marquee: c.marquee,
        initially_disabled: c.disabled,
        initially_hidden: c.hidden,
    };
    Ok((layout, style))
}

#[allow(clippy::too_many_arguments)]
fn flatten_layout_node(
    node: &SpecLayoutNode,
    controls: &mut Vec<CustomControlLayout>,
    styles: &mut Vec<ControlStyleMeta>,
    auto_card_id: &mut u32,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
    fn_ids: &HashMap<String, u32>,
    base_dir: Option<&Path>,
    assets: &mut Vec<DatablockAsset>,
    is_uninstall: bool,
    warnings: &mut Vec<String>,
) -> Result<LayoutNode, SpecError> {
    match node {
        SpecLayoutNode::Container(c) => {
            if c.max_width > 0 || c.max_height > 0 || c.col_span > 0 {
                warnings.push(format!(
                    "layout container '{}' specifies maxWidth/maxHeight/colSpan, which is not yet supported by the runtime layout engine",
                    c.id.as_deref().unwrap_or("<anonymous>")
                ));
            }
            let control_index = if c.node_type == LayoutNodeKindSpec::Card {
                let idx = controls.len() as u16;
                let id = c.id.clone().unwrap_or_else(|| {
                    let n = *auto_card_id;
                    *auto_card_id += 1;
                    format!("__card_{n}")
                });
                controls.push(CustomControlLayout {
                    id,
                    kind: CustomControlKind::Card,
                    x: 0,
                    y: 0,
                    width: c.width,
                    height: c.height,
                    text: StringTemplate::empty(),
                    bind_global: None,
                    options: Vec::new(),
                    flags: 0,
                    on_change_func: None,
                    on_click_func: None,
                });
                styles.push(ControlStyleMeta {
                    bg_color: c.bg_color,
                    border_color: c.border_color,
                    border_radius: c.border_radius,
                    gradient_to: c.gradient_to,
                    gradient_angle: c.gradient_angle,
                    ..ControlStyleMeta::default()
                });
                Some(idx)
            } else {
                None
            };
            let mut children = Vec::with_capacity(c.children.len());
            for ch in &c.children {
                children.push(flatten_layout_node(
                    ch,
                    controls,
                    styles,
                    auto_card_id,
                    globals,
                    planned,
                    fn_ids,
                    base_dir,
                    assets,
                    is_uninstall,
                    warnings,
                )?);
            }
            Ok(LayoutNode {
                kind: LayoutKind::from(c.node_type),
                control_index,
                gap: c.gap,
                padding: c.padding.map_or([0; 4], |e| e.to_quad()),
                margin: c.margin.map_or([0; 4], |e| e.to_quad()),
                align: LayoutAlign::from(c.align),
                justify: LayoutJustify::from(c.justify),
                columns: c.columns as u16,
                flex: c.flex,
                width: c.width,
                height: c.height,
                min_width: c.min_width,
                min_height: c.min_height,
                children,
            })
        }
        SpecLayoutNode::Control(ctrl) => {
            if ctrl.max_width > 0 || ctrl.max_height > 0 || ctrl.col_span > 0 {
                warnings.push(format!(
                    "layout control '{}' specifies maxWidth/maxHeight/colSpan, which is not yet supported by the runtime layout engine",
                    ctrl.id
                ));
            }
            let idx = controls.len() as u16;
            let (cl, cs) = lower_control_and_style(
                ctrl,
                globals,
                planned,
                fn_ids,
                base_dir,
                assets,
                is_uninstall,
            )?;
            controls.push(cl);
            styles.push(cs);
            Ok(LayoutNode {
                kind: LayoutKind::Control,
                control_index: Some(idx),
                gap: 0,
                padding: [0; 4],
                margin: ctrl.margin.map_or([0; 4], |e| e.to_quad()),
                align: LayoutAlign::Stretch,
                justify: LayoutJustify::Start,
                columns: 0,
                flex: ctrl.flex,
                width: ctrl.width,
                height: ctrl.height,
                min_width: ctrl.min_width,
                min_height: ctrl.min_height,
                children: Vec::new(),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn assemble_manifest(
    spec: &InstallerSpec,
    config: &InstallerConfig,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
    callbacks: [Option<u32>; CallbackKind::COUNT],
    pages: Vec<ManifestPage>,
    page_metas: Vec<ManifestMui2PageMeta>,
    sections: Vec<ManifestSection>,
    section_descriptions: Vec<Option<StringTemplate>>,
    vm: VmModule,
    is_uninstall: bool,
    welcome_image_asset: Option<u32>,
    header_image_asset: Option<u32>,
) -> RsisManifest {
    let is_mui2 = spec.ui.theme == UiTheme::Mui2;
    let has_finish_after_instfiles = pages
        .iter()
        .position(|p| p.kind == PageKind::InstFiles)
        .is_some_and(|idx| pages[idx + 1..].iter().any(|p| p.kind == PageKind::Finish));

    let mut ui_flags = config.effective_common_flags(is_uninstall);
    if is_mui2 {
        ui_flags |= CH_FLAGS_MUI2;
    }
    if is_uninstall {
        if config.silent_uninstall == SilentUninstallMode::Silent {
            ui_flags |= CH_FLAGS_SILENT;
        }
        match config.show_uninst_details {
            ShowDetailsMode::Hide => {}
            ShowDetailsMode::Show => ui_flags |= CH_FLAGS_DETAILS_SHOWDETAILS,
            ShowDetailsMode::NeverShow => ui_flags |= CH_FLAGS_DETAILS_NEVERSHOW,
        }
    } else {
        if config.auto_close || (is_mui2 && has_finish_after_instfiles) {
            ui_flags |= CH_FLAGS_AUTO_CLOSE;
        }
        if config.silent_install == SilentInstallMode::SilentLog {
            ui_flags |= CH_FLAGS_SILENT | CH_FLAGS_SILENT_LOG;
        }
        if config.no_custom_inst_type {
            ui_flags |= CH_FLAGS_NO_CUSTOM;
        }
        if config.components_only_on_custom {
            ui_flags |= CH_FLAGS_COMP_ONLY_ON_CUSTOM;
        }
    }
    if !config.allow_root_dir {
        ui_flags |= CH_FLAGS_NO_ROOT_DIR;
    }
    if config.inst_progress_flags.colored {
        ui_flags |= CH_FLAGS_PROGRESS_COLORED;
    }

    let languages = planned
        .languages
        .iter()
        .map(|pl| {
            let strings = pl
                .strings
                .iter()
                .enumerate()
                .map(|(slot_idx, raw)| {
                    if planned.slots[slot_idx].process {
                        parse_template(raw, globals, planned)
                    } else {
                        StringTemplate::literal(raw.clone())
                    }
                })
                .collect();
            ManifestLanguage {
                lang_id: pl.lang_id,
                font_name: pl.font_name.clone(),
                font_size: pl.font_size,
                rtl: pl.rtl,
                dlg_offset: pl.dlg_offset,
                strings,
                builtin_slots: pl.builtin_slots,
            }
        })
        .collect();

    let inst_types = if is_uninstall {
        Vec::new()
    } else {
        spec.install_types
            .iter()
            .map(|t| parse_template(t, globals, planned))
            .collect()
    };

    let custom_inst_type_text = if is_uninstall {
        None
    } else {
        spec.custom_install_type_text
            .as_deref()
            .map(|s| parse_template(s, globals, planned))
    };

    let identity = build_manifest_identity(spec);

    RsisManifest {
        ui_flags,
        install_dir_default: config
            .install_dir
            .as_deref()
            .map(|s| parse_template(s, globals, planned)),
        install_dir_auto_append: config.install_dir_auto_append.clone(),
        install_dir_reg: config
            .install_dir_reg_key
            .as_ref()
            .map(|r| ManifestInstallDirReg {
                root: r.root,
                subkey: r.subkey.clone(),
                value_name: r.value_name.clone(),
            }),
        bg_gradient: config.bg_gradient.map(|bg| ManifestBgGradient {
            top_color: bg.top_color,
            bottom_color: bg.bottom_color,
            text_color: bg.text_color,
        }),
        bg_font: config.bg_font.clone(),
        install_colors: config.install_colors.map(|ic| match ic {
            InstallColorsSpec::Windows => ManifestInstallColors::Windows,
            InstallColorsSpec::Custom {
                foreground,
                background,
            } => ManifestInstallColors::Custom {
                foreground,
                background,
            },
        }),
        license_bg: config.license_bg.map_or(
            if is_mui2 { -COLOR_WINDOW } else { -COLOR_BTNFACE },
            |lb| lb.to_header_value(),
        ),
        ctl_colors: Vec::new(),
        callbacks,
        pages,
        sections,
        inst_types,
        custom_inst_type_text,
        languages,
        num_globals: globals.total_count(),
        uninstaller: None,
        vm,
        identity,
        mui2_meta: if is_mui2
            || spec.ui.window_size.is_some()
            || spec.ui.resizable
            || spec.ui.color_scheme != UiColorSchemeSpec::Light
            || spec.ui.backdrop != UiBackdropSpec::None
            || spec.ui.corner_preference != UiCornerPreferenceSpec::Default
            || spec.ui.accent_color.is_some()
            || welcome_image_asset.is_some()
            || header_image_asset.is_some()
            || page_metas.iter().any(|m| {
                m.header_title.is_some()
                    || m.header_subtitle.is_some()
                    || m.full_window
                    || m.finish_link_url.is_some()
                    || m.layout.is_some()
                    || !m.control_styles.is_empty()
            })
            || section_descriptions.iter().any(Option::is_some)
        {
            Some(ManifestMui2Meta {
                bg_color: spec
                    .ui
                    .bg_color
                    .map(colorref_from_nsis_rgb)
                    .unwrap_or(0x00FF_FFFF),
                text_color: spec
                    .ui
                    .text_color
                    .map(colorref_from_nsis_rgb)
                    .unwrap_or(0x0000_0000),
                header_transparent: spec.ui.header_transparent_text,
                pages: page_metas,
                section_descriptions,
                window_size: spec
                    .ui
                    .window_size
                    .map(|s| (s.width.max(1) as u16, s.height.max(1) as u16)),
                resizable: spec.ui.resizable,
                color_scheme: UiColorScheme::from(spec.ui.color_scheme),
                backdrop: UiBackdrop::from(spec.ui.backdrop),
                corner_preference: UiCornerPreference::from(spec.ui.corner_preference),
                accent_color: spec.ui.accent_color,
                welcome_image_asset,
                header_image_asset,
            })
        } else {
            None
        },
    }
}

fn build_manifest_identity(spec: &InstallerSpec) -> Option<RsisAppIdentity> {
    let app_id = spec.id.clone().unwrap_or_default();
    let version = spec.version.clone().unwrap_or_default();
    let (authorized_spki_sha256, min_upgrade_version, allow_downgrade) =
        if let Some(ref upg) = spec.upgrade {
            let keys = upg
                .authorized_keys
                .iter()
                .filter_map(|k| normalize_sha256_hex(k))
                .collect();
            (keys, upg.min_upgrade_version.clone(), upg.allow_downgrade)
        } else {
            (Vec::new(), None, false)
        };
    let id = RsisAppIdentity {
        app_id,
        version,
        authorized_spki_sha256,
        min_upgrade_version,
        allow_downgrade,
    };
    if id.is_empty() {
        None
    } else {
        Some(id)
    }
}

// ============================================================================
// VM Module Builder & Typed AST Bytecode Emitter
// ============================================================================

struct VmBuilder<'a> {
    globals: &'a GlobalTable,
    planned: &'a PlannedManifestLanguages,
    const_pool: Vec<ConstValue>,
    const_index: HashMap<ConstValue, u32>,
    code_targets: Vec<CodeTarget>,
    functions: Vec<VmFunction>,
    lang_warnings: Vec<LangWarning>,
    warnings: Vec<String>,
}

impl<'a> VmBuilder<'a> {
    fn new(globals: &'a GlobalTable, planned: &'a PlannedManifestLanguages) -> Self {
        Self {
            globals,
            planned,
            const_pool: Vec::new(),
            const_index: HashMap::new(),
            code_targets: Vec::new(),
            functions: Vec::new(),
            lang_warnings: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn register_code_target(&mut self, func_id: u32) -> i64 {
        if let Some(pos) = self
            .code_targets
            .iter()
            .position(|ct| *ct == CodeTarget::Function(func_id))
        {
            return (pos + 1) as i64;
        }
        self.code_targets.push(CodeTarget::Function(func_id));
        self.code_targets.len() as i64
    }

    fn intern_const(&mut self, val: ConstValue) -> u32 {
        if let Some(&idx) = self.const_index.get(&val) {
            return idx;
        }
        let idx = self.const_pool.len() as u32;
        self.const_pool.push(val.clone());
        self.const_index.insert(val, idx);
        idx
    }

    fn reserve_function(&mut self, name: &str, param_count: u8) -> u32 {
        let id = self.functions.len() as u32;
        self.functions.push(VmFunction {
            name: name.to_string(),
            param_count,
            local_count: 0,
            flags: 0,
            code: Vec::new(),
        });
        id
    }

    fn parse_template(&self, raw: &str) -> StringTemplate {
        parse_template(raw, self.globals, self.planned)
    }

    fn into_module(self) -> VmModule {
        VmModule {
            const_pool: self.const_pool,
            code_targets: self.code_targets,
            functions: self.functions,
        }
    }
}

struct LoopContext {
    break_patches: Vec<usize>,
    continue_patches: Vec<usize>,
    try_depth: usize,
}

struct FnEmitter<'a, 'b> {
    vm: &'a mut VmBuilder<'b>,
    assets: &'a mut Vec<DatablockAsset>,
    fn_ids: &'a HashMap<String, u32>,
    base_dir: Option<&'a Path>,
    source_date_epoch: Option<i64>,
    is_uninstall: bool,
    emit_receipt: bool,
    extracted_bytes: u64,
    code: Vec<VmInstr>,
    locals: HashMap<String, u16>,
    next_local: u16,
    loops: Vec<LoopContext>,
    try_depth: usize,
}

impl<'a, 'b> FnEmitter<'a, 'b> {
    fn new(
        vm: &'a mut VmBuilder<'b>,
        assets: &'a mut Vec<DatablockAsset>,
        fn_ids: &'a HashMap<String, u32>,
        base_dir: Option<&'a Path>,
        source_date_epoch: Option<i64>,
        is_uninstall: bool,
        params: &[String],
    ) -> Self {
        let mut locals = HashMap::new();
        for (i, p) in params.iter().enumerate() {
            locals.insert(p.to_ascii_lowercase(), i as u16);
        }
        Self {
            vm,
            assets,
            fn_ids,
            base_dir,
            source_date_epoch,
            is_uninstall,
            emit_receipt: false,
            extracted_bytes: 0,
            code: Vec::new(),
            locals,
            next_local: params.len() as u16,
            loops: Vec::new(),
            try_depth: 0,
        }
    }

    fn with_receipt(mut self, emit_receipt: bool) -> Self {
        self.emit_receipt = emit_receipt;
        self
    }

    fn alloc_local(&mut self, name: Option<&str>) -> u16 {
        let slot = self.next_local;
        self.next_local = self.next_local.saturating_add(1);
        if let Some(n) = name {
            self.locals.insert(n.to_ascii_lowercase(), slot);
        }
        slot
    }

    fn add_asset(&mut self, asset: DatablockAsset) -> u32 {
        let id = self.assets.len() as u32;
        self.assets.push(asset);
        id
    }

    #[inline]
    fn emit(&mut self, instr: VmInstr) -> usize {
        let pc = self.code.len();
        self.code.push(instr);
        pc
    }

    fn emit_const_int(&mut self, v: i64) {
        let idx = self.vm.intern_const(ConstValue::Int(v));
        self.emit(VmInstr::PushConst(idx));
    }

    fn emit_const_str(&mut self, s: &str) {
        let idx = self.vm.intern_const(ConstValue::Str(s.to_string()));
        self.emit(VmInstr::PushConst(idx));
    }

    fn patch_jump(&mut self, pc: usize, target: usize) {
        let t = target as u32;
        match &mut self.code[pc] {
            VmInstr::Jump(dest)
            | VmInstr::JumpIfFalse(dest)
            | VmInstr::JumpIfTrue(dest)
            | VmInstr::TryPush(dest) => *dest = t,
            _ => unreachable!("attempted to patch non-jump instruction"),
        }
    }

    fn emit_load_var(&mut self, name: &str) -> Result<(), SpecError> {
        let clean = name.strip_prefix('$').unwrap_or(name);
        if let Some(&slot) = self.locals.get(&clean.to_ascii_lowercase()) {
            self.emit(VmInstr::LoadLocal(slot));
            return Ok(());
        }
        if let Some(kf) = KnownFolderId::from_nsis_name(clean) {
            self.emit(VmInstr::LoadKnownFolder(kf));
            return Ok(());
        }
        if let Some(slot) = self.vm.globals.lookup(clean) {
            if let Some(bid) = global_slot_to_builtin_id(slot) {
                self.emit(VmInstr::LoadBuiltin(bid));
            } else {
                self.emit(VmInstr::LoadGlobal(slot));
            }
            return Ok(());
        }
        Err(SpecError::Lower(format!("undeclared variable '{name}'")))
    }

    fn emit_store_var(&mut self, name: &str) -> Result<(), SpecError> {
        let clean = name.strip_prefix('$').unwrap_or(name);
        if let Some(&slot) = self.locals.get(&clean.to_ascii_lowercase()) {
            self.emit(VmInstr::StoreLocal(slot));
            return Ok(());
        }
        if let Some(slot) = self.vm.globals.lookup(clean) {
            if let Some(bid) = global_slot_to_builtin_id(slot) {
                self.emit(VmInstr::StoreBuiltin(bid));
            } else {
                self.emit(VmInstr::StoreGlobal(slot));
            }
            return Ok(());
        }
        // Implicitly allocate local when assigning an undeclared temporary variable
        let slot = self.alloc_local(Some(clean));
        self.emit(VmInstr::StoreLocal(slot));
        Ok(())
    }

    fn emit_template_str(&mut self, raw: &str) {
        let tpl = self.vm.parse_template(raw);
        if tpl.0.is_empty() {
            self.emit_const_str("");
            return;
        }
        if tpl.0.len() == 1 {
            if let TemplatePart::Literal(ref s) = tpl.0[0] {
                self.emit_const_str(s);
                return;
            }
        }
        let mut count = 0u16;
        for part in tpl.0 {
            match part {
                TemplatePart::Literal(s) => self.emit_const_str(&s),
                TemplatePart::Global(slot) => {
                    if let Some(bid) = global_slot_to_builtin_id(slot) {
                        self.emit(VmInstr::LoadBuiltin(bid));
                    } else {
                        self.emit(VmInstr::LoadGlobal(slot));
                    }
                    self.emit(VmInstr::ToStr);
                }
                TemplatePart::KnownFolder(kf) => {
                    self.emit(VmInstr::LoadKnownFolder(kf));
                }
                TemplatePart::LangStr(slot) => {
                    self.emit_const_int(slot as i64);
                    self.emit(VmInstr::HostCall(HostOp::ResolveLangStr, 1));
                }
            }
            count = count.saturating_add(1);
        }
        if count > 1 {
            self.emit(VmInstr::StrConcat(count));
        }
    }

    fn emit_expr(&mut self, expr: &Expr) -> Result<(), SpecError> {
        match expr {
            Expr::Null => {
                self.emit(VmInstr::PushNull);
            }
            Expr::Bool { value } => {
                self.emit(VmInstr::PushBool(u8::from(*value)));
            }
            Expr::Int { value } => {
                self.emit_const_int(*value);
            }
            Expr::Str { value } => {
                self.emit_const_str(value);
            }
            Expr::Template { value } => {
                self.emit_template_str(value);
            }
            Expr::Var { name } => {
                self.emit_load_var(name)?;
            }
            Expr::Builtin { id } => {
                self.emit(VmInstr::LoadBuiltin(id.to_vm()));
            }
            Expr::KnownFolder { id } => {
                self.emit(VmInstr::LoadKnownFolder((*id).into()));
            }
            Expr::LangStr { name } => {
                if let Some(slot) = self.vm.planned.slot_index(name) {
                    self.emit_const_int(slot as i64);
                    self.emit(VmInstr::HostCall(HostOp::ResolveLangStr, 1));
                } else {
                    self.vm
                        .lang_warnings
                        .push(LangWarning::UndefinedLangString { name: name.clone() });
                    self.emit_const_str("");
                }
            }
            Expr::List { items } => {
                for item in items {
                    self.emit_expr(item)?;
                }
                let count = u16::try_from(items.len())
                    .map_err(|_| SpecError::Lower("list literal exceeds u16::MAX items".into()))?;
                self.emit(VmInstr::NewList(count));
            }
            Expr::Map { entries } => {
                for (k, v) in entries {
                    self.emit_const_str(k);
                    self.emit_expr(v)?;
                }
                let count = u16::try_from(entries.len())
                    .map_err(|_| SpecError::Lower("map literal exceeds u16::MAX entries".into()))?;
                self.emit(VmInstr::NewMap(count));
            }
            Expr::Unary { op, expr } => {
                self.emit_expr(expr)?;
                match op {
                    UnaryOp::Neg => {
                        self.emit(VmInstr::Neg);
                    }
                    UnaryOp::Not => {
                        self.emit(VmInstr::Not);
                    }
                    UnaryOp::BitNot => {
                        self.emit(VmInstr::BitOp(BIT_NOT));
                    }
                    UnaryOp::ToInt => {
                        self.emit(VmInstr::ToInt(rsis_core::common::IntWidth::Bits64));
                    }
                    UnaryOp::ToStr => {
                        self.emit(VmInstr::ToStr);
                    }
                }
            }
            Expr::Binary { op, lhs, rhs } => match op {
                BinaryOp::And => {
                    self.emit_expr(lhs)?;
                    self.emit(VmInstr::Dup);
                    let jmp_false = self.emit(VmInstr::JumpIfFalse(0));
                    self.emit(VmInstr::Pop);
                    self.emit_expr(rhs)?;
                    let end = self.code.len();
                    self.patch_jump(jmp_false, end);
                }
                BinaryOp::Or => {
                    self.emit_expr(lhs)?;
                    self.emit(VmInstr::Dup);
                    let jmp_true = self.emit(VmInstr::JumpIfTrue(0));
                    self.emit(VmInstr::Pop);
                    self.emit_expr(rhs)?;
                    let end = self.code.len();
                    self.patch_jump(jmp_true, end);
                }
                BinaryOp::Concat => {
                    self.emit_expr(lhs)?;
                    self.emit(VmInstr::ToStr);
                    self.emit_expr(rhs)?;
                    self.emit(VmInstr::ToStr);
                    self.emit(VmInstr::StrConcat(2));
                }
                _ => {
                    self.emit_expr(lhs)?;
                    self.emit_expr(rhs)?;
                    let instr = match op {
                        BinaryOp::Add => VmInstr::Add,
                        BinaryOp::Sub => VmInstr::Sub,
                        BinaryOp::Mul => VmInstr::Mul,
                        BinaryOp::Div => VmInstr::Div,
                        BinaryOp::Mod => VmInstr::Mod,
                        BinaryOp::BitAnd => VmInstr::BitOp(BIT_AND),
                        BinaryOp::BitOr => VmInstr::BitOp(BIT_OR),
                        BinaryOp::BitXor => VmInstr::BitOp(BIT_XOR),
                        BinaryOp::Shl => VmInstr::BitOp(BIT_SHL),
                        BinaryOp::Sar => VmInstr::BitOp(BIT_SAR),
                        BinaryOp::Shr => VmInstr::BitOp(BIT_SHR),
                        BinaryOp::Eq => VmInstr::Cmp(CMP_EQ),
                        BinaryOp::Ne => VmInstr::Cmp(CMP_NE),
                        BinaryOp::Lt => VmInstr::Cmp(CMP_LT),
                        BinaryOp::Le => VmInstr::Cmp(CMP_LE),
                        BinaryOp::Gt => VmInstr::Cmp(CMP_GT),
                        BinaryOp::Ge => VmInstr::Cmp(CMP_GE),
                        BinaryOp::StrEq => VmInstr::Cmp(CMP_STREQ),
                        BinaryOp::StrNe => VmInstr::Cmp(CMP_STRNE),
                        BinaryOp::StrEqCi => VmInstr::Cmp(CMP_STREQ_CI),
                        BinaryOp::StrNeCi => VmInstr::Cmp(CMP_STRNE_CI),
                        BinaryOp::And | BinaryOp::Or | BinaryOp::Concat => unreachable!(),
                    };
                    self.emit(instr);
                }
            },
            Expr::Index { target, index } => {
                self.emit_expr(target)?;
                self.emit_expr(index)?;
                self.emit(VmInstr::GetIndex);
            }
            Expr::Call { func, args } => {
                let &fid = self
                    .fn_ids
                    .get(&func.to_ascii_lowercase())
                    .ok_or_else(|| SpecError::Lower(format!("call to undefined function '{func}'")))?;
                for arg in args {
                    self.emit_expr(arg)?;
                }
                let argc = u8::try_from(args.len())
                    .map_err(|_| SpecError::Lower("function call exceeds 255 arguments".into()))?;
                self.emit(VmInstr::Call(fid, argc));
            }
            Expr::StrOp { op, args } => {
                for arg in args {
                    self.emit_expr(arg)?;
                }
                self.emit(VmInstr::StrOp(op.to_vm_op()));
            }
            Expr::ListOp { op, args } => {
                for arg in args {
                    self.emit_expr(arg)?;
                }
                self.emit(VmInstr::ListOp(op.to_vm_op()));
            }
            Expr::FileExists { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::FileExists, 1));
            }
            Expr::DirExists { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::DirExists, 1));
            }
            Expr::GetFileSize { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::GetFileSize, 1));
            }
            Expr::GetFullPath { path, short_name } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(u8::from(*short_name)));
                self.emit(VmInstr::HostCall(HostOp::GetFullPathName, 2));
            }
            Expr::ReadTextFile { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::ReadTextFile, 1));
            }
            Expr::ReadDir { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::ReadDir, 1));
            }
            Expr::GetEnv { name } => {
                self.emit_expr(name)?;
                self.emit(VmInstr::HostCall(HostOp::GetEnv, 1));
            }
            Expr::ExpandEnv { input } => {
                self.emit_expr(input)?;
                self.emit(VmInstr::HostCall(HostOp::ExpandEnv, 1));
            }
            Expr::RegRead {
                root,
                subkey,
                name,
                as_dword,
            } => {
                self.emit_const_int(RegRoot::from(*root).to_u8() as i64);
                self.emit_expr(subkey)?;
                self.emit_expr(name)?;
                self.emit(VmInstr::PushBool(u8::from(*as_dword)));
                self.emit(VmInstr::HostCall(HostOp::RegRead, 4));
            }
            Expr::IniRead { file, section, key } => {
                self.emit_expr(file)?;
                self.emit_expr(section)?;
                self.emit_expr(key)?;
                self.emit(VmInstr::HostCall(HostOp::IniRead, 3));
            }
            Expr::IsAdmin => {
                self.emit(VmInstr::HostCall(HostOp::IsAdmin, 0));
            }
            Expr::IsWow64 => {
                self.emit(VmInstr::HostCall(HostOp::IsWow64, 0));
            }
            Expr::GetWinVer { field } => {
                self.emit_const_int(field.to_id());
                self.emit(VmInstr::HostCall(HostOp::GetWinVer, 1));
            }
            Expr::GetOsVersion => {
                self.emit(VmInstr::HostCall(HostOp::GetOsVersion, 0));
            }
            Expr::VerifySignature {
                path,
                match_self,
                spki_sha256,
                thumbprints,
                require_timestamp,
            } => {
                let pinning_modes = usize::from(*match_self)
                    + usize::from(!spki_sha256.is_empty())
                    + usize::from(!thumbprints.is_empty());
                if pinning_modes > 1 {
                    return Err(SpecError::Lower(
                        "verifySignature options matchSelf, spkiSha256, and thumbprints are mutually exclusive"
                            .into(),
                    ));
                }
                self.emit_expr(path)?;
                let mut mode = if *match_self {
                    VERIFY_SIG_SAME_PUBLISHER
                } else if !spki_sha256.is_empty() {
                    VERIFY_SIG_SPKI_LIST
                } else if !thumbprints.is_empty() {
                    VERIFY_SIG_CERT_THUMBPRINTS
                } else {
                    VERIFY_SIG_TRUSTED
                };
                if *require_timestamp {
                    mode |= VERIFY_SIG_FLAG_REQUIRE_TIMESTAMP;
                }
                self.emit_const_int(mode);
                let keys = if !spki_sha256.is_empty() {
                    spki_sha256
                } else {
                    thumbprints
                };
                for k in keys {
                    self.emit_expr(k)?;
                }
                let key_count = u16::try_from(keys.len()).map_err(|_| {
                    SpecError::Lower("verifySignature key list exceeds u16::MAX entries".into())
                })?;
                self.emit(VmInstr::NewList(key_count));
                self.emit(VmInstr::HostCall(HostOp::VerifySignature, 3));
            }
            Expr::GetSignerPublicKeyHash { path } => {
                self.emit_expr(path)?;
                self.emit_const_int(VERIFY_SIG_GET_SPKI);
                self.emit(VmInstr::HostCall(HostOp::VerifySignature, 2));
            }
            Expr::GetSignerThumbprint { path } => {
                self.emit_expr(path)?;
                self.emit_const_int(VERIFY_SIG_GET_THUMBPRINT);
                self.emit(VmInstr::HostCall(HostOp::VerifySignature, 2));
            }
            Expr::GetInstallerIdentity { path } => {
                self.emit_expr(path)?;
                self.emit_const_int(VERIFY_SIG_GET_IDENTITY);
                self.emit(VmInstr::HostCall(HostOp::VerifySignature, 2));
            }
            Expr::ProcessRunning { name } => {
                self.emit_expr(name)?;
                self.emit(VmInstr::HostCall(HostOp::ProcessCheck, 1));
            }
            Expr::UiGetControl { id } => {
                self.emit_expr(id)?;
                self.emit(VmInstr::HostCall(HostOp::UiGetControl, 1));
            }
            Expr::UiControlState {
                target,
                action,
                args,
            } => {
                self.emit_expr(target)?;
                self.emit_const_int(*action as i64);
                for a in args {
                    self.emit_expr(a)?;
                }
                let argc = u8::try_from(2 + args.len()).map_err(|_| {
                    SpecError::Lower(format!(
                        "uiControlState exceeds maximum {} args (got {})",
                        u8::MAX - 2,
                        args.len()
                    ))
                })?;
                self.emit(VmInstr::HostCall(HostOp::UiControlState, argc));
            }
            Expr::UiSendMessage {
                target,
                msg,
                w_param,
                l_param,
            } => {
                self.emit_expr(target)?;
                self.emit_expr(msg)?;
                self.emit_expr(w_param)?;
                self.emit_expr(l_param)?;
                self.emit(VmInstr::HostCall(HostOp::UiSendMessage, 4));
            }
        }
        Ok(())
    }

    fn emit_stmts(&mut self, stmts: &[Stmt]) -> Result<(), SpecError> {
        for stmt in stmts {
            self.emit_stmt(stmt)?;
        }
        Ok(())
    }

    fn emit_stmt(&mut self, stmt: &Stmt) -> Result<(), SpecError> {
        match stmt {
            Stmt::Let { name, value } => {
                self.emit_expr(value)?;
                let slot = self.alloc_local(Some(name));
                self.emit(VmInstr::StoreLocal(slot));
            }
            Stmt::Set { name, value } => {
                self.emit_expr(value)?;
                self.emit_store_var(name)?;
            }
            Stmt::Expr { expr } => {
                self.emit_expr(expr)?;
                self.emit(VmInstr::Pop);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.emit_expr(cond)?;
                let jmp_else = self.emit(VmInstr::JumpIfFalse(0));
                self.emit_stmts(then_body)?;
                if else_body.is_empty() {
                    let end = self.code.len();
                    self.patch_jump(jmp_else, end);
                } else {
                    let jmp_end = self.emit(VmInstr::Jump(0));
                    let else_pc = self.code.len();
                    self.patch_jump(jmp_else, else_pc);
                    self.emit_stmts(else_body)?;
                    let end = self.code.len();
                    self.patch_jump(jmp_end, end);
                }
            }
            Stmt::ForEach {
                item_var,
                iterable,
                body,
            } => {
                let list_slot = self.alloc_local(None);
                let len_slot = self.alloc_local(None);
                let idx_slot = self.alloc_local(None);
                let item_slot = self.alloc_local(Some(item_var));

                self.emit_expr(iterable)?;
                self.emit(VmInstr::Dup);
                self.emit(VmInstr::StoreLocal(list_slot));
                self.emit(VmInstr::ListOp(LIST_LEN));
                self.emit(VmInstr::StoreLocal(len_slot));
                self.emit_const_int(0);
                self.emit(VmInstr::StoreLocal(idx_slot));

                let head_pc = self.code.len();
                self.emit(VmInstr::LoadLocal(idx_slot));
                self.emit(VmInstr::LoadLocal(len_slot));
                self.emit(VmInstr::Cmp(CMP_LT));
                let exit_jmp = self.emit(VmInstr::JumpIfFalse(0));

                self.emit(VmInstr::LoadLocal(list_slot));
                self.emit(VmInstr::LoadLocal(idx_slot));
                self.emit(VmInstr::GetIndex);
                self.emit(VmInstr::StoreLocal(item_slot));

                let try_depth = self.try_depth;
                self.loops.push(LoopContext {
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                    try_depth,
                });
                self.emit_stmts(body)?;
                let ctx = self.loops.pop().unwrap();

                let cont_pc = self.code.len();
                for p in ctx.continue_patches {
                    self.patch_jump(p, cont_pc);
                }
                self.emit(VmInstr::LoadLocal(idx_slot));
                self.emit_const_int(1);
                self.emit(VmInstr::Add);
                self.emit(VmInstr::StoreLocal(idx_slot));
                self.emit(VmInstr::Jump(head_pc as u32));

                let end_pc = self.code.len();
                self.patch_jump(exit_jmp, end_pc);
                for p in ctx.break_patches {
                    self.patch_jump(p, end_pc);
                }
            }
            Stmt::While { cond, body } => {
                let head_pc = self.code.len();
                self.emit_expr(cond)?;
                let exit_jmp = self.emit(VmInstr::JumpIfFalse(0));

                let try_depth = self.try_depth;
                self.loops.push(LoopContext {
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                    try_depth,
                });
                self.emit_stmts(body)?;
                let ctx = self.loops.pop().unwrap();

                for p in ctx.continue_patches {
                    self.patch_jump(p, head_pc);
                }
                self.emit(VmInstr::Jump(head_pc as u32));

                let end_pc = self.code.len();
                self.patch_jump(exit_jmp, end_pc);
                for p in ctx.break_patches {
                    self.patch_jump(p, end_pc);
                }
            }
            Stmt::Break => {
                let target_try_depth = self
                    .loops
                    .last()
                    .ok_or_else(|| SpecError::Lower("break outside of loop".into()))?
                    .try_depth;
                for _ in target_try_depth..self.try_depth {
                    self.emit(VmInstr::TryPop);
                }
                let pc = self.emit(VmInstr::Jump(0));
                self.loops.last_mut().unwrap().break_patches.push(pc);
            }
            Stmt::Continue => {
                let target_try_depth = self
                    .loops
                    .last()
                    .ok_or_else(|| SpecError::Lower("continue outside of loop".into()))?
                    .try_depth;
                for _ in target_try_depth..self.try_depth {
                    self.emit(VmInstr::TryPop);
                }
                let pc = self.emit(VmInstr::Jump(0));
                self.loops.last_mut().unwrap().continue_patches.push(pc);
            }
            Stmt::Try {
                try_body,
                catch_var,
                catch_body,
            } => {
                let try_push = self.emit(VmInstr::TryPush(0));
                self.try_depth += 1;
                let res = self.emit_stmts(try_body);
                self.try_depth -= 1;
                res?;
                self.emit(VmInstr::TryPop);
                let jmp_end = self.emit(VmInstr::Jump(0));

                let catch_pc = self.code.len();
                self.patch_jump(try_push, catch_pc);
                // Thrown exception value is pushed onto stack by VM upon entering catch handler.
                if let Some(ref var_name) = catch_var {
                    let slot = self.alloc_local(Some(var_name));
                    self.emit(VmInstr::StoreLocal(slot));
                } else {
                    self.emit(VmInstr::Pop);
                }
                self.emit_stmts(catch_body)?;

                let end_pc = self.code.len();
                self.patch_jump(jmp_end, end_pc);
            }
            Stmt::Throw { value } => {
                self.emit_expr(value)?;
                self.emit(VmInstr::Throw);
            }
            Stmt::Return { value } => {
                match value {
                    Some(expr) => self.emit_expr(expr)?,
                    None => {
                        self.emit(VmInstr::PushNull);
                    }
                }
                for _ in 0..self.try_depth {
                    self.emit(VmInstr::TryPop);
                }
                self.emit(VmInstr::Return);
            }
            Stmt::SetOutDir { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(1));
                self.emit(VmInstr::PushBool(0));
                self.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::CreateDir { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(0));
                self.emit(VmInstr::PushBool(0));
                self.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::ExtractFile {
                source,
                dest,
                overwrite,
                reserve,
                no_compress,
            } => {
                let host = resolve_host_path(Path::new(source), self.base_dir);
                let meta = std::fs::metadata(&host).map_err(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        SpecError::MissingFile {
                            kind: "extractFile source",
                            path: host.clone(),
                        }
                    } else {
                        SpecError::io(
                            format!("reading metadata for extractFile source '{}'", host.display()),
                            err,
                        )
                    }
                })?;
                if !meta.is_file() {
                    return Err(SpecError::Lower(format!(
                        "extractFile source '{}' is not a regular file",
                        host.display()
                    )));
                }
                let ts = resolve_file_timestamp(&host, self.source_date_epoch);
                let mut a = DatablockAsset::from_path(&host);
                a.reserve = *reserve;
                a.no_compress = *no_compress;
                if *no_compress {
                    a.compress_mode = Some(CompressMode::Off);
                }
                a.for_uninstaller = self.is_uninstall;
                a.timestamp = ts;
                a.file_size = Some(meta.len());
                self.extracted_bytes = self.extracted_bytes.saturating_add(meta.len());
                let asset_id = self.add_asset(a);
                let (ft_low, ft_high) = ts.map_or((0i64, 0i64), |t| (t.low as i64, t.high as i64));

                if let Expr::Str { value: raw_dest } | Expr::Template { value: raw_dest } = dest {
                    let norm_dest = normalize_win_dest_path(raw_dest);
                    emit_ensure_parent_dir(self, &norm_dest);
                }

                // Imperative `Stmt::ExtractFile` records extracted paths dynamically into the
                // runtime install receipt (when enabled) rather than unconditionally deleting
                // potentially conditional/looped files via static `autoUninstall`.
                if self.emit_receipt && !self.is_uninstall {
                    let dest_slot = self.alloc_local(None);
                    self.emit_expr(dest)?;
                    self.emit(VmInstr::StoreLocal(dest_slot));

                    self.emit_const_int(asset_id as i64);
                    self.emit(VmInstr::LoadLocal(dest_slot));
                    self.emit_const_int(OverwriteMode::from(*overwrite).to_u8() as i64);
                    self.emit(VmInstr::PushBool(1));
                    self.emit_const_int(ft_low);
                    self.emit_const_int(ft_high);
                    self.emit(VmInstr::HostCall(HostOp::ExtractAsset, 6));
                    self.emit(VmInstr::Pop);

                    self.emit_const_int(RECEIPT_REC_FILE);
                    self.emit(VmInstr::LoadLocal(dest_slot));
                    self.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 2));
                    self.emit(VmInstr::Pop);
                } else {
                    self.emit_const_int(asset_id as i64);
                    self.emit_expr(dest)?;
                    self.emit_const_int(OverwriteMode::from(*overwrite).to_u8() as i64);
                    self.emit(VmInstr::PushBool(1));
                    self.emit_const_int(ft_low);
                    self.emit_const_int(ft_high);
                    self.emit(VmInstr::HostCall(HostOp::ExtractAsset, 6));
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::DeleteFile { path, reboot_ok } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(u8::from(*reboot_ok)));
                self.emit(VmInstr::HostCall(HostOp::DeleteFile, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::RmDir {
                path,
                recursive,
                reboot_ok,
            } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::PushBool(u8::from(*recursive)));
                self.emit(VmInstr::PushBool(u8::from(*reboot_ok)));
                self.emit(VmInstr::HostCall(HostOp::RmDir, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::Rename {
                source,
                dest,
                reboot_ok,
            } => {
                self.emit_expr(source)?;
                self.emit_expr(dest)?;
                self.emit(VmInstr::PushBool(u8::from(*reboot_ok)));
                self.emit(VmInstr::HostCall(HostOp::Rename, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::CopyFiles {
                source,
                dest,
                silent,
                files_only,
            } => {
                self.emit_expr(source)?;
                self.emit_expr(dest)?;
                self.emit(VmInstr::PushBool(u8::from(*silent)));
                self.emit(VmInstr::PushBool(u8::from(*files_only)));
                self.emit(VmInstr::HostCall(HostOp::CopyFiles, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::SetFileAttributes { path, attributes } => {
                self.emit_expr(path)?;
                self.emit_const_int(*attributes as i64);
                self.emit(VmInstr::HostCall(HostOp::SetFileAttributes, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::WriteTextFile { path, content } => {
                self.emit_expr(path)?;
                self.emit_expr(content)?;
                self.emit(VmInstr::HostCall(HostOp::WriteTextFile, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::RegWrite {
                root,
                subkey,
                name,
                kind,
                value,
            } => {
                self.emit_const_int(RegRoot::from(*root).to_u8() as i64);
                self.emit_expr(subkey)?;
                self.emit_expr(name)?;
                self.emit_const_int(RegValueKind::from(*kind).to_u8() as i64);
                self.emit_expr(value)?;
                self.emit(VmInstr::HostCall(HostOp::RegWrite, 5));
                self.emit(VmInstr::Pop);
            }
            Stmt::RegDeleteValue { root, subkey, name } => {
                self.emit_const_int(RegRoot::from(*root).to_u8() as i64);
                self.emit_expr(subkey)?;
                self.emit_expr(name)?;
                self.emit_const_int(0);
                self.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::RegDeleteKey {
                root,
                subkey,
                only_if_empty,
            } => {
                self.emit_const_int(RegRoot::from(*root).to_u8() as i64);
                self.emit_expr(subkey)?;
                self.emit(VmInstr::PushNull);
                self.emit_const_int(if *only_if_empty { 3 } else { 0 });
                self.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::IniWrite {
                file,
                section,
                key,
                value,
            } => {
                self.emit_expr(file)?;
                self.emit_expr(section)?;
                self.emit_expr(key)?;
                self.emit_expr(value)?;
                self.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::IniDeleteKey { file, section, key } => {
                self.emit_expr(file)?;
                self.emit_expr(section)?;
                self.emit_expr(key)?;
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::IniDeleteSection { file, section } => {
                self.emit_expr(file)?;
                self.emit_expr(section)?;
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::IniFlush { file } => {
                self.emit_expr(file)?;
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::PushNull);
                self.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::CreateShortcut { shortcut } => {
                let mut dummy = AutoUninstallInventory::default();
                emit_shortcut_entry(self, shortcut, &mut dummy, true, false);
            }
            Stmt::EnvSet { scope, name, value } => {
                self.emit_const_int(scope.to_id());
                self.emit_expr(name)?;
                self.emit_expr(value)?;
                self.emit_const_int(0);
                self.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::EnvDelete { scope, name } => {
                self.emit_const_int(scope.to_id());
                self.emit_expr(name)?;
                self.emit(VmInstr::PushNull);
                self.emit_const_int(4);
                self.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::EnvPathAdd {
                scope,
                dir,
                prepend,
            } => {
                self.emit_const_int(scope.to_id());
                self.emit_const_str("PATH");
                self.emit_expr(dir)?;
                self.emit_const_int(if *prepend { 2 } else { 1 });
                self.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::EnvPathRemove { scope, dir } => {
                self.emit_const_int(scope.to_id());
                self.emit_const_str("PATH");
                self.emit_expr(dir)?;
                self.emit_const_int(3);
                self.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::Exec {
                command,
                wait,
                exit_code_var,
            } => {
                self.emit_expr(command)?;
                self.emit(VmInstr::PushBool(u8::from(*wait)));
                self.emit(VmInstr::HostCall(HostOp::Exec, 2));
                if let Some(ref var) = exit_code_var {
                    self.emit_store_var(var)?;
                } else {
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::ShellExec {
                verb,
                file,
                params,
                show_cmd,
                wait,
            } => {
                self.emit_expr(verb)?;
                self.emit_expr(file)?;
                match params {
                    Some(p) => self.emit_expr(p)?,
                    None => self.emit_const_str(""),
                }
                self.emit_const_int(ShowWindowCmd::from(*show_cmd).to_i32() as i64);
                self.emit(VmInstr::PushBool(u8::from(*wait)));
                self.emit_const_int(0); // see_mask_flags
                self.emit(VmInstr::PushBool(0)); // allow_error_ui
                self.emit(VmInstr::HostCall(HostOp::ShellExec, 7));
                self.emit(VmInstr::Pop);
            }
            Stmt::ProcessKill { name } => {
                self.emit_expr(name)?;
                self.emit(VmInstr::HostCall(HostOp::ProcessKill, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::RegDll { path, unregister } => {
                self.emit_expr(path)?;
                self.emit_const_str(if *unregister {
                    "DllUnregisterServer"
                } else {
                    "DllRegisterServer"
                });
                self.emit_const_int(i64::from(*unregister));
                self.emit(VmInstr::PushBool(0));
                self.emit(VmInstr::PushBool(0));
                self.emit(VmInstr::HostCall(HostOp::DllRegister, 5));
                self.emit(VmInstr::Pop);
            }
            Stmt::Sleep { ms } => {
                self.emit_expr(ms)?;
                self.emit(VmInstr::ToInt(rsis_core::common::IntWidth::Bits32));
                self.emit(VmInstr::HostCall(HostOp::Sleep, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::DetailPrint { text } => {
                self.emit_expr(text)?;
                self.emit_const_int(-1);
                self.emit(VmInstr::HostCall(HostOp::DetailPrint, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::MessageBox {
                flags,
                text,
                silent_default,
                result_var,
            } => {
                let packed_flags = match silent_default {
                    Some(sd) if *sd > 0 => (*flags & 0x001F_FFFF) | (((*sd as u32) & 0x7FF) << 21),
                    _ => *flags,
                };
                self.emit_const_int(packed_flags as i64);
                self.emit_expr(text)?;
                self.emit_const_int(silent_default.unwrap_or(0) as i64);
                self.emit(VmInstr::HostCall(HostOp::MessageBox, 3));
                if let Some(ref var) = result_var {
                    self.emit_store_var(var)?;
                } else {
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::UiSetControl { id, value } => {
                self.emit_expr(id)?;
                self.emit_expr(value)?;
                self.emit(VmInstr::HostCall(HostOp::UiSetControl, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiSetNextEnabled { enabled } => {
                self.emit_expr(enabled)?;
                self.emit(VmInstr::HostCall(HostOp::UiSetNextEnabled, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiSetHeader { title, subtitle } => {
                self.emit_expr(title)?;
                self.emit_expr(subtitle)?;
                self.emit(VmInstr::HostCall(HostOp::UiSetHeader, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiControlState {
                target,
                action,
                args,
                result_var,
            } => {
                self.emit_expr(target)?;
                self.emit_const_int(*action as i64);
                for a in args {
                    self.emit_expr(a)?;
                }
                let argc = u8::try_from(2 + args.len()).map_err(|_| {
                    SpecError::Lower(format!(
                        "uiControlState exceeds maximum {} args (got {})",
                        u8::MAX - 2,
                        args.len()
                    ))
                })?;
                self.emit(VmInstr::HostCall(HostOp::UiControlState, argc));
                if let Some(ref var) = result_var {
                    self.emit_store_var(var)?;
                } else {
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::UiWizardButton {
                which,
                action,
                value,
            } => {
                self.emit_const_int(*which as i64);
                self.emit_const_int(*action as i64);
                self.emit_expr(value)?;
                self.emit(VmInstr::HostCall(HostOp::UiWizardButton, 3));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiCanvas { target, op, args } => {
                self.emit_expr(target)?;
                self.emit_const_int(*op as i64);
                for a in args {
                    self.emit_expr(a)?;
                }
                let argc = u8::try_from(2 + args.len()).map_err(|_| {
                    SpecError::Lower(format!(
                        "uiCanvas exceeds maximum {} args (got {})",
                        u8::MAX - 2,
                        args.len()
                    ))
                })?;
                self.emit(VmInstr::HostCall(HostOp::UiCanvas, argc));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiSetTheme {
                color_scheme,
                backdrop,
                corner,
                accent_color,
            } => {
                self.emit_expr(color_scheme)?;
                self.emit_expr(backdrop)?;
                self.emit_expr(corner)?;
                self.emit_expr(accent_color)?;
                self.emit(VmInstr::HostCall(HostOp::UiSetTheme, 4));
                self.emit(VmInstr::Pop);
            }
            Stmt::UiSendMessage {
                target,
                msg,
                w_param,
                l_param,
                result_var,
            } => {
                self.emit_expr(target)?;
                self.emit_expr(msg)?;
                self.emit_expr(w_param)?;
                self.emit_expr(l_param)?;
                self.emit(VmInstr::HostCall(HostOp::UiSendMessage, 4));
                if let Some(ref var) = result_var {
                    self.emit_store_var(var)?;
                } else {
                    self.emit(VmInstr::Pop);
                }
            }
            Stmt::UiRunAsync {
                task_func,
                on_done_func,
            } => {
                let task_fid = self
                    .fn_ids
                    .get(&task_func.to_ascii_lowercase())
                    .copied()
                    .ok_or_else(|| {
                        SpecError::validation(
                            "ui.runBackground",
                            format!("unknown background task function '{task_func}'"),
                        )
                    })?;
                let done_fid = match on_done_func {
                    Some(name) => self
                        .fn_ids
                        .get(&name.to_ascii_lowercase())
                        .copied()
                        .map(|id| id as i64)
                        .ok_or_else(|| {
                            SpecError::validation(
                                "ui.runBackground",
                                format!("unknown onDone callback function '{name}'"),
                            )
                        })?,
                    None => -1,
                };
                self.emit_const_int(task_fid as i64);
                self.emit_const_int(done_fid);
                self.emit(VmInstr::HostCall(HostOp::UiRunAsync, 2));
                self.emit(VmInstr::Pop);
            }
            Stmt::SetBrandingText { text } => {
                self.emit_expr(text)?;
                self.emit(VmInstr::HostCall(HostOp::SetBrandingText, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::SetWindowTitle { title } => {
                self.emit_expr(title)?;
                self.emit(VmInstr::HostCall(HostOp::SetWindowTitle, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::NsDialog {
                dialog_op,
                args,
                result_var,
            } => {
                let op = NsDialogOp::from(*dialog_op);
                let cb_arg_idx: Option<usize> = match op {
                    NsDialogOp::OnClick | NsDialogOp::OnChange | NsDialogOp::OnNotify => Some(1),
                    NsDialogOp::OnBack | NsDialogOp::CreateTimer | NsDialogOp::KillTimer => Some(0),
                    _ => None,
                };
                for (i, arg) in args.iter().enumerate().rev() {
                    if cb_arg_idx == Some(i) {
                        if let Expr::Str { value: fn_name } | Expr::Template { value: fn_name } =
                            arg
                        {
                            if let Some(&fid) = self.fn_ids.get(&fn_name.to_ascii_lowercase()) {
                                let target_id = self.vm.register_code_target(fid);
                                self.emit_const_int(target_id);
                                self.emit(VmInstr::NsisPush);
                                continue;
                            }
                        }
                    }
                    self.emit_expr(arg)?;
                    self.emit(VmInstr::NsisPush);
                }
                self.emit(VmInstr::HostCall(HostOp::NsDialogs(op), 0));
                self.emit(VmInstr::Pop);
                if let Some(ref var) = result_var {
                    self.emit(VmInstr::NsisPop);
                    self.emit_store_var(var)?;
                }
            }
            Stmt::StartMenu {
                menu_op,
                args,
                result_var,
            } => {
                for arg in args.iter().rev() {
                    self.emit_expr(arg)?;
                    self.emit(VmInstr::NsisPush);
                }
                self.emit(VmInstr::HostCall(
                    HostOp::StartMenu(StartMenuOp::from(*menu_op)),
                    0,
                ));
                self.emit(VmInstr::Pop);
                if let Some(ref var) = result_var {
                    self.emit(VmInstr::NsisPop);
                    self.emit_store_var(var)?;
                }
            }
            Stmt::LangDialog { args, result_var } => {
                for arg in args.iter().rev() {
                    self.emit_expr(arg)?;
                    self.emit(VmInstr::NsisPush);
                }
                self.emit(VmInstr::HostCall(HostOp::LangDllDialog, 0));
                self.emit(VmInstr::Pop);
                if let Some(ref var) = result_var {
                    self.emit(VmInstr::NsisPop);
                    self.emit_store_var(var)?;
                }
            }
            Stmt::UserInfo {
                info_op,
                result_var,
            } => {
                self.emit(VmInstr::HostCall(
                    HostOp::UserInfo(UserInfoOp::from(*info_op)),
                    0,
                ));
                self.emit(VmInstr::Pop);
                if let Some(ref var) = result_var {
                    self.emit(VmInstr::NsisPop);
                    self.emit_store_var(var)?;
                }
            }
            Stmt::Abort { message } => {
                match message {
                    Some(m) => self.emit_expr(m)?,
                    None => {
                        self.emit(VmInstr::PushNull);
                    }
                }
                self.emit(VmInstr::HostCall(HostOp::Abort, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::Quit => {
                self.emit(VmInstr::HostCall(HostOp::Quit, 0));
                self.emit(VmInstr::Pop);
            }
            Stmt::Reboot => {
                self.emit(VmInstr::HostCall(HostOp::Reboot, 0));
                self.emit(VmInstr::Pop);
                self.emit(VmInstr::HostCall(HostOp::Quit, 0));
                self.emit(VmInstr::Pop);
            }
            Stmt::WriteUninstaller { path } => {
                self.emit_expr(path)?;
                self.emit(VmInstr::HostCall(HostOp::WriteUninstaller, 1));
                self.emit(VmInstr::Pop);
            }
            Stmt::Assert { cond, message } => {
                self.emit_expr(cond)?;
                let jmp_ok = self.emit(VmInstr::JumpIfTrue(0));
                self.emit_expr(message)?;
                self.emit(VmInstr::HostCall(HostOp::Abort, 1));
                self.emit(VmInstr::Pop);
                let ok_pc = self.code.len();
                self.patch_jump(jmp_ok, ok_pc);
            }
        }
        Ok(())
    }

    fn finish_into(mut self, func_id: u32, flags: u8) {
        if !matches!(self.code.last(), Some(VmInstr::Return)) {
            self.emit(VmInstr::PushNull);
            self.emit(VmInstr::Return);
        }
        let f = &mut self.vm.functions[func_id as usize];
        f.local_count = self.next_local;
        f.flags = flags;
        f.code = self.code;
    }
}
