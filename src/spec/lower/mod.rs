//! Direct lowering from [`InstallerSpec`] into [`BuildUnit`] (`RsisManifest` + `VmModule` +
//! `DatablockAsset`s + PE `PeResourcePlan`).
//!
//! Decomposed into cohesive domain submodules:
//! - [`config`] — `InstallerConfig`, `ResourceConfig`, `VersionInfoSpec`, UI bitmap cache
//! - [`lang`] — `LanguageCatalog` assembly
//! - [`template`] — `GlobalTable` and string template parsing
//! - [`sections`] — section tree, files, globs, registry, INI, shortcuts, env vars
//! - [`pages`] — callbacks, wizard pages, Finish/StartMenu synthesis, layout trees, UI images
//! - [`upgrade`] — upgrade/reinstall, publisher verification, process shutdown
//! - [`arp_uninstall`] — ARP registration, auto-uninstall inventory & cleanup, install receipts
//! - [`vm_emit`] — `VmBuilder` and typed AST bytecode emitter (`FnEmitter`)

mod arp_uninstall;
mod config;
mod lang;
mod pages;
mod sections;
mod template;
mod upgrade;
mod vm_emit;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use nsi_rs::ir::{
    CompressMode, DatablockAsset, InstallColorsSpec, InstallerConfig, ShowDetailsMode,
    SilentUninstallMode,
};
use nsi_rs::lang::{LangWarning, PlannedManifestLanguages, TableMode};
use pe_rs::Mui2HeaderMode;
use rsis_core::common::{
    colorref_from_nsis_rgb, CallbackKind, PageKind, RegRoot, RegValueKind, CH_FLAGS_AUTO_CLOSE,
    CH_FLAGS_COMP_ONLY_ON_CUSTOM, CH_FLAGS_DETAILS_NEVERSHOW, CH_FLAGS_DETAILS_SHOWDETAILS,
    CH_FLAGS_MUI2, CH_FLAGS_NO_CUSTOM, CH_FLAGS_NO_ROOT_DIR, CH_FLAGS_PROGRESS_COLORED,
    CH_FLAGS_SILENT, CH_FLAGS_SILENT_LOG, COLOR_BTNFACE, COLOR_WINDOW, SF_SELECTED,
};
use rsis_core::identity::{normalize_sha256_hex, RsisAppIdentity};
use rsis_core::vm::{
    BuiltinId, HostOp, ManifestBgGradient, ManifestInstallColors, ManifestInstallDirReg,
    ManifestLanguage, ManifestMui2Meta, ManifestMui2PageMeta, ManifestPage, ManifestSection,
    ManifestUpgradePlan, RsisManifest, StringTemplate, UiBackdrop, UiColorScheme,
    UiCornerPreference, VmInstr, FUNC_FLAG_THROW_ON_HOST_ERR, RECEIPT_FLAG_CUSTOM_UNINSTALL,
    RECEIPT_FLAG_DELETE_INSTDIR,
};

use crate::compiler::build_unit::{
    BuildConfig, BuildUnit, DatablockAsset as BuildDatablockAsset, Mui2PePreset, PeResourcePlan,
    PlannedLanguageInfo, UninstallerPayloadMode, UsedDialogs,
};
use crate::compiler::lower_common::{normalize_section_inst_types, InstTypeNormalizeMode};
use crate::spec::error::SpecError;
use crate::spec::model::{
    InstallerSpec, PageKindSpec, RegRootSpec, SpecFunction, UiBackdropSpec, UiColorSchemeSpec,
    UiCornerPreferenceSpec, UiTheme, UninstallSpec, UpgradeModeSpec,
};
use crate::spec::resolve::join_win_dest;

use self::arp_uninstall::{
    emit_arp_registration, emit_auto_uninstall_cleanup, emit_receipt_record_reg_key_if_empty,
    emit_receipt_record_reg_value, resolve_arp_subkey, spec_has_write_uninstaller, ArpEmitParams,
    AutoUninstallInventory,
};
use self::config::{build_installer_config, build_resource_config};
use self::lang::build_language_catalog;
use self::pages::intern_layout_bind_vars;
use self::sections::{collect_effective_sections, emit_ensure_parent_dir, SectionLoweringOut};
use self::template::{parse_template, GlobalTable};
use self::upgrade::{callbacks_has_any, emit_upgrade_previous_section};
use self::vm_emit::{EmitterContext, FnEmitter, VmBuilder};

/// Shared immutable/mutable environment spanning both installer and uninstaller lowering.
struct LowerEnv<'a> {
    spec: &'a InstallerSpec,
    config: &'a InstallerConfig,
    base_dir: Option<&'a Path>,
    allowed_roots: &'a [PathBuf],
    globals: &'a GlobalTable,
    ui_bitmap_cache: HashMap<PathBuf, Vec<u8>>,
    used_dialogs: UsedDialogs,
    lang_warnings: Vec<LangWarning>,
    warnings: Vec<String>,
}

/// Shared program-level lowering state instantiated once for the installer and once for the
/// optional embedded uninstaller, eliminating duplicated boilerplate and long parameter lists.
struct ProgramLowerer<'a, 'p, 'e> {
    env: &'e mut LowerEnv<'a>,
    planned: &'p PlannedManifestLanguages,
    is_uninstall: bool,
    vm: VmBuilder<'a, 'p>,
    assets: Vec<DatablockAsset>,
    fn_ids: HashMap<String, u32>,
}

impl<'a, 'p, 'e> ProgramLowerer<'a, 'p, 'e> {
    fn new(
        env: &'e mut LowerEnv<'a>,
        planned: &'p PlannedManifestLanguages,
        is_uninstall: bool,
    ) -> Self {
        let vm = VmBuilder::new(env.globals, planned);
        Self {
            env,
            planned,
            is_uninstall,
            vm,
            assets: Vec::new(),
            fn_ids: HashMap::new(),
        }
    }

    fn emitter(&mut self, params: &[String]) -> FnEmitter<'_, 'a, 'p> {
        let ctx = EmitterContext {
            base_dir: self.env.base_dir,
            allowed_roots: self.env.allowed_roots,
            source_date_epoch: self.env.config.source_date_epoch,
            is_uninstall: self.is_uninstall,
        };
        FnEmitter::new(&mut self.vm, &mut self.assets, &self.fn_ids, ctx, params)
    }

    fn compile_user_functions(&mut self, funcs: &[SpecFunction]) -> Result<(), SpecError> {
        for f in funcs {
            let fid = self.vm.reserve_function(&f.name, f.params.len() as u8);
            self.fn_ids.insert(f.name.to_ascii_lowercase(), fid);
        }
        for f in funcs {
            let fid = self.fn_ids[&f.name.to_ascii_lowercase()];
            let mut emitter = self.emitter(&f.params);
            emitter.emit_stmts(&f.body)?;
            emitter.finish_into(fid, FUNC_FLAG_THROW_ON_HOST_ERR);
        }
        Ok(())
    }

    fn flush_warnings(&mut self) {
        self.env
            .lang_warnings
            .extend(std::mem::take(&mut self.vm.lang_warnings));
        self.env
            .warnings
            .extend(std::mem::take(&mut self.vm.warnings));
    }

    fn assemble_manifest(
        mut self,
        callbacks: [Option<u32>; CallbackKind::COUNT],
        pages: Vec<ManifestPage>,
        page_metas: Vec<ManifestMui2PageMeta>,
        sections: Vec<ManifestSection>,
        section_descriptions: Vec<Option<StringTemplate>>,
        welcome_image_asset: Option<u32>,
        header_image_asset: Option<u32>,
    ) -> (RsisManifest, Vec<DatablockAsset>) {
        self.flush_warnings();
        let upgrade_plans = if self.is_uninstall {
            Vec::new()
        } else {
            std::mem::take(&mut self.vm.upgrade_plans)
        };
        let manifest = assemble_manifest_inner(
            self.env.spec,
            self.env.config,
            self.env.globals,
            self.planned,
            ManifestAssemblyParts {
                callbacks,
                pages,
                page_metas,
                sections,
                section_descriptions,
                vm: self.vm.into_module(),
                is_uninstall: self.is_uninstall,
                welcome_image_asset,
                header_image_asset,
                upgrade_plans,
            },
        );
        (manifest, self.assets)
    }
}

/// Lower a validated [`InstallerSpec`] directly into a [`BuildUnit`] using `base_dir` to resolve
/// relative host file paths (falling back to `spec.base_dir` when `base_dir` is `None`).
pub fn lower_spec_with_base_dir(
    spec: &InstallerSpec,
    base_dir: Option<&Path>,
) -> Result<BuildUnit, SpecError> {
    spec.validate()?;

    let effective_base = base_dir.or(spec.base_dir.as_deref());
    let allowed_roots: &[PathBuf] = &spec.allowed_read_roots;
    let mut ui_bitmap_cache: HashMap<PathBuf, Vec<u8>> = HashMap::new();

    // 1. Build InstallerConfig & ResourceConfig
    let config = build_installer_config(spec);
    let resources =
        build_resource_config(spec, effective_base, allowed_roots, &mut ui_bitmap_cache)?;

    // 2. Prepare LanguageCatalog & plan dense manifest language tables
    let catalog = build_language_catalog(spec, effective_base, allowed_roots)?;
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

    // 3. Allocate canonical global symbol table (0..32 built-ins, 32.. user variables)
    let globals = build_global_table(spec);

    let mut env = LowerEnv {
        spec,
        config: &config,
        base_dir: effective_base,
        allowed_roots,
        globals: &globals,
        ui_bitmap_cache,
        used_dialogs: UsedDialogs::default(),
        lang_warnings: install_planned.warnings.clone(),
        warnings: Vec::new(),
    };

    // Resolve effective uninstaller, ARP, and upgrade targets up front
    let explicit_write_uninstaller = spec_has_write_uninstaller(spec);
    let mut eff_uninst = spec.effective_uninstall();
    let synthesized_uninst_only = if eff_uninst.is_none() && explicit_write_uninstaller {
        if spec.uninstall.as_ref().is_some_and(|u| !u.enabled) {
            env.warnings.push(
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

    // 4. Lower installer program
    let effective_sections = collect_effective_sections(spec);
    let mut auto_uninst = AutoUninstallInventory::default();
    let mut total_installed_bytes: u64 = 0;

    let (install_manifest, install_assets, arp_cleanup_key) = {
        let mut prog = ProgramLowerer::new(&mut env, &install_planned, false);
        prog.compile_user_functions(&spec.functions)?;

        let mut manifest_sections: Vec<ManifestSection> = Vec::new();
        let mut section_descriptions: Vec<Option<StringTemplate>> = Vec::new();

        // Prepend synthesized hidden upgrade/reinstall & process-shutdown phase before extraction.
        if let Some(ref upg) = spec.upgrade {
            if upg.mode != UpgradeModeSpec::None || !upg.close_processes.is_empty() {
                let upg_fid = prog.vm.reserve_function("__rsis_upgrade_previous", 0);
                let mut emitter = prog.emitter(&[]);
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

        let mut sec_out = SectionLoweringOut {
            sections: &mut manifest_sections,
            descriptions: &mut section_descriptions,
            inv: &mut auto_uninst,
            total_installed_bytes: &mut total_installed_bytes,
            emit_receipt,
        };
        for (sec_idx, sec) in effective_sections.iter().enumerate() {
            prog.lower_section_tree(sec, &format!("sections[{sec_idx}]"), &mut sec_out, 0)?;
        }

        // Track StartMenu persisted registry value for autoUninstall & receipt cleanup.
        let start_menu_reg: Option<(RegRoot, String, String)> = spec
            .ui
            .start_menu
            .as_ref()
            .and_then(|sm| match (sm.registry_root, &sm.registry_key, &sm.registry_value) {
                (Some(root), Some(key), Some(val)) => {
                    Some((RegRoot::from(root), key.clone(), val.clone()))
                }
                _ => None,
            });
        if let Some((root, ref subkey, ref val_name)) = start_menu_reg {
            if !auto_uninst.reg_values.iter().any(|(r, sk, vn)| {
                *r == root
                    && sk.eq_ignore_ascii_case(subkey)
                    && vn.eq_ignore_ascii_case(val_name)
            }) {
                auto_uninst
                    .reg_values
                    .push((root, subkey.clone(), val_name.clone()));
            }
            if !auto_uninst
                .reg_keys_if_empty
                .iter()
                .any(|(r, sk)| *r == root && sk.eq_ignore_ascii_case(subkey))
            {
                auto_uninst.reg_keys_if_empty.push((root, subkey.clone()));
            }
        }

        let auto_write_instdir_reg = spec.install_dir_reg_key.as_ref().filter(|r| r.auto_write);

        let arp_cleanup_key: Option<(RegRoot, String)> =
            if eff_uninst.is_some() || eff_arp.is_some() || auto_write_instdir_reg.is_some() {
                let post_fid = prog.vm.reserve_function("__rsis_post_install", 0);
                let mut emitter = prog.emitter(&[]);

                if emit_receipt {
                    if let Some((root, ref subkey, ref val_name)) = start_menu_reg {
                        emit_receipt_record_reg_value(&mut emitter, root, subkey, val_name);
                        emit_receipt_record_reg_key_if_empty(&mut emitter, root, subkey);
                    }
                }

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
                        auto_uninst
                            .reg_keys_if_empty
                            .push((root, reg.subkey.clone()));
                    }
                    if emit_receipt {
                        emit_receipt_record_reg_value(
                            &mut emitter,
                            root,
                            &reg.subkey,
                            &reg.value_name,
                        );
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
                        &ArpEmitParams {
                            spec,
                            arp,
                            root: *root,
                            subkey,
                            uninst_path: uninst_path_template.as_deref(),
                            estimated_size_kb: est_kb,
                        },
                    );
                    Some((RegRoot::from(*root), subkey.clone()))
                } else {
                    None
                };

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

        normalize_section_inst_types(
            &mut manifest_sections,
            !spec.install_types.is_empty(),
            InstTypeNormalizeMode::Declarative,
        );

        let mut install_callbacks = prog.compile_callbacks(&spec.callbacks)?;
        prog.prepend_variable_initializers(&mut install_callbacks)?;
        let (install_pages, install_page_metas) = prog.build_install_pages(&manifest_sections)?;

        let welcome_img = prog.bundle_optional_non_bmp_image(spec.ui.welcome_bitmap.as_deref())?;
        let header_img = prog.bundle_optional_non_bmp_image(spec.ui.header_bitmap.as_deref())?;

        let (manifest, assets) = prog.assemble_manifest(
            install_callbacks,
            install_pages,
            install_page_metas,
            manifest_sections,
            section_descriptions,
            welcome_img,
            header_img,
        );
        (manifest, assets, arp_cleanup_key)
    };

    // 5. Lower optional uninstaller program using the exact same `ProgramLowerer`
    let mut uninstall_assets: Vec<DatablockAsset> = Vec::new();
    let uninstall_manifest = if let Some(ref uninst) = eff_uninst {
        let uninst_planned = catalog.plan_all_manifest_languages(TableMode::Uninstall)?;
        env.lang_warnings
            .extend(uninst_planned.warnings.iter().cloned());

        let mut prog = ProgramLowerer::new(&mut env, &uninst_planned, true);
        prog.compile_user_functions(&spec.uninstall_functions)?;

        let mut un_sections: Vec<ManifestSection> = Vec::new();
        let mut un_sec_descs: Vec<Option<StringTemplate>> = Vec::new();
        let mut dummy_inv = AutoUninstallInventory::default();
        let mut dummy_bytes = 0u64;

        let mut sec_out = SectionLoweringOut {
            sections: &mut un_sections,
            descriptions: &mut un_sec_descs,
            inv: &mut dummy_inv,
            total_installed_bytes: &mut dummy_bytes,
            emit_receipt: false,
        };
        for (i, sec) in uninst.sections.iter().enumerate() {
            prog.lower_section_tree(sec, &format!("uninstall.sections[{i}]"), &mut sec_out, 0)?;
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

        if !uninst_close_procs.is_empty()
            || !uninst.steps.is_empty()
            || uninst.auto_uninstall
            || un_sections.is_empty()
        {
            let fid = prog.vm.reserve_function("__rsis_uninstall_main", 0);
            let mut emitter = prog.emitter(&[]);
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

        let mut uninst_callbacks = prog.compile_callbacks(&spec.uninstall_callbacks)?;
        prog.prepend_variable_initializers(&mut uninst_callbacks)?;
        let (uninst_pages, uninst_page_metas) = prog.build_uninstall_pages(uninst)?;

        let welcome_img = prog.bundle_optional_non_bmp_image(
            spec.ui
                .unwelcome_bitmap
                .as_deref()
                .or(spec.ui.welcome_bitmap.as_deref()),
        )?;
        let header_img = prog.bundle_optional_non_bmp_image(spec.ui.header_bitmap.as_deref())?;

        let (manifest, assets) = prog.assemble_manifest(
            uninst_callbacks,
            uninst_pages,
            uninst_page_metas,
            un_sections,
            un_sec_descs,
            welcome_img,
            header_img,
        );
        uninstall_assets = assets;
        Some(manifest)
    } else {
        None
    };

    if config.solid && config.compress_mode == CompressMode::Off {
        env.warnings.push(
            "compression.mode='off' has no effect when compression.solid=true (solid stream uses selected codec)"
                .to_string(),
        );
    }
    if !spec.ui.pages.is_empty()
        && !spec.ui.pages.iter().any(|p| p.kind == PageKindSpec::InstFiles)
        && !effective_sections.is_empty()
    {
        env.warnings.push(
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

    let build_config = BuildConfig::from(&config);
    let pe_resources = PeResourcePlan::try_from(&resources)?;
    let build_install_assets: Vec<BuildDatablockAsset> =
        install_assets.iter().map(Into::into).collect();
    let build_uninstall_assets: Vec<BuildDatablockAsset> =
        uninstall_assets.iter().map(Into::into).collect();

    Ok(BuildUnit {
        config: build_config,
        resources: pe_resources,
        mui2_preset,
        install_manifest,
        uninstall_manifest,
        install_assets: build_install_assets,
        uninstall_assets: build_uninstall_assets,
        uninstaller_mode,
        used_dialogs: env.used_dialogs,
        planned_languages,
        branding_image_const_slots: Vec::new(),
        uninstall_branding_image_const_slots: Vec::new(),
        lang_warnings: env.lang_warnings.into_iter().map(|w| w.to_string()).collect(),
        warnings: env.warnings,
    })
}

fn build_global_table(spec: &InstallerSpec) -> GlobalTable {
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
            intern_layout_bind_vars(layout, &mut globals, 0);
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
                intern_layout_bind_vars(layout, &mut globals, 0);
            }
        }
    }
    globals
}

struct ManifestAssemblyParts {
    callbacks: [Option<u32>; CallbackKind::COUNT],
    pages: Vec<ManifestPage>,
    page_metas: Vec<ManifestMui2PageMeta>,
    sections: Vec<ManifestSection>,
    section_descriptions: Vec<Option<StringTemplate>>,
    vm: rsis_core::vm::VmModule,
    is_uninstall: bool,
    welcome_image_asset: Option<u32>,
    header_image_asset: Option<u32>,
    upgrade_plans: Vec<ManifestUpgradePlan>,
}

fn assemble_manifest_inner(
    spec: &InstallerSpec,
    config: &InstallerConfig,
    globals: &GlobalTable,
    planned: &PlannedManifestLanguages,
    parts: ManifestAssemblyParts,
) -> RsisManifest {
    let is_mui2 = spec.ui.theme == UiTheme::Mui2;
    let is_uninstall = parts.is_uninstall;
    let has_finish_after_instfiles = parts
        .pages
        .iter()
        .position(|p| p.kind == PageKind::InstFiles)
        .is_some_and(|idx| {
            parts.pages[idx + 1..]
                .iter()
                .any(|p| p.kind == PageKind::Finish)
        });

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
        if config.silent_install == nsi_rs::ir::SilentInstallMode::SilentLog {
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
    let has_mui2_meta = is_mui2
        || spec.ui.window_size.is_some()
        || spec.ui.resizable
        || spec.ui.color_scheme != UiColorSchemeSpec::Light
        || spec.ui.backdrop != UiBackdropSpec::None
        || spec.ui.corner_preference != UiCornerPreferenceSpec::Default
        || spec.ui.accent_color.is_some()
        || parts.welcome_image_asset.is_some()
        || parts.header_image_asset.is_some()
        || parts.page_metas.iter().any(|m| {
            m.header_title.is_some()
                || m.header_subtitle.is_some()
                || m.full_window
                || m.finish_link_url.is_some()
                || m.layout.is_some()
                || !m.control_styles.is_empty()
        })
        || parts.section_descriptions.iter().any(Option::is_some);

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
        callbacks: parts.callbacks,
        pages: parts.pages,
        sections: parts.sections,
        inst_types,
        custom_inst_type_text,
        languages,
        num_globals: globals.total_count(),
        uninstaller: None,
        vm: parts.vm,
        identity,
        mui2_meta: if has_mui2_meta {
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
                pages: parts.page_metas,
                section_descriptions: parts.section_descriptions,
                window_size: spec
                    .ui
                    .window_size
                    .map(|s| (s.width.max(1) as u16, s.height.max(1) as u16)),
                resizable: spec.ui.resizable,
                color_scheme: UiColorScheme::from(spec.ui.color_scheme),
                backdrop: UiBackdrop::from(spec.ui.backdrop),
                corner_preference: UiCornerPreference::from(spec.ui.corner_preference),
                accent_color: spec.ui.accent_color,
                welcome_image_asset: parts.welcome_image_asset,
                header_image_asset: parts.header_image_asset,
            })
        } else {
            None
        },
        upgrade_plans: parts.upgrade_plans,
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
