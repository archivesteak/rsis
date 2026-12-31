//! Callbacks, wizard pages, Finish/StartMenu synthesis, layout trees, and UI image bundling.

use std::path::Path;

use nsi_rs::ir::variable::INST_INSTDIR;
use nsi_rs::ir::DatablockAsset;
use nsi_rs::lang::LangWarning;
use rsis_core::common::{
    CallbackKind, CustomControlKind, LayoutAlign, LayoutJustify, LayoutKind, LayoutNode, PageKind,
    IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, PF_BACK_ENABLE, PF_BACK_SHOW,
    PF_CANCEL_ENABLE, PF_LICENSE_FORCE_SELECTION, PF_LICENSE_NO_FORCE_SELECTION,
    PF_LICENSE_SELECTED, PF_NEXT_ENABLE, SF_SECGRPEND,
};
use rsis_core::vm::{
    ControlStyleMeta, CustomControlLayout, ImageFit, LicenseBody, ManifestMui2PageMeta,
    ManifestPage, ManifestSection, StringTemplate, TemplatePart, VmInstr,
    FUNC_FLAG_THROW_ON_HOST_ERR,
};

use crate::compiler::lower_common::{decode_license_bytes_bom_aware, mark_used_dialog};
use crate::spec::ast::{Expr, Stmt};
use crate::spec::error::SpecError;
use crate::spec::lower::config::load_cached_ui_bitmap;
use crate::spec::lower::template::GlobalTable;
use crate::spec::lower::ProgramLowerer;
use crate::spec::model::{
    CallbackAction, CustomControlKindSpec, FinishPageSpec, InstallerSpec, LayoutNodeKindSpec,
    LicenseForceSelectionSpec, PageKindSpec, RegValueKindSpec, ShowWindowCmdSpec, SilentInstallSpec,
    SilentUninstallSpec, SpecCallbacks, SpecCustomControl, SpecLayoutNode, SpecPage,
    StartMenuOpSpec, StartMenuSpec, UiTheme, UninstallSpec, IDD_NATIVE_CUSTOM, IDD_NATIVE_FINISH,
    IDD_NATIVE_WELCOME,
};
use crate::spec::resolve::resolve_host_path_checked;
use crate::spec::validate::MAX_SPEC_DEPTH;

impl ProgramLowerer<'_, '_, '_> {
    pub(super) fn compile_callbacks(
        &mut self,
        cbs: &SpecCallbacks,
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
                CallbackAction::FunctionName(name) => *self
                    .fn_ids
                    .get(&name.to_ascii_lowercase())
                    .ok_or_else(|| {
                        SpecError::Lower(format!("undefined callback function '{name}'"))
                    })?,
                CallbackAction::Statements(stmts) => {
                    let name = kind.nsis_name(self.is_uninstall);
                    let fid = self.vm.reserve_function(name, 0);
                    let mut emitter = self.emitter(&[]);
                    emitter.emit_stmts(stmts)?;
                    emitter.finish_into(fid, FUNC_FLAG_THROW_ON_HOST_ERR);
                    fid
                }
            };
            out[kind.as_index()] = Some(fid);
        }

        Ok(out)
    }

    pub(super) fn prepend_variable_initializers(
        &mut self,
        callbacks: &mut [Option<u32>; CallbackKind::COUNT],
    ) -> Result<(), SpecError> {
        let var_inits: Vec<Stmt> = self
            .env
            .spec
            .variables
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| Stmt::Set {
                name: k.clone(),
                value: Expr::template(v.clone()),
            })
            .collect();
        if var_inits.is_empty() {
            return Ok(());
        }
        let existing_on_init = callbacks[CallbackKind::OnInit.as_index()];
        let wrapper_name = if self.is_uninstall {
            "__rsis_un_on_init_vars"
        } else {
            "__rsis_on_init_vars"
        };
        let wrapper_fid = self.vm.reserve_function(wrapper_name, 0);
        let mut emitter = self.emitter(&[]);
        emitter.emit_stmts(&var_inits)?;
        if let Some(orig_fid) = existing_on_init {
            emitter.emit(VmInstr::Call(orig_fid, 0));
            emitter.emit(VmInstr::Pop);
        }
        emitter.finish_into(wrapper_fid, FUNC_FLAG_THROW_ON_HOST_ERR);
        callbacks[CallbackKind::OnInit.as_index()] = Some(wrapper_fid);
        Ok(())
    }

    pub(super) fn build_install_pages(
        &mut self,
        sections: &[ManifestSection],
    ) -> Result<(Vec<ManifestPage>, Vec<ManifestMui2PageMeta>), SpecError> {
        let spec = self.env.spec;
        if spec.ui.theme == UiTheme::Silent
            || matches!(
                spec.silent_install,
                SilentInstallSpec::Silent | SilentInstallSpec::SilentLog
            )
        {
            return Ok((Vec::new(), Vec::new()));
        }

        self.env.used_dialogs.main = true;

        let raw_pages: Vec<SpecPage> = if !spec.ui.pages.is_empty() {
            self.warn_orphaned_ui_sections();
            let mut expanded = Vec::with_capacity(spec.ui.pages.len() + 1);
            for (i, p) in spec.ui.pages.iter().enumerate() {
                let mut page = p.clone();
                if page.kind == PageKindSpec::Finish {
                    if let Some(ref f) = spec.ui.finish {
                        apply_finish_page_spec(spec, f, &mut page, &mut self.vm.warnings);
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
            synthesize_default_install_pages(spec, sections, &mut self.vm.warnings)
        };

        self.lower_pages(&raw_pages)
    }

    fn warn_orphaned_ui_sections(&mut self) {
        let spec = self.env.spec;
        let has_kind = |k: PageKindSpec| spec.ui.pages.iter().any(|p| p.kind == k);
        if spec.ui.start_menu.is_some() && !has_kind(PageKindSpec::Custom) {
            self.vm.warnings.push(
                "ui.startMenu is configured alongside explicit ui.pages with no StartMenu/custom page; ui.startMenu will not be shown unless included in ui.pages".to_string(),
            );
        }
        if spec.ui.license.is_some() && !has_kind(PageKindSpec::License) {
            self.vm.warnings.push(
                "ui.license is configured alongside explicit ui.pages without a `license` page; ui.license will be ignored".to_string(),
            );
        }
        if spec.ui.welcome.is_some() && !has_kind(PageKindSpec::Welcome) {
            self.vm.warnings.push(
                "ui.welcome is configured alongside explicit ui.pages without a `welcome` page; ui.welcome will be ignored".to_string(),
            );
        }
        if spec.ui.finish.is_some() && !has_kind(PageKindSpec::Finish) {
            self.vm.warnings.push(
                "ui.finish is configured alongside explicit ui.pages without a `finish` page; ui.finish will be ignored".to_string(),
            );
        }
    }

    pub(super) fn build_uninstall_pages(
        &mut self,
        uninst: &UninstallSpec,
    ) -> Result<(Vec<ManifestPage>, Vec<ManifestMui2PageMeta>), SpecError> {
        let spec = self.env.spec;
        if spec.ui.theme == UiTheme::Silent
            || spec.silent_uninstall == SilentUninstallSpec::Silent
        {
            return Ok((Vec::new(), Vec::new()));
        }

        self.env.used_dialogs.main = true;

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

        self.lower_pages(&raw_pages)
    }

    fn lower_pages(
        &mut self,
        raw_pages: &[SpecPage],
    ) -> Result<(Vec<ManifestPage>, Vec<ManifestMui2PageMeta>), SpecError> {
        let spec = self.env.spec;
        let is_uninstall = self.is_uninstall;
        let mut out = Vec::with_capacity(raw_pages.len());
        let mut page_metas = Vec::with_capacity(raw_pages.len());
        let enable_last_cancel = if is_uninstall {
            spec.ui.uninst_enable_last_page_cancel
        } else {
            spec.ui.enable_last_page_cancel
        };

        for (idx, p) in raw_pages.iter().enumerate() {
            let kind = PageKind::from(p.kind);
            let lic_spec = p.license.as_ref().or(spec.ui.license.as_ref());
            let is_last = idx + 1 == raw_pages.len();

            let dlg_id = if let Some(explicit) = p.dlg_id {
                explicit
            } else {
                match kind {
                    PageKind::License => match lic_spec.map(|l| &l.force_selection) {
                        Some(LicenseForceSelectionSpec::Checkbox { .. }) => IDD_LICENSE_FSCB as i32,
                        Some(LicenseForceSelectionSpec::RadioButtons { .. }) => {
                            IDD_LICENSE_FSRB as i32
                        }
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
            if kind == PageKind::Finish
                && (p.flags & PF_CANCEL_ENABLE) == 0
                && !(is_last && enable_last_cancel)
            {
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

            mark_used_dialog(&mut self.env.used_dialogs, kind, dlg_id);

            let pre_func = self.resolve_or_compile_page_hook(
                p.pre_func.as_deref(),
                &p.on_create,
                &format!("__rsis_page_{idx}_pre"),
            )?;
            let show_func = self.resolve_or_compile_page_hook(
                p.show_func.as_deref(),
                &p.on_show,
                &format!("__rsis_page_{idx}_show"),
            )?;
            let leave_func = self.resolve_or_compile_page_hook(
                p.leave_func.as_deref(),
                &p.on_leave,
                &format!("__rsis_page_{idx}_leave"),
            )?;

            let mut parms: [Option<StringTemplate>; 5] = Default::default();
            for (i, raw_parm) in p.parms.iter().take(5).enumerate() {
                parms[i] = Some(self.vm.parse_template(raw_parm));
            }

            if kind == PageKind::Welcome {
                let w = spec.ui.welcome.as_ref();
                if parms[0].is_none() {
                    let title = w
                        .and_then(|x| x.title.as_deref())
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("Welcome to {} Setup", spec.name));
                    parms[0] = Some(self.vm.parse_template(&title));
                }
                if parms[1].is_none() {
                    let text = w
                        .and_then(|x| x.text.as_deref())
                        .map(str::to_owned)
                        .unwrap_or_else(|| default_welcome_body(&spec.name));
                    parms[1] = Some(self.vm.parse_template(&text));
                }
            } else if kind == PageKind::Finish {
                let f = spec.ui.finish.as_ref();
                if parms[0].is_none() {
                    let title = f
                        .and_then(|x| x.title.as_deref())
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("Completing {} Setup", spec.name));
                    parms[0] = Some(self.vm.parse_template(&title));
                }
                if parms[1].is_none() {
                    let text = f
                        .and_then(|x| x.text.as_deref())
                        .map(str::to_owned)
                        .unwrap_or_else(|| default_finish_body(&spec.name));
                    parms[1] = Some(self.vm.parse_template(&text));
                }
                if let Some(fin) = f {
                    if parms[2].is_none() {
                        if let Some(run_lbl) = fin
                            .run_text
                            .clone()
                            .or_else(|| fin.run.as_ref().map(|_| format!("&Run {}", spec.name)))
                        {
                            parms[2] = Some(self.vm.parse_template(&run_lbl));
                        }
                    }
                    if parms[3].is_none() {
                        if let Some(readme_lbl) = fin
                            .show_readme_text
                            .clone()
                            .or_else(|| fin.show_readme.as_ref().map(|_| "&Show Readme".to_string()))
                        {
                            parms[3] = Some(self.vm.parse_template(&readme_lbl));
                        }
                    }
                    if parms[4].is_none() {
                        if let Some(link_lbl) =
                            fin.link_text.clone().or_else(|| fin.link_location.clone())
                        {
                            parms[4] = Some(self.vm.parse_template(&link_lbl));
                        }
                    }
                }
            }

            let mut license_body = None;
            if kind == PageKind::License {
                if let Some(lic) = lic_spec {
                    if let Some(ref lang_str) = lic.lang_string {
                        if let Some(slot) = self.planned.slot_index(lang_str) {
                            parms[1] = Some(StringTemplate(vec![TemplatePart::LangStr(slot)]));
                        } else {
                            self.vm.lang_warnings.push(LangWarning::UndefinedLangString {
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
                        let resolved = resolve_host_path_checked(
                            path,
                            self.env.base_dir,
                            self.env.allowed_roots,
                            &format!("ui.pages[{idx}].license.file"),
                        )?;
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
                            parms[0] = Some(self.vm.parse_template(ht));
                        }
                    }
                }
            }

            let dir_var_global = p
                .dir_var
                .as_deref()
                .and_then(|v| self.env.globals.lookup(v))
                .unwrap_or(INST_INSTDIR);

            let mut controls: Vec<CustomControlLayout> = Vec::new();
            let mut control_styles: Vec<ControlStyleMeta> = Vec::new();
            let layout_tree = if let Some(ref root) = p.layout {
                let mut auto_card_id = 0u32;
                Some(self.flatten_layout_node(
                    root,
                    &mut controls,
                    &mut control_styles,
                    &mut auto_card_id,
                    0,
                )?)
            } else {
                for c in &p.controls {
                    let (cl, cs) = self.lower_control_and_style(c)?;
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
                .map(|s| self.vm.parse_template(s))
                .or_else(|| {
                    if kind == PageKind::Welcome {
                        spec.ui
                            .welcome
                            .as_ref()
                            .and_then(|w| w.next_button_text.as_deref())
                            .map(|s| self.vm.parse_template(s))
                    } else if kind == PageKind::License {
                        if let Some(btn) = lic_spec.and_then(|l| l.button_text.as_deref()) {
                            Some(self.vm.parse_template(btn))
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
                .map(|s| self.vm.parse_template(s))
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
                .or_else(|| {
                    (kind == PageKind::Finish)
                        .then(|| spec.ui.finish.as_ref().is_some_and(|f| f.show_readme_checked))
                })
                .unwrap_or(false);
            let finish_link_url = p
                .finish_link_url
                .as_deref()
                .or_else(|| {
                    (kind == PageKind::Finish)
                        .then(|| spec.ui.finish.as_ref().and_then(|f| f.link_location.as_deref()))
                        .flatten()
                })
                .map(|s| self.vm.parse_template(s));

            page_metas.push(ManifestMui2PageMeta {
                header_title: p
                    .header_title
                    .as_deref()
                    .map(|s| self.vm.parse_template(s)),
                header_subtitle: p
                    .header_subtitle
                    .as_deref()
                    .map(|s| self.vm.parse_template(s)),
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
                caption: p.caption.as_deref().map(|s| self.vm.parse_template(s)),
                back_text: p.back_text.as_deref().map(|s| self.vm.parse_template(s)),
                next_text,
                click_next_text,
                cancel_text: p.cancel_text.as_deref().map(|s| self.vm.parse_template(s)),
                parms,
                license_body,
                dir_var_global,
                controls,
            });
        }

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

    fn resolve_or_compile_page_hook(
        &mut self,
        named: Option<&str>,
        inline: &[Stmt],
        synth_name: &str,
    ) -> Result<Option<u32>, SpecError> {
        if !inline.is_empty() {
            let fid = self.vm.reserve_function(synth_name, 0);
            let named_fid = named.and_then(|n| self.fn_ids.get(&n.to_ascii_lowercase()).copied());
            let mut emitter = self.emitter(&[]);
            emitter.emit_stmts(inline)?;
            if let Some(target_fid) = named_fid {
                emitter.emit(VmInstr::Call(target_fid, 0));
                emitter.emit(VmInstr::Pop);
            }
            emitter.finish_into(fid, FUNC_FLAG_THROW_ON_HOST_ERR);
            Ok(Some(fid))
        } else if let Some(n) = named {
            Ok(self.fn_ids.get(&n.to_ascii_lowercase()).copied())
        } else {
            Ok(None)
        }
    }

    fn bundle_ui_image_asset(&mut self, path: &Path) -> Result<u32, SpecError> {
        let resolved = resolve_host_path_checked(
            path,
            self.env.base_dir,
            self.env.allowed_roots,
            "ui.control.src",
        )?;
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
        a.for_uninstaller = self.is_uninstall;
        let id = self.assets.len() as u32;
        self.assets.push(a);
        Ok(id)
    }

    pub(super) fn bundle_optional_non_bmp_image(
        &mut self,
        path_opt: Option<&Path>,
    ) -> Result<Option<u32>, SpecError> {
        let Some(path) = path_opt else {
            return Ok(None);
        };
        let raw = load_cached_ui_bitmap(
            path,
            self.env.base_dir,
            self.env.allowed_roots,
            "ui.bitmap",
            &mut self.env.ui_bitmap_cache,
        )?;
        if raw.starts_with(b"BM") {
            return Ok(None);
        }
        let mut a = DatablockAsset::from_bytes(raw.to_vec());
        a.reserve = true;
        a.for_uninstaller = self.is_uninstall;
        let id = self.assets.len() as u32;
        self.assets.push(a);
        Ok(Some(id))
    }

    fn lower_control_and_style(
        &mut self,
        c: &SpecCustomControl,
    ) -> Result<(CustomControlLayout, ControlStyleMeta), SpecError> {
        let mut cflags = c.flags;
        if c.checked {
            cflags |= 1;
        }
        let image_asset = match c.src.as_deref() {
            Some(path) => Some(self.bundle_ui_image_asset(path)?),
            None => None,
        };
        let layout = CustomControlLayout {
            id: c.id.clone(),
            kind: CustomControlKind::from(c.kind),
            x: c.x,
            y: c.y,
            width: c.width,
            height: c.height,
            text: self.vm.parse_template(&c.text),
            bind_global: c.bind_var.as_deref().and_then(|v| self.env.globals.lookup(v)),
            options: c
                .options
                .iter()
                .map(|o| self.vm.parse_template(o))
                .collect(),
            flags: cflags,
            on_change_func: c
                .on_change
                .as_deref()
                .and_then(|n| self.fn_ids.get(&n.to_ascii_lowercase()).copied()),
            on_click_func: c
                .on_click
                .as_deref()
                .and_then(|n| self.fn_ids.get(&n.to_ascii_lowercase()).copied()),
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
                .map(|s| self.vm.parse_template(s)),
            tooltip: c.tooltip.as_deref().map(|s| self.vm.parse_template(s)),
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

    fn flatten_layout_node(
        &mut self,
        node: &SpecLayoutNode,
        controls: &mut Vec<CustomControlLayout>,
        styles: &mut Vec<ControlStyleMeta>,
        auto_card_id: &mut u32,
        depth: usize,
    ) -> Result<LayoutNode, SpecError> {
        if depth >= MAX_SPEC_DEPTH {
            return Err(SpecError::Lower(format!(
                "page layout nesting exceeds maximum depth of {MAX_SPEC_DEPTH}"
            )));
        }
        match node {
            SpecLayoutNode::Container(c) => {
                if c.max_width > 0 || c.max_height > 0 || c.col_span > 0 {
                    self.vm.warnings.push(format!(
                        "layout container '{}' specifies maxWidth/maxHeight/colSpan, which is not yet supported by the runtime layout engine",
                        c.id.as_deref().unwrap_or("<anonymous>")
                    ));
                }
                let control_index = if c.node_type == LayoutNodeKindSpec::Card {
                    let idx = u16::try_from(controls.len()).map_err(|_| {
                        SpecError::Lower("page layout exceeds maximum of 65535 controls".into())
                    })?;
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
                    children.push(self.flatten_layout_node(
                        ch,
                        controls,
                        styles,
                        auto_card_id,
                        depth + 1,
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
                    self.vm.warnings.push(format!(
                        "layout control '{}' specifies maxWidth/maxHeight/colSpan, which is not yet supported by the runtime layout engine",
                        ctrl.id
                    ));
                }
                let idx = u16::try_from(controls.len()).map_err(|_| {
                    SpecError::Lower("page layout exceeds maximum of 65535 controls".into())
                })?;
                let (cl, cs) = self.lower_control_and_style(ctrl)?;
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
}

pub(super) fn intern_layout_bind_vars(
    node: &SpecLayoutNode,
    globals: &mut GlobalTable,
    depth: usize,
) {
    if depth >= MAX_SPEC_DEPTH {
        return;
    }
    match node {
        SpecLayoutNode::Container(c) => {
            for child in &c.children {
                intern_layout_bind_vars(child, globals, depth + 1);
            }
        }
        SpecLayoutNode::Control(ctrl) => {
            if let Some(ref bv) = ctrl.bind_var {
                globals.intern(bv);
            }
        }
    }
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
    format!("{name} has been installed on your computer.\r\n\r\nClick Finish to close Setup.")
}

/// Canonical Finish page configuration applied identically for both default synthesized MUI2
/// Finish pages and explicit `{ kind: "finish" }` entries in `ui.pages`.
///
/// Merges `run` / `showReadme` launch statements ahead of any user `onLeave` statements instead
/// of silently dropping them when custom `onLeave` / `leaveFunc` is present.
fn apply_finish_page_spec(
    spec: &InstallerSpec,
    f: &FinishPageSpec,
    p: &mut SpecPage,
    warnings: &mut Vec<String>,
) {
    if f.reboot_support {
        warnings.push(
            "ui.finish.rebootSupport is not yet supported by the runtime Finish page dialog"
                .to_string(),
        );
    }
    if p.finish_run_checked.is_none() {
        p.finish_run_checked = Some(f.run_checked);
    }
    if p.finish_readme_checked.is_none() {
        p.finish_readme_checked = Some(f.show_readme_checked);
    }
    if p.finish_link_url.is_none() {
        p.finish_link_url = f.link_location.clone();
    }

    let add_controls = p.controls.is_empty() && p.layout.is_none();
    let mut launch_stmts: Vec<Stmt> = Vec::new();

    let mut y = 100i16;
    if let Some(ref run_cmd) = f.run {
        if add_controls {
            let label = f
                .run_text
                .clone()
                .unwrap_or_else(|| format!("&Run {}", spec.name));
            p.controls.push(SpecCustomControl {
                id: "finish_run".to_string(),
                kind: CustomControlKindSpec::Checkbox,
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
        }
        launch_stmts.push(Stmt::If {
            cond: Expr::UiGetControl {
                id: Box::new(Expr::str("finish_run")),
            },
            then_body: vec![Stmt::ShellExec {
                verb: Expr::str("open"),
                file: Expr::template(run_cmd.clone()),
                params: f.run_parameters.clone().map(Expr::template),
                show_cmd: ShowWindowCmdSpec::ShowNormal,
                wait: false,
            }],
            else_body: Vec::new(),
        });
    }
    if let Some(ref readme) = f.show_readme {
        if add_controls {
            let label = f
                .show_readme_text
                .clone()
                .unwrap_or_else(|| "&Show Readme".to_string());
            p.controls.push(SpecCustomControl {
                id: "finish_readme".to_string(),
                kind: CustomControlKindSpec::Checkbox,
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
        }
        launch_stmts.push(Stmt::If {
            cond: Expr::UiGetControl {
                id: Box::new(Expr::str("finish_readme")),
            },
            then_body: vec![Stmt::ShellExec {
                verb: Expr::str("open"),
                file: Expr::template(readme.clone()),
                params: None,
                show_cmd: ShowWindowCmdSpec::ShowNormal,
                wait: false,
            }],
            else_body: Vec::new(),
        });
    }
    if !launch_stmts.is_empty() {
        launch_stmts.append(&mut p.on_leave);
        p.on_leave = launch_stmts;
    }
    if add_controls {
        if let (Some(ref link_text), Some(ref link_loc)) = (&f.link_text, &f.link_location) {
            p.controls.push(SpecCustomControl {
                id: "finish_link".to_string(),
                kind: CustomControlKindSpec::Link,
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
}

fn synthesize_default_install_pages(
    spec: &InstallerSpec,
    sections: &[ManifestSection],
    warnings: &mut Vec<String>,
) -> Vec<SpecPage> {
    let mut pages = Vec::new();

    if spec.ui.welcome.is_some() || spec.ui.theme == UiTheme::Mui2 {
        let mut p = SpecPage::new(PageKindSpec::Welcome);
        p.dlg_id = Some(IDD_NATIVE_WELCOME);
        p.full_window = spec.ui.theme == UiTheme::Mui2;
        if let Some(ref w) = spec.ui.welcome {
            p.parms.push(
                w.title
                    .clone()
                    .unwrap_or_else(|| format!("Welcome to {} Setup", spec.name)),
            );
            p.parms
                .push(w.text.clone().unwrap_or_else(|| default_welcome_body(&spec.name)));
            p.next_text = w.next_button_text.clone();
        } else {
            p.parms.push(format!("Welcome to {} Setup", spec.name));
            p.parms.push(default_welcome_body(&spec.name));
        }
        pages.push(p);
    }

    if let Some(ref lic) = spec.ui.license {
        let mut p = SpecPage::new(PageKindSpec::License);
        p.license = Some(lic.clone());
        pages.push(p);
    }

    let visible_sections = sections
        .iter()
        .filter(|s| !s.name.is_empty() && (s.flags & SF_SECGRPEND) == 0)
        .count();
    if visible_sections > 1 || !spec.install_types.is_empty() {
        pages.push(SpecPage::new(PageKindSpec::Components));
    }

    if spec.install_dir.is_some() {
        pages.push(SpecPage::new(PageKindSpec::Directory));
    }

    if let Some(ref sm) = spec.ui.start_menu {
        pages.push(build_start_menu_page(spec, sm));
    }

    pages.push(SpecPage::new(PageKindSpec::InstFiles));
    pages.push(SpecPage::new(PageKindSpec::Completed));

    if spec.ui.finish.is_some() || spec.ui.theme == UiTheme::Mui2 {
        pages.push(build_finish_page(spec, spec.ui.finish.as_ref(), warnings));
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
            menu_op: StartMenuOpSpec::Init,
            args,
            result_var: None,
        },
        Stmt::StartMenu {
            menu_op: StartMenuOpSpec::Show,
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

fn build_finish_page(
    spec: &InstallerSpec,
    finish: Option<&FinishPageSpec>,
    warnings: &mut Vec<String>,
) -> SpecPage {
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
        apply_finish_page_spec(spec, f, &mut p, warnings);
    }

    p
}
