//! Wizard page lowering (`ProcessPages`, `ref/nsis/Source/build.cpp:1886-2194`).

use std::collections::HashMap;

use crate::format::header::{CommonHeader, CH_FLAGS_SILENT, CH_FLAGS_SILENT_LOG};
use crate::format::page::{
    Page, PageWndProc, PF_BACK_ENABLE, PF_BACK_SHOW, PF_CANCEL_ENABLE, PF_DIR_NO_BTN_DISABLE,
    PF_LICENSE_FORCE_SELECTION, PF_LICENSE_NO_FORCE_SELECTION, PF_NEXT_ENABLE, PF_NO_NEXT_FOCUS,
    PF_PAGE_EX, PWP_COMPLETED, PWP_CUSTOM, PWP_INSTFILES, PWP_LICENSE,
};
use crate::format::strings::INST_INSTDIR;
use crate::ir::{
    DirVerifyMode, InstallerIr, LicenseData, LicenseForceSelection, PageIr, PageKind, ProgramIr,
    VariableTable,
};
use crate::lang::{BuiltinStringId, LangTablePlanner, LanguageCatalog, NlfStringId};
use crate::pe::{
    IDD_DIR, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST,
};

use crate::compiler::checked_i32;
use crate::compiler::codegen::lang_prep::load_license_file;
use crate::compiler::codegen::resolve::{resolve_function_addr, resolve_var};
use crate::compiler::codegen::UsedDialogs;
use crate::compiler::error::CompileError;
use crate::compiler::strings::StringPool;

#[inline]
fn has_user_defined(catalog: &LanguageCatalog, id: BuiltinStringId) -> bool {
    catalog.has_inner_override(id) && !catalog.inner_string(id).unwrap_or("").is_empty()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_pages(
    ir: &InstallerIr,
    program: &ProgramIr,
    catalog: &LanguageCatalog,
    header: &CommonHeader,
    function_addrs: &HashMap<String, usize>,
    vars: &VariableTable,
    pool: &mut StringPool,
    planner: &mut LangTablePlanner,
    is_uninstall: bool,
    used_dialogs: &mut UsedDialogs,
) -> Result<Vec<Page>, CompileError> {
    if (header.flags & (CH_FLAGS_SILENT | CH_FLAGS_SILENT_LOG)) != 0 {
        return Ok(Vec::new());
    }

    used_dialogs.main = true;
    planner.define_inner_lang_string(NlfStringId::Branding)?;

    let cfg = &ir.config;
    let prog_label = if is_uninstall { "uninstall" } else { "install" };

    // Build effective list of PageIr (default NSIS pages if empty; auto-append Completed after InstFiles)
    // Mirrors `build.cpp:1919-1955`.
    let effective_irs: Vec<PageIr> = if program.pages.is_empty() {
        let mut defaults = Vec::new();
        if is_uninstall {
            if has_user_defined(catalog, NlfStringId::UninstText) {
                defaults.push(PageIr::new(PageKind::UninstConfirm));
            }
            defaults.push(PageIr::new(PageKind::InstFiles));
            defaults.push(PageIr::new(PageKind::Completed));
        } else {
            if has_user_defined(catalog, NlfStringId::LicenseText)
                && (has_user_defined(catalog, NlfStringId::LicenseData)
                    || ir.resources.license_data.is_some())
            {
                defaults.push(PageIr::new(PageKind::License));
            }
            if has_user_defined(catalog, NlfStringId::CompText) {
                defaults.push(PageIr::new(PageKind::Components));
            }
            if has_user_defined(catalog, NlfStringId::DirText) {
                defaults.push(PageIr::new(PageKind::Directory));
            }
            defaults.push(PageIr::new(PageKind::InstFiles));
            defaults.push(PageIr::new(PageKind::Completed));
        }
        defaults
    } else {
        let mut expanded = Vec::with_capacity(program.pages.len() + 1);
        for (i, p) in program.pages.iter().enumerate() {
            expanded.push(p.clone());
            if p.kind == PageKind::InstFiles {
                let next_is_completed = program
                    .pages
                    .get(i + 1)
                    .is_some_and(|np| np.kind == PageKind::Completed);
                if !next_is_completed {
                    expanded.push(PageIr::new(PageKind::Completed));
                }
            }
        }
        expanded
    };

    if effective_irs.is_empty() {
        return Ok(Vec::new());
    }

    let global_license_res_id: i32 = cfg
        .license_force_selection
        .as_ref()
        .map_or(IDD_LICENSE as i32, |lfs| lfs.dialog_id() as i32);

    let mut pages: Vec<Page> = Vec::with_capacity(effective_irs.len());

    // First pass: convert each PageIr into initial `Page` with explicit overrides
    for (idx, p_ir) in effective_irs.iter().enumerate() {
        let ctx = format!("{prog_label} page #{idx} ({:?})", p_ir.kind);

        let dlg_id = p_ir.effective_dlg_id();
        let mut flags = p_ir.flags;

        if let Some(ref lfs) = p_ir.license_force_selection {
            // An explicit per-page `license_force_selection` acts as a `PageEx license` override
            // so Pass 2 (`build.cpp:2044-2047`) preserves it over global `LicenseForceSelection`.
            flags |= PF_PAGE_EX;
            match lfs {
                LicenseForceSelection::Off => {
                    flags |= PF_LICENSE_NO_FORCE_SELECTION;
                }
                LicenseForceSelection::Checkbox { .. }
                | LicenseForceSelection::RadioButtons { .. } => {
                    flags |= PF_LICENSE_FORCE_SELECTION;
                }
            }
        }
        if p_ir.dir_verify_mode == Some(DirVerifyMode::Leave) {
            flags |= PF_DIR_NO_BTN_DISABLE;
        }

        let prefunc = match p_ir.pre_func {
            Some(ref f) => checked_i32(
                resolve_function_addr(function_addrs, f.as_str(), &format!("{ctx} pre_func"))?,
                "page prefunc",
            )?,
            None => -1,
        };
        let showfunc = match p_ir.show_func {
            Some(ref f) => checked_i32(
                resolve_function_addr(function_addrs, f.as_str(), &format!("{ctx} show_func"))?,
                "page showfunc",
            )?,
            None => -1,
        };
        let leavefunc = match p_ir.leave_func {
            Some(ref f) => checked_i32(
                resolve_function_addr(function_addrs, f.as_str(), &format!("{ctx} leave_func"))?,
                "page leavefunc",
            )?,
            None => -1,
        };

        let caption = opt_str(p_ir.caption.as_deref(), pool, vars, planner)?;
        let back = opt_str(p_ir.back.as_deref(), pool, vars, planner)?;
        let next = opt_str(p_ir.next.as_deref(), pool, vars, planner)?;
        let clicknext = opt_str(p_ir.clicknext.as_deref(), pool, vars, planner)?;
        let cancel = opt_str(p_ir.cancel.as_deref(), pool, vars, planner)?;

        let mut parms = [0i32; 5];
        for (slot, val) in parms.iter_mut().zip(&p_ir.parms) {
            *slot = opt_str(val.as_deref(), pool, vars, planner)?;
        }

        // Per-page LicenseForceSelection text overrides (`parms[2]`, `parms[3]`)
        if let Some(ref lfs) = p_ir.license_force_selection {
            match lfs {
                LicenseForceSelection::Off => {}
                LicenseForceSelection::Checkbox { accept_text } => {
                    if parms[2] == 0 {
                        parms[2] = opt_str(accept_text.as_deref(), pool, vars, planner)?;
                    }
                }
                LicenseForceSelection::RadioButtons {
                    accept_text,
                    decline_text,
                } => {
                    if parms[2] == 0 {
                        parms[2] = opt_str(accept_text.as_deref(), pool, vars, planner)?;
                    }
                    if parms[3] == 0 {
                        parms[3] = opt_str(decline_text.as_deref(), pool, vars, planner)?;
                    }
                }
            }
        }

        // Per-page or global LicenseData (`parms[1]`)
        if p_ir.kind == PageKind::License && parms[1] == 0 {
            let effective_lic = p_ir
                .license_data
                .as_ref()
                .or(ir.resources.license_data.as_ref());
            if let Some(lic) = effective_lic {
                let default_cp = pool.default_codepage();
                parms[1] = match lic {
                    LicenseData::Text(s) | LicenseData::Rtf(s) => {
                        if p_ir.license_data.is_some() {
                            pool.add_license_string(s, default_cp)?
                        } else {
                            planner.define_inner_lang_string(NlfStringId::LicenseData)?
                        }
                    }
                    LicenseData::File(path) => {
                        if p_ir.license_data.is_some() {
                            let content = load_license_file(path, default_cp)?;
                            pool.add_license_string(&content, default_cp)?
                        } else {
                            planner.define_inner_lang_string(NlfStringId::LicenseData)?
                        }
                    }
                    LicenseData::LangString(name) => planner.define_lang_string(name)?,
                };
            }
        }

        // DirVar (`parms[4]` stores variable index for IDD_DIR / IDD_UNINST)
        if matches!(p_ir.kind, PageKind::Directory | PageKind::UninstConfirm) {
            let dir_var = p_ir.dir_verify_var.as_ref().or(cfg.dir_var.as_ref());
            let var_idx = match dir_var {
                Some(v) => resolve_var(vars, v, &ctx)? as i32,
                None => INST_INSTDIR as i32,
            };
            parms[4] = var_idx;
        }

        pages.push(Page {
            dlg_id,
            wndproc_id: p_ir.wndproc_id.to_i32(),
            prefunc,
            showfunc,
            leavefunc,
            flags,
            caption,
            back,
            next,
            clicknext,
            cancel,
            parms,
        });
    }

    // Second pass: NSIS `ProcessPages` default buttons, flags, captions, and parms (`build.cpp:1961-2189`)
    let mut instlog_used = false;
    let has_user_btn_license = has_user_defined(catalog, NlfStringId::BtnLicense);
    let has_user_comp_sub1 = has_user_defined(catalog, NlfStringId::CompSubText1);
    let has_user_comp_sub2 = has_user_defined(catalog, NlfStringId::CompSubText2);

    for i in 0..pages.len() {
        if i > 0 {
            let prev_wndproc = pages[i - 1].wndproc_id;
            let cur_wndproc = pages[i].wndproc_id;

            pages[i].flags |= PF_BACK_SHOW;
            if prev_wndproc != PWP_COMPLETED
                && cur_wndproc != PWP_COMPLETED
                && cur_wndproc != PWP_INSTFILES
            {
                pages[i].flags |= PF_BACK_ENABLE;
            }
            if pages[i].back == 0 {
                pages[i].back = planner.define_inner_lang_string(NlfStringId::BtnBack)?;
            }

            if pages[i - 1].next == 0 {
                let next_id = if prev_wndproc == PWP_LICENSE
                    && ((pages[i - 1].flags & PF_LICENSE_FORCE_SELECTION) == 0
                        || has_user_btn_license)
                {
                    NlfStringId::BtnLicense
                } else if cur_wndproc == PWP_INSTFILES {
                    if is_uninstall {
                        NlfStringId::BtnUninstall
                    } else {
                        NlfStringId::BtnInstall
                    }
                } else {
                    NlfStringId::BtnNext
                };
                pages[i - 1].next = planner.define_inner_lang_string(next_id)?;
            }

            if pages[i - 1].clicknext == 0 {
                let cn_id = if cur_wndproc == PWP_INSTFILES {
                    if is_uninstall {
                        NlfStringId::ClickUninstall
                    } else {
                        NlfStringId::ClickInstall
                    }
                } else {
                    NlfStringId::ClickNext
                };
                pages[i - 1].clicknext = planner.define_inner_lang_string(cn_id)?;
            }
        }

        let p = &mut pages[i];
        if p.wndproc_id != PWP_INSTFILES {
            p.flags |= PF_NEXT_ENABLE;
        }
        if p.cancel == 0 {
            p.cancel = planner.define_inner_lang_string(NlfStringId::BtnCancel)?;
        }
        if p.wndproc_id != PWP_INSTFILES && p.wndproc_id != PWP_COMPLETED {
            p.flags |= PF_CANCEL_ENABLE;
        }

        // Exact `build.cpp:2015-2035` captions table (NSIS uses `SubCaptionOptions` and
        // `SubCaptionDir` for both installer and uninstaller modes).
        if p.caption == 0 && p.wndproc_id != PWP_CUSTOM {
            if let Some(wp) = PageWndProc::from_i32(p.wndproc_id) {
                let cap_id = match (wp, is_uninstall) {
                    (PageWndProc::License, _) => NlfStringId::SubCaptionLicense,
                    (PageWndProc::SelCom, _) => NlfStringId::SubCaptionOptions,
                    (PageWndProc::Dir, _) => NlfStringId::SubCaptionDir,
                    (PageWndProc::InstFiles, false) => NlfStringId::SubCaptionInstFiles,
                    (PageWndProc::InstFiles, true) => NlfStringId::UnSubCaptionInstFiles,
                    (PageWndProc::Uninst, _) => NlfStringId::UnSubCaptionConfirm,
                    (PageWndProc::Completed, false) => NlfStringId::SubCaptionCompleted,
                    (PageWndProc::Completed, true) => NlfStringId::UnSubCaptionCompleted,
                    (PageWndProc::Custom, _) => NlfStringId::Caption,
                };
                p.caption = planner.define_inner_lang_string(cap_id)?;
            }
        }

        match p.dlg_id as u16 {
            IDD_LICENSE | IDD_LICENSE_FSCB | IDD_LICENSE_FSRB => {
                // Exact `build.cpp:2044-2047` global `LicenseForceSelection` application
                if (p.flags & PF_PAGE_EX) == 0
                    || (p.flags & (PF_LICENSE_FORCE_SELECTION | PF_LICENSE_NO_FORCE_SELECTION)) == 0
                {
                    p.dlg_id = global_license_res_id;
                }

                p.flags |= PF_NO_NEXT_FOCUS;
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(NlfStringId::LicenseData)?;
                }
                match p.dlg_id as u16 {
                    IDD_LICENSE => {
                        if p.parms[0] == 0 {
                            p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                                NlfStringId::UnLicenseText
                            } else {
                                NlfStringId::LicenseText
                            })?;
                        }
                        used_dialogs.license_normal = true;
                    }
                    IDD_LICENSE_FSCB => {
                        p.flags |= PF_LICENSE_FORCE_SELECTION;
                        if p.parms[0] == 0 {
                            p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                                NlfStringId::UnLicenseTextFsCb
                            } else {
                                NlfStringId::LicenseTextFsCb
                            })?;
                        }
                        if p.parms[2] == 0 {
                            p.parms[2] =
                                planner.define_inner_lang_string(NlfStringId::BtnLicenseAgree)?;
                        }
                        used_dialogs.license_fscb = true;
                    }
                    IDD_LICENSE_FSRB => {
                        p.flags |= PF_LICENSE_FORCE_SELECTION;
                        if p.parms[0] == 0 {
                            p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                                NlfStringId::UnLicenseTextFsRb
                            } else {
                                NlfStringId::LicenseTextFsRb
                            })?;
                        }
                        if p.parms[2] == 0 {
                            p.parms[2] =
                                planner.define_inner_lang_string(NlfStringId::BtnLicenseAgree)?;
                        }
                        if p.parms[3] == 0 {
                            p.parms[3] = planner
                                .define_inner_lang_string(NlfStringId::BtnLicenseDisagree)?;
                        }
                        used_dialogs.license_fsrb = true;
                    }
                    _ => {}
                }
            }
            IDD_SELCOM => {
                if p.parms[0] == 0 {
                    p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnCompText
                    } else {
                        NlfStringId::CompText
                    })?;
                }
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnCompSubText1
                    } else {
                        NlfStringId::CompSubText1
                    })?;
                }
                if p.parms[2] == 0 {
                    p.parms[2] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnCompSubText2
                    } else {
                        NlfStringId::CompSubText2
                    })?;
                }
                if p.parms[3] == 0 && !is_uninstall && has_user_comp_sub1 {
                    p.parms[3] = p.parms[1];
                }
                if p.parms[4] == 0 && !is_uninstall && has_user_comp_sub2 {
                    p.parms[4] = p.parms[2];
                } else if p.parms[4] == 0 {
                    p.parms[4] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnCompSubText1NoInstTypes
                    } else {
                        NlfStringId::CompSubText1NoInstTypes
                    })?;
                }
                for id in [
                    NlfStringId::SpaceReq,
                    NlfStringId::Byte,
                    NlfStringId::Kilo,
                    NlfStringId::Mega,
                    NlfStringId::Giga,
                ] {
                    planner.define_inner_lang_string(id)?;
                }
                used_dialogs.selcom = true;
            }
            IDD_DIR => {
                if p.parms[0] == 0 {
                    p.parms[0] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnDirText
                    } else {
                        NlfStringId::DirText
                    })?;
                }
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnDirSubText
                    } else {
                        NlfStringId::DirSubText
                    })?;
                }
                if p.parms[2] == 0 {
                    p.parms[2] = planner.define_inner_lang_string(NlfStringId::BtnBrowse)?;
                }
                if p.parms[3] == 0 {
                    p.parms[3] = planner.define_inner_lang_string(if is_uninstall {
                        NlfStringId::UnDirBrowseText
                    } else {
                        NlfStringId::DirBrowseText
                    })?;
                }
                for id in [
                    NlfStringId::SpaceAvail,
                    NlfStringId::SpaceReq,
                    NlfStringId::Byte,
                    NlfStringId::Kilo,
                    NlfStringId::Mega,
                    NlfStringId::Giga,
                ] {
                    planner.define_inner_lang_string(id)?;
                }
                used_dialogs.dir = true;
            }
            IDD_INSTFILES => {
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(NlfStringId::BtnDetails)?;
                }
                if p.parms[2] == 0 {
                    p.parms[2] = planner.define_inner_lang_string(NlfStringId::Completed)?;
                }
                planner.define_inner_lang_string(NlfStringId::CopyDetails)?;
                used_dialogs.instlog = true;
                instlog_used = true;
            }
            IDD_UNINST => {
                if p.parms[0] == 0 {
                    p.parms[0] = planner.define_inner_lang_string(NlfStringId::UninstText)?;
                }
                if p.parms[1] == 0 {
                    p.parms[1] = planner.define_inner_lang_string(NlfStringId::UninstSubText)?;
                }
                used_dialogs.uninstconfirm = true;
            }
            _ => {}
        }

        p.flags &= !PF_PAGE_EX;
    }

    // Last page finalization (`build.cpp:2171-2189`)
    let last_idx = pages.len() - 1;
    if pages[last_idx].next == 0 {
        pages[last_idx].next = planner.define_inner_lang_string(NlfStringId::BtnClose)?;
    }
    if pages[last_idx].wndproc_id == PWP_COMPLETED && last_idx > 0 {
        pages[last_idx - 1].next = planner.define_inner_lang_string(NlfStringId::BtnClose)?;
    }
    let enable_cancel = if is_uninstall {
        cfg.uninst_enable_last_page_cancel
    } else {
        cfg.enable_last_page_cancel
    };
    if !enable_cancel && instlog_used {
        pages[last_idx].flags &= !PF_CANCEL_ENABLE;
    }

    Ok(pages)
}

fn opt_str(
    s: Option<&str>,
    pool: &mut StringPool,
    vars: &VariableTable,
    planner: &mut LangTablePlanner,
) -> Result<i32, CompileError> {
    match s {
        Some(text) if !text.is_empty() => pool.add_string(text, vars, planner),
        _ => Ok(0),
    }
}
