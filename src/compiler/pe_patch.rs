//! Stub PE patching via `rsis::pe`: `ChangeUI` dialogs, `AddBrandingImage`,
//! `InstProgressFlags smooth`, unused dialog pruning, `WindowIcon`, `SetFont`, per-language
//! RTL/font dialog cloning, `CheckBitmap`, `VersionInfo`, `Manifest`, `Icon` / `UninstallIcon`
//! / `ExtraIcon`, arbitrary `ResourcePatch`es, conditional `.ndata` virtual-size resize,
//! PE header metadata, and 512-byte alignment padding.

use crate::format::header::NSIS_MAX_STRLEN;
use crate::format::overlay::OVERLAY_ALIGNMENT;
use crate::ir::{
    CrcCheckMode, InstallerIr, ResourcePatch, ResourcePatchData, ResourcePatchId, UiDialogTarget,
};
use crate::lang::ResolvedLangTables;
use crate::pe::{
    apply_font_to_dialogs, copy_ui_dialogs_with_options, BitmapEditor, DialogTemplate, IconEditor,
    IconGroup, PeError, ResourceEditor, ResourceId, ALL_LANG_ID, ALL_UI_DIALOG_MAPPINGS, ES_RIGHT,
    IDB_BITMAP1, IDC_BRANDIMAGE, IDC_DIR, IDC_PROGRESS, IDD_DIR, IDD_INST, IDD_INSTFILES,
    IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST, IDD_VERIFY,
    IDI_ICON2, IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,
    IMAGE_DLLCHARACTERISTICS_NO_SEH, IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
    IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE, NSIS_DEFAULT_LANG, NSIS_VARS_SECTION,
    RT_BITMAP, RT_DIALOG, RT_GROUP_ICON, RT_VERSION, VS_VERSION_INFO_ID, WS_EX_LEFTSCROLLBAR,
    WS_EX_RIGHT, WS_EX_RTLREADING,
};

use crate::compiler::codegen::UsedDialogs;
use crate::compiler::error::CompileError;
use crate::compiler::options::{resolve_default_uninst_icon, resolve_ui_path, CompileOptions};

/// Win32 progress bar `PBS_SMOOTH` style (`Source/Platform.h`).
const PBS_SMOOTH: u32 = 0x0000_0001;

/// Standard NSIS dialog resource IDs eligible for `SetFont` and per-language RTL/font cloning.
const STANDARD_DIALOG_IDS: [u16; 9] = [
    IDD_LICENSE,
    IDD_LICENSE_FSRB,
    IDD_LICENSE_FSCB,
    IDD_SELCOM,
    IDD_DIR,
    IDD_UNINST,
    IDD_INSTFILES,
    IDD_INST,
    IDD_VERIFY,
];

/// Output of patching the stub PE image.
#[derive(Debug)]
pub(crate) struct PePatchResult {
    /// Patched PE image padded with zeroes to a 512-byte (`OVERLAY_ALIGNMENT`) boundary.
    pub pe_bytes_padded: Vec<u8>,
    /// Branding image control ID discovered in `IDD_INST` (or `Some(IDC_BRANDIMAGE)` after `AddBrandingImage`).
    pub branding_image_id: Option<u16>,
    /// Whether `.ndata` existed in the stub and was resized for user variables.
    pub resized_ndata: bool,
    /// Installer icon group embedded at `IDI_ICON2`, if present.
    pub inst_icon: Option<IconGroup>,
    /// Uninstaller icon group reserved alongside `inst_icon`, if an uninstaller is being built.
    pub uninst_icon: Option<IconGroup>,
}

/// Apply all IR PE resource customizations, dialog transforms, metadata updates, and optional
/// `.ndata` sizing to `stub_bytes`.
pub(crate) fn patch_stub_pe(
    stub_bytes: &[u8],
    ir: &InstallerIr,
    opts: &CompileOptions,
    used_dialogs: UsedDialogs,
    resolved_lang_tables: &ResolvedLangTables,
    has_uninstaller: bool,
) -> Result<PePatchResult, CompileError> {
    let config = &ir.config;
    let resources = &ir.resources;
    let unicode = config.unicode;
    let is_64bit = config.target_arch.is_64bit();

    let mut editor = ResourceEditor::from_pe_bytes(stub_bytes)?;
    let mut branding_image_id: Option<u16> = None;

    // 1. UI dialog replacements (`ChangeUI all` / `ChangeUI dlg_id`)
    if let Some(ref ui_file) = resources.ui_file {
        let resolved = resolve_ui_path(ui_file, opts);
        let ui_bytes = CompileError::read_file_bytes("UI executable", &resolved)?;
        let res = copy_ui_dialogs_with_options(
            &mut editor,
            &ui_bytes,
            ALL_UI_DIALOG_MAPPINGS,
            unicode,
            true,
            NSIS_DEFAULT_LANG,
        )?;
        if res.branding_image_id.is_some() {
            branding_image_id = res.branding_image_id;
        }
    }

    for ov in &resources.ui_dialog_overrides {
        let resolved = resolve_ui_path(&ov.ui_file, opts);
        let ui_bytes = CompileError::read_file_bytes("UI dialog override executable", &resolved)?;
        let mappings: &[(u16, u16)] = match ov.target {
            UiDialogTarget::All => ALL_UI_DIALOG_MAPPINGS,
            UiDialogTarget::DialogId(id) => {
                let single = [(id, id)];
                let res = copy_ui_dialogs_with_options(
                    &mut editor,
                    &ui_bytes,
                    &single,
                    unicode,
                    true,
                    NSIS_DEFAULT_LANG,
                )?;
                if res.branding_image_id.is_some() {
                    branding_image_id = res.branding_image_id;
                }
                continue;
            }
        };
        let res = copy_ui_dialogs_with_options(
            &mut editor,
            &ui_bytes,
            mappings,
            unicode,
            true,
            NSIS_DEFAULT_LANG,
        )?;
        if res.branding_image_id.is_some() {
            branding_image_id = res.branding_image_id;
        }
    }

    // Discover branding image control in existing IDD_INST if not yet discovered
    if branding_image_id.is_none() {
        if let Some(raw_inst) = editor.get_resource(RT_DIALOG, IDD_INST, NSIS_DEFAULT_LANG) {
            if let Ok(dlg) = DialogTemplate::parse(raw_inst) {
                branding_image_id = dlg.find_branding_image_id();
            }
        }
    }

    // 2. AddBrandingImage controls on IDD_INST
    if !resources.branding_images.is_empty() {
        if let Some(raw_inst) = editor
            .get_resource(RT_DIALOG, IDD_INST, NSIS_DEFAULT_LANG)
            .map(ToOwned::to_owned)
        {
            let mut dlg = DialogTemplate::parse(&raw_inst)?;
            for spec in &resources.branding_images {
                let size_dlu = i16::try_from(spec.size).unwrap_or(i16::MAX);
                let pad_dlu = i16::try_from(spec.padding.unwrap_or(2)).unwrap_or(2);
                dlg.add_branding_image(spec.position, size_dlu, pad_dlu);
            }
            editor.update_resource(
                RT_DIALOG,
                IDD_INST,
                NSIS_DEFAULT_LANG,
                dlg.to_bytes_for_target(unicode),
            );
            branding_image_id = Some(IDC_BRANDIMAGE);
        }
    }

    // 3. InstProgressFlags smooth (`PBS_SMOOTH` on `IDC_PROGRESS` in `IDD_INSTFILES`)
    if config.inst_progress_flags.smooth {
        if let Some(raw_dlg) = editor
            .get_resource(RT_DIALOG, IDD_INSTFILES, NSIS_DEFAULT_LANG)
            .map(ToOwned::to_owned)
        {
            let mut dlg = DialogTemplate::parse(&raw_dlg)?;
            if let Some(prog) = dlg.get_item_mut(IDC_PROGRESS) {
                prog.style |= PBS_SMOOTH;
                editor.update_resource(
                    RT_DIALOG,
                    IDD_INSTFILES,
                    NSIS_DEFAULT_LANG,
                    dlg.to_bytes_for_target(unicode),
                );
            }
        }
    }

    // 4. Prune unused standard dialogs and apply `WindowIcon off` (`build.cpp:2208-2270`)
    let dialog_usage: [(u16, bool, bool); 8] = [
        (IDD_LICENSE, used_dialogs.license_normal, true),
        (IDD_LICENSE_FSRB, used_dialogs.license_fsrb, true),
        (IDD_LICENSE_FSCB, used_dialogs.license_fscb, true),
        (IDD_SELCOM, used_dialogs.selcom, true),
        (IDD_DIR, used_dialogs.dir, true),
        (IDD_UNINST, used_dialogs.uninstconfirm, true),
        (IDD_INSTFILES, used_dialogs.instlog, true),
        (IDD_INST, used_dialogs.main, false),
    ];

    for (dlg_id, is_used, can_remove_window_icon) in dialog_usage {
        if !is_used {
            editor.delete_resource(RT_DIALOG, dlg_id, NSIS_DEFAULT_LANG);
        } else if can_remove_window_icon && !config.window_icon {
            if let Some(raw_dlg) = editor
                .get_resource(RT_DIALOG, dlg_id, NSIS_DEFAULT_LANG)
                .map(ToOwned::to_owned)
            {
                let mut dlg = DialogTemplate::parse(&raw_dlg)?;
                if dlg.remove_window_icon() {
                    editor.update_resource(
                        RT_DIALOG,
                        dlg_id,
                        NSIS_DEFAULT_LANG,
                        dlg.to_bytes_for_target(unicode),
                    );
                }
            }
        }
    }

    if !used_dialogs.selcom && resources.check_bitmap.is_none() {
        editor.delete_resource(RT_BITMAP, IDB_BITMAP1, NSIS_DEFAULT_LANG);
    }
    if config.crc_check == CrcCheckMode::Off {
        editor.delete_resource(RT_DIALOG, IDD_VERIFY, NSIS_DEFAULT_LANG);
    }

    // 5. Global `SetFont` and per-language font / RTL dialog cloning (`lang.cpp:749-816`)
    if let Some(ref font) = config.set_font {
        let size_u16 = u16::try_from(font.size).map_err(|_| {
            CompileError::Overflow(format!("SetFont size {} exceeds u16::MAX", font.size))
        })?;
        apply_font_to_dialogs(
            &mut editor,
            &STANDARD_DIALOG_IDS,
            &font.face_name,
            size_u16,
            unicode,
            NSIS_DEFAULT_LANG,
        )?;
    }

    let has_global_font = config.set_font.is_some();
    for table in &resolved_lang_tables.tables {
        let needs_font = !has_global_font && table.font_name.is_some();
        let needs_rtl = table.rtl;
        if !needs_font && !needs_rtl {
            continue;
        }
        for &dlg_id in &STANDARD_DIALOG_IDS {
            let Some(raw_dlg) = editor
                .get_resource(RT_DIALOG, dlg_id, NSIS_DEFAULT_LANG)
                .map(ToOwned::to_owned)
            else {
                continue;
            };
            let mut dlg = DialogTemplate::parse(&raw_dlg)?;
            if needs_font {
                if let Some(ref fname) = table.font_name {
                    let fsize = u16::try_from(table.font_size.unwrap_or(8)).unwrap_or(8);
                    dlg.set_font(fname, fsize);
                }
            }
            if needs_rtl {
                dlg.convert_to_rtl();
                // Keep directory edit box LTR in RTL dialogs (`lang.cpp:796-805`)
                if dlg_id == IDD_DIR {
                    if let Some(dir_ctrl) = dlg.get_item_mut(IDC_DIR) {
                        dir_ctrl.ex_style &= !(WS_EX_RIGHT | WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR);
                        dir_ctrl.style &= !ES_RIGHT;
                    }
                }
            }
            let target_dlg_id = i32::from(dlg_id) + table.dlg_offset;
            let target_u16 = u16::try_from(target_dlg_id).map_err(|_| {
                CompileError::Overflow(format!(
                    "cloned language dialog resource ID {target_dlg_id} out of u16 range"
                ))
            })?;
            editor.update_resource(
                RT_DIALOG,
                target_u16,
                NSIS_DEFAULT_LANG,
                dlg.to_bytes_for_target(unicode),
            );
        }
    }

    // 6. CheckBitmap (`RT_BITMAP`, `IDB_BITMAP1`)
    if let Some(ref bmp_path) = resources.check_bitmap {
        let bmp_bytes = CompileError::read_file_bytes("CheckBitmap", bmp_path)?;
        BitmapEditor::update_check_bitmap(&mut editor, &bmp_bytes)?;
    }

    // 7. VersionInfo (`RT_VERSION`, ID `1`)
    if let Some(ref vi_spec) = resources.version_info {
        let builder = vi_spec.to_builder()?;
        if builder.tables().is_empty() {
            if vi_spec.product_version.is_some()
                || vi_spec.file_version.is_some()
                || vi_spec.fixed_info.is_some()
            {
                let blob = builder.export_fixed_only();
                editor.update_resource(RT_VERSION, VS_VERSION_INFO_ID, NSIS_DEFAULT_LANG, blob);
            }
        } else {
            builder.apply_to_pe(&mut editor);
        }
    }

    // 8. Manifest (`RT_MANIFEST`, ID `1`)
    let mut manifest_spec = resources.manifest.clone();
    if config.xp_style {
        manifest_spec.xp_style = true;
    }
    let manifest_builder = manifest_spec.to_builder()?;
    manifest_builder.apply_to_pe_default_lang(&mut editor);

    // 9. Main Icon, UninstallIcon slot reservation, and ExtraIcons
    let inst_icon: Option<IconGroup> = if let Some(ref ico_path) = resources.icon {
        let bytes = CompileError::read_file_bytes("installer icon", ico_path)?;
        Some(IconGroup::from_ico_bytes(&bytes)?)
    } else if editor
        .resource_exists(RT_GROUP_ICON, IDI_ICON2, NSIS_DEFAULT_LANG)
        .is_some()
    {
        Some(IconEditor::load_from_pe(
            &editor,
            IDI_ICON2,
            NSIS_DEFAULT_LANG,
        )?)
    } else {
        None
    };

    let uninst_icon: Option<IconGroup> = if has_uninstaller {
        if let Some(ref uico_path) = resources.uninstall_icon {
            let bytes = CompileError::read_file_bytes("uninstaller icon", uico_path)?;
            Some(IconGroup::from_ico_bytes(&bytes)?)
        } else if let Some(default_bytes) = resolve_default_uninst_icon(opts) {
            Some(IconGroup::from_ico_bytes(&default_bytes)?)
        } else {
            inst_icon.clone()
        }
    } else {
        None
    };

    if let Some(ref inst_grp) = inst_icon {
        IconEditor::set_main_icon(&mut editor, IDI_ICON2, inst_grp, uninst_icon.as_ref())?;
    }

    for extra in &resources.extra_icons {
        let bytes = CompileError::read_file_bytes("extra icon", &extra.path)?;
        let lang_id = extra.lang_id.unwrap_or(NSIS_DEFAULT_LANG);
        IconEditor::set_extra_icon(&mut editor, extra.resource_id, lang_id, &bytes)?;
    }

    // 10. General ResourcePatches (`PEAddResource`, `PERemoveResource`, custom `DialogTemplate`)
    for patch in &resources.resource_patches {
        match patch {
            ResourcePatch::Add {
                res_type,
                res_name,
                lang_id,
                data,
                overwrite,
            } => {
                let rt = to_resource_id(res_type);
                let rn = to_resource_id(res_name);
                if !overwrite && editor.resource_exists(rt.clone(), rn.clone(), *lang_id).is_some()
                {
                    return Err(CompileError::InvalidConfig(format!(
                        "PE resource ({rt}, {rn}, lang={lang_id}) already exists and overwrite=false"
                    )));
                }
                let bytes = match data {
                    ResourcePatchData::Bytes(b) => b.clone(),
                    ResourcePatchData::File(p) => {
                        CompileError::read_file_bytes("PE resource patch file", p)?
                    }
                };
                editor.update_resource(rt, rn, *lang_id, bytes);
            }
            ResourcePatch::Remove {
                res_type,
                res_name,
                lang_id,
                no_errors,
            } => {
                let rt = to_resource_id(res_type);
                let rn = to_resource_id(res_name);
                let target_lang = lang_id.unwrap_or(ALL_LANG_ID);
                let deleted = editor.delete_resource(rt.clone(), rn.clone(), target_lang);
                if !deleted && !no_errors {
                    return Err(CompileError::Pe(PeError::ResourceNotFound {
                        res_type: rt.to_string(),
                        name: rn.to_string(),
                        lang: target_lang,
                    }));
                }
            }
            ResourcePatch::DialogTemplate {
                dlg_id,
                lang_id,
                template,
            } => {
                editor.update_resource(
                    RT_DIALOG,
                    *dlg_id,
                    *lang_id,
                    template.to_bytes_for_target(unicode),
                );
            }
        }
    }

    // 11. Conditionally resize `.ndata` for NSIS C stubs ONLY IF `.ndata` exists!
    // Rust `stub` allocates `g_usrvars` on the heap and omits `.ndata`.
    let has_ndata = editor.headers().section_by_name(NSIS_VARS_SECTION).is_some();
    let resized_ndata = if has_ndata {
        let char_size = if unicode { 2usize } else { 1usize };
        let ndata_bytes = ir
            .variables
            .total_var_count()
            .checked_mul(NSIS_MAX_STRLEN * char_size)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                CompileError::Overflow("total variable buffer size exceeds u32::MAX".into())
            })?;
        editor.set_section_virtual_size(NSIS_VARS_SECTION, ndata_bytes)?;
        true
    } else {
        false
    };

    // 12. Update PE optional header metadata (`build.cpp:2439-2451`)
    let mut default_dc = IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE
        | IMAGE_DLLCHARACTERISTICS_NO_SEH
        | IMAGE_DLLCHARACTERISTICS_NX_COMPAT
        | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
    if is_64bit {
        default_dc |= IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA;
    }

    let dll_characteristics = if has_ndata {
        Some(
            (default_dc | config.pe_dll_characteristics_add)
                & !config.pe_dll_characteristics_remove,
        )
    } else if config.pe_dll_characteristics_add != 0 || config.pe_dll_characteristics_remove != 0 {
        let existing = editor.headers().optional_header.dll_characteristics;
        Some(
            (existing | config.pe_dll_characteristics_add)
                & !config.pe_dll_characteristics_remove,
        )
    } else {
        None
    };

    editor.set_pe_header_metadata(Some((6, 0)), config.pe_subsys_version, dll_characteristics);

    // 13. Rebuild `.rsrc`, recalculate PE checksum, and pad to 512-byte overlay alignment
    let mut pe_bytes_padded = editor.save()?;
    let rem = pe_bytes_padded.len() % OVERLAY_ALIGNMENT;
    if rem != 0 {
        pe_bytes_padded.resize(pe_bytes_padded.len() + (OVERLAY_ALIGNMENT - rem), 0);
    }

    Ok(PePatchResult {
        pe_bytes_padded,
        branding_image_id,
        resized_ndata,
        inst_icon,
        uninst_icon,
    })
}

fn to_resource_id(id: &ResourcePatchId) -> ResourceId {
    match id {
        ResourcePatchId::Id(n) => ResourceId::Id(*n),
        ResourcePatchId::Name(s) => ResourceId::Name(s.clone()),
    }
}
