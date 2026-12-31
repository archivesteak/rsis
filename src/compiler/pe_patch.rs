//! Stub PE patching via `rsis::pe`: Classic & MUI2 dialogs, native RSIS dialogs (`112..=114`),
//! `AddBrandingImage`, `InstProgressFlags smooth`, unused dialog pruning, `WindowIcon`, `SetFont`,
//! per-language RTL/font dialog cloning, `CheckBitmap`, `VersionInfo`, `Manifest`,
//! `Icon` / `UninstallIcon` / `ExtraIcon`, arbitrary `ResourcePatch`es, hardened PE header metadata,
//! checksum recalculation, and 512-byte `RSISPAK` overlay alignment padding.
//!
//! Pure Unicode RSIS pipeline: zero `.ndata` patching, zero ANSI codepaths, zero `Nullsoft` branding.

use rsis_core::common::{
    IDB_BITMAP1, IDC_BRANDIMAGE, IDC_DIR, IDC_PROGRESS, IDC_VERSTR, IDD_CUSTOM_HOST, IDD_DIR,
    IDD_FINISH, IDD_INST, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB,
    IDD_SELCOM, IDD_UNINST, IDD_VERIFY, IDD_WELCOME, IDI_ICON2,
};
use rsis_core::pak::OVERLAY_ALIGNMENT;
use rsis_core::vm::DEFAULT_BRANDING_VERSION;
use pe_rs::{
    apply_font_to_dialogs, build_mui2_dialogs_with_options, copy_ui_dialogs_with_options,
    BitmapEditor, BrandingPosition, DialogTemplate, IconEditor, IconGroup, PeError,
    ResourceEditor, ResourceId, ALL_LANG_ID, ALL_UI_DIALOG_MAPPINGS, ANY_LANG_ID, DEFAULT_LANG_ID,
    ES_CENTER, ES_RIGHT, IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, IMAGE_DLLCHARACTERISTICS_NO_SEH,
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT, IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE, RT_BITMAP,
    RT_DIALOG, RT_GROUP_ICON, RT_MANIFEST, RT_MANIFEST_ID, RT_VERSION, VS_VERSION_INFO_ID,
    WS_EX_LEFTSCROLLBAR, WS_EX_RTLREADING,
};

use crate::compiler::build_unit::{
    AddResourceMode, BrandingTrimMode, BuildConfig, CrcCheckMode, LayoutUnit, Mui2PePreset,
    PeResourcePlan, PlannedLanguageInfo, ResourcePatch, ResourcePatchData, ResourcePatchId,
    UiDialogTarget, UsedDialogs,
};
use crate::compiler::error::CompileError;
use crate::compiler::options::{resolve_default_uninst_icon, resolve_ui_path, CompileOptions};

// Built-in zlib/libpng-licensed MUI2 graphics assets (zero external NSIS installation required).
const MUI2_DEFAULT_WIZARD_BMP: &[u8] = include_bytes!("assets/mui2_wizard.bmp");
const MUI2_DEFAULT_CHECKS_BMP: &[u8] = include_bytes!("assets/mui2_checks.bmp");

// Built-in RSIS default installer & uninstaller icons (Crisp Royal blue works on both light & dark).
const RSIS_DEFAULT_INSTALL_ICO: &[u8] = include_bytes!("assets/rsis_install.ico");
const RSIS_DEFAULT_UNINSTALL_ICO: &[u8] = include_bytes!("assets/rsis_uninstall.ico");

/// Win32 progress bar `PBS_SMOOTH` style.
const PBS_SMOOTH: u32 = 0x0000_0001;

/// Standard Classic (`102..=111`) and Native (`112..=114`) dialog resource IDs eligible for
/// `SetFont` and per-language RTL/font cloning.
const STANDARD_DIALOG_IDS: [u16; 12] = [
    IDD_LICENSE,
    IDD_LICENSE_FSRB,
    IDD_LICENSE_FSCB,
    IDD_SELCOM,
    IDD_DIR,
    IDD_UNINST,
    IDD_INSTFILES,
    IDD_INST,
    IDD_VERIFY,
    IDD_WELCOME,
    IDD_FINISH,
    IDD_CUSTOM_HOST,
];

/// Output of patching the stub PE image.
#[derive(Debug)]
pub(crate) struct PePatchResult {
    /// Patched PE image padded with zeroes to a 512-byte (`OVERLAY_ALIGNMENT`) boundary.
    pub pe_bytes_padded: Vec<u8>,
    /// Branding image control ID discovered in `IDD_INST` (or `Some(IDC_BRANDIMAGE)` after `AddBrandingImage`).
    pub branding_image_id: Option<u16>,
    /// Installer icon group embedded at `IDI_ICON2`, if present.
    pub inst_icon: Option<IconGroup>,
    /// Uninstaller icon group reserved alongside `inst_icon`, if an uninstaller is being built.
    pub uninst_icon: Option<IconGroup>,
    /// Non-fatal warnings emitted during PE/dialog patching.
    pub warnings: Vec<String>,
}

/// Apply all PE resource customizations, dialog transforms, icons, version info, manifest,
/// PE hardening, checksum update, and 512-byte alignment padding to `stub_bytes`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn patch_stub_pe(
    stub_bytes: &[u8],
    config: &BuildConfig,
    resources: &PeResourcePlan,
    mui2_preset: Option<Mui2PePreset>,
    opts: &CompileOptions,
    used_dialogs: UsedDialogs,
    planned_languages: &[PlannedLanguageInfo],
    has_uninstaller: bool,
) -> Result<PePatchResult, CompileError> {
    let is_64bit = config.target_arch.is_64bit();

    let mut editor = ResourceEditor::from_pe_bytes(stub_bytes)?;
    let mut branding_image_id: Option<u16> = None;
    let mut warnings: Vec<String> = Vec::new();

    // 1. UI dialog replacements (built-in native MUI2 preset, or explicit `ChangeUI all` / `ChangeUI dlg_id`)
    if let Some(ref ui_file) = resources.ui_file {
        let resolved = resolve_ui_path(ui_file, opts);
        let ui_bytes = CompileError::read_file_bytes("UI executable", &resolved)?;
        let res = copy_ui_dialogs_with_options(
            &mut editor,
            &ui_bytes,
            ALL_UI_DIALOG_MAPPINGS,
            true,
            DEFAULT_LANG_ID,
        )?;
        if res.branding_image_id.is_some() {
            branding_image_id = res.branding_image_id;
        }
    } else if let Some(mui2) = mui2_preset {
        for (dlg_id, tpl) in
            build_mui2_dialogs_with_options(mui2.header_mode, mui2.window_size, mui2.resizable)
        {
            editor.try_update_resource(RT_DIALOG, dlg_id, DEFAULT_LANG_ID, tpl.try_to_bytes()?)?;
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
                    true,
                    DEFAULT_LANG_ID,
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
            true,
            DEFAULT_LANG_ID,
        )?;
        if res.branding_image_id.is_some() {
            branding_image_id = res.branding_image_id;
        }
    }

    // Discover branding image control in existing IDD_INST if not yet discovered.
    if branding_image_id.is_none() {
        if let Some(raw_inst) = editor.get_resource(RT_DIALOG, IDD_INST, DEFAULT_LANG_ID) {
            if let Ok(dlg) = DialogTemplate::parse(raw_inst) {
                branding_image_id = dlg.find_branding_image_id();
            }
        }
    }

    // 2. AddBrandingImage controls on IDD_INST
    if !resources.branding_images.is_empty() {
        if let Some(raw_inst) = editor
            .get_resource(RT_DIALOG, IDD_INST, DEFAULT_LANG_ID)
            .map(ToOwned::to_owned)
        {
            let mut dlg = DialogTemplate::parse(&raw_inst)?;
            for spec in &resources.branding_images {
                let raw_size = i16::try_from(spec.size).unwrap_or(i16::MAX);
                let size_dlu = match spec.unit {
                    LayoutUnit::Pixels => {
                        let (dlu_x, dlu_y) = dlg.pixels_to_dlg_units(raw_size, raw_size);
                        match spec.position {
                            BrandingPosition::Left | BrandingPosition::Right => dlu_x,
                            BrandingPosition::Top | BrandingPosition::Bottom => dlu_y,
                        }
                    }
                    LayoutUnit::DialogUnits => raw_size,
                };
                let pad_dlu = i16::try_from(spec.padding.unwrap_or(2)).unwrap_or(2);
                dlg.add_branding_image(spec.position, size_dlu, pad_dlu);
            }
            editor.try_update_resource(RT_DIALOG, IDD_INST, DEFAULT_LANG_ID, dlg.try_to_bytes()?)?;
            branding_image_id = Some(IDC_BRANDIMAGE as u16);
        }
    }

    // 2b. BrandingText `/TRIMLEFT` | `/TRIMRIGHT` | `/TRIMCENTER` on `IDC_VERSTR`
    if config.branding_text_trim != BrandingTrimMode::None {
        if let Some(raw_inst) = editor
            .get_resource(RT_DIALOG, IDD_INST, DEFAULT_LANG_ID)
            .map(ToOwned::to_owned)
        {
            let mut dlg = DialogTemplate::parse(&raw_inst)?;
            let branding_str = match config.branding_text.as_deref() {
                Some(s) if !s.is_empty() => s.to_string(),
                _ => format!("RSIS Installer {DEFAULT_BRANDING_VERSION}"),
            };
            let (text_w_dlu, text_h_dlu) = estimate_string_size_dlu(&dlg, &branding_str);
            let new_w = text_w_dlu.saturating_add(4);
            let new_h = text_h_dlu.saturating_add(2);
            if let Some(item) = dlg.get_item_mut(IDC_VERSTR as u16) {
                let old_w = item.width;
                match config.branding_text_trim {
                    BrandingTrimMode::None => {}
                    BrandingTrimMode::Left => {
                        item.x = item.x.saturating_add(old_w.saturating_sub(new_w));
                        item.width = new_w;
                        item.height = new_h;
                    }
                    BrandingTrimMode::Right => {
                        item.width = new_w;
                        item.height = new_h;
                    }
                    BrandingTrimMode::Center => {
                        item.x = item.x.saturating_add((old_w / 2).saturating_sub(new_w / 2));
                        item.width = new_w;
                        item.height = new_h;
                    }
                }
                if item.width > old_w {
                    warnings.push(format!(
                        "BrandingText: \"{branding_str}\" is too long, trimming has expanded the label"
                    ));
                }
                editor.try_update_resource(
                    RT_DIALOG,
                    IDD_INST,
                    DEFAULT_LANG_ID,
                    dlg.try_to_bytes()?,
                )?;
            }
        }
    }

    // 3. InstProgressFlags smooth (`PBS_SMOOTH` on `IDC_PROGRESS` in `IDD_INSTFILES`)
    if config.inst_progress_flags.smooth {
        if let Some(raw_dlg) = editor
            .get_resource(RT_DIALOG, IDD_INSTFILES, DEFAULT_LANG_ID)
            .map(ToOwned::to_owned)
        {
            let mut dlg = DialogTemplate::parse(&raw_dlg)?;
            if let Some(prog) = dlg.get_item_mut(IDC_PROGRESS as u16) {
                prog.style |= PBS_SMOOTH;
                editor.try_update_resource(
                    RT_DIALOG,
                    IDD_INSTFILES,
                    DEFAULT_LANG_ID,
                    dlg.try_to_bytes()?,
                )?;
            }
        }
    }

    // 4. Prune unused Classic & Native dialogs and apply `WindowIcon off`
    let dialog_usage: [(u16, bool, bool); 11] = [
        (IDD_LICENSE, used_dialogs.license_normal, true),
        (IDD_LICENSE_FSRB, used_dialogs.license_fsrb, true),
        (IDD_LICENSE_FSCB, used_dialogs.license_fscb, true),
        (IDD_SELCOM, used_dialogs.selcom, true),
        (IDD_DIR, used_dialogs.dir, true),
        (IDD_UNINST, used_dialogs.uninstconfirm, true),
        (IDD_INSTFILES, used_dialogs.instlog, true),
        (IDD_INST, used_dialogs.main, false),
        (IDD_WELCOME, used_dialogs.welcome, true),
        (IDD_FINISH, used_dialogs.finish, true),
        (IDD_CUSTOM_HOST, used_dialogs.native_custom, true),
    ];

    for (dlg_id, is_used, can_remove_window_icon) in dialog_usage {
        if !is_used {
            editor.delete_resource(RT_DIALOG, dlg_id, DEFAULT_LANG_ID);
        } else if can_remove_window_icon && !config.window_icon {
            if let Some(raw_dlg) = editor
                .get_resource(RT_DIALOG, dlg_id, DEFAULT_LANG_ID)
                .map(ToOwned::to_owned)
            {
                let mut dlg = DialogTemplate::parse(&raw_dlg)?;
                if dlg.remove_window_icon() {
                    editor.try_update_resource(
                        RT_DIALOG,
                        dlg_id,
                        DEFAULT_LANG_ID,
                        dlg.try_to_bytes()?,
                    )?;
                }
            }
        }
    }

    if !used_dialogs.selcom && resources.check_bitmap.is_none() {
        editor.delete_resource(RT_BITMAP, IDB_BITMAP1, DEFAULT_LANG_ID);
    }
    // Keep `IDD_VERIFY` in solid mode or when integrity verification is enabled.
    if !config.solid && config.crc_check == CrcCheckMode::Off {
        editor.delete_resource(RT_DIALOG, IDD_VERIFY, DEFAULT_LANG_ID);
    }

    // 5. Global `SetFont` and per-language font / RTL dialog cloning
    if let Some(ref font) = config.set_font {
        let size_u16 = u16::try_from(font.size).map_err(|_| {
            CompileError::Overflow(format!("SetFont size {} exceeds u16::MAX", font.size))
        })?;
        apply_font_to_dialogs(
            &mut editor,
            &STANDARD_DIALOG_IDS,
            &font.face_name,
            size_u16,
            DEFAULT_LANG_ID,
        )?;
    }

    let has_global_font = config.set_font.is_some();
    for lang in planned_languages {
        let needs_font = !has_global_font && lang.font_name.is_some();
        let needs_rtl = lang.rtl;
        if !needs_font && !needs_rtl {
            continue;
        }
        for &dlg_id in &STANDARD_DIALOG_IDS {
            let Some(raw_dlg) = editor
                .get_resource(RT_DIALOG, dlg_id, DEFAULT_LANG_ID)
                .map(ToOwned::to_owned)
            else {
                continue;
            };
            let mut dlg = DialogTemplate::parse(&raw_dlg)?;
            if needs_font {
                if let Some(ref fname) = lang.font_name {
                    let fsize = lang.font_size.unwrap_or(8);
                    dlg.set_font(fname, fsize);
                }
            }
            if needs_rtl {
                dlg.convert_to_rtl();
                // Keep directory edit box LTR in RTL dialogs.
                if dlg_id == IDD_DIR {
                    if let Some(dir_ctrl) = dlg.get_item_mut(IDC_DIR as u16) {
                        if (dir_ctrl.style & ES_CENTER) == 0 {
                            dir_ctrl.style ^= ES_RIGHT;
                        }
                        dir_ctrl.ex_style &= !(WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR);
                    }
                }
            }
            let target_dlg_id = i32::from(dlg_id) + lang.dlg_offset;
            let target_u16 = u16::try_from(target_dlg_id).map_err(|_| {
                CompileError::Overflow(format!(
                    "cloned language dialog resource ID {target_dlg_id} out of u16 range"
                ))
            })?;
            editor.try_update_resource(
                RT_DIALOG,
                target_u16,
                DEFAULT_LANG_ID,
                dlg.try_to_bytes()?,
            )?;
        }
    }

    // 6. CheckBitmap (`RT_BITMAP`, `IDB_BITMAP1`)
    if let Some(ref bmp_path) = resources.check_bitmap {
        let bmp_bytes = CompileError::read_file_bytes("CheckBitmap", bmp_path)?;
        BitmapEditor::update_check_bitmap(&mut editor, &bmp_bytes)?;
    } else if mui2_preset.is_some() && used_dialogs.selcom {
        BitmapEditor::update_check_bitmap(&mut editor, MUI2_DEFAULT_CHECKS_BMP)?;
    }

    // 7. VersionInfo (`RT_VERSION`, ID `1`)
    if let Some(ref vi_plan) = resources.version_info {
        if vi_plan.builder.tables().is_empty() {
            if vi_plan.has_fixed_fields {
                let blob = vi_plan.builder.export_fixed_only();
                editor.try_update_resource(
                    RT_VERSION,
                    VS_VERSION_INFO_ID,
                    DEFAULT_LANG_ID,
                    blob,
                )?;
            }
        } else {
            vi_plan.builder.try_apply_to_pe(&mut editor)?;
        }
    }

    // 8. Manifest (`RT_MANIFEST`, ID `1`)
    let mut manifest_builder = resources.manifest.clone();
    manifest_builder.xp_style = config.xp_style || resources.manifest.xp_style;
    if !manifest_builder.apply_to_pe_default_lang(&mut editor)? {
        editor.delete_resource(RT_MANIFEST, RT_MANIFEST_ID, ALL_LANG_ID);
    }

    // 9. Main Icon, UninstallIcon slot reservation, and ExtraIcons
    let inst_icon: Option<IconGroup> = if let Some(ref ico_path) = resources.icon {
        let bytes = CompileError::read_file_bytes("installer icon", ico_path)?;
        Some(IconGroup::from_ico_bytes(&bytes)?)
    } else if mui2_preset.is_some() {
        Some(IconGroup::from_ico_bytes(RSIS_DEFAULT_INSTALL_ICO)?)
    } else if let Some(found_lang) =
        editor.resource_exists(RT_GROUP_ICON, IDI_ICON2, ANY_LANG_ID)
    {
        Some(IconEditor::load_from_pe(&editor, IDI_ICON2, found_lang)?)
    } else {
        None
    };

    let uninst_icon: Option<IconGroup> = if has_uninstaller {
        if let Some(ref uico_path) = resources.uninstall_icon {
            let bytes = CompileError::read_file_bytes("uninstaller icon", uico_path)?;
            Some(IconGroup::from_ico_bytes(&bytes)?)
        } else if mui2_preset.is_some() {
            Some(IconGroup::from_ico_bytes(RSIS_DEFAULT_UNINSTALL_ICO)?)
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
        let lang_id = extra.lang_id.unwrap_or(DEFAULT_LANG_ID);
        IconEditor::set_extra_icon(&mut editor, extra.resource_id, lang_id, &bytes)?;
    }

    // 9b. Default MUI2 wizard sidebar banner (`MUI_WELCOME`, 164x314) embedded before user patches
    //     so any user-specified `ui.welcomeBitmap` cleanly overrides it in Step 10.
    if mui2_preset.is_some()
        && (used_dialogs.welcome || used_dialogs.finish || used_dialogs.native_custom)
    {
        let dib = BitmapEditor::bmp_to_resource(MUI2_DEFAULT_WIZARD_BMP)?;
        editor.try_update_resource(
            ResourceId::Id(RT_BITMAP),
            ResourceId::Name("MUI_WELCOME".to_string()),
            DEFAULT_LANG_ID,
            dib,
        )?;
    }

    // 10. General ResourcePatches (`PEAddResource`, `PERemoveResource`, custom `DialogTemplate`, MUI2 bitmaps)
    for patch in &resources.resource_patches {
        match patch {
            ResourcePatch::Add {
                res_type,
                res_name,
                lang_id,
                data,
                mode,
            } => {
                let rt = to_resource_id(res_type);
                let rn = to_resource_id(res_name);
                let existing_lang = editor.resource_exists(rt.clone(), rn.clone(), *lang_id);
                let exists = existing_lang.is_some();
                let target_lang = if *lang_id == ANY_LANG_ID {
                    existing_lang.unwrap_or(DEFAULT_LANG_ID)
                } else {
                    *lang_id
                };
                match mode {
                    AddResourceMode::FailIfExists if exists => {
                        return Err(CompileError::InvalidConfig(format!(
                            "PE resource ({rt}, {rn}, lang={target_lang}) already exists"
                        )));
                    }
                    AddResourceMode::ReplaceOnly if !exists => {
                        return Err(CompileError::Pe(PeError::ResourceNotFound {
                            res_type: rt.to_string(),
                            name: rn.to_string(),
                            lang: target_lang,
                        }));
                    }
                    AddResourceMode::FailIfExists
                    | AddResourceMode::ReplaceOnly
                    | AddResourceMode::Overwrite => {}
                }
                let bytes = match data {
                    ResourcePatchData::Bytes(b) => b.clone(),
                    ResourcePatchData::File(p) => {
                        CompileError::read_file_bytes("PE resource patch file", p)?
                    }
                };
                editor.try_update_resource(rt, rn, target_lang, bytes)?;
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
                editor.try_update_resource(
                    RT_DIALOG,
                    *dlg_id,
                    *lang_id,
                    template.try_to_bytes()?,
                )?;
            }
        }
    }

    // 11. Hardened PE optional header metadata:
    //     Always enable TS-aware + DEP/NX; enable ASLR (+ High-Entropy VA on 64-bit) when base
    //     relocations are present; preserve existing flags such as GUARD_CF; and never set NO_SEH
    //     on PE32 images declaring SafeSEH handlers.
    let existing = editor.headers().optional_header.dll_characteristics;
    let mut hardened_dc = existing
        | IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE
        | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    if editor.headers().has_base_relocations() {
        hardened_dc |= IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
        if is_64bit {
            hardened_dc |= IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA;
        }
    }
    if editor.has_safe_seh_handlers() {
        hardened_dc &= !IMAGE_DLLCHARACTERISTICS_NO_SEH;
    }
    let dll_characteristics = Some(
        (hardened_dc | config.pe_dll_characteristics_add) & !config.pe_dll_characteristics_remove,
    );

    editor.set_pe_header_metadata(Some((6, 0)), config.pe_subsys_version, dll_characteristics);

    if let Some(ts) = config.source_date_epoch {
        editor.set_time_date_stamp(ts.clamp(0, u32::MAX as i64) as u32);
    }

    // 12. Rebuild `.rsrc`, recalculate PE checksum, and pad to 512-byte RSISPAK overlay alignment
    let mut pe_bytes_padded = editor.save()?;
    let align = OVERLAY_ALIGNMENT as usize;
    let rem = pe_bytes_padded.len() % align;
    if rem != 0 {
        pe_bytes_padded.resize(pe_bytes_padded.len() + (align - rem), 0);
    }

    Ok(PePatchResult {
        pe_bytes_padded,
        branding_image_id,
        inst_icon,
        uninst_icon,
        warnings,
    })
}

/// Deterministic cross-platform estimate of `GetStringSize` in Win32 dialog units (`DLUs`),
/// scaling from MS Shell Dlg 8pt glyph metrics through `pixels_to_dlg_units`.
fn estimate_string_size_dlu(dlg: &DialogTemplate, text: &str) -> (i16, i16) {
    let font_pt = if dlg.font_size > 0 {
        dlg.font_size as f64
    } else {
        8.0
    };
    let scale = font_pt / 8.0;

    let mut max_line_px: f64 = 0.0;
    let mut line_count: usize = 0;

    for line in text.split('\n') {
        line_count += 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        let mut line_px: f64 = 0.0;
        for ch in line.chars() {
            let base_px = match ch {
                'i' | 'l' | 'I' | '1' | '.' | ',' | '!' | ':' | ';' | '|' | '\'' | '`' | ' '
                | 't' | 'f' | 'j' | 'r' | '(' | ')' | '[' | ']' => 3.0,
                'W' | 'M' | 'm' | 'w' | '@' | '%' => 8.0,
                c if c.is_ascii_uppercase() => 6.0,
                c if c.is_ascii() => 5.0,
                c if (c as u32) >= 0x1100 => 11.0,
                _ => 6.0,
            };
            line_px += base_px * scale;
        }
        if line_px > max_line_px {
            max_line_px = line_px;
        }
    }
    let lines = line_count.max(1) as f64;
    let px_w = max_line_px.round().clamp(0.0, i16::MAX as f64) as i16;
    let px_h = (lines * 13.0 * scale)
        .round()
        .clamp(0.0, i16::MAX as f64) as i16;
    dlg.pixels_to_dlg_units(px_w, px_h)
}

fn to_resource_id(id: &ResourcePatchId) -> ResourceId {
    match id {
        ResourcePatchId::Id(n) => ResourceId::Id(*n),
        ResourcePatchId::Name(s) => ResourceId::Name(s.clone()),
    }
}
