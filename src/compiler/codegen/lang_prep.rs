//! Language catalog preparation and BOM-aware license file loading.
//!
//! Applies explicit `InstallerConfig` and global `LicenseData` overrides onto a cloned
//! [`LanguageCatalog`] without clobbering per-language strings when config fields are unset
//! or already match built-in defaults.

use std::path::Path;

use encoding_rs::{Encoding, WINDOWS_1252};

use crate::ir::{InstallerIr, LicenseData, LicenseForceSelection, SpaceTexts};
use crate::lang::{encoding_for_codepage, BuiltinStringId, LanguageCatalog, NlfStringId};

use crate::compiler::error::CompileError;

/// Clone `ir.languages` and apply explicit `InstallerConfig` & global `LicenseData` overrides
/// without clobbering per-language translations when a config field is unset or already matches
/// the built-in default.
pub(crate) fn prepare_language_catalog(ir: &InstallerIr) -> Result<LanguageCatalog, CompileError> {
    let mut catalog = ir.languages.clone();
    let cfg = &ir.config;

    if !cfg.name.is_empty() {
        let name_differs = catalog.inner_string(BuiltinStringId::Name) != Some(cfg.name.as_str());
        let name_da_differs = cfg.name_da.is_some()
            && catalog.inner_string(BuiltinStringId::NameDA) != cfg.name_da.as_deref();
        if name_differs || name_da_differs {
            catalog.set_app_name(cfg.name.clone(), cfg.name_da.clone());
        }
    }

    apply_inner_override(&mut catalog, NlfStringId::Caption, cfg.caption.as_deref());
    apply_inner_override(
        &mut catalog,
        NlfStringId::UninstallCaption,
        cfg.uninstall_caption.as_deref(),
    );
    apply_inner_override(
        &mut catalog,
        NlfStringId::Branding,
        cfg.branding_text.as_deref(),
    );
    apply_inner_override(
        &mut catalog,
        NlfStringId::BtnInstall,
        cfg.install_button_text.as_deref(),
    );
    apply_inner_override(
        &mut catalog,
        NlfStringId::BtnUninstall,
        cfg.uninstall_button_text.as_deref(),
    );
    apply_inner_override(
        &mut catalog,
        NlfStringId::BtnDetails,
        cfg.details_button_text.as_deref(),
    );
    apply_inner_override(
        &mut catalog,
        NlfStringId::Completed,
        cfg.completed_text.as_deref(),
    );

    if let Some(ref misc) = cfg.misc_button_text {
        apply_inner_override(&mut catalog, NlfStringId::BtnBack, misc.back.as_deref());
        apply_inner_override(&mut catalog, NlfStringId::BtnNext, misc.next.as_deref());
        apply_inner_override(&mut catalog, NlfStringId::BtnCancel, misc.cancel.as_deref());
        apply_inner_override(&mut catalog, NlfStringId::BtnClose, misc.close.as_deref());
    }

    if let Some(ref space) = cfg.space_texts {
        match space {
            SpaceTexts::Disabled => catalog.set_no_space_texts(true),
            SpaceTexts::Custom {
                required,
                available,
            } => {
                catalog.set_no_space_texts(false);
                apply_inner_override(&mut catalog, NlfStringId::SpaceReq, required.as_deref());
                apply_inner_override(&mut catalog, NlfStringId::SpaceAvail, available.as_deref());
            }
        }
    }

    if let Some(ref fe) = cfg.file_error_text {
        apply_inner_override(
            &mut catalog,
            NlfStringId::FileError,
            fe.with_ignore.as_deref(),
        );
        apply_inner_override(
            &mut catalog,
            NlfStringId::FileErrorNoIgnore,
            fe.without_ignore.as_deref(),
        );
    }

    if let Some(ref ut) = cfg.uninstall_text {
        apply_inner_override(&mut catalog, NlfStringId::UninstText, Some(&ut.text));
        apply_inner_override(
            &mut catalog,
            NlfStringId::UninstSubText,
            ut.subtext.as_deref(),
        );
    }

    const INST_SUBCAPS: [NlfStringId; 5] = [
        NlfStringId::SubCaptionLicense,
        NlfStringId::SubCaptionOptions,
        NlfStringId::SubCaptionDir,
        NlfStringId::SubCaptionInstFiles,
        NlfStringId::SubCaptionCompleted,
    ];
    for (slot, id) in cfg.subcaptions.iter().zip(INST_SUBCAPS) {
        apply_inner_override(&mut catalog, id, slot.as_deref());
    }

    const UNINST_SUBCAPS: [NlfStringId; 3] = [
        NlfStringId::UnSubCaptionConfirm,
        NlfStringId::UnSubCaptionInstFiles,
        NlfStringId::UnSubCaptionCompleted,
    ];
    for (slot, id) in cfg.uninstall_subcaptions.iter().zip(UNINST_SUBCAPS) {
        apply_inner_override(&mut catalog, id, slot.as_deref());
    }

    if let Some(ref dt) = cfg.dir_text {
        apply_inner_override(&mut catalog, NlfStringId::DirText, dt.text.as_deref());
        apply_inner_override(&mut catalog, NlfStringId::DirSubText, dt.subtext.as_deref());
        apply_inner_override(
            &mut catalog,
            NlfStringId::BtnBrowse,
            dt.browse_button.as_deref(),
        );
        apply_inner_override(
            &mut catalog,
            NlfStringId::DirBrowseText,
            dt.browse_dialog.as_deref(),
        );
    }

    if let Some(ref ct) = cfg.component_text {
        apply_inner_override(&mut catalog, NlfStringId::CompText, ct.text.as_deref());
        apply_inner_override(
            &mut catalog,
            NlfStringId::CompSubText1,
            ct.subtext1.as_deref(),
        );
        apply_inner_override(
            &mut catalog,
            NlfStringId::CompSubText2,
            ct.subtext2.as_deref(),
        );
    }

    if let Some(ref lt) = cfg.license_text {
        apply_inner_override(&mut catalog, NlfStringId::LicenseText, Some(&lt.text));
        apply_inner_override(
            &mut catalog,
            NlfStringId::BtnLicense,
            lt.button_text.as_deref(),
        );
    }

    if let Some(ref lfs) = cfg.license_force_selection {
        match lfs {
            LicenseForceSelection::Off => {}
            LicenseForceSelection::Checkbox { accept_text } => {
                apply_inner_override(
                    &mut catalog,
                    NlfStringId::BtnLicenseAgree,
                    accept_text.as_deref(),
                );
            }
            LicenseForceSelection::RadioButtons {
                accept_text,
                decline_text,
            } => {
                apply_inner_override(
                    &mut catalog,
                    NlfStringId::BtnLicenseAgree,
                    accept_text.as_deref(),
                );
                apply_inner_override(
                    &mut catalog,
                    NlfStringId::BtnLicenseDisagree,
                    decline_text.as_deref(),
                );
            }
        }
    }

    if let Some(ref font) = cfg.set_font {
        catalog.set_global_font(&font.face_name, font.size);
    }
    for (&lang_id, font) in &cfg.lang_fonts {
        if let Some(spec) = catalog.language_mut(lang_id) {
            spec.font_name = Some(font.face_name.clone());
            spec.font_size = Some(font.size);
        }
    }

    if let Some(ref license) = ir.resources.license_data {
        match license {
            LicenseData::Text(s) | LicenseData::Rtf(s) => {
                apply_inner_override(&mut catalog, NlfStringId::LicenseData, Some(s));
            }
            LicenseData::File(path) => {
                let text = load_license_file(path, catalog.default_codepage())?;
                apply_inner_override(&mut catalog, NlfStringId::LicenseData, Some(&text));
            }
            LicenseData::LangString(_) => {}
        }
    }

    Ok(catalog)
}

/// Apply an optional global inner-string override only when present, non-empty, and distinct
/// from both the built-in default (preserving per-language catalog strings) and any existing
/// identical override.
fn apply_inner_override(catalog: &mut LanguageCatalog, id: BuiltinStringId, val: Option<&str>) {
    let Some(text) = val else {
        return;
    };
    if text.is_empty() || matches_builtin_default(catalog, id, text) {
        return;
    }
    if catalog.inner_string(id) == Some(text) {
        return;
    }
    catalog.set_inner_string(id, text.to_string());
}

fn matches_builtin_default(catalog: &LanguageCatalog, id: BuiltinStringId, text: &str) -> bool {
    if let Some(default_en) = id.default_english() {
        if text == default_en {
            return true;
        }
        if id == BuiltinStringId::Branding {
            let formatted = default_en.replace("%s", catalog.branding_version());
            if text == formatted {
                return true;
            }
        }
    }
    false
}

/// Load a license text/RTF file from disk, decoding UTF-8 / UTF-16LE / UTF-16BE BOM streams
/// via `encoding_rs::Encoding::for_bom` and falling back to UTF-8 or the catalog's default
/// ANSI codepage when no BOM is present.
pub(crate) fn load_license_file(path: &Path, default_codepage: u32) -> Result<String, CompileError> {
    let bytes = CompileError::read_file_bytes("license file", path)?;
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) || bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00])
    {
        return Err(CompileError::InvalidConfig(format!(
            "license file '{}' uses unsupported UTF-32 BOM",
            path.display()
        )));
    }
    if let Some((enc, bom_len)) = Encoding::for_bom(&bytes) {
        let (decoded, _) = enc.decode_without_bom_handling(&bytes[bom_len..]);
        return Ok(decoded.into_owned());
    }
    match std::str::from_utf8(&bytes) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => {
            let enc = encoding_for_codepage(default_codepage).unwrap_or(WINDOWS_1252);
            let (decoded, _) = enc.decode_without_bom_handling(&bytes);
            Ok(decoded.into_owned())
        }
    }
}
