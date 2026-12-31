//! Language catalog preparation for declarative [`InstallerSpec`] lowering.

use std::path::{Path, PathBuf};

use nsi_rs::lang::{
    BuiltinStringId, JsonLanguageSource, LanguageCatalog, LanguageSpec, NlfFileSource,
};
use pe_rs::DEFAULT_LANG_ID;

use crate::spec::error::SpecError;
use crate::spec::model::{InstallerSpec, SpecSpaceTexts};
use crate::spec::resolve::resolve_host_path_checked;

pub(super) fn build_language_catalog(
    spec: &InstallerSpec,
    base_dir: Option<&Path>,
    allowed_roots: &[PathBuf],
) -> Result<LanguageCatalog, SpecError> {
    let mut catalog = if spec.languages.is_empty() {
        LanguageCatalog::default_english()
    } else {
        let mut cat = LanguageCatalog::new();
        for (li, lang) in spec.languages.iter().enumerate() {
            let mut lspec = if let Some(ref file) = lang.file {
                let resolved = resolve_host_path_checked(
                    file,
                    base_dir,
                    allowed_roots,
                    &format!("languages[{li}].file"),
                )?;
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
                } else if k.starts_with('^') {
                    return Err(SpecError::validation(
                        format!("languages[{li}].strings.{k}"),
                        format!("unknown built-in language string key '{k}'"),
                    ));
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
            SpecSpaceTexts::Disabled => catalog.set_no_space_texts(true),
            SpecSpaceTexts::Custom {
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
