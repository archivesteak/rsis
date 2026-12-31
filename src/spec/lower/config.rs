//! `InstallerConfig`, `ResourceConfig`, `VersionInfoSpec`, and cached UI bitmap loading.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use nsi_rs::ir::{
    AddResourceMode, BgGradientSpec, BrandingImageSpec, CompressMode, CrcCheckMode, ExtraIconSpec,
    FontSpec, InstallColorsSpec, InstallDirRegKey, InstallerConfig, LayoutUnit, LicenseBgColor,
    ManifestCustomAppend, ManifestSpec, ResourceConfig, ResourcePatch, ResourcePatchData,
    ResourcePatchId, ShowDetailsMode, SilentInstallMode, SilentUninstallMode, SupportedOsSpec,
    TargetArch, VersionInfoSpec,
};
use pe_rs::{BitmapEditor, SupportedOs, DEFAULT_LANG_ID, RT_BITMAP};
use rsis_core::common::{colorref_from_nsis_rgb, COLOR_BTNFACE, COLOR_WINDOW};
use rsis_core::compress::CompressionMethod;

use crate::compiler::lower_common::derive_install_dir_auto_append;
use crate::spec::error::SpecError;
use crate::spec::lower::arp_uninstall::resolve_arp_subkey;
use crate::spec::model::{
    InstallerSpec, RegRootSpec, SpecInstallColors, SpecLicenseBg, SupportedOsListSpec, UiTheme,
};
use crate::spec::resolve::resolve_host_path_checked;

pub(super) fn build_installer_config(spec: &InstallerSpec) -> InstallerConfig {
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
            // Reuse ARP's `InstallLocation` so upgrades remember the previous directory without
            // creating a redundant `Software\<App>` registry key.
            spec.install_dir.as_ref()?;
            let arp = spec.effective_arp()?;
            Some(InstallDirRegKey {
                root: arp.registry_root.unwrap_or(RegRootSpec::ShCtx).into(),
                subkey: resolve_arp_subkey(spec, &arp),
                value_name: "InstallLocation".to_string(),
            })
        });

    let auto_append = spec
        .install_dir_auto_append
        .clone()
        .or_else(|| spec.install_dir.as_deref().and_then(derive_install_dir_auto_append));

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

pub(super) fn load_cached_ui_bitmap<'a>(
    path: &Path,
    base_dir: Option<&Path>,
    allowed_roots: &[PathBuf],
    field_path: &str,
    cache: &'a mut HashMap<PathBuf, Vec<u8>>,
) -> Result<&'a [u8], SpecError> {
    let resolved = resolve_host_path_checked(path, base_dir, allowed_roots, field_path)?;
    if !cache.contains_key(&resolved) {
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
        cache.insert(resolved.clone(), raw);
    }
    Ok(cache[&resolved].as_slice())
}

pub(super) fn build_resource_config(
    spec: &InstallerSpec,
    base_dir: Option<&Path>,
    allowed_roots: &[PathBuf],
    ui_bitmap_cache: &mut HashMap<PathBuf, Vec<u8>>,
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

    let mut extra_icons = Vec::with_capacity(spec.pe.extra_icons.len());
    for (ii, ic) in spec.pe.extra_icons.iter().enumerate() {
        extra_icons.push(ExtraIconSpec {
            resource_id: ic.resource_id,
            path: resolve_host_path_checked(
                &ic.path,
                base_dir,
                allowed_roots,
                &format!("pe.extraIcons[{ii}].path"),
            )?,
            lang_id: ic.lang_id,
        });
    }

    let mut resource_patches = Vec::new();
    for (bmp_opt, res_name, field_path) in [
        (&spec.ui.header_bitmap, "MUI_HEADER", "ui.headerBitmap"),
        (&spec.ui.welcome_bitmap, "MUI_WELCOME", "ui.welcomeBitmap"),
        (
            &spec.ui.unwelcome_bitmap,
            "MUI_UNWELCOME",
            "ui.unwelcomeBitmap",
        ),
    ] {
        if let Some(ref bmp_path) = bmp_opt {
            let raw = load_cached_ui_bitmap(
                bmp_path,
                base_dir,
                allowed_roots,
                field_path,
                ui_bitmap_cache,
            )?;
            if raw.starts_with(b"BM") {
                let dib = BitmapEditor::bmp_to_resource(raw)?;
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

    let ui_file = match spec.ui.ui_file.as_ref() {
        Some(p) => Some(resolve_host_path_checked(
            p,
            base_dir,
            allowed_roots,
            "ui.uiFile",
        )?),
        None => None,
    };
    let icon = match spec.pe.icon.as_ref() {
        Some(p) => Some(resolve_host_path_checked(
            p,
            base_dir,
            allowed_roots,
            "pe.icon",
        )?),
        None => None,
    };
    let uninstall_icon = match spec.pe.uninstall_icon.as_ref() {
        Some(p) => Some(resolve_host_path_checked(
            p,
            base_dir,
            allowed_roots,
            "pe.uninstallIcon",
        )?),
        None => None,
    };
    let check_bitmap = match spec.ui.check_bitmap.as_ref() {
        Some(p) => Some(resolve_host_path_checked(
            p,
            base_dir,
            allowed_roots,
            "ui.checkBitmap",
        )?),
        None => None,
    };

    Ok(ResourceConfig {
        ui_file,
        ui_dialog_overrides: Vec::new(),
        icon,
        uninstall_icon,
        check_bitmap,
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
