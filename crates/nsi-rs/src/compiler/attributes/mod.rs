//! Installer attribute and global/PageEx configuration handlers.
//!
//! Decomposed into cohesive domain submodules:
//! - [`ui_branding`] — `ChangeUI`, `AddBrandingImage`, `BrandingText`, colors, license, fonts, `InstType`
//! - [`compression`] — `SetCompress`, `SetCompressor`, `SetCompressorDictSize`, `SetCompressionLevel`, `SetDatablockOptimize`
//! - [`pe_manifest`] — `PEAddResource`, `PERemoveResource`, `PEDllCharacteristics`, `PESubsysVer`, `RequestExecutionLevel`, `Manifest*`
//! - [`version_info`] — `VIProductVersion`, `VIFileVersion`, `VIAddVersionKey`

mod compression;
mod pe_manifest;
mod ui_branding;
mod version_info;

use std::path::PathBuf;

use rsis_core::common::{CH_FLAGS_PROGRESS_COLORED, PF_DIR_NO_BTN_DISABLE};

use crate::compiler::parse_helpers::{
    non_empty_opt, parse_bool_token, parse_enum, parse_int_arg, parse_on_off, parse_show_details,
};
use crate::compiler::NsiCompiler;
use crate::error::{NsiError, Result, SourceSpan};
use crate::ir::{
    CrcCheckMode, DirVerifyMode, FileErrorText, InstallDirRegKey, MiscButtonText, OverwriteMode,
    PageKind, RegRoot, SilentInstallMode, SilentUninstallMode, SpaceTexts, TargetArch,
    UninstallTextSpec, VarScope,
};
use crate::lexer::LineParser;
use crate::plugins::PluginTarget;
use crate::preproc::{normalize_slashes, resolve_path_ci_fallback};
use crate::tokens::TokenId;

/// Returns `true` if `id` is handled by `execute_attribute_token`.
pub(super) fn is_attribute_token(id: TokenId) -> bool {
    matches!(
        id,
        TokenId::Target
            | TokenId::TargetCpu
            | TokenId::TargetUnicode
            | TokenId::Name
            | TokenId::Caption
            | TokenId::SubCaption
            | TokenId::OutFile
            | TokenId::InstDir
            | TokenId::InstallDirRegKey
            | TokenId::Icon
            | TokenId::UninstIcon
            | TokenId::CheckBitmap
            | TokenId::ChangeUi
            | TokenId::AddBrandingImage
            | TokenId::BrandingText
            | TokenId::BgGradient
            | TokenId::BgFont
            | TokenId::InstColors
            | TokenId::LicenseBkColor
            | TokenId::LicenseText
            | TokenId::LicenseData
            | TokenId::LicenseForceSelection
            | TokenId::CompText
            | TokenId::DirText
            | TokenId::DirShow
            | TokenId::DirVar
            | TokenId::DirVerify
            | TokenId::UninstText
            | TokenId::UninstCaption
            | TokenId::UninstSubCaption
            | TokenId::MiscButtonText
            | TokenId::DetailsButtonText
            | TokenId::UninstButtonText
            | TokenId::InstButtonText
            | TokenId::SpaceTexts
            | TokenId::CompletedText
            | TokenId::FileErrorText
            | TokenId::AutoClose
            | TokenId::ShowDetails
            | TokenId::ShowDetailsUninst
            | TokenId::SilentInst
            | TokenId::SilentUninst
            | TokenId::RootDirInst
            | TokenId::CrcCheck
            | TokenId::WindowIcon
            | TokenId::XpStyle
            | TokenId::SetFont
            | TokenId::InstProgressFlags
            | TokenId::InstType
            | TokenId::AllowSkipFiles
            | TokenId::SetDateSave
            | TokenId::SetOverwrite
            | TokenId::SetCompress
            | TokenId::SetCompressor
            | TokenId::SetCompressorDictSize
            | TokenId::SetCompressionLevel
            | TokenId::DbOptimize
            | TokenId::FileBufSize
            | TokenId::SetPluginUnload
            | TokenId::PeAddResource
            | TokenId::PeRemoveResource
            | TokenId::PeDllCharacteristics
            | TokenId::PeSubsysVer
            | TokenId::ReqExecLevel
            | TokenId::ManifestAppendCustomString
            | TokenId::ManifestDpiAware
            | TokenId::ManifestDpiAwareness
            | TokenId::ManifestLpAware
            | TokenId::ManifestSupportedOs
            | TokenId::ManifestMaxVersionTested
            | TokenId::ManifestDisableWindowFiltering
            | TokenId::ManifestGdiScaling
            | TokenId::ViSetProductVersion
            | TokenId::ViSetFileVersion
            | TokenId::ViAddKey
            | TokenId::DefVar
    )
}

impl NsiCompiler {
    pub(super) fn execute_attribute_token(
        &mut self,
        id: TokenId,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        match id {
            // Target / Architecture / Unicode
            TokenId::Target => {
                let raw = line.get_str(1);
                let target = PluginTarget::parse_nsis(raw).ok_or_else(|| {
                    NsiError::invalid_arg(span.clone(), "Target", format!("unknown target '{raw}'"))
                })?;
                if !target.unicode {
                    self.pp.emit_warning(
                        Some(6031),
                        "RSIS builds Unicode-only installers; upgrading to Unicode",
                        Some(span.clone()),
                    )?;
                }
                self.change_target(target.arch, true, "Target", span)
            }
            TokenId::TargetCpu => {
                let raw = line.get_str(1);
                let arch = if raw.eq_ignore_ascii_case("x86") {
                    TargetArch::X86
                } else if raw.eq_ignore_ascii_case("amd64") || raw.eq_ignore_ascii_case("x64") {
                    TargetArch::X64
                } else if raw.eq_ignore_ascii_case("arm64") || raw.eq_ignore_ascii_case("aarch64") {
                    TargetArch::Arm64
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "CPU",
                        format!("expected 'x86', 'amd64', or 'arm64', got '{raw}'"),
                    ));
                };
                self.change_target(arch, true, "CPU", span)
            }
            TokenId::TargetUnicode => {
                let unicode = parse_bool_token(line, 1, span, "Unicode")?;
                if !unicode {
                    self.pp.emit_warning(
                        Some(6031),
                        "RSIS builds Unicode-only installers; upgrading to Unicode",
                        Some(span.clone()),
                    )?;
                }
                self.change_target(self.ir.config.target_arch, true, "Unicode", span)
            }

            // Installer metadata & paths
            TokenId::Name => {
                self.ir.config.name = line.get_str(1).to_string();
                self.ir.config.name_da = if line.num_tokens() >= 3 {
                    non_empty_opt(line.get_str(2))
                } else {
                    None
                };
                Ok(())
            }
            TokenId::Caption => {
                let text = line.get_str(1).to_string();
                if let Some(ref mut ap) = self.active_page {
                    ap.page.caption = Some(text);
                } else {
                    self.ir.config.caption = Some(text);
                }
                Ok(())
            }
            TokenId::SubCaption => {
                let idx = parse_int_arg(line, 1, span, "SubCaption")?;
                if !(0..=4).contains(&idx) {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SubCaption",
                        format!("page index {idx} out of range 0..=4"),
                    ));
                }
                self.ir.config.subcaptions[idx as usize] = Some(line.get_str(2).to_string());
                Ok(())
            }
            TokenId::OutFile => {
                self.ir.config.out_file = PathBuf::from(normalize_slashes(line.get_str(1)));
                self.ir.spans.config_out_file = Some(span.clone());
                Ok(())
            }
            TokenId::InstDir => {
                self.ir.config.install_dir = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::InstallDirRegKey => self.handle_install_dir_reg_key(line, span),
            TokenId::Icon => {
                let path = self.resolve_required_file(line.get_str(1), span)?;
                self.ir.resources.icon = Some(path);
                Ok(())
            }
            TokenId::UninstIcon => {
                let path = self.resolve_required_file(line.get_str(1), span)?;
                self.ir.resources.uninstall_icon = Some(path);
                Ok(())
            }
            TokenId::CheckBitmap => {
                let path = self.resolve_required_file(line.get_str(1), span)?;
                self.ir.resources.check_bitmap = Some(path);
                Ok(())
            }

            // UI / Branding / License / Texts (`ui_branding.rs`)
            TokenId::ChangeUi => self.handle_change_ui(line, span),
            TokenId::AddBrandingImage => self.handle_add_branding_image(line, span),
            TokenId::BrandingText => self.handle_branding_text(line, span),
            TokenId::BgGradient => self.handle_bg_gradient(line, span),
            TokenId::BgFont => self.handle_bg_font(line, span),
            TokenId::InstColors => self.handle_install_colors(line, span),
            TokenId::LicenseBkColor => self.handle_license_bk_color(line, span),
            TokenId::LicenseText => self.handle_license_text(line, span),
            TokenId::LicenseData => self.handle_license_data(line, span),
            TokenId::LicenseForceSelection => self.handle_license_force_selection(line, span),
            TokenId::CompText => self.handle_comp_text(line, span),
            TokenId::DirText => self.handle_dir_text(line, span),
            TokenId::DirShow => Err(NsiError::invalid_arg(
                span.clone(),
                "DirShow",
                "DirShow is obsolete; use 'Page directory' to include a directory selection page",
            )),
            TokenId::DirVar => self.handle_dir_var(line, span),
            TokenId::DirVerify => self.handle_dir_verify(line, span),
            TokenId::UninstText => self.handle_uninst_text(line, span),
            TokenId::UninstCaption => {
                self.ir.config.uninstall_caption = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::UninstSubCaption => {
                let idx = parse_int_arg(line, 1, span, "UninstallSubCaption")?;
                if !(0..=2).contains(&idx) {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "UninstallSubCaption",
                        format!("page index {idx} out of range 0..=2"),
                    ));
                }
                self.ir.config.uninstall_subcaptions[idx as usize] =
                    Some(line.get_str(2).to_string());
                Ok(())
            }
            TokenId::MiscButtonText => {
                self.ir.config.misc_button_text = Some(MiscButtonText {
                    back: non_empty_opt(line.get_str(1)),
                    next: non_empty_opt(line.get_str(2)),
                    cancel: non_empty_opt(line.get_str(3)),
                    close: non_empty_opt(line.get_str(4)),
                });
                Ok(())
            }
            TokenId::DetailsButtonText => {
                let s = line.get_str(1).to_string();
                if let Some(ref mut ap) = self.active_page {
                    if ap.page.kind != PageKind::InstFiles {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: "DetailsButtonText can only be used inside PageEx instfiles"
                                .into(),
                        });
                    }
                    ap.page.parms[1] = if s.is_empty() { None } else { Some(s) };
                } else {
                    self.ir.config.details_button_text = Some(s);
                }
                Ok(())
            }
            TokenId::UninstButtonText => {
                self.ir.config.uninstall_button_text = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::InstButtonText => {
                self.ir.config.install_button_text = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::SpaceTexts => {
                if line.get_str(1).eq_ignore_ascii_case("none") {
                    self.ir.config.space_texts = Some(SpaceTexts::Disabled);
                } else {
                    self.ir.config.space_texts = Some(SpaceTexts::Custom {
                        required: non_empty_opt(line.get_str(1)),
                        available: non_empty_opt(line.get_str(2)),
                    });
                }
                Ok(())
            }
            TokenId::CompletedText => {
                let s = line.get_str(1).to_string();
                if let Some(ref mut ap) = self.active_page {
                    if ap.page.kind != PageKind::InstFiles {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: "CompletedText can only be used inside PageEx instfiles"
                                .into(),
                        });
                    }
                    ap.page.parms[2] = if s.is_empty() { None } else { Some(s) };
                } else {
                    self.ir.config.completed_text = Some(s);
                }
                Ok(())
            }
            TokenId::FileErrorText => {
                self.ir.config.file_error_text = Some(FileErrorText {
                    with_ignore: non_empty_opt(line.get_str(1)),
                    without_ignore: non_empty_opt(line.get_str(2)),
                });
                Ok(())
            }
            TokenId::AutoClose => {
                self.ir.config.auto_close = parse_bool_token(line, 1, span, "AutoCloseWindow")?;
                Ok(())
            }
            TokenId::ShowDetails => {
                self.ir.config.show_inst_details =
                    parse_show_details(line, 1, span, "ShowInstDetails")?;
                Ok(())
            }
            TokenId::ShowDetailsUninst => {
                self.ir.config.show_uninst_details =
                    parse_show_details(line, 1, span, "ShowUninstDetails")?;
                Ok(())
            }
            TokenId::SilentInst => {
                self.ir.config.silent_install = parse_enum(
                    line,
                    1,
                    &[
                        ("normal", SilentInstallMode::Normal),
                        ("silent", SilentInstallMode::Silent),
                        ("silentlog", SilentInstallMode::SilentLog),
                    ],
                    span,
                    "SilentInstall",
                )?;
                Ok(())
            }
            TokenId::SilentUninst => {
                self.ir.config.silent_uninstall = parse_enum(
                    line,
                    1,
                    &[
                        ("normal", SilentUninstallMode::Normal),
                        ("silent", SilentUninstallMode::Silent),
                    ],
                    span,
                    "SilentUnInstall",
                )?;
                Ok(())
            }
            TokenId::RootDirInst => {
                self.ir.config.allow_root_dir =
                    parse_bool_token(line, 1, span, "AllowRootDirInstall")?;
                Ok(())
            }
            TokenId::CrcCheck => {
                self.ir.config.crc_check = parse_enum(
                    line,
                    1,
                    &[
                        ("on", CrcCheckMode::On),
                        ("off", CrcCheckMode::Off),
                        ("force", CrcCheckMode::Force),
                    ],
                    span,
                    "CRCCheck",
                )?;
                Ok(())
            }
            TokenId::WindowIcon => {
                self.ir.config.window_icon = parse_on_off(line, 1, span, "WindowIcon")?;
                Ok(())
            }
            TokenId::XpStyle => {
                let on = parse_on_off(line, 1, span, "XPStyle")?;
                self.ir.config.xp_style = on;
                self.ir.resources.manifest.xp_style = on;
                Ok(())
            }
            TokenId::SetFont => self.handle_set_font(line, span),
            TokenId::InstProgressFlags => {
                self.ir.config.inst_progress_flags.smooth = false;
                self.ir.config.inst_progress_flags.colored = false;
                self.ir.config.common_flags &= !CH_FLAGS_PROGRESS_COLORED;
                for i in 1..line.num_tokens() {
                    let f = line.get_str(i);
                    if f.eq_ignore_ascii_case("smooth") {
                        self.ir.config.inst_progress_flags.smooth = true;
                    } else if f.eq_ignore_ascii_case("colored") {
                        self.ir.config.inst_progress_flags.colored = true;
                    } else {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "InstProgressFlags",
                            format!("unknown flag '{f}'"),
                        ));
                    }
                }
                Ok(())
            }
            TokenId::InstType => self.handle_inst_type(line, span),
            TokenId::AllowSkipFiles => {
                self.ir.config.allow_skip_files = parse_on_off(line, 1, span, "AllowSkipFiles")?;
                Ok(())
            }
            TokenId::SetDateSave => {
                self.date_save = parse_on_off(line, 1, span, "SetDateSave")?;
                Ok(())
            }
            TokenId::SetOverwrite => {
                let mode = parse_enum(
                    line,
                    1,
                    &[
                        ("on", Some(OverwriteMode::On)),
                        ("off", Some(OverwriteMode::Off)),
                        ("try", Some(OverwriteMode::Try)),
                        ("ifnewer", Some(OverwriteMode::IfNewer)),
                        ("ifdiff", Some(OverwriteMode::IfDiff)),
                        ("lastused", None),
                    ],
                    span,
                    "SetOverwrite",
                )?;
                match mode {
                    Some(new_mode) => {
                        self.last_overwrite = self.current_overwrite;
                        self.current_overwrite = new_mode;
                    }
                    None => {
                        std::mem::swap(&mut self.current_overwrite, &mut self.last_overwrite);
                    }
                }
                Ok(())
            }

            // Compression (`compression.rs`)
            TokenId::SetCompress => self.handle_set_compress(line, span),
            TokenId::SetCompressor => self.handle_set_compressor(line, span),
            TokenId::SetCompressorDictSize => self.handle_set_compressor_dict_size(line, span),
            TokenId::SetCompressionLevel => self.handle_set_compression_level(line, span),
            TokenId::DbOptimize => self.handle_db_optimize(line, span),
            TokenId::FileBufSize => {
                let mb = parse_int_arg(line, 1, span, "FileBufSize")?;
                if mb <= 0 {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileBufSize",
                        "buffer size must be > 0 MiB",
                    ));
                }
                self.ir.config.file_buf_size_mb = Some(mb as u32);
                Ok(())
            }
            TokenId::SetPluginUnload => {
                self.plugin_unload_alwaysoff = parse_enum(
                    line,
                    1,
                    &[("manual", false), ("alwaysoff", true)],
                    span,
                    "SetPluginUnload",
                )?;
                Ok(())
            }

            // PE Resources & Manifest (`pe_manifest.rs`)
            TokenId::PeAddResource => self.handle_pe_add_resource(line, span),
            TokenId::PeRemoveResource => self.handle_pe_remove_resource(line, span),
            TokenId::PeDllCharacteristics => self.handle_pe_dll_characteristics(line, span),
            TokenId::PeSubsysVer => self.handle_pe_subsys_ver(line, span),
            TokenId::ReqExecLevel => self.handle_req_exec_level(line, span),
            TokenId::ManifestAppendCustomString => self.handle_manifest_append_custom(line),
            TokenId::ManifestDpiAware => self.handle_manifest_dpi_aware(line, span),
            TokenId::ManifestDpiAwareness => {
                self.ir.resources.manifest.dpi_awareness = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::ManifestLpAware => self.handle_manifest_lp_aware(line, span),
            TokenId::ManifestSupportedOs => self.handle_manifest_supported_os(line, span),
            TokenId::ManifestMaxVersionTested => {
                let val = line.get_str(1);
                if val.eq_ignore_ascii_case("none") || val.eq_ignore_ascii_case("notset") {
                    self.ir.resources.manifest.max_version_tested = None;
                } else {
                    self.ir.resources.manifest.max_version_tested = Some(val.to_string());
                }
                Ok(())
            }
            TokenId::ManifestDisableWindowFiltering => {
                self.handle_manifest_disable_window_filtering(line, span)
            }
            TokenId::ManifestGdiScaling => self.handle_manifest_gdi_scaling(line, span),

            // Version Info (`version_info.rs`)
            TokenId::ViSetProductVersion => self.handle_vi_product_version(line, span),
            TokenId::ViSetFileVersion => self.handle_vi_file_version(line, span),
            TokenId::ViAddKey => self.handle_vi_add_key(line, span),

            // Variable declaration
            TokenId::DefVar => self.handle_def_var(line, span),
            _ => unreachable!("non-attribute token dispatched to execute_attribute_token"),
        }
    }

    pub(super) fn resolve_required_file(&self, raw: &str, span: &SourceSpan) -> Result<PathBuf> {
        let path = resolve_path_ci_fallback(&self.pp.resolve_path(raw));
        if self.pp.is_read_restricted() {
            self.pp.check_read_path_allowed(&path, span, "asset")?;
        }
        if !path.is_file() {
            return Err(NsiError::FileNotFound {
                span: span.clone(),
                path: raw.to_string(),
            });
        }
        Ok(path)
    }

    fn change_target(
        &mut self,
        arch: TargetArch,
        unicode: bool,
        cmd: &str,
        span: &SourceSpan,
    ) -> Result<()> {
        let changed = arch != self.ir.config.target_arch || unicode != self.ir.config.unicode;
        if changed && (self.compressor_set || self.target_locked) {
            return Err(NsiError::invalid_arg(
                span.clone(),
                cmd,
                "can't change target architecture or charset after data already got compressed or header/sections already started",
            ));
        }
        if !arch.is_64bit() && self.ir.config.dict_size_mb > 128 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                cmd,
                format!(
                    "compressor dictionary size {} MiB exceeds 32-bit target maximum (128 MiB)",
                    self.ir.config.dict_size_mb
                ),
            ));
        }
        if arch == TargetArch::X86 {
            self.previous_x86_unicode = unicode;
        }
        self.ir.config.target_arch = arch;
        self.ir.config.unicode = unicode;
        self.ir.spans.config_target = Some(span.clone());
        self.pp.update_target_defines(arch, unicode);
        Ok(())
    }

    fn handle_install_dir_reg_key(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let raw_root = line.get_str(1);
        let root = RegRoot::parse_nsis(raw_root).ok_or_else(|| {
            NsiError::invalid_arg(
                span.clone(),
                "InstallDirRegKey",
                format!("invalid registry root '{raw_root}'"),
            )
        })?;
        if !matches!(
            root,
            RegRoot::Hkcr
                | RegRoot::Hkcu
                | RegRoot::Hklm
                | RegRoot::Hku
                | RegRoot::Hkpd
                | RegRoot::Hkcc
                | RegRoot::Hkdd
        ) {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstallDirRegKey",
                format!(
                    "SHCTX and forced 32/64 registry views are not valid in InstallDirRegKey ('{raw_root}')"
                ),
            ));
        }
        let subkey = line.get_str(2).to_string();
        if subkey.starts_with('\\') {
            self.pp.emit_warning(
                Some(6019),
                "InstallDirRegKey: registry path name begins with '\\', may cause problems",
                Some(span.clone()),
            )?;
        }
        self.ir.config.install_dir_reg_key = Some(InstallDirRegKey {
            root,
            subkey,
            value_name: line.get_str(3).to_string(),
        });
        Ok(())
    }

    fn handle_dir_var(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let var = self.parse_writable_var(line, 1, span, "DirVar")?;
        let ap = self.active_page.as_mut().ok_or_else(|| {
            NsiError::InvalidPlacement {
                span: span.clone(),
                message: "DirVar can only be used inside PageEx directory or uninstConfirm".into(),
            }
        })?;
        if !matches!(ap.page.kind, PageKind::Directory | PageKind::UninstConfirm) {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "DirVar can only be used inside PageEx directory or uninstConfirm".into(),
            });
        }
        ap.page.dir_verify_var = Some(var);
        Ok(())
    }

    fn handle_dir_verify(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mode = parse_enum(
            line,
            1,
            &[("auto", DirVerifyMode::Auto), ("leave", DirVerifyMode::Leave)],
            span,
            "DirVerify",
        )?;
        let ap = self.active_page.as_mut().ok_or_else(|| {
            NsiError::InvalidPlacement {
                span: span.clone(),
                message: "DirVerify can only be used inside PageEx directory".into(),
            }
        })?;
        if ap.page.kind != PageKind::Directory {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "DirVerify can only be used inside PageEx directory".into(),
            });
        }
        ap.page.dir_verify_mode = Some(mode);
        if mode == DirVerifyMode::Leave {
            ap.page.flags |= PF_DIR_NO_BTN_DISABLE;
        } else {
            ap.page.flags &= !PF_DIR_NO_BTN_DISABLE;
        }
        Ok(())
    }

    fn handle_uninst_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let text = line.get_str(1).to_string();
        let subtext = if line.num_tokens() >= 3 {
            non_empty_opt(line.get_str(2))
        } else {
            None
        };
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::UninstConfirm {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "UninstallText can only be used inside PageEx uninstConfirm".into(),
                });
            }
            ap.page.parms[0] = Some(text);
            ap.page.parms[1] = subtext;
        } else {
            self.ir.config.uninstall_text = Some(UninstallTextSpec { text, subtext });
        }
        Ok(())
    }

    fn handle_def_var(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut is_global = false;
        if line.get_str(1).eq_ignore_ascii_case("/GLOBAL") {
            is_global = true;
            idx = 2;
        } else if line.num_tokens() == 3 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Var",
                format!("unknown switch '{}'", line.get_str(1)),
            ));
        }
        if self.active_code.is_some() && !is_global {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "Var: inside Section/Function, use 'Var /GLOBAL name'".into(),
            });
        }
        let name = line.get_str(idx);
        if name.is_empty()
            || name.len() > 60
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Var",
                format!("invalid variable name '{name}' (only a-z, A-Z, 0-9, '.' and '_' allowed, max 60 chars)"),
            ));
        }
        let scope = if is_global || self.active_code.is_none() {
            VarScope::Global
        } else {
            VarScope::Section
        };
        self.ir
            .variables
            .declare(name, scope)
            .map_err(|e| NsiError::Ir(e.with_span(span.clone())))?;
        self.ir.spans.record_variable(name, span.clone());
        Ok(())
    }
}
