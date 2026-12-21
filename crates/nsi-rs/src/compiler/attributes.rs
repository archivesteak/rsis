//! Installer attribute and global/PageEx configuration handlers.

use std::path::{Path, PathBuf};

use rsis_core::common::{
    BgFont, CH_FLAGS_PROGRESS_COLORED, DEFAULT_LANG_ID, FW_NORMAL, NSIS_MAX_INST_TYPES,
    PF_DIR_NO_BTN_DISABLE, PF_LICENSE_FORCE_SELECTION, PF_LICENSE_NO_FORCE_SELECTION,
};
use rsis_core::compress::CompressionMethod;
use crate::ir::{
    colorref_rgb, AddResourceMode, BgGradientSpec, BrandingImageSpec, BrandingTrimMode,
    ComponentTextSpec, CompressMode, CrcCheckMode, DirTextSpec, DirVerifyMode, FileErrorText,
    FontSpec, InstallColorsSpec, InstallDirRegKey, LicenseBgColor, LicenseData,
    LicenseForceSelection, LicenseTextSpec, ManifestCustomAppend, MiscButtonText, OverwriteMode,
    PageKind, RegRoot, ResourcePatch, ResourcePatchData, SilentInstallMode, SilentUninstallMode,
    SpaceTexts, SupportedOsSpec, TargetArch, UiDialogOverride, UiDialogTarget, UninstallTextSpec,
    VarScope, VersionInfoSpec, VersionKeyEntry,
};
use crate::lang::NlfStringId;
use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::{parse_nsis_color, LineParser};
use crate::plugins::PluginTarget;
use crate::preproc::{normalize_slashes, resolve_path_ci_fallback, CheckedReadError};
use crate::tokens::TokenId;
use pe_rs::{
    BrandingPosition, DialogTemplate, DpiAware, ExecutionLevel, LongPathAware, ResourceEditor,
    SupportedOs, ANY_LANG_ID, DEFAULT_VERSION_CODEPAGE, IDD_DIR, IDD_INST, IDD_INSTFILES,
    IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST, IDD_VERIFY,
    RT_DIALOG,
};

use super::parse_helpers::{
    non_empty_opt, parse_bool_token, parse_enum, parse_int_arg, parse_lang_id, parse_layout_unit,
    parse_on_off, parse_resource_lang_add, parse_resource_lang_remove, parse_resource_name_id,
    parse_resource_type_id, parse_show_details, starts_with_ignore_ascii_case,
};
use super::NsiCompiler;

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
            // ================================================================
            // Target / Architecture / Unicode (H13)
            // ================================================================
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

            // ================================================================
            // Installer Attributes & UI Configuration
            // ================================================================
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
                Ok(())
            }
            TokenId::InstDir => {
                self.ir.config.install_dir = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::InstallDirRegKey => {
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
                "DirShow doesn't currently work",
            )),
            TokenId::DirVar => {
                let var = self.parse_writable_var(line, 1, span, "DirVar")?;
                let ap = self.active_page.as_mut().ok_or_else(|| {
                    NsiError::InvalidPlacement {
                        span: span.clone(),
                        message: "DirVar can only be used inside PageEx directory or uninstConfirm"
                            .into(),
                    }
                })?;
                if !matches!(ap.page.kind, PageKind::Directory | PageKind::UninstConfirm) {
                    return Err(NsiError::InvalidPlacement {
                        span: span.clone(),
                        message: "DirVar can only be used inside PageEx directory or uninstConfirm"
                            .into(),
                    });
                }
                ap.page.dir_verify_var = Some(var);
                Ok(())
            }
            TokenId::DirVerify => {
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
            TokenId::UninstText => {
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
                            message: "UninstallText can only be used inside PageEx uninstConfirm"
                                .into(),
                        });
                    }
                    ap.page.parms[0] = Some(text);
                    ap.page.parms[1] = subtext;
                } else {
                    self.ir.config.uninstall_text = Some(UninstallTextSpec { text, subtext });
                }
                Ok(())
            }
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
                    // C2: `script.cpp:2919`: `cur_page->parms[1]`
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
                    // C2: `script.cpp:2935`: `cur_page->parms[2]`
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
                // C3: `script.cpp:2718-2728` — swap `current_overwrite` & `last_overwrite` on `lastused`.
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
            TokenId::SetCompress => {
                let mode = parse_enum(
                    line,
                    1,
                    &[
                        ("off", CompressMode::Off),
                        ("auto", CompressMode::Auto),
                        ("force", CompressMode::Force),
                    ],
                    span,
                    "SetCompress",
                )?;
                if mode == CompressMode::Off && self.ir.config.solid {
                    self.pp.emit_warning(
                        Some(8021),
                        "'SetCompress off' encountered, and in whole compression mode. Effectively ignored.",
                        Some(span.clone()),
                    )?;
                }
                self.cur_compress_mode = mode;
                if !self.in_section_or_function() {
                    self.ir.config.compress_mode = mode;
                }
                Ok(())
            }
            TokenId::SetCompressor => self.handle_set_compressor(line, span),
            TokenId::SetCompressorDictSize => {
                let mb = parse_int_arg(line, 1, span, "SetCompressorDictSize")?;
                let max_dict_mb: i32 = if self.ir.config.target_arch.is_64bit() {
                    256
                } else {
                    128
                };
                if mb <= 0 || mb > max_dict_mb {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SetCompressorDictSize",
                        format!("dictionary size must be in 1..={max_dict_mb} MiB"),
                    ));
                }
                if self.ir.config.compression != CompressionMethod::Lzma {
                    self.pp.emit_warning(
                        Some(8026),
                        "SetCompressorDictSize: compressor is not set to LZMA. Effectively ignored.",
                        Some(span.clone()),
                    )?;
                }
                if self.compressor_set && self.ir.config.solid {
                    self.pp.emit_warning(
                        Some(8026),
                        "SetCompressorDictSize: data already compressed in compress whole mode. Effectively ignored.",
                        Some(span.clone()),
                    )?;
                }
                self.ir.config.dict_size_mb = mb as u32;
                Ok(())
            }
            TokenId::SetCompressionLevel => {
                let lvl = parse_int_arg(line, 1, span, "SetCompressionLevel")?;
                let max_level = match self.ir.config.compression {
                    CompressionMethod::Zstd | CompressionMethod::None => 22,
                    CompressionMethod::Lzma => 9,
                };
                if !(0..=max_level).contains(&lvl) {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SetCompressionLevel",
                        format!("level {lvl} out of range 0..={max_level}"),
                    ));
                }
                if self.compressor_set && self.ir.config.solid {
                    self.pp.emit_warning(
                        Some(8025),
                        "SetCompressionLevel: data already compressed in compress whole mode. Effectively ignored.",
                        Some(span.clone()),
                    )?;
                }
                self.cur_compress_level = lvl as u32;
                if !self.in_section_or_function() {
                    self.ir.config.compress_level = lvl as u32;
                }
                Ok(())
            }
            TokenId::DbOptimize => {
                let opt = parse_on_off(line, 1, span, "SetDatablockOptimize")?;
                self.cur_datablock_optimize = opt;
                if !self.in_section_or_function() {
                    self.ir.config.datablock_optimize = opt;
                }
                Ok(())
            }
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

            // ================================================================
            // PE Resources, Manifest, VersionInfo, Variables
            // ================================================================
            TokenId::PeAddResource => self.handle_pe_add_resource(line, span),
            TokenId::PeRemoveResource => self.handle_pe_remove_resource(line, span),
            TokenId::PeDllCharacteristics => {
                let add_raw = parse_int_arg(line, 1, span, "PEDllCharacteristics")?;
                let rem_raw = parse_int_arg(line, 2, span, "PEDllCharacteristics")?;
                let add = u16::try_from(add_raw).map_err(|_| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "PEDllCharacteristics",
                        format!("add mask {add_raw} out of u16 range (0..=65535)"),
                    )
                })?;
                let rem = u16::try_from(rem_raw).map_err(|_| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "PEDllCharacteristics",
                        format!("remove mask {rem_raw} out of u16 range (0..=65535)"),
                    )
                })?;
                // Last-write-wins matching `PEDllCharacteristics &= ~del; |= add` (`script.cpp:2259`).
                self.ir.config.pe_dll_characteristics_add =
                    (self.ir.config.pe_dll_characteristics_add & !rem) | add;
                self.ir.config.pe_dll_characteristics_remove =
                    (self.ir.config.pe_dll_characteristics_remove & !add) | rem;
                Ok(())
            }
            TokenId::PeSubsysVer => {
                let raw = line.get_str(1);
                let (maj_s, min_s) = raw.split_once('.').ok_or_else(|| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "PESubsysVer",
                        format!("expected 'major.minor', got '{raw}'"),
                    )
                })?;
                let maj: u16 = maj_s.parse().map_err(|_| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "PESubsysVer",
                        format!("invalid major '{maj_s}'"),
                    )
                })?;
                let min: u16 = min_s.parse().map_err(|_| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "PESubsysVer",
                        format!("invalid minor '{min_s}'"),
                    )
                })?;
                self.ir.config.pe_subsys_version = Some((maj, min));
                Ok(())
            }
            TokenId::ReqExecLevel => {
                let lvl = ExecutionLevel::parse(line.get_str(1)).map_err(|source| {
                    NsiError::Pe {
                        span: span.clone(),
                        source,
                    }
                })?;
                self.ir.resources.manifest.execution_level = lvl;
                Ok(())
            }
            TokenId::ManifestAppendCustomString => {
                self.ir
                    .resources
                    .manifest
                    .custom_appends
                    .push(ManifestCustomAppend {
                        xpath: line.get_str(1).to_string(),
                        xml: line.get_str(2).to_string(),
                    });
                Ok(())
            }
            TokenId::ManifestDpiAware => {
                let val = DpiAware::parse(line.get_str(1)).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                self.ir.resources.manifest.dpi_aware = val;
                Ok(())
            }
            TokenId::ManifestDpiAwareness => {
                self.ir.resources.manifest.dpi_awareness = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::ManifestLpAware => {
                let val =
                    LongPathAware::parse(line.get_str(1)).map_err(|source| NsiError::Pe {
                        span: span.clone(),
                        source,
                    })?;
                self.ir.resources.manifest.long_path_aware = val;
                Ok(())
            }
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
                self.ir.resources.manifest.disable_window_filtering = parse_enum(
                    line,
                    1,
                    &[("notset", false), ("false", false), ("true", true)],
                    span,
                    "ManifestDisableWindowFiltering",
                )?;
                Ok(())
            }
            TokenId::ManifestGdiScaling => {
                self.ir.resources.manifest.gdi_scaling = parse_enum(
                    line,
                    1,
                    &[("notset", false), ("false", false), ("true", true)],
                    span,
                    "ManifestGdiScaling",
                )?;
                Ok(())
            }
            TokenId::ViSetProductVersion => {
                if self.vi_product_ver_set {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "VIProductVersion",
                        "VIProductVersion already defined",
                    ));
                }
                let ver = line.get_str(1).to_string();
                pe_rs::parse_version_quad(&ver).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                self.vi_product_ver_set = true;
                let vi = self
                    .ir
                    .resources
                    .version_info
                    .get_or_insert_with(VersionInfoSpec::default);
                vi.product_version = Some(ver);
                Ok(())
            }
            TokenId::ViSetFileVersion => {
                if self.vi_file_ver_set {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "VIFileVersion",
                        "VIFileVersion already defined",
                    ));
                }
                let ver = line.get_str(1).to_string();
                pe_rs::parse_version_quad(&ver).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                self.vi_file_ver_set = true;
                let vi = self
                    .ir
                    .resources
                    .version_info
                    .get_or_insert_with(VersionInfoSpec::default);
                vi.file_version = Some(ver);
                Ok(())
            }
            TokenId::ViAddKey => self.handle_vi_add_key(line, span),
            TokenId::DefVar => self.handle_def_var(line, span),
            _ => unreachable!("non-attribute token dispatched to execute_attribute_token"),
        }
    }

    fn resolve_required_file(&self, raw: &str, span: &SourceSpan) -> Result<PathBuf> {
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

    fn resolve_change_ui_path(&self, raw: &str) -> Option<PathBuf> {
        let direct = resolve_path_ci_fallback(&self.pp.resolve_path(raw));
        if direct.is_file() {
            return Some(direct);
        }
        let normalized = normalize_slashes(raw);
        let rel = Path::new(&normalized);
        if rel.is_relative() {
            if let Some(ref nsis_dir) = self.pp.nsis_dir {
                let under_uis =
                    resolve_path_ci_fallback(&nsis_dir.join("Contrib").join("UIs").join(rel));
                if under_uis.is_file() {
                    return Some(under_uis);
                }
                let under_root = resolve_path_ci_fallback(&nsis_dir.join(rel));
                if under_root.is_file() {
                    return Some(under_root);
                }
            }
        }
        None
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
        self.pp.update_target_defines(arch, unicode);
        Ok(())
    }

    fn handle_change_ui(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let ui_target = parse_enum(
            line,
            1,
            &[
                ("all", UiDialogTarget::All),
                ("IDD_LICENSE", UiDialogTarget::DialogId(IDD_LICENSE)),
                ("IDD_DIR", UiDialogTarget::DialogId(IDD_DIR)),
                ("IDD_SELCOM", UiDialogTarget::DialogId(IDD_SELCOM)),
                ("IDD_INST", UiDialogTarget::DialogId(IDD_INST)),
                ("IDD_INSTFILES", UiDialogTarget::DialogId(IDD_INSTFILES)),
                ("IDD_UNINST", UiDialogTarget::DialogId(IDD_UNINST)),
                ("IDD_VERIFY", UiDialogTarget::DialogId(IDD_VERIFY)),
                (
                    "IDD_LICENSE_FSRB",
                    UiDialogTarget::DialogId(IDD_LICENSE_FSRB),
                ),
                (
                    "IDD_LICENSE_FSCB",
                    UiDialogTarget::DialogId(IDD_LICENSE_FSCB),
                ),
            ],
            span,
            "ChangeUI",
        )?;

        let raw_ui = line.get_str(2);
        let ui_path = self
            .resolve_change_ui_path(raw_ui)
            .ok_or_else(|| NsiError::FileNotFound {
                span: span.clone(),
                path: raw_ui.to_string(),
            })?;
        let ui_bytes = match self.pp.read_file_checked(&ui_path, span, "ChangeUI") {
            Ok(b) => b,
            Err(CheckedReadError::Policy(err)) => return Err(err),
            Err(_) => {
                return Err(NsiError::FileNotFound {
                    span: span.clone(),
                    path: raw_ui.to_string(),
                });
            }
        };

        let re = ResourceEditor::from_pe_bytes(&ui_bytes).map_err(|source| NsiError::Pe {
            span: span.clone(),
            source,
        })?;

        // Validate that the requested dialog exists in the UI PE executable.
        match ui_target {
            UiDialogTarget::All => {
                let raw_dlg = re
                    .get_resource(RT_DIALOG, IDD_INST, ANY_LANG_ID)
                    .ok_or_else(|| {
                        NsiError::invalid_arg(
                            span.clone(),
                            "ChangeUI",
                            format!(
                                "UI executable '{}' does not contain IDD_INST ({IDD_INST})",
                                line.get_str(2)
                            ),
                        )
                    })?;
                let dlg = DialogTemplate::parse(raw_dlg).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                self.branding_image_found = dlg.find_branding_image_id().is_some();
            }
            UiDialogTarget::DialogId(dlg_id) => {
                let raw_dlg = re
                    .get_resource(RT_DIALOG, dlg_id, ANY_LANG_ID)
                    .ok_or_else(|| {
                        NsiError::invalid_arg(
                            span.clone(),
                            "ChangeUI",
                            format!(
                                "UI executable '{}' does not contain dialog {dlg_id}",
                                line.get_str(2)
                            ),
                        )
                    })?;
                let dlg = DialogTemplate::parse(raw_dlg).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                if dlg_id == IDD_INST {
                    self.branding_image_found = dlg.find_branding_image_id().is_some();
                }
            }
        }

        self.compressor_set = true;
        self.target_locked = true;

        if ui_target == UiDialogTarget::All {
            self.ir.resources.ui_file = Some(ui_path);
        } else {
            self.ir.resources.ui_dialog_overrides.push(UiDialogOverride {
                target: ui_target,
                ui_file: ui_path,
            });
        }
        Ok(())
    }

    fn handle_add_branding_image(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let pos = parse_enum(
            line,
            1,
            &[
                ("top", BrandingPosition::Top),
                ("left", BrandingPosition::Left),
                ("bottom", BrandingPosition::Bottom),
                ("right", BrandingPosition::Right),
            ],
            span,
            "AddBrandingImage",
        )?;
        let (size, unit) = parse_layout_unit(line.get_str(2)).ok_or_else(|| {
            NsiError::InvalidNumber {
                span: span.clone(),
                command: "AddBrandingImage".into(),
                value: line.get_str(2).to_string(),
            }
        })?;
        let padding = if line.num_tokens() >= 4 {
            let (pad, pad_unit) = parse_layout_unit(line.get_str(3)).ok_or_else(|| {
                NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "AddBrandingImage".into(),
                    value: line.get_str(3).to_string(),
                }
            })?;
            // H12: Reject mixed units (e.g., `48 2u` or `48u 2`).
            if pad_unit != unit {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "AddBrandingImage",
                    "cannot mix pixels and dialog units ('u') between size and padding",
                ));
            }
            Some(pad)
        } else {
            None
        };
        self.branding_image_found = true;
        self.compressor_set = true;
        self.target_locked = true;
        self.ir.resources.branding_images.push(BrandingImageSpec {
            position: pos,
            size,
            padding,
            unit,
        });
        Ok(())
    }

    fn handle_branding_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut trim = BrandingTrimMode::None;
        // `script.cpp:2823-2833`: only `/TRIM*` starts switch parsing; any other leading `/`
        // falls back to literal branding text.
        while idx < line.num_tokens() && starts_with_ignore_ascii_case(line.get_str(idx), "/TRIM") {
            let suffix = &line.get_str(idx)[5..];
            if suffix.eq_ignore_ascii_case("LEFT") {
                trim = BrandingTrimMode::Left;
            } else if suffix.eq_ignore_ascii_case("RIGHT") {
                trim = BrandingTrimMode::Right;
            } else if suffix.eq_ignore_ascii_case("CENTER") {
                trim = BrandingTrimMode::Center;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "BrandingText",
                    format!("unknown switch '{}'", line.get_str(idx)),
                ));
            }
            idx += 1;
        }
        if line.num_tokens() != idx + 1 && trim == BrandingTrimMode::None {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "BrandingText".into(),
                expected: "1".into(),
                actual: line.num_tokens() - 1,
            });
        }
        self.ir.config.branding_text_trim = trim;
        if line.num_tokens() == idx + 1 {
            self.ir.config.branding_text = Some(line.get_str(idx).to_string());
        }
        Ok(())
    }

    fn handle_bg_gradient(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        if line.num_tokens() == 1 {
            self.ir.config.bg_gradient = Some(BgGradientSpec {
                top_color: colorref_rgb(0, 0, 0),
                bottom_color: colorref_rgb(0, 0, 255),
                text_color: None,
            });
            return Ok(());
        }
        if line.get_str(1).eq_ignore_ascii_case("off") {
            if line.num_tokens() > 2 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "BGGradient".into(),
                    expected: "1".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            self.ir.config.bg_gradient = None;
            return Ok(());
        }
        let top = parse_nsis_color(line.get_str(1)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "BGGradient".into(),
            value: line.get_str(1).to_string(),
        })?;
        let bottom = if line.num_tokens() >= 3 {
            parse_nsis_color(line.get_str(2)).ok_or_else(|| NsiError::InvalidNumber {
                span: span.clone(),
                command: "BGGradient".into(),
                value: line.get_str(2).to_string(),
            })?
        } else {
            colorref_rgb(0, 0, 255)
        };
        let text_color = if line.num_tokens() >= 4 && !line.get_str(3).is_empty() {
            let tc = line.get_str(3);
            if tc.eq_ignore_ascii_case("notext") {
                None
            } else {
                Some(parse_nsis_color(tc).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "BGGradient".into(),
                    value: tc.to_string(),
                })?)
            }
        } else {
            None
        };
        self.ir.config.bg_gradient = Some(BgGradientSpec {
            top_color: top,
            bottom_color: bottom,
            text_color,
        });
        Ok(())
    }

    fn handle_bg_font(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        if line.num_tokens() == 1 {
            self.ir.config.bg_font = Some(BgFont::default());
            return Ok(());
        }
        let mut font = BgFont {
            face_name: line.get_str(1).to_string(),
            height: 40,
            weight: FW_NORMAL,
            italic: 0,
            underline: 0,
            strike_out: 0,
            ..BgFont::default()
        };
        let mut height_set = false;
        let mut weight_set = false;
        for i in 2..line.num_tokens() {
            let tok = line.get_str(i);
            if tok.starts_with('/') {
                if tok.eq_ignore_ascii_case("/ITALIC") {
                    font.italic = 1;
                } else if tok.eq_ignore_ascii_case("/UNDERLINE") {
                    font.underline = 1;
                } else if tok.eq_ignore_ascii_case("/STRIKE") {
                    font.strike_out = 1;
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "BGFont",
                        format!("unknown switch '{tok}'"),
                    ));
                }
            } else if !height_set {
                font.height = line.get_int(i).unwrap_or(40);
                height_set = true;
            } else if !weight_set {
                font.weight = line.get_int(i).unwrap_or(FW_NORMAL);
                weight_set = true;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "BGFont",
                    format!("unexpected extra parameter '{tok}'"),
                ));
            }
        }
        self.ir.config.bg_font = Some(font);
        Ok(())
    }

    fn handle_install_colors(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        if line.get_str(1).eq_ignore_ascii_case("/windows") {
            self.ir.config.install_colors = Some(InstallColorsSpec::Windows);
            return Ok(());
        }
        if line.num_tokens() != 3 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstallColors",
                "expected '/windows' or '<fg_hex> <bg_hex>'",
            ));
        }
        let fg = parse_nsis_color(line.get_str(1)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "InstallColors".into(),
            value: line.get_str(1).to_string(),
        })?;
        let bg = parse_nsis_color(line.get_str(2)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "InstallColors".into(),
            value: line.get_str(2).to_string(),
        })?;
        self.ir.config.install_colors = Some(InstallColorsSpec::Custom {
            foreground: fg,
            background: bg,
        });
        Ok(())
    }

    fn handle_license_bk_color(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let p = line.get_str(1);
        let bg = if p.eq_ignore_ascii_case("/windows") || p.eq_ignore_ascii_case("/window") {
            LicenseBgColor::windows()
        } else if p.eq_ignore_ascii_case("/gray") || p.eq_ignore_ascii_case("/grey") {
            LicenseBgColor::gray()
        } else {
            let color = parse_nsis_color(p).ok_or_else(|| NsiError::InvalidNumber {
                span: span.clone(),
                command: "LicenseBkColor".into(),
                value: p.to_string(),
            })?;
            LicenseBgColor::Rgb(color)
        };
        self.ir.config.license_bg = Some(bg);
        Ok(())
    }

    fn handle_license_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let text = line.get_str(1).to_string();
        let button_text = non_empty_opt(line.get_str(2));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseText can only be used inside PageEx license".into(),
                });
            }
            ap.page.parms[0] = Some(text);
            ap.page.next = button_text;
        } else {
            // H4: `script.cpp:1461-1464`: global `LicenseText` also populates `LicenseTextFsCb` &
            // `LicenseTextFsRb` (or `UnLicenseText*` in uninstaller mode) directly on the catalog.
            if self.uninstall_mode {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::UnLicenseText, text.clone());
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::UnLicenseTextFsCb, text.clone());
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::UnLicenseTextFsRb, text.clone());
            } else {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::LicenseTextFsCb, text.clone());
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::LicenseTextFsRb, text.clone());
            }
            self.ir.config.license_text = Some(LicenseTextSpec { text, button_text });
        }
        Ok(())
    }

    fn handle_license_data(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg = line.get_str(1);
        let data = if let Some(lang_name) = crate::lang::parse_direct_lang_ref(arg) {
            LicenseData::LangString(lang_name.to_string())
        } else {
            let path = self.resolve_required_file(arg, span)?;
            LicenseData::File(path)
        };

        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseData can only be used inside PageEx license".into(),
                });
            }
            ap.page.license_data = Some(data);
        } else {
            self.ir.resources.license_data = Some(data);
        }
        Ok(())
    }

    fn handle_license_force_selection(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let kind = parse_enum(
            line,
            1,
            &[("off", 0u8), ("checkbox", 1), ("radiobuttons", 2)],
            span,
            "LicenseForceSelection",
        )?;
        let lfs = match kind {
            0 => {
                if line.num_tokens() > 2 {
                    return Err(NsiError::WrongArgCount {
                        span: span.clone(),
                        command: "LicenseForceSelection".into(),
                        expected: "1".into(),
                        actual: line.num_tokens() - 1,
                    });
                }
                LicenseForceSelection::Off
            }
            1 => {
                if line.num_tokens() > 3 {
                    return Err(NsiError::WrongArgCount {
                        span: span.clone(),
                        command: "LicenseForceSelection".into(),
                        expected: "1..=2".into(),
                        actual: line.num_tokens() - 1,
                    });
                }
                LicenseForceSelection::Checkbox {
                    accept_text: non_empty_opt(line.get_str(2)),
                }
            }
            2 => LicenseForceSelection::RadioButtons {
                accept_text: non_empty_opt(line.get_str(2)),
                decline_text: non_empty_opt(line.get_str(3)),
            },
            _ => unreachable!(),
        };

        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseForceSelection can only be used inside PageEx license".into(),
                });
            }
            ap.page.flags &= !(PF_LICENSE_FORCE_SELECTION | PF_LICENSE_NO_FORCE_SELECTION);
            match &lfs {
                LicenseForceSelection::Off => {
                    ap.page.dlg_id = Some(IDD_LICENSE as i32);
                    ap.page.flags |= PF_LICENSE_NO_FORCE_SELECTION;
                }
                LicenseForceSelection::Checkbox { accept_text } => {
                    ap.page.dlg_id = Some(IDD_LICENSE_FSCB as i32);
                    ap.page.flags |= PF_LICENSE_FORCE_SELECTION;
                    ap.page.parms[2] = accept_text.clone();
                }
                LicenseForceSelection::RadioButtons {
                    accept_text,
                    decline_text,
                } => {
                    ap.page.dlg_id = Some(IDD_LICENSE_FSRB as i32);
                    ap.page.flags |= PF_LICENSE_FORCE_SELECTION;
                    ap.page.parms[2] = accept_text.clone();
                    ap.page.parms[3] = decline_text.clone();
                }
            }
            ap.page.license_force_selection = Some(lfs);
        } else {
            self.ir.config.license_force_selection = Some(lfs);
        }
        Ok(())
    }

    fn handle_comp_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let t0 = non_empty_opt(line.get_str(1));
        let t1 = non_empty_opt(line.get_str(2));
        let t2 = non_empty_opt(line.get_str(3));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::Components {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "ComponentText can only be used inside PageEx components".into(),
                });
            }
            // H3: `script.cpp`: set both standard (`parms[1..=2]`) and no-insttypes (`parms[3..=4]`) slots.
            ap.page.parms[0] = t0;
            ap.page.parms[1] = t1.clone();
            ap.page.parms[2] = t2.clone();
            ap.page.parms[3] = t1;
            ap.page.parms[4] = t2;
        } else {
            self.ir.config.component_text = Some(ComponentTextSpec {
                text: t0,
                subtext1: t1,
                subtext2: t2,
            });
        }
        Ok(())
    }

    fn handle_dir_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let t0 = non_empty_opt(line.get_str(1));
        let t1 = non_empty_opt(line.get_str(2));
        let t2 = non_empty_opt(line.get_str(3));
        let t3 = non_empty_opt(line.get_str(4));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::Directory {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "DirText can only be used inside PageEx directory".into(),
                });
            }
            ap.page.parms[0] = t0;
            ap.page.parms[1] = t1;
            ap.page.parms[2] = t2;
            ap.page.parms[3] = t3;
        } else {
            self.ir.config.dir_text = Some(DirTextSpec {
                text: t0,
                subtext: t1,
                browse_button: t2,
                browse_dialog: t3,
            });
        }
        Ok(())
    }

    fn handle_set_font(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let tok1 = line.get_str(1);
        if starts_with_ignore_ascii_case(tok1, "/LANG=") {
            if line.num_tokens() != 4 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "SetFont".into(),
                    expected: "3".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            let lang_id = parse_lang_id(&tok1[6..]).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    "SetFont",
                    format!("invalid language id '{}'", &tok1[6..]),
                )
            })?;
            let face_name = line.get_str(2).to_string();
            let raw_size = parse_int_arg(line, 3, span, "SetFont")?;
            if raw_size < 0 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetFont",
                    format!("font size {raw_size} cannot be negative"),
                ));
            }
            self.ir.config.lang_fonts.insert(
                lang_id,
                FontSpec {
                    face_name,
                    size: raw_size as u32,
                },
            );
        } else {
            if line.num_tokens() != 3 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "SetFont".into(),
                    expected: "2".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            let face_name = tok1.to_string();
            let raw_size = parse_int_arg(line, 2, span, "SetFont")?;
            if raw_size < 0 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetFont",
                    format!("font size {raw_size} cannot be negative"),
                ));
            }
            self.ir.config.set_font = Some(FontSpec {
                face_name,
                size: raw_size as u32,
            });
        }
        Ok(())
    }

    fn handle_inst_type(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg = line.get_str(1);
        if arg.eq_ignore_ascii_case("/NOCUSTOM") {
            self.ir.config.no_custom_inst_type = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/UNINSTNOCUSTOM") {
            self.ir.config.uninst_no_custom_inst_type = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/COMPONENTSONLYONCUSTOM") {
            self.ir.config.components_only_on_custom = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/UNINSTCOMPONENTSONLYONCUSTOM") {
            self.ir.config.uninst_components_only_on_custom = true;
            return Ok(());
        }
        if starts_with_ignore_ascii_case(arg, "/CUSTOMSTRING=") {
            let custom = arg[14..].to_string();
            self.ir.install.custom_inst_type_text = Some(custom.clone());
            // Not copied by `prepare_language_catalog`, so populate catalog directly.
            self.ir
                .languages
                .set_inner_string(NlfStringId::CompCustom, custom);
            return Ok(());
        }
        if arg.starts_with('/') {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstType",
                format!("unknown switch '{arg}'"),
            ));
        }

        let (is_uninst, name) = if starts_with_ignore_ascii_case(arg, "un.") {
            (true, &arg[3..])
        } else {
            (false, arg)
        };

        let prog = self.program_mut(is_uninst);
        if prog.inst_types.len() >= NSIS_MAX_INST_TYPES {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstType",
                format!("no more than {NSIS_MAX_INST_TYPES} install types allowed"),
            ));
        }
        let idx = prog.inst_types.len();
        prog.inst_types.push(name.to_string());

        let def_name = line.get_str(2);
        if !def_name.is_empty() {
            self.pp.defines.set(def_name, idx.to_string());
        }
        Ok(())
    }

    fn handle_set_compressor(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        // H13: `script.cpp:2410-2418` — error if compressor already locked; short-circuit with warning if `/FINAL`.
        if self.compressor_set {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressor",
                "can't change compressor after data already got compressed or header already changed",
            ));
        }
        if self.compressor_final {
            self.pp.emit_warning(
                Some(6025),
                "SetCompressor ignored due to previous call with the /FINAL switch",
                Some(span.clone()),
            )?;
            return Ok(());
        }

        let mut is_final = false;
        let mut is_solid = false;
        let mut idx = 1usize;

        while idx < line.num_tokens() && line.get_str(idx).starts_with('/') {
            let sw = line.get_str(idx);
            if sw.eq_ignore_ascii_case("/FINAL") {
                is_final = true;
            } else if sw.eq_ignore_ascii_case("/SOLID") {
                is_solid = true;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetCompressor",
                    format!("unknown switch '{sw}'"),
                ));
            }
            idx += 1;
        }

        if idx + 1 != line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressor",
                "expected compressor name (zstd|lzma|zlib|bzip2)",
            ));
        }

        let raw_codec = line.get_str(idx);
        let method = if raw_codec.eq_ignore_ascii_case("zstd") {
            CompressionMethod::Zstd
        } else if raw_codec.eq_ignore_ascii_case("lzma") {
            CompressionMethod::Lzma
        } else if raw_codec.eq_ignore_ascii_case("zlib") {
            self.pp.emit_warning(
                Some(6030),
                "SetCompressor zlib is deprecated in RSIS; upgrading to zstd",
                Some(span.clone()),
            )?;
            CompressionMethod::Zstd
        } else if raw_codec.eq_ignore_ascii_case("bzip2") {
            self.pp.emit_warning(
                Some(6030),
                "SetCompressor bzip2 is deprecated in RSIS; upgrading to lzma",
                Some(span.clone()),
            )?;
            CompressionMethod::Lzma
        } else {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressor",
                format!("expected zstd|lzma|zlib|bzip2, got '{raw_codec}'"),
            ));
        };

        if method == CompressionMethod::Lzma {
            if self.ir.config.compress_level > 9 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetCompressor",
                    format!(
                        "previously configured compression level {} exceeds LZMA maximum (9)",
                        self.ir.config.compress_level
                    ),
                ));
            }
            if self.cur_compress_level > 9 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetCompressor",
                    format!(
                        "previously configured compression level {} exceeds LZMA maximum (9)",
                        self.cur_compress_level
                    ),
                ));
            }
        }
        self.ir.config.compression = method;
        self.ir.config.solid = is_solid;
        if is_final {
            self.compressor_final = true;
        }
        Ok(())
    }

    fn handle_vi_add_key(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut explicit_lang: Option<u16> = None;
        let tok1 = line.get_str(1);
        if starts_with_ignore_ascii_case(tok1, "/LANG=") {
            let lid = parse_lang_id(&tok1[6..]).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    "VIAddVersionKey",
                    format!("'{tok1}' is not a valid language code"),
                )
            })?;
            explicit_lang = Some(lid);
            idx = 2;
        }
        if idx + 2 != line.num_tokens() {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "VIAddVersionKey".into(),
                expected: "2..=3".into(),
                actual: line.num_tokens() - 1,
            });
        }

        let key = line.get_str(idx).to_string();
        let value = line.get_str(idx + 1).to_string();
        if key.is_empty() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "VIAddVersionKey",
                "empty name for version info key",
            ));
        }

        let lang_id = explicit_lang.unwrap_or_else(|| {
            self.ir
                .languages
                .language_ids()
                .next()
                .unwrap_or(DEFAULT_LANG_ID)
        });
        let codepage = DEFAULT_VERSION_CODEPAGE;

        let vi = self
            .ir
            .resources
            .version_info
            .get_or_insert_with(VersionInfoSpec::default);
        if vi
            .entries
            .iter()
            .any(|e| e.lang_id == lang_id && e.key.eq_ignore_ascii_case(&key))
        {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "VIAddVersionKey",
                format!("version key '{key}' for language {lang_id} already defined"),
            ));
        }
        vi.entries.push(VersionKeyEntry {
            lang_id,
            codepage,
            key,
            value,
        });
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
        // H16: `VariableTable::declare` rejects duplicates, built-in names, and shell constants as hard errors.
        self.ir
            .variables
            .declare(name, scope)
            .map_err(NsiError::Ir)?;
        Ok(())
    }

    fn handle_manifest_supported_os(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let first = line.get_str(1);
        if line.num_tokens() == 2 {
            if first.eq_ignore_ascii_case("none") {
                self.ir.resources.manifest.supported_os = SupportedOsSpec::None;
                return Ok(());
            }
            if first.eq_ignore_ascii_case("all") {
                self.ir.resources.manifest.supported_os = SupportedOsSpec::All;
                return Ok(());
            }
        }
        let mut list = Vec::new();
        for i in 1..line.num_tokens() {
            let os = SupportedOs::parse(line.get_str(i)).map_err(|source| NsiError::Pe {
                span: span.clone(),
                source,
            })?;
            list.push(os);
        }
        self.ir.resources.manifest.supported_os = SupportedOsSpec::Explicit(list);
        Ok(())
    }

    fn handle_pe_add_resource(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        // H18: 3-state `AddResourceMode`, strict `reslang` (rejecting `ALL`), and file existence check.
        let mut idx = 1usize;
        let tok1 = line.get_str(1);
        let mode = if tok1.eq_ignore_ascii_case("/OVERWRITE") {
            idx = 2;
            AddResourceMode::Overwrite
        } else if tok1.eq_ignore_ascii_case("/REPLACE") {
            idx = 2;
            AddResourceMode::ReplaceOnly
        } else if tok1.starts_with('/') {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PEAddResource",
                format!("unknown switch '{tok1}'"),
            ));
        } else {
            AddResourceMode::FailIfExists
        };

        let rem = line.num_tokens().saturating_sub(idx);
        if rem != 3 && rem != 4 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PEAddResource",
                "expected [/OVERWRITE|/REPLACE] file restype resname [reslang]",
            ));
        }

        let file_arg = line.get_str(idx);
        let file_path = self.resolve_required_file(file_arg, span)?;
        let res_type = parse_resource_type_id(line.get_str(idx + 1));
        let res_name = parse_resource_name_id(line.get_str(idx + 2));
        let lang_raw = if rem == 4 { line.get_str(idx + 3) } else { "" };
        let lang_id = parse_resource_lang_add(lang_raw, span)?;

        self.compressor_set = true;
        self.target_locked = true;
        self.ir.resources.resource_patches.push(ResourcePatch::Add {
            res_type,
            res_name,
            lang_id,
            data: ResourcePatchData::File(file_path),
            mode,
        });
        Ok(())
    }

    fn handle_pe_remove_resource(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut no_errors = false;
        if line.get_str(1).eq_ignore_ascii_case("/NOERRORS") {
            no_errors = true;
            idx = 2;
        } else if line.get_str(1).starts_with('/') {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PERemoveResource",
                format!("unknown switch '{}'", line.get_str(1)),
            ));
        }
        if idx + 3 != line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PERemoveResource",
                "expected [/NOERRORS] restype resname reslang|ALL",
            ));
        }
        let res_type = parse_resource_type_id(line.get_str(idx));
        let res_name = parse_resource_name_id(line.get_str(idx + 1));
        let lang_id = parse_resource_lang_remove(line.get_str(idx + 2), span)?;

        self.compressor_set = true;
        self.target_locked = true;
        self.ir
            .resources
            .resource_patches
            .push(ResourcePatch::Remove {
                res_type,
                res_name,
                lang_id,
                no_errors,
            });
        Ok(())
    }
}
