//! Top-level installer configuration (`InstallerConfig`) and strongly-typed option enums.

use std::path::PathBuf;

use indexmap::IndexMap;
use crate::compress::{CompressionMethod, CompressOptions, DEFAULT_COMPRESSION_LEVEL};
use crate::format::header::{
    CH_FLAGS_AUTO_CLOSE, CH_FLAGS_COMP_ONLY_ON_CUSTOM, CH_FLAGS_DETAILS_NEVERSHOW,
    CH_FLAGS_DETAILS_SHOWDETAILS, CH_FLAGS_NO_CUSTOM, CH_FLAGS_NO_ROOT_DIR,
    CH_FLAGS_PROGRESS_COLORED, CH_FLAGS_SILENT, CH_FLAGS_SILENT_LOG, FH_FLAGS_FORCE_CRC,
    FH_FLAGS_NO_CRC, FH_FLAGS_SILENT, FH_FLAGS_UNINSTALL,
};
use crate::format::ui::{BgFont, COLOR_BTNFACE, COLOR_WINDOW};
use serde::{Deserialize, Serialize};

use crate::ir::instruction::RegRoot;
use crate::ir::program::LicenseForceSelection;
use crate::ir::variable::VarRef;

fn default_true() -> bool {
    true
}

fn default_compress_level() -> u32 {
    DEFAULT_COMPRESSION_LEVEL
}

fn default_dict_size_mb() -> u32 {
    8
}

/// Convert RGB components `(r, g, b)` into a Win32 `COLORREF` (`0x00BBGGRR`).
#[inline]
pub const fn colorref_rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

/// Convert an NSIS hex color literal (`0xRRGGBB`, e.g., `0xFF0000` for red) into a Win32
/// `COLORREF` (`0x00BBGGRR`).
#[inline]
pub const fn colorref_from_nsis_rgb(rrggbb: u32) -> u32 {
    let r = (rrggbb >> 16) & 0xFF;
    let g = (rrggbb >> 8) & 0xFF;
    let b = rrggbb & 0xFF;
    r | (g << 8) | (b << 16)
}

/// Target CPU architecture for the generated PE installer stub and binary layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TargetArch {
    /// 32-bit x86 (`x86-unicode` or `x86-ansi`).
    #[default]
    X86,
    /// 64-bit x86-64 / AMD64 (`amd64-unicode`; always Unicode).
    X64,
    /// 64-bit ARM64 / AArch64 (`arm64-unicode`; always Unicode).
    #[serde(alias = "arm64", alias = "arm64-unicode", alias = "aarch64")]
    Arm64,
}

impl TargetArch {
    /// Returns `true` if this target uses 64-bit pointer/header layouts (`CommonHeader` = 332 B).
    #[inline]
    pub const fn is_64bit(self) -> bool {
        matches!(self, Self::X64 | Self::Arm64)
    }

    /// Canonical NSIS target suffix (`"x86-unicode"`, `"x86-ansi"`, `"amd64-unicode"`, `"arm64-unicode"`).
    pub const fn nsis_target_name(self, unicode: bool) -> &'static str {
        match (self, unicode) {
            (Self::X86, true) => "x86-unicode",
            (Self::X86, false) => "x86-ansi",
            (Self::X64, _) => "amd64-unicode",
            (Self::Arm64, _) => "arm64-unicode",
        }
    }

    /// Canonical NSIS CPU identifier (`NSIS_CPU`: `"x86"`, `"amd64"`, or `"arm64"`).
    #[inline]
    pub const fn nsis_cpu_name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }
}

/// File compression policy (`SetCompress auto|force|off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CompressMode {
    /// Compress files only when compression shrinks them (`SetCompress auto`).
    #[default]
    Auto,
    /// Always compress files (`SetCompress force`).
    Force,
    /// Store files uncompressed (`SetCompress off`).
    Off,
}

/// Installer CRC32 integrity verification mode (`CRCCheck on|off|force`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CrcCheckMode {
    /// Verify CRC unless `/NCRC` is passed on the command line (`CRCCheck on`).
    #[default]
    On,
    /// Disable CRC verification (`CRCCheck off` -> `FH_FLAGS_NO_CRC`).
    Off,
    /// Always verify CRC, ignoring `/NCRC` (`CRCCheck force` -> `FH_FLAGS_FORCE_CRC`).
    Force,
}

/// Silent installation behavior (`SilentInstall normal|silent|silentlog`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SilentInstallMode {
    #[default]
    Normal,
    Silent,
    SilentLog,
}

/// Silent uninstallation behavior (`SilentUnInstall normal|silent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SilentUninstallMode {
    #[default]
    Normal,
    Silent,
}

/// Default visibility of the installation details log (`ShowInstDetails` / `ShowUninstDetails`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ShowDetailsMode {
    #[default]
    Hide,
    Show,
    NeverShow,
}

/// Branding text alignment trim mode (`BrandingText /TRIMLEFT|/TRIMRIGHT|/TRIMCENTER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BrandingTrimMode {
    #[default]
    None,
    Left,
    Right,
    Center,
}

/// Registry lookup used to pre-populate `$INSTDIR` (`InstallDirRegKey`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallDirRegKey {
    pub root: RegRoot,
    pub subkey: String,
    pub value_name: String,
}

/// Background gradient window colors (`BGGradient`).
///
/// Colors are stored as Win32 `COLORREF` values (`0x00BBGGRR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgGradientSpec {
    pub top_color: u32,
    pub bottom_color: u32,
    /// Optional title text `COLORREF`; `None` means no gradient title text (`bg_textcolor = -1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_color: Option<u32>,
}

/// Installation log listbox colors (`InstallColors`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstallColorsSpec {
    /// Use system default Windows colors (`InstallColors /windows`, sets `lb_bg = -1, lb_fg = -1`).
    Windows,
    /// Explicit Win32 `COLORREF` (`0x00BBGGRR`) foreground and background colors.
    Custom { foreground: u32, background: u32 },
}

/// License RichEdit background color (`LicenseBkColor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseBgColor {
    /// System color index stored negated in `CommonHeader::license_bg` (e.g., `COLOR_BTNFACE`, `COLOR_WINDOW`).
    SysColor(i32),
    /// Explicit Win32 `COLORREF` (`0x00BBGGRR`).
    Rgb(u32),
}

impl LicenseBgColor {
    /// Gray dialog background (`LicenseBkColor /gray`, `-COLOR_BTNFACE`).
    pub const fn gray() -> Self {
        Self::SysColor(COLOR_BTNFACE)
    }

    /// System window background (`LicenseBkColor /windows`, `-COLOR_WINDOW`).
    pub const fn windows() -> Self {
        Self::SysColor(COLOR_WINDOW)
    }

    /// Encode into the exact `i32` stored in `CommonHeader::license_bg`.
    pub const fn to_header_value(self) -> i32 {
        match self {
            Self::SysColor(idx) => -idx,
            Self::Rgb(colorref) => colorref as i32,
        }
    }
}

/// Progress bar appearance flags (`InstProgressFlags smooth colored`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InstProgressFlags {
    #[serde(default)]
    pub smooth: bool,
    #[serde(default)]
    pub colored: bool,
}

/// Dialog font specification (`SetFont`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FontSpec {
    pub face_name: String,
    pub size: u32,
}

/// Global button text overrides (`MiscButtonText`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiscButtonText {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub back: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<String>,
}

/// Disk space text overrides (`SpaceTexts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpaceTexts {
    /// Hide space texts (`SpaceTexts none`).
    Disabled,
    /// Custom space required/available texts.
    Custom {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        required: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        available: Option<String>,
    },
}

/// File write error dialog text overrides (`FileErrorText`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileErrorText {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub with_ignore: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub without_ignore: Option<String>,
}

/// Global uninstall confirmation text override (`UninstallText`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallTextSpec {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtext: Option<String>,
}

/// Global directory page text overrides (`DirText`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirTextSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtext: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browse_button: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browse_dialog: Option<String>,
}

/// Global components page text overrides (`ComponentText`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentTextSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtext1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtext2: Option<String>,
}

/// Global license page text overrides (`LicenseText`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseTextSpec {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button_text: Option<String>,
}

/// Complete frontend-agnostic installer build and UI configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallerConfig {
    /// Application display name (`Name`).
    #[serde(default)]
    pub name: String,
    /// Optional explicit doubled-ampersand name (`Name "A & B" "A && B"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_da: Option<String>,
    /// Installer window caption (`Caption`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// Output installer executable path (`OutFile`).
    pub out_file: PathBuf,

    /// Generate a Unicode (UTF-16LE) installer (`Unicode true`; defaults to `true`).
    #[serde(default = "default_true")]
    pub unicode: bool,
    /// Target CPU architecture (`X86`, `X64`, or `Arm64`).
    #[serde(default)]
    pub target_arch: TargetArch,

    /// Compression codec (`SetCompressor`).
    #[serde(default)]
    pub compression: CompressionMethod,
    /// Solid compression stream (`SetCompressor /SOLID`).
    #[serde(default)]
    pub solid: bool,
    /// File compression policy (`SetCompress`).
    #[serde(default)]
    pub compress_mode: CompressMode,
    /// Compression level `0..=9` (`SetCompressionLevel`, default `9`).
    #[serde(default = "default_compress_level")]
    pub compress_level: u32,
    /// LZMA dictionary size in MiB (`SetCompressorDictSize`, default `8`).
    #[serde(default = "default_dict_size_mb")]
    pub dict_size_mb: u32,
    /// Deduplicate identical datablock entries (`SetDatablockOptimize`, default `true`).
    #[serde(default = "default_true")]
    pub datablock_optimize: bool,
    /// CRC32 verification mode (`CRCCheck`).
    #[serde(default)]
    pub crc_check: CrcCheckMode,
    /// Maximum file I/O buffer size in MiB used during compilation (`FileBufSize`, default `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_buf_size_mb: Option<u32>,
    /// Optional reproducible-build Unix timestamp override (`SOURCE_DATE_EPOCH`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_date_epoch: Option<i64>,

    /// Silent installer mode (`SilentInstall`).
    #[serde(default)]
    pub silent_install: SilentInstallMode,
    /// Silent uninstaller mode (`SilentUnInstall`).
    #[serde(default)]
    pub silent_uninstall: SilentUninstallMode,
    /// Automatically close the installer window on completion (`AutoCloseWindow`).
    #[serde(default)]
    pub auto_close: bool,
    /// Default installer details log visibility (`ShowInstDetails`).
    #[serde(default)]
    pub show_inst_details: ShowDetailsMode,
    /// Default uninstaller details log visibility (`ShowUninstDetails`).
    #[serde(default)]
    pub show_uninst_details: ShowDetailsMode,
    /// Allow installation directly into drive root directories (`AllowRootDirInstall`).
    #[serde(default)]
    pub allow_root_dir: bool,
    /// Default `AllowSkipFiles` setting for extracted files (default `true`).
    #[serde(default = "default_true")]
    pub allow_skip_files: bool,

    /// Default `$INSTDIR` path (`InstallDir`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_dir: Option<String>,
    /// Optional explicit auto-append directory suffix (derived from `install_dir` if `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_dir_auto_append: Option<String>,
    /// Registry lookup for default `$INSTDIR` (`InstallDirRegKey`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_dir_reg_key: Option<InstallDirRegKey>,

    /// Background gradient window specification (`BGGradient`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bg_gradient: Option<BgGradientSpec>,
    /// Background gradient title font (`BGFont`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bg_font: Option<BgFont>,
    /// Installation log colors (`InstallColors`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_colors: Option<InstallColorsSpec>,
    /// License RichEdit background color (`LicenseBkColor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_bg: Option<LicenseBgColor>,
    /// Progress bar flags (`InstProgressFlags`).
    #[serde(default)]
    pub inst_progress_flags: InstProgressFlags,
    /// Show installer icon in wizard pages (`WindowIcon on|off`, default `true`).
    #[serde(default = "default_true")]
    pub window_icon: bool,
    /// Enable Windows XP/Vista visual styles in manifest (`XPStyle on|off`).
    #[serde(default)]
    pub xp_style: bool,
    /// Global dialog font override (`SetFont`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_font: Option<FontSpec>,
    /// Per-language dialog font overrides (`SetFont /LANG=id ...`).
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub lang_fonts: IndexMap<u16, FontSpec>,

    /// Extra `CH_FLAGS_*` bitmask merged into `CommonHeader::flags`.
    #[serde(default)]
    pub common_flags: u32,

    /// Bottom-left branding text (`BrandingText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branding_text: Option<String>,
    /// Branding text trim mode (`/TRIMLEFT`, `/TRIMRIGHT`, `/TRIMCENTER`).
    #[serde(default)]
    pub branding_text_trim: BrandingTrimMode,
    /// Back/Next/Cancel/Close button texts (`MiscButtonText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub misc_button_text: Option<MiscButtonText>,
    /// Install button text (`InstallButtonText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_button_text: Option<String>,
    /// Uninstall button text (`UninstallButtonText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_button_text: Option<String>,
    /// Required/available disk space texts (`SpaceTexts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_texts: Option<SpaceTexts>,
    /// File write error dialog texts (`FileErrorText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_error_text: Option<FileErrorText>,
    /// Show-details button text (`DetailsButtonText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details_button_text: Option<String>,
    /// Completion header text (`CompletedText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_text: Option<String>,
    /// Global uninstall confirmation text (`UninstallText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_text: Option<UninstallTextSpec>,
    /// Uninstaller window caption (`UninstallCaption`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_caption: Option<String>,
    /// Uninstaller page subcaptions (`UninstallSubCaption 0..=2`).
    #[serde(default)]
    pub uninstall_subcaptions: [Option<String>; 3],
    /// Installer page subcaptions (`SubCaption 0..=4`).
    #[serde(default)]
    pub subcaptions: [Option<String>; 5],
    /// Global directory page text defaults (`DirText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_text: Option<DirTextSpec>,
    /// Global components page text defaults (`ComponentText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_text: Option<ComponentTextSpec>,
    /// Global license page text defaults (`LicenseText`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_text: Option<LicenseTextSpec>,
    /// Global license agreement selection requirement (`LicenseForceSelection`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_force_selection: Option<LicenseForceSelection>,
    /// Optional default directory variable override (`DirVar`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_var: Option<VarRef>,

    /// PE `DllCharacteristics` bits to add (`PEDllCharacteristics`).
    #[serde(default)]
    pub pe_dll_characteristics_add: u16,
    /// PE `DllCharacteristics` bits to clear (`PEDllCharacteristics`).
    #[serde(default)]
    pub pe_dll_characteristics_remove: u16,
    /// Explicit PE subsystem `(major, minor)` version (`PESubsysVer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_subsys_version: Option<(u16, u16)>,

    /// Enable Cancel button on the last installer page (`Page ... /ENABLECANCEL`).
    #[serde(default)]
    pub enable_last_page_cancel: bool,
    /// Enable Cancel button on the last uninstaller page (`UninstPage ... /ENABLECANCEL`).
    #[serde(default)]
    pub uninst_enable_last_page_cancel: bool,

    /// Hide the "Custom" install type in installer (`InstType /NOCUSTOM`).
    #[serde(default)]
    pub no_custom_inst_type: bool,
    /// Show component tree only when Custom install type is chosen (`InstType /COMPONENTSONLYONCUSTOM`).
    #[serde(default)]
    pub components_only_on_custom: bool,
    /// Hide the "Custom" install type in uninstaller (`InstType /UNINSTNOCUSTOM`).
    #[serde(default)]
    pub uninst_no_custom_inst_type: bool,
    /// Show component tree only when Custom is chosen in uninstaller (`InstType /UNINSTCOMPONENTSONLYONCUSTOM`).
    #[serde(default)]
    pub uninst_components_only_on_custom: bool,
}

impl Default for InstallerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            name_da: None,
            caption: None,
            out_file: PathBuf::from("setup.exe"),
            unicode: true,
            target_arch: TargetArch::X86,
            compression: CompressionMethod::Zlib,
            solid: false,
            compress_mode: CompressMode::Auto,
            compress_level: DEFAULT_COMPRESSION_LEVEL,
            dict_size_mb: default_dict_size_mb(),
            datablock_optimize: true,
            crc_check: CrcCheckMode::On,
            file_buf_size_mb: None,
            source_date_epoch: None,
            silent_install: SilentInstallMode::Normal,
            silent_uninstall: SilentUninstallMode::Normal,
            auto_close: false,
            show_inst_details: ShowDetailsMode::Hide,
            show_uninst_details: ShowDetailsMode::Hide,
            allow_root_dir: false,
            allow_skip_files: true,
            install_dir: None,
            install_dir_auto_append: None,
            install_dir_reg_key: None,
            bg_gradient: None,
            bg_font: None,
            install_colors: None,
            license_bg: None,
            inst_progress_flags: InstProgressFlags::default(),
            window_icon: true,
            xp_style: false,
            set_font: None,
            lang_fonts: IndexMap::new(),
            common_flags: 0,
            branding_text: None,
            branding_text_trim: BrandingTrimMode::None,
            misc_button_text: None,
            install_button_text: None,
            uninstall_button_text: None,
            space_texts: None,
            file_error_text: None,
            details_button_text: None,
            completed_text: None,
            uninstall_text: None,
            uninstall_caption: None,
            uninstall_subcaptions: Default::default(),
            subcaptions: Default::default(),
            dir_text: None,
            component_text: None,
            license_text: None,
            license_force_selection: None,
            dir_var: None,
            pe_dll_characteristics_add: 0,
            pe_dll_characteristics_remove: 0,
            pe_subsys_version: None,
            enable_last_page_cancel: false,
            uninst_enable_last_page_cancel: false,
            no_custom_inst_type: false,
            components_only_on_custom: false,
            uninst_no_custom_inst_type: false,
            uninst_components_only_on_custom: false,
        }
    }
}

impl InstallerConfig {
    /// Build `crate::compress::CompressOptions` matching this configuration.
    ///
    /// When `solid` compression is enabled, `CompressMode::Off` does not override `compression`
    /// because NSIS still compresses the unified solid stream with the selected codec.
    pub fn compress_options(&self) -> CompressOptions {
        let method = if self.compress_mode == CompressMode::Off && !self.solid {
            CompressionMethod::None
        } else {
            self.compression
        };
        CompressOptions {
            method,
            level: self.compress_level,
            dict_size: self.dict_size_mb.saturating_mul(1024 * 1024),
        }
    }

    /// Compute the `FH_FLAGS_*` bitmask for `FirstHeader`.
    pub fn first_header_flags(&self, is_uninstall: bool) -> u32 {
        let mut flags = 0u32;
        if is_uninstall {
            flags |= FH_FLAGS_UNINSTALL;
            if self.silent_uninstall == SilentUninstallMode::Silent {
                flags |= FH_FLAGS_SILENT;
            }
        } else if matches!(
            self.silent_install,
            SilentInstallMode::Silent | SilentInstallMode::SilentLog
        ) {
            flags |= FH_FLAGS_SILENT;
        }
        match self.crc_check {
            CrcCheckMode::On => {}
            CrcCheckMode::Off => flags |= FH_FLAGS_NO_CRC,
            CrcCheckMode::Force => flags |= FH_FLAGS_FORCE_CRC,
        }
        flags
    }

    /// Compute the effective `CH_FLAGS_*` bitmask for `CommonHeader`.
    pub fn effective_common_flags(&self, is_uninstall: bool) -> u32 {
        let mut flags = self.common_flags;
        if !self.allow_root_dir {
            flags |= CH_FLAGS_NO_ROOT_DIR;
        }
        if self.inst_progress_flags.colored {
            flags |= CH_FLAGS_PROGRESS_COLORED;
        }

        if is_uninstall {
            match self.silent_uninstall {
                SilentUninstallMode::Normal => {}
                SilentUninstallMode::Silent => flags |= CH_FLAGS_SILENT,
            }
            match self.show_uninst_details {
                ShowDetailsMode::Hide => {}
                ShowDetailsMode::Show => flags |= CH_FLAGS_DETAILS_SHOWDETAILS,
                ShowDetailsMode::NeverShow => flags |= CH_FLAGS_DETAILS_NEVERSHOW,
            }
            if self.uninst_no_custom_inst_type {
                flags |= CH_FLAGS_NO_CUSTOM;
            }
            if self.uninst_components_only_on_custom {
                flags |= CH_FLAGS_COMP_ONLY_ON_CUSTOM;
            }
        } else {
            if self.auto_close {
                flags |= CH_FLAGS_AUTO_CLOSE;
            }
            match self.silent_install {
                SilentInstallMode::Normal => {}
                SilentInstallMode::Silent => flags |= CH_FLAGS_SILENT,
                SilentInstallMode::SilentLog => flags |= CH_FLAGS_SILENT | CH_FLAGS_SILENT_LOG,
            }
            match self.show_inst_details {
                ShowDetailsMode::Hide => {}
                ShowDetailsMode::Show => flags |= CH_FLAGS_DETAILS_SHOWDETAILS,
                ShowDetailsMode::NeverShow => flags |= CH_FLAGS_DETAILS_NEVERSHOW,
            }
            if self.no_custom_inst_type {
                flags |= CH_FLAGS_NO_CUSTOM;
            }
            if self.components_only_on_custom {
                flags |= CH_FLAGS_COMP_ONLY_ON_CUSTOM;
            }
        }

        flags
    }
}
