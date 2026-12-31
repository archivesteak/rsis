//! Backend-owned neutral build unit ([`BuildUnit`]) consumed by `crate::compiler`.
//!
//! Both `crate::spec::lower_spec_with_base_dir` (modern TOML/Rust/TS/CPack specs) and
//! `crate::compiler::lower_nsi_ir` (legacy `.nsi` IR) lower into [`BuildUnit`], allowing a
//! single unified `RSISPAK` v1 + Win32 PE backend decoupled from `nsi_rs::ir::*`.

use std::path::PathBuf;

use pe_rs::{BrandingPosition, DialogTemplate, ManifestBuilder, VersionInfoBuilder};
use rsis_core::compress::{CompressionMethod, DEFAULT_COMPRESSION_LEVEL};
use rsis_core::pak::{
    FLAG_FORCE_INTEGRITY, FLAG_NO_INTEGRITY, FLAG_SILENT, FLAG_SOLID, FLAG_UNINSTALLER,
};
use rsis_core::vm::RsisManifest;
use serde::{Deserialize, Serialize};

// ============================================================================
// Neutral Build Configuration (`BuildConfig`)
// ============================================================================

/// Target CPU architecture for the compiled PE installer stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TargetArch {
    /// 32-bit x86 (`x86-unicode`).
    #[default]
    X86,
    /// 64-bit x86-64 / AMD64 (`amd64-unicode`).
    X64,
    /// 64-bit ARM64 / AArch64 (`arm64-unicode`).
    #[serde(alias = "arm64", alias = "arm64-unicode", alias = "aarch64")]
    Arm64,
}

impl TargetArch {
    /// Returns `true` if this target is 64-bit (`X64` or `Arm64`).
    #[inline]
    pub const fn is_64bit(self) -> bool {
        matches!(self, Self::X64 | Self::Arm64)
    }

    /// Canonical Unicode target suffix (`"x86-unicode"`, `"amd64-unicode"`, `"arm64-unicode"`).
    #[inline]
    pub const fn nsis_target_name(self, _unicode: bool) -> &'static str {
        match self {
            Self::X86 => "x86-unicode",
            Self::X64 => "amd64-unicode",
            Self::Arm64 => "arm64-unicode",
        }
    }

    /// Canonical CPU identifier (`"x86"`, `"amd64"`, or `"arm64"`).
    #[inline]
    pub const fn cpu_name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }
}

/// File compression policy (`auto`, `force`, `off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CompressMode {
    /// Compress files only when compression shrinks them.
    #[default]
    Auto,
    /// Always store compressed frames.
    Force,
    /// Store files uncompressed.
    Off,
}

/// Container integrity verification policy (`on`, `off`, `force`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CrcCheckMode {
    /// Verify body SHA-256 unless `/NCRC` is passed on the command line.
    #[default]
    On,
    /// Disable default body SHA-256 verification (`FLAG_NO_INTEGRITY`).
    Off,
    /// Always verify body SHA-256, ignoring `/NCRC` (`FLAG_FORCE_INTEGRITY`).
    Force,
}

/// Silent installation behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SilentInstallMode {
    #[default]
    Normal,
    Silent,
    SilentLog,
}

/// Silent uninstallation behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SilentUninstallMode {
    #[default]
    Normal,
    Silent,
}

/// Branding text alignment trim mode on `IDC_VERSTR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BrandingTrimMode {
    #[default]
    None,
    Left,
    Right,
    Center,
}

/// Progress bar appearance flags.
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

/// Neutral backend configuration required to patch the PE stub and pack `RSISPAK` v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildConfig {
    pub name: String,
    pub out_file: PathBuf,
    pub unicode: bool,
    pub target_arch: TargetArch,
    pub compression: CompressionMethod,
    pub solid: bool,
    pub compress_mode: CompressMode,
    pub compress_level: u32,
    pub dict_size_mb: u32,
    pub datablock_optimize: bool,
    pub crc_check: CrcCheckMode,
    pub file_buf_size_mb: Option<u32>,
    pub source_date_epoch: Option<i64>,
    pub silent_install: SilentInstallMode,
    pub silent_uninstall: SilentUninstallMode,
    pub inst_progress_flags: InstProgressFlags,
    pub window_icon: bool,
    pub xp_style: bool,
    pub set_font: Option<FontSpec>,
    pub branding_text: Option<String>,
    pub branding_text_trim: BrandingTrimMode,
    pub pe_dll_characteristics_add: u16,
    pub pe_dll_characteristics_remove: u16,
    pub pe_subsys_version: Option<(u16, u16)>,
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            out_file: PathBuf::from("setup.exe"),
            unicode: true,
            target_arch: TargetArch::X86,
            compression: CompressionMethod::Zstd,
            solid: false,
            compress_mode: CompressMode::Auto,
            compress_level: DEFAULT_COMPRESSION_LEVEL,
            dict_size_mb: 8,
            datablock_optimize: true,
            crc_check: CrcCheckMode::On,
            file_buf_size_mb: None,
            source_date_epoch: None,
            silent_install: SilentInstallMode::Normal,
            silent_uninstall: SilentUninstallMode::Normal,
            inst_progress_flags: InstProgressFlags::default(),
            window_icon: true,
            xp_style: false,
            set_font: None,
            branding_text: None,
            branding_text_trim: BrandingTrimMode::None,
            pe_dll_characteristics_add: 0,
            pe_dll_characteristics_remove: 0,
            pe_subsys_version: None,
        }
    }
}

impl BuildConfig {
    /// Compute the `RSISPAK` `FLAG_*` bitmask for [`rsis_core::pak::RsisPakHeader::flags`].
    pub fn pak_flags(&self, is_uninstall: bool) -> u32 {
        let mut flags = 0u32;
        if is_uninstall {
            flags |= FLAG_UNINSTALLER;
            if self.silent_uninstall == SilentUninstallMode::Silent {
                flags |= FLAG_SILENT;
            }
        } else if matches!(
            self.silent_install,
            SilentInstallMode::Silent | SilentInstallMode::SilentLog
        ) {
            flags |= FLAG_SILENT;
        }
        if self.solid {
            flags |= FLAG_SOLID;
        }
        match self.crc_check {
            CrcCheckMode::On => {}
            CrcCheckMode::Off => flags |= FLAG_NO_INTEGRITY,
            CrcCheckMode::Force => flags |= FLAG_FORCE_INTEGRITY,
        }
        flags
    }
}

// ============================================================================
// Neutral PE Resource Plan (`PeResourcePlan`)
// ============================================================================

/// Target dialog selection for `ChangeUI`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiDialogTarget {
    All,
    DialogId(u16),
}

/// Dialog override entry (`ChangeUI`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiDialogOverride {
    pub target: UiDialogTarget,
    pub ui_file: PathBuf,
}

/// Measurement unit for dialog/branding layout dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LayoutUnit {
    #[default]
    Pixels,
    DialogUnits,
}

/// Branding image slot added to `IDD_INST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrandingImagePlan {
    pub position: BrandingPosition,
    pub size: u16,
    pub padding: Option<u16>,
    pub unit: LayoutUnit,
}

/// Additional icon resource to embed in the stub PE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraIconPlan {
    pub resource_id: u16,
    pub path: PathBuf,
    pub lang_id: Option<u16>,
}

/// Resource type or name identifier for arbitrary resource patches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResourcePatchId {
    Id(u16),
    Name(String),
}

/// Payload bytes or file path for a [`ResourcePatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourcePatchData {
    File(PathBuf),
    Bytes(Vec<u8>),
}

/// Collision policy when adding a PE resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AddResourceMode {
    FailIfExists,
    ReplaceOnly,
    #[default]
    Overwrite,
}

/// Arbitrary PE resource patch (`PEAddResource`, `PERemoveResource`, custom dialog template).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourcePatch {
    Add {
        res_type: ResourcePatchId,
        res_name: ResourcePatchId,
        lang_id: u16,
        data: ResourcePatchData,
        mode: AddResourceMode,
    },
    Remove {
        res_type: ResourcePatchId,
        res_name: ResourcePatchId,
        lang_id: Option<u16>,
        no_errors: bool,
    },
    DialogTemplate {
        dlg_id: u16,
        lang_id: u16,
        template: DialogTemplate,
    },
}

/// Compiled Win32 `VS_VERSIONINFO` plan ready for `pe_patch`.
#[derive(Debug, Clone)]
pub struct VersionInfoPlan {
    pub builder: VersionInfoBuilder,
    /// `true` when fixed version fields (`VIProductVersion`/`VIFileVersion`/`fixed_info`) were set.
    pub has_fixed_fields: bool,
}

/// Complete PE resource plan consumed by `src/compiler/pe_patch.rs`.
#[derive(Debug, Clone)]
pub struct PeResourcePlan {
    pub ui_file: Option<PathBuf>,
    pub ui_dialog_overrides: Vec<UiDialogOverride>,
    pub icon: Option<PathBuf>,
    pub uninstall_icon: Option<PathBuf>,
    pub check_bitmap: Option<PathBuf>,
    pub version_info: Option<VersionInfoPlan>,
    pub manifest: ManifestBuilder,
    pub branding_images: Vec<BrandingImagePlan>,
    pub extra_icons: Vec<ExtraIconPlan>,
    pub resource_patches: Vec<ResourcePatch>,
}

impl Default for PeResourcePlan {
    fn default() -> Self {
        let mut manifest = ManifestBuilder::new();
        manifest.set_default_supported_os();
        manifest.request_execution_level(pe_rs::ExecutionLevel::Admin);
        Self {
            ui_file: None,
            ui_dialog_overrides: Vec::new(),
            icon: None,
            uninstall_icon: None,
            check_bitmap: None,
            version_info: None,
            manifest,
            branding_images: Vec::new(),
            extra_icons: Vec::new(),
            resource_patches: Vec::new(),
        }
    }
}

// ============================================================================
// Neutral Datablock Assets (`DatablockAsset`, `DatablockSource`)
// ============================================================================

/// Source payload for a datablock asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DatablockSource {
    /// Local host file path read during compilation/packing.
    FilePath(PathBuf),
    /// In-memory raw bytes.
    Bytes(Vec<u8>),
}

/// An asset entry packed into the installer's compressed datablock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatablockAsset {
    pub source: DatablockSource,
    #[serde(default)]
    pub reserve: bool,
    #[serde(default)]
    pub no_compress: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress_mode: Option<CompressMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datablock_optimize: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress_level: Option<u32>,
    #[serde(default)]
    pub for_uninstaller: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
}

impl DatablockAsset {
    /// Create a datablock asset backed by an in-memory byte vector.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        let bytes = bytes.into();
        let file_size = Some(bytes.len() as u64);
        Self {
            source: DatablockSource::Bytes(bytes),
            reserve: false,
            no_compress: false,
            compress_mode: None,
            datablock_optimize: None,
            compress_level: None,
            for_uninstaller: false,
            file_size,
        }
    }

    /// Create a datablock asset backed by a host filesystem path.
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self {
            source: DatablockSource::FilePath(path.into()),
            reserve: false,
            no_compress: false,
            compress_mode: None,
            datablock_optimize: None,
            compress_level: None,
            for_uninstaller: false,
            file_size: None,
        }
    }

    #[inline]
    pub const fn with_reserve(mut self, reserve: bool) -> Self {
        self.reserve = reserve;
        self
    }

    #[inline]
    pub const fn with_compress_mode(mut self, mode: CompressMode) -> Self {
        self.compress_mode = Some(mode);
        self.no_compress = matches!(mode, CompressMode::Off);
        self
    }

    #[inline]
    pub const fn with_datablock_optimize(mut self, optimize: bool) -> Self {
        self.datablock_optimize = Some(optimize);
        self
    }

    #[inline]
    pub const fn with_compress_level(mut self, level: u32) -> Self {
        self.compress_level = Some(level);
        self
    }

    #[inline]
    pub const fn with_for_uninstaller(mut self, for_uninstaller: bool) -> Self {
        self.for_uninstaller = for_uninstaller;
        self
    }

    #[inline]
    pub const fn effective_compress_mode(&self, default_mode: CompressMode) -> CompressMode {
        if let Some(mode) = self.compress_mode {
            mode
        } else if self.no_compress {
            CompressMode::Off
        } else {
            default_mode
        }
    }

    #[inline]
    pub const fn effective_datablock_optimize(&self, default_optimize: bool) -> bool {
        match self.datablock_optimize {
            Some(opt) => opt,
            None => default_optimize,
        }
    }

    #[inline]
    pub const fn effective_compress_level(&self, default_level: u32) -> u32 {
        match self.compress_level {
            Some(level) => level,
            None => default_level,
        }
    }
}

// ============================================================================
// Dialog Usage, Language Metadata, Uninstaller Strategy, & `BuildUnit`
// ============================================================================

/// Tracks which standard Win32 dialogs are referenced by installer and/or uninstaller pages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsedDialogs {
    pub main: bool,
    pub license_normal: bool,
    pub license_fsrb: bool,
    pub license_fscb: bool,
    pub selcom: bool,
    pub dir: bool,
    pub uninstconfirm: bool,
    pub instlog: bool,
    pub welcome: bool,
    pub finish: bool,
    pub native_custom: bool,
}

impl UsedDialogs {
    /// Merge dialog usage flags from another program unit (e.g. uninstaller).
    pub fn merge(&mut self, other: Self) {
        self.main |= other.main;
        self.license_normal |= other.license_normal;
        self.license_fsrb |= other.license_fsrb;
        self.license_fscb |= other.license_fscb;
        self.selcom |= other.selcom;
        self.dir |= other.dir;
        self.uninstconfirm |= other.uninstconfirm;
        self.instlog |= other.instlog;
        self.welcome |= other.welcome;
        self.finish |= other.finish;
        self.native_custom |= other.native_custom;
    }
}

/// Per-language PE dialog cloning metadata extracted during language planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedLanguageInfo {
    pub lang_id: u16,
    pub font_name: Option<String>,
    pub font_size: Option<u16>,
    pub rtl: bool,
    pub dlg_offset: i32,
}

/// Strategy for embedding an uninstaller inside the compiled installer container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum UninstallerPayloadMode {
    /// Reuse the installer stub PE image + optional icon offset patch + uninstaller overlay asset.
    #[default]
    Compact,
    /// Embed a complete standalone uninstaller executable (required when signing the uninstaller
    /// separately via `!uninstfinalize` hooks).
    Standalone,
}

/// Built-in native MUI2 PE dialog & graphics preset applied when `ui.theme == Mui2` and no custom
/// `ui.ui_file` was provided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mui2PePreset {
    pub header_mode: pe_rs::Mui2HeaderMode,
    pub window_size: Option<(i16, i16)>,
    pub resizable: bool,
    pub dark_theme: bool,
}

/// Complete lowered build unit ready for PE patching and `RSISPAK` v1 container assembly.
#[derive(Debug, Clone)]
pub struct BuildUnit {
    /// Installer build, compression, UI, and PE header metadata.
    pub config: BuildConfig,
    /// PE resources (icons, UI dialogs, manifest, version info, branding images, resource patches).
    pub resources: PeResourcePlan,
    /// Optional built-in native MUI2 dialog & asset preset (defaults active for `UiTheme::Mui2`).
    pub mui2_preset: Option<Mui2PePreset>,
    /// Finalized binary manifest & VM bytecode for the main installer.
    pub install_manifest: RsisManifest,
    /// Optional binary manifest & VM bytecode for the embedded uninstaller.
    pub uninstall_manifest: Option<RsisManifest>,
    /// Ordered installer datablock assets (`asset_id == index`).
    pub install_assets: Vec<DatablockAsset>,
    /// Ordered uninstaller datablock assets (`asset_id == index`).
    pub uninstall_assets: Vec<DatablockAsset>,
    /// Uninstaller embedding strategy (`Compact` vs `Standalone`).
    pub uninstaller_mode: UninstallerPayloadMode,
    /// Standard Win32 dialog usage flags across installer and uninstaller.
    pub used_dialogs: UsedDialogs,
    /// Per-language font/RTL dialog cloning descriptors for PE patching.
    pub planned_languages: Vec<PlannedLanguageInfo>,
    /// Constant-pool indices in `install_manifest.vm` that hold a placeholder for the discovered
    /// `IDC_BRANDIMAGE` control ID (`DefaultBrandingImage`).
    pub branding_image_const_slots: Vec<u32>,
    /// Constant-pool indices in `uninstall_manifest.vm` for `DefaultBrandingImage`.
    pub uninstall_branding_image_const_slots: Vec<u32>,
    /// Localization warnings collected while planning language tables.
    pub lang_warnings: Vec<String>,
    /// Non-fatal compiler/lowering warnings.
    pub warnings: Vec<String>,
}

impl BuildUnit {
    /// Returns `true` if this build unit includes an uninstaller manifest to embed.
    #[inline]
    pub fn has_uninstaller(&self) -> bool {
        self.uninstall_manifest.is_some()
    }
}

// ============================================================================
// Optional Conversions from `nsi_rs::ir` (used solely by legacy `.nsi` lowering)
// ============================================================================

#[cfg(feature = "ir")]
impl From<nsi_rs::ir::TargetArch> for TargetArch {
    #[inline]
    fn from(arch: nsi_rs::ir::TargetArch) -> Self {
        match arch {
            nsi_rs::ir::TargetArch::X86 => Self::X86,
            nsi_rs::ir::TargetArch::X64 => Self::X64,
            nsi_rs::ir::TargetArch::Arm64 => Self::Arm64,
        }
    }
}

#[cfg(feature = "ir")]
impl From<nsi_rs::ir::CompressMode> for CompressMode {
    #[inline]
    fn from(m: nsi_rs::ir::CompressMode) -> Self {
        match m {
            nsi_rs::ir::CompressMode::Auto => Self::Auto,
            nsi_rs::ir::CompressMode::Force => Self::Force,
            nsi_rs::ir::CompressMode::Off => Self::Off,
        }
    }
}

#[cfg(feature = "ir")]
impl From<nsi_rs::ir::CrcCheckMode> for CrcCheckMode {
    #[inline]
    fn from(m: nsi_rs::ir::CrcCheckMode) -> Self {
        match m {
            nsi_rs::ir::CrcCheckMode::On => Self::On,
            nsi_rs::ir::CrcCheckMode::Off => Self::Off,
            nsi_rs::ir::CrcCheckMode::Force => Self::Force,
        }
    }
}

#[cfg(feature = "ir")]
impl From<nsi_rs::ir::SilentInstallMode> for SilentInstallMode {
    #[inline]
    fn from(m: nsi_rs::ir::SilentInstallMode) -> Self {
        match m {
            nsi_rs::ir::SilentInstallMode::Normal => Self::Normal,
            nsi_rs::ir::SilentInstallMode::Silent => Self::Silent,
            nsi_rs::ir::SilentInstallMode::SilentLog => Self::SilentLog,
        }
    }
}

#[cfg(feature = "ir")]
impl From<nsi_rs::ir::SilentUninstallMode> for SilentUninstallMode {
    #[inline]
    fn from(m: nsi_rs::ir::SilentUninstallMode) -> Self {
        match m {
            nsi_rs::ir::SilentUninstallMode::Normal => Self::Normal,
            nsi_rs::ir::SilentUninstallMode::Silent => Self::Silent,
        }
    }
}

#[cfg(feature = "ir")]
impl From<nsi_rs::ir::BrandingTrimMode> for BrandingTrimMode {
    #[inline]
    fn from(m: nsi_rs::ir::BrandingTrimMode) -> Self {
        match m {
            nsi_rs::ir::BrandingTrimMode::None => Self::None,
            nsi_rs::ir::BrandingTrimMode::Left => Self::Left,
            nsi_rs::ir::BrandingTrimMode::Right => Self::Right,
            nsi_rs::ir::BrandingTrimMode::Center => Self::Center,
        }
    }
}

#[cfg(feature = "ir")]
impl From<&nsi_rs::ir::InstallerConfig> for BuildConfig {
    fn from(cfg: &nsi_rs::ir::InstallerConfig) -> Self {
        Self {
            name: cfg.name.clone(),
            out_file: cfg.out_file.clone(),
            unicode: cfg.unicode,
            target_arch: cfg.target_arch.into(),
            compression: cfg.compression,
            solid: cfg.solid,
            compress_mode: cfg.compress_mode.into(),
            compress_level: cfg.compress_level,
            dict_size_mb: cfg.dict_size_mb,
            datablock_optimize: cfg.datablock_optimize,
            crc_check: cfg.crc_check.into(),
            file_buf_size_mb: cfg.file_buf_size_mb,
            source_date_epoch: cfg.source_date_epoch,
            silent_install: cfg.silent_install.into(),
            silent_uninstall: cfg.silent_uninstall.into(),
            inst_progress_flags: InstProgressFlags {
                smooth: cfg.inst_progress_flags.smooth,
                colored: cfg.inst_progress_flags.colored,
            },
            window_icon: cfg.window_icon,
            xp_style: cfg.xp_style,
            set_font: cfg.set_font.as_ref().map(|f| FontSpec {
                face_name: f.face_name.clone(),
                size: f.size,
            }),
            branding_text: cfg.branding_text.clone(),
            branding_text_trim: cfg.branding_text_trim.into(),
            pe_dll_characteristics_add: cfg.pe_dll_characteristics_add,
            pe_dll_characteristics_remove: cfg.pe_dll_characteristics_remove,
            pe_subsys_version: cfg.pe_subsys_version,
        }
    }
}

#[cfg(feature = "ir")]
impl From<&nsi_rs::ir::DatablockAsset> for DatablockAsset {
    fn from(a: &nsi_rs::ir::DatablockAsset) -> Self {
        Self {
            source: match &a.source {
                nsi_rs::ir::DatablockSource::FilePath(p) => DatablockSource::FilePath(p.clone()),
                nsi_rs::ir::DatablockSource::Bytes(b) => DatablockSource::Bytes(b.clone()),
            },
            reserve: a.reserve,
            no_compress: a.no_compress,
            compress_mode: a.compress_mode.map(Into::into),
            datablock_optimize: a.datablock_optimize,
            compress_level: a.compress_level,
            for_uninstaller: a.for_uninstaller,
            file_size: a.file_size,
        }
    }
}

#[cfg(feature = "ir")]
impl TryFrom<&nsi_rs::ir::ResourceConfig> for PeResourcePlan {
    type Error = pe_rs::PeError;

    fn try_from(res: &nsi_rs::ir::ResourceConfig) -> Result<Self, Self::Error> {
        let version_info = match res.version_info.as_ref() {
            Some(vi) => Some(VersionInfoPlan {
                builder: vi.to_builder()?,
                has_fixed_fields: vi.product_version.is_some()
                    || vi.file_version.is_some()
                    || vi.fixed_info.is_some(),
            }),
            None => None,
        };
        let manifest = res.manifest.to_builder()?;
        let ui_dialog_overrides = res
            .ui_dialog_overrides
            .iter()
            .map(|ov| UiDialogOverride {
                target: match ov.target {
                    nsi_rs::ir::UiDialogTarget::All => UiDialogTarget::All,
                    nsi_rs::ir::UiDialogTarget::DialogId(id) => UiDialogTarget::DialogId(id),
                },
                ui_file: ov.ui_file.clone(),
            })
            .collect();
        let branding_images = res
            .branding_images
            .iter()
            .map(|b| BrandingImagePlan {
                position: b.position,
                size: b.size,
                padding: b.padding,
                unit: match b.unit {
                    nsi_rs::ir::LayoutUnit::Pixels => LayoutUnit::Pixels,
                    nsi_rs::ir::LayoutUnit::DialogUnits => LayoutUnit::DialogUnits,
                },
            })
            .collect();
        let extra_icons = res
            .extra_icons
            .iter()
            .map(|ic| ExtraIconPlan {
                resource_id: ic.resource_id,
                path: ic.path.clone(),
                lang_id: ic.lang_id,
            })
            .collect();
        let resource_patches = res
            .resource_patches
            .iter()
            .map(|p| match p {
                nsi_rs::ir::ResourcePatch::Add {
                    res_type,
                    res_name,
                    lang_id,
                    data,
                    mode,
                } => ResourcePatch::Add {
                    res_type: match res_type {
                        nsi_rs::ir::ResourcePatchId::Id(id) => ResourcePatchId::Id(*id),
                        nsi_rs::ir::ResourcePatchId::Name(n) => ResourcePatchId::Name(n.clone()),
                    },
                    res_name: match res_name {
                        nsi_rs::ir::ResourcePatchId::Id(id) => ResourcePatchId::Id(*id),
                        nsi_rs::ir::ResourcePatchId::Name(n) => ResourcePatchId::Name(n.clone()),
                    },
                    lang_id: *lang_id,
                    data: match data {
                        nsi_rs::ir::ResourcePatchData::File(p) => {
                            ResourcePatchData::File(p.clone())
                        }
                        nsi_rs::ir::ResourcePatchData::Bytes(b) => {
                            ResourcePatchData::Bytes(b.clone())
                        }
                    },
                    mode: match mode {
                        nsi_rs::ir::AddResourceMode::FailIfExists => AddResourceMode::FailIfExists,
                        nsi_rs::ir::AddResourceMode::ReplaceOnly => AddResourceMode::ReplaceOnly,
                        nsi_rs::ir::AddResourceMode::Overwrite => AddResourceMode::Overwrite,
                    },
                },
                nsi_rs::ir::ResourcePatch::Remove {
                    res_type,
                    res_name,
                    lang_id,
                    no_errors,
                } => ResourcePatch::Remove {
                    res_type: match res_type {
                        nsi_rs::ir::ResourcePatchId::Id(id) => ResourcePatchId::Id(*id),
                        nsi_rs::ir::ResourcePatchId::Name(n) => ResourcePatchId::Name(n.clone()),
                    },
                    res_name: match res_name {
                        nsi_rs::ir::ResourcePatchId::Id(id) => ResourcePatchId::Id(*id),
                        nsi_rs::ir::ResourcePatchId::Name(n) => ResourcePatchId::Name(n.clone()),
                    },
                    lang_id: *lang_id,
                    no_errors: *no_errors,
                },
                nsi_rs::ir::ResourcePatch::DialogTemplate {
                    dlg_id,
                    lang_id,
                    template,
                } => ResourcePatch::DialogTemplate {
                    dlg_id: *dlg_id,
                    lang_id: *lang_id,
                    template: template.clone(),
                },
            })
            .collect();

        Ok(Self {
            ui_file: res.ui_file.clone(),
            ui_dialog_overrides,
            icon: res.icon.clone(),
            uninstall_icon: res.uninstall_icon.clone(),
            check_bitmap: res.check_bitmap.clone(),
            version_info,
            manifest,
            branding_images,
            extra_icons,
            resource_patches,
        })
    }
}
