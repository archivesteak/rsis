//! PE resource configuration (`ResourceConfig`), manifest, version info, icons, UI overrides,
//! branding images, license data, and arbitrary resource patches.

use std::path::PathBuf;

use pe_rs::{
    BrandingPosition, DialogTemplate, DpiAware, ExecutionLevel, FixedFileInfo, LongPathAware,
    ManifestBuilder, PeError, SupportedOs, VersionInfoBuilder, DEFAULT_LANG_ID,
    DEFAULT_RSIS_VERSION, DEFAULT_VERSION_CODEPAGE,
};
use serde::{Deserialize, Serialize};

/// Target dialog selection for `ChangeUI`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UiDialogTarget {
    /// Replace all standard NSIS dialogs (`ChangeUI all ...`).
    All,
    /// Replace a specific dialog resource ID (e.g., `IDD_INST = 105`).
    DialogId(u16),
}

/// Dialog override entry (`ChangeUI (all|dlg_id) ui_file.exe`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiDialogOverride {
    pub target: UiDialogTarget,
    pub ui_file: PathBuf,
}

/// A single `VIAddVersionKey` entry for `(lang_id, codepage)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionKeyEntry {
    pub lang_id: u16,
    pub codepage: u16,
    pub key: String,
    pub value: String,
}

/// Serializable specification for Win32 `RT_VERSION` (`VS_VERSIONINFO`) resources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfoSpec {
    /// Dotted quad string `"major.minor.build.revision"` (`VIProductVersion`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    /// Optional explicit `"major.minor.build.revision"` (`VIFileVersion`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    /// Optional explicit `VS_FIXEDFILEINFO` overrides (file flags, OS, type, subtype, date).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_info: Option<FixedFileInfo>,
    /// Per-language string table key-value entries (`VIAddVersionKey`).
    #[serde(default)]
    pub entries: Vec<VersionKeyEntry>,
}

impl VersionInfoSpec {
    /// Start a new `VersionInfoSpec` with `product_version` (`"X.X.X.X"`).
    pub fn new(product_version: impl Into<String>) -> Self {
        Self {
            product_version: Some(product_version.into()),
            file_version: None,
            fixed_info: None,
            entries: Vec::new(),
        }
    }

    /// Set an explicit `VIFileVersion` (`"X.X.X.X"`).
    pub fn with_file_version(mut self, file_version: impl Into<String>) -> Self {
        self.file_version = Some(file_version.into());
        self
    }

    /// Add a version string entry for `(lang_id, codepage)`.
    pub fn with_key(
        mut self,
        lang_id: u16,
        codepage: u16,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.entries.push(VersionKeyEntry {
            lang_id,
            codepage,
            key: key.into(),
            value: value.into(),
        });
        self
    }

    /// Add a version string entry under English (`1033`) and Unicode codepage (`1200`).
    pub fn with_key_default(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.with_key(DEFAULT_LANG_ID, DEFAULT_VERSION_CODEPAGE, key, value)
    }

    /// Convert this IR specification into an `pe_rs::VersionInfoBuilder`.
    pub fn to_builder(&self) -> Result<VersionInfoBuilder, PeError> {
        let mut builder = VersionInfoBuilder::new();
        if let Some(fixed) = self.fixed_info {
            *builder.fixed_info_mut() = fixed;
        }
        if let Some(pv) = &self.product_version {
            builder.set_product_version_str(pv)?;
        }
        if let Some(fv) = &self.file_version {
            builder.set_file_version_str(fv)?;
        }
        for entry in &self.entries {
            builder.add_version_key(entry.lang_id, entry.codepage, &entry.key, &entry.value)?;
        }
        Ok(builder)
    }
}

/// Custom XML append entry for `ManifestAppendCustomString`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestCustomAppend {
    /// One of the 6 XPaths supported by NSIS (`pe_rs::manifest::APPEND_PATHS`).
    pub xpath: String,
    /// Raw XML fragment to insert.
    pub xml: String,
}

/// Supported Windows OS compatibility list policy for the application manifest.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SupportedOsSpec {
    /// NSIS default compatibility list (`Win7`, `Win8`, `Win8.1`, `Win10`).
    #[default]
    Default,
    /// Explicitly empty compatibility list (`ManifestSupportedOS none`).
    None,
    /// All known NSIS Windows versions (`WinVista`..`Win10`) (`ManifestSupportedOS all`).
    All,
    /// Explicit list of OS entries and/or custom GUIDs.
    Explicit(Vec<SupportedOs>),
}

/// Serializable specification for the Win32 `RT_MANIFEST` resource (`ManifestBuilder`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSpec {
    #[serde(default)]
    pub xp_style: bool,
    pub execution_level: ExecutionLevel,
    #[serde(default)]
    pub dpi_aware: DpiAware,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpi_awareness: Option<String>,
    #[serde(default)]
    pub long_path_aware: LongPathAware,
    #[serde(default)]
    pub supported_os: SupportedOsSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version_tested: Option<String>,
    #[serde(default)]
    pub gdi_scaling: bool,
    #[serde(default)]
    pub disable_window_filtering: bool,
    #[serde(default)]
    pub segment_heap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_code_page: Option<String>,
    #[serde(default = "default_manifest_rsis_version", alias = "nsis_version")]
    pub rsis_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_appends: Vec<ManifestCustomAppend>,
}

fn default_manifest_rsis_version() -> String {
    DEFAULT_RSIS_VERSION.to_string()
}

impl Default for ManifestSpec {
    fn default() -> Self {
        Self {
            xp_style: false,
            execution_level: ExecutionLevel::Admin,
            dpi_aware: DpiAware::NotSet,
            dpi_awareness: None,
            long_path_aware: LongPathAware::NotSet,
            supported_os: SupportedOsSpec::Default,
            max_version_tested: None,
            gdi_scaling: false,
            disable_window_filtering: false,
            segment_heap: false,
            active_code_page: None,
            rsis_version: default_manifest_rsis_version(),
            custom_appends: Vec::new(),
        }
    }
}

impl ManifestSpec {
    /// Convert this specification into an `pe_rs::ManifestBuilder`.
    pub fn to_builder(&self) -> Result<ManifestBuilder, PeError> {
        let mut builder = ManifestBuilder::new();
        builder
            .xp_style(self.xp_style)
            .request_execution_level(self.execution_level)
            .dpi_aware(self.dpi_aware)
            .long_path_aware(self.long_path_aware)
            .gdi_scaling(self.gdi_scaling)
            .disable_window_filtering(self.disable_window_filtering)
            .rsis_version(&self.rsis_version);

        if let Some(awareness) = &self.dpi_awareness {
            builder.dpi_awareness(awareness);
        }
        if let Some(mvt) = &self.max_version_tested {
            builder.max_version_tested(mvt);
        }
        builder.segment_heap(self.segment_heap);
        if let Some(cp) = &self.active_code_page {
            builder.active_code_page(cp);
        }
        match &self.supported_os {
            SupportedOsSpec::Default => {
                builder.set_default_supported_os();
            }
            SupportedOsSpec::None => {
                builder.clear_supported_os();
            }
            SupportedOsSpec::All => {
                builder.add_all_supported_os();
            }
            SupportedOsSpec::Explicit(list) => {
                builder.clear_supported_os();
                for os in list {
                    builder.add_supported_os(os.clone());
                }
            }
        }
        for append in &self.custom_appends {
            builder.append_custom_string(&append.xpath, &append.xml)?;
        }
        Ok(builder)
    }
}

/// Measurement unit for dialog/branding layout dimensions (`AddBrandingImage` `u` suffix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LayoutUnit {
    /// Device pixels (default).
    #[default]
    Pixels,
    /// Win32 dialog template units (DLUs).
    DialogUnits,
}

/// Branding image slot added to the outer dialog (`AddBrandingImage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandingImageSpec {
    pub position: BrandingPosition,
    /// Height (for Top/Bottom) or width (for Left/Right) in `unit` (`Pixels` or `DialogUnits`).
    pub size: u16,
    /// Optional padding in pixels (NSIS default: `2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding: Option<u16>,
    /// Measurement unit for `size` (defaults to [`LayoutUnit::Pixels`]).
    #[serde(default)]
    pub unit: LayoutUnit,
}

/// License agreement text/RTF source (`LicenseData` / `LicenseLangString`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseData {
    /// Plain text license body.
    Text(String),
    /// Rich Text Format (`{\rtf...}`) license body.
    Rtf(String),
    /// External file path containing plain text or RTF.
    File(PathBuf),
    /// Per-language license data referencing a `LicenseLangString` name in [`crate::ir::InstallerIr::languages`].
    LangString(String),
}

impl LicenseData {
    /// Returns `true` if the inline content starts with an RTF header (`{\rtf`).
    pub fn is_inline_rtf(&self) -> bool {
        match self {
            Self::Rtf(_) => true,
            Self::Text(s) => s.starts_with("{\\rtf"),
            Self::File(_) | Self::LangString(_) => false,
        }
    }
}

/// Additional icon embedded into the PE executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraIconSpec {
    pub resource_id: u16,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang_id: Option<u16>,
}

/// Resource type or name identifier (numeric ID or string name).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourcePatchId {
    Id(u16),
    Name(String),
}

/// Data payload for a general [`ResourcePatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResourcePatchData {
    File(PathBuf),
    Bytes(Vec<u8>),
}

/// Collision policy when adding a PE resource (`PEAddResource`, `/OVERWRITE`, `/REPLACE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AddResourceMode {
    /// Fail if a resource with the same `(type, name, lang)` already exists (NSIS default `PEAddResource`).
    FailIfExists,
    /// Replace an existing resource only; fail if no matching resource exists (`PEAddResource /REPLACE`).
    ReplaceOnly,
    /// Add or overwrite unconditionally (`PEAddResource /OVERWRITE`).
    #[default]
    Overwrite,
}

/// General PE resource modification (`PEAddResource`, `PERemoveResource`, custom dialog template).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResourcePatch {
    /// Add or replace a PE resource (`PEAddResource`).
    Add {
        res_type: ResourcePatchId,
        res_name: ResourcePatchId,
        lang_id: u16,
        data: ResourcePatchData,
        #[serde(default)]
        mode: AddResourceMode,
    },
    /// Remove a PE resource (`PERemoveResource`).
    Remove {
        res_type: ResourcePatchId,
        res_name: ResourcePatchId,
        /// `None` means remove across all languages (`ALL`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lang_id: Option<u16>,
        #[serde(default)]
        no_errors: bool,
    },
    /// Directly embed or replace a Win32 `RT_DIALOG` template.
    DialogTemplate {
        dlg_id: u16,
        lang_id: u16,
        template: DialogTemplate,
    },
}

/// Complete PE resource customization settings for an installer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceConfig {
    /// Optional UI stub executable replacing all standard dialogs (`ChangeUI all`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_file: Option<PathBuf>,
    /// Specific per-dialog UI overrides (`ChangeUI dlg_id ui_file.exe`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ui_dialog_overrides: Vec<UiDialogOverride>,
    /// Installer application icon (`.ico`) (`Icon`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<PathBuf>,
    /// Uninstaller application icon (`.ico`) (`UninstallIcon`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_icon: Option<PathBuf>,
    /// Custom components tree checkbox bitmap (`.bmp`) (`CheckBitmap`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_bitmap: Option<PathBuf>,
    /// Win32 `VS_VERSIONINFO` resource specification (`VIProductVersion` / `VIAddVersionKey`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_info: Option<VersionInfoSpec>,
    /// Win32 application manifest (`RequestExecutionLevel`, `XPStyle`, DPI, SupportedOS, etc.).
    #[serde(default)]
    pub manifest: ManifestSpec,
    /// Branding image controls added to the main dialog (`AddBrandingImage`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branding_images: Vec<BrandingImageSpec>,
    /// Global license agreement data (`LicenseData` or `LicenseLangString` reference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_data: Option<LicenseData>,
    /// Additional icon resources to embed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_icons: Vec<ExtraIconSpec>,
    /// Arbitrary PE resource patches (`PEAddResource`, `PERemoveResource`, custom dialogs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_patches: Vec<ResourcePatch>,
}
