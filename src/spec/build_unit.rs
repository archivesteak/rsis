//! Shared compiled build unit ([`BuildUnit`]) consumed by `crate::compiler`.
//!
//! Both [`crate::spec::lower_spec_with_base_dir`] (modern TOML/Rust/TS/CPack specs) and
//! `crate::compiler::lower_nsi_ir` (legacy `.nsi` IR) lower into [`BuildUnit`], allowing a single
//! unified `RSISPAK` v1 + Win32 PE backend.

use nsi_rs::ir::{DatablockAsset, InstallerConfig, ResourceConfig};
use nsi_rs::lang::LangWarning;
use rsis_core::vm::RsisManifest;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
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
    pub config: InstallerConfig,
    /// PE resources (icons, UI dialogs, manifest, version info, branding images, resource patches).
    pub resources: ResourceConfig,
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
    pub lang_warnings: Vec<LangWarning>,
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
