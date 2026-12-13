//! Top-level [`InstallerIr`], [`ProgramIr`], pages, sections, functions, control colors,
//! datablock assets, and plugin specifications.

use std::path::PathBuf;

use indexmap::IndexMap;
use crate::format::header::CallbackKind;
use crate::format::page::PageWndProc;
use crate::format::section::{SF_BOLD, SF_EXPAND, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED};
use crate::format::ui::{
    CtlColors, BS_NULL, BS_SOLID, CC_BK, CC_BKB, CC_BK_SYS, CC_TEXT, CC_TEXT_SYS, COLOR_BTNFACE,
    OPAQUE, TRANSPARENT,
};
use crate::lang::LanguageCatalog;
use crate::pe::{
    IDD_DIR, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST,
};
use serde::{Deserialize, Serialize};

use crate::ir::config::{CompressMode, InstallerConfig, TargetArch};
use crate::ir::instruction::{DatablockRef, FileTimestamp, FunctionRef, IrStmt};
use crate::ir::resource::{LicenseData, ResourceConfig};
use crate::ir::variable::{VarRef, VariableTable};

/// Wizard page kind (`Page` / `PageEx` / `UninstPage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PageKind {
    License,
    Components,
    Directory,
    InstFiles,
    UninstConfirm,
    Completed,
    Custom,
}

impl PageKind {
    /// Default built-in `PageWndProc` (`PWP_*`) for this page kind.
    pub const fn default_wndproc(self) -> PageWndProc {
        match self {
            Self::License => PageWndProc::License,
            Self::Components => PageWndProc::SelCom,
            Self::Directory => PageWndProc::Dir,
            Self::InstFiles => PageWndProc::InstFiles,
            Self::UninstConfirm => PageWndProc::Uninst,
            Self::Completed => PageWndProc::Completed,
            Self::Custom => PageWndProc::Custom,
        }
    }

    /// Default Win32 dialog resource ID (`IDD_*`) for this page kind.
    pub const fn default_dlg_id(self) -> i32 {
        match self {
            Self::License => IDD_LICENSE as i32,
            Self::Components => IDD_SELCOM as i32,
            Self::Directory => IDD_DIR as i32,
            Self::InstFiles => IDD_INSTFILES as i32,
            Self::UninstConfirm => IDD_UNINST as i32,
            Self::Completed => -1,
            Self::Custom => 0,
        }
    }
}

/// License agreement acceptance requirement (`LicenseForceSelection`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LicenseForceSelection {
    /// Standard license page with "I Agree" button (`IDD_LICENSE`).
    Off,
    /// Require checking an acceptance checkbox (`IDD_LICENSE_FSCB`).
    Checkbox {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accept_text: Option<String>,
    },
    /// Require selecting "I accept" vs "I do not accept" radio buttons (`IDD_LICENSE_FSRB`).
    RadioButtons {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accept_text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decline_text: Option<String>,
    },
}

impl LicenseForceSelection {
    /// Dialog resource ID associated with this license selection mode.
    pub const fn dialog_id(&self) -> u16 {
        match self {
            Self::Off => IDD_LICENSE,
            Self::Checkbox { .. } => IDD_LICENSE_FSCB,
            Self::RadioButtons { .. } => IDD_LICENSE_FSRB,
        }
    }
}

/// Directory page verification timing (`DirVerify auto|leave`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DirVerifyMode {
    /// Automatically disable Next button when path is invalid or lacks disk space (`DirVerify auto`).
    #[default]
    Auto,
    /// Allow clicking Next and validate inside the leave callback (`DirVerify leave`, sets `PF_DIR_NO_BTN_DISABLE`).
    Leave,
}

/// Symbolic IR specification for a single wizard page (`struct page` in `NB_PAGES`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageIr {
    /// High-level page type (`License`, `Components`, `Directory`, `InstFiles`, `UninstConfirm`, `Completed`, `Custom`).
    pub kind: PageKind,
    /// Optional explicit Win32 dialog resource ID override; `None` resolves automatically from
    /// `kind` and `license_force_selection`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlg_id: Option<i32>,
    /// Built-in window proc ID (`PWP_*`).
    pub wndproc_id: PageWndProc,
    /// Pre-create callback (or creator callback for `PageKind::Custom`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_func: Option<FunctionRef>,
    /// Show callback (runs right before page is displayed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_func: Option<FunctionRef>,
    /// Leave callback (runs when advancing from this page).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leave_func: Option<FunctionRef>,
    /// Optional page caption override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// Optional Back button text override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub back: Option<String>,
    /// Optional Next/Install/Agree button text override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// Optional "Click Next to continue" text override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clicknext: Option<String>,
    /// Optional Cancel button text override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<String>,
    /// Optional per-page `LicenseForceSelection` override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_force_selection: Option<LicenseForceSelection>,
    /// Optional per-page `LicenseData` override (`PageEx license`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_data: Option<LicenseData>,
    /// Optional directory variable (`DirVar`) for `Directory` or `UninstConfirm` pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_verify_var: Option<VarRef>,
    /// Optional `DirVerify` mode for `Directory` pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_verify_mode: Option<DirVerifyMode>,
    /// Page flags (`PF_*` from `crate::format::page`).
    #[serde(default)]
    pub flags: u32,
    /// Page-specific text parameter overrides (`parms[0..5]` in `struct page`).
    #[serde(default)]
    pub parms: [Option<String>; 5],
    /// Optional control color specs associated with this page.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ctl_colors: Vec<CtlColorsIr>,
}

impl PageIr {
    /// Create a default `PageIr` of the given `kind`.
    pub fn new(kind: PageKind) -> Self {
        Self {
            kind,
            dlg_id: None,
            wndproc_id: kind.default_wndproc(),
            pre_func: None,
            show_func: None,
            leave_func: None,
            caption: None,
            back: None,
            next: None,
            clicknext: None,
            cancel: None,
            license_force_selection: None,
            license_data: None,
            dir_verify_var: None,
            dir_verify_mode: None,
            flags: 0,
            parms: Default::default(),
            ctl_colors: Vec::new(),
        }
    }

    /// Resolve the effective Win32 dialog resource ID for this page.
    pub fn effective_dlg_id(&self) -> i32 {
        if let Some(explicit) = self.dlg_id {
            return explicit;
        }
        if self.kind == PageKind::License {
            if let Some(ref lfs) = self.license_force_selection {
                return lfs.dialog_id() as i32;
            }
        }
        self.kind.default_dlg_id()
    }
}

/// Symbolic IR specification for a single installer/uninstaller section (`Section`,
/// `SectionGroup`, `SectionGroupEnd`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionIr {
    /// Optional symbolic section identifier (e.g., `"SEC_CORE"`), referenced via [`crate::ir::SectionRef::Named`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Section display title (`""` for hidden/unnamed sections).
    #[serde(default)]
    pub name: String,
    /// Section flags bitmask (`SF_*` from `crate::format::section`).
    #[serde(default = "default_section_flags")]
    pub flags: u32,
    /// Bitmask of install types (`SectionIn`) that include this section.
    #[serde(default)]
    pub inst_types_mask: u32,
    /// Additional size in KiB added via `AddSize` (or `CopyFiles`).
    #[serde(default)]
    pub extra_size_kb: i32,
    /// Symbolic statements (labels and instructions) in this section.
    #[serde(default)]
    pub body: Vec<IrStmt>,
}

const fn default_section_flags() -> u32 {
    SF_SELECTED
}

impl SectionIr {
    /// Create a selected visible section with `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: None,
            name: name.into(),
            flags: SF_SELECTED,
            inst_types_mask: 0,
            extra_size_kb: 0,
            body: Vec::new(),
        }
    }

    /// Create a hidden (always-selected, empty display name) section included in all install types.
    pub fn hidden() -> Self {
        Self {
            inst_types_mask: u32::MAX,
            ..Self::new("")
        }
    }

    /// Create an initially unselected optional section (`Section /o`).
    pub fn optional(name: impl Into<String>) -> Self {
        Self {
            flags: 0,
            ..Self::new(name)
        }
    }

    /// Create a mandatory read-only selected section (`SF_SELECTED | SF_RO`).
    pub fn read_only(name: impl Into<String>) -> Self {
        Self {
            flags: SF_SELECTED | SF_RO,
            ..Self::new(name)
        }
    }

    /// Create a `SectionGroup` header entry (`SF_SECGRP | SF_SELECTED`, optionally `| SF_EXPAND`).
    pub fn group_start(name: impl Into<String>, expanded: bool) -> Self {
        let mut flags = SF_SECGRP | SF_SELECTED;
        if expanded {
            flags |= SF_EXPAND;
        }
        Self {
            id: None,
            name: name.into(),
            flags,
            inst_types_mask: 0,
            extra_size_kb: 0,
            body: Vec::new(),
        }
    }

    /// Create a `SectionGroupEnd` closing entry (`SF_SELECTED | SF_SECGRPEND`, `inst_types_mask = u32::MAX`).
    pub fn group_end() -> Self {
        Self {
            id: None,
            name: String::new(),
            flags: SF_SELECTED | SF_SECGRPEND,
            inst_types_mask: u32::MAX,
            extra_size_kb: 0,
            body: Vec::new(),
        }
    }

    /// Returns `true` if `SF_SECGRP` is set.
    #[inline]
    pub const fn is_group_start(&self) -> bool {
        (self.flags & SF_SECGRP) != 0
    }

    /// Returns `true` if `SF_SECGRPEND` is set.
    #[inline]
    pub const fn is_group_end(&self) -> bool {
        (self.flags & SF_SECGRPEND) != 0
    }

    /// Returns `true` if `SF_BOLD` is set.
    #[inline]
    pub const fn is_bold(&self) -> bool {
        (self.flags & SF_BOLD) != 0
    }
}

/// Canonical NSIS callback function name for a [`CallbackKind`].
pub const fn callback_name(kind: CallbackKind, is_uninstall: bool) -> &'static str {
    match (kind, is_uninstall) {
        (CallbackKind::OnInit, false) => ".onInit",
        (CallbackKind::OnInstSuccess, false) => ".onInstSuccess",
        (CallbackKind::OnInstFailed, false) => ".onInstFailed",
        (CallbackKind::OnUserAbort, false) => ".onUserAbort",
        (CallbackKind::OnGuiInit, false) => ".onGUIInit",
        (CallbackKind::OnGuiEnd, false) => ".onGUIEnd",
        (CallbackKind::OnMouseOverSection, false) => ".onMouseOverSection",
        (CallbackKind::OnVerifyInstDir, false) => ".onVerifyInstDir",
        (CallbackKind::OnSelChange, false) => ".onSelChange",
        (CallbackKind::OnRebootFailed, false) => ".onRebootFailed",
        (CallbackKind::OnInit, true) => "un.onInit",
        (CallbackKind::OnInstSuccess, true) => "un.onUninstSuccess",
        (CallbackKind::OnInstFailed, true) => "un.onUninstFailed",
        (CallbackKind::OnUserAbort, true) => "un.onUserAbort",
        (CallbackKind::OnGuiInit, true) => "un.onGUIInit",
        (CallbackKind::OnGuiEnd, true) => "un.onGUIEnd",
        (CallbackKind::OnMouseOverSection, true) => "un.onMouseOverSection",
        (CallbackKind::OnVerifyInstDir, true) => "un.onVerifyInstDir",
        (CallbackKind::OnSelChange, true) => "un.onSelChange",
        (CallbackKind::OnRebootFailed, true) => "un.onRebootFailed",
    }
}

/// Detect whether `name` matches an NSIS callback function name (case-insensitive).
pub fn detect_callback_kind(name: &str, is_uninstall: bool) -> Option<CallbackKind> {
    const ALL: [CallbackKind; 10] = [
        CallbackKind::OnInit,
        CallbackKind::OnInstSuccess,
        CallbackKind::OnInstFailed,
        CallbackKind::OnUserAbort,
        CallbackKind::OnGuiInit,
        CallbackKind::OnGuiEnd,
        CallbackKind::OnMouseOverSection,
        CallbackKind::OnVerifyInstDir,
        CallbackKind::OnSelChange,
        CallbackKind::OnRebootFailed,
    ];
    for kind in ALL {
        if name.eq_ignore_ascii_case(callback_name(kind, is_uninstall)) {
            return Some(kind);
        }
        // Also tolerate `un.onInstSuccess` / `un.onInstFailed` aliases if used programmatically.
        if is_uninstall {
            if kind == CallbackKind::OnInstSuccess && name.eq_ignore_ascii_case("un.onInstSuccess") {
                return Some(kind);
            }
            if kind == CallbackKind::OnInstFailed && name.eq_ignore_ascii_case("un.onInstFailed") {
                return Some(kind);
            }
        }
    }
    None
}

/// Symbolic IR specification for a single installer/uninstaller function or callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionIr {
    /// Function name (e.g., `"MyHelper"`, `".onInit"`, `"un.onInit"`).
    pub name: String,
    /// Optional explicit callback role (automatically recognized for `.on*` / `un.on*` names).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback: Option<CallbackKind>,
    /// Symbolic statements (labels and instructions) in this function.
    #[serde(default)]
    pub body: Vec<IrStmt>,
}

impl FunctionIr {
    /// Create a named function with an empty body.
    pub fn new(name: impl Into<String>) -> Self {
        let name = name.into();
        let is_un = name.len() >= 3 && name[..3].eq_ignore_ascii_case("un.");
        let callback = detect_callback_kind(&name, is_un);
        Self {
            name,
            callback,
            body: Vec::new(),
        }
    }

    /// Create a callback function for `kind`.
    pub fn new_callback(kind: CallbackKind, is_uninstall: bool) -> Self {
        Self {
            name: callback_name(kind, is_uninstall).to_string(),
            callback: Some(kind),
            body: Vec::new(),
        }
    }
}

/// Control color table entry (`SetCtlColors` -> `NB_CTLCOLORS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CtlColorsIr {
    /// Foreground text `COLORREF` (`0x00BBGGRR`) or Win32 system color index when `CC_TEXT_SYS` is set.
    pub text: u32,
    /// Background `COLORREF` (`0x00BBGGRR`) or Win32 system color index when `CC_BK_SYS` is set.
    pub background: u32,
    /// Brush style (`BS_SOLID = 0`, `BS_NULL = 1`).
    pub brush_style: u32,
    /// Background mix mode (`TRANSPARENT = 1`, `OPAQUE = 2`).
    pub bk_mode: i32,
    /// `CC_*` flags bitmask.
    pub flags: u32,
}

impl CtlColorsIr {
    /// Solid foreground and background Win32 `COLORREF` colors.
    pub const fn solid(text_colorref: u32, bg_colorref: u32) -> Self {
        Self {
            text: text_colorref,
            background: bg_colorref,
            brush_style: BS_SOLID,
            bk_mode: OPAQUE,
            flags: CC_TEXT | CC_BK | CC_BKB,
        }
    }

    /// Foreground color over a transparent background (`SetCtlColors $hwnd fg transparent`).
    pub const fn transparent(text_colorref: u32) -> Self {
        Self {
            text: text_colorref,
            background: 0,
            brush_style: BS_NULL,
            bk_mode: TRANSPARENT,
            flags: CC_TEXT | CC_BKB,
        }
    }

    /// Branding style (`SetCtlColors $hwnd /BRANDING [fg] [bg]`).
    pub const fn branding(text_colorref: Option<u32>, bg_colorref: Option<u32>) -> Self {
        let (text, text_sys) = match text_colorref {
            Some(c) => (c, 0),
            None => (COLOR_BTNFACE as u32, CC_TEXT_SYS),
        };
        let (background, bk_sys) = match bg_colorref {
            Some(c) => (c, 0),
            None => (COLOR_BTNFACE as u32, CC_BK_SYS),
        };
        Self {
            text,
            background,
            brush_style: BS_NULL,
            bk_mode: OPAQUE,
            flags: CC_TEXT | CC_BK | CC_BKB | text_sys | bk_sys,
        }
    }

    /// Reset control colors (`SetCtlColors $hwnd /RESET`).
    pub const fn reset() -> Self {
        Self {
            text: 0,
            background: 0,
            brush_style: BS_SOLID,
            bk_mode: OPAQUE,
            flags: 0,
        }
    }

    /// Convert into `crate::format::CtlColors` for binary serialization.
    pub const fn to_format(self) -> CtlColors {
        CtlColors {
            text: self.text,
            bkc: self.background,
            lb_style: self.brush_style,
            bkb: 0,
            bkmode: self.bk_mode,
            flags: self.flags,
        }
    }

    /// Construct from a binary `crate::format::CtlColors`.
    pub const fn from_format(c: CtlColors) -> Self {
        Self {
            text: c.text,
            background: c.bkc,
            brush_style: c.lb_style,
            bk_mode: c.bkmode,
            flags: c.flags,
        }
    }
}

/// Complete installer or uninstaller program unit (pages, sections, functions, install types, control colors).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramIr {
    /// Wizard pages in display order.
    #[serde(default)]
    pub pages: Vec<PageIr>,
    /// Sections (and `SectionGroup` / `SectionGroupEnd` markers) in execution/display order.
    #[serde(default)]
    pub sections: Vec<SectionIr>,
    /// Named functions and callbacks (`.onInit`, `.onGUIInit`, ..., `un.onInit`, ...).
    #[serde(default)]
    pub functions: IndexMap<String, FunctionIr>,
    /// Install type display names (`InstType`, maximum 32).
    #[serde(default)]
    pub inst_types: Vec<String>,
    /// Optional custom install type display name (`InstType /CUSTOMSTRING=...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_inst_type_text: Option<String>,
    /// Control color entries referenced by `IrInstruction::SetCtlColors`.
    #[serde(default)]
    pub ctl_colors: Vec<CtlColorsIr>,
}

impl ProgramIr {
    /// Create an empty `ProgramIr`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Case-insensitive lookup of a function by name.
    pub fn get_function(&self, name: &str) -> Option<&FunctionIr> {
        if let Some(func) = self.functions.get(name) {
            return Some(func);
        }
        self.functions
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// Look up the callback function registered for `kind` (either via explicit `FunctionIr::callback`
    /// or canonical NSIS callback name).
    pub fn get_callback(&self, kind: CallbackKind, is_uninstall: bool) -> Option<&FunctionIr> {
        if let Some(func) = self.functions.values().find(|f| f.callback == Some(kind)) {
            return Some(func);
        }
        self.functions
            .values()
            .find(|f| detect_callback_kind(&f.name, is_uninstall) == Some(kind))
    }

    /// Look up a section index by its symbolic `SectionIr::id` (case-insensitive).
    pub fn section_index_by_id(&self, id: &str) -> Option<usize> {
        self.sections.iter().position(|sec| {
            sec.id
                .as_deref()
                .is_some_and(|sid| sid.eq_ignore_ascii_case(id))
        })
    }

    /// Insert (or deduplicate) a `CtlColorsIr` entry and return its index.
    pub fn add_ctl_colors(&mut self, colors: CtlColorsIr) -> usize {
        if let Some(pos) = self.ctl_colors.iter().position(|c| *c == colors) {
            return pos;
        }
        let idx = self.ctl_colors.len();
        self.ctl_colors.push(colors);
        idx
    }
}

/// Source payload for a datablock asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DatablockSource {
    /// Local host file path read during compilation/packing.
    FilePath(PathBuf),
    /// In-memory raw bytes (zero external files needed!).
    Bytes(Vec<u8>),
}

/// An asset entry packed into the installer's compressed datablock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatablockAsset {
    /// Payload source (`FilePath` or inline `Bytes`).
    pub source: DatablockSource,
    /// `ReserveFile` priority flag (placed near the start of a solid archive).
    #[serde(default)]
    pub reserve: bool,
    /// Store uncompressed (`SetCompress off` for this asset).
    #[serde(default)]
    pub no_compress: bool,
    /// Optional per-asset compression mode override (`SetCompress auto|force|off`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress_mode: Option<CompressMode>,
    /// Optional per-asset deduplication override (`SetDatablockOptimize on|off`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datablock_optimize: Option<bool>,
    /// Optional per-asset compression level override `0..=9` (`SetCompressionLevel`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compress_level: Option<u32>,
    /// Whether this asset belongs to the uninstaller datablock (`true`) rather than the installer (`false`).
    #[serde(default)]
    pub for_uninstaller: bool,
    /// Optional preserved Windows `FILETIME` metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<FileTimestamp>,
    /// Optional known uncompressed byte size.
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
            timestamp: None,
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
            timestamp: None,
            file_size: None,
        }
    }

    /// Set the `ReserveFile` priority flag on this asset.
    #[inline]
    pub const fn with_reserve(mut self, reserve: bool) -> Self {
        self.reserve = reserve;
        self
    }

    /// Set a per-asset compression mode override (`SetCompress auto|force|off`).
    ///
    /// Also synchronizes legacy [`Self::no_compress`] (`true` when `mode == CompressMode::Off`).
    #[inline]
    pub const fn with_compress_mode(mut self, mode: CompressMode) -> Self {
        self.compress_mode = Some(mode);
        self.no_compress = matches!(mode, CompressMode::Off);
        self
    }

    /// Set a per-asset deduplication override (`SetDatablockOptimize on|off`).
    #[inline]
    pub const fn with_datablock_optimize(mut self, optimize: bool) -> Self {
        self.datablock_optimize = Some(optimize);
        self
    }

    /// Set a per-asset compression level override (`0..=9`, `SetCompressionLevel`).
    #[inline]
    pub const fn with_compress_level(mut self, level: u32) -> Self {
        self.compress_level = Some(level);
        self
    }

    /// Mark whether this asset belongs to the uninstaller datablock.
    #[inline]
    pub const fn with_for_uninstaller(mut self, for_uninstaller: bool) -> Self {
        self.for_uninstaller = for_uninstaller;
        self
    }

    /// Resolve the effective [`CompressMode`] given the global default.
    ///
    /// Explicit [`Self::compress_mode`] takes precedence; otherwise legacy [`Self::no_compress`]
    /// maps to [`CompressMode::Off`], falling back to `default_mode`.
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

    /// Resolve the effective `SetDatablockOptimize` flag given the global default.
    #[inline]
    pub const fn effective_datablock_optimize(&self, default_optimize: bool) -> bool {
        match self.datablock_optimize {
            Some(opt) => opt,
            None => default_optimize,
        }
    }

    /// Resolve the effective compression level (`0..=9`) given the global default.
    #[inline]
    pub const fn effective_compress_level(&self, default_level: u32) -> u32 {
        match self.compress_level {
            Some(level) => level,
            None => default_level,
        }
    }
}

/// Explicit specification of an external NSIS plugin DLL referenced by `CallInstDLL` or `InitPluginsDir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSpec {
    /// Plugin base name (e.g., `"nsDialogs"`, `"System"`, `"UserInfo"`).
    pub name: String,
    /// Local host path to the plugin DLL, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dll_path: Option<PathBuf>,
    /// Expected plugin CPU architecture (`X86`, `X64`, or `Arm64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_arch: Option<TargetArch>,
    /// Whether the plugin expects Unicode (`UTF-16LE`) strings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unicode: Option<bool>,
    /// Optional datablock asset index if the DLL is bundled into the datablock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datablock_asset: Option<DatablockRef>,
    /// Exported plugin entrypoints called from installer/uninstaller code.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<String>,
}

/// Complete, frontend-agnostic installer intermediate representation (`InstallerIr`).
///
/// Decouples every frontend (`.nsi` parser, `.ir.json` loader, or pure-Rust [`crate::ir::InstallerIrBuilder`])
/// from the backend compiler/packer (`rsis::compiler`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallerIr {
    /// Installer build, compression, UI, and header configuration.
    #[serde(default)]
    pub config: InstallerConfig,
    /// PE resources (icons, UI dialogs, manifest, version info, branding images, license data, patches).
    #[serde(default)]
    pub resources: ResourceConfig,
    /// NLF-agnostic localization catalog (defaults to built-in English `1033`).
    #[serde(default = "LanguageCatalog::default_english")]
    pub languages: LanguageCatalog,
    /// User-declared variables mapped sequentially after `INST_BASE_VARS_NUM` (32).
    #[serde(default)]
    pub variables: VariableTable,
    /// Main installer program (pages, sections, functions, callbacks, install types, control colors).
    #[serde(default)]
    pub install: ProgramIr,
    /// Optional uninstaller program (required if `WriteUninstaller` is emitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall: Option<ProgramIr>,
    /// Datablock file/byte assets referenced by [`DatablockRef`].
    #[serde(default)]
    pub datablock: Vec<DatablockAsset>,
    /// Explicit plugin DLL dependencies referenced by `CallInstDLL` / `InitPluginsDir`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<PluginSpec>,
}

impl Default for InstallerIr {
    fn default() -> Self {
        Self {
            config: InstallerConfig::default(),
            resources: ResourceConfig::default(),
            languages: LanguageCatalog::default_english(),
            variables: VariableTable::new(),
            install: ProgramIr::new(),
            uninstall: None,
            datablock: Vec::new(),
            plugins: Vec::new(),
        }
    }
}

impl InstallerIr {
    /// Create a minimal `InstallerIr` with default English localization and the given `name` and `out_file`.
    pub fn new(name: impl Into<String>, out_file: impl Into<PathBuf>) -> Self {
        let name = name.into();
        let mut ir = Self::default();
        ir.config.name = name.clone();
        ir.config.out_file = out_file.into();
        if !name.is_empty() {
            ir.languages.set_app_name(name, None);
        }
        ir
    }

    /// Add a [`DatablockAsset`] and return its [`DatablockRef`].
    pub fn add_asset(&mut self, asset: DatablockAsset) -> DatablockRef {
        let idx = self.datablock.len();
        self.datablock.push(asset);
        DatablockRef(idx)
    }

    /// Add an in-memory byte slice to the datablock and return its [`DatablockRef`].
    pub fn add_asset_bytes(&mut self, bytes: impl Into<Vec<u8>>) -> DatablockRef {
        self.add_asset(DatablockAsset::from_bytes(bytes))
    }

    /// Add a filesystem file path to the datablock and return its [`DatablockRef`].
    pub fn add_asset_path(&mut self, path: impl Into<PathBuf>) -> DatablockRef {
        self.add_asset(DatablockAsset::from_path(path))
    }

    /// Look up a datablock asset by reference.
    pub fn asset(&self, asset_ref: DatablockRef) -> Option<&DatablockAsset> {
        self.datablock.get(asset_ref.0)
    }
}
