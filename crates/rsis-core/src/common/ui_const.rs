//! Shared Win32 / UI constants, flags, canonical dialog/control IDs, and strongly-typed runtime enums.
//!
//! Compiles with `default-features = false` with zero `serde` / `thiserror` dependencies; `Serialize` /
//! `Deserialize` are derived only when the `serde` feature is enabled.

use std::ops::{BitOr, BitOrAssign};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::cursor::{CursorReader, CursorWriter};
use super::error::ContainerError;

/// Default Win32 LANGID (`1033` = English - United States, `0x0409`).
pub const DEFAULT_LANG_ID: u16 = 1033;

/// Maximum number of install types (`InstType`, default 32).
pub const NSIS_MAX_INST_TYPES: usize = 32;

// ============================================================================
// Canonical Classic, MUI2 & Native Dialog / Control Resource IDs (Single Source)
// ============================================================================

pub const IDD_LICENSE: u16 = 102;
pub const IDI_ICON2: u16 = 103;
pub const IDD_DIR: u16 = 103;
pub const IDD_SELCOM: u16 = 104;
pub const IDD_INST: u16 = 105;
pub const IDD_INSTFILES: u16 = 106;
pub const IDD_UNINST: u16 = 107;
pub const IDD_LICENSE_FSRB: u16 = 108;
pub const IDD_LICENSE_FSCB: u16 = 109;
pub const IDB_BITMAP1: u16 = 110;
pub const IDD_VERIFY: u16 = 111;
pub const IDD_WELCOME: u16 = 112;
pub const IDD_FINISH: u16 = 113;
pub const IDD_CUSTOM_HOST: u16 = 114;

pub const IDC_BACK: i32 = 3;
pub const IDC_EDIT1: i32 = 1000;
pub const IDC_BROWSE: i32 = 1001;
pub const IDC_PROGRESS: i32 = 1004;
pub const IDC_INTROTEXT: i32 = 1006;
pub const IDC_CHECK1: i32 = 1008;
pub const IDC_LIST1: i32 = 1016;
pub const IDC_COMBO1: i32 = 1017;
pub const IDC_CHILDRECT: i32 = 1018;
pub const IDC_DIR: i32 = 1019;
pub const IDC_SELDIRTEXT: i32 = 1020;
pub const IDC_TEXT1: i32 = 1021;
pub const IDC_TEXT2: i32 = 1022;
pub const IDC_SPACEREQUIRED: i32 = 1023;
pub const IDC_SPACEAVAILABLE: i32 = 1024;
pub const IDC_SHOWDETAILS: i32 = 1027;
pub const IDC_VERSTR: i32 = 1028;
pub const IDC_UNINSTFROM: i32 = 1029;
pub const IDC_STR: i32 = 1030;
pub const IDC_ULICON: i32 = 1031;
pub const IDC_TREE1: i32 = 1032;
pub const IDC_BRANDIMAGE: i32 = 1033;
pub const IDC_LICENSEAGREE: i32 = 1034;
pub const IDC_LICENSEDISAGREE: i32 = 1035;
pub const IDC_WELCOME_TITLE: i32 = 1036;
pub const IDC_WELCOME_IMAGE: i32 = 1037;
pub const IDC_FINISH_TITLE: i32 = 1038;
pub const IDC_FINISH_RUN: i32 = 1039;
pub const IDC_FINISH_README: i32 = 1040;
pub const IDC_FINISH_LINK: i32 = 1041;

pub const IDC_MUI_HEADER_BG: i32 = 1034;
pub const IDC_MUI_LINE_STD: i32 = 1035;
pub const IDC_MUI_LINE_HDR: i32 = 1036;
pub const IDC_MUI_HEADER_TEXT: i32 = 1037;
pub const IDC_MUI_HEADER_SUBTEXT: i32 = 1038;
pub const IDC_MUI_HEADER_ICON: i32 = 1039;
pub const IDC_MUI_LICENSE_TOP: i32 = 1040;
pub const IDC_MUI_DESC_FRAME: i32 = 1042;
pub const IDC_MUI_DESC_TEXT: i32 = 1043;
pub const IDC_MUI_FULLRECT: i32 = 1044;
pub const IDC_MUI_LINE_FULL: i32 = 1045;
pub const IDC_MUI_HEADER_BMP: i32 = 1046;
pub const IDC_MUI_BRANDING_BG: i32 = 1256;

// ============================================================================
// UI / Header Flags (`CH_FLAGS_*`, `PF_*`, `SF_*`)
// ============================================================================

pub const CH_FLAGS_DETAILS_SHOWDETAILS: u32 = 1;
pub const CH_FLAGS_DETAILS_NEVERSHOW: u32 = 2;
pub const CH_FLAGS_PROGRESS_COLORED: u32 = 4;
pub const CH_FLAGS_SILENT: u32 = 8;
pub const CH_FLAGS_SILENT_LOG: u32 = 16;
pub const CH_FLAGS_AUTO_CLOSE: u32 = 32;
pub const CH_FLAGS_DIR_NO_SHOW: u32 = 64;
pub const CH_FLAGS_NO_ROOT_DIR: u32 = 128;
pub const CH_FLAGS_COMP_ONLY_ON_CUSTOM: u32 = 256;
pub const CH_FLAGS_NO_CUSTOM: u32 = 512;
/// Native RSIS Modern UI 2 (`MUI2`) chrome enabled (white header banner, full-window Welcome/Finish,
/// Components description box, and right-aligned modern wizard layout).
pub const CH_FLAGS_MUI2: u32 = 1024;

pub const PF_LICENSE_SELECTED: u32 = 1;
pub const PF_NEXT_ENABLE: u32 = 2;
pub const PF_CANCEL_ENABLE: u32 = 4;
pub const PF_BACK_SHOW: u32 = 8; // Matches SW_SHOWNA
pub const PF_LICENSE_STREAM: u32 = 16;
pub const PF_LICENSE_FORCE_SELECTION: u32 = 32;
pub const PF_LICENSE_NO_FORCE_SELECTION: u32 = 64;
pub const PF_NO_NEXT_FOCUS: u32 = 128;
pub const PF_BACK_ENABLE: u32 = 256;
pub const PF_PAGE_EX: u32 = 512;
pub const PF_DIR_NO_BTN_DISABLE: u32 = 1024;

pub const SF_SELECTED: u32 = 1;
pub const SF_SECGRP: u32 = 2;
pub const SF_SECGRPEND: u32 = 4;
pub const SF_BOLD: u32 = 8;
pub const SF_RO: u32 = 16;
pub const SF_EXPAND: u32 = 32;
pub const SF_PSELECTED: u32 = 64;
pub const SF_TOGGLED: u32 = 128;
pub const SF_NAMECHG: u32 = 256;

// ============================================================================
// Win32 GDI / Control Color / Font / Image / Shortcut Constants
// ============================================================================

pub const CC_TEXT: u32 = 1;
pub const CC_TEXT_SYS: u32 = 2;
pub const CC_BK: u32 = 4;
pub const CC_BK_SYS: u32 = 8;
pub const CC_BKB: u32 = 16;
pub const CC_FLAGSMASK: u32 = 0x1F;
pub const CC_FLAGSSHIFTFORZERO: u32 = 5;

pub const BS_SOLID: u32 = 0;
pub const BS_NULL: u32 = 1;
pub const TRANSPARENT: i32 = 1;
pub const OPAQUE: i32 = 2;
pub const COLOR_WINDOW: i32 = 5;
pub const COLOR_BTNFACE: i32 = 15;
pub const COLOR_HOTLIGHT: i32 = 26;

pub const LF_FACESIZE: usize = 32;
pub const FW_NORMAL: i32 = 400;
pub const FW_BOLD: i32 = 700;
pub const DEFAULT_CHARSET: u8 = 1;
pub const SHIFTJIS_CHARSET: u8 = 128;
pub const OUT_DEFAULT_PRECIS: u8 = 0;
pub const CLIP_DEFAULT_PRECIS: u8 = 0;
pub const DEFAULT_QUALITY: u8 = 0;
pub const DEFAULT_PITCH: u8 = 0;

// `LoadAndSetImage` flags & masks
pub const LASIS_FITCTLW: u32 = 31;
pub const LASIF_FITCTLW: u32 = 1u32 << LASIS_FITCTLW;
pub const LASIF_FITCTLH: u32 = 1u32 << 30;
pub const LASIM_IMAGE: u32 = 0x0000_0003;
pub const LASIF_EXERES: u32 = 0x0000_0004;
pub const LASIF_HWND: u32 = 0x0000_0100;
pub const LASIF_STRID: u32 = 0x0001_0000;
pub const LASIM_LR: u32 = 0x0000_FFF0 & !(LASIM_IMAGE | LASIF_EXERES | LASIF_HWND | LASIF_STRID);
pub const LASIF_LR_LOADFROMFILE: u32 = 0x0000_0010;

// `CreateShortcut` icon index limit
pub const CS_II_MAX: u32 = 0x0000_0FFF;

// Registry root view flags
pub const REGROOTVIEW32: u32 = 0x4000_0000;
pub const REGROOTVIEW64: u32 = 0x2000_0000;

// `GetInstDirError` status values
pub const INSTDIR_ERROR_INVALID: i32 = 1;
pub const INSTDIR_ERROR_NOT_ENOUGH_SPACE: i32 = 2;

/// Convert RGB components `(r, g, b)` into a Win32 `COLORREF` (`0x00BBGGRR`).
#[inline]
pub const fn colorref_rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

/// Convert a hex color literal (`0xRRGGBB`, e.g. `0xFF0000` for red) into a Win32 `COLORREF` (`0x00BBGGRR`).
#[inline]
pub const fn colorref_from_nsis_rgb(rrggbb: u32) -> u32 {
    let r = (rrggbb >> 16) & 0xFF;
    let g = (rrggbb >> 8) & 0xFF;
    let b = rrggbb & 0xFF;
    r | (g << 8) | (b << 16)
}

/// Windows 64-bit `FILETIME` split into `(low, high)` DWORDs (100ns ticks since 1601-01-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct FileTimestamp {
    pub low: u32,
    pub high: u32,
}

impl FileTimestamp {
    /// Combine `high` and `low` into a single 64-bit `FILETIME` tick count.
    #[inline]
    pub const fn to_u64(self) -> u64 {
        ((self.high as u64) << 32) | (self.low as u64)
    }

    /// Construct from a 64-bit `FILETIME` tick count.
    #[inline]
    pub const fn from_u64(ticks: u64) -> Self {
        Self {
            low: (ticks & 0xFFFF_FFFF) as u32,
            high: (ticks >> 32) as u32,
        }
    }
}

// ============================================================================
// Runtime Execution Flags, Callbacks, Pages
// ============================================================================

/// Strongly-typed installer runtime flag identifier.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ExecFlagId {
    /// `SetAutoClose`
    AutoClose = 0,
    /// `SetShellVarContext` (0 = current user, 1 = all users)
    AllUserVar = 1,
    /// `IfErrors` / `ClearErrors` / `SetErrors`
    ExecError = 2,
    /// `IfAbort`
    Abort = 3,
    /// `IfRebootFlag` / `SetRebootFlag`
    ExecReboot = 4,
    /// Non-zero once `Reboot` has been invoked
    RebootCalled = 5,
    /// Active install type index
    CurInstType = 6,
    /// `IfSilent` / `SetSilent`
    Silent = 7,
    /// `GetInstDirError` (`0`, `1`, `2`)
    InstDirError = 8,
    /// `IfRtlLanguage` (`1` if RTL)
    Rtl = 9,
    /// `SetErrorLevel` / `GetErrorLevel`
    ErrLvl = 10,
    /// `SetRegView` / `GetRegView`
    AlterRegView = 11,
    /// `SetDetailsPrint` (`0`=both, `2`=textonly, `4`=listonly, `6`=none)
    StatusUpdate = 12,
    /// `AllowSkipFiles` (`0`=off, `1`=on)
    SkipFiles = 13,
}

impl ExecFlagId {
    pub const SHELL_VAR_CONTEXT: Self = Self::AllUserVar;
    pub const ERRORS: Self = Self::ExecError;
    pub const REBOOT_FLAG: Self = Self::ExecReboot;
    pub const REG_VIEW: Self = Self::AlterRegView;
    pub const DETAILS_PRINT: Self = Self::StatusUpdate;

    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::AutoClose),
            1 => Some(Self::AllUserVar),
            2 => Some(Self::ExecError),
            3 => Some(Self::Abort),
            4 => Some(Self::ExecReboot),
            5 => Some(Self::RebootCalled),
            6 => Some(Self::CurInstType),
            7 => Some(Self::Silent),
            8 => Some(Self::InstDirError),
            9 => Some(Self::Rtl),
            10 => Some(Self::ErrLvl),
            11 => Some(Self::AlterRegView),
            12 => Some(Self::StatusUpdate),
            13 => Some(Self::SkipFiles),
            _ => None,
        }
    }
}

/// Lifecycle callback slots (`0..10`) for both installer and uninstaller programs.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CallbackKind {
    OnInit = 0,
    OnInstSuccess = 1,
    OnInstFailed = 2,
    OnUserAbort = 3,
    OnGuiInit = 4,
    OnGuiEnd = 5,
    OnMouseOverSection = 6,
    OnVerifyInstDir = 7,
    OnSelChange = 8,
    OnRebootFailed = 9,
}

impl CallbackKind {
    /// Total number of callback slots.
    pub const COUNT: usize = 10;

    /// All 10 callback kinds in slot order.
    pub const ALL: [CallbackKind; Self::COUNT] = [
        Self::OnInit,
        Self::OnInstSuccess,
        Self::OnInstFailed,
        Self::OnUserAbort,
        Self::OnGuiInit,
        Self::OnGuiEnd,
        Self::OnMouseOverSection,
        Self::OnVerifyInstDir,
        Self::OnSelChange,
        Self::OnRebootFailed,
    ];

    #[inline]
    pub const fn as_index(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::OnInit),
            1 => Some(Self::OnInstSuccess),
            2 => Some(Self::OnInstFailed),
            3 => Some(Self::OnUserAbort),
            4 => Some(Self::OnGuiInit),
            5 => Some(Self::OnGuiEnd),
            6 => Some(Self::OnMouseOverSection),
            7 => Some(Self::OnVerifyInstDir),
            8 => Some(Self::OnSelChange),
            9 => Some(Self::OnRebootFailed),
            _ => None,
        }
    }

    /// Canonical NSIS callback function name for installer (`is_uninstall == false`) or uninstaller.
    pub const fn nsis_name(self, is_uninstall: bool) -> &'static str {
        match (self, is_uninstall) {
            (Self::OnInit, false) => ".onInit",
            (Self::OnInstSuccess, false) => ".onInstSuccess",
            (Self::OnInstFailed, false) => ".onInstFailed",
            (Self::OnUserAbort, false) => ".onUserAbort",
            (Self::OnGuiInit, false) => ".onGUIInit",
            (Self::OnGuiEnd, false) => ".onGUIEnd",
            (Self::OnMouseOverSection, false) => ".onMouseOverSection",
            (Self::OnVerifyInstDir, false) => ".onVerifyInstDir",
            (Self::OnSelChange, false) => ".onSelChange",
            (Self::OnRebootFailed, false) => ".onRebootFailed",
            (Self::OnInit, true) => "un.onInit",
            (Self::OnInstSuccess, true) => "un.onUninstSuccess",
            (Self::OnInstFailed, true) => "un.onUninstFailed",
            (Self::OnUserAbort, true) => "un.onUserAbort",
            (Self::OnGuiInit, true) => "un.onGUIInit",
            (Self::OnGuiEnd, true) => "un.onGUIEnd",
            (Self::OnMouseOverSection, true) => "un.onMouseOverSection",
            (Self::OnVerifyInstDir, true) => "un.onVerifyInstDir",
            (Self::OnSelChange, true) => "un.onSelChange",
            (Self::OnRebootFailed, true) => "un.onRebootFailed",
        }
    }

    /// Detect whether `name` matches an installer or uninstaller callback function name (case-insensitive).
    pub fn detect(name: &str, is_uninstall: bool) -> Option<Self> {
        for kind in Self::ALL {
            if name.eq_ignore_ascii_case(kind.nsis_name(is_uninstall)) {
                return Some(kind);
            }
            if is_uninstall {
                if kind == Self::OnInstSuccess && name.eq_ignore_ascii_case("un.onInstSuccess") {
                    return Some(kind);
                }
                if kind == Self::OnInstFailed && name.eq_ignore_ascii_case("un.onInstFailed") {
                    return Some(kind);
                }
            }
        }
        None
    }
}

/// Wizard page kind covering Classic/MUI2 NSIS pages and native RSIS declarative pages.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum PageKind {
    License = 0,
    Components = 1,
    Directory = 2,
    InstFiles = 3,
    UninstConfirm = 4,
    Completed = 5,
    Custom = 6,
    Welcome = 7,
    Finish = 8,
    NativeCustom = 9,
}

impl PageKind {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::License),
            1 => Some(Self::Components),
            2 => Some(Self::Directory),
            3 => Some(Self::InstFiles),
            4 => Some(Self::UninstConfirm),
            5 => Some(Self::Completed),
            6 => Some(Self::Custom),
            7 => Some(Self::Welcome),
            8 => Some(Self::Finish),
            9 => Some(Self::NativeCustom),
            _ => None,
        }
    }

    /// Default Win32 dialog resource ID (`IDD_*`), or `-1`/`0` for dynamically constructed pages.
    pub const fn default_dlg_id(self) -> i32 {
        match self {
            Self::License => 102,       // IDD_LICENSE
            Self::Components => 104,    // IDD_SELCOM
            Self::Directory => 103,     // IDD_DIR
            Self::InstFiles => 106,     // IDD_INSTFILES
            Self::UninstConfirm => 107, // IDD_UNINST
            Self::Completed => -1,
            Self::Custom | Self::Welcome | Self::Finish | Self::NativeCustom => 0,
        }
    }
}

// ============================================================================
// UI Visual Structs (`BgFont`, `CtlColorsSpec`)
// ============================================================================

/// Background gradient window font specification (maps to Win32 `LOGFONTW`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct BgFont {
    pub height: i32,
    pub width: i32,
    pub escapement: i32,
    pub orientation: i32,
    pub weight: i32,
    pub italic: u8,
    pub underline: u8,
    pub strike_out: u8,
    pub char_set: u8,
    pub out_precision: u8,
    pub clip_precision: u8,
    pub quality: u8,
    pub pitch_and_family: u8,
    pub face_name: String,
}

impl Default for BgFont {
    fn default() -> Self {
        Self {
            height: 40,
            width: 0,
            escapement: 0,
            orientation: 0,
            weight: FW_BOLD,
            italic: 1,
            underline: 0,
            strike_out: 0,
            char_set: DEFAULT_CHARSET,
            out_precision: OUT_DEFAULT_PRECIS,
            clip_precision: CLIP_DEFAULT_PRECIS,
            quality: DEFAULT_QUALITY,
            pitch_and_family: DEFAULT_PITCH,
            face_name: "Times New Roman".to_string(),
        }
    }
}

impl BgFont {
    pub fn write_to(&self, w: &mut CursorWriter) -> Result<(), ContainerError> {
        w.write_i32(self.height);
        w.write_i32(self.width);
        w.write_i32(self.escapement);
        w.write_i32(self.orientation);
        w.write_i32(self.weight);
        w.write_u8(self.italic);
        w.write_u8(self.underline);
        w.write_u8(self.strike_out);
        w.write_u8(self.char_set);
        w.write_u8(self.out_precision);
        w.write_u8(self.clip_precision);
        w.write_u8(self.quality);
        w.write_u8(self.pitch_and_family);
        w.try_write_str(&self.face_name)
    }

    pub fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        Ok(Self {
            height: r.read_i32()?,
            width: r.read_i32()?,
            escapement: r.read_i32()?,
            orientation: r.read_i32()?,
            weight: r.read_i32()?,
            italic: r.read_u8()?,
            underline: r.read_u8()?,
            strike_out: r.read_u8()?,
            char_set: r.read_u8()?,
            out_precision: r.read_u8()?,
            clip_precision: r.read_u8()?,
            quality: r.read_u8()?,
            pitch_and_family: r.read_u8()?,
            face_name: r.read_str(256)?,
        })
    }
}

/// Control color table entry (`SetCtlColors`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CtlColorsSpec {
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

impl CtlColorsSpec {
    pub const fn solid(text_colorref: u32, bg_colorref: u32) -> Self {
        Self {
            text: text_colorref,
            background: bg_colorref,
            brush_style: BS_SOLID,
            bk_mode: OPAQUE,
            flags: CC_TEXT | CC_BK | CC_BKB,
        }
    }

    pub const fn transparent(text_colorref: u32) -> Self {
        Self {
            text: text_colorref,
            background: 0,
            brush_style: BS_NULL,
            bk_mode: TRANSPARENT,
            flags: CC_TEXT | CC_BKB,
        }
    }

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

    pub const fn reset() -> Self {
        Self {
            text: 0,
            background: 0,
            brush_style: BS_SOLID,
            bk_mode: OPAQUE,
            flags: 0,
        }
    }

    pub fn write_to(&self, w: &mut CursorWriter) {
        w.write_u32(self.text);
        w.write_u32(self.background);
        w.write_u32(self.brush_style);
        w.write_i32(self.bk_mode);
        w.write_u32(self.flags);
    }

    pub fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        Ok(Self {
            text: r.read_u32()?,
            background: r.read_u32()?,
            brush_style: r.read_u32()?,
            bk_mode: r.read_i32()?,
            flags: r.read_u32()?,
        })
    }
}

// ============================================================================
// Strongly-Typed Win32 / Runtime Enums
// ============================================================================

/// Registry view setting (`SetRegView 32|64|default|lastused`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum RegView {
    #[default]
    Default = 0,
    View32 = 1,
    View64 = 2,
    LastUsed = 3,
}

impl RegView {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Default),
            1 => Some(Self::View32),
            2 => Some(Self::View64),
            3 => Some(Self::LastUsed),
            _ => None,
        }
    }
}

/// Win32 / NSIS registry root hive (including explicit `32`/`64`/`ANY` forced-view hives).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum RegRoot {
    Hkcr = 0,
    Hkcu = 1,
    Hklm = 2,
    Hku = 3,
    Hkpd = 4,
    Hkcc = 5,
    Hkdd = 6,
    ShCtx = 7,
    Hkcr32 = 8,
    Hkcr64 = 9,
    HkcrAny = 10,
    Hkcu32 = 11,
    Hkcu64 = 12,
    HkcuAny = 13,
    Hklm32 = 14,
    Hklm64 = 15,
    HklmAny = 16,
    ShCtx32 = 17,
    ShCtx64 = 18,
    ShCtxAny = 19,
}

const HKEY_CLASSES_ROOT: u32 = 0x8000_0000;
const HKEY_CURRENT_USER: u32 = 0x8000_0001;
const HKEY_LOCAL_MACHINE: u32 = 0x8000_0002;
const HKEY_USERS: u32 = 0x8000_0003;
const HKEY_PERFORMANCE_DATA: u32 = 0x8000_0004;
const HKEY_CURRENT_CONFIG: u32 = 0x8000_0005;
const HKEY_DYN_DATA: u32 = 0x8000_0006;
const HKSHCTX: u32 = 0x0000_0000;
const REGROOTVIEW_ANY: u32 = REGROOTVIEW32 | REGROOTVIEW64;

impl RegRoot {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Hkcr),
            1 => Some(Self::Hkcu),
            2 => Some(Self::Hklm),
            3 => Some(Self::Hku),
            4 => Some(Self::Hkpd),
            5 => Some(Self::Hkcc),
            6 => Some(Self::Hkdd),
            7 => Some(Self::ShCtx),
            8 => Some(Self::Hkcr32),
            9 => Some(Self::Hkcr64),
            10 => Some(Self::HkcrAny),
            11 => Some(Self::Hkcu32),
            12 => Some(Self::Hkcu64),
            13 => Some(Self::HkcuAny),
            14 => Some(Self::Hklm32),
            15 => Some(Self::Hklm64),
            16 => Some(Self::HklmAny),
            17 => Some(Self::ShCtx32),
            18 => Some(Self::ShCtx64),
            19 => Some(Self::ShCtxAny),
            _ => None,
        }
    }

    /// Raw Win32 `HKEY` constant ORed with forced WOW64 view bits (`REGROOTVIEW32` / `REGROOTVIEW64`).
    pub const fn to_raw_with_view(self) -> u32 {
        match self {
            Self::Hkcr => HKEY_CLASSES_ROOT,
            Self::Hkcu => HKEY_CURRENT_USER,
            Self::Hklm => HKEY_LOCAL_MACHINE,
            Self::Hku => HKEY_USERS,
            Self::Hkpd => HKEY_PERFORMANCE_DATA,
            Self::Hkcc => HKEY_CURRENT_CONFIG,
            Self::Hkdd => HKEY_DYN_DATA,
            Self::ShCtx => HKSHCTX,
            Self::Hkcr32 => HKEY_CLASSES_ROOT | REGROOTVIEW32,
            Self::Hkcr64 => HKEY_CLASSES_ROOT | REGROOTVIEW64,
            Self::HkcrAny => HKEY_CLASSES_ROOT | REGROOTVIEW_ANY,
            Self::Hkcu32 => HKEY_CURRENT_USER | REGROOTVIEW32,
            Self::Hkcu64 => HKEY_CURRENT_USER | REGROOTVIEW64,
            Self::HkcuAny => HKEY_CURRENT_USER | REGROOTVIEW_ANY,
            Self::Hklm32 => HKEY_LOCAL_MACHINE | REGROOTVIEW32,
            Self::Hklm64 => HKEY_LOCAL_MACHINE | REGROOTVIEW64,
            Self::HklmAny => HKEY_LOCAL_MACHINE | REGROOTVIEW_ANY,
            Self::ShCtx32 => HKSHCTX | REGROOTVIEW32,
            Self::ShCtx64 => HKSHCTX | REGROOTVIEW64,
            Self::ShCtxAny => HKSHCTX | REGROOTVIEW_ANY,
        }
    }

    /// Base Win32 `HKEY` value without forced WOW64 view bits (`0` for `SHCTX`).
    pub const fn base_raw(self) -> u32 {
        self.to_raw_with_view() & !REGROOTVIEW_ANY
    }

    /// WOW64 SAM view bits (`KEY_WOW64_32KEY` / `KEY_WOW64_64KEY` shifted from view flags).
    pub const fn sam_view_bits(self) -> u32 {
        (self.to_raw_with_view() & REGROOTVIEW_ANY) >> 21
    }

    /// Parse standard registry root names (`HKLM`, `HKEY_LOCAL_MACHINE`, `HKCU64`, `SHCTX`, ...).
    pub fn parse_nsis(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("HKCR") || s.eq_ignore_ascii_case("HKEY_CLASSES_ROOT") {
            Some(Self::Hkcr)
        } else if s.eq_ignore_ascii_case("HKCU") || s.eq_ignore_ascii_case("HKEY_CURRENT_USER") {
            Some(Self::Hkcu)
        } else if s.eq_ignore_ascii_case("HKLM") || s.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE") {
            Some(Self::Hklm)
        } else if s.eq_ignore_ascii_case("HKU") || s.eq_ignore_ascii_case("HKEY_USERS") {
            Some(Self::Hku)
        } else if s.eq_ignore_ascii_case("HKPD") || s.eq_ignore_ascii_case("HKEY_PERFORMANCE_DATA")
        {
            Some(Self::Hkpd)
        } else if s.eq_ignore_ascii_case("HKCC") || s.eq_ignore_ascii_case("HKEY_CURRENT_CONFIG") {
            Some(Self::Hkcc)
        } else if s.eq_ignore_ascii_case("HKDD") || s.eq_ignore_ascii_case("HKEY_DYN_DATA") {
            Some(Self::Hkdd)
        } else if s.eq_ignore_ascii_case("SHCTX") || s.eq_ignore_ascii_case("SHELL_CONTEXT") {
            Some(Self::ShCtx)
        } else if s.eq_ignore_ascii_case("HKCR32") {
            Some(Self::Hkcr32)
        } else if s.eq_ignore_ascii_case("HKCR64") {
            Some(Self::Hkcr64)
        } else if s.eq_ignore_ascii_case("HKCRANY") {
            Some(Self::HkcrAny)
        } else if s.eq_ignore_ascii_case("HKCU32") {
            Some(Self::Hkcu32)
        } else if s.eq_ignore_ascii_case("HKCU64") {
            Some(Self::Hkcu64)
        } else if s.eq_ignore_ascii_case("HKCUANY") {
            Some(Self::HkcuAny)
        } else if s.eq_ignore_ascii_case("HKLM32") {
            Some(Self::Hklm32)
        } else if s.eq_ignore_ascii_case("HKLM64") {
            Some(Self::Hklm64)
        } else if s.eq_ignore_ascii_case("HKLMANY") {
            Some(Self::HklmAny)
        } else if s.eq_ignore_ascii_case("SHCTX32") {
            Some(Self::ShCtx32)
        } else if s.eq_ignore_ascii_case("SHCTX64") {
            Some(Self::ShCtx64)
        } else if s.eq_ignore_ascii_case("SHCTXANY") {
            Some(Self::ShCtxAny)
        } else {
            None
        }
    }
}

/// Win32 registry value type.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum RegValueKind {
    Sz = 0,
    ExpandSz = 1,
    Dword = 2,
    Qword = 3,
    Binary = 4,
    MultiSz = 5,
    None = 6,
}

impl RegValueKind {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Sz),
            1 => Some(Self::ExpandSz),
            2 => Some(Self::Dword),
            3 => Some(Self::Qword),
            4 => Some(Self::Binary),
            5 => Some(Self::MultiSz),
            6 => Some(Self::None),
            _ => None,
        }
    }
}

/// File overwrite policy for asset extraction (`SetOverwrite`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum OverwriteMode {
    /// Always overwrite existing files (`0`).
    #[default]
    On = 0,
    /// Never overwrite existing files (`1`).
    Off = 1,
    /// Overwrite if possible; skip and set error flag if locked (`2`).
    Try = 2,
    /// Overwrite only if the extracted file's timestamp is newer (`3`).
    IfNewer = 3,
    /// Overwrite if the extracted file's timestamp differs (`4`).
    IfDiff = 4,
}

impl OverwriteMode {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::On),
            1 => Some(Self::Off),
            2 => Some(Self::Try),
            3 => Some(Self::IfNewer),
            4 => Some(Self::IfDiff),
            _ => None,
        }
    }
}

/// Win32 `MessageBox` flags bitmask (`MB_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
pub struct MessageBoxFlags(pub u32);

impl MessageBoxFlags {
    pub const MB_OK: Self = Self(0x0000_0000);
    pub const MB_OKCANCEL: Self = Self(0x0000_0001);
    pub const MB_ABORTRETRYIGNORE: Self = Self(0x0000_0002);
    pub const MB_YESNOCANCEL: Self = Self(0x0000_0003);
    pub const MB_YESNO: Self = Self(0x0000_0004);
    pub const MB_RETRYCANCEL: Self = Self(0x0000_0005);

    pub const MB_ICONSTOP: Self = Self(0x0000_0010);
    pub const MB_ICONQUESTION: Self = Self(0x0000_0020);
    pub const MB_ICONEXCLAMATION: Self = Self(0x0000_0030);
    pub const MB_ICONINFORMATION: Self = Self(0x0000_0040);
    pub const MB_USERICON: Self = Self(0x0000_0080);

    pub const MB_DEFBUTTON1: Self = Self(0x0000_0000);
    pub const MB_DEFBUTTON2: Self = Self(0x0000_0100);
    pub const MB_DEFBUTTON3: Self = Self(0x0000_0200);
    pub const MB_DEFBUTTON4: Self = Self(0x0000_0300);

    pub const MB_SETFOREGROUND: Self = Self(0x0001_0000);
    pub const MB_TOPMOST: Self = Self(0x0004_0000);
    pub const MB_RIGHT: Self = Self(0x0008_0000);
    pub const MB_RTLREADING: Self = Self(0x0010_0000);

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for MessageBoxFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for MessageBoxFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Win32 `MessageBox` return button identifiers (`ID*`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum MessageBoxReturn {
    IdOk = 1,
    IdCancel = 2,
    IdAbort = 3,
    IdRetry = 4,
    IdIgnore = 5,
    IdYes = 6,
    IdNo = 7,
}

impl MessageBoxReturn {
    #[inline]
    pub const fn to_i32(self) -> i32 {
        self as i32
    }

    pub const fn from_i32(v: i32) -> Option<Self> {
        match v {
            1 => Some(Self::IdOk),
            2 => Some(Self::IdCancel),
            3 => Some(Self::IdAbort),
            4 => Some(Self::IdRetry),
            5 => Some(Self::IdIgnore),
            6 => Some(Self::IdYes),
            7 => Some(Self::IdNo),
            _ => None,
        }
    }

    pub fn parse_nsis(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("IDOK") {
            Some(Self::IdOk)
        } else if s.eq_ignore_ascii_case("IDCANCEL") {
            Some(Self::IdCancel)
        } else if s.eq_ignore_ascii_case("IDABORT") {
            Some(Self::IdAbort)
        } else if s.eq_ignore_ascii_case("IDRETRY") {
            Some(Self::IdRetry)
        } else if s.eq_ignore_ascii_case("IDIGNORE") {
            Some(Self::IdIgnore)
        } else if s.eq_ignore_ascii_case("IDYES") {
            Some(Self::IdYes)
        } else if s.eq_ignore_ascii_case("IDNO") {
            Some(Self::IdNo)
        } else {
            None
        }
    }
}

/// Win32 `ShowWindow` commands (`SW_*`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ShowWindowCmd {
    Hide = 0,
    #[default]
    ShowNormal = 1,
    ShowMinimized = 2,
    ShowMaximized = 3,
    ShowNoActivate = 4,
    Show = 5,
    Minimize = 6,
    ShowMinNoActive = 7,
    ShowNa = 8,
    Restore = 9,
    ShowDefault = 10,
    ForceMinimize = 11,
}

impl ShowWindowCmd {
    #[inline]
    pub const fn to_i32(self) -> i32 {
        self as i32
    }

    pub const fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Hide),
            1 => Some(Self::ShowNormal),
            2 => Some(Self::ShowMinimized),
            3 => Some(Self::ShowMaximized),
            4 => Some(Self::ShowNoActivate),
            5 => Some(Self::Show),
            6 => Some(Self::Minimize),
            7 => Some(Self::ShowMinNoActive),
            8 => Some(Self::ShowNa),
            9 => Some(Self::Restore),
            10 => Some(Self::ShowDefault),
            11 => Some(Self::ForceMinimize),
            _ => None,
        }
    }

    pub fn parse_nsis(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("SW_HIDE") {
            Some(Self::Hide)
        } else if s.eq_ignore_ascii_case("SW_SHOWNORMAL") {
            Some(Self::ShowNormal)
        } else if s.eq_ignore_ascii_case("SW_SHOWMINIMIZED") {
            Some(Self::ShowMinimized)
        } else if s.eq_ignore_ascii_case("SW_SHOWMAXIMIZED") {
            Some(Self::ShowMaximized)
        } else if s.eq_ignore_ascii_case("SW_SHOWNOACTIVATE") {
            Some(Self::ShowNoActivate)
        } else if s.eq_ignore_ascii_case("SW_SHOW") {
            Some(Self::Show)
        } else if s.eq_ignore_ascii_case("SW_MINIMIZE") {
            Some(Self::Minimize)
        } else if s.eq_ignore_ascii_case("SW_SHOWMINNOACTIVE") {
            Some(Self::ShowMinNoActive)
        } else if s.eq_ignore_ascii_case("SW_SHOWNA") {
            Some(Self::ShowNa)
        } else if s.eq_ignore_ascii_case("SW_RESTORE") {
            Some(Self::Restore)
        } else if s.eq_ignore_ascii_case("SW_SHOWDEFAULT") {
            Some(Self::ShowDefault)
        } else if s.eq_ignore_ascii_case("SW_FORCEMINIMIZE") {
            Some(Self::ForceMinimize)
        } else {
            None
        }
    }
}

/// Control kinds for declarative RSIS native custom pages (`PageKind::NativeCustom`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CustomControlKind {
    Label = 0,
    TextInput = 1,
    PasswordInput = 2,
    Checkbox = 3,
    RadioButton = 4,
    ComboBox = 5,
    DirPicker = 6,
    FilePicker = 7,
    GroupBox = 8,
    Button = 9,
    Link = 10,
    ProgressBar = 11,
    HLine = 12,
    VLine = 13,
    Bitmap = 14,
    Icon = 15,
    ListBox = 16,
    RichText = 17,
    /// Direct2D rounded container card with fill/gradient/border.
    Card = 18,
    /// Direct2D Fluent rounded accent button with hover/pressed states.
    AccentButton = 19,
    /// Direct2D rounded progress bar with smooth fill & marquee animation.
    ModernProgress = 20,
    /// WIC + Direct2D alpha-blended PNG/JPEG/BMP image (`contain`/`cover`/`stretch`).
    Image = 21,
    /// Programmable Direct2D/DirectWrite vector canvas (`ctx.ui.canvas.*`).
    Canvas = 22,
    /// Native Win32 trackbar slider (`msctls_trackbar32`).
    Slider = 23,
}

impl CustomControlKind {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Label),
            1 => Some(Self::TextInput),
            2 => Some(Self::PasswordInput),
            3 => Some(Self::Checkbox),
            4 => Some(Self::RadioButton),
            5 => Some(Self::ComboBox),
            6 => Some(Self::DirPicker),
            7 => Some(Self::FilePicker),
            8 => Some(Self::GroupBox),
            9 => Some(Self::Button),
            10 => Some(Self::Link),
            11 => Some(Self::ProgressBar),
            12 => Some(Self::HLine),
            13 => Some(Self::VLine),
            14 => Some(Self::Bitmap),
            15 => Some(Self::Icon),
            16 => Some(Self::ListBox),
            17 => Some(Self::RichText),
            18 => Some(Self::Card),
            19 => Some(Self::AccentButton),
            20 => Some(Self::ModernProgress),
            21 => Some(Self::Image),
            22 => Some(Self::Canvas),
            23 => Some(Self::Slider),
            _ => None,
        }
    }
}

/// Integer operand bit width for `IntOp`, `IntCmp`, and VM `ToInt`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum IntWidth {
    #[default]
    Bits32 = 0,
    Bits64 = 1,
    Ptr = 2,
}

impl IntWidth {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Bits32),
            1 => Some(Self::Bits64),
            2 => Some(Self::Ptr),
            _ => None,
        }
    }
}
