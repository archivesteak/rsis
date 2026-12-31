//! Pure-Rust typed stack VM bytecode ISA ([`VmModule`], [`VmInstr`], [`HostOp`]).
//!
//! Zero `serde` / `thiserror` dependency with `default-features = false`. Supports both
//! deterministic binary encoding/decoding via [`CursorWriter`]/[`CursorReader`] with strict
//! decode safety caps, canonical single-source `HostOp` arity validation (`define_host_ops!`),
//! and human-readable disassembly.

use std::fmt::Write as _;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::common::{ContainerError, CursorReader, CursorWriter, IntWidth};

/// Binary format magic for an encoded [`VmModule`] (`"RSISVM\x01\0"`).
const VM_MODULE_MAGIC: [u8; 8] = *b"RSISVM\x01\0";

// Safety caps enforced during binary decode to prevent OOM/DoS on malformed inputs.
pub const MAX_CONST_POOL_LEN: usize = 1_000_000;
pub const MAX_CODE_TARGETS_LEN: usize = 500_000;
pub const MAX_FUNCTIONS_LEN: usize = 100_000;
pub const MAX_FUNCTION_CODE_LEN: usize = 2_000_000;
pub const MAX_CONST_STR_LEN: usize = 16 * 1024 * 1024;
pub const MAX_FUNC_NAME_LEN: usize = 1024;

/// Function flag: convert host-call errors into VM exceptions (used by TS/modern scripts).
pub const FUNC_FLAG_THROW_ON_HOST_ERR: u8 = 1 << 0;

/// Strongly-typed bitwise sub-opcodes for [`VmInstr::BitOp`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum BitOp {
    And = 0,
    Or = 1,
    Xor = 2,
    Not = 3,
    Shl = 4,
    Sar = 5,
    Shr = 6,
}

impl BitOp {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::And),
            1 => Some(Self::Or),
            2 => Some(Self::Xor),
            3 => Some(Self::Not),
            4 => Some(Self::Shl),
            5 => Some(Self::Sar),
            6 => Some(Self::Shr),
            _ => None,
        }
    }
}

pub const BIT_AND: BitOp = BitOp::And;
pub const BIT_OR: BitOp = BitOp::Or;
pub const BIT_XOR: BitOp = BitOp::Xor;
pub const BIT_NOT: BitOp = BitOp::Not;
pub const BIT_SHL: BitOp = BitOp::Shl;
pub const BIT_SAR: BitOp = BitOp::Sar;
pub const BIT_SHR: BitOp = BitOp::Shr;
pub const BIT_OP_MAX: u8 = BitOp::Shr as u8;

/// Strongly-typed comparison sub-opcodes for [`VmInstr::Cmp`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CmpOp {
    Eq = 0,
    Ne = 1,
    Lt = 2,
    Le = 3,
    Gt = 4,
    Ge = 5,
    Ult = 6,
    Ule = 7,
    Ugt = 8,
    Uge = 9,
    StrEqCi = 10,
    StrNeCi = 11,
    StrEq = 12,
    StrNe = 13,
    /// Type-checked strict equality (`===`: `false === 0`, `"" === 0`, `null === ""` are `false`).
    StrictEq = 14,
    /// Type-checked strict inequality (`!==`).
    StrictNe = 15,
}

impl CmpOp {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Eq),
            1 => Some(Self::Ne),
            2 => Some(Self::Lt),
            3 => Some(Self::Le),
            4 => Some(Self::Gt),
            5 => Some(Self::Ge),
            6 => Some(Self::Ult),
            7 => Some(Self::Ule),
            8 => Some(Self::Ugt),
            9 => Some(Self::Uge),
            10 => Some(Self::StrEqCi),
            11 => Some(Self::StrNeCi),
            12 => Some(Self::StrEq),
            13 => Some(Self::StrNe),
            14 => Some(Self::StrictEq),
            15 => Some(Self::StrictNe),
            _ => None,
        }
    }
}

pub const CMP_EQ: CmpOp = CmpOp::Eq;
pub const CMP_NE: CmpOp = CmpOp::Ne;
pub const CMP_LT: CmpOp = CmpOp::Lt;
pub const CMP_LE: CmpOp = CmpOp::Le;
pub const CMP_GT: CmpOp = CmpOp::Gt;
pub const CMP_GE: CmpOp = CmpOp::Ge;
pub const CMP_ULT: CmpOp = CmpOp::Ult;
pub const CMP_ULE: CmpOp = CmpOp::Ule;
pub const CMP_UGT: CmpOp = CmpOp::Ugt;
pub const CMP_UGE: CmpOp = CmpOp::Uge;
pub const CMP_STREQ_CI: CmpOp = CmpOp::StrEqCi;
pub const CMP_STRNE_CI: CmpOp = CmpOp::StrNeCi;
pub const CMP_STREQ: CmpOp = CmpOp::StrEq;
pub const CMP_STRNE: CmpOp = CmpOp::StrNe;
pub const CMP_STRICT_EQ: CmpOp = CmpOp::StrictEq;
pub const CMP_STRICT_NE: CmpOp = CmpOp::StrictNe;
pub const CMP_OP_MAX: u8 = CmpOp::StrictNe as u8;

/// Strongly-typed string sub-opcodes for [`VmInstr::StrOp`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum StrOp {
    Len = 0,
    /// Canonical stack order (bottom -> top): `[src, max_len, start_offset]`.
    Slice = 1,
    Fmt32 = 2,
    Fmt64 = 3,
    Lower = 4,
    Upper = 5,
    Trim = 6,
    Contains = 7,
    StartsWith = 8,
    EndsWith = 9,
    Replace = 10,
    Split = 11,
    IndexOf = 12,
}

impl StrOp {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Len),
            1 => Some(Self::Slice),
            2 => Some(Self::Fmt32),
            3 => Some(Self::Fmt64),
            4 => Some(Self::Lower),
            5 => Some(Self::Upper),
            6 => Some(Self::Trim),
            7 => Some(Self::Contains),
            8 => Some(Self::StartsWith),
            9 => Some(Self::EndsWith),
            10 => Some(Self::Replace),
            11 => Some(Self::Split),
            12 => Some(Self::IndexOf),
            _ => None,
        }
    }
}

pub const STR_LEN: StrOp = StrOp::Len;
/// Canonical stack order (bottom -> top): `[src, max_len, start_offset]`.
/// The VM pops `start_offset` first, then `max_len`, then `src`.
pub const STR_SLICE: StrOp = StrOp::Slice;
pub const STR_FMT32: StrOp = StrOp::Fmt32;
pub const STR_FMT64: StrOp = StrOp::Fmt64;
pub const STR_LOWER: StrOp = StrOp::Lower;
pub const STR_UPPER: StrOp = StrOp::Upper;
pub const STR_TRIM: StrOp = StrOp::Trim;
pub const STR_CONTAINS: StrOp = StrOp::Contains;
pub const STR_STARTS_WITH: StrOp = StrOp::StartsWith;
pub const STR_ENDS_WITH: StrOp = StrOp::EndsWith;
pub const STR_REPLACE: StrOp = StrOp::Replace;
pub const STR_SPLIT: StrOp = StrOp::Split;
pub const STR_INDEX_OF: StrOp = StrOp::IndexOf;
pub const STR_OP_MAX: u8 = StrOp::IndexOf as u8;

/// Strongly-typed collection sub-opcodes for [`VmInstr::ListOp`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ListOp {
    Len = 0,
    Push = 1,
    Pop = 2,
    Join = 3,
    Contains = 4,
    MapKeys = 5,
    MapHas = 6,
    MapDelete = 7,
}

impl ListOp {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Len),
            1 => Some(Self::Push),
            2 => Some(Self::Pop),
            3 => Some(Self::Join),
            4 => Some(Self::Contains),
            5 => Some(Self::MapKeys),
            6 => Some(Self::MapHas),
            7 => Some(Self::MapDelete),
            _ => None,
        }
    }
}

pub const LIST_LEN: ListOp = ListOp::Len;
pub const LIST_PUSH: ListOp = ListOp::Push;
pub const LIST_POP: ListOp = ListOp::Pop;
pub const LIST_JOIN: ListOp = ListOp::Join;
pub const LIST_CONTAINS: ListOp = ListOp::Contains;
pub const MAP_KEYS: ListOp = ListOp::MapKeys;
pub const MAP_HAS: ListOp = ListOp::MapHas;
pub const MAP_DELETE: ListOp = ListOp::MapDelete;
pub const LIST_OP_MAX: u8 = ListOp::MapDelete as u8;

/// Built-in runtime state variables accessed via `LoadBuiltin` / `StoreBuiltin`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum BuiltinId {
    InstDir = 0,
    OutDir = 1,
    OrigOutDir = 2,
    ExeDir = 3,
    ExePath = 4,
    ExeFile = 5,
    TempDir = 6,
    PluginsDir = 7,
    Language = 8,
    CmdLine = 9,
    HwndParent = 10,
    ClickText = 11,
    AppName = 12,
    Silent = 13,
    RebootFlag = 14,
    ErrorFlag = 15,
    AbortFlag = 16,
    InstDirError = 17,
    ShellContextAllUsers = 18,
    RegView = 19,
    OverwriteMode = 20,
    DetailsPrint = 21,
    AllowSkipFiles = 22,
    AutoClose = 23,
    CurrentPage = 24,
}

impl BuiltinId {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::InstDir),
            1 => Some(Self::OutDir),
            2 => Some(Self::OrigOutDir),
            3 => Some(Self::ExeDir),
            4 => Some(Self::ExePath),
            5 => Some(Self::ExeFile),
            6 => Some(Self::TempDir),
            7 => Some(Self::PluginsDir),
            8 => Some(Self::Language),
            9 => Some(Self::CmdLine),
            10 => Some(Self::HwndParent),
            11 => Some(Self::ClickText),
            12 => Some(Self::AppName),
            13 => Some(Self::Silent),
            14 => Some(Self::RebootFlag),
            15 => Some(Self::ErrorFlag),
            16 => Some(Self::AbortFlag),
            17 => Some(Self::InstDirError),
            18 => Some(Self::ShellContextAllUsers),
            19 => Some(Self::RegView),
            20 => Some(Self::OverwriteMode),
            21 => Some(Self::DetailsPrint),
            22 => Some(Self::AllowSkipFiles),
            23 => Some(Self::AutoClose),
            24 => Some(Self::CurrentPage),
            _ => None,
        }
    }
}

/// All 47 standard Windows shell / known folder identifiers.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum KnownFolderId {
    WinDir = 0,
    SysDir = 1,
    SmPrograms = 2,
    SmStartup = 3,
    Desktop = 4,
    StartMenu = 5,
    QuickLaunch = 6,
    Documents = 7,
    SendTo = 8,
    Recent = 9,
    Favorites = 10,
    Music = 11,
    Pictures = 12,
    Videos = 13,
    NetHood = 14,
    Fonts = 15,
    Templates = 16,
    AppData = 17,
    LocalAppData = 18,
    PrintHood = 19,
    InternetCache = 20,
    Cookies = 21,
    History = 22,
    Profile = 23,
    AdminTools = 24,
    Resources = 25,
    ResourcesLocalized = 26,
    CdBurnArea = 27,
    UserAppData = 28,
    UserLocalAppData = 29,
    UserTemplates = 30,
    UserStartMenu = 31,
    UserSmPrograms = 32,
    UserDesktop = 33,
    CommonLocalAppData = 34,
    CommonProgramData = 35,
    CommonTemplates = 36,
    CommonStartMenu = 37,
    CommonSmPrograms = 38,
    CommonDesktop = 39,
    ProgramFiles = 40,
    ProgramFiles32 = 41,
    ProgramFiles64 = 42,
    CommonFiles = 43,
    CommonFiles32 = 44,
    CommonFiles64 = 45,
    Downloads = 46,
}

impl KnownFolderId {
    /// Total number of standard known folder IDs (`47`).
    pub const COUNT: usize = 47;

    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::WinDir),
            1 => Some(Self::SysDir),
            2 => Some(Self::SmPrograms),
            3 => Some(Self::SmStartup),
            4 => Some(Self::Desktop),
            5 => Some(Self::StartMenu),
            6 => Some(Self::QuickLaunch),
            7 => Some(Self::Documents),
            8 => Some(Self::SendTo),
            9 => Some(Self::Recent),
            10 => Some(Self::Favorites),
            11 => Some(Self::Music),
            12 => Some(Self::Pictures),
            13 => Some(Self::Videos),
            14 => Some(Self::NetHood),
            15 => Some(Self::Fonts),
            16 => Some(Self::Templates),
            17 => Some(Self::AppData),
            18 => Some(Self::LocalAppData),
            19 => Some(Self::PrintHood),
            20 => Some(Self::InternetCache),
            21 => Some(Self::Cookies),
            22 => Some(Self::History),
            23 => Some(Self::Profile),
            24 => Some(Self::AdminTools),
            25 => Some(Self::Resources),
            26 => Some(Self::ResourcesLocalized),
            27 => Some(Self::CdBurnArea),
            28 => Some(Self::UserAppData),
            29 => Some(Self::UserLocalAppData),
            30 => Some(Self::UserTemplates),
            31 => Some(Self::UserStartMenu),
            32 => Some(Self::UserSmPrograms),
            33 => Some(Self::UserDesktop),
            34 => Some(Self::CommonLocalAppData),
            35 => Some(Self::CommonProgramData),
            36 => Some(Self::CommonTemplates),
            37 => Some(Self::CommonStartMenu),
            38 => Some(Self::CommonSmPrograms),
            39 => Some(Self::CommonDesktop),
            40 => Some(Self::ProgramFiles),
            41 => Some(Self::ProgramFiles32),
            42 => Some(Self::ProgramFiles64),
            43 => Some(Self::CommonFiles),
            44 => Some(Self::CommonFiles32),
            45 => Some(Self::CommonFiles64),
            46 => Some(Self::Downloads),
            _ => None,
        }
    }

    /// Canonical uppercase shell constant name (without leading `$`).
    pub const fn nsis_name(self) -> &'static str {
        match self {
            Self::WinDir => "WINDIR",
            Self::SysDir => "SYSDIR",
            Self::SmPrograms => "SMPROGRAMS",
            Self::SmStartup => "SMSTARTUP",
            Self::Desktop => "DESKTOP",
            Self::StartMenu => "STARTMENU",
            Self::QuickLaunch => "QUICKLAUNCH",
            Self::Documents => "DOCUMENTS",
            Self::SendTo => "SENDTO",
            Self::Recent => "RECENT",
            Self::Favorites => "FAVORITES",
            Self::Music => "MUSIC",
            Self::Pictures => "PICTURES",
            Self::Videos => "VIDEOS",
            Self::NetHood => "NETHOOD",
            Self::Fonts => "FONTS",
            Self::Templates => "TEMPLATES",
            Self::AppData => "APPDATA",
            Self::LocalAppData => "LOCALAPPDATA",
            Self::PrintHood => "PRINTHOOD",
            Self::InternetCache => "INTERNET_CACHE",
            Self::Cookies => "COOKIES",
            Self::History => "HISTORY",
            Self::Profile => "PROFILE",
            Self::AdminTools => "ADMINTOOLS",
            Self::Resources => "RESOURCES",
            Self::ResourcesLocalized => "RESOURCES_LOCALIZED",
            Self::CdBurnArea => "CDBURN_AREA",
            Self::UserAppData => "USERAPPDATA",
            Self::UserLocalAppData => "USERLOCALAPPDATA",
            Self::UserTemplates => "USERTEMPLATES",
            Self::UserStartMenu => "USERSTARTMENU",
            Self::UserSmPrograms => "USERSMPROGRAMS",
            Self::UserDesktop => "USERDESKTOP",
            Self::CommonLocalAppData => "COMMONLOCALAPPDATA",
            Self::CommonProgramData => "COMMONPROGRAMDATA",
            Self::CommonTemplates => "COMMONTEMPLATES",
            Self::CommonStartMenu => "COMMONSTARTMENU",
            Self::CommonSmPrograms => "COMMONSMPROGRAMS",
            Self::CommonDesktop => "COMMONDESKTOP",
            Self::ProgramFiles => "PROGRAMFILES",
            Self::ProgramFiles32 => "PROGRAMFILES32",
            Self::ProgramFiles64 => "PROGRAMFILES64",
            Self::CommonFiles => "COMMONFILES",
            Self::CommonFiles32 => "COMMONFILES32",
            Self::CommonFiles64 => "COMMONFILES64",
            Self::Downloads => "DOWNLOADS",
        }
    }

    /// Case-insensitive lookup by shell constant name (with or without leading `$`).
    pub fn from_nsis_name(name: &str) -> Option<Self> {
        let s = name.strip_prefix('$').unwrap_or(name);
        if s.eq_ignore_ascii_case("PROGRAMDATA") {
            return Some(Self::CommonProgramData);
        }
        for i in 0..Self::COUNT as u8 {
            if let Some(id) = Self::from_u8(i) {
                if id.nsis_name().eq_ignore_ascii_case(s) {
                    return Some(id);
                }
            }
        }
        None
    }
}

/// Built-in native `nsDialogs::*` operations (zero external DLLs).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum NsDialogOp {
    Create = 0,
    CreateControl = 1,
    SetRtl = 2,
    Show = 3,
    OnClick = 4,
    OnChange = 5,
    OnNotify = 6,
    OnBack = 7,
    SetUserData = 8,
    GetUserData = 9,
    CreateTimer = 10,
    KillTimer = 11,
    SelectFileDialog = 12,
    SelectFolderDialog = 13,
}

impl NsDialogOp {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Create),
            1 => Some(Self::CreateControl),
            2 => Some(Self::SetRtl),
            3 => Some(Self::Show),
            4 => Some(Self::OnClick),
            5 => Some(Self::OnChange),
            6 => Some(Self::OnNotify),
            7 => Some(Self::OnBack),
            8 => Some(Self::SetUserData),
            9 => Some(Self::GetUserData),
            10 => Some(Self::CreateTimer),
            11 => Some(Self::KillTimer),
            12 => Some(Self::SelectFileDialog),
            13 => Some(Self::SelectFolderDialog),
            _ => None,
        }
    }

    /// Case-insensitive lookup from NSIS `nsDialogs::<func>` export name.
    pub fn from_func_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("Create") {
            Some(Self::Create)
        } else if name.eq_ignore_ascii_case("CreateControl")
            || name.eq_ignore_ascii_case("CreateItem")
        {
            Some(Self::CreateControl)
        } else if name.eq_ignore_ascii_case("SetRTL") {
            Some(Self::SetRtl)
        } else if name.eq_ignore_ascii_case("Show") {
            Some(Self::Show)
        } else if name.eq_ignore_ascii_case("OnClick") {
            Some(Self::OnClick)
        } else if name.eq_ignore_ascii_case("OnChange") {
            Some(Self::OnChange)
        } else if name.eq_ignore_ascii_case("OnNotify") {
            Some(Self::OnNotify)
        } else if name.eq_ignore_ascii_case("OnBack") {
            Some(Self::OnBack)
        } else if name.eq_ignore_ascii_case("SetUserData") {
            Some(Self::SetUserData)
        } else if name.eq_ignore_ascii_case("GetUserData") {
            Some(Self::GetUserData)
        } else if name.eq_ignore_ascii_case("CreateTimer") {
            Some(Self::CreateTimer)
        } else if name.eq_ignore_ascii_case("KillTimer") {
            Some(Self::KillTimer)
        } else if name.eq_ignore_ascii_case("SelectFileDialog") {
            Some(Self::SelectFileDialog)
        } else if name.eq_ignore_ascii_case("SelectFolderDialog") {
            Some(Self::SelectFolderDialog)
        } else {
            None
        }
    }
}

/// Built-in native `StartMenu::*` operations (zero external DLLs).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum StartMenuOp {
    Init = 0,
    Show = 1,
}

impl StartMenuOp {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Init),
            1 => Some(Self::Show),
            _ => None,
        }
    }

    pub fn from_func_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("Init") {
            Some(Self::Init)
        } else if name.eq_ignore_ascii_case("Show") {
            Some(Self::Show)
        } else {
            None
        }
    }
}

/// Built-in native `UserInfo::*` operations (zero external DLLs).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UserInfoOp {
    GetAccountType = 0,
    GetOriginalAccountType = 1,
    GetName = 2,
}

impl UserInfoOp {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::GetAccountType),
            1 => Some(Self::GetOriginalAccountType),
            2 => Some(Self::GetName),
            _ => None,
        }
    }

    pub fn from_func_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("GetAccountType") {
            Some(Self::GetAccountType)
        } else if name.eq_ignore_ascii_case("GetOriginalAccountType") {
            Some(Self::GetOriginalAccountType)
        } else if name.eq_ignore_ascii_case("GetName") {
            Some(Self::GetName)
        } else {
            None
        }
    }
}

/// Built-in safe `System::*` intrinsics replacing the external `System.dll` plugin.
///
/// Covers `System::Int64Op`, `System::Alloc`, `System::StrAlloc`, `System::Free`, `System::Store`,
/// managed struct packing/unpacking, and the safe Win32 API calls required by stock NSIS headers
/// (`MUI2.nsh`, `x64.nsh`, `WinVer.nsh`, `MultiUser.nsh`, `FileFunc.nsh`, `LogicLib.nsh`,
/// `nsDialogs.nsh`, `Util.nsh`, `StrFunc.nsh`, `Integration.nsh`, `Library.nsh`, `RestartManager.nsh`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum SystemIntrinsicOp {
    // Core `System::` subcommands
    Int64Op = 0,
    Alloc = 1,
    StrAlloc = 2,
    Free = 3,
    Store = 4,
    // Managed handle-based struct packing/unpacking (zero arbitrary raw pointers!)
    StructAlloc = 5,
    StructAccess = 6,
    /// Dedicated safe intrinsic for `x64.nsh`'s `*0x7FFE002E(&i2.s)` native CPU architecture query.
    ReadNativeMachineArch = 7,
    // Safe Win32 API intrinsics (`kernel32`)
    Kernel32GetCurrentProcess = 8,
    Kernel32IsWow64Process = 9,
    Kernel32IsWow64Process2 = 10,
    Kernel32Wow64EnableWow64FsRedirection = 11,
    Kernel32GetVersionEx = 12,
    Kernel32GetDiskFreeSpaceEx = 13,
    Kernel32GetLogicalDriveStrings = 14,
    Kernel32GetDriveType = 15,
    Kernel32GetFileAttributes = 16,
    Kernel32GetModuleFileName = 17,
    Kernel32GetLongPathName = 18,
    Kernel32GetLocalTime = 19,
    Kernel32GetSystemTime = 20,
    Kernel32FileTimeToLocalFileTime = 21,
    Kernel32FileTimeToSystemTime = 22,
    Kernel32GetDateFormat = 23,
    Kernel32Lstrcmp = 24,
    Kernel32Lstrlen = 25,
    Kernel32Lstrcpyn = 26,
    Kernel32OutputDebugString = 27,
    Kernel32FindFirstFile = 28,
    Kernel32FindClose = 29,
    // Safe Win32 API intrinsics (`user32`, `gdi32`, `uxtheme`, `comctl32`, `shell32`, `advapi32`, `ole32`, `sfc`, `rstrtmgr`)
    User32GetSystemMetrics = 30,
    User32GetWindowLong = 31,
    User32SetWindowLong = 32,
    User32SetFocus = 33,
    User32GetWindowText = 34,
    User32SendMessage = 35,
    User32GetWindowRect = 36,
    User32GetClientRect = 37,
    User32MapWindowPoints = 38,
    User32SetWindowPos = 39,
    User32LoadImage = 40,
    User32DestroyIcon = 41,
    User32SystemParametersInfo = 42,
    User32CharTransform = 43,
    Gdi32DeleteObject = 44,
    UxThemeSetWindowTheme = 45,
    Comctl32InitCommonControlsEx = 46,
    Shell32SHChangeNotify = 47,
    Shell32InitNetworkAddressControl = 48,
    Advapi32GetUserName = 49,
    Ole32CoCreateGuid = 50,
    Ole32CoFreeUnusedLibraries = 51,
    SfcIsFileProtected = 52,
    RestartManagerOp = 53,
}

impl SystemIntrinsicOp {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Int64Op),
            1 => Some(Self::Alloc),
            2 => Some(Self::StrAlloc),
            3 => Some(Self::Free),
            4 => Some(Self::Store),
            5 => Some(Self::StructAlloc),
            6 => Some(Self::StructAccess),
            7 => Some(Self::ReadNativeMachineArch),
            8 => Some(Self::Kernel32GetCurrentProcess),
            9 => Some(Self::Kernel32IsWow64Process),
            10 => Some(Self::Kernel32IsWow64Process2),
            11 => Some(Self::Kernel32Wow64EnableWow64FsRedirection),
            12 => Some(Self::Kernel32GetVersionEx),
            13 => Some(Self::Kernel32GetDiskFreeSpaceEx),
            14 => Some(Self::Kernel32GetLogicalDriveStrings),
            15 => Some(Self::Kernel32GetDriveType),
            16 => Some(Self::Kernel32GetFileAttributes),
            17 => Some(Self::Kernel32GetModuleFileName),
            18 => Some(Self::Kernel32GetLongPathName),
            19 => Some(Self::Kernel32GetLocalTime),
            20 => Some(Self::Kernel32GetSystemTime),
            21 => Some(Self::Kernel32FileTimeToLocalFileTime),
            22 => Some(Self::Kernel32FileTimeToSystemTime),
            23 => Some(Self::Kernel32GetDateFormat),
            24 => Some(Self::Kernel32Lstrcmp),
            25 => Some(Self::Kernel32Lstrlen),
            26 => Some(Self::Kernel32Lstrcpyn),
            27 => Some(Self::Kernel32OutputDebugString),
            28 => Some(Self::Kernel32FindFirstFile),
            29 => Some(Self::Kernel32FindClose),
            30 => Some(Self::User32GetSystemMetrics),
            31 => Some(Self::User32GetWindowLong),
            32 => Some(Self::User32SetWindowLong),
            33 => Some(Self::User32SetFocus),
            34 => Some(Self::User32GetWindowText),
            35 => Some(Self::User32SendMessage),
            36 => Some(Self::User32GetWindowRect),
            37 => Some(Self::User32GetClientRect),
            38 => Some(Self::User32MapWindowPoints),
            39 => Some(Self::User32SetWindowPos),
            40 => Some(Self::User32LoadImage),
            41 => Some(Self::User32DestroyIcon),
            42 => Some(Self::User32SystemParametersInfo),
            43 => Some(Self::User32CharTransform),
            44 => Some(Self::Gdi32DeleteObject),
            45 => Some(Self::UxThemeSetWindowTheme),
            46 => Some(Self::Comctl32InitCommonControlsEx),
            47 => Some(Self::Shell32SHChangeNotify),
            48 => Some(Self::Shell32InitNetworkAddressControl),
            49 => Some(Self::Advapi32GetUserName),
            50 => Some(Self::Ole32CoCreateGuid),
            51 => Some(Self::Ole32CoFreeUnusedLibraries),
            52 => Some(Self::SfcIsFileProtected),
            53 => Some(Self::RestartManagerOp),
            _ => None,
        }
    }
}

/// Canonical action discriminant (`args[0]`) for [`HostOp::SectionProp`].
///
/// Shared between all compiler lowerers and `rsis-stub` to prevent ABI drift.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum SectionPropAction {
    GetFlags = 0,
    SetFlags = 1,
    GetText = 2,
    SetText = 3,
    GetInstTypes = 4,
    SetInstTypes = 5,
    GetSize = 6,
    SetSize = 7,
    AddSize = 8,
}

impl SectionPropAction {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::GetFlags),
            1 => Some(Self::SetFlags),
            2 => Some(Self::GetText),
            3 => Some(Self::SetText),
            4 => Some(Self::GetInstTypes),
            5 => Some(Self::SetInstTypes),
            6 => Some(Self::GetSize),
            7 => Some(Self::SetSize),
            8 => Some(Self::AddSize),
            _ => None,
        }
    }
}

/// Canonical action discriminant (`args[0]`) for [`HostOp::InstTypeProp`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum InstTypePropAction {
    GetCurrent = 0,
    SetCurrent = 1,
    GetText = 2,
    SetText = 3,
}

impl InstTypePropAction {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::GetCurrent),
            1 => Some(Self::SetCurrent),
            2 => Some(Self::GetText),
            3 => Some(Self::SetText),
            _ => None,
        }
    }
}

/// Canonical numeric field discriminant (`args[0]`) for [`HostOp::GetWinVer`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum WinVerField {
    Major = 0,
    Minor = 1,
    Build = 2,
    ServicePack = 3,
    Product = 4,
    NtddiMajMin = 5,
}

impl WinVerField {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Major),
            1 => Some(Self::Minor),
            2 => Some(Self::Build),
            3 => Some(Self::ServicePack),
            4 => Some(Self::Product),
            5 => Some(Self::NtddiMajMin),
            _ => None,
        }
    }
}

/// Canonical mode discriminant (`args[1]`) for [`HostOp::SetFlag`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum FlagSetMode {
    Set = 0,
    RestoreLastUsed = 1,
    SetWithHackSave = 2,
    RestoreHack = 3,
}

impl FlagSetMode {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Set),
            1 => Some(Self::RestoreLastUsed),
            2 => Some(Self::SetWithHackSave),
            3 => Some(Self::RestoreHack),
            _ => None,
        }
    }
}

/// Canonical operation discriminant (`args[3]`) for [`HostOp::EnvSetPath`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum EnvAction {
    Set = 0,
    AppendPath = 1,
    PrependPath = 2,
    RemovePath = 3,
    Delete = 4,
}

impl EnvAction {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Set),
            1 => Some(Self::AppendPath),
            2 => Some(Self::PrependPath),
            3 => Some(Self::RemovePath),
            4 => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Canonical record discriminant (`args[0]`) for [`HostOp::ReceiptRecord`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ReceiptRecordKind {
    File = 0,
    Shortcut = 1,
    Dir = 2,
    Ini = 3,
    RegValue = 4,
    RegKeyIfEmpty = 5,
    Env = 6,
    Uninstaller = 7,
}

impl ReceiptRecordKind {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::File),
            1 => Some(Self::Shortcut),
            2 => Some(Self::Dir),
            3 => Some(Self::Ini),
            4 => Some(Self::RegValue),
            5 => Some(Self::RegKeyIfEmpty),
            6 => Some(Self::Env),
            7 => Some(Self::Uninstaller),
            _ => None,
        }
    }
}

/// Canonical upgrade strategy for [`crate::vm::ManifestUpgradePlan`] / [`HostOp::UpgradePrevious`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UpgradeMode {
    #[default]
    None = 0,
    Reinstall = 1,
    InPlace = 2,
}

impl UpgradeMode {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Reinstall),
            2 => Some(Self::InPlace),
            _ => None,
        }
    }
}

/// Canonical legacy non-RSIS migration policy for [`crate::vm::ManifestUpgradePlan`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum LegacyMigrationPolicy {
    #[default]
    Auto = 0,
    Block = 1,
    Prompt = 2,
    Allow = 3,
}

impl LegacyMigrationPolicy {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Auto),
            1 => Some(Self::Block),
            2 => Some(Self::Prompt),
            3 => Some(Self::Allow),
            _ => None,
        }
    }
}

/// Canonical button selector (`args[0]`) for [`HostOp::UiWizardButton`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UiWizardButtonId {
    Next = 0,
    Back = 1,
    Cancel = 2,
}

impl UiWizardButtonId {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Next),
            1 => Some(Self::Back),
            2 => Some(Self::Cancel),
            _ => None,
        }
    }
}

/// Canonical action discriminant (`args[1]`) for [`HostOp::UiWizardButton`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UiWizardButtonAction {
    SetEnabled = 0,
    SetVisible = 1,
    SetText = 2,
}

impl UiWizardButtonAction {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::SetEnabled),
            1 => Some(Self::SetVisible),
            2 => Some(Self::SetText),
            _ => None,
        }
    }
}

/// Canonical action discriminant (`args[1]`) for [`HostOp::UiControlState`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UiControlAction {
    SetEnabled = 0,
    SetVisible = 1,
    GetState = 2,
    SetState = 3,
    SetColors = 4,
    SetFont = 5,
    AddItem = 6,
    GetSelection = 7,
    SetImage = 8,
    GetText = 9,
    SetText = 10,
    SetBounds = 11,
    SetPlaceholder = 12,
    SetProgress = 13,
    SetMarquee = 14,
    SetTooltip = 15,
}

impl UiControlAction {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::SetEnabled),
            1 => Some(Self::SetVisible),
            2 => Some(Self::GetState),
            3 => Some(Self::SetState),
            4 => Some(Self::SetColors),
            5 => Some(Self::SetFont),
            6 => Some(Self::AddItem),
            7 => Some(Self::GetSelection),
            8 => Some(Self::SetImage),
            9 => Some(Self::GetText),
            10 => Some(Self::SetText),
            11 => Some(Self::SetBounds),
            12 => Some(Self::SetPlaceholder),
            13 => Some(Self::SetProgress),
            14 => Some(Self::SetMarquee),
            15 => Some(Self::SetTooltip),
            _ => None,
        }
    }
}

/// Canonical drawing sub-op (`args[1]`) for [`HostOp::UiCanvas`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum UiCanvasAction {
    Clear = 0,
    FillRect = 1,
    StrokeRect = 2,
    FillGradient = 3,
    FillCircle = 4,
    StrokeCircle = 5,
    DrawLine = 6,
    DrawText = 7,
    DrawImage = 8,
    Flush = 9,
}

impl UiCanvasAction {
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Clear),
            1 => Some(Self::FillRect),
            2 => Some(Self::StrokeRect),
            3 => Some(Self::FillGradient),
            4 => Some(Self::FillCircle),
            5 => Some(Self::StrokeCircle),
            6 => Some(Self::DrawLine),
            7 => Some(Self::DrawText),
            8 => Some(Self::DrawImage),
            9 => Some(Self::Flush),
            _ => None,
        }
    }
}

/// Permitted stack argument count for a [`HostOp`] enforced by [`VmModule::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostArity {
    Fixed(u8),
    Range(u8, u8),
}

impl HostArity {
    #[inline]
    pub const fn accepts(self, argc: u8) -> bool {
        match self {
            Self::Fixed(n) => argc == n,
            Self::Range(min, max) => argc >= min && argc <= max,
        }
    }
}

/// Single-source ABI specification for a [`HostOp`] (wire tag, name, and canonical arity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostOpSpec {
    pub tag: u8,
    pub name: &'static str,
    pub arity: HostArity,
}

/// Single-source declaration of all non-sub-op and sub-op [`HostOp`] variants, generating
/// binary encoding, decoding, and [`HostOp::spec`] arity tables from one authoritative table.
macro_rules! define_host_ops {
    (
        simple {
            $($variant:ident = $tag:literal, arity: $arity:expr;)*
        }
        subop {
            $($sub_variant:ident($sub_ty:ty) = $sub_tag:literal, kind: $sub_kind:literal, arity: $sub_arity:expr;)*
        }
    ) => {
        /// Host runtime operations invoked via [`VmInstr::HostCall`].
        ///
        /// Every variant has an authoritative wire tag and canonical argument arity enforced by
        /// [`VmModule::validate`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
        pub enum HostOp {
            $($variant,)*
            $($sub_variant($sub_ty),)*
        }

        impl HostOp {
            /// Returns the canonical wire tag, name, and arity specification for this `HostOp`.
            pub const fn spec(self) -> HostOpSpec {
                match self {
                    $(Self::$variant => HostOpSpec {
                        tag: $tag,
                        name: stringify!($variant),
                        arity: $arity,
                    },)*
                    $(Self::$sub_variant(_) => HostOpSpec {
                        tag: $sub_tag,
                        name: stringify!($sub_variant),
                        arity: $sub_arity,
                    },)*
                }
            }

            /// Returns the canonical [`HostArity`] accepted by this `HostOp`.
            #[inline]
            pub const fn arity(self) -> HostArity {
                self.spec().arity
            }

            /// Encode `HostOp` into `w` (1-byte primary tag + optional 1-byte sub-op).
            pub fn write_to(self, w: &mut CursorWriter) {
                match self {
                    $(Self::$variant => w.write_u8($tag),)*
                    $(Self::$sub_variant(op) => {
                        w.write_u8($sub_tag);
                        w.write_u8(op.to_u8());
                    })*
                }
            }

            /// Decode `HostOp` from `r`.
            pub fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
                let tag = r.read_u8()?;
                match tag {
                    $($tag => Ok(Self::$variant),)*
                    $($sub_tag => {
                        let sub = r.read_u8()?;
                        let op = <$sub_ty>::from_u8(sub).ok_or(ContainerError::InvalidEnum {
                            kind: $sub_kind,
                            value: sub as u32,
                        })?;
                        Ok(Self::$sub_variant(op))
                    })*
                    other => Err(ContainerError::InvalidEnum {
                        kind: "HostOp",
                        value: other as u32,
                    }),
                }
            }
        }
    };
}

define_host_ops! {
    simple {
        // Lifecycle / flags / UI strings (0x00..=0x0F)
        Abort = 0x00, arity: HostArity::Fixed(1);
        Quit = 0x01, arity: HostArity::Fixed(0);
        Reboot = 0x02, arity: HostArity::Fixed(0);
        Sleep = 0x03, arity: HostArity::Fixed(1);
        GetFlag = 0x04, arity: HostArity::Fixed(1);
        SetFlag = 0x05, arity: HostArity::Fixed(3);
        TestAndMaskFlag = 0x06, arity: HostArity::Fixed(2);
        ResolveKnownFolder = 0x07, arity: HostArity::Fixed(1);
        ResolveKnownFolderByGuid = 0x08, arity: HostArity::Range(1, 2);
        ResolveLangStr = 0x09, arity: HostArity::Fixed(1);
        ResolveUiStr = 0x0A, arity: HostArity::Fixed(1);
        WriteUninstaller = 0x0B, arity: HostArity::Fixed(1);
        WriteUninstallRegistry = 0x0C, arity: HostArity::Fixed(1);
        ReceiptRecord = 0x0D, arity: HostArity::Range(2, 5);
        WriteInstallReceipt = 0x0E, arity: HostArity::Fixed(2);
        UpgradePrevious = 0x0F, arity: HostArity::Fixed(1);

        // Filesystem / assets (0x10..=0x29)
        ExtractAsset = 0x10, arity: HostArity::Fixed(6);
        CreateDir = 0x11, arity: HostArity::Fixed(3);
        DeleteFile = 0x12, arity: HostArity::Fixed(2);
        RmDir = 0x13, arity: HostArity::Fixed(3);
        Rename = 0x14, arity: HostArity::Fixed(3);
        CopyFiles = 0x15, arity: HostArity::Fixed(4);
        FileExists = 0x16, arity: HostArity::Fixed(1);
        DirExists = 0x17, arity: HostArity::Fixed(1);
        GetFileTime = 0x18, arity: HostArity::Fixed(1);
        SetFileAttributes = 0x19, arity: HostArity::Fixed(2);
        GetFileSize = 0x1A, arity: HostArity::Fixed(1);
        GetFullPathName = 0x1B, arity: HostArity::Fixed(2);
        SearchPath = 0x1C, arity: HostArity::Fixed(1);
        GetTempFileName = 0x1D, arity: HostArity::Fixed(1);
        GetDllVersion = 0x1E, arity: HostArity::Fixed(2);
        FileOpen = 0x1F, arity: HostArity::Fixed(2);
        FileClose = 0x20, arity: HostArity::Fixed(1);
        FileRead = 0x21, arity: HostArity::Fixed(4);
        FileWrite = 0x22, arity: HostArity::Fixed(5);
        FileSeek = 0x23, arity: HostArity::Fixed(3);
        FindFirst = 0x24, arity: HostArity::Fixed(1);
        FindNext = 0x25, arity: HostArity::Fixed(1);
        FindClose = 0x26, arity: HostArity::Fixed(1);
        ReadTextFile = 0x27, arity: HostArity::Fixed(1);
        WriteTextFile = 0x28, arity: HostArity::Fixed(2);
        ReadDir = 0x29, arity: HostArity::Fixed(1);

        // Registry / Env / INI (0x30..=0x38)
        RegRead = 0x30, arity: HostArity::Fixed(4);
        RegWrite = 0x31, arity: HostArity::Fixed(5);
        RegDelete = 0x32, arity: HostArity::Fixed(4);
        RegEnum = 0x33, arity: HostArity::Fixed(4);
        GetEnv = 0x34, arity: HostArity::Fixed(1);
        ExpandEnv = 0x35, arity: HostArity::Fixed(1);
        EnvSetPath = 0x36, arity: HostArity::Fixed(4);
        IniRead = 0x37, arity: HostArity::Fixed(3);
        IniWrite = 0x38, arity: HostArity::Fixed(4);

        // Process / OS / Shell (0x40..=0x4B)
        Exec = 0x40, arity: HostArity::Fixed(2);
        ShellExec = 0x41, arity: HostArity::Fixed(7);
        CreateShortcut = 0x42, arity: HostArity::Fixed(9);
        ProcessCheck = 0x43, arity: HostArity::Fixed(1);
        ProcessKill = 0x44, arity: HostArity::Fixed(2);
        GetOsVersion = 0x45, arity: HostArity::Fixed(0);
        GetWinVer = 0x46, arity: HostArity::Fixed(1);
        IsAdmin = 0x47, arity: HostArity::Fixed(0);
        IsWow64 = 0x48, arity: HostArity::Fixed(0);
        DllRegister = 0x49, arity: HostArity::Fixed(5);
        Int64Op = 0x4A, arity: HostArity::Range(2, 3);
        VerifySignature = 0x4B, arity: HostArity::Fixed(3);

        // Win32 UI & Classic/MUI2 Parity (0x50..=0x6E)
        DetailPrint = 0x50, arity: HostArity::Fixed(2);
        MessageBox = 0x51, arity: HostArity::Fixed(3);
        SetDetailsView = 0x52, arity: HostArity::Fixed(2);
        BringToFront = 0x53, arity: HostArity::Fixed(0);
        LockWindow = 0x54, arity: HostArity::Fixed(1);
        FindWindow = 0x55, arity: HostArity::Fixed(4);
        SendMessage = 0x56, arity: HostArity::Fixed(7);
        IsWindow = 0x57, arity: HostArity::Fixed(1);
        GetDlgItem = 0x58, arity: HostArity::Fixed(2);
        ShowWindow = 0x59, arity: HostArity::Fixed(2);
        EnableControl = 0x5A, arity: HostArity::Fixed(2);
        SetControlText = 0x5B, arity: HostArity::Fixed(2);
        GetControlText = 0x5C, arity: HostArity::Fixed(1);
        SetBrandingText = 0x5D, arity: HostArity::Fixed(1);
        SetWindowTitle = 0x5E, arity: HostArity::Fixed(1);
        SetCtlColors = 0x5F, arity: HostArity::Fixed(2);
        LoadAndSetImage = 0x60, arity: HostArity::Fixed(9);
        CreateFont = 0x61, arity: HostArity::Fixed(6);
        SectionProp = 0x62, arity: HostArity::Fixed(3);
        InstTypeProp = 0x63, arity: HostArity::Fixed(3);
        UiCreatePage = 0x64, arity: HostArity::Range(0, 4);
        UiGetControl = 0x65, arity: HostArity::Fixed(1);
        UiSetControl = 0x66, arity: HostArity::Fixed(2);
        UiSetNextEnabled = 0x67, arity: HostArity::Fixed(1);
        UiSetHeader = 0x68, arity: HostArity::Fixed(2);
        UiControlState = 0x69, arity: HostArity::Range(2, 16);
        UiWizardButton = 0x6A, arity: HostArity::Fixed(3);
        UiCanvas = 0x6B, arity: HostArity::Range(2, 16);
        UiSetTheme = 0x6C, arity: HostArity::Fixed(4);
        UiSendMessage = 0x6D, arity: HostArity::Fixed(4);
        UiRunAsync = 0x6E, arity: HostArity::Fixed(2);
        LangDllDialog = 0x72, arity: HostArity::Fixed(0);
    }
    subop {
        NsDialogs(NsDialogOp) = 0x70, kind: "NsDialogOp", arity: HostArity::Range(0, 16);
        StartMenu(StartMenuOp) = 0x71, kind: "StartMenuOp", arity: HostArity::Range(0, 4);
        UserInfo(UserInfoOp) = 0x73, kind: "UserInfoOp", arity: HostArity::Fixed(0);
        SystemIntrinsic(SystemIntrinsicOp) = 0x74, kind: "SystemIntrinsicOp", arity: HostArity::Range(0, 16);
    }
}

/// Constant pool entry inside a [`VmModule`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ConstValue {
    Int(i64),
    Str(String),
}

/// 1-based dynamic code address target referenced by `GetFunctionAddress` / `GetLabelAddress` /
/// `JumpDynamic` / `CallDynamic`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CodeTarget {
    Function(u32),
    Label { func_id: u32, pc: u32 },
}

/// Typed stack VM instruction (1-byte opcode tag + LE immediates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum VmInstr {
    Nop,
    PushNull,
    PushBool(bool),
    PushConst(u32),
    Pop,
    Dup,
    Swap,
    LoadLocal(u16),
    StoreLocal(u16),
    LoadGlobal(u16),
    StoreGlobal(u16),
    LoadBuiltin(BuiltinId),
    StoreBuiltin(BuiltinId),
    LoadKnownFolder(KnownFolderId),
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Neg,
    BitOp(BitOp),
    Not,
    Cmp(CmpOp),
    ToInt(IntWidth),
    ToStr,
    StrConcat(u16),
    StrOp(StrOp),
    NewList(u16),
    NewMap(u16),
    GetIndex,
    SetIndex,
    ListOp(ListOp),
    Jump(u32),
    JumpIfFalse(u32),
    JumpIfTrue(u32),
    JumpDynamic,
    Call(u32, u8),
    CallDynamic(u8),
    Return,
    TryPush(u32),
    TryPop,
    Throw,
    NsisPush,
    NsisPop,
    NsisExch(u32),
    HostCall(HostOp, u8),
}

impl VmInstr {
    /// Encode this instruction into `w`.
    pub fn write_to(self, w: &mut CursorWriter) {
        match self {
            Self::Nop => w.write_u8(0x00),
            Self::PushNull => w.write_u8(0x01),
            Self::PushBool(b) => {
                w.write_u8(0x02);
                w.write_bool(b);
            }
            Self::PushConst(idx) => {
                w.write_u8(0x03);
                w.write_u32(idx);
            }
            Self::Pop => w.write_u8(0x04),
            Self::Dup => w.write_u8(0x05),
            Self::Swap => w.write_u8(0x06),
            Self::LoadLocal(slot) => {
                w.write_u8(0x07);
                w.write_u16(slot);
            }
            Self::StoreLocal(slot) => {
                w.write_u8(0x08);
                w.write_u16(slot);
            }
            Self::LoadGlobal(slot) => {
                w.write_u8(0x09);
                w.write_u16(slot);
            }
            Self::StoreGlobal(slot) => {
                w.write_u8(0x0A);
                w.write_u16(slot);
            }
            Self::LoadBuiltin(id) => {
                w.write_u8(0x0B);
                w.write_u8(id.to_u8());
            }
            Self::StoreBuiltin(id) => {
                w.write_u8(0x0C);
                w.write_u8(id.to_u8());
            }
            Self::LoadKnownFolder(id) => {
                w.write_u8(0x0D);
                w.write_u8(id.to_u8());
            }
            Self::Add => w.write_u8(0x0E),
            Self::Sub => w.write_u8(0x0F),
            Self::Mul => w.write_u8(0x10),
            Self::Div => w.write_u8(0x11),
            Self::Mod => w.write_u8(0x12),
            Self::Neg => w.write_u8(0x13),
            Self::BitOp(op) => {
                w.write_u8(0x14);
                w.write_u8(op.to_u8());
            }
            Self::Not => w.write_u8(0x15),
            Self::Cmp(op) => {
                w.write_u8(0x16);
                w.write_u8(op.to_u8());
            }
            Self::ToInt(width) => {
                w.write_u8(0x17);
                w.write_u8(width.to_u8());
            }
            Self::ToStr => w.write_u8(0x18),
            Self::StrConcat(count) => {
                w.write_u8(0x19);
                w.write_u16(count);
            }
            Self::StrOp(op) => {
                w.write_u8(0x1A);
                w.write_u8(op.to_u8());
            }
            Self::NewList(count) => {
                w.write_u8(0x1B);
                w.write_u16(count);
            }
            Self::NewMap(pairs) => {
                w.write_u8(0x1C);
                w.write_u16(pairs);
            }
            Self::GetIndex => w.write_u8(0x1D),
            Self::SetIndex => w.write_u8(0x1E),
            Self::ListOp(op) => {
                w.write_u8(0x1F);
                w.write_u8(op.to_u8());
            }
            Self::Jump(pc) => {
                w.write_u8(0x20);
                w.write_u32(pc);
            }
            Self::JumpIfFalse(pc) => {
                w.write_u8(0x21);
                w.write_u32(pc);
            }
            Self::JumpIfTrue(pc) => {
                w.write_u8(0x22);
                w.write_u32(pc);
            }
            Self::JumpDynamic => w.write_u8(0x23),
            Self::Call(func_id, argc) => {
                w.write_u8(0x24);
                w.write_u32(func_id);
                w.write_u8(argc);
            }
            Self::CallDynamic(argc) => {
                w.write_u8(0x25);
                w.write_u8(argc);
            }
            Self::Return => w.write_u8(0x26),
            Self::TryPush(pc) => {
                w.write_u8(0x27);
                w.write_u32(pc);
            }
            Self::TryPop => w.write_u8(0x28),
            Self::Throw => w.write_u8(0x29),
            Self::NsisPush => w.write_u8(0x2A),
            Self::NsisPop => w.write_u8(0x2B),
            Self::NsisExch(depth) => {
                w.write_u8(0x2C);
                w.write_u32(depth);
            }
            Self::HostCall(op, argc) => {
                w.write_u8(0x2D);
                op.write_to(w);
                w.write_u8(argc);
            }
        }
    }

    /// Decode a single instruction from `r`.
    pub fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let tag = r.read_u8()?;
        match tag {
            0x00 => Ok(Self::Nop),
            0x01 => Ok(Self::PushNull),
            0x02 => {
                let b = r.read_u8()?;
                match b {
                    0 => Ok(Self::PushBool(false)),
                    1 => Ok(Self::PushBool(true)),
                    _ => Err(ContainerError::InvalidEnum {
                        kind: "PushBool",
                        value: b as u32,
                    }),
                }
            }
            0x03 => Ok(Self::PushConst(r.read_u32()?)),
            0x04 => Ok(Self::Pop),
            0x05 => Ok(Self::Dup),
            0x06 => Ok(Self::Swap),
            0x07 => Ok(Self::LoadLocal(r.read_u16()?)),
            0x08 => Ok(Self::StoreLocal(r.read_u16()?)),
            0x09 => Ok(Self::LoadGlobal(r.read_u16()?)),
            0x0A => Ok(Self::StoreGlobal(r.read_u16()?)),
            0x0B => {
                let raw = r.read_u8()?;
                let id = BuiltinId::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                    kind: "BuiltinId",
                    value: raw as u32,
                })?;
                Ok(Self::LoadBuiltin(id))
            }
            0x0C => {
                let raw = r.read_u8()?;
                let id = BuiltinId::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                    kind: "BuiltinId",
                    value: raw as u32,
                })?;
                Ok(Self::StoreBuiltin(id))
            }
            0x0D => {
                let raw = r.read_u8()?;
                let id = KnownFolderId::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                    kind: "KnownFolderId",
                    value: raw as u32,
                })?;
                Ok(Self::LoadKnownFolder(id))
            }
            0x0E => Ok(Self::Add),
            0x0F => Ok(Self::Sub),
            0x10 => Ok(Self::Mul),
            0x11 => Ok(Self::Div),
            0x12 => Ok(Self::Mod),
            0x13 => Ok(Self::Neg),
            0x14 => {
                let raw = r.read_u8()?;
                let op = BitOp::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                    kind: "BitOp",
                    value: raw as u32,
                })?;
                Ok(Self::BitOp(op))
            }
            0x15 => Ok(Self::Not),
            0x16 => {
                let raw = r.read_u8()?;
                let op = CmpOp::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                    kind: "CmpOp",
                    value: raw as u32,
                })?;
                Ok(Self::Cmp(op))
            }
            0x17 => {
                let raw = r.read_u8()?;
                let w = IntWidth::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                    kind: "IntWidth",
                    value: raw as u32,
                })?;
                Ok(Self::ToInt(w))
            }
            0x18 => Ok(Self::ToStr),
            0x19 => Ok(Self::StrConcat(r.read_u16()?)),
            0x1A => {
                let raw = r.read_u8()?;
                let op = StrOp::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                    kind: "StrOp",
                    value: raw as u32,
                })?;
                Ok(Self::StrOp(op))
            }
            0x1B => Ok(Self::NewList(r.read_u16()?)),
            0x1C => Ok(Self::NewMap(r.read_u16()?)),
            0x1D => Ok(Self::GetIndex),
            0x1E => Ok(Self::SetIndex),
            0x1F => {
                let raw = r.read_u8()?;
                let op = ListOp::from_u8(raw).ok_or(ContainerError::InvalidEnum {
                    kind: "ListOp",
                    value: raw as u32,
                })?;
                Ok(Self::ListOp(op))
            }
            0x20 => Ok(Self::Jump(r.read_u32()?)),
            0x21 => Ok(Self::JumpIfFalse(r.read_u32()?)),
            0x22 => Ok(Self::JumpIfTrue(r.read_u32()?)),
            0x23 => Ok(Self::JumpDynamic),
            0x24 => {
                let func_id = r.read_u32()?;
                let argc = r.read_u8()?;
                Ok(Self::Call(func_id, argc))
            }
            0x25 => Ok(Self::CallDynamic(r.read_u8()?)),
            0x26 => Ok(Self::Return),
            0x27 => Ok(Self::TryPush(r.read_u32()?)),
            0x28 => Ok(Self::TryPop),
            0x29 => Ok(Self::Throw),
            0x2A => Ok(Self::NsisPush),
            0x2B => Ok(Self::NsisPop),
            0x2C => Ok(Self::NsisExch(r.read_u32()?)),
            0x2D => {
                let op = HostOp::read_from(r)?;
                let argc = r.read_u8()?;
                Ok(Self::HostCall(op, argc))
            }
            other => Err(ContainerError::InvalidEnum {
                kind: "VmInstr",
                value: other as u32,
            }),
        }
    }
}

/// Single compiled VM function (or section/callback body).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct VmFunction {
    pub name: String,
    pub param_count: u8,
    pub local_count: u16,
    pub flags: u8,
    pub code: Vec<VmInstr>,
}

/// Complete compiled VM module embedded inside [`super::RsisManifest`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct VmModule {
    pub const_pool: Vec<ConstValue>,
    /// 1-based code target table (`target_id = index + 1`; `0` is null).
    pub code_targets: Vec<CodeTarget>,
    pub functions: Vec<VmFunction>,
}

impl VmModule {
    /// Create an empty `VmModule`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate and encode this `VmModule` into standalone bytes (with `RSISVM\x01\0` magic header).
    pub fn encode(&self) -> Result<Vec<u8>, ContainerError> {
        self.validate()?;
        let mut w = CursorWriter::new();
        w.write_bytes(&VM_MODULE_MAGIC);
        self.write_body(&mut w)?;
        Ok(w.into_vec())
    }

    /// Encode this `VmModule` without invoking `self.validate()` (primarily for negative validation tests).
    pub fn encode_unchecked(&self) -> Result<Vec<u8>, ContainerError> {
        let mut w = CursorWriter::new();
        w.write_bytes(&VM_MODULE_MAGIC);
        self.write_body(&mut w)?;
        Ok(w.into_vec())
    }

    /// Decode a standalone `VmModule` produced by [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ContainerError> {
        let mut r = CursorReader::new(bytes);
        let magic = r.read_array::<8>()?;
        if magic != VM_MODULE_MAGIC {
            return Err(ContainerError::InvalidMagic);
        }
        let module = Self::read_body(&mut r)?;
        if r.remaining() != 0 {
            return Err(ContainerError::InvalidLayout(
                "trailing bytes after VmModule body",
            ));
        }
        module.validate()?;
        Ok(module)
    }

    /// Validate bytecode structural cross-references: const-pool indices, function IDs,
    /// jump/try target PCs, local slot bounds, and dynamic code target entries.
    pub fn validate(&self) -> Result<(), ContainerError> {
        let const_len = self.const_pool.len();
        let func_len = self.functions.len();

        for target in &self.code_targets {
            match *target {
                CodeTarget::Function(fid) => {
                    if (fid as usize) >= func_len {
                        return Err(ContainerError::InvalidLayout(
                            "VmModule code_target references out-of-range function ID",
                        ));
                    }
                }
                CodeTarget::Label { func_id, pc } => {
                    let Some(func) = self.functions.get(func_id as usize) else {
                        return Err(ContainerError::InvalidLayout(
                            "VmModule label code_target references out-of-range function ID",
                        ));
                    };
                    if (pc as usize) > func.code.len() {
                        return Err(ContainerError::InvalidLayout(
                            "VmModule label code_target PC exceeds function code length",
                        ));
                    }
                }
            }
        }

        for func in &self.functions {
            let code_len = func.code.len();
            let max_locals = (func.local_count as usize).max(func.param_count as usize);
            for instr in &func.code {
                match *instr {
                    VmInstr::PushConst(idx) => {
                        if (idx as usize) >= const_len {
                            return Err(ContainerError::InvalidLayout(
                                "PushConst index exceeds VmModule const_pool length",
                            ));
                        }
                    }
                    VmInstr::LoadLocal(slot) | VmInstr::StoreLocal(slot) => {
                        if (slot as usize) >= max_locals {
                            return Err(ContainerError::InvalidLayout(
                                "local slot index exceeds function local_count",
                            ));
                        }
                    }
                    VmInstr::Jump(pc)
                    | VmInstr::JumpIfFalse(pc)
                    | VmInstr::JumpIfTrue(pc)
                    | VmInstr::TryPush(pc) => {
                        if (pc as usize) > code_len {
                            return Err(ContainerError::InvalidLayout(
                                "branch/try target PC exceeds function code length",
                            ));
                        }
                    }
                    VmInstr::Call(fid, _) => {
                        if (fid as usize) >= func_len {
                            return Err(ContainerError::InvalidLayout(
                                "Call target function ID out of range",
                            ));
                        }
                    }
                    VmInstr::HostCall(op, argc) => {
                        if !op.arity().accepts(argc) {
                            return Err(ContainerError::InvalidLayout(
                                "HostCall argument count violates canonical HostOp ABI",
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }

        Ok(())
    }

    /// Write the `VmModule` body directly into an existing [`CursorWriter`].
    pub(crate) fn write_body(&self, w: &mut CursorWriter) -> Result<(), ContainerError> {
        w.try_write_count(self.const_pool.len(), "vm.const_pool")?;
        for val in &self.const_pool {
            match val {
                ConstValue::Int(i) => {
                    w.write_u8(0);
                    w.write_i64(*i);
                }
                ConstValue::Str(s) => {
                    w.write_u8(1);
                    w.try_write_str(s)?;
                }
            }
        }

        w.try_write_count(self.code_targets.len(), "vm.code_targets")?;
        for target in &self.code_targets {
            match *target {
                CodeTarget::Function(func_id) => {
                    w.write_u8(0);
                    w.write_u32(func_id);
                }
                CodeTarget::Label { func_id, pc } => {
                    w.write_u8(1);
                    w.write_u32(func_id);
                    w.write_u32(pc);
                }
            }
        }

        w.try_write_count(self.functions.len(), "vm.functions")?;
        for func in &self.functions {
            w.try_write_str(&func.name)?;
            w.write_u8(func.param_count);
            w.write_u16(func.local_count);
            w.write_u8(func.flags);
            w.try_write_count(func.code.len(), "vm.function.code")?;
            for instr in &func.code {
                instr.write_to(w);
            }
        }
        Ok(())
    }

    /// Read the `VmModule` body from an existing [`CursorReader`] with strict safety caps.
    pub(crate) fn read_body(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let const_count = r.read_count(MAX_CONST_POOL_LEN, "vm.const_pool")?;
        let mut const_pool = Vec::with_capacity(const_count.min(4096));
        for _ in 0..const_count {
            match r.read_u8()? {
                0 => const_pool.push(ConstValue::Int(r.read_i64()?)),
                1 => const_pool.push(ConstValue::Str(r.read_str(MAX_CONST_STR_LEN)?)),
                other => {
                    return Err(ContainerError::InvalidEnum {
                        kind: "ConstValue",
                        value: other as u32,
                    });
                }
            }
        }

        let target_count = r.read_count(MAX_CODE_TARGETS_LEN, "vm.code_targets")?;
        let mut code_targets = Vec::with_capacity(target_count.min(4096));
        for _ in 0..target_count {
            match r.read_u8()? {
                0 => code_targets.push(CodeTarget::Function(r.read_u32()?)),
                1 => {
                    let func_id = r.read_u32()?;
                    let pc = r.read_u32()?;
                    code_targets.push(CodeTarget::Label { func_id, pc });
                }
                other => {
                    return Err(ContainerError::InvalidEnum {
                        kind: "CodeTarget",
                        value: other as u32,
                    });
                }
            }
        }

        let func_count = r.read_count(MAX_FUNCTIONS_LEN, "vm.functions")?;
        let mut functions = Vec::with_capacity(func_count.min(1024));
        for _ in 0..func_count {
            let name = r.read_str(MAX_FUNC_NAME_LEN)?;
            let param_count = r.read_u8()?;
            let local_count = r.read_u16()?;
            let flags = r.read_u8()?;
            let code_len = r.read_count(MAX_FUNCTION_CODE_LEN, "vm.function.code")?;
            let mut code = Vec::with_capacity(code_len.min(4096));
            for _ in 0..code_len {
                code.push(VmInstr::read_from(r)?);
            }
            functions.push(VmFunction {
                name,
                param_count,
                local_count,
                flags,
                code,
            });
        }

        Ok(Self {
            const_pool,
            code_targets,
            functions,
        })
    }

    /// Format a human-readable disassembly of this `VmModule` for inspection and debugging.
    pub fn disassemble(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "; VmModule: {} const(s), {} target(s), {} function(s)",
            self.const_pool.len(),
            self.code_targets.len(),
            self.functions.len()
        );
        for (i, c) in self.const_pool.iter().enumerate() {
            match c {
                ConstValue::Int(v) => {
                    let _ = writeln!(out, "  const[{i}] = int({v})");
                }
                ConstValue::Str(s) => {
                    let _ = writeln!(out, "  const[{i}] = str({s:?})");
                }
            }
        }
        for (i, t) in self.code_targets.iter().enumerate() {
            let id = i + 1;
            match *t {
                CodeTarget::Function(fid) => {
                    let _ = writeln!(out, "  target[{id}] = fn#{fid}");
                }
                CodeTarget::Label { func_id, pc } => {
                    let _ = writeln!(out, "  target[{id}] = fn#{func_id}@{pc:04}");
                }
            }
        }
        for (fid, func) in self.functions.iter().enumerate() {
            let _ = writeln!(
                out,
                "\nfn#{fid} {:?} (params={}, locals={}, flags=0x{:02X}):",
                func.name, func.param_count, func.local_count, func.flags
            );
            for (pc, instr) in func.code.iter().enumerate() {
                let _ = writeln!(out, "  {pc:04}: {instr:?}");
            }
        }
        out
    }
}
