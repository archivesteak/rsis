//! Pure-Rust typed stack VM bytecode ISA ([`VmModule`], [`VmInstr`], [`HostOp`]).
//!
//! Zero `serde` / `thiserror` dependency under `stub-core`. Supports both deterministic binary
//! encoding/decoding via [`CursorWriter`]/[`CursorReader`] with strict decode safety caps and
//! human-readable disassembly.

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

// Bitwise sub-opcodes for `VmInstr::BitOp`.
pub const BIT_AND: u8 = 0;
pub const BIT_OR: u8 = 1;
pub const BIT_XOR: u8 = 2;
pub const BIT_NOT: u8 = 3;
pub const BIT_SHL: u8 = 4;
pub const BIT_SAR: u8 = 5;
pub const BIT_SHR: u8 = 6;
pub const BIT_OP_MAX: u8 = BIT_SHR;

// Comparison sub-opcodes for `VmInstr::Cmp`.
pub const CMP_EQ: u8 = 0;
pub const CMP_NE: u8 = 1;
pub const CMP_LT: u8 = 2;
pub const CMP_LE: u8 = 3;
pub const CMP_GT: u8 = 4;
pub const CMP_GE: u8 = 5;
pub const CMP_ULT: u8 = 6;
pub const CMP_ULE: u8 = 7;
pub const CMP_UGT: u8 = 8;
pub const CMP_UGE: u8 = 9;
pub const CMP_STREQ_CI: u8 = 10;
pub const CMP_STRNE_CI: u8 = 11;
pub const CMP_STREQ: u8 = 12;
pub const CMP_STRNE: u8 = 13;
pub const CMP_OP_MAX: u8 = CMP_STRNE;

// String sub-opcodes for `VmInstr::StrOp`.
pub const STR_LEN: u8 = 0;
pub const STR_SLICE: u8 = 1;
pub const STR_FMT32: u8 = 2;
pub const STR_FMT64: u8 = 3;
pub const STR_LOWER: u8 = 4;
pub const STR_UPPER: u8 = 5;
pub const STR_TRIM: u8 = 6;
pub const STR_CONTAINS: u8 = 7;
pub const STR_STARTS_WITH: u8 = 8;
pub const STR_ENDS_WITH: u8 = 9;
pub const STR_REPLACE: u8 = 10;
pub const STR_SPLIT: u8 = 11;
pub const STR_INDEX_OF: u8 = 12;
pub const STR_OP_MAX: u8 = STR_INDEX_OF;

// Collection sub-opcodes for `VmInstr::ListOp`.
pub const LIST_LEN: u8 = 0;
pub const LIST_PUSH: u8 = 1;
pub const LIST_POP: u8 = 2;
pub const LIST_JOIN: u8 = 3;
pub const LIST_CONTAINS: u8 = 4;
pub const MAP_KEYS: u8 = 5;
pub const MAP_HAS: u8 = 6;
pub const MAP_DELETE: u8 = 7;
pub const LIST_OP_MAX: u8 = MAP_DELETE;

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

/// Host runtime operations invoked via [`VmInstr::HostCall`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum HostOp {
    // Lifecycle / flags / UI strings (0x00..=0x0F)
    Abort,
    Quit,
    Reboot,
    Sleep,
    GetFlag,
    SetFlag,
    TestAndMaskFlag,
    ResolveKnownFolder,
    ResolveKnownFolderByGuid,
    ResolveLangStr,
    ResolveUiStr,
    WriteUninstaller,
    WriteUninstallRegistry,
    ReceiptRecord,
    WriteInstallReceipt,
    UpgradePrevious,

    // Filesystem / assets (0x10..=0x29)
    ExtractAsset,
    CreateDir,
    DeleteFile,
    RmDir,
    Rename,
    CopyFiles,
    FileExists,
    DirExists,
    GetFileTime,
    SetFileAttributes,
    GetFileSize,
    GetFullPathName,
    SearchPath,
    GetTempFileName,
    GetDllVersion,
    FileOpen,
    FileClose,
    FileRead,
    FileWrite,
    FileSeek,
    FindFirst,
    FindNext,
    FindClose,
    ReadTextFile,
    WriteTextFile,
    ReadDir,

    // Registry / Env / INI (0x30..=0x38)
    RegRead,
    RegWrite,
    RegDelete,
    RegEnum,
    GetEnv,
    ExpandEnv,
    EnvSetPath,
    IniRead,
    IniWrite,

    // Process / OS / Shell (0x40..=0x4B)
    Exec,
    ShellExec,
    CreateShortcut,
    ProcessCheck,
    ProcessKill,
    GetOsVersion,
    GetWinVer,
    IsAdmin,
    IsWow64,
    DllRegister,
    Int64Op,
    VerifySignature,

    // Win32 UI & Classic/MUI2 Parity (0x50..=0x6E)
    DetailPrint,
    MessageBox,
    SetDetailsView,
    BringToFront,
    LockWindow,
    FindWindow,
    SendMessage,
    IsWindow,
    GetDlgItem,
    ShowWindow,
    EnableControl,
    SetControlText,
    GetControlText,
    SetBrandingText,
    SetWindowTitle,
    SetCtlColors,
    LoadAndSetImage,
    CreateFont,
    SectionProp,
    InstTypeProp,
    UiCreatePage,
    UiGetControl,
    UiSetControl,
    UiSetNextEnabled,
    UiSetHeader,
    UiControlState,
    UiWizardButton,
    UiCanvas,
    UiSetTheme,
    UiSendMessage,
    UiRunAsync,

    // Built-in native plugin operations (0x70..=0x74; carries 1-byte sub-opcode where applicable)
    NsDialogs(NsDialogOp),
    StartMenu(StartMenuOp),
    LangDllDialog,
    UserInfo(UserInfoOp),
    SystemIntrinsic(SystemIntrinsicOp),
}

impl HostOp {
    /// Encode `HostOp` into `w` (1-byte primary tag + optional 1-byte sub-op).
    pub fn write_to(self, w: &mut CursorWriter) {
        match self {
            // Lifecycle / flags / UI strings
            Self::Abort => w.write_u8(0x00),
            Self::Quit => w.write_u8(0x01),
            Self::Reboot => w.write_u8(0x02),
            Self::Sleep => w.write_u8(0x03),
            Self::GetFlag => w.write_u8(0x04),
            Self::SetFlag => w.write_u8(0x05),
            Self::TestAndMaskFlag => w.write_u8(0x06),
            Self::ResolveKnownFolder => w.write_u8(0x07),
            Self::ResolveKnownFolderByGuid => w.write_u8(0x08),
            Self::ResolveLangStr => w.write_u8(0x09),
            Self::ResolveUiStr => w.write_u8(0x0A),
            Self::WriteUninstaller => w.write_u8(0x0B),
            Self::WriteUninstallRegistry => w.write_u8(0x0C),
            Self::ReceiptRecord => w.write_u8(0x0D),
            Self::WriteInstallReceipt => w.write_u8(0x0E),
            Self::UpgradePrevious => w.write_u8(0x0F),

            // Filesystem / assets
            Self::ExtractAsset => w.write_u8(0x10),
            Self::CreateDir => w.write_u8(0x11),
            Self::DeleteFile => w.write_u8(0x12),
            Self::RmDir => w.write_u8(0x13),
            Self::Rename => w.write_u8(0x14),
            Self::CopyFiles => w.write_u8(0x15),
            Self::FileExists => w.write_u8(0x16),
            Self::DirExists => w.write_u8(0x17),
            Self::GetFileTime => w.write_u8(0x18),
            Self::SetFileAttributes => w.write_u8(0x19),
            Self::GetFileSize => w.write_u8(0x1A),
            Self::GetFullPathName => w.write_u8(0x1B),
            Self::SearchPath => w.write_u8(0x1C),
            Self::GetTempFileName => w.write_u8(0x1D),
            Self::GetDllVersion => w.write_u8(0x1E),
            Self::FileOpen => w.write_u8(0x1F),
            Self::FileClose => w.write_u8(0x20),
            Self::FileRead => w.write_u8(0x21),
            Self::FileWrite => w.write_u8(0x22),
            Self::FileSeek => w.write_u8(0x23),
            Self::FindFirst => w.write_u8(0x24),
            Self::FindNext => w.write_u8(0x25),
            Self::FindClose => w.write_u8(0x26),
            Self::ReadTextFile => w.write_u8(0x27),
            Self::WriteTextFile => w.write_u8(0x28),
            Self::ReadDir => w.write_u8(0x29),

            // Registry / Env / INI
            Self::RegRead => w.write_u8(0x30),
            Self::RegWrite => w.write_u8(0x31),
            Self::RegDelete => w.write_u8(0x32),
            Self::RegEnum => w.write_u8(0x33),
            Self::GetEnv => w.write_u8(0x34),
            Self::ExpandEnv => w.write_u8(0x35),
            Self::EnvSetPath => w.write_u8(0x36),
            Self::IniRead => w.write_u8(0x37),
            Self::IniWrite => w.write_u8(0x38),

            // Process / OS / Shell
            Self::Exec => w.write_u8(0x40),
            Self::ShellExec => w.write_u8(0x41),
            Self::CreateShortcut => w.write_u8(0x42),
            Self::ProcessCheck => w.write_u8(0x43),
            Self::ProcessKill => w.write_u8(0x44),
            Self::GetOsVersion => w.write_u8(0x45),
            Self::GetWinVer => w.write_u8(0x46),
            Self::IsAdmin => w.write_u8(0x47),
            Self::IsWow64 => w.write_u8(0x48),
            Self::DllRegister => w.write_u8(0x49),
            Self::Int64Op => w.write_u8(0x4A),
            Self::VerifySignature => w.write_u8(0x4B),

            // Win32 UI & Classic/MUI2 Parity
            Self::DetailPrint => w.write_u8(0x50),
            Self::MessageBox => w.write_u8(0x51),
            Self::SetDetailsView => w.write_u8(0x52),
            Self::BringToFront => w.write_u8(0x53),
            Self::LockWindow => w.write_u8(0x54),
            Self::FindWindow => w.write_u8(0x55),
            Self::SendMessage => w.write_u8(0x56),
            Self::IsWindow => w.write_u8(0x57),
            Self::GetDlgItem => w.write_u8(0x58),
            Self::ShowWindow => w.write_u8(0x59),
            Self::EnableControl => w.write_u8(0x5A),
            Self::SetControlText => w.write_u8(0x5B),
            Self::GetControlText => w.write_u8(0x5C),
            Self::SetBrandingText => w.write_u8(0x5D),
            Self::SetWindowTitle => w.write_u8(0x5E),
            Self::SetCtlColors => w.write_u8(0x5F),
            Self::LoadAndSetImage => w.write_u8(0x60),
            Self::CreateFont => w.write_u8(0x61),
            Self::SectionProp => w.write_u8(0x62),
            Self::InstTypeProp => w.write_u8(0x63),
            Self::UiCreatePage => w.write_u8(0x64),
            Self::UiGetControl => w.write_u8(0x65),
            Self::UiSetControl => w.write_u8(0x66),
            Self::UiSetNextEnabled => w.write_u8(0x67),
            Self::UiSetHeader => w.write_u8(0x68),
            Self::UiControlState => w.write_u8(0x69),
            Self::UiWizardButton => w.write_u8(0x6A),
            Self::UiCanvas => w.write_u8(0x6B),
            Self::UiSetTheme => w.write_u8(0x6C),
            Self::UiSendMessage => w.write_u8(0x6D),
            Self::UiRunAsync => w.write_u8(0x6E),

            // Built-in native plugin operations
            Self::NsDialogs(op) => {
                w.write_u8(0x70);
                w.write_u8(op.to_u8());
            }
            Self::StartMenu(op) => {
                w.write_u8(0x71);
                w.write_u8(op.to_u8());
            }
            Self::LangDllDialog => w.write_u8(0x72),
            Self::UserInfo(op) => {
                w.write_u8(0x73);
                w.write_u8(op.to_u8());
            }
            Self::SystemIntrinsic(op) => {
                w.write_u8(0x74);
                w.write_u8(op.to_u8());
            }
        }
    }

    /// Decode `HostOp` from `r`.
    pub fn read_from(r: &mut CursorReader<'_>) -> Result<Self, ContainerError> {
        let tag = r.read_u8()?;
        match tag {
            0x00 => Ok(Self::Abort),
            0x01 => Ok(Self::Quit),
            0x02 => Ok(Self::Reboot),
            0x03 => Ok(Self::Sleep),
            0x04 => Ok(Self::GetFlag),
            0x05 => Ok(Self::SetFlag),
            0x06 => Ok(Self::TestAndMaskFlag),
            0x07 => Ok(Self::ResolveKnownFolder),
            0x08 => Ok(Self::ResolveKnownFolderByGuid),
            0x09 => Ok(Self::ResolveLangStr),
            0x0A => Ok(Self::ResolveUiStr),
            0x0B => Ok(Self::WriteUninstaller),
            0x0C => Ok(Self::WriteUninstallRegistry),
            0x0D => Ok(Self::ReceiptRecord),
            0x0E => Ok(Self::WriteInstallReceipt),
            0x0F => Ok(Self::UpgradePrevious),

            0x10 => Ok(Self::ExtractAsset),
            0x11 => Ok(Self::CreateDir),
            0x12 => Ok(Self::DeleteFile),
            0x13 => Ok(Self::RmDir),
            0x14 => Ok(Self::Rename),
            0x15 => Ok(Self::CopyFiles),
            0x16 => Ok(Self::FileExists),
            0x17 => Ok(Self::DirExists),
            0x18 => Ok(Self::GetFileTime),
            0x19 => Ok(Self::SetFileAttributes),
            0x1A => Ok(Self::GetFileSize),
            0x1B => Ok(Self::GetFullPathName),
            0x1C => Ok(Self::SearchPath),
            0x1D => Ok(Self::GetTempFileName),
            0x1E => Ok(Self::GetDllVersion),
            0x1F => Ok(Self::FileOpen),
            0x20 => Ok(Self::FileClose),
            0x21 => Ok(Self::FileRead),
            0x22 => Ok(Self::FileWrite),
            0x23 => Ok(Self::FileSeek),
            0x24 => Ok(Self::FindFirst),
            0x25 => Ok(Self::FindNext),
            0x26 => Ok(Self::FindClose),
            0x27 => Ok(Self::ReadTextFile),
            0x28 => Ok(Self::WriteTextFile),
            0x29 => Ok(Self::ReadDir),

            0x30 => Ok(Self::RegRead),
            0x31 => Ok(Self::RegWrite),
            0x32 => Ok(Self::RegDelete),
            0x33 => Ok(Self::RegEnum),
            0x34 => Ok(Self::GetEnv),
            0x35 => Ok(Self::ExpandEnv),
            0x36 => Ok(Self::EnvSetPath),
            0x37 => Ok(Self::IniRead),
            0x38 => Ok(Self::IniWrite),

            0x40 => Ok(Self::Exec),
            0x41 => Ok(Self::ShellExec),
            0x42 => Ok(Self::CreateShortcut),
            0x43 => Ok(Self::ProcessCheck),
            0x44 => Ok(Self::ProcessKill),
            0x45 => Ok(Self::GetOsVersion),
            0x46 => Ok(Self::GetWinVer),
            0x47 => Ok(Self::IsAdmin),
            0x48 => Ok(Self::IsWow64),
            0x49 => Ok(Self::DllRegister),
            0x4A => Ok(Self::Int64Op),
            0x4B => Ok(Self::VerifySignature),

            0x50 => Ok(Self::DetailPrint),
            0x51 => Ok(Self::MessageBox),
            0x52 => Ok(Self::SetDetailsView),
            0x53 => Ok(Self::BringToFront),
            0x54 => Ok(Self::LockWindow),
            0x55 => Ok(Self::FindWindow),
            0x56 => Ok(Self::SendMessage),
            0x57 => Ok(Self::IsWindow),
            0x58 => Ok(Self::GetDlgItem),
            0x59 => Ok(Self::ShowWindow),
            0x5A => Ok(Self::EnableControl),
            0x5B => Ok(Self::SetControlText),
            0x5C => Ok(Self::GetControlText),
            0x5D => Ok(Self::SetBrandingText),
            0x5E => Ok(Self::SetWindowTitle),
            0x5F => Ok(Self::SetCtlColors),
            0x60 => Ok(Self::LoadAndSetImage),
            0x61 => Ok(Self::CreateFont),
            0x62 => Ok(Self::SectionProp),
            0x63 => Ok(Self::InstTypeProp),
            0x64 => Ok(Self::UiCreatePage),
            0x65 => Ok(Self::UiGetControl),
            0x66 => Ok(Self::UiSetControl),
            0x67 => Ok(Self::UiSetNextEnabled),
            0x68 => Ok(Self::UiSetHeader),
            0x69 => Ok(Self::UiControlState),
            0x6A => Ok(Self::UiWizardButton),
            0x6B => Ok(Self::UiCanvas),
            0x6C => Ok(Self::UiSetTheme),
            0x6D => Ok(Self::UiSendMessage),
            0x6E => Ok(Self::UiRunAsync),

            0x70 => {
                let sub = r.read_u8()?;
                let op = NsDialogOp::from_u8(sub).ok_or(ContainerError::InvalidEnum {
                    kind: "NsDialogOp",
                    value: sub as u32,
                })?;
                Ok(Self::NsDialogs(op))
            }
            0x71 => {
                let sub = r.read_u8()?;
                let op = StartMenuOp::from_u8(sub).ok_or(ContainerError::InvalidEnum {
                    kind: "StartMenuOp",
                    value: sub as u32,
                })?;
                Ok(Self::StartMenu(op))
            }
            0x72 => Ok(Self::LangDllDialog),
            0x73 => {
                let sub = r.read_u8()?;
                let op = UserInfoOp::from_u8(sub).ok_or(ContainerError::InvalidEnum {
                    kind: "UserInfoOp",
                    value: sub as u32,
                })?;
                Ok(Self::UserInfo(op))
            }
            0x74 => {
                let sub = r.read_u8()?;
                let op = SystemIntrinsicOp::from_u8(sub).ok_or(ContainerError::InvalidEnum {
                    kind: "SystemIntrinsicOp",
                    value: sub as u32,
                })?;
                Ok(Self::SystemIntrinsic(op))
            }
            other => Err(ContainerError::InvalidEnum {
                kind: "HostOp",
                value: other as u32,
            }),
        }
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
    PushBool(u8),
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
    BitOp(u8),
    Not,
    Cmp(u8),
    ToInt(IntWidth),
    ToStr,
    StrConcat(u16),
    StrOp(u8),
    NewList(u16),
    NewMap(u16),
    GetIndex,
    SetIndex,
    ListOp(u8),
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
                w.write_u8(u8::from(b != 0));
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
                w.write_u8(op);
            }
            Self::Not => w.write_u8(0x15),
            Self::Cmp(op) => {
                w.write_u8(0x16);
                w.write_u8(op);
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
                w.write_u8(op);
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
                w.write_u8(op);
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
                if b > 1 {
                    return Err(ContainerError::InvalidEnum {
                        kind: "PushBool",
                        value: b as u32,
                    });
                }
                Ok(Self::PushBool(b))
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
                let op = r.read_u8()?;
                if op > BIT_OP_MAX {
                    return Err(ContainerError::InvalidEnum {
                        kind: "BitOp",
                        value: op as u32,
                    });
                }
                Ok(Self::BitOp(op))
            }
            0x15 => Ok(Self::Not),
            0x16 => {
                let op = r.read_u8()?;
                if op > CMP_OP_MAX {
                    return Err(ContainerError::InvalidEnum {
                        kind: "CmpOp",
                        value: op as u32,
                    });
                }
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
                let op = r.read_u8()?;
                if op > STR_OP_MAX {
                    return Err(ContainerError::InvalidEnum {
                        kind: "StrOp",
                        value: op as u32,
                    });
                }
                Ok(Self::StrOp(op))
            }
            0x1B => Ok(Self::NewList(r.read_u16()?)),
            0x1C => Ok(Self::NewMap(r.read_u16()?)),
            0x1D => Ok(Self::GetIndex),
            0x1E => Ok(Self::SetIndex),
            0x1F => {
                let op = r.read_u8()?;
                if op > LIST_OP_MAX {
                    return Err(ContainerError::InvalidEnum {
                        kind: "ListOp",
                        value: op as u32,
                    });
                }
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

    /// Encode this `VmModule` into standalone bytes (with `RSISVM\x01\0` magic header).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = CursorWriter::new();
        w.write_bytes(&VM_MODULE_MAGIC);
        self.write_body(&mut w);
        w.into_vec()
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
        Ok(module)
    }

    /// Write the `VmModule` body directly into an existing [`CursorWriter`].
    pub(crate) fn write_body(&self, w: &mut CursorWriter) {
        w.write_u32(self.const_pool.len() as u32);
        for val in &self.const_pool {
            match val {
                ConstValue::Int(i) => {
                    w.write_u8(0);
                    w.write_i64(*i);
                }
                ConstValue::Str(s) => {
                    w.write_u8(1);
                    w.write_str(s);
                }
            }
        }

        w.write_u32(self.code_targets.len() as u32);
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

        w.write_u32(self.functions.len() as u32);
        for func in &self.functions {
            w.write_str(&func.name);
            w.write_u8(func.param_count);
            w.write_u16(func.local_count);
            w.write_u8(func.flags);
            w.write_u32(func.code.len() as u32);
            for instr in &func.code {
                instr.write_to(w);
            }
        }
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
