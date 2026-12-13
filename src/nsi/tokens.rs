//! Complete NSIS v3.12 command token table, parameter bounds, and placement flags.
//!
//! Faithfully mirrors `ref/nsis/Source/tokens.h` and `ref/nsis/Source/tokens.cpp`.

use std::sync::OnceLock;

use indexmap::IndexMap;

use crate::nsi::ascii_ci::{AsciiCiRef, AsciiCiStatic};

/// Bitmask describing where a command token is valid in an NSIS script (`TP_*` in `tokens.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Placement(pub u8);

impl Placement {
    /// Valid inside a `Section` body (`TP_SEC`).
    pub const SEC: Self = Self(1);
    /// Valid inside a `Function` body (`TP_FUNC`).
    pub const FUNC: Self = Self(2);
    /// Valid inside any code block (`TP_SEC | TP_FUNC`).
    pub const CODE: Self = Self(Self::SEC.0 | Self::FUNC.0);
    /// Valid at global (top-level) scope (`TP_GLOBAL`).
    pub const GLOBAL: Self = Self(4);
    /// Valid inside a `PageEx ... PageExEnd` block (`TP_PAGEEX`).
    pub const PAGEEX: Self = Self(8);
    /// Valid at global scope or inside `PageEx` (`TP_GLOBAL | TP_PAGEEX`).
    pub const PG: Self = Self(Self::GLOBAL.0 | Self::PAGEEX.0);
    /// Valid anywhere (`TP_CODE | TP_PG`).
    pub const ALL: Self = Self(Self::CODE.0 | Self::PG.0);

    /// Returns `true` if `self` allows execution in the current placement `place`.
    #[inline]
    pub const fn allows(self, place: Self) -> bool {
        (self.0 & place.0) != 0
    }

    /// Returns a human-readable error message matching `CEXEBuild::IsTokenPlacedRight`.
    pub fn mismatch_message(self, current: Self, command: &str) -> String {
        if current == Self::SEC {
            return format!("command {command} not valid in Section");
        }
        if current == Self::FUNC {
            return format!("command {command} not valid in Function");
        }
        if current == Self::PAGEEX {
            return format!("command {command} not valid in PageEx");
        }
        let mut places = Vec::new();
        if (self.0 & Self::SEC.0) != 0 {
            places.push("Section");
        }
        if (self.0 & Self::FUNC.0) != 0 {
            places.push("Function");
        }
        if (self.0 & Self::PAGEEX.0) != 0 {
            places.push("PageEx");
        }
        if places.is_empty() {
            format!("command {command} not valid in current scope")
        } else {
            let joined = match places.len() {
                1 => places[0].to_string(),
                2 => format!("{} or {}", places[0], places[1]),
                _ => format!("{}, {} or {}", places[0], places[1], places[2]),
            };
            format!("command {command} not valid outside {joined}")
        }
    }
}

/// Every NSIS v3.12 command token (`TOK_*` in `ref/nsis/Source/tokens.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenId {
    // Installer attributes & global directives
    Name,
    Caption,
    SubCaption,
    OutFile,
    InstDir,
    InstallDirRegKey,
    Icon,
    UninstIcon,
    CheckBitmap,
    ChangeUi,
    AddBrandingImage,
    BrandingText,
    BgGradient,
    BgFont,
    InstColors,
    LicenseBkColor,
    LicenseText,
    LicenseData,
    LicenseForceSelection,
    CompText,
    DirText,
    DirShow,
    DirVar,
    DirVerify,
    UninstText,
    UninstCaption,
    UninstSubCaption,
    MiscButtonText,
    DetailsButtonText,
    UninstButtonText,
    InstButtonText,
    SpaceTexts,
    CompletedText,
    FileErrorText,
    AutoClose,
    ShowDetails,
    ShowDetailsUninst,
    SilentInst,
    SilentUninst,
    RootDirInst,
    CrcCheck,
    WindowIcon,
    XpStyle,
    SetFont,
    InstProgressFlags,
    InstType,
    AllowSkipFiles,
    SetDateSave,
    SetOverwrite,
    SetCompress,
    SetCompressor,
    SetCompressorDictSize,
    SetCompressionLevel,
    DbOptimize,
    FileBufSize,
    SetPluginUnload,
    LoadNlf,
    LangString,
    LangStringUp,
    LicenseLangString,
    Target,
    TargetCpu,
    TargetUnicode,
    UninstExeName,
    PeAddResource,
    PeRemoveResource,
    PeDllCharacteristics,
    PeSubsysVer,
    ReqExecLevel,
    ManifestAppendCustomString,
    ManifestDpiAware,
    ManifestDpiAwareness,
    ManifestLpAware,
    ManifestSupportedOs,
    ManifestMaxVersionTested,
    ManifestDisableWindowFiltering,
    ManifestGdiScaling,
    ViAddKey,
    ViSetProductVersion,
    ViSetFileVersion,
    DefVar,

    // Structure: Pages, Sections, Functions
    Page,
    UninstPage,
    PageEx,
    PageExEnd,
    PageCallbacks,
    Section,
    SectionEnd,
    SectionIn,
    SectionInstType,
    AddSize,
    SectionGroup,
    SectionGroupEnd,
    SubSection,
    SubSectionEnd,
    Function,
    FunctionEnd,

    // Code instructions
    Abort,
    BringToFront,
    Call,
    CallInstDll,
    ClearErrors,
    CopyFiles,
    CreateDir,
    CreateFont,
    CreateShortcut,
    Delete,
    DeleteIniSec,
    DeleteIniStr,
    DeleteRegKey,
    DeleteRegValue,
    DetailPrint,
    EnableWindow,
    EnumRegKey,
    EnumRegVal,
    Exch,
    Exec,
    ExecWait,
    ExecShell,
    ExecShellWait,
    ExpandEnvStrs,
    File,
    FileClose,
    FileOpen,
    FileRead,
    FileReadByte,
    FileReadUtf16Le,
    FileReadWord,
    FileSeek,
    FileWrite,
    FileWriteByte,
    FileWriteUtf16Le,
    FileWriteWord,
    FindClose,
    FindFirst,
    FindNext,
    FindWindow,
    FlushIni,
    GetCurInstType,
    GetCurrentAddr,
    GetDlgItem,
    GetDllVersion,
    GetDllVersionLocal,
    GetErrorLevel,
    GetFileTime,
    GetFileTimeLocal,
    GetFullPathName,
    GetFunctionAddr,
    GetInstDirError,
    GetKnownFolderPath,
    GetLabelAddr,
    GetRegView,
    GetShellVarContext,
    GetTempFileName,
    GetWinVer,
    Goto,
    HideWindow,
    IfAbort,
    IfAltRegView,
    IfErrors,
    IfFileExists,
    IfRebootFlag,
    IfRtlLang,
    IfShellVarContextAll,
    IfSilent,
    InitPluginsDir,
    InstTypeGetText,
    InstTypeSetText,
    Int64Cmp,
    Int64CmpU,
    Int64Fmt,
    IntCmp,
    IntCmpU,
    IntFmt,
    IntOp,
    IntPtrCmp,
    IntPtrCmpU,
    IntPtrOp,
    IsWindow,
    LoadAndSetImage,
    LockWindow,
    LogSet,
    LogText,
    MessageBox,
    Nop,
    Pop,
    Push,
    Quit,
    ReadEnvStr,
    ReadIniStr,
    ReadMemory,
    ReadRegDword,
    ReadRegStr,
    Reboot,
    RegDll,
    Rename,
    ReserveFile,
    Ret,
    RmDir,
    SearchPath,
    SectionGetFlags,
    SectionGetInstTypes,
    SectionGetSize,
    SectionGetText,
    SectionSetFlags,
    SectionSetInstTypes,
    SectionSetSize,
    SectionSetText,
    SendMessage,
    SetAutoClose,
    SetBrandingImage,
    SetCtlColors,
    SetCurInstType,
    SetDetailsPrint,
    SetDetailsView,
    SetErrorLevel,
    SetErrors,
    SetFileAttributes,
    SetOutPath,
    SetRebootFlag,
    SetRegView,
    SetShellVarContext,
    SetSilent,
    ShowWindow,
    Sleep,
    StrCmp,
    StrCmpS,
    StrCpy,
    StrLen,
    UnRegDll,
    UnsafeStrCpy,
    WriteIniStr,
    WriteRegBin,
    WriteRegDword,
    WriteRegExpandStr,
    WriteRegMultiSz,
    WriteRegNone,
    WriteRegStr,
    WriteUninstaller,

    // Preprocessor directives (`!` commands)
    PAddIncludeDir,
    PAddPluginDir,
    PAppendFile,
    PAppendMemFile,
    PAssert,
    PCd,
    PDefine,
    PDelFile,
    PEcho,
    PElse,
    PEndIf,
    PError,
    PExecute,
    PFinalize,
    PGetDllVersion,
    PGetTlbVersion,
    PIf,
    PIfDef,
    PIfMacroDef,
    PIfMacroNDef,
    PIfNDef,
    PInclude,
    PInsertMacro,
    PMacro,
    PMacroEnd,
    PMacroUndef,
    PMakeNsis,
    PPackExeHeader,
    PPragma,
    PSearchParse,
    PSearchReplace,
    PSystemExec,
    PTempFile,
    PUndef,
    PUninstFinalize,
    PVerbose,
    PWarning,
}

/// Metadata entry for a single NSIS command token (matching `tokenType` in `tokens.cpp`).
#[derive(Debug, Clone, Copy)]
pub struct TokenSpec {
    pub id: TokenId,
    pub name: &'static str,
    /// Minimum required parameter count (excluding the command name itself).
    pub min_params: usize,
    /// Optional parameter count (`None` means unlimited, corresponding to `-1` in `tokens.cpp`).
    pub opt_params: Option<usize>,
    pub placement: Placement,
}

impl TokenSpec {
    /// Returns `true` if `arg_count` (excluding command name) is within `[min_params, max]`.
    #[inline]
    pub const fn accepts_arg_count(&self, arg_count: usize) -> bool {
        if arg_count < self.min_params {
            return false;
        }
        match self.opt_params {
            Some(opt) => arg_count <= self.min_params + opt,
            None => true,
        }
    }

    /// Format expected argument count for diagnostics.
    pub fn expected_args_desc(&self) -> String {
        match self.opt_params {
            Some(0) => format!("{}", self.min_params),
            Some(opt) => format!("{}..={}", self.min_params, self.min_params + opt),
            None => format!(">= {}", self.min_params),
        }
    }
}

const fn spec(
    id: TokenId,
    name: &'static str,
    min_params: usize,
    opt_params: i32,
    placement: Placement,
) -> TokenSpec {
    TokenSpec {
        id,
        name,
        min_params,
        opt_params: if opt_params < 0 {
            None
        } else {
            Some(opt_params as usize)
        },
        placement,
    }
}

/// Complete NSIS v3.12 token table matching `tokenlist[]` in `ref/nsis/Source/tokens.cpp`.
pub const TOKEN_TABLE: &[TokenSpec] = &[
    spec(TokenId::Abort, "Abort", 0, 1, Placement::CODE),
    spec(TokenId::AddBrandingImage, "AddBrandingImage", 2, 1, Placement::GLOBAL),
    spec(TokenId::AddSize, "AddSize", 1, 0, Placement::SEC),
    spec(TokenId::AutoClose, "AutoCloseWindow", 1, 0, Placement::GLOBAL),
    spec(TokenId::BgFont, "BGFont", 0, 6, Placement::GLOBAL),
    spec(TokenId::BgGradient, "BGGradient", 0, 3, Placement::GLOBAL),
    spec(TokenId::BrandingText, "BrandingText", 1, 1, Placement::GLOBAL),
    spec(TokenId::BringToFront, "BringToFront", 0, 0, Placement::CODE),
    spec(TokenId::Call, "Call", 1, 0, Placement::CODE),
    spec(TokenId::CallInstDll, "CallInstDLL", 2, 1, Placement::CODE),
    spec(TokenId::Caption, "Caption", 1, 0, Placement::PG),
    spec(TokenId::ChangeUi, "ChangeUI", 2, 0, Placement::GLOBAL),
    spec(TokenId::ClearErrors, "ClearErrors", 0, 0, Placement::CODE),
    spec(TokenId::CompText, "ComponentText", 0, 3, Placement::PG),
    spec(TokenId::GetDllVersion, "GetDLLVersion", 3, 1, Placement::CODE),
    spec(TokenId::GetDllVersionLocal, "GetDLLVersionLocal", 3, 1, Placement::CODE),
    spec(TokenId::GetFileTime, "GetFileTime", 3, 0, Placement::CODE),
    spec(TokenId::GetFileTimeLocal, "GetFileTimeLocal", 3, 0, Placement::CODE),
    spec(TokenId::CopyFiles, "CopyFiles", 2, 3, Placement::CODE),
    spec(TokenId::CrcCheck, "CRCCheck", 1, 0, Placement::GLOBAL),
    spec(TokenId::CreateDir, "CreateDirectory", 1, 0, Placement::CODE),
    spec(TokenId::CreateFont, "CreateFont", 2, 5, Placement::CODE),
    spec(TokenId::CreateShortcut, "CreateShortcut", 2, 7, Placement::CODE),
    spec(TokenId::DbOptimize, "SetDatablockOptimize", 1, 0, Placement::ALL),
    spec(TokenId::DeleteIniSec, "DeleteINISec", 2, 0, Placement::CODE),
    spec(TokenId::DeleteIniStr, "DeleteINIStr", 3, 0, Placement::CODE),
    spec(TokenId::DeleteRegKey, "DeleteRegKey", 2, -1, Placement::CODE),
    spec(TokenId::DeleteRegValue, "DeleteRegValue", 3, 0, Placement::CODE),
    spec(TokenId::Delete, "Delete", 1, 1, Placement::CODE),
    spec(TokenId::DetailPrint, "DetailPrint", 1, 0, Placement::CODE),
    spec(TokenId::DirText, "DirText", 0, 4, Placement::PG),
    spec(TokenId::DirShow, "DirShow", 0, 0, Placement::ALL),
    spec(TokenId::DirVar, "DirVar", 1, 0, Placement::PAGEEX),
    spec(TokenId::DirVerify, "DirVerify", 1, 0, Placement::PAGEEX),
    spec(TokenId::GetInstDirError, "GetInstDirError", 1, 0, Placement::CODE),
    spec(TokenId::RootDirInst, "AllowRootDirInstall", 1, 0, Placement::GLOBAL),
    spec(TokenId::CheckBitmap, "CheckBitmap", 1, 0, Placement::GLOBAL),
    spec(TokenId::EnableWindow, "EnableWindow", 2, 0, Placement::CODE),
    spec(TokenId::EnumRegKey, "EnumRegKey", 4, 0, Placement::CODE),
    spec(TokenId::EnumRegVal, "EnumRegValue", 4, 0, Placement::CODE),
    spec(TokenId::Exch, "Exch", 0, 1, Placement::CODE),
    spec(TokenId::Exec, "Exec", 1, 0, Placement::CODE),
    spec(TokenId::ExecWait, "ExecWait", 1, 1, Placement::CODE),
    spec(TokenId::ExecShell, "ExecShell", 2, 11, Placement::CODE),
    spec(TokenId::ExecShellWait, "ExecShellWait", 2, 11, Placement::CODE),
    spec(TokenId::ExpandEnvStrs, "ExpandEnvStrings", 2, 0, Placement::CODE),
    spec(TokenId::FindWindow, "FindWindow", 2, 3, Placement::CODE),
    spec(TokenId::FindClose, "FindClose", 1, 0, Placement::CODE),
    spec(TokenId::FindFirst, "FindFirst", 3, 0, Placement::CODE),
    spec(TokenId::FindNext, "FindNext", 2, 0, Placement::CODE),
    spec(TokenId::File, "File", 1, -1, Placement::CODE),
    spec(TokenId::FileBufSize, "FileBufSize", 1, 0, Placement::ALL),
    spec(TokenId::FlushIni, "FlushINI", 1, 0, Placement::CODE),
    spec(TokenId::ReserveFile, "ReserveFile", 1, -1, Placement::ALL),
    spec(TokenId::FileClose, "FileClose", 1, 0, Placement::CODE),
    spec(TokenId::FileErrorText, "FileErrorText", 0, 2, Placement::GLOBAL),
    spec(TokenId::FileOpen, "FileOpen", 3, 0, Placement::CODE),
    spec(TokenId::FileRead, "FileRead", 2, 1, Placement::CODE),
    spec(TokenId::FileWrite, "FileWrite", 2, 0, Placement::CODE),
    spec(TokenId::FileReadByte, "FileReadByte", 2, 0, Placement::CODE),
    spec(TokenId::FileWriteByte, "FileWriteByte", 2, 0, Placement::CODE),
    spec(TokenId::FileReadUtf16Le, "FileReadUTF16LE", 2, 1, Placement::CODE),
    spec(TokenId::FileWriteUtf16Le, "FileWriteUTF16LE", 2, 1, Placement::CODE),
    spec(TokenId::FileReadWord, "FileReadWord", 2, 0, Placement::CODE),
    spec(TokenId::FileWriteWord, "FileWriteWord", 2, 0, Placement::CODE),
    spec(TokenId::FileSeek, "FileSeek", 2, 2, Placement::CODE),
    spec(TokenId::Function, "Function", 1, 0, Placement::GLOBAL),
    spec(TokenId::FunctionEnd, "FunctionEnd", 0, 0, Placement::FUNC),
    spec(TokenId::GetDlgItem, "GetDlgItem", 3, 0, Placement::CODE),
    spec(TokenId::GetFullPathName, "GetFullPathName", 2, 1, Placement::CODE),
    spec(TokenId::GetTempFileName, "GetTempFileName", 1, 1, Placement::CODE),
    spec(TokenId::GetKnownFolderPath, "GetKnownFolderPath", 2, 0, Placement::CODE),
    spec(TokenId::GetWinVer, "GetWinVer", 2, 0, Placement::CODE),
    spec(TokenId::ReadMemory, "ReadMemory", 3, 0, Placement::CODE),
    spec(TokenId::HideWindow, "HideWindow", 0, 0, Placement::CODE),
    spec(TokenId::Icon, "Icon", 1, 0, Placement::GLOBAL),
    spec(TokenId::IfAbort, "IfAbort", 1, 1, Placement::CODE),
    spec(TokenId::IfErrors, "IfErrors", 1, 1, Placement::CODE),
    spec(TokenId::IfFileExists, "IfFileExists", 2, 1, Placement::CODE),
    spec(TokenId::IfRebootFlag, "IfRebootFlag", 1, 1, Placement::CODE),
    spec(TokenId::IfSilent, "IfSilent", 1, 1, Placement::CODE),
    spec(TokenId::IfRtlLang, "IfRtlLanguage", 1, 1, Placement::CODE),
    spec(TokenId::InstallDirRegKey, "InstallDirRegKey", 3, 0, Placement::GLOBAL),
    spec(TokenId::InstColors, "InstallColors", 1, 1, Placement::GLOBAL),
    spec(TokenId::InstDir, "InstallDir", 1, 0, Placement::GLOBAL),
    spec(TokenId::InstProgressFlags, "InstProgressFlags", 0, -1, Placement::GLOBAL),
    spec(TokenId::InstType, "InstType", 1, 1, Placement::GLOBAL),
    spec(TokenId::IntOp, "IntOp", 3, 1, Placement::CODE),
    spec(TokenId::IntPtrOp, "IntPtrOp", 3, 1, Placement::CODE),
    spec(TokenId::IntCmp, "IntCmp", 3, 2, Placement::CODE),
    spec(TokenId::IntCmpU, "IntCmpU", 3, 2, Placement::CODE),
    spec(TokenId::Int64Cmp, "Int64Cmp", 3, 2, Placement::CODE),
    spec(TokenId::Int64CmpU, "Int64CmpU", 3, 2, Placement::CODE),
    spec(TokenId::IntPtrCmp, "IntPtrCmp", 3, 2, Placement::CODE),
    spec(TokenId::IntPtrCmpU, "IntPtrCmpU", 3, 2, Placement::CODE),
    spec(TokenId::IntFmt, "IntFmt", 3, 0, Placement::CODE),
    spec(TokenId::Int64Fmt, "Int64Fmt", 3, 0, Placement::CODE),
    spec(TokenId::IsWindow, "IsWindow", 2, 1, Placement::CODE),
    spec(TokenId::Goto, "Goto", 1, 0, Placement::CODE),
    spec(TokenId::LangString, "LangString", 3, 0, Placement::GLOBAL),
    spec(TokenId::LangStringUp, "LangStringUP", 0, 0, Placement::ALL),
    spec(TokenId::LicenseData, "LicenseData", 1, 0, Placement::PG),
    spec(TokenId::LicenseForceSelection, "LicenseForceSelection", 1, 2, Placement::PG),
    spec(TokenId::LicenseLangString, "LicenseLangString", 3, 0, Placement::GLOBAL),
    spec(TokenId::LicenseText, "LicenseText", 1, 1, Placement::PG),
    spec(TokenId::LicenseBkColor, "LicenseBkColor", 1, 0, Placement::GLOBAL),
    spec(TokenId::LoadNlf, "LoadLanguageFile", 1, 0, Placement::GLOBAL),
    spec(TokenId::LogSet, "LogSet", 1, 0, Placement::CODE),
    spec(TokenId::LogText, "LogText", 1, 0, Placement::CODE),
    spec(TokenId::MessageBox, "MessageBox", 2, 6, Placement::CODE),
    spec(TokenId::Nop, "Nop", 0, 0, Placement::CODE),
    spec(TokenId::Name, "Name", 1, 1, Placement::GLOBAL),
    spec(TokenId::OutFile, "OutFile", 1, 0, Placement::GLOBAL),
    spec(TokenId::Page, "Page", 1, 4, Placement::GLOBAL),
    spec(TokenId::PageCallbacks, "PageCallbacks", 0, 3, Placement::PAGEEX),
    spec(TokenId::PageEx, "PageEx", 1, 0, Placement::GLOBAL),
    spec(TokenId::PageExEnd, "PageExEnd", 0, 0, Placement::PAGEEX),
    spec(TokenId::Pop, "Pop", 1, 0, Placement::CODE),
    spec(TokenId::Push, "Push", 1, 0, Placement::CODE),
    spec(TokenId::Quit, "Quit", 0, 0, Placement::CODE),
    spec(TokenId::ReadIniStr, "ReadINIStr", 4, 0, Placement::CODE),
    spec(TokenId::ReadRegDword, "ReadRegDWORD", 4, 0, Placement::CODE),
    spec(TokenId::ReadRegStr, "ReadRegStr", 4, 0, Placement::CODE),
    spec(TokenId::ReadEnvStr, "ReadEnvStr", 2, 0, Placement::CODE),
    spec(TokenId::Reboot, "Reboot", 0, 0, Placement::CODE),
    spec(TokenId::RegDll, "RegDLL", 1, 1, Placement::CODE),
    spec(TokenId::Rename, "Rename", 2, 1, Placement::CODE),
    spec(TokenId::Ret, "Return", 0, 0, Placement::CODE),
    spec(TokenId::RmDir, "RMDir", 1, 2, Placement::CODE),
    spec(TokenId::Section, "Section", 0, 3, Placement::GLOBAL),
    spec(TokenId::SectionEnd, "SectionEnd", 0, 0, Placement::SEC),
    spec(TokenId::SectionInstType, "SectionInstType", 1, -1, Placement::SEC),
    spec(TokenId::SectionIn, "SectionIn", 1, -1, Placement::SEC),
    spec(TokenId::SubSection, "SubSection", 1, 2, Placement::GLOBAL),
    spec(TokenId::SectionGroup, "SectionGroup", 1, 2, Placement::GLOBAL),
    spec(TokenId::SubSectionEnd, "SubSectionEnd", 0, 0, Placement::GLOBAL),
    spec(TokenId::SectionGroupEnd, "SectionGroupEnd", 0, 0, Placement::GLOBAL),
    spec(TokenId::SearchPath, "SearchPath", 2, 0, Placement::CODE),
    spec(TokenId::SectionSetFlags, "SectionSetFlags", 2, 0, Placement::CODE),
    spec(TokenId::SectionGetFlags, "SectionGetFlags", 2, 0, Placement::CODE),
    spec(TokenId::SectionSetInstTypes, "SectionSetInstTypes", 2, 0, Placement::CODE),
    spec(TokenId::SectionGetInstTypes, "SectionGetInstTypes", 2, 0, Placement::CODE),
    spec(TokenId::SectionGetText, "SectionGetText", 2, 0, Placement::CODE),
    spec(TokenId::SectionSetText, "SectionSetText", 2, 0, Placement::CODE),
    spec(TokenId::SectionGetSize, "SectionGetSize", 2, 0, Placement::CODE),
    spec(TokenId::SectionSetSize, "SectionSetSize", 2, 0, Placement::CODE),
    spec(TokenId::GetCurInstType, "GetCurInstType", 1, 0, Placement::CODE),
    spec(TokenId::SetCurInstType, "SetCurInstType", 1, 0, Placement::CODE),
    spec(TokenId::InstTypeSetText, "InstTypeSetText", 2, 0, Placement::CODE),
    spec(TokenId::InstTypeGetText, "InstTypeGetText", 2, 0, Placement::CODE),
    spec(TokenId::SendMessage, "SendMessage", 4, 2, Placement::CODE),
    spec(TokenId::SetAutoClose, "SetAutoClose", 1, 0, Placement::CODE),
    spec(TokenId::SetCtlColors, "SetCtlColors", 2, 2, Placement::CODE),
    spec(TokenId::SetBrandingImage, "SetBrandingImage", 1, 2, Placement::CODE),
    spec(TokenId::LoadAndSetImage, "LoadAndSetImage", 4, 6, Placement::CODE),
    spec(TokenId::SetCompress, "SetCompress", 1, 0, Placement::ALL),
    spec(TokenId::SetCompressor, "SetCompressor", 1, 2, Placement::GLOBAL),
    spec(TokenId::SetCompressorDictSize, "SetCompressorDictSize", 1, 0, Placement::ALL),
    spec(TokenId::SetCompressionLevel, "SetCompressionLevel", 1, 0, Placement::ALL),
    spec(TokenId::SetDateSave, "SetDateSave", 1, 0, Placement::ALL),
    spec(TokenId::SetDetailsView, "SetDetailsView", 1, 0, Placement::CODE),
    spec(TokenId::SetDetailsPrint, "SetDetailsPrint", 1, 0, Placement::CODE),
    spec(TokenId::SetErrors, "SetErrors", 0, 0, Placement::CODE),
    spec(TokenId::SetErrorLevel, "SetErrorLevel", 1, 0, Placement::CODE),
    spec(TokenId::GetErrorLevel, "GetErrorLevel", 1, 0, Placement::CODE),
    spec(TokenId::SetFileAttributes, "SetFileAttributes", 2, 0, Placement::CODE),
    spec(TokenId::SetFont, "SetFont", 2, 1, Placement::GLOBAL),
    spec(TokenId::SetOutPath, "SetOutPath", 1, 0, Placement::CODE),
    spec(TokenId::SetOverwrite, "SetOverwrite", 1, 0, Placement::ALL),
    spec(TokenId::SetPluginUnload, "SetPluginUnload", 1, 0, Placement::ALL),
    spec(TokenId::SetRebootFlag, "SetRebootFlag", 1, 0, Placement::CODE),
    spec(TokenId::GetRegView, "GetRegView", 1, 0, Placement::CODE),
    spec(TokenId::SetRegView, "SetRegView", 1, 0, Placement::CODE),
    spec(TokenId::IfAltRegView, "IfAltRegView", 1, 1, Placement::CODE),
    spec(TokenId::GetShellVarContext, "GetShellVarContext", 1, 0, Placement::CODE),
    spec(TokenId::SetShellVarContext, "SetShellVarContext", 1, 0, Placement::CODE),
    spec(TokenId::IfShellVarContextAll, "IfShellVarContextAll", 1, 1, Placement::CODE),
    spec(TokenId::SetSilent, "SetSilent", 1, 0, Placement::CODE),
    spec(TokenId::ShowDetails, "ShowInstDetails", 1, 0, Placement::GLOBAL),
    spec(TokenId::ShowDetailsUninst, "ShowUninstDetails", 1, 0, Placement::GLOBAL),
    spec(TokenId::ShowWindow, "ShowWindow", 2, 0, Placement::CODE),
    spec(TokenId::SilentInst, "SilentInstall", 1, 0, Placement::GLOBAL),
    spec(TokenId::SilentUninst, "SilentUnInstall", 1, 0, Placement::GLOBAL),
    spec(TokenId::Sleep, "Sleep", 1, 0, Placement::CODE),
    spec(TokenId::StrCmp, "StrCmp", 3, 1, Placement::CODE),
    spec(TokenId::StrCmpS, "StrCmpS", 3, 1, Placement::CODE),
    spec(TokenId::StrCpy, "StrCpy", 2, 2, Placement::CODE),
    spec(TokenId::UnsafeStrCpy, "UnsafeStrCpy", 2, 2, Placement::CODE),
    spec(TokenId::StrLen, "StrLen", 2, 0, Placement::CODE),
    spec(TokenId::SubCaption, "SubCaption", 2, 0, Placement::GLOBAL),
    spec(TokenId::Target, "Target", 1, 0, Placement::GLOBAL),
    spec(TokenId::TargetCpu, "CPU", 1, 0, Placement::GLOBAL),
    spec(TokenId::TargetUnicode, "Unicode", 1, 0, Placement::GLOBAL),
    spec(TokenId::UninstExeName, "UninstallExeName", 0, 0, Placement::ALL),
    spec(TokenId::UninstCaption, "UninstallCaption", 1, 0, Placement::GLOBAL),
    spec(TokenId::UninstIcon, "UninstallIcon", 1, 0, Placement::GLOBAL),
    spec(TokenId::UninstPage, "UninstPage", 1, 4, Placement::GLOBAL),
    spec(TokenId::UninstText, "UninstallText", 1, 1, Placement::PG),
    spec(TokenId::UninstSubCaption, "UninstallSubCaption", 2, 0, Placement::GLOBAL),
    spec(TokenId::UnRegDll, "UnRegDLL", 1, 0, Placement::CODE),
    spec(TokenId::WindowIcon, "WindowIcon", 1, 0, Placement::GLOBAL),
    spec(TokenId::WriteIniStr, "WriteINIStr", 4, 0, Placement::CODE),
    spec(TokenId::WriteRegBin, "WriteRegBin", 4, 0, Placement::CODE),
    spec(TokenId::WriteRegMultiSz, "WriteRegMultiStr", 5, 0, Placement::CODE),
    spec(TokenId::WriteRegDword, "WriteRegDWORD", 4, 0, Placement::CODE),
    spec(TokenId::WriteRegStr, "WriteRegStr", 4, 0, Placement::CODE),
    spec(TokenId::WriteRegExpandStr, "WriteRegExpandStr", 4, 0, Placement::CODE),
    spec(TokenId::WriteRegNone, "WriteRegNone", 3, 1, Placement::CODE),
    spec(TokenId::WriteUninstaller, "WriteUninstaller", 1, 0, Placement::CODE),
    spec(TokenId::PeAddResource, "PEAddResource", 3, 2, Placement::GLOBAL),
    spec(TokenId::PeRemoveResource, "PERemoveResource", 3, 1, Placement::GLOBAL),
    spec(TokenId::PeDllCharacteristics, "PEDllCharacteristics", 2, 0, Placement::GLOBAL),
    spec(TokenId::PeSubsysVer, "PESubsysVer", 1, 0, Placement::GLOBAL),
    spec(TokenId::XpStyle, "XPStyle", 1, 0, Placement::GLOBAL),
    spec(TokenId::ReqExecLevel, "RequestExecutionLevel", 1, 0, Placement::GLOBAL),
    spec(TokenId::ManifestAppendCustomString, "ManifestAppendCustomString", 2, 0, Placement::GLOBAL),
    spec(TokenId::ManifestDpiAware, "ManifestDPIAware", 1, 0, Placement::GLOBAL),
    spec(TokenId::ManifestDpiAwareness, "ManifestDPIAwareness", 1, 0, Placement::GLOBAL),
    spec(TokenId::ManifestLpAware, "ManifestLongPathAware", 1, 0, Placement::GLOBAL),
    spec(TokenId::ManifestSupportedOs, "ManifestSupportedOS", 1, -1, Placement::GLOBAL),
    spec(TokenId::ManifestMaxVersionTested, "ManifestMaxVersionTested", 1, 0, Placement::GLOBAL),
    spec(TokenId::ManifestDisableWindowFiltering, "ManifestDisableWindowFiltering", 1, 0, Placement::GLOBAL),
    spec(TokenId::ManifestGdiScaling, "ManifestGdiScaling", 1, 0, Placement::GLOBAL),

    // Preprocessor directives
    spec(TokenId::PPackExeHeader, "!packhdr", 2, 0, Placement::ALL),
    spec(TokenId::PFinalize, "!finalize", 1, 2, Placement::ALL),
    spec(TokenId::PUninstFinalize, "!uninstfinalize", 1, 2, Placement::ALL),
    spec(TokenId::PSystemExec, "!system", 1, 2, Placement::ALL),
    spec(TokenId::PExecute, "!execute", 1, 2, Placement::ALL),
    spec(TokenId::PMakeNsis, "!makensis", 1, 2, Placement::ALL),
    spec(TokenId::PAddIncludeDir, "!addincludedir", 1, 0, Placement::ALL),
    spec(TokenId::PInclude, "!include", 1, 2, Placement::ALL),
    spec(TokenId::PCd, "!cd", 1, 0, Placement::ALL),
    // Note: `!if` in upstream tokens.cpp has (1, 3), while we also support general expressions
    // (like `!if 1 + 2 == 3` or `!if (1 + 2) * 3 == 9`) so allow unlimited optional params here.
    spec(TokenId::PIf, "!if", 1, -1, Placement::ALL),
    spec(TokenId::PIfDef, "!ifdef", 1, -1, Placement::ALL),
    spec(TokenId::PIfNDef, "!ifndef", 1, -1, Placement::ALL),
    spec(TokenId::PEndIf, "!endif", 0, 0, Placement::ALL),
    spec(TokenId::PDefine, "!define", 1, 5, Placement::ALL),
    spec(TokenId::PUndef, "!undef", 1, -1, Placement::ALL),
    spec(TokenId::PElse, "!else", 0, -1, Placement::ALL),
    spec(TokenId::PEcho, "!echo", 1, 0, Placement::ALL),
    spec(TokenId::PWarning, "!warning", 0, 1, Placement::ALL),
    spec(TokenId::PError, "!error", 0, 1, Placement::ALL),
    spec(TokenId::PAssert, "!assert", 2, -1, Placement::ALL),
    spec(TokenId::PVerbose, "!verbose", 1, -1, Placement::ALL),
    spec(TokenId::PPragma, "!pragma", 1, -1, Placement::ALL),
    spec(TokenId::PMacro, "!macro", 1, -1, Placement::ALL),
    spec(TokenId::PMacroEnd, "!macroend", 0, 0, Placement::ALL),
    spec(TokenId::PMacroUndef, "!macroundef", 1, 0, Placement::ALL),
    spec(TokenId::PInsertMacro, "!insertmacro", 1, -1, Placement::ALL),
    spec(TokenId::PIfMacroDef, "!ifmacrodef", 1, -1, Placement::ALL),
    spec(TokenId::PIfMacroNDef, "!ifmacrondef", 1, -1, Placement::ALL),
    spec(TokenId::PTempFile, "!tempfile", 1, 0, Placement::ALL),
    spec(TokenId::PDelFile, "!delfile", 1, 1, Placement::ALL),
    spec(TokenId::PAppendFile, "!appendfile", 2, 2, Placement::ALL),
    spec(TokenId::PAppendMemFile, "!appendmemfile", 1, 1, Placement::ALL),
    spec(TokenId::PGetDllVersion, "!getdllversion", 2, 3, Placement::ALL),
    spec(TokenId::PGetTlbVersion, "!gettlbversion", 2, 2, Placement::ALL),
    spec(TokenId::PSearchParse, "!searchparse", 3, -1, Placement::ALL),
    spec(TokenId::PSearchReplace, "!searchreplace", 4, 1, Placement::ALL),

    // Misc button / text / addr / plugins / VI / LockWindow
    spec(TokenId::MiscButtonText, "MiscButtonText", 0, 4, Placement::GLOBAL),
    spec(TokenId::DetailsButtonText, "DetailsButtonText", 0, 1, Placement::PG),
    spec(TokenId::UninstButtonText, "UninstallButtonText", 0, 1, Placement::GLOBAL),
    spec(TokenId::InstButtonText, "InstallButtonText", 0, 1, Placement::GLOBAL),
    spec(TokenId::SpaceTexts, "SpaceTexts", 0, 2, Placement::GLOBAL),
    spec(TokenId::CompletedText, "CompletedText", 0, 1, Placement::PG),
    spec(TokenId::GetFunctionAddr, "GetFunctionAddress", 2, 0, Placement::CODE),
    spec(TokenId::GetLabelAddr, "GetLabelAddress", 2, 0, Placement::CODE),
    spec(TokenId::GetCurrentAddr, "GetCurrentAddress", 1, 0, Placement::CODE),
    spec(TokenId::PAddPluginDir, "!addplugindir", 1, 1, Placement::ALL),
    spec(TokenId::InitPluginsDir, "InitPluginsDir", 0, 0, Placement::CODE),
    spec(TokenId::AllowSkipFiles, "AllowSkipFiles", 1, 0, Placement::ALL),
    spec(TokenId::DefVar, "Var", 1, 1, Placement::ALL),
    spec(TokenId::ViAddKey, "VIAddVersionKey", 2, 1, Placement::GLOBAL),
    spec(TokenId::ViSetProductVersion, "VIProductVersion", 1, 0, Placement::GLOBAL),
    spec(TokenId::ViSetFileVersion, "VIFileVersion", 1, 0, Placement::GLOBAL),
    spec(TokenId::LockWindow, "LockWindow", 1, 0, Placement::CODE),
];

/// O(1) case-insensitive lookup of an NSIS command token by name.
pub fn lookup_token(name: &str) -> Option<&'static TokenSpec> {
    static INDEX: OnceLock<IndexMap<AsciiCiStatic, &'static TokenSpec>> = OnceLock::new();
    let map = INDEX.get_or_init(|| {
        let mut m = IndexMap::with_capacity(TOKEN_TABLE.len());
        for spec in TOKEN_TABLE {
            m.insert(AsciiCiStatic(spec.name), spec);
        }
        m
    });
    map.get(&AsciiCiRef(name)).copied()
}

/// Returns `true` if `name` is a preprocessor conditional branch token (`!if*`, `!else`, `!endif`).
pub fn is_pp_branch_token(name: &str) -> bool {
    matches!(
        lookup_token(name).map(|s| s.id),
        Some(
            TokenId::PIf
                | TokenId::PElse
                | TokenId::PEndIf
                | TokenId::PIfDef
                | TokenId::PIfNDef
                | TokenId::PIfMacroDef
                | TokenId::PIfMacroNDef
        )
    )
}

impl TokenId {
    /// Returns `true` if this token is a preprocessor (`!`) directive (`is_pp_token` in NSIS).
    pub(crate) const fn is_preprocessor(self) -> bool {
        matches!(
            self,
            TokenId::PAddIncludeDir
                | TokenId::PAddPluginDir
                | TokenId::PAppendFile
                | TokenId::PAppendMemFile
                | TokenId::PAssert
                | TokenId::PCd
                | TokenId::PDefine
                | TokenId::PDelFile
                | TokenId::PEcho
                | TokenId::PElse
                | TokenId::PEndIf
                | TokenId::PError
                | TokenId::PExecute
                | TokenId::PFinalize
                | TokenId::PGetDllVersion
                | TokenId::PGetTlbVersion
                | TokenId::PIf
                | TokenId::PIfDef
                | TokenId::PIfMacroDef
                | TokenId::PIfMacroNDef
                | TokenId::PIfNDef
                | TokenId::PInclude
                | TokenId::PInsertMacro
                | TokenId::PMacro
                | TokenId::PMacroEnd
                | TokenId::PMacroUndef
                | TokenId::PMakeNsis
                | TokenId::PPackExeHeader
                | TokenId::PPragma
                | TokenId::PSearchParse
                | TokenId::PSearchReplace
                | TokenId::PSystemExec
                | TokenId::PTempFile
                | TokenId::PUndef
                | TokenId::PUninstFinalize
                | TokenId::PVerbose
                | TokenId::PWarning
        )
    }

    /// Returns `true` if this directive can execute external processes or modify host files
    /// (blocked from executing under `/SAFEPPO`, mirroring `is_unsafe_pp_token` in `tokens.cpp`).
    pub(crate) const fn is_unsafe_preprocessor(self) -> bool {
        matches!(
            self,
            TokenId::PTempFile
                | TokenId::PAppendFile
                | TokenId::PDelFile
                | TokenId::PSystemExec
                | TokenId::PExecute
                | TokenId::PMakeNsis
                | TokenId::PPackExeHeader
                | TokenId::PFinalize
                | TokenId::PUninstFinalize
        )
    }
}
