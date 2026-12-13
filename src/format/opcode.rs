//! NSIS VM opcodes (`EW_*`), instruction `Entry` (`struct entry`), and instruction constants.
//!
//! All `Opcode` discriminants match `Source/exehead/fileform.h` compiled with standard
//! NSIS v3.12 `SCons/config.py` defaults (`NSIS_CONFIG_LOG` disabled; `_UNICODE` enabled).

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::FormatError;
use super::exec_flags::EXEC_FLAGS_SIZE;

/// Maximum number of 32-bit operand slots per instruction (`MAX_ENTRY_OFFSETS`).
pub const MAX_ENTRY_OFFSETS: usize = 6;

/// Serialized byte size of a single `Entry` (`1 + 6` 32-bit ints = 28 bytes).
pub const ENTRY_SIZE: usize = 28;

/// NSIS v3.12 VM opcode enum (`EW_*` in `Source/exehead/fileform.h`).
///
/// Discriminants match standard NSIS v3.12 builds (`SCons/config.py` defaults, where
/// `NSIS_CONFIG_LOG` is disabled so `EW_LOG` is omitted).
#[repr(u32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum Opcode {
    /// `EW_INVALID_OPCODE` = 0 (invalid sentinel)
    InvalidOpcode = 0,
    /// `EW_RET` = 1 (return from function/section)
    Ret = 1,
    /// `EW_NOP` = 2 (`Nop` / `Goto`: `[?new_addr+1:advance_one]`)
    Nop = 2,
    /// `EW_ABORT` = 3 (`Abort`: `[status]`)
    Abort = 3,
    /// `EW_QUIT` = 4 (`Quit`)
    Quit = 4,
    /// `EW_CALL` = 5 (`Call`: `[new_addr+1]`)
    Call = 5,
    /// `EW_UPDATETEXT` = 6 (`DetailPrint`: `[update_str, ui_st_updateflag]`)
    UpdateText = 6,
    /// `EW_SLEEP` = 7 (`Sleep`: `[ms]`)
    Sleep = 7,
    /// `EW_BRINGTOFRONT` = 8 (`BringToFront`)
    BringToFront = 8,
    /// `EW_CHDETAILSVIEW` = 9 (`SetDetailsView`: `[listaction, buttonaction]`)
    ChDetailsView = 9,
    /// `EW_SETFILEATTRIBUTES` = 10 (`SetFileAttributes`: `[filename, attributes]`)
    SetFileAttributes = 10,
    /// `EW_CREATEDIR` = 11 (`CreateDirectory` / `SetOutPath`: `[path, ?update$INSTDIR, ?restrictAcl]`)
    CreateDir = 11,
    /// `EW_IFFILEEXISTS` = 12 (`IfFileExists`: `[filename, jmp_exists, jmp_not_exists]`)
    IfFileExists = 12,
    /// `EW_SETFLAG` = 13 (`SetFlag`: `[id, data]`)
    SetFlag = 13,
    /// `EW_IFFLAG` = 14 (`IfFlag`: `[on, off, id, new_value_mask]`)
    IfFlag = 14,
    /// `EW_GETFLAG` = 15 (`GetFlag`: `[output, id]`)
    GetFlag = 15,
    /// `EW_RENAME` = 16 (`Rename`: `[old, new, rebootok]`)
    Rename = 16,
    /// `EW_GETFULLPATHNAME` = 17 (`GetFullPathName`: `[output, input, ?lfn:sfn]`)
    GetFullPathName = 17,
    /// `EW_SEARCHPATH` = 18 (`SearchPath`: `[output, filename]`)
    SearchPath = 18,
    /// `EW_GETTEMPFILENAME` = 19 (`GetTempFileName`: `[output, base_dir]`)
    GetTempFileName = 19,
    /// `EW_EXTRACTFILE` = 20 (`File`: `[overwriteflag, filename, data_offset, ft_low, ft_high, allow_ignore]`)
    ExtractFile = 20,
    /// `EW_DELETEFILE` = 21 (`Delete`: `[filename, rebootok]`)
    DeleteFile = 21,
    /// `EW_MESSAGEBOX` = 22 (`MessageBox`: `[mb_flags, text, retv1:retv2, moveon1, moveon2]`)
    MessageBox = 22,
    /// `EW_RMDIR` = 23 (`RMDir`: `[path, flags]`)
    RmDir = 23,
    /// `EW_STRLEN` = 24 (`StrLen`: `[output, input]`)
    StrLen = 24,
    /// `EW_ASSIGNVAR` = 25 (`StrCpy`: `[var, str, maxlen, startpos]`)
    AssignVar = 25,
    /// `EW_STRCMP` = 26 (`StrCmp` / `StrCmpS`: `[str1, str2, jmp_eq, jmp_ne, case_sensitive]`)
    StrCmp = 26,
    /// `EW_READENVSTR` = 27 (`ReadEnvStr` / `ExpandEnvStrings`: `[output, str, is_read]`)
    ReadEnvStr = 27,
    /// `EW_INTCMP` = 28 (`IntCmp` / `IntCmpU` / `Int64Cmp`: `[v1, v2, eq, lt, gt, flags]`)
    IntCmp = 28,
    /// `EW_INTOP` = 29 (`IntOp`: `[output, in1, in2, op]`)
    IntOp = 29,
    /// `EW_INTFMT` = 30 (`IntFmt` / `Int64Fmt`: `[output, fmt, input, is_64bit]`)
    IntFmt = 30,
    /// `EW_PUSHPOP` = 31 (`Push` / `Pop` / `Exch`: `[var_or_str, ?pop:push, ?exch]`)
    PushPop = 31,
    /// `EW_FINDWINDOW` = 32 (`FindWindow`: `[output, class, title, parent, after]`)
    FindWindow = 32,
    /// `EW_SENDMESSAGE` = 33 (`SendMessage`: `[output, hwnd, msg, wparam, lparam, flags_timeout]`)
    SendMessage = 33,
    /// `EW_ISWINDOW` = 34 (`IsWindow`: `[hwnd, jmp_yes, jmp_no]`)
    IsWindow = 34,
    /// `EW_GETDLGITEM` = 35 (`GetDlgItem`: `[output, dialog, item_id]`)
    GetDlgItem = 35,
    /// `EW_SETCTLCOLORS` = 36 (`SetCtlColors`: `[hwnd, ctlcolors_offset]`)
    SetCtlColors = 36,
    /// `EW_LOADANDSETIMAGE` = 37 (`SetBrandingImage` / `LoadAndSetImage`: `[ctrl, imagetype, lrflags, imageid, output]`)
    LoadAndSetImage = 37,
    /// `EW_CREATEFONT` = 38 (`CreateFont`: `[output, face, height, weight, flags]`)
    CreateFont = 38,
    /// `EW_SHOWWINDOW` = 39 (`ShowWindow`: `[hwnd, show_state]`)
    ShowWindow = 39,
    /// `EW_SHELLEXEC` = 40 (`ExecShell` / `ExecShellWait`: `[see_mask, verb, file, params, show]`)
    ShellExec = 40,
    /// `EW_EXECUTE` = 41 (`Exec` / `ExecWait`: `[cmdline, waitflag, output_errcode]`)
    Execute = 41,
    /// `EW_GETFILETIME` = 42 (`GetFileTime`: `[file, high_out, low_out]`)
    GetFileTime = 42,
    /// `EW_GETDLLVERSION` = 43 (`GetDLLVersion`: `[file, high_out, low_out, fixed_offset]`)
    GetDllVersion = 43,
    /// `EW_REGISTERDLL` = 44 (`RegDLL` / `UnRegDLL` / `CallInstDLL`: `[dll, func, display_or_flags, no_unload]`)
    RegisterDll = 44,
    /// `EW_CREATESHORTCUT` = 45 (`CreateShortcut`: `[link, target, params, icon_file, packed_cs]`)
    CreateShortcut = 45,
    /// `EW_COPYFILES` = 46 (`CopyFiles`: `[src, dst, flags]`)
    CopyFiles = 46,
    /// `EW_REBOOT` = 47 (`Reboot`)
    Reboot = 47,
    /// `EW_WRITEINI` = 48 (`WriteINIStr` / `DeleteINISec` / `DeleteINIStr`: `[section, name, value, file]`)
    WriteIni = 48,
    /// `EW_READINISTR` = 49 (`ReadINIStr`: `[output, section, name, file]`)
    ReadIniStr = 49,
    /// `EW_DELREG` = 50 (`DeleteRegValue` / `DeleteRegKey`: `[rootkey, key, val, action_flags]`)
    DelReg = 50,
    /// `EW_WRITEREG` = 51 (`WriteReg*`: `[rootkey, key, name, data, type_len]`)
    WriteReg = 51,
    /// `EW_READREGSTR` = 52 (`ReadRegStr` / `ReadRegDWORD`: `[output, rootkey, key, name, is_dword]`)
    ReadRegStr = 52,
    /// `EW_REGENUM` = 53 (`EnumRegKey` / `EnumRegValue`: `[output, rootkey, key, index, is_key]`)
    RegEnum = 53,
    /// `EW_FCLOSE` = 54 (`FileClose`: `[handle]`)
    FClose = 54,
    /// `EW_FOPEN` = 55 (`FileOpen`: `[name, openmode, createmode, output_handle]`)
    FOpen = 55,
    /// `EW_FPUTS` = 56 (`FileWrite` / `FileWriteByte`: `[handle, str_or_int, is_int]`)
    FPuts = 56,
    /// `EW_FGETS` = 57 (`FileRead` / `FileReadByte`: `[handle, output, maxlen, is_getchar]`)
    FGets = 57,
    /// `EW_FSEEK` = 58 (`FileSeek`: `[handle, offset, mode, pos_output]`)
    FSeek = 58,
    /// `EW_FINDCLOSE` = 59 (`FindClose`: `[handle]`)
    FindClose = 59,
    /// `EW_FINDNEXT` = 60 (`FindNext`: `[output, handle]`)
    FindNext = 60,
    /// `EW_FINDFIRST` = 61 (`FindFirst`: `[filespec, output, handle_output]`)
    FindFirst = 61,
    /// `EW_WRITEUNINSTALLER` = 62 (`WriteUninstaller`: `[name, offset, icon_size, alt_name]`)
    WriteUninstaller = 62,
    // `EW_LOG` is omitted in standard NSIS v3.12 (`NSIS_CONFIG_LOG` defaults to `no`).
    /// `EW_SECTIONSET` = 63 (`SectionSet*` / `SectionGet*`: `[idx, op, val_or_out]`)
    SectionSet = 63,
    /// `EW_INSTTYPESET` = 64 (`InstTypeSet*` / `InstTypeGet*`: `[idx, val_or_out, op]`)
    InstTypeSet = 64,
    /// `EW_GETOSINFO` = 65 (`GetKnownFolderPath` / `GetOsInfo`: `[operation, ...]`)
    GetOsInfo = 65,
    /// `EW_RESERVEDOPCODE` = 66 (reserved free slot)
    ReservedOpcode = 66,
    /// `EW_LOCKWINDOW` = 67 (`LockWindow`: `[on_or_off]`)
    LockWindow = 67,
    /// `EW_FPUTWS` = 68 (`FileWriteUTF16LE` / `FileWriteWord`; Unicode installers only)
    FPutWs = 68,
    /// `EW_FGETWS` = 69 (`FileReadUTF16LE` / `FileReadWord`; Unicode installers only)
    FGetWs = 69,
    /// `EW_GETLABELADDR` = 70 (compiler-only pseudo-opcode resolved to `EW_ASSIGNVAR`)
    GetLabelAddr = 70,
    /// `EW_GETFUNCTIONADDR` = 71 (compiler-only pseudo-opcode resolved to `EW_ASSIGNVAR`)
    GetFunctionAddr = 71,
}

// Exact NSIS C macro names as `u32` constants matching `Source/exehead/fileform.h`.
pub const EW_INVALID_OPCODE: u32 = Opcode::InvalidOpcode as u32;
pub const EW_RET: u32 = Opcode::Ret as u32;
pub const EW_NOP: u32 = Opcode::Nop as u32;
pub const EW_ABORT: u32 = Opcode::Abort as u32;
pub const EW_QUIT: u32 = Opcode::Quit as u32;
pub const EW_CALL: u32 = Opcode::Call as u32;
pub const EW_UPDATETEXT: u32 = Opcode::UpdateText as u32;
pub const EW_SLEEP: u32 = Opcode::Sleep as u32;
pub const EW_BRINGTOFRONT: u32 = Opcode::BringToFront as u32;
pub const EW_CHDETAILSVIEW: u32 = Opcode::ChDetailsView as u32;
pub const EW_SETFILEATTRIBUTES: u32 = Opcode::SetFileAttributes as u32;
pub const EW_CREATEDIR: u32 = Opcode::CreateDir as u32;
pub const EW_IFFILEEXISTS: u32 = Opcode::IfFileExists as u32;
pub const EW_SETFLAG: u32 = Opcode::SetFlag as u32;
pub const EW_IFFLAG: u32 = Opcode::IfFlag as u32;
pub const EW_GETFLAG: u32 = Opcode::GetFlag as u32;
pub const EW_RENAME: u32 = Opcode::Rename as u32;
pub const EW_GETFULLPATHNAME: u32 = Opcode::GetFullPathName as u32;
pub const EW_SEARCHPATH: u32 = Opcode::SearchPath as u32;
pub const EW_GETTEMPFILENAME: u32 = Opcode::GetTempFileName as u32;
pub const EW_EXTRACTFILE: u32 = Opcode::ExtractFile as u32;
pub const EW_DELETEFILE: u32 = Opcode::DeleteFile as u32;
pub const EW_MESSAGEBOX: u32 = Opcode::MessageBox as u32;
pub const EW_RMDIR: u32 = Opcode::RmDir as u32;
pub const EW_STRLEN: u32 = Opcode::StrLen as u32;
pub const EW_ASSIGNVAR: u32 = Opcode::AssignVar as u32;
pub const EW_STRCMP: u32 = Opcode::StrCmp as u32;
pub const EW_READENVSTR: u32 = Opcode::ReadEnvStr as u32;
pub const EW_INTCMP: u32 = Opcode::IntCmp as u32;
pub const EW_INTOP: u32 = Opcode::IntOp as u32;
pub const EW_INTFMT: u32 = Opcode::IntFmt as u32;
pub const EW_PUSHPOP: u32 = Opcode::PushPop as u32;
pub const EW_FINDWINDOW: u32 = Opcode::FindWindow as u32;
pub const EW_SENDMESSAGE: u32 = Opcode::SendMessage as u32;
pub const EW_ISWINDOW: u32 = Opcode::IsWindow as u32;
pub const EW_GETDLGITEM: u32 = Opcode::GetDlgItem as u32;
pub const EW_SETCTLCOLORS: u32 = Opcode::SetCtlColors as u32;
pub const EW_LOADANDSETIMAGE: u32 = Opcode::LoadAndSetImage as u32;
pub const EW_CREATEFONT: u32 = Opcode::CreateFont as u32;
pub const EW_SHOWWINDOW: u32 = Opcode::ShowWindow as u32;
pub const EW_SHELLEXEC: u32 = Opcode::ShellExec as u32;
pub const EW_EXECUTE: u32 = Opcode::Execute as u32;
pub const EW_GETFILETIME: u32 = Opcode::GetFileTime as u32;
pub const EW_GETDLLVERSION: u32 = Opcode::GetDllVersion as u32;
pub const EW_REGISTERDLL: u32 = Opcode::RegisterDll as u32;
pub const EW_CREATESHORTCUT: u32 = Opcode::CreateShortcut as u32;
pub const EW_COPYFILES: u32 = Opcode::CopyFiles as u32;
pub const EW_REBOOT: u32 = Opcode::Reboot as u32;
pub const EW_WRITEINI: u32 = Opcode::WriteIni as u32;
pub const EW_READINISTR: u32 = Opcode::ReadIniStr as u32;
pub const EW_DELREG: u32 = Opcode::DelReg as u32;
pub const EW_WRITEREG: u32 = Opcode::WriteReg as u32;
pub const EW_READREGSTR: u32 = Opcode::ReadRegStr as u32;
pub const EW_REGENUM: u32 = Opcode::RegEnum as u32;
pub const EW_FCLOSE: u32 = Opcode::FClose as u32;
pub const EW_FOPEN: u32 = Opcode::FOpen as u32;
pub const EW_FPUTS: u32 = Opcode::FPuts as u32;
pub const EW_FGETS: u32 = Opcode::FGets as u32;
pub const EW_FSEEK: u32 = Opcode::FSeek as u32;
pub const EW_FINDCLOSE: u32 = Opcode::FindClose as u32;
pub const EW_FINDNEXT: u32 = Opcode::FindNext as u32;
pub const EW_FINDFIRST: u32 = Opcode::FindFirst as u32;
pub const EW_WRITEUNINSTALLER: u32 = Opcode::WriteUninstaller as u32;
pub const EW_SECTIONSET: u32 = Opcode::SectionSet as u32;
pub const EW_INSTTYPESET: u32 = Opcode::InstTypeSet as u32;
pub const EW_GETOSINFO: u32 = Opcode::GetOsInfo as u32;
pub const EW_RESERVEDOPCODE: u32 = Opcode::ReservedOpcode as u32;
pub const EW_LOCKWINDOW: u32 = Opcode::LockWindow as u32;
pub const EW_FPUTWS: u32 = Opcode::FPutWs as u32;
pub const EW_FGETWS: u32 = Opcode::FGetWs as u32;
pub const EW_GETLABELADDR: u32 = Opcode::GetLabelAddr as u32;
pub const EW_GETFUNCTIONADDR: u32 = Opcode::GetFunctionAddr as u32;

impl Opcode {
    /// Converts a raw `u32` discriminant to `Opcode`.
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::InvalidOpcode),
            1 => Some(Self::Ret),
            2 => Some(Self::Nop),
            3 => Some(Self::Abort),
            4 => Some(Self::Quit),
            5 => Some(Self::Call),
            6 => Some(Self::UpdateText),
            7 => Some(Self::Sleep),
            8 => Some(Self::BringToFront),
            9 => Some(Self::ChDetailsView),
            10 => Some(Self::SetFileAttributes),
            11 => Some(Self::CreateDir),
            12 => Some(Self::IfFileExists),
            13 => Some(Self::SetFlag),
            14 => Some(Self::IfFlag),
            15 => Some(Self::GetFlag),
            16 => Some(Self::Rename),
            17 => Some(Self::GetFullPathName),
            18 => Some(Self::SearchPath),
            19 => Some(Self::GetTempFileName),
            20 => Some(Self::ExtractFile),
            21 => Some(Self::DeleteFile),
            22 => Some(Self::MessageBox),
            23 => Some(Self::RmDir),
            24 => Some(Self::StrLen),
            25 => Some(Self::AssignVar),
            26 => Some(Self::StrCmp),
            27 => Some(Self::ReadEnvStr),
            28 => Some(Self::IntCmp),
            29 => Some(Self::IntOp),
            30 => Some(Self::IntFmt),
            31 => Some(Self::PushPop),
            32 => Some(Self::FindWindow),
            33 => Some(Self::SendMessage),
            34 => Some(Self::IsWindow),
            35 => Some(Self::GetDlgItem),
            36 => Some(Self::SetCtlColors),
            37 => Some(Self::LoadAndSetImage),
            38 => Some(Self::CreateFont),
            39 => Some(Self::ShowWindow),
            40 => Some(Self::ShellExec),
            41 => Some(Self::Execute),
            42 => Some(Self::GetFileTime),
            43 => Some(Self::GetDllVersion),
            44 => Some(Self::RegisterDll),
            45 => Some(Self::CreateShortcut),
            46 => Some(Self::CopyFiles),
            47 => Some(Self::Reboot),
            48 => Some(Self::WriteIni),
            49 => Some(Self::ReadIniStr),
            50 => Some(Self::DelReg),
            51 => Some(Self::WriteReg),
            52 => Some(Self::ReadRegStr),
            53 => Some(Self::RegEnum),
            54 => Some(Self::FClose),
            55 => Some(Self::FOpen),
            56 => Some(Self::FPuts),
            57 => Some(Self::FGets),
            58 => Some(Self::FSeek),
            59 => Some(Self::FindClose),
            60 => Some(Self::FindNext),
            61 => Some(Self::FindFirst),
            62 => Some(Self::WriteUninstaller),
            63 => Some(Self::SectionSet),
            64 => Some(Self::InstTypeSet),
            65 => Some(Self::GetOsInfo),
            66 => Some(Self::ReservedOpcode),
            67 => Some(Self::LockWindow),
            68 => Some(Self::FPutWs),
            69 => Some(Self::FGetWs),
            70 => Some(Self::GetLabelAddr),
            71 => Some(Self::GetFunctionAddr),
            _ => None,
        }
    }

    /// Returns the exact `u32` discriminant for standard NSIS v3.12.
    pub const fn to_u32(self) -> u32 {
        self as u32
    }

    /// Returns `true` for opcodes only available in Unicode installers (`EW_FPUTWS`, `EW_FGETWS`).
    pub const fn is_unicode_only(self) -> bool {
        matches!(self, Self::FPutWs | Self::FGetWs)
    }

    /// Returns `true` for compiler-internal pseudo-opcodes never emitted to `exehead`.
    pub const fn is_compiler_only(self) -> bool {
        matches!(self, Self::GetLabelAddr | Self::GetFunctionAddr)
    }

    /// Returns the canonical NSIS C enum identifier (`"EW_*"`).
    pub const fn nsis_name(self) -> &'static str {
        match self {
            Self::InvalidOpcode => "EW_INVALID_OPCODE",
            Self::Ret => "EW_RET",
            Self::Nop => "EW_NOP",
            Self::Abort => "EW_ABORT",
            Self::Quit => "EW_QUIT",
            Self::Call => "EW_CALL",
            Self::UpdateText => "EW_UPDATETEXT",
            Self::Sleep => "EW_SLEEP",
            Self::BringToFront => "EW_BRINGTOFRONT",
            Self::ChDetailsView => "EW_CHDETAILSVIEW",
            Self::SetFileAttributes => "EW_SETFILEATTRIBUTES",
            Self::CreateDir => "EW_CREATEDIR",
            Self::IfFileExists => "EW_IFFILEEXISTS",
            Self::SetFlag => "EW_SETFLAG",
            Self::IfFlag => "EW_IFFLAG",
            Self::GetFlag => "EW_GETFLAG",
            Self::Rename => "EW_RENAME",
            Self::GetFullPathName => "EW_GETFULLPATHNAME",
            Self::SearchPath => "EW_SEARCHPATH",
            Self::GetTempFileName => "EW_GETTEMPFILENAME",
            Self::ExtractFile => "EW_EXTRACTFILE",
            Self::DeleteFile => "EW_DELETEFILE",
            Self::MessageBox => "EW_MESSAGEBOX",
            Self::RmDir => "EW_RMDIR",
            Self::StrLen => "EW_STRLEN",
            Self::AssignVar => "EW_ASSIGNVAR",
            Self::StrCmp => "EW_STRCMP",
            Self::ReadEnvStr => "EW_READENVSTR",
            Self::IntCmp => "EW_INTCMP",
            Self::IntOp => "EW_INTOP",
            Self::IntFmt => "EW_INTFMT",
            Self::PushPop => "EW_PUSHPOP",
            Self::FindWindow => "EW_FINDWINDOW",
            Self::SendMessage => "EW_SENDMESSAGE",
            Self::IsWindow => "EW_ISWINDOW",
            Self::GetDlgItem => "EW_GETDLGITEM",
            Self::SetCtlColors => "EW_SETCTLCOLORS",
            Self::LoadAndSetImage => "EW_LOADANDSETIMAGE",
            Self::CreateFont => "EW_CREATEFONT",
            Self::ShowWindow => "EW_SHOWWINDOW",
            Self::ShellExec => "EW_SHELLEXEC",
            Self::Execute => "EW_EXECUTE",
            Self::GetFileTime => "EW_GETFILETIME",
            Self::GetDllVersion => "EW_GETDLLVERSION",
            Self::RegisterDll => "EW_REGISTERDLL",
            Self::CreateShortcut => "EW_CREATESHORTCUT",
            Self::CopyFiles => "EW_COPYFILES",
            Self::Reboot => "EW_REBOOT",
            Self::WriteIni => "EW_WRITEINI",
            Self::ReadIniStr => "EW_READINISTR",
            Self::DelReg => "EW_DELREG",
            Self::WriteReg => "EW_WRITEREG",
            Self::ReadRegStr => "EW_READREGSTR",
            Self::RegEnum => "EW_REGENUM",
            Self::FClose => "EW_FCLOSE",
            Self::FOpen => "EW_FOPEN",
            Self::FPuts => "EW_FPUTS",
            Self::FGets => "EW_FGETS",
            Self::FSeek => "EW_FSEEK",
            Self::FindClose => "EW_FINDCLOSE",
            Self::FindNext => "EW_FINDNEXT",
            Self::FindFirst => "EW_FINDFIRST",
            Self::WriteUninstaller => "EW_WRITEUNINSTALLER",
            Self::SectionSet => "EW_SECTIONSET",
            Self::InstTypeSet => "EW_INSTTYPESET",
            Self::GetOsInfo => "EW_GETOSINFO",
            Self::ReservedOpcode => "EW_RESERVEDOPCODE",
            Self::LockWindow => "EW_LOCKWINDOW",
            Self::FPutWs => "EW_FPUTWS",
            Self::FGetWs => "EW_FGETWS",
            Self::GetLabelAddr => "EW_GETLABELADDR",
            Self::GetFunctionAddr => "EW_GETFUNCTIONADDR",
        }
    }
}

impl From<Opcode> for u32 {
    fn from(op: Opcode) -> Self {
        op.to_u32()
    }
}

impl TryFrom<u32> for Opcode {
    type Error = FormatError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::from_u32(value).ok_or(FormatError::UnknownOpcode(value))
    }
}

/// Exact binary match to `struct entry` in `Source/exehead/fileform.h` (28 bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Entry {
    /// Instruction opcode (`EW_*`).
    pub which: Opcode,
    /// Up to 6 32-bit operands whose semantics depend on `which`.
    pub offsets: [i32; MAX_ENTRY_OFFSETS],
}

impl Entry {
    /// Constructs a new `Entry` with the given opcode and operand array.
    pub const fn new(which: Opcode, offsets: [i32; MAX_ENTRY_OFFSETS]) -> Self {
        Self { which, offsets }
    }

    /// Serializes `Entry` into 28 little-endian bytes matching `entry_writer::write`.
    pub fn to_le_bytes(&self) -> [u8; ENTRY_SIZE] {
        let mut out = [0u8; ENTRY_SIZE];
        out[0..4].copy_from_slice(&self.which.to_u32().to_le_bytes());
        for (i, val) in self.offsets.into_iter().enumerate() {
            let off = 4 + i * 4;
            out[off..off + 4].copy_from_slice(&val.to_le_bytes());
        }
        out
    }

    /// Deserializes `Entry` from at least 28 little-endian bytes.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < ENTRY_SIZE {
            return Err(FormatError::BufferTooShort {
                expected: ENTRY_SIZE,
                actual: bytes.len(),
            });
        }
        let raw_op = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let which = Opcode::try_from(raw_op)?;
        let mut offsets = [0i32; MAX_ENTRY_OFFSETS];
        for (i, slot) in offsets.iter_mut().enumerate() {
            let off = 4 + i * 4;
            *slot = i32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        }
        Ok(Self { which, offsets })
    }
}

// `EW_LOADANDSETIMAGE` flags, masks, and shifts (`Source/exehead/fileform.h`).
pub const LASIS_FITCTLW: u32 = 31;
pub const LASIF_FITCTLW: u32 = 1u32 << LASIS_FITCTLW;
pub const LASIF_FITCTLH: u32 = 1u32 << 30;
pub const LASIM_IMAGE: u32 = 0x0000_0003;
pub const LASIF_EXERES: u32 = 0x0000_0004;
pub const LASIF_HWND: u32 = 0x0000_0100;
pub const LASIF_STRID: u32 = 0x0001_0000;
pub const LASIM_LR: u32 = 0x0000_FFF0 & !(LASIM_IMAGE | LASIF_EXERES | LASIF_HWND | LASIF_STRID);
pub const LASIF_LR_LOADFROMFILE: u32 = 0x0000_0010;

// `myDelete` / `EW_DELETEFILE` / `EW_RMDIR` flags (`DEL_*`).
pub const DEL_DIR: u32 = 1;
pub const DEL_RECURSE: u32 = 2;
pub const DEL_REBOOT: u32 = 4;
pub const DEL_SIMPLE: u32 = 8;

// Registry root key view bits and `EW_DELREG` flags.
pub const REGROOTVIEW32: u32 = 0x4000_0000;
pub const REGROOTVIEW64: u32 = 0x2000_0000;
pub const DELREG_VALUE: u32 = 0;
pub const DELREG_KEY: u32 = 1;
pub const DELREGKEY_ONLYIFNOSUBKEYS: u32 = 0x01;
pub const DELREGKEY_ONLYIFNOVALUES: u32 = 0x02;
pub const DELREGKEYFLAGSSHIFT: u32 = 1;

// `EW_CREATESHORTCUT` packed field masks and shifts (`CS_*`).
pub const CS_HK_MASK: u32 = 0xFFFF_0000;
pub const CS_HK_SHIFT: u32 = 16;
pub const CS_NWD: u32 = 0x0000_8000;
pub const CS_SC_MASK: u32 = 0x0000_7000;
pub const CS_SC_SHIFT: u32 = 12;
pub const CS_II_MASK: u32 = 0x0000_0FFF;
pub const CS_II_SHIFT: u32 = 0;
pub const CS_II_MAX: u32 = CS_II_MASK >> CS_II_SHIFT;

// `EW_GETOSINFO` operations and ABI layout (`Source/exehead/fileform.h`).
pub const GETOSINFO_KNOWNFOLDER: i32 = 0;
pub const GETOSINFO_READMEMORY: i32 = 1;
pub const ABI_OSINFOOFFSET: usize = EXEC_FLAGS_SIZE;
pub const ABI_OSINFOADDRESS: usize = 0;

// `GetInstDirError` status values.
pub const NSIS_INSTDIR_INVALID: i32 = 1;
pub const NSIS_INSTDIR_NOT_ENOUGH_SPACE: i32 = 2;

/// Exact `#[repr(C)]` match to `osinfo` in `Source/exehead/fileform.h` (8 bytes).
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct OsInfo {
    pub wv_build: u32,
    pub wv_prod: u8,
    pub wv_sp: u8,
    pub wv_min: u8,
    pub wv_maj: u8,
}
