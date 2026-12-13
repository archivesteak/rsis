//! Strongly-typed, symbolic IR instructions (`IrStmt`, `IrInstruction`) covering all 72
//! [`crate::format::Opcode`] (`EW_*`) variants without raw numeric jump or header offsets.

use std::fmt;
use std::ops::{BitOr, BitOrAssign, Deref};

use crate::format::exec_flags::ExecFlagId;
use crate::format::opcode::{
    Opcode, REGROOTVIEW32, REGROOTVIEW64,
};
use serde::{Deserialize, Serialize};

use crate::ir::variable::VarRef;

/// NSIS string expression supporting literal text, `$var` interpolation, shell folder constants
/// (`$PROGRAMFILES`, `$DESKTOP`, ...), and `$(LangString)` / `$(^Internal)` references.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StringExpr(pub String);

impl StringExpr {
    /// Construct a `StringExpr` from text.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// Construct an empty `StringExpr`.
    pub fn empty() -> Self {
        Self(String::new())
    }

    /// Construct a `StringExpr` referencing a variable (e.g., `"$INSTDIR"`).
    pub fn var(var: &VarRef) -> Self {
        Self(var.to_nsis_token())
    }

    /// Construct a `StringExpr` referencing a `LangString` or built-in `^Internal` (`"$(name)"`).
    pub fn lang_string(name: &str) -> Self {
        Self(format!("$({name})"))
    }

    /// Underlying string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` if empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume and return the inner `String`.
    #[inline]
    pub fn into_string(self) -> String {
        self.0
    }

    /// Extract all `$(Name)` / `$(^Internal)` language string references inside this expression.
    pub fn referenced_lang_strings(&self) -> Vec<String> {
        crate::lang::extract_references(&self.0)
    }
}

impl Deref for StringExpr {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for StringExpr {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for StringExpr {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for StringExpr {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&String> for StringExpr {
    fn from(s: &String) -> Self {
        Self(s.clone())
    }
}

impl From<VarRef> for StringExpr {
    fn from(v: VarRef) -> Self {
        Self::var(&v)
    }
}

impl From<&VarRef> for StringExpr {
    fn from(v: &VarRef) -> Self {
        Self::var(v)
    }
}

impl From<i32> for StringExpr {
    fn from(v: i32) -> Self {
        Self(v.to_string())
    }
}

impl From<u32> for StringExpr {
    fn from(v: u32) -> Self {
        Self(v.to_string())
    }
}

impl From<usize> for StringExpr {
    fn from(v: usize) -> Self {
        Self(v.to_string())
    }
}

impl fmt::Display for StringExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Symbolic reference to a function in the same [`crate::ir::ProgramIr`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FunctionRef(pub String);

impl FunctionRef {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<&str> for FunctionRef {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<String> for FunctionRef {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Display for FunctionRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Symbolic reference to a section in [`crate::ir::ProgramIr::sections`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SectionRef {
    /// Zero-based section index.
    Index(usize),
    /// Symbolic `SectionIr::id` (matched case-insensitively).
    Named(String),
    /// Dynamic runtime section index expression (e.g., `"$0"`).
    Dynamic(StringExpr),
}

impl SectionRef {
    pub fn named(id: impl Into<String>) -> Self {
        Self::Named(id.into())
    }

    pub fn dynamic(expr: impl Into<StringExpr>) -> Self {
        Self::Dynamic(expr.into())
    }
}

impl From<usize> for SectionRef {
    fn from(index: usize) -> Self {
        Self::Index(index)
    }
}

impl fmt::Display for SectionRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Index(i) => write!(f, "#{i}"),
            Self::Named(name) => f.write_str(name),
            Self::Dynamic(expr) => f.write_str(expr.as_str()),
        }
    }
}

/// Index into [`crate::ir::InstallerIr::datablock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DatablockRef(pub usize);

impl DatablockRef {
    #[inline]
    pub const fn index(self) -> usize {
        self.0
    }
}

impl From<usize> for DatablockRef {
    fn from(index: usize) -> Self {
        Self(index)
    }
}

/// Windows 64-bit `FILETIME` split into `(low, high)` DWORDs for `ExtractFile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileTimestamp {
    pub low: u32,
    pub high: u32,
}

/// Symbolic branch / jump target (no raw numeric instruction offsets).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum JumpTarget {
    /// Fall through to the next instruction (`0` in NSIS bytecode).
    #[default]
    Next,
    /// Jump to a symbolic label in the current scope (or a `.global` label).
    Label(String),
    /// Relative instruction offset (`+N` or `-N`, e.g., `Goto +2`).
    Relative(i32),
    /// Dynamic jump to an instruction address stored in a variable (e.g., `Goto $0`).
    Var(VarRef),
    /// Return immediately from the current function/section (`Goto 0` / end-of-code `EW_RET`).
    Return,
    /// Explicit no-jump / no-op (semantically equivalent to `Next`).
    Nop,
}

impl JumpTarget {
    pub fn label(name: impl Into<String>) -> Self {
        Self::Label(name.into())
    }

    pub const fn relative(offset: i32) -> Self {
        Self::Relative(offset)
    }

    pub fn var(var: impl Into<VarRef>) -> Self {
        Self::Var(var.into())
    }
}

/// Target of `EW_CALL` (`Call function | :label | :+N | :-N | $var`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallTarget {
    /// Call a named function in the current [`crate::ir::ProgramIr`].
    Function(FunctionRef),
    /// Call a symbolic label (`Call :label`).
    Label(String),
    /// Call a relative instruction offset (`Call :+N` or `Call :-N`).
    Relative(i32),
    /// Call a runtime address stored in a variable (`Call $0`).
    Var(VarRef),
}

impl CallTarget {
    pub const fn relative(offset: i32) -> Self {
        Self::Relative(offset)
    }
}

impl From<FunctionRef> for CallTarget {
    fn from(f: FunctionRef) -> Self {
        Self::Function(f)
    }
}

/// Registry view setting (`SetRegView 32|64|default|lastused`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RegView {
    /// Native registry view for the installer architecture (`0`).
    #[default]
    Default,
    /// Force 32-bit WOW64 registry view (`KEY_WOW64_32KEY` on 64-bit, `0` on 32-bit).
    View32,
    /// Force 64-bit WOW64 registry view (`KEY_WOW64_64KEY` on 32-bit, `0` on 64-bit).
    View64,
    /// Restore previously active registry view (`SetRegView lastused`).
    LastUsed,
}

/// Win32 / NSIS registry root key (`HKCR`, `HKCU`, `HKLM`, `HKU`, `HKPD`, `HKCC`, `HKDD`,
/// `SHCTX`, plus explicit `32`/`64`/`ANY` forced-view root keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RegRoot {
    Hkcr,
    Hkcu,
    Hklm,
    Hku,
    Hkpd,
    Hkcc,
    Hkdd,
    ShCtx,
    Hkcr32,
    Hkcr64,
    HkcrAny,
    Hkcu32,
    Hkcu64,
    HkcuAny,
    Hklm32,
    Hklm64,
    HklmAny,
    ShCtx32,
    ShCtx64,
    ShCtxAny,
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
    /// Exact raw NSIS `HKEY` integer encoding (`Source/exehead/fileform.h`).
    pub const fn to_nsis_raw(self) -> u32 {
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

    /// Raw NSIS `i32` operand encoding for `Entry::offsets`.
    #[inline]
    pub const fn to_nsis_i32(self) -> i32 {
        self.to_nsis_raw() as i32
    }

    /// Base hive without forced WOW64 view bits (`REGROOTVIEW32` / `REGROOTVIEW64`).
    pub const fn base_raw(self) -> u32 {
        self.to_nsis_raw() & !REGROOTVIEW_ANY
    }

    /// WOW64 SAM view bits shifted via `REGROOTVIEWTOSAMVIEW` (`(raw & (32|64)) >> 21`).
    pub const fn sam_view_bits(self) -> u32 {
        (self.to_nsis_raw() & REGROOTVIEW_ANY) >> 21
    }

    /// Parse standard NSIS registry root key names (`HKLM`, `HKEY_LOCAL_MACHINE`, `HKCU64`, `SHCTX`, ...).
    pub fn parse_nsis(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "HKCR" | "HKEY_CLASSES_ROOT" => Some(Self::Hkcr),
            "HKCU" | "HKEY_CURRENT_USER" => Some(Self::Hkcu),
            "HKLM" | "HKEY_LOCAL_MACHINE" => Some(Self::Hklm),
            "HKU" | "HKEY_USERS" => Some(Self::Hku),
            "HKPD" | "HKEY_PERFORMANCE_DATA" => Some(Self::Hkpd),
            "HKCC" | "HKEY_CURRENT_CONFIG" => Some(Self::Hkcc),
            "HKDD" | "HKEY_DYN_DATA" => Some(Self::Hkdd),
            "SHCTX" | "SHELL_CONTEXT" => Some(Self::ShCtx),
            "HKCR32" => Some(Self::Hkcr32),
            "HKCR64" => Some(Self::Hkcr64),
            "HKCRANY" => Some(Self::HkcrAny),
            "HKCU32" => Some(Self::Hkcu32),
            "HKCU64" => Some(Self::Hkcu64),
            "HKCUANY" => Some(Self::HkcuAny),
            "HKLM32" => Some(Self::Hklm32),
            "HKLM64" => Some(Self::Hklm64),
            "HKLMANY" => Some(Self::HklmAny),
            "SHCTX32" => Some(Self::ShCtx32),
            "SHCTX64" => Some(Self::ShCtx64),
            "SHCTXANY" => Some(Self::ShCtxAny),
            _ => None,
        }
    }
}

/// Win32 `MessageBox` flags bitmask (`MB_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
        match s.to_ascii_uppercase().as_str() {
            "IDOK" => Some(Self::IdOk),
            "IDCANCEL" => Some(Self::IdCancel),
            "IDABORT" => Some(Self::IdAbort),
            "IDRETRY" => Some(Self::IdRetry),
            "IDIGNORE" => Some(Self::IdIgnore),
            "IDYES" => Some(Self::IdYes),
            "IDNO" => Some(Self::IdNo),
            _ => None,
        }
    }
}

/// Win32 `ShowWindow` commands (`SW_*`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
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
        match s.to_ascii_uppercase().as_str() {
            "SW_HIDE" => Some(Self::Hide),
            "SW_SHOWNORMAL" => Some(Self::ShowNormal),
            "SW_SHOWMINIMIZED" => Some(Self::ShowMinimized),
            "SW_SHOWMAXIMIZED" => Some(Self::ShowMaximized),
            "SW_SHOWNOACTIVATE" => Some(Self::ShowNoActivate),
            "SW_SHOW" => Some(Self::Show),
            "SW_MINIMIZE" => Some(Self::Minimize),
            "SW_SHOWMINNOACTIVE" => Some(Self::ShowMinNoActive),
            "SW_SHOWNA" => Some(Self::ShowNa),
            "SW_RESTORE" => Some(Self::Restore),
            "SW_SHOWDEFAULT" => Some(Self::ShowDefault),
            "SW_FORCEMINIMIZE" => Some(Self::ForceMinimize),
            _ => None,
        }
    }
}

/// Target state operand for `EW_SHOWWINDOW` (`ShowWindow` / `HideWindow` / `EnableWindow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShowWindowState {
    Cmd(ShowWindowCmd),
    Expr(StringExpr),
}

/// Win32 file attributes bitmask (`SetFileAttributes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FileAttributes(pub u32);

impl FileAttributes {
    pub const READONLY: Self = Self(0x0000_0001);
    pub const HIDDEN: Self = Self(0x0000_0002);
    pub const SYSTEM: Self = Self(0x0000_0004);
    pub const ARCHIVE: Self = Self(0x0000_0020);
    pub const NORMAL: Self = Self(0x0000_0080);
    pub const TEMPORARY: Self = Self(0x0000_0100);
    pub const OFFLINE: Self = Self(0x0000_1000);

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl BitOr for FileAttributes {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for FileAttributes {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// File overwrite policy for `ExtractFile` (`SetOverwrite`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum OverwriteMode {
    /// Always overwrite existing files (`0`).
    #[default]
    On,
    /// Never overwrite existing files (`1`).
    Off,
    /// Overwrite if possible; skip and set error flag if locked (`2`).
    Try,
    /// Overwrite only if the extracted file's timestamp is newer (`3`).
    IfNewer,
    /// Overwrite if the extracted file's timestamp differs (`4`).
    IfDiff,
}

impl OverwriteMode {
    /// Exact low 3 bits encoded in `EW_EXTRACTFILE` `parm0` (`Source/exehead/exec.c`).
    #[inline]
    pub const fn to_nsis_flag(self) -> u32 {
        match self {
            Self::On => 0,
            Self::Off => 1,
            Self::Try => 2,
            Self::IfNewer => 3,
            Self::IfDiff => 4,
        }
    }
}

/// File open mode for `EW_FOPEN` (`FileOpen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileOpenMode {
    /// Read existing file (`"r"` -> `GENERIC_READ`, `OPEN_EXISTING`).
    Read,
    /// Create/truncate for writing (`"w"` -> `GENERIC_WRITE`, `CREATE_ALWAYS`).
    Write,
    /// Open or create for reading/writing/appending (`"a"` -> `GENERIC_READ | GENERIC_WRITE`, `OPEN_ALWAYS`).
    Append,
}

impl FileOpenMode {
    /// Returns `(dwDesiredAccess, dwCreationDisposition)` matching `script.cpp:4527`.
    pub const fn to_win32_modes(self) -> (u32, u32) {
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_ALWAYS: u32 = 2;
        const OPEN_EXISTING: u32 = 3;
        const OPEN_ALWAYS: u32 = 4;

        match self {
            Self::Read => (GENERIC_READ, OPEN_EXISTING),
            Self::Write => (GENERIC_WRITE, CREATE_ALWAYS),
            Self::Append => (GENERIC_WRITE | GENERIC_READ, OPEN_ALWAYS),
        }
    }
}

/// Seek origin for `EW_FSEEK` (`FileSeek`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum FileSeekOrigin {
    /// From start of file (`FILE_BEGIN = 0`, NSIS `SET`).
    #[default]
    Set = 0,
    /// Relative to current file pointer (`FILE_CURRENT = 1`, NSIS `CUR`).
    Current = 1,
    /// Relative to end of file (`FILE_END = 2`, NSIS `END`).
    End = 2,
}

impl FileSeekOrigin {
    #[inline]
    pub const fn to_i32(self) -> i32 {
        self as i32
    }
}

/// Arithmetic / bitwise / logical operation for `EW_INTOP` (`IntOp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IntOpKind {
    Add,        // 0: +
    Sub,        // 1: -
    Mul,        // 2: *
    Div,        // 3: /
    BitOr,      // 4: |
    BitAnd,     // 5: &
    BitXor,     // 6: ^
    LogicalNot, // 7: ! (unary)
    LogicalOr,  // 8: ||
    LogicalAnd, // 9: &&
    Mod,        // 10: %
    Shl,        // 11: <<
    Sar,        // 12: >>
    Shr,        // 13: >>>
    /// Bitwise NOT (`~`), lowered by NSIS to `BitXor` with `0xFFFFFFFF` (or `0xFFFFFFFFFFFFFFFF`).
    BitNot,
}

impl IntOpKind {
    /// Returns the runtime `EW_INTOP` `parm3` opcode (`0..=13`), or `None` for `BitNot`
    /// which lowers to `BitXor` with all-ones mask.
    pub const fn to_nsis_op_code(self) -> Option<i32> {
        match self {
            Self::Add => Some(0),
            Self::Sub => Some(1),
            Self::Mul => Some(2),
            Self::Div => Some(3),
            Self::BitOr => Some(4),
            Self::BitAnd => Some(5),
            Self::BitXor => Some(6),
            Self::LogicalNot => Some(7),
            Self::LogicalOr => Some(8),
            Self::LogicalAnd => Some(9),
            Self::Mod => Some(10),
            Self::Shl => Some(11),
            Self::Sar => Some(12),
            Self::Shr => Some(13),
            Self::BitNot => None,
        }
    }

    /// Returns `true` for unary operations (`LogicalNot`, `BitNot`).
    pub const fn is_unary(self) -> bool {
        matches!(self, Self::LogicalNot | Self::BitNot)
    }
}

/// Integer width for `EW_INTCMP` (`IntCmp`, `Int64Cmp`, `IntPtrCmp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum IntCmpWidth {
    #[default]
    Bits32,
    Bits64,
    Ptr,
}

/// Formatting width for `EW_INTFMT` (`IntFmt` vs `Int64Fmt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum IntFmtMode {
    #[default]
    Int32,
    Int64,
}

/// Details print mode (`SetDetailsPrint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetailsPrintMode {
    Both,
    TextOnly,
    ListOnly,
    None,
    LastUsed,
}

impl DetailsPrintMode {
    /// Returns the NSIS `status_update` integer value (`both=0, textonly=2, listonly=4, none=6`),
    /// or `None` for `LastUsed`.
    pub const fn to_nsis_value(self) -> Option<i32> {
        match self {
            Self::Both => Some(0),
            Self::TextOnly => Some(2),
            Self::ListOnly => Some(4),
            Self::None => Some(6),
            Self::LastUsed => None,
        }
    }
}

/// Shell variable context (`SetShellVarContext current|all|lastused`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShellVarContext {
    Current,
    All,
    LastUsed,
}

/// Value specification for `EW_SETFLAG`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlagValue {
    /// Set the flag to an integer/string expression (recording previous value in `last_used`).
    Set(StringExpr),
    /// Restore the flag's `last_used` value (`parm2 = 1`).
    RestoreLastUsed,
    /// Target-architecture-aware registry view (`32`, `64`, `default`, `lastused`) for `AlterRegView`.
    RegView(RegView),
    /// Set the flag while stashing previous value in exehead's internal hack slot (`parm2 = -1`).
    SetWithHackSave(StringExpr),
    /// Restore exehead's internal hack slot (`parm2 = 1, parm3 = -1`).
    RestoreHack,
}

/// Stack operation for `EW_PUSHPOP` (`Push`, `Pop`, `Exch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PushPopOp {
    /// `Push value`
    Push(StringExpr),
    /// `Pop $var`
    Pop(VarRef),
    /// `Exch N` (exchange top of stack with N-th item below top; `N = 1` for plain `Exch`)
    ExchStack(u32),
    /// `Exch $var` (exchange top of stack with `$var`; lowers to `Push $var`, `Exch 1`, `Pop $var`)
    ExchVar(VarRef),
}

/// `wParam` / `lParam` argument for `EW_SENDMESSAGE` (`SendMessage`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendMessageParam {
    /// Integer expression (evaluated via `GetIntPtrFromParm`).
    Int(StringExpr),
    /// String pointer (`STR:...`, passed as `LPTSTR` pointer).
    Str(StringExpr),
}

/// Target control for `EW_LOADANDSETIMAGE` (`SetBrandingImage` / `LoadAndSetImage`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageControlTarget {
    /// Direct window handle expression (`LASIF_HWND` set).
    Hwnd(StringExpr),
    /// Child control dialog ID resolved via `GetDlgItem(g_hwnd, id)` (`LASIF_HWND` clear).
    DlgItemId(u16),
    /// Default branding image control ID discovered from the UI dialog (`SetBrandingImage`).
    DefaultBrandingImage,
}

/// Win32 `IMAGE_*` type for `EW_LOADANDSETIMAGE`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ImageType {
    #[default]
    Bitmap = 0,
    Icon = 1,
    Cursor = 2,
}

impl ImageType {
    #[inline]
    pub const fn to_u32(self) -> u32 {
        self as u32
    }
}

/// Image identifier for `EW_LOADANDSETIMAGE` (`LASIF_STRID` vs numeric resource ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageId {
    /// String path or resource name (`LASIF_STRID` set).
    String(StringExpr),
    /// Numeric PE resource ID (`MAKEINTRESOURCE(id)`).
    ResourceId(u16),
}

/// Invocation mode for `EW_REGISTERDLL` (`RegDLL`, `UnRegDLL`, `CallInstDLL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DllCallMode {
    /// COM registration (`RegDLL`, displays `^Registering`).
    Register,
    /// COM unregistration (`UnRegDLL`, displays `^Unregistering`).
    Unregister,
    /// NSIS plugin ABI call (`CallInstDLL`, `parm2 = 0`).
    PluginCall,
}

/// Action for `EW_WRITEINI` (`WriteINIStr`, `DeleteINIStr`, `DeleteINISec`, `FlushINI`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IniWriteAction {
    WriteStr {
        section: StringExpr,
        key: StringExpr,
        value: StringExpr,
    },
    DeleteStr {
        section: StringExpr,
        key: StringExpr,
    },
    DeleteSection {
        section: StringExpr,
    },
    Flush,
}

/// Action for `EW_DELREG` (`DeleteRegValue` vs `DeleteRegKey`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DelRegAction {
    /// Delete a registry value (`DeleteRegValue`).
    Value(StringExpr),
    /// Delete a registry key (`DeleteRegKey`).
    Key {
        /// `/ifnosubkeys` (or `/ifempty` when both flags are true).
        #[serde(default)]
        only_if_no_subkeys: bool,
        /// `/ifnovalues` (or `/ifempty` when both flags are true).
        #[serde(default)]
        only_if_no_values: bool,
    },
}

/// Binary payload source for `WriteRegBin` / `WriteRegMultiStr` / `WriteRegNone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegBinaryData {
    /// Pre-registered asset inside [`crate::ir::InstallerIr::datablock`].
    Asset(DatablockRef),
    /// Inline raw bytes (added to datablock by the backend compiler).
    Inline(Vec<u8>),
}

/// Typed value written by `EW_WRITEREG`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegWriteValue {
    /// `WriteRegStr` (`REG_SZ`).
    Str(StringExpr),
    /// `WriteRegExpandStr` (`REG_EXPAND_SZ`).
    ExpandStr(StringExpr),
    /// `WriteRegDWORD` (`REG_DWORD`).
    Dword(StringExpr),
    /// `WriteRegBin` (`REG_BINARY`).
    Binary(RegBinaryData),
    /// `WriteRegMultiStr` (`REG_MULTI_SZ`).
    MultiStr(RegBinaryData),
    /// `WriteRegNone` (`REG_NONE`).
    None(RegBinaryData),
}

/// Operation for `EW_SECTIONSET` (`SectionSet*` / `SectionGet*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SectionSetMode {
    SetText(StringExpr),
    GetText(VarRef),
    SetFlags(StringExpr),
    GetFlags(VarRef),
    SetInstTypes(StringExpr),
    GetInstTypes(VarRef),
    SetSize(StringExpr),
    GetSize(VarRef),
}

/// Operation for `EW_INSTTYPESET` (`InstTypeSetText`, `InstTypeGetText`, `SetCurInstType`, `GetCurInstType`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstTypeSetMode {
    SetText { index: StringExpr, text: StringExpr },
    GetText { index: StringExpr, output: VarRef },
    SetCurrent { index: StringExpr },
    GetCurrent { output: VarRef },
}

/// Windows version field queried by `GetWinVer` (`EW_GETOSINFO` with `GETOSINFO_READMEMORY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WinVerField {
    Major,
    Minor,
    Build,
    ServicePack,
    Product,
    NtddiMajMin,
}

/// Operation for `EW_GETOSINFO` (`GetKnownFolderPath`, `GetWinVer`, `ReadMemory`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GetOsInfoOp {
    /// `GetKnownFolderPath $out "{GUID}"`.
    KnownFolderPath { folder_id: StringExpr },
    /// `GetWinVer $out field`.
    WinVer(WinVerField),
    /// `ReadMemory $out address size_spec`.
    ReadMemory { address: StringExpr, spec: StringExpr },
}

/// A single statement inside a section or function body: either a symbolic label or an instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrStmt {
    /// Symbolic jump/call label (labels starting with `.` are program-global in NSIS).
    Label(String),
    /// Strongly-typed NSIS VM instruction.
    Instruction(IrInstruction),
}

impl From<IrInstruction> for IrStmt {
    fn from(inst: IrInstruction) -> Self {
        Self::Instruction(inst)
    }
}

/// Complete, strongly-typed IR instruction set covering all 72 [`crate::format::Opcode`] (`EW_*`)
/// discriminants with symbolic operands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrInstruction {
    /// `EW_INVALID_OPCODE` (0): sentinel invalid opcode.
    InvalidOpcode,

    /// `EW_RET` (1): `Return` from current function or section.
    Ret,

    /// `EW_NOP` (2): `Nop` (advance to next instruction).
    Nop,

    /// `EW_NOP` (2): `Goto target` (unconditional jump).
    Goto { target: JumpTarget },

    /// `EW_ABORT` (3): `Abort [message]`.
    Abort {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<StringExpr>,
    },

    /// `EW_QUIT` (4): `Quit`.
    Quit,

    /// `EW_CALL` (5): `Call function | :label | $var`.
    Call { target: CallTarget },

    /// `EW_UPDATETEXT` (6): `DetailPrint text`.
    DetailPrint {
        text: StringExpr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        update_flag: Option<i32>,
    },

    /// `EW_SLEEP` (7): `Sleep duration_ms`.
    Sleep { duration_ms: StringExpr },

    /// `EW_BRINGTOFRONT` (8): `BringToFront`.
    BringToFront,

    /// `EW_CHDETAILSVIEW` (9): `SetDetailsView`.
    SetDetailsView {
        list_action: ShowWindowCmd,
        button_action: ShowWindowCmd,
    },

    /// `EW_SETFILEATTRIBUTES` (10): `SetFileAttributes path attributes`.
    SetFileAttributes {
        path: StringExpr,
        attributes: FileAttributes,
    },

    /// `EW_CREATEDIR` (11): `CreateDirectory` / `SetOutPath` (and restricted-ACL plugins dir).
    CreateDir {
        path: StringExpr,
        /// `true` for `SetOutPath` (updates `$OUTDIR` and current working directory).
        #[serde(default)]
        set_out_path: bool,
        /// `true` to lock down directory ACL for administrators (`InitPluginsDir`).
        #[serde(default)]
        restrict_acl: bool,
    },

    /// `EW_IFFILEEXISTS` (12): `IfFileExists path if_exists [if_not_exists]`.
    IfFileExists {
        path: StringExpr,
        if_exists: JumpTarget,
        #[serde(default)]
        if_not_exists: JumpTarget,
    },

    /// `EW_SETFLAG` (13): sets or restores an [`ExecFlagId`].
    SetFlag { flag: ExecFlagId, value: FlagValue },

    /// `EW_IFFLAG` (14): branches on an [`ExecFlagId`] and applies `new_value_mask` (`&=`).
    IfFlag {
        flag: ExecFlagId,
        if_set: JumpTarget,
        #[serde(default)]
        if_not_set: JumpTarget,
        /// Bitmask ANDed into the flag after testing (`0` clears it, `-1` preserves it).
        new_value_mask: i32,
    },

    /// `EW_GETFLAG` (15): reads an [`ExecFlagId`] into `output`.
    GetFlag { output: VarRef, flag: ExecFlagId },

    /// `EW_RENAME` (16): `Rename [/REBOOTOK] source dest`.
    Rename {
        source: StringExpr,
        dest: StringExpr,
        #[serde(default)]
        reboot_ok: bool,
    },

    /// `EW_GETFULLPATHNAME` (17): `GetFullPathName [/SHORT] output input`.
    GetFullPathName {
        output: VarRef,
        input: StringExpr,
        #[serde(default)]
        short_name: bool,
    },

    /// `EW_SEARCHPATH` (18): `SearchPath output filename`.
    SearchPath { output: VarRef, filename: StringExpr },

    /// `EW_GETTEMPFILENAME` (19): `GetTempFileName output base_dir`.
    GetTempFileName { output: VarRef, base_dir: StringExpr },

    /// `EW_EXTRACTFILE` (20): extract `asset` from datablock to `output_name`.
    ExtractFile {
        output_name: StringExpr,
        asset: DatablockRef,
        #[serde(default)]
        overwrite: OverwriteMode,
        #[serde(default = "default_true")]
        allow_skip_files: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp: Option<FileTimestamp>,
        /// Whether this file contributes to its enclosing section's disk size (`false` for
        /// temporary plugin DLLs extracted to `$PLUGINSDIR`).
        #[serde(default = "default_true")]
        add_size: bool,
    },

    /// `EW_DELETEFILE` (21): `Delete [/REBOOTOK] path`.
    DeleteFile {
        path: StringExpr,
        #[serde(default)]
        reboot_ok: bool,
    },

    /// `EW_MESSAGEBOX` (22): `MessageBox flags text [/SD silent_default] [ret1 jump1 [ret2 jump2]]`.
    MessageBox {
        flags: MessageBoxFlags,
        text: StringExpr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        silent_default: Option<MessageBoxReturn>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_return1: Option<(MessageBoxReturn, JumpTarget)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_return2: Option<(MessageBoxReturn, JumpTarget)>,
    },

    /// `EW_RMDIR` (23): `RMDir [/r] [/REBOOTOK] path`.
    RmDir {
        path: StringExpr,
        #[serde(default)]
        recursive: bool,
        #[serde(default)]
        reboot_ok: bool,
    },

    /// `EW_STRLEN` (24): `StrLen output input`.
    StrLen { output: VarRef, input: StringExpr },

    /// `EW_ASSIGNVAR` (25): `StrCpy` / `UnsafeStrCpy`.
    AssignVar {
        target: VarRef,
        value: StringExpr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_len: Option<StringExpr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_offset: Option<StringExpr>,
        #[serde(default)]
        unsafe_write: bool,
    },

    /// `EW_STRCMP` (26): `StrCmp` / `StrCmpS`.
    StrCmp {
        lhs: StringExpr,
        rhs: StringExpr,
        if_equal: JumpTarget,
        #[serde(default)]
        if_not_equal: JumpTarget,
        #[serde(default)]
        case_sensitive: bool,
    },

    /// `EW_READENVSTR` (27): `ReadEnvStr` (`fail_if_unexpanded = true`) / `ExpandEnvStrings` (`false`).
    ReadEnvStr {
        output: VarRef,
        input: StringExpr,
        #[serde(default)]
        fail_if_unexpanded: bool,
    },

    /// `EW_INTCMP` (28): `IntCmp` / `IntCmpU` / `Int64Cmp` / `Int64CmpU` / `IntPtrCmp` / `IntPtrCmpU`.
    IntCmp {
        lhs: StringExpr,
        rhs: StringExpr,
        if_equal: JumpTarget,
        #[serde(default)]
        if_less: JumpTarget,
        #[serde(default)]
        if_greater: JumpTarget,
        #[serde(default)]
        unsigned: bool,
        #[serde(default)]
        width: IntCmpWidth,
    },

    /// `EW_INTOP` (29): `IntOp output lhs op [rhs]`.
    IntOp {
        output: VarRef,
        lhs: StringExpr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rhs: Option<StringExpr>,
        op: IntOpKind,
    },

    /// `EW_INTFMT` (30): `IntFmt` / `Int64Fmt`.
    IntFmt {
        output: VarRef,
        format: StringExpr,
        input: StringExpr,
        #[serde(default)]
        mode: IntFmtMode,
    },

    /// `EW_PUSHPOP` (31): `Push` / `Pop` / `Exch`.
    PushPop(PushPopOp),

    /// `EW_FINDWINDOW` (32): `FindWindow output class [title] [parent] [after]`.
    FindWindow {
        output: VarRef,
        class: StringExpr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<StringExpr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<StringExpr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<StringExpr>,
    },

    /// `EW_SENDMESSAGE` (33): `SendMessage hwnd msg wparam lparam [output] [/TIMEOUT=ms]`.
    SendMessage {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<VarRef>,
        hwnd: StringExpr,
        msg: StringExpr,
        wparam: SendMessageParam,
        lparam: SendMessageParam,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u32>,
    },

    /// `EW_ISWINDOW` (34): `IsWindow hwnd if_window [if_not_window]`.
    IsWindow {
        hwnd: StringExpr,
        if_window: JumpTarget,
        #[serde(default)]
        if_not_window: JumpTarget,
    },

    /// `EW_GETDLGITEM` (35): `GetDlgItem output dialog item_id`.
    GetDlgItem {
        output: VarRef,
        dialog: StringExpr,
        item_id: StringExpr,
    },

    /// `EW_SETCTLCOLORS` (36): `SetCtlColors hwnd colors_index` (indexes `ProgramIr::ctl_colors`).
    SetCtlColors {
        hwnd: StringExpr,
        colors_index: usize,
    },

    /// `EW_LOADANDSETIMAGE` (37): `SetBrandingImage` / `LoadAndSetImage`.
    LoadAndSetImage {
        control: ImageControlTarget,
        image_type: ImageType,
        lr_flags: u32,
        image_id: ImageId,
        #[serde(default)]
        exe_resource: bool,
        #[serde(default)]
        fit_width: bool,
        #[serde(default)]
        fit_height: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<VarRef>,
    },

    /// `EW_CREATEFONT` (38): `CreateFont output face_name [height] [weight] [/ITALIC] [/UNDERLINE] [/STRIKE]`.
    CreateFont {
        output: VarRef,
        face_name: StringExpr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        height: Option<StringExpr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        weight: Option<StringExpr>,
        #[serde(default)]
        italic: bool,
        #[serde(default)]
        underline: bool,
        #[serde(default)]
        strike_out: bool,
    },

    /// `EW_SHOWWINDOW` (39): `ShowWindow`, `HideWindow`, or `EnableWindow`.
    ShowWindow {
        hwnd: StringExpr,
        state: ShowWindowState,
        #[serde(default)]
        is_hide_window: bool,
        #[serde(default)]
        enable_window: bool,
    },

    /// `EW_SHELLEXEC` (40): `ExecShell` / `ExecShellWait`.
    ShellExec {
        verb: StringExpr,
        file: StringExpr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parameters: Option<StringExpr>,
        #[serde(default)]
        show_cmd: ShowWindowCmd,
        #[serde(default)]
        wait: bool,
        /// Additional Win32 `SEE_MASK_*` flags (e.g., `/INVOKEIDLIST`, `/DOENVSUBST`).
        #[serde(default)]
        see_mask_flags: u32,
        /// When `true`, omit `SEE_MASK_FLAG_NO_UI` so Windows may display error dialogs.
        #[serde(default)]
        allow_error_ui: bool,
    },

    /// `EW_EXECUTE` (41): `Exec` / `ExecWait`.
    Execute {
        command_line: StringExpr,
        #[serde(default)]
        wait: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code_output: Option<VarRef>,
    },

    /// `EW_GETFILETIME` (42): `GetFileTime file high_output low_output`.
    GetFileTime {
        file: StringExpr,
        high_output: VarRef,
        low_output: VarRef,
    },

    /// `EW_GETDLLVERSION` (43): `GetDLLVersion [/ProductVersion] file high_output low_output`.
    GetDllVersion {
        file: StringExpr,
        high_output: VarRef,
        low_output: VarRef,
        #[serde(default)]
        product_version: bool,
    },

    /// `EW_REGISTERDLL` (44): `RegDLL` / `UnRegDLL` / `CallInstDLL`.
    RegisterDll {
        dll_path: StringExpr,
        function: StringExpr,
        mode: DllCallMode,
        #[serde(default)]
        no_unload: bool,
        #[serde(default)]
        use_loaded_module: bool,
    },

    /// `EW_CREATESHORTCUT` (45): `CreateShortcut`.
    CreateShortcut {
        link_path: StringExpr,
        target_path: StringExpr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parameters: Option<StringExpr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon_file: Option<StringExpr>,
        #[serde(default)]
        icon_index: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        show_cmd: Option<ShowWindowCmd>,
        #[serde(default)]
        hotkey: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<StringExpr>,
        #[serde(default)]
        no_working_dir: bool,
    },

    /// `EW_COPYFILES` (46): `CopyFiles [/SILENT] [/FILESONLY] source dest [size_kb]`.
    CopyFiles {
        source: StringExpr,
        dest: StringExpr,
        #[serde(default)]
        silent: bool,
        #[serde(default)]
        files_only: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size_kb: Option<u32>,
    },

    /// `EW_REBOOT` (47): `Reboot`.
    Reboot,

    /// `EW_WRITEINI` (48): `WriteINIStr` / `DeleteINIStr` / `DeleteINISec` / `FlushINI`.
    WriteIni {
        ini_file: StringExpr,
        action: IniWriteAction,
    },

    /// `EW_READINISTR` (49): `ReadINIStr output ini_file section key`.
    ReadIniStr {
        output: VarRef,
        ini_file: StringExpr,
        section: StringExpr,
        key: StringExpr,
    },

    /// `EW_DELREG` (50): `DeleteRegValue` / `DeleteRegKey`.
    DelReg {
        root: RegRoot,
        subkey: StringExpr,
        action: DelRegAction,
    },

    /// `EW_WRITEREG` (51): `WriteRegStr` / `WriteRegExpandStr` / `WriteRegDWORD` / `WriteRegBin` / `WriteRegMultiStr` / `WriteRegNone`.
    WriteReg {
        root: RegRoot,
        subkey: StringExpr,
        value_name: StringExpr,
        value: RegWriteValue,
    },

    /// `EW_READREGSTR` (52): `ReadRegStr` (`as_dword = false`) / `ReadRegDWORD` (`as_dword = true`).
    ReadRegStr {
        output: VarRef,
        root: RegRoot,
        subkey: StringExpr,
        value_name: StringExpr,
        #[serde(default)]
        as_dword: bool,
    },

    /// `EW_REGENUM` (53): `EnumRegKey` (`enumerate_keys = true`) / `EnumRegValue` (`false`).
    RegEnum {
        output: VarRef,
        root: RegRoot,
        subkey: StringExpr,
        index: StringExpr,
        #[serde(default)]
        enumerate_keys: bool,
    },

    /// `EW_FCLOSE` (54): `FileClose handle`.
    FileClose { handle: VarRef },

    /// `EW_FOPEN` (55): `FileOpen handle_output path mode`.
    FileOpen {
        handle_output: VarRef,
        path: StringExpr,
        mode: FileOpenMode,
    },

    /// `EW_FPUTS` (56): `FileWrite` (`write_byte = false`) / `FileWriteByte` (`true`).
    FileWrite {
        handle: VarRef,
        data: StringExpr,
        #[serde(default)]
        write_byte: bool,
    },

    /// `EW_FGETS` (57): `FileRead` (`read_byte = false`) / `FileReadByte` (`true`).
    FileRead {
        handle: VarRef,
        output: VarRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_len: Option<StringExpr>,
        #[serde(default)]
        read_byte: bool,
    },

    /// `EW_FSEEK` (58): `FileSeek handle offset origin [position_output]`.
    FileSeek {
        handle: VarRef,
        offset: StringExpr,
        #[serde(default)]
        origin: FileSeekOrigin,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        position_output: Option<VarRef>,
    },

    /// `EW_FINDCLOSE` (59): `FindClose handle`.
    FindClose { handle: VarRef },

    /// `EW_FINDNEXT` (60): `FindNext handle filename_output`.
    FindNext {
        handle: VarRef,
        filename_output: VarRef,
    },

    /// `EW_FINDFIRST` (61): `FindFirst handle_output filename_output filespec`.
    FindFirst {
        handle_output: VarRef,
        filename_output: VarRef,
        filespec: StringExpr,
    },

    /// `EW_WRITEUNINSTALLER` (62): `WriteUninstaller path`.
    WriteUninstaller { path: StringExpr },

    /// `EW_SECTIONSET` (63): `SectionSet*` / `SectionGet*`.
    SectionSet {
        section: SectionRef,
        mode: SectionSetMode,
    },

    /// `EW_INSTTYPESET` (64): `InstTypeSetText` / `InstTypeGetText` / `SetCurInstType` / `GetCurInstType`.
    InstTypeSet { mode: InstTypeSetMode },

    /// `EW_GETOSINFO` (65): `GetKnownFolderPath` / `GetWinVer` / `ReadMemory`.
    GetOsInfo { output: VarRef, op: GetOsInfoOp },

    /// `EW_RESERVEDOPCODE` (66): reserved custom opcode slot.
    ReservedOpcode {
        #[serde(default)]
        operands: [i32; 6],
    },

    /// `EW_LOCKWINDOW` (67): `LockWindow on|off` (`locked = true` corresponds to `LockWindow on`).
    LockWindow { locked: bool },

    /// `EW_FPUTWS` (68): `FileWriteUTF16LE` / `FileWriteWord` (Unicode installers only).
    FileWriteUtf16Le {
        handle: VarRef,
        data: StringExpr,
        #[serde(default)]
        write_word: bool,
        #[serde(default)]
        write_bom: bool,
    },

    /// `EW_FGETWS` (69): `FileReadUTF16LE` / `FileReadWord` (Unicode installers only).
    FileReadUtf16Le {
        handle: VarRef,
        output: VarRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_len: Option<StringExpr>,
        #[serde(default)]
        read_word: bool,
    },

    /// `EW_GETLABELADDR` (70): compiler pseudo-opcode resolved to `EW_ASSIGNVAR`.
    GetLabelAddr { output: VarRef, target: JumpTarget },

    /// `EW_GETFUNCTIONADDR` (71): compiler pseudo-opcode resolved to `EW_ASSIGNVAR`.
    GetFunctionAddr {
        output: VarRef,
        function: FunctionRef,
    },
}

fn default_true() -> bool {
    true
}

impl IrInstruction {
    /// Returns the exact [`crate::format::Opcode`] (`EW_*`) corresponding to this IR instruction.
    ///
    /// All 72 `crate::format::Opcode` discriminants (`0..=71`) are mapped 1:1.
    pub const fn opcode(&self) -> Opcode {
        match self {
            Self::InvalidOpcode => Opcode::InvalidOpcode,
            Self::Ret => Opcode::Ret,
            Self::Nop | Self::Goto { .. } => Opcode::Nop,
            Self::Abort { .. } => Opcode::Abort,
            Self::Quit => Opcode::Quit,
            Self::Call { .. } => Opcode::Call,
            Self::DetailPrint { .. } => Opcode::UpdateText,
            Self::Sleep { .. } => Opcode::Sleep,
            Self::BringToFront => Opcode::BringToFront,
            Self::SetDetailsView { .. } => Opcode::ChDetailsView,
            Self::SetFileAttributes { .. } => Opcode::SetFileAttributes,
            Self::CreateDir { .. } => Opcode::CreateDir,
            Self::IfFileExists { .. } => Opcode::IfFileExists,
            Self::SetFlag { .. } => Opcode::SetFlag,
            Self::IfFlag { .. } => Opcode::IfFlag,
            Self::GetFlag { .. } => Opcode::GetFlag,
            Self::Rename { .. } => Opcode::Rename,
            Self::GetFullPathName { .. } => Opcode::GetFullPathName,
            Self::SearchPath { .. } => Opcode::SearchPath,
            Self::GetTempFileName { .. } => Opcode::GetTempFileName,
            Self::ExtractFile { .. } => Opcode::ExtractFile,
            Self::DeleteFile { .. } => Opcode::DeleteFile,
            Self::MessageBox { .. } => Opcode::MessageBox,
            Self::RmDir { .. } => Opcode::RmDir,
            Self::StrLen { .. } => Opcode::StrLen,
            Self::AssignVar { .. } => Opcode::AssignVar,
            Self::StrCmp { .. } => Opcode::StrCmp,
            Self::ReadEnvStr { .. } => Opcode::ReadEnvStr,
            Self::IntCmp { .. } => Opcode::IntCmp,
            Self::IntOp { .. } => Opcode::IntOp,
            Self::IntFmt { .. } => Opcode::IntFmt,
            Self::PushPop(_) => Opcode::PushPop,
            Self::FindWindow { .. } => Opcode::FindWindow,
            Self::SendMessage { .. } => Opcode::SendMessage,
            Self::IsWindow { .. } => Opcode::IsWindow,
            Self::GetDlgItem { .. } => Opcode::GetDlgItem,
            Self::SetCtlColors { .. } => Opcode::SetCtlColors,
            Self::LoadAndSetImage { .. } => Opcode::LoadAndSetImage,
            Self::CreateFont { .. } => Opcode::CreateFont,
            Self::ShowWindow { .. } => Opcode::ShowWindow,
            Self::ShellExec { .. } => Opcode::ShellExec,
            Self::Execute { .. } => Opcode::Execute,
            Self::GetFileTime { .. } => Opcode::GetFileTime,
            Self::GetDllVersion { .. } => Opcode::GetDllVersion,
            Self::RegisterDll { .. } => Opcode::RegisterDll,
            Self::CreateShortcut { .. } => Opcode::CreateShortcut,
            Self::CopyFiles { .. } => Opcode::CopyFiles,
            Self::Reboot => Opcode::Reboot,
            Self::WriteIni { .. } => Opcode::WriteIni,
            Self::ReadIniStr { .. } => Opcode::ReadIniStr,
            Self::DelReg { .. } => Opcode::DelReg,
            Self::WriteReg { .. } => Opcode::WriteReg,
            Self::ReadRegStr { .. } => Opcode::ReadRegStr,
            Self::RegEnum { .. } => Opcode::RegEnum,
            Self::FileClose { .. } => Opcode::FClose,
            Self::FileOpen { .. } => Opcode::FOpen,
            Self::FileWrite { .. } => Opcode::FPuts,
            Self::FileRead { .. } => Opcode::FGets,
            Self::FileSeek { .. } => Opcode::FSeek,
            Self::FindClose { .. } => Opcode::FindClose,
            Self::FindNext { .. } => Opcode::FindNext,
            Self::FindFirst { .. } => Opcode::FindFirst,
            Self::WriteUninstaller { .. } => Opcode::WriteUninstaller,
            Self::SectionSet { .. } => Opcode::SectionSet,
            Self::InstTypeSet { .. } => Opcode::InstTypeSet,
            Self::GetOsInfo { .. } => Opcode::GetOsInfo,
            Self::ReservedOpcode { .. } => Opcode::ReservedOpcode,
            Self::LockWindow { .. } => Opcode::LockWindow,
            Self::FileWriteUtf16Le { .. } => Opcode::FPutWs,
            Self::FileReadUtf16Le { .. } => Opcode::FGetWs,
            Self::GetLabelAddr { .. } => Opcode::GetLabelAddr,
            Self::GetFunctionAddr { .. } => Opcode::GetFunctionAddr,
        }
    }

    // =========================================================================
    // Convenience constructors for common NSIS instructions
    // =========================================================================

    /// `SetOutPath path` (`EW_CREATEDIR` with `set_out_path = true`).
    pub fn set_out_path(path: impl Into<StringExpr>) -> Self {
        Self::CreateDir {
            path: path.into(),
            set_out_path: true,
            restrict_acl: false,
        }
    }

    /// `CreateDirectory path` (`EW_CREATEDIR` with `set_out_path = false`).
    pub fn create_directory(path: impl Into<StringExpr>) -> Self {
        Self::CreateDir {
            path: path.into(),
            set_out_path: false,
            restrict_acl: false,
        }
    }

    /// `SetDetailsView show`.
    pub const fn set_details_view_show() -> Self {
        Self::SetDetailsView {
            list_action: ShowWindowCmd::ShowNa,
            button_action: ShowWindowCmd::Hide,
        }
    }

    /// `SetDetailsView hide`.
    pub const fn set_details_view_hide() -> Self {
        Self::SetDetailsView {
            list_action: ShowWindowCmd::Hide,
            button_action: ShowWindowCmd::ShowNa,
        }
    }

    /// `ClearErrors`.
    pub fn clear_errors() -> Self {
        Self::SetFlag {
            flag: ExecFlagId::ExecError,
            value: FlagValue::Set(StringExpr::from("0")),
        }
    }

    /// `SetErrors`.
    pub fn set_errors() -> Self {
        Self::SetFlag {
            flag: ExecFlagId::ExecError,
            value: FlagValue::Set(StringExpr::from("1")),
        }
    }

    /// `IfErrors if_errors if_no_errors` (clears error flag).
    pub fn if_errors(if_errors: JumpTarget, if_no_errors: JumpTarget) -> Self {
        Self::IfFlag {
            flag: ExecFlagId::ExecError,
            if_set: if_errors,
            if_not_set: if_no_errors,
            new_value_mask: 0,
        }
    }

    /// `IfAbort if_abort if_no_abort` (preserves abort flag).
    pub fn if_abort(if_abort: JumpTarget, if_no_abort: JumpTarget) -> Self {
        Self::IfFlag {
            flag: ExecFlagId::Abort,
            if_set: if_abort,
            if_not_set: if_no_abort,
            new_value_mask: -1,
        }
    }

    /// `IfSilent if_silent if_not_silent`.
    pub fn if_silent(if_silent: JumpTarget, if_not_silent: JumpTarget) -> Self {
        Self::IfFlag {
            flag: ExecFlagId::Silent,
            if_set: if_silent,
            if_not_set: if_not_silent,
            new_value_mask: -1,
        }
    }

    /// `SetAutoClose true|false`.
    pub fn set_auto_close(enabled: bool) -> Self {
        Self::SetFlag {
            flag: ExecFlagId::Autoclose,
            value: FlagValue::Set(StringExpr::from(if enabled { "1" } else { "0" })),
        }
    }

    /// `SetSilent silent|normal`.
    pub fn set_silent(silent: bool) -> Self {
        Self::SetFlag {
            flag: ExecFlagId::Silent,
            value: FlagValue::Set(StringExpr::from(if silent { "1" } else { "0" })),
        }
    }

    /// `SetRebootFlag true|false`.
    pub fn set_reboot_flag(reboot: bool) -> Self {
        Self::SetFlag {
            flag: ExecFlagId::ExecReboot,
            value: FlagValue::Set(StringExpr::from(if reboot { "1" } else { "0" })),
        }
    }

    /// `SetShellVarContext current|all|lastused`.
    pub fn set_shell_var_context(ctx: ShellVarContext) -> Self {
        let value = match ctx {
            ShellVarContext::Current => FlagValue::Set(StringExpr::from("0")),
            ShellVarContext::All => FlagValue::Set(StringExpr::from("1")),
            ShellVarContext::LastUsed => FlagValue::RestoreLastUsed,
        };
        Self::SetFlag {
            flag: ExecFlagId::AllUserVar,
            value,
        }
    }

    /// `SetRegView 32|64|default|lastused`.
    pub fn set_reg_view(view: RegView) -> Self {
        let value = match view {
            RegView::LastUsed => FlagValue::RestoreLastUsed,
            other => FlagValue::RegView(other),
        };
        Self::SetFlag {
            flag: ExecFlagId::AlterRegView,
            value,
        }
    }

    /// `SetDetailsPrint both|textonly|listonly|none|lastused`.
    pub fn set_details_print(mode: DetailsPrintMode) -> Self {
        let value = match mode.to_nsis_value() {
            Some(v) => FlagValue::Set(StringExpr::from(v)),
            None => FlagValue::RestoreLastUsed,
        };
        Self::SetFlag {
            flag: ExecFlagId::StatusUpdate,
            value,
        }
    }

    /// `SetErrorLevel level`.
    pub fn set_error_level(level: impl Into<StringExpr>) -> Self {
        Self::SetFlag {
            flag: ExecFlagId::ErrLvl,
            value: FlagValue::Set(level.into()),
        }
    }

    /// `HideWindow`.
    pub fn hide_window() -> Self {
        Self::ShowWindow {
            hwnd: StringExpr::var(&VarRef::hwnd_parent()),
            state: ShowWindowState::Cmd(ShowWindowCmd::Hide),
            is_hide_window: true,
            enable_window: false,
        }
    }

    /// `EnableWindow hwnd enable`.
    pub fn enable_window(hwnd: impl Into<StringExpr>, enable: impl Into<StringExpr>) -> Self {
        Self::ShowWindow {
            hwnd: hwnd.into(),
            state: ShowWindowState::Expr(enable.into()),
            is_hide_window: false,
            enable_window: true,
        }
    }
}
