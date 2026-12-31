//! Typed declarative statement ([`Stmt`]) and expression ([`Expr`]) AST for [`crate::spec::InstallerSpec`].
//!
//! Compiles directly into [`rsis_core::vm::VmModule`] bytecode with zero `.nsi` string generation.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::spec::model::{
    EnvScopeSpec, KnownFolderSpec, NsDialogOpSpec, OverwriteModeSpec, RegRootSpec,
    RegValueKindSpec, ShortcutSpec, ShowWindowCmdSpec, StartMenuOpSpec, UserInfoOpSpec,
};

/// Built-in runtime variable referenced inside [`Expr::Builtin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum BuiltinVarSpec {
    InstDir,
    OutDir,
    OrigOutDir,
    ExeDir,
    ExePath,
    ExeFile,
    TempDir,
    PluginsDir,
    Language,
    CmdLine,
    HwndParent,
    ClickText,
    AppName,
    Silent,
    RebootFlag,
    ErrorFlag,
    AbortFlag,
    InstDirError,
    ShellContextAllUsers,
    RegView,
    OverwriteMode,
    DetailsPrint,
    AllowSkipFiles,
    AutoClose,
    CurrentPage,
}

impl BuiltinVarSpec {
    /// Convert into the VM's [`rsis_core::vm::BuiltinId`].
    pub const fn to_vm(self) -> rsis_core::vm::BuiltinId {
        use rsis_core::vm::BuiltinId;
        match self {
            Self::InstDir => BuiltinId::InstDir,
            Self::OutDir => BuiltinId::OutDir,
            Self::OrigOutDir => BuiltinId::OrigOutDir,
            Self::ExeDir => BuiltinId::ExeDir,
            Self::ExePath => BuiltinId::ExePath,
            Self::ExeFile => BuiltinId::ExeFile,
            Self::TempDir => BuiltinId::TempDir,
            Self::PluginsDir => BuiltinId::PluginsDir,
            Self::Language => BuiltinId::Language,
            Self::CmdLine => BuiltinId::CmdLine,
            Self::HwndParent => BuiltinId::HwndParent,
            Self::ClickText => BuiltinId::ClickText,
            Self::AppName => BuiltinId::AppName,
            Self::Silent => BuiltinId::Silent,
            Self::RebootFlag => BuiltinId::RebootFlag,
            Self::ErrorFlag => BuiltinId::ErrorFlag,
            Self::AbortFlag => BuiltinId::AbortFlag,
            Self::InstDirError => BuiltinId::InstDirError,
            Self::ShellContextAllUsers => BuiltinId::ShellContextAllUsers,
            Self::RegView => BuiltinId::RegView,
            Self::OverwriteMode => BuiltinId::OverwriteMode,
            Self::DetailsPrint => BuiltinId::DetailsPrint,
            Self::AllowSkipFiles => BuiltinId::AllowSkipFiles,
            Self::AutoClose => BuiltinId::AutoClose,
            Self::CurrentPage => BuiltinId::CurrentPage,
        }
    }
}

/// Windows version field queried by [`Expr::GetWinVer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum WinVerFieldSpec {
    Major,
    Minor,
    Build,
    ServicePack,
    Product,
    NtddiMajMin,
}

impl WinVerFieldSpec {
    pub const fn to_id(self) -> i64 {
        match self {
            Self::Major => 0,
            Self::Minor => 1,
            Self::Build => 2,
            Self::ServicePack => 3,
            Self::Product => 4,
            Self::NtddiMajMin => 5,
        }
    }
}

/// Unary operator in [`Expr::Unary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
    ToInt,
    ToStr,
}

/// Binary operator in [`Expr::Binary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Sar,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    StrEq,
    StrNe,
    StrEqCi,
    StrNeCi,
    StrictEq,
    StrictNe,
    And,
    Or,
    Concat,
}

/// String intrinsic operation in [`Expr::StrOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum StrOpKind {
    Len,
    Slice,
    Lower,
    Upper,
    Trim,
    Contains,
    StartsWith,
    EndsWith,
    Replace,
    Split,
    IndexOf,
}

impl StrOpKind {
    pub const fn to_vm_op(self) -> rsis_core::vm::StrOp {
        match self {
            Self::Len => rsis_core::vm::STR_LEN,
            Self::Slice => rsis_core::vm::STR_SLICE,
            Self::Lower => rsis_core::vm::STR_LOWER,
            Self::Upper => rsis_core::vm::STR_UPPER,
            Self::Trim => rsis_core::vm::STR_TRIM,
            Self::Contains => rsis_core::vm::STR_CONTAINS,
            Self::StartsWith => rsis_core::vm::STR_STARTS_WITH,
            Self::EndsWith => rsis_core::vm::STR_ENDS_WITH,
            Self::Replace => rsis_core::vm::STR_REPLACE,
            Self::Split => rsis_core::vm::STR_SPLIT,
            Self::IndexOf => rsis_core::vm::STR_INDEX_OF,
        }
    }
}

/// Collection intrinsic operation in [`Expr::ListOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum ListOpKind {
    Len,
    Push,
    Pop,
    Join,
    Contains,
    MapKeys,
    MapHas,
    MapDelete,
}

impl ListOpKind {
    pub const fn to_vm_op(self) -> rsis_core::vm::ListOp {
        match self {
            Self::Len => rsis_core::vm::LIST_LEN,
            Self::Push => rsis_core::vm::LIST_PUSH,
            Self::Pop => rsis_core::vm::LIST_POP,
            Self::Join => rsis_core::vm::LIST_JOIN,
            Self::Contains => rsis_core::vm::LIST_CONTAINS,
            Self::MapKeys => rsis_core::vm::MAP_KEYS,
            Self::MapHas => rsis_core::vm::MAP_HAS,
            Self::MapDelete => rsis_core::vm::MAP_DELETE,
        }
    }
}

/// Typed declarative expression lowered directly into [`rsis_core::vm::VmInstr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Expr {
    Null,
    Bool { value: bool },
    Int { value: i64 },
    Str { value: String },
    /// String template supporting `$INSTDIR`, `$VAR`, `${VAR}`, `$PROGRAMFILES64`, and `$(LangStr)`.
    Template { value: String },
    /// Local or global variable reference.
    Var { name: String },
    /// Built-in installer runtime variable.
    Builtin { id: BuiltinVarSpec },
    /// Windows known folder path (`$PROGRAMFILES`, `$DESKTOP`, ...).
    KnownFolder { id: KnownFolderSpec },
    /// Localized string lookup by `LangString` / `^Internal` name.
    LangStr { name: String },
    /// List literal `[e0, e1, ...]`.
    List { items: Vec<Expr> },
    /// String-keyed map literal `{ k: v, ... }`.
    Map { entries: IndexMap<String, Expr> },
    /// Unary operation.
    Unary { op: UnaryOp, expr: Box<Expr> },
    /// Binary operation (with short-circuiting for `And` / `Or`).
    Binary {
        op: BinaryOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    /// Indexing (`target[index]`).
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    /// Call a user-defined function in the same installer/uninstaller module.
    Call {
        func: String,
        #[serde(default)]
        args: Vec<Expr>,
    },
    /// String operation (`len`, `lower`, `upper`, `trim`, `replace`, `split`, ...).
    StrOp { op: StrOpKind, args: Vec<Expr> },
    /// List/Map operation (`len`, `join`, `contains`, `mapKeys`, `mapHas`, ...).
    ListOp { op: ListOpKind, args: Vec<Expr> },
    /// Check whether a file exists on disk.
    FileExists { path: Box<Expr> },
    /// Check whether a directory exists on disk.
    DirExists { path: Box<Expr> },
    /// Return a file's size in bytes.
    GetFileSize { path: Box<Expr> },
    /// Resolve full path (optionally short 8.3 path).
    GetFullPath {
        path: Box<Expr>,
        #[serde(default, alias = "short_name")]
        short_name: bool,
    },
    /// Read an entire UTF-8 text file.
    ReadTextFile { path: Box<Expr> },
    /// List entries of a directory as a `List<Str>`.
    ReadDir { path: Box<Expr> },
    /// Read an environment variable by name.
    GetEnv { name: Box<Expr> },
    /// Expand `%VAR%` environment placeholders in a string.
    ExpandEnv { input: Box<Expr> },
    /// Read a Windows registry value.
    RegRead {
        root: RegRootSpec,
        subkey: Box<Expr>,
        name: Box<Expr>,
        #[serde(default, alias = "as_dword")]
        as_dword: bool,
    },
    /// Read a value from an INI file.
    IniRead {
        file: Box<Expr>,
        section: Box<Expr>,
        key: Box<Expr>,
    },
    /// Check whether the installer is running elevated as Administrator.
    IsAdmin,
    /// Check whether running under WOW64.
    IsWow64,
    /// Query a Windows version field.
    GetWinVer { field: WinVerFieldSpec },
    /// Query OS version string.
    GetOsVersion,
    /// Verify a Windows Authenticode signature on `path` via `WinVerifyTrust`, optionally pinning
    /// to the running installer's publisher SPKI, an explicit SPKI SHA-256 allowlist, or leaf
    /// certificate SHA-256 thumbprints.
    VerifySignature {
        path: Box<Expr>,
        #[serde(default, alias = "match_self")]
        match_self: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "spki_sha256")]
        spki_sha256: Vec<Expr>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        thumbprints: Vec<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "spki_sha256_list")]
        spki_sha256_list: Option<Box<Expr>>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "thumbprints_list")]
        thumbprints_list: Option<Box<Expr>>,
        #[serde(default, alias = "require_timestamp")]
        require_timestamp: bool,
    },
    /// Return the lowercase 64-hex SHA-256 SPKI fingerprint of `path`'s verified Authenticode
    /// signer public key (or `""` if unsigned/invalid).
    GetSignerPublicKeyHash { path: Box<Expr> },
    /// Return the lowercase 64-hex SHA-256 leaf certificate thumbprint of `path`'s verified
    /// Authenticode signature (or `""` if unsigned/invalid).
    GetSignerThumbprint { path: Box<Expr> },
    /// Read cryptographic identity & Authenticode metadata (`appId`, `version`, `spkiSha256`,
    /// `thumbprint`, `signed`, `timestamped`) from an RSIS executable.
    GetInstallerIdentity { path: Box<Expr> },
    /// Check whether a process image name (e.g. `"myapp.exe"`) is running.
    ProcessRunning { name: Box<Expr> },
    /// Read the current value of a native custom page control.
    UiGetControl { id: Box<Expr> },
    /// Query live state (`getState`, `getSelection`, `getText`, etc.) of a declarative control ID
    /// or `nsDialogs` HWND.
    UiControlState {
        target: Box<Expr>,
        action: u8,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<Expr>,
    },
    /// Send a raw Win32 message (`SendMessageW`) to a control ID or HWND and return the LRESULT.
    UiSendMessage {
        target: Box<Expr>,
        msg: Box<Expr>,
        #[serde(alias = "w_param")]
        w_param: Box<Expr>,
        #[serde(alias = "l_param")]
        l_param: Box<Expr>,
    },
}

impl Expr {
    pub fn null() -> Self {
        Self::Null
    }

    pub fn bool(value: bool) -> Self {
        Self::Bool { value }
    }

    pub fn int(value: i64) -> Self {
        Self::Int { value }
    }

    pub fn str(value: impl Into<String>) -> Self {
        Self::Str {
            value: value.into(),
        }
    }

    pub fn template(value: impl Into<String>) -> Self {
        Self::Template {
            value: value.into(),
        }
    }

    pub fn var(name: impl Into<String>) -> Self {
        Self::Var { name: name.into() }
    }

    pub fn builtin(id: BuiltinVarSpec) -> Self {
        Self::Builtin { id }
    }

    pub fn known_folder(id: KnownFolderSpec) -> Self {
        Self::KnownFolder { id }
    }
}

/// Typed declarative statement lowered directly into [`rsis_core::vm::VmInstr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Stmt {
    /// Declare a local variable initialized to `value`.
    Let { name: String, value: Expr },
    /// Assign to an existing local or global variable.
    Set { name: String, value: Expr },
    /// Evaluate an expression and discard its result.
    Expr { expr: Expr },
    /// Conditional branch (`if (cond) { then } else { else }`).
    If {
        cond: Expr,
        #[serde(alias = "then_body")]
        then_body: Vec<Stmt>,
        #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "else_body")]
        else_body: Vec<Stmt>,
    },
    /// Iterate over every element of a list expression.
    ForEach {
        #[serde(alias = "item_var")]
        item_var: String,
        iterable: Expr,
        body: Vec<Stmt>,
    },
    /// Loop while `cond` evaluates truthy.
    While { cond: Expr, body: Vec<Stmt> },
    /// Exception handling (`try { ... } catch (err) { ... }`).
    Try {
        #[serde(alias = "try_body")]
        try_body: Vec<Stmt>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "catch_var")]
        catch_var: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "catch_body")]
        catch_body: Vec<Stmt>,
    },
    /// Throw a runtime exception value.
    Throw { value: Expr },
    /// Return from the current function (optionally returning `value`).
    Return {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<Expr>,
    },
    /// Break out of the innermost `ForEach` / `While` loop.
    Break,
    /// Continue to the next iteration of the innermost `ForEach` / `While` loop.
    Continue,

    // Filesystem operations
    /// Set `$OUTDIR` (and create the directory recursively).
    SetOutDir { path: Expr },
    /// Create a directory recursively without changing `$OUTDIR`.
    CreateDir { path: Expr },
    /// Extract a host file from the datablock into `dest`.
    ExtractFile {
        source: String,
        dest: Expr,
        #[serde(default)]
        overwrite: OverwriteModeSpec,
        #[serde(default)]
        reserve: bool,
        #[serde(default, alias = "no_compress")]
        no_compress: bool,
    },
    /// Delete a file (optionally scheduling deletion on reboot).
    DeleteFile {
        path: Expr,
        #[serde(default, alias = "reboot_ok")]
        reboot_ok: bool,
    },
    /// Remove a directory (optionally recursively / on reboot).
    RmDir {
        path: Expr,
        #[serde(default)]
        recursive: bool,
        #[serde(default, alias = "reboot_ok")]
        reboot_ok: bool,
    },
    /// Rename/move a file or directory.
    Rename {
        source: Expr,
        dest: Expr,
        #[serde(default, alias = "reboot_ok")]
        reboot_ok: bool,
    },
    /// Copy existing files on the target system.
    CopyFiles {
        source: Expr,
        dest: Expr,
        #[serde(default)]
        silent: bool,
        #[serde(default, alias = "files_only")]
        files_only: bool,
    },
    /// Set Win32 file attributes bitmask.
    SetFileAttributes { path: Expr, attributes: u32 },
    /// Write UTF-8 text to a file on disk.
    WriteTextFile { path: Expr, content: Expr },

    // Registry operations
    /// Write a Windows registry value.
    RegWrite {
        root: RegRootSpec,
        subkey: Expr,
        name: Expr,
        #[serde(default)]
        kind: RegValueKindSpec,
        value: Expr,
    },
    /// Delete a Windows registry value.
    RegDeleteValue {
        root: RegRootSpec,
        subkey: Expr,
        name: Expr,
    },
    /// Delete a Windows registry key.
    RegDeleteKey {
        root: RegRootSpec,
        subkey: Expr,
        #[serde(default, alias = "only_if_empty")]
        only_if_empty: bool,
    },

    // INI operations
    /// Write a string value into an INI file.
    IniWrite {
        file: Expr,
        section: Expr,
        key: Expr,
        value: Expr,
    },
    /// Delete a single key from an INI section.
    IniDeleteKey {
        file: Expr,
        section: Expr,
        key: Expr,
    },
    /// Delete an entire section from an INI file.
    IniDeleteSection { file: Expr, section: Expr },
    /// Flush INI cache to disk.
    IniFlush { file: Expr },

    // Shortcut & Environment operations
    /// Create a Windows `.lnk` shell shortcut (with optional runtime `Expr` overrides).
    CreateShortcut {
        #[serde(default)]
        shortcut: ShortcutSpec,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "link_expr")]
        link_expr: Option<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "target_expr")]
        target_expr: Option<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "parameters_expr")]
        parameters_expr: Option<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "icon_file_expr")]
        icon_file_expr: Option<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "description_expr")]
        description_expr: Option<Expr>,
    },
    /// Set a user or machine environment variable.
    EnvSet {
        #[serde(default)]
        scope: EnvScopeSpec,
        name: Expr,
        value: Expr,
    },
    /// Delete a user or machine environment variable.
    EnvDelete {
        #[serde(default)]
        scope: EnvScopeSpec,
        name: Expr,
    },
    /// Append or prepend a directory to the user or machine `PATH`.
    EnvPathAdd {
        #[serde(default)]
        scope: EnvScopeSpec,
        dir: Expr,
        #[serde(default)]
        prepend: bool,
    },
    /// Remove a directory from the user or machine `PATH`.
    EnvPathRemove {
        #[serde(default)]
        scope: EnvScopeSpec,
        dir: Expr,
    },

    // Process & OS operations
    /// Execute a command line (`CreateProcess`), optionally waiting and storing exit code.
    Exec {
        command: Expr,
        #[serde(default = "default_true")]
        wait: bool,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "exit_code_var")]
        exit_code_var: Option<String>,
    },
    /// Execute via Win32 `ShellExecuteEx`.
    ShellExec {
        verb: Expr,
        file: Expr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params: Option<Expr>,
        #[serde(default, alias = "show_cmd")]
        show_cmd: ShowWindowCmdSpec,
        #[serde(default)]
        wait: bool,
    },
    /// Terminate running processes matching `name` (e.g. `"myapp.exe"`).
    ProcessKill { name: Expr },
    /// Register or unregister a COM DLL (`DllRegisterServer` / `DllUnregisterServer`).
    RegDll {
        path: Expr,
        #[serde(default)]
        unregister: bool,
    },
    /// Sleep for `ms` milliseconds.
    Sleep { ms: Expr },

    // UI & Native Plugin operations
    /// Print a line to the installation details log.
    DetailPrint { text: Expr },
    /// Display a Win32 MessageBox and optionally store its `ID*` button return code.
    MessageBox {
        #[serde(default)]
        flags: u32,
        text: Expr,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "silent_default")]
        silent_default: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "result_var")]
        result_var: Option<String>,
    },
    /// Update the value/text of a native custom page control.
    UiSetControl { id: Expr, value: Expr },
    /// Enable or disable the wizard Next button.
    UiSetNextEnabled { enabled: Expr },
    /// Update the MUI2 top header banner title and subtitle at runtime.
    UiSetHeader { title: Expr, subtitle: Expr },
    /// Update live state/appearance of a declarative control ID or `nsDialogs` HWND.
    UiControlState {
        target: Expr,
        action: u8,
        #[serde(default)]
        args: Vec<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "result_var")]
        result_var: Option<String>,
    },
    /// Enable/disable, show/hide, or rename the outer wizard Next/Back/Cancel buttons.
    UiWizardButton {
        which: u8,
        action: u8,
        value: Expr,
    },
    /// Issue a retained Direct2D/DirectWrite drawing command to a `canvas` control.
    UiCanvas {
        target: Expr,
        op: u8,
        #[serde(default)]
        args: Vec<Expr>,
    },
    /// Dynamically switch color scheme / backdrop / corner preference / accent color at runtime.
    UiSetTheme {
        #[serde(alias = "color_scheme")]
        color_scheme: Expr,
        backdrop: Expr,
        corner: Expr,
        #[serde(alias = "accent_color")]
        accent_color: Expr,
    },
    /// Send a raw Win32 message (`SendMessageW`) to a control ID or HWND.
    UiSendMessage {
        target: Expr,
        msg: Expr,
        #[serde(alias = "w_param")]
        w_param: Expr,
        #[serde(alias = "l_param")]
        l_param: Expr,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "result_var")]
        result_var: Option<String>,
    },
    /// Execute a VM function on a background worker thread and optionally invoke `on_done_func` on the UI thread.
    UiRunAsync {
        #[serde(alias = "task_func")]
        task_func: String,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "on_done_func")]
        on_done_func: Option<String>,
    },
    /// Update the bottom branding text label.
    SetBrandingText { text: Expr },
    /// Update the installer main window title.
    SetWindowTitle { title: Expr },
    /// Invoke a built-in native `nsDialogs::*` operation.
    NsDialog {
        #[serde(alias = "dialog_op")]
        dialog_op: NsDialogOpSpec,
        #[serde(default)]
        args: Vec<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "result_var")]
        result_var: Option<String>,
    },
    /// Invoke a built-in native `StartMenu::*` operation.
    StartMenu {
        #[serde(alias = "menu_op")]
        menu_op: StartMenuOpSpec,
        #[serde(default)]
        args: Vec<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "result_var")]
        result_var: Option<String>,
    },
    /// Invoke built-in native `LangDLL::LangDialog`.
    LangDialog {
        #[serde(default)]
        args: Vec<Expr>,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "result_var")]
        result_var: Option<String>,
    },
    /// Invoke built-in native `UserInfo::*`.
    UserInfo {
        #[serde(alias = "info_op")]
        info_op: UserInfoOpSpec,
        #[serde(default, skip_serializing_if = "Option::is_none", alias = "result_var")]
        result_var: Option<String>,
    },

    // Lifecycle & assertions
    /// Abort installation (or skip page in pre-callback), optionally displaying `message`.
    Abort {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<Expr>,
    },
    /// Quit the installer immediately.
    Quit,
    /// Reboot the system and quit.
    Reboot,
    /// Write the embedded uninstaller to `path`.
    WriteUninstaller { path: Expr },
    /// Runtime assertion: if `cond` evaluates falsy, abort (or throw) with `message`.
    Assert { cond: Expr, message: Expr },
}

fn default_true() -> bool {
    true
}
