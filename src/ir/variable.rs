//! Built-in NSIS registers/variables, symbolic `VarRef`, and user `VariableTable`.

use std::fmt;

use crate::format::strings::{
    builtin_var_index, builtin_var_name, INST_0, INST_1, INST_2, INST_3, INST_4, INST_5, INST_6,
    INST_7, INST_8, INST_9, INST_BASE_VARS_NUM, INST_CLICK, INST_CMDLINE, INST_EXEDIR,
    INST_EXEFILE, INST_EXEPATH, INST_HWNDPARENT, INST_INSTDIR, INST_LANG, INST_OUTDIR,
    INST_OUTDIR_ORIG, INST_PLUGINSDIR, INST_R0, INST_R1, INST_R2, INST_R3, INST_R4, INST_R5,
    INST_R6, INST_R7, INST_R8, INST_R9, INST_TEMP, MAX_CODED,
};
use serde::{Deserialize, Serialize};

use crate::ir::error::IrError;

/// Maximum number of user-declared variables (`Var`) encodable in NSIS (`MAX_CODED - INST_BASE_VARS_NUM`).
pub const MAX_USER_VARS: usize = (MAX_CODED - INST_BASE_VARS_NUM) as usize;

/// Canonical NSIS shell folder constant names (without leading `$`, matched case-insensitively).
pub const SHELL_CONSTANT_NAMES: &[&str] = &[
    "WINDIR",
    "SYSDIR",
    "SMPROGRAMS",
    "SMSTARTUP",
    "DESKTOP",
    "STARTMENU",
    "QUICKLAUNCH",
    "DOCUMENTS",
    "SENDTO",
    "RECENT",
    "FAVORITES",
    "MUSIC",
    "PICTURES",
    "VIDEOS",
    "NETHOOD",
    "FONTS",
    "TEMPLATES",
    "APPDATA",
    "LOCALAPPDATA",
    "PRINTHOOD",
    "INTERNET_CACHE",
    "COOKIES",
    "HISTORY",
    "PROFILE",
    "ADMINTOOLS",
    "RESOURCES",
    "RESOURCES_LOCALIZED",
    "CDBURN_AREA",
    "USERAPPDATA",
    "USERLOCALAPPDATA",
    "USERTEMPLATES",
    "USERSTARTMENU",
    "USERSMPROGRAMS",
    "USERDESKTOP",
    "COMMONLOCALAPPDATA",
    "COMMONPROGRAMDATA",
    "COMMONTEMPLATES",
    "COMMONSTARTMENU",
    "COMMONSMPROGRAMS",
    "COMMONDESKTOP",
    "PROGRAMFILES",
    "PROGRAMFILES32",
    "PROGRAMFILES64",
    "COMMONFILES",
    "COMMONFILES32",
    "COMMONFILES64",
];

/// Returns `true` if `name` matches a built-in NSIS shell folder constant (case-insensitive;
/// strips an optional leading `$`).
pub fn is_shell_constant(name: &str) -> bool {
    let stripped = name.strip_prefix('$').unwrap_or(name);
    SHELL_CONSTANT_NAMES
        .iter()
        .any(|&c| c.eq_ignore_ascii_case(stripped))
}

/// Validates a canonical user variable name (without leading `$`).
pub(crate) fn validate_user_var_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("variable name cannot be empty");
    }
    if name.starts_with('$') {
        return Err("variable name must not start with '$'");
    }
    if name.contains('\0') {
        return Err("variable name cannot contain NUL characters");
    }
    if name.chars().any(char::is_whitespace) {
        return Err("variable name cannot contain whitespace");
    }
    if BuiltinVar::from_name(name).is_some() {
        return Err("name collides with a built-in NSIS variable");
    }
    if is_shell_constant(name) {
        return Err("name collides with an NSIS shell constant");
    }
    Ok(())
}

/// All 32 built-in NSIS runtime variables (`0..INST_BASE_VARS_NUM`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BuiltinVar {
    /// `$0` (index 0)
    V0 = INST_0,
    /// `$1` (index 1)
    V1 = INST_1,
    /// `$2` (index 2)
    V2 = INST_2,
    /// `$3` (index 3)
    V3 = INST_3,
    /// `$4` (index 4)
    V4 = INST_4,
    /// `$5` (index 5)
    V5 = INST_5,
    /// `$6` (index 6)
    V6 = INST_6,
    /// `$7` (index 7)
    V7 = INST_7,
    /// `$8` (index 8)
    V8 = INST_8,
    /// `$9` (index 9)
    V9 = INST_9,
    /// `$R0` (index 10)
    R0 = INST_R0,
    /// `$R1` (index 11)
    R1 = INST_R1,
    /// `$R2` (index 12)
    R2 = INST_R2,
    /// `$R3` (index 13)
    R3 = INST_R3,
    /// `$R4` (index 14)
    R4 = INST_R4,
    /// `$R5` (index 15)
    R5 = INST_R5,
    /// `$R6` (index 16)
    R6 = INST_R6,
    /// `$R7` (index 17)
    R7 = INST_R7,
    /// `$R8` (index 18)
    R8 = INST_R8,
    /// `$R9` (index 19)
    R9 = INST_R9,
    /// `$CMDLINE` (index 20)
    CmdLine = INST_CMDLINE,
    /// `$INSTDIR` (index 21)
    InstDir = INST_INSTDIR,
    /// `$OUTDIR` (index 22)
    OutDir = INST_OUTDIR,
    /// `$EXEDIR` (index 23)
    ExeDir = INST_EXEDIR,
    /// `$LANGUAGE` (index 24)
    Language = INST_LANG,
    /// `$TEMP` (index 25; read-only unless `UnsafeStrCpy`)
    Temp = INST_TEMP,
    /// `$PLUGINSDIR` (index 26; read-only unless `UnsafeStrCpy`)
    PluginsDir = INST_PLUGINSDIR,
    /// `$EXEPATH` (index 27; read-only unless `UnsafeStrCpy`)
    ExePath = INST_EXEPATH,
    /// `$EXEFILE` (index 28; read-only unless `UnsafeStrCpy`)
    ExeFile = INST_EXEFILE,
    /// `$_CLICK` (index 30; read-only unless `UnsafeStrCpy`)
    Click = INST_CLICK,
    /// `$HWNDPARENT` (index 29; read-only unless `UnsafeStrCpy`)
    HwndParent = INST_HWNDPARENT,
    /// `$_OUTDIR` (index 31)
    OrigOutDir = INST_OUTDIR_ORIG,
}

impl BuiltinVar {
    /// All 32 built-in variables in exact NSIS runtime index order (`0..32`).
    pub const ALL: [BuiltinVar; INST_BASE_VARS_NUM as usize] = [
        Self::V0,
        Self::V1,
        Self::V2,
        Self::V3,
        Self::V4,
        Self::V5,
        Self::V6,
        Self::V7,
        Self::V8,
        Self::V9,
        Self::R0,
        Self::R1,
        Self::R2,
        Self::R3,
        Self::R4,
        Self::R5,
        Self::R6,
        Self::R7,
        Self::R8,
        Self::R9,
        Self::CmdLine,
        Self::InstDir,
        Self::OutDir,
        Self::ExeDir,
        Self::Language,
        Self::Temp,
        Self::PluginsDir,
        Self::ExePath,
        Self::ExeFile,
        Self::HwndParent,
        Self::Click,
        Self::OrigOutDir,
    ];

    /// Exact NSIS runtime variable index (`0..32`).
    #[inline]
    pub const fn index(self) -> u16 {
        self as u16
    }

    /// Converts an NSIS runtime variable index (`0..32`) to `BuiltinVar`.
    pub fn from_index(index: u16) -> Option<Self> {
        Self::ALL.get(index as usize).copied()
    }

    /// Canonical variable name without a leading `$` (e.g., `"INSTDIR"`, `"R0"`, `"0"`).
    pub fn name(self) -> &'static str {
        builtin_var_name(self.index()).expect("all BuiltinVar indices are < INST_BASE_VARS_NUM")
    }

    /// Looks up a built-in variable by name (case-insensitive; strips an optional leading `$`).
    pub fn from_name(name: &str) -> Option<Self> {
        let stripped = name.strip_prefix('$').unwrap_or(name);
        builtin_var_index(stripped).and_then(Self::from_index)
    }

    /// Returns `true` if normal NSIS instructions (`StrCpy`, `Pop`, etc.) may write to this variable.
    ///
    /// Built-in read-only variables (`$TEMP`, `$PLUGINSDIR`, `$EXEPATH`, `$EXEFILE`,
    /// `$HWNDPARENT`, `$_CLICK`) can only be assigned with `UnsafeStrCpy`.
    #[inline]
    pub const fn is_writable(self) -> bool {
        !matches!(
            self,
            Self::Temp
                | Self::PluginsDir
                | Self::ExePath
                | Self::ExeFile
                | Self::HwndParent
                | Self::Click
        )
    }
}

impl fmt::Display for BuiltinVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "${}", self.name())
    }
}

/// Symbolic reference to either a built-in NSIS variable or a user-declared `Var`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VarRef {
    /// Built-in NSIS variable (`$0..$9`, `$R0..$R9`, `$INSTDIR`, etc.).
    Builtin(BuiltinVar),
    /// User-declared variable name (stored without leading `$`).
    User(String),
}

macro_rules! define_builtin_var_ctors {
    ($($fn_name:ident => $variant:ident),* $(,)?) => {
        $(
            #[inline]
            pub const fn $fn_name() -> Self {
                Self::Builtin(BuiltinVar::$variant)
            }
        )*
    };
}

impl VarRef {
    /// Create a reference to a user variable (strips optional leading `$`).
    pub fn user(name: impl Into<String>) -> Self {
        let raw = name.into();
        let clean = raw.strip_prefix('$').unwrap_or(&raw).to_string();
        Self::User(clean)
    }

    /// Parse a variable name (with or without leading `$`), returning `Builtin` if it matches
    /// one of the 32 built-in variables or `User` otherwise.
    pub fn parse(name: &str) -> Self {
        let stripped = name.strip_prefix('$').unwrap_or(name);
        if let Some(builtin) = BuiltinVar::from_name(stripped) {
            Self::Builtin(builtin)
        } else {
            Self::User(stripped.to_string())
        }
    }

    /// Returns the variable name without a leading `$`.
    pub fn name(&self) -> &str {
        match self {
            Self::Builtin(b) => b.name(),
            Self::User(name) => name.as_str(),
        }
    }

    /// Formats the variable as an NSIS string token (e.g., `"$INSTDIR"`, `"$R0"`, `"$MyVar"`).
    pub fn to_nsis_token(&self) -> String {
        format!("${}", self.name())
    }

    define_builtin_var_ctors! {
        v0 => V0, v1 => V1, v2 => V2, v3 => V3, v4 => V4,
        v5 => V5, v6 => V6, v7 => V7, v8 => V8, v9 => V9,
        r0 => R0, r1 => R1, r2 => R2, r3 => R3, r4 => R4,
        r5 => R5, r6 => R6, r7 => R7, r8 => R8, r9 => R9,
        cmdline => CmdLine,
        instdir => InstDir,
        outdir => OutDir,
        exedir => ExeDir,
        language => Language,
        temp => Temp,
        plugins_dir => PluginsDir,
        exe_path => ExePath,
        exe_file => ExeFile,
        hwnd_parent => HwndParent,
        click => Click,
        orig_outdir => OrigOutDir,
    }
}

impl From<BuiltinVar> for VarRef {
    fn from(var: BuiltinVar) -> Self {
        Self::Builtin(var)
    }
}

impl fmt::Display for VarRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "${}", self.name())
    }
}

/// Declaration scope of a user `Var` (`Var /GLOBAL` vs section/function-scoped `Var`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum VarScope {
    /// Declared globally (`Var /GLOBAL` or top-level `Var`).
    #[default]
    Global,
    /// Declared inside a section or function (`Var name` without `/GLOBAL`).
    Section,
}

/// Metadata for a single user-declared variable in [`VariableTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserVarDecl {
    /// Canonical variable name without a leading `$`.
    pub name: String,
    /// Declaration scope (`Global` or `Section`).
    #[serde(default)]
    pub scope: VarScope,
}

/// Table of user-declared variables mapped sequentially after [`INST_BASE_VARS_NUM`] (`32`).
///
/// Built-in variables (`$0..$9`, `$R0..$R9`, `$CMDLINE`, `$INSTDIR`, `$OUTDIR`, `$EXEDIR`,
/// `$LANGUAGE`, `$TEMP`, `$PLUGINSDIR`, `$EXEPATH`, `$EXEFILE`, `$HWNDPARENT`, `$_CLICK`,
/// `$_OUTDIR`) occupy indices `0..32` automatically. User variables start at index `32`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableTable {
    /// User-declared variables in exact index allocation order (`32 + i`).
    #[serde(default)]
    pub user_vars: Vec<UserVarDecl>,
}

impl VariableTable {
    /// Create an empty `VariableTable` (containing only the 32 implicit built-in variables).
    pub fn new() -> Self {
        Self {
            user_vars: Vec::new(),
        }
    }

    /// Declare a user variable and return its NSIS variable index (`>= INST_BASE_VARS_NUM`).
    ///
    /// Variable names are matched case-insensitively. Rejects empty, whitespace, NUL, built-in
    /// variable collisions, shell constant collisions, duplicate declarations, and overflow
    /// beyond [`MAX_USER_VARS`].
    pub fn declare(&mut self, name: impl Into<String>, scope: VarScope) -> Result<u16, IrError> {
        let raw = name.into();
        let clean = raw.strip_prefix('$').unwrap_or(&raw).to_string();
        if let Err(reason) = validate_user_var_name(&clean) {
            return Err(IrError::InvalidVariableDecl {
                name: if clean.is_empty() { raw } else { clean },
                reason: reason.into(),
            });
        }
        if self
            .user_vars
            .iter()
            .any(|v| v.name.eq_ignore_ascii_case(&clean))
        {
            return Err(IrError::InvalidVariableDecl {
                name: clean,
                reason: "duplicate user variable declaration".into(),
            });
        }
        if self.user_vars.len() >= MAX_USER_VARS {
            return Err(IrError::InvalidVariableDecl {
                name: clean,
                reason: format!("exceeded maximum user variable limit ({MAX_USER_VARS})"),
            });
        }
        let idx = INST_BASE_VARS_NUM + self.user_vars.len() as u16;
        self.user_vars.push(UserVarDecl { name: clean, scope });
        Ok(idx)
    }

    /// Look up the NSIS variable index (`0..=MAX_CODED`) for a [`VarRef`].
    pub fn resolve(&self, var: &VarRef) -> Option<u16> {
        match var {
            VarRef::Builtin(b) => Some(b.index()),
            VarRef::User(name) => self.resolve_name(name),
        }
    }

    /// Look up the NSIS variable index (`0..=MAX_CODED`) by name (built-in or user, case-insensitive).
    pub fn resolve_name(&self, name: &str) -> Option<u16> {
        let stripped = name.strip_prefix('$').unwrap_or(name);
        if let Some(builtin) = BuiltinVar::from_name(stripped) {
            return Some(builtin.index());
        }
        self.user_var_index(stripped)
    }

    /// Look up the NSIS variable index (`>= INST_BASE_VARS_NUM`) of a user-declared variable.
    pub fn user_var_index(&self, name: &str) -> Option<u16> {
        let stripped = name.strip_prefix('$').unwrap_or(name);
        self.user_vars
            .iter()
            .position(|v| v.name.eq_ignore_ascii_case(stripped))
            .map(|i| INST_BASE_VARS_NUM + i as u16)
    }

    /// Returns `true` if `name` is a built-in variable or a declared user variable.
    pub fn contains(&self, name: &str) -> bool {
        self.resolve_name(name).is_some()
    }

    /// Number of user-declared variables.
    #[inline]
    pub fn user_var_count(&self) -> usize {
        self.user_vars.len()
    }

    /// Total number of variables including the 32 built-in variables (`INST_BASE_VARS_NUM + user_vars.len()`).
    #[inline]
    pub fn total_var_count(&self) -> usize {
        INST_BASE_VARS_NUM as usize + self.user_vars.len()
    }

    /// Iterate over `(nsis_index, &UserVarDecl)` pairs for all user-declared variables.
    pub fn iter_user_vars(&self) -> impl ExactSizeIterator<Item = (u16, &UserVarDecl)> {
        self.user_vars
            .iter()
            .enumerate()
            .map(|(i, decl)| (INST_BASE_VARS_NUM + i as u16, decl))
    }
}
