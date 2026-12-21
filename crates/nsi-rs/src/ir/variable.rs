//! Built-in NSIS registers/variables, symbolic `VarRef`, and user `VariableTable`.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::ir::error::IrError;

// Built-in variable slot indices (`0..32`) preserved for IR/NSI register numbering.
pub const INST_0: u16 = 0;
pub const INST_1: u16 = 1;
pub const INST_2: u16 = 2;
pub const INST_3: u16 = 3;
pub const INST_4: u16 = 4;
pub const INST_5: u16 = 5;
pub const INST_6: u16 = 6;
pub const INST_7: u16 = 7;
pub const INST_8: u16 = 8;
pub const INST_9: u16 = 9;
pub const INST_R0: u16 = 10;
pub const INST_R1: u16 = 11;
pub const INST_R2: u16 = 12;
pub const INST_R3: u16 = 13;
pub const INST_R4: u16 = 14;
pub const INST_R5: u16 = 15;
pub const INST_R6: u16 = 16;
pub const INST_R7: u16 = 17;
pub const INST_R8: u16 = 18;
pub const INST_R9: u16 = 19;
pub const INST_CMDLINE: u16 = 20;
pub const INST_INSTDIR: u16 = 21;
pub const INST_OUTDIR: u16 = 22;
pub const INST_EXEDIR: u16 = 23;
pub const INST_LANG: u16 = 24;
pub const INST_TEMP: u16 = 25;
pub const INST_PLUGINSDIR: u16 = 26;
pub const INST_EXEPATH: u16 = 27;
pub const INST_EXEFILE: u16 = 28;
pub const INST_HWNDPARENT: u16 = 29;
pub const INST_CLICK: u16 = 30;
pub const INST_OUTDIR_ORIG: u16 = 31;
pub const INST_BASE_VARS_NUM: u16 = 32;

/// Maximum number of user-declared variables (`Var`) addressable by `u16` VM globals.
pub const MAX_USER_VARS: usize = (u16::MAX - INST_BASE_VARS_NUM) as usize;

/// Canonical name (without leading `$`) for a built-in variable index (`0..32`).
pub const fn builtin_var_name(index: u16) -> Option<&'static str> {
    match index {
        INST_0 => Some("0"),
        INST_1 => Some("1"),
        INST_2 => Some("2"),
        INST_3 => Some("3"),
        INST_4 => Some("4"),
        INST_5 => Some("5"),
        INST_6 => Some("6"),
        INST_7 => Some("7"),
        INST_8 => Some("8"),
        INST_9 => Some("9"),
        INST_R0 => Some("R0"),
        INST_R1 => Some("R1"),
        INST_R2 => Some("R2"),
        INST_R3 => Some("R3"),
        INST_R4 => Some("R4"),
        INST_R5 => Some("R5"),
        INST_R6 => Some("R6"),
        INST_R7 => Some("R7"),
        INST_R8 => Some("R8"),
        INST_R9 => Some("R9"),
        INST_CMDLINE => Some("CMDLINE"),
        INST_INSTDIR => Some("INSTDIR"),
        INST_OUTDIR => Some("OUTDIR"),
        INST_EXEDIR => Some("EXEDIR"),
        INST_LANG => Some("LANGUAGE"),
        INST_TEMP => Some("TEMP"),
        INST_PLUGINSDIR => Some("PLUGINSDIR"),
        INST_EXEPATH => Some("EXEPATH"),
        INST_EXEFILE => Some("EXEFILE"),
        INST_HWNDPARENT => Some("HWNDPARENT"),
        INST_CLICK => Some("_CLICK"),
        INST_OUTDIR_ORIG => Some("_OUTDIR"),
        _ => None,
    }
}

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
    if BuiltinVar::from_name_stripped(name).is_some() {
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
    #[inline]
    pub fn from_name(name: &str) -> Option<Self> {
        let stripped = name.strip_prefix('$').unwrap_or(name);
        Self::from_name_stripped(stripped)
    }

    /// Constant-time case-insensitive built-in variable lookup for a name without a leading `$`.
    #[inline]
    pub(crate) fn from_name_stripped(stripped: &str) -> Option<Self> {
        let bytes = stripped.as_bytes();
        match bytes.len() {
            1 => {
                let d = bytes[0];
                if d.is_ascii_digit() {
                    return Some(Self::ALL[(d - b'0') as usize]);
                }
            }
            2 => {
                if bytes[0].eq_ignore_ascii_case(&b'R') && bytes[1].is_ascii_digit() {
                    return Some(Self::ALL[10 + (bytes[1] - b'0') as usize]);
                }
            }
            4 => {
                if stripped.eq_ignore_ascii_case("TEMP") {
                    return Some(Self::Temp);
                }
            }
            6 => match bytes[0].to_ascii_uppercase() {
                b'O' if stripped.eq_ignore_ascii_case("OUTDIR") => return Some(Self::OutDir),
                b'E' if stripped.eq_ignore_ascii_case("EXEDIR") => return Some(Self::ExeDir),
                b'_' if stripped.eq_ignore_ascii_case("_CLICK") => return Some(Self::Click),
                _ => {}
            },
            7 => match bytes[0].to_ascii_uppercase() {
                b'C' if stripped.eq_ignore_ascii_case("CMDLINE") => return Some(Self::CmdLine),
                b'I' if stripped.eq_ignore_ascii_case("INSTDIR") => return Some(Self::InstDir),
                b'_' if stripped.eq_ignore_ascii_case("_OUTDIR") => return Some(Self::OrigOutDir),
                b'E' => {
                    if stripped.eq_ignore_ascii_case("EXEPATH") {
                        return Some(Self::ExePath);
                    }
                    if stripped.eq_ignore_ascii_case("EXEFILE") {
                        return Some(Self::ExeFile);
                    }
                }
                _ => {}
            },
            8 => {
                if stripped.eq_ignore_ascii_case("LANGUAGE") {
                    return Some(Self::Language);
                }
            }
            10 => match bytes[0].to_ascii_uppercase() {
                b'P' if stripped.eq_ignore_ascii_case("PLUGINSDIR") => {
                    return Some(Self::PluginsDir);
                }
                b'H' if stripped.eq_ignore_ascii_case("HWNDPARENT") => {
                    return Some(Self::HwndParent);
                }
                _ => {}
            },
            _ => {}
        }
        None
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
        if let Some(builtin) = BuiltinVar::from_name_stripped(stripped) {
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
#[derive(Clone, Default, Serialize)]
pub struct VariableTable {
    /// User-declared variables in exact index allocation order (`32 + i`).
    #[serde(default)]
    pub user_vars: Vec<UserVarDecl>,
    /// Case-insensitive (`to_ascii_lowercase` UTF-8 bytes) lookup cache mapping name -> `user_vars` position.
    #[serde(skip)]
    index: HashMap<Vec<u8>, usize>,
}

impl fmt::Debug for VariableTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VariableTable")
            .field("user_vars", &self.user_vars)
            .finish()
    }
}

impl PartialEq for VariableTable {
    fn eq(&self, other: &Self) -> bool {
        self.user_vars == other.user_vars
    }
}

impl Eq for VariableTable {}

impl<'de> Deserialize<'de> for VariableTable {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct VariableTableWire {
            #[serde(default)]
            user_vars: Vec<UserVarDecl>,
        }
        let wire = VariableTableWire::deserialize(deserializer)?;
        Ok(Self::from_user_vars(wire.user_vars))
    }
}

impl VariableTable {
    /// Create an empty `VariableTable` (containing only the 32 implicit built-in variables).
    pub fn new() -> Self {
        Self {
            user_vars: Vec::new(),
            index: HashMap::new(),
        }
    }

    /// Construct a `VariableTable` from an existing list of user variable declarations and
    /// populate its O(1) case-insensitive lookup index.
    pub fn from_user_vars(user_vars: Vec<UserVarDecl>) -> Self {
        let index = Self::build_index(&user_vars);
        Self { user_vars, index }
    }

    /// Rebuild the internal O(1) lookup index after direct mutations to [`Self::user_vars`].
    pub fn rebuild_index(&mut self) {
        self.index = Self::build_index(&self.user_vars);
    }

    fn build_index(user_vars: &[UserVarDecl]) -> HashMap<Vec<u8>, usize> {
        let mut index = HashMap::with_capacity(user_vars.len());
        for (pos, decl) in user_vars.iter().enumerate() {
            let key: Vec<u8> = decl.name.bytes().map(|b| b.to_ascii_lowercase()).collect();
            index.entry(key).or_insert(pos);
        }
        index
    }

    fn lookup_cached_pos(&self, stripped: &str) -> Option<usize> {
        let bytes = stripped.as_bytes();
        if !bytes.iter().any(u8::is_ascii_uppercase) {
            return self.index.get(bytes).copied();
        }
        const STACK_CAP: usize = 64;
        if bytes.len() <= STACK_CAP {
            let mut buf = [0u8; STACK_CAP];
            for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
                *dst = src.to_ascii_lowercase();
            }
            self.index.get(&buf[..bytes.len()]).copied()
        } else {
            let lower: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
            self.index.get(lower.as_slice()).copied()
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
        if self.index.len() != self.user_vars.len() {
            self.rebuild_index();
        }
        let lower_key: Vec<u8> = clean.bytes().map(|b| b.to_ascii_lowercase()).collect();
        if self.index.contains_key(lower_key.as_slice()) {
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
        let pos = self.user_vars.len();
        let idx = INST_BASE_VARS_NUM + pos as u16;
        self.user_vars.push(UserVarDecl { name: clean, scope });
        self.index.insert(lower_key, pos);
        Ok(idx)
    }

    /// Look up the NSIS variable index (`0..=MAX_CODED`) for a [`VarRef`].
    #[inline]
    pub fn resolve(&self, var: &VarRef) -> Option<u16> {
        match var {
            VarRef::Builtin(b) => Some(b.index()),
            VarRef::User(name) => self.resolve_name(name),
        }
    }

    /// Look up the NSIS variable index (`0..=MAX_CODED`) by name (built-in or user, case-insensitive).
    #[inline]
    pub fn resolve_name(&self, name: &str) -> Option<u16> {
        let stripped = name.strip_prefix('$').unwrap_or(name);
        if let Some(builtin) = BuiltinVar::from_name_stripped(stripped) {
            return Some(builtin.index());
        }
        self.user_var_index_stripped(stripped)
    }

    /// Look up the NSIS variable index (`>= INST_BASE_VARS_NUM`) of a user-declared variable.
    #[inline]
    pub fn user_var_index(&self, name: &str) -> Option<u16> {
        let stripped = name.strip_prefix('$').unwrap_or(name);
        self.user_var_index_stripped(stripped)
    }

    fn user_var_index_stripped(&self, stripped: &str) -> Option<u16> {
        if self.user_vars.is_empty() {
            return None;
        }
        if self.index.len() == self.user_vars.len() {
            let pos = self.lookup_cached_pos(stripped)?;
            if self
                .user_vars
                .get(pos)
                .is_some_and(|v| v.name.eq_ignore_ascii_case(stripped))
            {
                return Some(INST_BASE_VARS_NUM + pos as u16);
            }
        }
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
