//! Full NSIS v3.12 preprocessor: symbols, macros, conditionals, expressions, file/text ops.
//!
//! Faithfully mirrors `ref/nsis/Source/scriptpp.cpp` and `ref/nsis/Source/script.cpp`
//! with zero `unsafe` code and zero global mutable state.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Local, Utc};
use indexmap::IndexMap;
use crate::ir::TargetArch;
use crate::pe::{ParsedVersionInfo, ResourceEditor, ANY_LANG_ID, RT_VERSION, VS_VERSION_INFO_ID};

use crate::nsi::error::{NsiError, NsiWarning, Result, SourceSpan};
use crate::nsi::lexer::{
    decode_bytes, parse_int, parse_int64, parse_number, split_physical_lines, CharsetSpec,
    LineParser,
};

/// Maximum nested `!include` depth (upstream NSIS uses 10; allow 32 for complex scripts).
pub const MAX_INCLUDE_DEPTH: usize = 32;
/// Maximum nested `!insertmacro` recursion depth (matches upstream `MAX_MACRORECURSION = 50`).
pub const MAX_MACRO_DEPTH: usize = 50;

/// NSIS version string matching `D:\NSIS\makensis.exe /HDRINFO`.
pub const NSIS_VERSION_STR: &str = "v3.12";
/// Packed NSIS version matching `makensis /HDRINFO` (`0x03012000`).
pub const NSIS_PACKED_VERSION_STR: &str = "0x03012000";

/// Case-insensitive symbol definition table (`DefineList` port).
#[derive(Debug, Clone, Default)]
pub struct DefineMap {
    /// Keyed by ASCII-lowercased symbol name -> `(original_name, value)`.
    inner: IndexMap<String, (String, String)>,
}

impl DefineMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up symbol value (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.inner
            .get(&name.to_ascii_lowercase())
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` if `name` is defined (case-insensitive).
    pub fn contains(&self, name: &str) -> bool {
        self.inner.contains_key(&name.to_ascii_lowercase())
    }

    /// Add a symbol only if not already defined. Returns `true` if added, `false` if already exists.
    pub fn add(&mut self, name: impl Into<String>, value: impl Into<String>) -> bool {
        let name = name.into();
        let key = name.to_ascii_lowercase();
        if self.inner.contains_key(&key) {
            return false;
        }
        self.inner.insert(key, (name, value.into()));
        true
    }

    /// Set or replace a symbol unconditionally.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let key = name.to_ascii_lowercase();
        self.inner.insert(key, (name, value.into()));
    }

    /// Remove a symbol if present. Returns `true` if it existed.
    pub fn remove(&mut self, name: &str) -> bool {
        self.inner.shift_remove(&name.to_ascii_lowercase()).is_some()
    }

    /// Iterate over `(name, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.inner.values().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// Stored `!macro ... !macroend` definition.
#[derive(Debug, Clone)]
pub struct MacroDef {
    pub name: String,
    pub params: Vec<String>,
    /// Raw lines of the macro body (`" "` represents a blank line so line numbers stay exact).
    pub lines: Vec<String>,
}

/// Active `!if` / `!ifdef` / `!ifndef` / `!ifmacrodef` / `!ifmacrondef` conditional frame.
#[derive(Debug, Clone, Copy, Default)]
pub struct IfBlock {
    pub ignore: bool,
    pub inherited_ignore: bool,
    pub has_execed: bool,
    pub else_used: bool,
}

/// Scope predefine marker (`__GLOBAL__`, `__SECTION__`, `__FUNCTION__`, `__PAGEEX__`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopePredefine {
    Global,
    Section(String),
    Function(String),
    PageEx(String),
}

/// Saved `__FILE__` / `__FILEDIR__` / `__TIMESTAMP__` / `__LINE__` values for nested includes/macros.
#[derive(Debug, Clone)]
pub struct SavedFilePredefines {
    pub file: Option<String>,
    pub file_dir: Option<String>,
    pub timestamp: Option<String>,
}

/// External command exit-code comparison operator (`!system`, `!execute`, `!makensis`, `!finalize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCodeCmp {
    Less,
    Greater,
    NotEqual,
    Equal,
    Ignore,
}

impl ExitCodeCmp {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "<" => Some(Self::Less),
            ">" => Some(Self::Greater),
            "<>" => Some(Self::NotEqual),
            "=" => Some(Self::Equal),
            "ignore" => Some(Self::Ignore),
            _ => None,
        }
    }

    pub fn check(self, exit_code: i32, expected: i32) -> bool {
        match self {
            Self::Less => exit_code < expected,
            Self::Greater => exit_code > expected,
            Self::NotEqual => exit_code != expected,
            Self::Equal => exit_code == expected,
            Self::Ignore => true,
        }
    }
}

/// Post-build finalization command recorded by `!finalize` / `!uninstfinalize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostBuildCmd {
    pub command: String,
    pub cmp_op: ExitCodeCmp,
    pub cmp_val: i32,
}

/// Executable header packer recorded by `!packhdr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackHdrSpec {
    pub temp_file: String,
    pub command: String,
}

/// Per-warning disposition for `!pragma warning`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WarningAction {
    Default,
    Disable,
    Enable,
    Error,
}

#[derive(Debug, Clone, Default)]
struct WarningPolicy {
    default_action: Option<WarningAction>,
    per_code: HashMap<u32, WarningAction>,
}

/// Complete per-compilation NSIS preprocessor state (no global mutable state).
#[derive(Debug)]
pub struct PreprocState {
    pub defines: DefineMap,
    pub macros: IndexMap<String, MacroDef>,
    pub if_stack: Vec<IfBlock>,
    pub include_dirs: Vec<PathBuf>,
    memfiles: HashMap<String, String>,
    next_memfile_id: usize,
    counter: u64,
    pub cwd: PathBuf,
    pub nsis_dir: Option<PathBuf>,
    pub verbosity: i32,
    verbose_stack: Vec<i32>,
    warning_policy: WarningPolicy,
    warning_policy_stack: Vec<WarningPolicy>,
    pub warnings: Vec<NsiWarning>,
    pub echo_messages: Vec<String>,
    pub pack_hdr: Option<PackHdrSpec>,
    pub finalize_cmds: Vec<PostBuildCmd>,
    pub uninst_finalize_cmds: Vec<PostBuildCmd>,
    pub temp_files: Vec<PathBuf>,
    pub include_depth: usize,
    pub macro_depth: usize,
    pub current_macro: Option<String>,
}

impl PreprocState {
    /// Create a fresh preprocessor state initialized with NSIS v3.12 standard predefines.
    pub fn new(cwd: PathBuf, nsis_dir: Option<PathBuf>, arch: TargetArch, unicode: bool) -> Self {
        let mut state = Self {
            defines: DefineMap::new(),
            macros: IndexMap::new(),
            if_stack: Vec::new(),
            include_dirs: Vec::new(),
            memfiles: HashMap::new(),
            next_memfile_id: 1,
            counter: 0,
            cwd,
            nsis_dir: nsis_dir.clone(),
            verbosity: 4,
            verbose_stack: Vec::new(),
            warning_policy: WarningPolicy::default(),
            warning_policy_stack: Vec::new(),
            warnings: Vec::new(),
            echo_messages: Vec::new(),
            pack_hdr: None,
            finalize_cmds: Vec::new(),
            uninst_finalize_cmds: Vec::new(),
            temp_files: Vec::new(),
            include_depth: 0,
            macro_depth: 0,
            current_macro: None,
        };

        if let Some(ref dir) = nsis_dir {
            let inc = dir.join("Include");
            if inc.is_dir() {
                state.include_dirs.push(inc);
            }
        }

        state.init_builtin_defines(arch, unicode);
        state
    }

    fn init_builtin_defines(&mut self, arch: TargetArch, unicode: bool) {
        let now = Local::now();
        self.defines
            .set("__DATE__", now.format("%Y-%m-%d").to_string());
        self.defines
            .set("__TIME__", now.format("%H:%M:%S").to_string());
        self.defines.set("__GLOBAL__", "");

        self.defines.set("NSIS_VERSION", NSIS_VERSION_STR);
        self.defines
            .set("NSIS_PACKEDVERSION", NSIS_PACKED_VERSION_STR);
        self.defines.set("NSIS_MAX_STRLEN", "1024");
        self.defines.set("NSIS_MAX_INST_TYPES", "32");
        self.defines.set("NSIS_DEFAULT_LANG", "1033");
        self.defines.set("NSIS_COMPRESS_BZIP2_LEVEL", "9");
        self.defines.set("NSIS_VARS_SECTION", ".ndata");

        if let Some(ref dir) = self.nsis_dir {
            self.defines.set("NSISDIR", dir.to_string_lossy().as_ref());
        }

        // Standard NSIS v3.12 feature predefines (matching `makensis /HDRINFO`)
        const FEATURE_DEFINES: &[&str] = &[
            "NSIS_CONFIG_COMPONENTPAGE",
            "NSIS_CONFIG_COMPRESSION_SUPPORT",
            "NSIS_CONFIG_CRC_SUPPORT",
            "NSIS_CONFIG_ENHANCEDUI_SUPPORT",
            "NSIS_CONFIG_LICENSEPAGE",
            "NSIS_CONFIG_PLUGIN_SUPPORT",
            "NSIS_CONFIG_SILENT_SUPPORT",
            "NSIS_CONFIG_UNINSTALL_SUPPORT",
            "NSIS_CONFIG_VISIBLE_SUPPORT",
            "NSIS_FIX_COMMENT_HANDLING",
            "NSIS_LOCKWINDOW_SUPPORT",
            "NSIS_SUPPORT_ACTIVEXREG",
            "NSIS_SUPPORT_BGBG",
            "NSIS_SUPPORT_CODECALLBACKS",
            "NSIS_SUPPORT_COPYFILES",
            "NSIS_SUPPORT_CREATESHORTCUT",
            "NSIS_SUPPORT_DELETE",
            "NSIS_SUPPORT_ENVIRONMENT",
            "NSIS_SUPPORT_EXECUTE",
            "NSIS_SUPPORT_FILE",
            "NSIS_SUPPORT_FILEFUNCTIONS",
            "NSIS_SUPPORT_FINDFIRST",
            "NSIS_SUPPORT_FNUTIL",
            "NSIS_SUPPORT_GETDLLVERSION",
            "NSIS_SUPPORT_GETFILETIME",
            "NSIS_SUPPORT_HWNDS",
            "NSIS_SUPPORT_INIFILES",
            "NSIS_SUPPORT_INTOPTS",
            "NSIS_SUPPORT_LANG_IN_STRINGS",
            "NSIS_SUPPORT_MESSAGEBOX",
            "NSIS_SUPPORT_MOVEONREBOOT",
            "NSIS_SUPPORT_NAMED_USERVARS",
            "NSIS_SUPPORT_REBOOT",
            "NSIS_SUPPORT_REGISTRYFUNCTIONS",
            "NSIS_SUPPORT_RENAME",
            "NSIS_SUPPORT_RMDIR",
            "NSIS_SUPPORT_SHELLEXECUTE",
            "NSIS_SUPPORT_STACK",
            "NSIS_SUPPORT_STANDARD_PREDEFINES",
            "NSIS_SUPPORT_STROPTS",
            "NSIS_SUPPORT_VERSION_INFO",
            "NSIS_UNICODE_MAKENSIS",
            "NSIS_WIN32_MAKENSIS",
        ];
        for sym in FEATURE_DEFINES {
            self.defines.set(*sym, "");
        }

        self.update_target_defines(arch, unicode);
    }

    /// Synchronize target-dependent symbols (`NSIS_UNICODE`, `NSIS_CHAR_SIZE`, `NSIS_PTR_SIZE`,
    /// `NSIS_CPU`, `NSIS_IX86`, `NSIS_AMD64`) when `Target` / `CPU` / `Unicode` changes.
    pub fn update_target_defines(&mut self, arch: TargetArch, unicode: bool) {
        self.defines.remove("NSIS_UNICODE");
        self.defines.remove("NSIS_IX86");
        self.defines.remove("NSIS_AMD64");
        if unicode {
            self.defines.set("NSIS_UNICODE", "");
            self.defines.set("NSIS_CHAR_SIZE", "2");
        } else {
            self.defines.set("NSIS_CHAR_SIZE", "1");
        }
        match arch {
            TargetArch::X86 => {
                self.defines.set("NSIS_CPU", "x86");
                self.defines.set("NSIS_PTR_SIZE", "4");
                self.defines
                    .set("NSIS_IX86", if unicode { "400" } else { "300" });
            }
            TargetArch::X64 => {
                self.defines.set("NSIS_CPU", "amd64");
                self.defines.set("NSIS_PTR_SIZE", "8");
                self.defines.set("NSIS_AMD64", "1");
            }
        }
    }

    /// Update active scope symbol (`__GLOBAL__`, `__SECTION__`, `__FUNCTION__`, `__PAGEEX__`).
    pub fn set_scope_predefine(&mut self, scope: ScopePredefine) {
        self.defines.remove("__GLOBAL__");
        self.defines.remove("__SECTION__");
        self.defines.remove("__FUNCTION__");
        self.defines.remove("__PAGEEX__");
        match scope {
            ScopePredefine::Global => self.defines.set("__GLOBAL__", ""),
            ScopePredefine::Section(name) => self.defines.set("__SECTION__", name),
            ScopePredefine::Function(name) => self.defines.set("__FUNCTION__", name),
            ScopePredefine::PageEx(kind) => self.defines.set("__PAGEEX__", kind),
        }
    }

    /// Update `__UNINSTALL__` symbol when entering/leaving uninstaller section/function/page.
    pub fn set_uninstall_predefine(&mut self, is_uninstall: bool) {
        if is_uninstall {
            self.defines.set("__UNINSTALL__", "");
        } else {
            self.defines.remove("__UNINSTALL__");
        }
    }

    /// Set `__FILE__`, `__FILEDIR__`, and `__TIMESTAMP__` for a source file, returning previous values.
    pub fn push_file_predefines(&mut self, path: &Path, real_file: bool) -> SavedFilePredefines {
        let saved = SavedFilePredefines {
            file: self.defines.get("__FILE__").map(str::to_owned),
            file_dir: self.defines.get("__FILEDIR__").map(str::to_owned),
            timestamp: self.defines.get("__TIMESTAMP__").map(str::to_owned),
        };
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned)
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let fdir = path
            .parent()
            .map(|p| {
                let s = p.to_string_lossy();
                if s.is_empty() {
                    ".".to_string()
                } else {
                    s.into_owned()
                }
            })
            .unwrap_or_else(|| ".".to_string());

        self.defines.set("__FILE__", fname);
        self.defines.set("__FILEDIR__", fdir);

        self.defines.remove("__TIMESTAMP__");
        if real_file {
            if let Ok(meta) = fs::metadata(path) {
                if let Ok(mtime) = meta.modified() {
                    let dt: DateTime<Local> = mtime.into();
                    self.defines
                        .set("__TIMESTAMP__", dt.format("%Y-%m-%d %H:%M:%S").to_string());
                }
            }
        }
        saved
    }

    /// Restore `__FILE__`, `__FILEDIR__`, and `__TIMESTAMP__` after finishing an include/file.
    pub fn pop_file_predefines(&mut self, saved: SavedFilePredefines) {
        self.defines.remove("__FILE__");
        self.defines.remove("__FILEDIR__");
        self.defines.remove("__TIMESTAMP__");
        if let Some(v) = saved.file {
            self.defines.set("__FILE__", v);
        }
        if let Some(v) = saved.file_dir {
            self.defines.set("__FILEDIR__", v);
        }
        if let Some(v) = saved.timestamp {
            self.defines.set("__TIMESTAMP__", v);
        }
    }

    /// Set `__LINE__` (as `line` or `<prev>.<line>` inside macros), returning previous `__LINE__`.
    pub fn push_line_predefine(&mut self, line: usize, is_macro: bool) -> Option<String> {
        let old = self.defines.get("__LINE__").map(str::to_owned);
        let new_val = if is_macro {
            if let Some(ref prev) = old {
                format!("{prev}.{line}")
            } else {
                line.to_string()
            }
        } else {
            line.to_string()
        };
        self.defines.set("__LINE__", new_val);
        old
    }

    /// Restore `__LINE__`.
    pub fn pop_line_predefine(&mut self, old: Option<String>) {
        self.defines.remove("__LINE__");
        if let Some(v) = old {
            self.defines.set("__LINE__", v);
        }
    }

    /// Record a warning (respecting `!pragma warning`). Returns `Err` if escalated to error.
    pub fn emit_warning(
        &mut self,
        code: Option<u32>,
        message: impl Into<String>,
        span: Option<SourceSpan>,
    ) -> Result<()> {
        let message = message.into();
        let action = code
            .and_then(|c| self.warning_policy.per_code.get(&c).copied())
            .or(self.warning_policy.default_action)
            .unwrap_or(WarningAction::Default);

        match action {
            WarningAction::Disable => Ok(()),
            WarningAction::Error => Err(NsiError::preproc(
                span.unwrap_or_else(|| SourceSpan::new("<unknown>", 0)),
                format!("warning treated as error: {message}"),
            )),
            WarningAction::Default | WarningAction::Enable => {
                self.warnings.push(NsiWarning {
                    code,
                    message,
                    span,
                });
                Ok(())
            }
        }
    }

    /// Returns `true` if the current line is inside an ignored `!if` branch.
    #[inline]
    pub fn is_ignoring(&self) -> bool {
        self.if_stack
            .last()
            .is_some_and(|b| b.ignore || b.inherited_ignore)
    }

    /// Push a new `!if` conditional block.
    pub fn start_ifblock(&mut self) {
        let inherited = self.is_ignoring();
        self.if_stack.push(IfBlock {
            ignore: false,
            inherited_ignore: inherited,
            has_execed: false,
            else_used: false,
        });
    }

    /// Pop the innermost `!if` conditional block.
    pub fn end_ifblock(&mut self) -> bool {
        self.if_stack.pop().is_some()
    }

    /// Returns `true` if macro `name` is defined (case-insensitive).
    pub fn macro_exists(&self, name: &str) -> bool {
        self.macros.contains_key(&name.to_ascii_lowercase())
    }

    /// Resolve a path against the virtual working directory `self.cwd`.
    pub fn resolve_path(&self, raw: &str) -> PathBuf {
        let normalized = normalize_slashes(raw);
        let p = Path::new(&normalized);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.cwd.join(p)
        }
    }

    /// Faithful port of `CEXEBuild::ps_addtoline` (`script.cpp:474-643`):
    /// - Converts `$\r`, `$\n`, `$\t` to `\r`, `\n`, `\t`
    /// - Expands `${VAR}` recursively (including nested `${A${B}}`), with cycle guard `hist`
    /// - Handles dynamic symbols `${__COUNTER__}`, `${U+XXXX}`, `${\n}`, `${\r}`, `${\t}`, `${$}`
    /// - Expands `$%ENVVAR%` recursively with cycle guard
    pub fn expand_line(&mut self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut hist = HashSet::new();
        self.expand_into(input, &mut out, &mut hist);
        out
    }

    fn expand_into(&mut self, input: &str, out: &mut String, hist: &mut HashSet<String>) {
        let bytes = input.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'\\' {
                    match bytes[i + 2] {
                        b'r' => {
                            out.push('\r');
                            i += 3;
                            continue;
                        }
                        b'n' => {
                            out.push('\n');
                            i += 3;
                            continue;
                        }
                        b't' => {
                            out.push('\t');
                            i += 3;
                            continue;
                        }
                        _ => {}
                    }
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    if let Some(close_idx) = find_matching_brace(input, i + 2) {
                        let inner_raw = &input[i + 2..close_idx];
                        if !inner_raw.is_empty() {
                            let mut defname = String::new();
                            self.expand_into(inner_raw, &mut defname, hist);

                            let resolved = self.resolve_symbol_value(&defname);
                            let key = defname.to_ascii_lowercase();
                            if let Some(val) = resolved {
                                if !hist.contains(&key) {
                                    hist.insert(key.clone());
                                    self.expand_into(&val, out, hist);
                                    hist.remove(&key);
                                    i = close_idx + 1;
                                    continue;
                                }
                            }
                        }
                    }
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                    if let Some(rel_end) = input[i + 2..].find('%') {
                        let close_idx = i + 2 + rel_end;
                        let inner_raw = &input[i + 2..close_idx];
                        if !inner_raw.is_empty() {
                            let mut envname = String::new();
                            self.expand_into(inner_raw, &mut envname, hist);
                            let key = format!("%{}", envname.to_ascii_lowercase());
                            if let Ok(val) = std::env::var(&envname) {
                                if !hist.contains(&key) {
                                    hist.insert(key.clone());
                                    self.expand_into(&val, out, hist);
                                    hist.remove(&key);
                                    i = close_idx + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            // Copy full UTF-8 scalar char
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    fn resolve_symbol_value(&mut self, name: &str) -> Option<String> {
        if let Some(val) = self.defines.get(name) {
            return Some(val.to_string());
        }
        if name == "__COUNTER__" {
            let v = self.counter;
            self.counter = self.counter.wrapping_add(1);
            return Some(v.to_string());
        }
        if let Some(hex) = name.strip_prefix("U+") {
            if !hex.is_empty()
                && !hex.starts_with(['+', '-', ' ', '\t'])
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                if let Ok(cp) = u32::from_str_radix(hex, 16) {
                    if cp != 0 {
                        let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                        return Some(ch.to_string());
                    }
                }
            }
        }
        match name {
            "\\n" => Some("\n".to_string()),
            "\\r" => Some("\r".to_string()),
            "\\t" => Some("\t".to_string()),
            "$" => Some("$".to_string()),
            _ => None,
        }
    }

    /// Evaluate `!ifdef` / `!ifndef` / `!ifmacrodef` / `!ifmacrondef` left-to-right chain.
    pub fn eval_ifdef_chain(
        &self,
        args: &[String],
        is_macro: bool,
        invert: bool,
        span: &SourceSpan,
    ) -> Result<bool> {
        if args.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "conditional directive requires at least 1 symbol",
            ));
        }
        let mut is_true = false;
        let mut op_is_and = false;

        for (idx, tok) in args.iter().enumerate() {
            if idx % 2 == 0 {
                let mut val = if is_macro {
                    self.macro_exists(tok)
                } else {
                    self.defines.contains(tok)
                };
                if invert {
                    val = !val;
                }
                if op_is_and {
                    is_true = is_true && val;
                } else {
                    is_true = is_true || val;
                }
            } else {
                match tok.as_str() {
                    "|" | "||" => op_is_and = false,
                    "&" | "&&" => op_is_and = true,
                    _ => {
                        return Err(NsiError::preproc(
                            span.clone(),
                            format!("invalid operator '{tok}' in !if[macro][n]def"),
                        ));
                    }
                }
            }
        }
        Ok(is_true)
    }

    /// Evaluate `!if` / `!assert` expression, faithfully supporting exact NSIS 1/2/3-token
    /// semantics plus `/S` case-sensitive compare and full arithmetic/bitwise/comparison expressions.
    pub fn eval_if_expr(
        &mut self,
        args: &[String],
        allow_logic_neg: bool,
        span: &SourceSpan,
    ) -> Result<bool> {
        if args.is_empty() {
            return Err(NsiError::preproc(span.clone(), "!if requires an expression"));
        }

        let mut slice = args;
        let mut logic_neg = false;
        if allow_logic_neg && slice[0] == "!" {
            logic_neg = true;
            slice = &slice[1..];
        }
        if slice.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!if '!' requires an operand",
            ));
        }

        // Case 1: single token (`!if val`)
        if slice.len() == 1 {
            let tok = &slice[0];
            let is_true = if let Some(n) = parse_number(tok) {
                n != 0.0
            } else if let Some(i) = parse_int(tok) {
                i != 0
            } else {
                // In upstream NSIS `line.gettoken_number(1) || line.gettoken_int(1)` returns false for non-numbers.
                false
            };
            return Ok(if logic_neg { !is_true } else { is_true });
        }

        // Case 2: 2 tokens (`!if /fileexists path`)
        if slice.len() == 2 && slice[0].eq_ignore_ascii_case("/fileexists") {
            let exists = self.check_file_exists(&slice[1]);
            return Ok(if logic_neg { !exists } else { exists });
        }

        // Case 3: `/S lhs == rhs` or `/S lhs != rhs` (case-sensitive string comparison switch)
        if slice.len() == 4 && slice[0].eq_ignore_ascii_case("/S") {
            let is_true = match slice[2].as_str() {
                "==" | "S==" | "s==" => slice[1] == slice[3],
                "!=" | "S!=" | "s!=" => slice[1] != slice[3],
                other => {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("invalid operator '{other}' with /S in !if"),
                    ));
                }
            };
            return Ok(if logic_neg { !is_true } else { is_true });
        }

        // Case 4: exact NSIS 3-token form `lhs op rhs`
        if slice.len() == 3 {
            let lhs = &slice[0];
            let op = slice[1].as_str();
            let rhs = &slice[2];
            if let Some(res) = self.eval_nsis_binary_cmp(lhs, op, rhs, span)? {
                return Ok(if logic_neg { !res } else { res });
            }
        }

        // Case 5: general multi-token expression evaluator (arithmetic, bitwise, shifts, comparisons, parens)
        let joined = if logic_neg {
            // Re-apply `!` to the whole expression
            let val = eval_general_expr(slice, self, span)?;
            !val.as_bool()
        } else {
            let val = eval_general_expr(slice, self, span)?;
            val.as_bool()
        };
        Ok(joined)
    }

    fn eval_nsis_binary_cmp(
        &mut self,
        lhs: &str,
        op: &str,
        rhs: &str,
        span: &SourceSpan,
    ) -> Result<Option<bool>> {
        let op_upper = op.to_ascii_uppercase();
        match op_upper.as_str() {
            "==" => Ok(Some(lhs.eq_ignore_ascii_case(rhs))),
            "!=" => Ok(Some(!lhs.eq_ignore_ascii_case(rhs))),
            "S==" => Ok(Some(lhs == rhs)),
            "S!=" => Ok(Some(lhs != rhs)),
            "=" | "<>" | "<=" | "<" | ">" | ">=" => {
                let l_num = parse_number(lhs);
                let r_num = parse_number(rhs);
                if l_num.is_none() {
                    self.emit_warning(
                        Some(6010),
                        format!("Invalid number: \"{lhs}\""),
                        Some(span.clone()),
                    )?;
                } else if r_num.is_none() {
                    self.emit_warning(
                        Some(6010),
                        format!("Invalid number: \"{rhs}\""),
                        Some(span.clone()),
                    )?;
                }
                let a = l_num.unwrap_or(0.0);
                let b = r_num.unwrap_or(0.0);
                let res = match op_upper.as_str() {
                    "=" => a == b,
                    "<>" => a != b,
                    "<=" => a <= b,
                    "<" => a < b,
                    ">" => a > b,
                    ">=" => a >= b,
                    _ => unreachable!(),
                };
                Ok(Some(res))
            }
            "&" | "&&" | "|" | "||" => {
                let l_int = parse_int(lhs);
                let r_int = parse_int(rhs);
                if l_int.is_none() {
                    self.emit_warning(
                        Some(6010),
                        format!("Invalid number: \"{lhs}\""),
                        Some(span.clone()),
                    )?;
                } else if r_int.is_none() {
                    self.emit_warning(
                        Some(6010),
                        format!("Invalid number: \"{rhs}\""),
                        Some(span.clone()),
                    )?;
                }
                let a = l_int.unwrap_or(0);
                let b = r_int.unwrap_or(0);
                let res = match op_upper.as_str() {
                    "&" => (a & b) != 0,
                    "&&" => a != 0 && b != 0,
                    "|" | "||" => a != 0 || b != 0,
                    _ => unreachable!(),
                };
                Ok(Some(res))
            }
            _ => Ok(None),
        }
    }

    /// Check `!if /fileexists pattern` against files and directories relative to `self.cwd`.
    pub fn check_file_exists(&self, pattern: &str) -> bool {
        let resolved = self.resolve_path(pattern);
        if !pattern.contains(['*', '?']) {
            return resolved.exists();
        }
        let dir = resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(self.cwd.as_path());
        let Some(spec) = resolved.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if wildcard_match_ci(name, spec) {
                    return true;
                }
            }
        }
        false
    }

    /// Handle `!define` (`scriptpp.cpp:923`).
    pub fn handle_define(&mut self, line: &mut LineParser, span: &SourceSpan) -> Result<()> {
        let mut dupe_mode: u8 = 0; // 0 = error on dupe, 1 = /ifndef, 2 = /redef
        let mut no_errors = false;

        loop {
            let tok = line.get_str(1);
            if tok.eq_ignore_ascii_case("/ifndef") {
                dupe_mode = 1;
                line.eat_token();
            } else if tok.eq_ignore_ascii_case("/redef") {
                dupe_mode = 2;
                line.eat_token();
            } else if tok.eq_ignore_ascii_case("/noerrors") {
                no_errors = true;
                line.eat_token();
            } else {
                break;
            }
        }

        let flag_or_name = line.get_str(1).to_string();
        if flag_or_name.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!define requires a symbol name",
            ));
        }

        let (sym_name, value) = if flag_or_name.eq_ignore_ascii_case("/date")
            || flag_or_name.eq_ignore_ascii_case("/utcdate")
        {
            if line.num_tokens() != 4 {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!define /date|/utcdate expects symbol and format",
                ));
            }
            let sym = line.get_str(2).to_string();
            let fmt = line.get_str(3);
            let formatted = if flag_or_name.eq_ignore_ascii_case("/utcdate") {
                format_strftime_utc(fmt)
            } else {
                format_strftime_local(fmt)
            };
            (sym, formatted)
        } else if flag_or_name.eq_ignore_ascii_case("/file")
            || flag_or_name.eq_ignore_ascii_case("/file_noerr")
            || flag_or_name.eq_ignore_ascii_case("/file_native")
        {
            if line.num_tokens() != 4 {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!define /file expects symbol and filename",
                ));
            }
            let sym = line.get_str(2).to_string();
            let filename = line.get_str(3);
            let path = self.resolve_path(filename);
            let allow_missing =
                no_errors || flag_or_name.eq_ignore_ascii_case("/file_noerr");
            let native_nl = flag_or_name.eq_ignore_ascii_case("/file_native");

            let content = match fs::read(&path) {
                Ok(bytes) => {
                    let decoded = decode_bytes(&bytes, CharsetSpec::Auto, span)?;
                    if native_nl {
                        decoded
                    } else {
                        // Normalize line endings to `\n`, stripping trailing newline (matches `scriptpp.cpp:990-993`)
                        let lines = split_physical_lines(&decoded);
                        lines.join("\n")
                    }
                }
                Err(_) if allow_missing => String::new(),
                Err(_) => {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!define {flag_or_name}: file not found (\"{filename}\")"),
                    ));
                }
            };
            (sym, content)
        } else if flag_or_name.eq_ignore_ascii_case("/math") {
            let tc = line.num_tokens();
            if tc != 5 && tc != 6 {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!define /math expects symbol val1 op [val2]",
                ));
            }
            let sym = line.get_str(2).to_string();
            let v1 = parse_int(line.get_str(3)).unwrap_or(0);
            let op = line.get_str(4);
            let v2 = if tc == 6 {
                parse_int(line.get_str(5)).unwrap_or(0)
            } else {
                0
            };

            let (result_str, is_unary) = match op {
                "+" => (v1.wrapping_add(v2).to_string(), false),
                "-" => (v1.wrapping_sub(v2).to_string(), false),
                "*" => (v1.wrapping_mul(v2).to_string(), false),
                "&" => ((v1 & v2).to_string(), false),
                "|" => ((v1 | v2).to_string(), false),
                "^" => ((v1 ^ v2).to_string(), false),
                "~" => ((!v1).to_string(), true),
                "!" => (i32::from(v1 == 0).to_string(), true),
                "&&" => (i32::from(v1 != 0 && v2 != 0).to_string(), false),
                "||" => (i32::from(v1 != 0 || v2 != 0).to_string(), false),
                "<<" | "<<<" => (v1.wrapping_shl(v2 as u32).to_string(), false),
                ">>" => (v1.wrapping_shr(v2 as u32).to_string(), false),
                ">>>" => (((v1 as u32).wrapping_shr(v2 as u32)).to_string(), false),
                "/" => {
                    if v2 == 0 {
                        return Err(NsiError::preproc(
                            span.clone(),
                            format!("!define /math: division by zero ({v1} / 0)"),
                        ));
                    }
                    (v1.wrapping_div(v2).to_string(), false)
                }
                "%" => {
                    if v2 == 0 {
                        return Err(NsiError::preproc(
                            span.clone(),
                            format!("!define /math: division by zero ({v1} % 0)"),
                        ));
                    }
                    (v1.wrapping_rem(v2).to_string(), false)
                }
                other => {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!define /math: unknown operator '{other}'"),
                    ));
                }
            };

            if (is_unary && tc != 5) || (!is_unary && tc != 6) {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!define /math: wrong number of operands for '{op}'"),
                ));
            }
            (sym, result_str)
        } else if flag_or_name.eq_ignore_ascii_case("/intfmt") {
            if line.num_tokens() != 5 {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!define /intfmt expects symbol fmt value",
                ));
            }
            let sym = line.get_str(2).to_string();
            let fmt = line.get_str(3);
            let val = parse_int(line.get_str(4)).unwrap_or(0);
            (sym, format_intfmt(fmt, val))
        } else {
            if line.num_tokens() >= 4 {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!(
                        "!define expects 1..=2 parameters, got {}",
                        line.num_tokens().saturating_sub(1)
                    ),
                ));
            }
            let val = if line.num_tokens() >= 3 {
                line.get_str(2).to_string()
            } else {
                String::new()
            };
            (flag_or_name, val)
        };

        if dupe_mode == 2 {
            self.defines.set(sym_name, value);
            return Ok(());
        }
        if !self.defines.add(sym_name.clone(), value) {
            if dupe_mode == 1 || no_errors {
                return Ok(());
            }
            return Err(NsiError::preproc(
                span.clone(),
                format!("!define: \"{sym_name}\" already defined"),
            ));
        }
        Ok(())
    }

    /// Handle `!undef [/noerrors] sym [...]` (`scriptpp.cpp:1080`).
    pub fn handle_undef(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut no_err = false;
        let mut stop_switch = false;
        let mut handled = 0usize;

        for ti in 1..line.num_tokens() {
            let name = line.get_str(ti);
            if !stop_switch && name.eq_ignore_ascii_case("/noerrors") {
                no_err = true;
                continue;
            }
            stop_switch = true;
            handled += 1;
            if !self.defines.remove(name) && !no_err {
                self.emit_warning(
                    Some(6000),
                    format!("!undef: \"{name}\" not defined"),
                    Some(span.clone()),
                )?;
            }
        }
        if handled == 0 {
            return Err(NsiError::preproc(
                span.clone(),
                "!undef requires at least one symbol name",
            ));
        }
        Ok(())
    }

    /// Handle `!verbose <level|push|pop> [...]` (`scriptpp.cpp:880`).
    pub fn handle_verbose(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        for argi in 1..line.num_tokens() {
            let tok = line.get_str(argi);
            if tok.eq_ignore_ascii_case("push") {
                self.verbose_stack.push(self.verbosity);
            } else if tok.eq_ignore_ascii_case("pop") {
                if let Some(prev) = self.verbose_stack.pop() {
                    self.verbosity = prev;
                } else {
                    self.emit_warning(
                        Some(6011),
                        "!verbose: Pop failed, stack is empty",
                        Some(span.clone()),
                    )?;
                }
            } else if let Some(v) = parse_int(tok) {
                if !(0..=4).contains(&v) {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!verbose: invalid verbose level {v} (expected 0..=4)"),
                    ));
                }
                self.verbosity = v;
            } else {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!verbose: invalid verbose level \"{tok}\""),
                ));
            }
        }
        Ok(())
    }

    /// Handle `!pragma` (`script.cpp:2508`).
    pub fn handle_pragma(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let sub = line.get_str(1);
        if sub.eq_ignore_ascii_case("warning") {
            let action = line.get_str(2);
            if action.eq_ignore_ascii_case("push") {
                self.warning_policy_stack.push(self.warning_policy.clone());
            } else if action.eq_ignore_ascii_case("pop") {
                if let Some(prev) = self.warning_policy_stack.pop() {
                    self.warning_policy = prev;
                }
            } else {
                let act = if action.eq_ignore_ascii_case("disable") {
                    Some(WarningAction::Disable)
                } else if action.eq_ignore_ascii_case("enable")
                    || action.eq_ignore_ascii_case("warning")
                {
                    Some(WarningAction::Enable)
                } else if action.eq_ignore_ascii_case("default") {
                    Some(WarningAction::Default)
                } else if action.eq_ignore_ascii_case("error") {
                    Some(WarningAction::Error)
                } else {
                    None
                };

                if let Some(act) = act {
                    let target = line.get_str(3);
                    if target.eq_ignore_ascii_case("all") {
                        self.warning_policy.default_action = Some(act);
                        self.warning_policy.per_code.clear();
                    } else if let Some(code) = parse_int(target) {
                        if code >= 0 {
                            self.warning_policy.per_code.insert(code as u32, act);
                        }
                    }
                } else {
                    self.emit_warning(
                        None,
                        format!("!pragma warning: unknown action '{action}'"),
                        Some(span.clone()),
                    )?;
                }
            }
        } else if sub.eq_ignore_ascii_case("verifyloadimage")
            || sub.eq_ignore_ascii_case("verifychm")
            || sub.eq_ignore_ascii_case("internal")
        {
            // Recognized NSIS internal pragmas (e.g., MUI2 `verifyloadimage`) — safe no-op.
        } else {
            self.emit_warning(
                None,
                format!("unknown pragma '{sub}'"),
                Some(span.clone()),
            )?;
        }
        Ok(())
    }

    /// Handle `!addincludedir dir`.
    pub fn handle_addincludedir(&mut self, dir: &str) {
        let resolved = self.resolve_path(dir);
        self.include_dirs.push(resolved);
    }

    /// Handle `!cd dir` by updating the virtual `cwd` (never mutating process-global cwd!).
    pub fn handle_cd(&mut self, dir: &str, span: &SourceSpan) -> Result<()> {
        if dir.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!cd: directory cannot be empty",
            ));
        }
        let target = self.resolve_path(dir);
        if !target.is_dir() {
            return Err(NsiError::preproc(
                span.clone(),
                format!("!cd: error changing to \"{}\"", target.display()),
            ));
        }
        self.cwd = fs::canonicalize(&target).unwrap_or(target);
        Ok(())
    }

    /// Handle `!tempfile symbol` (`scriptpp.cpp:464`).
    pub fn handle_tempfile(&mut self, symbol: &str, span: &SourceSpan) -> Result<()> {
        let tmp_dir = std::env::temp_dir();
        let unique = format!(
            "rsis_nsi_{}_{}.tmp",
            std::process::id(),
            self.next_memfile_id
        );
        self.next_memfile_id += 1;
        let path = tmp_dir.join(unique);
        fs::File::create(&path).map_err(|source| NsiError::Io {
            path: path.clone(),
            source,
        })?;
        let path_str = path.to_string_lossy().into_owned();
        if !self.defines.add(symbol, path_str) {
            let _ = fs::remove_file(&path);
            return Err(NsiError::preproc(
                span.clone(),
                format!("!tempfile: \"{symbol}\" already defined"),
            ));
        }
        self.temp_files.push(path);
        Ok(())
    }

    /// Handle `!delfile [/nonfatal] file` (`scriptpp.cpp:483`).
    pub fn handle_delfile(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut fatal = true;
        let mut idx = 1usize;
        if line.num_tokens() == 3 {
            if line.get_str(1).eq_ignore_ascii_case("/nonfatal") {
                fatal = false;
                idx = 2;
            } else {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!delfile: invalid option '{}'", line.get_str(1)),
                ));
            }
        }
        let pattern = line.get_str(idx);
        let resolved = self.resolve_path(pattern);

        let mut matched = 0usize;
        if !pattern.contains(['*', '?']) {
            if resolved.is_file() {
                matched = 1;
                if let Err(err) = fs::remove_file(&resolved) {
                    let msg = format!(
                        "!delfile: \"{}\" couldn't be deleted ({err})",
                        resolved.display()
                    );
                    if fatal {
                        return Err(NsiError::preproc(span.clone(), msg));
                    }
                    self.emit_warning(Some(6005), msg, Some(span.clone()))?;
                }
            }
        } else {
            let dir = resolved
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(self.cwd.as_path());
            let spec = resolved
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(pattern);

            if let Ok(entries) = fs::read_dir(dir) {
                let mut paths: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_file()
                            && p.file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|n| wildcard_match_ci(n, spec))
                    })
                    .collect();
                paths.sort();
                for p in paths {
                    matched += 1;
                    if let Err(err) = fs::remove_file(&p) {
                        let msg =
                            format!("!delfile: \"{}\" couldn't be deleted ({err})", p.display());
                        if fatal {
                            return Err(NsiError::preproc(span.clone(), msg));
                        }
                        self.emit_warning(Some(6005), msg, Some(span.clone()))?;
                    }
                }
            }
        }

        if matched == 0 {
            let msg = format!("!delfile: \"{pattern}\" couldn't be deleted");
            if fatal {
                return Err(NsiError::preproc(span.clone(), msg));
            }
            self.emit_warning(Some(6006), msg, Some(span.clone()))?;
        }
        Ok(())
    }

    /// Handle `!appendfile [/CHARSET=...] [/RAWNL] file text` (`scriptpp.cpp:534`).
    pub fn handle_appendfile(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut tok = 1usize;
        let mut charset = CharsetSpec::Acp;
        let mut explicit_charset = false;
        let mut raw_nl = false;

        while tok < line.num_tokens() {
            let p = line.get_str(tok);
            if p.eq_ignore_ascii_case("/rawnl") {
                raw_nl = true;
                tok += 1;
            } else if p.len() >= 9 && p[..9].eq_ignore_ascii_case("/charset=") {
                charset = CharsetSpec::parse(&p[9..]).ok_or_else(|| {
                    NsiError::preproc(span.clone(), format!("!appendfile: invalid charset '{p}'"))
                })?;
                explicit_charset = true;
                tok += 1;
            } else {
                break;
            }
        }

        if line.num_tokens() != tok + 2 {
            return Err(NsiError::preproc(
                span.clone(),
                "!appendfile expects file and text arguments",
            ));
        }

        let file_arg = line.get_str(tok);
        let text_arg = line.get_str(tok + 1);
        let path = self.resolve_path(file_arg);

        let file_is_empty = fs::metadata(&path).map(|m| m.len() == 0).unwrap_or(true);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|source| NsiError::Io {
                path: path.clone(),
                source,
            })?;

        let text_out = if raw_nl {
            text_arg.to_string()
        } else {
            // Normalize lone \n to CRLF on Windows
            #[cfg(windows)]
            {
                let mut s = String::with_capacity(text_arg.len() + 8);
                let mut prev_cr = false;
                for ch in text_arg.chars() {
                    if ch == '\n' && !prev_cr {
                        s.push('\r');
                    }
                    s.push(ch);
                    prev_cr = ch == '\r';
                }
                s
            }
            #[cfg(not(windows))]
            {
                text_arg.to_string()
            }
        };

        let bytes = charset.encode_text(&text_out, explicit_charset && file_is_empty);
        f.write_all(&bytes).map_err(|source| NsiError::Io {
            path,
            source,
        })?;
        Ok(())
    }

    /// Handle `!appendmemfile` (`scriptpp.cpp:596`, used heavily by `LogicLib.nsh`).
    pub fn handle_appendmemfile(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg1 = line.get_str(1);
        let is_delete = arg1.is_empty();

        if line.num_tokens() == 2 {
            // Create new memfile and bind `arg1` define to handle token `"~M<id>"`
            if arg1.is_empty() {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!appendmemfile: symbol name cannot be empty",
                ));
            }
            let handle = format!("~M{}", self.next_memfile_id);
            self.next_memfile_id += 1;
            self.memfiles.insert(handle.clone(), String::new());
            self.defines.set(arg1, handle);
            return Ok(());
        }

        if is_delete {
            let sym = line.get_str(2);
            let handle = self
                .defines
                .get(sym)
                .map(str::to_owned)
                .ok_or_else(|| {
                    NsiError::preproc(
                        span.clone(),
                        format!("!appendmemfile: memfile '{sym}' not found"),
                    )
                })?;
            if self.memfiles.remove(&handle).is_none() {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!appendmemfile: invalid memfile handle for '{sym}'"),
                ));
            }
            self.defines.remove(sym);
        } else {
            let sym = arg1;
            let data = line.get_str(2);
            let handle = self
                .defines
                .get(sym)
                .map(str::to_owned)
                .ok_or_else(|| {
                    NsiError::preproc(
                        span.clone(),
                        format!("!appendmemfile: memfile '{sym}' not found"),
                    )
                })?;
            let buf = self.memfiles.get_mut(&handle).ok_or_else(|| {
                NsiError::preproc(
                    span.clone(),
                    format!("!appendmemfile: invalid memfile handle for '{sym}'"),
                )
            })?;
            buf.push_str(data);
        }
        Ok(())
    }

    /// Retrieve the contents of a memfile bound to define `sym` (for `!include /memfile <sym>`).
    pub fn get_memfile_content(&self, sym: &str) -> Option<String> {
        let handle = self.defines.get(sym)?;
        self.memfiles.get(handle).cloned()
    }

    /// Handle `!getdllversion` (`scriptpp.cpp:667`) using pure-Rust `rsis_pe` parsing.
    pub fn handle_getdllversion(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut ti = 1usize;
        let mut no_errors = false;
        let mut packed = false;
        let mut product_ver = false;

        while ti < line.num_tokens() {
            let tok = line.get_str(ti);
            if tok.eq_ignore_ascii_case("/noerrors") {
                no_errors = true;
                ti += 1;
            } else if tok.eq_ignore_ascii_case("/packed") {
                packed = true;
                ti += 1;
            } else if tok.eq_ignore_ascii_case("/productversion") {
                product_ver = true;
                ti += 1;
            } else {
                break;
            }
        }

        if ti + 2 != line.num_tokens() {
            return Err(NsiError::preproc(
                span.clone(),
                "!getdllversion expects filename and define_basename",
            ));
        }

        let file_arg = line.get_str(ti);
        let base_sym = line.get_str(ti + 1);
        let path = self.resolve_path(file_arg);

        let Ok(bytes) = fs::read(&path) else {
            if no_errors {
                return Ok(());
            }
            return Err(NsiError::preproc(
                span.clone(),
                format!("!getdllversion: error reading version info from \"{file_arg}\""),
            ));
        };

        let ver = read_pe_version_info(&bytes, product_ver);
        set_version_defines(&mut self.defines, base_sym, ver, packed, false);
        Ok(())
    }

    /// Handle `!gettlbversion` (`scriptpp.cpp:667`) using pure-Rust MSFT/SLTG TLB header scanning.
    pub fn handle_gettlbversion(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut ti = 1usize;
        let mut no_errors = false;
        let mut packed = false;

        while ti < line.num_tokens() {
            let tok = line.get_str(ti);
            if tok.eq_ignore_ascii_case("/noerrors") {
                no_errors = true;
                ti += 1;
            } else if tok.eq_ignore_ascii_case("/packed") {
                packed = true;
                ti += 1;
            } else {
                break;
            }
        }

        if ti + 2 != line.num_tokens() {
            return Err(NsiError::preproc(
                span.clone(),
                "!gettlbversion expects filename and define_basename",
            ));
        }

        let file_arg = line.get_str(ti);
        let base_sym = line.get_str(ti + 1);
        let path = self.resolve_path(file_arg);

        let Ok(bytes) = fs::read(&path) else {
            if no_errors {
                return Ok(());
            }
            return Err(NsiError::preproc(
                span.clone(),
                format!("!gettlbversion: error reading version info from \"{file_arg}\""),
            ));
        };

        let ver = read_tlb_version(&bytes);
        set_version_defines(&mut self.defines, base_sym, ver, packed, true);
        Ok(())
    }

    /// Handle `!searchreplace` (`scriptpp.cpp:687`).
    pub fn handle_searchreplace(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let ignore_case = line.get_str(1).eq_ignore_ascii_case("/ignorecase");
        let off = usize::from(ignore_case);
        if line.num_tokens() != 5 + off {
            return Err(NsiError::preproc(
                span.clone(),
                "!searchreplace expects [/ignorecase] output source search replace",
            ));
        }

        let sym = line.get_str(1 + off);
        let src = line.get_str(2 + off);
        let search = line.get_str(3 + off);
        let replace = line.get_str(4 + off);

        if search.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!searchreplace: search string must not be empty",
            ));
        }

        let result = if ignore_case {
            replace_ignore_ascii_case(src, search, replace)
        } else {
            src.replace(search, replace)
        };

        self.defines.set(sym, result);
        Ok(())
    }

    /// Handle `!searchparse` (`scriptpp.cpp:726`).
    pub fn handle_searchparse(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut ignore_case = false;
        let mut no_errors = false;
        let mut is_file = false;
        let mut parm_offs = 1usize;

        while parm_offs < line.num_tokens() {
            let tok = line.get_str(parm_offs);
            if tok.eq_ignore_ascii_case("/ignorecase") {
                ignore_case = true;
                parm_offs += 1;
            } else if tok.eq_ignore_ascii_case("/noerrors") {
                no_errors = true;
                parm_offs += 1;
            } else if tok.eq_ignore_ascii_case("/file") {
                is_file = true;
                parm_offs += 1;
            } else {
                break;
            }
        }

        if parm_offs + 3 > line.num_tokens() {
            return Err(NsiError::preproc(
                span.clone(),
                "!searchparse: not enough parameters",
            ));
        }

        let source_arg = line.get_str(parm_offs);
        parm_offs += 1;
        let pattern_tokens: Vec<&str> = (parm_offs..line.num_tokens())
            .map(|i| line.get_str(i))
            .collect();

        let matched = if is_file {
            let path = self.resolve_path(source_arg);
            let bytes = fs::read(&path).map_err(|_| {
                NsiError::preproc(
                    span.clone(),
                    format!("!searchparse /file: error opening \"{source_arg}\""),
                )
            })?;
            let text = decode_bytes(&bytes, CharsetSpec::Auto, span)?;
            let logical_lines = join_continued_lines(&text);
            let req_parms = pattern_tokens.len() / 2;

            let mut best: Option<Vec<(String, String)>> = None;
            let mut best_fail_idx = 0usize;
            let mut found_all = false;

            for logical in logical_lines {
                let (pairs, fail_idx) = search_parse_single(&logical, &pattern_tokens, ignore_case);
                if fail_idx > best_fail_idx {
                    best_fail_idx = fail_idx;
                }
                if !pairs.is_empty()
                    && best.as_ref().is_none_or(|b| pairs.len() > b.len())
                {
                    let len = pairs.len();
                    best = Some(pairs);
                    if len >= req_parms {
                        found_all = true;
                        break;
                    }
                }
            }

            if !found_all && !no_errors {
                let tok_str = pattern_tokens
                    .get(best_fail_idx * 2)
                    .copied()
                    .unwrap_or("");
                let prefix = if best_fail_idx == 0 { "starting " } else { "" };
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!searchparse: {prefix}string \"{tok_str}\" not found in file"),
                ));
            }
            best.unwrap_or_default()
        } else {
            let (pairs, fail_idx) =
                search_parse_single(source_arg, &pattern_tokens, ignore_case);
            let req_parms = pattern_tokens.len() / 2;
            let has_trailing_delim = pattern_tokens.len() % 2 == 1;
            let succeeded = if has_trailing_delim {
                fail_idx == usize::MAX
            } else {
                pairs.len() >= req_parms && fail_idx == usize::MAX
            };
            if !succeeded && !no_errors {
                let tok_str = pattern_tokens.get(fail_idx * 2).copied().unwrap_or("");
                let prefix = if fail_idx == 0 { "starting " } else { "" };
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!searchparse: {prefix}string \"{tok_str}\" not found"),
                ));
            }
            pairs
        };

        for (k, v) in matched {
            self.defines.set(k, v);
        }
        Ok(())
    }

    /// Handle `!packhdr temp_file cmd`.
    pub fn handle_packhdr(&mut self, temp_file: &str, cmd: &str) {
        self.pack_hdr = Some(PackHdrSpec {
            temp_file: normalize_slashes(temp_file),
            command: cmd.to_string(),
        });
    }

    /// Handle `!finalize` and `!uninstfinalize`.
    pub fn handle_finalize(
        &mut self,
        is_uninst: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd = line.get_str(1).to_string();
        let (cmp_op, cmp_val) = if line.num_tokens() == 2 {
            (ExitCodeCmp::Ignore, 0)
        } else if line.num_tokens() == 4 {
            let op = ExitCodeCmp::parse(line.get_str(2)).ok_or_else(|| {
                NsiError::preproc(
                    span.clone(),
                    format!("!finalize: invalid comparison operator '{}'", line.get_str(2)),
                )
            })?;
            let val = parse_int(line.get_str(3)).ok_or_else(|| {
                NsiError::preproc(
                    span.clone(),
                    format!("!finalize: invalid return value '{}'", line.get_str(3)),
                )
            })?;
            (op, val)
        } else {
            return Err(NsiError::preproc(
                span.clone(),
                "!finalize expects command [op retval]",
            ));
        };

        let entry = PostBuildCmd {
            command: cmd,
            cmp_op,
            cmp_val,
        };
        if is_uninst {
            self.uninst_finalize_cmds.push(entry);
        } else {
            self.finalize_cmds.push(entry);
        }
        Ok(())
    }

    /// Handle `!system`, `!execute`, and `!makensis` (`scriptpp.cpp:1145`).
    pub fn handle_execute(
        &mut self,
        is_system: bool,
        is_makensis: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd_name = line.get_str(0);
        let raw_cmd = line.get_str(1);

        let (cmp_op, cmp_val, out_sym) = match line.num_tokens() - 1 {
            1 => (ExitCodeCmp::Ignore, 0, None),
            2 => {
                let sym = line.get_str(2);
                if sym.is_empty() {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("{cmd_name}: empty return symbol name"),
                    ));
                }
                (ExitCodeCmp::Ignore, 0, Some(sym.to_string()))
            }
            3 => {
                let op = ExitCodeCmp::parse(line.get_str(2)).ok_or_else(|| {
                    NsiError::preproc(
                        span.clone(),
                        format!("{cmd_name}: invalid comparison operator '{}'", line.get_str(2)),
                    )
                })?;
                let val = parse_int(line.get_str(3)).ok_or_else(|| {
                    NsiError::preproc(
                        span.clone(),
                        format!("{cmd_name}: invalid return code '{}'", line.get_str(3)),
                    )
                })?;
                (op, val, None)
            }
            _ => {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("{cmd_name}: wrong number of arguments"),
                ));
            }
        };

        let exec_str = if is_makensis {
            let exe = self
                .nsis_dir
                .as_ref()
                .map(|d| d.join("makensis.exe"))
                .filter(|p| p.is_file())
                .map(|p| format!("\"{}\"", p.display()))
                .unwrap_or_else(|| "makensis".to_string());
            if raw_cmd.is_empty() {
                exe
            } else {
                format!("{exe} {raw_cmd}")
            }
        } else {
            raw_cmd.to_string()
        };

        let status_code = run_shell_command(&exec_str, &self.cwd, is_system);

        if let Some(sym) = out_sym {
            self.defines.set(sym, status_code.to_string());
        } else if !cmp_op.check(status_code, cmp_val) {
            return Err(NsiError::preproc(
                span.clone(),
                format!("{cmd_name}: returned {status_code}, aborting"),
            ));
        }
        Ok(())
    }

    /// Resolve `!include` file path(s) across current file directory, virtual `cwd`,
    /// `!addincludedir` directories, and `${NSISDIR}/Include` (supports wildcards!).
    pub fn resolve_include_files(
        &self,
        spec_raw: &str,
        current_file_dir: Option<&Path>,
    ) -> Vec<PathBuf> {
        let normalized = normalize_slashes(spec_raw);
        let p = Path::new(&normalized);

        if p.is_absolute() {
            return match_files_in_path(p);
        }

        // 1. Search relative to virtual `cwd` (NSIS searches CWD first)
        let cwd_matches = match_files_in_path(&self.cwd.join(p));
        if !cwd_matches.is_empty() {
            return cwd_matches;
        }

        // 2. Search relative to the currently included file's directory (if different from cwd)
        if let Some(cur_dir) = current_file_dir {
            if cur_dir != self.cwd.as_path() {
                let cur_matches = match_files_in_path(&cur_dir.join(p));
                if !cur_matches.is_empty() {
                    return cur_matches;
                }
            }
        }

        // 3. Search `!addincludedir` directories (and `${NSISDIR}/Include` added at init)
        for inc_dir in &self.include_dirs {
            let matches = match_files_in_path(&inc_dir.join(p));
            if !matches.is_empty() {
                return matches;
            }
        }

        Vec::new()
    }
}

/// Normalize NSIS path separators for the host OS.
pub fn normalize_slashes(raw: &str) -> String {
    #[cfg(windows)]
    {
        raw.replace('/', "\\")
    }
    #[cfg(not(windows))]
    {
        raw.replace('\\', "/")
    }
}

/// Case-insensitive Windows/NSIS wildcard matcher (`*` matches 0+ chars, `?` matches 1 char).
pub fn wildcard_match_ci(text: &str, pattern: &str) -> bool {
    // Escape glob bracket characters so Windows filenames containing `[` or `]` match literally.
    let mut escaped = String::with_capacity(pattern.len());
    for ch in pattern.chars() {
        if matches!(ch, '[' | ']') {
            escaped.push('[');
            escaped.push(ch);
            escaped.push(']');
        } else {
            escaped.push(ch);
        }
    }
    if let Ok(pat) = glob::Pattern::new(&escaped) {
        let opts = glob::MatchOptions {
            case_sensitive: false,
            require_literal_separator: false,
            require_literal_leading_dot: false,
        };
        return pat.matches_with(text, opts);
    }

    let t: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_files_in_path(path: &Path) -> Vec<PathBuf> {
    let path_str = path.to_string_lossy();
    if !path_str.contains(['*', '?']) {
        return if path.is_file() {
            vec![path.to_path_buf()]
        } else {
            Vec::new()
        };
    }

    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let Some(spec) = path.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| wildcard_match_ci(n, spec))
        })
        .collect();
    out.sort();
    out
}

fn find_matching_brace(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            depth += 1;
        } else if bytes[i] == b'}' {
            if depth == 0 {
                return Some(i);
            }
            depth -= 1;
        }
        i += 1;
    }
    None
}

fn run_shell_command(cmd: &str, cwd: &Path, _is_system: bool) -> i32 {
    #[cfg(windows)]
    let output = Command::new("cmd")
        .args(["/C", cmd])
        .current_dir(cwd)
        .output();
    #[cfg(not(windows))]
    let output = Command::new("sh")
        .args(["-c", cmd])
        .current_dir(cwd)
        .output();

    match output {
        Ok(out) => out.status.code().unwrap_or(-1),
        Err(_) => -1,
    }
}

fn format_strftime_local(fmt: &str) -> String {
    let now = Local::now();
    let mut out = String::new();
    if std::fmt::Write::write_fmt(&mut out, format_args!("{}", now.format(fmt))).is_ok() {
        out
    } else {
        String::new()
    }
}

fn format_strftime_utc(fmt: &str) -> String {
    let now = Utc::now();
    let mut out = String::new();
    if std::fmt::Write::write_fmt(&mut out, format_args!("{}", now.format(fmt))).is_ok() {
        out
    } else {
        String::new()
    }
}

/// Safe Rust C-`printf` integer formatter for `!define /intfmt` (`%d`, `%i`, `%u`, `%x`, `%X`, `%o`, `%c`, `%%`).
pub fn format_intfmt(fmt: &str, value: i32) -> String {
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            out.push('%');
            break;
        }
        if chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }

        let mut left_align = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut alt_form = false;
        let mut zero_pad = false;

        while i < chars.len() {
            match chars[i] {
                '-' => left_align = true,
                '+' => plus_sign = true,
                ' ' => space_sign = true,
                '#' => alt_form = true,
                '0' => zero_pad = true,
                _ => break,
            }
            i += 1;
        }

        let mut width: usize = 0;
        while i < chars.len() && chars[i].is_ascii_digit() {
            width = width
                .saturating_mul(10)
                .saturating_add((chars[i] as u8 - b'0') as usize);
            i += 1;
        }

        let mut precision: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let mut p = 0usize;
            while i < chars.len() && chars[i].is_ascii_digit() {
                p = p
                    .saturating_mul(10)
                    .saturating_add((chars[i] as u8 - b'0') as usize);
                i += 1;
            }
            precision = Some(p);
        }

        // Optional length modifiers (`h`, `l`, `I32`, `I64`)
        while i < chars.len() && matches!(chars[i], 'h' | 'l' | 'z') {
            i += 1;
        }

        if i >= chars.len() {
            break;
        }
        let spec = chars[i];
        i += 1;

        let (prefix, mut digits) = match spec {
            'd' | 'i' => {
                let sign = if value < 0 {
                    "-"
                } else if plus_sign {
                    "+"
                } else if space_sign {
                    " "
                } else {
                    ""
                };
                let mag = (value as i64).unsigned_abs();
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    mag.to_string()
                };
                (sign.to_string(), d)
            }
            'u' => {
                let mag = value as u32;
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    mag.to_string()
                };
                (String::new(), d)
            }
            'x' => {
                let mag = value as u32;
                let pfx = if alt_form && mag != 0 { "0x" } else { "" };
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    format!("{mag:x}")
                };
                (pfx.to_string(), d)
            }
            'X' => {
                let mag = value as u32;
                let pfx = if alt_form && mag != 0 { "0X" } else { "" };
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    format!("{mag:X}")
                };
                (pfx.to_string(), d)
            }
            'o' => {
                let mag = value as u32;
                let pfx = if alt_form && mag != 0 { "0" } else { "" };
                let d = if precision == Some(0) && mag == 0 {
                    String::new()
                } else {
                    format!("{mag:o}")
                };
                (pfx.to_string(), d)
            }
            'c' => {
                let ch = char::from_u32(value as u32).unwrap_or('\0');
                (String::new(), ch.to_string())
            }
            other => {
                out.push('%');
                out.push(other);
                continue;
            }
        };

        if let Some(prec) = precision {
            if digits.len() < prec {
                digits = format!("{}{digits}", "0".repeat(prec - digits.len()));
            }
        }

        let total_len = prefix.len() + digits.len();
        if total_len < width {
            let pad = width - total_len;
            if left_align {
                out.push_str(&prefix);
                out.push_str(&digits);
                out.push_str(&" ".repeat(pad));
            } else if zero_pad && precision.is_none() {
                out.push_str(&prefix);
                out.push_str(&"0".repeat(pad));
                out.push_str(&digits);
            } else {
                out.push_str(&" ".repeat(pad));
                out.push_str(&prefix);
                out.push_str(&digits);
            }
        } else {
            out.push_str(&prefix);
            out.push_str(&digits);
        }
    }

    out
}

fn replace_ignore_ascii_case(src: &str, search: &str, replace: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let src_bytes = src.as_bytes();
    let search_len = search.len();
    let mut i = 0;

    while i < src_bytes.len() {
        if i + search_len <= src_bytes.len()
            && src.is_char_boundary(i + search_len)
            && src[i..i + search_len].eq_ignore_ascii_case(search)
        {
            out.push_str(replace);
            i += search_len;
        } else {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn join_continued_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for line in split_physical_lines(text) {
        if let Some(prefix) = line.strip_suffix('\\') {
            cur.push_str(prefix);
        } else if !cur.is_empty() {
            cur.push_str(line);
            out.push(std::mem::take(&mut cur));
        } else if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Port of `CEXEBuild::searchParseString` (`scriptpp.cpp:838`).
///
/// Returns `(matched_pairs, fail_param_idx)` where `fail_param_idx == usize::MAX` indicates full success.
fn search_parse_single(
    source: &str,
    tokens: &[&str],
    ignore_case: bool,
) -> (Vec<(String, String)>, usize) {
    let mut results: Vec<(String, String)> = Vec::new();
    let mut pos = 0usize;
    let mut idx = 0usize;
    let mut def_out: Option<&str> = None;
    let mut src_start: Option<usize> = None;

    loop {
        let tok = tokens.get(idx).copied().unwrap_or("");
        let past_end = idx >= tokens.len();
        idx += 1;

        let found_pos = if tok.is_empty() {
            None
        } else {
            find_substr(source, pos, tok, ignore_case)
        };

        if let (Some(def), Some(start)) = (def_out, src_start) {
            if !def.is_empty() {
                let slice = match found_pos {
                    Some(end) => &source[start..end],
                    None if tok.is_empty() => &source[start..],
                    None => &source[start..source.len()],
                };
                if tok.is_empty() || found_pos.is_some() {
                    results.push((def.to_string(), slice.to_string()));
                }
            }
        }

        if tok.is_empty() && past_end {
            return (results, usize::MAX);
        }

        if !tok.is_empty() {
            if let Some(found) = found_pos {
                pos = found + tok.len();
            } else {
                let fail = results.len();
                return (results, fail);
            }
        }

        let next_def = tokens.get(idx).copied().unwrap_or("");
        idx += 1;
        def_out = if next_def.is_empty() {
            None
        } else {
            Some(next_def)
        };
        src_start = Some(pos);
    }
}

fn find_substr(haystack: &str, start: usize, needle: &str, ignore_case: bool) -> Option<usize> {
    if !ignore_case {
        return haystack[start..].find(needle).map(|rel| start + rel);
    }
    let needle_len = needle.len();
    let mut i = start;
    while i + needle_len <= haystack.len() {
        if haystack.is_char_boundary(i + needle_len)
            && haystack[i..i + needle_len].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
        let ch = haystack[i..].chars().next()?;
        i += ch.len_utf8();
    }
    None
}

/// Extract `(high, low)` version DWORDs from a PE binary using `rsis_pe`.
pub fn read_pe_version_info(pe_bytes: &[u8], product_version: bool) -> Option<(u32, u32)> {
    let editor = ResourceEditor::from_pe_bytes(pe_bytes).ok()?;
    let raw = editor.get_resource(RT_VERSION, VS_VERSION_INFO_ID, ANY_LANG_ID)?;
    let parsed = ParsedVersionInfo::parse(raw).ok()?;
    let ffi = parsed.fixed_info?;
    if product_version {
        Some((ffi.product_version_ms, ffi.product_version_ls))
    } else {
        Some((ffi.file_version_ms, ffi.file_version_ls))
    }
}

/// Extract `(major, minor)` version from a raw `.tlb` or PE-embedded `TYPELIB` resource (`MSFT` header).
fn read_tlb_version(bytes: &[u8]) -> Option<(u32, u32)> {
    // Direct MSFT typelib file ("MSFT" magic = 0x5446534D)
    if let Some(ver) = parse_msft_tlb_header(bytes) {
        return Some(ver);
    }
    // Check PE `TYPELIB` resource
    if let Ok(editor) = ResourceEditor::from_pe_bytes(bytes) {
        if let Some(raw) = editor.get_resource("TYPELIB", 1u16, ANY_LANG_ID) {
            if let Some(ver) = parse_msft_tlb_header(raw) {
                return Some(ver);
            }
        }
    }
    None
}

fn parse_msft_tlb_header(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() >= 28 && &data[0..4] == b"MSFT" {
        let ver_packed = u32::from_le_bytes([data[24], data[25], data[26], data[27]]);
        let major = ver_packed & 0xFFFF;
        let minor = (ver_packed >> 16) & 0xFFFF;
        return Some((major, minor));
    }
    None
}

fn set_version_defines(
    defines: &mut DefineMap,
    base_sym: &str,
    ver: Option<(u32, u32)>,
    packed: bool,
    is_tlb: bool,
) {
    if packed {
        if let Some((high, low)) = ver {
            defines.set(format!("{base_sym}HIGH"), high.to_string());
            defines.set(format!("{base_sym}LOW"), low.to_string());
        } else {
            defines.set(format!("{base_sym}HIGH"), "");
            defines.set(format!("{base_sym}LOW"), "");
        }
    } else if is_tlb {
        if let Some((major, minor)) = ver {
            defines.set(format!("{base_sym}1"), major.to_string());
            defines.set(format!("{base_sym}2"), minor.to_string());
        } else {
            defines.set(format!("{base_sym}1"), "");
            defines.set(format!("{base_sym}2"), "");
        }
    } else if let Some((high, low)) = ver {
        let parts = [
            (high >> 16) & 0xFFFF,
            high & 0xFFFF,
            (low >> 16) & 0xFFFF,
            low & 0xFFFF,
        ];
        for (i, part) in parts.iter().enumerate() {
            defines.set(format!("{base_sym}{}", i + 1), part.to_string());
        }
    } else {
        for i in 1..=4 {
            defines.set(format!("{base_sym}{i}"), "");
        }
    }
}

// ============================================================================
// General Expression Evaluator for `!if` multi-token expressions
// ============================================================================

#[derive(Debug, Clone)]
enum ExprVal {
    Int(i64),
    Float(f64),
    Str(String),
}

impl ExprVal {
    fn as_bool(&self) -> bool {
        match self {
            Self::Int(v) => *v != 0,
            Self::Float(v) => *v != 0.0,
            Self::Str(s) => {
                if let Some(i) = parse_int64(s) {
                    i != 0
                } else if let Some(f) = parse_number(s) {
                    f != 0.0
                } else {
                    false
                }
            }
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Self::Int(v) => *v,
            Self::Float(v) => *v as i64,
            Self::Str(s) => parse_int64(s)
                .or_else(|| parse_number(s).map(|f| f as i64))
                .unwrap_or(0),
        }
    }

    fn as_f64(&self) -> f64 {
        match self {
            Self::Int(v) => *v as f64,
            Self::Float(v) => *v,
            Self::Str(s) => parse_number(s).unwrap_or(0.0),
        }
    }

    fn as_str(&self) -> String {
        match self {
            Self::Int(v) => v.to_string(),
            Self::Float(v) => v.to_string(),
            Self::Str(s) => s.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExprTok {
    LParen,
    RParen,
    Op(String),
    Atom(String),
}

fn tokenize_expr(args: &[String]) -> Vec<ExprTok> {
    const OPS: &[&str] = &[
        "S==", "S!=", "s==", "s!=", ">>>", "<<", ">>", "==", "!=", "<=", ">=", "<>", "&&", "||",
        "=", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "~", "!",
    ];

    let mut out = Vec::new();
    for arg in args {
        if arg.eq_ignore_ascii_case("/fileexists") || arg.eq_ignore_ascii_case("/S") {
            out.push(ExprTok::Op(arg.to_ascii_uppercase()));
            continue;
        }
        // If the whole token is an exact operator or parenthesis, emit directly
        if arg == "(" {
            out.push(ExprTok::LParen);
            continue;
        }
        if arg == ")" {
            out.push(ExprTok::RParen);
            continue;
        }
        if OPS.contains(&arg.as_str()) {
            out.push(ExprTok::Op(arg.clone()));
            continue;
        }
        // Split leading/trailing parens or prefix `~`/`!` attached to an atom (e.g. `(1`, `2)`, `~0xFF`)
        let mut s = arg.as_str();
        while let Some(rest) = s.strip_prefix('(') {
            out.push(ExprTok::LParen);
            s = rest;
        }
        let mut trailing_rparen = 0usize;
        while let Some(rest) = s.strip_suffix(')') {
            trailing_rparen += 1;
            s = rest;
        }
        while let Some(first) = s.as_bytes().first().copied() {
            if (first == b'~' || first == b'!') && s.len() > 1 {
                out.push(ExprTok::Op((first as char).to_string()));
                s = &s[1..];
            } else {
                break;
            }
        }
        if !s.is_empty() {
            out.push(ExprTok::Atom(s.to_string()));
        }
        for _ in 0..trailing_rparen {
            out.push(ExprTok::RParen);
        }
    }
    out
}

struct ExprParser<'a> {
    tokens: Vec<ExprTok>,
    pos: usize,
    pp: &'a PreprocState,
    span: &'a SourceSpan,
    case_sensitive: bool,
}

fn eval_general_expr(
    args: &[String],
    pp: &PreprocState,
    span: &SourceSpan,
) -> Result<ExprVal> {
    let tokens = tokenize_expr(args);
    let mut parser = ExprParser {
        tokens,
        pos: 0,
        pp,
        span,
        case_sensitive: false,
    };
    if matches!(parser.peek(), Some(ExprTok::Op(op)) if op == "/S") {
        parser.pos += 1;
        parser.case_sensitive = true;
    }
    let val = parser.parse_log_or()?;
    if parser.pos < parser.tokens.len() {
        return Err(NsiError::preproc(
            span.clone(),
            format!("unexpected token '{:?}' in !if expression", parser.tokens[parser.pos]),
        ));
    }
    Ok(val)
}

impl<'a> ExprParser<'a> {
    fn peek(&self) -> Option<&ExprTok> {
        self.tokens.get(self.pos)
    }

    fn consume_op(&mut self, ops: &[&str]) -> Option<String> {
        if let Some(ExprTok::Op(op)) = self.peek() {
            if ops.iter().any(|o| op.eq_ignore_ascii_case(o)) {
                let res = op.clone();
                self.pos += 1;
                return Some(res);
            }
        }
        None
    }

    fn parse_log_or(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_log_and()?;
        while self.consume_op(&["||"]).is_some() {
            let rhs = self.parse_log_and()?;
            lhs = ExprVal::Int(i64::from(lhs.as_bool() || rhs.as_bool()));
        }
        Ok(lhs)
    }

    fn parse_log_and(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_bit_or()?;
        while self.consume_op(&["&&"]).is_some() {
            let rhs = self.parse_bit_or()?;
            lhs = ExprVal::Int(i64::from(lhs.as_bool() && rhs.as_bool()));
        }
        Ok(lhs)
    }

    fn parse_bit_or(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_bit_xor()?;
        while self.consume_op(&["|"]).is_some() {
            let rhs = self.parse_bit_xor()?;
            lhs = ExprVal::Int(lhs.as_i64() | rhs.as_i64());
        }
        Ok(lhs)
    }

    fn parse_bit_xor(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_bit_and()?;
        while self.consume_op(&["^"]).is_some() {
            let rhs = self.parse_bit_and()?;
            lhs = ExprVal::Int(lhs.as_i64() ^ rhs.as_i64());
        }
        Ok(lhs)
    }

    fn parse_bit_and(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_equality()?;
        while self.consume_op(&["&"]).is_some() {
            let rhs = self.parse_equality()?;
            lhs = ExprVal::Int(lhs.as_i64() & rhs.as_i64());
        }
        Ok(lhs)
    }

    fn parse_equality(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_relational()?;
        while let Some(op) = self.consume_op(&["==", "!=", "S==", "S!=", "=", "<>"]) {
            let rhs = self.parse_relational()?;
            let res = match op.to_ascii_uppercase().as_str() {
                "==" => {
                    if self.case_sensitive {
                        lhs.as_str() == rhs.as_str()
                    } else {
                        lhs.as_str().eq_ignore_ascii_case(&rhs.as_str())
                    }
                }
                "!=" => {
                    if self.case_sensitive {
                        lhs.as_str() != rhs.as_str()
                    } else {
                        !lhs.as_str().eq_ignore_ascii_case(&rhs.as_str())
                    }
                }
                "S==" => lhs.as_str() == rhs.as_str(),
                "S!=" => lhs.as_str() != rhs.as_str(),
                "=" => lhs.as_f64() == rhs.as_f64(),
                "<>" => lhs.as_f64() != rhs.as_f64(),
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(i64::from(res));
        }
        Ok(lhs)
    }

    fn parse_relational(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_shift()?;
        while let Some(op) = self.consume_op(&["<=", ">=", "<", ">"]) {
            let rhs = self.parse_shift()?;
            let res = match op.as_str() {
                "<=" => lhs.as_f64() <= rhs.as_f64(),
                ">=" => lhs.as_f64() >= rhs.as_f64(),
                "<" => lhs.as_f64() < rhs.as_f64(),
                ">" => lhs.as_f64() > rhs.as_f64(),
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(i64::from(res));
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_add()?;
        while let Some(op) = self.consume_op(&["<<", ">>", ">>>"]) {
            let rhs = self.parse_add()?;
            let a = lhs.as_i64();
            let b = rhs.as_i64() as u32;
            let res = match op.as_str() {
                "<<" => a.wrapping_shl(b),
                ">>" => a.wrapping_shr(b),
                ">>>" => ((a as u32).wrapping_shr(b)) as i64,
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(res);
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_mul()?;
        while let Some(op) = self.consume_op(&["+", "-"]) {
            let rhs = self.parse_mul()?;
            let res = match op.as_str() {
                "+" => lhs.as_i64().wrapping_add(rhs.as_i64()),
                "-" => lhs.as_i64().wrapping_sub(rhs.as_i64()),
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(res);
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<ExprVal> {
        let mut lhs = self.parse_unary()?;
        while let Some(op) = self.consume_op(&["*", "/", "%"]) {
            let rhs = self.parse_unary()?;
            let a = lhs.as_i64();
            let b = rhs.as_i64();
            let res = match op.as_str() {
                "*" => a.wrapping_mul(b),
                "/" => {
                    if b == 0 {
                        return Err(NsiError::preproc(
                            self.span.clone(),
                            "division by zero in !if expression",
                        ));
                    }
                    a.wrapping_div(b)
                }
                "%" => {
                    if b == 0 {
                        return Err(NsiError::preproc(
                            self.span.clone(),
                            "modulo by zero in !if expression",
                        ));
                    }
                    a.wrapping_rem(b)
                }
                _ => unreachable!(),
            };
            lhs = ExprVal::Int(res);
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<ExprVal> {
        if let Some(op) = self.consume_op(&["!", "~", "-", "+", "/FILEEXISTS"]) {
            let val = self.parse_unary()?;
            return match op.as_str() {
                "!" => Ok(ExprVal::Int(i64::from(!val.as_bool()))),
                "~" => Ok(ExprVal::Int(!(val.as_i64() as i32) as i64)),
                "-" => Ok(ExprVal::Int(val.as_i64().wrapping_neg())),
                "+" => Ok(ExprVal::Int(val.as_i64())),
                "/FILEEXISTS" => Ok(ExprVal::Int(i64::from(
                    self.pp.check_file_exists(&val.as_str()),
                ))),
                _ => unreachable!(),
            };
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<ExprVal> {
        match self.peek().cloned() {
            Some(ExprTok::LParen) => {
                self.pos += 1;
                let inner = self.parse_log_or()?;
                if !matches!(self.peek(), Some(ExprTok::RParen)) {
                    return Err(NsiError::preproc(
                        self.span.clone(),
                        "missing closing ')' in !if expression",
                    ));
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(ExprTok::Atom(s)) => {
                self.pos += 1;
                if let Some(i) = parse_int64(&s) {
                    Ok(ExprVal::Int(i))
                } else if let Some(f) = parse_number(&s) {
                    Ok(ExprVal::Float(f))
                } else {
                    Ok(ExprVal::Str(s))
                }
            }
            other => Err(NsiError::preproc(
                self.span.clone(),
                format!("unexpected token '{other:?}' in !if expression"),
            )),
        }
    }
}
