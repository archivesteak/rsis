//! Full NSIS v3.12 preprocessor: symbols, macros, conditionals, expressions, file/text ops.
//!
//! Faithfully mirrors `ref/nsis/Source/scriptpp.cpp` and `ref/nsis/Source/script.cpp`
//! with zero `unsafe` code and zero global mutable state.

mod directives;
mod expr;
mod fmt;
mod text_ops;
mod version;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use chrono::{DateTime, Local};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::ir::TargetArch;
use crate::ascii_ci::{AsciiCi, AsciiCiRef};
use crate::error::{CallFrame, NsiError, NsiWarning, Result, SourceSpan};

pub use fmt::{format_intfmt, MAX_INTFMT_OUTPUT_BYTES, MAX_INTFMT_PRECISION, MAX_INTFMT_WIDTH};
pub use text_ops::{normalize_slashes, resolve_path_ci_fallback, wildcard_match_ci};
pub use version::read_pe_version_info;

/// Maximum nested `!include` depth (upstream NSIS uses 10; allow 32 for complex scripts).
pub const MAX_INCLUDE_DEPTH: usize = 32;
/// Maximum total `!include` expansions per compilation.
pub const MAX_INCLUDE_COUNT: usize = 4_096;
/// Maximum nested `!insertmacro` recursion depth (matches upstream `MAX_MACRORECURSION = 50`).
pub const MAX_MACRO_DEPTH: usize = 50;
/// Maximum nested macro invocations within a single top-level `!insertmacro`.
pub const MAX_MACRO_INVOCATIONS: usize = 10_000;
/// Maximum total macro invocations per compilation.
pub const MAX_TOTAL_MACRO_INVOCATIONS: usize = 100_000;
/// Maximum recursive `${...}` / `$%...%` expansion depth per line.
pub const MAX_EXPAND_DEPTH: usize = 64;
/// Maximum total `${...}` / `$%...%` expansion steps per line.
pub const MAX_EXPAND_STEPS: usize = 100_000;
/// Maximum total expanded bytes per line (including intermediate nested symbol names).
pub const MAX_EXPAND_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum file size in bytes for compile-time file reads when `safe_mode` is enabled.
pub const DEFAULT_SAFE_MODE_MAX_READ_BYTES: u64 = 16 * 1024 * 1024;

/// NSIS version string matching `makensis /HDRINFO`.
pub const NSIS_VERSION_STR: &str = "v3.12";
/// Packed NSIS version matching `makensis /HDRINFO` (`0x03012000`).
pub const NSIS_PACKED_VERSION_STR: &str = "0x03012000";

/// Dedicated O(1) slots for hot built-in predefines so per-line/file/macro/scope
/// updates never mutate or shift the underlying `IndexMap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum FastSlot {
    Line = 0,
    File = 1,
    FileDir = 2,
    Timestamp = 3,
    Macro = 4,
    Global = 5,
    Section = 6,
    Function = 7,
    PageEx = 8,
    Uninstall = 9,
}

impl FastSlot {
    const COUNT: usize = 10;
    const NAMES: [&'static str; Self::COUNT] = [
        "__LINE__",
        "__FILE__",
        "__FILEDIR__",
        "__TIMESTAMP__",
        "__MACRO__",
        "__GLOBAL__",
        "__SECTION__",
        "__FUNCTION__",
        "__PAGEEX__",
        "__UNINSTALL__",
    ];

    #[inline]
    fn from_name(name: &str) -> Option<Self> {
        let b = name.as_bytes();
        if b.len() < 8
            || b[0] != b'_'
            || b[1] != b'_'
            || b[b.len() - 2] != b'_'
            || b[b.len() - 1] != b'_'
        {
            return None;
        }
        if name.eq_ignore_ascii_case("__LINE__") {
            Some(Self::Line)
        } else if name.eq_ignore_ascii_case("__FILE__") {
            Some(Self::File)
        } else if name.eq_ignore_ascii_case("__FILEDIR__") {
            Some(Self::FileDir)
        } else if name.eq_ignore_ascii_case("__TIMESTAMP__") {
            Some(Self::Timestamp)
        } else if name.eq_ignore_ascii_case("__MACRO__") {
            Some(Self::Macro)
        } else if name.eq_ignore_ascii_case("__GLOBAL__") {
            Some(Self::Global)
        } else if name.eq_ignore_ascii_case("__SECTION__") {
            Some(Self::Section)
        } else if name.eq_ignore_ascii_case("__FUNCTION__") {
            Some(Self::Function)
        } else if name.eq_ignore_ascii_case("__PAGEEX__") {
            Some(Self::PageEx)
        } else if name.eq_ignore_ascii_case("__UNINSTALL__") {
            Some(Self::Uninstall)
        } else {
            None
        }
    }
}

/// Case-insensitive symbol definition table (`DefineList` port) with zero-allocation lookups
/// and O(1) fast-path slots for hot dynamic predefines (`__LINE__`, `__FILE__`, `__MACRO__`, etc.).
#[derive(Debug, Clone, Default)]
pub struct DefineMap {
    /// Keyed by case-insensitive `AsciiCi` (preserving original symbol casing) -> value.
    inner: IndexMap<AsciiCi, String>,
    /// O(1) direct storage for hot dynamic predefines.
    fast: [Option<String>; FastSlot::COUNT],
}

impl DefineMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up symbol value (case-insensitive, zero allocation, O(1)).
    pub fn get(&self, name: &str) -> Option<&str> {
        if let Some(slot) = FastSlot::from_name(name) {
            return self.fast[slot as usize].as_deref();
        }
        self.inner.get(&AsciiCiRef(name)).map(String::as_str)
    }

    /// Returns `true` if `name` is defined (case-insensitive, zero allocation, O(1)).
    pub fn contains(&self, name: &str) -> bool {
        if let Some(slot) = FastSlot::from_name(name) {
            return self.fast[slot as usize].is_some();
        }
        self.inner.contains_key(&AsciiCiRef(name))
    }

    /// Add a symbol only if not already defined. Returns `true` if added, `false` if already exists.
    pub fn add(&mut self, name: impl Into<String>, value: impl Into<String>) -> bool {
        let name = name.into();
        if let Some(slot) = FastSlot::from_name(&name) {
            let entry = &mut self.fast[slot as usize];
            if entry.is_some() {
                return false;
            }
            *entry = Some(value.into());
            return true;
        }
        if self.inner.contains_key(&AsciiCiRef(&name)) {
            return false;
        }
        self.inner.insert(AsciiCi::new(name), value.into());
        true
    }

    /// Set or replace a symbol unconditionally.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        if let Some(slot) = FastSlot::from_name(&name) {
            self.fast[slot as usize] = Some(value);
            return;
        }
        if let Some(slot) = self.inner.get_mut(&AsciiCiRef(&name)) {
            *slot = value;
        } else {
            self.inner.insert(AsciiCi::new(name), value);
        }
    }

    /// Remove a symbol if present in O(1). Returns `true` if it existed.
    pub fn remove(&mut self, name: &str) -> bool {
        if let Some(slot) = FastSlot::from_name(name) {
            return self.fast[slot as usize].take().is_some();
        }
        self.inner.swap_remove(&AsciiCiRef(name)).is_some()
    }

    /// Update `__LINE__` in-place in O(1), reusing its string buffer without mutating `IndexMap`.
    pub(crate) fn set_line_in_place(&mut self, prefix: Option<&str>, line: usize) {
        let slot = &mut self.fast[FastSlot::Line as usize];
        let buf = slot.get_or_insert_with(|| String::with_capacity(16));
        buf.clear();
        match prefix {
            Some(prev) => {
                let _ = write!(buf, "{prev}.{line}");
            }
            None => {
                let _ = write!(buf, "{line}");
            }
        }
    }

    /// Snapshot the current `__LINE__` value (for saving once per file/macro stream).
    pub(crate) fn snapshot_line(&self) -> Option<String> {
        self.fast[FastSlot::Line as usize].clone()
    }

    /// Restore `__LINE__` in O(1) without touching `IndexMap`.
    pub(crate) fn restore_line(&mut self, prev: Option<String>) {
        self.fast[FastSlot::Line as usize] = prev;
    }

    /// Iterate over `(name, value)` pairs, including active built-in fast-slot symbols.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        let fast_iter = self.fast.iter().enumerate().filter_map(|(idx, val)| {
            val.as_deref().map(|v| (FastSlot::NAMES[idx], v))
        });
        self.inner
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(fast_iter)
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

/// Saved `__FILE__` / `__FILEDIR__` / `__TIMESTAMP__` values for nested includes/macros.
#[derive(Debug, Clone)]
pub struct SavedFilePredefines {
    pub file: Option<String>,
    pub file_dir: Option<String>,
    pub timestamp: Option<String>,
}

/// External command exit-code comparison operator (`!system`, `!execute`, `!makensis`, `!finalize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitCodeCmp {
    Less,
    Greater,
    NotEqual,
    Equal,
    Ignore,
}

impl ExitCodeCmp {
    pub fn parse(s: &str) -> Option<Self> {
        if s == "<" {
            Some(Self::Less)
        } else if s == ">" {
            Some(Self::Greater)
        } else if s == "<>" {
            Some(Self::NotEqual)
        } else if s == "=" {
            Some(Self::Equal)
        } else if s.eq_ignore_ascii_case("ignore") {
            Some(Self::Ignore)
        } else {
            None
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostBuildCmd {
    pub command: String,
    pub cmp_op: ExitCodeCmp,
    pub cmp_val: i32,
}

impl PostBuildCmd {
    /// Returns `true` if `exit_code` satisfies this command's configured exit-code check.
    #[inline]
    pub fn check_exit_code(&self, exit_code: i32) -> bool {
        self.cmp_op.check(exit_code, self.cmp_val)
    }
}

/// Executable header packer recorded by `!packhdr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackHdrSpec {
    pub temp_file: String,
    pub command: String,
}

/// Per-warning disposition for `!pragma warning`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WarningAction {
    Default,
    Disable,
    Enable,
    Error,
}

#[derive(Debug, Clone, Default)]
pub(super) struct WarningPolicy {
    pub(super) default_action: Option<WarningAction>,
    pub(super) per_code: HashMap<u32, WarningAction>,
}

/// Complete per-compilation NSIS preprocessor state (no global mutable state).
#[derive(Debug)]
pub struct PreprocState {
    pub defines: DefineMap,
    macros: IndexMap<AsciiCi, Rc<MacroDef>>,
    pub if_stack: Vec<IfBlock>,
    pub include_dirs: Vec<PathBuf>,
    pub(super) memfiles: HashMap<String, String>,
    pub(super) next_memfile_id: usize,
    counter: u64,
    pub cwd: PathBuf,
    pub nsis_dir: Option<PathBuf>,
    pub source_date_epoch: Option<i64>,
    pub verbosity: i32,
    pub(super) verbose_stack: Vec<i32>,
    pub(super) warning_policy: WarningPolicy,
    pub(super) warning_policy_stack: Vec<WarningPolicy>,
    pub warnings: Vec<NsiWarning>,
    pub echo_messages: Vec<String>,
    pub pack_hdr: Option<PackHdrSpec>,
    pub finalize_cmds: Vec<PostBuildCmd>,
    pub uninst_finalize_cmds: Vec<PostBuildCmd>,
    pub(super) temp_files: Vec<PathBuf>,
    pub include_depth: usize,
    pub(crate) include_count: usize,
    pub macro_depth: usize,
    pub(crate) macro_invocations: usize,
    pub(crate) total_macro_invocations: usize,
    pub current_macro: Option<String>,
    pub safe_mode: bool,
    pub allowed_read_roots: Vec<PathBuf>,
    pub max_read_file_bytes: Option<u64>,
    /// Active `!include` / `!insertmacro` caller frames (outermost first).
    pub call_stack: Vec<CallFrame>,
}

impl Drop for PreprocState {
    fn drop(&mut self) {
        // Clean up any `!tempfile` paths still remaining on disk.
        for path in &self.temp_files {
            let _ = fs::remove_file(path);
        }
    }
}

impl PreprocState {
    /// Parse a valid integer Unix timestamp from the `SOURCE_DATE_EPOCH` environment variable.
    pub fn parse_source_date_epoch_env() -> Option<i64> {
        std::env::var("SOURCE_DATE_EPOCH")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
    }

    /// Create a fresh preprocessor state initialized with NSIS v3.12 standard predefines
    /// (honoring `SOURCE_DATE_EPOCH` from the environment if present).
    pub fn new(cwd: PathBuf, nsis_dir: Option<PathBuf>, arch: TargetArch, unicode: bool) -> Self {
        Self::new_with_epoch(
            cwd,
            nsis_dir,
            arch,
            unicode,
            Self::parse_source_date_epoch_env(),
        )
    }

    /// Create a fresh preprocessor state with an explicit optional `SOURCE_DATE_EPOCH` override.
    pub fn new_with_epoch(
        cwd: PathBuf,
        nsis_dir: Option<PathBuf>,
        arch: TargetArch,
        unicode: bool,
        source_date_epoch: Option<i64>,
    ) -> Self {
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
            source_date_epoch,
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
            include_count: 0,
            macro_depth: 0,
            macro_invocations: 0,
            total_macro_invocations: 0,
            current_macro: None,
            safe_mode: false,
            allowed_read_roots: Vec::new(),
            max_read_file_bytes: None,
            call_stack: Vec::new(),
        };

        if let Some(ref dir) = nsis_dir {
            let inc = resolve_path_ci_fallback(&dir.join("Include"));
            if inc.is_dir() {
                state.include_dirs.push(inc);
            }
        }

        state.init_builtin_defines(arch, unicode);
        state
    }

    fn init_builtin_defines(&mut self, arch: TargetArch, unicode: bool) {
        if let Some(epoch) = self.source_date_epoch {
            let dt = fmt::utc_datetime_from_epoch(epoch);
            self.defines
                .set("__DATE__", dt.format("%Y-%m-%d").to_string());
            self.defines
                .set("__TIME__", dt.format("%H:%M:%S").to_string());
        } else {
            let now = Local::now();
            self.defines
                .set("__DATE__", now.format("%Y-%m-%d").to_string());
            self.defines
                .set("__TIME__", now.format("%H:%M:%S").to_string());
        }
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
        ];
        for sym in FEATURE_DEFINES {
            self.defines.set(*sym, "");
        }
        #[cfg(windows)]
        self.defines.set("NSIS_WIN32_MAKENSIS", "");
        #[cfg(target_pointer_width = "64")]
        self.defines.set("NSIS_MAKENSIS64", "");

        self.update_target_defines(arch, unicode);
    }

    /// Synchronize target-dependent symbols (`NSIS_UNICODE`, `NSIS_CHAR_SIZE`, `NSIS_PTR_SIZE`,
    /// `NSIS_CPU`, `NSIS_IX86`, `NSIS_AMD64`, `NSIS_ARM64`) when `Target` / `CPU` / `Unicode` changes.
    pub fn update_target_defines(&mut self, arch: TargetArch, unicode: bool) {
        self.defines.remove("NSIS_UNICODE");
        self.defines.remove("NSIS_IX86");
        self.defines.remove("NSIS_AMD64");
        self.defines.remove("NSIS_ARM64");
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
            TargetArch::Arm64 => {
                self.defines.set("NSIS_CPU", "arm64");
                self.defines.set("NSIS_PTR_SIZE", "8");
                self.defines.set("NSIS_ARM64", "1");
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
            if let Some(epoch) = self.source_date_epoch {
                let dt = fmt::utc_datetime_from_epoch(epoch);
                self.defines
                    .set("__TIMESTAMP__", dt.format("%Y-%m-%d %H:%M:%S").to_string());
            } else if let Ok(meta) = fs::metadata(path) {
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
        let old = self.defines.snapshot_line();
        let prefix = if is_macro { old.as_deref() } else { None };
        self.defines.set_line_in_place(prefix, line);
        old
    }

    /// Restore `__LINE__` in O(1).
    pub fn pop_line_predefine(&mut self, old: Option<String>) {
        self.defines.restore_line(old);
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

        let enriched_span = span.map(|mut s| {
            s.set_callstack_if_empty(&self.call_stack);
            s
        });

        match action {
            WarningAction::Disable => Ok(()),
            WarningAction::Error => Err(NsiError::preproc(
                enriched_span.unwrap_or_else(|| SourceSpan::new("<unknown>", 0)),
                format!("warning treated as error: {message}"),
            )),
            WarningAction::Default | WarningAction::Enable => {
                self.warnings.push(NsiWarning {
                    code,
                    message,
                    span: enriched_span,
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

    /// Returns `true` if macro `name` is defined (case-insensitive, zero allocation).
    pub fn macro_exists(&self, name: &str) -> bool {
        self.macros.contains_key(&AsciiCiRef(name))
    }

    /// Look up a defined macro by name (case-insensitive, zero allocation, cheap `Rc` handle).
    pub fn get_macro(&self, name: &str) -> Option<&Rc<MacroDef>> {
        self.macros.get(&AsciiCiRef(name))
    }

    /// Register a new macro definition (wrapped in `Rc<MacroDef>` for O(1) `!insertmacro` calls).
    pub fn insert_macro(&mut self, mac: impl Into<Rc<MacroDef>>) {
        let mac = mac.into();
        self.macros.insert(AsciiCi::new(&mac.name), mac);
    }

    /// Remove a macro definition by name (case-insensitive, O(1)). Returns `true` if it existed.
    pub fn remove_macro(&mut self, name: &str) -> bool {
        self.macros.swap_remove(&AsciiCiRef(name)).is_some()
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

    /// Configure opt-in safe-mode execution, allowed read roots, and file-size caps.
    pub(crate) fn configure_safety(
        &mut self,
        safe_mode: bool,
        explicit_roots: &[PathBuf],
        max_read_file_bytes: Option<u64>,
        extra_default_roots: &[PathBuf],
    ) {
        self.safe_mode = safe_mode;
        self.max_read_file_bytes = max_read_file_bytes;
        let mut roots = Vec::new();
        if !explicit_roots.is_empty() {
            for r in explicit_roots {
                roots.push(fs::canonicalize(r).unwrap_or_else(|_| r.clone()));
            }
        } else if safe_mode {
            roots.push(fs::canonicalize(&self.cwd).unwrap_or_else(|_| self.cwd.clone()));
            for r in &self.include_dirs {
                let canon = fs::canonicalize(r).unwrap_or_else(|_| r.clone());
                if !roots.contains(&canon) {
                    roots.push(canon);
                }
            }
            if let Some(ref d) = self.nsis_dir {
                let canon = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
                if !roots.contains(&canon) {
                    roots.push(canon);
                }
            }
            for r in extra_default_roots {
                let canon = fs::canonicalize(r).unwrap_or_else(|_| r.clone());
                if !roots.contains(&canon) {
                    roots.push(canon);
                }
            }
        }
        self.allowed_read_roots = roots;
    }

    pub(crate) fn ensure_unsafe_allowed(&self, span: &SourceSpan, directive: &str) -> Result<()> {
        if self.safe_mode {
            return Err(NsiError::preproc(
                span.clone(),
                format!("{directive} is disabled in safe mode"),
            ));
        }
        Ok(())
    }

    pub(crate) fn read_size_limit(&self) -> Option<u64> {
        self.max_read_file_bytes
            .or_else(|| self.safe_mode.then_some(DEFAULT_SAFE_MODE_MAX_READ_BYTES))
    }

    pub(crate) fn is_read_restricted(&self) -> bool {
        self.safe_mode || !self.allowed_read_roots.is_empty()
    }

    pub(crate) fn is_canonical_path_allowed(&self, canon: &Path) -> bool {
        if !self.is_read_restricted() {
            return true;
        }
        self.allowed_read_roots
            .iter()
            .any(|root| canon.starts_with(root))
    }

    pub(crate) fn check_read_path_allowed(
        &self,
        path: &Path,
        span: &SourceSpan,
        directive: &str,
    ) -> Result<PathBuf> {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if self.is_read_restricted() && !self.is_canonical_path_allowed(&canon) {
            return Err(NsiError::preproc(
                span.clone(),
                format!(
                    "{directive}: access to '{}' is outside allowed read roots",
                    path.display()
                ),
            ));
        }
        Ok(canon)
    }

    /// Read a file while enforcing `allowed_read_roots` and `max_read_file_bytes` (including a
    /// streaming `.take(limit + 1)` guard against growing/special files).
    pub(crate) fn read_file_checked(
        &self,
        path: &Path,
        span: &SourceSpan,
        directive: &str,
    ) -> std::result::Result<Vec<u8>, CheckedReadError> {
        let canon = match fs::canonicalize(path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CheckedReadError::NotFound);
            }
            Err(source) => {
                return Err(CheckedReadError::Io(NsiError::Io {
                    path: path.to_path_buf(),
                    source,
                }));
            }
        };
        if self.is_read_restricted() && !self.is_canonical_path_allowed(&canon) {
            return Err(CheckedReadError::Policy(NsiError::preproc(
                span.clone(),
                format!(
                    "{directive}: access to '{}' is outside allowed read roots",
                    path.display()
                ),
            )));
        }
        let mut file = fs::File::open(&canon).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                CheckedReadError::NotFound
            } else {
                CheckedReadError::Io(NsiError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            }
        })?;
        if let Some(limit) = self.read_size_limit() {
            if let Ok(meta) = file.metadata() {
                if meta.len() > limit {
                    return Err(CheckedReadError::Policy(NsiError::preproc(
                        span.clone(),
                        format!(
                            "{directive}: file '{}' ({} bytes) exceeds maximum allowed read size ({limit} bytes)",
                            path.display(),
                            meta.len()
                        ),
                    )));
                }
            }
            let mut buf = Vec::new();
            file.take(limit.saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|source| {
                    CheckedReadError::Io(NsiError::Io {
                        path: path.to_path_buf(),
                        source,
                    })
                })?;
            if buf.len() as u64 > limit {
                return Err(CheckedReadError::Policy(NsiError::preproc(
                    span.clone(),
                    format!(
                        "{directive}: file '{}' exceeds maximum allowed read size ({limit} bytes)",
                        path.display()
                    ),
                )));
            }
            Ok(buf)
        } else {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf).map_err(|source| {
                CheckedReadError::Io(NsiError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            })?;
            Ok(buf)
        }
    }

    /// Faithful port of `CEXEBuild::ps_addtoline` (`script.cpp:474-643`):
    /// - Converts `$\r`, `$\n`, `$\t` to `\r`, `\n`, `\t`
    /// - Expands `${VAR}` recursively (including nested `${A${B}}`), with cycle guard `hist`
    ///   and depth/step/output-byte budgets against DAG blowup
    /// - Handles dynamic symbols `${__COUNTER__}`, `${U+XXXX}`, `${\n}`, `${\r}`, `${\t}`, `${$}`
    /// - Expands `$%ENVVAR%` recursively with cycle guard
    pub fn expand_line(&mut self, input: &str) -> String {
        if !input.contains('$') {
            return input.to_string();
        }
        let mut out = String::with_capacity(input.len());
        let mut hist = HashSet::new();
        let mut budget = ExpandBudget::default();
        let _ = self.expand_into(input, &mut out, &mut hist, &mut budget);
        out
    }

    /// Fallible expansion used by the compiler so expansion-budget violations surface as errors.
    pub(crate) fn expand_line_checked<'a>(
        &mut self,
        input: &'a str,
        span: &SourceSpan,
    ) -> Result<Cow<'a, str>> {
        if !input.contains('$') {
            return Ok(Cow::Borrowed(input));
        }
        let mut out = String::with_capacity(input.len());
        let mut hist = HashSet::new();
        let mut budget = ExpandBudget::default();
        self.expand_into(input, &mut out, &mut hist, &mut budget)
            .map_err(|msg| NsiError::preproc(span.clone(), msg))?;
        Ok(Cow::Owned(out))
    }

    fn expand_into(
        &mut self,
        input: &str,
        out: &mut String,
        hist: &mut HashSet<String>,
        budget: &mut ExpandBudget,
    ) -> std::result::Result<(), String> {
        if budget.depth >= MAX_EXPAND_DEPTH {
            return Err(format!(
                "preprocessor expansion exceeded maximum nesting depth ({MAX_EXPAND_DEPTH})"
            ));
        }
        if !input.contains('$') {
            return budget.push_str(out, input);
        }
        budget.depth += 1;
        let res = self.expand_into_inner(input, out, hist, budget);
        budget.depth -= 1;
        res
    }

    fn expand_into_inner(
        &mut self,
        input: &str,
        out: &mut String,
        hist: &mut HashSet<String>,
        budget: &mut ExpandBudget,
    ) -> std::result::Result<(), String> {
        let bytes = input.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'\\' {
                    match bytes[i + 2] {
                        b'r' => {
                            budget.push_char(out, '\r')?;
                            i += 3;
                            continue;
                        }
                        b'n' => {
                            budget.push_char(out, '\n')?;
                            i += 3;
                            continue;
                        }
                        b't' => {
                            budget.push_char(out, '\t')?;
                            i += 3;
                            continue;
                        }
                        _ => {}
                    }
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    if let Some(close_idx) = find_matching_brace(input, i + 2) {
                        let inner_raw = &input[i + 2..close_idx];
                        if !inner_raw.is_empty() {
                            budget.step()?;
                            let mut defname = String::new();
                            self.expand_into(inner_raw, &mut defname, hist, budget)?;

                            let resolved = self.resolve_symbol_value(&defname);
                            let key = defname.to_ascii_lowercase();
                            if let Some(val) = resolved {
                                if !hist.contains(&key) {
                                    hist.insert(key.clone());
                                    let res = self.expand_into(&val, out, hist, budget);
                                    hist.remove(&key);
                                    res?;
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
                            budget.step()?;
                            let mut envname = String::new();
                            self.expand_into(inner_raw, &mut envname, hist, budget)?;
                            let key = format!("%{}", envname.to_ascii_lowercase());
                            if let Ok(val) = std::env::var(&envname) {
                                if !hist.contains(&key) {
                                    hist.insert(key.clone());
                                    let res = self.expand_into(&val, out, hist, budget);
                                    hist.remove(&key);
                                    res?;
                                    i = close_idx + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            let ch = input[i..].chars().next().unwrap();
            budget.push_char(out, ch)?;
            i += ch.len_utf8();
        }
        Ok(())
    }

    fn resolve_symbol_value(&mut self, name: &str) -> Option<String> {
        if let Some(val) = self.defines.get(name) {
            return Some(val.to_string());
        }
        if name.eq_ignore_ascii_case("__COUNTER__") {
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
                        // Reject surrogates and out-of-range scalars (leave `${U+...}` unexpanded).
                        if let Some(ch) = char::from_u32(cp) {
                            return Some(ch.to_string());
                        }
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

    /// Check `!if /fileexists pattern` against files and directories relative to `self.cwd`.
    pub fn check_file_exists(&self, pattern: &str) -> bool {
        let resolved = self.resolve_path(pattern);
        if !pattern.contains(['*', '?']) {
            let target = resolve_path_ci_fallback(&resolved);
            if self.is_read_restricted() {
                let Ok(canon) = fs::canonicalize(&target) else {
                    return false;
                };
                if !self.is_canonical_path_allowed(&canon) {
                    return false;
                }
                return canon.exists();
            }
            return target.exists();
        }
        let dir = resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(self.cwd.as_path());
        let dir = resolve_path_ci_fallback(dir);
        if self.is_read_restricted() {
            let Ok(canon_dir) = fs::canonicalize(&dir) else {
                return false;
            };
            if !self.is_canonical_path_allowed(&canon_dir) {
                return false;
            }
        }
        let Some(spec) = resolved.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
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

    /// Resolve `!include` file path(s) in NSIS search order: virtual `cwd` -> `!addincludedir`
    /// directories (and `${NSISDIR}/Include`, added at init). Supports wildcards.
    pub fn resolve_include_files(&self, spec_raw: &str) -> Vec<PathBuf> {
        let normalized = normalize_slashes(spec_raw);
        let p = Path::new(&normalized);

        if p.is_absolute() {
            return text_ops::match_files_in_path(p);
        }

        // 1. Search relative to virtual `cwd` (NSIS searches CWD first)
        let cwd_matches = text_ops::match_files_in_path(&self.cwd.join(p));
        if !cwd_matches.is_empty() {
            return cwd_matches;
        }

        // 2. Search `!addincludedir` directories (and `${NSISDIR}/Include` added at init)
        for inc_dir in &self.include_dirs {
            let matches = text_ops::match_files_in_path(&inc_dir.join(p));
            if !matches.is_empty() {
                return matches;
            }
        }

        Vec::new()
    }
}

pub(crate) enum CheckedReadError {
    NotFound,
    Io(NsiError),
    Policy(NsiError),
}

#[derive(Default)]
struct ExpandBudget {
    depth: usize,
    steps: usize,
    bytes: usize,
}

impl ExpandBudget {
    fn step(&mut self) -> std::result::Result<(), String> {
        self.steps += 1;
        if self.steps > MAX_EXPAND_STEPS {
            return Err(format!(
                "preprocessor expansion exceeded maximum substitution count ({MAX_EXPAND_STEPS})"
            ));
        }
        Ok(())
    }

    fn push_str(&mut self, out: &mut String, s: &str) -> std::result::Result<(), String> {
        self.bytes = self.bytes.saturating_add(s.len());
        if self.bytes > MAX_EXPAND_OUTPUT_BYTES {
            return Err(format!(
                "preprocessor expansion exceeded maximum output size ({MAX_EXPAND_OUTPUT_BYTES} bytes)"
            ));
        }
        out.push_str(s);
        Ok(())
    }

    fn push_char(&mut self, out: &mut String, ch: char) -> std::result::Result<(), String> {
        self.bytes = self.bytes.saturating_add(ch.len_utf8());
        if self.bytes > MAX_EXPAND_OUTPUT_BYTES {
            return Err(format!(
                "preprocessor expansion exceeded maximum output size ({MAX_EXPAND_OUTPUT_BYTES} bytes)"
            ));
        }
        out.push(ch);
        Ok(())
    }
}

/// Find the matching `}` for a `${` opening at `start - 2`, counting ONLY nested `${`
/// (matching `script.cpp:549`, so literal `{` inside a define name does not shift brace depth).
fn find_matching_brace(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'}' {
            if depth == 0 {
                return Some(i);
            }
            depth -= 1;
        }
        i += 1;
    }
    None
}
