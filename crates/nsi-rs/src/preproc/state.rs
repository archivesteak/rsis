//! Core preprocessor state ([`PreprocState`]), macro table (`Arc<MacroDef>`),
//! conditional branch stack, predefine lifecycle, and warning policy.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Local};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::ascii_ci::{AsciiCi, AsciiCiRef};
use crate::error::{CallFrame, NsiError, NsiWarning, Result, SourceSpan};
use crate::ir::TargetArch;

use super::define_map::DefineMap;
use super::fmt;
use super::text_ops::resolve_path_ci_fallback;
use super::{NSIS_PACKED_VERSION_STR, NSIS_VERSION_STR};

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

/// Complete per-compilation NSIS preprocessor state (no global mutable state, `Send + Sync`).
#[derive(Debug)]
pub struct PreprocState {
    pub defines: DefineMap,
    macros: IndexMap<AsciiCi, Arc<MacroDef>>,
    pub if_stack: Vec<IfBlock>,
    pub include_dirs: Vec<PathBuf>,
    pub(super) memfiles: HashMap<String, String>,
    pub(super) total_memfile_bytes: usize,
    pub(super) next_memfile_id: usize,
    pub(super) counter: u64,
    pub cwd: PathBuf,
    pub nsis_dir: Option<PathBuf>,
    pub source_date_epoch: Option<i64>,
    pub unicode_default: bool,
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
    pub allow_host_env: bool,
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
            total_memfile_bytes: 0,
            next_memfile_id: 1,
            counter: 0,
            cwd,
            nsis_dir: nsis_dir.clone(),
            source_date_epoch,
            unicode_default: unicode,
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
            allow_host_env: true,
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
        self.unicode_default = unicode;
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

    /// Look up a defined macro by name (case-insensitive, zero allocation, cheap `Arc` handle).
    pub fn get_macro(&self, name: &str) -> Option<&Arc<MacroDef>> {
        self.macros.get(&AsciiCiRef(name))
    }

    /// Register a new macro definition (wrapped in `Arc<MacroDef>` for O(1) `!insertmacro` calls).
    pub fn insert_macro(&mut self, mac: impl Into<Arc<MacroDef>>) {
        let mac = mac.into();
        self.macros.insert(AsciiCi::new(&mac.name), mac);
    }

    /// Remove a macro definition by name (case-insensitive, O(1)). Returns `true` if it existed.
    pub fn remove_macro(&mut self, name: &str) -> bool {
        self.macros.swap_remove(&AsciiCiRef(name)).is_some()
    }
}
