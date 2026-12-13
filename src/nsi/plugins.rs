//! NSIS plugin DLL directory scanner and command registry.
//!
//! Faithfully mirrors `ref/nsis/Source/Plugins.cpp`, using `crate::pe::DllExportReader`
//! to inspect PE32 / PE32+ export directories without any `unsafe` code.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use indexmap::{IndexMap, IndexSet};

use crate::ir::{DatablockRef, TargetArch};
use crate::nsi::ascii_ci::{AsciiCi, AsciiCiRef};
use crate::nsi::preproc::resolve_path_ci_fallback;
use crate::pe::{DllExportReader, Machine, PeFormat};

/// Target ABI slice for NSIS plugins (`x86-ansi`, `x86-unicode`, `amd64-unicode`, `arm64-unicode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PluginTarget {
    pub arch: TargetArch,
    pub unicode: bool,
}

impl PluginTarget {
    /// 32-bit x86 ANSI target (`x86-ansi`).
    pub const X86_ANSI: Self = Self::new(TargetArch::X86, false);
    /// 32-bit x86 Unicode target (`x86-unicode`).
    pub const X86_UNICODE: Self = Self::new(TargetArch::X86, true);
    /// 64-bit AMD64 Unicode target (`amd64-unicode`).
    pub const AMD64_UNICODE: Self = Self::new(TargetArch::X64, true);
    /// 64-bit ARM64 Unicode target (`arm64-unicode`).
    pub const ARM64_UNICODE: Self = Self::new(TargetArch::Arm64, true);
    /// Convenience alias for [`Self::ARM64_UNICODE`] (`arm64-unicode`).
    #[allow(non_upper_case_globals)]
    pub const Arm64Unicode: Self = Self::ARM64_UNICODE;

    /// Construct a `PluginTarget`.
    pub const fn new(arch: TargetArch, unicode: bool) -> Self {
        Self { arch, unicode }
    }

    /// Canonical NSIS target directory name (`"x86-unicode"`, `"x86-ansi"`, `"amd64-unicode"`, `"arm64-unicode"`).
    pub const fn dir_name(self) -> &'static str {
        self.arch.nsis_target_name(self.unicode)
    }

    /// Returns `true` if PE32+ (64-bit) DLLs are required.
    pub const fn is_64bit(self) -> bool {
        self.arch.is_64bit()
    }

    /// Parse an NSIS target specifier (with or without leading `/`, e.g. `/x86-unicode`, `x86-ansi`,
    /// `amd64-unicode`, `arm64-unicode`).
    pub fn parse_nsis(raw: &str) -> Option<Self> {
        let s = raw.trim().strip_prefix('/').unwrap_or(raw.trim());
        if s.eq_ignore_ascii_case("x86-ansi") {
            Some(Self::X86_ANSI)
        } else if s.eq_ignore_ascii_case("x86-unicode") {
            Some(Self::X86_UNICODE)
        } else if s.eq_ignore_ascii_case("amd64-unicode") || s.eq_ignore_ascii_case("x64-unicode") {
            Some(Self::AMD64_UNICODE)
        } else if s.eq_ignore_ascii_case("arm64-unicode")
            || s.eq_ignore_ascii_case("aarch64-unicode")
        {
            Some(Self::ARM64_UNICODE)
        } else {
            None
        }
    }
}

/// Resolved metadata for an exported plugin command (`Plugin::Func`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginCommandInfo {
    /// DLL base name without `.dll` extension (e.g., `"nsDialogs"`).
    pub dll_name: String,
    /// Exported symbol name preserving original PE casing (e.g., `"Create"`).
    pub func_name: String,
    /// Full path to the resolved `.dll` on disk.
    pub dll_path: PathBuf,
    /// `true` if another DLL with the same stem overwrote an already-extracted DLL.
    pub has_conflict: bool,
}

impl PluginCommandInfo {
    /// Canonical `Plugin::Func` command string.
    pub fn canonical_command(&self) -> String {
        format!("{}::{}", self.dll_name, self.func_name)
    }

    /// Target filename in `$PLUGINSDIR` (`<dll_name>.dll`).
    pub fn target_dll_filename(&self) -> String {
        format!("{}.dll", self.dll_name)
    }
}

/// Per-target scanned plugin table.
#[derive(Debug, Default)]
struct TargetPluginTable {
    initialized: bool,
    /// Case-insensitive `dll::func` -> `(canonical_dll_name, canonical_func_name)`.
    commands: IndexMap<AsciiCi, (String, String)>,
    /// Case-insensitive `dll_name` -> full `.dll` path.
    dll_paths: IndexMap<AsciiCi, PathBuf>,
    /// Case-insensitive `dll_name`s overwritten after a datablock handle was assigned.
    conflicts: IndexSet<AsciiCi>,
    /// Already-added datablock assets for installer mode (`dll_name -> DatablockRef`).
    inst_handles: IndexMap<AsciiCi, DatablockRef>,
    /// Already-added datablock assets for uninstaller mode (`dll_name -> DatablockRef`).
    uninst_handles: IndexMap<AsciiCi, DatablockRef>,
}

/// Stateful, per-compilation NSIS plugin manager supporting multiple target ABIs and `!addplugindir`.
#[derive(Debug, Default)]
pub struct PluginRegistry {
    /// Optional `${NSISDIR}` root (used to locate `<NSISDIR>/Plugins/<target>`).
    nsis_dir: Option<PathBuf>,
    /// Additional plugin directories added via `FrontendOptions` or `!addplugindir`.
    /// `None` target means apply to all targets; `Some(t)` means apply only to `t`.
    extra_dirs: Vec<(Option<PluginTarget>, PathBuf)>,
    /// Lazily scanned tables per target ABI.
    tables: HashMap<PluginTarget, TargetPluginTable>,
}

impl PluginRegistry {
    /// Create a new `PluginRegistry` with an optional `${NSISDIR}` path.
    pub fn new(nsis_dir: Option<PathBuf>) -> Self {
        Self {
            nsis_dir,
            extra_dirs: Vec::new(),
            tables: HashMap::new(),
        }
    }

    /// Register an extra plugin search directory (from `FrontendOptions::plugin_dirs` or `!addplugindir`).
    ///
    /// If the matching target table has already been initialized, `dir` is scanned immediately.
    pub fn add_plugin_dir(&mut self, target_filter: Option<PluginTarget>, dir: PathBuf) {
        self.extra_dirs.push((target_filter, dir.clone()));
        let active_targets: Vec<PluginTarget> = self
            .tables
            .iter()
            .filter(|(t, tbl)| tbl.initialized && target_filter.is_none_or(|f| f == **t))
            .map(|(t, _)| *t)
            .collect();
        for target in active_targets {
            if let Some(table) = self.tables.get_mut(&target) {
                let resolved_dir = resolve_path_ci_fallback(&dir);
                scan_plugin_dir_into(table, &resolved_dir, target.arch);
            }
        }
    }

    /// Return all active plugin directories (default `${NSISDIR}/Plugins/<target>` + matching
    /// `!addplugindir` / `FrontendOptions::plugin_dirs`) for `target`.
    pub fn plugin_dirs_for(&self, target: PluginTarget) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(ref nsis_dir) = self.nsis_dir {
            let default_dir =
                resolve_path_ci_fallback(&nsis_dir.join("Plugins").join(target.dir_name()));
            if default_dir.is_dir() {
                dirs.push(default_dir);
            }
        }
        for (filter, dir) in &self.extra_dirs {
            if filter.is_none_or(|f| f == target) {
                let resolved = resolve_path_ci_fallback(dir);
                if resolved.is_dir() {
                    dirs.push(resolved);
                }
            }
        }
        dirs
    }

    /// Ensure the plugin table for `target` has scanned `${NSISDIR}/Plugins/<target>`
    /// and all registered extra plugin directories.
    pub fn ensure_initialized(&mut self, target: PluginTarget) {
        if self
            .tables
            .get(&target)
            .is_some_and(|tbl| tbl.initialized)
        {
            return;
        }

        let mut table = TargetPluginTable {
            initialized: true,
            ..TargetPluginTable::default()
        };

        for dir in self.plugin_dirs_for(target) {
            scan_plugin_dir_into(&mut table, &dir, target.arch);
        }

        self.tables.insert(target, table);
    }

    /// Returns `true` if `token` has NSIS `Plugin::Func` syntax (non-empty prefix and suffix around `::`).
    pub fn is_plugin_call_syntax(token: &str) -> bool {
        if let Some((dll, func)) = token.split_once("::") {
            !dll.is_empty() && !func.is_empty()
        } else {
            false
        }
    }

    /// Returns `true` if `command` (`Plugin::Func`) is a registered exported plugin command for `target`.
    pub fn is_plugin_command(&mut self, target: PluginTarget, command: &str) -> bool {
        self.ensure_initialized(target);
        self.tables
            .get(&target)
            .is_some_and(|tbl| tbl.commands.contains_key(&AsciiCiRef(command)))
    }

    /// Returns `true` if the DLL prefix of `token` (`Plugin::...`) is a known plugin DLL for `target`.
    pub fn is_known_plugin(&mut self, target: PluginTarget, token: &str) -> bool {
        self.ensure_initialized(target);
        let dll = dll_stem_from_command(token);
        self.tables
            .get(&target)
            .is_some_and(|tbl| tbl.dll_paths.contains_key(&AsciiCiRef(dll)))
    }

    /// Resolve a `Plugin::Func` command for `target`.
    pub fn resolve_command(
        &mut self,
        target: PluginTarget,
        command: &str,
    ) -> Option<PluginCommandInfo> {
        self.ensure_initialized(target);
        let tbl = self.tables.get(&target)?;
        let (canon_dll, canon_func) = tbl.commands.get(&AsciiCiRef(command))?;
        let dll_key = AsciiCiRef(canon_dll);
        let dll_path = tbl.dll_paths.get(&dll_key)?.clone();
        let has_conflict = tbl.conflicts.contains(&dll_key);
        Some(PluginCommandInfo {
            dll_name: canon_dll.clone(),
            func_name: canon_func.clone(),
            dll_path,
            has_conflict,
        })
    }

    /// Find the local filesystem path for a plugin filename (e.g., `"nsDialogs.dll"` or `"nsDialogs"`).
    pub fn find_dll_path(&mut self, target: PluginTarget, filename: &str) -> Option<PathBuf> {
        self.ensure_initialized(target);
        let stem = strip_dll_ext(filename);
        self.tables
            .get(&target)
            .and_then(|tbl| tbl.dll_paths.get(&AsciiCiRef(stem)).cloned())
    }

    /// Look up an already-assigned datablock asset reference for a plugin DLL.
    pub fn get_dll_data_handle(
        &self,
        target: PluginTarget,
        is_uninstall: bool,
        dll_name: &str,
    ) -> Option<DatablockRef> {
        let tbl = self.tables.get(&target)?;
        let key = AsciiCiRef(dll_stem_from_command(dll_name));
        if is_uninstall {
            tbl.uninst_handles.get(&key).copied()
        } else {
            tbl.inst_handles.get(&key).copied()
        }
    }

    /// Record the datablock asset reference assigned to a plugin DLL.
    pub fn set_dll_data_handle(
        &mut self,
        target: PluginTarget,
        is_uninstall: bool,
        dll_name: &str,
        handle: DatablockRef,
    ) {
        self.ensure_initialized(target);
        if let Some(tbl) = self.tables.get_mut(&target) {
            let key = AsciiCi::new(dll_stem_from_command(dll_name));
            if is_uninstall {
                tbl.uninst_handles.insert(key, handle);
            } else {
                tbl.inst_handles.insert(key, handle);
            }
        }
    }
}

fn dll_stem_from_command(command: &str) -> &str {
    command.split_once("::").map_or(command, |(dll, _)| dll)
}

fn strip_dll_ext(filename: &str) -> &str {
    let base = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    if base.len() >= 4 && base[base.len() - 4..].eq_ignore_ascii_case(".dll") {
        &base[..base.len() - 4]
    } else {
        base
    }
}

fn scan_plugin_dir_into(table: &mut TargetPluginTable, dir: &Path, arch: TargetArch) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    // Match NSIS alphabetical directory scan order so `plugin.dll` precedes `pluginW.dll`,
    // with case-sensitive tie-breaking for deterministic ordering on Linux/macOS.
    let mut dll_files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
        })
        .collect();
    dll_files.sort_by(|a, b| {
        let a_raw = a.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let b_raw = b.file_name().and_then(|s| s.to_str()).unwrap_or("");
        a_raw
            .to_ascii_lowercase()
            .cmp(&b_raw.to_ascii_lowercase())
            .then_with(|| a_raw.cmp(b_raw))
    });

    let (expected_format, expected_machine) = match arch {
        TargetArch::X86 => (PeFormat::Pe32, Machine::I386),
        TargetArch::X64 => (PeFormat::Pe32Plus, Machine::Amd64),
        TargetArch::Arm64 => (PeFormat::Pe32Plus, Machine::Arm64),
    };

    for path in dll_files {
        let Ok(info) = DllExportReader::read_file(&path) else {
            continue;
        };
        if info.format != expected_format
            || info.machine != expected_machine
            || !info.is_dll
            || info.exports.is_empty()
        {
            continue;
        }

        let Some(stem_owned) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
            continue;
        };
        let stem_ref = AsciiCiRef(&stem_owned);

        if table.inst_handles.contains_key(&stem_ref) || table.uninst_handles.contains_key(&stem_ref)
        {
            table.conflicts.insert(AsciiCi::new(&stem_owned));
        }

        // When a newer DLL overrides an existing DLL of the same stem, evict stale exports
        // from the overridden DLL so removed symbols don't remain callable.
        if table.dll_paths.contains_key(&stem_ref) {
            table
                .commands
                .retain(|_, (dll, _)| !dll.eq_ignore_ascii_case(&stem_owned));
        }

        let full_path = fs::canonicalize(&path).unwrap_or(path);
        table
            .dll_paths
            .insert(AsciiCi::new(&stem_owned), full_path);

        for exp in info.exports {
            let cmd_key = AsciiCi::new(format!("{stem_owned}::{}", exp.name));
            table
                .commands
                .insert(cmd_key, (stem_owned.clone(), exp.name));
        }
    }
}
