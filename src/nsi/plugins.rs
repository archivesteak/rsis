//! NSIS plugin DLL directory scanner and command registry.
//!
//! Faithfully mirrors `ref/nsis/Source/Plugins.cpp`, using `crate::pe::DllExportReader`
//! to inspect PE32 / PE32+ export directories without any `unsafe` code.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::ir::{DatablockRef, TargetArch};
use crate::pe::{DllExportReader, PeFormat};

/// Target ABI slice for NSIS plugins (`x86-ansi`, `x86-unicode`, `amd64-unicode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PluginTarget {
    pub arch: TargetArch,
    pub unicode: bool,
}

impl PluginTarget {
    /// Construct a `PluginTarget`.
    pub const fn new(arch: TargetArch, unicode: bool) -> Self {
        Self { arch, unicode }
    }

    /// Canonical NSIS target directory name (`"x86-unicode"`, `"x86-ansi"`, `"amd64-unicode"`).
    pub const fn dir_name(self) -> &'static str {
        self.arch.nsis_target_name(self.unicode)
    }

    /// Returns `true` if PE32+ (64-bit) DLLs are required.
    pub const fn is_64bit(self) -> bool {
        self.arch.is_64bit()
    }

    /// Parse an NSIS target specifier (with or without leading `/`, e.g. `/x86-unicode`, `x86-ansi`, `amd64-unicode`).
    pub fn parse_nsis(raw: &str) -> Option<Self> {
        let s = raw.trim().strip_prefix('/').unwrap_or(raw.trim());
        match s.to_ascii_lowercase().as_str() {
            "x86-ansi" => Some(Self::new(TargetArch::X86, false)),
            "x86-unicode" => Some(Self::new(TargetArch::X86, true)),
            "amd64-unicode" | "x64-unicode" => Some(Self::new(TargetArch::X64, true)),
            _ => None,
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
    /// Lowercase `dll::func` -> `(canonical_dll_name, canonical_func_name)`.
    commands: HashMap<String, (String, String)>,
    /// Lowercase `dll_name` -> full `.dll` path.
    dll_paths: HashMap<String, PathBuf>,
    /// Lowercase `dll_name` -> canonical stem casing.
    dll_canonical_names: HashMap<String, String>,
    /// Lowercase `dll_name`s overwritten after a datablock handle was assigned.
    conflicts: HashSet<String>,
    /// Already-added datablock assets for installer mode (`lowercase dll_name -> DatablockRef`).
    inst_handles: HashMap<String, DatablockRef>,
    /// Already-added datablock assets for uninstaller mode (`lowercase dll_name -> DatablockRef`).
    uninst_handles: HashMap<String, DatablockRef>,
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

    /// Update `${NSISDIR}` if configured after construction.
    pub fn set_nsis_dir(&mut self, nsis_dir: Option<PathBuf>) {
        self.nsis_dir = nsis_dir;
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
                scan_plugin_dir_into(table, &dir, target.is_64bit());
            }
        }
    }

    /// Ensure the plugin table for `target` has scanned `${NSISDIR}/Plugins/<target>`
    /// and all registered extra plugin directories.
    pub fn ensure_initialized(&mut self, target: PluginTarget) {
        let already = self
            .tables
            .get(&target)
            .is_some_and(|tbl| tbl.initialized);
        if already {
            return;
        }

        let mut table = TargetPluginTable {
            initialized: true,
            ..TargetPluginTable::default()
        };

        if let Some(ref nsis_dir) = self.nsis_dir {
            let default_dir = nsis_dir.join("Plugins").join(target.dir_name());
            if default_dir.is_dir() {
                scan_plugin_dir_into(&mut table, &default_dir, target.is_64bit());
            }
        }

        for (filter, dir) in &self.extra_dirs {
            if filter.is_none_or(|f| f == target) && dir.is_dir() {
                scan_plugin_dir_into(&mut table, dir, target.is_64bit());
            }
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
        let key = command.to_ascii_lowercase();
        self.tables
            .get(&target)
            .is_some_and(|tbl| tbl.commands.contains_key(&key))
    }

    /// Returns `true` if the DLL prefix of `token` (`Plugin::...`) is a known plugin DLL for `target`.
    pub fn is_known_plugin(&mut self, target: PluginTarget, token: &str) -> bool {
        self.ensure_initialized(target);
        let dll = dll_stem_from_command(token).to_ascii_lowercase();
        self.tables
            .get(&target)
            .is_some_and(|tbl| tbl.dll_paths.contains_key(&dll))
    }

    /// Resolve a `Plugin::Func` command for `target`.
    pub fn resolve_command(
        &mut self,
        target: PluginTarget,
        command: &str,
    ) -> Option<PluginCommandInfo> {
        self.ensure_initialized(target);
        let tbl = self.tables.get(&target)?;
        let key = command.to_ascii_lowercase();
        let (canon_dll, canon_func) = tbl.commands.get(&key)?;
        let dll_lower = canon_dll.to_ascii_lowercase();
        let dll_path = tbl.dll_paths.get(&dll_lower)?.clone();
        let has_conflict = tbl.conflicts.contains(&dll_lower);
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
        let stem = strip_dll_ext(filename).to_ascii_lowercase();
        self.tables
            .get(&target)
            .and_then(|tbl| tbl.dll_paths.get(&stem).cloned())
    }

    /// Look up an already-assigned datablock asset reference for a plugin DLL.
    pub fn get_dll_data_handle(
        &self,
        target: PluginTarget,
        is_uninstall: bool,
        dll_name: &str,
    ) -> Option<DatablockRef> {
        let tbl = self.tables.get(&target)?;
        let key = dll_stem_from_command(dll_name).to_ascii_lowercase();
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
            let key = dll_stem_from_command(dll_name).to_ascii_lowercase();
            if is_uninstall {
                tbl.uninst_handles.insert(key, handle);
            } else {
                tbl.inst_handles.insert(key, handle);
            }
        }
    }

    /// Return all scanned plugin directories for diagnostics.
    pub fn scanned_plugin_dirs(&self, target: PluginTarget) -> Vec<PathBuf> {
        let Some(tbl) = self.tables.get(&target) else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut dirs = Vec::new();
        for path in tbl.dll_paths.values() {
            if let Some(parent) = path.parent() {
                let key = parent.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    dirs.push(parent.to_path_buf());
                }
            }
        }
        dirs.sort();
        dirs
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

fn scan_plugin_dir_into(table: &mut TargetPluginTable, dir: &Path, pe64: bool) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    // Match NSIS alphabetical directory scan order so `plugin.dll` precedes `pluginW.dll`.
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
        let an = a
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let bn = b
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        an.cmp(&bn)
    });

    for path in dll_files {
        let Ok(info) = DllExportReader::read_file(&path) else {
            continue;
        };
        let format_matches = match info.format {
            PeFormat::Pe32 => !pe64,
            PeFormat::Pe32Plus => pe64,
        };
        if !format_matches || !info.is_dll || info.exports.is_empty() {
            continue;
        }

        let Some(stem_owned) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
            continue;
        };
        let stem_lower = stem_owned.to_ascii_lowercase();

        if table.inst_handles.contains_key(&stem_lower)
            || table.uninst_handles.contains_key(&stem_lower)
        {
            table.conflicts.insert(stem_lower.clone());
        }

        let full_path = fs::canonicalize(&path).unwrap_or(path);
        table.dll_paths.insert(stem_lower.clone(), full_path);
        table
            .dll_canonical_names
            .insert(stem_lower.clone(), stem_owned.clone());

        for exp in info.exports {
            let cmd_key = format!("{}::{}", stem_lower, exp.name.to_ascii_lowercase());
            table
                .commands
                .insert(cmd_key, (stem_owned.clone(), exp.name));
        }
    }
}
