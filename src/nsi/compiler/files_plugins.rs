//! `File`, `ReserveFile`, and plugin invocation (`Plugin::Func`) lowering.
//!
//! Faithfully mirrors `CEXEBuild::do_add_file`, `add_file`, `do_add_file_create_dir`
//! (`ref/nsis/Source/script.cpp:3640-3759,5219-5518`) and plugin extraction (`script.cpp:5115-5180`).

use std::fs;
use std::path::Path;

use crate::format::exec_flags::ExecFlagId;
use crate::ir::{
    CallTarget, CompressMode, DatablockAsset, DatablockRef, DllCallMode, FileTimestamp, FlagValue,
    FunctionRef, IrInstruction, OverwriteMode, PluginSpec, PushPopOp, StringExpr, VarRef,
};
use crate::nsi::ascii_ci::nsis_file_wildcard_match_ci;
use crate::nsi::error::{NsiError, Result, SourceSpan};
use crate::nsi::lexer::LineParser;
use crate::nsi::plugins::{PluginCommandInfo, PluginTarget};
use crate::nsi::preproc::{normalize_slashes, resolve_path_ci_fallback};

use super::parse_helpers::{
    file_timestamp_from_path, host_file_attributes, starts_with_ignore_ascii_case,
};
use super::NsiCompiler;

impl NsiCompiler {
    /// Handle `File` (`is_reserve == false`) and `ReserveFile` (`is_reserve == true`).
    pub(super) fn handle_file_cmd(
        &mut self,
        is_reserve: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd = if is_reserve { "ReserveFile" } else { "File" };
        let mut idx = 1usize;
        let mut fatal = true;
        let mut reserve_plugin = false;
        let mut store_attrib = false;
        let mut recursive = false;
        let mut oname: Option<String> = None;
        let mut excluded: Vec<String> = Vec::new();

        if idx < line.num_tokens() && line.get_str(idx).eq_ignore_ascii_case("/nonfatal") {
            fatal = false;
            idx += 1;
        }
        if is_reserve
            && idx < line.num_tokens()
            && line.get_str(idx).eq_ignore_ascii_case("/plugin")
        {
            reserve_plugin = true;
            idx += 1;
        }
        if !is_reserve && idx < line.num_tokens() && line.get_str(idx).eq_ignore_ascii_case("/a") {
            store_attrib = true;
            idx += 1;
        }
        if !reserve_plugin
            && idx < line.num_tokens()
            && line.get_str(idx).eq_ignore_ascii_case("/r")
        {
            recursive = true;
            idx += 1;
        } else if !is_reserve
            && idx < line.num_tokens()
            && starts_with_ignore_ascii_case(line.get_str(idx), "/oname=")
        {
            let name = &line.get_str(idx)[7..];
            // C4: reject empty, wildcards, leading quote, or extra args (such as `/x` after `/oname=`).
            if name.is_empty()
                || name.contains(['*', '?'])
                || name.starts_with('"')
                || idx + 2 != line.num_tokens()
            {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "File",
                    format!("invalid /oname= parameter '{}'", line.get_str(idx)),
                ));
            }
            oname = Some(name.to_string());
            idx += 1;
        }

        if oname.is_none() {
            while idx < line.num_tokens() && line.get_str(idx).eq_ignore_ascii_case("/x") {
                idx += 1;
                if idx >= line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        cmd,
                        "/x requires an exclusion pattern",
                    ));
                }
                excluded.push(line.get_str(idx).to_string());
                idx += 1;
            }
        }

        if idx >= line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                cmd,
                "expected at least one file specification",
            ));
        }

        let mut emitted_first = false;

        // Single-file `/oname=dest src` path (`script.cpp:3664-3697`)
        if let Some(dest_name) = oname {
            let src_spec = line.get_str(idx);
            if is_unknown_file_switch(src_spec) {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "File",
                    format!("unknown switch '{src_spec}'"),
                ));
            }
            let mut total_files = 0usize;
            self.do_add_file(
                src_spec,
                store_attrib,
                false,
                &mut total_files,
                Some(&dest_name),
                true,
                &[],
                "",
                true,
                &mut emitted_first,
            );
            if total_files > 1 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "File",
                    format!("/oname= cannot match multiple files ('{src_spec}')"),
                ));
            }
            if total_files == 0 {
                if fatal {
                    return Err(NsiError::FileNotFound {
                        span: span.clone(),
                        path: src_spec.to_string(),
                    });
                }
                self.pp.emit_warning(
                    Some(6016),
                    format!("File: \"{src_spec}\" -> no files found"),
                    Some(span.clone()),
                )?;
                // Preserve relative jump count on nonfatal `/oname=` miss (`script.cpp:3694`)
                self.emit_inst(IrInstruction::Nop, false);
            }
            return Ok(());
        }

        // Standard multi-spec / recursive `File` or `ReserveFile` (`script.cpp:3711-3757`)
        while idx < line.num_tokens() {
            let raw_spec = line.get_str(idx);
            idx += 1;

            if is_unknown_file_switch(raw_spec) {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("unknown switch '{raw_spec}'"),
                ));
            }

            let specs = self.expand_file_specs(raw_spec, reserve_plugin);
            let mut total_files = 0usize;
            for spec in &specs {
                self.do_add_file(
                    spec,
                    store_attrib,
                    recursive,
                    &mut total_files,
                    None,
                    !is_reserve,
                    &excluded,
                    "",
                    true,
                    &mut emitted_first,
                );
            }

            if total_files == 0 {
                if fatal {
                    return Err(NsiError::FileNotFound {
                        span: span.clone(),
                        path: raw_spec.to_string(),
                    });
                }
                self.pp.emit_warning(
                    Some(6016),
                    format!("{cmd}: \"{raw_spec}\" -> no files found"),
                    Some(span.clone()),
                )?;
            }
        }

        Ok(())
    }

    /// Resolve drive-root shorthands (`X:\` -> `X:\*.*`) and `ReserveFile /plugin` search directories
    /// (including `!addplugindir` dirs for wildcard specs like `*.dll`).
    fn expand_file_specs(&mut self, raw_spec: &str, reserve_plugin: bool) -> Vec<String> {
        // Drive root shorthand `X:\` -> `X:\*.*` (`script.cpp:3722`)
        let b = raw_spec.as_bytes();
        if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
            return vec![format!("{}:\\*.*", b[0] as char)];
        }

        if reserve_plugin && !raw_spec.contains(['\\', '/']) {
            let target = self.current_plugin_target();
            if raw_spec.contains(['*', '?']) {
                // Search every active plugin directory (`${NSISDIR}/Plugins/<target>` + `!addplugindir`)
                let dirs = self.plugins.plugin_dirs_for(target);
                if !dirs.is_empty() {
                    return dirs
                        .into_iter()
                        .map(|d| d.join(raw_spec).to_string_lossy().into_owned())
                        .collect();
                }
            } else if let Some(found) = self.plugins.find_dll_path(target, raw_spec) {
                return vec![found.to_string_lossy().into_owned()];
            } else if let Some(ref nsis_dir) = self.pp.nsis_dir {
                let candidate = resolve_path_ci_fallback(
                    &nsis_dir
                        .join("Plugins")
                        .join(target.dir_name())
                        .join(raw_spec),
                );
                return vec![candidate.to_string_lossy().into_owned()];
            }
        }

        vec![raw_spec.to_string()]
    }

    /// Faithful port of `CEXEBuild::do_add_file` (`script.cpp:5219-5318`).
    #[allow(clippy::too_many_arguments)]
    fn do_add_file(
        &mut self,
        lgss: &str,
        attrib: bool,
        recurse: bool,
        total_files: &mut usize,
        name_override: Option<&str>,
        generate_code: bool,
        excluded: &[String],
        basedir: &str,
        mut dir_created: bool,
        emitted_first: &mut bool,
    ) {
        let (dir_part, spec) = split_dir_and_spec(lgss);
        let local_dir = resolve_path_ci_fallback(&self.pp.resolve_path(&dir_part));

        let is_top_level = basedir.is_empty();
        if is_top_level {
            dir_created = true;
            if recurse && generate_code {
                self.emit_inst(
                    IrInstruction::AssignVar {
                        target: VarRef::orig_outdir(),
                        value: StringExpr::new("$OUTDIR"),
                        max_len: None,
                        start_offset: None,
                        unsafe_write: false,
                    },
                    *emitted_first,
                );
                *emitted_first = true;
            }
        }

        let (files, dirs) = read_dir_filtered(&local_dir, basedir, excluded);

        // 1. Add matching files in the current directory.
        for fname in &files {
            if !nsis_file_wildcard_match_ci(&spec, fname) {
                continue;
            }

            if !dir_created && generate_code {
                self.do_add_file_create_dir(&local_dir, basedir, attrib, emitted_first);
                dir_created = true;
            }

            let full_path = local_dir.join(fname);
            self.add_single_file(
                &full_path,
                fname,
                attrib,
                name_override,
                generate_code,
                emitted_first,
            );
            *total_files += 1;
        }

        // 2. Recurse into non-excluded subdirectories when `/r` is active.
        if recurse {
            for dname in &dirs {
                let new_dir = if basedir.is_empty() {
                    dname.clone()
                } else {
                    format!("{basedir}\\{dname}")
                };

                let child_local = local_dir.join(dname);
                let mut created = false;
                let new_spec = if !nsis_file_wildcard_match_ci(&spec, dname) {
                    format!("{}\\{spec}", child_local.to_string_lossy())
                } else {
                    if generate_code {
                        // Always emit `CreateDir` for directories matching `spec` (including empty dirs!).
                        self.do_add_file_create_dir(&child_local, &new_dir, attrib, emitted_first);
                        created = true;
                    }
                    format!("{}\\*", child_local.to_string_lossy())
                };

                self.do_add_file(
                    &new_spec,
                    attrib,
                    true,
                    total_files,
                    None,
                    generate_code,
                    excluded,
                    &new_dir,
                    created,
                    emitted_first,
                );
            }

            if is_top_level && generate_code {
                self.emit_inst(
                    IrInstruction::CreateDir {
                        path: StringExpr::new("$_OUTDIR"),
                        set_out_path: true,
                        restrict_acl: false,
                    },
                    true,
                );
            }
        }
    }

    /// Port of `CEXEBuild::do_add_file_create_dir` (`script.cpp:5488-5517`).
    fn do_add_file_create_dir(
        &mut self,
        local_dir: &Path,
        rel_dir: &str,
        attrib: bool,
        emitted_first: &mut bool,
    ) {
        let escaped_rel = escape_nsis_dollars(rel_dir);
        let out_path = format!("$_OUTDIR\\{escaped_rel}");
        self.emit_inst(
            IrInstruction::CreateDir {
                path: StringExpr::new(out_path),
                set_out_path: true,
                restrict_acl: false,
            },
            *emitted_first,
        );
        *emitted_first = true;

        if attrib {
            if let Some(attrs) = host_file_attributes(local_dir) {
                self.emit_inst(
                    IrInstruction::SetFileAttributes {
                        path: StringExpr::new("."),
                        attributes: attrs,
                    },
                    true,
                );
            }
        }
    }

    /// Port of `CEXEBuild::add_file` (`script.cpp:5320-5486`).
    fn add_single_file(
        &mut self,
        full_path: &Path,
        filename: &str,
        store_attrib: bool,
        name_override: Option<&str>,
        generate_code: bool,
        emitted_first: &mut bool,
    ) {
        let (asset_ref, timestamp) = self.add_datablock_file(full_path, !generate_code);
        if !generate_code {
            return;
        }

        // Escape `$` -> `$$` in host filenames when `/oname=` is NOT specified (`script.cpp:5380-5390`).
        let out_name = match name_override {
            Some(ov) => ov.to_string(),
            None => escape_nsis_dollars(filename),
        };

        let is_cont = *emitted_first;
        *emitted_first = true;
        self.emit_inst(
            IrInstruction::ExtractFile {
                output_name: StringExpr::new(&out_name),
                asset: asset_ref,
                overwrite: self.current_overwrite,
                allow_skip_files: self.ir.config.allow_skip_files,
                timestamp,
                add_size: true,
            },
            is_cont,
        );

        if store_attrib {
            if let Some(attrs) = host_file_attributes(full_path) {
                self.emit_inst(
                    IrInstruction::SetFileAttributes {
                        path: StringExpr::new(out_name),
                        attributes: attrs,
                    },
                    true,
                );
            }
        }
    }

    pub(super) fn add_datablock_file(
        &mut self,
        path: &Path,
        reserve: bool,
    ) -> (DatablockRef, Option<FileTimestamp>) {
        self.compressor_set = true;
        self.target_locked = true;

        let mut asset = DatablockAsset::from_path(path);
        asset.reserve = reserve;
        asset.compress_mode = Some(self.cur_compress_mode);
        asset.no_compress = self.cur_compress_mode == CompressMode::Off;
        asset.datablock_optimize = Some(self.cur_datablock_optimize);
        asset.compress_level = Some(self.cur_compress_level);
        asset.for_uninstaller = self.in_uninstaller();
        let ts = if self.date_save
            || matches!(
                self.current_overwrite,
                OverwriteMode::IfNewer | OverwriteMode::IfDiff
            ) {
            // M1: FAT 2-second rounding on `File` timestamps (`script.cpp:5420`).
            file_timestamp_from_path(path, true, self.ir.config.source_date_epoch)
        } else {
            None
        };
        asset.timestamp = ts;
        if let Ok(meta) = fs::metadata(path) {
            asset.file_size = Some(meta.len());
        }
        let href = self.ir.add_asset(asset);
        (href, ts)
    }

    // ========================================================================
    // Plugin Command Lowering (shared by `Plugin::Func` and 64-bit `IntPtrOp`)
    // ========================================================================

    pub(super) fn handle_plugin_command(
        &mut self,
        info: &PluginCommandInfo,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let mut arg_start = 1usize;
        let mut no_unload = false;
        if line.num_tokens() > 1 && line.get_str(1).eq_ignore_ascii_case("/NOUNLOAD") {
            no_unload = true;
            arg_start = 2;
        }

        let mut args: Vec<&str> = Vec::with_capacity(line.num_tokens().saturating_sub(arg_start));
        let mut nounload_misused = false;
        for idx in arg_start..line.num_tokens() {
            let arg = line.get_str(idx);
            if arg.eq_ignore_ascii_case("/NOUNLOAD") {
                nounload_misused = true;
            }
            args.push(arg);
        }
        if nounload_misused {
            self.pp.emit_warning(
                Some(6015),
                "/NOUNLOAD must come first before any plugin parameter",
                Some(span.clone()),
            )?;
        }

        self.emit_plugin_call_resolved(info, &args, no_unload, false, span)
    }

    /// Resolve and emit a plugin call by `Plugin::Func` name (used by C5 64-bit `IntPtrOp`).
    pub(super) fn emit_plugin_call(
        &mut self,
        command: &str,
        args: &[&str],
        no_unload: bool,
        is_continuation: bool,
        span: &SourceSpan,
    ) -> Result<()> {
        let target = self.current_plugin_target();
        let Some(info) = self.plugins.resolve_command(target, command) else {
            let is_known = self.plugins.is_known_plugin(target, command);
            let kind = if is_known { "Plugin function" } else { "Plugin" };
            return Err(NsiError::Plugin {
                span: span.clone(),
                message: format!("{kind} not found, cannot call {command}"),
            });
        };
        self.emit_plugin_call_resolved(&info, args, no_unload, is_continuation, span)
    }

    fn emit_plugin_call_resolved(
        &mut self,
        info: &PluginCommandInfo,
        args: &[&str],
        no_unload: bool,
        is_continuation: bool,
        span: &SourceSpan,
    ) -> Result<()> {
        if info.has_conflict {
            return Err(NsiError::Plugin {
                span: span.clone(),
                message: format!(
                    "plugin command {} conflicts with a plugin in another directory",
                    info.canonical_command()
                ),
            });
        }

        let target = self.current_plugin_target();
        let is_uninst = self.uninstall_mode;
        if is_uninst {
            self.uninst_plugin_used = true;
        } else {
            self.plugin_used = true;
        }

        // 1. Call [un.]Initialize_____Plugins (logical entry start)
        let init_fn = if is_uninst {
            "un.Initialize_____Plugins"
        } else {
            "Initialize_____Plugins"
        };
        self.emit_inst(
            IrInstruction::Call {
                target: CallTarget::Function(FunctionRef::new(init_fn)),
            },
            is_continuation,
        );

        // 2. Ensure plugin DLL asset is in datablock and emit ExtractFile (`H7`: `add_size: false`)
        let temp_dll = format!("$PLUGINSDIR\\{}", info.target_dll_filename());
        let asset_ref = match self
            .plugins
            .get_dll_data_handle(target, is_uninst, &info.dll_name)
        {
            Some(existing) => existing,
            None => {
                self.compressor_set = true;
                self.target_locked = true;
                let mut asset = DatablockAsset::from_path(&info.dll_path);
                asset.compress_mode = Some(self.cur_compress_mode);
                asset.no_compress = self.cur_compress_mode == CompressMode::Off;
                asset.datablock_optimize = Some(self.cur_datablock_optimize);
                asset.compress_level = Some(self.cur_compress_level);
                asset.for_uninstaller = self.in_uninstaller();
                if let Ok(meta) = fs::metadata(&info.dll_path) {
                    asset.file_size = Some(meta.len());
                }
                let href = self.ir.add_asset(asset);
                self.plugins
                    .set_dll_data_handle(target, is_uninst, &info.dll_name, href);
                href
            }
        };

        self.record_plugin_spec(info, target, asset_ref);

        self.emit_inst(
            IrInstruction::ExtractFile {
                output_name: StringExpr::new(&temp_dll),
                asset: asset_ref,
                overwrite: OverwriteMode::Off,
                allow_skip_files: true,
                timestamp: None,
                add_size: false,
            },
            true,
        );

        // 3. Restore SetDetailsPrint via exehead's hack slot
        self.emit_inst(
            IrInstruction::SetFlag {
                flag: ExecFlagId::StatusUpdate,
                value: FlagValue::RestoreHack,
            },
            true,
        );

        // 4. Push arguments in REVERSE order (`script.cpp:5150-5169`)
        for arg in args.iter().rev() {
            self.emit_inst(
                IrInstruction::PushPop(PushPopOp::Push(StringExpr::new(*arg))),
                true,
            );
        }

        // 5. CallInstDLL via EW_REGISTERDLL
        self.emit_inst(
            IrInstruction::RegisterDll {
                dll_path: StringExpr::new(temp_dll),
                function: StringExpr::new(&info.func_name),
                mode: DllCallMode::PluginCall,
                no_unload: no_unload || self.plugin_unload_alwaysoff,
                use_loaded_module: true,
            },
            true,
        );

        Ok(())
    }

    fn record_plugin_spec(
        &mut self,
        info: &PluginCommandInfo,
        target: PluginTarget,
        asset_ref: DatablockRef,
    ) {
        if let Some(existing) = self
            .ir
            .plugins
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&info.dll_name))
        {
            if !existing
                .functions
                .iter()
                .any(|f| f.eq_ignore_ascii_case(&info.func_name))
            {
                existing.functions.push(info.func_name.clone());
            }
            if existing.datablock_asset.is_none() {
                existing.datablock_asset = Some(asset_ref);
            }
        } else {
            self.ir.plugins.push(PluginSpec {
                name: info.dll_name.clone(),
                dll_path: Some(info.dll_path.clone()),
                target_arch: Some(target.arch),
                unicode: Some(target.unicode),
                datablock_asset: Some(asset_ref),
                functions: vec![info.func_name.clone()],
            });
        }
    }
}

fn escape_nsis_dollars(s: &str) -> String {
    if !s.contains('$') {
        return s.to_string();
    }
    s.replace('$', "$$")
}

/// On Windows, any leading `/` token in `File`/`ReserveFile` is an unknown switch (`script.cpp:3712,3718`).
/// On Unix, treat leading `/` as an unknown switch only if it looks like a switch and isn't an existing path.
#[cfg(windows)]
fn is_unknown_file_switch(tok: &str) -> bool {
    tok.starts_with('/')
}

#[cfg(not(windows))]
fn is_unknown_file_switch(tok: &str) -> bool {
    tok.starts_with('/') && !Path::new(tok).exists() && !tok[1..].contains('/')
}

/// Split an NSIS file specification into `(dir, spec)` matching `get_dir_name` + `script.cpp:5223-5230`.
fn split_dir_and_spec(raw: &str) -> (String, String) {
    let norm = normalize_slashes(raw);
    let sep = std::path::MAIN_SEPARATOR;

    if let Some(pos) = norm.rfind(sep) {
        let dir_part = if pos == 0 {
            sep.to_string()
        } else if pos == 2 && norm.as_bytes()[1] == b':' {
            // Preserve drive root `X:\` so `Path::new("X:\\")` is absolute root rather than drive-relative `X:`.
            norm[..=pos].to_string()
        } else {
            norm[..pos].to_string()
        };
        let spec_part = &norm[pos + 1..];
        let spec = if spec_part.is_empty() {
            "*".to_string()
        } else {
            spec_part.to_string()
        };
        (dir_part, spec)
    } else {
        (".".to_string(), norm)
    }
}

/// Read immediate files and subdirectories of `dir` in deterministic sorted order,
/// applying `/x` exclusions against both entry names and relative paths (`basedir\name`).
fn read_dir_filtered(dir: &Path, basedir: &str, excluded: &[String]) -> (Vec<String>, Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (Vec::new(), Vec::new());
    };

    let mut files = Vec::new();
    let mut dirs = Vec::new();

    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if is_entry_excluded(&name, basedir, excluded) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            dirs.push(name);
        } else if ft.is_file() {
            files.push(name);
        } else if ft.is_symlink() {
            // Follow symlink target type matching Win32 `FindFirstFile`
            if let Ok(meta) = fs::metadata(entry.path()) {
                if meta.is_dir() {
                    dirs.push(name);
                } else if meta.is_file() {
                    files.push(name);
                }
            }
        }
    }

    files.sort_by(|a, b| {
        a.to_ascii_lowercase()
            .cmp(&b.to_ascii_lowercase())
            .then_with(|| a.cmp(b))
    });
    dirs.sort_by(|a, b| {
        a.to_ascii_lowercase()
            .cmp(&b.to_ascii_lowercase())
            .then_with(|| a.cmp(b))
    });
    (files, dirs)
}

fn is_entry_excluded(name: &str, basedir: &str, excluded: &[String]) -> bool {
    if excluded.is_empty() {
        return false;
    }
    let rel_path = if basedir.is_empty() {
        None
    } else {
        Some(format!("{basedir}\\{name}"))
    };

    for raw_pat in excluded {
        if raw_pat.contains(['\\', '/']) {
            let norm_pat = raw_pat
                .replace('/', "\\")
                .trim_matches('\\')
                .to_string();
            let candidate = rel_path.as_deref().unwrap_or(name);
            if nsis_file_wildcard_match_ci(&norm_pat, candidate) {
                return true;
            }
        } else if nsis_file_wildcard_match_ci(raw_pat, name) {
            return true;
        }
    }
    false
}
