//! Full NSIS v3.12 script parser and `crate::ir::InstallerIr` compiler.
//!
//! Coordinates `lexer`, `preproc`, and `plugins` to lower `.nsi` / `.nsh` scripts into
//! a validated, frontend-agnostic [`crate::ir::InstallerIr`], or to emit preprocessed
//! script output for `/PPO` and `/SAFEPPO`.

mod attributes;
mod files_plugins;
mod instructions;
mod jumps;
mod lang;
mod pages_sections;
mod parse_helpers;
mod preproc_bridge;

use std::fs;
use std::path::{Path, PathBuf};

use indexmap::IndexSet;

use crate::ir::{
    CompressMode, FrontendOptions, FunctionIr, InstallerIr, IrInstruction, OverwriteMode, PageIr,
    ProgramIr, SectionIr,
};
use crate::lang::{LanguageCatalog, LanguageSpec};
use crate::ascii_ci::{AsciiCi, AsciiCiRef};
use crate::error::{NsiError, NsiWarning, Result, SourceSpan};
use crate::lexer::{
    decode_bytes_with_default, split_physical_lines, CharsetSpec, LineParseError, LineParser,
};
use crate::plugins::{PluginRegistry, PluginTarget};
use crate::preproc::{
    resolve_path_ci_fallback, CheckedReadError, PackHdrSpec, PostBuildCmd, PreprocState,
    MAX_INCLUDE_COUNT, MAX_INCLUDE_DEPTH,
};
use crate::tokens::{is_pp_branch_token, lookup_token, Placement, TokenId};

pub use parse_helpers::{
    is_noconfig_define_key, options_has_noconfig, resolve_source_date_epoch,
    system_time_to_filetime, unix_secs_to_filetime,
};

/// Detailed compilation output returned by [`crate::NsiFrontend::compile_file_detailed`]
/// and [`crate::NsiFrontend::compile_str_detailed`].
#[derive(Debug)]
pub struct CompileResult {
    /// Compiled and optionally validated installer IR.
    pub ir: InstallerIr,
    /// Non-fatal compiler warnings collected during preprocessing and compilation.
    pub warnings: Vec<NsiWarning>,
    /// Output strings recorded from `!echo`.
    pub echo_messages: Vec<String>,
    /// Optional `!packhdr` specification.
    pub pack_hdr: Option<PackHdrSpec>,
    /// Post-build commands recorded via `!finalize`.
    pub finalize_cmds: Vec<PostBuildCmd>,
    /// Uninstaller post-build commands recorded via `!uninstfinalize`.
    pub uninst_finalize_cmds: Vec<PostBuildCmd>,
}

impl CompileResult {
    /// Returns `true` if the script recorded any `!packhdr`, `!finalize`, or `!uninstfinalize` hooks.
    #[inline]
    pub fn has_post_build_hooks(&self) -> bool {
        self.pack_hdr.is_some()
            || !self.finalize_cmds.is_empty()
            || !self.uninst_finalize_cmds.is_empty()
    }
}

/// Preprocess-only mode matching `makensis /PPO` and `/SAFEPPO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreprocessMode {
    /// `/PPO`: execute preprocessor directives (except `!packhdr`/`!finalize`/`!uninstfinalize`)
    /// and emit all non-preprocessor commands.
    Full,
    /// `/SAFEPPO`: additionally prevent executing unsafe directives (`!system`, `!execute`,
    /// `!makensis`, `!packhdr`, `!finalize`, `!uninstfinalize`, `!tempfile`, `!delfile`,
    /// `!appendfile`), emitting them verbatim instead.
    Safe,
}

#[derive(Debug, Clone)]
pub(super) enum CodeStmt {
    Label {
        name: String,
        span: Option<SourceSpan>,
    },
    Inst {
        inst: IrInstruction,
        is_continuation: bool,
        span: Option<SourceSpan>,
    },
}

#[derive(Debug)]
pub(super) enum ActiveCode {
    Section {
        is_uninstall: bool,
        section: SectionIr,
        stmts: Vec<CodeStmt>,
        local_labels: IndexSet<AsciiCi>,
        open_span: SourceSpan,
    },
    Function {
        is_uninstall: bool,
        function: FunctionIr,
        stmts: Vec<CodeStmt>,
        local_labels: IndexSet<AsciiCi>,
        open_span: SourceSpan,
    },
}

#[derive(Debug)]
pub(super) struct ActivePage {
    pub(super) is_uninstall: bool,
    pub(super) page: PageIr,
    pub(super) open_span: SourceSpan,
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct ContinuationScanState {
    in_comment: bool,
    in_comment_block: bool,
    in_quote: Option<u8>,
    pending_slash: bool,
    pending_star: bool,
    pending_dollar: bool,
    pending_dollar_backslash: bool,
}

impl ContinuationScanState {
    fn reset(&mut self, in_comment_block: bool) {
        *self = Self {
            in_comment_block,
            ..Self::default()
        };
    }

    /// Incrementally advance comment/quote tracking over a newly appended continuation segment
    /// in O(segment.len()) time, avoiding O(N^2) re-lexing of `line_build`.
    fn advance(&mut self, segment: &str) {
        if self.in_comment {
            return;
        }
        for &b in segment.as_bytes() {
            if self.in_comment_block {
                if self.pending_star && b == b'/' {
                    self.in_comment_block = false;
                    self.pending_star = false;
                } else {
                    self.pending_star = b == b'*';
                }
                continue;
            }
            if let Some(q) = self.in_quote {
                if self.pending_dollar_backslash {
                    self.pending_dollar_backslash = false;
                    if matches!(b, b'"' | b'\'' | b'`') {
                        continue;
                    }
                } else if self.pending_dollar {
                    self.pending_dollar = false;
                    if b == b'\\' {
                        self.pending_dollar_backslash = true;
                        continue;
                    }
                }
                if b == b'$' {
                    self.pending_dollar = true;
                } else if b == q {
                    self.in_quote = None;
                }
                continue;
            }
            if self.pending_slash {
                self.pending_slash = false;
                if b == b'*' {
                    self.in_comment_block = true;
                    continue;
                }
            }
            match b {
                b';' | b'#' => {
                    self.in_comment = true;
                    return;
                }
                b'/' => self.pending_slash = true,
                b'"' | b'\'' | b'`' => self.in_quote = Some(b),
                _ => {}
            }
        }
    }
}

/// Stateful per-compilation NSI compiler. Contains no global mutable state.
pub struct NsiCompiler {
    pub(super) ir: InstallerIr,
    pub(super) pp: PreprocState,
    pub(super) plugins: PluginRegistry,
    pub(super) active_code: Option<ActiveCode>,
    pub(super) active_page: Option<ActivePage>,
    pub(super) uninstall_mode: bool,
    pub(super) sectiongroup_open_cnt: usize,
    pub(super) sectiongroup_uninstall: bool,
    pub(super) sectiongroup_spans: Vec<SourceSpan>,
    pub(super) current_span: Option<SourceSpan>,
    pub(super) inside_comment: bool,
    pub(super) line_build: String,
    pub(super) line_build_state: ContinuationScanState,
    pub(super) date_save: bool,
    pub(super) current_overwrite: OverwriteMode,
    pub(super) last_overwrite: OverwriteMode,
    pub(super) cur_compress_mode: CompressMode,
    pub(super) cur_datablock_optimize: bool,
    pub(super) cur_compress_level: u32,
    pub(super) compressor_set: bool,
    pub(super) compressor_final: bool,
    pub(super) target_locked: bool,
    pub(super) previous_x86_unicode: bool,
    pub(super) plugin_unload_alwaysoff: bool,
    pub(super) plugin_used: bool,
    pub(super) uninst_plugin_used: bool,
    pub(super) write_uninstaller_count: usize,
    pub(super) vi_product_ver_set: bool,
    pub(super) vi_file_ver_set: bool,
    pub(super) global_labels_inst: IndexSet<AsciiCi>,
    pub(super) global_labels_uninst: IndexSet<AsciiCi>,
    pub(super) next_rel_label_id: usize,
    pub(super) branding_image_found: bool,
    pub(super) preprocess_only: Option<PreprocessMode>,
    pub(super) ppo_output: String,
}

impl NsiCompiler {
    /// Create a new `NsiCompiler` configured for `cwd`, optional `nsis_dir`, and `options`.
    pub fn new(cwd: PathBuf, nsis_dir: Option<PathBuf>, options: &FrontendOptions) -> Self {
        Self::new_with_epoch(cwd, nsis_dir, options, None)
    }

    pub(crate) fn new_with_epoch(
        cwd: PathBuf,
        nsis_dir: Option<PathBuf>,
        options: &FrontendOptions,
        source_date_epoch_override: Option<i64>,
    ) -> Self {
        // Start with an empty catalog so explicit `LoadLanguageFile "...English.nlf"` never
        // collides with a pre-inserted default English table; synthesize English at finalize if empty.
        let mut ir = InstallerIr {
            languages: LanguageCatalog::new(),
            ..InstallerIr::default()
        };

        let source_date_epoch = resolve_source_date_epoch(source_date_epoch_override, options);
        ir.config.source_date_epoch = source_date_epoch;

        // Apply caller target architecture override BEFORE initializing `PreprocState` and `PluginRegistry`
        // so `NSIS_CPU`, `NSIS_PTR_SIZE`, `NSIS_AMD64`, `NSIS_ARM64`, `NSIS_UNICODE`, and plugin dir lookups match.
        if let Some(arch) = options.target_arch_override {
            ir.config.target_arch = arch;
            if arch.is_64bit() {
                ir.config.unicode = true;
            }
        }

        let arch = ir.config.target_arch;
        let unicode = ir.config.unicode;
        let cur_compress_mode = ir.config.compress_mode;
        let cur_datablock_optimize = ir.config.datablock_optimize;
        let cur_compress_level = ir.config.compress_level;

        let mut pp = PreprocState::new_with_epoch(
            cwd,
            nsis_dir.clone(),
            arch,
            unicode,
            source_date_epoch,
        );
        for inc_dir in &options.include_dirs {
            pp.include_dirs.push(inc_dir.clone());
        }
        pp.configure_safety(
            options.safe_mode,
            &options.allowed_read_roots,
            options.max_read_file_bytes,
            options.allow_host_env,
            &[],
        );

        let mut plugins = PluginRegistry::new(nsis_dir);
        for plug_dir in &options.plugin_dirs {
            plugins.add_plugin_dir(None, plug_dir.clone());
        }

        // Apply caller-supplied `-DNAME=VALUE` defines (skipping `/NOCONFIG` control keys)
        for (k, v) in &options.defines {
            if is_noconfig_define_key(k) {
                continue;
            }
            pp.defines.set(k.clone(), v.clone());
        }

        Self {
            ir,
            pp,
            plugins,
            active_code: None,
            active_page: None,
            uninstall_mode: false,
            sectiongroup_open_cnt: 0,
            sectiongroup_uninstall: false,
            sectiongroup_spans: Vec::new(),
            current_span: None,
            inside_comment: false,
            line_build: String::new(),
            line_build_state: ContinuationScanState::default(),
            date_save: true,
            current_overwrite: OverwriteMode::On,
            last_overwrite: OverwriteMode::On,
            cur_compress_mode,
            cur_datablock_optimize,
            cur_compress_level,
            compressor_set: false,
            compressor_final: false,
            target_locked: false,
            previous_x86_unicode: unicode,
            plugin_unload_alwaysoff: false,
            plugin_used: false,
            uninst_plugin_used: false,
            write_uninstaller_count: 0,
            vi_product_ver_set: false,
            vi_file_ver_set: false,
            global_labels_inst: IndexSet::new(),
            global_labels_uninst: IndexSet::new(),
            next_rel_label_id: 0,
            branding_image_found: false,
            preprocess_only: None,
            ppo_output: String::new(),
        }
    }

    /// Compile an `.nsi` script from disk.
    pub fn compile_file(
        source: &Path,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
    ) -> Result<CompileResult> {
        Self::compile_file_with_epoch(source, nsis_dir, no_config, options, None)
    }

    pub(crate) fn compile_file_with_epoch(
        source: &Path,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
        source_date_epoch: Option<i64>,
    ) -> Result<CompileResult> {
        let mut compiler =
            Self::run_file(source, nsis_dir, no_config, options, None, source_date_epoch)?;
        compiler.finish(options)
    }

    /// Compile an `.nsi` script from an in-memory string buffer.
    pub fn compile_str(
        content: &str,
        virtual_name: &str,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
    ) -> Result<CompileResult> {
        Self::compile_str_with_epoch(content, virtual_name, nsis_dir, no_config, options, None)
    }

    pub(crate) fn compile_str_with_epoch(
        content: &str,
        virtual_name: &str,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
        source_date_epoch: Option<i64>,
    ) -> Result<CompileResult> {
        let mut compiler = Self::run_str(
            content,
            virtual_name,
            nsis_dir,
            no_config,
            options,
            None,
            source_date_epoch,
        )?;
        compiler.finish(options)
    }

    /// Preprocess an `.nsi` script from disk (`/PPO` when `safe_mode == false`, `/SAFEPPO` when `true`).
    pub fn preprocess_file(
        source: &Path,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
        safe_mode: bool,
    ) -> Result<String> {
        Self::preprocess_file_with_epoch(source, nsis_dir, no_config, options, safe_mode, None)
    }

    pub(crate) fn preprocess_file_with_epoch(
        source: &Path,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
        safe_mode: bool,
        source_date_epoch: Option<i64>,
    ) -> Result<String> {
        let mode = if safe_mode {
            PreprocessMode::Safe
        } else {
            PreprocessMode::Full
        };
        let compiler = Self::run_file(
            source,
            nsis_dir,
            no_config,
            options,
            Some(mode),
            source_date_epoch,
        )?;
        compiler.finish_preprocess()
    }

    /// Preprocess an in-memory `.nsi` script (`/PPO` when `safe_mode == false`, `/SAFEPPO` when `true`).
    pub fn preprocess_str(
        content: &str,
        virtual_name: &str,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
        safe_mode: bool,
    ) -> Result<String> {
        Self::preprocess_str_with_epoch(
            content,
            virtual_name,
            nsis_dir,
            no_config,
            options,
            safe_mode,
            None,
        )
    }

    pub(crate) fn preprocess_str_with_epoch(
        content: &str,
        virtual_name: &str,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
        safe_mode: bool,
        source_date_epoch: Option<i64>,
    ) -> Result<String> {
        let mode = if safe_mode {
            PreprocessMode::Safe
        } else {
            PreprocessMode::Full
        };
        let compiler = Self::run_str(
            content,
            virtual_name,
            nsis_dir,
            no_config,
            options,
            Some(mode),
            source_date_epoch,
        )?;
        compiler.finish_preprocess()
    }

    fn run_file(
        source: &Path,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
        ppo_mode: Option<PreprocessMode>,
        source_date_epoch: Option<i64>,
    ) -> Result<Self> {
        let resolved_source = resolve_path_ci_fallback(source);
        let abs_source =
            fs::canonicalize(&resolved_source).unwrap_or_else(|_| resolved_source.clone());
        let default_cwd = abs_source
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let cwd = options.base_dir.clone().unwrap_or(default_cwd);

        let mut compiler = Self::new_with_epoch(cwd, nsis_dir, options, source_date_epoch);
        compiler.preprocess_only = ppo_mode;
        if ppo_mode == Some(PreprocessMode::Safe) && options.allow_host_env.is_none() {
            compiler.pp.allow_host_env = false;
        }
        if !no_config
            && !options_has_noconfig(options)
            && !compiler.pp.safe_mode
            && ppo_mode != Some(PreprocessMode::Safe)
        {
            compiler.load_nsisconf()?;
        }
        if !options.preamble_commands.is_empty() {
            compiler.process_line_stream(&options.preamble_commands, "<commandline>", false)?;
        }
        compiler.include_file_path(&abs_source, CharsetSpec::Auto)?;
        Ok(compiler)
    }

    fn run_str(
        content: &str,
        virtual_name: &str,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
        ppo_mode: Option<PreprocessMode>,
        source_date_epoch: Option<i64>,
    ) -> Result<Self> {
        let cwd = options
            .base_dir
            .clone()
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));

        let mut compiler = Self::new_with_epoch(cwd, nsis_dir, options, source_date_epoch);
        compiler.preprocess_only = ppo_mode;
        if ppo_mode == Some(PreprocessMode::Safe) && options.allow_host_env.is_none() {
            compiler.pp.allow_host_env = false;
        }
        if !no_config
            && !options_has_noconfig(options)
            && !compiler.pp.safe_mode
            && ppo_mode != Some(PreprocessMode::Safe)
        {
            compiler.load_nsisconf()?;
        }
        if !options.preamble_commands.is_empty() {
            compiler.process_line_stream(&options.preamble_commands, "<commandline>", false)?;
        }

        let vpath = PathBuf::from(virtual_name);
        let saved = compiler.pp.push_file_predefines(&vpath, false);
        let lines: Vec<String> = split_physical_lines(content)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let res = compiler.process_line_stream(&lines, virtual_name, false);
        compiler.pp.pop_file_predefines(saved);
        res?;
        Ok(compiler)
    }

    /// Load system (`NSISCONFDIR` or `${NSISDIR}/nsisconf.nsh`) and user-home `nsisconf.nsh`
    /// matching `ref/nsis/Source/makenssi.cpp:229-240,575-601`.
    fn load_nsisconf(&mut self) -> Result<()> {
        if self.pp.safe_mode || self.preprocess_only == Some(PreprocessMode::Safe) {
            return Ok(());
        }
        let mut loaded: Option<PathBuf> = None;

        // 1. System config: `NSISCONFDIR` env var takes precedence over `${NSISDIR}`
        let sys_dir = std::env::var_os("NSISCONFDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| self.pp.nsis_dir.clone());
        if let Some(dir) = sys_dir {
            let conf = resolve_path_ci_fallback(&dir.join("nsisconf.nsh"));
            if conf.is_file() {
                let canon = fs::canonicalize(&conf).unwrap_or_else(|_| conf.clone());
                self.include_file_path(&conf, CharsetSpec::Auto)?;
                loaded = Some(canon);
            }
        }

        // 2. Per-user config: `%APPDATA%\nsisconf.nsh` on Windows, `$HOME/.nsisconf.nsh` on Unix
        #[cfg(windows)]
        let user_conf = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("nsisconf.nsh"));
        #[cfg(not(windows))]
        let user_conf = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join(".nsisconf.nsh"));

        if let Some(conf) = user_conf {
            if conf.is_file() {
                let canon = fs::canonicalize(&conf).unwrap_or_else(|_| conf.clone());
                if loaded.as_ref() != Some(&canon) {
                    self.include_file_path(&conf, CharsetSpec::Auto)?;
                }
            }
        }

        Ok(())
    }

    pub(super) fn include_file_path(&mut self, path: &Path, charset: CharsetSpec) -> Result<()> {
        let display_name = path.display().to_string();
        let span = SourceSpan::new(&display_name, 0);
        if self.pp.include_depth >= MAX_INCLUDE_DEPTH {
            return Err(NsiError::preproc(
                span,
                format!("!include: too many levels of includes ({MAX_INCLUDE_DEPTH} max)"),
            ));
        }
        self.pp.include_count += 1;
        if self.pp.include_count > MAX_INCLUDE_COUNT {
            return Err(NsiError::preproc(
                span,
                format!("!include: exceeded maximum total includes ({MAX_INCLUDE_COUNT})"),
            ));
        }

        let bytes = match self.pp.read_file_checked(path, &span, "!include") {
            Ok(b) => b,
            Err(CheckedReadError::NotFound) => {
                return Err(NsiError::Io {
                    path: path.to_path_buf(),
                    source: std::io::Error::new(std::io::ErrorKind::NotFound, "file not found"),
                });
            }
            Err(CheckedReadError::Io(err)) | Err(CheckedReadError::Policy(err)) => {
                return Err(err);
            }
        };
        let decoded = match decode_bytes_with_default(&bytes, charset, self.ir.config.unicode, &span)
        {
            Ok(text) => text,
            Err(mut err) => {
                err.enrich_span("", &self.pp.call_stack);
                return Err(err);
            }
        };

        self.pp.include_depth += 1;
        let saved = self.pp.push_file_predefines(path, true);

        let lines: Vec<String> = split_physical_lines(&decoded)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let res = self.process_line_stream(&lines, &display_name, false);

        self.pp.pop_file_predefines(saved);
        self.pp.include_depth -= 1;

        res
    }

    #[inline]
    pub(super) fn in_section_or_function(&self) -> bool {
        self.active_code.is_some()
    }

    #[inline]
    pub(super) fn in_uninstaller(&self) -> bool {
        self.uninstall_mode
    }

    pub(super) fn current_plugin_target(&self) -> PluginTarget {
        PluginTarget::new(self.ir.config.target_arch, self.ir.config.unicode)
    }

    pub(super) fn current_placement(&self) -> Placement {
        match &self.active_code {
            Some(ActiveCode::Section { .. }) => Placement::SEC,
            Some(ActiveCode::Function { .. }) => Placement::FUNC,
            None => {
                if self.active_page.is_some() {
                    Placement::PAGEEX
                } else {
                    Placement::GLOBAL
                }
            }
        }
    }

    pub(super) fn program_mut(&mut self, is_uninstall: bool) -> &mut ProgramIr {
        if is_uninstall {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        }
    }

    pub(super) fn cur_program_mut(&mut self) -> &mut ProgramIr {
        self.program_mut(self.uninstall_mode)
    }

    pub(super) fn emit_inst(&mut self, inst: IrInstruction, is_continuation: bool) {
        let span = self.current_span.clone();
        if let Some(ref mut code) = self.active_code {
            let stmts = match code {
                ActiveCode::Section { stmts, .. } | ActiveCode::Function { stmts, .. } => stmts,
            };
            stmts.push(CodeStmt::Inst {
                inst,
                is_continuation,
                span,
            });
        }
    }

    pub(super) fn emit_label(&mut self, label: String) {
        let span = self.current_span.clone();
        if let Some(ref mut code) = self.active_code {
            let stmts = match code {
                ActiveCode::Section { stmts, .. } | ActiveCode::Function { stmts, .. } => stmts,
            };
            stmts.push(CodeStmt::Label { name: label, span });
        }
    }

    pub(super) fn process_line_stream(
        &mut self,
        lines: &[String],
        source_name: &str,
        is_macro: bool,
    ) -> Result<()> {
        let saved_line = self.pp.defines.snapshot_line();
        let macro_prefix = if is_macro {
            saved_line.as_deref()
        } else {
            None
        };
        let mut cursor = 0usize;
        let mut result = Ok(());

        while cursor < lines.len() {
            let line_no = cursor + 1;
            let raw = lines[cursor].trim_end_matches(['\r', '\n', ' ', '\t']);
            cursor += 1;

            // Blank line inside macro body stored as `" "` in `handle_macro_def`
            if is_macro && raw.is_empty() && self.line_build.is_empty() {
                continue;
            }

            self.pp.defines.set_line_in_place(macro_prefix, line_no);
            let span = SourceSpan::new(source_name, line_no);
            let expanded = match self.pp.expand_line_checked(raw, &span) {
                Ok(exp) => exp,
                Err(mut err) => {
                    err.enrich_span(raw, &self.pp.call_stack);
                    result = Err(err);
                    break;
                }
            };

            let prev_span = self.current_span.replace(span.clone());
            let parse_res = self.do_parse(&expanded, lines, &mut cursor, &span);
            self.current_span = prev_span;
            if let Err(mut err) = parse_res {
                err.enrich_span(raw, &self.pp.call_stack);
                result = Err(err);
                break;
            }
        }

        self.pp.defines.restore_line(saved_line);
        result
    }

    fn do_parse(
        &mut self,
        expanded_line: &str,
        source_lines: &[String],
        cursor: &mut usize,
        span: &SourceSpan,
    ) -> Result<()> {
        let trimmed = expanded_line.trim_start_matches([' ', '\t']);

        let had_prev = !self.line_build.is_empty();
        if had_prev {
            if self.line_build.ends_with('\\') {
                self.line_build.pop();
            }
            if self.line_build_state.in_comment {
                let mut cur_lp = LineParser::new(self.inside_comment);
                let _ = cur_lp.parse(trimmed, false);
                if !cur_lp.in_comment() {
                    self.pp.emit_warning(
                        Some(6012),
                        "comment contains line-continuation character, following line will be ignored",
                        Some(span.clone()),
                    )?;
                }
            }
        } else if trimmed.ends_with('\\') {
            self.line_build_state.reset(self.inside_comment);
        }

        self.line_build.push_str(trimmed);

        if let Some(without_slash) = trimmed.strip_suffix('\\') {
            self.line_build_state.advance(without_slash);
            return Ok(());
        }

        self.line_build_state.reset(false);
        let full_line = std::mem::take(&mut self.line_build);
        let ignore_escaping = is_ignore_escaping_directive(&full_line, self.inside_comment);

        let mut parser = LineParser::new(self.inside_comment);
        let parse_res = parser.parse(&full_line, ignore_escaping);
        self.inside_comment = parser.in_comment_block();

        // Check ignored `!if` branch BEFORE raising lex errors, so ignored branches
        // with unexpanded symbols/quotes are skipped cleanly (matches `script.cpp:256-271`).
        if self.pp.is_ignoring() {
            let first_char = full_line.as_bytes().first().copied();
            let first_tok: String = if parse_res.is_ok() {
                parser.get_str(0).to_string()
            } else {
                full_line
                    .split(|c: char| c.is_ascii_whitespace())
                    .next()
                    .unwrap_or("")
                    .to_string()
            };
            if first_char != Some(b'!') || !is_pp_branch_token(&first_tok) {
                return Ok(());
            }
        }

        if let Err(err) = parse_res {
            let msg = match err {
                LineParseError::UnterminatedString => "unterminated string literal",
            };
            return Err(NsiError::lex(span.clone(), msg));
        }

        self.dispatch_parsed_line(&mut parser, &full_line, source_lines, cursor, span)
    }

    fn dispatch_parsed_line(
        &mut self,
        line: &mut LineParser,
        ppoline: &str,
        source_lines: &[String],
        cursor: &mut usize,
        span: &SourceSpan,
    ) -> Result<()> {
        let mut ppo_rest = ppoline;

        // Label peeling loop (`parse_again` in `script.cpp:284`)
        loop {
            if line.num_tokens() == 0 {
                return Ok(());
            }
            let tok0 = line.get_str(0).to_string();

            if let Some(spec) = lookup_token(&tok0) {
                if !self.pp.is_ignoring() || is_pp_branch_token(&tok0) {
                    // Placement checks are skipped in `/PPO` and `/SAFEPPO` (`tokens.cpp:432`).
                    if self.preprocess_only.is_none() {
                        let cur_place = self.current_placement();
                        if !spec.placement.allows(cur_place) {
                            return Err(NsiError::InvalidPlacement {
                                span: span.clone(),
                                message: spec.placement.mismatch_message(cur_place, &tok0),
                            });
                        }
                    }

                    let arg_count = line.num_tokens().saturating_sub(1);
                    if !spec.accepts_arg_count(arg_count) {
                        return Err(NsiError::WrongArgCount {
                            span: span.clone(),
                            command: tok0,
                            expected: spec.expected_args_desc(),
                            actual: arg_count,
                        });
                    }
                }

                // Handle `!else`, `!if*`, `!endif`
                if self.handle_pp_branch(spec.id, line, span)? {
                    return Ok(());
                }

                if self.pp.is_ignoring() {
                    return Ok(());
                }

                // `/PPO` and `/SAFEPPO` intercept (`script.cpp:458-467`)
                if let Some(mode) = self.preprocess_only {
                    let pptok = spec.id.is_preprocessor();
                    let both = matches!(
                        spec.id,
                        TokenId::PVerbose | TokenId::PWarning | TokenId::PEcho
                    );
                    let mut docmd = pptok;
                    if matches!(
                        spec.id,
                        TokenId::PFinalize | TokenId::PUninstFinalize | TokenId::PPackExeHeader
                    ) {
                        docmd = false;
                    }
                    if docmd && spec.id.is_unsafe_preprocessor() && mode == PreprocessMode::Safe {
                        docmd = false;
                    }
                    if !docmd || both {
                        self.ppo_output.push_str(ppo_rest);
                        self.ppo_output.push('\n');
                    }
                    if !docmd && !both {
                        return Ok(());
                    }
                }

                return self.execute_token(spec.id, line, source_lines, cursor, span);
            }

            // Label definition (`foo:` or `.global:`; upstream `script.cpp:292` also accepts
            // quoted labels such as `"installlib.notprotected_${INSTALLLIB_UNIQUE}:"` in `Library.nsh`).
            if let Some(label_name) = tok0.strip_suffix(':') {
                if label_name.is_empty()
                    || label_name.starts_with(['!', '$', '-', '+', ':', ' '])
                    || label_name.as_bytes()[0].is_ascii_digit()
                {
                    return Err(NsiError::InvalidArg {
                        span: span.clone(),
                        command: tok0,
                        message: "labels cannot begin with !, $, -, +, :, space, or 0-9".into(),
                    });
                }
                if self.preprocess_only.is_some() {
                    if !self.pp.is_ignoring() {
                        self.ppo_output.push_str(&tok0);
                        self.ppo_output.push('\n');
                    }
                    if let Some(after) = ppo_rest.trim_start().strip_prefix(&tok0) {
                        ppo_rest = after.trim_start();
                    }
                } else {
                    if self.active_code.is_none() {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: format!(
                                "label '{tok0}' not valid outside Section or Function"
                            ),
                        });
                    }
                    if !self.pp.is_ignoring() {
                        self.declare_label(label_name, span)?;
                    }
                }
                line.eat_token();
                continue;
            }

            // Plugin command (`Plugin::Func ...`)
            if PluginRegistry::is_plugin_call_syntax(&tok0) {
                if self.preprocess_only.is_some() {
                    if !self.pp.is_ignoring() {
                        self.ppo_output.push_str(ppo_rest);
                        self.ppo_output.push('\n');
                    }
                    return Ok(());
                }
                let cur_place = self.current_placement();
                if !Placement::CODE.allows(cur_place) {
                    return Err(NsiError::InvalidPlacement {
                        span: span.clone(),
                        message: Placement::CODE.mismatch_message(cur_place, &tok0),
                    });
                }
                return self.handle_plugin_command(&tok0, line, span);
            }

            return Err(NsiError::InvalidCommand {
                span: span.clone(),
                command: tok0,
            });
        }
    }

    fn declare_label(&mut self, label_name: &str, span: &SourceSpan) -> Result<()> {
        if label_name.starts_with('.') {
            let is_uninst = self.uninstall_mode;
            let globals = if is_uninst {
                &mut self.global_labels_uninst
            } else {
                &mut self.global_labels_inst
            };
            if !globals.insert(AsciiCi::new(label_name)) {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    label_name,
                    format!("global label \"{label_name}\" already declared"),
                ));
            }
        } else if let Some(ref mut code) = self.active_code {
            let (kind, locals) = match code {
                ActiveCode::Section { local_labels, .. } => ("section", local_labels),
                ActiveCode::Function { local_labels, .. } => ("function", local_labels),
            };
            if locals.contains(&AsciiCiRef(label_name)) {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    label_name,
                    format!("label \"{label_name}\" already declared in {kind}"),
                ));
            }
            locals.insert(AsciiCi::new(label_name));
        }
        self.emit_label(label_name.to_string());
        Ok(())
    }

    fn execute_token(
        &mut self,
        id: TokenId,
        line: &mut LineParser,
        source_lines: &[String],
        cursor: &mut usize,
        span: &SourceSpan,
    ) -> Result<()> {
        match id {
            // Preprocessor directives
            TokenId::PDefine => self.pp.handle_define(line, span),
            TokenId::PUndef => self.pp.handle_undef(line, span),
            TokenId::PEcho => {
                self.pp.echo_messages.push(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::PWarning => {
                let msg = line.get_str(1).to_string();
                self.pp.emit_warning(Some(6000), msg, Some(span.clone()))
            }
            TokenId::PError => {
                let msg = line.get_str(1);
                let text = if msg.is_empty() {
                    "!error encountered".to_string()
                } else {
                    msg.to_string()
                };
                Err(NsiError::preproc(span.clone(), text))
            }
            TokenId::PAssert => {
                let n = line.num_tokens();
                let msg = line.get_str(n - 1).to_string();
                let is_true = self.pp.eval_if_line(line, 1, n - 1, false, span)?;
                if !is_true {
                    let detail = if msg.is_empty() {
                        line.tokens()[1..n - 1].join(" ")
                    } else {
                        msg
                    };
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!assert failed: {detail}"),
                    ));
                }
                Ok(())
            }
            TokenId::PVerbose => self.pp.handle_verbose(line, span),
            TokenId::PPragma => self.pp.handle_pragma(line, span),
            TokenId::PAddIncludeDir => {
                self.pp.handle_addincludedir(line.get_str(1));
                Ok(())
            }
            TokenId::PAddPluginDir => self.handle_addplugindir(line, span),
            TokenId::PCd => self.pp.handle_cd(line.get_str(1), span),
            TokenId::PInclude => self.handle_include(line, span),
            TokenId::PMacro => self.handle_macro_def(line, source_lines, cursor, span),
            TokenId::PMacroEnd => Err(NsiError::Macro {
                span: span.clone(),
                message: "!macroend without matching !macro".into(),
            }),
            TokenId::PMacroUndef => {
                let name = line.get_str(1);
                if !self.pp.remove_macro(name) {
                    return Err(NsiError::Macro {
                        span: span.clone(),
                        message: format!("!macroundef: \"{name}\" does not exist"),
                    });
                }
                Ok(())
            }
            TokenId::PInsertMacro => self.handle_insert_macro(line, span),
            TokenId::PTempFile => self.pp.handle_tempfile(line.get_str(1), span),
            TokenId::PDelFile => self.pp.handle_delfile(line, span),
            TokenId::PAppendFile => self.pp.handle_appendfile(line, span),
            TokenId::PAppendMemFile => self.pp.handle_appendmemfile(line, span),
            TokenId::PGetDllVersion => self.pp.handle_getdllversion(line, span),
            TokenId::PGetTlbVersion => self.pp.handle_gettlbversion(line, span),
            TokenId::PSearchParse => self.pp.handle_searchparse(line, span),
            TokenId::PSearchReplace => self.pp.handle_searchreplace(line, span),
            TokenId::PSystemExec => self.pp.handle_execute(true, false, line, span),
            TokenId::PExecute => self.pp.handle_execute(false, false, line, span),
            TokenId::PMakeNsis => self.pp.handle_execute(false, true, line, span),
            TokenId::PPackExeHeader => {
                self.pp
                    .handle_packhdr(line.get_str(1), line.get_str(2), span)
            }
            TokenId::PFinalize => self.pp.handle_finalize(false, line, span),
            TokenId::PUninstFinalize => self.pp.handle_finalize(true, line, span),
            TokenId::PIf
            | TokenId::PIfDef
            | TokenId::PIfNDef
            | TokenId::PIfMacroDef
            | TokenId::PIfMacroNDef
            | TokenId::PElse
            | TokenId::PEndIf => Ok(()),

            // Localization
            TokenId::LoadNlf => self.handle_load_nlf(line, span),
            TokenId::LangString => self.handle_lang_string(line, span),
            TokenId::LangStringUp => Err(NsiError::InvalidCommand {
                span: span.clone(),
                command: "LangStringUP (obsolete, use LangString)".into(),
            }),
            TokenId::LicenseLangString => self.handle_license_lang_string(line, span),
            TokenId::UninstExeName => Err(NsiError::InvalidCommand {
                span: span.clone(),
                command: "UninstallExeName (obsolete, use WriteUninstaller)".into(),
            }),

            // Pages, Sections, Functions
            TokenId::Page => self.handle_page(false, line, span),
            TokenId::UninstPage => self.handle_page(true, line, span),
            TokenId::PageEx => self.handle_page_ex(line, span),
            TokenId::PageExEnd => self.handle_page_ex_end(span),
            TokenId::PageCallbacks => self.handle_page_callbacks(line, span),
            TokenId::Section => self.handle_section(line, span),
            TokenId::SectionEnd => self.handle_section_end(span),
            TokenId::SectionIn => self.handle_section_in(false, line, span),
            TokenId::SectionInstType => self.handle_section_in(true, line, span),
            TokenId::AddSize => self.handle_add_size(line, span),
            TokenId::SectionGroup | TokenId::SubSection => self.handle_section_group(line, span),
            TokenId::SectionGroupEnd | TokenId::SubSectionEnd => {
                self.handle_section_group_end(span)
            }
            TokenId::Function => self.handle_function(line, span),
            TokenId::FunctionEnd => self.handle_function_end(span),

            // Attributes & global/page config
            other if attributes::is_attribute_token(other) => {
                self.execute_attribute_token(other, line, span)
            }

            // Code instructions
            other => self.execute_instruction_token(other, line, span),
        }
    }

    fn eof_span(&self) -> SourceSpan {
        SourceSpan::new(
            self.pp
                .defines
                .get("__FILE__")
                .unwrap_or("<eof>")
                .to_string(),
            0,
        )
    }

    fn finish_preprocess(self) -> Result<String> {
        let eof_span = self.eof_span();
        if !self.line_build.is_empty() {
            return Err(NsiError::UnclosedBlock {
                span: eof_span,
                message: "trailing line-continuation '\\' at end of script".into(),
            });
        }
        if !self.pp.if_stack.is_empty() {
            return Err(NsiError::UnclosedBlock {
                span: eof_span,
                message: format!("{} unclosed !if block(s) at EOF", self.pp.if_stack.len()),
            });
        }
        Ok(self.ppo_output)
    }

    fn finish(&mut self, options: &FrontendOptions) -> Result<CompileResult> {
        let eof_span = self.eof_span();

        if !self.line_build.is_empty() {
            return Err(NsiError::UnclosedBlock {
                span: eof_span,
                message: "trailing line-continuation '\\' at end of script".into(),
            });
        }
        if !self.pp.if_stack.is_empty() {
            return Err(NsiError::UnclosedBlock {
                span: eof_span,
                message: format!("{} unclosed !if block(s) at EOF", self.pp.if_stack.len()),
            });
        }
        if let Some(ref code) = self.active_code {
            let (open_span, msg) = match code {
                ActiveCode::Section {
                    section, open_span, ..
                } => (
                    open_span.clone(),
                    format!("unclosed Section '{}' (missing SectionEnd)", section.name),
                ),
                ActiveCode::Function {
                    function,
                    open_span,
                    ..
                } => (
                    open_span.clone(),
                    format!(
                        "unclosed Function '{}' (missing FunctionEnd)",
                        function.name
                    ),
                ),
            };
            return Err(NsiError::UnclosedBlock {
                span: open_span,
                message: msg,
            });
        }
        if let Some(ref ap) = self.active_page {
            return Err(NsiError::UnclosedBlock {
                span: ap.open_span.clone(),
                message: "unclosed PageEx block (missing PageExEnd)".into(),
            });
        }
        if self.sectiongroup_open_cnt > 0 {
            let open_span = self
                .sectiongroup_spans
                .last()
                .cloned()
                .unwrap_or(eof_span);
            return Err(NsiError::UnclosedBlock {
                span: open_span,
                message: format!(
                    "{} unclosed SectionGroup(s) (missing SectionGroupEnd)",
                    self.sectiongroup_open_cnt
                ),
            });
        }

        // H11: Validate `WriteUninstaller` vs uninstall sections parity (`build.cpp:2530-2550`)
        let uninst_real_sections = self.ir.uninstall.as_ref().map_or(0, |u| {
            u.sections
                .iter()
                .filter(|s| !s.is_group_start() && !s.is_group_end())
                .count()
        });
        if self.write_uninstaller_count > 0 && uninst_real_sections == 0 {
            return Err(NsiError::InvalidPlacement {
                span: eof_span,
                message: "WriteUninstaller specified, but no Uninstall section found".into(),
            });
        }
        if self.write_uninstaller_count == 0 && uninst_real_sections > 0 {
            self.pp.emit_warning(
                Some(6022),
                "Uninstall section(s) found, but WriteUninstaller never used - no uninstaller will be created",
                Some(eof_span),
            )?;
        }

        // Emit `[un.]Initialize_____Plugins` functions if plugins or InitPluginsDir were used
        if self.plugin_used {
            let func = jumps::build_plugins_initializer_function(false);
            if self.ir.install.get_function(&func.name).is_some() {
                return Err(NsiError::invalid_arg(
                    self.eof_span(),
                    func.name.clone(),
                    format!(
                        "reserved function name \"{}\" conflicts with compiler-generated plugin initializer",
                        func.name
                    ),
                ));
            }
            self.ir.install.functions.insert(func.name.clone(), func);
        }
        if self.uninst_plugin_used {
            let func = jumps::build_plugins_initializer_function(true);
            let uninst = self.ir.uninstall.get_or_insert_with(ProgramIr::new);
            if uninst.get_function(&func.name).is_some() {
                return Err(NsiError::invalid_arg(
                    self.eof_span(),
                    func.name.clone(),
                    format!(
                        "reserved function name \"{}\" conflicts with compiler-generated plugin initializer",
                        func.name
                    ),
                ));
            }
            uninst.functions.insert(func.name.clone(), func);
        }

        // Synthesize default English language table if no `LoadLanguageFile` was executed
        if self.ir.languages.language_count() == 0 {
            let _ = self.ir.languages.add_language(LanguageSpec::default_english());
        }

        if let Some(ref out_override) = options.out_file_override {
            self.ir.config.out_file = out_override.clone();
        }

        if options.validate {
            self.ir.validate().map_err(NsiError::Ir)?;
        }

        Ok(CompileResult {
            ir: std::mem::take(&mut self.ir),
            warnings: std::mem::take(&mut self.pp.warnings),
            echo_messages: std::mem::take(&mut self.pp.echo_messages),
            pack_hdr: self.pp.pack_hdr.take(),
            finalize_cmds: std::mem::take(&mut self.pp.finalize_cmds),
            uninst_finalize_cmds: std::mem::take(&mut self.pp.uninst_finalize_cmds),
        })
    }
}

/// Detect whether the first non-comment command token on `line` is `!define` or `!insertmacro`,
/// respecting leading `/* ... */` block comments and token boundaries.
fn is_ignore_escaping_directive(line: &str, mut in_comment: bool) -> bool {
    let mut s = line;
    loop {
        if in_comment {
            if let Some(end) = s.find("*/") {
                s = &s[end + 2..];
                in_comment = false;
                continue;
            }
            return false;
        }
        s = s.trim_start_matches([' ', '\t']);
        if let Some(after) = s.strip_prefix("/*") {
            in_comment = true;
            s = after;
            continue;
        }
        break;
    }
    let tok_end = s
        .find(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n' | ';' | '#'))
        .unwrap_or(s.len());
    let first = &s[..tok_end];
    first.eq_ignore_ascii_case("!define") || first.eq_ignore_ascii_case("!insertmacro")
}
