//! Full NSIS v3.12 script parser and `crate::ir::InstallerIr` compiler.
//!
//! Coordinates `lexer`, `preproc`, and `plugins` to lower `.nsi` / `.nsh` scripts into
//! a validated, frontend-agnostic [`crate::ir::InstallerIr`].

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::compress::CompressionMethod;
use crate::format::exec_flags::ExecFlagId;
use crate::format::header::{CH_FLAGS_PROGRESS_COLORED, NSIS_MAX_INST_TYPES};
use crate::format::opcode::{CS_II_MAX, LASIM_IMAGE, LASIM_LR};
use crate::format::page::{
    PF_DIR_NO_BTN_DISABLE, PF_LICENSE_FORCE_SELECTION, PF_LICENSE_NO_FORCE_SELECTION, PF_PAGE_EX,
};
use crate::format::section::{SF_BOLD, SF_EXPAND, SF_RO, SF_SECGRP, SF_SELECTED};
use crate::format::ui::{
    BgFont, BS_NULL, BS_SOLID, CC_BK, CC_BKB, CC_BK_SYS, CC_TEXT, CC_TEXT_SYS, COLOR_BTNFACE,
    FW_NORMAL, OPAQUE, TRANSPARENT,
};
use crate::ir::{
    colorref_rgb, BgGradientSpec, BrandingImageSpec, BrandingTrimMode, BuiltinVar, CallTarget,
    ComponentTextSpec, CompressMode, CrcCheckMode, CtlColorsIr, DatablockAsset, DatablockRef,
    DelRegAction, DetailsPrintMode, DirTextSpec, DirVerifyMode, DllCallMode, FileAttributes,
    FileErrorText, FileOpenMode, FileSeekOrigin, FileTimestamp, FlagValue, FontSpec,
    FrontendOptions, FunctionIr, FunctionRef, GetOsInfoOp, ImageControlTarget, ImageId, ImageType,
    IniWriteAction, InstTypeSetMode, InstallColorsSpec, InstallDirRegKey, InstallerIr, IntCmpWidth,
    IntFmtMode, IntOpKind, IrInstruction, IrStmt, JumpTarget, LicenseBgColor, LicenseData,
    LicenseForceSelection, LicenseTextSpec, ManifestCustomAppend, MessageBoxFlags,
    MessageBoxReturn, MiscButtonText, OverwriteMode, PageIr, PageKind, PluginSpec, ProgramIr,
    PushPopOp, RegBinaryData, RegRoot, RegView, RegWriteValue, ResourcePatch, ResourcePatchData,
    ResourcePatchId, SectionIr, SectionRef, SectionSetMode, SendMessageParam, ShellVarContext,
    ShowDetailsMode, ShowWindowCmd, ShowWindowState, SilentInstallMode, SilentUninstallMode,
    SpaceTexts, StringExpr, SupportedOsSpec, TargetArch, UiDialogOverride, UiDialogTarget,
    UninstallTextSpec, VarRef, VarScope, VersionInfoSpec, VersionKeyEntry, WinVerField,
};
use crate::lang::{LanguageCatalog, LanguageSpec, NlfFileSource, NlfStringId, NSIS_DEFAULT_LANG};
use crate::pe::{
    BrandingPosition, DialogTemplate, DpiAware, ExecutionLevel, LongPathAware, ResourceEditor,
    SupportedOs, ANY_LANG_ID, DEFAULT_VERSION_CODEPAGE, IDD_DIR, IDD_INST, IDD_INSTFILES,
    IDD_LICENSE, IDD_LICENSE_FSCB, IDD_LICENSE_FSRB, IDD_SELCOM, IDD_UNINST, IDD_VERIFY,
    RT_ACCELERATOR, RT_BITMAP, RT_CURSOR, RT_DIALOG, RT_FONT, RT_FONTDIR, RT_GROUP_CURSOR,
    RT_GROUP_ICON, RT_HTML, RT_ICON, RT_MANIFEST, RT_MENU, RT_MESSAGETABLE, RT_RCDATA, RT_STRING,
    RT_VERSION,
};
use walkdir::WalkDir;

use crate::nsi::error::{NsiError, NsiWarning, Result, SourceSpan};
use crate::nsi::lexer::{
    decode_bytes, parse_hex_bytes, parse_int, parse_intx, parse_nsis_color, split_physical_lines,
    CharsetSpec, LineParseError, LineParser,
};
use crate::nsi::plugins::{PluginRegistry, PluginTarget};
use crate::nsi::preproc::{
    normalize_slashes, read_pe_version_info, wildcard_match_ci, MacroDef, PackHdrSpec,
    PostBuildCmd, PreprocState, ScopePredefine, MAX_INCLUDE_DEPTH, MAX_MACRO_DEPTH,
};
use crate::nsi::tokens::{is_pp_branch_token, lookup_token, Placement, TokenId};

/// Detailed compilation output returned by [`crate::nsi::NsiFrontend::compile_file_detailed`]
/// and [`crate::nsi::NsiFrontend::compile_str_detailed`].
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

#[derive(Debug, Clone)]
enum CodeStmt {
    Label(String),
    Inst {
        inst: IrInstruction,
        is_continuation: bool,
    },
}

#[derive(Debug)]
enum ActiveCode {
    Section {
        is_uninstall: bool,
        section: SectionIr,
        stmts: Vec<CodeStmt>,
    },
    Function {
        is_uninstall: bool,
        function: FunctionIr,
        stmts: Vec<CodeStmt>,
    },
}

#[derive(Debug)]
struct ActivePage {
    is_uninstall: bool,
    page: PageIr,
}

/// Stateful per-compilation NSI compiler. Contains no global mutable state.
pub struct NsiCompiler {
    ir: InstallerIr,
    pp: PreprocState,
    plugins: PluginRegistry,
    active_code: Option<ActiveCode>,
    active_page: Option<ActivePage>,
    uninstall_mode: bool,
    sectiongroup_open_cnt: usize,
    sectiongroup_uninstall: bool,
    inside_comment: bool,
    line_build: String,
    compressor_final: bool,
    plugin_unload_alwaysoff: bool,
    plugin_used: bool,
    uninst_plugin_used: bool,
    next_rel_label_id: usize,
    current_file_stack: Vec<PathBuf>,
    branding_image_found: bool,
}

impl NsiCompiler {
    /// Create a new `NsiCompiler` configured for `cwd`, optional `nsis_dir`, and `options`.
    pub fn new(cwd: PathBuf, nsis_dir: Option<PathBuf>, options: &FrontendOptions) -> Self {
        // Start with an empty catalog so explicit `LoadLanguageFile "...English.nlf"` never
        // collides with a pre-inserted default English table; synthesize English at finalize if empty.
        let ir = InstallerIr {
            languages: LanguageCatalog::new(),
            ..InstallerIr::default()
        };

        let arch = ir.config.target_arch;
        let unicode = ir.config.unicode;

        let mut pp = PreprocState::new(cwd, nsis_dir.clone(), arch, unicode);
        for inc_dir in &options.include_dirs {
            pp.include_dirs.push(inc_dir.clone());
        }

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
            inside_comment: false,
            line_build: String::new(),
            compressor_final: false,
            plugin_unload_alwaysoff: false,
            plugin_used: false,
            uninst_plugin_used: false,
            next_rel_label_id: 0,
            current_file_stack: Vec::new(),
            branding_image_found: false,
        }
    }

    /// Compile an `.nsi` script from disk.
    pub fn compile_file(
        source: &Path,
        nsis_dir: Option<PathBuf>,
        no_config: bool,
        options: &FrontendOptions,
    ) -> Result<CompileResult> {
        let abs_source = fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
        let default_cwd = abs_source
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let cwd = options.base_dir.clone().unwrap_or(default_cwd);

        let mut compiler = Self::new(cwd, nsis_dir, options);
        if !no_config && !options_has_noconfig(options) {
            compiler.load_nsisconf()?;
        }
        compiler.include_file_path(&abs_source, CharsetSpec::Auto)?;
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
        let cwd = options
            .base_dir
            .clone()
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));

        let mut compiler = Self::new(cwd, nsis_dir, options);
        if !no_config && !options_has_noconfig(options) {
            compiler.load_nsisconf()?;
        }

        let vpath = PathBuf::from(virtual_name);
        let saved = compiler.pp.push_file_predefines(&vpath, false);
        compiler.current_file_stack.push(vpath);
        let lines: Vec<String> = split_physical_lines(content)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let res = compiler.process_line_stream(&lines, virtual_name, false);
        compiler.current_file_stack.pop();
        compiler.pp.pop_file_predefines(saved);
        res?;

        compiler.finish(options)
    }

    fn load_nsisconf(&mut self) -> Result<()> {
        let Some(ref nsis_dir) = self.pp.nsis_dir.clone() else {
            return Ok(());
        };
        let conf = nsis_dir.join("nsisconf.nsh");
        if conf.is_file() {
            self.include_file_path(&conf, CharsetSpec::Auto)?;
        }
        Ok(())
    }

    fn include_file_path(&mut self, path: &Path, charset: CharsetSpec) -> Result<()> {
        if self.pp.include_depth >= MAX_INCLUDE_DEPTH {
            return Err(NsiError::preproc(
                SourceSpan::new(path.display().to_string(), 0),
                format!("!include: too many levels of includes ({MAX_INCLUDE_DEPTH} max)"),
            ));
        }

        let bytes = fs::read(path).map_err(|source| NsiError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let display_name = path.display().to_string();
        let span = SourceSpan::new(&display_name, 0);
        let decoded = decode_bytes(&bytes, charset, &span)?;

        self.pp.include_depth += 1;
        let saved = self.pp.push_file_predefines(path, true);
        self.current_file_stack.push(path.to_path_buf());

        let lines: Vec<String> = split_physical_lines(&decoded)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let res = self.process_line_stream(&lines, &display_name, false);

        self.current_file_stack.pop();
        self.pp.pop_file_predefines(saved);
        self.pp.include_depth -= 1;

        res
    }

    fn current_file_dir(&self) -> Option<PathBuf> {
        self.current_file_stack
            .last()
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
    }

    fn current_plugin_target(&self) -> PluginTarget {
        PluginTarget::new(self.ir.config.target_arch, self.ir.config.unicode)
    }

    fn current_placement(&self) -> Placement {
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

    fn cur_program_mut(&mut self) -> &mut ProgramIr {
        if self.uninstall_mode {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        }
    }

    fn emit_inst(&mut self, inst: IrInstruction, is_continuation: bool) {
        if let Some(ref mut code) = self.active_code {
            let stmts = match code {
                ActiveCode::Section { stmts, .. } | ActiveCode::Function { stmts, .. } => stmts,
            };
            stmts.push(CodeStmt::Inst {
                inst,
                is_continuation,
            });
        }
    }

    fn emit_label(&mut self, label: String) {
        if let Some(ref mut code) = self.active_code {
            let stmts = match code {
                ActiveCode::Section { stmts, .. } | ActiveCode::Function { stmts, .. } => stmts,
            };
            stmts.push(CodeStmt::Label(label));
        }
    }

    fn process_line_stream(
        &mut self,
        lines: &[String],
        source_name: &str,
        is_macro: bool,
    ) -> Result<()> {
        let mut cursor = 0usize;
        while cursor < lines.len() {
            let line_no = cursor + 1;
            let raw = lines[cursor].trim_end_matches(['\r', '\n', ' ', '\t']);
            cursor += 1;

            // Blank line inside macro body stored as `" "` in `pp_macro`
            if is_macro && raw.is_empty() {
                continue;
            }

            let saved_line = self.pp.push_line_predefine(line_no, is_macro);
            let expanded = self.pp.expand_line(raw);
            let span = SourceSpan::new(source_name, line_no);

            let res = self.do_parse(&expanded, lines, &mut cursor, &span);
            self.pp.pop_line_predefine(saved_line);
            res?;
        }
        Ok(())
    }

    fn do_parse(
        &mut self,
        expanded_line: &str,
        source_lines: &[String],
        cursor: &mut usize,
        span: &SourceSpan,
    ) -> Result<()> {
        let trimmed = expanded_line.trim_start_matches([' ', '\t']);

        if !self.line_build.is_empty() {
            // Strip trailing `\` from previous line
            if self.line_build.ends_with('\\') {
                self.line_build.pop();
            }
            // Warn if a comment line had a line-continuation character
            let mut prev_lp = LineParser::new(self.inside_comment);
            let _ = prev_lp.parse(&self.line_build, false);
            let mut cur_lp = LineParser::new(self.inside_comment);
            let _ = cur_lp.parse(trimmed, false);
            if prev_lp.in_comment() && !cur_lp.in_comment() {
                self.pp.emit_warning(
                    Some(6012),
                    "comment contains line-continuation character, following line will be ignored",
                    Some(span.clone()),
                )?;
            }
        }

        self.line_build.push_str(trimmed);

        // Wait for continuation lines if ending in `\`
        if trimmed.ends_with('\\') {
            return Ok(());
        }

        let full_line = std::mem::take(&mut self.line_build);
        let ignore_escaping = starts_with_ignore_ascii_case(&full_line, "!define")
            || starts_with_ignore_ascii_case(&full_line, "!insertmacro");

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

        self.dispatch_parsed_line(&mut parser, source_lines, cursor, span)
    }

    fn dispatch_parsed_line(
        &mut self,
        line: &mut LineParser,
        source_lines: &[String],
        cursor: &mut usize,
        span: &SourceSpan,
    ) -> Result<()> {
        // Label peeling loop (`parse_again` in `script.cpp:284`)
        loop {
            if line.num_tokens() == 0 {
                return Ok(());
            }
            let tok0 = line.get_str(0).to_string();

            if let Some(spec) = lookup_token(&tok0) {
                // Preprocessor conditional directives run before placement checks in ignored blocks
                if !self.pp.is_ignoring() || is_pp_branch_token(&tok0) {
                    let cur_place = self.current_placement();
                    if !spec.placement.allows(cur_place) {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: spec.placement.mismatch_message(cur_place, &tok0),
                        });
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

                return self.execute_token(spec.id, line, source_lines, cursor, span);
            }

            // Label definition (`foo:` or `.global:`)
            if let Some(label_name) = tok0.strip_suffix(':') {
                if label_name.is_empty()
                    || label_name.starts_with(['!', '$', '-', '+'])
                    || label_name.as_bytes()[0].is_ascii_digit()
                {
                    return Err(NsiError::InvalidArg {
                        span: span.clone(),
                        command: tok0,
                        message: "labels cannot begin with !, $, -, +, or 0-9".into(),
                    });
                }
                if self.active_code.is_none() {
                    return Err(NsiError::InvalidPlacement {
                        span: span.clone(),
                        message: format!("label '{tok0}' not valid outside Section or Function"),
                    });
                }
                if !self.pp.is_ignoring() {
                    self.emit_label(label_name.to_string());
                }
                line.eat_token();
                continue;
            }

            // Plugin command (`Plugin::Func ...`)
            if PluginRegistry::is_plugin_call_syntax(&tok0) {
                let cur_place = self.current_placement();
                if !Placement::CODE.allows(cur_place) {
                    return Err(NsiError::InvalidPlacement {
                        span: span.clone(),
                        message: Placement::CODE.mismatch_message(cur_place, &tok0),
                    });
                }
                let target = self.current_plugin_target();
                if let Some(info) = self.plugins.resolve_command(target, &tok0) {
                    return self.handle_plugin_command(&info, line, span);
                }
                let is_known = self.plugins.is_known_plugin(target, &tok0);
                let kind = if is_known { "Plugin function" } else { "Plugin" };
                return Err(NsiError::Plugin {
                    span: span.clone(),
                    message: format!("{kind} not found, cannot call {tok0}"),
                });
            }

            return Err(NsiError::InvalidCommand {
                span: span.clone(),
                command: tok0,
            });
        }
    }

    /// Handle `!else`, `!if`, `!ifdef`, `!ifndef`, `!ifmacrodef`, `!ifmacrondef`, `!endif`.
    /// Returns `Ok(true)` if handled.
    fn handle_pp_branch(
        &mut self,
        mut id: TokenId,
        line: &mut LineParser,
        span: &SourceSpan,
    ) -> Result<bool> {
        let mut from_else = false;

        if id == TokenId::PElse {
            if self
                .pp
                .if_stack
                .last()
                .is_some_and(|b| b.inherited_ignore)
            {
                return Ok(true);
            }
            let Some(block) = self.pp.if_stack.last_mut() else {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!else: no if block open",
                ));
            };
            if block.else_used {
                return Err(NsiError::preproc(
                    span.clone(),
                    "!else: else already used in current if block",
                ));
            }
            if block.has_execed {
                block.ignore = true;
                return Ok(true);
            }
            if line.num_tokens() == 1 {
                block.ignore = !block.ignore;
                block.has_execed = true;
                block.else_used = true;
                return Ok(true);
            }
            line.eat_token();
            let sub = line.get_str(0);
            if line.num_tokens() <= 1 {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!else {sub}: missing condition"),
                ));
            }
            id = match sub.to_ascii_lowercase().as_str() {
                "if" => TokenId::PIf,
                "ifdef" => TokenId::PIfDef,
                "ifndef" => TokenId::PIfNDef,
                "ifmacrodef" => TokenId::PIfMacroDef,
                "ifmacrondef" => TokenId::PIfMacroNDef,
                _ => {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!else: invalid keyword '{sub}'"),
                    ));
                }
            };
            from_else = true;
        }

        match id {
            TokenId::PIf
            | TokenId::PIfDef
            | TokenId::PIfNDef
            | TokenId::PIfMacroDef
            | TokenId::PIfMacroNDef => {
                if !from_else {
                    self.pp.start_ifblock();
                }
                if self
                    .pp
                    .if_stack
                    .last()
                    .is_some_and(|b| b.inherited_ignore)
                {
                    return Ok(true);
                }

                let args: Vec<String> = line.tokens()[1..].to_vec();
                let is_true = match id {
                    TokenId::PIf => self.pp.eval_if_expr(&args, true, span)?,
                    TokenId::PIfDef => self.pp.eval_ifdef_chain(&args, false, false, span)?,
                    TokenId::PIfNDef => self.pp.eval_ifdef_chain(&args, false, true, span)?,
                    TokenId::PIfMacroDef => self.pp.eval_ifdef_chain(&args, true, false, span)?,
                    TokenId::PIfMacroNDef => self.pp.eval_ifdef_chain(&args, true, true, span)?,
                    _ => unreachable!(),
                };

                if let Some(block) = self.pp.if_stack.last_mut() {
                    if is_true {
                        block.has_execed = true;
                        block.ignore = false;
                    } else {
                        block.ignore = true;
                    }
                }
                Ok(true)
            }
            TokenId::PEndIf => {
                if !self.pp.end_ifblock() {
                    return Err(NsiError::preproc(
                        span.clone(),
                        "!endif: no if block open",
                    ));
                }
                Ok(true)
            }
            _ => Ok(false),
        }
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
            // ================================================================
            // Preprocessor directives
            // ================================================================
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
                let expr_args: Vec<String> = line.tokens()[1..n - 1].to_vec();
                let is_true = self.pp.eval_if_expr(&expr_args, false, span)?;
                if !is_true {
                    let detail = if msg.is_empty() {
                        expr_args.join(" ")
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
                if self.pp.macros.shift_remove(&name.to_ascii_lowercase()).is_none() {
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
                self.pp.handle_packhdr(line.get_str(1), line.get_str(2));
                Ok(())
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

            // ================================================================
            // Target / Architecture / Unicode
            // ================================================================
            TokenId::Target => {
                let raw = line.get_str(1);
                let target = PluginTarget::parse_nsis(raw).ok_or_else(|| {
                    NsiError::invalid_arg(span.clone(), "Target", format!("unknown target '{raw}'"))
                })?;
                self.ir.config.target_arch = target.arch;
                self.ir.config.unicode = target.unicode;
                self.pp.update_target_defines(target.arch, target.unicode);
                Ok(())
            }
            TokenId::TargetCpu => {
                let raw = line.get_str(1);
                let arch = match raw.to_ascii_lowercase().as_str() {
                    "x86" => TargetArch::X86,
                    "amd64" | "x64" => {
                        self.ir.config.unicode = true;
                        TargetArch::X64
                    }
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "CPU",
                            format!("expected 'x86' or 'amd64', got '{raw}'"),
                        ));
                    }
                };
                self.ir.config.target_arch = arch;
                self.pp.update_target_defines(arch, self.ir.config.unicode);
                Ok(())
            }
            TokenId::TargetUnicode => {
                let b = parse_bool_token(line, 1, span, "Unicode")?;
                if !b && self.ir.config.target_arch == TargetArch::X64 {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Unicode",
                        "ANSI mode is not supported on 64-bit targets",
                    ));
                }
                self.ir.config.unicode = b;
                self.pp.update_target_defines(self.ir.config.target_arch, b);
                Ok(())
            }

            // ================================================================
            // Installer Attributes & UI Configuration
            // ================================================================
            TokenId::Name => {
                let name = line.get_str(1).to_string();
                let name_da = if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                    Some(line.get_str(2).to_string())
                } else {
                    None
                };
                self.ir.config.name = name.clone();
                self.ir.config.name_da = name_da.clone();
                self.ir.languages.set_app_name(name, name_da);
                Ok(())
            }
            TokenId::Caption => {
                let text = line.get_str(1).to_string();
                if let Some(ref mut ap) = self.active_page {
                    ap.page.caption = Some(text);
                } else {
                    self.ir.config.caption = Some(text.clone());
                    self.ir
                        .languages
                        .set_inner_string(NlfStringId::Caption, text);
                }
                Ok(())
            }
            TokenId::SubCaption => {
                let idx = line.get_int(1).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "SubCaption".into(),
                    value: line.get_str(1).to_string(),
                })?;
                if !(0..=4).contains(&idx) {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SubCaption",
                        format!("page index {idx} out of range 0..=4"),
                    ));
                }
                let text = line.get_str(2).to_string();
                self.ir.config.subcaptions[idx as usize] = Some(text.clone());
                let nlf_id = match idx {
                    0 => NlfStringId::SubCaptionLicense,
                    1 => NlfStringId::SubCaptionOptions,
                    2 => NlfStringId::SubCaptionDir,
                    3 => NlfStringId::SubCaptionInstFiles,
                    4 => NlfStringId::SubCaptionCompleted,
                    _ => unreachable!(),
                };
                self.ir.languages.set_inner_string(nlf_id, text);
                Ok(())
            }
            TokenId::OutFile => {
                let out = normalize_slashes(line.get_str(1));
                self.ir.config.out_file = PathBuf::from(out);
                Ok(())
            }
            TokenId::InstDir => {
                let dir = line.get_str(1).to_string();
                self.ir.config.install_dir = Some(dir);
                Ok(())
            }
            TokenId::InstallDirRegKey => {
                let root = RegRoot::parse_nsis(line.get_str(1)).ok_or_else(|| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "InstallDirRegKey",
                        format!("invalid registry root '{}'", line.get_str(1)),
                    )
                })?;
                self.ir.config.install_dir_reg_key = Some(InstallDirRegKey {
                    root,
                    subkey: line.get_str(2).to_string(),
                    value_name: line.get_str(3).to_string(),
                });
                Ok(())
            }
            TokenId::Icon => {
                let path = self.pp.resolve_path(line.get_str(1));
                if !path.is_file() {
                    return Err(NsiError::FileNotFound {
                        span: span.clone(),
                        path: line.get_str(1).to_string(),
                    });
                }
                self.ir.resources.icon = Some(path);
                Ok(())
            }
            TokenId::UninstIcon => {
                let path = self.pp.resolve_path(line.get_str(1));
                if !path.is_file() {
                    return Err(NsiError::FileNotFound {
                        span: span.clone(),
                        path: line.get_str(1).to_string(),
                    });
                }
                self.ir.resources.uninstall_icon = Some(path);
                Ok(())
            }
            TokenId::CheckBitmap => {
                let path = self.pp.resolve_path(line.get_str(1));
                if !path.is_file() {
                    return Err(NsiError::FileNotFound {
                        span: span.clone(),
                        path: line.get_str(1).to_string(),
                    });
                }
                self.ir.resources.check_bitmap = Some(path);
                Ok(())
            }
            TokenId::ChangeUi => self.handle_change_ui(line, span),
            TokenId::AddBrandingImage => self.handle_add_branding_image(line, span),
            TokenId::BrandingText => self.handle_branding_text(line, span),
            TokenId::BgGradient => self.handle_bg_gradient(line, span),
            TokenId::BgFont => self.handle_bg_font(line, span),
            TokenId::InstColors => self.handle_install_colors(line, span),
            TokenId::LicenseBkColor => self.handle_license_bk_color(line, span),
            TokenId::LicenseText => self.handle_license_text(line, span),
            TokenId::LicenseData => self.handle_license_data(line, span),
            TokenId::LicenseForceSelection => self.handle_license_force_selection(line, span),
            TokenId::CompText => self.handle_comp_text(line, span),
            TokenId::DirText => self.handle_dir_text(line, span),
            TokenId::DirShow => {
                self.pp.emit_warning(
                    None,
                    "DirShow is deprecated/ignored in modern NSIS",
                    Some(span.clone()),
                )?;
                Ok(())
            }
            TokenId::DirVar => {
                let var = self.parse_writable_var(line, 1, span, "DirVar")?;
                if let Some(ref mut ap) = self.active_page {
                    if !matches!(ap.page.kind, PageKind::Directory | PageKind::UninstConfirm) {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: "DirVar can only be used inside PageEx directory or uninstConfirm".into(),
                        });
                    }
                    ap.page.dir_verify_var = Some(var);
                } else {
                    self.ir.config.dir_var = Some(var);
                }
                Ok(())
            }
            TokenId::DirVerify => {
                let mode = match line.get_enum(1, &["auto", "leave"]) {
                    Some(0) => DirVerifyMode::Auto,
                    Some(1) => DirVerifyMode::Leave,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "DirVerify",
                            format!("expected 'auto' or 'leave', got '{}'", line.get_str(1)),
                        ));
                    }
                };
                if let Some(ref mut ap) = self.active_page {
                    if ap.page.kind != PageKind::Directory {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: "DirVerify can only be used inside PageEx directory".into(),
                        });
                    }
                    ap.page.dir_verify_mode = Some(mode);
                    if mode == DirVerifyMode::Leave {
                        ap.page.flags |= PF_DIR_NO_BTN_DISABLE;
                    } else {
                        ap.page.flags &= !PF_DIR_NO_BTN_DISABLE;
                    }
                }
                Ok(())
            }
            TokenId::UninstText => {
                let text = line.get_str(1).to_string();
                let subtext = if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                    Some(line.get_str(2).to_string())
                } else {
                    None
                };
                if let Some(ref mut ap) = self.active_page {
                    if ap.page.kind != PageKind::UninstConfirm {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: "UninstallText can only be used inside PageEx uninstConfirm".into(),
                        });
                    }
                    ap.page.parms[0] = Some(text);
                    ap.page.parms[1] = subtext;
                } else {
                    self.ir
                        .languages
                        .set_inner_string(NlfStringId::UninstText, text.clone());
                    if let Some(ref st) = subtext {
                        self.ir
                            .languages
                            .set_inner_string(NlfStringId::UninstSubText, st.clone());
                    }
                    self.ir.config.uninstall_text = Some(UninstallTextSpec { text, subtext });
                }
                Ok(())
            }
            TokenId::UninstCaption => {
                let text = line.get_str(1).to_string();
                self.ir.config.uninstall_caption = Some(text.clone());
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::UninstallCaption, text);
                Ok(())
            }
            TokenId::UninstSubCaption => {
                let idx = line.get_int(1).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "UninstallSubCaption".into(),
                    value: line.get_str(1).to_string(),
                })?;
                if !(0..=2).contains(&idx) {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "UninstallSubCaption",
                        format!("page index {idx} out of range 0..=2"),
                    ));
                }
                let text = line.get_str(2).to_string();
                self.ir.config.uninstall_subcaptions[idx as usize] = Some(text.clone());
                let nlf_id = match idx {
                    0 => NlfStringId::UnSubCaptionConfirm,
                    1 => NlfStringId::UnSubCaptionInstFiles,
                    2 => NlfStringId::UnSubCaptionCompleted,
                    _ => unreachable!(),
                };
                self.ir.languages.set_inner_string(nlf_id, text);
                Ok(())
            }
            TokenId::MiscButtonText => {
                let opt = |i: usize| {
                    let s = line.get_str(i);
                    if s.is_empty() {
                        None
                    } else {
                        Some(s.to_string())
                    }
                };
                let mbt = MiscButtonText {
                    back: opt(1),
                    next: opt(2),
                    cancel: opt(3),
                    close: opt(4),
                };
                if let Some(ref s) = mbt.back {
                    self.ir
                        .languages
                        .set_inner_string(NlfStringId::BtnBack, s.clone());
                }
                if let Some(ref s) = mbt.next {
                    self.ir
                        .languages
                        .set_inner_string(NlfStringId::BtnNext, s.clone());
                }
                if let Some(ref s) = mbt.cancel {
                    self.ir
                        .languages
                        .set_inner_string(NlfStringId::BtnCancel, s.clone());
                }
                if let Some(ref s) = mbt.close {
                    self.ir
                        .languages
                        .set_inner_string(NlfStringId::BtnClose, s.clone());
                }
                self.ir.config.misc_button_text = Some(mbt);
                Ok(())
            }
            TokenId::DetailsButtonText => {
                let s = line.get_str(1).to_string();
                if let Some(ref mut ap) = self.active_page {
                    if ap.page.kind != PageKind::InstFiles {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: "DetailsButtonText can only be used inside PageEx instfiles".into(),
                        });
                    }
                    ap.page.parms[0] = if s.is_empty() { None } else { Some(s) };
                } else {
                    if !s.is_empty() {
                        self.ir
                            .languages
                            .set_inner_string(NlfStringId::BtnDetails, s.clone());
                    }
                    self.ir.config.details_button_text = Some(s);
                }
                Ok(())
            }
            TokenId::UninstButtonText => {
                let s = line.get_str(1).to_string();
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::BtnUninstall, s.clone());
                self.ir.config.uninstall_button_text = Some(s);
                Ok(())
            }
            TokenId::InstButtonText => {
                let s = line.get_str(1).to_string();
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::BtnInstall, s.clone());
                self.ir.config.install_button_text = Some(s);
                Ok(())
            }
            TokenId::SpaceTexts => {
                if line.get_str(1).eq_ignore_ascii_case("none") {
                    self.ir.config.space_texts = Some(SpaceTexts::Disabled);
                    self.ir.languages.set_no_space_texts(true);
                } else {
                    self.ir.languages.set_no_space_texts(false);
                    let req = non_empty_opt(line.get_str(1));
                    let avail = non_empty_opt(line.get_str(2));
                    if let Some(ref r) = req {
                        self.ir
                            .languages
                            .set_inner_string(NlfStringId::SpaceReq, r.clone());
                    }
                    if let Some(ref a) = avail {
                        self.ir
                            .languages
                            .set_inner_string(NlfStringId::SpaceAvail, a.clone());
                    }
                    self.ir.config.space_texts = Some(SpaceTexts::Custom {
                        required: req,
                        available: avail,
                    });
                }
                Ok(())
            }
            TokenId::CompletedText => {
                let s = line.get_str(1).to_string();
                if let Some(ref mut ap) = self.active_page {
                    if ap.page.kind != PageKind::InstFiles {
                        return Err(NsiError::InvalidPlacement {
                            span: span.clone(),
                            message: "CompletedText can only be used inside PageEx instfiles".into(),
                        });
                    }
                    ap.page.parms[1] = if s.is_empty() { None } else { Some(s) };
                } else {
                    if !s.is_empty() {
                        self.ir
                            .languages
                            .set_inner_string(NlfStringId::Completed, s.clone());
                    }
                    self.ir.config.completed_text = Some(s);
                }
                Ok(())
            }
            TokenId::FileErrorText => {
                let with_ignore = non_empty_opt(line.get_str(1));
                let without_ignore = non_empty_opt(line.get_str(2));
                if let Some(ref s) = with_ignore {
                    self.ir
                        .languages
                        .set_inner_string(NlfStringId::FileError, s.clone());
                }
                if let Some(ref s) = without_ignore {
                    self.ir
                        .languages
                        .set_inner_string(NlfStringId::FileErrorNoIgnore, s.clone());
                }
                self.ir.config.file_error_text = Some(FileErrorText {
                    with_ignore,
                    without_ignore,
                });
                Ok(())
            }
            TokenId::AutoClose => {
                self.ir.config.auto_close = parse_bool_token(line, 1, span, "AutoCloseWindow")?;
                Ok(())
            }
            TokenId::ShowDetails => {
                self.ir.config.show_inst_details =
                    parse_show_details(line, 1, span, "ShowInstDetails")?;
                Ok(())
            }
            TokenId::ShowDetailsUninst => {
                self.ir.config.show_uninst_details =
                    parse_show_details(line, 1, span, "ShowUninstDetails")?;
                Ok(())
            }
            TokenId::SilentInst => {
                self.ir.config.silent_install = match line.get_enum(1, &["normal", "silent", "silentlog"]) {
                    Some(0) => SilentInstallMode::Normal,
                    Some(1) => SilentInstallMode::Silent,
                    Some(2) => SilentInstallMode::SilentLog,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SilentInstall",
                            format!("invalid mode '{}'", line.get_str(1)),
                        ));
                    }
                };
                Ok(())
            }
            TokenId::SilentUninst => {
                self.ir.config.silent_uninstall = match line.get_enum(1, &["normal", "silent"]) {
                    Some(0) => SilentUninstallMode::Normal,
                    Some(1) => SilentUninstallMode::Silent,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SilentUnInstall",
                            format!("invalid mode '{}'", line.get_str(1)),
                        ));
                    }
                };
                Ok(())
            }
            TokenId::RootDirInst => {
                self.ir.config.allow_root_dir =
                    parse_bool_token(line, 1, span, "AllowRootDirInstall")?;
                Ok(())
            }
            TokenId::CrcCheck => {
                self.ir.config.crc_check = match line.get_enum(1, &["on", "off", "force"]) {
                    Some(0) => CrcCheckMode::On,
                    Some(1) => CrcCheckMode::Off,
                    Some(2) => CrcCheckMode::Force,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "CRCCheck",
                            format!("expected on|off|force, got '{}'", line.get_str(1)),
                        ));
                    }
                };
                Ok(())
            }
            TokenId::WindowIcon => {
                self.ir.config.window_icon = parse_on_off(line, 1, span, "WindowIcon")?;
                Ok(())
            }
            TokenId::XpStyle => {
                let on = parse_on_off(line, 1, span, "XPStyle")?;
                self.ir.config.xp_style = on;
                self.ir.resources.manifest.xp_style = on;
                Ok(())
            }
            TokenId::SetFont => self.handle_set_font(line, span),
            TokenId::InstProgressFlags => {
                self.ir.config.inst_progress_flags.smooth = false;
                self.ir.config.inst_progress_flags.colored = false;
                self.ir.config.common_flags &= !CH_FLAGS_PROGRESS_COLORED;
                for i in 1..line.num_tokens() {
                    let f = line.get_str(i);
                    if f.eq_ignore_ascii_case("smooth") {
                        self.ir.config.inst_progress_flags.smooth = true;
                    } else if f.eq_ignore_ascii_case("colored") {
                        self.ir.config.inst_progress_flags.colored = true;
                    } else {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "InstProgressFlags",
                            format!("unknown flag '{f}'"),
                        ));
                    }
                }
                Ok(())
            }
            TokenId::InstType => self.handle_inst_type(line, span),
            TokenId::AllowSkipFiles => {
                self.ir.config.allow_skip_files = parse_on_off(line, 1, span, "AllowSkipFiles")?;
                Ok(())
            }
            TokenId::SetDateSave => {
                self.ir.config.date_save = parse_on_off(line, 1, span, "SetDateSave")?;
                Ok(())
            }
            TokenId::SetOverwrite => {
                self.ir.config.default_overwrite =
                    match line.get_enum(1, &["on", "off", "try", "ifnewer", "ifdiff", "lastused"]) {
                        Some(0) => OverwriteMode::On,
                        Some(1) => OverwriteMode::Off,
                        Some(2) => OverwriteMode::Try,
                        Some(3) => OverwriteMode::IfNewer,
                        Some(4) => OverwriteMode::IfDiff,
                        Some(5) => self.ir.config.default_overwrite,
                        _ => {
                            return Err(NsiError::invalid_arg(
                                span.clone(),
                                "SetOverwrite",
                                format!("invalid overwrite mode '{}'", line.get_str(1)),
                            ));
                        }
                    };
                Ok(())
            }
            TokenId::SetCompress => {
                self.ir.config.compress_mode = match line.get_enum(1, &["off", "auto", "force"]) {
                    Some(0) => CompressMode::Off,
                    Some(1) => CompressMode::Auto,
                    Some(2) => CompressMode::Force,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SetCompress",
                            format!("expected off|auto|force, got '{}'", line.get_str(1)),
                        ));
                    }
                };
                Ok(())
            }
            TokenId::SetCompressor => self.handle_set_compressor(line, span),
            TokenId::SetCompressorDictSize => {
                let mb = line.get_int(1).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "SetCompressorDictSize".into(),
                    value: line.get_str(1).to_string(),
                })?;
                if mb <= 0 {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SetCompressorDictSize",
                        "dictionary size must be >= 1 MiB",
                    ));
                }
                self.ir.config.dict_size_mb = mb as u32;
                Ok(())
            }
            TokenId::SetCompressionLevel => {
                let lvl = line.get_int(1).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "SetCompressionLevel".into(),
                    value: line.get_str(1).to_string(),
                })?;
                if !(0..=9).contains(&lvl) {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SetCompressionLevel",
                        format!("level {lvl} out of range 0..=9"),
                    ));
                }
                self.ir.config.compress_level = lvl as u32;
                Ok(())
            }
            TokenId::DbOptimize => {
                self.ir.config.datablock_optimize =
                    parse_on_off(line, 1, span, "SetDatablockOptimize")?;
                Ok(())
            }
            TokenId::FileBufSize => {
                let mb = line.get_int(1).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "FileBufSize".into(),
                    value: line.get_str(1).to_string(),
                })?;
                if mb <= 0 {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileBufSize",
                        "buffer size must be > 0 MiB",
                    ));
                }
                self.ir.config.file_buf_size_mb = Some(mb as u32);
                Ok(())
            }
            TokenId::SetPluginUnload => {
                match line.get_enum(1, &["manual", "alwaysoff"]) {
                    Some(0) => self.plugin_unload_alwaysoff = false,
                    Some(1) => self.plugin_unload_alwaysoff = true,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SetPluginUnload",
                            format!("expected manual|alwaysoff, got '{}'", line.get_str(1)),
                        ));
                    }
                }
                Ok(())
            }

            // ================================================================
            // Localization (`LoadLanguageFile`, `LangString`, `LicenseLangString`)
            // ================================================================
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

            // ================================================================
            // PE Resources, Manifest, VersionInfo, Variables
            // ================================================================
            TokenId::PeAddResource => self.handle_pe_add_resource(line, span),
            TokenId::PeRemoveResource => self.handle_pe_remove_resource(line, span),
            TokenId::PeDllCharacteristics => {
                let add = line.get_int(1).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "PEDllCharacteristics".into(),
                    value: line.get_str(1).to_string(),
                })?;
                let rem = line.get_int(2).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "PEDllCharacteristics".into(),
                    value: line.get_str(2).to_string(),
                })?;
                self.ir.config.pe_dll_characteristics_add |= add as u16;
                self.ir.config.pe_dll_characteristics_remove |= rem as u16;
                Ok(())
            }
            TokenId::PeSubsysVer => {
                let raw = line.get_str(1);
                let (maj_s, min_s) = raw.split_once('.').ok_or_else(|| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "PESubsysVer",
                        format!("expected 'major.minor', got '{raw}'"),
                    )
                })?;
                let maj: u16 = maj_s.parse().map_err(|_| {
                    NsiError::invalid_arg(span.clone(), "PESubsysVer", format!("invalid major '{maj_s}'"))
                })?;
                let min: u16 = min_s.parse().map_err(|_| {
                    NsiError::invalid_arg(span.clone(), "PESubsysVer", format!("invalid minor '{min_s}'"))
                })?;
                self.ir.config.pe_subsys_version = Some((maj, min));
                Ok(())
            }
            TokenId::ReqExecLevel => {
                let lvl = ExecutionLevel::parse_nsis(line.get_str(1)).map_err(|source| {
                    NsiError::Pe {
                        span: span.clone(),
                        source,
                    }
                })?;
                self.ir.resources.manifest.execution_level = lvl;
                Ok(())
            }
            TokenId::ManifestAppendCustomString => {
                self.ir
                    .resources
                    .manifest
                    .custom_appends
                    .push(ManifestCustomAppend {
                        xpath: line.get_str(1).to_string(),
                        xml: line.get_str(2).to_string(),
                    });
                Ok(())
            }
            TokenId::ManifestDpiAware => {
                let val = DpiAware::parse_nsis(line.get_str(1)).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                self.ir.resources.manifest.dpi_aware = val;
                Ok(())
            }
            TokenId::ManifestDpiAwareness => {
                self.ir.resources.manifest.dpi_awareness = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::ManifestLpAware => {
                let val =
                    LongPathAware::parse_nsis(line.get_str(1)).map_err(|source| NsiError::Pe {
                        span: span.clone(),
                        source,
                    })?;
                self.ir.resources.manifest.long_path_aware = val;
                Ok(())
            }
            TokenId::ManifestSupportedOs => self.handle_manifest_supported_os(line, span),
            TokenId::ManifestMaxVersionTested => {
                self.ir.resources.manifest.max_version_tested = Some(line.get_str(1).to_string());
                Ok(())
            }
            TokenId::ManifestDisableWindowFiltering => {
                let on = match line.get_enum(1, &["notset", "true", "false"]) {
                    Some(0) | Some(2) => false,
                    Some(1) => true,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "ManifestDisableWindowFiltering",
                            format!("expected notset|true, got '{}'", line.get_str(1)),
                        ));
                    }
                };
                self.ir.resources.manifest.disable_window_filtering = on;
                Ok(())
            }
            TokenId::ManifestGdiScaling => {
                let on = match line.get_enum(1, &["notset", "true", "false"]) {
                    Some(0) | Some(2) => false,
                    Some(1) => true,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "ManifestGdiScaling",
                            format!("expected notset|true, got '{}'", line.get_str(1)),
                        ));
                    }
                };
                self.ir.resources.manifest.gdi_scaling = on;
                Ok(())
            }
            TokenId::ViSetProductVersion => {
                let ver = line.get_str(1).to_string();
                crate::pe::parse_version_quad(&ver).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                let vi = self
                    .ir
                    .resources
                    .version_info
                    .get_or_insert_with(VersionInfoSpec::default);
                vi.product_version = Some(ver);
                Ok(())
            }
            TokenId::ViSetFileVersion => {
                let ver = line.get_str(1).to_string();
                crate::pe::parse_version_quad(&ver).map_err(|source| NsiError::Pe {
                    span: span.clone(),
                    source,
                })?;
                let vi = self
                    .ir
                    .resources
                    .version_info
                    .get_or_insert_with(VersionInfoSpec::default);
                vi.file_version = Some(ver);
                Ok(())
            }
            TokenId::ViAddKey => self.handle_vi_add_key(line, span),
            TokenId::DefVar => self.handle_def_var(line, span),

            // ================================================================
            // Pages, Sections, Functions
            // ================================================================
            TokenId::Page => self.handle_page(false, line, span),
            TokenId::UninstPage => self.handle_page(true, line, span),
            TokenId::PageEx => self.handle_page_ex(line, span),
            TokenId::PageExEnd => self.handle_page_ex_end(span),
            TokenId::PageCallbacks => self.handle_page_callbacks(line, span),
            TokenId::Section => self.handle_section(line, span),
            TokenId::SectionEnd => self.handle_section_end(span),
            TokenId::SectionIn => self.handle_section_in(false, line, span),
            TokenId::SectionInstType => self.handle_section_in(true, line, span),
            TokenId::AddSize => {
                let kb = line.get_int(1).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "AddSize".into(),
                    value: line.get_str(1).to_string(),
                })?;
                if let Some(ActiveCode::Section { ref mut section, .. }) = self.active_code {
                    section.extra_size_kb = section.extra_size_kb.saturating_add(kb);
                }
                Ok(())
            }
            TokenId::SectionGroup | TokenId::SubSection => self.handle_section_group(line, span),
            TokenId::SectionGroupEnd | TokenId::SubSectionEnd => {
                self.handle_section_group_end(span)
            }
            TokenId::Function => self.handle_function(line, span),
            TokenId::FunctionEnd => self.handle_function_end(span),

            // ================================================================
            // Code Instructions
            // ================================================================
            TokenId::Nop => {
                self.emit_inst(IrInstruction::Nop, false);
                Ok(())
            }
            TokenId::Ret => {
                self.emit_inst(IrInstruction::Ret, false);
                Ok(())
            }
            TokenId::Quit => {
                self.emit_inst(IrInstruction::Quit, false);
                Ok(())
            }
            TokenId::Abort => {
                let message = non_empty_opt(line.get_str(1)).map(StringExpr::new);
                self.emit_inst(IrInstruction::Abort { message }, false);
                Ok(())
            }
            TokenId::Goto => {
                let target = self.parse_jump_target(line, 1, span, "Goto")?;
                self.emit_inst(IrInstruction::Goto { target }, false);
                Ok(())
            }
            TokenId::Call => self.handle_call(line, span),
            TokenId::DetailPrint => {
                self.emit_inst(
                    IrInstruction::DetailPrint {
                        text: StringExpr::new(line.get_str(1)),
                        update_flag: None,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::Sleep => {
                self.emit_inst(
                    IrInstruction::Sleep {
                        duration_ms: StringExpr::new(line.get_str(1)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::BringToFront => {
                // Exact NSIS `script.cpp`: ShowWindow($HWNDPARENT, SW_SHOW) + BringToFront
                self.emit_inst(
                    IrInstruction::ShowWindow {
                        hwnd: StringExpr::new("$HWNDPARENT"),
                        state: ShowWindowState::Cmd(ShowWindowCmd::Show),
                        is_hide_window: false,
                        enable_window: false,
                    },
                    false,
                );
                self.emit_inst(IrInstruction::BringToFront, true);
                Ok(())
            }
            TokenId::HideWindow => {
                self.emit_inst(
                    IrInstruction::ShowWindow {
                        hwnd: StringExpr::new("$HWNDPARENT"),
                        state: ShowWindowState::Cmd(ShowWindowCmd::Hide),
                        is_hide_window: true,
                        enable_window: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ShowWindow => {
                let hwnd = StringExpr::new(line.get_str(1));
                let state_raw = line.get_str(2);
                let state = if let Some(cmd) = ShowWindowCmd::parse_nsis(state_raw) {
                    ShowWindowState::Cmd(cmd)
                } else if let Some(v) = parse_int(state_raw) {
                    if let Some(cmd) = ShowWindowCmd::from_i32(v) {
                        ShowWindowState::Cmd(cmd)
                    } else {
                        ShowWindowState::Expr(StringExpr::new(state_raw))
                    }
                } else {
                    ShowWindowState::Expr(StringExpr::new(state_raw))
                };
                self.emit_inst(
                    IrInstruction::ShowWindow {
                        hwnd,
                        state,
                        is_hide_window: false,
                        enable_window: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::EnableWindow => {
                self.emit_inst(
                    IrInstruction::ShowWindow {
                        hwnd: StringExpr::new(line.get_str(1)),
                        state: ShowWindowState::Expr(StringExpr::new(line.get_str(2))),
                        is_hide_window: false,
                        enable_window: true,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetDetailsView => {
                let show = match line.get_enum(1, &["hide", "show"]) {
                    Some(0) => false,
                    Some(1) => true,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SetDetailsView",
                            format!("expected hide|show, got '{}'", line.get_str(1)),
                        ));
                    }
                };
                self.emit_inst(
                    IrInstruction::SetDetailsView {
                        list_action: if show {
                            ShowWindowCmd::ShowNa
                        } else {
                            ShowWindowCmd::Hide
                        },
                        button_action: if show {
                            ShowWindowCmd::Hide
                        } else {
                            ShowWindowCmd::ShowNa
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetDetailsPrint => {
                let mode = match line.get_enum(1, &["both", "textonly", "listonly", "none", "lastused"]) {
                    Some(0) => DetailsPrintMode::Both,
                    Some(1) => DetailsPrintMode::TextOnly,
                    Some(2) => DetailsPrintMode::ListOnly,
                    Some(3) => DetailsPrintMode::None,
                    Some(4) => DetailsPrintMode::LastUsed,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SetDetailsPrint",
                            format!("invalid mode '{}'", line.get_str(1)),
                        ));
                    }
                };
                let value = match mode.to_nsis_value() {
                    Some(v) => FlagValue::Set(StringExpr::from(v)),
                    None => FlagValue::RestoreLastUsed,
                };
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::StatusUpdate,
                        value,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetAutoClose => {
                let b = parse_bool_token(line, 1, span, "SetAutoClose")?;
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::Autoclose,
                        value: FlagValue::Set(StringExpr::from(i32::from(b))),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ClearErrors => {
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::ExecError,
                        value: FlagValue::Set(StringExpr::from(0)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetErrors => {
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::ExecError,
                        value: FlagValue::Set(StringExpr::from(1)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetErrorLevel => {
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::ErrLvl,
                        value: FlagValue::Set(StringExpr::new(line.get_str(1))),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetErrorLevel => {
                let output = self.parse_writable_var(line, 1, span, "GetErrorLevel")?;
                self.emit_inst(
                    IrInstruction::GetFlag {
                        output,
                        flag: ExecFlagId::ErrLvl,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetInstDirError => {
                let output = self.parse_writable_var(line, 1, span, "GetInstDirError")?;
                self.emit_inst(
                    IrInstruction::GetFlag {
                        output,
                        flag: ExecFlagId::InstDirError,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetRebootFlag => {
                let b = parse_bool_token(line, 1, span, "SetRebootFlag")?;
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::ExecReboot,
                        value: FlagValue::Set(StringExpr::from(i32::from(b))),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetSilent => {
                let silent = match line.get_enum(1, &["normal", "silent"]) {
                    Some(0) => 0,
                    Some(1) => 1,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SetSilent",
                            format!("expected normal|silent, got '{}'", line.get_str(1)),
                        ));
                    }
                };
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::Silent,
                        value: FlagValue::Set(StringExpr::from(silent)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetRegView => {
                let rv = match line.get_enum(1, &["default", "32", "64", "lastused"]) {
                    Some(0) => RegView::Default,
                    Some(1) => RegView::View32,
                    Some(2) => RegView::View64,
                    Some(3) => RegView::LastUsed,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SetRegView",
                            format!("expected 32|64|default|lastused, got '{}'", line.get_str(1)),
                        ));
                    }
                };
                let value = if rv == RegView::LastUsed {
                    FlagValue::RestoreLastUsed
                } else {
                    FlagValue::RegView(rv)
                };
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::AlterRegView,
                        value,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetRegView => {
                let output = self.parse_writable_var(line, 1, span, "GetRegView")?;
                self.emit_inst(
                    IrInstruction::GetFlag {
                        output,
                        flag: ExecFlagId::AlterRegView,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetShellVarContext => {
                let ctx = match line.get_enum(1, &["current", "all", "lastused"]) {
                    Some(0) => ShellVarContext::Current,
                    Some(1) => ShellVarContext::All,
                    Some(2) => ShellVarContext::LastUsed,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "SetShellVarContext",
                            format!("expected all|current|lastused, got '{}'", line.get_str(1)),
                        ));
                    }
                };
                let value = match ctx {
                    ShellVarContext::Current => FlagValue::Set(StringExpr::from(0)),
                    ShellVarContext::All => FlagValue::Set(StringExpr::from(1)),
                    ShellVarContext::LastUsed => FlagValue::RestoreLastUsed,
                };
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::AllUserVar,
                        value,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetShellVarContext => {
                let output = self.parse_writable_var(line, 1, span, "GetShellVarContext")?;
                self.emit_inst(
                    IrInstruction::GetFlag {
                        output,
                        flag: ExecFlagId::AllUserVar,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::IfErrors => {
                self.emit_if_flag(ExecFlagId::ExecError, 0, line, span, "IfErrors")
            }
            TokenId::IfAbort => self.emit_if_flag(ExecFlagId::Abort, -1, line, span, "IfAbort"),
            TokenId::IfRebootFlag => {
                self.emit_if_flag(ExecFlagId::ExecReboot, -1, line, span, "IfRebootFlag")
            }
            TokenId::IfSilent => self.emit_if_flag(ExecFlagId::Silent, -1, line, span, "IfSilent"),
            TokenId::IfRtlLang => {
                self.emit_if_flag(ExecFlagId::Rtl, -1, line, span, "IfRtlLanguage")
            }
            TokenId::IfAltRegView => {
                self.emit_if_flag(ExecFlagId::AlterRegView, -1, line, span, "IfAltRegView")
            }
            TokenId::IfShellVarContextAll => self.emit_if_flag(
                ExecFlagId::AllUserVar,
                -1,
                line,
                span,
                "IfShellVarContextAll",
            ),
            TokenId::IfFileExists => {
                let path = StringExpr::new(line.get_str(1));
                let if_exists = self.parse_jump_target(line, 2, span, "IfFileExists")?;
                let if_not_exists = if line.num_tokens() >= 4 {
                    self.parse_jump_target(line, 3, span, "IfFileExists")?
                } else {
                    JumpTarget::Next
                };
                self.emit_inst(
                    IrInstruction::IfFileExists {
                        path,
                        if_exists,
                        if_not_exists,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::CreateDir => {
                self.emit_inst(
                    IrInstruction::CreateDir {
                        path: StringExpr::new(line.get_str(1)),
                        set_out_path: false,
                        restrict_acl: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetOutPath => {
                self.emit_inst(
                    IrInstruction::CreateDir {
                        path: StringExpr::new(line.get_str(1)),
                        set_out_path: true,
                        restrict_acl: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetFileAttributes => self.handle_set_file_attributes(line, span),
            TokenId::Delete => {
                let mut idx = 1usize;
                let mut reboot_ok = false;
                if line.get_str(1).eq_ignore_ascii_case("/REBOOTOK") {
                    reboot_ok = true;
                    idx = 2;
                } else if line.get_str(1).starts_with('/') {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Delete",
                        format!("unknown option '{}'", line.get_str(1)),
                    ));
                }
                if line.num_tokens() != idx + 1 {
                    return Err(NsiError::WrongArgCount {
                        span: span.clone(),
                        command: "Delete".into(),
                        expected: "1..=2".into(),
                        actual: line.num_tokens() - 1,
                    });
                }
                self.emit_inst(
                    IrInstruction::DeleteFile {
                        path: StringExpr::new(line.get_str(idx)),
                        reboot_ok,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::RmDir => {
                let mut idx = 1usize;
                let mut recursive = false;
                let mut reboot_ok = false;
                while idx < line.num_tokens() && line.get_str(idx).starts_with('/') {
                    let opt = line.get_str(idx);
                    if opt.eq_ignore_ascii_case("/r") {
                        recursive = true;
                    } else if opt.eq_ignore_ascii_case("/REBOOTOK") {
                        reboot_ok = true;
                    } else {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "RMDir",
                            format!("unknown option '{opt}'"),
                        ));
                    }
                    idx += 1;
                }
                if idx + 1 != line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "RMDir",
                        "expected directory path",
                    ));
                }
                self.emit_inst(
                    IrInstruction::RmDir {
                        path: StringExpr::new(line.get_str(idx)),
                        recursive,
                        reboot_ok,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::Rename => {
                let mut idx = 1usize;
                let mut reboot_ok = false;
                if line.get_str(1).eq_ignore_ascii_case("/REBOOTOK") {
                    reboot_ok = true;
                    idx = 2;
                } else if line.get_str(1).starts_with('/') {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Rename",
                        format!("unknown option '{}'", line.get_str(1)),
                    ));
                }
                if line.num_tokens() != idx + 2 {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Rename",
                        "expected source and destination paths",
                    ));
                }
                self.emit_inst(
                    IrInstruction::Rename {
                        source: StringExpr::new(line.get_str(idx)),
                        dest: StringExpr::new(line.get_str(idx + 1)),
                        reboot_ok,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::CopyFiles => self.handle_copy_files(line, span),
            TokenId::File => self.handle_file_cmd(false, line, span),
            TokenId::ReserveFile => self.handle_file_cmd(true, line, span),
            TokenId::WriteUninstaller => {
                if self.uninstall_mode {
                    return Err(NsiError::InvalidPlacement {
                        span: span.clone(),
                        message: "WriteUninstaller only valid from install, not from uninstall".into(),
                    });
                }
                let path = line.get_str(1);
                if path.is_empty() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "WriteUninstaller",
                        "uninstaller filename cannot be empty",
                    ));
                }
                self.emit_inst(
                    IrInstruction::WriteUninstaller {
                        path: StringExpr::new(path),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::Reboot => {
                // Exact NSIS `script.cpp`: Reboot + Quit continuation
                self.emit_inst(IrInstruction::Reboot, false);
                self.emit_inst(IrInstruction::Quit, true);
                Ok(())
            }
            TokenId::MessageBox => self.handle_message_box(line, span),
            TokenId::StrLen => {
                let output = self.parse_writable_var(line, 1, span, "StrLen")?;
                self.emit_inst(
                    IrInstruction::StrLen {
                        output,
                        input: StringExpr::new(line.get_str(2)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::StrCpy | TokenId::UnsafeStrCpy => {
                let unsafe_write = id == TokenId::UnsafeStrCpy;
                let cmd = if unsafe_write { "UnsafeStrCpy" } else { "StrCpy" };
                let target = if unsafe_write {
                    self.parse_any_var(line, 1, span, cmd)?
                } else {
                    self.parse_writable_var(line, 1, span, cmd)?
                };
                let value = StringExpr::new(line.get_str(2));
                let max_len = non_empty_opt(line.get_str(3)).map(StringExpr::new);
                let start_offset = non_empty_opt(line.get_str(4)).map(StringExpr::new);
                self.emit_inst(
                    IrInstruction::AssignVar {
                        target,
                        value,
                        max_len,
                        start_offset,
                        unsafe_write,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::StrCmp | TokenId::StrCmpS => {
                let case_sensitive = id == TokenId::StrCmpS;
                let cmd = if case_sensitive { "StrCmpS" } else { "StrCmp" };
                let lhs = StringExpr::new(line.get_str(1));
                let rhs = StringExpr::new(line.get_str(2));
                let if_equal = self.parse_jump_target(line, 3, span, cmd)?;
                let if_not_equal = if line.num_tokens() >= 5 {
                    self.parse_jump_target(line, 4, span, cmd)?
                } else {
                    JumpTarget::Next
                };
                self.emit_inst(
                    IrInstruction::StrCmp {
                        lhs,
                        rhs,
                        if_equal,
                        if_not_equal,
                        case_sensitive,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ReadEnvStr | TokenId::ExpandEnvStrs => {
                let fail_if_unexpanded = id == TokenId::ReadEnvStr;
                let cmd = if fail_if_unexpanded {
                    "ReadEnvStr"
                } else {
                    "ExpandEnvStrings"
                };
                let output = self.parse_writable_var(line, 1, span, cmd)?;
                self.emit_inst(
                    IrInstruction::ReadEnvStr {
                        output,
                        input: StringExpr::new(line.get_str(2)),
                        fail_if_unexpanded,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::IntCmp
            | TokenId::IntCmpU
            | TokenId::Int64Cmp
            | TokenId::Int64CmpU
            | TokenId::IntPtrCmp
            | TokenId::IntPtrCmpU => self.handle_int_cmp(id, line, span),
            TokenId::IntOp | TokenId::IntPtrOp => self.handle_int_op(line, span),
            TokenId::IntFmt | TokenId::Int64Fmt => {
                let is_64 = id == TokenId::Int64Fmt;
                let cmd = if is_64 { "Int64Fmt" } else { "IntFmt" };
                let output = self.parse_writable_var(line, 1, span, cmd)?;
                self.emit_inst(
                    IrInstruction::IntFmt {
                        output,
                        format: StringExpr::new(line.get_str(2)),
                        input: StringExpr::new(line.get_str(3)),
                        mode: if is_64 {
                            IntFmtMode::Int64
                        } else {
                            IntFmtMode::Int32
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::Push => {
                self.emit_inst(
                    IrInstruction::PushPop(PushPopOp::Push(StringExpr::new(line.get_str(1)))),
                    false,
                );
                Ok(())
            }
            TokenId::Pop => {
                let var = self.parse_writable_var(line, 1, span, "Pop")?;
                self.emit_inst(IrInstruction::PushPop(PushPopOp::Pop(var)), false);
                Ok(())
            }
            TokenId::Exch => {
                let op = if line.num_tokens() == 1 {
                    PushPopOp::ExchStack(1)
                } else if let Some(var) = self.try_parse_writable_var(line.get_str(1)) {
                    PushPopOp::ExchVar(var)
                } else if let Some(n) = line.get_int(1) {
                    if n < 0 {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "Exch",
                            format!("stack index {n} cannot be negative"),
                        ));
                    }
                    PushPopOp::ExchStack(n as u32)
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "Exch",
                        format!("expected variable or stack index, got '{}'", line.get_str(1)),
                    ));
                };
                self.emit_inst(IrInstruction::PushPop(op), false);
                Ok(())
            }
            TokenId::FindWindow => {
                let output = self.parse_writable_var(line, 1, span, "FindWindow")?;
                self.emit_inst(
                    IrInstruction::FindWindow {
                        output,
                        class: StringExpr::new(line.get_str(2)),
                        title: non_empty_opt(line.get_str(3)).map(StringExpr::new),
                        parent: non_empty_opt(line.get_str(4)).map(StringExpr::new),
                        after: non_empty_opt(line.get_str(5)).map(StringExpr::new),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SendMessage => self.handle_send_message(line, span),
            TokenId::IsWindow => {
                let hwnd = StringExpr::new(line.get_str(1));
                let if_window = self.parse_jump_target(line, 2, span, "IsWindow")?;
                let if_not_window = if line.num_tokens() >= 4 {
                    self.parse_jump_target(line, 3, span, "IsWindow")?
                } else {
                    JumpTarget::Next
                };
                self.emit_inst(
                    IrInstruction::IsWindow {
                        hwnd,
                        if_window,
                        if_not_window,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetDlgItem => {
                let output = self.parse_writable_var(line, 1, span, "GetDlgItem")?;
                self.emit_inst(
                    IrInstruction::GetDlgItem {
                        output,
                        dialog: StringExpr::new(line.get_str(2)),
                        item_id: StringExpr::new(line.get_str(3)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetCtlColors => self.handle_set_ctl_colors(line, span),
            TokenId::SetBrandingImage => self.handle_set_branding_image(line, span),
            TokenId::LoadAndSetImage => self.handle_load_and_set_image(line, span),
            TokenId::CreateFont => self.handle_create_font(line, span),
            TokenId::Exec => {
                self.emit_inst(
                    IrInstruction::Execute {
                        command_line: StringExpr::new(line.get_str(1)),
                        wait: false,
                        exit_code_output: None,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ExecWait => {
                let exit_code_output = if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                    Some(self.parse_writable_var(line, 2, span, "ExecWait")?)
                } else {
                    None
                };
                self.emit_inst(
                    IrInstruction::Execute {
                        command_line: StringExpr::new(line.get_str(1)),
                        wait: true,
                        exit_code_output,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ExecShell | TokenId::ExecShellWait => {
                self.handle_exec_shell(id == TokenId::ExecShellWait, line, span)
            }
            TokenId::RegDll | TokenId::UnRegDll | TokenId::CallInstDll => {
                self.handle_dll_call(id, line, span)
            }
            TokenId::CreateShortcut => self.handle_create_shortcut(line, span),
            TokenId::GetFullPathName => {
                let mut idx = 1usize;
                let mut short_name = false;
                if line.get_str(1).eq_ignore_ascii_case("/SHORT") {
                    short_name = true;
                    idx = 2;
                }
                if idx + 2 != line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "GetFullPathName",
                        "expected [/SHORT] output path",
                    ));
                }
                let output = self.parse_writable_var(line, idx, span, "GetFullPathName")?;
                self.emit_inst(
                    IrInstruction::GetFullPathName {
                        output,
                        input: StringExpr::new(line.get_str(idx + 1)),
                        short_name,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SearchPath => {
                let output = self.parse_writable_var(line, 1, span, "SearchPath")?;
                self.emit_inst(
                    IrInstruction::SearchPath {
                        output,
                        filename: StringExpr::new(line.get_str(2)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetTempFileName => {
                let output = self.parse_writable_var(line, 1, span, "GetTempFileName")?;
                let base_dir = if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                    StringExpr::new(line.get_str(2))
                } else {
                    StringExpr::new("$TEMP")
                };
                self.emit_inst(IrInstruction::GetTempFileName { output, base_dir }, false);
                Ok(())
            }
            TokenId::GetKnownFolderPath => {
                let output = self.parse_writable_var(line, 1, span, "GetKnownFolderPath")?;
                self.emit_inst(
                    IrInstruction::GetOsInfo {
                        output,
                        op: GetOsInfoOp::KnownFolderPath {
                            folder_id: StringExpr::new(line.get_str(2)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetWinVer => {
                let output = self.parse_writable_var(line, 1, span, "GetWinVer")?;
                let field = match line.get_enum(
                    2,
                    &[
                        "major",
                        "minor",
                        "build",
                        "servicepack",
                        "product",
                        "ntddimajmin",
                    ],
                ) {
                    Some(0) => WinVerField::Major,
                    Some(1) => WinVerField::Minor,
                    Some(2) => WinVerField::Build,
                    Some(3) => WinVerField::ServicePack,
                    Some(4) => WinVerField::Product,
                    Some(5) => WinVerField::NtddiMajMin,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "GetWinVer",
                            format!("unknown version field '{}'", line.get_str(2)),
                        ));
                    }
                };
                self.emit_inst(
                    IrInstruction::GetOsInfo {
                        output,
                        op: GetOsInfoOp::WinVer(field),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ReadMemory => {
                let output = self.parse_writable_var(line, 1, span, "ReadMemory")?;
                self.emit_inst(
                    IrInstruction::GetOsInfo {
                        output,
                        op: GetOsInfoOp::ReadMemory {
                            address: StringExpr::new(line.get_str(2)),
                            spec: StringExpr::new(line.get_str(3)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetFileTime => {
                let file = StringExpr::new(line.get_str(1));
                let high_output = self.parse_writable_var(line, 2, span, "GetFileTime")?;
                let low_output = self.parse_writable_var(line, 3, span, "GetFileTime")?;
                self.emit_inst(
                    IrInstruction::GetFileTime {
                        file,
                        high_output,
                        low_output,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetFileTimeLocal => self.handle_get_file_time_local(line, span),
            TokenId::GetDllVersion => {
                let mut idx = 1usize;
                let mut product_version = false;
                if line.get_str(1).eq_ignore_ascii_case("/ProductVersion") {
                    product_version = true;
                    idx = 2;
                }
                if idx + 3 != line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "GetDLLVersion",
                        "expected [/ProductVersion] file high_out low_out",
                    ));
                }
                let file = StringExpr::new(line.get_str(idx));
                let high_output = self.parse_writable_var(line, idx + 1, span, "GetDLLVersion")?;
                let low_output = self.parse_writable_var(line, idx + 2, span, "GetDLLVersion")?;
                self.emit_inst(
                    IrInstruction::GetDllVersion {
                        file,
                        high_output,
                        low_output,
                        product_version,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetDllVersionLocal => self.handle_get_dll_version_local(line, span),

            // INI operations
            TokenId::WriteIniStr => {
                self.emit_inst(
                    IrInstruction::WriteIni {
                        ini_file: StringExpr::new(line.get_str(1)),
                        action: IniWriteAction::WriteStr {
                            section: StringExpr::new(line.get_str(2)),
                            key: StringExpr::new(line.get_str(3)),
                            value: StringExpr::new(line.get_str(4)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::DeleteIniStr => {
                self.emit_inst(
                    IrInstruction::WriteIni {
                        ini_file: StringExpr::new(line.get_str(1)),
                        action: IniWriteAction::DeleteStr {
                            section: StringExpr::new(line.get_str(2)),
                            key: StringExpr::new(line.get_str(3)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::DeleteIniSec => {
                self.emit_inst(
                    IrInstruction::WriteIni {
                        ini_file: StringExpr::new(line.get_str(1)),
                        action: IniWriteAction::DeleteSection {
                            section: StringExpr::new(line.get_str(2)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FlushIni => {
                self.emit_inst(
                    IrInstruction::WriteIni {
                        ini_file: StringExpr::new(line.get_str(1)),
                        action: IniWriteAction::Flush,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::ReadIniStr => {
                let output = self.parse_writable_var(line, 1, span, "ReadINIStr")?;
                self.emit_inst(
                    IrInstruction::ReadIniStr {
                        output,
                        ini_file: StringExpr::new(line.get_str(2)),
                        section: StringExpr::new(line.get_str(3)),
                        key: StringExpr::new(line.get_str(4)),
                    },
                    false,
                );
                Ok(())
            }

            // Registry operations
            TokenId::ReadRegStr | TokenId::ReadRegDword => {
                let as_dword = id == TokenId::ReadRegDword;
                let cmd = if as_dword { "ReadRegDWORD" } else { "ReadRegStr" };
                let output = self.parse_writable_var(line, 1, span, cmd)?;
                let root = parse_reg_root(line, 2, span, cmd)?;
                self.emit_inst(
                    IrInstruction::ReadRegStr {
                        output,
                        root,
                        subkey: StringExpr::new(line.get_str(3)),
                        value_name: StringExpr::new(line.get_str(4)),
                        as_dword,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::DeleteRegKey | TokenId::DeleteRegValue => {
                self.handle_del_reg(id == TokenId::DeleteRegKey, line, span)
            }
            TokenId::WriteRegStr
            | TokenId::WriteRegExpandStr
            | TokenId::WriteRegDword
            | TokenId::WriteRegBin
            | TokenId::WriteRegMultiSz
            | TokenId::WriteRegNone => self.handle_write_reg(id, line, span),
            TokenId::EnumRegKey | TokenId::EnumRegVal => {
                let enumerate_keys = id == TokenId::EnumRegKey;
                let cmd = if enumerate_keys {
                    "EnumRegKey"
                } else {
                    "EnumRegValue"
                };
                let output = self.parse_writable_var(line, 1, span, cmd)?;
                let root = parse_reg_root(line, 2, span, cmd)?;
                self.emit_inst(
                    IrInstruction::RegEnum {
                        output,
                        root,
                        subkey: StringExpr::new(line.get_str(3)),
                        index: StringExpr::new(line.get_str(4)),
                        enumerate_keys,
                    },
                    false,
                );
                Ok(())
            }

            // File handle I/O & FindFirst/Next/Close
            TokenId::FileOpen => {
                let handle_output = self.parse_writable_var(line, 1, span, "FileOpen")?;
                let path = StringExpr::new(line.get_str(2));
                let mode = match line.get_enum(3, &["r", "w", "a"]) {
                    Some(0) => FileOpenMode::Read,
                    Some(1) => FileOpenMode::Write,
                    Some(2) => FileOpenMode::Append,
                    _ => {
                        return Err(NsiError::invalid_arg(
                            span.clone(),
                            "FileOpen",
                            format!("expected r|w|a, got '{}'", line.get_str(3)),
                        ));
                    }
                };
                self.emit_inst(
                    IrInstruction::FileOpen {
                        handle_output,
                        path,
                        mode,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileClose => {
                let handle = self.parse_writable_var(line, 1, span, "FileClose")?;
                self.emit_inst(IrInstruction::FileClose { handle }, false);
                Ok(())
            }
            TokenId::FileRead => {
                let handle = self.parse_writable_var(line, 1, span, "FileRead")?;
                let output = self.parse_writable_var(line, 2, span, "FileRead")?;
                let max_len = non_empty_opt(line.get_str(3)).map(StringExpr::new);
                self.emit_inst(
                    IrInstruction::FileRead {
                        handle,
                        output,
                        max_len,
                        read_byte: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileReadByte => {
                let handle = self.parse_writable_var(line, 1, span, "FileReadByte")?;
                let output = self.parse_writable_var(line, 2, span, "FileReadByte")?;
                self.emit_inst(
                    IrInstruction::FileRead {
                        handle,
                        output,
                        max_len: Some(StringExpr::new("1")),
                        read_byte: true,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileWrite => {
                let handle = self.parse_writable_var(line, 1, span, "FileWrite")?;
                self.emit_inst(
                    IrInstruction::FileWrite {
                        handle,
                        data: StringExpr::new(line.get_str(2)),
                        write_byte: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileWriteByte => {
                let handle = self.parse_writable_var(line, 1, span, "FileWriteByte")?;
                self.emit_inst(
                    IrInstruction::FileWrite {
                        handle,
                        data: StringExpr::new(line.get_str(2)),
                        write_byte: true,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileReadUtf16Le => {
                if !self.ir.config.unicode {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileReadUTF16LE",
                        "only available when building a Unicode installer",
                    ));
                }
                let handle = self.parse_writable_var(line, 1, span, "FileReadUTF16LE")?;
                let output = self.parse_writable_var(line, 2, span, "FileReadUTF16LE")?;
                let max_len = non_empty_opt(line.get_str(3)).map(StringExpr::new);
                self.emit_inst(
                    IrInstruction::FileReadUtf16Le {
                        handle,
                        output,
                        max_len,
                        read_word: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileReadWord => {
                if !self.ir.config.unicode {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileReadWord",
                        "only available when building a Unicode installer",
                    ));
                }
                let handle = self.parse_writable_var(line, 1, span, "FileReadWord")?;
                let output = self.parse_writable_var(line, 2, span, "FileReadWord")?;
                self.emit_inst(
                    IrInstruction::FileReadUtf16Le {
                        handle,
                        output,
                        max_len: Some(StringExpr::new("1")),
                        read_word: true,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileWriteUtf16Le => {
                if !self.ir.config.unicode {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileWriteUTF16LE",
                        "only available when building a Unicode installer",
                    ));
                }
                let mut idx = 1usize;
                let mut write_bom = false;
                if line.get_str(idx).eq_ignore_ascii_case("/BOM") {
                    write_bom = true;
                    idx += 1;
                } else if line.get_str(idx).eq_ignore_ascii_case("/NoBOM") {
                    idx += 1;
                }
                if idx + 2 != line.num_tokens() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileWriteUTF16LE",
                        "expected [/BOM] handle text",
                    ));
                }
                let handle = self.parse_writable_var(line, idx, span, "FileWriteUTF16LE")?;
                self.emit_inst(
                    IrInstruction::FileWriteUtf16Le {
                        handle,
                        data: StringExpr::new(line.get_str(idx + 1)),
                        write_word: false,
                        write_bom,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileWriteWord => {
                if !self.ir.config.unicode {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileWriteWord",
                        "only available when building a Unicode installer",
                    ));
                }
                let handle = self.parse_writable_var(line, 1, span, "FileWriteWord")?;
                self.emit_inst(
                    IrInstruction::FileWriteUtf16Le {
                        handle,
                        data: StringExpr::new(line.get_str(2)),
                        write_word: true,
                        write_bom: false,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FileSeek => {
                let handle = self.parse_writable_var(line, 1, span, "FileSeek")?;
                let offset = StringExpr::new(line.get_str(2));
                let mode_str = line.get_str(3);
                let origin = if mode_str.is_empty() || mode_str.eq_ignore_ascii_case("SET") {
                    FileSeekOrigin::Set
                } else if mode_str.eq_ignore_ascii_case("CUR") {
                    FileSeekOrigin::Current
                } else if mode_str.eq_ignore_ascii_case("END") {
                    FileSeekOrigin::End
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "FileSeek",
                        format!("expected SET|CUR|END, got '{mode_str}'"),
                    ));
                };
                let position_output = if line.num_tokens() >= 5 && !line.get_str(4).is_empty() {
                    Some(self.parse_writable_var(line, 4, span, "FileSeek")?)
                } else {
                    None
                };
                self.emit_inst(
                    IrInstruction::FileSeek {
                        handle,
                        offset,
                        origin,
                        position_output,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FindFirst => {
                let handle_output = self.parse_writable_var(line, 1, span, "FindFirst")?;
                let filename_output = self.parse_writable_var(line, 2, span, "FindFirst")?;
                self.emit_inst(
                    IrInstruction::FindFirst {
                        handle_output,
                        filename_output,
                        filespec: StringExpr::new(line.get_str(3)),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FindNext => {
                let handle = self.parse_writable_var(line, 1, span, "FindNext")?;
                let filename_output = self.parse_writable_var(line, 2, span, "FindNext")?;
                self.emit_inst(
                    IrInstruction::FindNext {
                        handle,
                        filename_output,
                    },
                    false,
                );
                Ok(())
            }
            TokenId::FindClose => {
                let handle = self.parse_writable_var(line, 1, span, "FindClose")?;
                self.emit_inst(IrInstruction::FindClose { handle }, false);
                Ok(())
            }

            // Section & InstType runtime ops
            TokenId::SectionSetText => {
                let section = parse_section_ref(line.get_str(1));
                self.emit_inst(
                    IrInstruction::SectionSet {
                        section,
                        mode: SectionSetMode::SetText(StringExpr::new(line.get_str(2))),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SectionGetText => {
                let section = parse_section_ref(line.get_str(1));
                let out = self.parse_writable_var(line, 2, span, "SectionGetText")?;
                self.emit_inst(
                    IrInstruction::SectionSet {
                        section,
                        mode: SectionSetMode::GetText(out),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SectionSetFlags => {
                let section = parse_section_ref(line.get_str(1));
                self.emit_inst(
                    IrInstruction::SectionSet {
                        section,
                        mode: SectionSetMode::SetFlags(StringExpr::new(line.get_str(2))),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SectionGetFlags => {
                let section = parse_section_ref(line.get_str(1));
                let out = self.parse_writable_var(line, 2, span, "SectionGetFlags")?;
                self.emit_inst(
                    IrInstruction::SectionSet {
                        section,
                        mode: SectionSetMode::GetFlags(out),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SectionSetInstTypes => {
                let section = parse_section_ref(line.get_str(1));
                self.emit_inst(
                    IrInstruction::SectionSet {
                        section,
                        mode: SectionSetMode::SetInstTypes(StringExpr::new(line.get_str(2))),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SectionGetInstTypes => {
                let section = parse_section_ref(line.get_str(1));
                let out = self.parse_writable_var(line, 2, span, "SectionGetInstTypes")?;
                self.emit_inst(
                    IrInstruction::SectionSet {
                        section,
                        mode: SectionSetMode::GetInstTypes(out),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SectionSetSize => {
                let section = parse_section_ref(line.get_str(1));
                self.emit_inst(
                    IrInstruction::SectionSet {
                        section,
                        mode: SectionSetMode::SetSize(StringExpr::new(line.get_str(2))),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SectionGetSize => {
                let section = parse_section_ref(line.get_str(1));
                let out = self.parse_writable_var(line, 2, span, "SectionGetSize")?;
                self.emit_inst(
                    IrInstruction::SectionSet {
                        section,
                        mode: SectionSetMode::GetSize(out),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::InstTypeSetText => {
                self.emit_inst(
                    IrInstruction::InstTypeSet {
                        mode: InstTypeSetMode::SetText {
                            index: StringExpr::new(line.get_str(1)),
                            text: StringExpr::new(line.get_str(2)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::InstTypeGetText => {
                let output = self.parse_writable_var(line, 2, span, "InstTypeGetText")?;
                self.emit_inst(
                    IrInstruction::InstTypeSet {
                        mode: InstTypeSetMode::GetText {
                            index: StringExpr::new(line.get_str(1)),
                            output,
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::SetCurInstType => {
                self.emit_inst(
                    IrInstruction::InstTypeSet {
                        mode: InstTypeSetMode::SetCurrent {
                            index: StringExpr::new(line.get_str(1)),
                        },
                    },
                    false,
                );
                Ok(())
            }
            TokenId::GetCurInstType => {
                let output = self.parse_writable_var(line, 1, span, "GetCurInstType")?;
                self.emit_inst(
                    IrInstruction::InstTypeSet {
                        mode: InstTypeSetMode::GetCurrent { output },
                    },
                    false,
                );
                Ok(())
            }

            // Address pseudo-instructions, plugins, LockWindow, Log
            TokenId::GetFunctionAddr => {
                let output = self.parse_writable_var(line, 1, span, "GetFunctionAddress")?;
                let function = FunctionRef::new(line.get_str(2));
                self.emit_inst(
                    IrInstruction::GetFunctionAddr { output, function },
                    false,
                );
                Ok(())
            }
            TokenId::GetLabelAddr => {
                let output = self.parse_writable_var(line, 1, span, "GetLabelAddress")?;
                let target = self.parse_jump_target(line, 2, span, "GetLabelAddress")?;
                self.emit_inst(IrInstruction::GetLabelAddr { output, target }, false);
                Ok(())
            }
            TokenId::GetCurrentAddr => {
                let output = self.parse_writable_var(line, 1, span, "GetCurrentAddress")?;
                let lbl = format!("__nsi_curaddr_{}", self.next_rel_label_id);
                self.next_rel_label_id += 1;
                self.emit_label(lbl.clone());
                self.emit_inst(
                    IrInstruction::GetLabelAddr {
                        output,
                        target: JumpTarget::Label(lbl),
                    },
                    false,
                );
                Ok(())
            }
            TokenId::InitPluginsDir => {
                let fn_name = if self.uninstall_mode {
                    self.uninst_plugin_used = true;
                    "un.Initialize_____Plugins"
                } else {
                    self.plugin_used = true;
                    "Initialize_____Plugins"
                };
                self.emit_inst(
                    IrInstruction::Call {
                        target: CallTarget::Function(FunctionRef::new(fn_name)),
                    },
                    false,
                );
                self.emit_inst(
                    IrInstruction::SetFlag {
                        flag: ExecFlagId::StatusUpdate,
                        value: FlagValue::RestoreLastUsed,
                    },
                    true,
                );
                Ok(())
            }
            TokenId::LockWindow => {
                let locked = parse_on_off(line, 1, span, "LockWindow")?;
                self.emit_inst(IrInstruction::LockWindow { locked }, false);
                Ok(())
            }
            TokenId::LogSet | TokenId::LogText => {
                // Standard NSIS builds omit NSIS_CONFIG_LOG; emit warning and Nop if encountered.
                self.pp.emit_warning(
                    None,
                    format!(
                        "{}: logging support (NSIS_CONFIG_LOG) is disabled in standard NSIS builds",
                        line.get_str(0)
                    ),
                    Some(span.clone()),
                )?;
                self.emit_inst(IrInstruction::Nop, false);
                Ok(())
            }
        }
    }

    // ========================================================================
    // Macro, Include, and Plugin Helpers
    // ========================================================================

    fn handle_addplugindir(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let (filter, dir_arg) = if line.num_tokens() == 3 {
            let sw = line.get_str(1);
            let target = PluginTarget::parse_nsis(sw).ok_or_else(|| {
                NsiError::preproc(
                    span.clone(),
                    format!("!addplugindir: unknown target switch '{sw}'"),
                )
            })?;
            (Some(target), line.get_str(2))
        } else {
            (None, line.get_str(1))
        };
        let resolved = self.pp.resolve_path(dir_arg);
        self.plugins.add_plugin_dir(filter, resolved);
        Ok(())
    }

    fn handle_include(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut required = true;
        let mut memfile = false;
        let mut charset = CharsetSpec::Auto;
        let total = line.num_tokens();
        let mut file_idx = 1usize;

        while file_idx + 1 < total {
            let tok = line.get_str(file_idx);
            if tok.eq_ignore_ascii_case("/nonfatal") {
                required = false;
                file_idx += 1;
            } else if tok.eq_ignore_ascii_case("/memfile") {
                memfile = true;
                file_idx += 1;
            } else if tok.len() >= 9 && tok[..9].eq_ignore_ascii_case("/charset=") {
                charset = CharsetSpec::parse(&tok[9..]).ok_or_else(|| {
                    NsiError::preproc(span.clone(), format!("!include: invalid charset '{tok}'"))
                })?;
                file_idx += 1;
            } else {
                break;
            }
        }

        if file_idx + 1 != total {
            return Err(NsiError::preproc(
                span.clone(),
                "!include: unexpected arguments",
            ));
        }

        let target = line.get_str(file_idx);
        if target.is_empty() {
            return Err(NsiError::preproc(
                span.clone(),
                "!include: empty file name",
            ));
        }

        if memfile {
            if let Some(content) = self.pp.get_memfile_content(target) {
                if self.pp.include_depth >= MAX_INCLUDE_DEPTH {
                    return Err(NsiError::preproc(
                        span.clone(),
                        format!("!include: too many levels of includes ({MAX_INCLUDE_DEPTH} max)"),
                    ));
                }
                self.pp.include_depth += 1;
                let lines: Vec<String> = split_physical_lines(&content)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                let mem_name = format!("memfile:{target}");
                let res = self.process_line_stream(&lines, &mem_name, false);
                self.pp.include_depth -= 1;
                return res;
            }
            if required {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!include /memfile: memfile \"{target}\" not found"),
                ));
            }
            return Ok(());
        }

        let cur_dir = self.current_file_dir();
        let files = self.pp.resolve_include_files(target, cur_dir.as_deref());
        if files.is_empty() {
            if required {
                return Err(NsiError::FileNotFound {
                    span: span.clone(),
                    path: target.to_string(),
                });
            }
            self.pp.emit_warning(
                Some(6004),
                format!("!include: could not find: \"{target}\""),
                Some(span.clone()),
            )?;
            return Ok(());
        }

        for path in files {
            self.include_file_path(&path, charset)?;
        }
        Ok(())
    }

    fn handle_macro_def(
        &mut self,
        line: &LineParser,
        source_lines: &[String],
        cursor: &mut usize,
        span: &SourceSpan,
    ) -> Result<()> {
        let name = line.get_str(1).to_string();
        if name.is_empty() {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: "!macro requires a macro name".into(),
            });
        }
        let key = name.to_ascii_lowercase();
        if self.pp.macros.contains_key(&key) {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: format!("!macro: macro named \"{name}\" already exists"),
            });
        }

        let mut params = Vec::new();
        let mut seen_params = HashSet::new();
        for pc in 2..line.num_tokens() {
            let p = line.get_str(pc);
            if p.is_empty() {
                return Err(NsiError::Macro {
                    span: span.clone(),
                    message: format!("!macro: macro parameter {} is empty", pc - 1),
                });
            }
            if !seen_params.insert(p.to_ascii_lowercase()) {
                return Err(NsiError::Macro {
                    span: span.clone(),
                    message: format!("!macro: duplicate parameter name '{p}'"),
                });
            }
            params.push(p.to_string());
        }

        // Read raw lines until `!macroend` (matches `scriptpp.cpp:307-351`)
        let mut body_lines = Vec::new();
        let mut found_end = false;
        while *cursor < source_lines.len() {
            let raw = source_lines[*cursor].trim_end_matches(['\r', '\n', ' ', '\t']);
            *cursor += 1;

            let mut probe = LineParser::new(false);
            if probe.parse(raw, false).is_ok() {
                let first = probe.get_str(0);
                if first.eq_ignore_ascii_case("!macroend") {
                    found_end = true;
                    break;
                }
                if first.eq_ignore_ascii_case("!macro") {
                    return Err(NsiError::Macro {
                        span: span.clone(),
                        message: "can't define a macro inside a macro".into(),
                    });
                }
            }

            if raw.is_empty() {
                body_lines.push(" ".to_string());
            } else {
                body_lines.push(raw.to_string());
            }
        }

        if !found_end {
            return Err(NsiError::UnclosedBlock {
                span: span.clone(),
                message: format!("!macro \"{name}\" unterminated (no !macroend found)"),
            });
        }

        self.pp.macros.insert(
            key,
            MacroDef {
                name,
                params,
                lines: body_lines,
            },
        );
        Ok(())
    }

    fn handle_insert_macro(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let name = line.get_str(1).to_string();
        let key = name.to_ascii_lowercase();
        let macro_def = self.pp.macros.get(&key).cloned().ok_or_else(|| NsiError::Macro {
            span: span.clone(),
            message: format!("!insertmacro: macro named \"{name}\" not found"),
        })?;

        let passed = line.num_tokens().saturating_sub(2);
        if passed != macro_def.params.len() {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: format!(
                    "!insertmacro: macro \"{name}\" requires {} parameter(s), passed {passed}",
                    macro_def.params.len()
                ),
            });
        }

        if self.pp.macro_depth >= MAX_MACRO_DEPTH {
            return Err(NsiError::Macro {
                span: span.clone(),
                message: format!("!insertmacro: insert depth limited to {MAX_MACRO_DEPTH} macros"),
            });
        }

        // Save shadowed defines and bind macro parameters
        let mut saved_params: Vec<(String, Option<String>)> =
            Vec::with_capacity(macro_def.params.len());
        for (i, param_name) in macro_def.params.iter().enumerate() {
            let prev = self.pp.defines.get(param_name).map(str::to_owned);
            saved_params.push((param_name.clone(), prev));
            self.pp
                .defines
                .set(param_name.clone(), line.get_str(i + 2).to_string());
        }

        let old_inside_comment = self.inside_comment;
        self.inside_comment = false;
        let old_macro = self.pp.current_macro.replace(macro_def.name.clone());
        self.pp.defines.set("__MACRO__", macro_def.name.clone());
        self.pp.macro_depth += 1;

        let macro_source_name = format!("macro:{}", macro_def.name);
        let res = self.process_line_stream(&macro_def.lines, &macro_source_name, true);

        // Always restore macro state even on error
        self.pp.macro_depth -= 1;
        self.inside_comment = old_inside_comment;
        self.pp.defines.remove("__MACRO__");
        self.pp.current_macro = old_macro;
        if let Some(ref prev_macro) = self.pp.current_macro {
            self.pp.defines.set("__MACRO__", prev_macro.clone());
        }
        for (param_name, prev) in saved_params {
            self.pp.defines.remove(&param_name);
            if let Some(val) = prev {
                self.pp.defines.set(param_name, val);
            }
        }

        res
    }

    fn handle_plugin_command(
        &mut self,
        info: &crate::nsi::plugins::PluginCommandInfo,
        line: &LineParser,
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
            false,
        );

        // 2. Ensure plugin DLL asset is in datablock and emit ExtractFile to $PLUGINSDIR\<dll>
        let temp_dll = format!("$PLUGINSDIR\\{}", info.target_dll_filename());
        let asset_ref = match self
            .plugins
            .get_dll_data_handle(target, is_uninst, &info.dll_name)
        {
            Some(existing) => existing,
            None => {
                let mut asset = DatablockAsset::from_path(&info.dll_path);
                asset.no_compress = self.ir.config.compress_mode == CompressMode::Off;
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

        // 4. Optional /NOUNLOAD then push arguments in REVERSE order (`script.cpp:5150-5169`)
        let mut arg_start = 1usize;
        let mut no_unload = false;
        if line.num_tokens() > 1 && line.get_str(1).eq_ignore_ascii_case("/NOUNLOAD") {
            no_unload = true;
            arg_start = 2;
        }

        let mut nounload_misused = false;
        for idx in (arg_start..line.num_tokens()).rev() {
            let arg = line.get_str(idx);
            if arg.eq_ignore_ascii_case("/NOUNLOAD") {
                nounload_misused = true;
            }
            self.emit_inst(
                IrInstruction::PushPop(PushPopOp::Push(StringExpr::new(arg))),
                true,
            );
        }
        if nounload_misused {
            self.pp.emit_warning(
                Some(6015),
                "/NOUNLOAD must come first before any plugin parameter",
                Some(span.clone()),
            )?;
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
        info: &crate::nsi::plugins::PluginCommandInfo,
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

    // ========================================================================
    // Pages, Sections, Functions
    // ========================================================================

    fn handle_page(&mut self, is_uninstall: bool, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut effective_tokens = line.num_tokens();
        let enable_cancel = effective_tokens > 2
            && line
                .get_str(effective_tokens - 1)
                .eq_ignore_ascii_case("/ENABLECANCEL");
        if enable_cancel {
            effective_tokens -= 1;
        }
        if is_uninstall {
            self.ir.config.uninst_enable_last_page_cancel = enable_cancel;
            self.ir.uninstall.get_or_insert_with(ProgramIr::new);
        } else {
            self.ir.config.enable_last_page_cancel = enable_cancel;
        }

        let kind = parse_page_kind(line.get_str(1), span, "Page")?;
        let mut page = PageIr::new(kind);

        if kind == PageKind::Custom {
            if effective_tokens < 3 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "Page",
                    "custom page must have a creator function",
                ));
            }
            if effective_tokens > 5 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "Page".into(),
                    expected: "2..=4".into(),
                    actual: effective_tokens - 1,
                });
            }
            let creator = line.get_str(2);
            if !creator.is_empty() {
                validate_page_callback_name(creator, is_uninstall, span)?;
                page.pre_func = Some(FunctionRef::new(creator));
            }
            if effective_tokens >= 4 {
                let leave = line.get_str(3);
                if !leave.is_empty() {
                    validate_page_callback_name(leave, is_uninstall, span)?;
                    page.leave_func = Some(FunctionRef::new(leave));
                }
            }
            if effective_tokens >= 5 {
                let cap = line.get_str(4);
                if !cap.is_empty() {
                    page.caption = Some(cap.to_string());
                }
            }
        } else {
            if effective_tokens > 5 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "Page".into(),
                    expected: "1..=4".into(),
                    actual: effective_tokens - 1,
                });
            }
            if effective_tokens >= 3 && !line.get_str(2).is_empty() {
                let f = line.get_str(2);
                validate_page_callback_name(f, is_uninstall, span)?;
                page.pre_func = Some(FunctionRef::new(f));
            }
            if effective_tokens >= 4 && !line.get_str(3).is_empty() {
                let f = line.get_str(3);
                validate_page_callback_name(f, is_uninstall, span)?;
                page.show_func = Some(FunctionRef::new(f));
            }
            if effective_tokens >= 5 && !line.get_str(4).is_empty() {
                let f = line.get_str(4);
                validate_page_callback_name(f, is_uninstall, span)?;
                page.leave_func = Some(FunctionRef::new(f));
            }
        }

        let prog = if is_uninstall {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        };
        prog.pages.push(page);
        if kind == PageKind::InstFiles {
            prog.pages.push(PageIr::new(PageKind::Completed));
        }
        Ok(())
    }

    fn handle_page_ex(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let raw = line.get_str(1);
        let (is_uninstall, kind_str) =
            if raw.len() >= 3 && raw[..3].eq_ignore_ascii_case("un.") {
                (true, &raw[3..])
            } else {
                (false, raw)
            };

        let kind = parse_page_kind(kind_str, span, "PageEx")?;
        if is_uninstall {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new);
        }
        let mut page = PageIr::new(kind);
        page.flags |= PF_PAGE_EX;

        self.uninstall_mode = is_uninstall;
        self.pp.set_uninstall_predefine(is_uninstall);
        self.pp.set_scope_predefine(ScopePredefine::PageEx(raw.to_string()));
        self.active_page = Some(ActivePage { is_uninstall, page });
        Ok(())
    }

    fn handle_page_ex_end(&mut self, span: &SourceSpan) -> Result<()> {
        let Some(ap) = self.active_page.take() else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "PageExEnd without matching PageEx".into(),
            });
        };
        if ap.page.kind == PageKind::Custom && ap.page.pre_func.is_none() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PageExEnd",
                "custom pages must have a creator function",
            ));
        }
        let is_instfiles = ap.page.kind == PageKind::InstFiles;
        let prog = if ap.is_uninstall {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        };
        prog.pages.push(ap.page);
        if is_instfiles {
            prog.pages.push(PageIr::new(PageKind::Completed));
        }
        self.uninstall_mode = false;
        self.pp.set_uninstall_predefine(false);
        self.pp.set_scope_predefine(ScopePredefine::Global);
        Ok(())
    }

    fn handle_page_callbacks(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let Some(ref mut ap) = self.active_page else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "PageCallbacks not valid outside PageEx".into(),
            });
        };
        let is_uninst = ap.is_uninstall;

        if ap.page.kind == PageKind::Custom {
            if line.num_tokens() > 3 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "PageCallbacks".into(),
                    expected: "0..=2".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            if line.num_tokens() >= 2 && !line.get_str(1).is_empty() {
                let f = line.get_str(1);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.pre_func = Some(FunctionRef::new(f));
            }
            if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                let f = line.get_str(2);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.leave_func = Some(FunctionRef::new(f));
            }
        } else {
            if line.num_tokens() >= 2 && !line.get_str(1).is_empty() {
                let f = line.get_str(1);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.pre_func = Some(FunctionRef::new(f));
            }
            if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                let f = line.get_str(2);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.show_func = Some(FunctionRef::new(f));
            }
            if line.num_tokens() >= 4 && !line.get_str(3).is_empty() {
                let f = line.get_str(3);
                validate_page_callback_name(f, is_uninst, span)?;
                ap.page.leave_func = Some(FunctionRef::new(f));
            }
        }
        Ok(())
    }

    fn handle_section(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut unselected = false;
        if line.num_tokens() > 1 && line.get_str(1).eq_ignore_ascii_case("/o") {
            unselected = true;
            idx = 2;
        } else if line.num_tokens() > 3 {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "Section".into(),
                expected: "0..=2".into(),
                actual: line.num_tokens() - 1,
            });
        }

        let raw_name = line.get_str(idx);
        let def_name = line.get_str(idx + 1);

        let mut name_slice = raw_name;
        let hidden = if let Some(rest) = name_slice.strip_prefix('-') {
            name_slice = rest;
            true
        } else {
            false
        };

        let mut flags = if unselected { 0 } else { SF_SELECTED };
        if let Some(rest) = name_slice.strip_prefix('!') {
            name_slice = rest;
            flags |= SF_BOLD;
        }

        let mut is_uninst = false;
        if name_slice.len() >= 3 && name_slice[..3].eq_ignore_ascii_case("un.") {
            is_uninst = true;
            name_slice = &name_slice[3..];
        }
        if name_slice.eq_ignore_ascii_case("uninstall") {
            is_uninst = true;
        }

        if self.sectiongroup_open_cnt > 0 && is_uninst != self.sectiongroup_uninstall {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "cannot mix installer and uninstaller sections inside SectionGroup".into(),
            });
        }

        let display_name = if hidden {
            String::new()
        } else {
            name_slice.to_string()
        };
        let inst_types_mask = if !hidden && !name_slice.is_empty() {
            0
        } else {
            u32::MAX
        };

        let sec_index = if is_uninst {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new).sections.len()
        } else {
            self.ir.install.sections.len()
        };

        let id = if !def_name.is_empty() {
            if !self.pp.defines.add(def_name, sec_index.to_string()) {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("\"{def_name}\" already defined, can't assign section index"),
                ));
            }
            Some(def_name.to_string())
        } else {
            None
        };

        let section = SectionIr {
            id,
            name: display_name,
            flags,
            inst_types_mask,
            extra_size_kb: 0,
            body: Vec::new(),
        };

        self.uninstall_mode = is_uninst;
        self.pp.set_uninstall_predefine(is_uninst);
        self.pp
            .set_scope_predefine(ScopePredefine::Section(raw_name.to_string()));
        self.active_code = Some(ActiveCode::Section {
            is_uninstall: is_uninst,
            section,
            stmts: Vec::new(),
        });
        Ok(())
    }

    fn handle_section_end(&mut self, span: &SourceSpan) -> Result<()> {
        let Some(ActiveCode::Section {
            is_uninstall,
            mut section,
            stmts,
        }) = self.active_code.take()
        else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "SectionEnd without matching Section".into(),
            });
        };

        section.body = resolve_relative_jumps(stmts, &mut self.next_rel_label_id, span)?;
        let prog = if is_uninstall {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        };
        prog.sections.push(section);

        if self.sectiongroup_open_cnt == 0 {
            self.uninstall_mode = false;
            self.pp.set_uninstall_predefine(false);
        } else {
            self.uninstall_mode = self.sectiongroup_uninstall;
            self.pp.set_uninstall_predefine(self.sectiongroup_uninstall);
        }
        self.pp.set_scope_predefine(ScopePredefine::Global);
        Ok(())
    }

    fn handle_section_in(
        &mut self,
        zero_based: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd = if zero_based {
            "SectionInstType"
        } else {
            "SectionIn"
        };
        let Some(ActiveCode::Section { ref mut section, .. }) = self.active_code else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: format!("{cmd} not valid outside Section"),
            });
        };

        for ti in 1..line.num_tokens() {
            let p = line.get_str(ti);
            if p.eq_ignore_ascii_case("RO") {
                section.flags |= SF_RO;
            } else {
                let raw_val = line.get_int(ti).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: cmd.into(),
                    value: p.to_string(),
                })?;
                let idx = if zero_based { raw_val } else { raw_val - 1 };
                if idx < 0 || (idx as usize) >= NSIS_MAX_INST_TYPES {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        cmd,
                        format!("install type index '{p}' out of range"),
                    ));
                }
                section.inst_types_mask |= 1u32 << (idx as u32);
            }
        }
        Ok(())
    }

    fn handle_section_group(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut expanded = false;
        if line.get_str(1).eq_ignore_ascii_case("/e") {
            expanded = true;
            idx = 2;
        }
        let raw_name = line.get_str(idx);
        let def_name = line.get_str(idx + 1);
        if raw_name.is_empty() || raw_name.eq_ignore_ascii_case("un.") {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SectionGroup",
                "section group name cannot be empty",
            ));
        }

        let mut name_slice = raw_name;
        let mut flags = SF_SECGRP | SF_SELECTED;
        if expanded {
            flags |= SF_EXPAND;
        }
        if let Some(rest) = name_slice.strip_prefix('!') {
            name_slice = rest;
            flags |= SF_BOLD;
        }
        let mut is_uninst = false;
        if name_slice.len() >= 3 && name_slice[..3].eq_ignore_ascii_case("un.") {
            is_uninst = true;
            name_slice = &name_slice[3..];
        }
        if name_slice.eq_ignore_ascii_case("uninstall") {
            is_uninst = true;
        }

        if self.sectiongroup_open_cnt > 0 && is_uninst != self.sectiongroup_uninstall {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "cannot nest mismatched install/uninstall SectionGroups".into(),
            });
        }

        let prog = if is_uninst {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        };
        let sec_index = prog.sections.len();

        let id = if !def_name.is_empty() {
            if !self.pp.defines.add(def_name, sec_index.to_string()) {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("\"{def_name}\" already defined, can't assign section group index"),
                ));
            }
            Some(def_name.to_string())
        } else {
            None
        };

        let mut sec = SectionIr::group_start(name_slice, expanded);
        sec.id = id;
        sec.flags = flags;
        prog.sections.push(sec);

        self.sectiongroup_open_cnt += 1;
        self.sectiongroup_uninstall = is_uninst;
        self.uninstall_mode = is_uninst;
        self.pp.set_uninstall_predefine(is_uninst);
        Ok(())
    }

    fn handle_section_group_end(&mut self, span: &SourceSpan) -> Result<()> {
        if self.sectiongroup_open_cnt == 0 {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "SectionGroupEnd: no SectionGroups are open".into(),
            });
        }
        let is_uninst = self.sectiongroup_uninstall;
        let prog = if is_uninst {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        };
        prog.sections.push(SectionIr::group_end());

        self.sectiongroup_open_cnt -= 1;
        if self.sectiongroup_open_cnt == 0 {
            self.sectiongroup_uninstall = false;
            self.uninstall_mode = false;
            self.pp.set_uninstall_predefine(false);
        }
        Ok(())
    }

    fn handle_function(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let name = line.get_str(1);
        if name.is_empty() || name.starts_with([':', '/']) {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Function",
                format!("invalid function name '{name}'"),
            ));
        }
        let is_uninst = name.len() >= 3 && name[..3].eq_ignore_ascii_case("un.");
        let prog = if is_uninst {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        };
        if prog.get_function(name).is_some() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Function",
                format!("function named \"{name}\" already exists"),
            ));
        }

        let function = FunctionIr::new(name);
        self.uninstall_mode = is_uninst;
        self.pp.set_uninstall_predefine(is_uninst);
        self.pp
            .set_scope_predefine(ScopePredefine::Function(name.to_string()));
        self.active_code = Some(ActiveCode::Function {
            is_uninstall: is_uninst,
            function,
            stmts: Vec::new(),
        });
        Ok(())
    }

    fn handle_function_end(&mut self, span: &SourceSpan) -> Result<()> {
        let Some(ActiveCode::Function {
            is_uninstall,
            mut function,
            stmts,
        }) = self.active_code.take()
        else {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "FunctionEnd without matching Function".into(),
            });
        };

        function.body = resolve_relative_jumps(stmts, &mut self.next_rel_label_id, span)?;
        let fn_name = function.name.clone();
        let prog = if is_uninstall {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        };
        prog.functions.insert(fn_name, function);

        self.uninstall_mode = false;
        self.pp.set_uninstall_predefine(false);
        self.pp.set_scope_predefine(ScopePredefine::Global);
        Ok(())
    }

    // ========================================================================
    // Complex Attributes & Instruction Handlers
    // ========================================================================

    fn handle_change_ui(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let target_str = line.get_str(1);
        let ui_target = match line.get_enum(
            1,
            &[
                "all",
                "IDD_LICENSE",
                "IDD_DIR",
                "IDD_SELCOM",
                "IDD_INST",
                "IDD_INSTFILES",
                "IDD_UNINST",
                "IDD_VERIFY",
                "IDD_LICENSE_FSRB",
                "IDD_LICENSE_FSCB",
            ],
        ) {
            Some(0) => UiDialogTarget::All,
            Some(1) => UiDialogTarget::DialogId(IDD_LICENSE),
            Some(2) => UiDialogTarget::DialogId(IDD_DIR),
            Some(3) => UiDialogTarget::DialogId(IDD_SELCOM),
            Some(4) => UiDialogTarget::DialogId(IDD_INST),
            Some(5) => UiDialogTarget::DialogId(IDD_INSTFILES),
            Some(6) => UiDialogTarget::DialogId(IDD_UNINST),
            Some(7) => UiDialogTarget::DialogId(IDD_VERIFY),
            Some(8) => UiDialogTarget::DialogId(IDD_LICENSE_FSRB),
            Some(9) => UiDialogTarget::DialogId(IDD_LICENSE_FSCB),
            _ => {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "ChangeUI",
                    format!("unknown dialog target '{target_str}'"),
                ));
            }
        };

        let ui_path = self.pp.resolve_path(line.get_str(2));
        let ui_bytes = fs::read(&ui_path).map_err(|_| NsiError::FileNotFound {
            span: span.clone(),
            path: line.get_str(2).to_string(),
        })?;

        // Inspect UI executable via `rsis_pe` to detect branding image holder in IDD_INST
        if matches!(
            ui_target,
            UiDialogTarget::All | UiDialogTarget::DialogId(IDD_INST)
        ) {
            if let Ok(re) = ResourceEditor::from_pe_bytes(&ui_bytes) {
                if let Some(raw_dlg) = re.get_resource(RT_DIALOG, IDD_INST, ANY_LANG_ID) {
                    if let Ok(dlg) = DialogTemplate::parse(raw_dlg) {
                        self.branding_image_found = dlg.find_branding_image_id().is_some();
                    }
                }
            }
        }

        if ui_target == UiDialogTarget::All {
            self.ir.resources.ui_file = Some(ui_path);
        } else {
            self.ir.resources.ui_dialog_overrides.push(UiDialogOverride {
                target: ui_target,
                ui_file: ui_path,
            });
        }
        Ok(())
    }

    fn handle_add_branding_image(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let pos = match line.get_enum(1, &["top", "left", "bottom", "right"]) {
            Some(0) => BrandingPosition::Top,
            Some(1) => BrandingPosition::Left,
            Some(2) => BrandingPosition::Bottom,
            Some(3) => BrandingPosition::Right,
            _ => {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "AddBrandingImage",
                    format!("expected top|left|bottom|right, got '{}'", line.get_str(1)),
                ));
            }
        };
        let size = parse_layout_unit_u16(line.get_str(2)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "AddBrandingImage".into(),
            value: line.get_str(2).to_string(),
        })?;
        let padding = if line.num_tokens() >= 4 {
            Some(
                parse_layout_unit_u16(line.get_str(3)).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "AddBrandingImage".into(),
                    value: line.get_str(3).to_string(),
                })?,
            )
        } else {
            None
        };
        self.branding_image_found = true;
        self.ir.resources.branding_images.push(BrandingImageSpec {
            position: pos,
            size,
            padding,
        });
        Ok(())
    }

    fn handle_branding_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut trim = BrandingTrimMode::None;
        if line.get_str(1).starts_with('/') {
            let sw = line.get_str(1);
            if sw.eq_ignore_ascii_case("/TRIMLEFT") {
                trim = BrandingTrimMode::Left;
                idx = 2;
            } else if sw.eq_ignore_ascii_case("/TRIMRIGHT") {
                trim = BrandingTrimMode::Right;
                idx = 2;
            } else if sw.eq_ignore_ascii_case("/TRIMCENTER") {
                trim = BrandingTrimMode::Center;
                idx = 2;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "BrandingText",
                    format!("unknown switch '{sw}'"),
                ));
            }
        }
        self.ir.config.branding_text_trim = trim;
        if idx < line.num_tokens() {
            let text = line.get_str(idx).to_string();
            self.ir.config.branding_text = Some(text.clone());
            self.ir
                .languages
                .set_inner_string(NlfStringId::Branding, text);
        }
        Ok(())
    }

    fn handle_bg_gradient(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        if line.num_tokens() == 1 {
            self.ir.config.bg_gradient = Some(BgGradientSpec {
                top_color: colorref_rgb(0, 0, 0),
                bottom_color: colorref_rgb(0, 0, 255),
                text_color: None,
            });
            return Ok(());
        }
        if line.get_str(1).eq_ignore_ascii_case("off") {
            if line.num_tokens() > 2 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "BGGradient".into(),
                    expected: "1".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            self.ir.config.bg_gradient = None;
            return Ok(());
        }
        let top = parse_nsis_color(line.get_str(1)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "BGGradient".into(),
            value: line.get_str(1).to_string(),
        })?;
        let bottom = if line.num_tokens() >= 3 {
            parse_nsis_color(line.get_str(2)).ok_or_else(|| NsiError::InvalidNumber {
                span: span.clone(),
                command: "BGGradient".into(),
                value: line.get_str(2).to_string(),
            })?
        } else {
            colorref_rgb(0, 0, 255)
        };
        let text_color = if line.num_tokens() >= 4 && !line.get_str(3).is_empty() {
            let tc = line.get_str(3);
            if tc.eq_ignore_ascii_case("notext") {
                None
            } else {
                Some(parse_nsis_color(tc).ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "BGGradient".into(),
                    value: tc.to_string(),
                })?)
            }
        } else {
            None
        };
        self.ir.config.bg_gradient = Some(BgGradientSpec {
            top_color: top,
            bottom_color: bottom,
            text_color,
        });
        Ok(())
    }

    fn handle_bg_font(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        if line.num_tokens() == 1 {
            self.ir.config.bg_font = Some(BgFont::default());
            return Ok(());
        }
        let mut font = BgFont {
            face_name: line.get_str(1).to_string(),
            height: 40,
            weight: FW_NORMAL,
            italic: 0,
            underline: 0,
            strike_out: 0,
            ..BgFont::default()
        };
        let mut height_set = false;
        let mut weight_set = false;
        for i in 2..line.num_tokens() {
            let tok = line.get_str(i);
            if tok.starts_with('/') {
                if tok.eq_ignore_ascii_case("/ITALIC") {
                    font.italic = 1;
                } else if tok.eq_ignore_ascii_case("/UNDERLINE") {
                    font.underline = 1;
                } else if tok.eq_ignore_ascii_case("/STRIKE") {
                    font.strike_out = 1;
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "BGFont",
                        format!("unknown switch '{tok}'"),
                    ));
                }
            } else if !height_set {
                font.height = line.get_int(i).unwrap_or(40);
                height_set = true;
            } else if !weight_set {
                font.weight = line.get_int(i).unwrap_or(FW_NORMAL);
                weight_set = true;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "BGFont",
                    format!("unexpected extra parameter '{tok}'"),
                ));
            }
        }
        self.ir.config.bg_font = Some(font);
        Ok(())
    }

    fn handle_install_colors(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        if line.get_str(1).eq_ignore_ascii_case("/windows") {
            self.ir.config.install_colors = Some(InstallColorsSpec::Windows);
            return Ok(());
        }
        if line.num_tokens() != 3 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstallColors",
                "expected '/windows' or '<fg_hex> <bg_hex>'",
            ));
        }
        let fg = parse_nsis_color(line.get_str(1)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "InstallColors".into(),
            value: line.get_str(1).to_string(),
        })?;
        let bg = parse_nsis_color(line.get_str(2)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "InstallColors".into(),
            value: line.get_str(2).to_string(),
        })?;
        self.ir.config.install_colors = Some(InstallColorsSpec::Custom {
            foreground: fg,
            background: bg,
        });
        Ok(())
    }

    fn handle_license_bk_color(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let p = line.get_str(1);
        let bg = if p.eq_ignore_ascii_case("/windows") || p.eq_ignore_ascii_case("/window") {
            LicenseBgColor::windows()
        } else if p.eq_ignore_ascii_case("/gray") || p.eq_ignore_ascii_case("/grey") {
            LicenseBgColor::gray()
        } else {
            let color = parse_nsis_color(p).ok_or_else(|| NsiError::InvalidNumber {
                span: span.clone(),
                command: "LicenseBkColor".into(),
                value: p.to_string(),
            })?;
            LicenseBgColor::Rgb(color)
        };
        self.ir.config.license_bg = Some(bg);
        Ok(())
    }

    fn handle_license_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let text = line.get_str(1).to_string();
        let button_text = non_empty_opt(line.get_str(2));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseText can only be used inside PageEx license".into(),
                });
            }
            ap.page.parms[0] = Some(text);
            ap.page.next = button_text;
        } else {
            let nlf_id = if self.uninstall_mode {
                NlfStringId::UnLicenseText
            } else {
                NlfStringId::LicenseText
            };
            self.ir.languages.set_inner_string(nlf_id, text.clone());
            if let Some(ref btn) = button_text {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::BtnLicense, btn.clone());
            }
            self.ir.config.license_text = Some(LicenseTextSpec { text, button_text });
        }
        Ok(())
    }

    fn handle_license_data(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg = line.get_str(1);
        let data = if let Some(lang_name) = crate::lang::parse_direct_lang_ref(arg) {
            LicenseData::LangString(lang_name.to_string())
        } else {
            let path = self.pp.resolve_path(arg);
            if !path.is_file() {
                return Err(NsiError::FileNotFound {
                    span: span.clone(),
                    path: arg.to_string(),
                });
            }
            LicenseData::File(path)
        };

        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseData can only be used inside PageEx license".into(),
                });
            }
            ap.page.license_data = Some(data);
        } else {
            self.ir.resources.license_data = Some(data);
        }
        Ok(())
    }

    fn handle_license_force_selection(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let kind = line.get_enum(1, &["off", "checkbox", "radiobuttons"]);
        let lfs = match kind {
            Some(0) => {
                if line.num_tokens() > 2 {
                    return Err(NsiError::WrongArgCount {
                        span: span.clone(),
                        command: "LicenseForceSelection".into(),
                        expected: "1".into(),
                        actual: line.num_tokens() - 1,
                    });
                }
                LicenseForceSelection::Off
            }
            Some(1) => {
                if line.num_tokens() > 3 {
                    return Err(NsiError::WrongArgCount {
                        span: span.clone(),
                        command: "LicenseForceSelection".into(),
                        expected: "1..=2".into(),
                        actual: line.num_tokens() - 1,
                    });
                }
                LicenseForceSelection::Checkbox {
                    accept_text: non_empty_opt(line.get_str(2)),
                }
            }
            Some(2) => LicenseForceSelection::RadioButtons {
                accept_text: non_empty_opt(line.get_str(2)),
                decline_text: non_empty_opt(line.get_str(3)),
            },
            _ => {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "LicenseForceSelection",
                    format!("expected off|checkbox|radiobuttons, got '{}'", line.get_str(1)),
                ));
            }
        };

        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::License {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "LicenseForceSelection can only be used inside PageEx license".into(),
                });
            }
            ap.page.flags &= !(PF_LICENSE_FORCE_SELECTION | PF_LICENSE_NO_FORCE_SELECTION);
            match &lfs {
                LicenseForceSelection::Off => {
                    ap.page.dlg_id = Some(IDD_LICENSE as i32);
                    ap.page.flags |= PF_LICENSE_NO_FORCE_SELECTION;
                }
                LicenseForceSelection::Checkbox { accept_text } => {
                    ap.page.dlg_id = Some(IDD_LICENSE_FSCB as i32);
                    ap.page.flags |= PF_LICENSE_FORCE_SELECTION;
                    ap.page.parms[2] = accept_text.clone();
                }
                LicenseForceSelection::RadioButtons {
                    accept_text,
                    decline_text,
                } => {
                    ap.page.dlg_id = Some(IDD_LICENSE_FSRB as i32);
                    ap.page.flags |= PF_LICENSE_FORCE_SELECTION;
                    ap.page.parms[2] = accept_text.clone();
                    ap.page.parms[3] = decline_text.clone();
                }
            }
            ap.page.license_force_selection = Some(lfs);
        } else {
            match &lfs {
                LicenseForceSelection::Checkbox { accept_text } => {
                    if let Some(t) = accept_text {
                        self.ir
                            .languages
                            .set_inner_string(NlfStringId::BtnLicenseAgree, t.clone());
                    }
                }
                LicenseForceSelection::RadioButtons {
                    accept_text,
                    decline_text,
                } => {
                    if let Some(t) = accept_text {
                        self.ir
                            .languages
                            .set_inner_string(NlfStringId::BtnLicenseAgree, t.clone());
                    }
                    if let Some(t) = decline_text {
                        self.ir
                            .languages
                            .set_inner_string(NlfStringId::BtnLicenseDisagree, t.clone());
                    }
                }
                LicenseForceSelection::Off => {}
            }
            self.ir.config.license_force_selection = Some(lfs);
        }
        Ok(())
    }

    fn handle_comp_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let t0 = non_empty_opt(line.get_str(1));
        let t1 = non_empty_opt(line.get_str(2));
        let t2 = non_empty_opt(line.get_str(3));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::Components {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "ComponentText can only be used inside PageEx components".into(),
                });
            }
            ap.page.parms[0] = t0;
            ap.page.parms[1] = t1;
            ap.page.parms[2] = t2;
        } else {
            if let Some(ref s) = t0 {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::CompText, s.clone());
            }
            if let Some(ref s) = t1 {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::CompSubText1, s.clone());
            }
            if let Some(ref s) = t2 {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::CompSubText2, s.clone());
            }
            self.ir.config.component_text = Some(ComponentTextSpec {
                text: t0,
                subtext1: t1,
                subtext2: t2,
            });
        }
        Ok(())
    }

    fn handle_dir_text(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let t0 = non_empty_opt(line.get_str(1));
        let t1 = non_empty_opt(line.get_str(2));
        let t2 = non_empty_opt(line.get_str(3));
        let t3 = non_empty_opt(line.get_str(4));
        if let Some(ref mut ap) = self.active_page {
            if ap.page.kind != PageKind::Directory {
                return Err(NsiError::InvalidPlacement {
                    span: span.clone(),
                    message: "DirText can only be used inside PageEx directory".into(),
                });
            }
            ap.page.parms[0] = t0;
            ap.page.parms[1] = t1;
            ap.page.parms[2] = t2;
            ap.page.parms[3] = t3;
        } else {
            if let Some(ref s) = t0 {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::DirText, s.clone());
            }
            if let Some(ref s) = t1 {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::DirSubText, s.clone());
            }
            if let Some(ref s) = t2 {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::BtnBrowse, s.clone());
            }
            if let Some(ref s) = t3 {
                self.ir
                    .languages
                    .set_inner_string(NlfStringId::DirBrowseText, s.clone());
            }
            self.ir.config.dir_text = Some(DirTextSpec {
                text: t0,
                subtext: t1,
                browse_button: t2,
                browse_dialog: t3,
            });
        }
        Ok(())
    }

    fn handle_set_font(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let tok1 = line.get_str(1);
        if tok1.len() >= 6 && tok1[..6].eq_ignore_ascii_case("/LANG=") {
            let lang_id = parse_lang_id(&tok1[6..]).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    "SetFont",
                    format!("invalid language id '{}'", &tok1[6..]),
                )
            })?;
            let face_name = line.get_str(2).to_string();
            let size = line.get_int(3).unwrap_or(8).max(0) as u32;
            self.ir
                .config
                .lang_fonts
                .insert(lang_id, FontSpec { face_name: face_name.clone(), size });
            if let Some(lang) = self.ir.languages.language_mut(lang_id) {
                lang.font_name = Some(face_name);
                lang.font_size = Some(size);
            }
        } else {
            let face_name = tok1.to_string();
            let size = line.get_int(2).unwrap_or(8).max(0) as u32;
            self.ir.config.set_font = Some(FontSpec {
                face_name: face_name.clone(),
                size,
            });
            self.ir.languages.set_global_font(face_name, size);
        }
        Ok(())
    }

    fn handle_inst_type(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg = line.get_str(1);
        if arg.eq_ignore_ascii_case("/NOCUSTOM") {
            self.ir.config.no_custom_inst_type = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/UNINSTNOCUSTOM") {
            self.ir.config.uninst_no_custom_inst_type = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/COMPONENTSONLYONCUSTOM") {
            self.ir.config.components_only_on_custom = true;
            return Ok(());
        }
        if arg.eq_ignore_ascii_case("/UNINSTCOMPONENTSONLYONCUSTOM") {
            self.ir.config.uninst_components_only_on_custom = true;
            return Ok(());
        }
        if arg.len() >= 14 && arg[..14].eq_ignore_ascii_case("/CUSTOMSTRING=") {
            let custom = arg[14..].to_string();
            self.ir.install.custom_inst_type_text = Some(custom.clone());
            self.ir
                .languages
                .set_inner_string(NlfStringId::CompCustom, custom);
            return Ok(());
        }
        if arg.starts_with('/') {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstType",
                format!("unknown switch '{arg}'"),
            ));
        }

        let (is_uninst, name) = if arg.len() >= 3 && arg[..3].eq_ignore_ascii_case("un.") {
            (true, &arg[3..])
        } else {
            (false, arg)
        };

        let prog = if is_uninst {
            self.ir.uninstall.get_or_insert_with(ProgramIr::new)
        } else {
            &mut self.ir.install
        };
        if prog.inst_types.len() >= NSIS_MAX_INST_TYPES {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "InstType",
                format!("no more than {NSIS_MAX_INST_TYPES} install types allowed"),
            ));
        }
        let idx = prog.inst_types.len();
        prog.inst_types.push(name.to_string());

        let def_name = line.get_str(2);
        if !def_name.is_empty() {
            self.pp.defines.set(def_name, idx.to_string());
        }
        Ok(())
    }

    fn handle_set_compressor(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut is_final = false;
        let mut is_solid = false;
        let mut idx = 1usize;

        while idx < line.num_tokens() && line.get_str(idx).starts_with('/') {
            let sw = line.get_str(idx);
            if sw.eq_ignore_ascii_case("/FINAL") {
                is_final = true;
            } else if sw.eq_ignore_ascii_case("/SOLID") {
                is_solid = true;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetCompressor",
                    format!("unknown switch '{sw}'"),
                ));
            }
            idx += 1;
        }

        if idx + 1 != line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressor",
                "expected compressor name (zlib|bzip2|lzma)",
            ));
        }

        let method = match line.get_enum(idx, &["zlib", "bzip2", "lzma"]) {
            Some(0) => CompressionMethod::Zlib,
            Some(1) => CompressionMethod::Bzip2,
            Some(2) => CompressionMethod::Lzma,
            _ => {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetCompressor",
                    format!("unknown compressor '{}'", line.get_str(idx)),
                ));
            }
        };

        if !self.compressor_final {
            self.ir.config.compression = method;
            self.ir.config.solid = is_solid;
            if is_final {
                self.compressor_final = true;
            }
        }
        Ok(())
    }

    fn handle_load_nlf(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let raw_path = line.get_str(1);
        let path = self.pp.resolve_path(raw_path);
        if !path.is_file() {
            return Err(NsiError::FileNotFound {
                span: span.clone(),
                path: raw_path.to_string(),
            });
        }

        let source = NlfFileSource::from_path(&path);
        let lang_id = self
            .ir
            .languages
            .add_source(&source)
            .map_err(|source| NsiError::Language {
                span: span.clone(),
                source,
            })?;

        if let Some(spec) = self.ir.languages.language(lang_id) {
            let name = spec
                .name
                .clone()
                .or_else(|| {
                    path.file_stem()
                        .and_then(|s| s.to_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| format!("{lang_id}"));
            let upper = name.to_ascii_uppercase();
            self.pp
                .defines
                .set(format!("LANG_{upper}"), lang_id.to_string());
            self.pp
                .defines
                .set(format!("LANG_{upper}_CP"), spec.codepage.to_string());
        }
        Ok(())
    }

    fn handle_lang_string(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let raw_name = line.get_str(1);
        let name = if raw_name.len() >= 3 && raw_name[..3].eq_ignore_ascii_case("un.") {
            &raw_name[3..]
        } else {
            raw_name
        };
        let lang_id = self.parse_lang_id_param(line, 2, span)?;
        let text = line.get_str(3);
        if let Some(warn) = self.ir.languages.define_lang_string(name, lang_id, text) {
            self.pp
                .emit_warning(Some(6030), warn.to_string(), Some(span.clone()))?;
        }
        Ok(())
    }

    fn handle_license_lang_string(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let name = line.get_str(1);
        let lang_id = self.parse_lang_id_param(line, 2, span)?;
        let file_arg = line.get_str(3);
        let path = self.pp.resolve_path(file_arg);

        let bytes = fs::read(&path).map_err(|_| NsiError::FileNotFound {
            span: span.clone(),
            path: file_arg.to_string(),
        })?;

        // Use language's codepage if no BOM is present
        let cp_charset = self
            .ir
            .languages
            .language(if lang_id == 0 {
                self.ir.languages.last_used_lang()
            } else {
                lang_id
            })
            .map(|spec| {
                if spec.is_unicode_only() {
                    CharsetSpec::Auto
                } else {
                    CharsetSpec::CodePage(spec.codepage)
                }
            })
            .unwrap_or(CharsetSpec::Auto);

        let effective_charset = if bytes.starts_with(&[0xEF, 0xBB, 0xBF])
            || bytes.starts_with(&[0xFF, 0xFE])
            || bytes.starts_with(&[0xFE, 0xFF])
        {
            CharsetSpec::Auto
        } else {
            cp_charset
        };

        let content = decode_bytes(&bytes, effective_charset, span)?;
        if let Some(warn) = self
            .ir
            .languages
            .define_license_lang_string(name, lang_id, content)
        {
            self.pp
                .emit_warning(Some(6031), warn.to_string(), Some(span.clone()))?;
        }
        Ok(())
    }

    fn parse_lang_id_param(
        &mut self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
    ) -> Result<u16> {
        let raw = line.get_str(idx);
        match parse_int(raw) {
            Some(v) if v >= 0 && v <= u16::MAX as i32 => {
                let lid = v as u16;
                if lid == 0 {
                    Ok(self.ir.languages.last_used_lang())
                } else {
                    Ok(lid)
                }
            }
            _ => {
                let fallback = self.ir.languages.last_used_lang();
                self.pp.emit_warning(
                    Some(6020),
                    format!("\"{raw}\" is not a valid language id, using language id {fallback}"),
                    Some(span.clone()),
                )?;
                Ok(fallback)
            }
        }
    }

    fn handle_vi_add_key(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut explicit_lang: Option<u16> = None;
        let tok1 = line.get_str(1);
        if tok1.len() >= 6 && tok1[..6].eq_ignore_ascii_case("/LANG=") {
            let lid = parse_lang_id(&tok1[6..]).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    "VIAddVersionKey",
                    format!("'{tok1}' is not a valid language code"),
                )
            })?;
            explicit_lang = Some(lid);
            idx = 2;
        }
        if idx + 2 != line.num_tokens() {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "VIAddVersionKey".into(),
                expected: "2..=3".into(),
                actual: line.num_tokens() - 1,
            });
        }

        let key = line.get_str(idx).to_string();
        let value = line.get_str(idx + 1).to_string();
        if key.is_empty() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "VIAddVersionKey",
                "empty name for version info key",
            ));
        }

        let lang_id = explicit_lang.unwrap_or_else(|| {
            self.ir
                .languages
                .language_ids()
                .next()
                .unwrap_or(NSIS_DEFAULT_LANG)
        });
        let codepage = if self.ir.config.unicode {
            DEFAULT_VERSION_CODEPAGE
        } else {
            self.ir
                .languages
                .language(lang_id)
                .map(|s| s.codepage as u16)
                .unwrap_or(1252)
        };

        let vi = self
            .ir
            .resources
            .version_info
            .get_or_insert_with(VersionInfoSpec::default);
        vi.entries.push(VersionKeyEntry {
            lang_id,
            codepage,
            key,
            value,
        });
        Ok(())
    }

    fn handle_def_var(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut is_global = false;
        if line.get_str(1).eq_ignore_ascii_case("/GLOBAL") {
            is_global = true;
            idx = 2;
        } else if line.num_tokens() == 3 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Var",
                format!("unknown switch '{}'", line.get_str(1)),
            ));
        }
        if self.active_code.is_some() && !is_global {
            return Err(NsiError::InvalidPlacement {
                span: span.clone(),
                message: "Var: inside Section/Function, use 'Var /GLOBAL name'".into(),
            });
        }
        let name = line.get_str(idx);
        if name.is_empty()
            || name.len() > 60
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Var",
                format!("invalid variable name '{name}' (only a-z, A-Z, 0-9, '.' and '_' allowed, max 60 chars)"),
            ));
        }
        let scope = if is_global || self.active_code.is_none() {
            VarScope::Global
        } else {
            VarScope::Section
        };
        if self.ir.variables.contains(name) {
            self.pp.emit_warning(
                Some(6010),
                format!("Var: \"{name}\" already declared"),
                Some(span.clone()),
            )?;
        }
        self.ir
            .variables
            .declare(name, scope)
            .map_err(NsiError::Ir)?;
        Ok(())
    }

    fn handle_manifest_supported_os(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let first = line.get_str(1);
        if line.num_tokens() == 2 {
            if first.eq_ignore_ascii_case("none") {
                self.ir.resources.manifest.supported_os = SupportedOsSpec::None;
                return Ok(());
            }
            if first.eq_ignore_ascii_case("all") {
                self.ir.resources.manifest.supported_os = SupportedOsSpec::All;
                return Ok(());
            }
        }
        let mut list = Vec::new();
        for i in 1..line.num_tokens() {
            let os = SupportedOs::parse_nsis(line.get_str(i)).map_err(|source| NsiError::Pe {
                span: span.clone(),
                source,
            })?;
            list.push(os);
        }
        self.ir.resources.manifest.supported_os = SupportedOsSpec::Explicit(list);
        Ok(())
    }

    fn handle_pe_add_resource(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut overwrite = false;
        let tok1 = line.get_str(1);
        if tok1.eq_ignore_ascii_case("/OVERWRITE") || tok1.eq_ignore_ascii_case("/REPLACE") {
            overwrite = true;
            idx = 2;
        }
        if idx + 3 > line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PEAddResource",
                "expected [/OVERWRITE|/REPLACE] file restype resname [reslang]",
            ));
        }
        let file_path = self.pp.resolve_path(line.get_str(idx));
        let res_type = parse_resource_type_id(line.get_str(idx + 1));
        let res_name = parse_resource_name_id(line.get_str(idx + 2));
        let lang_id = if idx + 3 < line.num_tokens() && !line.get_str(idx + 3).is_empty() {
            parse_resource_lang(line.get_str(idx + 3)).unwrap_or(NSIS_DEFAULT_LANG)
        } else {
            NSIS_DEFAULT_LANG
        };
        self.ir.resources.resource_patches.push(ResourcePatch::Add {
            res_type,
            res_name,
            lang_id,
            data: ResourcePatchData::File(file_path),
            overwrite,
        });
        Ok(())
    }

    fn handle_pe_remove_resource(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut no_errors = false;
        if line.get_str(1).eq_ignore_ascii_case("/NOERRORS") {
            no_errors = true;
            idx = 2;
        }
        if idx + 3 != line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "PERemoveResource",
                "expected [/NOERRORS] restype resname reslang|ALL",
            ));
        }
        let res_type = parse_resource_type_id(line.get_str(idx));
        let res_name = parse_resource_name_id(line.get_str(idx + 1));
        let lang_raw = line.get_str(idx + 2);
        let lang_id = if lang_raw.eq_ignore_ascii_case("ALL") {
            None
        } else {
            Some(parse_resource_lang(lang_raw).unwrap_or(NSIS_DEFAULT_LANG))
        };
        self.ir
            .resources
            .resource_patches
            .push(ResourcePatch::Remove {
                res_type,
                res_name,
                lang_id,
                no_errors,
            });
        Ok(())
    }

    fn handle_call(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let arg = line.get_str(1);
        if arg.is_empty() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "Call",
                "call target cannot be empty",
            ));
        }
        let target = if let Some(lbl) = arg.strip_prefix(':') {
            CallTarget::Label(lbl.to_string())
        } else if let Some(var) = self.try_parse_any_var(arg) {
            CallTarget::Var(var)
        } else {
            if self.uninstall_mode && !(arg.len() >= 3 && arg[..3].eq_ignore_ascii_case("un.")) {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "Call",
                    format!("uninstall code cannot call install function '{arg}'"),
                ));
            }
            if !self.uninstall_mode && arg.len() >= 3 && arg[..3].eq_ignore_ascii_case("un.") {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "Call",
                    format!("install code cannot call uninstall function '{arg}'"),
                ));
            }
            CallTarget::Function(FunctionRef::new(arg))
        };
        self.emit_inst(IrInstruction::Call { target }, false);
        Ok(())
    }

    fn emit_if_flag(
        &mut self,
        flag: ExecFlagId,
        new_value_mask: i32,
        line: &LineParser,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<()> {
        let if_set = self.parse_jump_target(line, 1, span, cmd)?;
        let if_not_set = if line.num_tokens() >= 3 {
            self.parse_jump_target(line, 2, span, cmd)?
        } else {
            JumpTarget::Next
        };
        self.emit_inst(
            IrInstruction::IfFlag {
                flag,
                if_set,
                if_not_set,
                new_value_mask,
            },
            false,
        );
        Ok(())
    }

    fn handle_set_file_attributes(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let path = StringExpr::new(line.get_str(1));
        let attr_str = line.get_str(2);
        let mut mask = 0u32;
        for part in attr_str.split('|') {
            let p = part.trim().to_ascii_uppercase();
            let bit = match p.as_str() {
                "FILE_ATTRIBUTE_NORMAL" | "NORMAL" | "0" => FileAttributes::NORMAL.raw(),
                "FILE_ATTRIBUTE_ARCHIVE" | "ARCHIVE" => FileAttributes::ARCHIVE.raw(),
                "FILE_ATTRIBUTE_HIDDEN" | "HIDDEN" => FileAttributes::HIDDEN.raw(),
                "FILE_ATTRIBUTE_OFFLINE" | "OFFLINE" => FileAttributes::OFFLINE.raw(),
                "FILE_ATTRIBUTE_READONLY" | "READONLY" => FileAttributes::READONLY.raw(),
                "FILE_ATTRIBUTE_SYSTEM" | "SYSTEM" => FileAttributes::SYSTEM.raw(),
                "FILE_ATTRIBUTE_TEMPORARY" | "TEMPORARY" => FileAttributes::TEMPORARY.raw(),
                "FILE_ATTRIBUTE_NOT_CONTENT_INDEXED" | "NOTINDEXED" => 0x0000_2000,
                _ => {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SetFileAttributes",
                        format!("unknown file attribute '{part}'"),
                    ));
                }
            };
            mask |= bit;
        }
        self.emit_inst(
            IrInstruction::SetFileAttributes {
                path,
                attributes: FileAttributes(mask),
            },
            false,
        );
        Ok(())
    }

    fn handle_copy_files(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut silent = false;
        let mut files_only = false;
        while idx < line.num_tokens() && line.get_str(idx).starts_with('/') {
            let sw = line.get_str(idx);
            if sw.eq_ignore_ascii_case("/SILENT") {
                silent = true;
            } else if sw.eq_ignore_ascii_case("/FILESONLY") {
                files_only = true;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "CopyFiles",
                    format!("unknown switch '{sw}'"),
                ));
            }
            idx += 1;
        }
        if idx + 2 > line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "CopyFiles",
                "expected source and destination paths",
            ));
        }
        let source = StringExpr::new(line.get_str(idx));
        let dest = StringExpr::new(line.get_str(idx + 1));
        let size_kb = if idx + 2 < line.num_tokens() && !line.get_str(idx + 2).is_empty() {
            let kb = line
                .get_int(idx + 2)
                .ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "CopyFiles".into(),
                    value: line.get_str(idx + 2).to_string(),
                })?;
            if let Some(ActiveCode::Section { ref mut section, .. }) = self.active_code {
                section.extra_size_kb = section.extra_size_kb.saturating_add(kb);
            }
            Some(kb.max(0) as u32)
        } else {
            None
        };
        self.emit_inst(
            IrInstruction::CopyFiles {
                source,
                dest,
                silent,
                files_only,
                size_kb,
            },
            false,
        );
        Ok(())
    }

    fn handle_file_cmd(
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
        if is_reserve && idx < line.num_tokens() && line.get_str(idx).eq_ignore_ascii_case("/plugin")
        {
            reserve_plugin = true;
            idx += 1;
        }
        if !is_reserve && idx < line.num_tokens() && line.get_str(idx).eq_ignore_ascii_case("/a") {
            store_attrib = true;
            idx += 1;
        }
        if !reserve_plugin && idx < line.num_tokens() && line.get_str(idx).eq_ignore_ascii_case("/r")
        {
            recursive = true;
            idx += 1;
        } else if !is_reserve
            && idx < line.num_tokens()
            && line.get_str(idx).len() >= 7
            && line.get_str(idx)[..7].eq_ignore_ascii_case("/oname=")
        {
            let name = &line.get_str(idx)[7..];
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

        if idx >= line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                cmd,
                "expected at least one file specification",
            ));
        }

        let mut emitted_first = false;

        // Handle `/oname=dest src` single-file case
        if let Some(dest_name) = oname {
            let src_spec = line.get_str(idx);
            let matched = self.find_matching_files(src_spec, false, &excluded);
            if matched.len() > 1 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "File",
                    format!("/oname= cannot match multiple files ('{src_spec}')"),
                ));
            }
            if matched.is_empty() {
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
                // Preserve relative jump count on nonfatal /oname= miss (`script.cpp:3694`)
                self.emit_inst(IrInstruction::Nop, false);
                return Ok(());
            }
            let (full_path, _) = &matched[0];
            self.emit_single_file(full_path, &dest_name, false, store_attrib, &mut emitted_first);
            return Ok(());
        }

        // Standard multi-spec / recursive `File` or `ReserveFile`
        while idx < line.num_tokens() {
            let raw_spec = line.get_str(idx);
            idx += 1;

            let spec_owned = if reserve_plugin
                && !raw_spec.contains(['\\', '/'])
            {
                let target = self.current_plugin_target();
                if let Some(found) = self.plugins.find_dll_path(target, raw_spec) {
                    found.to_string_lossy().into_owned()
                } else if let Some(ref nsis_dir) = self.pp.nsis_dir {
                    nsis_dir
                        .join("Plugins")
                        .join(target.dir_name())
                        .join(raw_spec)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    raw_spec.to_string()
                }
            } else {
                raw_spec.to_string()
            };

            let matched = self.find_matching_files(&spec_owned, recursive, &excluded);
            if matched.is_empty() {
                if fatal {
                    return Err(NsiError::FileNotFound {
                        span: span.clone(),
                        path: spec_owned,
                    });
                }
                self.pp.emit_warning(
                    Some(6016),
                    format!("{cmd}: \"{spec_owned}\" -> no files found"),
                    Some(span.clone()),
                )?;
                continue;
            }

            if is_reserve {
                for (full_path, _) in matched {
                    self.add_datablock_file(&full_path, true);
                }
            } else if !recursive {
                for (full_path, _) in matched {
                    let out_name = full_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    self.emit_single_file(
                        &full_path,
                        &out_name,
                        false,
                        store_attrib,
                        &mut emitted_first,
                    );
                }
            } else {
                // Recursive extraction: stash $OUTDIR in $_OUTDIR, switch subdirs as needed, restore
                let has_subdirs = matched.iter().any(|(_, rel)| !rel.is_empty());
                if has_subdirs {
                    self.emit_inst(
                        IrInstruction::AssignVar {
                            target: VarRef::orig_outdir(),
                            value: StringExpr::new("$OUTDIR"),
                            max_len: None,
                            start_offset: None,
                            unsafe_write: false,
                        },
                        emitted_first,
                    );
                    emitted_first = true;
                }
                let mut current_rel_dir = String::new();
                for (full_path, rel_dir) in matched {
                    if has_subdirs && rel_dir != current_rel_dir {
                        let out_path = if rel_dir.is_empty() {
                            "$_OUTDIR".to_string()
                        } else {
                            format!("$_OUTDIR\\{rel_dir}")
                        };
                        self.emit_inst(
                            IrInstruction::CreateDir {
                                path: StringExpr::new(out_path),
                                set_out_path: true,
                                restrict_acl: false,
                            },
                            emitted_first,
                        );
                        emitted_first = true;
                        current_rel_dir = rel_dir;
                    }
                    let out_name = full_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    self.emit_single_file(
                        &full_path,
                        &out_name,
                        false,
                        store_attrib,
                        &mut emitted_first,
                    );
                }
                if has_subdirs && !current_rel_dir.is_empty() {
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

        Ok(())
    }

    fn add_datablock_file(&mut self, path: &Path, reserve: bool) -> (DatablockRef, Option<FileTimestamp>) {
        let mut asset = DatablockAsset::from_path(path);
        asset.reserve = reserve;
        asset.no_compress = self.ir.config.compress_mode == CompressMode::Off;
        let ts = if self.ir.config.date_save
            || matches!(
                self.ir.config.default_overwrite,
                OverwriteMode::IfNewer | OverwriteMode::IfDiff
            ) {
            file_timestamp_from_path(path)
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

    fn emit_single_file(
        &mut self,
        path: &Path,
        out_name: &str,
        reserve: bool,
        store_attrib: bool,
        emitted_first: &mut bool,
    ) {
        let (asset_ref, timestamp) = self.add_datablock_file(path, reserve);
        let is_cont = *emitted_first;
        *emitted_first = true;
        self.emit_inst(
            IrInstruction::ExtractFile {
                output_name: StringExpr::new(out_name),
                asset: asset_ref,
                overwrite: self.ir.config.default_overwrite,
                allow_skip_files: self.ir.config.allow_skip_files,
                timestamp,
            },
            is_cont,
        );
        if store_attrib {
            self.emit_inst(
                IrInstruction::SetFileAttributes {
                    path: StringExpr::new(out_name),
                    attributes: FileAttributes::ARCHIVE,
                },
                true,
            );
        }
    }

    /// Find local files matching `spec` (with optional `/r` recursion and `/x` exclusions).
    /// Returns sorted `Vec<(full_path, relative_subdir_with_backslashes)>`.
    fn find_matching_files(
        &self,
        spec: &str,
        recursive: bool,
        excluded: &[String],
    ) -> Vec<(PathBuf, String)> {
        let resolved = self.pp.resolve_path(spec);
        let is_excluded = |name: &str| excluded.iter().any(|pat| wildcard_match_ci(name, pat));

        // Direct non-wildcard file
        if !spec.contains(['*', '?']) && resolved.is_file() {
            let fname = resolved
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if is_excluded(fname) {
                return Vec::new();
            }
            return vec![(resolved, String::new())];
        }

        // Direct directory path with `/r`: walk entire directory tree
        if recursive && !spec.contains(['*', '?']) && resolved.is_dir() {
            let base = resolved.clone();
            let mut out = Vec::new();
            for entry in WalkDir::new(&base)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|e| {
                    if e.depth() == 0 {
                        return true;
                    }
                    e.file_name()
                        .to_str()
                        .is_none_or(|n| !is_excluded(n))
                })
                .flatten()
            {
                if entry.file_type().is_file() {
                    let rel = entry
                        .path()
                        .parent()
                        .and_then(|p| p.strip_prefix(&base).ok())
                        .map(|p| {
                            p.to_string_lossy()
                                .replace('/', "\\")
                        })
                        .unwrap_or_default();
                    out.push((entry.path().to_path_buf(), rel));
                }
            }
            return out;
        }

        let dir = resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(self.pp.cwd.as_path());
        let file_pat = resolved
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("*");

        if !recursive {
            let Ok(entries) = fs::read_dir(dir) else {
                return Vec::new();
            };
            let mut out: Vec<(PathBuf, String)> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name().and_then(|s| s.to_str()).is_some_and(|n| {
                            wildcard_match_ci(n, file_pat) && !is_excluded(n)
                        })
                })
                .map(|p| (p, String::new()))
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            return out;
        }

        // Recursive wildcard matching under `dir`
        let mut out = Vec::new();
        for entry in WalkDir::new(dir)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                e.file_name()
                    .to_str()
                    .is_none_or(|n| !is_excluded(n))
            })
            .flatten()
        {
            if entry.file_type().is_file() {
                let fname = entry.file_name().to_str().unwrap_or("");
                if wildcard_match_ci(fname, file_pat) {
                    let rel = entry
                        .path()
                        .parent()
                        .and_then(|p| p.strip_prefix(dir).ok())
                        .map(|p| p.to_string_lossy().replace('/', "\\"))
                        .unwrap_or_default();
                    out.push((entry.path().to_path_buf(), rel));
                }
            }
        }
        out
    }

    fn handle_message_box(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut flags = MessageBoxFlags(0);
        for part in line.get_str(1).split('|') {
            let f = match part.trim().to_ascii_uppercase().as_str() {
                "MB_OK" => MessageBoxFlags::MB_OK,
                "MB_OKCANCEL" => MessageBoxFlags::MB_OKCANCEL,
                "MB_ABORTRETRYIGNORE" => MessageBoxFlags::MB_ABORTRETRYIGNORE,
                "MB_YESNOCANCEL" => MessageBoxFlags::MB_YESNOCANCEL,
                "MB_YESNO" => MessageBoxFlags::MB_YESNO,
                "MB_RETRYCANCEL" => MessageBoxFlags::MB_RETRYCANCEL,
                "MB_ICONSTOP" => MessageBoxFlags::MB_ICONSTOP,
                "MB_ICONQUESTION" => MessageBoxFlags::MB_ICONQUESTION,
                "MB_ICONEXCLAMATION" => MessageBoxFlags::MB_ICONEXCLAMATION,
                "MB_ICONINFORMATION" => MessageBoxFlags::MB_ICONINFORMATION,
                "MB_USERICON" => MessageBoxFlags::MB_USERICON,
                "MB_DEFBUTTON1" => MessageBoxFlags::MB_DEFBUTTON1,
                "MB_DEFBUTTON2" => MessageBoxFlags::MB_DEFBUTTON2,
                "MB_DEFBUTTON3" => MessageBoxFlags::MB_DEFBUTTON3,
                "MB_DEFBUTTON4" => MessageBoxFlags::MB_DEFBUTTON4,
                "MB_SETFOREGROUND" => MessageBoxFlags::MB_SETFOREGROUND,
                "MB_TOPMOST" => MessageBoxFlags::MB_TOPMOST,
                "MB_RIGHT" => MessageBoxFlags::MB_RIGHT,
                "MB_RTLREADING" => MessageBoxFlags::MB_RTLREADING,
                _ => {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "MessageBox",
                        format!("unknown flag '{part}'"),
                    ));
                }
            };
            flags |= f;
        }

        let text = StringExpr::new(line.get_str(2));
        let mut idx = 3usize;
        let mut silent_default = None;

        if idx < line.num_tokens() && line.get_str(idx).eq_ignore_ascii_case("/SD") {
            let sd_str = line.get_str(idx + 1);
            let sd = MessageBoxReturn::parse_nsis(sd_str).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    "MessageBox",
                    format!("invalid /SD return value '{sd_str}'"),
                )
            })?;
            silent_default = Some(sd);
            idx += 2;
        }

        let mut on_return1 = None;
        let mut on_return2 = None;

        if idx < line.num_tokens() {
            let ret1_str = line.get_str(idx);
            let jump1 = self.parse_jump_target(line, idx + 1, span, "MessageBox")?;
            if ret1_str != "0" {
                let ret1 = MessageBoxReturn::parse_nsis(ret1_str).ok_or_else(|| {
                    NsiError::invalid_arg(
                        span.clone(),
                        "MessageBox",
                        format!("invalid return id '{ret1_str}'"),
                    )
                })?;
                on_return1 = Some((ret1, jump1));
            }
            idx += 2;

            if idx < line.num_tokens() {
                let ret2_str = line.get_str(idx);
                let jump2 = self.parse_jump_target(line, idx + 1, span, "MessageBox")?;
                if ret2_str != "0" {
                    let ret2 = MessageBoxReturn::parse_nsis(ret2_str).ok_or_else(|| {
                        NsiError::invalid_arg(
                            span.clone(),
                            "MessageBox",
                            format!("invalid return id '{ret2_str}'"),
                        )
                    })?;
                    on_return2 = Some((ret2, jump2));
                }
            }
        }

        self.emit_inst(
            IrInstruction::MessageBox {
                flags,
                text,
                silent_default,
                on_return1,
                on_return2,
            },
            false,
        );
        Ok(())
    }

    fn handle_int_cmp(
        &mut self,
        id: TokenId,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let (unsigned, width, cmd) = match id {
            TokenId::IntCmp => (false, IntCmpWidth::Bits32, "IntCmp"),
            TokenId::IntCmpU => (true, IntCmpWidth::Bits32, "IntCmpU"),
            TokenId::Int64Cmp => (false, IntCmpWidth::Bits64, "Int64Cmp"),
            TokenId::Int64CmpU => (true, IntCmpWidth::Bits64, "Int64CmpU"),
            TokenId::IntPtrCmp => (false, IntCmpWidth::Ptr, "IntPtrCmp"),
            TokenId::IntPtrCmpU => (true, IntCmpWidth::Ptr, "IntPtrCmpU"),
            _ => unreachable!(),
        };
        let lhs = StringExpr::new(line.get_str(1));
        let rhs = StringExpr::new(line.get_str(2));
        let if_equal = self.parse_jump_target(line, 3, span, cmd)?;
        let if_less = if line.num_tokens() >= 5 {
            self.parse_jump_target(line, 4, span, cmd)?
        } else {
            JumpTarget::Next
        };
        let if_greater = if line.num_tokens() >= 6 {
            self.parse_jump_target(line, 5, span, cmd)?
        } else {
            JumpTarget::Next
        };
        self.emit_inst(
            IrInstruction::IntCmp {
                lhs,
                rhs,
                if_equal,
                if_less,
                if_greater,
                unsigned,
                width,
            },
            false,
        );
        Ok(())
    }

    fn handle_int_op(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let cmd = line.get_str(0);
        let output = self.parse_writable_var(line, 1, span, cmd)?;
        let lhs = StringExpr::new(line.get_str(2));
        let op_str = line.get_str(3);
        let op = match op_str {
            "+" => IntOpKind::Add,
            "-" => IntOpKind::Sub,
            "*" => IntOpKind::Mul,
            "/" => IntOpKind::Div,
            "|" => IntOpKind::BitOr,
            "&" => IntOpKind::BitAnd,
            "^" => IntOpKind::BitXor,
            "~" => IntOpKind::BitNot,
            "!" => IntOpKind::LogicalNot,
            "||" => IntOpKind::LogicalOr,
            "&&" => IntOpKind::LogicalAnd,
            "%" => IntOpKind::Mod,
            "<<" => IntOpKind::Shl,
            ">>" => IntOpKind::Sar,
            ">>>" => IntOpKind::Shr,
            _ => {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("unknown operator '{op_str}'"),
                ));
            }
        };
        let rhs = if op.is_unary() {
            if line.num_tokens() != 4 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: cmd.to_string(),
                    expected: "3".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            None
        } else {
            if line.num_tokens() != 5 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: cmd.to_string(),
                    expected: "4".into(),
                    actual: line.num_tokens() - 1,
                });
            }
            Some(StringExpr::new(line.get_str(4)))
        };
        self.emit_inst(
            IrInstruction::IntOp {
                output,
                lhs,
                rhs,
                op,
            },
            false,
        );
        Ok(())
    }

    fn handle_send_message(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        for i in 1..=4 {
            if line.get_str(i).starts_with('/') {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SendMessage",
                    format!("unexpected switch '{}'", line.get_str(i)),
                ));
            }
        }
        let mut idx = 5usize;
        let output = if idx < line.num_tokens() {
            if let Some(var) = self.try_parse_writable_var(line.get_str(idx)) {
                idx += 1;
                Some(var)
            } else {
                None
            }
        } else {
            None
        };
        let timeout_ms = if idx < line.num_tokens()
            && line.get_str(idx).len() >= 9
            && line.get_str(idx)[..9].eq_ignore_ascii_case("/TIMEOUT=")
        {
            let val_str = &line.get_str(idx)[9..];
            idx += 1;
            let ms = parse_int(val_str).unwrap_or(0).max(0) as u32;
            Some(ms)
        } else {
            None
        };
        if idx < line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SendMessage",
                format!("unexpected extra argument '{}'", line.get_str(idx)),
            ));
        }

        let parse_param = |raw: &str| {
            if let Some(rest) = raw.strip_prefix("STR:") {
                SendMessageParam::Str(StringExpr::new(rest))
            } else {
                SendMessageParam::Int(StringExpr::new(raw))
            }
        };

        self.emit_inst(
            IrInstruction::SendMessage {
                output,
                hwnd: StringExpr::new(line.get_str(1)),
                msg: StringExpr::new(line.get_str(2)),
                wparam: parse_param(line.get_str(3)),
                lparam: parse_param(line.get_str(4)),
                timeout_ms,
            },
            false,
        );
        Ok(())
    }

    fn handle_set_ctl_colors(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let hwnd = StringExpr::new(line.get_str(1));
        let mut a = 2usize;
        let ctok = line.num_tokens();
        let is_branding = line.get_str(2).eq_ignore_ascii_case("/BRANDING");
        let is_reset = line.get_str(2).eq_ignore_ascii_case("/RESET");
        if is_branding {
            a = 3;
        } else if is_reset {
            if ctok != 3 {
                return Err(NsiError::WrongArgCount {
                    span: span.clone(),
                    command: "SetCtlColors".into(),
                    expected: "2".into(),
                    actual: ctok - 1,
                });
            }
            a = 4;
        } else if ctok == 5 {
            return Err(NsiError::WrongArgCount {
                span: span.clone(),
                command: "SetCtlColors".into(),
                expected: "3".into(),
                actual: 4,
            });
        }

        let colors = if is_reset {
            CtlColorsIr::reset()
        } else {
            let mut c = CtlColorsIr {
                text: 0,
                background: 0,
                brush_style: BS_SOLID,
                bk_mode: OPAQUE,
                flags: 0,
            };
            let bg_str = line.get_str(a + 1);
            if bg_str.eq_ignore_ascii_case("transparent") {
                c.flags |= CC_BKB;
                c.brush_style = BS_NULL;
                c.bk_mode = TRANSPARENT;
            } else if !bg_str.is_empty() {
                c.flags |= CC_BK | CC_BKB;
                c.background = parse_ctl_color(bg_str, &mut c.flags, CC_BK_SYS);
            }
            let fg_str = line.get_str(a);
            if !fg_str.is_empty() {
                c.flags |= CC_TEXT;
                c.text = parse_ctl_color(fg_str, &mut c.flags, CC_TEXT_SYS);
            }
            if is_branding {
                c.flags |= CC_BK | CC_BKB | CC_TEXT;
                c.brush_style = BS_NULL;
                c.bk_mode = OPAQUE;
                if bg_str.is_empty() {
                    c.background = COLOR_BTNFACE as u32;
                    c.flags |= CC_BK_SYS;
                }
                if fg_str.is_empty() {
                    c.text = COLOR_BTNFACE as u32;
                    c.flags |= CC_TEXT_SYS;
                }
            }
            c
        };

        let colors_index = self.cur_program_mut().add_ctl_colors(colors);
        self.emit_inst(IrInstruction::SetCtlColors { hwnd, colors_index }, false);
        Ok(())
    }

    fn handle_set_branding_image(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut img_id: Option<u16> = None;
        let mut resize = false;
        let mut bmp: Option<String> = None;

        for i in 1..line.num_tokens() {
            let tok = line.get_str(i);
            if tok.len() >= 7 && tok[..7].eq_ignore_ascii_case("/IMGID=") {
                let id = parse_int(&tok[7..]).unwrap_or(0);
                img_id = Some(id as u16);
            } else if tok.eq_ignore_ascii_case("/RESIZETOFIT") {
                resize = true;
            } else if bmp.is_none() {
                bmp = Some(tok.to_string());
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetBrandingImage",
                    format!("unexpected parameter '{tok}'"),
                ));
            }
        }

        let bmp = bmp.ok_or_else(|| {
            NsiError::invalid_arg(span.clone(), "SetBrandingImage", "missing bitmap path")
        })?;

        let control = match img_id {
            Some(id) if id != 0 => ImageControlTarget::DlgItemId(id),
            _ => {
                if !self.branding_image_found {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "SetBrandingImage",
                        "no branding image found in chosen UI (specify /IMGID= or AddBrandingImage)",
                    ));
                }
                ImageControlTarget::DefaultBrandingImage
            }
        };

        self.emit_inst(
            IrInstruction::LoadAndSetImage {
                control,
                image_type: ImageType::Bitmap,
                lr_flags: 0x0010, // LR_LOADFROMFILE
                image_id: ImageId::String(StringExpr::new(bmp)),
                exe_resource: false,
                fit_width: resize,
                fit_height: resize,
                output: None,
            },
            false,
        );
        Ok(())
    }

    fn handle_load_and_set_image(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut tidx = 1usize;
        let mut is_hwnd = true;
        let mut exe_resource = false;
        let mut is_string_id = false;
        let mut fit_width = false;
        let mut fit_height = false;

        while tidx < line.num_tokens() {
            let tok = line.get_str(tidx);
            if tok.eq_ignore_ascii_case("/EXERESOURCE") {
                exe_resource = true;
            } else if tok.eq_ignore_ascii_case("/STRINGID") {
                is_string_id = true;
            } else if tok.eq_ignore_ascii_case("/RESIZETOFIT") {
                fit_width = true;
                fit_height = true;
            } else if tok.eq_ignore_ascii_case("/RESIZETOFITWIDTH") {
                fit_width = true;
            } else if tok.eq_ignore_ascii_case("/RESIZETOFITHEIGHT") {
                fit_height = true;
            } else if tok.eq_ignore_ascii_case("/GETDLGITEM") {
                is_hwnd = false;
            } else if tok.starts_with('/') {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "LoadAndSetImage",
                    format!("unknown switch '{tok}'"),
                ));
            } else {
                break;
            }
            tidx += 1;
        }

        if tidx + 4 > line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "LoadAndSetImage",
                "expected ctrl imagetype lrflags imageid [output]",
            ));
        }

        let control = if is_hwnd {
            ImageControlTarget::Hwnd(StringExpr::new(line.get_str(tidx)))
        } else {
            let id = line.get_int(tidx).ok_or_else(|| NsiError::InvalidNumber {
                span: span.clone(),
                command: "LoadAndSetImage".into(),
                value: line.get_str(tidx).to_string(),
            })?;
            ImageControlTarget::DlgItemId(id as u16)
        };

        let img_type_raw =
            line.get_int(tidx + 1)
                .ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "LoadAndSetImage".into(),
                    value: line.get_str(tidx + 1).to_string(),
                })? as u32
                & LASIM_IMAGE;
        let image_type = match img_type_raw {
            0 => ImageType::Bitmap,
            1 => ImageType::Icon,
            2 => ImageType::Cursor,
            _ => ImageType::Bitmap,
        };

        let lr_flags = parse_intx(line.get_str(tidx + 2)).ok_or_else(|| NsiError::InvalidNumber {
            span: span.clone(),
            command: "LoadAndSetImage".into(),
            value: line.get_str(tidx + 2).to_string(),
        })? as u32
            & LASIM_LR;

        let image_id = if is_string_id {
            ImageId::String(StringExpr::new(line.get_str(tidx + 3)))
        } else {
            let res_id = line
                .get_int(tidx + 3)
                .ok_or_else(|| NsiError::InvalidNumber {
                    span: span.clone(),
                    command: "LoadAndSetImage".into(),
                    value: line.get_str(tidx + 3).to_string(),
                })?;
            ImageId::ResourceId(res_id as u16)
        };

        let output = if tidx + 4 < line.num_tokens() && !line.get_str(tidx + 4).is_empty() {
            Some(self.parse_writable_var(line, tidx + 4, span, "LoadAndSetImage")?)
        } else {
            None
        };

        self.emit_inst(
            IrInstruction::LoadAndSetImage {
                control,
                image_type,
                lr_flags,
                image_id,
                exe_resource,
                fit_width,
                fit_height,
                output,
            },
            false,
        );
        Ok(())
    }

    fn handle_create_font(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let output = self.parse_writable_var(line, 1, span, "CreateFont")?;
        let face_name = StringExpr::new(line.get_str(2));
        let mut height = None;
        let mut weight = None;
        let mut italic = false;
        let mut underline = false;
        let mut strike_out = false;

        for i in 3..line.num_tokens() {
            let tok = line.get_str(i);
            if tok.starts_with('/') {
                if tok.eq_ignore_ascii_case("/ITALIC") {
                    italic = true;
                } else if tok.eq_ignore_ascii_case("/UNDERLINE") {
                    underline = true;
                } else if tok.eq_ignore_ascii_case("/STRIKE") {
                    strike_out = true;
                } else {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "CreateFont",
                        format!("unknown switch '{tok}'"),
                    ));
                }
            } else if height.is_none() {
                height = Some(StringExpr::new(tok));
            } else if weight.is_none() {
                weight = Some(StringExpr::new(tok));
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "CreateFont",
                    format!("unexpected extra parameter '{tok}'"),
                ));
            }
        }

        self.emit_inst(
            IrInstruction::CreateFont {
                output,
                face_name,
                height,
                weight,
                italic,
                underline,
                strike_out,
            },
            false,
        );
        Ok(())
    }

    fn handle_exec_shell(
        &mut self,
        wait: bool,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd = if wait { "ExecShellWait" } else { "ExecShell" };
        let mut to = 0usize;
        let mut see_mask_flags = 0u32;

        loop {
            let tok = line.get_str(to + 1);
            let flag_bit = match tok.to_ascii_uppercase().as_str() {
                "/INVOKEIDLIST" => Some(0x0000_000Cu32),
                "/CONNECTNETDRV" => Some(0x0000_0080),
                "/DOENVSUBST" => Some(0x0000_0200),
                "/NOIDLIST" => Some(0x0000_1000),
                "/NOCONSOLE" => Some(0x0000_8000),
                "/NOZONECHECKS" => Some(0x0080_0000),
                "/WAITFORINPUTIDLE" => Some(0x0200_0000),
                "/LOGUSAGE" => Some(0x0400_0000),
                "/ASYNCOK" => Some(0x0010_0000),
                "/ALLOWERRORUI" => Some(0x0000_0100),
                _ => None,
            };
            if let Some(bit) = flag_bit {
                see_mask_flags |= bit;
                to += 1;
            } else if tok.starts_with('/') {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("unknown switch '{tok}'"),
                ));
            } else {
                break;
            }
        }

        if line.num_tokens() < to + 3 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                cmd,
                "expected verb and file",
            ));
        }

        let verb = StringExpr::new(line.get_str(to + 1));
        let file = StringExpr::new(line.get_str(to + 2));
        let parameters = non_empty_opt(line.get_str(to + 3)).map(StringExpr::new);
        let show_cmd = if line.num_tokens() > to + 4 && !line.get_str(to + 4).is_empty() {
            let sc_str = line.get_str(to + 4);
            ShowWindowCmd::parse_nsis(sc_str).ok_or_else(|| {
                NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("unknown show mode '{sc_str}'"),
                )
            })?
        } else {
            ShowWindowCmd::ShowNormal
        };

        self.emit_inst(
            IrInstruction::ShellExec {
                verb,
                file,
                parameters,
                show_cmd,
                wait,
                see_mask_flags,
            },
            false,
        );
        Ok(())
    }

    fn handle_dll_call(
        &mut self,
        id: TokenId,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let dll_path = StringExpr::new(line.get_str(1));
        match id {
            TokenId::UnRegDll => {
                self.emit_inst(
                    IrInstruction::RegisterDll {
                        dll_path,
                        function: StringExpr::new("DllUnregisterServer"),
                        mode: DllCallMode::Unregister,
                        no_unload: false,
                        use_loaded_module: false,
                    },
                    false,
                );
            }
            TokenId::RegDll => {
                let func = if line.num_tokens() >= 3 && !line.get_str(2).is_empty() {
                    line.get_str(2)
                } else {
                    "DllRegisterServer"
                };
                self.emit_inst(
                    IrInstruction::RegisterDll {
                        dll_path,
                        function: StringExpr::new(func),
                        mode: DllCallMode::Register,
                        no_unload: false,
                        use_loaded_module: false,
                    },
                    false,
                );
            }
            TokenId::CallInstDll => {
                let mut idx = 2usize;
                let mut no_unload = false;
                if line.get_str(idx).eq_ignore_ascii_case("/NOUNLOAD") {
                    no_unload = true;
                    idx += 1;
                }
                if idx + 1 != line.num_tokens() || line.get_str(idx).is_empty() {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "CallInstDLL",
                        "expected dll_path [/NOUNLOAD] function",
                    ));
                }
                self.emit_inst(
                    IrInstruction::RegisterDll {
                        dll_path,
                        function: StringExpr::new(line.get_str(idx)),
                        mode: DllCallMode::PluginCall,
                        no_unload,
                        use_loaded_module: false,
                    },
                    false,
                );
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn handle_create_shortcut(&mut self, line: &mut LineParser, span: &SourceSpan) -> Result<()> {
        let mut no_working_dir = false;
        if line.get_str(1).eq_ignore_ascii_case("/NoWorkingDir") {
            no_working_dir = true;
            line.eat_token();
        }
        if line.num_tokens() < 3 {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "CreateShortcut",
                "expected shortcut_name.lnk and shortcut_target",
            ));
        }

        let link_path = StringExpr::new(line.get_str(1));
        let target_path = StringExpr::new(line.get_str(2));
        let parameters = non_empty_opt(line.get_str(3)).map(StringExpr::new);
        let icon_file = non_empty_opt(line.get_str(4)).map(StringExpr::new);

        let icon_index: u16 = if line.num_tokens() > 5 && !line.get_str(5).is_empty() {
            let idx = line.get_int(5).ok_or_else(|| NsiError::InvalidNumber {
                span: span.clone(),
                command: "CreateShortcut".into(),
                value: line.get_str(5).to_string(),
            })?;
            if idx < 0 || (idx as u32) > CS_II_MAX {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "CreateShortcut",
                    format!("icon index {idx} out of range 0..={CS_II_MAX}"),
                ));
            }
            idx as u16
        } else {
            0
        };

        let show_cmd = if line.num_tokens() > 6 && !line.get_str(6).is_empty() {
            let sc_str = line.get_str(6);
            let cmd = match line.get_enum(6, &["SW_SHOWNORMAL", "SW_SHOWMAXIMIZED", "SW_SHOWMINIMIZED"]) {
                Some(0) => ShowWindowCmd::ShowNormal,
                Some(1) => ShowWindowCmd::ShowMaximized,
                Some(2) => ShowWindowCmd::ShowMinNoActive,
                _ => {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        "CreateShortcut",
                        format!("unknown show mode '{sc_str}'"),
                    ));
                }
            };
            Some(cmd)
        } else {
            None
        };

        let mut hotkey: u16 = 0;
        if line.num_tokens() > 7 && !line.get_str(7).is_empty() {
            let hk = line.get_str(7).to_ascii_uppercase();
            if hk.contains("ALT|") {
                hotkey |= 0x04 << 8; // HOTKEYF_ALT
            }
            if hk.contains("CONTROL|") {
                hotkey |= 0x02 << 8; // HOTKEYF_CONTROL
            }
            if hk.contains("EXT|") {
                hotkey |= 0x08 << 8; // HOTKEYF_EXT
            }
            if hk.contains("SHIFT|") {
                hotkey |= 0x01 << 8; // HOTKEYF_SHIFT
            }
            let key_part = hk.rsplit('|').next().unwrap_or("");
            if let Some(fnum) = key_part.strip_prefix('F') {
                if let Ok(n) = fnum.parse::<u16>() {
                    if (1..=24).contains(&n) {
                        hotkey |= 0x70 - 1 + n; // VK_F1 = 0x70
                    } else {
                        self.pp.emit_warning(
                            Some(6018),
                            format!("CreateShortcut: F-key \"{key_part}\" out of range"),
                            Some(span.clone()),
                        )?;
                    }
                }
            } else if key_part.len() == 1 {
                let b = key_part.as_bytes()[0];
                hotkey |= b as u16;
            }
        }

        let description = non_empty_opt(line.get_str(8)).map(StringExpr::new);

        self.emit_inst(
            IrInstruction::CreateShortcut {
                link_path,
                target_path,
                parameters,
                icon_file,
                icon_index,
                show_cmd,
                hotkey,
                description,
                no_working_dir,
            },
            false,
        );
        Ok(())
    }

    fn handle_get_file_time_local(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let path = self.pp.resolve_path(line.get_str(1));
        let ts = file_timestamp_from_path(&path).ok_or_else(|| NsiError::FileNotFound {
            span: span.clone(),
            path: line.get_str(1).to_string(),
        })?;
        let high_var = self.parse_writable_var(line, 2, span, "GetFileTimeLocal")?;
        let low_var = self.parse_writable_var(line, 3, span, "GetFileTimeLocal")?;
        self.emit_inst(
            IrInstruction::AssignVar {
                target: high_var,
                value: StringExpr::from(ts.high),
                max_len: None,
                start_offset: None,
                unsafe_write: false,
            },
            false,
        );
        self.emit_inst(
            IrInstruction::AssignVar {
                target: low_var,
                value: StringExpr::from(ts.low),
                max_len: None,
                start_offset: None,
                unsafe_write: false,
            },
            true,
        );
        Ok(())
    }

    fn handle_get_dll_version_local(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut idx = 1usize;
        let mut product_ver = false;
        if line.get_str(1).eq_ignore_ascii_case("/ProductVersion") {
            product_ver = true;
            idx = 2;
        }
        if idx + 3 != line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "GetDLLVersionLocal",
                "expected [/ProductVersion] localfile high_out low_out",
            ));
        }
        let path = self.pp.resolve_path(line.get_str(idx));
        let bytes = fs::read(&path).map_err(|_| NsiError::FileNotFound {
            span: span.clone(),
            path: line.get_str(idx).to_string(),
        })?;
        let (high, low) = read_pe_version_info(&bytes, product_ver).ok_or_else(|| {
            NsiError::invalid_arg(
                span.clone(),
                "GetDLLVersionLocal",
                format!("error reading version info from '{}'", line.get_str(idx)),
            )
        })?;
        let high_var = self.parse_writable_var(line, idx + 1, span, "GetDLLVersionLocal")?;
        let low_var = self.parse_writable_var(line, idx + 2, span, "GetDLLVersionLocal")?;
        self.emit_inst(
            IrInstruction::AssignVar {
                target: high_var,
                value: StringExpr::from(high),
                max_len: None,
                start_offset: None,
                unsafe_write: false,
            },
            false,
        );
        self.emit_inst(
            IrInstruction::AssignVar {
                target: low_var,
                value: StringExpr::from(low),
                max_len: None,
                start_offset: None,
                unsafe_write: false,
            },
            true,
        );
        Ok(())
    }

    fn handle_del_reg(&mut self, is_key: bool, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let cmd = if is_key {
            "DeleteRegKey"
        } else {
            "DeleteRegValue"
        };
        let mut idx = 1usize;
        let mut only_if_no_subkeys = false;
        let mut only_if_no_values = false;
        if is_key {
            while idx < line.num_tokens() {
                let tok = line.get_str(idx);
                if tok.eq_ignore_ascii_case("/ifempty") {
                    only_if_no_subkeys = true;
                    only_if_no_values = true;
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("/ifnosubkeys") {
                    only_if_no_subkeys = true;
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("/ifnovalues") {
                    only_if_no_values = true;
                    idx += 1;
                } else {
                    break;
                }
            }
            if idx + 2 != line.num_tokens() {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    "expected [/ifempty|/ifnosubkeys|/ifnovalues] root_key subkey",
                ));
            }
        }
        let root = parse_reg_root(line, idx, span, cmd)?;
        let subkey = StringExpr::new(line.get_str(idx + 1));
        let action = if is_key {
            DelRegAction::Key {
                only_if_no_subkeys,
                only_if_no_values,
            }
        } else {
            DelRegAction::Value(StringExpr::new(line.get_str(idx + 2)))
        };
        self.emit_inst(
            IrInstruction::DelReg {
                root,
                subkey,
                action,
            },
            false,
        );
        Ok(())
    }

    fn handle_write_reg(
        &mut self,
        id: TokenId,
        line: &mut LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let cmd = line.get_str(0).to_string();
        let is_multisz = id == TokenId::WriteRegMultiSz;
        let has_regedit5 = line.get_str(1).eq_ignore_ascii_case("/REGEDIT5");
        if has_regedit5 {
            line.eat_token();
        }
        if has_regedit5 != is_multisz {
            return Err(NsiError::invalid_arg(
                span.clone(),
                &cmd,
                if is_multisz {
                    "WriteRegMultiStr requires /REGEDIT5"
                } else {
                    "/REGEDIT5 is only valid with WriteRegMultiStr"
                },
            ));
        }

        let root = parse_reg_root(line, 1, span, &cmd)?;
        let subkey = StringExpr::new(line.get_str(2));
        let value_name = StringExpr::new(line.get_str(3));

        let value = match id {
            TokenId::WriteRegStr => RegWriteValue::Str(StringExpr::new(line.get_str(4))),
            TokenId::WriteRegExpandStr => {
                RegWriteValue::ExpandStr(StringExpr::new(line.get_str(4)))
            }
            TokenId::WriteRegDword => RegWriteValue::Dword(StringExpr::new(line.get_str(4))),
            TokenId::WriteRegBin => {
                let bytes = parse_hex_bytes(line.get_str(4)).map_err(|msg| {
                    NsiError::invalid_arg(span.clone(), &cmd, format!("invalid hex data: {msg}"))
                })?;
                RegWriteValue::Binary(RegBinaryData::Inline(bytes))
            }
            TokenId::WriteRegMultiSz => {
                let bytes = parse_hex_bytes(line.get_str(4)).map_err(|msg| {
                    NsiError::invalid_arg(span.clone(), &cmd, format!("invalid hex data: {msg}"))
                })?;
                if bytes.len() < 4 || bytes[bytes.len() - 4..] != [0, 0, 0, 0] {
                    return Err(NsiError::invalid_arg(
                        span.clone(),
                        &cmd,
                        "REG_MULTI_SZ data must terminate with 4 zero bytes (00000000)",
                    ));
                }
                let final_bytes = if self.ir.config.unicode {
                    bytes
                } else {
                    // Narrow UTF-16LE pairs to ANSI bytes (matches `script.cpp:4359`)
                    bytes.chunks(2).map(|c| c[0]).collect()
                };
                RegWriteValue::MultiStr(RegBinaryData::Inline(final_bytes))
            }
            TokenId::WriteRegNone => {
                let bytes = if line.num_tokens() >= 5 && !line.get_str(4).is_empty() {
                    parse_hex_bytes(line.get_str(4)).map_err(|msg| {
                        NsiError::invalid_arg(
                            span.clone(),
                            &cmd,
                            format!("invalid hex data: {msg}"),
                        )
                    })?
                } else {
                    Vec::new()
                };
                RegWriteValue::None(RegBinaryData::Inline(bytes))
            }
            _ => unreachable!(),
        };

        self.emit_inst(
            IrInstruction::WriteReg {
                root,
                subkey,
                value_name,
                value,
            },
            false,
        );
        Ok(())
    }

    // ========================================================================
    // Variable & Jump Parsing Helpers
    // ========================================================================

    fn try_parse_any_var(&self, raw: &str) -> Option<VarRef> {
        let stripped = raw.strip_prefix('$')?;
        if stripped.is_empty() {
            return None;
        }
        if let Some(b) = BuiltinVar::from_name(stripped) {
            return Some(VarRef::Builtin(b));
        }
        if self.ir.variables.user_var_index(stripped).is_some() {
            return Some(VarRef::User(stripped.to_string()));
        }
        None
    }

    fn try_parse_writable_var(&self, raw: &str) -> Option<VarRef> {
        let var = self.try_parse_any_var(raw)?;
        if let VarRef::Builtin(b) = var {
            if !b.is_writable() {
                return None;
            }
        }
        Some(var)
    }

    fn parse_writable_var(
        &self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<VarRef> {
        let raw = line.get_str(idx);
        self.try_parse_writable_var(raw).ok_or_else(|| {
            NsiError::invalid_arg(
                span.clone(),
                cmd,
                format!("expected writable variable, got '{raw}'"),
            )
        })
    }

    fn parse_any_var(
        &self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<VarRef> {
        let raw = line.get_str(idx);
        self.try_parse_any_var(raw).ok_or_else(|| {
            NsiError::invalid_arg(span.clone(), cmd, format!("expected variable, got '{raw}'"))
        })
    }

    fn parse_jump_target(
        &self,
        line: &LineParser,
        idx: usize,
        span: &SourceSpan,
        cmd: &str,
    ) -> Result<JumpTarget> {
        let s = line.get_str(idx);
        if s.is_empty() || s == "0" {
            return Ok(JumpTarget::Next);
        }
        if let Some(var) = self.try_parse_writable_var(s) {
            return Ok(JumpTarget::Var(var));
        }
        if let Some(rest) = s.strip_prefix('+').or_else(|| s.strip_prefix('-')) {
            let delta = parse_int(s).unwrap_or(0);
            if rest.is_empty() || delta == 0 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    cmd,
                    format!("relative jump target '{s}' must be followed by a non-zero integer"),
                ));
            }
            return Ok(JumpTarget::Relative(delta));
        }
        if s.starts_with(['$', '!']) || s.as_bytes()[0].is_ascii_digit() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                cmd,
                format!("invalid jump target '{s}' (cannot begin with 0-9, $, or !)"),
            ));
        }
        Ok(JumpTarget::Label(s.to_string()))
    }

    // ========================================================================
    // Finalization (`Initialize_____Plugins`, unclosed checks, validation)
    // ========================================================================

    fn finish(mut self, options: &FrontendOptions) -> Result<CompileResult> {
        let eof_span = SourceSpan::new(
            self.pp
                .defines
                .get("__FILE__")
                .unwrap_or("<eof>")
                .to_string(),
            0,
        );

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
            let msg = match code {
                ActiveCode::Section { section, .. } => {
                    format!("unclosed Section '{}' (missing SectionEnd)", section.name)
                }
                ActiveCode::Function { function, .. } => {
                    format!("unclosed Function '{}' (missing FunctionEnd)", function.name)
                }
            };
            return Err(NsiError::UnclosedBlock {
                span: eof_span,
                message: msg,
            });
        }
        if self.active_page.is_some() {
            return Err(NsiError::UnclosedBlock {
                span: eof_span,
                message: "unclosed PageEx block (missing PageExEnd)".into(),
            });
        }
        if self.sectiongroup_open_cnt > 0 {
            return Err(NsiError::UnclosedBlock {
                span: eof_span,
                message: format!(
                    "{} unclosed SectionGroup(s) (missing SectionGroupEnd)",
                    self.sectiongroup_open_cnt
                ),
            });
        }

        // Emit `[un.]Initialize_____Plugins` functions if plugins or InitPluginsDir were used
        if self.plugin_used {
            let func = build_plugins_initializer_function(false);
            self.ir.install.functions.insert(func.name.clone(), func);
        }
        if self.uninst_plugin_used {
            let func = build_plugins_initializer_function(true);
            let uninst = self.ir.uninstall.get_or_insert_with(ProgramIr::new);
            uninst.functions.insert(func.name.clone(), func);
        }

        // Synthesize default English language table if no `LoadLanguageFile` was executed
        if self.ir.languages.language_count() == 0 {
            let _ = self.ir.languages.add_language(LanguageSpec::default_english());
        }

        // Apply caller out_file override if provided
        if let Some(ref out_override) = options.out_file_override {
            self.ir.config.out_file = out_override.clone();
        }

        if options.validate {
            self.ir.validate().map_err(NsiError::Ir)?;
        }

        Ok(CompileResult {
            ir: self.ir,
            warnings: self.pp.warnings,
            echo_messages: self.pp.echo_messages,
            pack_hdr: self.pp.pack_hdr,
            finalize_cmds: self.pp.finalize_cmds,
            uninst_finalize_cmds: self.pp.uninst_finalize_cmds,
        })
    }
}

// ============================================================================
// Standalone Helpers
// ============================================================================

/// Check if a `FrontendOptions::defines` key represents `/NOCONFIG`.
pub fn is_noconfig_define_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("/NOCONFIG")
        || key.eq_ignore_ascii_case("-NOCONFIG")
        || key.eq_ignore_ascii_case("NOCONFIG")
}

/// Check whether `options.defines` requests `/NOCONFIG`.
pub fn options_has_noconfig(options: &FrontendOptions) -> bool {
    options.defines.iter().any(|(k, v)| {
        is_noconfig_define_key(k)
            && !v.eq_ignore_ascii_case("0")
            && !v.eq_ignore_ascii_case("false")
    })
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn non_empty_opt(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn parse_bool_token(line: &LineParser, idx: usize, span: &SourceSpan, cmd: &str) -> Result<bool> {
    match line.get_enum(idx, &["false", "true"]) {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(NsiError::invalid_arg(
            span.clone(),
            cmd,
            format!("expected true|false, got '{}'", line.get_str(idx)),
        )),
    }
}

fn parse_on_off(line: &LineParser, idx: usize, span: &SourceSpan, cmd: &str) -> Result<bool> {
    match line.get_enum(idx, &["off", "on"]) {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(NsiError::invalid_arg(
            span.clone(),
            cmd,
            format!("expected on|off, got '{}'", line.get_str(idx)),
        )),
    }
}

fn parse_show_details(
    line: &LineParser,
    idx: usize,
    span: &SourceSpan,
    cmd: &str,
) -> Result<ShowDetailsMode> {
    match line.get_enum(idx, &["hide", "show", "nevershow"]) {
        Some(0) => Ok(ShowDetailsMode::Hide),
        Some(1) => Ok(ShowDetailsMode::Show),
        Some(2) => Ok(ShowDetailsMode::NeverShow),
        _ => Err(NsiError::invalid_arg(
            span.clone(),
            cmd,
            format!("expected hide|show|nevershow, got '{}'", line.get_str(idx)),
        )),
    }
}

fn parse_page_kind(s: &str, span: &SourceSpan, cmd: &str) -> Result<PageKind> {
    match s.to_ascii_lowercase().as_str() {
        "custom" => Ok(PageKind::Custom),
        "license" => Ok(PageKind::License),
        "components" => Ok(PageKind::Components),
        "directory" => Ok(PageKind::Directory),
        "instfiles" => Ok(PageKind::InstFiles),
        "uninstconfirm" => Ok(PageKind::UninstConfirm),
        _ => Err(NsiError::invalid_arg(
            span.clone(),
            cmd,
            format!("unknown page type '{s}'"),
        )),
    }
}

fn validate_page_callback_name(name: &str, is_uninstall: bool, span: &SourceSpan) -> Result<()> {
    let starts_un = name.len() >= 3 && name[..3].eq_ignore_ascii_case("un.");
    if is_uninstall && !starts_un {
        return Err(NsiError::invalid_arg(
            span.clone(),
            "PageCallbacks",
            format!("uninstall page callback '{name}' must start with 'un.'"),
        ));
    }
    if !is_uninstall && starts_un {
        return Err(NsiError::invalid_arg(
            span.clone(),
            "PageCallbacks",
            format!("install page callback '{name}' cannot start with 'un.'"),
        ));
    }
    Ok(())
}

fn parse_reg_root(line: &LineParser, idx: usize, span: &SourceSpan, cmd: &str) -> Result<RegRoot> {
    let raw = line.get_str(idx);
    RegRoot::parse_nsis(raw).ok_or_else(|| {
        NsiError::invalid_arg(span.clone(), cmd, format!("invalid registry root '{raw}'"))
    })
}

fn parse_section_ref(raw: &str) -> SectionRef {
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(idx) = raw.parse::<usize>() {
            return SectionRef::Index(idx);
        }
    }
    SectionRef::Dynamic(StringExpr::new(raw))
}

fn parse_lang_id(raw: &str) -> Option<u16> {
    let v = parse_int(raw)?;
    if v >= 0 && v <= u16::MAX as i32 {
        Some(v as u16)
    } else {
        None
    }
}

fn parse_layout_unit_u16(raw: &str) -> Option<u16> {
    let trimmed = raw.strip_suffix(['u', 'U']).unwrap_or(raw);
    let v = parse_int(trimmed)?;
    if v >= 0 && v <= u16::MAX as i32 {
        Some(v as u16)
    } else {
        None
    }
}

fn parse_ctl_color(raw: &str, flags: &mut u32, sys_flag: u32) -> u32 {
    if let Some(sys_part) = raw.strip_prefix("SYSCLR:") {
        *flags |= sys_flag;
        return match sys_part.to_ascii_uppercase().as_str() {
            "WINDOW" => 5,
            "WINDOWTEXT" => 8,
            "3DFACE" => 15,
            "BTNTEXT" => 18,
            "HIGHLIGHT" => 13,
            "HIGHLIGHTTEXT" => 14,
            "GRAYTEXT" => 17,
            "HOTLIGHT" => 26,
            _ => parse_int(sys_part).unwrap_or(0) as u32,
        };
    }
    parse_nsis_color(raw).unwrap_or(0)
}

fn parse_resource_type_id(raw: &str) -> ResourcePatchId {
    if let Some(num) = raw.strip_prefix('#').and_then(parse_int) {
        if num >= 0 && num <= u16::MAX as i32 {
            return ResourcePatchId::Id(num as u16);
        }
    }
    if let Some(num) = parse_int(raw) {
        if num >= 0 && num <= u16::MAX as i32 {
            return ResourcePatchId::Id(num as u16);
        }
    }
    match raw.to_ascii_uppercase().as_str() {
        "CURSOR" | "RT_CURSOR" => ResourcePatchId::Id(RT_CURSOR),
        "BITMAP" | "RT_BITMAP" => ResourcePatchId::Id(RT_BITMAP),
        "ICON" | "RT_ICON" => ResourcePatchId::Id(RT_ICON),
        "MENU" | "RT_MENU" => ResourcePatchId::Id(RT_MENU),
        "DIALOG" | "RT_DIALOG" => ResourcePatchId::Id(RT_DIALOG),
        "STRING" | "RT_STRING" => ResourcePatchId::Id(RT_STRING),
        "FONTDIR" | "RT_FONTDIR" => ResourcePatchId::Id(RT_FONTDIR),
        "FONT" | "RT_FONT" => ResourcePatchId::Id(RT_FONT),
        "ACCELERATOR" | "RT_ACCELERATOR" => ResourcePatchId::Id(RT_ACCELERATOR),
        "RCDATA" | "RT_RCDATA" => ResourcePatchId::Id(RT_RCDATA),
        "MESSAGETABLE" | "RT_MESSAGETABLE" => ResourcePatchId::Id(RT_MESSAGETABLE),
        "GROUP_CURSOR" | "RT_GROUP_CURSOR" => ResourcePatchId::Id(RT_GROUP_CURSOR),
        "GROUP_ICON" | "RT_GROUP_ICON" => ResourcePatchId::Id(RT_GROUP_ICON),
        "VERSION" | "RT_VERSION" => ResourcePatchId::Id(RT_VERSION),
        "HTML" | "RT_HTML" => ResourcePatchId::Id(RT_HTML),
        "MANIFEST" | "RT_MANIFEST" => ResourcePatchId::Id(RT_MANIFEST),
        _ => ResourcePatchId::Name(raw.to_string()),
    }
}

fn parse_resource_name_id(raw: &str) -> ResourcePatchId {
    if let Some(num) = raw.strip_prefix('#').and_then(parse_int) {
        if num >= 0 && num <= u16::MAX as i32 {
            return ResourcePatchId::Id(num as u16);
        }
    }
    if let Some(num) = parse_int(raw) {
        if num >= 0 && num <= u16::MAX as i32 {
            return ResourcePatchId::Id(num as u16);
        }
    }
    ResourcePatchId::Name(raw.to_string())
}

fn parse_resource_lang(raw: &str) -> Option<u16> {
    if raw.eq_ignore_ascii_case("default") {
        return Some(NSIS_DEFAULT_LANG);
    }
    if raw.eq_ignore_ascii_case("any") {
        return Some(ANY_LANG_ID);
    }
    parse_lang_id(raw)
}

/// Convert a file's modification time into Windows 64-bit `FILETIME` (`100ns` ticks since 1601-01-01).
fn file_timestamp_from_path(path: &Path) -> Option<FileTimestamp> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(UNIX_EPOCH).ok()?;
    // 11644473600 seconds between 1601-01-01 and 1970-01-01
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let ticks_100ns = dur
        .as_secs()
        .saturating_add(EPOCH_DIFF_SECS)
        .saturating_mul(10_000_000)
        .saturating_add((dur.subsec_nanos() / 100) as u64);
    Some(FileTimestamp {
        low: (ticks_100ns & 0xFFFF_FFFF) as u32,
        high: (ticks_100ns >> 32) as u32,
    })
}

/// Build the exact `[un.]Initialize_____Plugins` helper function matching `build.cpp:3781-3879`.
fn build_plugins_initializer_function(is_uninstall: bool) -> FunctionIr {
    let fn_name = if is_uninstall {
        "un.Initialize_____Plugins"
    } else {
        "Initialize_____Plugins"
    };
    let mut func = FunctionIr::new(fn_name);
    let done_lbl = "Initialize_____Plugins_done".to_string();
    let retry_lbl = "Initialize_____Plugins_retry".to_string();
    let err_lbl = "Initialize_____Plugins_error".to_string();

    func.body = vec![
        IrStmt::Instruction(IrInstruction::SetFlag {
            flag: ExecFlagId::StatusUpdate,
            value: FlagValue::SetWithHackSave(StringExpr::from(6)),
        }),
        IrStmt::Instruction(IrInstruction::StrCmp {
            lhs: StringExpr::new("$PLUGINSDIR"),
            rhs: StringExpr::empty(),
            if_equal: JumpTarget::Next,
            if_not_equal: JumpTarget::Label(done_lbl.clone()),
            case_sensitive: false,
        }),
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Push(StringExpr::new("$0")))),
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Push(StringExpr::new("$1")))),
        IrStmt::Instruction(IrInstruction::AssignVar {
            target: VarRef::v1(),
            value: StringExpr::empty(),
            max_len: None,
            start_offset: None,
            unsafe_write: false,
        }),
        IrStmt::Label(retry_lbl.clone()),
        IrStmt::Instruction(IrInstruction::SetFlag {
            flag: ExecFlagId::ExecError,
            value: FlagValue::Set(StringExpr::from(0)),
        }),
        IrStmt::Instruction(IrInstruction::GetTempFileName {
            output: VarRef::v0(),
            base_dir: StringExpr::new("$TEMP"),
        }),
        IrStmt::Instruction(IrInstruction::DeleteFile {
            path: StringExpr::new("$0"),
            reboot_ok: false,
        }),
        IrStmt::Instruction(IrInstruction::CreateDir {
            path: StringExpr::new("$0"),
            set_out_path: false,
            restrict_acl: true,
        }),
        IrStmt::Instruction(IrInstruction::IfFlag {
            flag: ExecFlagId::ExecError,
            if_set: JumpTarget::Label(err_lbl.clone()),
            if_not_set: JumpTarget::Next,
            new_value_mask: 0,
        }),
        IrStmt::Instruction(IrInstruction::AssignVar {
            target: VarRef::plugins_dir(),
            value: StringExpr::new("$0"),
            max_len: None,
            start_offset: None,
            unsafe_write: true,
        }),
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Pop(VarRef::v1()))),
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Pop(VarRef::v0()))),
        IrStmt::Label(done_lbl),
        IrStmt::Instruction(IrInstruction::Ret),
        IrStmt::Label(err_lbl),
        IrStmt::Instruction(IrInstruction::IntOp {
            output: VarRef::v1(),
            lhs: StringExpr::new("$1"),
            rhs: Some(StringExpr::new("1")),
            op: IntOpKind::Add,
        }),
        IrStmt::Instruction(IrInstruction::StrCmp {
            lhs: StringExpr::new("$1"),
            rhs: StringExpr::new("9"),
            if_equal: JumpTarget::Next,
            if_not_equal: JumpTarget::Label(retry_lbl),
            case_sensitive: false,
        }),
        IrStmt::Instruction(IrInstruction::MessageBox {
            flags: MessageBoxFlags::MB_OK | MessageBoxFlags::MB_ICONSTOP,
            text: StringExpr::new(
                "Error! Can't initialize plug-ins directory. Please try again later.",
            ),
            silent_default: Some(MessageBoxReturn::IdOk),
            on_return1: None,
            on_return2: None,
        }),
        IrStmt::Instruction(IrInstruction::Quit),
    ];
    func
}

/// Resolve every `JumpTarget::Relative(+N/-N)` in `stmts` into synthetic local labels,
/// respecting multi-instruction continuation markers (`is_continuation`) so relative jumps
/// over `Plugin::Func`, `BringToFront`, `Reboot`, `File /r`, etc. land on the exact NSIS target.
fn resolve_relative_jumps(
    mut stmts: Vec<CodeStmt>,
    next_label_id: &mut usize,
    span: &SourceSpan,
) -> Result<Vec<IrStmt>> {
    // Collect body index of every logical (non-continuation) instruction
    let mut logical_positions: Vec<usize> = Vec::new();
    let mut stmt_to_logical: Vec<Option<usize>> = vec![None; stmts.len()];

    for (idx, stmt) in stmts.iter().enumerate() {
        if let CodeStmt::Inst {
            is_continuation, ..
        } = stmt
        {
            if !is_continuation {
                let lidx = logical_positions.len();
                logical_positions.push(idx);
                stmt_to_logical[idx] = Some(lidx);
            } else if let Some(cur_lidx) = logical_positions.len().checked_sub(1) {
                stmt_to_logical[idx] = Some(cur_lidx);
            }
        }
    }

    let total_logical = logical_positions.len();
    let body_len = stmts.len();
    let mut labels_before: HashMap<usize, String> = HashMap::new();

    for (idx, stmt) in stmts.iter_mut().enumerate() {
        let CodeStmt::Inst { ref mut inst, .. } = stmt else {
            continue;
        };
        let Some(cur_logical) = stmt_to_logical[idx] else {
            continue;
        };

        let mut rewrite = |target: &mut JumpTarget| -> Result<()> {
            let JumpTarget::Relative(delta) = *target else {
                return Ok(());
            };
            let dest_logical = cur_logical as isize + delta as isize;
            if dest_logical < 0 || dest_logical as usize > total_logical {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "relative jump",
                    format!(
                        "relative jump {delta:+} from instruction #{cur_logical} is out of bounds (0..={total_logical})"
                    ),
                ));
            }
            let dest_stmt_idx = if dest_logical as usize == total_logical {
                body_len
            } else {
                logical_positions[dest_logical as usize]
            };
            let lbl = labels_before
                .entry(dest_stmt_idx)
                .or_insert_with(|| {
                    let id = *next_label_id;
                    *next_label_id += 1;
                    format!("__nsi_rel_{id}")
                })
                .clone();
            *target = JumpTarget::Label(lbl);
            Ok(())
        };

        visit_jump_targets_mut(inst, &mut rewrite)?;
    }

    let mut out = Vec::with_capacity(stmts.len() + labels_before.len());
    for (idx, stmt) in stmts.into_iter().enumerate() {
        if let Some(lbl) = labels_before.get(&idx) {
            out.push(IrStmt::Label(lbl.clone()));
        }
        match stmt {
            CodeStmt::Label(l) => out.push(IrStmt::Label(l)),
            CodeStmt::Inst { inst, .. } => out.push(IrStmt::Instruction(inst)),
        }
    }
    if let Some(lbl) = labels_before.get(&body_len) {
        out.push(IrStmt::Label(lbl.clone()));
    }
    Ok(out)
}

fn visit_jump_targets_mut<F>(inst: &mut IrInstruction, f: &mut F) -> Result<()>
where
    F: FnMut(&mut JumpTarget) -> Result<()>,
{
    match inst {
        IrInstruction::Goto { target } => f(target)?,
        IrInstruction::IfFileExists {
            if_exists,
            if_not_exists,
            ..
        } => {
            f(if_exists)?;
            f(if_not_exists)?;
        }
        IrInstruction::IfFlag {
            if_set, if_not_set, ..
        } => {
            f(if_set)?;
            f(if_not_set)?;
        }
        IrInstruction::MessageBox {
            on_return1,
            on_return2,
            ..
        } => {
            if let Some((_, t)) = on_return1 {
                f(t)?;
            }
            if let Some((_, t)) = on_return2 {
                f(t)?;
            }
        }
        IrInstruction::StrCmp {
            if_equal,
            if_not_equal,
            ..
        } => {
            f(if_equal)?;
            f(if_not_equal)?;
        }
        IrInstruction::IntCmp {
            if_equal,
            if_less,
            if_greater,
            ..
        } => {
            f(if_equal)?;
            f(if_less)?;
            f(if_greater)?;
        }
        IrInstruction::IsWindow {
            if_window,
            if_not_window,
            ..
        } => {
            f(if_window)?;
            f(if_not_window)?;
        }
        IrInstruction::GetLabelAddr { target, .. } => f(target)?,
        _ => {}
    }
    Ok(())
}
