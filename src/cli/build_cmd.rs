//! Implementations of `rsis build` and `rsis dump-ir` supporting `.toml`, `.ts`/`.mts`/`.js`/`.mjs`,
//! and `.nsi` inputs (rejecting `.json` specs cleanly).

use std::env;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::cli::args::{
    ArchArg, BuildArgs, CompressorArg, DumpIrArgs, InputFormatArg, LangSourceArg,
};
use crate::cli::error::{format_nsi_warning, CliError, Result};
use crate::cli::inspect::{hex_32, inspect_file_detailed, BreakdownSummary, InspectOptions};
use crate::cli::paths::{
    canonicalize_clean, clean_path, is_protected_dir, resolve_nsis_dir, resolve_output_path,
    resolve_stub_dir,
};
use crate::compiler::{
    compile_build_unit, compile_build_unit_to_writer, lower_nsi_ir, BuildUnit, CompileOptions,
    CompileReport, NsiCompileResultHooksExt, ProgramReport,
};
use crate::ir::{FrontendOptions, InstallerIr, TargetArch};
use crate::lang::{JsonLanguageSource, LanguageSource, NlfFileSource, DEFAULT_LANG_ID};
use crate::nsi::compiler::resolve_source_date_epoch;
use crate::nsi::NsiFrontend;
#[cfg(feature = "makensis-compat")]
use crate::nsi::NsiWarning;
use crate::spec::{
    from_file as spec_from_file, from_str_with_base_dir, lower_spec_with_base_dir, InstallerSpec,
    SpecError, SpecFormat, SpecLanguage,
};
use crate::ts::{parse_ts_file_with_options, parse_ts_str_with_options, TsEvalOptions};
use crate::vm::RsisManifest;

static NEXT_STAGE_FILE_ID: AtomicU64 = AtomicU64::new(1);
const STAGE_BUF_CAP: usize = 256 * 1024;

/// Concrete input format resolved for `rsis build` / `rsis dump-ir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedInputFormat {
    Toml,
    Ts,
    Nsi,
}

impl ResolvedInputFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Toml => "toml",
            Self::Ts => "ts",
            Self::Nsi => "nsi",
        }
    }
}

/// Structured JSON output printed by `rsis build --json`, `rsis cpack --json`, and `rsis sdk build`.
#[derive(Debug, Serialize)]
pub struct BuildJsonReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<&'static str>,
    pub frontend: String,
    pub out_path: String,
    pub target: String,
    pub codec: String,
    pub solid: bool,
    pub stub_source: String,
    pub total_size: u64,
    pub overlay_offset: u64,
    pub overlay_size: u64,
    pub payload_size: u64,
    pub uncompressed_total_size: u64,
    pub header_sha256: String,
    pub body_sha256: String,
    pub unique_assets: usize,
    pub deduplicated_assets: usize,
    pub install: ProgramReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uninstall: Option<ProgramReport>,
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub echoes: Vec<String>,
}

/// Structured JSON output emitted by `rsis dump-ir` (without `--disasm`).
#[derive(Debug, Serialize)]
struct DumpIrOutput {
    frontend: String,
    target: String,
    codec: String,
    solid: bool,
    out_file: String,
    install_asset_count: usize,
    uninstall_asset_count: usize,
    install_manifest: RsisManifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    uninstall_manifest: Option<RsisManifest>,
}

/// Resolve the concrete input format from `(input, stdin, format_arg)`, rejecting `.json` specs cleanly.
pub fn resolve_input_format(
    input: Option<&Path>,
    stdin: bool,
    format_arg: InputFormatArg,
) -> Result<ResolvedInputFormat> {
    if stdin {
        if input.is_some() {
            return Err(CliError::Usage(
                "cannot pass both an input file path and --stdin".to_string(),
            ));
        }
        return match format_arg {
            InputFormatArg::Toml => Ok(ResolvedInputFormat::Toml),
            InputFormatArg::Ts => Ok(ResolvedInputFormat::Ts),
            InputFormatArg::Nsi => Ok(ResolvedInputFormat::Nsi),
            InputFormatArg::Auto => Err(CliError::Usage(
                "--stdin requires an explicit --format (toml, ts, or nsi)".to_string(),
            )),
        };
    }

    let path = input.ok_or_else(|| {
        CliError::Usage(
            "missing input file path (pass a .toml, .ts/.mts/.js/.mjs, or .nsi file, or use --stdin --format <toml|ts|nsi>)".to_string(),
        )
    })?;

    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("json") {
            return Err(CliError::Spec(SpecError::unsupported_format(
                "json",
                "JSON installer specs are not supported; RSIS uses TOML (`.toml`), TypeScript (`.ts`/`.mts`/`.js`/`.mjs`), or NSIS (`.nsi`)",
            )));
        }
    }

    match format_arg {
        InputFormatArg::Toml => Ok(ResolvedInputFormat::Toml),
        InputFormatArg::Ts => Ok(ResolvedInputFormat::Ts),
        InputFormatArg::Nsi => Ok(ResolvedInputFormat::Nsi),
        InputFormatArg::Auto => match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("toml") => Ok(ResolvedInputFormat::Toml),
            Some("ts" | "mts" | "js" | "mjs") => Ok(ResolvedInputFormat::Ts),
            Some("nsi" | "nsh") => Ok(ResolvedInputFormat::Nsi),
            Some(other) => Err(CliError::Usage(format!(
                "unrecognized input extension '.{other}' for '{}' (expected .toml, .ts/.mts/.js/.mjs, or .nsi; or specify --format toml|ts|nsi)",
                path.display()
            ))),
            None => Err(CliError::Usage(format!(
                "cannot infer input format for '{}' without a file extension (pass --format toml|ts|nsi)",
                path.display()
            ))),
        },
    }
}

/// Parse `-D SYM[=VAL]` entries into a key/value map and return any `NSISDIR` define.
pub(crate) fn parse_defines(
    defines: &[String],
) -> (indexmap::IndexMap<String, String>, Option<PathBuf>) {
    let mut map = indexmap::IndexMap::new();
    let mut define_nsis_dir = None;
    for raw in defines {
        let (k, v) = match raw.split_once('=') {
            Some((key, val)) => (key.to_string(), val.to_string()),
            None => (raw.clone(), String::new()),
        };
        if k.eq_ignore_ascii_case("NSISDIR") && !v.is_empty() {
            define_nsis_dir = Some(PathBuf::from(&v));
        }
        map.insert(k, v);
    }
    (map, define_nsis_dir)
}

/// Apply CLI overrides onto a declarative [`InstallerSpec`].
pub(crate) struct SpecCliOverrides {
    pub arch: Option<ArchArg>,
    pub compressor: Option<CompressorArg>,
    pub solid: Option<bool>,
    pub level: Option<u32>,
    pub dict_size: Option<u32>,
    pub effective_epoch: Option<i64>,
    pub base_dir: Option<PathBuf>,
    pub out_file: Option<PathBuf>,
}

pub(crate) fn apply_spec_overrides(spec: &mut InstallerSpec, ov: &SpecCliOverrides) {
    if let Some(arch) = ov.arch {
        spec.arch = arch.into();
    }
    if let Some(codec) = ov.compressor {
        spec.compression.codec = codec.into();
    }
    if let Some(solid) = ov.solid {
        spec.compression.solid = solid;
    }
    if let Some(level) = ov.level {
        spec.compression.level = Some(level);
    }
    if let Some(dict_mb) = ov.dict_size {
        spec.compression.dict_size_mb = dict_mb;
    }
    if let Some(epoch) = ov.effective_epoch {
        spec.source_date_epoch = Some(epoch);
    }
    if let Some(ref bd) = ov.base_dir {
        spec.base_dir = Some(bd.clone());
    }
    if let Some(ref out) = ov.out_file {
        spec.out_file = out.clone();
    }
}

/// Apply CLI overrides onto a legacy `.nsi` [`InstallerIr`].
fn apply_ir_overrides(
    ir: &mut InstallerIr,
    arch: Option<ArchArg>,
    compressor: Option<CompressorArg>,
    solid: Option<bool>,
    level: Option<u32>,
    dict_size: Option<u32>,
    effective_epoch: Option<i64>,
) {
    if let Some(a) = arch {
        let target: TargetArch = a.into();
        ir.config.target_arch = target;
        ir.config.unicode = true;
    }
    if let Some(c) = compressor {
        ir.config.compression = c.into();
    }
    if let Some(s) = solid {
        ir.config.solid = s;
    }
    if let Some(lvl) = level {
        ir.config.compress_level = lvl;
    }
    if let Some(dict_mb) = dict_size {
        ir.config.dict_size_mb = dict_mb;
    }
    if let Some(epoch) = effective_epoch {
        ir.config.source_date_epoch = Some(epoch);
    }
}

fn detect_lang_file_is_json(path: &Path, source_mode: LangSourceArg) -> Result<bool> {
    if !path.is_file() {
        return Err(CliError::InputNotFound(path.to_path_buf()));
    }

    Ok(match source_mode {
        LangSourceArg::Json => true,
        LangSourceArg::Nlf => false,
        LangSourceArg::Auto => match path.extension().and_then(|e| e.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("json") => true,
            Some(ext) if ext.eq_ignore_ascii_case("nlf") => false,
            _ => {
                let bytes = fs::read(path).map_err(|err| {
                    CliError::io(format!("reading language file '{}'", path.display()), err)
                })?;
                let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
                stripped
                    .iter()
                    .find(|b| !b.is_ascii_whitespace())
                    .is_some_and(|&b| b == b'{')
            }
        },
    })
}

fn load_lang_file(
    ir: &mut InstallerIr,
    path: &Path,
    source_mode: LangSourceArg,
) -> Result<u16> {
    if detect_lang_file_is_json(path, source_mode)? {
        let src = JsonLanguageSource::from_path(path);
        Ok(ir.languages.upsert_source(&src)?)
    } else {
        let src = NlfFileSource::from_path(path);
        Ok(ir.languages.upsert_source(&src)?)
    }
}

fn append_spec_lang_files(
    spec: &mut InstallerSpec,
    lang_files: &[PathBuf],
    source_mode: LangSourceArg,
) -> Result<Vec<u16>> {
    let mut ids = Vec::with_capacity(lang_files.len());
    for path in lang_files {
        let loaded = if detect_lang_file_is_json(path, source_mode)? {
            JsonLanguageSource::from_path(path).load()?
        } else {
            NlfFileSource::from_path(path).load()?
        };
        let lang_id = loaded.lang_id;
        // Preserve default English (1033) when user attaches extra `--lang-file` onto a spec that
        // relied on implicit default English.
        if spec.languages.is_empty() && lang_id != DEFAULT_LANG_ID {
            spec.languages.push(SpecLanguage {
                lang_id: DEFAULT_LANG_ID,
                name: Some("English".to_string()),
                font_name: None,
                font_size: None,
                rtl: false,
                file: None,
                strings: Default::default(),
            });
        }
        let abs_path = canonicalize_clean(path);
        if let Some(existing) = spec.languages.iter_mut().find(|l| l.lang_id == lang_id) {
            existing.file = Some(abs_path);
        } else {
            spec.languages.push(SpecLanguage {
                lang_id,
                name: loaded.name,
                font_name: loaded.font_name,
                font_size: loaded.font_size,
                rtl: loaded.rtl,
                file: Some(abs_path),
                strings: Default::default(),
            });
        }
        ids.push(lang_id);
    }
    Ok(ids)
}

/// Resolve the working directory for external build hooks (`!packhdr`, `!uninstfinalize`, `!finalize`).
pub(crate) fn resolve_hook_cwd(
    script_file: Option<&Path>,
    base_dir: Option<&Path>,
    no_cd: bool,
    nsis_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(bd) = base_dir {
        if !bd.as_os_str().is_empty() && !is_protected_dir(bd, nsis_dir) {
            return Some(clean_path(bd));
        }
    }
    if !no_cd {
        if let Some(script_dir) = script_file
            .map(canonicalize_clean)
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .filter(|p| !p.as_os_str().is_empty())
        {
            if !is_protected_dir(&script_dir, nsis_dir) {
                return Some(script_dir);
            }
        }
    }
    env::current_dir().ok().map(|p| clean_path(&p))
}

struct StageFileGuard {
    path: PathBuf,
    active: bool,
}

impl StageFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for StageFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn make_stage_path(out_path: &Path) -> PathBuf {
    let seq = NEXT_STAGE_FILE_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = format!(".rsis_stage_{pid}_{seq}.tmp");
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if parent.is_dir() {
            return parent.join(file_name);
        }
    }
    env::temp_dir().join(file_name)
}

fn promote_staged_file(guard: &mut StageFileGuard, out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                CliError::io(
                    format!("creating output directory '{}'", parent.display()),
                    err,
                )
            })?;
        }
    }

    #[cfg(not(windows))]
    {
        match fs::rename(guard.path(), out_path) {
            Ok(()) => {
                guard.disarm();
                Ok(())
            }
            Err(_) => {
                // Cross-device fallback: copy to a sibling temp file next to `out_path`,
                // then atomically rename so the previous executable is never deleted on error.
                let sibling_tmp = make_stage_path(out_path);
                let mut sib_guard = StageFileGuard::new(sibling_tmp);
                fs::copy(guard.path(), sib_guard.path()).map_err(|err| {
                    CliError::io(
                        format!(
                            "copying staged installer '{}' to '{}'",
                            guard.path().display(),
                            sib_guard.path().display()
                        ),
                        err,
                    )
                })?;
                fs::rename(sib_guard.path(), out_path).map_err(|err| {
                    CliError::io(
                        format!(
                            "replacing '{}' with staged installer '{}'",
                            out_path.display(),
                            sib_guard.path().display()
                        ),
                        err,
                    )
                })?;
                sib_guard.disarm();
                Ok(())
            }
        }
    }

    #[cfg(windows)]
    {
        if fs::rename(guard.path(), out_path).is_ok() {
            guard.disarm();
            return Ok(());
        }

        // Preserve any existing destination via backup-rename so a failed replace/copy rolls back
        // instead of deleting the previous working executable.
        let backup_path = if out_path.exists() {
            let seq = NEXT_STAGE_FILE_ID.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let bak = out_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join(format!(".rsis_bak_{pid}_{seq}.tmp")))
                .unwrap_or_else(|| PathBuf::from(format!(".rsis_bak_{pid}_{seq}.tmp")));
            fs::rename(out_path, &bak).map_err(|err| {
                CliError::io(
                    format!(
                        "moving existing output '{}' aside to backup '{}'",
                        out_path.display(),
                        bak.display()
                    ),
                    err,
                )
            })?;
            Some(bak)
        } else {
            None
        };

        let replace_res = match fs::rename(guard.path(), out_path) {
            Ok(()) => {
                guard.disarm();
                Ok(())
            }
            Err(_) => fs::copy(guard.path(), out_path).map(|_| ()).map_err(|err| {
                CliError::io(
                    format!(
                        "copying staged installer '{}' to '{}'",
                        guard.path().display(),
                        out_path.display()
                    ),
                    err,
                )
            }),
        };

        match (replace_res, backup_path) {
            (Ok(()), Some(bak)) => {
                let _ = fs::remove_file(bak);
                Ok(())
            }
            (Ok(()), None) => Ok(()),
            (Err(err), Some(bak)) => {
                let _ = fs::rename(&bak, out_path);
                Err(err)
            }
            (Err(err), None) => Err(err),
        }
    }
}

/// Compile `unit` with a strict warning gate when `warn_as_error` is enabled:
/// stages output to a temporary file via `compile_build_unit_to_writer`, aborts and deletes the
/// staging file without touching `out_path` or invoking `!finalize` / `!packhdr` if any backend
/// or localization warnings are produced, and promotes + finalizes `out_path` only once the
/// warning gate passes.
pub(crate) fn compile_with_warning_gate<F>(
    unit: BuildUnit,
    compile_opts: &CompileOptions,
    warn_as_error: bool,
    warn_flag: &'static str,
    mut report_warning: F,
) -> Result<CompileReport>
where
    F: FnMut(&str),
{
    if !warn_as_error {
        let report = compile_build_unit(unit, compile_opts)?;
        for lw in &report.lang_warnings {
            report_warning(&format!("warning: {lw}"));
        }
        for cw in &report.warnings {
            report_warning(&format!("warning: {cw}"));
        }
        return Ok(report);
    }

    // Abort BEFORE running backend hooks (`!packhdr`, `!uninstfinalize`) when lowering already
    // emitted warnings.
    let mut pre_warnings: Vec<String> = Vec::new();
    for lw in &unit.lang_warnings {
        let msg = format!("warning: {lw}");
        report_warning(&msg);
        pre_warnings.push(msg);
    }
    for cw in &unit.warnings {
        let msg = format!("warning: {cw}");
        report_warning(&msg);
        pre_warnings.push(msg);
    }
    if !pre_warnings.is_empty() {
        return Err(CliError::warnings_as_errors_with_details(
            pre_warnings,
            warn_flag,
        ));
    }

    let out_path = compile_opts
        .out_path_override
        .clone()
        .unwrap_or_else(|| unit.config.out_file.clone());
    let mut stage_guard = StageFileGuard::new(make_stage_path(&out_path));

    let stage_file = File::create(stage_guard.path()).map_err(|err| {
        CliError::io(
            format!(
                "creating staging installer '{}'",
                stage_guard.path().display()
            ),
            err,
        )
    })?;
    let mut writer = BufWriter::with_capacity(STAGE_BUF_CAP, stage_file);
    let gated_opts = compile_opts.clone().with_warnings_as_errors(true);
    let mut report = match compile_build_unit_to_writer(unit, &gated_opts, &mut writer) {
        Ok(rep) => rep,
        Err(crate::compiler::CompileError::InvalidConfig(msg))
            if msg.starts_with("compilation aborted due to ")
                && msg.contains("warnings_as_errors enabled") =>
        {
            let mut extracted = Vec::new();
            for line in msg.lines().skip(1) {
                let w = line.trim().strip_prefix("- ").unwrap_or(line.trim());
                if !w.is_empty() {
                    let formatted = if w.starts_with("warning:") {
                        w.to_string()
                    } else {
                        format!("warning: {w}")
                    };
                    report_warning(&formatted);
                    extracted.push(formatted);
                }
            }
            if extracted.is_empty() {
                report_warning(&msg);
                extracted.push(msg);
            }
            return Err(CliError::warnings_as_errors_with_details(
                extracted, warn_flag,
            ));
        }
        Err(err) => return Err(err.into()),
    };
    writer.flush().map_err(|err| {
        CliError::io(
            format!(
                "flushing staging installer '{}'",
                stage_guard.path().display()
            ),
            err,
        )
    })?;
    drop(writer);

    let mut backend_warnings = Vec::new();
    for lw in &report.lang_warnings {
        let msg = format!("warning: {lw}");
        report_warning(&msg);
        backend_warnings.push(msg);
    }
    for cw in &report.warnings {
        let msg = format!("warning: {cw}");
        report_warning(&msg);
        backend_warnings.push(msg);
    }
    if !backend_warnings.is_empty() {
        return Err(CliError::warnings_as_errors_with_details(
            backend_warnings,
            warn_flag,
        ));
    }

    promote_staged_file(&mut stage_guard, &out_path)?;
    report.wrote_file = true;

    if !compile_opts.finalize.is_empty() {
        crate::compiler::hooks::run_finalize_hooks(
            "Finalize",
            &compile_opts.finalize,
            &out_path,
            compile_opts.hook_cwd.as_deref(),
        )?;
        if let Ok(meta) = fs::metadata(&out_path) {
            report.total_size = meta.len();
        }
    }

    Ok(report)
}

fn read_stdin_string() -> Result<String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|err| CliError::io("reading input from stdin", err))?;
    Ok(buf)
}

/// Shared loader producing a [`BuildUnit`] + frontend warnings/echoes for `build` and `dump-ir`.
struct LoadedFrontend {
    format: ResolvedInputFormat,
    unit: BuildUnit,
    warnings: Vec<String>,
    echoes: Vec<String>,
    compile_opts: CompileOptions,
    loaded_lang_ids: Vec<u16>,
    nsis_dir: Option<PathBuf>,
}

#[allow(clippy::too_many_arguments)]
fn load_build_unit(
    input: Option<&Path>,
    stdin: bool,
    format_arg: InputFormatArg,
    base_dir: Option<&Path>,
    out_override: Option<&Path>,
    arch: Option<ArchArg>,
    compressor: Option<CompressorArg>,
    solid_override: Option<bool>,
    level: Option<u32>,
    dict_size: Option<u32>,
    defines: &[String],
    include_dirs: &[PathBuf],
    lang_files: &[PathBuf],
    lang_source: LangSourceArg,
    nsis_dir_arg: Option<&Path>,
    no_config: bool,
    no_cd: bool,
    reproducible: bool,
    allow_host_env: bool,
) -> Result<LoadedFrontend> {
    let format = resolve_input_format(input, stdin, format_arg)?;
    if !stdin {
        if let Some(p) = input {
            if !p.is_file() {
                return Err(CliError::InputNotFound(p.to_path_buf()));
            }
        }
    }

    let (define_map, define_nsis_dir) = parse_defines(defines);
    let nsis_dir = resolve_nsis_dir(nsis_dir_arg, define_nsis_dir.as_deref());

    let mut frontend_opts = FrontendOptions {
        defines: define_map.clone(),
        include_dirs: include_dirs.to_vec(),
        target_arch_override: arch.map(Into::into),
        validate: false,
        ..FrontendOptions::default()
    };
    if let Some(bd) = base_dir {
        frontend_opts.base_dir = Some(bd.to_path_buf());
    } else if no_cd {
        frontend_opts.base_dir = env::current_dir().ok();
    }

    let env_or_define_epoch = resolve_source_date_epoch(None, &frontend_opts);
    let effective_epoch = env_or_define_epoch.or(if reproducible { Some(0) } else { None });

    let mut compile_opts = CompileOptions::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut echoes: Vec<String> = Vec::new();
    let mut loaded_lang_ids: Vec<u16> = Vec::new();
    let mut spec_base_dir: Option<PathBuf> = None;

    let unit = match format {
        ResolvedInputFormat::Toml => {
            let cwd_for_no_cd = if base_dir.is_none() && no_cd {
                env::current_dir().ok().map(|p| clean_path(&p))
            } else {
                None
            };
            let mut spec = if stdin {
                let text = read_stdin_string()?;
                from_str_with_base_dir(
                    &text,
                    SpecFormat::Toml,
                    base_dir.map(Path::to_path_buf).or_else(|| cwd_for_no_cd.clone()),
                )?
            } else {
                spec_from_file(input.expect("checked above"))?
            };
            let effective_override_base = base_dir
                .map(Path::to_path_buf)
                .or_else(|| cwd_for_no_cd.clone());
            let ov = SpecCliOverrides {
                arch,
                compressor,
                solid: solid_override,
                level,
                dict_size,
                effective_epoch,
                base_dir: effective_override_base,
                out_file: None,
            };
            apply_spec_overrides(&mut spec, &ov);
            loaded_lang_ids.extend(append_spec_lang_files(&mut spec, lang_files, lang_source)?);
            spec_base_dir = spec.base_dir.clone();
            let effective_base = base_dir
                .or(cwd_for_no_cd.as_deref())
                .or(spec.base_dir.as_deref());
            lower_spec_with_base_dir(&spec, effective_base)?
        }
        ResolvedInputFormat::Ts => {
            let cwd_for_no_cd = if base_dir.is_none() && no_cd {
                env::current_dir().ok().map(|p| clean_path(&p))
            } else {
                None
            };
            let ts_base_dir = base_dir
                .map(Path::to_path_buf)
                .or_else(|| cwd_for_no_cd.clone());
            let ts_opts = TsEvalOptions {
                base_dir: ts_base_dir.clone(),
                defines: define_map,
                allow_host_env,
                ..TsEvalOptions::default()
            };
            let mut spec = if stdin {
                let text = read_stdin_string()?;
                parse_ts_str_with_options(&text, "<stdin>.ts", &ts_opts)?
            } else {
                parse_ts_file_with_options(input.expect("checked above"), &ts_opts)?
            };
            let ov = SpecCliOverrides {
                arch,
                compressor,
                solid: solid_override,
                level,
                dict_size,
                effective_epoch,
                base_dir: ts_base_dir,
                out_file: None,
            };
            apply_spec_overrides(&mut spec, &ov);
            loaded_lang_ids.extend(append_spec_lang_files(&mut spec, lang_files, lang_source)?);
            spec_base_dir = spec.base_dir.clone();
            let effective_base = base_dir
                .or(cwd_for_no_cd.as_deref())
                .or(spec.base_dir.as_deref());
            lower_spec_with_base_dir(&spec, effective_base)?
        }
        ResolvedInputFormat::Nsi => {
            let mut frontend = match &nsis_dir {
                Some(dir) => NsiFrontend::with_nsis_dir(dir),
                None => NsiFrontend::new(),
            };
            frontend = frontend
                .no_config(no_config)
                .source_date_epoch(effective_epoch);

            let res = if stdin {
                let text = read_stdin_string()?;
                frontend.compile_str_detailed(&text, "<stdin>", &frontend_opts)?
            } else {
                frontend.compile_file_detailed(input.expect("checked above"), &frontend_opts)?
            };
            res.apply_hooks_to(&mut compile_opts);
            let mut ir = res.ir;
            for w in &res.warnings {
                warnings.push(format_nsi_warning(w));
            }
            echoes.extend(res.echo_messages);

            for lang_file in lang_files {
                let lang_id = load_lang_file(&mut ir, lang_file, lang_source)?;
                loaded_lang_ids.push(lang_id);
            }

            apply_ir_overrides(
                &mut ir,
                arch,
                compressor,
                solid_override,
                level,
                dict_size,
                effective_epoch,
            );
            ir.validate()?;
            lower_nsi_ir(&ir)?
        }
    };

    // Resolve output path cleanly (respecting `--out`, `--base-dir` / `spec.baseDir`, `--no-cd`, and protected dirs).
    let out_path = resolve_output_path(
        out_override,
        &unit.config.out_file,
        input,
        base_dir.or(spec_base_dir.as_deref()),
        no_cd,
        nsis_dir.as_deref(),
    );
    compile_opts = compile_opts.with_out_path(out_path);
    if let Some(bd) = base_dir {
        compile_opts = compile_opts.with_base_dir(bd);
    } else if no_cd {
        if let Ok(cwd) = env::current_dir() {
            compile_opts = compile_opts.with_base_dir(clean_path(&cwd));
        }
    } else if let Some(ref sbd) = spec_base_dir {
        compile_opts = compile_opts.with_base_dir(sbd);
    } else if let Some(parent) = input
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
    {
        compile_opts = compile_opts.with_base_dir(parent);
    }
    if let Some(ref nd) = nsis_dir {
        compile_opts = compile_opts.with_nsis_dir(nd);
    }
    if let Some(hook_cwd) = resolve_hook_cwd(input, base_dir, no_cd, nsis_dir.as_deref()) {
        compile_opts = compile_opts.with_hook_cwd(hook_cwd);
    }

    Ok(LoadedFrontend {
        format,
        unit,
        warnings,
        echoes,
        compile_opts,
        loaded_lang_ids,
        nsis_dir,
    })
}

/// Execute `rsis build`.
pub fn run_build(args: BuildArgs) -> Result<()> {
    let solid_override = if args.solid {
        Some(true)
    } else if args.no_solid {
        Some(false)
    } else {
        None
    };

    let loaded = load_build_unit(
        args.input.as_deref(),
        args.stdin,
        args.format,
        args.base_dir.as_deref(),
        args.out.as_deref(),
        args.arch,
        args.compressor,
        solid_override,
        args.level,
        args.dict_size,
        &args.defines,
        &args.include_dirs,
        &args.lang_files,
        args.lang_source,
        args.nsis_dir.as_deref(),
        args.no_config,
        args.no_cd,
        args.reproducible,
        args.allow_host_env,
    )?;

    // Emit frontend echoes and warnings before backend compilation so `-W` aborts cleanly
    // without touching the output executable.
    if !args.json {
        for echo in &loaded.echoes {
            println!("{echo}");
        }
        for warn in &loaded.warnings {
            eprintln!("{warn}");
        }
    }
    if args.warnings_as_errors && !loaded.warnings.is_empty() {
        return Err(CliError::warnings_as_errors_with_details(
            loaded.warnings,
            "--warnings-as-errors",
        ));
    }

    let mut compile_opts = loaded.compile_opts;
    if let Some(ref stub_path) = args.stub {
        compile_opts = compile_opts.with_stub_path(stub_path);
    } else if let Some(stub_dir) =
        resolve_stub_dir(args.stub_dir.as_deref(), loaded.nsis_dir.as_deref())
    {
        compile_opts = compile_opts.with_stub_dir(stub_dir);
    }

    let target_label = loaded
        .unit
        .config
        .target_arch
        .nsis_target_name(loaded.unit.config.unicode)
        .to_string();
    let codec_label = loaded.unit.config.compression.as_str().to_string();
    let solid = loaded.unit.config.solid;

    let mut all_warnings = loaded.warnings;
    let report = compile_with_warning_gate(
        loaded.unit,
        &compile_opts,
        args.warnings_as_errors,
        "--warnings-as-errors",
        |msg| {
            if !args.json {
                eprintln!("{msg}");
            }
            all_warnings.push(msg.to_string());
        },
    )?;

    if args.json {
        print_build_json(
            loaded.format.as_str(),
            &target_label,
            &codec_label,
            solid,
            &report,
            all_warnings,
            loaded.echoes,
        )?;
    } else {
        print_build_summary(
            loaded.format.as_str(),
            &target_label,
            &codec_label,
            solid,
            &loaded.loaded_lang_ids,
            &report,
        );
        if args.stats {
            print_build_stats(&report);
        }
    }

    Ok(())
}

pub(crate) fn print_build_json(
    frontend: &str,
    target: &str,
    codec: &str,
    solid: bool,
    report: &CompileReport,
    warnings: Vec<String>,
    echoes: Vec<String>,
) -> Result<()> {
    print_build_json_with_protocol(None, frontend, target, codec, solid, report, warnings, echoes)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn print_build_json_with_protocol(
    protocol: Option<&'static str>,
    frontend: &str,
    target: &str,
    codec: &str,
    solid: bool,
    report: &CompileReport,
    warnings: Vec<String>,
    echoes: Vec<String>,
) -> Result<()> {
    let payload = BuildJsonReport {
        ok: true,
        protocol,
        frontend: frontend.to_string(),
        out_path: report.out_path.display().to_string(),
        target: target.to_string(),
        codec: codec.to_string(),
        solid,
        stub_source: report.stub_source.clone(),
        total_size: report.total_size,
        overlay_offset: report.overlay_offset,
        overlay_size: report.overlay_size,
        payload_size: report.payload_size,
        uncompressed_total_size: report.uncompressed_total_size,
        header_sha256: hex_32(&report.header_sha256),
        body_sha256: hex_32(&report.body_sha256),
        unique_assets: report.datablock_unique_assets,
        deduplicated_assets: report.datablock_deduplicated_assets,
        install: report.install.clone(),
        uninstall: report.uninstall.clone(),
        warnings,
        echoes,
    };
    let json = serde_json::to_string_pretty(&payload)?;
    println!("{json}");
    Ok(())
}

pub(crate) fn print_build_summary(
    frontend_label: &str,
    target: &str,
    codec: &str,
    solid: bool,
    loaded_lang_ids: &[u16],
    report: &CompileReport,
) {
    let framing = if solid { "solid" } else { "non-solid" };
    println!("Output:      {}", report.out_path.display());
    println!("Frontend:    {frontend_label}");
    println!("Target:      {target} ({codec}, {framing})");
    println!("Stub:        {}", report.stub_source);
    if !loaded_lang_ids.is_empty() {
        let ids: Vec<String> = loaded_lang_ids.iter().map(|id| id.to_string()).collect();
        println!("Lang files:  loaded LANGID [{}]", ids.join(", "));
    }
    println!(
        "Install:     {} page(s), {} section(s), {} fn(s), {} instr(s), {} lang(s), {} B manifest",
        report.install.page_count,
        report.install.section_count,
        report.install.function_count,
        report.install.instruction_count,
        report.install.lang_count,
        report.install.manifest_uncompressed_bytes,
    );
    if let Some(ref uninst) = report.uninstall {
        println!(
            "Uninstall:   {} page(s), {} section(s), {} fn(s), {} instr(s), {} lang(s), {} B manifest",
            uninst.page_count,
            uninst.section_count,
            uninst.function_count,
            uninst.instruction_count,
            uninst.lang_count,
            uninst.manifest_uncompressed_bytes,
        );
    }
    println!(
        "Datablock:   {} unique asset(s) ({} deduplicated)",
        report.datablock_unique_assets, report.datablock_deduplicated_assets
    );
    println!(
        "RSISPAK v1:  offset 0x{:X}, overlay {} B, body_sha256 {}",
        report.overlay_offset,
        report.overlay_size,
        hex_32(&report.body_sha256)
    );
    println!("Total size:  {} bytes", report.total_size);
}

fn print_build_stats(report: &CompileReport) {
    let opts = InspectOptions {
        ignore_integrity: true,
        disasm: false,
        breakdown: true,
    };
    if let Ok(inspected) = inspect_file_detailed(&report.out_path, opts) {
        if let Some(bd) = inspected.breakdown {
            print_breakdown_stats(&bd);
            return;
        }
    }

    println!("\n[Build Stats]");
    println!("  PE stub + padding: {} B", report.overlay_offset);
    println!("  RSISPAK overlay:   {} B", report.overlay_size);
    println!("  Uncompressed:      {} B", report.uncompressed_total_size);
    println!("  Total EXE:         {} B", report.total_size);
}

fn print_breakdown_stats(bd: &BreakdownSummary) {
    let total = bd.total_file_bytes.max(1) as f64;
    let pct = |bytes: u64| (bytes as f64 / total) * 100.0;
    println!("\n[Build Stats]");
    println!(
        "  PE stub:      {:>10} B ({:5.1}%)",
        bd.pe_stub_code_bytes,
        pct(bd.pe_stub_code_bytes)
    );
    println!(
        "  PE .rsrc:     {:>10} B ({:5.1}%)",
        bd.pe_rsrc_bytes,
        pct(bd.pe_rsrc_bytes)
    );
    println!(
        "  Padding:      {:>10} B ({:5.1}%)",
        bd.alignment_padding_bytes,
        pct(bd.alignment_padding_bytes)
    );
    println!("  PAK header:   {:>10} B", bd.pak_header_bytes);
    match bd.manifest_stored_bytes {
        Some(ms) => println!(
            "  Manifest:     {:>10} B stored / {} B uncompressed",
            ms, bd.manifest_uncompressed_bytes
        ),
        None => println!(
            "  Manifest:     {} B uncompressed (solid stream)",
            bd.manifest_uncompressed_bytes
        ),
    }
    println!(
        "  Datablock:    {:>10} B stored / {} B unique uncompressed ({} unique, {} dedup, saved {} B)",
        bd.datablock_stored_bytes,
        bd.datablock_uncompressed_bytes,
        bd.unique_asset_count,
        bd.deduplicated_asset_count,
        bd.dedup_saved_uncompressed_bytes
    );
    println!("  Asset table:  {:>10} B", bd.asset_table_bytes);
    println!("  Ratio:        {:>9.1}%", bd.compression_ratio_pct);
    println!("  Total EXE:    {:>10} B (100.0%)", bd.total_file_bytes);
}

/// Execute `rsis dump-ir`.
pub fn run_dump_ir(args: DumpIrArgs) -> Result<()> {
    let loaded = load_build_unit(
        args.input.as_deref(),
        args.stdin,
        args.format,
        args.base_dir.as_deref(),
        None,
        args.arch,
        None,
        None,
        None,
        None,
        &args.defines,
        &args.include_dirs,
        &[],
        LangSourceArg::Auto,
        args.nsis_dir.as_deref(),
        args.no_config,
        args.no_cd,
        args.reproducible,
        args.allow_host_env,
    )?;

    // Send warnings/echoes to stderr so stdout stays valid JSON/disassembly.
    for echo in &loaded.echoes {
        eprintln!("{echo}");
    }
    for warn in &loaded.warnings {
        eprintln!("{warn}");
    }
    if args.warnings_as_errors && !loaded.warnings.is_empty() {
        return Err(CliError::warnings_as_errors_with_details(
            loaded.warnings,
            "--warnings-as-errors",
        ));
    }

    let output_text = if args.disasm {
        format_build_unit_disasm(loaded.format.as_str(), &loaded.unit)
    } else {
        let payload = DumpIrOutput {
            frontend: loaded.format.as_str().to_string(),
            target: loaded
                .unit
                .config
                .target_arch
                .nsis_target_name(loaded.unit.config.unicode)
                .to_string(),
            codec: loaded.unit.config.compression.as_str().to_string(),
            solid: loaded.unit.config.solid,
            out_file: loaded.unit.config.out_file.display().to_string(),
            install_asset_count: loaded.unit.install_assets.len(),
            uninstall_asset_count: loaded.unit.uninstall_assets.len(),
            install_manifest: loaded.unit.install_manifest,
            uninstall_manifest: loaded.unit.uninstall_manifest,
        };
        let mut s = serde_json::to_string_pretty(&payload)?;
        s.push('\n');
        s
    };

    if let Some(ref out_path) = args.out {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    CliError::io(
                        format!("creating output directory '{}'", parent.display()),
                        err,
                    )
                })?;
            }
        }
        fs::write(out_path, output_text.as_bytes()).map_err(|err| {
            CliError::io(
                format!("writing IR output to '{}'", out_path.display()),
                err,
            )
        })?;
        eprintln!("Wrote IR output to {}", out_path.display());
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(output_text.as_bytes())
            .map_err(|err| CliError::io("writing IR output to stdout", err))?;
    }

    Ok(())
}

pub(crate) fn format_build_unit_disasm(frontend: &str, unit: &BuildUnit) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "; RSIS BuildUnit (frontend={frontend}, target={}, codec={}, solid={})",
        unit.config.target_arch.nsis_target_name(unit.config.unicode),
        unit.config.compression.as_str(),
        unit.config.solid
    );
    let _ = writeln!(
        out,
        "; Install: {} page(s), {} section(s), {} language(s), {} asset(s)",
        unit.install_manifest.pages.len(),
        unit.install_manifest.sections.len(),
        unit.install_manifest.languages.len(),
        unit.install_assets.len()
    );
    let _ = writeln!(out, "\n[Install VmModule]");
    out.push_str(&unit.install_manifest.vm.disassemble());

    if let Some(ref uninst) = unit.uninstall_manifest {
        let _ = writeln!(
            out,
            "\n; Uninstall: {} page(s), {} section(s), {} language(s), {} asset(s)",
            uninst.pages.len(),
            uninst.sections.len(),
            uninst.languages.len(),
            unit.uninstall_assets.len()
        );
        let _ = writeln!(out, "[Uninstall VmModule]");
        out.push_str(&uninst.vm.disassemble());
    }
    out
}

/// Format an [`NsiWarning`] list helper re-exported for `compat_nsi`.
#[cfg(feature = "makensis-compat")]
pub(crate) fn format_nsi_warnings(warnings: &[NsiWarning]) -> Vec<String> {
    warnings.iter().map(format_nsi_warning).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promote_staged_file_replaces_existing_without_losing_data_on_error() {
        let tmp = tempfile::TempDir::new().unwrap();
        let existing = tmp.path().join("existing.exe");
        fs::write(&existing, b"OLD_EXE").unwrap();

        // Missing staging file must leave `existing.exe` completely intact!
        let missing_stage = tmp.path().join("missing.tmp");
        let mut bad_guard = StageFileGuard::new(missing_stage);
        assert!(promote_staged_file(&mut bad_guard, &existing).is_err());
        assert_eq!(fs::read(&existing).unwrap(), b"OLD_EXE");

        // Valid staging file replaces `existing.exe` cleanly.
        let good_stage = tmp.path().join("good.tmp");
        fs::write(&good_stage, b"NEW_EXE").unwrap();
        let mut good_guard = StageFileGuard::new(good_stage.clone());
        promote_staged_file(&mut good_guard, &existing).expect("promote succeeds");
        assert_eq!(fs::read(&existing).unwrap(), b"NEW_EXE");
        assert!(!good_stage.exists());
    }
}
