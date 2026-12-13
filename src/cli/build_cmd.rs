//! Implementations of `rsis build` and `rsis dump-ir`.

use std::env;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::compiler::{
    compile_ir, compile_ir_to_writer, CompileError, CompileOptions, CompileReport, FinalizeHook,
};
use crate::format::ENTRY_SIZE;
use crate::ir::{
    FrontendKind, FrontendOptions, InstallerFrontend, InstallerIr, IrJsonFrontend, TargetArch,
};
use crate::lang::{JsonLanguageSource, NlfFileSource};
use crate::nsi::compiler::resolve_source_date_epoch;
use crate::nsi::{NsiFrontend, NsiWarning};

use crate::cli::args::{BuildArgs, DumpIrArgs, FrontendArg, LangSourceArg};
use crate::cli::error::{format_nsi_warning, CliError, Result};
use crate::cli::inspect::{inspect_file_detailed, BreakdownSummary, InspectOptions};
use crate::cli::paths::{
    canonicalize_clean, clean_path, is_protected_dir, resolve_nsis_dir, resolve_output_path,
    resolve_stub_dir,
};

static NEXT_STAGE_FILE_ID: AtomicU64 = AtomicU64::new(1);

const STAGE_BUF_CAP: usize = 256 * 1024;

/// Parse CLI `-D SYM[=VAL]` entries into `FrontendOptions::defines` and return any `NSISDIR` define.
fn populate_defines(defines: &[String], opts: &mut FrontendOptions) -> Option<PathBuf> {
    let mut define_nsis_dir = None;
    for raw in defines {
        let (k, v) = match raw.split_once('=') {
            Some((key, val)) => (key.to_string(), val.to_string()),
            None => (raw.clone(), String::new()),
        };
        if k.eq_ignore_ascii_case("NSISDIR") && !v.is_empty() {
            define_nsis_dir = Some(PathBuf::from(&v));
        }
        opts.defines.insert(k, v);
    }
    define_nsis_dir
}

/// Resolve effective [`FrontendKind`] for `rsis build`.
fn resolve_frontend_kind(input: &Path, arg: FrontendArg) -> Result<FrontendKind> {
    match arg {
        FrontendArg::Nsi => Ok(FrontendKind::Nsi),
        FrontendArg::IrJson => Ok(FrontendKind::IrJson),
        FrontendArg::Auto => {
            if let Some(kind) = FrontendKind::from_path(input) {
                return Ok(kind);
            }
            if let Some(ext) = input.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("nsh") {
                    return Ok(FrontendKind::Nsi);
                }
            }
            // Fallback content sniff for files without a standard extension
            let sample = fs::read(input).map_err(|err| {
                CliError::io(format!("reading input file '{}'", input.display()), err)
            })?;
            let stripped = sample.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&sample);
            if let Some(&first_non_ws) = stripped.iter().find(|b| !b.is_ascii_whitespace()) {
                if first_non_ws == b'{' {
                    return Ok(FrontendKind::IrJson);
                }
            }
            Ok(FrontendKind::Nsi)
        }
    }
}

/// Load a single external language file (`.json` or `.nlf`) into `ir.languages`.
fn load_lang_file(
    ir: &mut InstallerIr,
    path: &Path,
    source_mode: LangSourceArg,
) -> Result<u16> {
    if !path.is_file() {
        return Err(CliError::InputNotFound(path.to_path_buf()));
    }

    let use_json = match source_mode {
        LangSourceArg::Json => true,
        LangSourceArg::Nlf => false,
        LangSourceArg::Auto => {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("json") {
                    true
                } else if ext.eq_ignore_ascii_case("nlf") {
                    false
                } else {
                    sniff_is_json(path)?
                }
            } else {
                sniff_is_json(path)?
            }
        }
    };

    if use_json {
        let src = JsonLanguageSource::from_path(path);
        Ok(ir.languages.upsert_source(&src)?)
    } else {
        let src = NlfFileSource::from_path(path);
        Ok(ir.languages.upsert_source(&src)?)
    }
}

fn sniff_is_json(path: &Path) -> Result<bool> {
    let bytes = fs::read(path)
        .map_err(|err| CliError::io(format!("reading language file '{}'", path.display()), err))?;
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    Ok(stripped
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'{'))
}

/// Resolve the working directory for external build hooks (`!packhdr`, `!uninstfinalize`, `!finalize`).
pub(crate) fn resolve_hook_cwd(
    script_file: Option<&Path>,
    no_cd: bool,
    nsis_dir: Option<&Path>,
) -> Option<PathBuf> {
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

    // On Windows `fs::rename` fails if the destination file already exists.
    if out_path.exists() {
        let _ = fs::remove_file(out_path);
    }

    match fs::rename(guard.path(), out_path) {
        Ok(()) => {
            guard.disarm();
            Ok(())
        }
        Err(_) => {
            // Cross-device fallback: copy into destination; guard cleans up the staging file on drop.
            fs::copy(guard.path(), out_path).map_err(|err| {
                CliError::io(
                    format!(
                        "copying staged installer '{}' to '{}'",
                        guard.path().display(),
                        out_path.display()
                    ),
                    err,
                )
            })?;
            Ok(())
        }
    }
}

#[cfg(windows)]
fn run_cli_shell_command(command: &str, cwd: Option<&Path>) -> io::Result<(i32, String)> {
    use std::os::windows::process::CommandExt;

    if command.trim().is_empty() {
        return Ok((1, String::new()));
    }
    let comspec = env::var_os("COMSPEC").unwrap_or_else(|| "cmd.exe".into());
    let mut cmd = Command::new(comspec);
    cmd.raw_arg("/C");
    cmd.raw_arg(format!("IF 1==1 {command}"));
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd.output()?;
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((code, stderr))
}

#[cfg(not(windows))]
fn run_cli_shell_command(command: &str, cwd: Option<&Path>) -> io::Result<(i32, String)> {
    if command.trim().is_empty() {
        return Ok((1, String::new()));
    }
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(command);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd.output()?;
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    Ok((code, stderr))
}

fn run_cli_finalize_hooks(
    hooks: &[FinalizeHook],
    target_path: &Path,
    hook_cwd: Option<&Path>,
) -> std::result::Result<(), CompileError> {
    let target_str = target_path.to_string_lossy();
    for hook in hooks {
        let expanded_cmd = hook.command.replace("%1", &target_str);
        let (exit_code, stderr) =
            run_cli_shell_command(&expanded_cmd, hook_cwd).map_err(|err| {
                CompileError::HookFailed {
                    kind: "Finalize",
                    command: expanded_cmd.clone(),
                    exit_code: None,
                    detail: format!("failed to launch command: {err}"),
                }
            })?;

        if !hook.cmp_op.check(exit_code, hook.cmp_val) {
            let mut detail = format!(
                "returned {exit_code}, failed check '{} {}'",
                hook.cmp_op.as_str(),
                hook.cmp_val
            );
            let trimmed = stderr.trim();
            if !trimmed.is_empty() {
                detail.push_str(": ");
                detail.push_str(trimmed);
            }
            return Err(CompileError::HookFailed {
                kind: "Finalize",
                command: expanded_cmd,
                exit_code: Some(exit_code),
                detail,
            });
        }
    }
    Ok(())
}

/// Compile `ir` with a strict warning gate when `warn_as_error` is enabled:
/// stages output to a temporary file via `compile_ir_to_writer`, aborts and deletes the staging
/// file without touching `out_path` or invoking `!finalize` if any backend or localization
/// warnings are produced, and promotes + finalizes `out_path` only once the warning gate passes.
pub(crate) fn compile_with_warning_gate<F>(
    ir: &InstallerIr,
    compile_opts: &CompileOptions,
    warn_as_error: bool,
    warn_flag: &'static str,
    mut report_warning: F,
) -> Result<CompileReport>
where
    F: FnMut(&str),
{
    if !warn_as_error {
        let report = compile_ir(ir, compile_opts)?;
        for lw in &report.lang_warnings {
            report_warning(&format!("warning: {lw}"));
        }
        for cw in &report.warnings {
            report_warning(&format!("warning: {cw}"));
        }
        return Ok(report);
    }

    let out_path = compile_opts
        .out_path_override
        .clone()
        .unwrap_or_else(|| ir.config.out_file.clone());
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
    let mut report = compile_ir_to_writer(ir, compile_opts, &mut writer)?;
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

    let mut backend_warning_count = 0usize;
    for lw in &report.lang_warnings {
        backend_warning_count += 1;
        report_warning(&format!("warning: {lw}"));
    }
    for cw in &report.warnings {
        backend_warning_count += 1;
        report_warning(&format!("warning: {cw}"));
    }
    if backend_warning_count > 0 {
        return Err(CliError::warnings_as_errors(
            backend_warning_count,
            warn_flag,
        ));
    }

    promote_staged_file(&mut stage_guard, &out_path)?;
    report.wrote_file = true;

    if !compile_opts.finalize.is_empty() {
        run_cli_finalize_hooks(
            &compile_opts.finalize,
            &out_path,
            compile_opts.hook_cwd.as_deref(),
        )?;
        if let Ok(meta) = fs::metadata(&out_path) {
            if let Ok(sz) = usize::try_from(meta.len()) {
                report.total_size = sz;
            }
        }
    }

    Ok(report)
}

/// Execute `rsis build`.
pub fn run_build(args: BuildArgs) -> Result<()> {
    if !args.input.is_file() {
        return Err(CliError::InputNotFound(args.input));
    }

    let mut frontend_opts = FrontendOptions {
        target_arch_override: args.arch.map(Into::into),
        validate: false, // Validate after applying --lang-file and --arch overrides
        ..FrontendOptions::default()
    };
    let define_nsis_dir = populate_defines(&args.defines, &mut frontend_opts);
    if args.no_cd {
        frontend_opts.base_dir = env::current_dir().ok();
    }

    let env_or_define_epoch = resolve_source_date_epoch(None, &frontend_opts);
    let effective_epoch = env_or_define_epoch.or(if args.reproducible { Some(0) } else { None });

    let nsis_dir = resolve_nsis_dir(args.nsis_dir.as_deref(), define_nsis_dir.as_deref());
    let stub_dir = resolve_stub_dir(args.stub_dir.as_deref(), nsis_dir.as_deref());
    let frontend_kind = resolve_frontend_kind(&args.input, args.frontend)?;

    let mut compile_opts = CompileOptions::new();

    let (mut ir, nsi_warnings, echo_messages): (InstallerIr, Vec<NsiWarning>, Vec<String>) =
        match frontend_kind {
            FrontendKind::IrJson => {
                // Zero `.nsi` parsing: load `InstallerIr` directly from JSON.
                let mut ir = IrJsonFrontend::new().load(&args.input, &frontend_opts)?;
                if env_or_define_epoch.is_some() {
                    ir.config.source_date_epoch = env_or_define_epoch;
                } else if args.reproducible && ir.config.source_date_epoch.is_none() {
                    ir.config.source_date_epoch = Some(0);
                }
                (ir, Vec::new(), Vec::new())
            }
            FrontendKind::Nsi | FrontendKind::Programmatic => {
                let mut frontend = match &nsis_dir {
                    Some(dir) => NsiFrontend::with_nsis_dir(dir),
                    None => NsiFrontend::new(),
                };
                frontend = frontend
                    .no_config(args.no_config)
                    .source_date_epoch(effective_epoch);
                let res = frontend.compile_file_detailed(&args.input, &frontend_opts)?;
                res.apply_hooks_to(&mut compile_opts);
                (res.ir, res.warnings, res.echo_messages)
            }
        };

    // Emit frontend echoes and warnings BEFORE backend compilation so `--warnings-as-errors`
    // aborts cleanly without ever creating or modifying the output `.exe`.
    for echo in &echo_messages {
        println!("{echo}");
    }
    for warn in &nsi_warnings {
        eprintln!("{}", format_nsi_warning(warn));
    }
    if args.warnings_as_errors && !nsi_warnings.is_empty() {
        return Err(CliError::warnings_as_errors(
            nsi_warnings.len(),
            "--warnings-as-errors",
        ));
    }

    // Load any external language files (--lang-file) via JsonLanguageSource or NlfFileSource
    let mut loaded_lang_ids = Vec::with_capacity(args.lang_files.len());
    for lang_file in &args.lang_files {
        let lang_id = load_lang_file(&mut ir, lang_file, args.lang_source)?;
        loaded_lang_ids.push(lang_id);
    }

    // Apply --arch override cleanly (64-bit targets require Unicode)
    if let Some(arch) = args.arch {
        let target: TargetArch = arch.into();
        ir.config.target_arch = target;
        if target.is_64bit() {
            ir.config.unicode = true;
        }
    }

    // Resolve output path (never implicitly writing into protected D:\NSIS\Examples\)
    let out_path = resolve_output_path(
        args.out.as_deref(),
        &ir.config.out_file,
        Some(&args.input),
        args.no_cd,
        nsis_dir.as_deref(),
    );

    // Validate finalized IR before backend compilation
    ir.validate()?;

    compile_opts = compile_opts.with_out_path(out_path);
    if let Some(ref sd) = stub_dir {
        compile_opts = compile_opts.with_stub_dir(sd);
    }
    if let Some(ref nd) = nsis_dir {
        compile_opts = compile_opts.with_nsis_dir(nd);
    }
    if let Some(hook_cwd) = resolve_hook_cwd(Some(&args.input), args.no_cd, nsis_dir.as_deref()) {
        compile_opts = compile_opts.with_hook_cwd(hook_cwd);
    }

    let report = compile_with_warning_gate(
        &ir,
        &compile_opts,
        args.warnings_as_errors,
        "--warnings-as-errors",
        |msg| eprintln!("{msg}"),
    )?;

    print_build_summary(&ir, frontend_kind, &loaded_lang_ids, &report);

    if args.stats {
        print_build_stats(&report);
    }

    Ok(())
}

fn print_build_summary(
    ir: &InstallerIr,
    frontend_kind: FrontendKind,
    loaded_lang_ids: &[u16],
    report: &CompileReport,
) {
    let target = ir.config.target_arch.nsis_target_name(ir.config.unicode);
    let codec = ir.config.compression.as_str();
    let framing = if ir.config.solid { "solid" } else { "non-solid" };
    let frontend_label = match frontend_kind {
        FrontendKind::Nsi => "nsi",
        FrontendKind::IrJson => "ir-json",
        FrontendKind::Programmatic => "programmatic",
    };

    println!("Output:      {}", report.out_path.display());
    println!("Frontend:    {frontend_label}");
    println!("Target:      {target} ({codec}, {framing})");
    println!("Stub:        {}", report.stub_source);
    if !loaded_lang_ids.is_empty() {
        let ids: Vec<String> = loaded_lang_ids.iter().map(|id| id.to_string()).collect();
        println!("Lang files:  loaded LANGID [{}]", ids.join(", "));
    }
    println!(
        "Install:     {} page(s), {} section(s), {} instruction(s) ({} B), {} B strings, {} lang table(s)",
        report.install.page_count,
        report.install.section_count,
        report.install.entry_count,
        report.install.entry_count * ENTRY_SIZE,
        report.install.string_table_bytes,
        report.install.lang_table_count,
    );
    if let Some(ref uninst) = report.uninstall {
        println!(
            "Uninstall:   {} page(s), {} section(s), {} instruction(s) ({} B), {} B strings, {} lang table(s)",
            uninst.page_count,
            uninst.section_count,
            uninst.entry_count,
            uninst.entry_count * ENTRY_SIZE,
            uninst.string_table_bytes,
            uninst.lang_table_count,
        );
    }
    println!(
        "Datablock:   {} unique chunk(s) ({} deduplicated)",
        report.datablock_unique_chunks, report.datablock_deduplicated_assets
    );
    match report.crc32 {
        Some(crc) => println!(
            "Overlay:     offset 0x{:X}, payload {} B, CRC32 0x{crc:08X}",
            report.overlay_offset, report.payload_size
        ),
        None => println!(
            "Overlay:     offset 0x{:X}, payload {} B, CRC32 disabled",
            report.overlay_offset, report.payload_size
        ),
    }
    println!("Total size:  {} bytes", report.total_size);
}

fn print_build_stats(report: &CompileReport) {
    let opts = InspectOptions {
        ignore_crc: true,
        disasm: false,
        breakdown: true,
    };
    if let Ok(inspected) = inspect_file_detailed(&report.out_path, opts) {
        if let Some(bd) = inspected.breakdown {
            print_breakdown_stats(&bd, report);
            return;
        }
    }

    // Fallback when a `!finalize` hook wrapped/modified the file beyond standard NSIS structure.
    println!("\n[Build Stats]");
    println!("  PE stub + padding: {} B", report.overlay_offset);
    println!(
        "  Header (raw):      {} B",
        report.install.uncompressed_header_bytes
    );
    println!("  Payload (packed):  {} B", report.payload_size);
    if let Some(ref uninst) = report.uninstall {
        println!(
            "  Uninstaller hdr:   {} B",
            uninst.uncompressed_header_bytes
        );
    }
    println!("  Total EXE:         {} B", report.total_size);
}

fn print_breakdown_stats(bd: &BreakdownSummary, report: &CompileReport) {
    let total = bd.total_file_bytes.max(1) as f64;
    let pct = |bytes: u64| (bytes as f64 / total) * 100.0;

    println!("\n[Build Stats]");
    println!(
        "  PE stub:     {:>10} B ({:5.1}%)",
        bd.pe_stub_code_bytes,
        pct(bd.pe_stub_code_bytes as u64)
    );
    println!(
        "  PE .rsrc:    {:>10} B ({:5.1}%)",
        bd.pe_rsrc_bytes,
        pct(bd.pe_rsrc_bytes as u64)
    );
    println!(
        "  Padding:     {:>10} B ({:5.1}%)",
        bd.alignment_padding_bytes,
        pct(bd.alignment_padding_bytes as u64)
    );
    println!(
        "  FirstHeader: {:>10} B",
        bd.first_header_bytes
    );
    match bd.header_compressed_bytes {
        Some(comp) => println!(
            "  Header:      {:>10} B compressed / {} B uncompressed (strings {} B, langtables {} B)",
            comp, bd.header_uncompressed_bytes, bd.header_strings_bytes, bd.header_lang_tables_bytes
        ),
        None => println!(
            "  Header:      {:>10} B uncompressed (solid stream; strings {} B, langtables {} B)",
            bd.header_uncompressed_bytes, bd.header_strings_bytes, bd.header_lang_tables_bytes
        ),
    }
    match bd.datablock_stored_bytes {
        Some(stored) => println!(
            "  Datablock:   {:>10} B stored / {} B uncompressed ({} chunk(s), {} deduplicated)",
            stored,
            bd.datablock_uncompressed_bytes,
            report.datablock_unique_chunks,
            report.datablock_deduplicated_assets,
        ),
        None => println!(
            "  Datablock:   {:>10} B uncompressed (solid stream; {} chunk(s), {} deduplicated)",
            bd.datablock_uncompressed_bytes,
            report.datablock_unique_chunks,
            report.datablock_deduplicated_assets,
        ),
    }
    if let Some(ref uninst) = bd.embedded_uninstaller {
        match uninst.stored_bytes {
            Some(stored) => println!(
                "  Uninstaller: {:>10} B stored / {} B uncompressed ({} chunk(s))",
                stored, uninst.uncompressed_bytes, uninst.chunk_count
            ),
            None => println!(
                "  Uninstaller: {:>10} B uncompressed (solid stream; {} chunk(s))",
                uninst.uncompressed_bytes, uninst.chunk_count
            ),
        }
    } else {
        println!("  Uninstaller:          0 B (none)");
    }
    if bd.crc32_bytes > 0 || bd.trailing_data_bytes > 0 {
        println!(
            "  Trailer:     {:>10} B (CRC32 {} B, trailing {} B)",
            bd.crc32_bytes + bd.trailing_data_bytes,
            bd.crc32_bytes,
            bd.trailing_data_bytes
        );
    }
    if bd.total_uncompressed_payload_bytes > 0 {
        let ratio = (bd.payload_compressed_bytes as f64
            / bd.total_uncompressed_payload_bytes as f64)
            * 100.0;
        let saved = bd
            .total_uncompressed_payload_bytes
            .saturating_sub(bd.payload_compressed_bytes as u64);
        println!(
            "  Compression: {:>10} B / {} B ({:.1}% ratio, saved {} B; dedup saved {} B)",
            bd.payload_compressed_bytes,
            bd.total_uncompressed_payload_bytes,
            ratio,
            saved,
            bd.dedup_saved_uncompressed_bytes,
        );
    }
    println!("  Total EXE:   {:>10} B (100.0%)", bd.total_file_bytes);
}

/// Execute `rsis dump-ir`.
pub fn run_dump_ir(args: DumpIrArgs) -> Result<()> {
    if !args.script.is_file() {
        return Err(CliError::InputNotFound(args.script));
    }

    let mut frontend_opts = FrontendOptions::default();
    let define_nsis_dir = populate_defines(&args.defines, &mut frontend_opts);
    if args.no_cd {
        frontend_opts.base_dir = env::current_dir().ok();
    }

    let nsis_dir = resolve_nsis_dir(args.nsis_dir.as_deref(), define_nsis_dir.as_deref());
    let mut frontend = match &nsis_dir {
        Some(dir) => NsiFrontend::with_nsis_dir(dir),
        None => NsiFrontend::new(),
    };
    frontend = frontend.no_config(args.no_config);

    let compile_res = frontend.compile_file_detailed(&args.script, &frontend_opts)?;

    // Send warnings/echoes to stderr so stdout stays valid JSON when `-o` is omitted.
    for echo in &compile_res.echo_messages {
        eprintln!("{echo}");
    }
    for warn in &compile_res.warnings {
        eprintln!("{}", format_nsi_warning(warn));
    }

    let json = IrJsonFrontend::to_json_pretty(&compile_res.ir)?;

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
        let mut with_nl = json;
        with_nl.push('\n');
        fs::write(out_path, with_nl).map_err(|err| {
            CliError::io(
                format!("writing IR JSON to '{}'", out_path.display()),
                err,
            )
        })?;
        eprintln!("Wrote IR JSON to {}", out_path.display());
    } else {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{json}")
            .map_err(|err| CliError::io("writing IR JSON to stdout", err))?;
    }

    Ok(())
}
