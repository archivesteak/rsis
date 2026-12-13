//! Implementations of `rsis build` and `rsis dump-ir`.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::compiler::{compile_ir, CompileOptions, CompileReport};
use crate::format::ENTRY_SIZE;
use crate::ir::{
    FrontendKind, FrontendOptions, InstallerFrontend, InstallerIr, IrJsonFrontend, TargetArch,
};
use crate::lang::{JsonLanguageSource, NlfFileSource};
use crate::nsi::{NsiFrontend, NsiWarning};

use crate::cli::args::{ArchArg, BuildArgs, DumpIrArgs, FrontendArg, LangSourceArg};
use crate::cli::error::{CliError, Result};
use crate::cli::paths::{resolve_nsis_dir, resolve_output_path, resolve_stub_dir};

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

    let nsis_dir = resolve_nsis_dir(args.nsis_dir.as_deref(), define_nsis_dir.as_deref());
    let stub_dir = resolve_stub_dir(args.stub_dir.as_deref(), nsis_dir.as_deref());
    let frontend_kind = resolve_frontend_kind(&args.input, args.frontend)?;

    let (mut ir, nsi_warnings, echo_messages): (InstallerIr, Vec<NsiWarning>, Vec<String>) =
        match frontend_kind {
            FrontendKind::IrJson => {
                // Zero `.nsi` parsing: load `InstallerIr` directly from JSON.
                let ir = IrJsonFrontend::new().load(&args.input, &frontend_opts)?;
                (ir, Vec::new(), Vec::new())
            }
            FrontendKind::Nsi | FrontendKind::Programmatic => {
                let mut frontend = match &nsis_dir {
                    Some(dir) => NsiFrontend::with_nsis_dir(dir),
                    None => NsiFrontend::new(),
                };
                frontend = frontend.no_config(args.no_config);
                let res = frontend.compile_file_detailed(&args.input, &frontend_opts)?;
                (res.ir, res.warnings, res.echo_messages)
            }
        };

    // Load any external language files (--lang-file) via JsonLanguageSource or NlfFileSource
    let mut loaded_lang_ids = Vec::with_capacity(args.lang_files.len());
    for lang_file in &args.lang_files {
        let lang_id = load_lang_file(&mut ir, lang_file, args.lang_source)?;
        loaded_lang_ids.push(lang_id);
    }

    // Apply --arch override cleanly (x64 requires Unicode)
    if let Some(arch) = args.arch {
        let target: TargetArch = arch.into();
        ir.config.target_arch = target;
        if arch == ArchArg::X64 {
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

    let mut compile_opts = CompileOptions::new().with_out_path(out_path);
    if let Some(ref sd) = stub_dir {
        compile_opts = compile_opts.with_stub_dir(sd);
    }
    if let Some(ref nd) = nsis_dir {
        compile_opts = compile_opts.with_nsis_dir(nd);
    }

    let report = compile_ir(&ir, &compile_opts)?;

    // Print diagnostics, warnings, and build summary
    for echo in &echo_messages {
        println!("{echo}");
    }
    for warn in &nsi_warnings {
        eprintln!("{warn}");
    }
    for lwarn in &report.lang_warnings {
        eprintln!("warning: {lwarn}");
    }
    for cwarn in &report.warnings {
        eprintln!("warning: {cwarn}");
    }

    print_build_summary(&ir, frontend_kind, &loaded_lang_ids, &report);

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
        eprintln!("{warn}");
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
