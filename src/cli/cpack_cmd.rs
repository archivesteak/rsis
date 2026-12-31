//! Implementation of `rsis cpack`: CPack External Generator `1.0` JSON + `--staging-dir`
//! + optional TOML-only `--merge <spec.toml>` -> compiled installer `.exe` or `--emit-spec` TOML.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use crate::cli::args::CpackArgs;
use crate::cli::build_cmd::{
    apply_spec_overrides, compile_with_warning_gate, print_build_json, print_build_summary,
    SpecCliOverrides,
};
use crate::cli::error::{CliError, Result};
use crate::cli::init_cmd::RSIS_SCHEMA_FILENAME;
use crate::cli::paths::{resolve_nsis_dir, resolve_output_path, resolve_stub_dir};
use crate::compiler::CompileOptions;
use crate::cpack::{from_cpack_file_with_warnings, CPackOptions};
use crate::ir::FrontendOptions;
use crate::nsi::compiler::resolve_source_date_epoch;
use crate::spec::{lower_spec_with_base_dir, to_toml_pretty};

/// Execute `rsis cpack`.
pub fn run_cpack(args: CpackArgs) -> Result<()> {
    if !args.input.is_file() {
        return Err(CliError::InputNotFound(args.input));
    }

    let cpack_opts = CPackOptions {
        staging_dir: args.staging_dir.clone(),
        merge_spec: args.merge.clone(),
        out_file: args.out.clone(),
        arch: args.arch.map(Into::into),
    };

    let (mut spec, cpack_warnings) = from_cpack_file_with_warnings(&args.input, &cpack_opts)?;

    let solid_override = if args.solid {
        Some(true)
    } else if args.no_solid {
        Some(false)
    } else {
        None
    };

    let env_epoch = resolve_source_date_epoch(None, &FrontendOptions::default());
    let effective_epoch = env_epoch.or(if args.reproducible { Some(0) } else { None });

    let ov = SpecCliOverrides {
        arch: args.arch,
        compressor: args.compressor,
        solid: solid_override,
        level: args.level,
        dict_size: args.dict_size,
        effective_epoch,
        base_dir: None,
        out_file: args.out.clone(),
    };
    apply_spec_overrides(&mut spec, &ov);
    spec.validate()?;

    let mut warnings = Vec::new();
    for cw in cpack_warnings {
        let msg = format!("warning: {cw}");
        if !args.json {
            eprintln!("{msg}");
        }
        warnings.push(msg);
    }
    if args.warnings_as_errors && !warnings.is_empty() {
        return Err(CliError::warnings_as_errors_with_details(
            warnings,
            "--warnings-as-errors",
        ));
    }

    // `--emit-spec`: output the generated TOML InstallerSpec instead of compiling a PE binary.
    if let Some(ref emit_path) = args.emit_spec {
        let mut emit_spec = spec.clone();
        // Omit machine-specific `baseDir` so emitted TOML specs remain portable.
        emit_spec.base_dir = None;
        let toml_body = to_toml_pretty(&emit_spec)?;
        let content = format!("#:schema ./{RSIS_SCHEMA_FILENAME}\n{toml_body}");
        if emit_path == Path::new("-") {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(content.as_bytes())
                .map_err(|err| CliError::io("writing generated TOML spec to stdout", err))?;
        } else {
            if let Some(parent) = emit_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|err| {
                        CliError::io(
                            format!("creating output directory '{}'", parent.display()),
                            err,
                        )
                    })?;
                }
            }
            fs::write(emit_path, content.as_bytes()).map_err(|err| {
                CliError::io(
                    format!("writing generated TOML spec to '{}'", emit_path.display()),
                    err,
                )
            })?;
            eprintln!("Wrote TOML spec to {}", emit_path.display());
        }
        return Ok(());
    }

    let effective_base = spec.base_dir.as_deref();
    let unit = lower_spec_with_base_dir(&spec, effective_base)?;

    let nsis_dir = resolve_nsis_dir(None, None);
    // Anchor relative CPack `packageFileName` outputs to cwd (not the `--merge` overlay directory)
    // unless `-o`/`--out` was explicitly specified.
    let out_path = resolve_output_path(
        args.out.as_deref(),
        &unit.config.out_file,
        None,
        None,
        true,
        nsis_dir.as_deref(),
    );
    let mut compile_opts = CompileOptions::new().with_out_path(out_path);
    if let Some(bd) = effective_base {
        compile_opts = compile_opts.with_base_dir(bd);
    }
    if let Some(ref stub_path) = args.stub {
        compile_opts = compile_opts.with_stub_path(stub_path);
    } else if let Some(stub_dir) = resolve_stub_dir(args.stub_dir.as_deref(), nsis_dir.as_deref()) {
        compile_opts = compile_opts.with_stub_dir(stub_dir);
    }
    if let Some(ref nd) = nsis_dir {
        compile_opts = compile_opts.with_nsis_dir(nd);
    }

    let target_label = unit
        .config
        .target_arch
        .nsis_target_name(unit.config.unicode)
        .to_string();
    let codec_label = unit.config.compression.as_str().to_string();
    let solid = unit.config.solid;

    let report = compile_with_warning_gate(
        unit,
        &compile_opts,
        args.warnings_as_errors,
        "--warnings-as-errors",
        |msg| {
            if !args.json {
                eprintln!("{msg}");
            }
            warnings.push(msg.to_string());
        },
    )?;

    if args.json {
        print_build_json(
            "cpack",
            &target_label,
            &codec_label,
            solid,
            &report,
            warnings,
            Vec::new(),
        )?;
    } else {
        print_build_summary("cpack", &target_label, &codec_label, solid, &[], &report);
    }

    Ok(())
}
