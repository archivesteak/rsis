//! Implementations of `rsis sdk build|validate|dump-ir|doctor|schema` (`rsis-sdk/v1`).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::ValueEnum;
use serde::Serialize;
use serde_json::json;

use crate::cli::args::{
    ArchArg, CompressorArg, SchemaArgs, SdkBuildArgs, SdkCommand, SdkDoctorArgs, SdkDumpIrArgs,
    SdkValidateArgs,
};
use crate::cli::build_cmd::{
    apply_spec_overrides, compile_with_warning_gate, format_build_unit_disasm,
    print_build_json_with_protocol, SpecCliOverrides,
};
use crate::cli::error::{CliError, Result};
use crate::cli::paths::{clean_path, resolve_output_path, resolve_stub_dir};
use crate::compiler::CompileOptions;
use crate::nsi::compiler::resolve_source_date_epoch;
use crate::sdk::{
    parse_sdk_request_str, sdk_request_json_schema, ParsedSdkRequest, SdkError, SDK_PROTOCOL_V1,
};
use crate::spec::{lower_spec_with_base_dir, SpecError, ValidationDiagnostic};
use crate::vm::RsisManifest;

#[derive(Debug, Serialize)]
struct SdkDiagnosticJson {
    path: String,
    message: String,
}

impl From<&ValidationDiagnostic> for SdkDiagnosticJson {
    fn from(d: &ValidationDiagnostic) -> Self {
        Self {
            path: d.path.clone(),
            message: d.message.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct SdkValidateResponse {
    ok: bool,
    protocol: &'static str,
    diagnostics: Vec<SdkDiagnosticJson>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SdkDoctorCapabilities {
    script_blocks: bool,
    inline_text: bool,
    inline_base64: bool,
    camel_case_ast: bool,
    strict_eq: bool,
    zstd: bool,
    lzma: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SdkDoctorResponse {
    ok: bool,
    version: &'static str,
    protocol: &'static str,
    supported_protocols: Vec<&'static str>,
    capabilities: SdkDoctorCapabilities,
    executable: String,
    stubs_dir: Option<String>,
    available_stubs: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SdkDumpIrOutput {
    frontend: String,
    protocol: &'static str,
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

/// Dispatch `rsis sdk <subcommand>`.
pub fn run_sdk(action: SdkCommand) -> Result<ExitCode> {
    match action {
        SdkCommand::Build(args) => run_sdk_build(args).map(|()| ExitCode::SUCCESS),
        SdkCommand::Validate(args) => run_sdk_validate(args),
        SdkCommand::DumpIr(args) => run_sdk_dump_ir(args).map(|()| ExitCode::SUCCESS),
        SdkCommand::Doctor(args) => run_sdk_doctor(args).map(|()| ExitCode::SUCCESS),
        SdkCommand::Schema(args) => run_sdk_schema(args).map(|()| ExitCode::SUCCESS),
    }
}

fn read_request(
    request_path: Option<&Path>,
    force_stdin: bool,
) -> Result<(ParsedSdkRequest, Option<PathBuf>)> {
    if force_stdin && request_path.is_some() {
        return Err(CliError::Usage(
            "cannot pass both --request <path> and --stdin".to_string(),
        ));
    }

    let (raw_text, request_dir) = if let Some(path) = request_path {
        if !path.is_file() {
            return Err(CliError::InputNotFound(path.to_path_buf()));
        }
        let text = fs::read_to_string(path).map_err(|err| {
            CliError::io(
                format!("reading SDK request '{}'", path.display()),
                err,
            )
        })?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(clean_path);
        (text, dir)
    } else {
        let mut text = String::new();
        io::stdin()
            .read_to_string(&mut text)
            .map_err(|err| CliError::io("reading SDK request from stdin", err))?;
        (text, None)
    };

    let req = parse_sdk_request_str(&raw_text)?;
    Ok((req, request_dir))
}

fn parse_arch_opt(raw: Option<&str>) -> Result<Option<ArchArg>> {
    match raw {
        None => Ok(None),
        Some(s) => ArchArg::from_str(s, true)
            .map(Some)
            .map_err(|_| CliError::Usage(format!("invalid arch '{s}' (expected x86, x64, or arm64)"))),
    }
}

fn parse_compressor_opt(raw: Option<&str>) -> Result<Option<CompressorArg>> {
    match raw {
        None => Ok(None),
        Some(s) => CompressorArg::from_str(s, true).map(Some).map_err(|_| {
            CliError::Usage(format!(
                "invalid compressor '{s}' (expected zstd, lzma, or none)"
            ))
        }),
    }
}

fn run_sdk_build(args: SdkBuildArgs) -> Result<()> {
    let request_path = args.resolved_request().map(Path::to_path_buf);
    let (req, request_dir) = read_request(request_path.as_deref(), args.stdin)?;
    let (options, sdk, raw_spec) = req.into_parts();

    let mut spec = raw_spec.preprocess_unvalidated()?;
    let arch = match args.arch {
        Some(a) => Some(a),
        None => parse_arch_opt(options.arch.as_deref())?,
    };
    let compressor = match args.compressor {
        Some(c) => Some(c),
        None => parse_compressor_opt(options.compressor.as_deref())?,
    };
    let solid = if args.solid {
        Some(true)
    } else if args.no_solid {
        Some(false)
    } else {
        options.solid
    };
    let level = args.level.or(options.level);
    let dict_size = args.dict_size.or(options.dict_size);
    let effective_base_dir = args
        .base_dir
        .clone()
        .or(options.base_dir.clone())
        .or_else(|| spec.base_dir.clone())
        .or(request_dir);

    let reproducible = args.reproducible || options.reproducible;
    let warn_as_error = args.warnings_as_errors || options.warnings_as_errors;
    let env_epoch = resolve_source_date_epoch(None, &crate::ir::FrontendOptions::default());
    let effective_epoch = env_epoch.or(if reproducible { Some(0) } else { None });

    let ov = SpecCliOverrides {
        arch,
        compressor,
        solid,
        level,
        dict_size,
        effective_epoch,
        base_dir: effective_base_dir.clone(),
        out_file: None,
    };
    apply_spec_overrides(&mut spec, &ov);
    spec.validate()?;

    let unit = lower_spec_with_base_dir(&spec, effective_base_dir.as_deref())?;
    let out_override = args.out.as_deref().or(options.out.as_deref());
    let out_path = resolve_output_path(
        out_override,
        &unit.config.out_file,
        request_path.as_deref(),
        effective_base_dir.as_deref(),
        false,
        None,
    );

    let mut compile_opts = CompileOptions::new().with_out_path(out_path);
    if let Some(ref bd) = effective_base_dir {
        compile_opts = compile_opts.with_base_dir(bd);
    }
    if let Some(stub_path) = args.stub.as_deref().or(options.stub.as_deref()) {
        compile_opts = compile_opts.with_stub_path(stub_path);
    } else if let Some(stub_dir) =
        resolve_stub_dir(args.stub_dir.as_deref().or(options.stub_dir.as_deref()), None)
    {
        compile_opts = compile_opts.with_stub_dir(stub_dir);
    }

    let target_label = unit
        .config
        .target_arch
        .nsis_target_name(unit.config.unicode)
        .to_string();
    let codec_label = unit.config.compression.as_str().to_string();
    let solid = unit.config.solid;
    let frontend_label = sdk
        .as_ref()
        .map(|s| format!("sdk:{}", s.language))
        .unwrap_or_else(|| "sdk".to_string());

    let mut warnings = Vec::new();
    let report = compile_with_warning_gate(
        unit,
        &compile_opts,
        warn_as_error,
        "--warnings-as-errors",
        |msg| warnings.push(msg.to_string()),
    )?;

    print_build_json_with_protocol(
        Some(SDK_PROTOCOL_V1),
        &frontend_label,
        &target_label,
        &codec_label,
        solid,
        &report,
        warnings,
        Vec::new(),
    )
}

fn run_sdk_validate(args: SdkValidateArgs) -> Result<ExitCode> {
    let request_path = args.resolved_request().map(Path::to_path_buf);
    let (req, request_dir) = read_request(request_path.as_deref(), args.stdin)?;
    let (options, _sdk, raw_spec) = req.into_parts();

    let mut option_diags: Vec<SdkDiagnosticJson> = Vec::new();
    let arch = match parse_arch_opt(options.arch.as_deref()) {
        Ok(a) => a,
        Err(e) => {
            option_diags.push(SdkDiagnosticJson {
                path: "options.arch".to_string(),
                message: e.to_string(),
            });
            None
        }
    };
    let compressor = match parse_compressor_opt(options.compressor.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            option_diags.push(SdkDiagnosticJson {
                path: "options.compressor".to_string(),
                message: e.to_string(),
            });
            None
        }
    };

    match raw_spec.preprocess_unvalidated() {
        Ok(mut spec) => {
            let effective_base_dir = args
                .base_dir
                .clone()
                .or(options.base_dir.clone())
                .or_else(|| spec.base_dir.clone())
                .or(request_dir);
            let env_epoch = resolve_source_date_epoch(None, &crate::ir::FrontendOptions::default());
            let effective_epoch = env_epoch.or(if options.reproducible { Some(0) } else { None });
            let ov = SpecCliOverrides {
                arch,
                compressor,
                solid: options.solid,
                level: options.level,
                dict_size: options.dict_size,
                effective_epoch,
                base_dir: effective_base_dir,
                out_file: options.out.clone(),
            };
            apply_spec_overrides(&mut spec, &ov);

            let mut diags = option_diags;
            diags.extend(spec.validate_all().iter().map(SdkDiagnosticJson::from));
            let ok = diags.is_empty();
            let resp = SdkValidateResponse {
                ok,
                protocol: SDK_PROTOCOL_V1,
                diagnostics: diags,
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Err(SdkError::Spec(SpecError::Validation(diags))) => {
            let mut all_diags = option_diags;
            all_diags.extend(diags.iter().map(SdkDiagnosticJson::from));
            let resp = SdkValidateResponse {
                ok: false,
                protocol: SDK_PROTOCOL_V1,
                diagnostics: all_diags,
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(ExitCode::from(1))
        }
        Err(other) => {
            let mut all_diags = option_diags;
            let path = other.diagnostic_path().unwrap_or("spec").to_string();
            all_diags.push(SdkDiagnosticJson {
                path,
                message: other.to_string(),
            });
            let resp = json!({
                "ok": false,
                "protocol": SDK_PROTOCOL_V1,
                "error": other.to_string(),
                "diagnostics": all_diags,
            });
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(ExitCode::from(1))
        }
    }
}

fn run_sdk_dump_ir(args: SdkDumpIrArgs) -> Result<()> {
    let request_path = args.resolved_request().map(Path::to_path_buf);
    let (req, request_dir) = read_request(request_path.as_deref(), args.stdin)?;
    let (options, sdk, raw_spec) = req.into_parts();

    let mut spec = raw_spec.preprocess_unvalidated()?;
    let arch = parse_arch_opt(options.arch.as_deref())?;
    let compressor = parse_compressor_opt(options.compressor.as_deref())?;
    let effective_base_dir = args
        .base_dir
        .clone()
        .or(options.base_dir.clone())
        .or_else(|| spec.base_dir.clone())
        .or(request_dir);

    let env_epoch = resolve_source_date_epoch(None, &crate::ir::FrontendOptions::default());
    let effective_epoch = env_epoch.or(if options.reproducible { Some(0) } else { None });
    let ov = SpecCliOverrides {
        arch,
        compressor,
        solid: options.solid,
        level: options.level,
        dict_size: options.dict_size,
        effective_epoch,
        base_dir: effective_base_dir.clone(),
        out_file: options.out.clone(),
    };
    apply_spec_overrides(&mut spec, &ov);
    spec.validate()?;

    let unit = lower_spec_with_base_dir(&spec, effective_base_dir.as_deref())?;
    let frontend_label = sdk
        .as_ref()
        .map(|s| format!("sdk:{}", s.language))
        .unwrap_or_else(|| "sdk".to_string());

    let output_text = if args.disasm {
        format_build_unit_disasm(&frontend_label, &unit)
    } else {
        let payload = SdkDumpIrOutput {
            frontend: frontend_label,
            protocol: SDK_PROTOCOL_V1,
            target: unit
                .config
                .target_arch
                .nsis_target_name(unit.config.unicode)
                .to_string(),
            codec: unit.config.compression.as_str().to_string(),
            solid: unit.config.solid,
            out_file: unit.config.out_file.display().to_string(),
            install_asset_count: unit.install_assets.len(),
            uninstall_asset_count: unit.uninstall_assets.len(),
            install_manifest: unit.install_manifest,
            uninstall_manifest: unit.uninstall_manifest,
        };
        let mut s = serde_json::to_string_pretty(&payload)?;
        s.push('\n');
        s
    };

    write_output(args.out.as_deref(), &output_text, "SDK IR")
}

fn run_sdk_doctor(args: SdkDoctorArgs) -> Result<()> {
    let exe = env::current_exe()
        .map(|p| clean_path(&p).display().to_string())
        .unwrap_or_else(|_| "rsis".to_string());
    let stubs_dir = resolve_stub_dir(args.stub_dir.as_deref(), None);
    let mut available_stubs = Vec::new();
    if let Some(ref dir) = stubs_dir {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        available_stubs.push(name.to_string());
                    }
                }
            }
            available_stubs.sort();
        }
    }

    let resp = SdkDoctorResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION"),
        protocol: SDK_PROTOCOL_V1,
        supported_protocols: vec![SDK_PROTOCOL_V1],
        capabilities: SdkDoctorCapabilities {
            script_blocks: cfg!(feature = "ts"),
            inline_text: true,
            inline_base64: true,
            camel_case_ast: true,
            strict_eq: true,
            zstd: cfg!(feature = "codec-zstd"),
            lzma: cfg!(feature = "codec-lzma"),
        },
        executable: exe,
        stubs_dir: stubs_dir.map(|p| p.display().to_string()),
        available_stubs,
    };
    println!("{}", serde_json::to_string_pretty(&resp)?);
    Ok(())
}

fn run_sdk_schema(args: SchemaArgs) -> Result<()> {
    let req_val = sdk_request_json_schema()?;
    let mut out = serde_json::to_string_pretty(&req_val)?;
    out.push('\n');
    write_output(args.out.as_deref(), &out, "SDK JSON Schema")
}

fn write_output(out_path: Option<&Path>, content: &str, kind: &str) -> Result<()> {
    if let Some(path) = out_path {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    CliError::io(
                        format!("creating output directory '{}'", parent.display()),
                        err,
                    )
                })?;
            }
        }
        fs::write(path, content.as_bytes())
            .map_err(|err| CliError::io(format!("writing {kind} to '{}'", path.display()), err))?;
        eprintln!("Wrote {kind} to {}", path.display());
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(content.as_bytes())
            .map_err(|err| CliError::io(format!("writing {kind} to stdout"), err))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_request_schema_includes_wire_sugar_and_defs() {
        let schema = sdk_request_json_schema().expect("build SDK schema");
        let defs = schema["$defs"].as_object().expect("$defs object");
        assert!(defs.contains_key("SdkScriptBlock"));
        assert!(defs.contains_key("SdkStmtBlock"));
        assert!(defs.contains_key("SdkCallbackSlot"));
        assert!(defs.contains_key("SdkFunctionsField"));
        assert!(defs["FileEntrySpec"]["properties"]["inlineText"].is_object());
        assert!(defs["FileEntrySpec"]["properties"]["inlineBase64"].is_object());
        assert!(defs["SpecSection"]["properties"]["run"].is_object());
        assert!(defs["UninstallSpec"]["properties"]["run"].is_object());
        assert!(schema["properties"]["spec"]["properties"]["run"].is_object());
        assert_eq!(schema["properties"]["protocol"]["const"], SDK_PROTOCOL_V1);
    }
}
