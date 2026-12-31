//! `rsis` CLI driver: modern `clap` toolchain subcommands (`build`, `cpack`, `dump-ir`, `inspect`,
//! `diff`, `build-stubs`, `init`, `types`, `schema`) plus optional thin `.nsi` flag translation
//! under `feature = "makensis-compat"`.

pub mod args;
pub mod build_cmd;
pub mod build_stubs;
#[cfg(feature = "makensis-compat")]
pub mod compat_nsi;
pub mod cpack_cmd;
pub mod diff;
pub mod error;
pub mod init_cmd;
pub mod inspect;
pub mod paths;
pub mod sdk_cmd;
pub mod update_cmd;

use std::env;
use std::process::ExitCode;

use clap::Parser;

use crate::cli::args::{Cli, Commands};

/// Identify the active top-level subcommand (ignoring leading global `-q`/`-v` flags).
fn active_subcommand_pair(raw_args: &[String]) -> (Option<&str>, Option<&str>) {
    let mut iter = raw_args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .filter(|a| !matches!(a.as_str(), "-q" | "--quiet" | "-v" | "--verbose"));
    let first = iter.next().map(String::as_str);
    let second = iter.next().map(String::as_str);
    (first, second)
}

fn subcommand_supports_werror(raw_args: &[String]) -> bool {
    match active_subcommand_pair(raw_args) {
        (Some("build" | "cpack" | "dump-ir"), _) => true,
        (Some("sdk"), Some("build")) => true,
        _ => false,
    }
}

fn subcommand_wants_json_clap_error(raw_args: &[String]) -> (bool, bool) {
    let (first, second) = active_subcommand_pair(raw_args);
    let is_sdk = first == Some("sdk") && second != Some("schema");
    let has_json_flag = raw_args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--json");
    let supports_json_flag = match (first, second) {
        (Some("build" | "cpack" | "inspect" | "diff"), _) => true,
        (Some("update"), Some("verify")) => true,
        _ => false,
    };
    (is_sdk || (supports_json_flag && has_json_flag), is_sdk)
}

/// Normalize `-Werror` to `--warnings-as-errors` (before `--`, and only on subcommands that accept
/// `--warnings-as-errors`) so GCC/Clang-style `-Werror` works alongside `-W` and
/// `--warnings-as-errors` without clashing with clap's short flag bundling or unrelated commands.
pub(crate) fn normalize_clap_args(raw_args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_args.len() + 1);
    out.push(
        env::args()
            .next()
            .unwrap_or_else(|| "rsis".to_string()),
    );
    let allow_werror = subcommand_supports_werror(raw_args);
    let mut after_double_dash = false;
    for arg in raw_args {
        if arg == "--" {
            after_double_dash = true;
            out.push(arg.clone());
        } else if allow_werror && !after_double_dash && arg == "-Werror" {
            out.push("--warnings-as-errors".to_string());
        } else {
            out.push(arg.clone());
        }
    }
    out
}

/// Entry point invoked by `src/main.rs`.
pub fn run() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();

    #[cfg(feature = "makensis-compat")]
    if compat_nsi::is_compat_nsi_invocation(&raw_args) {
        let code = compat_nsi::run_compat_nsi(&raw_args);
        return ExitCode::from(code.clamp(0, 255) as u8);
    }

    let cli = match Cli::try_parse_from(normalize_clap_args(&raw_args)) {
        Ok(cli) => cli,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return ExitCode::SUCCESS;
            }
            let (wants_json, is_sdk) = subcommand_wants_json_clap_error(&raw_args);
            if wants_json {
                let mut err_json = serde_json::json!({
                    "ok": false,
                    "error": err.to_string().trim(),
                });
                if is_sdk {
                    err_json["protocol"] =
                        serde_json::Value::String(crate::sdk::SDK_PROTOCOL_V1.to_string());
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&err_json)
                        .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"invalid arguments\"}".to_string())
                );
            } else {
                let _ = err.print();
            }
            return ExitCode::from(2);
        }
    };
    let json_errors = match &cli.command {
        Commands::Build(a) => a.json,
        Commands::Cpack(a) => a.json,
        Commands::Inspect(a) => a.json,
        Commands::Diff(a) => a.json,
        Commands::Sdk(s) => match s.action {
            crate::cli::args::SdkCommand::Schema(_) => false,
            crate::cli::args::SdkCommand::DumpIr(ref d) => !d.disasm,
            _ => true,
        },
        Commands::Update(u) => matches!(
            u.action,
            crate::cli::args::UpdateCommand::Verify(ref v) if v.json
        ),
        _ => false,
    };

    let sdk_protocol_error = matches!(&cli.command, Commands::Sdk(_));
    let result = match cli.command {
        Commands::Build(args) => build_cmd::run_build(args).map(|()| ExitCode::SUCCESS),
        Commands::Cpack(args) => cpack_cmd::run_cpack(args).map(|()| ExitCode::SUCCESS),
        Commands::DumpIr(args) => build_cmd::run_dump_ir(args).map(|()| ExitCode::SUCCESS),
        Commands::Inspect(args) => inspect::run_inspect(args).map(|()| ExitCode::SUCCESS),
        Commands::Diff(args) => diff::run_diff(args),
        Commands::BuildStubs(args) => {
            build_stubs::run_build_stubs(args).map(|()| ExitCode::SUCCESS)
        }
        Commands::Init(args) => init_cmd::run_init(args).map(|()| ExitCode::SUCCESS),
        Commands::Types(args) => init_cmd::run_types(args).map(|()| ExitCode::SUCCESS),
        Commands::Schema(args) => init_cmd::run_schema(args).map(|()| ExitCode::SUCCESS),
        Commands::Sdk(args) => sdk_cmd::run_sdk(args.action),
        Commands::Update(args) => update_cmd::run_update(args).map(|()| ExitCode::SUCCESS),
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            let formatted = error::format_cli_error(&err);
            if json_errors {
                let mut err_json = serde_json::json!({
                    "ok": false,
                    "error": formatted,
                });
                if sdk_protocol_error {
                    err_json["protocol"] =
                        serde_json::Value::String(crate::sdk::SDK_PROTOCOL_V1.to_string());
                }
                if let error::CliError::WarningsAsErrors { warnings, .. } = &err {
                    if !warnings.is_empty() {
                        err_json["warnings"] = serde_json::Value::Array(
                            warnings
                                .iter()
                                .map(|w| serde_json::Value::String(w.clone()))
                                .collect(),
                        );
                    }
                }
                let diags = match &err {
                    error::CliError::Spec(crate::spec::SpecError::Validation(d))
                    | error::CliError::Sdk(crate::sdk::SdkError::Spec(
                        crate::spec::SpecError::Validation(d),
                    )) => Some(d),
                    _ => None,
                };
                if let Some(diags) = diags {
                    let list: Vec<serde_json::Value> = diags
                        .iter()
                        .map(|d| serde_json::json!({ "path": d.path, "message": d.message }))
                        .collect();
                    err_json["diagnostics"] = serde_json::Value::Array(list);
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&err_json)
                        .unwrap_or_else(|_| format!("{{\"ok\":false,\"error\":{formatted:?}}}"))
                );
            } else {
                eprintln!("error: {formatted}");
            }
            ExitCode::from(err.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    use crate::cli::args::{
        ArchArg, Cli, Commands, CompressorArg, CpackArgs, DumpIrArgs, InitTemplateArg,
        InputFormatArg,
    };
    use crate::cli::build_cmd::{resolve_input_format, run_dump_ir, ResolvedInputFormat};
    use crate::cli::cpack_cmd::run_cpack;
    use crate::cli::diff::diff_bytes;
    use crate::cli::init_cmd::{plan_init_files, RSIS_SCHEMA_FILENAME};
    use crate::cli::inspect::{inspect_bytes_detailed, InspectOptions};
    use crate::compiler::{compile_spec_to_bytes, CompileOptions};
    use crate::pe::{
        serialize_rsrc_section, ResourceDirectory, IMAGE_DOS_SIGNATURE, IMAGE_FILE_MACHINE_AMD64,
        IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_NT_SIGNATURE, IMAGE_SCN_CNT_CODE,
        IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    };
    use crate::spec::{from_toml, CompressionCodecSpec, Installer, SpecError};
    use crate::ts::{parse_ts_str, RSIS_DTS_FILENAME};

    /// Build a minimal valid PE32+ executable with `.text` and an empty `.rsrc` section so
    /// `compile_spec_to_bytes`, `inspect`, and `diff` can be exercised end-to-end without
    /// touching `crates/rsis-stub/`.
    fn make_minimal_pe64_stub() -> Vec<u8> {
        let rsrc_va: u32 = 0x2000;
        let rsrc_raw = serialize_rsrc_section(&ResourceDirectory::default(), rsrc_va)
            .expect("serialize empty rsrc");
        let rsrc_raw_aligned = ((rsrc_raw.len() + 0x1FF) & !0x1FF).max(0x200);

        let pe_off: usize = 0x80;
        let file_hdr_size = 20;
        let opt_hdr_size = 240; // PE32+ standard + 16 data directories
        let sec_hdr_size = 40 * 2;
        let headers_end = pe_off + 4 + file_hdr_size + opt_hdr_size + sec_hdr_size;
        let size_of_headers: u32 = ((headers_end + 0x1FF) & !0x1FF) as u32; // 0x400

        let text_raw_off = size_of_headers;
        let text_raw_size: u32 = 0x200;
        let rsrc_raw_off = text_raw_off + text_raw_size;
        let total_size = (rsrc_raw_off as usize) + rsrc_raw_aligned;
        let rsrc_vsize = (rsrc_raw.len() as u32).max(16);
        let size_of_image = rsrc_va + ((rsrc_vsize + 0xFFF) & !0xFFF);

        let mut buf = vec![0u8; total_size];
        // DOS header
        buf[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
        buf[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());

        // PE signature
        buf[pe_off..pe_off + 4].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());

        // COFF FileHeader
        let fh = pe_off + 4;
        buf[fh..fh + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        buf[fh + 2..fh + 4].copy_from_slice(&2u16.to_le_bytes()); // NumberOfSections
        buf[fh + 16..fh + 18].copy_from_slice(&(opt_hdr_size as u16).to_le_bytes());
        buf[fh + 18..fh + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        // OptionalHeader64
        let oh = fh + file_hdr_size;
        buf[oh..oh + 2].copy_from_slice(&IMAGE_NT_OPTIONAL_HDR64_MAGIC.to_le_bytes());
        buf[oh + 16..oh + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        buf[oh + 24..oh + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes()); // ImageBase
        buf[oh + 32..oh + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        buf[oh + 36..oh + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        buf[oh + 48..oh + 50].copy_from_slice(&6u16.to_le_bytes()); // MajorSubsystemVersion
        buf[oh + 56..oh + 60].copy_from_slice(&size_of_image.to_le_bytes()); // SizeOfImage
        buf[oh + 60..oh + 64].copy_from_slice(&size_of_headers.to_le_bytes()); // SizeOfHeaders
        buf[oh + 68..oh + 70].copy_from_slice(&2u16.to_le_bytes()); // IMAGE_SUBSYSTEM_WINDOWS_GUI
        buf[oh + 108..oh + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // DataDirectory[2] = Resource Directory
        let dd_rsrc = oh + 112 + 2 * 8;
        buf[dd_rsrc..dd_rsrc + 4].copy_from_slice(&rsrc_va.to_le_bytes());
        buf[dd_rsrc + 4..dd_rsrc + 8].copy_from_slice(&(rsrc_raw.len() as u32).to_le_bytes());

        // Section 0: .text
        let s0 = oh + opt_hdr_size;
        buf[s0..s0 + 5].copy_from_slice(b".text");
        buf[s0 + 8..s0 + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
        buf[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        buf[s0 + 16..s0 + 20].copy_from_slice(&text_raw_size.to_le_bytes());
        buf[s0 + 20..s0 + 24].copy_from_slice(&text_raw_off.to_le_bytes());
        buf[s0 + 36..s0 + 40].copy_from_slice(
            &(IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ).to_le_bytes(),
        );

        // Section 1: .rsrc
        let s1 = s0 + 40;
        buf[s1..s1 + 5].copy_from_slice(b".rsrc");
        buf[s1 + 8..s1 + 12].copy_from_slice(&rsrc_vsize.to_le_bytes());
        buf[s1 + 12..s1 + 16].copy_from_slice(&rsrc_va.to_le_bytes());
        buf[s1 + 16..s1 + 20].copy_from_slice(&(rsrc_raw_aligned as u32).to_le_bytes());
        buf[s1 + 20..s1 + 24].copy_from_slice(&rsrc_raw_off.to_le_bytes());
        buf[s1 + 36..s1 + 40].copy_from_slice(
            &(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ).to_le_bytes(),
        );

        // Copy .rsrc payload
        let rsrc_off = rsrc_raw_off as usize;
        buf[rsrc_off..rsrc_off + rsrc_raw.len()].copy_from_slice(&rsrc_raw);
        buf
    }

    #[test]
    fn clap_parses_cmake_and_modern_flags_and_rejects_json_specs() {
        // Matches RsisConfig.cmake invocation
        let cli = Cli::try_parse_from([
            "rsis",
            "build",
            "installer.toml",
            "--out",
            "out/setup.exe",
            "--base-dir",
            "project",
            "--stub-dir",
            "target/stubs",
            "--arch",
            "x64",
            "--compressor",
            "zstd",
            "--solid",
            "--level",
            "6",
            "--dict-size",
            "16",
            "-D",
            "VER=1.0",
            "-I",
            "inc",
            "--json",
            "-W",
        ])
        .expect("parse build args");
        match cli.command {
            Commands::Build(b) => {
                assert_eq!(b.input, Some(PathBuf::from("installer.toml")));
                assert_eq!(b.out, Some(PathBuf::from("out/setup.exe")));
                assert_eq!(b.base_dir, Some(PathBuf::from("project")));
                assert_eq!(b.stub_dir, Some(PathBuf::from("target/stubs")));
                assert_eq!(b.arch, Some(ArchArg::X64));
                assert_eq!(b.compressor, Some(CompressorArg::Zstd));
                assert!(b.solid);
                assert!(!b.no_solid);
                assert_eq!(b.level, Some(6));
                assert_eq!(b.dict_size, Some(16));
                assert_eq!(b.defines, vec!["VER=1.0"]);
                assert_eq!(b.include_dirs, vec![PathBuf::from("inc")]);
                assert!(b.json);
                assert!(b.warnings_as_errors);
            }
            _ => panic!("expected Build"),
        }

        // Matches RsisCPack.cmake invocation
        let cpack_cli = Cli::try_parse_from([
            "rsis",
            "cpack",
            "package.json",
            "--staging-dir",
            "stage",
            "--merge",
            "overlay.toml",
            "--arch",
            "x64",
            "--stub-dir",
            "stubs",
            "--out",
            "pkg.exe",
        ])
        .expect("parse cpack args");
        assert!(matches!(cpack_cli.command, Commands::Cpack(_)));

        // Reject `--format json` and `--template json` at CLI level
        assert!(
            Cli::try_parse_from(["rsis", "build", "--stdin", "--format", "json"]).is_err(),
            "--format json must be rejected"
        );
        assert!(
            Cli::try_parse_from(["rsis", "init", "--template", "json"]).is_err(),
            "--template json must be rejected"
        );

        // Reject `.json` file paths cleanly in resolve_input_format
        let err = resolve_input_format(Some(Path::new("installer.json")), false, InputFormatArg::Auto)
            .expect_err(".json spec file must be rejected");
        assert!(matches!(
            err,
            error::CliError::Spec(SpecError::UnsupportedFormat { ref format, .. }) if format == "json"
        ));

        assert_eq!(
            resolve_input_format(Some(Path::new("app.toml")), false, InputFormatArg::Auto).unwrap(),
            ResolvedInputFormat::Toml
        );
        assert_eq!(
            resolve_input_format(Some(Path::new("app.ts")), false, InputFormatArg::Auto).unwrap(),
            ResolvedInputFormat::Ts
        );
        assert_eq!(
            resolve_input_format(Some(Path::new("app.mjs")), false, InputFormatArg::Auto).unwrap(),
            ResolvedInputFormat::Ts
        );
        assert_eq!(
            resolve_input_format(Some(Path::new("app.nsi")), false, InputFormatArg::Auto).unwrap(),
            ResolvedInputFormat::Nsi
        );

        // `-Werror` normalization
        let norm = normalize_clap_args(&[
            "build".into(),
            "a.toml".into(),
            "-Werror".into(),
        ]);
        assert!(norm.contains(&"--warnings-as-errors".to_string()));
    }

    #[test]
    fn init_templates_are_valid_and_include_schema_and_nolib_ts() {
        // TOML template: has `#:schema ./rsis.schema.json`, parses via `from_toml`, includes valid schema JSON
        let toml_files = plan_init_files(InitTemplateArg::Toml, "Demo App").expect("plan toml");
        assert_eq!(toml_files.len(), 2);
        let toml_doc = &toml_files[0];
        assert_eq!(toml_doc.relative_path, "installer.toml");
        assert!(toml_doc.content.starts_with("#:schema ./rsis.schema.json"));
        let parsed_toml = from_toml(&toml_doc.content).expect("init TOML parses");
        parsed_toml.validate().expect("init TOML validates");
        assert_eq!(toml_files[1].relative_path, RSIS_SCHEMA_FILENAME);
        let schema_val: serde_json::Value =
            serde_json::from_str(&toml_files[1].content).expect("valid schema JSON");
        assert!(schema_val["$schema"].as_str().unwrap().contains("2020-12"));

        // TS template: generates installer.ts, rsis.d.ts, and `"noLib": true` tsconfig.json
        let ts_files = plan_init_files(InitTemplateArg::Ts, "Demo App").expect("plan ts");
        assert_eq!(ts_files.len(), 3);
        assert_eq!(ts_files[0].relative_path, "installer.ts");
        assert_eq!(ts_files[1].relative_path, RSIS_DTS_FILENAME);
        assert_eq!(ts_files[2].relative_path, "tsconfig.json");
        let parsed_ts = parse_ts_str(&ts_files[0].content, "installer.ts", None)
            .expect("init TS parses");
        parsed_ts.validate().expect("init TS validates");
        let tsconfig: serde_json::Value =
            serde_json::from_str(&ts_files[2].content).expect("valid tsconfig");
        assert_eq!(tsconfig["compilerOptions"]["noLib"], serde_json::Value::Bool(true));

        // NSI template compiles cleanly via NsiFrontend
        let nsi_files = plan_init_files(InitTemplateArg::Nsi, "Demo App").expect("plan nsi");
        let res = crate::nsi::NsiFrontend::new()
            .no_config(true)
            .compile_str_detailed(
                &nsi_files[0].content,
                "installer.nsi",
                &crate::ir::FrontendOptions::default(),
            )
            .expect("init NSI compiles");
        res.ir.validate().expect("init NSI IR validates");

        // Rust & CMake templates
        let rust_files = plan_init_files(InitTemplateArg::Rust, "Demo App").expect("plan rust");
        assert!(rust_files[0].content.contains("Installer::new"));
        let cmake_files = plan_init_files(InitTemplateArg::Cmake, "Demo App").expect("plan cmake");
        assert_eq!(cmake_files.len(), 3);
        assert!(cmake_files[0].content.contains("rsis_add_installer"));

        // Blood template
        let blood_files = plan_init_files(InitTemplateArg::Blood, "Demo App").expect("plan blood");
        assert_eq!(blood_files.len(), 2);
        assert_eq!(blood_files[0].relative_path, "package.blood");
        assert!(blood_files[0].content.contains(r#"path: "sdk/blood""#));
        assert_eq!(blood_files[1].relative_path, "main.blood");
        assert!(blood_files[1].content.contains(r#"rsis.installer("Demo App")"#));
    }

    #[test]
    fn cpack_emit_spec_writes_roundtrippable_toml_and_dump_ir_handles_all_frontends() {
        let tmp = std::env::temp_dir().join(format!("rsis_cli_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let stage = tmp.join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("hello.txt"), b"hello cpack").unwrap();

        let cpack_json_path = tmp.join("cpack.json");
        std::fs::write(
            &cpack_json_path,
            r#"{
                "formatVersionMajor": 1,
                "formatVersionMinor": 0,
                "packageName": "CPackCliApp",
                "packageVersion": "1.2.3",
                "packageVendor": "Acme"
            }"#,
        )
        .unwrap();

        let emitted_toml = tmp.join("emitted.toml");
        run_cpack(CpackArgs {
            input: cpack_json_path,
            staging_dir: Some(stage),
            merge: None,
            out: None,
            emit_spec: Some(emitted_toml.clone()),
            arch: Some(ArchArg::X64),
            compressor: Some(CompressorArg::Zstd),
            solid: false,
            no_solid: false,
            level: Some(3),
            dict_size: None,
            stub: None,
            stub_dir: None,
            reproducible: true,
            json: false,
            warnings_as_errors: false,
        })
        .expect("cpack --emit-spec succeeds");

        let toml_text = std::fs::read_to_string(&emitted_toml).unwrap();
        assert!(toml_text.starts_with("#:schema ./rsis.schema.json"));
        let reparsed = from_toml(&toml_text).expect("emitted TOML reparses cleanly");
        assert_eq!(reparsed.name, "CPackCliApp");

        // Dump-IR on TOML (JSON) and TS (--disasm)
        let ir_json_out = tmp.join("ir.json");
        run_dump_ir(DumpIrArgs {
            input: Some(emitted_toml),
            stdin: false,
            format: InputFormatArg::Auto,
            base_dir: None,
            out: Some(ir_json_out.clone()),
            disasm: false,
            arch: None,
            defines: Vec::new(),
            include_dirs: Vec::new(),
            nsis_dir: None,
            no_config: true,
            no_cd: false,
            reproducible: true,
            warnings_as_errors: false,
            allow_host_env: false,
        })
        .expect("dump-ir on TOML succeeds");
        let ir_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&ir_json_out).unwrap())
                .expect("valid dump-ir JSON");
        assert_eq!(ir_json["frontend"], "toml");
        assert!(ir_json["install_manifest"]["vm"]["functions"].is_array());

        let ts_path = tmp.join("app.ts");
        std::fs::write(
            &ts_path,
            r#"export default defineInstaller({
                name: "TsDump",
                files: [{ inlineText: "abc", dest: "$INSTDIR\\a.txt" }],
            });"#,
        )
        .unwrap();
        let disasm_out = tmp.join("ir.disasm");
        run_dump_ir(DumpIrArgs {
            input: Some(ts_path),
            stdin: false,
            format: InputFormatArg::Auto,
            base_dir: None,
            out: Some(disasm_out.clone()),
            disasm: true,
            arch: None,
            defines: Vec::new(),
            include_dirs: Vec::new(),
            nsis_dir: None,
            no_config: true,
            no_cd: false,
            reproducible: false,
            warnings_as_errors: false,
            allow_host_env: false,
        })
        .expect("dump-ir --disasm on TS succeeds");
        let disasm_text = std::fs::read_to_string(&disasm_out).unwrap();
        assert!(disasm_text.contains("[Install VmModule]"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inspect_and_diff_verify_sha256_assets_disasm_breakdown_and_tamper_detection() {
        let stub = make_minimal_pe64_stub();

        let spec_a = Installer::new("InspectApp")
            .version("1.0.0")
            .compression(CompressionCodecSpec::Zstd, Some(3))
            .file_bytes(b"duplicate-content-1234567890".to_vec(), "$INSTDIR\\a.txt")
            .file_bytes(b"duplicate-content-1234567890".to_vec(), "$INSTDIR\\b.txt")
            .auto_uninstall(true)
            .build()
            .expect("valid spec A");

        let opts = CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false);
        let (exe_a, rep_a) = compile_spec_to_bytes(&spec_a, &opts).expect("compile exe A");

        let inspected = inspect_bytes_detailed(
            "a.exe",
            &exe_a,
            InspectOptions {
                ignore_integrity: false,
                disasm: true,
                breakdown: true,
            },
        )
        .expect("inspect exe A");
        assert!(inspected.overlay.header_sha256_verified);
        assert!(inspected.overlay.body_sha256_verified);
        assert_eq!(inspected.overlay.codec, "zstd");
        assert_eq!(inspected.overlay.body_sha256, inspect::hex_32(&rep_a.body_sha256));
        assert!(inspected.disassembly.as_deref().unwrap().contains("VmModule:"));
        let bd = inspected.breakdown.as_ref().expect("breakdown present");
        assert!(bd.deduplicated_asset_count >= 1);
        assert!(bd.dedup_saved_uncompressed_bytes >= 28);

        // Tamper one byte inside the overlay body -> strict inspect fails; ignore_integrity reports false
        let mut tampered = exe_a.clone();
        let body_idx = (inspected.overlay.body_offset as usize) + 1;
        tampered[body_idx] ^= 0xFF;
        assert!(
            inspect_bytes_detailed("tampered.exe", &tampered, InspectOptions::default()).is_err(),
            "tampered body must fail SHA-256 verification"
        );
        let tampered_rep = inspect_bytes_detailed(
            "tampered.exe",
            &tampered,
            InspectOptions {
                ignore_integrity: true,
                disasm: false,
                breakdown: false,
            },
        );
        // Flipping a byte inside compressed manifest may fail decompression OR report body_sha256_verified == false;
        // also test flipping a byte in the asset datablock where manifest stays intact:
        let _ = tampered_rep;
        let mut tampered_db = exe_a.clone();
        let db_idx = (inspected.overlay.body_offset
            + u64::from(inspected.overlay.metadata_len)
            + inspected.overlay.manifest_stored_len) as usize;
        if db_idx + 16 < tampered_db.len() {
            tampered_db[db_idx + 16] ^= 0x01;
            assert!(inspect_bytes_detailed(
                "tampered_db.exe",
                &tampered_db,
                InspectOptions::default()
            )
            .is_err());
            let rep_ignored = inspect_bytes_detailed(
                "tampered_db.exe",
                &tampered_db,
                InspectOptions {
                    ignore_integrity: true,
                    disasm: false,
                    breakdown: false,
                },
            )
            .expect("inspect with --ignore-integrity succeeds");
            assert!(!rep_ignored.overlay.body_sha256_verified);
        }

        // Diff identical installers -> equivalent
        let eq_diff = diff_bytes("a1.exe", &exe_a, "a2.exe", &exe_a, false).expect("diff identical");
        assert!(eq_diff.equivalent);
        assert_eq!(eq_diff.diff_count, 0);

        // Diff modified installer -> reports differences
        let spec_b = Installer::new("InspectApp")
            .version("2.0.0")
            .compression(CompressionCodecSpec::Lzma, Some(5))
            .file_bytes(b"different-content".to_vec(), "$INSTDIR\\a.txt")
            .auto_uninstall(true)
            .build()
            .expect("valid spec A");
        let (exe_b, _) = compile_spec_to_bytes(&spec_b, &opts).expect("compile exe B");
        let diff_ab = diff_bytes("a.exe", &exe_a, "b.exe", &exe_b, false).expect("diff A vs B");
        assert!(!diff_ab.equivalent);
        assert!(diff_ab.category_counts.contains_key("overlay"));
        assert!(diff_ab.category_counts.contains_key("assets"));
    }
}

