//! Integration tests for the `rsis-sdk/v1` protocol, shared `$script` compiler,
//! `rsis sdk` CLI subcommands, and the upgraded Pure-Rust fluent + scripting DSL.

mod common;

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use common::stub_dir;
use rsis::compiler::{compile_spec_to_bytes, CompileOptions};
use rsis::sdk::{preprocess_sdk_spec, SdkRequest, SDK_PROTOCOL_V1};
use rsis::spec::{
    expr, CompressionCodecSpec, CustomControlKindSpec, ExecutionLevelSpec, Installer,
    LayoutAlignSpec, ScriptBuilder, TargetArchSpec, UiBackdropSpec, UiColorSchemeSpec,
    UiCornerPreferenceSpec, UninstallerPayloadMode, UpgradeFailurePolicySpec, UpgradeModeSpec,
};
use serde_json::{json, Value};
use tempfile::TempDir;

fn rsis_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rsis"))
}

fn run_rsis_stdin(args: &[&str], stdin_json: &str) -> (bool, String, String) {
    let mut child = Command::new(rsis_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rsis binary");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_json.as_bytes()).expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait for rsis");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn sdk_doctor_and_schema_subcommands() {
    let out = Command::new(rsis_bin())
        .args(["sdk", "doctor", "--stub-dir", &stub_dir().to_string_lossy()])
        .output()
        .expect("run rsis sdk doctor");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let doc: Value = serde_json::from_slice(&out.stdout).expect("doctor JSON");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["protocol"], SDK_PROTOCOL_V1);
    let stubs = doc["availableStubs"].as_array().expect("availableStubs array");
    assert!(
        stubs.iter().any(|v| v.as_str() == Some("zstd-x64.exe")),
        "expected zstd-x64.exe in {stubs:?}"
    );

    let schema_out = Command::new(rsis_bin())
        .args(["sdk", "schema"])
        .output()
        .expect("run rsis sdk schema");
    assert!(schema_out.status.success());
    let schema: Value = serde_json::from_slice(&schema_out.stdout).expect("schema JSON");
    assert!(
        schema["$schema"]
            .as_str()
            .is_some_and(|s| s.contains("2020-12")),
        "expected Draft 2020-12 schema"
    );
    assert!(schema["properties"]["protocol"].is_object());
    assert!(schema["properties"]["options"].is_object());
    assert!(schema["properties"]["spec"]["properties"]["name"].is_object());
    assert!(schema["$defs"].is_object());
}

#[test]
fn sdk_validate_reports_ok_and_structured_diagnostics() {
    let good = json!({
        "protocol": SDK_PROTOCOL_V1,
        "sdk": { "language": "test", "version": "0.1.0" },
        "spec": {
            "name": "ValidSdkApp",
            "version": "1.0.0",
            "files": [{ "inlineText": "hello", "dest": "$INSTDIR\\hello.txt" }],
            "autoUninstall": true
        }
    });
    let (ok, stdout, stderr) = run_rsis_stdin(&["sdk", "validate"], &good.to_string());
    assert!(ok, "stdout={stdout}\nstderr={stderr}");
    let resp: Value = serde_json::from_str(&stdout).expect("validate JSON");
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["protocol"], SDK_PROTOCOL_V1);
    assert_eq!(resp["diagnostics"].as_array().unwrap().len(), 0);

    let bad = json!({
        "protocol": SDK_PROTOCOL_V1,
        "spec": {
            "schemaVersion": 99,
            "name": "",
            "compression": { "codec": "lzma", "dictSizeMb": 999 }
        }
    });
    let (ok_bad, stdout_bad, _) = run_rsis_stdin(&["sdk", "validate"], &bad.to_string());
    assert!(!ok_bad, "invalid spec must exit non-zero");
    let resp_bad: Value = serde_json::from_str(&stdout_bad).expect("bad validate JSON");
    assert_eq!(resp_bad["ok"], false);
    let paths: Vec<&str> = resp_bad["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["path"].as_str())
        .collect();
    assert!(paths.contains(&"schemaVersion"), "paths: {paths:?}");
    assert!(paths.contains(&"name"), "paths: {paths:?}");
    assert!(paths.contains(&"compression.dictSizeMb"), "paths: {paths:?}");

    // Wrong protocol rejected with JSON error
    let wrong_proto = json!({
        "protocol": "rsis-sdk/v999",
        "spec": { "name": "BadProto" }
    });
    let (ok_p, stdout_p, _) = run_rsis_stdin(&["sdk", "build"], &wrong_proto.to_string());
    assert!(!ok_p);
    let resp_p: Value = serde_json::from_str(&stdout_p).expect("proto error JSON");
    assert_eq!(resp_p["ok"], false);
}

#[test]
fn preprocess_handles_script_modes_camelcase_ast_inline_text_and_layout_callbacks() {
    let raw = json!({
        "name": "PreprocessDemo",
        "version": "1.2.3",
        "variables": {
            "CHANNEL": "stable",
            "USER_NAME": ""
        },
        "files": [
            { "inlineText": "top-level text", "dest": "$INSTDIR\\top.txt" }
        ],
        "functions": {
            "greet": {
                "$script": "greet(ctx, who) { ctx.ui.detailPrint(`Hi ${who}`); }"
            },
            "logAst": [
                { "type": "detailPrint", "text": { "type": "str", "value": "from AST" } }
            ]
        },
        "callbacks": {
            "onInit": {
                "$script": "ctx.vars.CHANNEL = 'beta';",
                "bindings": { "UNUSED": 1 }
            }
        },
        "ui": {
            "colorScheme": "dark",
            "backdrop": "mica",
            "pages": [
                {
                    "caption": "Options",
                    "onShow": { "$script": "(ctx) => { ctx.ui.setHeader('Options', 'Live'); }" },
                    "layout": {
                        "type": "column",
                        "gap": 8,
                        "children": [
                            {
                                "id": "chk_opt",
                                "kind": "checkbox",
                                "text": "Enable option",
                                "bindVar": "USER_NAME",
                                "onChange": [
                                    { "type": "detailPrint", "text": { "type": "str", "value": "changed" } }
                                ]
                            },
                            {
                                "id": "btn_bg",
                                "kind": "button",
                                "text": "Run check",
                                "onClick": {
                                    "$script": "ctx.ui.runBackground((ctx) => { ctx.ui.detailPrint('bg'); }, (ctx) => { ctx.ui.detailPrint('done'); });"
                                }
                            },
                            {
                                "id": "hero",
                                "kind": "canvas",
                                "height": 64
                            }
                        ]
                    }
                },
                {
                    "onCreate": {
                        "$script": "ctx.nsDialogs.create(1018); ctx.nsDialogs.show();"
                    }
                },
                { "kind": "instFiles" }
            ]
        },
        "sections": [
            {
                "name": "Core",
                "files": [
                    { "inlineText": "section payload", "dest": "$INSTDIR\\core.txt" }
                ],
                "steps": [
                    {
                        "type": "if",
                        "cond": { "type": "bool", "value": true },
                        "thenBody": [
                            {
                                "type": "uiCanvas",
                                "target": { "type": "str", "value": "hero" },
                                "op": 1,
                                "args": [
                                    { "type": "int", "value": 0 },
                                    { "type": "int", "value": 0 },
                                    { "type": "int", "value": 100 },
                                    { "type": "str", "value": "42.5" },
                                    { "type": "int", "value": 2450411 },
                                    { "type": "int", "value": 6 },
                                    { "type": "str", "value": "0.9" }
                                ]
                            },
                            {
                                "type": "uiSetTheme",
                                "colorScheme": { "type": "str", "value": "dark" },
                                "backdrop": { "type": "str", "value": "mica" },
                                "corner": { "type": "str", "value": "round" },
                                "accentColor": { "type": "int", "value": -2 }
                            },
                            {
                                "type": "exec",
                                "command": { "type": "str", "value": "cmd.exe /C exit 0" },
                                "exitCodeVar": "CHANNEL"
                            }
                        ],
                        "elseBody": []
                    }
                ],
                "run": {
                    "$script": "ctx.ini.write(`${ctx.instDir}\\sdk.ini`, 'Sdk', 'Tag', TAG); ctx.call('greet', 'World');",
                    "bindings": { "TAG": "ok-binding" }
                }
            }
        ],
        "autoUninstall": true
    });

    let spec = preprocess_sdk_spec(raw).expect("preprocess SDK spec");
    assert_eq!(spec.files[0].inline_text.as_deref(), Some("top-level text"));
    assert_eq!(spec.files[0].effective_inline_bytes(), Some(b"top-level text".as_slice()));
    assert_eq!(spec.sections[0].files[0].inline_text.as_deref(), Some("section payload"));
    assert_eq!(
        spec.sections[0].files[0].effective_inline_bytes(),
        Some(b"section payload".as_slice())
    );

    // Screen kind shorthand inferred properly
    assert_eq!(spec.ui.pages[0].kind, rsis::spec::PageKindSpec::NativeCustom);
    assert_eq!(spec.ui.pages[1].kind, rsis::spec::PageKindSpec::Custom);
    assert!(spec.ui.pages[0].show_func.is_some());

    // Synthesized functions include greet, logAst, page show, ctrl change, ctrl click, and 2 runBackground callbacks
    let fn_names: Vec<&str> = spec.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(fn_names.contains(&"greet"));
    assert!(fn_names.contains(&"logAst"));
    assert!(spec.functions.len() >= 7, "functions: {fn_names:?}");

    // Ensure lowering works end-to-end
    let unit = rsis::spec::lower_spec_with_base_dir(&spec, None).expect("lower preprocessed spec");
    assert!(!unit.install_manifest.vm.functions.is_empty());
}

#[test]
fn sdk_build_and_dump_ir_produce_valid_executable_and_disasm() {
    let tmp = TempDir::new().unwrap();
    let out_exe = tmp.path().join("sdk-demo-setup.exe");

    let req = json!({
        "protocol": SDK_PROTOCOL_V1,
        "sdk": { "language": "multi-test", "version": "0.1.0" },
        "options": {
            "out": out_exe,
            "stubDir": stub_dir(),
            "arch": "x64",
            "reproducible": true
        },
        "spec": {
            "name": "SdkBuildDemo",
            "id": "dev.rsis.test.sdkbuild",
            "version": "1.0.0",
            "publisher": "RSIS Test",
            "pe": { "requestExecutionLevel": "user" },
            "autoUninstall": true,
            "sections": [
                {
                    "name": "Core",
                    "files": [
                        { "inlineText": "SDK Payload OK\n", "dest": "$INSTDIR\\payload.txt" }
                    ],
                    "run": {
                        "$script": "ctx.ini.write(`${ctx.instDir}\\config.ini`, 'App', 'Source', SRC);",
                        "bindings": { "SRC": "rsis-sdk/v1" }
                    }
                }
            ]
        }
    });

    // dump-ir JSON
    let (ok_ir, ir_out, ir_err) = run_rsis_stdin(&["sdk", "dump-ir"], &req.to_string());
    assert!(ok_ir, "stderr: {ir_err}");
    let ir_json: Value = serde_json::from_str(&ir_out).expect("dump-ir JSON");
    assert_eq!(ir_json["protocol"], SDK_PROTOCOL_V1);
    assert_eq!(ir_json["frontend"], "sdk:multi-test");

    // dump-ir --disasm
    let (ok_dis, dis_out, dis_err) =
        run_rsis_stdin(&["sdk", "dump-ir", "--disasm"], &req.to_string());
    assert!(ok_dis, "stderr: {dis_err}");
    assert!(dis_out.contains("[Install VmModule]"));

    // sdk build
    let (ok_b, b_out, b_err) = run_rsis_stdin(&["sdk", "build"], &req.to_string());
    assert!(ok_b, "stdout: {b_out}\nstderr: {b_err}");
    let rep: Value = serde_json::from_str(&b_out).expect("build JSON");
    assert_eq!(rep["ok"], true);
    assert_eq!(rep["frontend"], "sdk:multi-test");
    assert!(out_exe.is_file());

    // Inspect compiled .exe
    let insp = Command::new(rsis_bin())
        .args(["inspect", "--json", &out_exe.to_string_lossy()])
        .output()
        .expect("inspect exe");
    assert!(insp.status.success());
    let insp_json: Value = serde_json::from_slice(&insp.stdout).expect("inspect JSON");
    assert_eq!(insp_json["overlay"]["body_sha256_verified"], true);

    // Check `Installer::build_via_cli` from pure Rust too
    let out_exe2 = tmp.path().join("rust-via-cli.exe");
    let rust_inst = Installer::new("RustViaCli")
        .id("dev.rsis.test.rustviacli")
        .version("1.0.0")
        .pe_config(|p| p.execution_level(ExecutionLevelSpec::User))
        .file_text("hello from rust cli", "$INSTDIR\\rust.txt")
        .auto_uninstall(true);
    let sdk_req: SdkRequest = rust_inst.to_sdk_request().expect("to_sdk_request");
    assert_eq!(sdk_req.protocol, SDK_PROTOCOL_V1);
    let cli_rep = rust_inst
        .build_via_cli(Some(&rsis_bin()), Some(&out_exe2), Some(&stub_dir()))
        .expect("build_via_cli");
    assert_eq!(cli_rep["ok"], true);
    assert!(out_exe2.is_file());
}

#[test]
fn pure_rust_dsl_compiles_with_ui_screen_layout_canvas_and_script_builder() {
    let inst = Installer::new("PureRustDslDemo")
        .id("dev.rsis.test.purerustdsl")
        .version("2.0.0")
        .publisher("RSIS Labs")
        .arch(TargetArchSpec::X64)
        .compression(CompressionCodecSpec::Zstd, Some(4))
        .variable("MODE", "dev")
        .pe_config(|p| p.execution_level(ExecutionLevelSpec::User))
        .ui_config(|u| {
            u.mui2()
                .color_scheme(UiColorSchemeSpec::Dark)
                .backdrop(UiBackdropSpec::Mica)
                .corner_preference(UiCornerPreferenceSpec::Round)
                .accent_color(0x2563EB)
                .welcome("Welcome", "Pure Rust DSL test")
                .finish(|f| f.title("Done").text("All set!"))
        })
        .screen(|s| {
            s.caption("Custom")
                .header("Custom Screen", "Auto-layout + Canvas")
                .on_show(|ctx| {
                    ctx.canvas_clear("hero", 0x0F172A, 1.0);
                    ctx.canvas_fill_rect("hero", 8.0, 8.0, 120.0, 32.5, 0x2563EB, 6.0, 0.95);
                    ctx.canvas_draw_text(
                        "hero",
                        "RSIS",
                        16.0,
                        14.0,
                        100.0,
                        20.0,
                        0xFFFFFF,
                        14.0,
                        true,
                        "Segoe UI",
                        "left",
                    );
                    ctx.canvas_flush("hero");
                })
                .layout(|l| {
                    l.column(|c| {
                        c.gap(6)
                            .padding(10)
                            .align(LayoutAlignSpec::Stretch)
                            .card(|card| {
                                card.border_radius(6)
                                    .label("lbl", "Options")
                                    .control("chk", CustomControlKindSpec::Checkbox, |cb| {
                                        cb.text("Enable feature")
                                            .checked(true)
                                            .bind_var("MODE")
                                            .on_change(|ctx| {
                                                ctx.detail_print("toggled");
                                            })
                                    })
                                    .button("btn", "Ping", |ctx| {
                                        ctx.ui_run_background(
                                            |bg| {
                                                bg.detail_print("worker");
                                            },
                                            Some(|done: &mut ScriptBuilder| {
                                                done.detail_print("finished");
                                            }),
                                        );
                                    })
                            })
                            .canvas("hero", 48)
                    })
                })
        })
        .upgrade_config(|u| {
            u.mode(UpgradeModeSpec::Reinstall)
                .on_failure(UpgradeFailurePolicySpec::Prompt)
        })
        .arp_config(|a| a.display_name("PureRustDslDemo").no_modify(true))
        .section("Core", |s| {
            s.read_only()
                .file_text("hello", "$INSTDIR\\hello.txt")
                .run(|ctx| {
                    ctx.if_else(
                        expr::var("MODE").str_eq_ci("dev"),
                        |t| {
                            t.detail_print("dev mode");
                        },
                        |e| {
                            e.detail_print("other mode");
                        },
                    );
                    ctx.ini_write(
                        expr::template("$INSTDIR\\config.ini"),
                        "Rust",
                        "Mode",
                        expr::var("MODE"),
                    );
                })
        })
        .callbacks_on_init(|ctx| {
            ctx.assert(expr::is_admin().or(true), "always true");
        })
        .on_inst_success_fn(|ctx| {
            ctx.detail_print("success");
        })
        .auto_uninstall(true)
        .uninstaller_payload(UninstallerPayloadMode::Compact);

    let spec = inst.build().expect("valid pure-rust spec");
    assert!(spec.functions.len() >= 5, "expected synthesized screen/bg fns");

    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .write_output(false);
    let (exe_bytes, _) = compile_spec_to_bytes(&spec, &opts).expect("compile pure-rust spec");
    assert!(exe_bytes.len() > 10_000);

    // Ensure JSON spec files remain rejected by `rsis build` and `rsis init`
    let tmp = TempDir::new().unwrap();
    let bad_json = tmp.path().join("installer.json");
    fs::write(&bad_json, r#"{"name":"No"}"#).unwrap();
    let out_j = Command::new(rsis_bin())
        .args(["build", &bad_json.to_string_lossy()])
        .output()
        .expect("build json");
    assert!(!out_j.status.success());
    let out_i = Command::new(rsis_bin())
        .args(["init", "--template", "json"])
        .output()
        .expect("init json");
    assert!(!out_i.status.success());
}

#[cfg(windows)]
#[test]
fn wave_a_runtime_and_dx_regressions() {
    use std::os::windows::fs::MetadataExt;
    use std::time::Duration;
    use common::{run_installer_raw_args, run_uninstaller_silent};
    use rsis::spec::{lower_spec_with_base_dir, PageKindSpec, SpecPage};

    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;

    // 1. Explicit `ui.pages` without `instFiles` must emit a clear warning.
    let warn_spec = Installer::new("NoInstFilesApp")
        .version("1.0.0")
        .page(SpecPage::new(PageKindSpec::Welcome))
        .section("Core", |s| {
            s.file_text("hello", r"$INSTDIR\hello.txt")
        })
        .build()
        .expect("valid spec");
    let lowered = lower_spec_with_base_dir(&warn_spec, None).expect("lower spec");
    assert!(
        lowered.warnings.iter().any(|w| w.contains("instFiles")),
        "expected instFiles warning, got: {:?}",
        lowered.warnings
    );

    // 2. Full runtime E2E covering:
    //    - Extracted file with attributes: None is neither HIDDEN nor SYSTEM.
    //    - Auto-templated `$` paths + scoped `ctx.canvas(...)` compile cleanly.
    //    - `/D=<dir>   ` (trailing spaces) installs into `<dir>`.
    //    - Custom uninstall `delete_file(r"$INSTDIR\config.ini", false)` + declarative
    //      `ini` autoUninstall does NOT recreate a 0-byte config.ini.
    //    - `Stmt::RmDir { recursive: true }` deletes a non-empty directory tree cleanly.
    //    - `$INSTDIR` is completely removed on uninstall.
    let work = TempDir::new().expect("tempdir");
    let exe_path = work.path().join("wave-a-setup.exe");
    let install_dir = work.path().join("Install Root");

    let spec = Installer::new("WaveARegressionApp")
        .id("dev.rsis.test.wavea")
        .version("1.0.0")
        .publisher("RSIS Tests")
        .arch(TargetArchSpec::X64)
        .source_date_epoch(1_700_000_000)
        .compression(CompressionCodecSpec::Zstd, Some(3))
        .pe_config(|p| p.execution_level(ExecutionLevelSpec::User))
        .screen(|s| {
            s.caption("Options")
                .on_show(|ctx| {
                    ctx.canvas("hero", |c| {
                        c.clear(0x0F172A, 1.0)
                            .fill_rect(0.0, 0.0, 100.0, 24.0, 0x2563EB, 4.0, 1.0)
                            .flush();
                    });
                })
                .layout(|l| l.column(|c| c.canvas("hero", 24)))
        })
        .section("Core", |s| {
            s.file_text("hello wave a\n", r"$INSTDIR\app.txt")
                .ini_str(r"$INSTDIR\config.ini", "App", "Mode", "prod")
                .run(|ctx| {
                    ctx.create_dir(r"$INSTDIR\data\nested");
                    ctx.write_text_file(r"$INSTDIR\data\nested\marker.txt", "keep until uninstall\n");
                })
        })
        .auto_uninstall(true)
        .uninstaller_payload(UninstallerPayloadMode::Compact)
        .uninstall_config(|u| {
            u.delete_install_dir(true).run(|ctx| {
                ctx.delete_file(r"$INSTDIR\config.ini", false);
                ctx.rm_dir(r"$INSTDIR\data", true, false);
            })
        })
        .build()
        .expect("build WaveA spec");

    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&exe_path);
    let (exe_bytes, _) = compile_spec_to_bytes(&spec, &opts).expect("compile WaveA installer");
    fs::write(&exe_path, exe_bytes).expect("write WaveA installer");

    // Trailing spaces after /D= must be trimmed while preserving the internal space.
    let raw_args = format!("/S /D={}   ", install_dir.display());
    let (_, status) = run_installer_raw_args(&exe_path, &raw_args, Duration::from_secs(30));
    assert!(
        status.success(),
        "silent install with trailing-space /D= failed: {status}"
    );

    let app_txt = install_dir.join("app.txt");
    let config_ini = install_dir.join("config.ini");
    let marker = install_dir.join("data").join("nested").join("marker.txt");
    let uninst = install_dir.join("uninstall.exe");
    assert!(app_txt.is_file(), "app.txt missing at {}", app_txt.display());
    assert!(config_ini.is_file(), "config.ini missing");
    assert!(marker.is_file(), "nested marker missing");
    assert!(uninst.is_file(), "uninstall.exe missing");

    let attrs = fs::metadata(&app_txt).expect("app.txt metadata").file_attributes();
    assert_eq!(
        attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM),
        0,
        "app.txt must not have HIDDEN or SYSTEM attributes (got {attrs:#x})"
    );

    // Run a temp copy with `_?=` so execution is synchronous and `$INSTDIR\uninstall.exe` is unlocked.
    let uninst_runner = work.path().join("uninst_runner.exe");
    fs::copy(&uninst, &uninst_runner).expect("copy uninstaller to temp runner");
    let (_, uninst_status) =
        run_uninstaller_silent(&uninst_runner, &install_dir, Duration::from_secs(30));
    assert!(uninst_status.success(), "silent uninstall failed: {uninst_status}");
    assert!(!config_ini.exists(), "config.ini must not be recreated as 0-byte file");
    assert!(!install_dir.join("data").exists(), "recursive rm_dir must remove data/");
    assert!(!install_dir.exists(), "install_dir must be removed cleanly on uninstall");
}

#[test]
fn repro_wave2_sdk_warnings_protocol_and_script_code_uniquify() {
    // Medium #7 + Low #16: sdk build with -W must preserve warnings array and protocol on error.
    let tmp = TempDir::new().unwrap();
    let bad_spec_json = json!({
        "protocol": SDK_PROTOCOL_V1,
        "options": {
            "stubDir": stub_dir().to_string_lossy(),
            "out": tmp.path().join("out.exe").to_string_lossy(),
            "warningsAsErrors": true
        },
        "spec": {
            "name": "SdkWarnTest",
            "compression": { "codec": "zstd", "solid": true },
            "files": [{ "inlineText": "abc", "dest": "$INSTDIR\\a.txt" }],
            "ui": {
                "pages": [{ "kind": "welcome" }]
            }
        }
    });
    // Missing instFiles in explicit ui.pages triggers a backend lowering warning.
    let (ok, stdout, _stderr) = run_rsis_stdin(&["sdk", "build"], &bad_spec_json.to_string());
    assert!(!ok, "expected failure with warningsAsErrors: true, stdout={stdout}");
    let err_val: Value = serde_json::from_str(&stdout).expect("JSON error output");
    assert_eq!(err_val["ok"], false);
    assert_eq!(err_val["protocol"], SDK_PROTOCOL_V1);
    assert!(
        err_val["warnings"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "sdk build -W error JSON must contain warnings details: {err_val}"
    );

    // Low #16: malformed protocol JSON error includes "protocol".
    let (ok2, stdout2, _) = run_rsis_stdin(&["sdk", "validate"], "{not valid json");
    assert!(!ok2);
    let err_val2: Value = serde_json::from_str(&stdout2).expect("JSON error output");
    assert_eq!(err_val2["protocol"], SDK_PROTOCOL_V1);

    // Medium #9: ScriptBuilder::script_code called twice with inline callbacks must uniquify names.
    let mut b = ScriptBuilder::default();
    b.script_code(
        r#"
        const h = ctx.nsDialogs.createButton(0, 0, 10, 10, "A");
        ctx.nsDialogs.onClick(h, () => { const msg = "A"; });
        "#,
    )
    .expect("first script_code");
    b.script_code(
        r#"
        const h = ctx.nsDialogs.createButton(0, 0, 10, 10, "B");
        ctx.nsDialogs.onClick(h, () => { const msg = "B"; });
        "#,
    )
    .expect("second script_code");
    let (_stmts, synth) = b.finish();
    let mut names = std::collections::HashSet::new();
    for f in &synth {
        assert!(
            names.insert(f.name.clone()),
            "duplicate synthesized callback name '{}' across script_code calls",
            f.name
        );
    }

    // Low #16: invalid JS identifier in $script params rejected.
    let bad_param = json!({
        "name": "BadParamApp",
        "steps": { "$script": "ctx.ui.detailPrint('hi');", "params": ["123bad!"] }
    });
    assert!(
        preprocess_sdk_spec(bad_param).is_err(),
        "invalid JS identifier in $script params must be rejected"
    );

    // Low #16: callback $script declaring extra params rejected.
    let extra_cb_param = json!({
        "name": "ExtraCbParamApp",
        "callbacks": {
            "onInit": { "$script": "(ctx, extra) => { ctx.ui.detailPrint('hi'); }" }
        }
    });
    assert!(
        preprocess_sdk_spec(extra_cb_param).is_err(),
        "callback $script with extra params must be rejected"
    );
}

#[test]
fn review4_cli_004_cli_009_and_sdk_001_regressions() {
    // CLI-004: rsis sdk validate validates options.arch, options.compressor, and options.level
    let bad_opt_arch = json!({
        "protocol": SDK_PROTOCOL_V1,
        "options": { "arch": "sparc64" },
        "spec": { "name": "OptVal" }
    });
    let (ok, stdout, _) = run_rsis_stdin(&["sdk", "validate"], &bad_opt_arch.to_string());
    assert!(!ok, "CLI-004: bogus options.arch must fail sdk validate");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert!(
        v["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["path"] == "options.arch"),
        "CLI-004: expected diagnostic at options.arch, got {v}"
    );

    let bad_opt_level = json!({
        "protocol": SDK_PROTOCOL_V1,
        "options": { "compressor": "lzma", "level": 20 },
        "spec": { "name": "OptLvl" }
    });
    let (ok_l, stdout_l, _) = run_rsis_stdin(&["sdk", "validate"], &bad_opt_level.to_string());
    assert!(!ok_l, "CLI-004: lzma level 20 must fail sdk validate");
    let vl: Value = serde_json::from_str(&stdout_l).unwrap();
    assert_eq!(vl["ok"], false);

    // CLI-009: clap error on `rsis sdk build --bogus-flag` emits structured JSON envelope with protocol
    let bogus_out = Command::new(rsis_bin())
        .args(["sdk", "build", "--bogus-unknown-flag"])
        .output()
        .unwrap();
    assert_eq!(bogus_out.status.code(), Some(2));
    let bv: Value = serde_json::from_slice(&bogus_out.stdout)
        .expect("CLI-009: clap error under sdk must emit valid JSON");
    assert_eq!(bv["ok"], false);
    assert_eq!(bv["protocol"], SDK_PROTOCOL_V1);

    // CLI-009: sdk dump-ir honors options.out
    let dump_req = json!({
        "protocol": SDK_PROTOCOL_V1,
        "options": { "out": "custom-out.exe" },
        "spec": { "name": "DumpOutApp" }
    });
    let (ok_d, stdout_d, _) = run_rsis_stdin(&["sdk", "dump-ir"], &dump_req.to_string());
    assert!(ok_d, "dump-ir failed: {stdout_d}");
    let dv: Value = serde_json::from_str(&stdout_d).unwrap();
    assert_eq!(dv["out_file"], "custom-out.exe");

    // SDK-001: comment-prefixed $script function, reject params in steps, reject both inlineText+inlineBytes,
    // reject conflicting onCreate+preFunc, and avoid __sdk_synth_1 collision
    let comment_fn = json!({
        "name": "CommentFn",
        "functions": [
            {
                "name": "helper",
                "params": ["x"],
                "body": { "$script": "// leading comment\n/* block */ (ctx, x) => { ctx.ui.detailPrint(x); }" }
            }
        ],
        "steps": { "$script": "helper(ctx, 'hi');" }
    });
    assert!(
        preprocess_sdk_spec(comment_fn).is_ok(),
        "SDK-001: comment-prefixed (ctx, x) => $script must compile cleanly"
    );

    let step_params = json!({
        "name": "StepParams",
        "steps": { "$script": "ctx.ui.detailPrint('hi');", "params": ["extra"] }
    });
    assert!(
        preprocess_sdk_spec(step_params).is_err(),
        "SDK-001: non-empty params on steps $script must be rejected"
    );

    let both_inline = json!({
        "name": "BothInline",
        "files": [{ "dest": "$INSTDIR\\a.txt", "inlineText": "hi", "inlineBytes": [1, 2] }]
    });
    assert!(
        preprocess_sdk_spec(both_inline).is_err(),
        "SDK-001: specifying both inlineText and inlineBytes must be rejected"
    );

    let conflict_page = json!({
        "name": "ConflictPage",
        "ui": {
            "pages": [{
                "kind": "custom",
                "preFunc": "f1",
                "onCreate": "f2"
            }]
        }
    });
    assert!(
        preprocess_sdk_spec(conflict_page).is_err(),
        "SDK-001: conflicting preFunc + onCreate must be rejected"
    );
}

#[test]
fn pass3_proto01_through_proto06_regressions() {
    let tmp = TempDir::new().unwrap();

    // PROTO-01a: valid override fixes invalid pre-override spec across validate, dump-ir, and build.
    // Spec has lzma + level 15 (invalid for lzma, valid for zstd), overridden to zstd!
    let valid_override = json!({
        "protocol": SDK_PROTOCOL_V1,
        "options": {
            "compressor": "zstd",
            "out": tmp.path().join("proto01-ok.exe"),
            "stubDir": stub_dir()
        },
        "spec": {
            "name": "Proto01OverrideOk",
            "compression": { "codec": "lzma", "level": 15 },
            "files": [{ "inlineBase64": "UlNJUwABAgM=", "dest": "$INSTDIR\\stamp.bin" }]
        }
    });
    let (ok_v, out_v, err_v) = run_rsis_stdin(&["sdk", "validate"], &valid_override.to_string());
    assert!(ok_v, "PROTO-01 validate failed: stdout={out_v}\nstderr={err_v}");
    let (ok_ir, out_ir, err_ir) = run_rsis_stdin(&["sdk", "dump-ir"], &valid_override.to_string());
    assert!(ok_ir, "PROTO-01 dump-ir failed: stdout={out_ir}\nstderr={err_ir}");
    let (ok_b, out_b, err_b) = run_rsis_stdin(&["sdk", "build"], &valid_override.to_string());
    assert!(ok_b, "PROTO-01 build failed: stdout={out_b}\nstderr={err_b}");
    let rep_b: Value = serde_json::from_str(&out_b).expect("build JSON");
    assert_eq!(rep_b["protocol"], SDK_PROTOCOL_V1);

    // PROTO-01b: invalid override is REJECTED by validate, dump-ir, AND build!
    let invalid_override = json!({
        "protocol": SDK_PROTOCOL_V1,
        "options": {
            "compressor": "lzma",
            "level": 99,
            "out": tmp.path().join("proto01-bad.exe"),
            "stubDir": stub_dir()
        },
        "spec": {
            "name": "Proto01OverrideBad",
            "files": [{ "inlineText": "ok", "dest": "$INSTDIR\\ok.txt" }]
        }
    });
    let (ok_vb, _, _) = run_rsis_stdin(&["sdk", "validate"], &invalid_override.to_string());
    assert!(!ok_vb, "PROTO-01: invalid level override must fail validate");
    let (ok_irb, _, _) = run_rsis_stdin(&["sdk", "dump-ir"], &invalid_override.to_string());
    assert!(!ok_irb, "PROTO-01: invalid level override must fail dump-ir");
    let (ok_bb, out_bb, _) = run_rsis_stdin(&["sdk", "build"], &invalid_override.to_string());
    assert!(!ok_bb, "PROTO-01: invalid level override must fail build");
    let err_bb: Value = serde_json::from_str(&out_bb).expect("build error JSON");
    assert_eq!(err_bb["ok"], false);
    assert_eq!(err_bb["protocol"], SDK_PROTOCOL_V1);
    assert!(
        err_bb["diagnostics"].as_array().is_some_and(|d| !d.is_empty()),
        "PROTO-01: post-override build validation error must populate diagnostics: {err_bb}"
    );

    // PROTO-02: `rsis sdk schema` advertises all SDK wire sugar directly
    let schema_out = Command::new(rsis_bin())
        .args(["sdk", "schema"])
        .output()
        .expect("run sdk schema");
    assert!(schema_out.status.success());
    let schema: Value = serde_json::from_slice(&schema_out.stdout).expect("schema JSON");
    assert_eq!(schema["properties"]["protocol"]["const"], SDK_PROTOCOL_V1);
    assert!(schema["$defs"]["SdkScriptBlock"].is_object());
    assert!(schema["$defs"]["SdkCallbackSlot"].is_object());
    assert!(schema["$defs"]["SdkFunctionsField"].is_object());
    assert!(schema["$defs"]["FileEntrySpec"]["properties"]["inlineText"].is_object());
    assert!(schema["$defs"]["FileEntrySpec"]["properties"]["inlineBase64"].is_object());
    assert!(schema["$defs"]["SpecSection"]["properties"]["run"].is_object());
    assert!(schema["$defs"]["UninstallSpec"]["properties"]["run"].is_object());
    assert!(schema["properties"]["spec"]["properties"]["run"].is_object());
    // SpecPage.kind must be optional in SDK wire schema
    let page_req = schema["$defs"]["SpecPage"].get("required").and_then(Value::as_array);
    assert!(
        page_req.is_none_or(|a| !a.iter().any(|v| v.as_str() == Some("kind"))),
        "SpecPage.kind must be optional in SDK schema: {page_req:?}"
    );

    // PROTO-06: doctor advertises supportedProtocols & capabilities, and validate preserves
    // structured diagnostic paths on preprocessing/script errors.
    let doc_out = Command::new(rsis_bin())
        .args(["sdk", "doctor", "--stub-dir", &stub_dir().to_string_lossy()])
        .output()
        .expect("run sdk doctor");
    assert!(doc_out.status.success());
    let doc: Value = serde_json::from_slice(&doc_out.stdout).expect("doctor JSON");
    assert!(doc["supportedProtocols"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(SDK_PROTOCOL_V1))));
    assert_eq!(doc["capabilities"]["inlineText"], true);
    assert_eq!(doc["capabilities"]["inlineBase64"], true);
    assert_eq!(doc["capabilities"]["camelCaseAst"], true);
    assert_eq!(doc["capabilities"]["strictEq"], true);

    let bad_b64 = json!({
        "protocol": SDK_PROTOCOL_V1,
        "spec": {
            "name": "BadB64",
            "files": [{ "inlineBase64": "!!!not-base64!!!", "dest": "$INSTDIR\\a.bin" }]
        }
    });
    let (ok_b64, out_b64, _) = run_rsis_stdin(&["sdk", "validate"], &bad_b64.to_string());
    assert!(!ok_b64);
    let resp_b64: Value = serde_json::from_str(&out_b64).expect("bad b64 JSON");
    assert_eq!(resp_b64["diagnostics"][0]["path"], "files[0].inlineBase64");
}
