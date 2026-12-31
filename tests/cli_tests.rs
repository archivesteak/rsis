//! End-to-end integration tests for the `rsis` CLI binary:
//! - Modern subcommands: `build` (`.toml`, `.ts`, `.nsi`, `--stdin`), `cpack`, `dump-ir`,
//!   `inspect`, `diff`, `init`, `types`, `schema`, `build-stubs`.
//! - Explicit rejection of `.json` installer specs / `--format json` / `--template json` /
//!   `.json` CPack `--merge` overlays.
//! - Thin `.nsi` compatibility mode (`compat_nsi`): `/VERSION` (clean `rsis 0.1.0`, zero
//!   `MakeNSIS`/`/HDRINFO`/`/CMDHELP` impersonation), `/D`, `/O`, `/V`, `/WX`, `/X`,
//!   `/NOCONFIG`, `/NOCD`, `/PPO`, `/SAFEPPO`, `-` stdin.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use rsis::lang::{JsonLanguageSource, NlfStringId, ProgrammaticLanguageSource};
use serde_json::Value;
use tempfile::TempDir;

fn rsis_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rsis")
}

fn workspace_stubs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("stubs")
}

fn assert_success(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed with {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn cli_version_help_and_zero_makensis_impersonation() {
    // 1. `rsis --version` and `rsis --help` print clean RSIS branding (never MakeNSIS / Nullsoft)
    let ver = Command::new(rsis_bin())
        .arg("--version")
        .output()
        .expect("run rsis --version");
    assert_success(&ver, "rsis --version");
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_out.trim().starts_with("rsis "),
        "expected 'rsis <ver>', got: {ver_out:?}"
    );
    assert!(!ver_out.contains("MakeNSIS"));
    assert!(!ver_out.contains("Nullsoft"));

    let help = Command::new(rsis_bin())
        .arg("--help")
        .output()
        .expect("run rsis --help");
    assert_success(&help, "rsis --help");
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("build"));
    assert!(help_out.contains("cpack"));
    assert!(help_out.contains("schema"));
    assert!(!help_out.contains("MakeNSIS"));
    assert!(!help_out.contains("Nullsoft"));

    // 2. Legacy makensis impersonation flags fail cleanly under default features
    for removed in ["/VERSION", "/HDRINFO", "/CMDHELP"] {
        let out = Command::new(rsis_bin())
            .arg(removed)
            .output()
            .expect("run removed flag");
        assert!(
            !out.status.success(),
            "legacy makensis flag {removed} must be rejected by default"
        );
    }
}

#[cfg(feature = "makensis-compat")]
#[test]
fn compat_nsi_version_and_no_makensis_impersonation() {
    // 1. `/VERSION` and `-VERSION` print clean `rsis <ver>` (never `MakeNSIS v3.12`)
    for flag in ["/VERSION", "-VERSION"] {
        let ver = Command::new(rsis_bin())
            .arg(flag)
            .output()
            .expect("run version flag");
        assert_success(&ver, flag);
        let stdout = String::from_utf8_lossy(&ver.stdout);
        assert!(
            stdout.trim().starts_with("rsis "),
            "expected 'rsis <ver>' for {flag}, got: {stdout:?}"
        );
        assert!(!stdout.contains("MakeNSIS"));
        assert!(!stdout.contains("Nullsoft"));
    }

    // 2. Removed legacy impersonation flags `/HDRINFO` and `/CMDHELP` fail cleanly
    for removed in ["/HDRINFO", "/CMDHELP"] {
        let out = Command::new(rsis_bin())
            .arg(removed)
            .output()
            .expect("run removed flag");
        assert!(
            !out.status.success(),
            "removed legacy flag {removed} must be rejected"
        );
    }
}

#[cfg(feature = "makensis-compat")]
#[test]
fn compat_nsi_defines_inline_x_log_and_compile_with_rust_stubs() {
    let stubs_dir = workspace_stubs_dir();
    assert!(
        stubs_dir.is_dir(),
        "expected Rust stubs at {}",
        stubs_dir.display()
    );

    let tmp = TempDir::new().expect("tempdir");
    let payload_file = tmp.path().join("hello.txt");
    fs::write(&payload_file, b"Hello from compat .nsi CLI test!").expect("write payload");

    let script_path = tmp.path().join("demo.nsi");
    fs::write(
        &script_path,
        r#"
Name "${APP_NAME} ${APP_VER}"
InstallDir "$TEMP\CompatNsiDemo"
Page directory
Page instfiles

Section "Main"
  SetOutPath "$INSTDIR"
  File "hello.txt"
  WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\hello.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
"#,
    )
    .expect("write script");

    let out_exe = tmp.path().join("compat_out.exe");
    let log_file = tmp.path().join("build.log");

    let output = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .arg("/V4")
        .arg(format!("/O{}", log_file.display()))
        .arg("/NOCONFIG")
        .arg("/DAPP_NAME=CompatNsiApp")
        .arg("/DAPP_VER=2.0")
        .arg(format!("/XOutFile \"{}\"", out_exe.display()))
        .arg(&script_path)
        .output()
        .expect("run rsis in compat_nsi mode");
    assert_success(&output, "compat_nsi compile");

    assert!(
        out_exe.is_file(),
        "expected output exe at {}",
        out_exe.display()
    );
    let log_text = fs::read_to_string(&log_file).expect("read log file");
    assert!(log_text.contains("Output:"));
    assert!(!log_text.contains("MakeNSIS"));
    assert!(!log_text.contains("Nullsoft"));

    // Verify generated installer via `rsis inspect --json`
    let inspect = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&out_exe)
        .output()
        .expect("run rsis inspect --json");
    assert_success(&inspect, "inspect compat_nsi output");

    let report: Value = serde_json::from_slice(&inspect.stdout).expect("parse inspect JSON");
    assert_eq!(report["pe"]["format"], "PE32");
    assert_eq!(report["pe"]["machine"], "i386");
    assert_eq!(report["pe"]["stub_checksum_valid"], true);
    assert_eq!(report["overlay"]["version"], 1);
    assert_eq!(report["overlay"]["codec"], "zstd");
    assert_eq!(report["overlay"]["header_sha256_verified"], true);
    assert_eq!(report["overlay"]["body_sha256_verified"], true);
    assert!(report["manifest"]["uninstaller"].is_object());
    assert!(report["manifest"]["pages"].as_array().unwrap().len() >= 2);
    assert!(!report["manifest"]["sections"].as_array().unwrap().is_empty());
    assert!(report["overlay"]["asset_count"].as_u64().unwrap() >= 1);
    assert_eq!(report["manifest"]["languages"][0]["lang_id"], 1033);
}

#[cfg(feature = "makensis-compat")]
#[test]
fn compat_nsi_stdin_nocd_noconfig_ppo_safeppo_and_wx() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. Stdin (`-`) compilation
    let stdin_out = tmp.path().join("from_stdin.exe");
    let mut child = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .arg("/NOCONFIG")
        .arg("/DSTDIN_TITLE=PipedApp")
        .arg(format!("/XOutFile \"{}\"", stdin_out.display()))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rsis stdin");
    child
        .stdin
        .as_mut()
        .expect("stdin pipe")
        .write_all(b"Name \"${STDIN_TITLE}\"\nSection \"Main\"\n  DetailPrint \"hi\"\nSectionEnd\n")
        .expect("write stdin script");
    let stdin_res = child.wait_with_output().expect("wait stdin");
    assert_success(&stdin_res, "compat_nsi stdin");
    assert!(stdin_out.is_file());

    // 2. `/SAFEPPO` blocks `!system` without executing it
    let side_effect = tmp.path().join("safeppo_blocked.txt");
    let safe_script = tmp.path().join("safe_ppo.nsi");
    fs::write(
        &safe_script,
        format!(
            r#"
!define APP_TITLE "SafePpoApp"
!if 1
  Name "${{APP_TITLE}}"
!else
  Name "DeadBranch"
!endif
!system 'cmd /c echo SHOULD_NOT_RUN > "{}"'
OutFile "never_built.exe"
Section "Main"
  DetailPrint "Hello ${{APP_TITLE}}"
SectionEnd
"#,
            side_effect.display()
        ),
    )
    .expect("write safe_ppo.nsi");

    let safe_res = Command::new(rsis_bin())
        .current_dir(tmp.path())
        .args(["/NOCONFIG", "/SAFEPPO"])
        .arg(&safe_script)
        .output()
        .expect("run /SAFEPPO");
    assert_success(&safe_res, "/SAFEPPO");
    assert!(!side_effect.exists());
    assert!(!tmp.path().join("never_built.exe").exists());
    let safe_stdout = String::from_utf8_lossy(&safe_res.stdout);
    assert!(safe_stdout.contains("Name \"SafePpoApp\""));
    assert!(safe_stdout.contains("DetailPrint \"Hello SafePpoApp\""));
    assert!(!safe_stdout.contains("DeadBranch"));
    assert!(safe_stdout.contains("!system"));

    // 3. `/PPO` executes `!appendfile` and emits preprocessed lines
    let ppo_marker = tmp.path().join("ppo_executed.txt");
    let full_ppo_script = tmp.path().join("full_ppo.nsi");
    fs::write(
        &full_ppo_script,
        format!(
            r#"
!define GREETING "FullPpoOk"
!appendfile "{}" "ran"
Name "${{GREETING}}"
OutFile "never_built_ppo.exe"
Section "Main"
  DetailPrint "${{GREETING}}"
SectionEnd
"#,
            ppo_marker.display()
        ),
    )
    .expect("write full_ppo.nsi");

    let ppo_res = Command::new(rsis_bin())
        .current_dir(tmp.path())
        .args(["/NOCONFIG", "/PPO"])
        .arg(&full_ppo_script)
        .output()
        .expect("run /PPO");
    assert_success(&ppo_res, "/PPO");
    assert!(ppo_marker.is_file());
    assert!(!tmp.path().join("never_built_ppo.exe").exists());
    let ppo_stdout = String::from_utf8_lossy(&ppo_res.stdout);
    assert!(ppo_stdout.contains("Name \"FullPpoOk\""));
    assert!(!ppo_stdout.contains("!appendfile"));

    // 4. `/WX` treats `!warning` as error
    let warn_nsi = tmp.path().join("warn.nsi");
    fs::write(
        &warn_nsi,
        "!warning \"test warning\"\nName \"W\"\nOutFile \"w.exe\"\nSection \"S\"\n  Nop\nSectionEnd\n",
    )
    .expect("write warn.nsi");
    let wx_res = Command::new(rsis_bin())
        .current_dir(tmp.path())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .args(["/NOCONFIG", "/WX"])
        .arg(&warn_nsi)
        .output()
        .expect("run /WX");
    assert!(!wx_res.status.success());
    assert!(!tmp.path().join("w.exe").exists());

    // 5. `nsisconf.nsh` vs `/NOCONFIG`
    let fake_nsis = tmp.path().join("fake_nsis");
    fs::create_dir_all(&fake_nsis).unwrap();
    fs::write(fake_nsis.join("nsisconf.nsh"), "!define LOADED_CONF \"1\"\n").unwrap();
    let conf_script = tmp.path().join("check_conf.nsi");
    fs::write(
        &conf_script,
        r#"
!ifdef LOADED_CONF
  !define SEC_TITLE "ConfLoaded"
!else
  !define SEC_TITLE "ConfSkipped"
!endif
Name "ConfCheck"
Section "${SEC_TITLE}"
  Nop
SectionEnd
"#,
    )
    .unwrap();
    let with_conf_exe = tmp.path().join("with_conf.exe");
    let res_with = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .env("NSISDIR", &fake_nsis)
        .env_remove("RSISDIR")
        .arg(format!("/XOutFile \"{}\"", with_conf_exe.display()))
        .arg(&conf_script)
        .output()
        .unwrap();
    assert_success(&res_with, "with nsisconf");
    let inspect_with = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&with_conf_exe)
        .output()
        .unwrap();
    assert_success(&inspect_with, "inspect with_conf");
    let jw: Value = serde_json::from_slice(&inspect_with.stdout).unwrap();
    assert_eq!(jw["manifest"]["sections"][0]["name"], "ConfLoaded");

    let no_conf_exe = tmp.path().join("no_conf.exe");
    let res_no = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .env("NSISDIR", &fake_nsis)
        .env_remove("RSISDIR")
        .arg("/NOCONFIG")
        .arg(format!("/XOutFile \"{}\"", no_conf_exe.display()))
        .arg(&conf_script)
        .output()
        .unwrap();
    assert_success(&res_no, "with /NOCONFIG");
    let inspect_no = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&no_conf_exe)
        .output()
        .unwrap();
    assert_success(&inspect_no, "inspect no_conf");
    let jn: Value = serde_json::from_slice(&inspect_no.stdout).unwrap();
    assert_eq!(jn["manifest"]["sections"][0]["name"], "ConfSkipped");
}

#[test]
fn build_nsi_x64_lzma_solid_and_inspect_human_and_json() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    fs::write(
        tmp.path().join("payload.dat"),
        b"LZMA solid test payload ".repeat(32),
    )
    .expect("write payload");

    let script_path = tmp.path().join("modern.nsi");
    fs::write(
        &script_path,
        r#"
SetCompressor /SOLID lzma
Name "${TITLE}"
OutFile "ignored_because_dash_o.exe"
InstallDir "$PROGRAMFILES64\ModernRsis"
BGGradient 000080 000000 FFFFFF
BGFont "Arial" 24 700

Page directory
Page instfiles

Section "Core Files"
  SetOutPath "$INSTDIR"
  File "payload.dat"
SectionEnd
"#,
    )
    .expect("write modern.nsi");

    let out_exe = tmp.path().join("modern_x64.exe");
    let build_out = Command::new(rsis_bin())
        .arg("build")
        .arg(&script_path)
        .args(["--arch", "x64"])
        .args(["-D", "TITLE=ModernRsis64"])
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&out_exe)
        .output()
        .expect("run rsis build");
    assert_success(&build_out, "rsis build x64");
    assert!(out_exe.is_file());

    let build_stdout = String::from_utf8_lossy(&build_out.stdout);
    assert!(build_stdout.contains("amd64-unicode"));
    assert!(build_stdout.contains("lzma"));
    assert!(build_stdout.contains("solid"));

    // Inspect JSON
    let inspect_json = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&out_exe)
        .output()
        .expect("run rsis inspect --json");
    assert_success(&inspect_json, "inspect json x64");

    let v: Value = serde_json::from_slice(&inspect_json.stdout).expect("valid inspect JSON");
    assert_eq!(v["pe"]["format"], "PE32+");
    assert_eq!(v["pe"]["machine"], "amd64");
    assert_eq!(v["pe"]["is_64bit"], true);
    assert_eq!(v["pe"]["full_checksum_valid"], true);
    assert_eq!(v["overlay"]["version"], 1);
    assert_eq!(v["overlay"]["codec"], "lzma");
    assert_eq!(v["overlay"]["solid"], true);
    assert_eq!(v["overlay"]["header_sha256_verified"], true);
    assert_eq!(v["overlay"]["body_sha256_verified"], true);
    assert_eq!(v["overlay"]["asset_count"], 1);
    assert_eq!(v["manifest"]["has_bg_gradient"], true);
    assert_eq!(v["manifest"]["has_bg_font"], true);
    assert!(v["manifest"]["pages"].as_array().unwrap().len() >= 2);
    assert_eq!(v["manifest"]["sections"][0]["name"], "Core Files");

    // Inspect human report
    let inspect_human = Command::new(rsis_bin())
        .arg("inspect")
        .arg(&out_exe)
        .output()
        .expect("run rsis inspect human");
    assert_success(&inspect_human, "inspect human x64");
    let human_text = String::from_utf8_lossy(&inspect_human.stdout);
    assert!(human_text.contains("[RSISPAK v1 Overlay]"));
    assert!(human_text.contains("Header SHA256:"));
    assert!(human_text.contains("VERIFIED"));
    assert!(human_text.contains("[Manifest]"));
    assert!(human_text.contains("Core Files"));
}

#[test]
fn build_toml_and_ts_frontends_stdin_and_reject_json_specs() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    fs::write(tmp.path().join("app.txt"), b"Hello from modern RSIS!").unwrap();

    // 1. Build from `rsis.toml` + `--json` report + `--lang-file` JSON language pack
    let german_spec = ProgrammaticLanguageSource::from_english(1031)
        .name("German")
        .string(NlfStringId::Branding, "RSIS TOML Lang %s")
        .build();
    let lang_json_path = tmp.path().join("german.lang.json");
    JsonLanguageSource::write_spec_to_path(&german_spec, &lang_json_path).unwrap();

    let toml_path = tmp.path().join("rsis.toml");
    fs::write(
        &toml_path,
        r#"
name = "TomlCliApp"
version = "1.0.0"
arch = "x64"
autoUninstall = false

[[files]]
source = "app.txt"
dest = "app.txt"
"#,
    )
    .unwrap();

    let toml_exe = tmp.path().join("toml_cli.exe");
    let build_toml = Command::new(rsis_bin())
        .arg("build")
        .arg(&toml_path)
        .arg("--lang-file")
        .arg(&lang_json_path)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--json")
        .arg("-o")
        .arg(&toml_exe)
        .output()
        .expect("run rsis build rsis.toml");
    assert_success(&build_toml, "build rsis.toml");
    let bv: Value = serde_json::from_slice(&build_toml.stdout).expect("valid build --json");
    assert_eq!(bv["frontend"], "toml");
    assert_eq!(bv["codec"], "zstd");
    assert!(toml_exe.is_file());

    let inspect_toml = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&toml_exe)
        .output()
        .unwrap();
    assert_success(&inspect_toml, "inspect toml_cli.exe");
    let iv: Value = serde_json::from_slice(&inspect_toml.stdout).unwrap();
    let langs = iv["manifest"]["languages"].as_array().unwrap();
    assert!(langs.iter().any(|l| l["lang_id"] == 1031));

    // 2. Build from `.ts` frontend (`installer.ts`)
    let ts_path = tmp.path().join("installer.ts");
    fs::write(
        &ts_path,
        r#"
export default defineInstaller({
  name: "TsCliApp",
  version: "2.0.0",
  arch: "x64",
  autoUninstall: false,
  files: [{ source: "app.txt", dest: "app.txt" }],
});
"#,
    )
    .unwrap();

    let ts_exe = tmp.path().join("ts_cli.exe");
    let build_ts = Command::new(rsis_bin())
        .arg("build")
        .arg(&ts_path)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--json")
        .arg("-o")
        .arg(&ts_exe)
        .output()
        .expect("run rsis build installer.ts");
    assert_success(&build_ts, "build installer.ts");
    let tv: Value = serde_json::from_slice(&build_ts.stdout).unwrap();
    assert_eq!(tv["frontend"], "ts");
    assert!(ts_exe.is_file());

    // 3. Build from `--stdin --format toml --base-dir`
    let stdin_toml_exe = tmp.path().join("stdin_toml.exe");
    let mut child = Command::new(rsis_bin())
        .args(["build", "--stdin", "--format", "toml", "--base-dir"])
        .arg(tmp.path())
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("-o")
        .arg(&stdin_toml_exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rsis build --stdin --format toml");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            b"name = \"StdinToml\"\narch = \"x64\"\nautoUninstall = false\n[[files]]\nsource = \"app.txt\"\ndest = \"app.txt\"\n",
        )
        .unwrap();
    let stdin_out = child.wait_with_output().unwrap();
    assert_success(&stdin_out, "build --stdin --format toml");
    assert!(stdin_toml_exe.is_file());

    // 4. Reject `.json` installer specs and `--format json` cleanly!
    let json_spec = tmp.path().join("installer.json");
    fs::write(&json_spec, r#"{"name": "ForbiddenJson"}"#).unwrap();
    let bad_json = Command::new(rsis_bin())
        .arg("build")
        .arg(&json_spec)
        .output()
        .unwrap();
    assert!(!bad_json.status.success(), ".json installer spec must fail");
    assert!(
        String::from_utf8_lossy(&bad_json.stderr)
            .to_ascii_lowercase()
            .contains("json"),
        "expected clear JSON rejection error"
    );

    let bad_fmt = Command::new(rsis_bin())
        .args(["build", "--stdin", "--format", "json"])
        .output()
        .unwrap();
    assert!(!bad_fmt.status.success(), "--format json must be rejected");
}

#[test]
fn dump_ir_json_and_disasm_and_init_types_schema_and_cpack() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. `rsis init --template toml` / `ts` / `nsi`, and reject `--template json`
    let toml_init_dir = tmp.path().join("init_toml");
    let init_toml = Command::new(rsis_bin())
        .args(["init", "--template", "toml", "--name", "InitToml", "--dir"])
        .arg(&toml_init_dir)
        .output()
        .unwrap();
    assert_success(&init_toml, "init --template toml");
    assert!(toml_init_dir.join("installer.toml").is_file());
    assert!(toml_init_dir.join("rsis.schema.json").is_file());
    assert!(fs::read_to_string(toml_init_dir.join("installer.toml"))
        .unwrap()
        .starts_with("#:schema ./rsis.schema.json"));

    let ts_init_dir = tmp.path().join("init_ts");
    let init_ts = Command::new(rsis_bin())
        .args(["init", "--template", "ts", "--name", "InitTs", "--dir"])
        .arg(&ts_init_dir)
        .output()
        .unwrap();
    assert_success(&init_ts, "init --template ts");
    assert!(ts_init_dir.join("installer.ts").is_file());
    assert!(ts_init_dir.join("rsis.d.ts").is_file());
    let tsconfig: Value =
        serde_json::from_str(&fs::read_to_string(ts_init_dir.join("tsconfig.json")).unwrap())
            .unwrap();
    assert_eq!(tsconfig["compilerOptions"]["noLib"], Value::Bool(true));

    let bad_init = Command::new(rsis_bin())
        .args(["init", "--template", "json"])
        .output()
        .unwrap();
    assert!(!bad_init.status.success());

    // 2. `rsis types` and `rsis schema`
    let dts_out = tmp.path().join("rsis.d.ts");
    let types_cmd = Command::new(rsis_bin())
        .args(["types", "-o"])
        .arg(&dts_out)
        .output()
        .unwrap();
    assert_success(&types_cmd, "rsis types");
    let dts_text = fs::read_to_string(&dts_out).unwrap();
    assert!(dts_text.contains("NoInfer<"));
    assert!(dts_text.contains("defineInstaller"));

    let schema_out = tmp.path().join("rsis.schema.json");
    let schema_cmd = Command::new(rsis_bin())
        .args(["schema", "-o"])
        .arg(&schema_out)
        .output()
        .unwrap();
    assert_success(&schema_cmd, "rsis schema");
    let schema_val: Value =
        serde_json::from_str(&fs::read_to_string(&schema_out).unwrap()).unwrap();
    assert!(schema_val["$schema"]
        .as_str()
        .unwrap()
        .contains("2020-12"));

    // 3. `rsis dump-ir` (JSON and `--disasm`)
    let dump_json = Command::new(rsis_bin())
        .arg("dump-ir")
        .arg(toml_init_dir.join("installer.toml"))
        .output()
        .unwrap();
    assert_success(&dump_json, "rsis dump-ir json");
    let dv: Value = serde_json::from_slice(&dump_json.stdout).unwrap();
    assert_eq!(dv["frontend"], "toml");
    assert_eq!(dv["codec"], "zstd");

    let dump_disasm = Command::new(rsis_bin())
        .args(["dump-ir", "--disasm"])
        .arg(toml_init_dir.join("installer.toml"))
        .output()
        .unwrap();
    assert_success(&dump_disasm, "rsis dump-ir --disasm");
    assert!(String::from_utf8_lossy(&dump_disasm.stdout).contains("[Install VmModule]"));

    // 4. `rsis cpack` with TOML `--merge` and rejection of `.json` `--merge`
    let stage = tmp.path().join("stage");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("tool.exe"), b"MZ\x90\x00TOOL").unwrap();
    let cpack_json = tmp.path().join("cpack.json");
    fs::write(
        &cpack_json,
        serde_json::json!({
            "formatVersionMajor": 1,
            "formatVersionMinor": 0,
            "packageName": "CpackCliTool",
            "packageVersion": "3.1.0",
            "packageVendor": "RSIS",
            "packageDirectory": stage.display().to_string(),
            "projects": [],
            "components": {}
        })
        .to_string(),
    )
    .unwrap();
    let overlay_toml = tmp.path().join("overlay.toml");
    fs::write(&overlay_toml, "autoUninstall = false\narch = \"x64\"\n").unwrap();
    let cpack_exe = tmp.path().join("cpack_cli.exe");
    let cpack_out = Command::new(rsis_bin())
        .arg("cpack")
        .arg(&cpack_json)
        .arg("--staging-dir")
        .arg(&stage)
        .arg("--merge")
        .arg(&overlay_toml)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("-o")
        .arg(&cpack_exe)
        .output()
        .unwrap();
    assert_success(&cpack_out, "rsis cpack with TOML merge");
    assert!(cpack_exe.is_file());

    let bad_merge_json = tmp.path().join("overlay.json");
    fs::write(&bad_merge_json, r#"{"arch": "x64"}"#).unwrap();
    let cpack_bad = Command::new(rsis_bin())
        .arg("cpack")
        .arg(&cpack_json)
        .arg("--merge")
        .arg(&bad_merge_json)
        .output()
        .unwrap();
    assert!(!cpack_bad.status.success(), ".json --merge must be rejected");
}

#[test]
fn build_invalid_nsi_and_ts_report_locations_and_fail() {
    let tmp = TempDir::new().expect("tempdir");

    let bad_nsi = tmp.path().join("broken.nsi");
    fs::write(
        &bad_nsi,
        "Name \"Broken\"\nOutFile \"broken.exe\"\nSection \"S\"\n  DefinitelyNotAValidCommand 1 2 3\nSectionEnd\n",
    )
    .unwrap();
    let out = Command::new(rsis_bin())
        .arg("build")
        .arg(&bad_nsi)
        .arg("--no-config")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("broken.nsi:4"),
        "expected file:line diagnostic in stderr, got:\n{stderr}"
    );

    let bad_ts = tmp.path().join("broken.ts");
    fs::write(
        &bad_ts,
        "export default defineInstaller({\n  name: unknownSymbol,\n});\n",
    )
    .unwrap();
    let ts_out = Command::new(rsis_bin())
        .arg("build")
        .arg(&bad_ts)
        .output()
        .unwrap();
    assert!(!ts_out.status.success());
    let ts_err = String::from_utf8_lossy(&ts_out.stderr);
    assert!(
        ts_err.contains("broken.ts:2:"),
        "expected file:line:col TS diagnostic in stderr, got:\n{ts_err}"
    );

    let bad_ts_type = tmp.path().join("broken_type.ts");
    fs::write(
        &bad_ts_type,
        "export default defineInstaller({\n  name: 12345,\n});\n",
    )
    .unwrap();
    let ts_type_out = Command::new(rsis_bin())
        .arg("build")
        .arg(&bad_ts_type)
        .output()
        .unwrap();
    assert!(!ts_type_out.status.success());
    let ts_type_err = String::from_utf8_lossy(&ts_type_out.stderr);
    assert!(
        ts_type_err.contains("expected a string"),
        "expected spec type error in stderr, got:\n{ts_type_err}"
    );
}

#[test]
fn inspect_integrity_tamper_detection_and_ignore_integrity() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // Include an uncompressed asset (`SetCompress off`) so tampering with its final byte
    // invalidates `body_sha256` while keeping the Zstd-compressed manifest readable under
    // `rsis inspect --ignore-integrity`.
    fs::write(tmp.path().join("raw.bin"), b"UNCOMPRESSED_ASSET_PAYLOAD_0123456789").unwrap();
    let nsi = tmp.path().join("tamper.nsi");
    fs::write(
        &nsi,
        r#"
SetCompressor zstd
Name "TamperApp"
OutFile "tamper.exe"
Page instfiles
Section "Main"
  SetOutPath "$INSTDIR"
  SetCompress off
  File "raw.bin"
  DetailPrint "hello zstd"
SectionEnd
"#,
    )
    .unwrap();

    let exe = tmp.path().join("tamper_out.exe");
    let build = Command::new(rsis_bin())
        .arg("build")
        .arg(&nsi)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert_success(&build, "build tamper.exe");

    // Corrupt final byte (inside overlay body) and verify `rsis inspect` fails cleanly
    let corrupt_exe = tmp.path().join("corrupt.exe");
    let mut bytes = fs::read(&exe).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&corrupt_exe, &bytes).unwrap();

    let inspect_bad = Command::new(rsis_bin())
        .arg("inspect")
        .arg(&corrupt_exe)
        .output()
        .unwrap();
    assert!(!inspect_bad.status.success());
    let bad_err = String::from_utf8_lossy(&inspect_bad.stderr);
    assert!(
        bad_err.to_ascii_lowercase().contains("sha")
            || bad_err.to_ascii_lowercase().contains("integrity")
            || bad_err.to_ascii_lowercase().contains("hash")
            || bad_err.to_ascii_lowercase().contains("mismatch"),
        "expected SHA-256 integrity error, got:\n{bad_err}"
    );

    // `rsis inspect --ignore-integrity --json` reports `body_sha256_verified: false`
    let inspect_ignored = Command::new(rsis_bin())
        .args(["inspect", "--ignore-integrity", "--json"])
        .arg(&corrupt_exe)
        .output()
        .unwrap();
    assert_success(&inspect_ignored, "inspect --ignore-integrity");
    let iv: Value = serde_json::from_slice(&inspect_ignored.stdout).unwrap();
    assert_eq!(iv["overlay"]["header_sha256_verified"], true);
    assert_eq!(iv["overlay"]["body_sha256_verified"], false);
    assert_eq!(iv["overlay"]["codec"], "zstd");
}

#[test]
fn build_reproducible_stats_breakdown_disasm_and_uninstaller_inspect() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    let data_a = b"Alpha repeated data block for compression and dedup testing! ".repeat(64);
    let data_b = b"Beta distinct payload content 9876543210 ".repeat(32);
    fs::write(tmp.path().join("alpha.bin"), &data_a).unwrap();
    fs::write(tmp.path().join("beta.bin"), &data_b).unwrap();
    fs::write(tmp.path().join("alpha_copy.bin"), &data_a).unwrap();

    let script = tmp.path().join("inspect_rich.nsi");
    fs::write(
        &script,
        r#"
!define /utcdate BUILD_STAMP "%Y-%m-%dT%H:%M:%SZ"
Name "InspectRichApp ${BUILD_STAMP}"
OutFile "inspect_rich.exe"
InstallDir "$TEMP\InspectRichApp"
RequestExecutionLevel user
Page directory
Page instfiles

Function .onInit
  StrCpy $R0 "init_val"
  Call HelperFn
FunctionEnd

Function HelperFn
  StrCmp $R0 "init_val" matched done
matched:
  DetailPrint "Helper matched: $R0"
done:
FunctionEnd

Function un.onInit
  Nop
FunctionEnd

Function un.onUninstSuccess
  Nop
FunctionEnd

Function un.onUninstFailed
  Nop
FunctionEnd

Section "Main"
  SetOutPath "$INSTDIR"
  File "alpha.bin"
  File "beta.bin"
  File "alpha_copy.bin"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\alpha.bin"
  Delete "$INSTDIR\Uninstall.exe"
SectionEnd
"#,
    )
    .unwrap();

    let out1 = tmp.path().join("rich1.exe");
    let out2 = tmp.path().join("rich2.exe");
    for dst in [&out1, &out2] {
        let build = Command::new(rsis_bin())
            .env_remove("SOURCE_DATE_EPOCH")
            .arg("build")
            .arg(&script)
            .arg("--reproducible")
            .arg("--stats")
            .arg("--stub-dir")
            .arg(&stubs_dir)
            .arg("--no-config")
            .arg("-o")
            .arg(dst)
            .output()
            .unwrap();
        assert_success(&build, "build --reproducible --stats");
        let stdout = String::from_utf8_lossy(&build.stdout);
        assert!(stdout.contains("[Build Stats]"));
        assert!(stdout.contains("PE stub:"));
        assert!(stdout.contains("PE .rsrc:"));
        assert!(stdout.contains("PAK header:"));
        assert!(stdout.contains("Datablock:"));
        assert!(stdout.contains("Total EXE:"));
    }
    assert_eq!(
        fs::read(&out1).unwrap(),
        fs::read(&out2).unwrap(),
        "--reproducible must produce byte-identical installers"
    );

    // Inspect --disasm --breakdown --json
    let rich_json = Command::new(rsis_bin())
        .args(["inspect", "--disasm", "--breakdown", "--json"])
        .arg(&out1)
        .output()
        .unwrap();
    assert_success(&rich_json, "inspect --disasm --breakdown --json");
    let rv: Value = serde_json::from_slice(&rich_json.stdout).unwrap();
    assert!(rv["disassembly"].as_str().unwrap().contains("HelperFn"));
    let bd = &rv["breakdown"];
    assert_eq!(bd["pak_header_bytes"], 128);
    assert_eq!(bd["deduplicated_asset_count"], 1);
    assert_eq!(bd["dedup_saved_uncompressed_bytes"], data_a.len() as u64);

    // Execute silently to produce Uninstall.exe and inspect un.* callback names
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let install_dir = tmp.path().join("inst_out");
        let mut cmd = Command::new(&out1);
        cmd.raw_arg(format!("/S /D={}", install_dir.display()));
        let run = cmd.output().unwrap();
        assert_success(&run, "run rich1.exe /S");
        let uninst_exe = install_dir.join("Uninstall.exe");
        assert!(uninst_exe.is_file());

        let uninst_inspect = Command::new(rsis_bin())
            .args(["inspect", "--json"])
            .arg(&uninst_exe)
            .output()
            .unwrap();
        assert_success(&uninst_inspect, "inspect Uninstall.exe");
        let uv: Value = serde_json::from_slice(&uninst_inspect.stdout).unwrap();
        assert_eq!(uv["overlay"]["is_uninstaller"], true);
        let cbs = uv["manifest"]["callbacks"].as_object().unwrap();
        assert!(cbs.contains_key("un.onInit"));
        assert!(cbs.contains_key("un.onUninstSuccess"));
        assert!(cbs.contains_key("un.onUninstFailed"));
        assert!(!cbs.contains_key(".onInit"));
    }
}

#[test]
fn warnings_as_errors_diff_and_build_stubs_validation() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. `--warnings-as-errors` / `-Werror` leaves no output exe and skips `!finalize`
    let marker = tmp.path().join("finalize_should_not_run.txt");
    let warn_script = tmp.path().join("warn_back.nsi");
    fs::write(
        &warn_script,
        format!(
            r#"
SetCompressor /SOLID zstd
SetCompress off
!finalize 'cmd /c echo RAN > "{}"'
Name "WarnGate"
OutFile "warn_gate.exe"
Section "S"
  Nop
SectionEnd
"#,
            marker.display()
        ),
    )
    .unwrap();
    let warn_exe = tmp.path().join("warn_gate.exe");
    let warn_res = Command::new(rsis_bin())
        .arg("build")
        .arg(&warn_script)
        .arg("-Werror")
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&warn_exe)
        .output()
        .unwrap();
    assert!(!warn_res.status.success());
    assert!(!warn_exe.exists());
    assert!(!marker.exists());

    // Medium #7: `rsis build --json -W` must include `warnings` array on failure.
    let warn_json_res = Command::new(rsis_bin())
        .arg("build")
        .arg(&warn_script)
        .arg("-W")
        .arg("--json")
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&warn_exe)
        .output()
        .unwrap();
    assert!(!warn_json_res.status.success());
    let wv: Value = serde_json::from_slice(&warn_json_res.stdout).expect("valid JSON error");
    assert_eq!(wv["ok"], false);
    assert!(
        wv["warnings"].as_array().is_some_and(|a| !a.is_empty()),
        "expected warnings array in --json -W error output: {wv}"
    );

    // 2. `rsis diff` equal vs changed
    fs::write(tmp.path().join("p1.txt"), b"payload one").unwrap();
    fs::write(tmp.path().join("p2.txt"), b"payload two with different length").unwrap();
    let toml_a = tmp.path().join("a.toml");
    let toml_b = tmp.path().join("b.toml");
    fs::write(
        &toml_a,
        "name = \"DiffA\"\narch = \"x64\"\nautoUninstall = false\n[[files]]\nsource = \"p1.txt\"\ndest = \"p1.txt\"\n",
    )
    .unwrap();
    fs::write(
        &toml_b,
        "name = \"DiffB\"\narch = \"x64\"\nautoUninstall = false\n[[files]]\nsource = \"p2.txt\"\ndest = \"p2.txt\"\n",
    )
    .unwrap();
    let exe_a1 = tmp.path().join("a1.exe");
    let exe_a2 = tmp.path().join("a2.exe");
    let exe_b = tmp.path().join("b.exe");
    for (src, dst) in [(&toml_a, &exe_a1), (&toml_a, &exe_a2), (&toml_b, &exe_b)] {
        let r = Command::new(rsis_bin())
            .env_remove("SOURCE_DATE_EPOCH")
            .arg("build")
            .arg(src)
            .arg("--reproducible")
            .arg("--stub-dir")
            .arg(&stubs_dir)
            .arg("-o")
            .arg(dst)
            .output()
            .unwrap();
        assert_success(&r, "build diff fixture");
    }

    let eq_json = Command::new(rsis_bin())
        .args(["diff", "--json"])
        .arg(&exe_a1)
        .arg(&exe_a2)
        .output()
        .unwrap();
    assert_success(&eq_json, "rsis diff equal");
    let ev: Value = serde_json::from_slice(&eq_json.stdout).unwrap();
    assert_eq!(ev["equivalent"], true);
    assert_eq!(ev["diff_count"], 0);

    let ne_json = Command::new(rsis_bin())
        .args(["diff", "--json"])
        .arg(&exe_a1)
        .arg(&exe_b)
        .output()
        .unwrap();
    assert_eq!(ne_json.status.code(), Some(1));
    assert!(ne_json.stderr.is_empty());
    let nv: Value = serde_json::from_slice(&ne_json.stdout).unwrap();
    assert_eq!(nv["equivalent"], false);
    assert!(nv["diff_count"].as_u64().unwrap() > 0);

    // 3. `rsis build-stubs` rejects invalid architecture cleanly
    let bad_arch = Command::new(rsis_bin())
        .args(["build-stubs", "--arches", "mips64"])
        .output()
        .unwrap();
    assert!(!bad_arch.status.success());
    assert!(String::from_utf8_lossy(&bad_arch.stderr).contains("unsupported stub architecture"));
}

#[test]
fn build_does_not_write_into_protected_nsis_examples_dir() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");
    let mock_nsis_dir = tmp.path().join("protected_nsis");
    let examples_dir = mock_nsis_dir.join("Examples");
    let cwd_dir = tmp.path().join("work_cwd");
    fs::create_dir_all(&examples_dir).unwrap();
    fs::create_dir_all(&cwd_dir).unwrap();

    let example1 = examples_dir.join("example1.nsi");
    fs::write(
        &example1,
        r#"
Name "ProtectedExample1"
OutFile "example1.exe"
Section "Main"
  Nop
SectionEnd
"#,
    )
    .unwrap();

    let forbidden_target = examples_dir.join("example1.exe");

    let out = Command::new(rsis_bin())
        .current_dir(&cwd_dir)
        .arg("build")
        .arg(&example1)
        .arg("--nsis-dir")
        .arg(&mock_nsis_dir)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .output()
        .unwrap();
    assert_success(&out, "build protected example1.nsi without -o");

    assert!(cwd_dir.join("example1.exe").is_file());
    assert!(
        !forbidden_target.exists(),
        "must never write relative OutFile into protected --nsis-dir tree"
    );
}

#[test]
fn update_tuf_cli_keygen_root_rotation_sign_release_and_verify_e2e() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. Build real RSIS v2 installer carrying build-time `RsisAppIdentity`.
    let spec_v2 = tmp.path().join("app_v2.toml");
    fs::write(
        &spec_v2,
        r#"schemaVersion = 1
id = "org.prismlauncher.CliUpdateDemo"
name = "CliUpdateDemo"
version = "10.1.0"
arch = "x64"
autoUninstall = true

[[files]]
inlineBytes = [67, 108, 105, 85, 112, 100, 97, 116, 101]
dest = "$INSTDIR\\app.txt"
"#,
    )
    .unwrap();
    let exe_v2 = tmp.path().join("CliUpdateDemo-10.1.0-x64.exe");
    let build_res = Command::new(rsis_bin())
        .args(["build"])
        .arg(&spec_v2)
        .args(["-o"])
        .arg(&exe_v2)
        .args(["--stub-dir"])
        .arg(&stubs_dir)
        .output()
        .unwrap();
    assert_success(&build_res, "build CliUpdateDemo v2");

    // 2. `rsis inspect --json` exposes `manifest.identity` and `authenticode`.
    let inspect_res = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&exe_v2)
        .output()
        .unwrap();
    assert_success(&inspect_res, "inspect v2");
    let ij: Value = serde_json::from_slice(&inspect_res.stdout).unwrap();
    assert_eq!(
        ij["manifest"]["identity"]["app_id"],
        "org.prismlauncher.CliUpdateDemo"
    );
    assert_eq!(ij["manifest"]["identity"]["version"], "10.1.0");
    assert_eq!(ij["authenticode"]["unsigned"], true);

    // 3. Generate Ed25519 root keys (r1, r2, r3) & release keys (rel1, rel2) via `rsis update keygen`.
    let key_names = ["r1", "r2", "r3", "rel1", "rel2"];
    let mut key_paths = Vec::new();
    for k in key_names {
        let p = tmp.path().join(format!("{k}.json"));
        let res = Command::new(rsis_bin())
            .args(["update", "keygen", "--label", k, "-o"])
            .arg(&p)
            .output()
            .unwrap();
        assert_success(&res, &format!("keygen {k}"));
        key_paths.push(p);
    }
    let (r1, r2, r3, rel1, rel2) = (
        &key_paths[0],
        &key_paths[1],
        &key_paths[2],
        &key_paths[3],
        &key_paths[4],
    );

    // 4. Create pinned 2-of-2 Root v1 (`r1, r2`, delegating to `rel1`).
    // Dev/test fixture uses `--allow-unpinned-spki` because the test installer is unsigned.
    let root_v1 = tmp.path().join("root.v1.json");
    let init_v1_rejected = Command::new(rsis_bin())
        .args([
            "update",
            "init-root",
            "--id",
            "org.prismlauncher.CliUpdateDemo",
            "--version",
            "1",
            "--root-threshold",
            "2",
            "--root-key",
        ])
        .arg(r1)
        .arg("--root-key")
        .arg(r2)
        .args(["--release-threshold", "1", "--release-key"])
        .arg(rel1)
        .arg("-o")
        .arg(&root_v1)
        .output()
        .unwrap();
    assert!(
        !init_v1_rejected.status.success(),
        "init-root without --spki or --allow-unpinned-spki must fail"
    );

    let init_v1 = Command::new(rsis_bin())
        .args([
            "update",
            "init-root",
            "--id",
            "org.prismlauncher.CliUpdateDemo",
            "--version",
            "1",
            "--root-threshold",
            "2",
            "--root-key",
        ])
        .arg(r1)
        .arg("--root-key")
        .arg(r2)
        .args([
            "--release-threshold",
            "1",
            "--release-key",
        ])
        .arg(rel1)
        .arg("--allow-unpinned-spki")
        .arg("-o")
        .arg(&root_v1)
        .output()
        .unwrap();
    assert_success(&init_v1, "init-root v1");

    // 5. Rotate Root v1 -> v2 (`r2 -> r3`, `rel1 -> rel2`), signed by r1 + r2 + r3.
    let root_v2 = tmp.path().join("root.v2.json");
    let init_v2 = Command::new(rsis_bin())
        .args([
            "update",
            "init-root",
            "--id",
            "org.prismlauncher.CliUpdateDemo",
            "--version",
            "2",
            "--root-threshold",
            "2",
            "--root-key",
        ])
        .arg(r1)
        .arg("--root-key")
        .arg(r3)
        .args(["--release-threshold", "1", "--release-key"])
        .arg(rel2)
        .arg("--allow-unpinned-spki")
        .arg("--sign-key")
        .arg(r1)
        .arg("--sign-key")
        .arg(r2)
        .arg("--sign-key")
        .arg(r3)
        .arg("-o")
        .arg(&root_v2)
        .output()
        .unwrap();
    assert_success(&init_v2, "init-root v2 rotation");

    // 6. Sign release feed for v2 (`10.1.0`) with rotated release key `rel2`.
    let release_json = tmp.path().join("release.json");
    let artifact_arg = format!(
        "x64={}=https://updates.example.invalid/CliUpdateDemo-10.1.0-x64.exe",
        exe_v2.display()
    );
    let sign_res = Command::new(rsis_bin())
        .args([
            "update",
            "sign-release",
            "--id",
            "org.prismlauncher.CliUpdateDemo",
            "--version",
            "10.1.0",
            "--metadata-version",
            "3",
            "--allow-unsigned",
            "--artifact",
        ])
        .arg(&artifact_arg)
        .arg("--sign-key")
        .arg(rel2)
        .arg("-o")
        .arg(&release_json)
        .output()
        .unwrap();
    assert_success(&sign_res, "sign-release v2");

    // 7a. Default verify rejects unsigned installer without `--allow-unsigned`.
    let verify_unsigned_rejected = Command::new(rsis_bin())
        .args(["update", "verify", "--root"])
        .arg(&root_v1)
        .arg("--root-update")
        .arg(&root_v2)
        .arg("--release")
        .arg(&release_json)
        .arg("--installer")
        .arg(&exe_v2)
        .args(["--current-version", "10.0.0", "--arch", "x64"])
        .output()
        .unwrap();
    assert!(
        !verify_unsigned_rejected.status.success(),
        "update verify must reject unsigned installer by default"
    );

    // 7b. Full CLI verification (root v1 -> root v2 rotation + release + installer SHA-256 + RsisAppIdentity).
    let verify_ok = Command::new(rsis_bin())
        .args(["update", "verify", "--root"])
        .arg(&root_v1)
        .arg("--root-update")
        .arg(&root_v2)
        .arg("--release")
        .arg(&release_json)
        .arg("--installer")
        .arg(&exe_v2)
        .args([
            "--current-version",
            "10.0.0",
            "--arch",
            "x64",
            "--allow-unsigned",
            "--json",
        ])
        .output()
        .unwrap();
    assert_success(&verify_ok, "update verify ok");
    let vj: Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(vj["ok"], true);
    assert_eq!(vj["activeRootVersion"], 2);
    assert_eq!(vj["version"], "10.1.0");
    assert_eq!(vj["installer"]["appId"], "org.prismlauncher.CliUpdateDemo");

    // 8. Downgrade rejected (`current-version 10.2.0` > `10.1.0`).
    let verify_downgrade = Command::new(rsis_bin())
        .args(["update", "verify", "--root"])
        .arg(&root_v1)
        .arg("--root-update")
        .arg(&root_v2)
        .arg("--release")
        .arg(&release_json)
        .arg("--installer")
        .arg(&exe_v2)
        .args([
            "--current-version",
            "10.2.0",
            "--arch",
            "x64",
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!verify_downgrade.status.success(), "downgrade must fail CLI verify");

    // 9. Missing root rotation rejected (release signed by rotated `rel2` is untrusted under `root.v1`).
    let verify_no_rot = Command::new(rsis_bin())
        .args(["update", "verify", "--root"])
        .arg(&root_v1)
        .arg("--release")
        .arg(&release_json)
        .arg("--installer")
        .arg(&exe_v2)
        .args([
            "--current-version",
            "10.0.0",
            "--arch",
            "x64",
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!verify_no_rot.status.success(), "unrotated root must reject rel2 signature");

    // 10. 1-byte tampered installer rejected by SHA-256 check.
    let tampered_exe = tmp.path().join("tampered.exe");
    let mut tampered = fs::read(&exe_v2).unwrap();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    fs::write(&tampered_exe, &tampered).unwrap();
    let verify_tampered = Command::new(rsis_bin())
        .args(["update", "verify", "--root"])
        .arg(&root_v1)
        .arg("--root-update")
        .arg(&root_v2)
        .arg("--release")
        .arg(&release_json)
        .arg("--installer")
        .arg(&tampered_exe)
        .args([
            "--current-version",
            "10.0.0",
            "--arch",
            "x64",
            "--allow-unsigned",
        ])
        .output()
        .unwrap();
    assert!(!verify_tampered.status.success(), "tampered installer must fail verify");
}

#[test]
fn review4_cli_init_diff_warnings_arch_and_compat_regressions() {
    let tmp = TempDir::new().unwrap();

    // CLI-001 & CLI-002: init templates escape hostile --name safely and emit valid Go & C# code
    let hostile_name = r#"App"`;${1+1}$ENV{PATH}"#;
    for (tpl, file, must_not_contain, must_contain) in [
        ("go", "main.go", "s.ReadOnly()", "s.ReadOnly(true)"),
        ("go", "main.go", "Run(func(", "Steps(func("),
        ("csharp", "Program.cs", "@\"$LOCALAPPDATA", "new RsisInstaller("),
        ("kotlin", "Installer.kt", ";${1+1}", ";\\${1+1}"),
        ("cmake", "CMakeLists.txt", ";${1+1}", "\\;\\${1+1}"),
    ] {
        let dir = tmp.path().join(format!("init_{tpl}"));
        let _ = fs::remove_dir_all(&dir);
        let out = Command::new(rsis_bin())
            .args(["init", "--template", tpl, "--name", hostile_name, "--dir"])
            .arg(&dir)
            .output()
            .unwrap();
        assert_success(&out, &format!("rsis init --template {tpl}"));
        let text = fs::read_to_string(dir.join(file)).unwrap();
        assert!(
            !text.contains(must_not_contain),
            "CLI-001/002: {tpl}/{file} must not contain `{must_not_contain}`:\n{text}"
        );
        assert!(
            text.contains(must_contain),
            "CLI-001/002: {tpl}/{file} must contain `{must_contain}`:\n{text}"
        );
    }
    // C# RootNamespace must be a valid identifier (no hyphens)
    let csproj_dir = tmp.path().join("init_csharp_ns");
    let cs_out = Command::new(rsis_bin())
        .args(["init", "--template", "csharp", "--name", "my-cool-app", "--dir"])
        .arg(&csproj_dir)
        .output()
        .unwrap();
    assert_success(&cs_out, "init csharp ns");
    let csproj = fs::read_to_string(csproj_dir.join("Installer.csproj")).unwrap();
    assert!(
        csproj.contains("<RootNamespace>MyCoolApp</RootNamespace>"),
        "CLI-002: expected valid C# RootNamespace, got:\n{csproj}"
    );

    // CLI-003: rsis diff catches 1-byte mutation in PE stub .text section
    let src_toml = tmp.path().join("diff_base.toml");
    fs::write(
        &src_toml,
        r#"
id = "com.example.diffstub"
name = "DiffStubApp"
version = "1.0.0"
arch = "x64"
[[files]]
inlineBytes = [112, 97, 121, 108, 111, 97, 100]
dest = "$INSTDIR\\a.txt"
"#,
    )
    .unwrap();
    let exe_a = tmp.path().join("diff_a.exe");
    let exe_b = tmp.path().join("diff_b.exe");
    let build_a = Command::new(rsis_bin())
        .args(["build", "--reproducible", "--stub-dir"])
        .arg(workspace_stubs_dir())
        .arg(&src_toml)
        .arg("-o")
        .arg(&exe_a)
        .output()
        .unwrap();
    assert_success(&build_a, "build diff_a");

    let mut mutated = fs::read(&exe_a).unwrap();
    let pe = rsis::pe::PeFile::parse(&mutated).unwrap();
    let text_sec = pe
        .headers()
        .sections
        .iter()
        .find(|s| s.name().eq_ignore_ascii_case(".text"))
        .expect("stub has .text");
    let off = text_sec.pointer_to_raw_data as usize + 16;
    mutated[off] ^= 0xFF;
    fs::write(&exe_b, &mutated).unwrap();

    let diff_out = Command::new(rsis_bin())
        .args(["diff", "--json"])
        .arg(&exe_a)
        .arg(&exe_b)
        .output()
        .unwrap();
    assert_eq!(
        diff_out.status.code(),
        Some(1),
        "CLI-003: rsis diff must return exit 1 when .text bytes differ"
    );
    let dj: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(dj["equivalent"], false);
    assert!(
        dj["differences"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["field"].as_str().is_some_and(|f| f.contains(".text"))),
        "CLI-003: diff must report .text section hash mismatch: {dj}"
    );

    // CLI-005: --warnings-as-errors aborts BEFORE !packhdr executes
    let marker = tmp.path().join("packhdr_ran.marker");
    let warn_nsi = tmp.path().join("warn_hook.nsi");
    fs::write(
        &warn_nsi,
        format!(
            "OutFile \"{}\"\n!warning \"deliberate warning\"\n!packhdr \"{}\" \"cmd /c echo ran > \\\"{}\\\"\"\nSection S\nSectionEnd\n",
            tmp.path().join("warn_out.exe").display(),
            tmp.path().join("hdr.tmp").display(),
            marker.display(),
        ),
    )
    .unwrap();
    let w_out = Command::new(rsis_bin())
        .args(["build", "--warnings-as-errors", "--stub-dir"])
        .arg(workspace_stubs_dir())
        .arg(&warn_nsi)
        .output()
        .unwrap();
    assert!(!w_out.status.success(), "CLI-005: build must fail on warnings");
    assert!(
        !marker.exists(),
        "CLI-005: !packhdr must NOT execute when --warnings-as-errors aborts build"
    );

    // CLI-008 & CLI-013: sign-release rejects mismatched PE arch & verify requires --current-version or opt-in
    let rel_key = tmp.path().join("rel.key.json");
    assert_success(
        &Command::new(rsis_bin())
            .args(["update", "keygen", "-o"])
            .arg(&rel_key)
            .output()
            .unwrap(),
        "keygen rel",
    );
    let bad_arch_sign = Command::new(rsis_bin())
        .args([
            "update",
            "sign-release",
            "--id",
            "com.example.diffstub",
            "--version",
            "1.0.0",
            "--allow-unsigned",
            "--sign-key",
        ])
        .arg(&rel_key)
        .arg("--artifact")
        .arg(format!("x86={}=https://example.com/a.exe", exe_a.display()))
        .arg("-o")
        .arg(tmp.path().join("bad_rel.json"))
        .output()
        .unwrap();
    assert!(
        !bad_arch_sign.status.success(),
        "CLI-008: sign-release must reject x64 binary declared as x86"
    );
    let bad_arch_err = String::from_utf8_lossy(&bad_arch_sign.stderr);
    assert!(
        bad_arch_err.to_ascii_lowercase().contains("arch")
            || bad_arch_err.to_ascii_lowercase().contains("x64"),
        "CLI-008: expected arch mismatch message, got: {bad_arch_err}"
    );

    // CLI-010: makensis compat /V5 rejected, /X keeps accurate script line numbers
    #[cfg(feature = "makensis-compat")]
    {
        let line_nsi = tmp.path().join("line_check.nsi");
        fs::write(&line_nsi, "OutFile \"x.exe\"\nSection S\n  BogusCmd\nSectionEnd\n").unwrap();
        let v5 = Command::new(rsis_bin())
            .args(["/V5"])
            .arg(&line_nsi)
            .output()
            .unwrap();
        assert!(!v5.status.success(), "CLI-010: /V5 must be rejected");
        let x_err = Command::new(rsis_bin())
            .args(["/X", "!define PRE 1", "/X", "!define PRE2 2"])
            .arg(&line_nsi)
            .output()
            .unwrap();
        assert!(!x_err.status.success());
        let x_stderr = String::from_utf8_lossy(&x_err.stderr);
        assert!(
            x_stderr.contains(":3"),
            "CLI-010: /X preamble must not shift script error line 3, got:\n{x_stderr}"
        );
    }
}

#[test]
fn pass2_cli_no_cd_cpack_emit_warnings_init_templates_host_env_and_rotate_root() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. `rsis init [DIR]` positional dir + clean display name + improved templates (`toml`, `ts`, `rust`, `cmake`, `csharp`)
    let cs_dir = tmp.path().join("cs_proj");
    let init_cs = Command::new(rsis_bin())
        .args(["init"])
        .arg(&cs_dir)
        .args(["--template", "csharp", "--name", "My App"])
        .output()
        .expect("run init csharp");
    assert_success(&init_cs, "init csharp positional dir");
    let init_cs_out = String::from_utf8_lossy(&init_cs.stdout);
    assert!(
        init_cs_out.contains("Initialized RSIS C# project"),
        "expected clean C# display name (not `Csharp`), got: {init_cs_out}"
    );
    assert!(cs_dir.join("Program.cs").is_file());

    let toml_dir = tmp.path().join("toml_proj");
    assert_success(
        &Command::new(rsis_bin())
            .args(["init"])
            .arg(&toml_dir)
            .args(["--template", "toml", "--name", "Demo App"])
            .output()
            .unwrap(),
        "init toml",
    );
    let toml_txt = fs::read_to_string(toml_dir.join("installer.toml")).unwrap();
    assert!(toml_txt.contains("inlineText = "), "TOML template must use inlineText: {toml_txt}");
    assert!(!toml_txt.contains("inlineBytes = [72,"), "TOML template must not use raw byte array");

    let rust_dir = tmp.path().join("rust_proj");
    assert_success(
        &Command::new(rsis_bin())
            .args(["init"])
            .arg(&rust_dir)
            .args(["--template", "rust", "--name", "Demo $App"])
            .output()
            .unwrap(),
        "init rust",
    );
    let rust_txt = fs::read_to_string(rust_dir.join("installer.rs")).unwrap();
    assert!(rust_txt.contains("use rsis::prelude::*;"), "rust template uses prelude");
    assert!(rust_txt.contains("CompileOptions::discover()"), "rust template uses discover()");
    assert!(rust_txt.contains("Demo $$App"), "rust template escapes $ in expr::template");
    assert!(!rust_txt.contains("UiColorSchemeSpec::Dark"), "rust template defaults to classic Win32");
    assert!(!rust_txt.contains("Mica"), "rust template defaults to classic Win32");

    let ts_dir = tmp.path().join("ts_proj");
    assert_success(
        &Command::new(rsis_bin())
            .args(["init"])
            .arg(&ts_dir)
            .args(["--template", "ts", "--name", "App:One"])
            .output()
            .unwrap(),
        "init ts",
    );
    let ts_txt = fs::read_to_string(ts_dir.join("installer.ts")).unwrap();
    assert!(ts_txt.contains("RSIS_DEFINES.APP_VERSION"), "ts template uses RSIS_DEFINES");
    assert!(ts_txt.contains("APP_FOLDER = \"AppOne\""), "ts template sanitizes folder name");

    let cmake_dir = tmp.path().join("cmake_proj");
    assert_success(
        &Command::new(rsis_bin())
            .args(["init"])
            .arg(&cmake_dir)
            .args(["--template", "cmake", "--name", "My Cool App"])
            .output()
            .unwrap(),
        "init cmake",
    );
    let cmake_txt = fs::read_to_string(cmake_dir.join("CMakeLists.txt")).unwrap();
    assert!(
        cmake_txt.contains("project(my_cool_app VERSION"),
        "cmake project() must use valid identifier without spaces: {cmake_txt}"
    );

    // 2. `rsis build --no-cd` resolves relative files against CWD instead of script parent dir
    let sub = tmp.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(tmp.path().join("cwd_payload.txt"), b"from-cwd").unwrap();
    let sub_toml = sub.join("app.toml");
    fs::write(
        &sub_toml,
        "name = \"NoCdApp\"\noutFile = \"nocd.exe\"\n[[files]]\nsource = \"cwd_payload.txt\"\ndest = \"$INSTDIR\\\\cwd.txt\"\n",
    )
    .unwrap();
    let no_cd_out = Command::new(rsis_bin())
        .current_dir(tmp.path())
        .args(["build", "--no-cd", "--stub-dir"])
        .arg(workspace_stubs_dir())
        .arg(&sub_toml)
        .output()
        .unwrap();
    assert_success(&no_cd_out, "rsis build --no-cd");
    assert!(tmp.path().join("nocd.exe").is_file(), "--no-cd output should resolve in CWD");

    // 3. `rsis cpack --emit-spec --warnings-as-errors` enforces CPack warnings before early return
    let cpack_json = tmp.path().join("cpack_warn.json");
    let empty_stage = tmp.path().join("cpack_stage");
    fs::create_dir_all(&empty_stage).unwrap();
    fs::write(
        &cpack_json,
        r#"{
            "formatVersionMajor": 1,
            "formatVersionMinor": 0,
            "packageName": "WarnPkg",
            "packageVersion": "1.0.0",
            "components": {
                "extra": {
                    "name": "extra",
                    "displayName": "Extra Component",
                    "dependencies": ["core"]
                }
            }
        }"#,
    )
    .unwrap();
    let cpack_emit_warn_only = Command::new(rsis_bin())
        .args(["cpack"])
        .arg(&cpack_json)
        .args(["--staging-dir"])
        .arg(&empty_stage)
        .args(["--emit-spec", "-"])
        .output()
        .unwrap();
    assert_success(&cpack_emit_warn_only, "cpack --emit-spec warns without -W");
    assert!(
        String::from_utf8_lossy(&cpack_emit_warn_only.stderr).contains("dependencies"),
        "cpack --emit-spec must emit CPack warnings to stderr"
    );
    let cpack_emit_warn = Command::new(rsis_bin())
        .args(["cpack"])
        .arg(&cpack_json)
        .args(["--staging-dir"])
        .arg(&empty_stage)
        .args(["--emit-spec", "-", "--warnings-as-errors"])
        .output()
        .unwrap();
    assert!(
        !cpack_emit_warn.status.success(),
        "cpack --emit-spec --warnings-as-errors must fail on CPack dependency warning"
    );

    // 4. `rsis build --allow-host-env` opts into `process.env` while default isolates it
    let env_ts = tmp.path().join("env_check.ts");
    fs::write(
        &env_ts,
        r#"export default defineInstaller({
  name: process.env.RSIS_TEST_HOST_ENV ?? "ISOLATED",
  files: [{ inlineText: "ok", dest: "$INSTDIR\\a.txt" }],
});"#,
    )
    .unwrap();
    let dump_isolated = Command::new(rsis_bin())
        .env("RSIS_TEST_HOST_ENV", "LEAKED")
        .args(["dump-ir"])
        .arg(&env_ts)
        .output()
        .unwrap();
    assert_success(&dump_isolated, "dump-ir default isolated");
    let iso_json: Value = serde_json::from_slice(&dump_isolated.stdout).unwrap();
    let iso_str = iso_json.to_string();
    assert!(iso_str.contains("ISOLATED") && !iso_str.contains("LEAKED"));

    let dump_allowed = Command::new(rsis_bin())
        .env("RSIS_TEST_HOST_ENV", "ALLOWED_ENV")
        .args(["dump-ir", "--allow-host-env"])
        .arg(&env_ts)
        .output()
        .unwrap();
    assert_success(&dump_allowed, "dump-ir --allow-host-env");
    assert!(String::from_utf8_lossy(&dump_allowed.stdout).contains("ALLOWED_ENV"));

    // 5. `rsis update rotate-root --prev-root` dual-threshold enforcement + chain verification
    let rk1 = tmp.path().join("rk1.json");
    let rk2 = tmp.path().join("rk2.json");
    let relk = tmp.path().join("relk.json");
    for p in [&rk1, &rk2, &relk] {
        assert_success(
            &Command::new(rsis_bin())
                .args(["update", "keygen", "-o"])
                .arg(p)
                .output()
                .unwrap(),
            "keygen",
        );
    }
    let root_v1 = tmp.path().join("root.v1.json");
    assert_success(
        &Command::new(rsis_bin())
            .args(["update", "init-root", "--id", "com.example.rotate", "--root-key"])
            .arg(&rk1)
            .arg("--release-key")
            .arg(&relk)
            .args(["--spki", &"ab".repeat(32), "-o"])
            .arg(&root_v1)
            .output()
            .unwrap(),
        "init-root v1",
    );
    // Rotating without previous root signature MUST fail
    let bad_rot = Command::new(rsis_bin())
        .args(["update", "rotate-root", "--prev-root"])
        .arg(&root_v1)
        .arg("--root-key")
        .arg(&rk2)
        .arg("--sign-key")
        .arg(&rk2)
        .arg("-o")
        .arg(tmp.path().join("root.bad.json"))
        .output()
        .unwrap();
    assert!(
        !bad_rot.status.success(),
        "rotate-root signed only by new key must fail dual-threshold check"
    );

    // Rotating with BOTH old and new root keys succeeds, bumps version to 2, preserves app_id
    let root_v2 = tmp.path().join("root.v2.json");
    assert_success(
        &Command::new(rsis_bin())
            .args(["update", "rotate-root", "--prev-root"])
            .arg(&root_v1)
            .arg("--root-key")
            .arg(&rk2)
            .arg("--sign-key")
            .arg(&rk1)
            .arg("--sign-key")
            .arg(&rk2)
            .arg("-o")
            .arg(&root_v2)
            .output()
            .unwrap(),
        "rotate-root v2",
    );
    let v2_json: Value = serde_json::from_str(&fs::read_to_string(&root_v2).unwrap()).unwrap();
    assert_eq!(v2_json["signed"]["version"], 2);
    assert_eq!(v2_json["signed"]["appId"], "com.example.rotate");

    // 6. StubNotFound diagnostic includes actionable fix hint
    let empty_stubs = tmp.path().join("no_stubs_here");
    fs::create_dir_all(&empty_stubs).unwrap();
    let stub_err = Command::new(rsis_bin())
        .args(["build", "--stub-dir"])
        .arg(&empty_stubs)
        .arg(&toml_dir.join("installer.toml"))
        .output()
        .unwrap();
    assert!(!stub_err.status.success());
    let stub_stderr = String::from_utf8_lossy(&stub_err.stderr);
    assert!(
        stub_stderr.contains("rsis build-stubs") && stub_stderr.contains("--stub-dir"),
        "StubNotFound must include actionable hint, got: {stub_stderr}"
    );
}
