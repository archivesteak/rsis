//! End-to-end integration tests for the `rsis` CLI binary.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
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
fn makensis_version_hdrinfo_and_cmdhelp() {
    // 1. /VERSION -> exact "v3.12"
    let ver = Command::new(rsis_bin())
        .arg("/VERSION")
        .output()
        .expect("run /VERSION");
    assert_success(&ver, "/VERSION");
    assert_eq!(String::from_utf8_lossy(&ver.stdout), "v3.12");

    // 2. /HDRINFO + pre-defined /D symbol
    let hdr = Command::new(rsis_bin())
        .args(["/DCUSTOM_CLI_SYM=42", "/HDRINFO"])
        .output()
        .expect("run /HDRINFO");
    assert_success(&hdr, "/HDRINFO");
    let hdr_out = String::from_utf8_lossy(&hdr.stdout);
    assert!(hdr_out.contains("Size of first header is 28 bytes."));
    assert!(hdr_out.contains("Size of main header is 300 bytes."));
    assert!(hdr_out.contains("Size of each section is 2072 bytes."));
    assert!(hdr_out.contains("Size of each page is 64 bytes."));
    assert!(hdr_out.contains("Size of each instruction is 28 bytes."));
    assert!(hdr_out.contains("Defined symbols:"));
    assert!(hdr_out.contains("NSIS_VERSION=v3.12"));
    assert!(hdr_out.contains("NSIS_UNICODE"));
    assert!(hdr_out.contains("CUSTOM_CLI_SYM=42"));

    // 3. /CMDHELP (all commands)
    let all_help = Command::new(rsis_bin())
        .arg("/CMDHELP")
        .output()
        .expect("run /CMDHELP");
    assert_success(&all_help, "/CMDHELP");
    let all_text = String::from_utf8_lossy(&all_help.stdout);
    assert!(all_text.contains("OutFile install_output.exe"));
    assert!(all_text.contains("File [/nonfatal]"));
    assert!(all_text.contains("!define [/ifndef | /redef]"));

    // 4. /CMDHELP <specific command> (case-insensitive) + default logo on verbosity 4
    let file_help = Command::new(rsis_bin())
        .args(["/CMDHELP", "file"])
        .output()
        .expect("run /CMDHELP file");
    assert_success(&file_help, "/CMDHELP file");
    let file_text = String::from_utf8_lossy(&file_help.stdout);
    assert!(
        file_text.contains("MakeNSIS v3.12"),
        "expected default MakeNSIS logo in stdout, got:\n{file_text}"
    );
    assert!(
        file_text.contains("Usage: File "),
        "expected Usage: File in stdout, got:\n{file_text}"
    );

    // 4b. /CMDHELP followed by another option switch must NOT greedily consume the switch
    let cmdhelp_opt = Command::new(rsis_bin())
        .args(["/CMDHELP", "/V3"])
        .output()
        .expect("run /CMDHELP /V3");
    assert_success(&cmdhelp_opt, "/CMDHELP /V3");
    assert!(String::from_utf8_lossy(&cmdhelp_opt.stdout).contains("OutFile install_output.exe"));

    // 5. /CMDHELP <invalid> -> non-zero exit
    let bad_help = Command::new(rsis_bin())
        .args(["/CMDHELP", "NoSuchNsisCommand"])
        .output()
        .expect("run /CMDHELP invalid");
    assert!(!bad_help.status.success());
    let bad_err = String::from_utf8_lossy(&bad_help.stderr);
    assert!(bad_err.contains("Invalid command \"NoSuchNsisCommand\""));
}

#[test]
fn makensis_defines_inline_x_log_and_compile_with_rust_stubs() {
    let stubs_dir = workspace_stubs_dir();
    assert!(
        stubs_dir.is_dir(),
        "expected Rust stubs at {}",
        stubs_dir.display()
    );

    let tmp = TempDir::new().expect("tempdir");
    let payload_file = tmp.path().join("hello.txt");
    fs::write(&payload_file, b"Hello from makensis compatibility test!").expect("write payload");

    let script_path = tmp.path().join("demo.nsi");
    fs::write(
        &script_path,
        r#"
Name "${APP_NAME} ${APP_VER}"
InstallDir "$TEMP\MakensisDemo"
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

    let out_exe = tmp.path().join("makensis_out.exe");
    let log_file = tmp.path().join("build.log");

    let output = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .arg("/V4")
        .arg(format!("/O{}", log_file.display()))
        .arg("/NOCONFIG")
        .arg("/DAPP_NAME=MakensisCompatApp")
        .arg("/DAPP_VER=3.12")
        .arg(format!("/XOutFile \"{}\"", out_exe.display()))
        .arg(&script_path)
        .output()
        .expect("run rsis in makensis mode");
    assert_success(&output, "makensis compile");

    assert!(out_exe.is_file(), "expected output exe at {}", out_exe.display());
    let log_text = fs::read_to_string(&log_file).expect("read log file");
    assert!(log_text.contains("Command line defined: \"APP_NAME=MakensisCompatApp\""));
    assert!(log_text.contains("Output:"));
    assert!(log_text.contains("Total size:"));

    // Verify generated installer via `rsis inspect --json`
    let inspect = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&out_exe)
        .output()
        .expect("run rsis inspect --json");
    assert_success(&inspect, "inspect makensis output");

    let report: Value = serde_json::from_slice(&inspect.stdout).expect("parse inspect JSON");
    assert_eq!(report["pe"]["format"], "PE32");
    assert_eq!(report["pe"]["machine"], "i386");
    assert_eq!(report["pe"]["stub_checksum_valid"], true);
    assert_eq!(report["overlay"]["crc_verified"], true);
    assert_eq!(report["header"]["target"], "x86-unicode");
    assert_eq!(report["blocks"]["entries"]["has_write_uninstaller"], true);
    assert!(report["blocks"]["pages"].as_array().unwrap().len() >= 2);
    assert!(!report["blocks"]["sections"].as_array().unwrap().is_empty());
    assert!(report["datablock"]["entry_count"].as_u64().unwrap() >= 1);

    let lt0 = &report["blocks"]["lang_tables"][0];
    assert_eq!(lt0["lang_id"], 1033);
    assert_eq!(lt0["name"], "MakensisCompatApp 3.12");
}

#[test]
fn makensis_stdin_nocd_noconfig_and_multiple_scripts() {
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
        .write_all(
            b"Name \"${STDIN_TITLE}\"\nSection \"Main\"\n  DetailPrint \"hi\"\nSectionEnd\n",
        )
        .expect("write stdin script");
    let stdin_res = child.wait_with_output().expect("wait stdin");
    assert_success(&stdin_res, "makensis stdin");
    assert!(stdin_out.is_file());

    // 2. Multiple scripts + default cd vs /NOCD
    let script_dir = tmp.path().join("scripts");
    let other_cwd = tmp.path().join("caller_cwd");
    fs::create_dir_all(&script_dir).expect("mkdir scripts");
    fs::create_dir_all(&other_cwd).expect("mkdir cwd");

    let part1 = script_dir.join("part1.nsi");
    let part2 = script_dir.join("part2.nsi");
    fs::write(&part1, "Name \"MultiPart\"\nOutFile \"multi.exe\"\n").expect("write part1");
    fs::write(
        &part2,
        "Section \"Core\"\n  DetailPrint \"from part2\"\nSectionEnd\n",
    )
    .expect("write part2");

    // Default (cd to script dir) -> writes scripts/multi.exe
    let cd_res = Command::new(rsis_bin())
        .current_dir(&other_cwd)
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .arg("/NOCONFIG")
        .arg(&part1)
        .arg(&part2)
        .output()
        .expect("run multi-script with default cd");
    assert_success(&cd_res, "multi-script default cd");
    assert!(script_dir.join("multi.exe").is_file());
    assert!(!other_cwd.join("multi.exe").exists());

    // With /NOCD -> writes caller_cwd/multi.exe
    let nocd_res = Command::new(rsis_bin())
        .current_dir(&other_cwd)
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .arg("/NOCONFIG")
        .arg("/NOCD")
        .arg(&part1)
        .arg(&part2)
        .output()
        .expect("run multi-script with /NOCD");
    assert_success(&nocd_res, "multi-script /NOCD");
    assert!(other_cwd.join("multi.exe").is_file());

    // 3. nsisconf.nsh loading vs /NOCONFIG
    let fake_nsis = tmp.path().join("fake_nsis");
    fs::create_dir_all(&fake_nsis).expect("mkdir fake_nsis");
    fs::write(
        fake_nsis.join("nsisconf.nsh"),
        "!define LOADED_FROM_CONF \"1\"\n",
    )
    .expect("write nsisconf.nsh");

    let conf_script = tmp.path().join("check_conf.nsi");
    fs::write(
        &conf_script,
        r#"
!ifdef LOADED_FROM_CONF
  Name "ConfLoaded"
!else
  Name "ConfSkipped"
!endif
Section "S"
  Nop
SectionEnd
"#,
    )
    .expect("write check_conf.nsi");

    let with_conf_exe = tmp.path().join("with_conf.exe");
    let res_with = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .env("NSISDIR", &fake_nsis)
        .env_remove("RSISDIR")
        .arg(format!("/XOutFile \"{}\"", with_conf_exe.display()))
        .arg(&conf_script)
        .output()
        .expect("run with nsisconf");
    assert_success(&res_with, "with nsisconf");

    let inspect_with = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&with_conf_exe)
        .output()
        .expect("inspect with_conf");
    assert_success(&inspect_with, "inspect with_conf");
    let json_with: Value = serde_json::from_slice(&inspect_with.stdout).unwrap();
    assert_eq!(json_with["blocks"]["lang_tables"][0]["name"], "ConfLoaded");

    let no_conf_exe = tmp.path().join("no_conf.exe");
    let res_no = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .env("NSISDIR", &fake_nsis)
        .env_remove("RSISDIR")
        .arg("/NOCONFIG")
        .arg(format!("/XOutFile \"{}\"", no_conf_exe.display()))
        .arg(&conf_script)
        .output()
        .expect("run with /NOCONFIG");
    assert_success(&res_no, "with /NOCONFIG");

    let inspect_no = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&no_conf_exe)
        .output()
        .expect("inspect no_conf");
    assert_success(&inspect_no, "inspect no_conf");
    let json_no: Value = serde_json::from_slice(&inspect_no.stdout).unwrap();
    assert_eq!(json_no["blocks"]["lang_tables"][0]["name"], "ConfSkipped");
}

#[test]
fn build_nsi_x64_lzma_solid_and_inspect() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    fs::write(tmp.path().join("payload.dat"), b"LZMA solid test payload ".repeat(32))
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
    assert_eq!(v["pe"]["stub_checksum_valid"], true);
    assert_eq!(v["overlay"]["crc_verified"], true);
    assert_eq!(v["compression"]["codec"], "lzma");
    assert_eq!(v["compression"]["solid"], true);
    assert_eq!(v["header"]["is_64bit"], true);
    assert_eq!(v["header"]["unicode"], true);
    assert_eq!(v["header"]["target"], "amd64-unicode");
    assert_eq!(v["header"]["has_bg_gradient"], true);
    assert!(v["blocks"]["pages"].as_array().unwrap().len() >= 2);
    assert_eq!(v["blocks"]["sections"][0]["name"], "Core Files");
    assert!(v["blocks"]["entries"]["count"].as_u64().unwrap() >= 2);
    assert!(v["blocks"]["strings"]["bytes"].as_u64().unwrap() > 0);
    assert_eq!(v["blocks"]["lang_tables"][0]["name"], "ModernRsis64");
    assert_eq!(v["blocks"]["bg_font"]["face_name"], "Arial");
    assert_eq!(v["datablock"]["entry_count"], 1);

    // Inspect human report
    let inspect_human = Command::new(rsis_bin())
        .arg("inspect")
        .arg(&out_exe)
        .output()
        .expect("run rsis inspect human");
    assert_success(&inspect_human, "inspect human x64");
    let human_text = String::from_utf8_lossy(&inspect_human.stdout);
    assert!(human_text.contains("[PE Metadata]"));
    assert!(human_text.contains("[NSIS Overlay]"));
    assert!(human_text.contains("CRC32:"));
    assert!(human_text.contains("verified OK"));
    assert!(human_text.contains("[Blocks]"));
    assert!(human_text.contains("Core Files"));
}

#[test]
fn dump_ir_to_ir_json_and_json_lang_build_roundtrip_zero_nsi_zero_nlf() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. Author a minimal .nsi script and dump it to `.ir.json`
    let asset_path = tmp.path().join("readme.txt");
    fs::write(&asset_path, b"Pure IR+JSON roundtrip asset").expect("write asset");

    let nsi_path = tmp.path().join("original.nsi");
    fs::write(
        &nsi_path,
        r#"
Name "RoundtripApp"
OutFile "roundtrip_default.exe"
InstallDir "$TEMP\RoundtripApp"
Page instfiles

Section "Main"
  SetOutPath "$INSTDIR"
  File "readme.txt"
SectionEnd
"#,
    )
    .expect("write original.nsi");

    let ir_json_path = tmp.path().join("roundtrip.ir.json");
    let dump_out = Command::new(rsis_bin())
        .arg("dump-ir")
        .arg(&nsi_path)
        .arg("--no-config")
        .arg("-o")
        .arg(&ir_json_path)
        .output()
        .expect("run rsis dump-ir -o");
    assert_success(&dump_out, "dump-ir -o");
    assert!(ir_json_path.is_file());

    // Also verify `dump-ir` to stdout emits valid JSON
    let dump_stdout = Command::new(rsis_bin())
        .arg("dump-ir")
        .arg(&nsi_path)
        .arg("--no-config")
        .output()
        .expect("run rsis dump-ir stdout");
    assert_success(&dump_stdout, "dump-ir stdout");
    let dumped_val: Value =
        serde_json::from_slice(&dump_stdout.stdout).expect("dump-ir stdout is valid JSON");
    assert_eq!(dumped_val["config"]["name"], "RoundtripApp");

    // 2. Delete the `.nsi` file and create an empty NSIS dir to prove ZERO `.nsi` and ZERO `.nlf` at build time!
    fs::remove_file(&nsi_path).expect("remove original.nsi");
    assert!(!nsi_path.exists());
    let empty_nsis_dir = tmp.path().join("empty_nsis");
    fs::create_dir_all(&empty_nsis_dir).expect("mkdir empty_nsis");

    // 3. Create a pure JSON language spec (German, LANGID 1031) via `JsonLanguageSource` — zero `.nlf`!
    let german_spec = ProgrammaticLanguageSource::from_english(1031)
        .name("German")
        .string(NlfStringId::Branding, "RSIS JSON-Lang Test %s")
        .string(NlfStringId::Caption, "$(^Name) Einrichtung")
        .build();
    let lang_json_path = tmp.path().join("german.lang.json");
    JsonLanguageSource::write_spec_to_path(&german_spec, &lang_json_path)
        .expect("write german.lang.json");

    // 4. Build directly from `.ir.json` + `--lang-source json --lang-file german.lang.json`
    let built_exe = tmp.path().join("from_ir_json.exe");
    let build_out = Command::new(rsis_bin())
        .arg("build")
        .arg(&ir_json_path)
        .args(["--frontend", "ir-json"])
        .args(["--lang-source", "json"])
        .arg("--lang-file")
        .arg(&lang_json_path)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--nsis-dir")
        .arg(&empty_nsis_dir)
        .arg("-o")
        .arg(&built_exe)
        .output()
        .expect("run rsis build --frontend ir-json");
    assert_success(&build_out, "build ir-json + json lang");
    assert!(built_exe.is_file());

    let build_stdout = String::from_utf8_lossy(&build_out.stdout);
    assert!(build_stdout.contains("Frontend:    ir-json"));
    assert!(build_stdout.contains("1031"));

    // 5. Inspect built executable and verify German JSON language table & payload
    let inspect = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&built_exe)
        .output()
        .expect("inspect roundtrip exe");
    assert_success(&inspect, "inspect roundtrip exe");

    let rep: Value = serde_json::from_slice(&inspect.stdout).expect("parse roundtrip inspect JSON");
    assert_eq!(rep["overlay"]["crc_verified"], true);
    assert_eq!(rep["datablock"]["entry_count"], 1);
    let lang_tables = rep["blocks"]["lang_tables"].as_array().expect("lang_tables array");
    assert!(
        lang_tables.len() >= 2,
        "expected default English + loaded German table, got {lang_tables:?}"
    );
    let german_lt = lang_tables
        .iter()
        .find(|t| t["lang_id"] == 1031)
        .expect("German LANGID 1031 table present");
    assert_eq!(german_lt["branding"], "RSIS JSON-Lang Test v3.12");
    assert_eq!(german_lt["caption"], "RoundtripApp Einrichtung");
}

#[test]
fn build_invalid_nsi_reports_file_line_and_fails() {
    let tmp = TempDir::new().expect("tempdir");
    let bad_nsi = tmp.path().join("broken.nsi");
    fs::write(
        &bad_nsi,
        "Name \"Broken\"\nOutFile \"broken.exe\"\nSection \"S\"\n  DefinitelyNotAValidCommand 1 2 3\nSectionEnd\n",
    )
    .expect("write broken.nsi");

    let out = Command::new(rsis_bin())
        .arg("build")
        .arg(&bad_nsi)
        .arg("--no-config")
        .output()
        .expect("run rsis build broken.nsi");

    assert!(!out.status.success(), "expected non-zero exit code");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("broken.nsi:4"),
        "expected file:line diagnostic in stderr, got:\n{stderr}"
    );
}

#[test]
fn build_does_not_write_into_protected_nsis_examples_dir() {
    let example1 = Path::new(r"D:\NSIS\Examples\example1.nsi");
    if !example1.is_file() {
        return;
    }

    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");
    let forbidden_target = Path::new(r"D:\NSIS\Examples\example1.exe");
    let existed_before = forbidden_target.exists();

    let out = Command::new(rsis_bin())
        .current_dir(tmp.path())
        .arg("build")
        .arg(example1)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .output()
        .expect("run rsis build D:\\NSIS\\Examples\\example1.nsi");
    assert_success(&out, "build example1.nsi without -o");

    // Relative OutFile "example1.exe" must land in caller CWD, NOT D:\NSIS\Examples\
    assert!(
        tmp.path().join("example1.exe").is_file(),
        "expected example1.exe in caller temp CWD"
    );
    if !existed_before {
        assert!(
            !forbidden_target.exists(),
            "must NOT write relative out_file into D:\\NSIS\\Examples\\"
        );
    }
}

#[test]
fn build_ansi_bzip2_auto_ir_json_and_inspect_crc_failure() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. ANSI + bzip2 non-solid installer
    let ansi_nsi = tmp.path().join("ansi_bz2.nsi");
    fs::write(
        &ansi_nsi,
        r#"
Unicode false
SetCompressor bzip2
Name "AnsiBzip2App"
OutFile "ansi_bz2.exe"
Page instfiles

Section "Main"
  DetailPrint "hello ansi"
SectionEnd
"#,
    )
    .expect("write ansi_bz2.nsi");

    let ansi_exe = tmp.path().join("ansi_bz2_out.exe");
    let build_ansi = Command::new(rsis_bin())
        .arg("build")
        .arg(&ansi_nsi)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&ansi_exe)
        .output()
        .expect("build ansi bzip2");
    assert_success(&build_ansi, "build ansi bzip2");

    let inspect_ansi = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&ansi_exe)
        .output()
        .expect("inspect ansi bzip2");
    assert_success(&inspect_ansi, "inspect ansi bzip2");
    let v: Value = serde_json::from_slice(&inspect_ansi.stdout).unwrap();
    assert_eq!(v["header"]["unicode"], false);
    assert_eq!(v["header"]["target"], "x86-ansi");
    assert_eq!(v["compression"]["codec"], "bzip2");
    assert_eq!(v["compression"]["solid"], false);
    assert_eq!(v["overlay"]["crc_verified"], true);

    // 2. Corrupt trailing CRC32 byte and verify `rsis inspect` fails cleanly
    let corrupt_exe = tmp.path().join("corrupt.exe");
    let mut bytes = fs::read(&ansi_exe).expect("read ansi exe");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&corrupt_exe, &bytes).expect("write corrupt exe");

    let inspect_bad = Command::new(rsis_bin())
        .arg("inspect")
        .arg(&corrupt_exe)
        .output()
        .expect("inspect corrupt exe");
    assert!(!inspect_bad.status.success());
    let bad_err = String::from_utf8_lossy(&inspect_bad.stderr);
    assert!(
        bad_err.to_ascii_lowercase().contains("crc"),
        "expected CRC error, got:\n{bad_err}"
    );

    // 2b. `rsis inspect --ignore-crc --json` inspects corrupted exe and reports crc_verified=false
    let inspect_ignored = Command::new(rsis_bin())
        .args(["inspect", "--ignore-crc", "--json"])
        .arg(&corrupt_exe)
        .output()
        .expect("inspect --ignore-crc corrupt exe");
    assert_success(&inspect_ignored, "inspect --ignore-crc corrupt exe");
    let iv: Value = serde_json::from_slice(&inspect_ignored.stdout).unwrap();
    assert_eq!(iv["overlay"]["crc_enabled"], true);
    assert_eq!(iv["overlay"]["crc_verified"], false);
    assert_eq!(iv["header"]["target"], "x86-ansi");
    assert_eq!(iv["compression"]["codec"], "bzip2");

    // 3. Verify `--frontend auto` on `.ir.json` and `--lang-source auto` on `.json`
    let ir_path = tmp.path().join("auto.ir.json");
    let dump = Command::new(rsis_bin())
        .arg("dump-ir")
        .arg(&ansi_nsi)
        .arg("--no-config")
        .arg("-o")
        .arg(&ir_path)
        .output()
        .expect("dump auto.ir.json");
    assert_success(&dump, "dump auto.ir.json");

    let fr_spec = ProgrammaticLanguageSource::from_english(1036)
        .name("French")
        .string(NlfStringId::Branding, "RSIS Auto JSON %s")
        .build();
    let fr_json = tmp.path().join("french.json");
    JsonLanguageSource::write_spec_to_path(&fr_spec, &fr_json).expect("write french.json");

    let auto_exe = tmp.path().join("auto_built.exe");
    let build_auto = Command::new(rsis_bin())
        .arg("build")
        .arg(&ir_path)
        .arg("--lang-file")
        .arg(&fr_json)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("-o")
        .arg(&auto_exe)
        .output()
        .expect("build auto ir-json + auto lang json");
    assert_success(&build_auto, "build auto ir-json");
    assert!(String::from_utf8_lossy(&build_auto.stdout).contains("Frontend:    ir-json"));

    let inspect_auto = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&auto_exe)
        .output()
        .expect("inspect auto exe");
    assert_success(&inspect_auto, "inspect auto exe");
    let av: Value = serde_json::from_slice(&inspect_auto.stdout).unwrap();
    let lts = av["blocks"]["lang_tables"].as_array().unwrap();
    assert!(lts.iter().any(|t| t["lang_id"] == 1036));
}

#[test]
fn makensis_verbosity_wx_charsets_pause_and_build_stubs_validation() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. /V0 suppresses output, dash prefix -VERSION works
    let dash_ver = Command::new(rsis_bin())
        .arg("-VERSION")
        .output()
        .expect("run -VERSION");
    assert_success(&dash_ver, "-VERSION");
    assert_eq!(String::from_utf8_lossy(&dash_ver.stdout), "v3.12");

    let quiet_hdr = Command::new(rsis_bin())
        .args(["/V0", "/HDRINFO"])
        .output()
        .expect("run /V0 /HDRINFO");
    assert_success(&quiet_hdr, "/V0 /HDRINFO");
    assert!(quiet_hdr.stdout.is_empty());

    // 2. /WX treats `!warning` as error
    let warn_nsi = tmp.path().join("warn.nsi");
    fs::write(
        &warn_nsi,
        "!warning \"test warning\"\nName \"W\"\nOutFile \"w.exe\"\nSection \"S\"\n  Nop\nSectionEnd\n",
    )
    .expect("write warn.nsi");

    let wx_res = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .args(["/NOCONFIG", "/WX"])
        .arg(&warn_nsi)
        .output()
        .expect("run /WX");
    assert!(!wx_res.status.success());

    // 3. /OUTPUTCHARSET UTF8SIG + /O<log> writes UTF-8 BOM
    let bom_log = tmp.path().join("bom.log");
    let bom_res = Command::new(rsis_bin())
        .arg("/OUTPUTCHARSET")
        .arg("UTF8SIG")
        .arg(format!("/O{}", bom_log.display()))
        .arg("/HDRINFO")
        .output()
        .expect("run /OUTPUTCHARSET UTF8SIG");
    assert_success(&bom_res, "/OUTPUTCHARSET UTF8SIG");
    let bom_bytes = fs::read(&bom_log).expect("read bom.log");
    assert!(bom_bytes.starts_with(&[0xEF, 0xBB, 0xBF]));

    // 4. /PAUSE prompts and exits cleanly on newline
    let mut pause_child = Command::new(rsis_bin())
        .args(["/PAUSE", "/VERSION"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn /PAUSE");
    pause_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"\n")
        .unwrap();
    let pause_out = pause_child.wait_with_output().expect("wait /PAUSE");
    assert_success(&pause_out, "/PAUSE /VERSION");
    let pause_str = String::from_utf8_lossy(&pause_out.stdout);
    assert!(pause_str.contains("v3.12"));
    assert!(
        pause_str.contains("MakeNSIS done - hit enter to close..."),
        "expected /PAUSE prompt in stdout, got:\n{pause_str}"
    );

    // 5. `rsis build-stubs` rejects invalid architecture cleanly
    let bad_arch = Command::new(rsis_bin())
        .args(["build-stubs", "--arches", "mips64"])
        .output()
        .expect("run build-stubs invalid arch");
    assert!(!bad_arch.status.success());
    assert!(String::from_utf8_lossy(&bad_arch.stderr).contains("unsupported stub architecture"));
}

#[test]
fn build_arch_x64_sets_nsis_ptr_size_8_and_prints_solid_setcompress_off_warning() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    fs::write(tmp.path().join("data.txt"), b"x64 arch override test").expect("write data.txt");
    let script_path = tmp.path().join("check_x64_arch.nsi");
    fs::write(
        &script_path,
        r#"
!if ${NSIS_PTR_SIZE} != 8
  !error "expected NSIS_PTR_SIZE=8 when --arch x64 is passed"
!endif
!if "${NSIS_CPU}" != "amd64"
  !error "expected NSIS_CPU=amd64 when --arch x64 is passed"
!endif

SetCompressor /SOLID zlib
SetCompress off
Name "PtrSize=${NSIS_PTR_SIZE}"
OutFile "ignored.exe"
Page instfiles

Section "Main"
  SetOutPath "$INSTDIR"
  File "data.txt"
SectionEnd
"#,
    )
    .expect("write check_x64_arch.nsi");

    let out_exe = tmp.path().join("arch_x64.exe");
    let out = Command::new(rsis_bin())
        .arg("build")
        .arg(&script_path)
        .args(["--arch", "x64"])
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&out_exe)
        .output()
        .expect("run rsis build --arch x64");
    assert_success(&out, "rsis build --arch x64");
    assert!(out_exe.is_file());

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("SetCompress off") && stderr.contains("whole compression"),
        "expected SetCompress off + solid warning in stderr, got:\n{stderr}"
    );

    let inspect = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&out_exe)
        .output()
        .expect("inspect arch_x64.exe");
    assert_success(&inspect, "inspect arch_x64.exe");
    let v: Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(v["header"]["target"], "amd64-unicode");
    assert_eq!(v["blocks"]["lang_tables"][0]["name"], "PtrSize=8");
}

#[test]
fn makensis_ppo_safeppo_post_script_switches_nsisconfdir_and_escaped_defines() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. /SAFEPPO blocks `!system` without executing it and emits preprocessed lines cleanly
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
    assert!(
        !side_effect.exists(),
        "/SAFEPPO must NOT execute !system (created '{}')",
        side_effect.display()
    );
    assert!(
        !tmp.path().join("never_built.exe").exists(),
        "/SAFEPPO must not build an output executable"
    );
    let safe_stdout = String::from_utf8_lossy(&safe_res.stdout);
    assert!(
        !safe_stdout.contains("MakeNSIS v3.12"),
        "/SAFEPPO must suppress logo banner, got:\n{safe_stdout}"
    );
    assert!(safe_stdout.contains("Name \"SafePpoApp\""));
    assert!(safe_stdout.contains("DetailPrint \"Hello SafePpoApp\""));
    assert!(!safe_stdout.contains("DeadBranch"));
    assert!(safe_stdout.contains("!system"));

    // 2. /PPO executes safe + unsafe preprocessor directives and emits preprocessed lines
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
    assert!(ppo_marker.is_file(), "/PPO should execute !appendfile");
    assert!(!tmp.path().join("never_built_ppo.exe").exists());
    let ppo_stdout = String::from_utf8_lossy(&ppo_res.stdout);
    assert!(ppo_stdout.contains("Name \"FullPpoOk\""));
    assert!(ppo_stdout.contains("DetailPrint \"FullPpoOk\""));
    assert!(!ppo_stdout.contains("!appendfile"));

    // 3. Post-script /WX and /O<log> (switches AFTER script path!)
    let warn_script = tmp.path().join("post_warn.nsi");
    fs::write(
        &warn_script,
        "!warning \"post-script wx test\"\nName \"PostSw\"\nOutFile \"post_sw.exe\"\nSection \"S\"\n  Nop\nSectionEnd\n",
    )
    .expect("write post_warn.nsi");
    let post_log = tmp.path().join("post_switches.log");
    let post_res = Command::new(rsis_bin())
        .current_dir(tmp.path())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .arg("/NOCONFIG")
        .arg(&warn_script)
        .arg("/WX")
        .arg(format!("/O{}", post_log.display()))
        .output()
        .expect("run post-script /WX /O");
    assert!(
        !post_res.status.success(),
        "post-script /WX should fail build on !warning"
    );
    let post_log_text = fs::read_to_string(&post_log).expect("read post_switches.log");
    assert!(
        post_log_text.contains("post-script wx test"),
        "expected warning in post-script /O log, got:\n{post_log_text}"
    );

    // 4. NSISCONFDIR single-load (no `/redef` -> would error if loaded twice!)
    let conf_dir = tmp.path().join("custom_conf");
    fs::create_dir_all(&conf_dir).expect("mkdir custom_conf");
    fs::write(
        conf_dir.join("nsisconf.nsh"),
        "!define ONLY_DEFINED_ONCE \"SINGLE_LOAD_OK\"\n",
    )
    .expect("write custom nsisconf.nsh");
    let conf_check_script = tmp.path().join("conf_once.nsi");
    fs::write(
        &conf_check_script,
        r#"
!ifndef ONLY_DEFINED_ONCE
  !error "NSISCONFDIR/nsisconf.nsh was not loaded"
!endif
Name "${ONLY_DEFINED_ONCE}"
Section "S"
  Nop
SectionEnd
"#,
    )
    .expect("write conf_once.nsi");
    let conf_exe = tmp.path().join("conf_once.exe");
    let conf_res = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .env("NSISCONFDIR", &conf_dir)
        .arg(format!("/XOutFile \"{}\"", conf_exe.display()))
        .arg(&conf_check_script)
        .output()
        .expect("run with NSISCONFDIR");
    assert_success(&conf_res, "NSISCONFDIR single-load");

    // 5. Escaped `$` in synthesized driver `/D` value (after `/X` so it goes through driver script)
    let esc_script = tmp.path().join("esc_def.nsi");
    fs::write(
        &esc_script,
        "Name \"${RAW_DOLLAR}\"\nSection \"S\"\n  Nop\nSectionEnd\n",
    )
    .expect("write esc_def.nsi");
    let esc_exe = tmp.path().join("esc_def.exe");
    let esc_res = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .arg("/NOCONFIG")
        .arg(format!("/XOutFile \"{}\"", esc_exe.display()))
        .arg("/DRAW_DOLLAR=Cost $100 ${LITERAL}")
        .arg(&esc_script)
        .output()
        .expect("run escaped /D in driver");
    assert_success(&esc_res, "escaped /D in driver");
    let esc_inspect = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&esc_exe)
        .output()
        .expect("inspect esc_def.exe");
    assert_success(&esc_inspect, "inspect esc_def.exe");
    let ev: Value = serde_json::from_slice(&esc_inspect.stdout).unwrap();
    assert_eq!(ev["blocks"]["lang_tables"][0]["name"], "Cost $100 ${LITERAL}");
}

#[test]
fn inspect_uninstaller_reports_un_callback_names() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    let script = tmp.path().join("un_cbs.nsi");
    fs::write(
        &script,
        r#"
Name "UninstCallbackInspect"
OutFile "inst.exe"
RequestExecutionLevel user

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
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Nop
SectionEnd
"#,
    )
    .expect("write un_cbs.nsi");

    let inst_exe = tmp.path().join("un_cbs_inst.exe");
    let build = Command::new(rsis_bin())
        .arg("build")
        .arg(&script)
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&inst_exe)
        .output()
        .expect("build un_cbs");
    assert_success(&build, "build un_cbs");

    let install_dir = tmp.path().join("inst_out");
    let mut cmd = Command::new(&inst_exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.raw_arg(format!("/S /D={}", install_dir.display()));
    }
    let run = cmd.output().expect("run un_cbs_inst.exe");
    assert_success(&run, "run un_cbs_inst.exe");

    let uninst_exe = install_dir.join("Uninstall.exe");
    assert!(uninst_exe.is_file(), "Uninstall.exe not generated");

    let inspect = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&uninst_exe)
        .output()
        .expect("inspect Uninstall.exe");
    assert_success(&inspect, "inspect Uninstall.exe");

    let v: Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(v["overlay"]["is_uninstall"], true);
    let cbs = v["header"]["callbacks"]
        .as_object()
        .expect("callbacks object");
    assert!(cbs.contains_key("un.onInit"), "missing un.onInit: {cbs:?}");
    assert!(
        cbs.contains_key("un.onUninstSuccess"),
        "missing un.onUninstSuccess: {cbs:?}"
    );
    assert!(
        cbs.contains_key("un.onUninstFailed"),
        "missing un.onUninstFailed: {cbs:?}"
    );
    assert!(!cbs.contains_key(".onInit"));
    assert!(!cbs.contains_key(".onInstSuccess"));
}

#[test]
fn build_reproducible_produces_byte_identical_outputs() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    let payload = tmp.path().join("asset.txt");
    fs::write(&payload, b"Reproducible payload contents 12345").expect("write asset.txt");

    let script = tmp.path().join("repro.nsi");
    fs::write(
        &script,
        r#"
!define /utcdate BUILD_STAMP "%Y-%m-%dT%H:%M:%SZ"
Name "ReproApp ${__DATE__} ${__TIME__} ${BUILD_STAMP}"
OutFile "repro.exe"
InstallDir "$TEMP\ReproApp"
Page instfiles

Section "Main"
  SetOutPath "$INSTDIR"
  File "asset.txt"
  DetailPrint "Stamp=${BUILD_STAMP} TS=${__TIMESTAMP__}"
SectionEnd
"#,
    )
    .expect("write repro.nsi");

    let out1 = tmp.path().join("repro1.exe");
    let out2 = tmp.path().join("repro2.exe");

    let run1 = Command::new(rsis_bin())
        .env_remove("SOURCE_DATE_EPOCH")
        .arg("build")
        .arg(&script)
        .arg("--reproducible")
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&out1)
        .output()
        .expect("run reproducible build #1");
    assert_success(&run1, "reproducible build #1");

    // Re-write payload so its mtime advances before build #2.
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&payload, b"Reproducible payload contents 12345").expect("rewrite asset.txt");

    let run2 = Command::new(rsis_bin())
        .env_remove("SOURCE_DATE_EPOCH")
        .arg("build")
        .arg(&script)
        .arg("--reproducible")
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&out2)
        .output()
        .expect("run reproducible build #2");
    assert_success(&run2, "reproducible build #2");

    let bytes1 = fs::read(&out1).expect("read repro1.exe");
    let bytes2 = fs::read(&out2).expect("read repro2.exe");
    assert_eq!(
        bytes1, bytes2,
        "--reproducible without SOURCE_DATE_EPOCH must produce byte-identical installers"
    );

    // Explicit SOURCE_DATE_EPOCH overrides epoch 0 and stays byte-identical across runs.
    let out3 = tmp.path().join("repro_epoch_a.exe");
    let out4 = tmp.path().join("repro_epoch_b.exe");
    for dst in [&out3, &out4] {
        let out = Command::new(rsis_bin())
            .env("SOURCE_DATE_EPOCH", "1700000000")
            .arg("build")
            .arg(&script)
            .arg("--reproducible")
            .arg("--stub-dir")
            .arg(&stubs_dir)
            .arg("--no-config")
            .arg("-o")
            .arg(dst)
            .output()
            .expect("run reproducible build with SOURCE_DATE_EPOCH");
        assert_success(&out, "reproducible build with SOURCE_DATE_EPOCH");
    }
    let bytes3 = fs::read(&out3).expect("read repro_epoch_a.exe");
    let bytes4 = fs::read(&out4).expect("read repro_epoch_b.exe");
    assert_eq!(bytes3, bytes4, "SOURCE_DATE_EPOCH builds must be byte-identical");
    assert_ne!(
        bytes1, bytes3,
        "explicit SOURCE_DATE_EPOCH=1700000000 must differ from default epoch 0"
    );
}

#[test]
fn build_stats_and_inspect_breakdown_and_disasm() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    let file_a = tmp.path().join("alpha.bin");
    let file_b = tmp.path().join("beta.bin");
    let file_dup = tmp.path().join("alpha_copy.bin");
    let data_a = b"Alpha repeated data block for compression and dedup testing! ".repeat(64);
    let data_b = b"Beta distinct payload content 9876543210 ".repeat(32);
    fs::write(&file_a, &data_a).expect("write alpha.bin");
    fs::write(&file_b, &data_b).expect("write beta.bin");
    fs::write(&file_dup, &data_a).expect("write alpha_copy.bin");

    let script = tmp.path().join("inspect_rich.nsi");
    fs::write(
        &script,
        r#"
Name "InspectRichApp"
OutFile "inspect_rich.exe"
InstallDir "$TEMP\InspectRichApp"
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
    .expect("write inspect_rich.nsi");

    let out_exe = tmp.path().join("inspect_rich.exe");
    let build = Command::new(rsis_bin())
        .arg("build")
        .arg(&script)
        .arg("--stats")
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&out_exe)
        .output()
        .expect("run rsis build --stats");
    assert_success(&build, "rsis build --stats");

    let build_stdout = String::from_utf8_lossy(&build.stdout);
    assert!(build_stdout.contains("[Build Stats]"), "missing [Build Stats]:\n{build_stdout}");
    assert!(build_stdout.contains("PE stub:"), "missing PE stub:\n{build_stdout}");
    assert!(build_stdout.contains("PE .rsrc:"), "missing PE .rsrc:\n{build_stdout}");
    assert!(build_stdout.contains("Padding:"), "missing Padding:\n{build_stdout}");
    assert!(build_stdout.contains("Header:"), "missing Header:\n{build_stdout}");
    assert!(build_stdout.contains("Datablock:"), "missing Datablock:\n{build_stdout}");
    assert!(build_stdout.contains("Uninstaller:"), "missing Uninstaller:\n{build_stdout}");
    assert!(build_stdout.contains("Compression:"), "missing Compression:\n{build_stdout}");
    assert!(build_stdout.contains("Total EXE:"), "missing Total EXE:\n{build_stdout}");

    // Default `inspect --json` stays concise without disassembly/breakdown fields
    let default_json = Command::new(rsis_bin())
        .args(["inspect", "--json"])
        .arg(&out_exe)
        .output()
        .expect("inspect default json");
    assert_success(&default_json, "inspect default json");
    let dv: Value = serde_json::from_slice(&default_json.stdout).unwrap();
    assert!(dv.get("disassembly").is_none());
    assert!(dv.get("breakdown").is_none());

    // `inspect --disasm` human & JSON
    let disasm_human = Command::new(rsis_bin())
        .args(["inspect", "--disasm"])
        .arg(&out_exe)
        .output()
        .expect("inspect --disasm");
    assert_success(&disasm_human, "inspect --disasm");
    let disasm_text = String::from_utf8_lossy(&disasm_human.stdout);
    assert!(disasm_text.contains("[Disassembly]"), "missing [Disassembly]:\n{disasm_text}");
    assert!(disasm_text.contains(".onInit:"), "missing .onInit label:\n{disasm_text}");
    assert!(disasm_text.contains("section#0 \"Main\":"), "missing section label:\n{disasm_text}");
    assert!(disasm_text.contains("EW_CALL"), "missing EW_CALL:\n{disasm_text}");
    assert!(disasm_text.contains("EW_EXTRACTFILE"), "missing EW_EXTRACTFILE:\n{disasm_text}");
    assert!(disasm_text.contains("db@0x"), "missing datablock offset:\n{disasm_text}");
    assert!(disasm_text.contains("EW_WRITEUNINSTALLER"), "missing EW_WRITEUNINSTALLER:\n{disasm_text}");
    assert!(disasm_text.contains("Helper matched: $R0"), "missing resolved string/var:\n{disasm_text}");

    let disasm_json = Command::new(rsis_bin())
        .args(["inspect", "--disasm", "--breakdown", "--json"])
        .arg(&out_exe)
        .output()
        .expect("inspect --disasm --breakdown --json");
    assert_success(&disasm_json, "inspect --disasm --breakdown --json");
    let rv: Value = serde_json::from_slice(&disasm_json.stdout).unwrap();
    let disasm_arr = rv["disassembly"].as_array().expect("disassembly array");
    assert!(!disasm_arr.is_empty());
    assert!(disasm_arr.iter().any(|e| e["opcode"] == "EW_EXTRACTFILE"));

    let bd = &rv["breakdown"];
    assert!(bd["pe_stub_code_bytes"].as_u64().unwrap() > 0);
    assert!(bd["pe_rsrc_bytes"].as_u64().unwrap() > 0);
    assert_eq!(bd["first_header_bytes"], 28);
    assert!(bd["header_strings_bytes"].as_u64().unwrap() > 0);
    assert!(bd["header_lang_tables_bytes"].as_u64().unwrap() > 0);
    assert!(bd["embedded_uninstaller"].is_object());
    assert_eq!(bd["files"].as_array().unwrap().len(), 3);
    assert_eq!(bd["dedup_reference_count"], 1);
    assert_eq!(bd["dedup_saved_uncompressed_bytes"], data_a.len() as u64);

    // `inspect --breakdown` human output
    let bd_human = Command::new(rsis_bin())
        .args(["inspect", "--breakdown"])
        .arg(&out_exe)
        .output()
        .expect("inspect --breakdown");
    assert_success(&bd_human, "inspect --breakdown");
    let bd_text = String::from_utf8_lossy(&bd_human.stdout);
    assert!(bd_text.contains("[Breakdown]"), "missing [Breakdown]:\n{bd_text}");
    assert!(bd_text.contains("NB_STRINGS:"), "missing NB_STRINGS:\n{bd_text}");
    assert!(bd_text.contains("NB_LANGTABLES:"), "missing NB_LANGTABLES:\n{bd_text}");
    assert!(bd_text.contains("[DEDUP]"), "missing [DEDUP] marker:\n{bd_text}");
    assert!(bd_text.contains("Dedup savings:"), "missing Dedup savings:\n{bd_text}");
}

#[test]
fn warnings_as_errors_and_wx_leave_no_output_exe_and_skip_finalize() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // 1. Frontend `!warning` inside a macro -> rich snippet + callstack, no `.exe`
    let front_script = tmp.path().join("front_warn.nsi");
    fs::write(
        &front_script,
        r#"
!macro EMIT_WARN
  !warning "macro warning payload"
!macroend
Name "FrontWarn"
OutFile "front_warn.exe"
!insertmacro EMIT_WARN
Section "S"
  Nop
SectionEnd
"#,
    )
    .expect("write front_warn.nsi");

    let front_out = tmp.path().join("front_warn.exe");
    let front_res = Command::new(rsis_bin())
        .arg("build")
        .arg(&front_script)
        .arg("--warnings-as-errors")
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&front_out)
        .output()
        .expect("run build --warnings-as-errors on frontend warning");
    assert!(!front_res.status.success());
    assert!(
        !front_out.exists(),
        "failed --warnings-as-errors build must not leave output exe on disk"
    );
    let front_err = String::from_utf8_lossy(&front_res.stderr);
    assert!(
        front_err.contains("macro warning payload") && front_err.contains("from !insertmacro EMIT_WARN"),
        "expected rich warning + macro callstack in stderr, got:\n{front_err}"
    );

    // 2. Backend warning (`SetCompressor /SOLID` + `SetCompress off`) with `!finalize` marker:
    //    both `rsis build -Werror` AND `rsis /WX` must fail, leave NO `.exe`, and NOT run `!finalize`.
    let marker_build = tmp.path().join("finalize_should_not_run_build.txt");
    let back_script_build = tmp.path().join("back_warn_build.nsi");
    fs::write(
        &back_script_build,
        format!(
            r#"
SetCompressor /SOLID zlib
SetCompress off
!finalize 'cmd /c echo RAN > "{}"'
Name "BackWarnBuild"
OutFile "back_warn_build.exe"
Section "S"
  Nop
SectionEnd
"#,
            marker_build.display()
        ),
    )
    .expect("write back_warn_build.nsi");

    let back_out_build = tmp.path().join("back_warn_build.exe");
    let back_res_build = Command::new(rsis_bin())
        .arg("build")
        .arg(&back_script_build)
        .arg("-Werror")
        .arg("--stub-dir")
        .arg(&stubs_dir)
        .arg("--no-config")
        .arg("-o")
        .arg(&back_out_build)
        .output()
        .expect("run build -Werror on backend warning");
    assert!(!back_res_build.status.success());
    assert!(
        !back_out_build.exists(),
        "rsis build -Werror must NOT leave newly built .exe on disk after backend warning"
    );
    assert!(
        !marker_build.exists(),
        "rsis build -Werror must NOT run !finalize when backend warning gate fails"
    );

    let marker_wx = tmp.path().join("finalize_should_not_run_wx.txt");
    let back_script_wx = tmp.path().join("back_warn_wx.nsi");
    let back_out_wx = tmp.path().join("back_warn_wx.exe");
    fs::write(
        &back_script_wx,
        format!(
            r#"
SetCompressor /SOLID zlib
SetCompress off
!finalize 'cmd /c echo RAN > "{}"'
Name "BackWarnWx"
OutFile "{}"
Section "S"
  Nop
SectionEnd
"#,
            marker_wx.display(),
            back_out_wx.display()
        ),
    )
    .expect("write back_warn_wx.nsi");

    let back_res_wx = Command::new(rsis_bin())
        .env("RSIS_STUBS_DIR", &stubs_dir)
        .args(["/NOCONFIG", "/WX"])
        .arg(&back_script_wx)
        .output()
        .expect("run makensis /WX on backend warning");
    assert!(!back_res_wx.status.success());
    assert!(
        !back_out_wx.exists(),
        "makensis /WX must NOT leave newly built .exe on disk after backend warning"
    );
    assert!(
        !marker_wx.exists(),
        "makensis /WX must NOT run !finalize when backend warning gate fails"
    );
}

#[test]
fn diff_subcommand_reports_equal_and_changed_installers() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // Verify `rsis --help` lists `diff`
    let help = Command::new(rsis_bin())
        .arg("--help")
        .output()
        .expect("run rsis --help");
    assert_success(&help, "rsis --help");
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("diff"), "missing diff in --help:\n{help_out}");

    fs::write(tmp.path().join("p1.txt"), b"payload one").expect("write p1.txt");
    fs::write(tmp.path().join("p2.txt"), b"payload two with different length")
        .expect("write p2.txt");

    let script_a = tmp.path().join("a.nsi");
    fs::write(
        &script_a,
        r#"
Name "DiffApp"
OutFile "a.exe"
Page instfiles
Section "Main"
  SetOutPath "$INSTDIR"
  File "p1.txt"
  DetailPrint "hello A"
SectionEnd
"#,
    )
    .expect("write a.nsi");

    let script_b = tmp.path().join("b.nsi");
    fs::write(
        &script_b,
        r#"
Name "DiffAppChanged"
OutFile "b.exe"
Page directory
Page instfiles
Section "Main"
  SetOutPath "$INSTDIR"
  File "p2.txt"
  DetailPrint "hello B"
  Sleep 1
SectionEnd
"#,
    )
    .expect("write b.nsi");

    let exe_a1 = tmp.path().join("a1.exe");
    let exe_a2 = tmp.path().join("a2.exe");
    let exe_b = tmp.path().join("b.exe");

    for (script, out_exe) in [(&script_a, &exe_a1), (&script_a, &exe_a2), (&script_b, &exe_b)] {
        let res = Command::new(rsis_bin())
            .env_remove("SOURCE_DATE_EPOCH")
            .arg("build")
            .arg(script)
            .arg("--reproducible")
            .arg("--stub-dir")
            .arg(&stubs_dir)
            .arg("--no-config")
            .arg("-o")
            .arg(out_exe)
            .output()
            .expect("build diff fixture");
        assert_success(&res, "build diff fixture");
    }

    // 1. Structurally equivalent -> exit 0
    let eq_human = Command::new(rsis_bin())
        .arg("diff")
        .arg(&exe_a1)
        .arg(&exe_a2)
        .output()
        .expect("run rsis diff equal");
    assert_success(&eq_human, "rsis diff equal");
    assert!(String::from_utf8_lossy(&eq_human.stdout).contains("structurally equivalent"));

    let eq_json = Command::new(rsis_bin())
        .args(["diff", "--json"])
        .arg(&exe_a1)
        .arg(&exe_a2)
        .output()
        .expect("run rsis diff --json equal");
    assert_success(&eq_json, "rsis diff --json equal");
    let eq_val: Value = serde_json::from_slice(&eq_json.stdout).unwrap();
    assert_eq!(eq_val["equivalent"], true);
    assert_eq!(eq_val["diff_count"], 0);

    // 2. Changed installers -> exit 1 with structured diff JSON (and empty stderr)
    let ne_json = Command::new(rsis_bin())
        .args(["diff", "--json"])
        .arg(&exe_a1)
        .arg(&exe_b)
        .output()
        .expect("run rsis diff --json changed");
    assert_eq!(ne_json.status.code(), Some(1));
    assert!(
        ne_json.stderr.is_empty(),
        "expected empty stderr on structural diff, got: {}",
        String::from_utf8_lossy(&ne_json.stderr)
    );
    let ne_val: Value = serde_json::from_slice(&ne_json.stdout).unwrap();
    assert_eq!(ne_val["equivalent"], false);
    assert!(ne_val["diff_count"].as_u64().unwrap() > 0);
    let cats = ne_val["category_counts"].as_object().unwrap();
    assert!(cats.contains_key("pages"), "expected pages diff: {cats:?}");
    assert!(cats.contains_key("entries"), "expected entries diff: {cats:?}");
    assert!(cats.contains_key("strings"), "expected strings diff: {cats:?}");
    assert!(cats.contains_key("lang_tables"), "expected lang_tables diff: {cats:?}");
    assert!(cats.contains_key("datablock"), "expected datablock diff: {cats:?}");

    let ne_human = Command::new(rsis_bin())
        .arg("diff")
        .arg(&exe_a1)
        .arg(&exe_b)
        .output()
        .expect("run rsis diff human changed");
    assert_eq!(ne_human.status.code(), Some(1));
    let ne_text = String::from_utf8_lossy(&ne_human.stdout);
    assert!(ne_text.contains("[Pages]"), "missing [Pages]:\n{ne_text}");
    assert!(ne_text.contains("[Entries]"), "missing [Entries]:\n{ne_text}");
    assert!(ne_text.contains("[Datablock]"), "missing [Datablock]:\n{ne_text}");
}

#[test]
fn packhdr_uninstfinalize_and_finalize_hooks_execute_in_build_and_makensis() {
    let stubs_dir = workspace_stubs_dir();
    let tmp = TempDir::new().expect("tempdir");

    // Test in both `rsis build` and `makensis` compatibility mode
    for mode in ["build", "makensis"] {
        let dir = tmp.path().join(mode);
        fs::create_dir_all(&dir).expect("mkdir mode dir");

        let pack_marker = dir.join("packhdr_ran.txt");
        let uninst_marker = dir.join("uninstfinalize_ran.txt");
        let final_marker = dir.join("finalize_ran.txt");
        let out_exe = dir.join("hooked.exe");
        let script = dir.join("hooks.nsi");

        fs::write(
            &script,
            format!(
                r#"
!packhdr "hdr_stub.tmp" 'cmd /c if exist "hdr_stub.tmp" echo PACKHDR_OK > "{}"'
!uninstfinalize 'cmd /c if exist "%1" echo UNINST_OK > "{}"' = 0
!finalize 'cmd /c if exist "%1" echo FINAL_OK > "{}"' = 0

Name "HooksTest"
OutFile "hooked.exe"
Page instfiles

Section "Main"
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\Uninstall.exe"
SectionEnd
"#,
                pack_marker.display(),
                uninst_marker.display(),
                final_marker.display(),
            ),
        )
        .expect("write hooks.nsi");

        let output = if mode == "build" {
            Command::new(rsis_bin())
                .arg("build")
                .arg(&script)
                .arg("--stub-dir")
                .arg(&stubs_dir)
                .arg("--no-config")
                .arg("-o")
                .arg(&out_exe)
                .output()
                .expect("run rsis build with hooks")
        } else {
            Command::new(rsis_bin())
                .env("RSIS_STUBS_DIR", &stubs_dir)
                .arg("/NOCONFIG")
                .arg(&script)
                .output()
                .expect("run makensis with hooks")
        };
        assert_success(&output, &format!("{mode} hooks"));

        assert!(out_exe.is_file(), "[{mode}] expected {}", out_exe.display());
        assert!(
            pack_marker.is_file(),
            "[{mode}] !packhdr hook did not execute"
        );
        assert!(
            uninst_marker.is_file(),
            "[{mode}] !uninstfinalize hook did not execute"
        );
        assert!(
            final_marker.is_file(),
            "[{mode}] !finalize hook did not execute"
        );
        assert!(
            !dir.join("hdr_stub.tmp").exists(),
            "[{mode}] !packhdr temp file should be cleaned up"
        );

        let inspect = Command::new(rsis_bin())
            .args(["inspect", "--json"])
            .arg(&out_exe)
            .output()
            .expect("inspect hooked exe");
        assert_success(&inspect, &format!("inspect {mode} hooked exe"));
        let v: Value = serde_json::from_slice(&inspect.stdout).unwrap();
        assert_eq!(v["overlay"]["crc_verified"], true);
    }
}
