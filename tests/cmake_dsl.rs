//! Integration tests for the pure-CMake RSIS DSL (`cmake/RsisDsl.cmake`):
//! - Probes `RsisDsl.cmake` via `cmake -P` covering every `rsis_installer_*` command and
//!   all `rsis_script_*` structured VM step builders, JSON escaping (backslashes, quotes,
//!   newlines, tabs, semicolons), hex/hash accent colors, `INSTALL_TYPES` by name & index,
//!   `INLINE_TEXT`, `FILES_GLOB`, `nativeCustom` canvas page + `ON_SHOW_CODE` (`$script`),
//!   callbacks, ARP, upgrade, and uninstall steps.
//! - Verifies the emitted `rsis-sdk/v1` envelope passes `rsis sdk validate` and `rsis sdk dump-ir`.
//! - Verifies clear CMake failures on invalid inputs (e.g., referencing an undeclared section).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rsis_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rsis"))
}

fn find_cmake() -> Option<PathBuf> {
    for var in ["RSIS_CMAKE_BIN", "CMAKE"] {
        if let Some(val) = std::env::var_os(var) {
            let p = PathBuf::from(val);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if let Ok(out) = Command::new("cmake").arg("--version").output() {
        if out.status.success() {
            return Some(PathBuf::from("cmake"));
        }
    }
    None
}

#[test]
fn rsis_dsl_cmake_probe_generates_valid_sdk_v1_request() {
    let Some(cmake) = find_cmake() else {
        eprintln!("skipping cmake DSL test: cmake not found");
        return;
    };

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("assets")).unwrap();
    fs::write(tmp.path().join("assets/sample.txt"), "glob asset\n").unwrap();
    let config_fwd = repo_root()
        .join("cmake")
        .join("RsisConfig.cmake")
        .to_string_lossy()
        .replace('\\', "/");
    let out_json = tmp.path().join("dsl_request.json");
    let out_json_fwd = out_json.to_string_lossy().replace('\\', "/");
    let base_fwd = tmp.path().to_string_lossy().replace('\\', "/");
    let fake_exe_fwd = tmp
        .path()
        .join("out-setup.exe")
        .to_string_lossy()
        .replace('\\', "/");
    let probe = tmp.path().join("probe_dsl.cmake");

    let script = format!(
        r##"
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{config_fwd}")

rsis_installer_begin(demo
    NAME "Demo \"App\"; CMake"
    ID "com.example.cmake-demo"
    VERSION "2.3.4"
    PUBLISHER "RSIS Labs"
    DESCRIPTION "Line1\nLine2\tTabbed"
    INSTALL_DIR "$PROGRAMFILES64\\DemoApp"
    ARCH x64
    OUTPUT "{fake_exe_fwd}"
    BASE_DIR "{base_fwd}"
    AUTO_UNINSTALL
    REPRODUCIBLE
    WARNINGS_AS_ERRORS
)

rsis_installer_compression(demo CODEC zstd LEVEL 6 SOLID DICT_SIZE_MB 16)

rsis_installer_pe(demo
    EXECUTION_LEVEL user
    DPI_AWARE perMonitor
    LONG_PATH_AWARE true
    BRANDING "Demo Branding"
    CRC_CHECK force
    ALLOW_SKIP_FILES OFF
    PRODUCT_VERSION "2.3.4.0"
    FILE_VERSION "2.3.4.0"
    COMPANY_NAME "RSIS Labs"
    COPYRIGHT "Copyright (c) 2026 RSIS Labs"
    FILE_DESCRIPTION "Demo Setup"
    PRODUCT_NAME "Demo App"
)

rsis_installer_ui(demo
    THEME mui2
    COLOR_SCHEME dark
    BACKDROP mica
    CORNER_PREFERENCE round
    ACCENT_COLOR "#3B82F6"
    WINDOW_SIZE 540 380
    RESIZABLE
    WELCOME_TITLE "Welcome"
    WELCOME_TEXT "Hello from pure CMake"
    LICENSE_TEXT "MIT License"
    START_MENU_FOLDER "DemoApp"
    FINISH_TITLE "Done"
    FINISH_TEXT "Enjoy DemoApp"
    FINISH_RUN "$INSTDIR\\demo.exe"
)

rsis_installer_arp(demo
    ENABLED ON
    DISPLAY_NAME "Demo App"
    DISPLAY_VERSION "2.3.4"
    PUBLISHER "RSIS Labs"
    URL_INFO_ABOUT "https://example.com"
    HELP_LINK "https://example.com/help"
    CONTACT "support@example.com"
    NO_MODIFY ON
    NO_REPAIR ON
)

rsis_installer_upgrade(demo
    MODE inPlace
    VERIFY_PUBLISHER ON
    ON_FAILURE prompt
    ALLOW_DOWNGRADE
    LEGACY_MIGRATION prompt
    CLOSE_PROCESSES "demo.exe" "helper.exe"
)

rsis_installer_variable(demo APP_ENV "prod;v2")
rsis_installer_lang_string(demo HELLO 1033 "Hello World")
rsis_installer_lang_string(demo HELLO 0x0407 "Hallo Welt")
rsis_installer_install_type(demo "Full")
rsis_installer_install_type(demo "Minimal")

rsis_script_begin(admin_then)
rsis_script_detail_print(admin_then "Running elevated; OK")
rsis_script_begin(admin_else)
rsis_script_detail_print(admin_else "Running unelevated")

rsis_script_begin(exists_then)
rsis_script_detail_print(exists_then "Found existing config")

rsis_script_begin(steps)
rsis_script_detail_print(steps "Starting setup for $INSTDIR")
rsis_script_create_dir(steps "$INSTDIR\\data")
rsis_script_write_text_file(steps "$INSTDIR\\data\\hello.txt" "hello\nworld; ok")
rsis_script_reg_write(steps HKCU "Software\\DemoApp" "Version" "2.3.4" KIND sz)
rsis_script_reg_write(steps HKCU "Software\\DemoApp" "Installed" "1" KIND dword)
rsis_script_ini_write(steps "$INSTDIR\\config.ini" "app" "env" "$APP_ENV")
rsis_script_env_set(steps "DEMO_HOME" "$INSTDIR" SCOPE user)
rsis_script_env_path_add(steps "$INSTDIR\\bin" SCOPE user PREPEND)
rsis_script_exec(steps "cmd.exe /c echo ok" NO_WAIT EXIT_CODE_VAR LAST_EXIT)
rsis_script_process_kill(steps "demo.exe")
rsis_script_sleep(steps 10)
rsis_script_if_admin(steps THEN_STEPS "${{admin_then}}" ELSE_STEPS "${{admin_else}}")
rsis_script_if_file_exists(steps "$INSTDIR\\config.ini" THEN_STEPS "${{exists_then}}")
rsis_script_delete_file(steps "$INSTDIR\\old.tmp" REBOOT_OK)
rsis_script_rmdir(steps "$INSTDIR\\old_dir" RECURSIVE REBOOT_OK)
rsis_script_write_uninstaller(steps "$INSTDIR\\uninstall.exe")

rsis_installer_section(demo "Core"
    ID core
    DESCRIPTION "Core runtime files"
    READ_ONLY
    BOLD
    INSTALL_TYPES "Full" "Minimal"
    DIRS "$INSTDIR\\logs"
    SCRIPT_STEPS "${{steps}}"
)
rsis_installer_file(demo SECTION core INLINE_TEXT "inline readme\nline 2" DEST "$INSTDIR\\README.txt" OVERWRITE ifNewer NO_COMPRESS)
rsis_installer_files_glob(demo SECTION core BASE_DIR "{base_fwd}/assets" INCLUDE "*.txt" EXCLUDE "*.tmp" DEST_DIR "$INSTDIR\\assets" NO_FAIL_IF_EMPTY)
rsis_installer_shortcut(demo SECTION core LINK "$SMPROGRAMS\\DemoApp\\Demo.lnk" TARGET "$INSTDIR\\demo.exe" PARAMETERS "--start" DESCRIPTION "Launch Demo")
rsis_installer_registry(demo SECTION core ROOT HKCU SUBKEY "Software\\DemoApp" NAME "Path" VALUE "$INSTDIR" KIND sz)
rsis_installer_ini(demo SECTION core FILE "$INSTDIR\\app.ini" INI_SECTION "main" KEY "mode" VALUE "cmake")
rsis_installer_env(demo SECTION core NAME "DEMO_ROOT" VALUE "$INSTDIR" SCOPE user APPEND_PATH)

rsis_installer_section(demo "Extras"
    ID extras
    OPTIONAL
    INSTALL_TYPES 1
    SCRIPT_CODE [[
      ctx.ui.detailPrint("Extras section running");
    ]]
)

rsis_installer_page(demo KIND welcome)
rsis_installer_page(demo
    KIND nativeCustom
    CAPTION "Overview"
    HEADER_TITLE "Pure-CMake Screen"
    HEADER_SUBTITLE "Direct2D Canvas"
    CONTROLS_JSON [=[
      [
        {{ "id": "hero", "kind": "canvas", "x": 10, "y": 8, "width": 280, "height": 80, "text": "" }},
        {{ "id": "status", "kind": "label", "x": 10, "y": 98, "width": 280, "height": 20, "text": "Ready" }}
      ]
    ]=]
    ON_SHOW_CODE [[
      ctx.ui.canvas.clear("hero", 0x0F172A);
      ctx.ui.canvas.fillGradient("hero", 0, 0, 280, 80, 0x1E293B, 0x3B82F6, 135, 8);
      ctx.ui.canvas.drawText("hero", "RSIS Pure CMake", 16, 26, 248, 28, 0xF8FAFC, 16, true, "Segoe UI", "left");
      ctx.ui.canvas.flush("hero");
      ctx.ui.setControl("status", "Canvas rendered via $script");
    ]]
)
rsis_installer_page(demo KIND directory)
rsis_installer_page(demo KIND instFiles)
rsis_installer_page(demo KIND finish)

rsis_installer_callback(demo onInit SCRIPT_CODE [[
  ctx.ui.detailPrint("onInit executed");
]])

rsis_script_begin(uninst_steps)
rsis_script_delete_file(uninst_steps "$INSTDIR\\config.ini")
rsis_script_rmdir(uninst_steps "$INSTDIR\\data" RECURSIVE)

rsis_installer_uninstall(demo
    ENABLED ON
    AUTO_UNINSTALL ON
    FILENAME "uninstall.exe"
    PAYLOAD compact
    DELETE_INSTALL_DIR ON
    SCRIPT_STEPS "${{uninst_steps}}"
)

_rsis_dsl_build_envelope(demo _env_json)
file(WRITE "{out_json_fwd}" "${{_env_json}}\n")
message(STATUS "RSIS_DSL_PROBE_OK")
"##
    );

    fs::write(&probe, script).unwrap();

    let run = Command::new(&cmake)
        .arg("-P")
        .arg(&probe)
        .output()
        .expect("execute cmake -P DSL probe");
    assert!(
        run.status.success(),
        "cmake -P DSL probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("RSIS_DSL_PROBE_OK"));

    let raw = fs::read_to_string(&out_json).expect("read generated DSL JSON");
    let doc: Value = serde_json::from_str(&raw).expect("generated DSL output must be valid JSON");

    // Verify protocol & envelope structure
    assert_eq!(doc["protocol"], "rsis-sdk/v1");
    assert_eq!(doc["sdk"]["language"], "cmake");
    assert_eq!(doc["options"]["reproducible"], true);
    assert_eq!(doc["options"]["warningsAsErrors"], true);
    assert_eq!(doc["spec"]["name"], "Demo \"App\"; CMake");
    assert_eq!(doc["spec"]["description"], "Line1\nLine2\tTabbed");
    assert_eq!(doc["spec"]["installDir"], "$PROGRAMFILES64\\DemoApp");
    assert_eq!(doc["spec"]["ui"]["accentColor"], 0x3B82F6);
    assert_eq!(doc["spec"]["ui"]["windowSize"]["width"], 540);
    assert_eq!(doc["spec"]["ui"]["windowSize"]["height"], 380);
    assert_eq!(doc["spec"]["variables"]["APP_ENV"], "prod;v2");
    assert_eq!(doc["spec"]["langStrings"]["HELLO"]["1033"], "Hello World");
    assert_eq!(doc["spec"]["langStrings"]["HELLO"]["1031"], "Hallo Welt");
    assert_eq!(doc["spec"]["sections"][0]["installTypes"], serde_json::json!([1, 2]));
    assert_eq!(doc["spec"]["sections"][1]["installTypes"], serde_json::json!([1]));
    assert_eq!(doc["spec"]["sections"][1]["selected"], false);
    assert_eq!(
        doc["spec"]["sections"][0]["files"][0]["inlineText"],
        "inline readme\nline 2"
    );
    assert_eq!(doc["spec"]["sections"][0]["steps"].as_array().unwrap().len(), 16);
    assert_eq!(
        doc["spec"]["sections"][0]["steps"][4]["value"],
        serde_json::json!({"type": "int", "value": 1})
    );
    assert_eq!(
        doc["spec"]["sections"][0]["steps"][2]["content"]["value"],
        "hello\nworld; ok"
    );

    // Validate the generated request with the real `rsis sdk validate` CLI!
    let val = Command::new(rsis_exe())
        .args(["sdk", "validate", "--request"])
        .arg(&out_json)
        .output()
        .expect("run rsis sdk validate");
    assert!(
        val.status.success(),
        "rsis sdk validate failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&val.stdout),
        String::from_utf8_lossy(&val.stderr)
    );
    let val_json: Value = serde_json::from_slice(&val.stdout).expect("parse validate response");
    assert_eq!(val_json["ok"], true);
    assert_eq!(val_json["protocol"], "rsis-sdk/v1");
    assert!(val_json["diagnostics"].as_array().unwrap().is_empty());

    // Also verify `rsis sdk dump-ir` compiles both structured steps and `$script` blocks into VM IR!
    let dump = Command::new(rsis_exe())
        .args(["sdk", "dump-ir", "--request"])
        .arg(&out_json)
        .output()
        .expect("run rsis sdk dump-ir");
    assert!(
        dump.status.success(),
        "rsis sdk dump-ir failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&dump.stdout),
        String::from_utf8_lossy(&dump.stderr)
    );
    let ir_json: Value = serde_json::from_slice(&dump.stdout).expect("parse dump-ir JSON");
    assert_eq!(ir_json["frontend"], "sdk:cmake");
    assert_eq!(ir_json["codec"], "zstd");
    assert_eq!(ir_json["solid"], true);
}

#[test]
fn rsis_dsl_rejects_unknown_section_and_bad_enum() {
    let Some(cmake) = find_cmake() else {
        eprintln!("skipping cmake DSL negative test: cmake not found");
        return;
    };

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("assets")).unwrap();
    fs::write(tmp.path().join("assets/sample.txt"), "glob asset\n").unwrap();
    let config_fwd = repo_root()
        .join("cmake")
        .join("RsisConfig.cmake")
        .to_string_lossy()
        .replace('\\', "/");

    let bad_sec = tmp.path().join("bad_sec.cmake");
    fs::write(
        &bad_sec,
        format!(
            r#"
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{config_fwd}")
rsis_installer_begin(bad NAME "Bad")
rsis_installer_file(bad SECTION nonexistent INLINE_TEXT "x" DEST "$INSTDIR\\x.txt")
"#
        ),
    )
    .unwrap();

    let run = Command::new(&cmake).arg("-P").arg(&bad_sec).output().unwrap();
    assert!(!run.status.success());
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("section 'nonexistent' not found"),
        "unexpected stderr: {stderr}"
    );

    // Leading-zero integers, bad colors, bad JSON arrays, conflicting flags, bad enums, TOML injection
    let invalid_cases: Vec<(&str, String, &str)> = vec![
        (
            "sleep_leading_zero",
            r#"rsis_script_begin(s)
rsis_script_sleep(s 010)"#.to_string(),
            "leading zeros",
        ),
        (
            "reg_leading_zero",
            r#"rsis_script_begin(s)
rsis_script_reg_write(s HKCU "Software\\A" "N" "08" KIND dword)"#.to_string(),
            "leading zeros",
        ),
        (
            "color_leading_zero",
            r#"rsis_installer_ui(bad ACCENT_COLOR "010")"#.to_string(),
            "leading zeros",
        ),
        (
            "color_overflow",
            r#"rsis_installer_ui(bad ACCENT_COLOR "0x1FFFFFF")"#.to_string(),
            "0xFFFFFF",
        ),
        (
            "bad_level",
            r#"rsis_installer_compression(bad LEVEL "abc")"#.to_string(),
            "non-negative integer",
        ),
        (
            "bad_dict_size",
            r#"rsis_installer_compression(bad DICT_SIZE_MB "0")"#.to_string(),
            "positive integer",
        ),
        (
            "bad_window_size",
            r#"rsis_installer_ui(bad WINDOW_SIZE 0 380)"#.to_string(),
            "positive integer",
        ),
        (
            "bad_then_steps",
            r#"rsis_script_begin(s)
rsis_script_if_admin(s THEN_STEPS "not-json")"#.to_string(),
            "valid JSON array",
        ),
        (
            "bad_else_steps",
            r#"rsis_script_begin(s)
rsis_script_begin(t)
rsis_script_detail_print(t "ok")
rsis_script_if_file_exists(s "a" THEN_STEPS "${t}" ELSE_STEPS "{}")"#.to_string(),
            "valid JSON array",
        ),
        (
            "readonly_and_optional",
            r#"rsis_installer_section(bad "S" READ_ONLY OPTIONAL)"#.to_string(),
            "not both",
        ),
        (
            "bad_reg_root",
            r#"rsis_installer_registry(bad ROOT INVALID_ROOT SUBKEY "S" NAME "N" VALUE "V")"#.to_string(),
            "invalid registry root",
        ),
        (
            "bad_dpi_aware",
            r#"rsis_installer_pe(bad DPI_AWARE bogus)"#.to_string(),
            "invalid value 'bogus'",
        ),
        (
            "bad_long_path_aware",
            r#"rsis_installer_pe(bad LONG_PATH_AWARE maybe)"#.to_string(),
            "invalid value 'maybe'",
        ),
        (
            "bad_page_kind",
            r#"rsis_installer_page(bad KIND bogus)"#.to_string(),
            "invalid value 'bogus'",
        ),
        (
            "bad_install_type_zero",
            r#"rsis_installer_section(bad "S" INSTALL_TYPES 0)"#.to_string(),
            "1..=32",
        ),
    ];

    for (name, snippet, expected_substr) in invalid_cases {
        let p = tmp.path().join(format!("{name}.cmake"));
        fs::write(
            &p,
            format!(
                r#"
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{config_fwd}")
rsis_installer_begin(bad NAME "Bad")
{snippet}
"#
            ),
        )
        .unwrap();
        let out = Command::new(&cmake).arg("-P").arg(&p).output().unwrap();
        assert!(
            !out.status.success(),
            "expected failure for case '{name}', but it succeeded"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(expected_substr),
            "case '{name}': expected '{expected_substr}' in stderr:\n{err}"
        );
    }
}

#[test]
fn rsis_cpack_escapes_windows_paths_and_blocks_injection() {
    let Some(cmake) = find_cmake() else {
        eprintln!("skipping cmake CPack test: cmake not found");
        return;
    };

    let tmp = TempDir::new().unwrap();
    let cpack_mod_fwd = repo_root()
        .join("cmake")
        .join("RsisCPack.cmake")
        .to_string_lossy()
        .replace('\\', "/");
    let gen_script = tmp.path().join("RsisCPackExternalPackage.cmake");
    let gen_script_fwd = gen_script.to_string_lossy().replace('\\', "/");
    let fake_json = tmp.path().join("package.json");
    fs::write(&fake_json, "{}").unwrap();
    let fake_json_fwd = fake_json.to_string_lossy().replace('\\', "/");
    let probe = tmp.path().join("probe_cpack.cmake");

    let script = format!(
        r##"
set(CMAKE_BINARY_DIR "{bin_fwd}")
set(RSIS_EXECUTABLE "D:\\tools\\rsis.exe")
include("{cpack_mod_fwd}")

rsis_configure_cpack(
    MERGE_SPEC "C:\\app\\overlay.toml"
    ARCH x64
    STUB_DIR "D:\\stubs\\x64"
    OUTPUT_SCRIPT "{gen_script_fwd}"
    EXTRA_ARGS "--flag-semi=a;b" "quote\"here" "\$ENV{{PATH}}" "inj\" ) message(FATAL_ERROR \"INJECTED\") #"
)
"##,
        bin_fwd = tmp.path().to_string_lossy().replace('\\', "/"),
    );
    fs::write(&probe, script).unwrap();

    let run = Command::new(&cmake).arg("-P").arg(&probe).output().unwrap();
    assert!(
        run.status.success(),
        "cmake -P CPack probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    let generated = fs::read_to_string(&gen_script).expect("read generated CPack script");
    assert!(
        !generated.contains("D:\\tools"),
        "Windows backslashes must be normalized: {generated}"
    );
    assert!(
        !generated.contains("C:\\app\\overlay.toml"),
        "Windows backslashes in MERGE_SPEC must be normalized: {generated}"
    );
    assert!(
        generated.contains("D:/tools/rsis.exe"),
        "expected normalized executable path: {generated}"
    );
    assert!(
        generated.contains("inj\\\" ) message(FATAL_ERROR \\\"INJECTED\\\") #"),
        "expected escaped injection payload: {generated}"
    );

    // Replace execute_process with a spy inside a copy and execute with cmake -P
    // to confirm the script parses cleanly and passes exact argv items without injection.
    let spy_script = tmp.path().join("spy_cpack.cmake");
    let normalized = generated.replace("\r\n", "\n");
    let target_block = "execute_process(\n    COMMAND ${_rsis_cmd}\n    RESULT_VARIABLE _rsis_rc\n)";
    assert!(normalized.contains(target_block), "could not locate execute_process block in:\n{normalized}");
    let spy_content = normalized.replace(
        target_block,
        "foreach(_arg IN LISTS _rsis_cmd)\n  message(STATUS \"ARGV=[${_arg}]\")\nendforeach()\nset(_rsis_rc 0)",
    );
    fs::write(&spy_script, spy_content).unwrap();

    let spy_run = Command::new(&cmake)
        .arg(format!("-DCPACK_TEMPORARY_PACKAGE_FILE_NAME={fake_json_fwd}"))
        .arg(format!("-DCPACK_TEMPORARY_DIRECTORY={}", tmp.path().to_string_lossy().replace('\\', "/")))
        .arg("-P")
        .arg(&spy_script)
        .output()
        .unwrap();
    assert!(
        spy_run.status.success(),
        "generated CPack script failed to execute:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&spy_run.stdout),
        String::from_utf8_lossy(&spy_run.stderr)
    );
    let spy_stdout = String::from_utf8_lossy(&spy_run.stdout);
    assert!(spy_stdout.contains("ARGV=[D:/tools/rsis.exe]"), "stdout: {spy_stdout}");
    assert!(spy_stdout.contains("ARGV=[C:/app/overlay.toml]"), "stdout: {spy_stdout}");
    assert!(spy_stdout.contains("ARGV=[D:/stubs/x64]"), "stdout: {spy_stdout}");
    assert!(spy_stdout.contains("ARGV=[--flag-semi=a;b]"), "stdout: {spy_stdout}");
    assert!(spy_stdout.contains("ARGV=[quote\"here]"), "stdout: {spy_stdout}");
    assert!(spy_stdout.contains("ARGV=[$ENV{PATH}]"), "stdout: {spy_stdout}");
    assert!(
        spy_stdout.contains("ARGV=[inj\" ) message(FATAL_ERROR \"INJECTED\") #]"),
        "stdout: {spy_stdout}"
    );
}

#[test]
fn rsis_cmake_generate_preserves_literal_genex_and_escapes_control_chars() {
    let Some(cmake) = find_cmake() else {
        eprintln!("skipping cmake generate test: cmake not found");
        return;
    };

    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("rel_payload.txt"), "hello\n").unwrap();
    fs::write(tmp.path().join("app.ico"), "ico").unwrap();
    fs::write(tmp.path().join("LICENSE.txt"), "mit").unwrap();
    fs::write(tmp.path().join("main.c"), "int main(void) { return 0; }\n").unwrap();

    let config_fwd = repo_root()
        .join("cmake")
        .join("RsisConfig.cmake")
        .to_string_lossy()
        .replace('\\', "/");
    let build_dir = tmp.path().join("build");

    let cmakelists = format!(
        r##"
cmake_minimum_required(VERSION 3.19)
project(genex_probe NONE)
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{config_fwd}")

add_custom_target(fake_bin)
# Simulate a CMake target with literal payload & control chars via RsisConfig TOML mode
string(ASCII 8 _bs)
string(ASCII 12 _ff)
string(ASCII 1 _soh)
string(ASCII 31 _us)

rsis_add_installer(toml_inst
    NAME "Genex $<y> App"
    DESCRIPTION "literal $<CONFIG> and controls ${{_bs}}${{_ff}}${{_soh}}${{_us}}"
    BASE_DIR "${{CMAKE_CURRENT_SOURCE_DIR}}"
    ICON "app.ico"
    LICENSE "LICENSE.txt"
    FILES "rel_payload.txt=$INSTDIR\\$<literal>\\rel.txt"
    OUTPUT "${{CMAKE_CURRENT_BINARY_DIR}}/toml-setup.exe"
)

rsis_installer_begin(dsl_inst
    NAME "DSL $<y> App"
    DESCRIPTION "literal $<CONFIG> and controls ${{_bs}}${{_ff}}${{_soh}}${{_us}}"
    BASE_DIR "${{CMAKE_CURRENT_SOURCE_DIR}}"
    OUTPUT "${{CMAKE_CURRENT_BINARY_DIR}}/dsl-setup.exe"
)
rsis_installer_pe(dsl_inst ICON "app.ico")
rsis_installer_ui(dsl_inst LICENSE_FILE "LICENSE.txt")
rsis_installer_section(dsl_inst "Core" ID core)
rsis_installer_file(dsl_inst SECTION core SOURCE "rel_payload.txt" DEST "$INSTDIR\\rel.txt")
rsis_installer_file(dsl_inst SECTION core INLINE_TEXT "x $<y> and $<CONFIG>" DEST "$INSTDIR\\note.txt")
rsis_installer_callback(dsl_inst onInit FUNC_NAME "myInitFn")
rsis_installer_end(dsl_inst)
"##
    );
    fs::write(tmp.path().join("CMakeLists.txt"), cmakelists).unwrap();

    let cfg = Command::new(&cmake)
        .args(["-S"])
        .arg(tmp.path())
        .args(["-B"])
        .arg(&build_dir)
        .output()
        .unwrap();
    assert!(
        cfg.status.success(),
        "cmake configure failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&cfg.stdout),
        String::from_utf8_lossy(&cfg.stderr)
    );

    // Check RsisConfig TOML output
    let toml_raw = fs::read_to_string(build_dir.join("rsis_toml_inst.toml")).unwrap();
    assert!(toml_raw.contains("name = \"Genex $<y> App\""), "toml:\n{toml_raw}");
    assert!(
        toml_raw.contains("description = \"literal $<CONFIG> and controls \\b\\f\\u0001\\u001f\""),
        "toml:\n{toml_raw}"
    );
    assert!(
        toml_raw.contains("dest = \"$INSTDIR\\\\$<literal>\\\\rel.txt\""),
        "toml:\n{toml_raw}"
    );

    // Check RsisDsl JSON output (single-config uses empty $<CONFIG> -> rsis_dsl_inst_sdk_.json)
    let json_path = fs::read_dir(&build_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("rsis_dsl_inst_sdk_"))
        .expect("find generated DSL json");
    let json_raw = fs::read_to_string(&json_path).unwrap();
    let doc: Value = serde_json::from_str(&json_raw)
        .unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{json_raw}"));
    assert_eq!(doc["spec"]["name"], "DSL $<y> App");
    assert_eq!(
        doc["spec"]["description"],
        "literal $<CONFIG> and controls \u{0008}\u{000C}\u{0001}\u{001F}"
    );
    assert_eq!(
        doc["spec"]["sections"][0]["files"][1]["inlineText"],
        "x $<y> and $<CONFIG>"
    );
    assert_eq!(doc["spec"]["callbacks"]["onInit"], "myInitFn");

    // Verify TOML LEVEL injection is rejected
    let bad_toml = tmp.path().join("bad_toml.cmake");
    fs::write(
        &bad_toml,
        format!(
            r#"
set(CMAKE_CURRENT_BINARY_DIR "{}")
set(CMAKE_CURRENT_SOURCE_DIR "{}")
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{config_fwd}")
rsis_add_installer(bad_lvl NAME "X" LEVEL "3\nevil = 1")
"#,
            build_dir.to_string_lossy().replace('\\', "/"),
            tmp.path().to_string_lossy().replace('\\', "/"),
        ),
    )
    .unwrap();
    let bad_lvl = Command::new(&cmake).arg("-P").arg(&bad_toml).output().unwrap();
    assert!(!bad_lvl.status.success());
    assert!(
        String::from_utf8_lossy(&bad_lvl.stderr).contains("non-negative integer"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_lvl.stderr)
    );
}

#[test]
fn review4_cmake_001_002_003_regressions() {
    let Some(cmake) = find_cmake() else {
        return;
    };
    let tmp = TempDir::new().unwrap();
    let dsl_fwd = repo_root()
        .join("cmake")
        .join("RsisDsl.cmake")
        .to_string_lossy()
        .replace('\\', "/");
    let config_fwd = repo_root()
        .join("cmake")
        .join("RsisConfig.cmake")
        .to_string_lossy()
        .replace('\\', "/");

    // CMAKE-002: invalid ARP registry root rejected
    let bad_arp = tmp.path().join("bad_arp.cmake");
    fs::write(
        &bad_arp,
        format!(
            r#"
set(CMAKE_CURRENT_BINARY_DIR "{0}")
set(CMAKE_CURRENT_SOURCE_DIR "{0}")
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{dsl_fwd}")
rsis_installer_begin(t_arp NAME "App")
rsis_installer_arp(t_arp REGISTRY_ROOT "BOGUS_ROOT")
"#,
            tmp.path().to_string_lossy().replace('\\', "/"),
        ),
    )
    .unwrap();
    let out_arp = Command::new(&cmake).arg("-P").arg(&bad_arp).output().unwrap();
    assert!(!out_arp.status.success(), "CMAKE-002: bad ARP REGISTRY_ROOT must fail");

    // CMAKE-002: >32-bit hex value rejected for KIND dword
    let bad_dword = tmp.path().join("bad_dword.cmake");
    fs::write(
        &bad_dword,
        format!(
            r#"
set(CMAKE_CURRENT_BINARY_DIR "{0}")
set(CMAKE_CURRENT_SOURCE_DIR "{0}")
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{dsl_fwd}")
rsis_script_begin(s_dw)
rsis_script_reg_write(s_dw HKCU "Software\\X" "V" "0x100000000" KIND dword)
"#,
            tmp.path().to_string_lossy().replace('\\', "/"),
        ),
    )
    .unwrap();
    let out_dw = Command::new(&cmake).arg("-P").arg(&bad_dword).output().unwrap();
    assert!(!out_dw.status.success(), "CMAKE-002: 33-bit hex for dword must fail");
    assert!(
        String::from_utf8_lossy(&out_dw.stderr).contains("32-bit"),
        "expected 32-bit overflow error, got: {}",
        String::from_utf8_lossy(&out_dw.stderr)
    );

    // CMAKE-001: conflicting options alongside SPEC in rsis_add_installer rejected
    let bad_spec = tmp.path().join("bad_spec.cmake");
    fs::write(
        &bad_spec,
        format!(
            r#"
set(CMAKE_CURRENT_BINARY_DIR "{0}")
set(CMAKE_CURRENT_SOURCE_DIR "{0}")
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{config_fwd}")
rsis_add_installer(t_spec SPEC "installer.ts" NAME "ShouldReject")
"#,
            tmp.path().to_string_lossy().replace('\\', "/"),
        ),
    )
    .unwrap();
    let out_spec = Command::new(&cmake).arg("-P").arg(&bad_spec).output().unwrap();
    assert!(!out_spec.status.success(), "CMAKE-001: NAME alongside SPEC must fail");

    // CMAKE-003: DPI_AWARE not_set / LONG_PATH_AWARE none canonicalize to "notSet"
    let canon_script = tmp.path().join("canon.cmake");
    fs::write(
        &canon_script,
        format!(
            r#"
set(CMAKE_CURRENT_BINARY_DIR "{0}")
set(CMAKE_CURRENT_SOURCE_DIR "{0}")
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{dsl_fwd}")
rsis_installer_begin(t_canon NAME "Canon")
rsis_installer_pe(t_canon DPI_AWARE not_set LONG_PATH_AWARE none)
_rsis_dsl_build_envelope(t_canon _env)
message(STATUS "ENV=${{_env}}")
"#,
            tmp.path().to_string_lossy().replace('\\', "/"),
        ),
    )
    .unwrap();
    let out_c = Command::new(&cmake).arg("-P").arg(&canon_script).output().unwrap();
    assert!(
        out_c.status.success(),
        "canon.cmake failed: {}",
        String::from_utf8_lossy(&out_c.stderr)
    );
    let stdout_c = String::from_utf8_lossy(&out_c.stdout);
    let env_start = stdout_c
        .find("ENV={")
        .expect("CMAKE-003: expected ENV={ in cmake stdout");
    let env_json: Value = serde_json::from_str(&stdout_c[env_start + 4..])
        .unwrap_or_else(|e| panic!("invalid ENV JSON ({e}):\n{stdout_c}"));
    assert_eq!(env_json["spec"]["pe"]["dpiAware"], "notSet");
    assert_eq!(env_json["spec"]["pe"]["longPathAware"], "notSet");
}

#[test]
fn pass3_syn_cmake_01_02_03_unparsed_args_and_ergonomics() {
    let Some(cmake) = find_cmake() else {
        eprintln!("skipping cmake pass3 test: cmake not found");
        return;
    };
    let tmp = TempDir::new().unwrap();
    let dsl_fwd = repo_root()
        .join("cmake")
        .join("RsisDsl.cmake")
        .to_string_lossy()
        .replace('\\', "/");
    let config_fwd = repo_root()
        .join("cmake")
        .join("RsisConfig.cmake")
        .to_string_lossy()
        .replace('\\', "/");
    let cpack_fwd = repo_root()
        .join("cmake")
        .join("RsisCPack.cmake")
        .to_string_lossy()
        .replace('\\', "/");
    let tmp_fwd = tmp.path().to_string_lossy().replace('\\', "/");

    // SYN-CMAKE-01: typos / unparsed arguments MUST fail across RsisDsl, RsisConfig, RsisCPack
    let unparsed_cases = [
        (
            "dsl_begin_typo",
            format!(
                r#"include("{dsl_fwd}")
rsis_installer_begin(t1 NAME "App" UNKNWON_KEY "oops")"#
            ),
        ),
        (
            "dsl_comp_typo",
            format!(
                r#"include("{dsl_fwd}")
rsis_installer_begin(t1 NAME "App")
rsis_installer_compression(t1 CODEC zstd BOGUS_OPT 1)"#
            ),
        ),
        (
            "dsl_ui_typo",
            format!(
                r#"include("{dsl_fwd}")
rsis_installer_begin(t1 NAME "App")
rsis_installer_ui(t1 THEME mui2 TYPO_FLAG)"#
            ),
        ),
        (
            "dsl_file_typo",
            format!(
                r#"include("{dsl_fwd}")
rsis_installer_begin(t1 NAME "App")
rsis_installer_file(t1 INLINE_TEXT "hi" DEST "$INSTDIR\\a.txt" EXTRA_JUNK 123)"#
            ),
        ),
        (
            "dsl_script_typo",
            format!(
                r#"include("{dsl_fwd}")
rsis_script_begin(s1)
rsis_script_exec(s1 "cmd.exe" NO_SUCH_FLAG)"#
            ),
        ),
        (
            "config_typo",
            format!(
                r#"set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{config_fwd}")
rsis_add_installer(t1 NAME "App" COMPRESION zstd)"#
            ),
        ),
        (
            "cpack_typo",
            format!(
                r#"set(CMAKE_BINARY_DIR "{tmp_fwd}")
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{cpack_fwd}")
rsis_configure_cpack(ARCH x64 UNKNOWN_CPACK_OPT 1)"#
            ),
        ),
    ];

    for (name, body) in unparsed_cases {
        let p = tmp.path().join(format!("{name}.cmake"));
        fs::write(&p, body).unwrap();
        let out = Command::new(&cmake).arg("-P").arg(&p).output().unwrap();
        assert!(
            !out.status.success(),
            "SYN-CMAKE-01: case '{name}' with unparsed arguments MUST fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unrecognized argument"),
            "SYN-CMAKE-01: case '{name}' expected 'unrecognized argument' error, got:\n{stderr}"
        );
    }

    // SYN-CMAKE-02 & SYN-CMAKE-03: harmonized autoUninstall default, INLINE_BASE64, INLINE_BYTES,
    // DIRS, rsis_installer_dir/steps/function/uninstall_callback/language, LITERAL, COMPRESSION/LICENSE aliases.
    let ergo_json = tmp.path().join("ergo_request.json");
    let ergo_json_fwd = ergo_json.to_string_lossy().replace('\\', "/");
    let ergo_script = tmp.path().join("ergo.cmake");
    fs::write(
        &ergo_script,
        format!(
            r##"
set(RSIS_EXECUTABLE "dummy_rsis.exe")
include("{dsl_fwd}")

rsis_installer_begin(ergo
    NAME "ErgoApp"
    VERSION "1.0.0"
    DIRS "$INSTDIR\\logs" "$INSTDIR\\cache"
    SILENT_INSTALL normal
    SHOW_INST_DETAILS show
    AUTO_CLOSE
)
rsis_installer_compression(ergo COMPRESSION zstd LEVEL 4 NO_SOLID)
rsis_installer_ui(ergo LICENSE_TEXT "MIT")
rsis_installer_dir(ergo "$INSTDIR\\plugins")
rsis_installer_file(ergo INLINE_BASE64 "aGVsbG8K" DEST "$INSTDIR\\b64.txt" RESERVE)
rsis_installer_file(ergo INLINE_BYTES 65 66 67 DEST "$INSTDIR\\abc.bin")

rsis_script_begin(root_steps)
rsis_script_detail_print(root_steps "$LITERAL_DOLLAR" LITERAL)
rsis_installer_steps(ergo SCRIPT_STEPS "${{root_steps}}")

rsis_script_begin(helper_fn)
rsis_script_detail_print(helper_fn "from helper")
rsis_installer_function(ergo myHelper SCRIPT_STEPS "${{helper_fn}}")

rsis_installer_uninstall_callback(ergo onInit SCRIPT_CODE "ctx.ui.detailPrint('bye');")
rsis_installer_language(ergo 1033 NAME "English")

_rsis_dsl_build_envelope(ergo _env)
file(WRITE "{ergo_json_fwd}" "${{_env}}\n")

# Also verify NO_AUTO_UNINSTALL sets autoUninstall=false
rsis_installer_begin(no_uninst NAME "NoUninst" NO_AUTO_UNINSTALL)
_rsis_dsl_build_envelope(no_uninst _env2)
message(STATUS "NO_UNINST=${{_env2}}")
"##
        ),
    )
    .unwrap();

    let run = Command::new(&cmake).arg("-P").arg(&ergo_script).output().unwrap();
    assert!(
        run.status.success(),
        "ergo.cmake failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let doc: Value = serde_json::from_str(&fs::read_to_string(&ergo_json).unwrap()).unwrap();
    assert_eq!(doc["spec"]["autoUninstall"], true, "SYN-CMAKE-03 default");
    assert_eq!(doc["spec"]["compression"]["codec"], "zstd");
    assert_eq!(doc["spec"]["compression"]["solid"], false);
    assert_eq!(
        doc["spec"]["dirs"],
        serde_json::json!(["$INSTDIR\\logs", "$INSTDIR\\cache", "$INSTDIR\\plugins"])
    );
    assert_eq!(doc["spec"]["files"][0]["inlineBase64"], "aGVsbG8K");
    assert_eq!(doc["spec"]["files"][0]["reserve"], true);
    assert_eq!(doc["spec"]["files"][1]["inlineBytes"], serde_json::json!([65, 66, 67]));
    assert_eq!(
        doc["spec"]["steps"][0]["text"],
        serde_json::json!({"type": "str", "value": "$LITERAL_DOLLAR"})
    );
    assert_eq!(doc["spec"]["functions"][0]["name"], "myHelper");
    assert!(doc["spec"]["uninstallCallbacks"]["onInit"]["$script"].is_string());
    assert_eq!(doc["spec"]["languages"][0]["langId"], 1033);
    assert_eq!(doc["spec"]["languages"][0]["name"], "English");

    // Check NO_AUTO_UNINSTALL
    let stdout = String::from_utf8_lossy(&run.stdout);
    let nu_start = stdout.find("NO_UNINST={").expect("NO_UNINST json");
    let nu_doc: Value = serde_json::from_str(&stdout[nu_start + 10..]).unwrap();
    assert_eq!(nu_doc["spec"]["autoUninstall"], false);

    // Validate the generated ergonomic envelope via live `rsis sdk validate`!
    let val = Command::new(rsis_exe())
        .args(["sdk", "validate", "--request"])
        .arg(&ergo_json)
        .output()
        .unwrap();
    assert!(
        val.status.success(),
        "ergo_request.json failed `rsis sdk validate`:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&val.stdout),
        String::from_utf8_lossy(&val.stderr)
    );
}
