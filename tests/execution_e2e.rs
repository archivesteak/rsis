//! Real Windows `.exe` end-to-end execution verification suite using our genuine Rust `stub`
//! binaries (`target/stubs/{zstd,lzma,stub}-{x64,x86}.exe`):
//! - Multi-file tree extraction + byte-for-byte & SHA-256 verification across Zstd, Zstd `/SOLID`,
//!   LZMA, LZMA `/SOLID`, and uncompressed `None` across both x64 and x86.
//! - Live `/S` installer + uninstaller execution across ALL 4 authoring frontends:
//!   1. `.nsi` script (files, registry, INI, COM-resolved `.lnk` shortcuts, file/find/math ops,
//!      `WriteUninstaller`, built-in `UserInfo` & `System::*` intrinsics).
//!   2. `rsis.toml` declarative spec (`autoUninstall` + isolated HKCU ARP + full cleanup).
//!   3. `.ts` TypeScript frontend (`defineInstaller`, runtime `ctx.*` VM callback, `autoUninstall`).
//!   4. Pure Rust `Installer` fluent builder (`auto_uninstall(true)`, LZMA solid, full cleanup).
//! - Runtime tamper rejection (`body_sha256` & `header_sha256` corruption, `CRCCheck force`
//!   ignoring `/NCRC`).
//! - All 6 lean stubs verification (zero CRT DLL imports, zero legacy branding, slim < universal).
//!
//! Strictly isolated to `tempfile::TempDir` and `HkcuTestKeyGuard` (`HKCU\Software\RSIS_TEST_*`).

#![cfg(windows)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use common::{
    assert_no_crt_dll_imports, assert_no_legacy_branding_file, assert_used_rust_stub,
    compile_nsi_str_with_options, compile_nsi_str_with_rsis, compile_spec_with_rsis,
    compile_toml_str_with_rsis, compile_ts_str_with_rsis, optional_nsis_dir, resolve_shortcut,
    run_installer_raw_args, run_installer_silent, run_uninstaller_silent, sha256_bytes,
    sha256_file, stub_dir, HkcuTestKeyGuard, ParsedInstaller,
};
use rsis::compress::CompressionMethod;
use rsis::ir::{FrontendOptions, TargetArch};
use rsis::pak::{FLAG_FORCE_INTEGRITY, RSISPAK_HEADER_SIZE};
use rsis::pe::{Machine, PeFile, PeFormat};
use rsis::spec::{
    ArpSpec, CompressionCodecSpec, EnvScopeSpec, ExecutionLevelSpec, Installer, RegRootSpec,
    TargetArchSpec,
};
use tempfile::TempDir;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_NONE, REG_SZ,
};

const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

/// Creates a deterministic multi-file payload tree covering text, empty files,
/// highly compressible data, pseudo-random binary data, duplicates, and nested dirs.
fn create_test_payload_tree(src_root: &Path) -> BTreeMap<&'static str, Vec<u8>> {
    let mut expected = BTreeMap::new();

    expected.insert(
        "readme.txt",
        b"RSIS End-to-End Verification Payload\r\nLine 2: 0123456789\r\n".to_vec(),
    );
    expected.insert("empty.dat", Vec::new());

    let mut compressible = Vec::with_capacity(32 * 1024);
    for i in 0..(32 * 1024) {
        compressible.push(b"RSIS_REPEAT_PATTERN_0123456789ABCDEF"[i % 36]);
    }
    expected.insert("sub/compressible.bin", compressible);

    let mut random_bin = Vec::with_capacity(16 * 1024);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..(16 * 1024) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        random_bin.push((state & 0xFF) as u8);
    }
    expected.insert("sub/deep/random.bin", random_bin.clone());
    expected.insert("dup/random_copy.bin", random_bin);
    expected.insert("assets/config.ini", b"[rsis]\nmode=test\nversion=0.2.0\n".to_vec());

    for (rel, bytes) in &expected {
        let full = src_root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create payload parent dir");
        }
        fs::write(&full, bytes).expect("write payload file");
    }

    expected
}

fn verify_compression_extraction(
    label: &str,
    compressor_directive: &str,
    arch: TargetArch,
    expected_method: CompressionMethod,
    expected_solid: bool,
) {
    let work = TempDir::new().expect("create work tempdir");
    let src_dir = work.path().join("src");
    let install_dir = work.path().join("installed");
    let exe_path = work.path().join(format!("extract_{label}.exe"));

    let expected_files = create_test_payload_tree(&src_dir);
    let target_line = match arch {
        TargetArch::X64 => "Target amd64-unicode",
        TargetArch::X86 => "Target x86-unicode",
        TargetArch::Arm64 => "Target arm64-unicode",
    };

    let script = format!(
        r#"
Name "RSIS Extract {label}"
OutFile "ignored.exe"
RequestExecutionLevel user
{target_line}
{compressor_directive}

Section "Main"
  SetOutPath "$INSTDIR"
  File "src\readme.txt"
  File "src\empty.dat"

  SetOutPath "$INSTDIR\sub"
  File "src\sub\compressible.bin"

  SetOutPath "$INSTDIR\sub\deep"
  File "src\sub\deep\random.bin"

  SetOutPath "$INSTDIR\dup"
  File "src\dup\random_copy.bin"

  SetOutPath "$INSTDIR\assets"
  File "src\assets\config.ini"
SectionEnd
"#
    );

    let (ir, report) = compile_nsi_str_with_rsis(
        &script,
        &format!("extract_{label}.nsi"),
        work.path(),
        &exe_path,
    );
    assert_eq!(ir.config.compression, expected_method);
    assert_eq!(ir.config.solid, expected_solid);
    assert_eq!(ir.config.target_arch, arch);

    let parsed = ParsedInstaller::from_file(&exe_path).unwrap_or_else(|e| {
        panic!(
            "[{label}] compiled binary failed parse (stub={}): {e}",
            report.stub_source
        )
    });
    assert_eq!(parsed.codec(), expected_method);
    assert_eq!(parsed.is_solid(), expected_solid);
    assert_no_legacy_branding_file(&exe_path);

    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "[{label}] installer exited with {:?} (stub={})",
        status.code(),
        report.stub_source
    );

    for (rel, expected_bytes) in &expected_files {
        let out_file = install_dir.join(rel);
        assert!(
            out_file.is_file(),
            "[{label}] expected extracted file '{}' does not exist",
            out_file.display()
        );
        let actual_bytes = fs::read(&out_file).expect("read extracted file");
        assert_eq!(actual_bytes.len(), expected_bytes.len(), "[{label}] size mismatch on '{rel}'");
        assert_eq!(
            sha256_file(&out_file),
            sha256_bytes(expected_bytes),
            "[{label}] SHA-256 mismatch on '{rel}'"
        );
        assert_eq!(actual_bytes, *expected_bytes, "[{label}] content mismatch on '{rel}'");
    }
}

#[test]
fn extract_zstd_nonsolid_x64() {
    verify_compression_extraction(
        "zstd_x64",
        "SetCompressor zstd",
        TargetArch::X64,
        CompressionMethod::Zstd,
        false,
    );
}

#[test]
fn extract_zstd_solid_x64() {
    verify_compression_extraction(
        "zstd_solid_x64",
        "SetCompressor /SOLID zstd",
        TargetArch::X64,
        CompressionMethod::Zstd,
        true,
    );
}

#[test]
fn extract_lzma_nonsolid_x64() {
    verify_compression_extraction(
        "lzma_x64",
        "SetCompressor lzma",
        TargetArch::X64,
        CompressionMethod::Lzma,
        false,
    );
}

#[test]
fn extract_lzma_solid_x64() {
    verify_compression_extraction(
        "lzma_solid_x64",
        "SetCompressor /SOLID lzma",
        TargetArch::X64,
        CompressionMethod::Lzma,
        true,
    );
}

#[test]
fn extract_zstd_and_lzma_x86() {
    verify_compression_extraction(
        "zstd_x86",
        "SetCompressor zstd",
        TargetArch::X86,
        CompressionMethod::Zstd,
        false,
    );
    verify_compression_extraction(
        "lzma_solid_x86",
        "SetCompressor /SOLID lzma",
        TargetArch::X86,
        CompressionMethod::Lzma,
        true,
    );
}

fn parse_kv_file(path: &Path) -> BTreeMap<String, String> {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read report '{}': {e}", path.display()));
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

#[test]
fn frontend_nsi_registry_ini_shortcut_file_ops_and_uninstaller_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("nsi_inst");
    let exe_path = work.path().join("nsi_full.exe");
    let reg_guard = HkcuTestKeyGuard::new("e2e_nsi");
    let key = reg_guard.subkey().to_string();

    fs::write(work.path().join("target.txt"), b"SHORTCUT_TARGET_DATA").unwrap();
    fs::write(work.path().join("sample_a.dat"), b"FILE_A_CONTENT").unwrap();
    fs::write(work.path().join("sample_b.dat"), b"FILE_B_CONTENT").unwrap();

    let logic_include = if optional_nsis_dir().is_some() {
        "!include \"LogicLib.nsh\""
    } else {
        ""
    };

    let script = format!(
        r#"
{logic_include}
Name "RSIS Full NSI E2E"
OutFile "ignored.exe"
Target amd64-unicode
RequestExecutionLevel user
SetCompressor zstd

Section "Main"
  SetOutPath "$INSTDIR"
  File "target.txt"
  File "sample_a.dat"
  File "sample_b.dat"

  ; --- Registry ops (isolated HKCU test key) ---
  WriteRegStr HKCU "{key}" "StrVal" "HelloRSIS"
  WriteRegExpandStr HKCU "{key}" "ExpandVal" "%SystemRoot%\Temp"
  WriteRegDWORD HKCU "{key}" "DwordVal" 0x12345678
  WriteRegStr HKCU "{key}" "TempVal" "ToBeDeleted"
  WriteRegStr HKCU "{key}\ChildA" "Marker" "A"
  WriteRegStr HKCU "{key}\ChildB" "Marker" "B"

  ReadRegStr $0 HKCU "{key}" "StrVal"
  ReadRegStr $1 HKCU "{key}" "ExpandVal"
  ReadRegDWORD $2 HKCU "{key}" "DwordVal"

  StrCpy $3 ""
  StrCpy $R0 0
enum_keys_loop:
  EnumRegKey $R1 HKCU "{key}" $R0
  StrCmp $R1 "" enum_keys_done
  StrCpy $3 "$3|$R1"
  IntOp $R0 $R0 + 1
  Goto enum_keys_loop
enum_keys_done:

  DeleteRegValue HKCU "{key}" "TempVal"
  DeleteRegKey HKCU "{key}\ChildB"

  ClearErrors
  ReadRegStr $5 HKCU "{key}" "TempVal"
  StrCpy $6 "NO_ERR"
  IfErrors 0 +2
    StrCpy $6 "ERR_SET"

  ; --- INI ops ---
  WriteINIStr "$INSTDIR\cfg.ini" "Alpha" "Key1" "ValueOne"
  WriteINIStr "$INSTDIR\cfg.ini" "Alpha" "Key2" "ValueTwo"
  WriteINIStr "$INSTDIR\cfg.ini" "TempSec" "Gone" "Bye"
  ReadINIStr $7 "$INSTDIR\cfg.ini" "Alpha" "Key1"
  DeleteINIStr "$INSTDIR\cfg.ini" "Alpha" "Key2"
  DeleteINISec "$INSTDIR\cfg.ini" "TempSec"

  ; --- CreateShortcut ---
  CreateShortcut "$INSTDIR\LaunchTarget.lnk" "$INSTDIR\target.txt" "--verify" "" 0 SW_SHOWNORMAL "" "RSIS Shortcut Description"

  ; --- String / Int / FindFirst-FindNext ---
  StrLen $R3 "RSIS_LENGTH_14"
  IntOp $R4 20 + 22
  IntFmt $R5 "0x%04X" 0x1A2B
  StrCpy $R6 ""
  FindFirst $R7 $R8 "$INSTDIR\sample_*.dat"
find_loop:
  StrCmp $R8 "" find_done
  StrCpy $R6 "$R6|$R8"
  FindNext $R7 $R8
  Goto find_loop
find_done:
  FindClose $R7

  ; --- Write report ---
  FileOpen $9 "$INSTDIR\report.txt" w
  FileWrite $9 "STR=$0$\r$\n"
  FileWrite $9 "EXPAND=$1$\r$\n"
  FileWrite $9 "DWORD=$2$\r$\n"
  FileWrite $9 "KEY_COUNT=$R0$\r$\n"
  FileWrite $9 "KEYS=$3$\r$\n"
  FileWrite $9 "DEL_ERR=$6$\r$\n"
  FileWrite $9 "INI_K1=$7$\r$\n"
  FileWrite $9 "STRLEN=$R3$\r$\n"
  FileWrite $9 "INTOP=$R4$\r$\n"
  FileWrite $9 "INTFMT=$R5$\r$\n"
  FileWrite $9 "FOUND=$R6$\r$\n"
  FileClose $9

  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\target.txt"
  Delete "$INSTDIR\sample_a.dat"
  Delete "$INSTDIR\sample_b.dat"
  Delete "$INSTDIR\cfg.ini"
  Delete "$INSTDIR\LaunchTarget.lnk"
  Delete "$INSTDIR\report.txt"
  DeleteRegKey HKCU "{key}"
SectionEnd
"#
    );

    let (_ir, _report) = compile_nsi_str_with_rsis(&script, "nsi_full.nsi", work.path(), &exe_path);
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(status.success(), "nsi_full.exe exited with {:?}", status.code());

    let kv = parse_kv_file(&install_dir.join("report.txt"));
    assert_eq!(kv.get("STR").map(String::as_str), Some("HelloRSIS"));
    assert_eq!(kv.get("EXPAND").map(String::as_str), Some(r"%SystemRoot%\Temp"));
    assert_eq!(kv.get("DWORD").map(String::as_str), Some("305419896"));
    assert_eq!(kv.get("KEY_COUNT").map(String::as_str), Some("2"));
    assert!(kv.get("KEYS").unwrap().contains("ChildA"));
    assert!(kv.get("KEYS").unwrap().contains("ChildB"));
    assert_eq!(kv.get("DEL_ERR").map(String::as_str), Some("ERR_SET"));
    assert_eq!(kv.get("INI_K1").map(String::as_str), Some("ValueOne"));
    assert_eq!(kv.get("STRLEN").map(String::as_str), Some("14"));
    assert_eq!(kv.get("INTOP").map(String::as_str), Some("42"));
    assert_eq!(kv.get("INTFMT").map(String::as_str), Some("0x1A2B"));
    assert!(kv.get("FOUND").unwrap().contains("sample_a.dat"));
    assert!(kv.get("FOUND").unwrap().contains("sample_b.dat"));

    // Verify independent Win32 registry state
    assert_eq!(
        reg_guard.read_string(None, "StrVal"),
        Some((REG_SZ, "HelloRSIS".into()))
    );
    assert_eq!(
        reg_guard.read_string(None, "ExpandVal"),
        Some((REG_EXPAND_SZ, r"%SystemRoot%\Temp".into()))
    );
    assert_eq!(reg_guard.read_dword(None, "DwordVal"), Some(0x1234_5678));
    assert_eq!(reg_guard.read_string(None, "TempVal"), None);
    assert!(reg_guard.exists(Some("ChildA")));
    assert!(!reg_guard.exists(Some("ChildB")));

    // Verify shortcut via Windows COM IShellLinkW
    let lnk = resolve_shortcut(&install_dir.join("LaunchTarget.lnk")).expect("resolve shortcut");
    assert!(
        lnk.target_path.to_ascii_lowercase().ends_with("target.txt"),
        "unexpected shortcut target: {}",
        lnk.target_path
    );
    assert_eq!(lnk.arguments, "--verify");
    assert_eq!(lnk.description, "RSIS Shortcut Description");

    // Verify Uninstall.exe and run silent uninstaller
    let uninst_exe = install_dir.join("Uninstall.exe");
    assert!(uninst_exe.is_file());
    let uninst_parsed = ParsedInstaller::from_file(&uninst_exe).unwrap();
    assert!(uninst_parsed.is_uninstaller());

    let (_upid, ustatus) = run_uninstaller_silent(&uninst_exe, &install_dir, EXEC_TIMEOUT);
    assert!(ustatus.success(), "Uninstall.exe exited with {:?}", ustatus.code());
    assert!(!install_dir.join("target.txt").exists());
    assert!(!install_dir.join("LaunchTarget.lnk").exists());
    assert!(!install_dir.join("report.txt").exists());
    assert!(!reg_guard.exists(None));
}

#[test]
fn frontend_toml_auto_uninstall_and_isolated_arp_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("toml_inst");
    let exe_path = work.path().join("toml_e2e.exe");
    let reg_guard = HkcuTestKeyGuard::new("e2e_toml");
    let key_escaped = reg_guard.subkey().replace('\\', "\\\\");
    let arp_key_escaped = format!(r"{}\ARP", reg_guard.subkey()).replace('\\', "\\\\");

    let app_bytes = b"TOML frontend binary payload 2026!".to_vec();
    fs::write(work.path().join("app.bin"), &app_bytes).unwrap();

    let toml_src = format!(
        r#"
name = "TomlE2eApp"
version = "2.1.0.0"
publisher = "RSIS E2E"
arch = "x64"
autoUninstall = true

[compression]
codec = "zstd"
solid = true

[pe]
requestExecutionLevel = "user"

[arp]
enabled = true
registryRoot = "HKCU"
registryKey = "{arp_key_escaped}"
displayName = "TomlE2eApp"
displayVersion = "2.1.0.0"

[[files]]
source = "app.bin"
dest = "bin\\app.bin"

[[registry]]
root = "HKCU"
subkey = "{key_escaped}"
name = "Frontend"
kind = "sz"
value = "TOML"

[[ini]]
file = "$INSTDIR\\settings.ini"
section = "App"
key = "Mode"
value = "Declarative"

[[shortcuts]]
link = "$INSTDIR\\TomlApp.lnk"
target = "$INSTDIR\\bin\\app.bin"
parameters = "--from-toml"
description = "TOML Shortcut"
"#
    );

    let (_spec, report) = compile_toml_str_with_rsis(&toml_src, work.path(), &exe_path);
    assert_used_rust_stub(&report);
    assert_no_crt_dll_imports(&exe_path);
    assert_no_legacy_branding_file(&exe_path);

    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(status.success(), "toml_e2e.exe exited with {:?}", status.code());

    assert_eq!(fs::read(install_dir.join(r"bin\app.bin")).unwrap(), app_bytes);
    assert_eq!(
        reg_guard.read_string(None, "Frontend"),
        Some((REG_SZ, "TOML".into()))
    );
    assert_eq!(
        reg_guard.read_string(Some("ARP"), "DisplayName"),
        Some((REG_SZ, "TomlE2eApp".into()))
    );
    let ini_text = fs::read_to_string(install_dir.join("settings.ini")).unwrap();
    assert!(ini_text.contains("Mode=Declarative"));
    let lnk = resolve_shortcut(&install_dir.join("TomlApp.lnk")).expect("resolve shortcut");
    assert_eq!(lnk.arguments, "--from-toml");
    assert_eq!(lnk.description, "TOML Shortcut");

    // Run auto-synthesized uninstall.exe and confirm everything is cleaned up
    let uninst_exe = install_dir.join("uninstall.exe");
    assert!(uninst_exe.is_file());
    let (_upid, ustatus) = run_uninstaller_silent(&uninst_exe, &install_dir, EXEC_TIMEOUT);
    assert!(ustatus.success(), "toml uninstall.exe exited with {:?}", ustatus.code());
    assert!(!install_dir.join(r"bin\app.bin").exists());
    assert!(!install_dir.join("TomlApp.lnk").exists());
    assert!(!reg_guard.exists(Some("ARP")));
    assert_eq!(reg_guard.read_string(None, "Frontend"), None);
}

#[test]
fn frontend_ts_runtime_callbacks_and_auto_uninstall_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("ts_inst");
    let exe_path = work.path().join("ts_e2e.exe");
    let reg_guard = HkcuTestKeyGuard::new("e2e_ts");
    let key_escaped = reg_guard.subkey().replace('\\', "\\\\");
    let arp_key_escaped = format!(r"{}\ARP", reg_guard.subkey()).replace('\\', "\\\\");

    let payload = b"TypeScript frontend payload bytes!".to_vec();
    fs::write(work.path().join("ts_app.dat"), &payload).unwrap();

    let ts_src = format!(
        r#"
const APP_NAME = "TsE2eApp" as const;
const APP_VER = "3.4.5.0" as const;

export default defineInstaller({{
  name: APP_NAME,
  version: APP_VER,
  arch: "x64",
  autoUninstall: true,
  compression: {{ codec: "zstd", solid: false }},
  pe: {{ requestExecutionLevel: "user" }},
  arp: {{
    enabled: true,
    registryRoot: "HKCU",
    registryKey: "{arp_key_escaped}",
    displayName: APP_NAME,
    displayVersion: APP_VER,
  }},
  files: [
    {{ source: "ts_app.dat", dest: "ts_app.dat" }},
  ],
  registry: [
    {{ root: "HKCU", subkey: "{key_escaped}", name: "Frontend", kind: "sz", value: "TypeScript" }},
  ],
  callbacks: {{
    onInstSuccess: (ctx) => {{
      const note = `${{APP_NAME}}-${{APP_VER}}`;
      ctx.fs.writeTextFile(`${{ctx.instDir}}\\callback_ran.txt`, note);
      ctx.reg.writeStr("HKCU", "{key_escaped}", "CallbackMarker", note);
    }},
  }},
}});
"#
    );

    let (_spec, report) =
        compile_ts_str_with_rsis(&ts_src, "installer.ts", work.path(), &exe_path);
    assert_used_rust_stub(&report);
    assert_no_crt_dll_imports(&exe_path);
    assert_no_legacy_branding_file(&exe_path);

    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(status.success(), "ts_e2e.exe exited with {:?}", status.code());

    assert_eq!(fs::read(install_dir.join("ts_app.dat")).unwrap(), payload);
    assert_eq!(
        fs::read_to_string(install_dir.join("callback_ran.txt")).unwrap(),
        "TsE2eApp-3.4.5.0"
    );
    assert_eq!(
        reg_guard.read_string(None, "Frontend"),
        Some((REG_SZ, "TypeScript".into()))
    );
    assert_eq!(
        reg_guard.read_string(None, "CallbackMarker"),
        Some((REG_SZ, "TsE2eApp-3.4.5.0".into()))
    );
    assert_eq!(
        reg_guard.read_string(Some("ARP"), "DisplayName"),
        Some((REG_SZ, "TsE2eApp".into()))
    );

    // Run autoUninstall uninstaller and verify cleanup
    let uninst_exe = install_dir.join("uninstall.exe");
    assert!(uninst_exe.is_file());
    let (_upid, ustatus) = run_uninstaller_silent(&uninst_exe, &install_dir, EXEC_TIMEOUT);
    assert!(ustatus.success(), "ts uninstall.exe exited with {:?}", ustatus.code());
    assert!(!install_dir.join("ts_app.dat").exists());
    assert!(!reg_guard.exists(Some("ARP")));
    assert_eq!(reg_guard.read_string(None, "Frontend"), None);
}

#[test]
fn frontend_pure_rust_builder_lzma_solid_and_auto_uninstall_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("rust_inst");
    let exe_path = work.path().join("rust_e2e.exe");
    let reg_guard = HkcuTestKeyGuard::new("e2e_rust");
    let key = reg_guard.subkey().to_string();
    let arp_key = format!(r"{key}\ARP");

    let data = b"Pure Rust Installer builder LZMA solid E2E payload".repeat(32);

    let spec = Installer::new("RustE2eApp")
        .version("0.9.1.0")
        .out_file(&exe_path)
        .arch(TargetArchSpec::X64)
        .compression(CompressionCodecSpec::Lzma, Some(5))
        .solid(true)
        .execution_level(ExecutionLevelSpec::User)
        .auto_uninstall(true)
        .arp(ArpSpec {
            enabled: true,
            registry_root: Some(RegRootSpec::Hkcu),
            registry_key: Some(arp_key),
            display_name: Some("RustE2eApp".into()),
            display_version: Some("0.9.1.0".into()),
            ..ArpSpec::default()
        })
        .section("Core", |s| {
            s.read_only()
                .file_bytes(data.clone(), r"lib\core.bin")
                .reg_str(RegRootSpec::Hkcu, &key, "Builder", "PureRust")
                .ini_str(r"$INSTDIR\app.ini", "Build", "Codec", "LZMA")
        })
        .build()
        .unwrap();

    let report = compile_spec_with_rsis(&spec, &exe_path);
    assert_used_rust_stub(&report);

    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(status.success(), "rust_e2e.exe exited with {:?}", status.code());
    assert_eq!(fs::read(install_dir.join(r"lib\core.bin")).unwrap(), data);
    assert_eq!(
        reg_guard.read_string(None, "Builder"),
        Some((REG_SZ, "PureRust".into()))
    );
    assert_eq!(
        reg_guard.read_string(Some("ARP"), "DisplayVersion"),
        Some((REG_SZ, "0.9.1.0".into()))
    );

    let uninst_exe = install_dir.join("uninstall.exe");
    let (_upid, ustatus) = run_uninstaller_silent(&uninst_exe, &install_dir, EXEC_TIMEOUT);
    assert!(ustatus.success());
    assert!(!install_dir.join(r"lib\core.bin").exists());
    assert!(!reg_guard.exists(Some("ARP")));
    assert_eq!(reg_guard.read_string(None, "Builder"), None);
}

#[test]
fn builtin_plugins_userinfo_int64op_and_safe_system_call_e2e() {
    let work = TempDir::new().expect("create work tempdir");

    for (label, arch_opt) in [("x64", TargetArch::X64), ("x86", TargetArch::X86)] {
        let install_dir = work.path().join(format!("plug_{label}"));
        let exe_path = work.path().join(format!("plug_{label}.exe"));

        let script = r#"
Name "RSIS Builtin Plugins E2E"
OutFile "ignored.exe"
RequestExecutionLevel user

Section "Plugins"
  SetOutPath "$INSTDIR"

  UserInfo::GetAccountType
  Pop $0
  UserInfo::GetName
  Pop $1

  ; 64-bit arithmetic beyond 32-bit range via built-in System::Int64Op
  System::Int64Op 3000000000 + 2000000000
  Pop $2

  ; Safe allowlisted System::Call: SM_CXPADDEDBORDER (92) MUST be 0 on subsystem 5.01/5.02!
  System::Call "user32::GetSystemMetrics(i 92) i .r3"

  FileOpen $9 "$INSTDIR\plug_out.txt" w
  FileWrite $9 "ACCT=$0$\r$\n"
  FileWrite $9 "USER=$1$\r$\n"
  FileWrite $9 "INT64=$2$\r$\n"
  FileWrite $9 "PADDED_BORDER=$3$\r$\n"
  FileClose $9
SectionEnd
"#;
        let opts = FrontendOptions {
            base_dir: Some(work.path().to_path_buf()),
            target_arch_override: Some(arch_opt),
            ..Default::default()
        };
        let (ir, report) = compile_nsi_str_with_options(
            script,
            &format!("plug_{label}.nsi"),
            &opts,
            &exe_path,
        );
        assert!(ir.datablock.is_empty(), "[{label}] zero external DLLs should be bundled");
        assert_used_rust_stub(&report);

        let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
        assert!(status.success(), "[{label}] plugin E2E exited with {:?}", status.code());

        let kv = parse_kv_file(&install_dir.join("plug_out.txt"));
        let acct = kv.get("ACCT").map(String::as_str).unwrap_or("");
        assert!(
            matches!(acct, "Admin" | "Power" | "User" | "Guest"),
            "[{label}] unexpected UserInfo::GetAccountType: {acct:?}"
        );
        assert!(
            !kv.get("USER").map(String::as_str).unwrap_or("").is_empty(),
            "[{label}] UserInfo::GetName must return non-empty username"
        );
        assert_eq!(
            kv.get("INT64").map(String::as_str),
            Some("5000000000"),
            "[{label}] System::Int64Op 3B+2B mismatch"
        );
        assert_eq!(
            kv.get("PADDED_BORDER").map(String::as_str),
            Some("0"),
            "[{label}] SM_CXPADDEDBORDER inside subsystem 5.01/5.02 stub must be 0!"
        );
    }
}

#[test]
fn runtime_sha256_tamper_rejection_and_force_integrity_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    fs::write(work.path().join("secret.txt"), b"MUST_NOT_EXTRACT_IF_TAMPERED").unwrap();

    // 1. Default (`CRCCheck on`): corrupting body fails safely with zero extraction
    let orig_on = work.path().join("orig_on.exe");
    let script_on = r#"
Name "RSIS Integrity On"
OutFile "ignored.exe"
Target amd64-unicode
RequestExecutionLevel user
CRCCheck on

Section "Main"
  SetOutPath "$INSTDIR"
  File "secret.txt"
SectionEnd
"#;
    compile_nsi_str_with_rsis(script_on, "int_on.nsi", work.path(), &orig_on);
    let parsed_on = ParsedInstaller::from_file(&orig_on).unwrap();

    // Flip a byte inside the compressed overlay body
    let mut bad_body_bytes = fs::read(&orig_on).unwrap();
    let body_flip_idx = (parsed_on.overlay.offset as usize) + RSISPAK_HEADER_SIZE + 8;
    bad_body_bytes[body_flip_idx] ^= 0xFF;
    let bad_body_exe = work.path().join("bad_body.exe");
    fs::write(&bad_body_exe, &bad_body_bytes).unwrap();

    let dir_bad_body = work.path().join("out_bad_body");
    let (_pid, status_bad) = run_installer_silent(&bad_body_exe, &dir_bad_body, EXEC_TIMEOUT);
    assert!(
        !status_bad.success(),
        "body-tampered installer must fail with non-zero exit"
    );
    assert!(
        !dir_bad_body.join("secret.txt").exists(),
        "body-tampered installer must NOT extract files"
    );

    // Flip a byte inside the header hashed region (flags/codec/etc.) -> header_sha256 mismatch
    let mut bad_hdr_bytes = fs::read(&orig_on).unwrap();
    let hdr_flip_idx = (parsed_on.overlay.offset as usize) + 0x20;
    bad_hdr_bytes[hdr_flip_idx] ^= 0x55;
    let bad_hdr_exe = work.path().join("bad_hdr.exe");
    fs::write(&bad_hdr_exe, &bad_hdr_bytes).unwrap();

    let dir_bad_hdr = work.path().join("out_bad_hdr");
    let (_pid, status_hdr) = run_installer_silent(&bad_hdr_exe, &dir_bad_hdr, EXEC_TIMEOUT);
    assert!(
        !status_hdr.success(),
        "header-tampered installer must fail with non-zero exit"
    );
    assert!(!dir_bad_hdr.join("secret.txt").exists());

    // 2. `CRCCheck force` (`FLAG_FORCE_INTEGRITY`): rejects tamper even with `/NCRC`!
    let orig_force = work.path().join("orig_force.exe");
    let script_force = r#"
Name "RSIS Integrity Force"
OutFile "ignored.exe"
Target amd64-unicode
RequestExecutionLevel user
CRCCheck force

Section "Main"
  SetOutPath "$INSTDIR"
  File "secret.txt"
SectionEnd
"#;
    compile_nsi_str_with_rsis(script_force, "int_force.nsi", work.path(), &orig_force);
    let parsed_force = ParsedInstaller::from_file(&orig_force).unwrap();
    assert_ne!(parsed_force.overlay.header.flags & FLAG_FORCE_INTEGRITY, 0);

    let mut bad_force_bytes = fs::read(&orig_force).unwrap();
    let flip_idx = (parsed_force.overlay.offset as usize) + RSISPAK_HEADER_SIZE + 8;
    bad_force_bytes[flip_idx] ^= 0xAA;
    let bad_force_exe = work.path().join("bad_force.exe");
    fs::write(&bad_force_exe, &bad_force_bytes).unwrap();

    let dir_bad_force = work.path().join("out_bad_force");
    let (_pid, status_force) = run_installer_raw_args(
        &bad_force_exe,
        &format!("/S /NCRC /D={}", dir_bad_force.display()),
        EXEC_TIMEOUT,
    );
    assert!(
        !status_force.success(),
        "CRCCheck force must reject tampered installer even when /NCRC is passed"
    );
    assert!(!dir_bad_force.join("secret.txt").exists());
}

#[test]
fn all_six_lean_stubs_zero_crt_imports_and_distinct_slim_codecs() {
    let dir = stub_dir();
    let expected_stubs = [
        ("zstd-x64.exe", PeFormat::Pe32Plus, Machine::Amd64),
        ("lzma-x64.exe", PeFormat::Pe32Plus, Machine::Amd64),
        ("stub-x64.exe", PeFormat::Pe32Plus, Machine::Amd64),
        ("zstd-x86.exe", PeFormat::Pe32, Machine::I386),
        ("lzma-x86.exe", PeFormat::Pe32, Machine::I386),
        ("stub-x86.exe", PeFormat::Pe32, Machine::I386),
    ];

    let mut sizes = BTreeMap::new();
    let mut hashes = BTreeSet::new();

    for (name, exp_fmt, exp_mach) in expected_stubs {
        let p = dir.join(name);
        assert!(p.is_file(), "expected compiled lean stub at {}", p.display());
        assert_no_crt_dll_imports(&p);
        assert_no_legacy_branding_file(&p);

        let bytes = fs::read(&p).unwrap();
        let pe = PeFile::parse(&bytes).unwrap();
        assert_eq!(pe.format(), exp_fmt, "{name} format mismatch");
        assert_eq!(pe.machine(), exp_mach, "{name} machine mismatch");

        sizes.insert(name, bytes.len());
        hashes.insert(sha256_bytes(&bytes));
    }

    // All 6 stubs must be distinct binaries, and slim codec stubs must be <= universal stubs
    assert_eq!(hashes.len(), 6, "all 6 lean stubs should have distinct hashes");
    assert!(sizes["zstd-x64.exe"] < sizes["stub-x64.exe"]);
    assert!(sizes["lzma-x64.exe"] < sizes["stub-x64.exe"]);
    assert!(sizes["zstd-x86.exe"] < sizes["stub-x86.exe"]);
    assert!(sizes["lzma-x86.exe"] < sizes["stub-x86.exe"]);
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn reg_read_raw(root: HKEY, subkey: &str, value_name: &str) -> Option<(u32, Vec<u8>)> {
    let sub_w = to_wide_nul(subkey);
    let val_w = to_wide_nul(value_name);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }

    let mut reg_type = 0u32;
    let mut byte_len = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS {
        unsafe { RegCloseKey(hkey) };
        return None;
    }

    if byte_len == 0 {
        unsafe { RegCloseKey(hkey) };
        return Some((reg_type, Vec::new()));
    }

    let mut buf = vec![0u8; byte_len as usize];
    let mut actual_len = byte_len;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut actual_len,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    buf.truncate(actual_len as usize);
    Some((reg_type, buf))
}

fn decode_utf16_le_lossy(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let cu = u16::from_le_bytes([chunk[0], chunk[1]]);
        if cu == 0 {
            break;
        }
        units.push(cu);
    }
    String::from_utf16_lossy(&units)
}

fn encode_multi_sz_utf16_le(items: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        for cu in item.encode_utf16() {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    if out.is_empty() {
        out.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        out.extend_from_slice(&[0, 0]);
    }
    out
}

/// Restores `HKCU\Environment\Path` byte-for-byte and deletes temporary `RSIS_E2E_ENV_*` values
/// on drop so live `EnvSetPath` tests never pollute user or machine environment state.
struct UserEnvSnapshotGuard {
    orig_path: Option<(u32, Vec<u8>)>,
    temp_vars: Vec<String>,
}

impl UserEnvSnapshotGuard {
    fn new(temp_vars: Vec<String>) -> Self {
        let orig_path = reg_read_raw(HKEY_CURRENT_USER, "Environment", "Path");
        Self {
            orig_path,
            temp_vars,
        }
    }
}

impl Drop for UserEnvSnapshotGuard {
    fn drop(&mut self) {
        let sub_w = to_wide_nul("Environment");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if rc != ERROR_SUCCESS {
            return;
        }
        for name in &self.temp_vars {
            let val_w = to_wide_nul(name);
            unsafe {
                RegDeleteValueW(hkey, val_w.as_ptr());
            }
        }
        let path_w = to_wide_nul("Path");
        match &self.orig_path {
            Some((reg_type, bytes)) => {
                unsafe {
                    RegSetValueExW(
                        hkey,
                        path_w.as_ptr(),
                        0,
                        *reg_type,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                    );
                }
            }
            None => {
                unsafe {
                    RegDeleteValueW(hkey, path_w.as_ptr());
                }
            }
        }
        unsafe { RegCloseKey(hkey) };
    }
}

#[test]
fn reg_write_binary_multi_sz_and_none_nsi_and_toml_e2e() {
    let work = TempDir::new().expect("create work tempdir");

    // 1. `.nsi` frontend: WriteRegBin, WriteRegMultiStr /REGEDIT5, WriteRegNone
    let nsi_inst = work.path().join("nsi_reg_bin_inst");
    let nsi_exe = work.path().join("nsi_reg_bin.exe");
    let nsi_guard = HkcuTestKeyGuard::new("e2e_regbin_nsi");
    let nsi_key = nsi_guard.subkey().to_string();

    // "One\0Two\0\0" in UTF-16LE hex
    let nsi_multi_expected = encode_multi_sz_utf16_le(&["One", "Two"]);
    let nsi_multi_hex: String = nsi_multi_expected
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();

    let nsi_script = format!(
        r#"
Name "RSIS RegBin NSI E2E"
OutFile "ignored.exe"
Target amd64-unicode
RequestExecutionLevel user
SetCompressor zstd

Section "Main"
  SetOutPath "$INSTDIR"
  WriteRegBin HKCU "{nsi_key}" "BinVal" DEADBEEF0102
  WriteRegMultiStr /REGEDIT5 HKCU "{nsi_key}" "MultiVal" {nsi_multi_hex}
  WriteRegNone HKCU "{nsi_key}" "NoneVal"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  DeleteRegKey HKCU "{nsi_key}"
SectionEnd
"#
    );

    compile_nsi_str_with_rsis(&nsi_script, "nsi_reg_bin.nsi", work.path(), &nsi_exe);
    let (_pid, status) = run_installer_silent(&nsi_exe, &nsi_inst, EXEC_TIMEOUT);
    assert!(status.success(), "nsi_reg_bin.exe exited with {:?}", status.code());

    assert_eq!(
        reg_read_raw(HKEY_CURRENT_USER, &nsi_key, "BinVal"),
        Some((REG_BINARY, vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]))
    );
    assert_eq!(
        reg_read_raw(HKEY_CURRENT_USER, &nsi_key, "MultiVal"),
        Some((REG_MULTI_SZ, nsi_multi_expected))
    );
    assert_eq!(
        reg_read_raw(HKEY_CURRENT_USER, &nsi_key, "NoneVal"),
        Some((REG_NONE, Vec::new()))
    );

    let (_upid, ustatus) = run_uninstaller_silent(&nsi_inst.join("Uninstall.exe"), &nsi_inst, EXEC_TIMEOUT);
    assert!(ustatus.success(), "nsi_reg_bin Uninstall.exe exited with {:?}", ustatus.code());
    assert!(!nsi_guard.exists(None));

    // 2. Declarative TOML frontend: kind = "binary" / "multiSz" / "none"
    let toml_inst = work.path().join("toml_reg_bin_inst");
    let toml_exe = work.path().join("toml_reg_bin.exe");
    let toml_guard = HkcuTestKeyGuard::new("e2e_regbin_toml");
    let toml_key = toml_guard.subkey().to_string();
    let toml_key_esc = toml_key.replace('\\', "\\\\");
    let toml_arp_esc = format!(r"{toml_key}\ARP").replace('\\', "\\\\");
    let toml_multi_expected = encode_multi_sz_utf16_le(&["Alpha", "Beta"]);

    let toml_src = format!(
        r#"
name = "TomlRegBinE2e"
version = "1.0.0.0"
arch = "x64"
autoUninstall = true

[pe]
requestExecutionLevel = "user"

[arp]
enabled = true
registryRoot = "HKCU"
registryKey = "{toml_arp_esc}"
displayName = "TomlRegBinE2e"

[[registry]]
root = "HKCU"
subkey = "{toml_key_esc}"
name = "BinVal"
kind = "binary"
value = "01 02 FE FF"

[[registry]]
root = "HKCU"
subkey = "{toml_key_esc}"
name = "MultiVal"
kind = "multiSz"
value = "Alpha\u0000Beta"

[[registry]]
root = "HKCU"
subkey = "{toml_key_esc}"
name = "NoneVal"
kind = "none"
value = ""
"#
    );

    let (_spec, report) = compile_toml_str_with_rsis(&toml_src, work.path(), &toml_exe);
    assert_used_rust_stub(&report);
    let (_pid, status) = run_installer_silent(&toml_exe, &toml_inst, EXEC_TIMEOUT);
    assert!(status.success(), "toml_reg_bin.exe exited with {:?}", status.code());

    assert_eq!(
        reg_read_raw(HKEY_CURRENT_USER, &toml_key, "BinVal"),
        Some((REG_BINARY, vec![0x01, 0x02, 0xFE, 0xFF]))
    );
    assert_eq!(
        reg_read_raw(HKEY_CURRENT_USER, &toml_key, "MultiVal"),
        Some((REG_MULTI_SZ, toml_multi_expected))
    );
    assert_eq!(
        reg_read_raw(HKEY_CURRENT_USER, &toml_key, "NoneVal"),
        Some((REG_NONE, Vec::new()))
    );

    let (_upid, ustatus) =
        run_uninstaller_silent(&toml_inst.join("uninstall.exe"), &toml_inst, EXEC_TIMEOUT);
    assert!(ustatus.success(), "toml_reg_bin uninstall.exe exited with {:?}", ustatus.code());
    assert_eq!(reg_read_raw(HKEY_CURRENT_USER, &toml_key, "BinVal"), None);
    assert_eq!(reg_read_raw(HKEY_CURRENT_USER, &toml_key, "MultiVal"), None);
    assert_eq!(reg_read_raw(HKEY_CURRENT_USER, &toml_key, "NoneVal"), None);
    assert!(!toml_guard.exists(Some("ARP")));
}

#[test]
fn env_set_path_user_env_and_path_without_corrupting_hklm_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let pid = std::process::id();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let var_toml = format!("RSIS_E2E_ENV_TOML_{pid}_{nonce}");
    let var_deleted = format!("RSIS_E2E_ENV_DEL_{pid}_{nonce}");
    let _env_guard = UserEnvSnapshotGuard::new(vec![var_toml.clone(), var_deleted.clone()]);

    const HKLM_ENV_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    let hklm_path_before = reg_read_raw(HKEY_LOCAL_MACHINE, HKLM_ENV_KEY, "Path");

    // 1. Declarative TOML `[[envVars]]`: user env set + Path append + autoUninstall delete/remove
    let toml_inst = work.path().join("env_toml_inst");
    let toml_exe = work.path().join("env_toml.exe");
    let toml_path_dir = work.path().join(format!("rsis_append_{pid}_{nonce}"));
    let toml_path_str = toml_path_dir.to_string_lossy().to_string();
    let toml_path_esc = toml_path_str.replace('\\', "\\\\");
    let reg_guard = HkcuTestKeyGuard::new("e2e_env_toml");
    let arp_esc = format!(r"{}\ARP", reg_guard.subkey()).replace('\\', "\\\\");

    let toml_src = format!(
        r#"
name = "EnvTomlE2e"
version = "1.0.0.0"
arch = "x64"
autoUninstall = true

[pe]
requestExecutionLevel = "user"

[arp]
enabled = true
registryRoot = "HKCU"
registryKey = "{arp_esc}"
displayName = "EnvTomlE2e"

[[envVars]]
scope = "user"
name = "{var_toml}"
value = "RsisUserEnvOk"
removeOnUninstall = true

[[envVars]]
scope = "user"
name = "Path"
value = "{toml_path_esc}"
appendPath = true
removeOnUninstall = true
"#
    );

    let (_spec, report) = compile_toml_str_with_rsis(&toml_src, work.path(), &toml_exe);
    assert_used_rust_stub(&report);
    let (_pid, status) = run_installer_silent(&toml_exe, &toml_inst, EXEC_TIMEOUT);
    assert!(status.success(), "env_toml.exe exited with {:?}", status.code());

    let (rt, raw_val) = reg_read_raw(HKEY_CURRENT_USER, "Environment", &var_toml)
        .expect("expected user env var to be created in HKCU\\Environment");
    assert_eq!(rt, REG_SZ);
    assert_eq!(decode_utf16_le_lossy(&raw_val), "RsisUserEnvOk");

    let (prt, raw_path) = reg_read_raw(HKEY_CURRENT_USER, "Environment", "Path")
        .expect("expected HKCU\\Environment\\Path to exist after append");
    assert_eq!(prt, REG_EXPAND_SZ);
    let path_after_append = decode_utf16_le_lossy(&raw_path);
    assert!(
        path_after_append
            .split(';')
            .any(|seg| seg.eq_ignore_ascii_case(&toml_path_str)),
        "expected appended dir '{toml_path_str}' in HKCU Path: {path_after_append:?}"
    );
    assert_eq!(
        reg_read_raw(HKEY_LOCAL_MACHINE, HKLM_ENV_KEY, "Path"),
        hklm_path_before,
        "HKLM Path must remain byte-for-byte untouched"
    );

    // Run autoUninstall uninstaller: must delete var and remove appended Path entry
    let (_upid, ustatus) =
        run_uninstaller_silent(&toml_inst.join("uninstall.exe"), &toml_inst, EXEC_TIMEOUT);
    assert!(ustatus.success(), "env_toml uninstall.exe exited with {:?}", ustatus.code());
    assert_eq!(
        reg_read_raw(HKEY_CURRENT_USER, "Environment", &var_toml),
        None,
        "uninstaller must delete user env var"
    );
    let path_after_uninst = reg_read_raw(HKEY_CURRENT_USER, "Environment", "Path")
        .map(|(_, b)| decode_utf16_le_lossy(&b))
        .unwrap_or_default();
    assert!(
        !path_after_uninst
            .split(';')
            .any(|seg| seg.eq_ignore_ascii_case(&toml_path_str)),
        "uninstaller must remove appended dir '{toml_path_str}' from HKCU Path: {path_after_uninst:?}"
    );
    assert_eq!(
        reg_read_raw(HKEY_LOCAL_MACHINE, HKLM_ENV_KEY, "Path"),
        hklm_path_before,
        "HKLM Path must remain byte-for-byte untouched after uninstall"
    );

    // 2. Fluent Rust builder `Stmt::EnvSet` / `EnvDelete` / `EnvPathAdd(prepend=true)` / `EnvPathRemove`
    let prepend_dir = work.path().join(format!("rsis_prepend_{pid}_{nonce}"));
    let prepend_str = prepend_dir.to_string_lossy().to_string();
    let keep_dir = work.path().join(format!("rsis_keep_{pid}_{nonce}"));
    let keep_str = keep_dir.to_string_lossy().to_string();
    let rust_exe = work.path().join("env_rust_ops.exe");
    let rust_inst = work.path().join("env_rust_inst");

    let spec = Installer::new("EnvRustOpsE2e")
        .version("1.0.0.0")
        .out_file(&rust_exe)
        .arch(TargetArchSpec::X64)
        .execution_level(ExecutionLevelSpec::User)
        .auto_uninstall(false)
        .run(|b| {
            b.env_set(EnvScopeSpec::User, var_deleted.as_str(), "Transient")
                .env_delete(EnvScopeSpec::User, var_deleted.as_str())
                .env_path_add(EnvScopeSpec::User, keep_str.as_str(), false)
                .env_path_add(EnvScopeSpec::User, prepend_str.as_str(), true)
                .env_path_remove(EnvScopeSpec::User, keep_str.as_str());
        })
        .build()
        .unwrap();

    let report = compile_spec_with_rsis(&spec, &rust_exe);
    assert_used_rust_stub(&report);
    let (_pid, status) = run_installer_silent(&rust_exe, &rust_inst, EXEC_TIMEOUT);
    assert!(status.success(), "env_rust_ops.exe exited with {:?}", status.code());

    assert_eq!(
        reg_read_raw(HKEY_CURRENT_USER, "Environment", &var_deleted),
        None,
        "env_delete must remove the variable written by env_set"
    );
    let (_, raw_path2) = reg_read_raw(HKEY_CURRENT_USER, "Environment", "Path")
        .expect("expected HKCU\\Environment\\Path after prepend");
    let path_entries: Vec<String> = decode_utf16_le_lossy(&raw_path2)
        .split(';')
        .map(str::to_string)
        .collect();
    assert!(
        path_entries
            .first()
            .is_some_and(|first| first.eq_ignore_ascii_case(&prepend_str)),
        "expected prepended dir '{prepend_str}' at front of HKCU Path: {path_entries:?}"
    );
    assert!(
        !path_entries
            .iter()
            .any(|seg| seg.eq_ignore_ascii_case(&keep_str)),
        "expected removed dir '{keep_str}' to be absent from HKCU Path: {path_entries:?}"
    );
    assert_eq!(
        reg_read_raw(HKEY_LOCAL_MACHINE, HKLM_ENV_KEY, "Path"),
        hklm_path_before,
        "HKLM Path must remain byte-for-byte untouched across all EnvSetPath op_codes"
    );
}
