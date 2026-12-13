//! Real Windows `.exe` end-to-end execution verification suite using our genuine Rust `stub`
//! binaries (`target/stubs`):
//! - Multi-file tree extraction + byte-for-byte & SHA-256 verification across all 6 compression
//!   modes (`zlib`, `/SOLID zlib`, `bzip2`, `/SOLID bzip2`, `lzma`, `/SOLID lzma`) and ANSI mode.
//! - Comprehensive VM instruction verification: Registry, INI, CreateShortcut (COM resolution),
//!   LogicLib (`${If}`/`${Else}`/`${While}`/`${Switch}`), string/integer/file/dir/find ops.
//! - Uninstaller E2E (`WriteUninstaller`, PE & CRC32 check, `Uninstall.exe /S _?=<dir>`).
//! - Real 32-bit NSIS Plugins E2E (`UserInfo`, `System`, `nsExec`).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use rsis::compress::CompressionMethod;
use rsis::format::Opcode;
use rsis::ir::FrontendOptions;
use rsis::pe::{Machine, PeFile, PeFormat};
use common::{
    assert_no_crt_dll_imports, compile_nsi_str_with_options, compile_nsi_str_with_rsis,
    resolve_shortcut, run_installer_raw_args, run_installer_silent, run_uninstaller_silent,
    sha256_bytes, sha256_file, stub_dir, HkcuTestKeyGuard, ParsedInstaller,
};
use tempfile::TempDir;
use windows_sys::Win32::System::Registry::{REG_EXPAND_SZ, REG_SZ};

const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

/// Creates a deterministic multi-file payload tree covering text, empty files,
/// highly compressible data, pseudo-random binary data, duplicates, and nested dirs.
fn create_test_payload_tree(src_root: &Path) -> BTreeMap<&'static str, Vec<u8>> {
    let mut expected = BTreeMap::new();

    // 1. UTF-8 text file
    let readme = b"RSIS End-to-End Verification Payload\r\nLine 2: 0123456789\r\n".to_vec();
    expected.insert("readme.txt", readme);

    // 2. Empty 0-byte file
    expected.insert("empty.dat", Vec::new());

    // 3. Highly compressible repetitive binary (~32 KiB)
    let mut compressible = Vec::with_capacity(32 * 1024);
    for i in 0..(32 * 1024) {
        compressible.push(b"RSIS_REPEAT_PATTERN_0123456789ABCDEF"[i % 36]);
    }
    expected.insert("sub/compressible.bin", compressible);

    // 4. Deterministic pseudo-random (xorshift64) binary (~16 KiB)
    let mut random_bin = Vec::with_capacity(16 * 1024);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..(16 * 1024) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        random_bin.push((state & 0xFF) as u8);
    }
    expected.insert("sub/deep/random.bin", random_bin.clone());

    // 5. Duplicate content (exercises datablock deduplication)
    expected.insert("dup/random_copy.bin", random_bin);

    // 6. Small config file
    let cfg = b"[rsis]\nmode=test\nversion=3.12\n".to_vec();
    expected.insert("assets/config.ini", cfg);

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
    unicode: bool,
    expected_method: CompressionMethod,
    expected_solid: bool,
) {
    let work = TempDir::new().expect("create work tempdir");
    let src_dir = work.path().join("src");
    let install_dir = work.path().join("installed");
    let exe_path = work.path().join(format!("extract_{label}.exe"));

    let expected_files = create_test_payload_tree(&src_dir);
    let unicode_str = if unicode { "True" } else { "False" };

    let script = format!(
        r#"
Name "RSIS Extract {label}"
OutFile "ignored.exe"
RequestExecutionLevel user
Unicode {unicode_str}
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
    assert_eq!(ir.config.unicode, unicode);

    // Validate binary format & CRC32 before execution
    let parsed = ParsedInstaller::from_file(
        &exe_path,
        expected_method,
        expected_solid,
        unicode,
        ir.config.target_arch.is_64bit(),
    )
    .unwrap_or_else(|e| {
        panic!(
            "[{label}] compiled binary failed parse (stub={}): {e}",
            report.stub_source
        )
    });
    assert!(parsed.overlay.crc32.is_some(), "[{label}] missing CRC32");

    // Execute real Windows .exe silently
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "[{label}] installer exited with {:?} (stub={})",
        status.code(),
        report.stub_source
    );

    // Verify EVERY extracted file byte-for-byte and via SHA-256
    for (rel, expected_bytes) in &expected_files {
        let out_file = install_dir.join(rel);
        assert!(
            out_file.is_file(),
            "[{label}] expected extracted file '{}' does not exist",
            out_file.display()
        );
        let actual_bytes = fs::read(&out_file).expect("read extracted file");
        assert_eq!(
            actual_bytes.len(),
            expected_bytes.len(),
            "[{label}] size mismatch on '{rel}'"
        );
        assert_eq!(
            sha256_file(&out_file),
            sha256_bytes(expected_bytes),
            "[{label}] SHA-256 mismatch on '{rel}'"
        );
        assert_eq!(
            actual_bytes, *expected_bytes,
            "[{label}] byte-for-byte content mismatch on '{rel}'"
        );
    }
}

#[test]
fn extract_zlib_nonsolid_unicode() {
    verify_compression_extraction(
        "zlib",
        "SetCompressor zlib",
        true,
        CompressionMethod::Zlib,
        false,
    );
}

#[test]
fn extract_zlib_solid_unicode() {
    verify_compression_extraction(
        "zlib_solid",
        "SetCompressor /SOLID zlib",
        true,
        CompressionMethod::Zlib,
        true,
    );
}

#[test]
fn extract_bzip2_nonsolid_unicode() {
    verify_compression_extraction(
        "bzip2",
        "SetCompressor bzip2",
        true,
        CompressionMethod::Bzip2,
        false,
    );
}

#[test]
fn extract_bzip2_solid_unicode() {
    verify_compression_extraction(
        "bzip2_solid",
        "SetCompressor /SOLID bzip2",
        true,
        CompressionMethod::Bzip2,
        true,
    );
}

#[test]
fn extract_lzma_nonsolid_unicode() {
    verify_compression_extraction(
        "lzma",
        "SetCompressor lzma",
        true,
        CompressionMethod::Lzma,
        false,
    );
}

#[test]
fn extract_lzma_solid_unicode() {
    verify_compression_extraction(
        "lzma_solid",
        "SetCompressor /SOLID lzma",
        true,
        CompressionMethod::Lzma,
        true,
    );
}

#[test]
fn extract_zlib_ansi_mode() {
    verify_compression_extraction(
        "zlib_ansi",
        "SetCompressor zlib",
        false,
        CompressionMethod::Zlib,
        false,
    );
}

/// Parses simple `KEY=VALUE` lines written by test scripts.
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
fn vm_registry_instructions_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("inst");
    let exe_path = work.path().join("reg_test.exe");
    let reg_guard = HkcuTestKeyGuard::new("vmreg");
    let key = reg_guard.subkey();

    let script = format!(
        r#"
Name "RSIS Registry VM Test"
OutFile "ignored.exe"
RequestExecutionLevel user
Unicode True

Section "RegOps"
  SetOutPath "$INSTDIR"

  ; Write diverse value types & subkeys
  WriteRegStr HKCU "{key}" "StrVal" "HelloRSIS"
  WriteRegExpandStr HKCU "{key}" "ExpandVal" "%SystemRoot%\Temp"
  WriteRegDWORD HKCU "{key}" "DwordVal" 0x12345678
  WriteRegStr HKCU "{key}" "TempVal" "ToBeDeleted"

  WriteRegStr HKCU "{key}\ChildA" "Marker" "A"
  WriteRegStr HKCU "{key}\ChildB" "Marker" "B"

  ; Read back inside VM
  ReadRegStr $0 HKCU "{key}" "StrVal"
  ReadRegStr $1 HKCU "{key}" "ExpandVal"
  ReadRegDWORD $2 HKCU "{key}" "DwordVal"

  ; Enumerate subkeys (ChildA, ChildB)
  StrCpy $3 ""
  StrCpy $R0 0
enum_keys_loop:
  EnumRegKey $R1 HKCU "{key}" $R0
  StrCmp $R1 "" enum_keys_done
  StrCpy $3 "$3|$R1"
  IntOp $R0 $R0 + 1
  Goto enum_keys_loop
enum_keys_done:

  ; Enumerate values
  StrCpy $4 ""
  StrCpy $R2 0
enum_vals_loop:
  EnumRegValue $R3 HKCU "{key}" $R2
  StrCmp $R3 "" enum_vals_done
  StrCpy $4 "$4|$R3"
  IntOp $R2 $R2 + 1
  Goto enum_vals_loop
enum_vals_done:

  ; Delete single value and one child subkey
  DeleteRegValue HKCU "{key}" "TempVal"
  DeleteRegKey HKCU "{key}\ChildB"

  ; Verify deleted value reads empty with error flag set
  ClearErrors
  ReadRegStr $5 HKCU "{key}" "TempVal"
  StrCpy $6 "NO_ERR"
  IfErrors 0 +2
    StrCpy $6 "ERR_SET"

  FileOpen $9 "$INSTDIR\reg_out.txt" w
  FileWrite $9 "STR=$0$\r$\n"
  FileWrite $9 "EXPAND=$1$\r$\n"
  FileWrite $9 "DWORD=$2$\r$\n"
  FileWrite $9 "KEY_COUNT=$R0$\r$\n"
  FileWrite $9 "KEYS=$3$\r$\n"
  FileWrite $9 "VAL_COUNT=$R2$\r$\n"
  FileWrite $9 "VALS=$4$\r$\n"
  FileWrite $9 "DEL_VAL=$5$\r$\n"
  FileWrite $9 "DEL_ERR=$6$\r$\n"
  FileClose $9
SectionEnd
"#
    );

    let (_ir, _report) = compile_nsi_str_with_rsis(&script, "reg_test.nsi", work.path(), &exe_path);
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(status.success(), "reg_test.exe exited with {:?}", status.code());

    let kv = parse_kv_file(&install_dir.join("reg_out.txt"));
    assert_eq!(kv.get("STR").map(String::as_str), Some("HelloRSIS"));
    assert_eq!(
        kv.get("EXPAND").map(String::as_str),
        Some(r"%SystemRoot%\Temp")
    );
    assert_eq!(kv.get("DWORD").map(String::as_str), Some("305419896")); // 0x12345678
    assert_eq!(kv.get("KEY_COUNT").map(String::as_str), Some("2"));
    let keys = kv.get("KEYS").expect("KEYS entry");
    assert!(keys.contains("ChildA"), "KEYS missing ChildA: {keys}");
    assert!(keys.contains("ChildB"), "KEYS missing ChildB: {keys}");
    assert_eq!(kv.get("VAL_COUNT").map(String::as_str), Some("4"));
    let vals = kv.get("VALS").expect("VALS entry");
    for expected_name in ["StrVal", "ExpandVal", "DwordVal", "TempVal"] {
        assert!(
            vals.contains(expected_name),
            "VALS missing {expected_name}: {vals}"
        );
    }
    assert_eq!(kv.get("DEL_VAL").map(String::as_str), Some(""));
    assert_eq!(kv.get("DEL_ERR").map(String::as_str), Some("ERR_SET"));

    // Independently verify registry state via Win32 RegQueryValueExW
    assert_eq!(
        reg_guard.read_string(None, "StrVal"),
        Some((REG_SZ, "HelloRSIS".to_string()))
    );
    assert_eq!(
        reg_guard.read_string(None, "ExpandVal"),
        Some((REG_EXPAND_SZ, r"%SystemRoot%\Temp".to_string()))
    );
    assert_eq!(reg_guard.read_dword(None, "DwordVal"), Some(0x1234_5678));
    assert_eq!(
        reg_guard.read_string(None, "TempVal"),
        None,
        "TempVal should have been deleted by DeleteRegValue"
    );
    assert!(
        reg_guard.exists(Some("ChildA")),
        "ChildA should still exist"
    );
    assert!(
        !reg_guard.exists(Some("ChildB")),
        "ChildB should have been deleted by DeleteRegKey"
    );
}

#[test]
fn vm_ini_shortcut_logiclib_and_file_ops_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("inst");
    let exe_path = work.path().join("vm_all.exe");

    // Seed source files to bundle
    fs::write(work.path().join("target.txt"), b"SHORTCUT_TARGET_DATA").expect("write target.txt");
    fs::write(work.path().join("sample_a.dat"), b"FILE_A_CONTENT").expect("write sample_a.dat");
    fs::write(work.path().join("sample_b.dat"), b"FILE_B_CONTENT").expect("write sample_b.dat");

    let script = r#"
!include "LogicLib.nsh"

Name "RSIS Comprehensive VM Test"
OutFile "ignored.exe"
RequestExecutionLevel user
Unicode True

Section "Main"
  SetOutPath "$INSTDIR"
  File "target.txt"

  ; --- INI instructions ---
  WriteINIStr "$INSTDIR\cfg.ini" "Alpha" "Key1" "ValueOne"
  WriteINIStr "$INSTDIR\cfg.ini" "Alpha" "Key2" "ValueTwo"
  WriteINIStr "$INSTDIR\cfg.ini" "TempSec" "Gone" "Bye"
  ReadINIStr $0 "$INSTDIR\cfg.ini" "Alpha" "Key1"
  DeleteINIStr "$INSTDIR\cfg.ini" "Alpha" "Key2"
  DeleteINISec "$INSTDIR\cfg.ini" "TempSec"
  ReadINIStr $1 "$INSTDIR\cfg.ini" "Alpha" "Key2"
  ReadINIStr $2 "$INSTDIR\cfg.ini" "TempSec" "Gone"

  ; --- CreateShortcut ---
  CreateShortcut "$INSTDIR\LaunchTarget.lnk" "$INSTDIR\target.txt" "--verify" "" 0 SW_SHOWNORMAL "" "RSIS Shortcut Description"

  ; --- LogicLib (${If}/${Else}, ${While}, ${Switch}) ---
  StrCpy $3 ""
  StrCpy $R0 10
  ${If} $R0 == 5
    StrCpy $3 "WRONG"
  ${Else}
    StrCpy $3 "IF_ELSE_OK"
  ${EndIf}

  ; While loop: sum 1..=5 = 15
  StrCpy $R1 1
  StrCpy $R2 0
  ${While} $R1 <= 5
    IntOp $R2 $R2 + $R1
    IntOp $R1 $R1 + 1
  ${EndWhile}

  ; Switch/Case
  StrCpy $R3 "beta"
  StrCpy $4 "NONE"
  ${Switch} $R3
    ${Case} "alpha"
      StrCpy $4 "CASE_ALPHA"
      ${Break}
    ${Case} "beta"
      StrCpy $4 "CASE_BETA"
      ${Break}
    ${Default}
      StrCpy $4 "CASE_DEFAULT"
      ${Break}
  ${EndSwitch}

  ; --- StrCpy (slice), StrLen, IntOp, IntFmt ---
  StrCpy $5 "ABCDEFGH" 4 2 ; -> "CDEF"
  StrLen $6 "RSIS_LENGTH_14"
  IntOp $7 42 * 3
  IntOp $7 $7 - 26 ; 126 - 26 = 100
  IntFmt $8 "0x%04X" 255 ; -> "0x00FF"

  ; --- FindFirst / FindNext / FindClose ---
  SetOutPath "$INSTDIR\scan"
  File "sample_a.dat"
  File "sample_b.dat"
  StrCpy $R4 0
  ClearErrors
  FindFirst $R5 $R6 "$INSTDIR\scan\*.dat"
  ${Unless} ${Errors}
    ${Do}
      IntOp $R4 $R4 + 1
      FindNext $R5 $R6
    ${LoopUntil} ${Errors}
    FindClose $R5
  ${EndUnless}

  ; --- FileOpen / FileWrite / FileRead / FileClose ---
  FileOpen $R7 "$INSTDIR\io_roundtrip.txt" w
  FileWrite $R7 "ROUNDTRIP_LINE_1$\r$\n"
  FileWrite $R7 "ROUNDTRIP_LINE_2$\r$\n"
  FileClose $R7

  FileOpen $R7 "$INSTDIR\io_roundtrip.txt" r
  FileRead $R7 $R8
  FileRead $R7 $R9
  FileClose $R7

  ; --- CopyFiles, Rename, RMDir ---
  CreateDirectory "$INSTDIR\copy_dst"
  CopyFiles /SILENT "$INSTDIR\target.txt" "$INSTDIR\copy_dst\copied.txt"
  Rename "$INSTDIR\scan\sample_b.dat" "$INSTDIR\scan\sample_b_renamed.dat"

  CreateDirectory "$INSTDIR\to_remove\nested"
  FileOpen $R7 "$INSTDIR\to_remove\nested\junk.txt" w
  FileWrite $R7 "junk"
  FileClose $R7
  RMDir /r "$INSTDIR\to_remove"

  ; Write consolidated report
  FileOpen $9 "$INSTDIR\vm_report.txt" w
  FileWrite $9 "INI_K1=$0$\r$\n"
  FileWrite $9 "INI_K2_AFTER_DEL=$1$\r$\n"
  FileWrite $9 "INI_TEMP_AFTER_DEL=$2$\r$\n"
  FileWrite $9 "LOGIC_IF=$3$\r$\n"
  FileWrite $9 "LOGIC_WHILE_SUM=$R2$\r$\n"
  FileWrite $9 "LOGIC_SWITCH=$4$\r$\n"
  FileWrite $9 "STRCPY_SLICE=$5$\r$\n"
  FileWrite $9 "STRLEN=$6$\r$\n"
  FileWrite $9 "INTOP=$7$\r$\n"
  FileWrite $9 "INTFMT=$8$\r$\n"
  FileWrite $9 "FIND_COUNT=$R4$\r$\n"
  FileWrite $9 "FREAD1=$R8"
  FileWrite $9 "FREAD2=$R9"
  FileClose $9
SectionEnd
"#;

    let (_ir, _report) = compile_nsi_str_with_rsis(script, "vm_all.nsi", work.path(), &exe_path);
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(status.success(), "vm_all.exe exited with {:?}", status.code());

    let kv = parse_kv_file(&install_dir.join("vm_report.txt"));
    assert_eq!(kv.get("INI_K1").map(String::as_str), Some("ValueOne"));
    assert_eq!(kv.get("INI_K2_AFTER_DEL").map(String::as_str), Some(""));
    assert_eq!(kv.get("INI_TEMP_AFTER_DEL").map(String::as_str), Some(""));
    assert_eq!(kv.get("LOGIC_IF").map(String::as_str), Some("IF_ELSE_OK"));
    assert_eq!(kv.get("LOGIC_WHILE_SUM").map(String::as_str), Some("15"));
    assert_eq!(
        kv.get("LOGIC_SWITCH").map(String::as_str),
        Some("CASE_BETA")
    );
    assert_eq!(kv.get("STRCPY_SLICE").map(String::as_str), Some("CDEF"));
    assert_eq!(kv.get("STRLEN").map(String::as_str), Some("14"));
    assert_eq!(kv.get("INTOP").map(String::as_str), Some("100"));
    assert_eq!(kv.get("INTFMT").map(String::as_str), Some("0x00FF"));
    assert_eq!(kv.get("FIND_COUNT").map(String::as_str), Some("2"));
    assert_eq!(
        kv.get("FREAD1").map(String::as_str),
        Some("ROUNDTRIP_LINE_1")
    );
    assert_eq!(
        kv.get("FREAD2").map(String::as_str),
        Some("ROUNDTRIP_LINE_2")
    );

    // Verify INI file directly on disk
    let ini_text = fs::read_to_string(install_dir.join("cfg.ini")).expect("read cfg.ini");
    assert!(ini_text.contains("Key1=ValueOne"));
    assert!(!ini_text.contains("Key2="));
    assert!(!ini_text.contains("[TempSec]"));

    // Verify Shortcut (.lnk) exists AND resolves via COM IShellLinkW
    let lnk_path = install_dir.join("LaunchTarget.lnk");
    assert!(lnk_path.is_file(), "shortcut LaunchTarget.lnk not created");
    let resolved = resolve_shortcut(&lnk_path)
        .unwrap_or_else(|e| panic!("failed to resolve '{}': {e}", lnk_path.display()));
    let expected_target = install_dir.join("target.txt");
    assert!(
        resolved
            .target_path
            .eq_ignore_ascii_case(&expected_target.to_string_lossy()),
        "shortcut target '{}' != expected '{}'",
        resolved.target_path,
        expected_target.display()
    );
    assert_eq!(resolved.arguments, "--verify");
    assert_eq!(resolved.description, "RSIS Shortcut Description");

    // Verify CopyFiles, Rename, RMDir
    assert_eq!(
        fs::read(install_dir.join(r"copy_dst\copied.txt")).expect("read copied.txt"),
        b"SHORTCUT_TARGET_DATA"
    );
    assert!(!install_dir.join(r"scan\sample_b.dat").exists());
    assert_eq!(
        fs::read(install_dir.join(r"scan\sample_b_renamed.dat")).expect("read renamed"),
        b"FILE_B_CONTENT"
    );
    assert!(
        !install_dir.join("to_remove").exists(),
        "RMDir /r should have deleted to_remove directory"
    );
}

#[test]
fn uninstaller_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("app_inst");
    let exe_path = work.path().join("with_uninst.exe");
    let reg_guard = HkcuTestKeyGuard::new("uninst");
    let key = reg_guard.subkey();

    fs::write(work.path().join("app.txt"), b"INSTALLED_APP_PAYLOAD").expect("write app.txt");
    fs::write(work.path().join("data.bin"), b"BINARY_DATA_123456").expect("write data.bin");

    let script = format!(
        r#"
Name "RSIS Uninstaller E2E"
OutFile "ignored.exe"
RequestExecutionLevel user
Unicode True

Page directory
Page instfiles

UninstPage uninstConfirm
UninstPage instfiles

Section "Install"
  SetOutPath "$INSTDIR"
  File "app.txt"
  SetOutPath "$INSTDIR\sub"
  File "data.bin"
  WriteRegStr HKCU "{key}" "InstallDir" "$INSTDIR"
  WriteRegDWORD HKCU "{key}" "Installed" 1
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\app.txt"
  Delete "$INSTDIR\sub\data.bin"
  RMDir "$INSTDIR\sub"
  DeleteRegKey HKCU "{key}"
SectionEnd
"#
    );

    let (ir, report) =
        compile_nsi_str_with_rsis(&script, "with_uninst.nsi", work.path(), &exe_path);
    assert!(
        report.uninstall.is_some(),
        "expected uninstaller program to be compiled"
    );

    // 1. Run installer silently
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "installer exited with {:?}",
        status.code()
    );

    let uninst_exe = install_dir.join("Uninstall.exe");
    assert!(install_dir.join("app.txt").is_file());
    assert!(install_dir.join(r"sub\data.bin").is_file());
    assert!(uninst_exe.is_file(), "Uninstall.exe was not written");
    assert_eq!(reg_guard.read_dword(None, "Installed"), Some(1));

    // 2. Validate generated Uninstall.exe has valid PE, FH_FLAGS_UNINSTALL, and valid CRC32
    let uninst_parsed = ParsedInstaller::from_file(
        &uninst_exe,
        ir.config.compression,
        ir.config.solid,
        ir.config.unicode,
        ir.config.target_arch.is_64bit(),
    )
    .unwrap_or_else(|e| panic!("generated Uninstall.exe failed binary/CRC32 validation: {e}"));
    assert!(
        uninst_parsed.overlay.first_header.is_uninstall(),
        "Uninstall.exe FirstHeader must have FH_FLAGS_UNINSTALL set"
    );
    assert!(
        uninst_parsed.overlay.crc32.is_some(),
        "Uninstall.exe must have a valid CRC32"
    );

    // 3. Execute Uninstall.exe /S _?=<install_dir> and verify exit 0 + full cleanup
    let (_upid, ustatus) = run_uninstaller_silent(&uninst_exe, &install_dir, EXEC_TIMEOUT);
    assert!(
        ustatus.success(),
        "Uninstall.exe exited with {:?}",
        ustatus.code()
    );
    assert!(
        !install_dir.join("app.txt").exists(),
        "Uninstall.exe failed to delete app.txt"
    );
    assert!(
        !install_dir.join(r"sub\data.bin").exists(),
        "Uninstall.exe failed to delete sub\\data.bin"
    );
    assert!(
        !install_dir.join("sub").exists(),
        "Uninstall.exe failed to remove sub directory"
    );
    assert!(
        !reg_guard.exists(None),
        "Uninstall.exe failed to delete HKCU\\{key}"
    );
}

#[test]
fn real_32bit_nsis_plugins_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("plug_inst");
    let exe_path = work.path().join("plugins_e2e.exe");

    let script = r#"
Name "RSIS 32-bit Plugins E2E"
OutFile "ignored.exe"
RequestExecutionLevel user
Unicode True

Section "Plugins"
  SetOutPath "$INSTDIR"

  ; 1. UserInfo::GetAccountType
  ClearErrors
  UserInfo::GetAccountType
  Pop $1
  StrCpy $R1 "OK"
  IfErrors 0 +2
    StrCpy $R1 "ERR"

  ; 2. System::Call 'kernel32::GetCurrentProcessId() i .r0'
  ClearErrors
  StrCpy $0 ""
  System::Call 'kernel32::GetCurrentProcessId() i .r0'
  StrCpy $R2 "OK"
  IfErrors 0 +2
    StrCpy $R2 "ERR"

  ; 3. nsExec::ExecToStack 'cmd.exe /c echo RSIS_PLUGIN_OK'
  ClearErrors
  nsExec::ExecToStack 'cmd.exe /c echo RSIS_PLUGIN_OK'
  Pop $2
  Pop $3
  StrCpy $R3 "OK"
  IfErrors 0 +2
    StrCpy $R3 "ERR"

  FileOpen $9 "$INSTDIR\plugin_out.txt" w
  FileWrite $9 "USERINFO_ERR=$R1$\r$\n"
  FileWrite $9 "ACCOUNT_TYPE=$1$\r$\n"
  FileWrite $9 "SYSTEM_ERR=$R2$\r$\n"
  FileWrite $9 "PID=$0$\r$\n"
  FileWrite $9 "NSEXEC_ERR=$R3$\r$\n"
  FileWrite $9 "NSEXEC_RC=$2$\r$\n"
  FileWrite $9 "NSEXEC_OUT=$3$\r$\n"
  FileClose $9
SectionEnd
"#;

    let (ir, report) =
        compile_nsi_str_with_rsis(script, "plugins_e2e.nsi", work.path(), &exe_path);
    assert!(
        !ir.config.target_arch.is_64bit(),
        "plugin test must target 32-bit x86 i686 stub"
    );

    let (child_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "plugins_e2e.exe exited with {:?} (stub={})",
        status.code(),
        report.stub_source
    );

    let out_file = install_dir.join("plugin_out.txt");
    assert!(
        out_file.is_file(),
        "plugin_out.txt was not created by installer"
    );
    let raw = fs::read_to_string(&out_file).expect("read plugin_out.txt");
    let kv = parse_kv_file(&out_file);

    assert_eq!(
        kv.get("USERINFO_ERR").map(String::as_str),
        Some("OK"),
        "UserInfo::GetAccountType set error flag:\n{raw}"
    );
    let acct = kv
        .get("ACCOUNT_TYPE")
        .map(String::as_str)
        .unwrap_or_default();
    assert!(
        matches!(acct, "Admin" | "Power" | "User" | "Guest"),
        "unexpected UserInfo::GetAccountType output '{acct}':\n{raw}"
    );

    assert_eq!(
        kv.get("SYSTEM_ERR").map(String::as_str),
        Some("OK"),
        "System::Call set error flag:\n{raw}"
    );
    let reported_pid: u32 = kv
        .get("PID")
        .unwrap_or_else(|| panic!("missing PID in plugin_out.txt:\n{raw}"))
        .parse()
        .unwrap_or_else(|e| panic!("PID is not a valid u32: {e}\n{raw}"));
    assert_eq!(
        reported_pid, child_pid,
        "System::Call GetCurrentProcessId() ({reported_pid}) != spawned child PID ({child_pid})"
    );

    assert_eq!(
        kv.get("NSEXEC_ERR").map(String::as_str),
        Some("OK"),
        "nsExec::ExecToStack set error flag:\n{raw}"
    );
    assert_eq!(
        kv.get("NSEXEC_RC").map(String::as_str),
        Some("0"),
        "nsExec::ExecToStack returned non-zero:\n{raw}"
    );
    assert_eq!(
        kv.get("NSEXEC_OUT").map(|s| s.trim()),
        Some("RSIS_PLUGIN_OK"),
        "nsExec::ExecToStack stdout mismatch:\n{raw}"
    );
}

#[test]
fn all_stubs_have_zero_crt_imports_and_distinct_slim_codecs() {
    let dir = stub_dir();
    let expected_exes = [
        "zlib-x86-unicode.exe",
        "bzip2-x86-unicode.exe",
        "lzma-x86-unicode.exe",
        "zlib_solid-x86-unicode.exe",
        "bzip2_solid-x86-unicode.exe",
        "lzma_solid-x86-unicode.exe",
        "zlib-x86-ansi.exe",
        "bzip2-x86-ansi.exe",
        "lzma-x86-ansi.exe",
        "zlib_solid-x86-ansi.exe",
        "bzip2_solid-x86-ansi.exe",
        "lzma_solid-x86-ansi.exe",
        "stub-x86-unicode.exe",
        "zlib-amd64-unicode.exe",
        "bzip2-amd64-unicode.exe",
        "lzma-amd64-unicode.exe",
        "zlib_solid-amd64-unicode.exe",
        "bzip2_solid-amd64-unicode.exe",
        "lzma_solid-amd64-unicode.exe",
        "stub-amd64-unicode.exe",
    ];

    assert!(
        dir.join("uninst.ico").is_file(),
        "expected uninst.ico in '{}'",
        dir.display()
    );

    // Ensure ZERO stale fat `rsis-stub-*.exe` binaries remain and every `.exe` has zero CRT DLL imports.
    let mut found_exes = BTreeSet::new();
    for entry in fs::read_dir(&dir).expect("read target/stubs") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            assert!(
                !name.starts_with("rsis-stub-"),
                "stale legacy stub '{}' should have been removed",
                path.display()
            );
            assert_no_crt_dll_imports(&path);

            let bytes = fs::read(&path).expect("read stub bytes");
            let pe = PeFile::parse(&bytes)
                .unwrap_or_else(|e| panic!("failed to parse stub PE '{name}': {e}"));
            if name.contains("amd64") {
                assert_eq!(pe.machine(), Machine::Amd64, "{name} should be AMD64 PE32+");
                assert_eq!(pe.format(), PeFormat::Pe32Plus);
            } else {
                assert_eq!(pe.machine(), Machine::I386, "{name} should be i386 PE32");
                assert_eq!(pe.format(), PeFormat::Pe32);
            }
            found_exes.insert(name);
        }
    }

    for expected in expected_exes {
        assert!(
            found_exes.contains(expected),
            "missing expected stub '{expected}' in '{}' (found: {found_exes:?})",
            dir.display()
        );
    }

    // Verify single-codec stubs are distinct binaries AND slimmer than the universal all-codecs stub.
    let check_triplet = |zlib_name: &str, bzip2_name: &str, lzma_name: &str, universal_name: &str| {
        let p_z = dir.join(zlib_name);
        let p_b = dir.join(bzip2_name);
        let p_l = dir.join(lzma_name);
        let p_u = dir.join(universal_name);

        let h_z = sha256_file(&p_z);
        let h_b = sha256_file(&p_b);
        let h_l = sha256_file(&p_l);
        assert_ne!(h_z, h_b, "{zlib_name} and {bzip2_name} must be distinct binaries");
        assert_ne!(h_z, h_l, "{zlib_name} and {lzma_name} must be distinct binaries");
        assert_ne!(h_b, h_l, "{bzip2_name} and {lzma_name} must be distinct binaries");

        let u_len = fs::metadata(&p_u).unwrap().len();
        for (name, p) in [(zlib_name, &p_z), (bzip2_name, &p_b), (lzma_name, &p_l)] {
            let len = fs::metadata(p).unwrap().len();
            assert!(
                len < u_len,
                "single-codec slim stub {name} ({len} B) should be smaller than universal {universal_name} ({u_len} B)"
            );
        }
    };

    check_triplet(
        "zlib-x86-unicode.exe",
        "bzip2-x86-unicode.exe",
        "lzma-x86-unicode.exe",
        "stub-x86-unicode.exe",
    );
    check_triplet(
        "zlib_solid-x86-unicode.exe",
        "bzip2_solid-x86-unicode.exe",
        "lzma_solid-x86-unicode.exe",
        "stub-x86-unicode.exe",
    );
    check_triplet(
        "zlib-amd64-unicode.exe",
        "bzip2-amd64-unicode.exe",
        "lzma-amd64-unicode.exe",
        "stub-amd64-unicode.exe",
    );
    check_triplet(
        "zlib_solid-amd64-unicode.exe",
        "bzip2_solid-amd64-unicode.exe",
        "lzma_solid-amd64-unicode.exe",
        "stub-amd64-unicode.exe",
    );
}

/// Builds a minimal real 64-bit NSIS `System.dll` exporting `Int64Op` (matching the exact
/// NSIS 64-bit Unicode plugin ABI) so `IntPtrOp` can execute live inside an `amd64-unicode` stub.
fn build_test_x64_system_dll(out_dll: &Path) {
    let src_rs = out_dll.with_extension("rs");
    fs::write(
        &src_rs,
        r#"
use std::ffi::c_void;

#[repr(C)]
struct StackT {
    next: *mut StackT,
    text: [u16; 1024],
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
    fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
}

unsafe fn pop_wstr(stacktop: *mut *mut StackT) -> Option<String> {
    let node = *stacktop;
    if node.is_null() {
        return None;
    }
    let slice = &(*node).text;
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let s = String::from_utf16_lossy(&slice[..len]);
    *stacktop = (*node).next;
    GlobalFree(node.cast());
    Some(s)
}

unsafe fn push_wstr(stacktop: *mut *mut StackT, s: &str) {
    const GPTR: u32 = 0x0040;
    let node = GlobalAlloc(GPTR, std::mem::size_of::<StackT>()).cast::<StackT>();
    if node.is_null() {
        return;
    }
    for (dst, ch) in (*node).text.iter_mut().take(1023).zip(s.encode_utf16()) {
        *dst = ch;
    }
    (*node).next = *stacktop;
    *stacktop = node;
}

fn parse_i64(s: &str) -> i64 {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or(0) as i64
    } else {
        t.parse::<i64>().unwrap_or(0)
    }
}

#[no_mangle]
pub unsafe extern "C" fn Int64Op(
    _hwnd_parent: *mut c_void,
    _string_size: i32,
    _variables: *mut u16,
    stacktop: *mut *mut StackT,
    _extra: *mut c_void,
) {
    let lhs_s = pop_wstr(stacktop).unwrap_or_default();
    let op_s = pop_wstr(stacktop).unwrap_or_default();
    let lhs = parse_i64(&lhs_s);
    let result: i64 = match op_s.trim() {
        "!" => i64::from(lhs == 0),
        "~" => !lhs,
        op => {
            let rhs_s = pop_wstr(stacktop).unwrap_or_default();
            let rhs = parse_i64(&rhs_s);
            match op {
                "+" => lhs.wrapping_add(rhs),
                "-" => lhs.wrapping_sub(rhs),
                "*" => lhs.wrapping_mul(rhs),
                "^" => lhs ^ rhs,
                "&" => lhs & rhs,
                "|" => lhs | rhs,
                _ => 0,
            }
        }
    };
    push_wstr(stacktop, &result.to_string());
}
"#,
    )
    .expect("write System.rs");

    let out = Command::new("rustc")
        .args([
            "--crate-type",
            "cdylib",
            "--target",
            "x86_64-pc-windows-msvc",
            "-C",
            "target-feature=+crt-static",
            "-O",
            "-o",
        ])
        .arg(out_dll)
        .arg(&src_rs)
        .output()
        .expect("invoke rustc for x64 System.dll");
    assert!(
        out.status.success(),
        "failed to build test x64 System.dll:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out_dll.is_file());
}

#[test]
fn x64_amd64_unicode_live_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("x64_inst");
    let exe_path = work.path().join("x64_live.exe");
    let reg_guard = HkcuTestKeyGuard::new("x64live");
    let key = reg_guard.subkey();

    // Build real 64-bit System.dll exporting Int64Op for live 64-bit IntPtrOp execution.
    let plug_dir = work.path().join("Plugins").join("amd64-unicode");
    fs::create_dir_all(&plug_dir).expect("mkdir x64 plugins");
    build_test_x64_system_dll(&plug_dir.join("System.dll"));

    let payload_bytes = b"AMD64 Unicode RSIS payload 0123456789\r\n".repeat(64);
    fs::write(work.path().join("x64_payload.bin"), &payload_bytes).expect("write payload");

    let script = format!(
        r#"
Target amd64-unicode
!addplugindir /amd64-unicode "{plug_dir}"

!if ${{NSIS_PTR_SIZE}} != 8
  !error "expected NSIS_PTR_SIZE=8 on amd64-unicode"
!endif

Name "RSIS X64 Live E2E"
OutFile "ignored.exe"
RequestExecutionLevel user
SetCompressor /SOLID lzma
; 64-bit BGGradient WITHOUT SetCtlColors (regression test for NB_CTLCOLORS.num == 0 / 64-bit CtlColors)
BGGradient 000080 000000 FFFFFF
BGFont "Arial" 24 700

Page directory
Page instfiles

Section "Main64"
  SetOutPath "$INSTDIR"
  File "x64_payload.bin"

  SetRegView 64
  WriteRegStr HKCU "{key}" "Arch" "${{NSIS_CPU}}"
  WriteRegDWORD HKCU "{key}" "PtrSize" ${{NSIS_PTR_SIZE}}
  ReadRegStr $R0 HKCU "{key}" "Arch"
  ReadRegDWORD $R1 HKCU "{key}" "PtrSize"

  ; 64-bit IntPtrOp (> 32-bit values!) lowered via System::Int64Op on amd64-unicode
  IntPtrOp $0 4294967296 + 123456789
  IntPtrOp $1 100 - 37
  IntPtrOp $2 0 !
  Int64Fmt $3 "0x%I64X" $0

  StrCpy $4 "CMP_FAIL"
  Int64Cmp $0 4418424085 cmp_eq cmp_fail cmp_fail
cmp_eq:
  StrCpy $4 "CMP_OK"
cmp_fail:

  FileOpen $9 "$INSTDIR\x64_report.txt" w
  FileWrite $9 "REG_ARCH=$R0$\r$\n"
  FileWrite $9 "REG_PTR=$R1$\r$\n"
  FileWrite $9 "INTPTR_ADD=$0$\r$\n"
  FileWrite $9 "INTPTR_SUB=$1$\r$\n"
  FileWrite $9 "INTPTR_NOT=$2$\r$\n"
  FileWrite $9 "INT64_FMT=$3$\r$\n"
  FileWrite $9 "INT64_CMP=$4$\r$\n"
  FileClose $9
SectionEnd
"#,
        plug_dir = plug_dir.display()
    );

    let opts = FrontendOptions {
        base_dir: Some(work.path().to_path_buf()),
        ..FrontendOptions::default()
    };
    let (ir, report) = compile_nsi_str_with_options(&script, "x64_live.nsi", &opts, &exe_path);
    assert!(ir.config.target_arch.is_64bit());
    assert!(ir.config.unicode);
    assert_no_crt_dll_imports(&exe_path);

    let parsed = ParsedInstaller::from_file(
        &exe_path,
        CompressionMethod::Lzma,
        true,
        true,
        true,
    )
    .unwrap_or_else(|e| panic!("failed to parse x64 installer (stub={}): {e}", report.stub_source));
    assert_eq!(parsed.pe.format(), PeFormat::Pe32Plus);
    assert_eq!(parsed.pe.machine(), Machine::Amd64);
    assert!(parsed.ctl_colors.is_empty(), "expected 0 CtlColors without SetCtlColors");
    assert!(parsed.bg_font.is_some(), "expected BgFont present for BGGradient");

    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "x64 installer exited with {:?} (stub={})",
        status.code(),
        report.stub_source
    );

    // Verify extracted file SHA-256
    let extracted = install_dir.join("x64_payload.bin");
    assert_eq!(sha256_file(&extracted), sha256_bytes(&payload_bytes));

    // Verify Win32 64-bit registry values
    assert_eq!(
        reg_guard.read_string(None, "Arch"),
        Some((REG_SZ, "amd64".to_string()))
    );
    assert_eq!(reg_guard.read_dword(None, "PtrSize"), Some(8));

    // Verify live 64-bit IntPtrOp, Int64Fmt, and Int64Cmp outputs
    let kv = parse_kv_file(&install_dir.join("x64_report.txt"));
    assert_eq!(kv.get("REG_ARCH").map(String::as_str), Some("amd64"));
    assert_eq!(kv.get("REG_PTR").map(String::as_str), Some("8"));
    assert_eq!(kv.get("INTPTR_ADD").map(String::as_str), Some("4418424085"));
    assert_eq!(kv.get("INTPTR_SUB").map(String::as_str), Some("63"));
    assert_eq!(kv.get("INTPTR_NOT").map(String::as_str), Some("1"));
    assert_eq!(kv.get("INT64_FMT").map(String::as_str), Some("0x1075BCD15"));
    assert_eq!(kv.get("INT64_CMP").map(String::as_str), Some("CMP_OK"));
}

#[test]
fn runtime_crc32_failure_and_ncrc_bypass_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    fs::write(work.path().join("marker.txt"), b"CRC_MARKER_OK").expect("write marker.txt");

    // 1. CRCCheck on
    let on_script = r#"
Name "RSIS CRC On Test"
OutFile "ignored.exe"
RequestExecutionLevel user
CRCCheck on
Section "Main"
  SetOutPath "$INSTDIR"
  File "marker.txt"
SectionEnd
"#;
    let exe_on = work.path().join("crc_on.exe");
    let (_ir, _rep) = compile_nsi_str_with_rsis(on_script, "crc_on.nsi", work.path(), &exe_on);

    // Clean run succeeds
    let dir_clean = work.path().join("inst_clean");
    let (_pid, st_clean) = run_installer_silent(&exe_on, &dir_clean, EXEC_TIMEOUT);
    assert!(st_clean.success(), "clean CRCCheck on installer failed");
    assert_eq!(
        fs::read(dir_clean.join("marker.txt")).expect("read marker.txt"),
        b"CRC_MARKER_OK"
    );

    // Corrupt trailing CRC32 byte so payload stays intact but CRC mismatches
    let exe_on_bad = work.path().join("crc_on_corrupt.exe");
    let mut bad_bytes = fs::read(&exe_on).expect("read crc_on.exe");
    let last = bad_bytes.len() - 1;
    bad_bytes[last] ^= 0xFF;
    fs::write(&exe_on_bad, &bad_bytes).expect("write crc_on_corrupt.exe");

    // Without /NCRC -> MUST fail with exit code 2 and NOT extract marker.txt
    let dir_fail = work.path().join("inst_fail");
    let (_pid, st_fail) = run_installer_silent(&exe_on_bad, &dir_fail, EXEC_TIMEOUT);
    assert_eq!(
        st_fail.code(),
        Some(2),
        "corrupted CRCCheck on installer must fail with exit code 2, got {:?}",
        st_fail.code()
    );
    assert!(
        !dir_fail.join("marker.txt").exists(),
        "corrupted installer should not extract files when CRC fails"
    );

    // With /NCRC -> bypasses `CRCCheck on` and succeeds!
    let dir_bypass = work.path().join("inst_bypass");
    let (_pid, st_bypass) = run_installer_raw_args(
        &exe_on_bad,
        &format!("/S /NCRC /D={}", dir_bypass.display()),
        EXEC_TIMEOUT,
    );
    assert!(
        st_bypass.success(),
        "corrupted CRCCheck on installer with /NCRC should succeed, got {:?}",
        st_bypass.code()
    );
    assert_eq!(
        fs::read(dir_bypass.join("marker.txt")).expect("read bypassed marker.txt"),
        b"CRC_MARKER_OK"
    );

    // 2. CRCCheck force -> rejects corrupted installer EVEN WITH /NCRC!
    let force_script = r#"
Name "RSIS CRC Force Test"
OutFile "ignored.exe"
RequestExecutionLevel user
CRCCheck force
Section "Main"
  SetOutPath "$INSTDIR"
  File "marker.txt"
SectionEnd
"#;
    let exe_force = work.path().join("crc_force.exe");
    let (_ir_f, _rep_f) =
        compile_nsi_str_with_rsis(force_script, "crc_force.nsi", work.path(), &exe_force);

    let exe_force_bad = work.path().join("crc_force_corrupt.exe");
    let mut force_bytes = fs::read(&exe_force).expect("read crc_force.exe");
    let flast = force_bytes.len() - 1;
    force_bytes[flast] ^= 0xFF;
    fs::write(&exe_force_bad, &force_bytes).expect("write crc_force_corrupt.exe");

    let dir_force = work.path().join("inst_force");
    let (_pid, st_force) = run_installer_raw_args(
        &exe_force_bad,
        &format!("/S /NCRC /D={}", dir_force.display()),
        EXEC_TIMEOUT,
    );
    assert_eq!(
        st_force.code(),
        Some(2),
        "corrupted CRCCheck force installer must fail even with /NCRC, got {:?}",
        st_force.code()
    );
    assert!(
        !dir_force.join("marker.txt").exists(),
        "CRCCheck force installer must not extract files on CRC mismatch"
    );
}

#[test]
fn nsis_parity_regressions_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("parity_inst");
    let exe_path = work.path().join("parity_reg.exe");

    // 1. Setup File /r directory tree with top folder, empty dir, and `$` in filename
    let pkg_dir = work.path().join("pkg");
    fs::create_dir_all(pkg_dir.join("empty_sub")).expect("mkdir empty_sub");
    fs::create_dir_all(pkg_dir.join("nested")).expect("mkdir nested");
    fs::write(pkg_dir.join("price$100.txt"), b"DOLLAR_FILENAME_OK").expect("write price$100.txt");
    fs::write(pkg_dir.join(r"nested\inner.txt"), b"NESTED_OK").expect("write inner.txt");

    // 2. Setup SetOverwrite lastused files (pre-seed install_dir before running installer!)
    fs::create_dir_all(&install_dir).expect("mkdir parity_inst");
    fs::write(install_dir.join("ow_off.txt"), b"ORIG_OFF").expect("seed ow_off.txt");
    fs::write(install_dir.join("ow_on.txt"), b"ORIG_ON").expect("seed ow_on.txt");
    fs::write(install_dir.join("ow_last.txt"), b"ORIG_LAST").expect("seed ow_last.txt");
    fs::write(work.path().join("ow_off.txt"), b"NEW_OFF").expect("write src ow_off.txt");
    fs::write(work.path().join("ow_on.txt"), b"NEW_ON").expect("write src ow_on.txt");
    fs::write(work.path().join("ow_last.txt"), b"NEW_LAST").expect("write src ow_last.txt");

    let script = r#"
Name "Alpha & Beta"
OutFile "ignored.exe"
RequestExecutionLevel user
SetCompressor /SOLID zlib
SetCompress off

Section "Main"
  ; Set $1 to prove File /r escapes `$` in `price$100.txt` (does NOT expand `$1`!)
  StrCpy $1 "SHOULD_NOT_EXPAND"

  SetOutPath "$INSTDIR"
  File /r "pkg"

  ; Verify SetOverwrite off -> on -> lastused (reverts back to off!)
  SetOverwrite off
  File "ow_off.txt"
  SetOverwrite on
  File "ow_on.txt"
  SetOverwrite lastused
  File "ow_last.txt"

  ; Verify Call :+N relative call + Return
  StrCpy $R0 "BEFORE"
  Call :+2
  Goto after_rel_sub
  StrCpy $R0 "CALLED_REL_OK"
  Return
after_rel_sub:

  ; Guarded BringToFront & Reboot (verified in compiled opcode stream for single expansion)
  Goto skip_ui_reboot
  BringToFront
  Reboot
skip_ui_reboot:

  FileOpen $9 "$INSTDIR\parity_out.txt" w
  FileWrite $9 "CALL_REL=$R0$\r$\n"
  FileWrite $9 "NAME_DA=$(^NameDA)$\r$\n"
  FileClose $9
SectionEnd
"#;

    let (ir, report) = compile_nsi_str_with_rsis(script, "parity_reg.nsi", work.path(), &exe_path);

    // Verify `SetCompress off` + `/SOLID` emitted compiler warning!
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("SetCompress off") && w.contains("whole compression")),
        "expected SetCompress off + solid warning in report.warnings, got {:?}",
        report.warnings
    );

    // Parse binary and verify BringToFront/Reboot single expansion & ^NameDA non-negative slots
    let parsed = ParsedInstaller::from_file(
        &exe_path,
        ir.config.compression,
        ir.config.solid,
        ir.config.unicode,
        ir.config.target_arch.is_64bit(),
    )
    .expect("parse parity_reg.exe");

    let btf_count = parsed
        .entries
        .iter()
        .filter(|e| e.which == Opcode::BringToFront)
        .count();
    let reboot_count = parsed
        .entries
        .iter()
        .filter(|e| e.which == Opcode::Reboot)
        .count();
    assert_eq!(btf_count, 1, "BringToFront should expand to exactly 1 opcode");
    assert_eq!(reboot_count, 1, "Reboot should expand to exactly 1 opcode");

    // Every slot in every NB_LANGTABLES table (including ^NameDA) must be resolved non-negative!
    for lt in &parsed.lang_tables {
        for (slot_idx, &val) in lt.strings.iter().enumerate() {
            assert!(
                val >= 0,
                "LANGID {} slot #{slot_idx} has unresolved negative reference {val}",
                lt.lang_id
            );
        }
    }

    // Execute live Windows installer (even with SetCompress off + /SOLID zlib!)
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "parity_reg.exe exited with {:?}",
        status.code()
    );

    // Verify File /r preserved top folder `pkg`, created `pkg\empty_sub`, and escaped `$` in filename!
    assert!(
        install_dir.join(r"pkg\empty_sub").is_dir(),
        "File /r failed to create empty directory pkg\\empty_sub"
    );
    assert_eq!(
        fs::read(install_dir.join(r"pkg\price$100.txt")).expect("read price$100.txt"),
        b"DOLLAR_FILENAME_OK"
    );
    assert_eq!(
        fs::read(install_dir.join(r"pkg\nested\inner.txt")).expect("read nested\\inner.txt"),
        b"NESTED_OK"
    );

    // Verify SetOverwrite off -> on -> lastused (reverted to off!)
    assert_eq!(
        fs::read(install_dir.join("ow_off.txt")).unwrap(),
        b"ORIG_OFF"
    );
    assert_eq!(fs::read(install_dir.join("ow_on.txt")).unwrap(), b"NEW_ON");
    assert_eq!(
        fs::read(install_dir.join("ow_last.txt")).unwrap(),
        b"ORIG_LAST"
    );

    // Verify Call :+2 and ^NameDA (ampersand doubled!)
    let kv = parse_kv_file(&install_dir.join("parity_out.txt"));
    assert_eq!(kv.get("CALL_REL").map(String::as_str), Some("CALLED_REL_OK"));
    assert_eq!(kv.get("NAME_DA").map(String::as_str), Some("Alpha && Beta"));
}
