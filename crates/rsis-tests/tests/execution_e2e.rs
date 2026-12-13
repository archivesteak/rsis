//! Real Windows `.exe` end-to-end execution verification suite using our genuine Rust `rsis-stub`
//! binaries (`target/stubs`):
//! - Multi-file tree extraction + byte-for-byte & SHA-256 verification across all 6 compression
//!   modes (`zlib`, `/SOLID zlib`, `bzip2`, `/SOLID bzip2`, `lzma`, `/SOLID lzma`) and ANSI mode.
//! - Comprehensive VM instruction verification: Registry, INI, CreateShortcut (COM resolution),
//!   LogicLib (`${If}`/`${Else}`/`${While}`/`${Switch}`), string/integer/file/dir/find ops.
//! - Uninstaller E2E (`WriteUninstaller`, PE & CRC32 check, `Uninstall.exe /S _?=<dir>`).
//! - Real 32-bit NSIS Plugins E2E (`UserInfo`, `System`, `nsExec`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use rsis_compress::CompressionMethod;
use rsis_tests::{
    compile_nsi_str_with_rsis, resolve_shortcut, run_installer_silent, run_uninstaller_silent,
    sha256_bytes, sha256_file, HkcuTestKeyGuard, ParsedInstaller,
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
        "plugin test must target 32-bit x86 i686 rsis-stub"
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
