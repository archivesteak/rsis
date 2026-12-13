//! Pure non-NSI and non-NLF verification suite:
//! 1. Builds and executes a complete Windows installer + uninstaller 100% programmatically
//!    using `InstallerIrBuilder` + `ProgrammaticLanguageSource` (ZERO `.nsi`, ZERO `.nlf`).
//! 2. Round-trips an `InstallerIr` through `.ir.json` via `IrJsonFrontend`, customizes
//!    languages via `JsonLanguageSource`, compiles with our genuine Rust `stub`,
//!    executes `/S /D=<tempdir>`, and verifies extracted files and registry/INI state.

mod common;

use std::fs;
use std::time::Duration;

use rsis::compiler::{compile_ir, CompileOptions};
use rsis::compress::CompressionMethod;
use rsis::ir::{
    CompressMode, FrontendOptions, InstallerFrontend, InstallerIrBuilder, IrJsonFrontend,
    OverwriteMode, PageBuilder, RegRoot, TargetArch,
};
use rsis::lang::{
    JsonLanguageSource, LanguageSpec, NlfStringId, ProgrammaticLanguageSource, NSIS_DEFAULT_LANG,
};
use rsis::pe::{ExecutionLevel, Machine, PeFormat};
use common::{
    assert_no_crt_dll_imports, assert_used_rust_stub, compile_ir_with_rsis, run_installer_silent,
    run_uninstaller_silent, sha256_bytes, sha256_file, stub_dir, HkcuTestKeyGuard, ParsedInstaller,
};
use tempfile::TempDir;
use windows_sys::Win32::System::Registry::REG_SZ;

const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn programmatic_ir_and_language_source_e2e_with_uninstaller() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("prog_inst");
    let exe_path = work.path().join("programmatic_app.exe");
    let reg_guard = HkcuTestKeyGuard::new("programmatic");
    let key = reg_guard.subkey().to_string();

    let hello_bytes = b"Pure Rust InstallerIrBuilder payload - zero .nsi, zero .nlf!\r\n".to_vec();
    let binary_bytes: Vec<u8> = (0..8192u32)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8)
        .collect();

    // 1. Construct InstallerIr 100% programmatically (zero .nsi, zero .nlf)
    let mut builder = InstallerIrBuilder::new("RSIS Programmatic App", &exe_path)
        .unicode(true)
        .compression(CompressionMethod::Zlib)
        .solid(false)
        .request_execution_level(ExecutionLevel::User)
        .install_dir(r"$LOCALAPPDATA\RSISProgrammaticApp")
        .branding_text("Built with RSIS InstallerIrBuilder");

    // Customize English + add German using ProgrammaticLanguageSource (zero .nlf)
    let en_source = ProgrammaticLanguageSource::from_english(NSIS_DEFAULT_LANG)
        .name("English")
        .string(NlfStringId::BtnInstall, "&Install Now");
    let de_source = ProgrammaticLanguageSource::from_english(1031)
        .name("German")
        .string(NlfStringId::BtnInstall, "&Jetzt installieren")
        .string(NlfStringId::BtnCancel, "Abbrechen");

    builder
        .upsert_language_source(&en_source)
        .expect("upsert English programmatic language");
    builder
        .add_language_source(&de_source)
        .expect("add German programmatic language");

    builder.define_lang_string("WelcomeBanner", NSIS_DEFAULT_LANG, "Hello from pure Rust IR");
    builder.define_lang_string("WelcomeBanner", 1031, "Hallo aus reinem Rust IR");

    let hello_asset = builder.add_asset_bytes(hello_bytes.clone());
    let binary_asset = builder.add_asset_bytes(binary_bytes.clone());

    let key_inst = key.clone();
    builder.install(|prog| {
        prog.page(PageBuilder::directory())
            .page(PageBuilder::inst_files())
            .section("Core Files", |sec| {
                sec.read_only().body(|code| {
                    code.set_out_path("$INSTDIR")
                        .extract_file("hello.txt", hello_asset, OverwriteMode::On)
                        .set_out_path(r"$INSTDIR\nested")
                        .extract_file("payload.bin", binary_asset, OverwriteMode::On)
                        .write_reg_str(RegRoot::Hkcu, &key_inst, "Source", "ProgrammaticIR")
                        .write_reg_str(RegRoot::Hkcu, &key_inst, "Banner", "$(WelcomeBanner)")
                        .write_reg_dword(RegRoot::Hkcu, &key_inst, "BuildNum", "77")
                        .write_uninstaller(r"$INSTDIR\Uninstall.exe");
                });
            });
    });

    let key_uninst = key.clone();
    builder.uninstall(|prog| {
        prog.page(PageBuilder::uninst_confirm())
            .page(PageBuilder::inst_files())
            .section("Uninstall", |sec| {
                sec.body(|code| {
                    code.delete_file(r"$INSTDIR\hello.txt", false)
                        .delete_file(r"$INSTDIR\nested\payload.bin", false)
                        .rm_dir(r"$INSTDIR\nested", false, false)
                        .delete_reg_key(RegRoot::Hkcu, &key_uninst, false, false);
                });
            });
    });

    let ir = builder
        .build_validated()
        .expect("programmatic IR must pass validation");

    // Compile WITHOUT needing D:\NSIS at all (proving zero dependency on NSIS installation)
    // using ONLY our compiled Rust stub directory!
    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&exe_path);
    let report = compile_ir(&ir, &opts).expect("compile pure programmatic IR");
    assert_used_rust_stub(&report);
    assert_no_crt_dll_imports(&exe_path);
    assert!(
        report.uninstall.is_some(),
        "expected uninstaller to be embedded"
    );

    // Inspect binary structure: 2 languages in NSIS NB_LANGTABLES reverse order [1031, 1033],
    // valid CRC32 (NSIS lang.cpp:657 writes tables in reverse registration order so Ui.c:211
    // selects the first registered language as fallback default).
    let parsed = ParsedInstaller::from_file(
        &exe_path,
        CompressionMethod::Zlib,
        false,
        true,
        false,
    )
    .expect("parse programmatic installer binary");
    assert!(parsed.overlay.crc32.is_some());
    assert_eq!(parsed.lang_ids(), vec![1031, 1033]);

    // 2. Execute installer /S /D=<install_dir>
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "programmatic installer exited with {:?}",
        status.code()
    );

    // 3. Verify extracted files + SHA-256 + registry values
    let out_hello = install_dir.join("hello.txt");
    let out_bin = install_dir.join(r"nested\payload.bin");
    let uninst_exe = install_dir.join("Uninstall.exe");

    assert_eq!(sha256_file(&out_hello), sha256_bytes(&hello_bytes));
    assert_eq!(fs::read(&out_hello).expect("read hello.txt"), hello_bytes);
    assert_eq!(sha256_file(&out_bin), sha256_bytes(&binary_bytes));
    assert_eq!(fs::read(&out_bin).expect("read payload.bin"), binary_bytes);
    assert!(uninst_exe.is_file(), "Uninstall.exe not generated");

    assert_eq!(
        reg_guard.read_string(None, "Source"),
        Some((REG_SZ, "ProgrammaticIR".to_string()))
    );
    assert_eq!(
        reg_guard.read_string(None, "Banner"),
        Some((REG_SZ, "Hello from pure Rust IR".to_string()))
    );
    assert_eq!(reg_guard.read_dword(None, "BuildNum"), Some(77));

    // Validate Uninstall.exe PE & CRC32
    let uninst_parsed = ParsedInstaller::from_file(
        &uninst_exe,
        CompressionMethod::Zlib,
        false,
        true,
        false,
    )
    .expect("parse programmatic Uninstall.exe");
    assert!(uninst_parsed.overlay.first_header.is_uninstall());
    assert!(uninst_parsed.overlay.crc32.is_some());

    // 4. Execute Uninstall.exe /S _?=<install_dir> and verify cleanup
    let (_upid, ustatus) = run_uninstaller_silent(&uninst_exe, &install_dir, EXEC_TIMEOUT);
    assert!(
        ustatus.success(),
        "programmatic Uninstall.exe exited with {:?}",
        ustatus.code()
    );
    assert!(!out_hello.exists(), "hello.txt was not removed by uninstaller");
    assert!(
        !out_bin.exists(),
        "nested\\payload.bin was not removed by uninstaller"
    );
    assert!(
        !install_dir.join("nested").exists(),
        "nested directory was not removed by uninstaller"
    );
    assert!(
        !reg_guard.exists(None),
        "HKCU\\{key} was not removed by uninstaller"
    );
}

#[test]
fn ir_json_and_json_language_source_roundtrip_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let ir_json_path = work.path().join("installer.ir.json");
    let lang_json_path = work.path().join("french.lang.json");
    let install_dir = work.path().join("json_inst");
    let exe_path = work.path().join("from_ir_json.exe");

    let doc_bytes = b"Loaded from installer.ir.json + JsonLanguageSource!\r\n".to_vec();
    let blob_bytes: Vec<u8> = (0..4096usize).map(|i| ((i * 7 + 3) % 251) as u8).collect();

    // 1. Construct initial IR and serialize to .ir.json via IrJsonFrontend
    let mut builder = InstallerIrBuilder::new("RSIS JSON IR App", &exe_path)
        .unicode(true)
        .compression(CompressionMethod::Lzma)
        .solid(true)
        .request_execution_level(ExecutionLevel::User);

    let doc_asset = builder.add_asset_bytes(doc_bytes.clone());
    let blob_asset = builder.add_asset_bytes(blob_bytes.clone());

    builder.install(|prog| {
        prog.page(PageBuilder::directory())
            .page(PageBuilder::inst_files())
            .section("JSON Payload", |sec| {
                sec.body(|code| {
                    code.set_out_path("$INSTDIR")
                        .extract_file("doc.txt", doc_asset, OverwriteMode::On)
                        .set_out_path(r"$INSTDIR\data")
                        .extract_file("blob.bin", blob_asset, OverwriteMode::On)
                        .write_ini_str(r"$INSTDIR\meta.ini", "JSON", "Frontend", "IrJsonFrontend")
                        .write_ini_str(r"$INSTDIR\meta.ini", "JSON", "Lang", "$(JsonNote)");
                });
            });
    });

    let original_ir = builder
        .build_validated()
        .expect("initial IR must validate before JSON export");

    let json_frontend = IrJsonFrontend::new();
    json_frontend
        .save(&original_ir, &ir_json_path)
        .expect("save installer.ir.json");
    assert!(ir_json_path.is_file());

    // 2. Reload InstallerIr purely from .ir.json
    let mut reloaded_ir = json_frontend
        .load(&ir_json_path, &FrontendOptions::default())
        .expect("reload installer.ir.json via IrJsonFrontend");

    // 3. Customize languages via JsonLanguageSource (write JSON to disk, reload from disk)
    let mut fr_spec = LanguageSpec::default_english();
    fr_spec.lang_id = 1036; // French - France
    fr_spec.name = Some("French".to_string());
    fr_spec
        .strings
        .insert(NlfStringId::BtnInstall, "&Installer".to_string());
    fr_spec
        .strings
        .insert(NlfStringId::BtnCancel, "Annuler".to_string());

    JsonLanguageSource::write_spec_to_path(&fr_spec, &lang_json_path)
        .expect("write french.lang.json");
    let fr_source = JsonLanguageSource::from_path(&lang_json_path);
    reloaded_ir
        .languages
        .add_source(&fr_source)
        .expect("add JsonLanguageSource into reloaded IR");

    reloaded_ir
        .languages
        .define_lang_string("JsonNote", NSIS_DEFAULT_LANG, "EnglishViaJson");
    reloaded_ir
        .languages
        .define_lang_string("JsonNote", 1036, "FrancaisViaJson");

    reloaded_ir
        .validate()
        .expect("reloaded + customized IR must validate");

    // 4. Compile using our genuine Rust stub (LZMA solid!)
    let _report = compile_ir_with_rsis(&reloaded_ir, &exe_path);

    let parsed = ParsedInstaller::from_file(
        &exe_path,
        CompressionMethod::Lzma,
        true,
        true,
        false,
    )
    .expect("parse compiled .ir.json installer");
    assert!(parsed.overlay.crc32.is_some());
    // NSIS NB_LANGTABLES stores languages in reverse registration order ([1036, 1033])
    assert_eq!(parsed.lang_ids(), vec![1036, 1033]);

    // 5. Execute /S /D=<install_dir> and verify extracted files + INI
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "ir.json installer exited with {:?}",
        status.code()
    );

    let out_doc = install_dir.join("doc.txt");
    let out_blob = install_dir.join(r"data\blob.bin");
    let out_ini = install_dir.join("meta.ini");

    assert_eq!(sha256_file(&out_doc), sha256_bytes(&doc_bytes));
    assert_eq!(fs::read(&out_doc).expect("read doc.txt"), doc_bytes);
    assert_eq!(sha256_file(&out_blob), sha256_bytes(&blob_bytes));
    assert_eq!(fs::read(&out_blob).expect("read blob.bin"), blob_bytes);

    let ini_text = fs::read_to_string(&out_ini).expect("read meta.ini");
    assert!(
        ini_text.contains("Frontend=IrJsonFrontend"),
        "meta.ini missing Frontend=IrJsonFrontend:\n{ini_text}"
    );
    assert!(
        ini_text.contains("Lang=EnglishViaJson"),
        "meta.ini missing Lang=EnglishViaJson:\n{ini_text}"
    );
}

#[test]
fn programmatic_x64_bggradient_solid_setcompress_off_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("x64_prog_inst");
    let exe_path = work.path().join("prog_x64_bg.exe");
    let payload = b"Programmatic X64 solid+SetCompress off payload".to_vec();

    let mut builder = InstallerIrBuilder::new("Alpha & Beta 64", &exe_path)
        .target_arch(TargetArch::X64)
        .unicode(true)
        .compression(CompressionMethod::Zlib)
        .solid(true)
        .compress_mode(CompressMode::Off)
        .bg_gradient(0x000080, 0x000000, Some(0xFFFFFF))
        .request_execution_level(ExecutionLevel::User);

    let asset = builder.add_asset_bytes(payload.clone());
    builder.install(|prog| {
        prog.page(PageBuilder::inst_files()).section("Main", |sec| {
            sec.body(|code| {
                code.set_out_path("$INSTDIR")
                    .extract_file("prog64.bin", asset, OverwriteMode::On);
            });
        });
    });

    let ir = builder.build_validated().expect("validate x64 programmatic IR");
    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&exe_path);
    let report = compile_ir(&ir, &opts).expect("compile x64 programmatic IR");
    assert_used_rust_stub(&report);
    assert_no_crt_dll_imports(&exe_path);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("SetCompress off") && w.contains("whole compression")),
        "expected solid+SetCompress off warning, got {:?}",
        report.warnings
    );

    let parsed = ParsedInstaller::from_file(&exe_path, CompressionMethod::Zlib, true, true, true)
        .expect("parse x64 programmatic installer");
    assert_eq!(parsed.pe.format(), PeFormat::Pe32Plus);
    assert_eq!(parsed.pe.machine(), Machine::Amd64);
    assert!(parsed.ctl_colors.is_empty());
    assert!(parsed.bg_font.is_some());
    for lt in &parsed.lang_tables {
        assert!(
            lt.strings.iter().all(|&off| off >= 0),
            "expected all NB_LANGTABLES offsets >= 0 in LANGID {}",
            lt.lang_id
        );
    }

    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(status.success(), "prog_x64_bg.exe exited with {:?}", status.code());
    assert_eq!(fs::read(install_dir.join("prog64.bin")).unwrap(), payload);
}
