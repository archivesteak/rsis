//! Pure non-NSI and non-NLF verification suite:
//! 1. Builds and executes a complete Windows installer + auto-synthesized uninstaller 100%
//!    programmatically using the Pure-Rust `Installer` fluent builder + inline `SpecLanguage`
//!    (ZERO `.nsi`, ZERO `.nlf`).
//! 2. Round-trips an `InstallerSpec` through `rsis.toml` (`to_toml_pretty` / `from_file`),
//!    customizes languages via `JsonLanguageSource`, compiles with our genuine Rust `stub`
//!    (`lzma-x64.exe`), executes `/S /D=<tempdir>`, and verifies files, INI, and languages.
//! 3. Builds and executes an x86 solid Zstd installer (`zstd-x86.exe`) with `BGGradient`
//!    purely via the Rust `Installer` builder.

#![cfg(windows)]

mod common;

use std::fs;
use std::time::Duration;

use common::{
    assert_no_crt_dll_imports, assert_no_legacy_branding_file, assert_used_rust_stub,
    compile_spec_with_rsis, run_installer_silent, run_uninstaller_silent, sha256_bytes,
    sha256_file, stub_dir, HkcuTestKeyGuard, ParsedInstaller,
};
use indexmap::IndexMap;
use rsis::common::DEFAULT_LANG_ID;
use rsis::compiler::{compile_spec, CompileOptions};
use rsis::compress::CompressionMethod;
use rsis::lang::{JsonLanguageSource, LanguageSpec, NlfStringId};
use rsis::pe::{Machine, PeFormat};
use rsis::spec::{
    from_file, to_toml_pretty, ArpSpec, CompressModeSpec, CompressionCodecSpec, ExecutionLevelSpec,
    Installer, RegRootSpec, SpecBgFont, SpecBgGradient, SpecLanguage, TargetArchSpec,
};
use tempfile::TempDir;
use windows_sys::Win32::System::Registry::REG_SZ;

const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn pure_rust_builder_and_auto_uninstall_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("prog_inst");
    let exe_path = work.path().join("programmatic_app.exe");
    let reg_guard = HkcuTestKeyGuard::new("programmatic");
    let key = reg_guard.subkey().to_string();
    let arp_key = format!(r"{key}\ARP");

    let hello_bytes = b"Pure Rust Installer builder payload - zero .nsi, zero .nlf!\r\n".to_vec();
    let binary_bytes: Vec<u8> = (0..8192u32)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8)
        .collect();

    let mut en_strings = IndexMap::new();
    en_strings.insert("BtnInstall".to_string(), "&Install Now".to_string());
    let mut de_strings = IndexMap::new();
    de_strings.insert("BtnInstall".to_string(), "&Jetzt installieren".to_string());
    de_strings.insert("BtnCancel".to_string(), "Abbrechen".to_string());

    let spec = Installer::new("RSIS Programmatic App")
        .version("1.4.2.0")
        .publisher("RSIS Tests")
        .out_file(&exe_path)
        .arch(TargetArchSpec::X64)
        .compression(CompressionCodecSpec::Zstd, Some(6))
        .solid(false)
        .execution_level(ExecutionLevelSpec::User)
        .install_dir(r"$LOCALAPPDATA\RSISProgrammaticApp")
        .branding("Built with RSIS Pure Rust Builder")
        .language(SpecLanguage {
            lang_id: DEFAULT_LANG_ID,
            name: Some("English".into()),
            font_name: None,
            font_size: None,
            rtl: false,
            file: None,
            strings: en_strings,
        })
        .language(SpecLanguage {
            lang_id: 1031,
            name: Some("German".into()),
            font_name: None,
            font_size: None,
            rtl: false,
            file: None,
            strings: de_strings,
        })
        .lang_string("WelcomeBanner", DEFAULT_LANG_ID, "Hello from pure Rust")
        .lang_string("WelcomeBanner", 1031, "Hallo aus reinem Rust")
        .auto_uninstall(true)
        .arp(ArpSpec {
            enabled: true,
            registry_root: Some(RegRootSpec::Hkcu),
            registry_key: Some(arp_key.clone()),
            display_name: Some("RSIS Programmatic App".into()),
            display_version: Some("1.4.2.0".into()),
            publisher: Some("RSIS Tests".into()),
            ..ArpSpec::default()
        })
        .section("Core Files", |sec| {
            sec.read_only()
                .file_bytes(hello_bytes.clone(), "hello.txt")
                .file_bytes(binary_bytes.clone(), r"nested\payload.bin")
                .reg_str(RegRootSpec::Hkcu, &key, "Source", "PureRustBuilder")
                .reg_str(RegRootSpec::Hkcu, &key, "Banner", "$(WelcomeBanner)")
                .reg_dword(RegRootSpec::Hkcu, &key, "BuildNum", 77)
        })
        .build()
        .expect("programmatic InstallerSpec must pass validation");

    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&exe_path);
    let report = compile_spec(&spec, &opts).expect("compile pure programmatic spec");
    assert_used_rust_stub(&report);
    assert_no_crt_dll_imports(&exe_path);
    assert_no_legacy_branding_file(&exe_path);
    assert!(
        report.uninstall.is_some(),
        "expected autoUninstall uninstaller to be embedded"
    );

    let parsed = ParsedInstaller::from_file(&exe_path).expect("parse programmatic installer");
    assert_eq!(parsed.pe.format(), PeFormat::Pe32Plus);
    assert_eq!(parsed.pe.machine(), Machine::Amd64);
    assert_eq!(parsed.codec(), CompressionMethod::Zstd);
    assert!(!parsed.is_solid());
    assert_eq!(parsed.lang_ids(), vec![1033, 1031]);

    // Execute installer /S /D=<install_dir>
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "programmatic installer exited with {:?}",
        status.code()
    );

    // Verify extracted files + SHA-256 + registry + isolated ARP entry
    let out_hello = install_dir.join("hello.txt");
    let out_bin = install_dir.join(r"nested\payload.bin");
    let uninst_exe = install_dir.join("uninstall.exe");

    assert_eq!(sha256_file(&out_hello), sha256_bytes(&hello_bytes));
    assert_eq!(fs::read(&out_hello).expect("read hello.txt"), hello_bytes);
    assert_eq!(sha256_file(&out_bin), sha256_bytes(&binary_bytes));
    assert_eq!(fs::read(&out_bin).expect("read payload.bin"), binary_bytes);
    assert!(uninst_exe.is_file(), "uninstall.exe not generated");

    assert_eq!(
        reg_guard.read_string(None, "Source"),
        Some((REG_SZ, "PureRustBuilder".to_string()))
    );
    assert_eq!(
        reg_guard.read_string(None, "Banner"),
        Some((REG_SZ, "Hello from pure Rust".to_string()))
    );
    assert_eq!(reg_guard.read_dword(None, "BuildNum"), Some(77));
    assert_eq!(
        reg_guard.read_string(Some("ARP"), "DisplayName"),
        Some((REG_SZ, "RSIS Programmatic App".to_string()))
    );
    assert_eq!(
        reg_guard.read_string(Some("ARP"), "DisplayVersion"),
        Some((REG_SZ, "1.4.2.0".to_string()))
    );

    // Validate uninstall.exe RSISPAK v1 overlay
    let uninst_parsed =
        ParsedInstaller::from_file(&uninst_exe).expect("parse programmatic uninstall.exe");
    assert!(uninst_parsed.is_uninstaller());
    assert_no_legacy_branding_file(&uninst_exe);

    // Execute uninstall.exe /S _?=<install_dir> and verify autoUninstall cleanup
    let (_upid, ustatus) = run_uninstaller_silent(&uninst_exe, &install_dir, EXEC_TIMEOUT);
    assert!(
        ustatus.success(),
        "programmatic uninstall.exe exited with {:?}",
        ustatus.code()
    );
    assert!(
        !out_hello.exists(),
        "hello.txt was not removed by autoUninstall"
    );
    assert!(
        !out_bin.exists(),
        "nested\\payload.bin was not removed by autoUninstall"
    );
    assert!(
        !install_dir.join("nested").exists(),
        "nested directory was not removed by autoUninstall"
    );
    assert!(
        !reg_guard.exists(Some("ARP")),
        "isolated ARP key was not removed by autoUninstall"
    );
    assert_eq!(
        reg_guard.read_string(None, "Source"),
        None,
        "registry value Source was not removed by autoUninstall"
    );
}

#[test]
fn toml_spec_and_json_language_source_roundtrip_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let spec_toml_path = work.path().join("rsis.toml");
    let lang_json_path = work.path().join("french.lang.json");
    let install_dir = work.path().join("toml_inst");
    let exe_path = work.path().join("from_toml.exe");

    let doc_bytes = b"Loaded from rsis.toml + JsonLanguageSource (LZMA solid)!\r\n".to_vec();
    let blob_bytes: Vec<u8> = (0..4096usize).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    fs::write(work.path().join("doc.txt"), &doc_bytes).unwrap();
    fs::write(work.path().join("blob.bin"), &blob_bytes).unwrap();

    // Write a French JsonLanguageSource file on disk (zero .nlf!)
    let mut fr_spec = LanguageSpec::default_english();
    fr_spec.lang_id = 1036;
    fr_spec.name = Some("French".to_string());
    fr_spec
        .strings
        .insert(NlfStringId::BtnInstall, "&Installer".to_string());
    fr_spec
        .strings
        .insert(NlfStringId::BtnCancel, "Annuler".to_string());
    JsonLanguageSource::write_spec_to_path(&fr_spec, &lang_json_path)
        .expect("write french.lang.json");

    // 1. Construct initial spec via builder and serialize to rsis.toml
    let initial_spec = Installer::new("RSIS TOML App")
        .out_file(&exe_path)
        .arch(TargetArchSpec::X64)
        .compression(CompressionCodecSpec::Lzma, Some(6))
        .solid(true)
        .execution_level(ExecutionLevelSpec::User)
        .auto_uninstall(false)
        .language(SpecLanguage {
            lang_id: DEFAULT_LANG_ID,
            name: Some("English".into()),
            font_name: None,
            font_size: None,
            rtl: false,
            file: None,
            strings: IndexMap::new(),
        })
        .language(SpecLanguage {
            lang_id: 1036,
            name: Some("French".into()),
            font_name: None,
            font_size: None,
            rtl: false,
            file: Some(lang_json_path.clone()),
            strings: IndexMap::new(),
        })
        .lang_string("TomlNote", DEFAULT_LANG_ID, "EnglishViaToml")
        .lang_string("TomlNote", 1036, "FrancaisViaToml")
        .section("TOML Payload", |sec| {
            sec.file("doc.txt", "doc.txt")
                .file("blob.bin", r"data\blob.bin")
                .ini_str(r"$INSTDIR\meta.ini", "TOML", "Frontend", "RsisSpecToml")
                .ini_str(r"$INSTDIR\meta.ini", "TOML", "Lang", "$(TomlNote)")
        })
        .build()
        .expect("initial spec must validate");

    let toml_text = to_toml_pretty(&initial_spec).expect("serialize InstallerSpec to TOML");
    fs::write(&spec_toml_path, &toml_text).expect("write rsis.toml");

    // 2. Reload InstallerSpec purely from rsis.toml
    let reloaded = from_file(&spec_toml_path).expect("reload rsis.toml");
    reloaded.validate().expect("reloaded spec must validate");

    // 3. Compile using genuine Rust stub (lzma-x64.exe solid)
    let _report = compile_spec_with_rsis(&reloaded, &exe_path);

    let parsed = ParsedInstaller::from_file(&exe_path).expect("parse compiled rsis.toml installer");
    assert_eq!(parsed.codec(), CompressionMethod::Lzma);
    assert!(parsed.is_solid());
    assert_eq!(parsed.lang_ids(), vec![1033, 1036]);

    // 4. Execute /S /D=<install_dir> and verify extracted files + INI
    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "rsis.toml installer exited with {:?}",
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
        ini_text.contains("Frontend=RsisSpecToml"),
        "meta.ini missing Frontend=RsisSpecToml:\n{ini_text}"
    );
    assert!(
        ini_text.contains("Lang=EnglishViaToml"),
        "meta.ini missing Lang=EnglishViaToml:\n{ini_text}"
    );
}

#[test]
fn programmatic_x86_bggradient_solid_zstd_e2e() {
    let work = TempDir::new().expect("create work tempdir");
    let install_dir = work.path().join("x86_prog_inst");
    let exe_path = work.path().join("prog_x86_bg.exe");
    let payload = b"Programmatic x86 solid Zstd + BGGradient payload".to_vec();

    let mut spec = Installer::new("Alpha & Beta 32")
        .out_file(&exe_path)
        .arch(TargetArchSpec::X86)
        .compression(CompressionCodecSpec::Zstd, Some(5))
        .solid(true)
        .execution_level(ExecutionLevelSpec::User)
        .auto_uninstall(false)
        .file_bytes(payload.clone(), "prog32.bin")
        .build_unchecked();
    spec.compression.mode = CompressModeSpec::Auto;
    spec.ui.bg_gradient = Some(SpecBgGradient {
        top_rgb: 0x000080,
        bottom_rgb: 0x000000,
        text_rgb: Some(0xFFFFFF),
    });
    spec.ui.bg_font = Some(SpecBgFont {
        face_name: "Segoe UI".into(),
        height: 40,
        weight: 700,
        italic: true,
        underline: false,
        strike_out: false,
    });
    spec.validate().expect("validate x86 programmatic spec");

    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&exe_path);
    let report = compile_spec(&spec, &opts).expect("compile x86 programmatic spec");
    assert_used_rust_stub(&report);
    assert_no_crt_dll_imports(&exe_path);
    assert_no_legacy_branding_file(&exe_path);

    let parsed = ParsedInstaller::from_file(&exe_path).expect("parse x86 programmatic installer");
    assert_eq!(parsed.pe.format(), PeFormat::Pe32);
    assert_eq!(parsed.pe.machine(), Machine::I386);
    assert_eq!(parsed.codec(), CompressionMethod::Zstd);
    assert!(parsed.is_solid());
    assert!(parsed.manifest.bg_gradient.is_some());
    assert!(parsed.manifest.bg_font.is_some());

    let (_pid, status) = run_installer_silent(&exe_path, &install_dir, EXEC_TIMEOUT);
    assert!(
        status.success(),
        "prog_x86_bg.exe exited with {:?}",
        status.code()
    );
    assert_eq!(fs::read(install_dir.join("prog32.bin")).unwrap(), payload);
}
