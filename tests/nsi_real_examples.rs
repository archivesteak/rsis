//! Integration tests for real-world `.nsi` compilation:
//! - Self-contained real-world `.nsi` suites (always run, zero external NSIS dependency):
//!   Classic + uninstaller, built-in native plugins (`nsDialogs`, `StartMenu`, `LangDLL`,
//!   `UserInfo`, `System::*` + safe allowlisted `System::Call`), external plugin / unsafe
//!   `System::Call` rejection, multi-language `.nlf` v6, `VersionInfo`, and legacy codec upgrade.
//! - Optional upstream `<NSISDIR>\Examples\*.nsi` corpus tests (run automatically when
//!   `RSIS_TEST_NSIS_DIR` / `NSISDIR` or a standard NSIS installation is present, gracefully skipped otherwise).

use std::fs;
use std::path::PathBuf;

use rsis::compress::CompressionMethod;
use rsis::ir::{
    BuiltinPluginCall, FrontendOptions, InstallerFrontend, IrInstruction, IrStmt, PageKind,
};
use rsis::nsi::{NsiFrontend, PluginRegistry};
use rsis::vm::{NsDialogOp, StartMenuOp, SystemIntrinsicOp, UserInfoOp};

fn optional_nsis_dir() -> Option<PathBuf> {
    for var in ["RSIS_TEST_NSIS_DIR", "NSISDIR"] {
        if let Some(val) = std::env::var_os(var) {
            let dir = PathBuf::from(val);
            if dir.is_dir() {
                return Some(dir);
            }
        }
    }
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(pf) = std::env::var_os(var) {
            let dir = PathBuf::from(pf).join("NSIS");
            if dir.is_dir() {
                return Some(dir);
            }
        }
    }
    None
}

fn optional_nsis_example(rel: &str) -> Option<(PathBuf, PathBuf)> {
    let nsis_dir = optional_nsis_dir()?;
    let p = nsis_dir.join(rel);
    if p.is_file() {
        Some((nsis_dir, p))
    } else {
        None
    }
}

fn compile_real_example(rel: &str) -> Option<rsis::nsi::CompileResult> {
    let (nsis_dir, path) = optional_nsis_example(rel)?;
    let fe = NsiFrontend::with_nsis_dir(&nsis_dir);
    let opts = FrontendOptions::default();
    let res = fe
        .compile_file_detailed(&path, &opts)
        .unwrap_or_else(|e| panic!("failed to compile {}: {e}", path.display()));
    res.ir
        .validate()
        .unwrap_or_else(|e| panic!("IR validation failed for {}: {e}", path.display()));
    Some(res)
}

// ============================================================================
// Self-contained real-world .nsi tests (always run, zero external NSIS dependency)
// ============================================================================

#[test]
fn self_contained_classic_installer_uninstaller_and_version_info() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.exe"), b"MZ\x90\x00APP").unwrap();
    fs::write(dir.path().join("license.txt"), b"MIT License\r\nCopyright 2026 RSIS").unwrap();

    let script = r#"
Name "ClassicApp"
OutFile "ClassicAppSetup.exe"
InstallDir "$LOCALAPPDATA\ClassicApp"
RequestExecutionLevel user
SetCompressor /SOLID zstd

VIProductVersion "1.2.3.4"
VIFileVersion "1.2.3.4"
VIAddVersionKey "ProductName" "ClassicApp"
VIAddVersionKey "FileDescription" "ClassicApp Installer"
VIAddVersionKey "FileVersion" "1.2.3.4"
VIAddVersionKey "CompanyName" "RSIS Labs"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 RSIS Labs"

LicenseData "license.txt"
Page license
Page components
Page directory
Page instfiles

UninstPage uninstConfirm
UninstPage instfiles

Section "!Core" SEC_CORE
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "app.exe"
  WriteRegStr HKCU "Software\ClassicApp" "InstallDir" "$INSTDIR"
  CreateShortcut "$DESKTOP\ClassicApp.lnk" "$INSTDIR\app.exe"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$DESKTOP\ClassicApp.lnk"
  Delete "$INSTDIR\app.exe"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\ClassicApp"
SectionEnd
"#;

    let script_path = dir.path().join("classic.nsi");
    fs::write(&script_path, script).unwrap();

    let fe: Box<dyn InstallerFrontend> = Box::new(NsiFrontend::new().no_config(true));
    let ir = fe
        .load(&script_path, &FrontendOptions::default())
        .expect("self-contained Classic .nsi must compile");
    ir.validate().expect("IR must validate");

    assert!(ir.config.unicode);
    assert_eq!(ir.config.compression, CompressionMethod::Zstd);
    assert!(ir.config.solid);
    assert_eq!(ir.install.pages.len(), 5);
    assert_eq!(ir.install.pages[0].kind, PageKind::License);
    assert_eq!(ir.install.pages[1].kind, PageKind::Components);
    assert_eq!(ir.install.pages[2].kind, PageKind::Directory);
    assert_eq!(ir.install.pages[3].kind, PageKind::InstFiles);
    assert_eq!(ir.install.pages[4].kind, PageKind::Completed);
    let uninst = ir.uninstall.as_ref().expect("uninstaller present");
    assert_eq!(uninst.pages.len(), 3);
    let vi = ir.resources.version_info.as_ref().expect("version info");
    assert_eq!(vi.product_version.as_deref(), Some("1.2.3.4"));
    assert!(vi.entries.len() >= 5);
}

#[test]
fn self_contained_builtin_plugins_and_safe_system_call_intrinsics() {
    let script = r#"
Name "BuiltinPluginsApp"
OutFile "BuiltinPlugins.exe"
RequestExecutionLevel user

Var Dialog
Var Label
Var StartMenuFolder

Page custom CustomPageCreate CustomPageLeave
Page custom StartMenuPageCreate StartMenuPageLeave
Page instfiles

Function .onInit
  UserInfo::GetAccountType
  Pop $0
  UserInfo::GetName
  Pop $1
  LangDLL::LangDialog "Installer Language" "Please select a language." A 1033 "English"
  Pop $LANGUAGE
  System::Int64Op 10000000000 + 234567890
  Pop $2
  System::Call "user32::GetSystemMetrics(i 92) i .r3"
  System::Call "kernel32::GetCurrentProcess() p .r4"
FunctionEnd

Function CustomPageCreate
  nsDialogs::Create 1018
  Pop $Dialog
  nsDialogs::CreateControl STATIC 0x50000000 0 0 0 100% 12u "Hello from native nsDialogs"
  Pop $Label
  nsDialogs::Show
FunctionEnd

Function CustomPageLeave
FunctionEnd

Function StartMenuPageCreate
  StartMenu::Init /noicon "BuiltinPluginsApp"
  Pop $0
  StartMenu::Show
  Pop $StartMenuFolder
FunctionEnd

Function StartMenuPageLeave
FunctionEnd

Section "Main"
  DetailPrint "Account=$0 User=$1 Sum=$2 PaddedBorder=$3 Tick=$4 SM=$StartMenuFolder"
SectionEnd
"#;

    let fe = NsiFrontend::new().no_config(true);
    let res = fe
        .compile_str_detailed(script, "builtin_plugins.nsi", &FrontendOptions::default())
        .expect("script using all built-in plugins must compile with zero external DLLs");
    res.ir.validate().unwrap();

    // Zero external DLL assets added to datablock!
    assert!(res.ir.datablock.is_empty());

    let on_init = res.ir.install.get_function(".onInit").unwrap();
    assert!(on_init.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::UserInfo(UserInfoOp::GetAccountType),
            ..
        })
    )));
    assert!(on_init.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::LangDllDialog,
            ..
        })
    )));
    assert!(on_init.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::System(SystemIntrinsicOp::Int64Op),
            ..
        })
    )));
    assert!(on_init.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::System(SystemIntrinsicOp::User32GetSystemMetrics),
            ..
        })
    )));
    assert!(on_init.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::System(SystemIntrinsicOp::Kernel32GetCurrentProcess),
            ..
        })
    )));

    let custom_create = res.ir.install.get_function("CustomPageCreate").unwrap();
    assert!(custom_create.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::NsDialogs(NsDialogOp::Create),
            ..
        })
    )));
    let sm_create = res.ir.install.get_function("StartMenuPageCreate").unwrap();
    assert!(sm_create.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::StartMenu(StartMenuOp::Init),
            ..
        })
    )));
    assert!(sm_create.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::StartMenu(StartMenuOp::Show),
            ..
        })
    )));
}

#[test]
fn self_contained_multilanguage_nlf_and_codec_upgrades() {
    let dir = tempfile::tempdir().unwrap();
    let mut de_nlf = String::from("NLF v6\n1031\n-\n-\n1252\n-\nRSIS Installer %s\n");
    for i in 1..190 {
        de_nlf.push_str(&format!("DeStr{i}\n"));
    }
    fs::write(dir.path().join("German.nlf"), de_nlf).unwrap();

    let script = r#"
Name "MultiLangApp"
OutFile "MultiLang.exe"
SetCompressor bzip2
LoadLanguageFile "German.nlf"
LangString Greeting 1033 "Hello"
LangString Greeting 1031 "Hallo"
Section "Main"
  DetailPrint "$(Greeting)"
SectionEnd
"#;
    let fe = NsiFrontend::new().no_config(true);
    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let res = fe
        .compile_str_detailed(script, "multilang.nsi", &opts)
        .expect("multi-language script must compile");
    res.ir.validate().unwrap();
    assert_eq!(res.ir.config.compression, CompressionMethod::Lzma);
    assert!(res.warnings.iter().any(|w| w.message.contains("deprecated")));
    assert!(res.ir.languages.contains_language(1031));
    assert_eq!(
        res.ir.languages.resolve_lang_string("Greeting", 1031).value,
        "Hallo"
    );
}

#[test]
fn builtin_plugin_registry_resolution_and_external_rejection() {
    let reg = PluginRegistry::new(None);

    assert!(reg.resolve_builtin_call("nsDialogs::Create", &["1018"]).is_ok());
    assert!(reg.resolve_builtin_call("nsDialogs::Show", &[]).is_ok());
    assert!(reg.resolve_builtin_call("StartMenu::Init", &["MyApp"]).is_ok());
    assert!(reg.resolve_builtin_call("StartMenu::Show", &[]).is_ok());
    assert!(reg
        .resolve_builtin_call("LangDLL::LangDialog", &["Language"])
        .is_ok());
    assert!(reg
        .resolve_builtin_call("UserInfo::GetAccountType", &[])
        .is_ok());
    assert!(reg.resolve_builtin_call("UserInfo::GetName", &[]).is_ok());
    assert!(reg
        .resolve_builtin_call("System::Call", &["user32::GetSystemMetrics(i 92) i .r0"])
        .is_ok());
    assert!(reg
        .resolve_builtin_call("System::Int64Op", &["40", "+", "2"])
        .is_ok());
    assert!(reg.resolve_builtin_call("System::Alloc", &["64"]).is_ok());
    assert!(reg.resolve_builtin_call("System::Free", &["$0"]).is_ok());

    // External DLL plugins and unsafe System::Call patterns are rejected
    assert!(reg.resolve_builtin_call("Banner::show", &[]).is_err());
    assert!(reg
        .resolve_builtin_call("UnknownPlugin::DoThing", &[])
        .is_err());
    assert!(reg
        .resolve_builtin_call("System::Call", &["kernel32::VirtualAlloc(p 0, p 4096, i 0x3000, i 0x40) p .r0"])
        .is_err());
    assert!(reg
        .resolve_builtin_call("System::Call", &["ntdll::NtCreateThreadEx()"])
        .is_err());
}

// ============================================================================
// Optional upstream host NSIS Examples tests (skipped gracefully when absent)
// ============================================================================

#[test]
fn compile_optional_host_nsis_examples() {
    if optional_nsis_dir().is_none() {
        return;
    }

    if let Some(res) = compile_real_example(r"Examples\example1.nsi") {
        assert!(res.ir.config.unicode);
        assert!(!res.ir.install.sections.is_empty());
        assert!(!res.ir.datablock.is_empty());
    }

    if let Some(res) = compile_real_example(r"Examples\example2.nsi") {
        assert!(res.ir.config.unicode);
        assert!(res.ir.uninstall.is_some());
        assert!(res.ir.install.pages.len() >= 4);
        assert!(res.ir.uninstall.as_ref().unwrap().pages.len() >= 2);
    }

    if let Some(res) = compile_real_example(r"Examples\silent.nsi") {
        assert!(res.ir.install.get_function(".onInit").is_some());
        assert!(!res.ir.install.sections.is_empty());
    }

    if let Some(res) = compile_real_example(r"Examples\unicode.nsi") {
        assert!(res.ir.config.unicode);
        assert_eq!(res.ir.config.name, "Unicode Games");
        assert!(res.ir.variables.contains("Message"));
    }

    if let Some(res) = compile_real_example(r"Examples\languages.nsi") {
        assert!(res.ir.config.unicode);
        assert!(res.ir.languages.language_count() >= 10);
        assert!(res.ir.languages.get_lang_string("Sec1Name").is_some());
    }

    if let Some(res) = compile_real_example(r"Examples\LogicLib.nsi") {
        assert!(!res.ir.install.sections.is_empty());
        assert!(res.ir.variables.contains("_LOGICLIB_TEMP"));
    }

    if let Some(res) = compile_real_example(r"Examples\VersionInfo.nsi") {
        let vi = res.ir.resources.version_info.as_ref().expect("VersionInfo");
        assert_eq!(vi.product_version.as_deref(), Some("1.2.3.4"));
        assert!(vi.entries.len() >= 7);
    }

    if let Some(res) = compile_real_example(r"Examples\Modern UI\Basic.nsi") {
        assert!(res.ir.config.unicode);
        assert!(res.ir.resources.ui_file.is_some());
        assert!(res.ir.uninstall.is_some());
        assert!(res.ir.install.pages.iter().any(|p| p.kind == PageKind::License));
        assert!(res
            .ir
            .install
            .pages
            .iter()
            .any(|p| p.kind == PageKind::InstFiles));
    }

    if let Some(res) = compile_real_example(r"Examples\Modern UI\WelcomeFinish.nsi") {
        assert!(res.ir.config.unicode);
        assert!(res.ir.resources.ui_file.is_some());
        assert!(res.ir.uninstall.is_some());
        assert!(res.ir.install.pages.iter().any(|p| p.kind == PageKind::Custom));
    }

    for rel in [
        r"Examples\Modern UI\HeaderBitmap.nsi",
        r"Examples\Modern UI\MultiLanguage.nsi",
        r"Examples\Modern UI\StartMenu.nsi",
        r"Examples\one-section.nsi",
        r"Examples\primes.nsi",
        r"Examples\MultiUser.nsi",
    ] {
        compile_real_example(rel);
    }

    // Verify upstream examples invoking external `.dll` plugins (`TypeLib.dll`, `InstallOptions.dll`)
    // or non-allowlisted raw `System::Call` targets (`SHELL32::ShellExecute`, `user32::OpenClipboard`)
    // are cleanly rejected.
    for (rel, expected_fragment) in [
        (r"Examples\Library.nsi", "TypeLib"),
        (r"Examples\FileFunc.nsi", "InstallOptions"),
        (r"Examples\StrFunc.nsi", "OpenClipboard"),
        (r"Examples\nsDialogs\example.nsi", "ShellExecute"),
    ] {
        if let Some((nsis_dir, ex)) = optional_nsis_example(rel) {
            let fe = NsiFrontend::with_nsis_dir(&nsis_dir);
            let err = fe
                .compile_file_detailed(&ex, &FrontendOptions::default())
                .unwrap_err();
            assert!(
                err.to_string().contains(expected_fragment),
                "unexpected error for {rel} (expected '{expected_fragment}'): {err}"
            );
        }
    }
}
