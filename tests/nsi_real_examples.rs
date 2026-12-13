use std::path::{Path, PathBuf};

use rsis::ir::{FrontendOptions, InstallerFrontend, PageKind};
use rsis::nsi::{NsiFrontend, PluginRegistry, PluginTarget};

const NSIS_DIR: &str = r"D:\NSIS";

fn nsis_path(rel: &str) -> PathBuf {
    Path::new(NSIS_DIR).join(rel)
}

fn compile_real_example(rel: &str) -> rsis::nsi::CompileResult {
    let path = nsis_path(rel);
    assert!(
        path.is_file(),
        "expected NSIS example script at {}",
        path.display()
    );
    let fe = NsiFrontend::with_nsis_dir(NSIS_DIR);
    let opts = FrontendOptions::default();
    let res = fe
        .compile_file_detailed(&path, &opts)
        .unwrap_or_else(|e| panic!("failed to compile {}: {e}", path.display()));
    res.ir
        .validate()
        .unwrap_or_else(|e| panic!("IR validation failed for {}: {e}", path.display()));
    res
}

#[test]
fn compile_example1() {
    let res = compile_real_example(r"Examples\example1.nsi");
    assert!(res.ir.config.unicode);
    assert!(!res.ir.install.sections.is_empty());
    assert!(!res.ir.datablock.is_empty());
}

#[test]
fn compile_example2() {
    let res = compile_real_example(r"Examples\example2.nsi");
    assert!(res.ir.config.unicode);
    assert!(res.ir.uninstall.is_some());
    assert!(res.ir.install.pages.len() >= 4);
    assert!(res.ir.uninstall.as_ref().unwrap().pages.len() >= 2);
}

#[test]
fn compile_silent() {
    let res = compile_real_example(r"Examples\silent.nsi");
    assert!(res.ir.install.get_function(".onInit").is_some());
    assert!(!res.ir.install.sections.is_empty());
}

#[test]
fn compile_unicode() {
    let res = compile_real_example(r"Examples\unicode.nsi");
    assert!(res.ir.config.unicode);
    assert_eq!(res.ir.config.name, "Unicode Games");
    assert!(res.ir.variables.contains("Message"));
    assert!(res
        .ir
        .install
        .get_function("Initialize_____Plugins")
        .is_some());
}

#[test]
fn compile_languages() {
    let res = compile_real_example(r"Examples\languages.nsi");
    assert!(res.ir.config.unicode);
    assert!(
        res.ir.languages.language_count() >= 10,
        "expected >= 10 loaded NLF languages, got {}",
        res.ir.languages.language_count()
    );
    assert!(res.ir.languages.get_lang_string("Sec1Name").is_some());
    assert!(res.ir.languages.get_lang_string("Message").is_some());
    assert!(res
        .ir
        .plugins
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case("LangDLL")));
    assert!(res
        .ir
        .install
        .get_function("Initialize_____Plugins")
        .is_some());
}

#[test]
fn compile_logiclib() {
    let res = compile_real_example(r"Examples\LogicLib.nsi");
    assert!(!res.ir.install.sections.is_empty());
    assert!(res.ir.variables.contains("_LOGICLIB_TEMP"));
}

#[test]
fn compile_version_info() {
    let res = compile_real_example(r"Examples\VersionInfo.nsi");
    let vi = res
        .ir
        .resources
        .version_info
        .as_ref()
        .expect("VersionInfo.nsi must produce VersionInfoSpec");
    assert_eq!(vi.product_version.as_deref(), Some("1.2.3.4"));
    assert!(vi.entries.len() >= 7);
}

#[test]
fn compile_modern_ui_basic() {
    let res = compile_real_example(r"Examples\Modern UI\Basic.nsi");
    assert!(res.ir.config.unicode);
    assert!(res.ir.resources.ui_file.is_some());
    assert!(res.ir.uninstall.is_some());
    assert!(res.ir.install.pages.iter().any(|p| p.kind == PageKind::License));
    assert!(res
        .ir
        .install
        .pages
        .iter()
        .any(|p| p.kind == PageKind::Components));
    assert!(res
        .ir
        .install
        .pages
        .iter()
        .any(|p| p.kind == PageKind::Directory));
    assert!(res
        .ir
        .install
        .pages
        .iter()
        .any(|p| p.kind == PageKind::InstFiles));
}

#[test]
fn compile_modern_ui_welcome_finish() {
    let res = compile_real_example(r"Examples\Modern UI\WelcomeFinish.nsi");
    assert!(res.ir.config.unicode);
    assert!(res.ir.resources.ui_file.is_some());
    assert!(res.ir.uninstall.is_some());
    assert!(res.ir.install.pages.iter().any(|p| p.kind == PageKind::Custom));
    assert!(res
        .ir
        .plugins
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case("nsDialogs")));
    assert!(res
        .ir
        .install
        .get_function("Initialize_____Plugins")
        .is_some());
}

#[test]
fn real_plugin_scanning_and_installer_frontend_trait() {
    let mut reg = PluginRegistry::new(Some(PathBuf::from(NSIS_DIR)));
    let uni = PluginTarget::new(rsis::ir::TargetArch::X86, true);
    let ansi = PluginTarget::new(rsis::ir::TargetArch::X86, false);

    assert!(reg.is_plugin_command(uni, "nsDialogs::Create"));
    assert!(reg.is_plugin_command(uni, "LangDLL::LangDialog"));
    assert!(reg.is_plugin_command(uni, "System::Call"));
    assert!(reg.is_plugin_command(ansi, "nsDialogs::Create"));

    // Also test via the `InstallerFrontend` trait directly
    let fe: Box<dyn InstallerFrontend> = Box::new(NsiFrontend::with_nsis_dir(NSIS_DIR));
    let ir = fe
        .load(&nsis_path(r"Examples\example1.nsi"), &FrontendOptions::default())
        .expect("InstallerFrontend::load must succeed");
    ir.validate().unwrap();
}

#[test]
fn compile_additional_real_examples_and_getdllversion() {
    // Extra real NSIS examples for broader coverage
    for rel in [
        r"Examples\Modern UI\HeaderBitmap.nsi",
        r"Examples\Modern UI\MultiLanguage.nsi",
        r"Examples\Modern UI\StartMenu.nsi",
        r"Examples\one-section.nsi",
        r"Examples\primes.nsi",
        r"Examples\nsDialogs\example.nsi",
        r"Examples\Library.nsi",
    ] {
        if nsis_path(rel).is_file() {
            compile_real_example(rel);
        }
    }

    // Exercise `!getdllversion` & `!addplugindir /x86-unicode` against real NSIS binaries
    let script = format!(
        r#"
Unicode true
OutFile "vercheck.exe"
!addplugindir /x86-unicode "{NSIS_DIR}\Plugins\x86-unicode"
!getdllversion /noerrors "{NSIS_DIR}\makensis.exe" MK_VER_
!getdllversion /noerrors /packed "{NSIS_DIR}\makensis.exe" MK_PACK_
Section "Main"
  nsDialogs::Create 1018
  Pop $0
SectionEnd
"#
    );
    let fe = NsiFrontend::with_nsis_dir(NSIS_DIR);
    let res = fe
        .compile_str_detailed(&script, "getdllver.nsi", &FrontendOptions::default())
        .expect("script with !getdllversion and !addplugindir must compile");
    res.ir.validate().unwrap();
    assert!(res
        .ir
        .plugins
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case("nsDialogs")));
}

#[test]
fn compile_multiuser_nsh_example() {
    let res = compile_real_example(r"Examples\MultiUser.nsi");
    assert!(!res.ir.install.sections.is_empty());
    assert!(res.ir.uninstall.is_some());
}

#[test]
fn compile_filefunc_nsh_example() {
    let res = compile_real_example(r"Examples\FileFunc.nsi");
    assert!(!res.ir.install.sections.is_empty());
}

#[test]
fn compile_strfunc_nsh_example() {
    let res = compile_real_example(r"Examples\StrFunc.nsi");
    assert!(!res.ir.install.sections.is_empty());
}
