use std::fs;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use rsis::compress::CompressionMethod;
use rsis::ir::{
    AddResourceMode, BrandingTrimMode, BuiltinVar, CallTarget, CompressMode, CrcCheckMode,
    DirVerifyMode, FrontendKind, FrontendOptions, InstallColorsSpec, InstallerFrontend, IntOpKind,
    IrInstruction, IrStmt, JumpTarget, LayoutUnit, LicenseBgColor, LicenseData,
    LicenseForceSelection, MessageBoxFlags, MessageBoxReturn, OverwriteMode, PageKind, PushPopOp,
    RegRoot, RegWriteValue, ResourcePatch, SectionRef, SectionSetMode, ShowDetailsMode,
    SilentInstallMode, SilentUninstallMode, TargetArch, VarRef,
};
use rsis::lang::NlfStringId;
use rsis::nsi::compiler::{system_time_to_filetime, unix_secs_to_filetime};
use rsis::nsi::error::SourceSpan;
use rsis::nsi::lexer::{
    decode_bytes, decode_bytes_with_default, parse_float, parse_hex_bytes, parse_int, parse_intx,
    parse_number, CharsetSpec, LineParseError, LineParser,
};
use rsis::nsi::preproc::{format_intfmt, PreprocState};
use rsis::nsi::{NsiError, NsiFrontend, PluginTarget};
use rsis::pe::{
    DpiAware, ExecutionLevel, LongPathAware, ResourceEditor, IDD_INST, IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_ARM64, NSIS_DEFAULT_LANG, RT_DIALOG,
};

fn compile_mem(script: &str) -> rsis::nsi::CompileResult {
    let fe = NsiFrontend::new().no_config(true);
    let opts = FrontendOptions::default();
    fe.compile_str_detailed(script, "test.nsi", &opts)
        .expect("script should compile cleanly")
}

#[test]
fn lexer_quotes_escapes_and_comments() {
    let mut lp = LineParser::new(false);
    lp.parse(
        r#"MessageBox MB_OK "Hello $\"world$\"" 'single $\'q$\'' `back $\`tick$\`` ; trailing comment"#,
        false,
    )
    .unwrap();
    assert!(lp.in_comment());
    assert!(!lp.in_comment_block());
    assert_eq!(lp.num_tokens(), 5);
    assert_eq!(lp.get_str(0), "MessageBox");
    assert_eq!(lp.get_str(1), "MB_OK");
    assert_eq!(lp.get_str(2), r#"Hello "world""#);
    assert_eq!(lp.get_str(3), "single 'q'");
    assert_eq!(lp.get_str(4), "back `tick`");

    // `ignore_escaping = true` keeps `$\"` intact (used for `!define` and `!insertmacro`)
    let mut lp_ign = LineParser::new(false);
    lp_ign
        .parse(r#"!define GREET "Say $\"Hi$\"""#, true)
        .unwrap();
    assert_eq!(lp_ign.get_str(0), "!define");
    assert_eq!(lp_ign.get_str(1), "GREET");
    assert_eq!(lp_ign.get_str(2), r#"Say $\"Hi$\""#);

    // Inline comment termination (`NSIS_FIX_COMMENT_HANDLING`) & multi-line block comments
    let mut lp_blk = LineParser::new(false);
    lp_blk.parse("DetailPrint foo/* block start", false).unwrap();
    assert_eq!(lp_blk.tokens(), &["DetailPrint", "foo"]);
    assert!(lp_blk.in_comment_block());

    lp_blk.parse("still inside comment", false).unwrap();
    assert_eq!(lp_blk.num_tokens(), 0);
    assert!(lp_blk.in_comment_block());

    lp_blk.parse("comment end */ Nop # hash comment", false).unwrap();
    assert!(!lp_blk.in_comment_block());
    assert!(lp_blk.in_comment());
    assert_eq!(lp_blk.tokens(), &["Nop"]);

    // Unterminated quote error
    let mut lp_err = LineParser::new(false);
    assert_eq!(
        lp_err.parse(r#"DetailPrint "unterminated"#, false),
        Err(LineParseError::UnterminatedString)
    );

    // Per-token quotedness tracking (H10)
    assert!(!lp.is_quoted(0));
    assert!(!lp.is_quoted(1));
    assert!(lp.is_quoted(2));
    assert!(lp.is_quoted(3));
    assert!(lp.is_quoted(4));
}

#[test]
fn lexer_numbers_hex_and_charset_decoding() {
    assert_eq!(parse_int("42"), Some(42));
    assert_eq!(parse_int("-42"), Some(-42));
    assert_eq!(parse_int("0xFF"), Some(255));
    assert_eq!(parse_int("-0x10"), Some(-16));
    assert_eq!(parse_int("0n012"), Some(12));
    assert_eq!(parse_int("0b1010"), Some(10));
    assert_eq!(parse_int("0y1111"), Some(15));
    assert_eq!(parse_int("0o77"), Some(63));
    assert_eq!(parse_int("0t10"), Some(8));
    assert_eq!(parse_int("010"), Some(8));
    assert_eq!(parse_int("0x80000000"), Some(i32::MIN));
    assert_eq!(parse_int("abc"), None);

    assert_eq!(parse_intx("0x01 | 0x04"), Some(5));
    assert_eq!(parse_intx("0xFF & ~0x0F"), Some(0xF0));
    assert_eq!(parse_intx("!0"), Some(1));
    assert_eq!(parse_intx("1 && 0"), Some(0));
    assert_eq!(parse_intx("0 || 5"), Some(1));
    assert_eq!(parse_intx("0xFF ^ 0x0F"), Some(0xF0));

    assert_eq!(parse_float("3.25"), Some(3.25));
    assert_eq!(parse_float("-0.5"), Some(-0.5));
    assert_eq!(parse_float("1.2.3"), None);
    assert_eq!(parse_number("0x10"), Some(16.0));
    assert_eq!(parse_number("2.5"), Some(2.5));

    assert_eq!(
        parse_hex_bytes("DE,AD,BE,EF").unwrap(),
        vec![0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert!(parse_hex_bytes("ABC").is_err());

    let span = SourceSpan::new("mem", 1);
    // UTF-8 BOM
    let utf8_bom = [0xEF, 0xBB, 0xBF, b'H', b'i'];
    assert_eq!(decode_bytes(&utf8_bom, CharsetSpec::Auto, &span).unwrap(), "Hi");

    // UTF-16LE BOM
    let mut utf16le = vec![0xFF, 0xFE];
    for cu in "Привет".encode_utf16() {
        utf16le.extend_from_slice(&cu.to_le_bytes());
    }
    assert_eq!(
        decode_bytes(&utf16le, CharsetSpec::Auto, &span).unwrap(),
        "Привет"
    );

    // UTF-16BE BOM
    let mut utf16be = vec![0xFE, 0xFF];
    for cu in "Hello".encode_utf16() {
        utf16be.extend_from_slice(&cu.to_be_bytes());
    }
    assert_eq!(
        decode_bytes(&utf16be, CharsetSpec::Auto, &span).unwrap(),
        "Hello"
    );

    // CP1252 fallback (0xE9 = 'é')
    let cp1252 = [b'c', b'a', b'f', 0xE9];
    assert_eq!(
        decode_bytes(&cp1252, CharsetSpec::Auto, &span).unwrap(),
        "café"
    );
}

#[test]
fn preproc_defines_math_intfmt_expressions_and_nested_symbols() {
    assert_eq!(format_intfmt("0x%08X", 0x12AB), "0x000012AB");
    assert_eq!(format_intfmt("%+05d", 42), "+0042");
    assert_eq!(format_intfmt("%u", -1), "4294967295");
    assert_eq!(format_intfmt("100%% %c", 65), "100% A");

    let script = r#"
OutFile "pp_test.exe"
Name "PP Test"

!define A 10
!define B 3
!define /math SUM ${A} + ${B}
!define /math DIFF ${A} - ${B}
!define /math PROD ${A} * ${B}
!define /math QUOT ${A} / ${B}
!define /math REM ${A} % ${B}
!define /math BAND 0xFF & 0x0F
!define /math BOR 0x10 | 0x01
!define /math BXOR 0xFF ^ 0x0F
!define /math BNOT 0 ~
!define /math LNOT 0 !
!define /math SHL 1 << 4
!define /math SAR -16 >> 2
!define /math SHR -1 >>> 24
!define /intfmt HEX "0x%04X" 255
!define /date TODAY "%Y"
!define /utcdate UTCTODAY "%Y"
!define /ifndef A 999
!define /redef B 42

!assert ${SUM} = 13 "SUM"
!assert ${DIFF} = 7 "DIFF"
!assert ${PROD} = 30 "PROD"
!assert ${QUOT} = 3 "QUOT"
!assert ${REM} = 1 "REM"
!assert ${BAND} = 15 "BAND"
!assert ${BOR} = 17 "BOR"
!assert ${BXOR} = 240 "BXOR"
!assert ${BNOT} = -1 "BNOT"
!assert ${LNOT} = 1 "LNOT"
!assert ${SHL} = 16 "SHL"
!assert ${SAR} = -4 "SAR"
!assert ${SHR} = 255 "SHR"
!assert "${HEX}" == "0x00FF" "HEX"
!assert ${A} = 10 "ifndef kept A"
!assert ${B} = 42 "redef updated B"

; Nested ${${...}} expansion
!define INNER_KEY "TARGET_VAL"
!define TARGET_VAL "resolved_nested"
!define OUTER "${${INNER_KEY}}"
!assert "${OUTER}" == "resolved_nested" "nested define"

; Case-sensitive vs case-insensitive string compare & complex expressions
!if "Hello" == "hello"
  !define CI_EQ 1
!endif
!if "Hello" S== "hello"
  !error "S== should be case-sensitive"
!else if "Hello" S!= "hello"
  !define CS_NEQ 1
!endif
!if /S "Hello" == "Hello"
  !define SLASH_S_OK 1
!endif
!if (0x10 + 5) * 2 == 42 && (1 << 3) = 8
  !define EXPR_OK 1
!endif
!assert ${CI_EQ} = 1 "ci"
!assert ${CS_NEQ} = 1 "cs"
!assert ${SLASH_S_OK} = 1 "/S"
!assert ${EXPR_OK} = 1 "expr"

; Built-in symbols + Unicode + escape symbols + __COUNTER__
!define C0 ${__COUNTER__}
!define C1 ${__COUNTER__}
!assert ${C0} = 0 "counter 0"
!assert ${C1} = 1 "counter 1"
!define COPY_SYM "${U+00A9}"
!define ESC_SYM "a${\t}b${$}"

!searchreplace REPL "Hello World world" "world" "NSIS"
!assert "${REPL}" S== "Hello World NSIS" "searchreplace case-sensitive"
!searchreplace /ignorecase REPL_CI "Hello World world" "world" "NSIS"
!assert "${REPL_CI}" S== "Hello NSIS NSIS" "searchreplace ignorecase"

!searchparse "ver=3.12-beta" "ver=" VER_MAJ "." VER_MIN "-" VER_TAG
!assert "${VER_MAJ}" == "3" "sp maj"
!assert "${VER_MIN}" == "12" "sp min"
!assert "${VER_TAG}" == "beta" "sp tag"

!verbose push 2
!verbose pop
!pragma warning push
!pragma warning disable all
!warning "silenced warning"
!pragma warning pop
!echo "hello echo"

!ifdef __GLOBAL__ & NSIS_VERSION & NSIS_CHAR_SIZE & NSIS_PTR_SIZE & NSIS_MAX_STRLEN & NSIS_PACKEDVERSION
  !define BUILTINS_OK 1
!endif
!assert ${BUILTINS_OK} = 1 "builtins"

!macro EMIT_MSG TXT
  !ifdef __MACRO__
    DetailPrint "${TXT} (${__SECTION__}:${__LINE__}:${__FILE__})"
  !endif
!macroend

!ifmacrodef EMIT_MSG
  !define HAS_MACRO 1
!endif
!assert ${HAS_MACRO} = 1 "ifmacrodef"

Section "Main"
  !insertmacro EMIT_MSG "Hello ${COPY_SYM} ${ESC_SYM}"
SectionEnd

!macroundef EMIT_MSG
!ifmacrondef EMIT_MSG
  !define MACRO_GONE 1
!endif
!assert ${MACRO_GONE} = 1 "macroundef"

!undef /noerrors NONEXISTENT_SYM
!undef A B
!ifndef A | B
  !define UNDEF_OK 1
!endif
!assert ${UNDEF_OK} = 1 "undef"
"#;

    let res = compile_mem(script);
    assert!(res.warnings.is_empty());
    assert_eq!(res.echo_messages, vec!["hello echo"]);
    assert_eq!(res.ir.install.sections.len(), 1);
    let body = &res.ir.install.sections[0].body;
    assert_eq!(body.len(), 1);
    match &body[0] {
        IrStmt::Instruction(IrInstruction::DetailPrint { text, .. }) => {
            assert!(text.as_str().contains("Hello \u{00A9} a\tb$"));
            assert!(text.as_str().contains("(Main:"));
            assert!(text.as_str().contains(":test.nsi)"));
        }
        other => panic!("expected DetailPrint, got {other:?}"),
    }
}

#[test]
fn preproc_files_memfile_includes_and_noconfig() {
    let dir = tempfile::tempdir().unwrap();
    let nsis_dir = dir.path().join("nsis");
    fs::create_dir_all(nsis_dir.join("Include")).unwrap();
    fs::write(nsis_dir.join("nsisconf.nsh"), "!define FROM_NSISCONF 123\n").unwrap();
    fs::write(nsis_dir.join("Include").join("myhdr.nsh"), "!define FROM_HDR 456\n").unwrap();
    fs::write(dir.path().join("ver.txt"), "VERSION=9.8.7\r\n").unwrap();

    // Test with nsisconf.nsh loaded
    let script_with_conf = r#"
OutFile "conf.exe"
!include "myhdr.nsh"
!include /nonfatal "missing_header.nsh"
!define /file VER_RAW "ver.txt"
!searchparse /file "ver.txt" "VERSION=" V_OUT
!assert ${FROM_NSISCONF} = 123 "nsisconf loaded"
!assert ${FROM_HDR} = 456 "include loaded"
!assert "${V_OUT}" == "9.8.7" "searchparse /file"
!if /fileexists "ver.txt"
  !define FILE_EXISTS_OK 1
!endif
!assert ${FILE_EXISTS_OK} = 1 "fileexists"

; Test !appendmemfile + !include /memfile
!appendmemfile MEM_H
!appendmemfile MEM_H "DetailPrint 'from memfile'$\n"
Section "S"
  !include /memfile MEM_H
SectionEnd
!appendmemfile "" MEM_H

; Test !tempfile + !appendfile + !delfile
!tempfile TMP_F
!appendfile "${TMP_F}" "!define FROM_TEMP 789$\n"
!include "${TMP_F}"
!delfile "${TMP_F}"
!assert ${FROM_TEMP} = 789 "tempfile include"
"#;

    let mut opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let fe = NsiFrontend::with_nsis_dir(&nsis_dir);
    let res = fe
        .compile_str_detailed(script_with_conf, "main.nsi", &opts)
        .unwrap();
    assert_eq!(res.ir.install.sections[0].body.len(), 1);
    assert!(res.warnings.iter().any(|w| w.message.contains("missing_header.nsh")));

    // Test `/NOCONFIG` via FrontendOptions::defines suppresses `nsisconf.nsh`
    opts.defines.insert("/NOCONFIG".into(), "1".into());
    let script_no_conf = r#"
OutFile "noconf.exe"
!ifdef FROM_NSISCONF
  !error "nsisconf.nsh should NOT have been loaded!"
!endif
Section "S"
SectionEnd
"#;
    let res_nc = fe
        .compile_str_detailed(script_no_conf, "noconf.nsi", &opts)
        .unwrap();
    assert_eq!(res_nc.ir.config.out_file, PathBuf::from("noconf.exe"));
}

#[test]
fn compiler_attributes_pages_sections_functions_and_instructions() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.txt"), b"hello world").unwrap();
    fs::create_dir_all(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub").join("nested.dat"), b"nested").unwrap();
    fs::write(dir.path().join("sub").join("skip.tmp"), b"skip").unwrap();
    fs::write(dir.path().join("lic.txt"), b"MIT License").unwrap();

    let script = r#"
Unicode true
Name "Demo & App"
Caption "Demo Installer"
OutFile "demo_setup.exe"
InstallDir "$PROGRAMFILES\DemoApp"
InstallDirRegKey HKLM "Software\DemoApp" "InstallDir"
SetCompressor /SOLID /FINAL lzma
SetCompressorDictSize 16
SetCompressionLevel 9
SetCompress force
SetDatablockOptimize on
CRCCheck force
BrandingText /TRIMLEFT "Demo Brand"
SetFont "Segoe UI" 9
BGGradient 000080 000000 FFFFFF
BGFont "Arial" 36 700 /ITALIC /UNDERLINE
InstallColors 00FF00 000000
LicenseBkColor /gray
LicenseText "Read license" "Accept"
LicenseData "lic.txt"
LicenseForceSelection checkbox "I accept"
ShowInstDetails show
ShowUninstDetails nevershow
AutoCloseWindow true
SilentInstall normal
SilentUnInstall silent
XPStyle on
RequestExecutionLevel admin
ManifestDPIAware true
ManifestLongPathAware true
ManifestSupportedOS Win7 Win10
VIProductVersion "2.4.6.8"
VIFileVersion "2.4.6.9"
VIAddVersionKey "ProductName" "Demo App"
VIAddVersionKey "FileVersion" "2.4.6.9"
InstType "Full"
InstType "Minimal"
!packhdr "exehead.tmp" "upx.exe exehead.tmp"
!finalize 'signtool sign "%1"' = 0
!uninstfinalize 'signtool sign "%1"'

Var MyGlobal

PageEx license
  PageCallbacks LicPre LicShow LicLeave
  Caption "License Step"
PageExEnd
Page components
Page directory
Page instfiles /ENABLECANCEL
UninstPage uninstConfirm
UninstPage instfiles

Function LicPre
  Nop
FunctionEnd
Function LicShow
  Nop
FunctionEnd
Function LicLeave
  Nop
FunctionEnd

Function Helper
  Pop $MyGlobal
  StrLen $0 $MyGlobal
  IntOp $0 $0 + 1
  IntOp $1 $0 ~
  IntFmt $2 "0x%X" $0
  Push $2
  Return
FunctionEnd

SectionGroup /e "Core Group" SEC_GRP
  Section "!Main Files" SEC_MAIN
    SectionIn 1 2 RO
    AddSize 128
    SetOutPath "$INSTDIR"
    File "app.txt"
    File /r /x "*.tmp" "sub"
    File /oname=renamed.txt "app.txt"
    File /nonfatal /oname=missing.txt "does_not_exist.bin"
    ReserveFile "app.txt"
    WriteRegStr HKLM "Software\DemoApp" "Version" "2.4"
    WriteRegExpandStr HKLM "Software\DemoApp" "Path" "%SystemRoot%"
    WriteRegDWORD HKLM "Software\DemoApp" "Flags" 0x10
    WriteRegBin HKLM "Software\DemoApp" "Blob" DEADBEEF
    WriteRegMultiStr /REGEDIT5 HKLM "Software\DemoApp" "Multi" 410000000000
    WriteRegNone HKLM "Software\DemoApp" "Empty"
    ReadRegStr $0 HKLM "Software\DemoApp" "Version"
    ReadRegDWORD $1 HKLM "Software\DemoApp" "Flags"
    EnumRegKey $2 HKLM "Software\DemoApp" 0
    EnumRegValue $3 HKLM "Software\DemoApp" 0
    WriteINIStr "$INSTDIR\cfg.ini" "Main" "Key" "Val"
    ReadINIStr $4 "$INSTDIR\cfg.ini" "Main" "Key"
    DeleteINIStr "$INSTDIR\cfg.ini" "Main" "Key"
    DeleteINISec "$INSTDIR\cfg.ini" "Main"
    FlushINI "$INSTDIR\cfg.ini"
    CreateShortcut "$DESKTOP\Demo.lnk" "$INSTDIR\app.txt" "" "" 0 SW_SHOWNORMAL ALT|CONTROL|D "Demo"
    CopyFiles /SILENT "$INSTDIR\app.txt" "$TEMP\app.txt" 10
    SetFileAttributes "$INSTDIR\app.txt" READONLY|ARCHIVE
    GetFullPathName /SHORT $5 "$INSTDIR"
    GetWinVer $6 MAJOR
    GetKnownFolderPath $7 "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"
    CreateFont $8 "Consolas" 10 700 /ITALIC
    GetDlgItem $9 $HWNDPARENT 1
    SetCtlColors $9 FFFFFF transparent
    SendMessage $9 0x0030 $8 1 /TIMEOUT=500
    SectionGetFlags ${SEC_MAIN} $R0
    SectionSetFlags ${SEC_MAIN} $R0
    Push "test"
    Call Helper
    Pop $R1
    Call :.SharedGlobal
    WriteUninstaller "$INSTDIR\uninstall.exe"
    ; Relative jump over multi-entry BringToFront!
    StrCmp $R1 "" 0 +2
      BringToFront
    Goto done
  .SharedGlobal:
    DetailPrint "Shared!"
    Return
  done:
    MessageBox MB_YESNO|MB_ICONQUESTION "Continue?" /SD IDYES IDNO skip_end
  skip_end:
  SectionEnd
SectionGroupEnd

Section "Uninstall"
  Delete /REBOOTOK "$INSTDIR\app.txt"
  RMDir /r "$INSTDIR"
  DeleteRegKey /ifempty HKLM "Software\DemoApp"
SectionEnd
"#;

    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let fe = NsiFrontend::new().no_config(true);
    assert_eq!(fe.kind(), FrontendKind::Nsi);

    let res = fe
        .compile_str_detailed(script, "full.nsi", &opts)
        .expect("full script must compile and pass ir.validate()");
    let ir = &res.ir;

    assert_eq!(ir.config.name, "Demo & App");
    assert_eq!(ir.config.out_file, PathBuf::from("demo_setup.exe"));
    assert!(ir.config.unicode);
    assert_eq!(ir.config.target_arch, TargetArch::X86);
    assert_eq!(ir.config.compression, CompressionMethod::Lzma);
    assert!(ir.config.solid);
    assert_eq!(ir.config.dict_size_mb, 16);
    assert_eq!(ir.config.compress_mode, CompressMode::Force);
    assert_eq!(ir.config.crc_check, CrcCheckMode::Force);
    assert_eq!(ir.config.branding_text_trim, BrandingTrimMode::Left);
    assert!(ir.config.xp_style);
    assert!(ir.config.auto_close);
    assert_eq!(ir.config.show_inst_details, ShowDetailsMode::Show);
    assert_eq!(ir.config.show_uninst_details, ShowDetailsMode::NeverShow);
    assert_eq!(ir.config.silent_install, SilentInstallMode::Normal);
    assert_eq!(ir.config.silent_uninstall, SilentUninstallMode::Silent);
    assert_eq!(ir.config.license_bg, Some(LicenseBgColor::gray()));
    assert!(matches!(
        ir.config.install_colors,
        Some(InstallColorsSpec::Custom { .. })
    ));
    assert!(matches!(
        ir.config.license_force_selection,
        Some(LicenseForceSelection::Checkbox { .. })
    ));
    assert!(matches!(
        ir.resources.license_data,
        Some(LicenseData::File(_))
    ));
    assert_eq!(ir.resources.manifest.execution_level, ExecutionLevel::Admin);
    assert_eq!(ir.resources.manifest.dpi_aware, DpiAware::True);
    assert_eq!(ir.resources.manifest.long_path_aware, LongPathAware::True);
    assert!(ir.resources.version_info.is_some());
    assert_eq!(ir.install.inst_types, vec!["Full", "Minimal"]);
    assert!(ir.variables.contains("MyGlobal"));

    // Pages: license + components + directory + instfiles + auto-appended completed = 5
    assert_eq!(ir.install.pages.len(), 5);
    assert_eq!(ir.install.pages[0].kind, PageKind::License);
    assert_eq!(ir.install.pages[3].kind, PageKind::InstFiles);
    assert_eq!(ir.install.pages[4].kind, PageKind::Completed);
    assert!(ir.config.enable_last_page_cancel);

    // Uninstall pages: uninstConfirm + instfiles + completed = 3
    let uninst = ir.uninstall.as_ref().expect("uninstaller must exist");
    assert_eq!(uninst.pages.len(), 3);
    assert_eq!(uninst.sections.len(), 1);

    // Sections: SectionGroup + Main + SectionGroupEnd = 3
    assert_eq!(ir.install.sections.len(), 3);
    assert!(ir.install.sections[0].is_group_start());
    assert!(ir.install.sections[1].is_bold());
    assert_eq!(ir.install.sections[1].extra_size_kb, 128); // C8: CopyFiles size_kb is not double-counted
    assert!(ir.install.sections[2].is_group_end());

    // Relative jumps were resolved to synthetic labels (no JumpTarget::Relative left)
    let main_body = &ir.install.sections[1].body;
    assert!(main_body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::Call {
            target: CallTarget::Label(l)
        }) if l == ".SharedGlobal"
    )));
    assert!(main_body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::SectionSet {
            section: SectionRef::Index(1),
            mode: SectionSetMode::GetFlags(VarRef::Builtin(BuiltinVar::R0))
        })
    )));
    assert!(main_body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::WriteReg {
            root: RegRoot::Hklm,
            value: RegWriteValue::Binary(_),
            ..
        })
    )));
    assert!(main_body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::MessageBox {
            flags,
            silent_default: Some(MessageBoxReturn::IdYes),
            ..
        }) if *flags == (MessageBoxFlags::MB_YESNO | MessageBoxFlags::MB_ICONQUESTION)
    )));
    // Check Helper function has IntOp::Add and BitNot and PushPop
    let helper = ir.install.get_function("Helper").unwrap();
    assert!(helper.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::IntOp { op: IntOpKind::Add, .. })
    )));
    assert!(helper.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::IntOp { op: IntOpKind::BitNot, .. })
    )));
    assert!(helper.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Pop(VarRef::User(n)))) if n == "MyGlobal"
    )));

    // Post-build directives recorded
    assert!(res.pack_hdr.is_some());
    assert_eq!(res.finalize_cmds.len(), 1);
    assert_eq!(res.uninst_finalize_cmds.len(), 1);

    // Ensure no relative jumps remain unresolved
    for stmt in main_body {
        if let IrStmt::Instruction(IrInstruction::StrCmp { if_not_equal, .. }) = stmt {
            assert!(!matches!(if_not_equal, JumpTarget::Relative(_)));
        }
    }
}

#[test]
fn page_ex_dirvar_and_dirverify_and_error_spans() {
    let script = r#"
OutFile "dirpage.exe"
Var CustomDir
PageEx directory
  DirVar $CustomDir
  DirVerify leave
  DirText "Choose folder"
PageExEnd
Section "S"
SectionEnd
"#;
    let res = compile_mem(script);
    assert_eq!(res.ir.install.pages.len(), 1);
    assert_eq!(
        res.ir.install.pages[0].dir_verify_var,
        Some(VarRef::user("CustomDir"))
    );
    assert_eq!(
        res.ir.install.pages[0].dir_verify_mode,
        Some(DirVerifyMode::Leave)
    );

    // Verify rich file:line diagnostic span on errors
    let bad_script = "OutFile \"x.exe\"\nSection \"S\"\n  UnknownInstruction 1 2 3\nSectionEnd\n";
    let fe = NsiFrontend::new().no_config(true);
    let err = fe
        .compile_str_detailed(bad_script, "broken.nsi", &FrontendOptions::default())
        .unwrap_err();
    match err {
        NsiError::InvalidCommand { span, command } => {
            assert_eq!(span.file, "broken.nsi");
            assert_eq!(span.line, 3);
            assert_eq!(command, "UnknownInstruction");
        }
        other => panic!("expected InvalidCommand with file:line span, got {other:?}"),
    }

    // Verify unclosed !if reports UnclosedBlock
    let unclosed = "OutFile \"x.exe\"\n!if 1\nSection \"S\"\nSectionEnd\n";
    let err2 = fe
        .compile_str_detailed(unclosed, "unclosed.nsi", &FrontendOptions::default())
        .unwrap_err();
    assert!(matches!(err2, NsiError::UnclosedBlock { .. }));

    // Verify PreprocState standalone has zero global mutable state (independent counters)
    let mut pp1 = PreprocState::new(PathBuf::from("."), None, TargetArch::X86, true);
    let mut pp2 = PreprocState::new(PathBuf::from("."), None, TargetArch::X86, true);
    assert_eq!(pp1.expand_line("${__COUNTER__}"), "0");
    assert_eq!(pp1.expand_line("${__COUNTER__}"), "1");
    assert_eq!(pp2.expand_line("${__COUNTER__}"), "0");
}

#[test]
fn target_x64_ansi_cd_system_reljumps_and_advanced_instructions() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("subdir");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("lic_en.txt"), b"English License Text").unwrap();
    fs::write(sub.join("res.bin"), b"RAWDATA").unwrap();

    let orig_cwd = std::env::current_dir().unwrap();

    let script = r#"
Target amd64-unicode
!assert ${NSIS_PTR_SIZE} = 8 "x64 ptr size"
!assert ${NSIS_CHAR_SIZE} = 2 "unicode char size"
!ifdef NSIS_AMD64 & NSIS_UNICODE
  !define X64_OK 1
!endif
!assert ${X64_OK} = 1 "x64 predefines"

!cd "subdir"
!if /fileexists "lic_en.txt"
  !define CD_OK 1
!endif
!assert ${CD_OK} = 1 "!cd virtual cwd"

!system "exit 0" SYS_EXIT
!assert ${SYS_EXIT} = 0 "!system exit code"

OutFile "x64_test.exe"
Name "X64 App"
LicenseLangString myLic 1033 "lic_en.txt"
LicenseData $(myLic)

AddBrandingImage top 48u 2u
PEAddResource /OVERWRITE "res.bin" RCDATA 500 1033
PERemoveResource /NOERRORS RCDATA 501 ALL
PEDllCharacteristics 0x0100 0x0040
PESubsysVer 6.0
ManifestDPIAwareness "PerMonitorV2,System"
ManifestMaxVersionTested "10.0.19041.0"
ManifestDisableWindowFiltering true
ManifestGdiScaling true
ManifestAppendCustomString "/assembly" "<!-- custom -->"

Function TargetFn
  Return
FunctionEnd

Section "X64Code"
  Int64Cmp 100 200 eq_lbl lt_lbl gt_lbl
eq_lbl:
  Int64Fmt $0 "0x%I64X" 0x12345678
lt_lbl:
gt_lbl:
  Exch
  Exch 2
  Exch $0
  GetFunctionAddress $1 TargetFn
  GetLabelAddress $2 eq_lbl
  GetCurrentAddress $3
  SetCtlColors $HWNDPARENT /BRANDING
  SetCtlColors $HWNDPARENT /RESET
  SetCtlColors $HWNDPARENT SYSCLR:WINDOWTEXT SYSCLR:WINDOW
  SetBrandingImage /RESIZETOFIT "banner.bmp"
  LoadAndSetImage /STRINGID /RESIZETOFITWIDTH $HWNDPARENT 0 0x0010 "pic.bmp" $4
  ; Backward relative jump (-1) and forward relative jump (+2 over Reboot, and +1 to end)
  Nop
  StrCmp $0 "loop" -1 +2
  Reboot
  Goto +1
SectionEnd
"#;

    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let fe = NsiFrontend::new().no_config(true);
    let res = fe
        .compile_str_detailed(script, "x64.nsi", &opts)
        .expect("x64 script must compile and validate");

    // Verify `!cd` did NOT mutate process-global working directory!
    assert_eq!(std::env::current_dir().unwrap(), orig_cwd);

    let ir = &res.ir;
    assert_eq!(ir.config.target_arch, TargetArch::X64);
    assert!(ir.config.unicode);
    assert_eq!(ir.config.pe_subsys_version, Some((6, 0)));
    assert_eq!(ir.config.pe_dll_characteristics_add, 0x0100);
    assert_eq!(ir.config.pe_dll_characteristics_remove, 0x0040);
    assert_eq!(ir.resources.resource_patches.len(), 2);
    assert_eq!(ir.resources.branding_images.len(), 1);
    assert_eq!(
        ir.resources.license_data,
        Some(LicenseData::LangString("myLic".into()))
    );
    assert_eq!(
        ir.resources.manifest.dpi_awareness.as_deref(),
        Some("PerMonitorV2,System")
    );
    assert!(ir.resources.manifest.gdi_scaling);
    assert!(ir.resources.manifest.disable_window_filtering);

    // ANSI mode must reject `FileWriteUTF16LE`
    let ansi_bad = r#"
Unicode false
!assert ${NSIS_CHAR_SIZE} = 1 "ansi char size"
OutFile "ansi.exe"
Section "S"
  FileWriteUTF16LE $0 "nope"
SectionEnd
"#;
    assert!(fe
        .compile_str_detailed(ansi_bad, "ansi_bad.nsi", &FrontendOptions::default())
        .is_err());
}

/// Build a minimal valid PE32+ (64-bit) DLL exporting a single named function (`func_name`).
fn make_minimal_pe64_dll(func_name: &str) -> Vec<u8> {
    let mut buf = vec![0u8; 0x600];
    // DOS header
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80

    // PE signature + COFF header at 0x80
    let pe = 0x80usize;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    buf[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
    buf[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes()); // DLL | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // PE32+ Optional Header at coff + 20 = 0x98
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+ magic
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Export DataDirectory (index 0) at opt + 112: RVA = 0x1000, Size = 0x100
    buf[opt + 112..opt + 116].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 116..opt + 120].copy_from_slice(&0x100u32.to_le_bytes());

    // Section header `.edata` at opt + 0xF0 = 0x188
    let sec = opt + 0xF0;
    buf[sec..sec + 6].copy_from_slice(b".edata");
    buf[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData

    // Export Directory at file offset 0x200 (RVA 0x1000)
    let ed = 0x200usize;
    buf[ed + 12..ed + 16].copy_from_slice(&0x1080u32.to_le_bytes()); // Name RVA
    buf[ed + 16..ed + 20].copy_from_slice(&1u32.to_le_bytes()); // Base = 1
    buf[ed + 20..ed + 24].copy_from_slice(&1u32.to_le_bytes()); // NumberOfFunctions = 1
    buf[ed + 24..ed + 28].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames = 1
    buf[ed + 28..ed + 32].copy_from_slice(&0x1040u32.to_le_bytes()); // AddressOfFunctions RVA
    buf[ed + 32..ed + 36].copy_from_slice(&0x1050u32.to_le_bytes()); // AddressOfNames RVA
    buf[ed + 36..ed + 40].copy_from_slice(&0x1060u32.to_le_bytes()); // AddressOfNameOrdinals RVA

    buf[ed + 0x40..ed + 0x44].copy_from_slice(&0x1000u32.to_le_bytes()); // func RVA
    buf[ed + 0x50..ed + 0x54].copy_from_slice(&0x1090u32.to_le_bytes()); // name[0] RVA
    buf[ed + 0x60..ed + 0x62].copy_from_slice(&0u16.to_le_bytes()); // ordinal[0] = 0
    buf[ed + 0x80..ed + 0x8B].copy_from_slice(b"System.dll\0");
    let fn_bytes = func_name.as_bytes();
    buf[ed + 0x90..ed + 0x90 + fn_bytes.len()].copy_from_slice(fn_bytes);
    buf[ed + 0x90 + fn_bytes.len()] = 0;

    buf
}

#[test]
fn c1_c2_c3_c6_c7_c8_c9_c10_parity_fixes() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), b"a").unwrap();
    fs::write(dir.path().join("b.txt"), b"b").unwrap();
    fs::write(dir.path().join("c.txt"), b"c").unwrap();
    fs::write(dir.path().join("d.txt"), b"d").unwrap();
    fs::write(dir.path().join("e.txt"), b"e").unwrap();

    let script = r#"
OutFile "parity_c.exe"
LicenseText "Global License Body" "NextBtn"

PageEx components
  ComponentText "Header" "Sub1" "Sub2"
PageExEnd

PageEx instfiles
  DetailsButtonText "Show Details Now"
  CompletedText "All Done!"
PageExEnd

SectionGroup "-HiddenGroup"
  Section "-HiddenSec"
    SectionIn 2
    ; C1: BringToFront and Reboot each emit a single IrInstruction
    BringToFront
    Reboot

    ; C3: SetOverwrite lastused swaps current and last
    File "a.txt"
    SetOverwrite ifnewer
    File "b.txt"
    SetOverwrite off
    File "c.txt"
    SetOverwrite lastused
    File "d.txt"
    SetOverwrite lastused
    File "e.txt"

    ; C6: Call :+2 and Call :-1
    Call :+2
    Goto after_rel
    Nop
    Return
  after_rel:
    Call :-2

    ; C8: CopyFiles keeps size_kb on instruction without mutating section.extra_size_kb
    CopyFiles /SILENT "$INSTDIR\a.txt" "$TEMP\a.txt" 42

    ; C9: Bitwise integer expressions in SectionSetFlags & SectionSetInstTypes
    SectionSetFlags 0 1|16
    SectionSetInstTypes 0 0x0F&~0x03

    ; C10: ExecShell /ALLOWERRORUI sets allow_error_ui=true, NOT 0x0100 in see_mask_flags
    ExecShell /ALLOWERRORUI /NOCONSOLE "open" "https://example.com"
  SectionEnd
SectionGroupEnd
"#;

    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let res = NsiFrontend::new()
        .no_config(true)
        .compile_str_detailed(script, "parity_c.nsi", &opts)
        .unwrap();
    let ir = &res.ir;

    // C2: PageEx instfiles DetailsButtonText -> parms[1], CompletedText -> parms[2]
    let inst_page = ir
        .install
        .pages
        .iter()
        .find(|p| p.kind == PageKind::InstFiles)
        .unwrap();
    assert_eq!(inst_page.parms[0], None);
    assert_eq!(inst_page.parms[1].as_deref(), Some("Show Details Now"));
    assert_eq!(inst_page.parms[2].as_deref(), Some("All Done!"));

    // H3: PageEx components ComponentText sets parms[3]=t1, parms[4]=t2
    let comp_page = ir
        .install
        .pages
        .iter()
        .find(|p| p.kind == PageKind::Components)
        .unwrap();
    assert_eq!(comp_page.parms[0].as_deref(), Some("Header"));
    assert_eq!(comp_page.parms[1].as_deref(), Some("Sub1"));
    assert_eq!(comp_page.parms[2].as_deref(), Some("Sub2"));
    assert_eq!(comp_page.parms[3].as_deref(), Some("Sub1"));
    assert_eq!(comp_page.parms[4].as_deref(), Some("Sub2"));

    // H4: Global LicenseText populates LicenseTextFsCb & LicenseTextFsRb
    assert_eq!(
        ir.languages.inner_string(NlfStringId::LicenseTextFsCb),
        Some("Global License Body")
    );
    assert_eq!(
        ir.languages.inner_string(NlfStringId::LicenseTextFsRb),
        Some("Global License Body")
    );

    // C7: Hidden SectionGroup + SectionGroupEnd
    let grp = &ir.install.sections[0];
    assert!(grp.is_group_start());
    assert_eq!(grp.name, "");
    assert_eq!(grp.inst_types_mask, u32::MAX);
    let grp_end = &ir.install.sections[2];
    assert!(grp_end.is_group_end());
    assert_eq!(grp_end.inst_types_mask, u32::MAX);

    // H5: SectionIn 2 on hidden section reset u32::MAX -> 0 before ORing bit 1
    let sec = &ir.install.sections[1];
    assert_eq!(sec.inst_types_mask, 0b10);
    // C8: CopyFiles did NOT mutate extra_size_kb
    assert_eq!(sec.extra_size_kb, 0);

    // C1: Single BringToFront, single Reboot, no extra ShowWindow or Quit
    let btf_count = sec
        .body
        .iter()
        .filter(|s| matches!(s, IrStmt::Instruction(IrInstruction::BringToFront)))
        .count();
    let sw_count = sec
        .body
        .iter()
        .filter(|s| matches!(s, IrStmt::Instruction(IrInstruction::ShowWindow { .. })))
        .count();
    let reboot_count = sec
        .body
        .iter()
        .filter(|s| matches!(s, IrStmt::Instruction(IrInstruction::Reboot)))
        .count();
    let quit_count = sec
        .body
        .iter()
        .filter(|s| matches!(s, IrStmt::Instruction(IrInstruction::Quit)))
        .count();
    assert_eq!(btf_count, 1);
    assert_eq!(sw_count, 0);
    assert_eq!(reboot_count, 1);
    assert_eq!(quit_count, 0);

    // C3: Overwrite modes across the 5 extracted files
    let overwrites: Vec<OverwriteMode> = sec
        .body
        .iter()
        .filter_map(|s| match s {
            IrStmt::Instruction(IrInstruction::ExtractFile { overwrite, .. }) => Some(*overwrite),
            _ => None,
        })
        .collect();
    assert_eq!(
        overwrites,
        vec![
            OverwriteMode::On,
            OverwriteMode::IfNewer,
            OverwriteMode::Off,
            OverwriteMode::IfNewer,
            OverwriteMode::Off,
        ]
    );

    // C6: All CallTarget::Relative resolved into CallTarget::Label
    assert!(!sec.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::Call {
            target: CallTarget::Relative(_)
        })
    )));
    let label_calls = sec
        .body
        .iter()
        .filter(|s| matches!(s, IrStmt::Instruction(IrInstruction::Call { target: CallTarget::Label(_) })))
        .count();
    assert_eq!(label_calls, 2);

    // C8: CopyFiles::size_kb preserved
    assert!(sec.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::CopyFiles {
            size_kb: Some(42),
            ..
        })
    )));

    // C9: SectionSetFlags / SectionSetInstTypes evaluated bitwise expressions
    assert!(sec.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::SectionSet {
            mode: SectionSetMode::SetFlags(expr),
            ..
        }) if expr.as_str() == "17"
    )));
    assert!(sec.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::SectionSet {
            mode: SectionSetMode::SetInstTypes(expr),
            ..
        }) if expr.as_str() == "12"
    )));

    // C10: ExecShell /ALLOWERRORUI
    assert!(sec.body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::ShellExec {
            allow_error_ui: true,
            see_mask_flags: 0x0000_8000,
            ..
        })
    )));
}

#[test]
fn c4_file_recursive_top_dir_empty_dir_dollar_escape_and_switches() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("pkg");
    fs::create_dir_all(pkg.join("empty_sub")).unwrap();
    fs::create_dir_all(pkg.join("skip_dir")).unwrap();
    fs::create_dir_all(pkg.join("sub")).unwrap();
    fs::write(pkg.join("price$1.txt"), b"dollars").unwrap();
    fs::write(pkg.join("skip_dir").join("secret.txt"), b"skip").unwrap();
    fs::write(pkg.join("sub").join("keep.txt"), b"keep").unwrap();
    fs::write(pkg.join("sub").join("drop.log"), b"log").unwrap();
    fs::write(pkg.join("sub").join("rel_drop.txt"), b"rel").unwrap();

    // 1. Bare `File /r "pkg"` keeps top folder name `pkg`, emits CreateDir for empty dir,
    // escapes `$` -> `$$`, prunes excluded dirs and relative paths, and reads real host attrs on `/a`.
    let script = r#"
OutFile "file_r.exe"
Section "Files"
  SetOutPath "$INSTDIR"
  File /a /r /x "skip_dir" /x "*.log" /x "pkg\sub\rel_drop.txt" "pkg"
SectionEnd
"#;
    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let fe = NsiFrontend::new().no_config(true);
    let res = fe.compile_str_detailed(script, "file_r.nsi", &opts).unwrap();
    let body = &res.ir.install.sections[0].body;

    let dirs: Vec<&str> = body
        .iter()
        .filter_map(|s| match s {
            IrStmt::Instruction(IrInstruction::CreateDir { path, .. }) => Some(path.as_str()),
            _ => None,
        })
        .collect();
    assert!(dirs.contains(&"$_OUTDIR\\pkg"));
    assert!(dirs.contains(&"$_OUTDIR\\pkg\\empty_sub"));
    assert!(dirs.contains(&"$_OUTDIR\\pkg\\sub"));
    assert!(!dirs.iter().any(|d| d.contains("skip_dir")));

    let files: Vec<(&str, bool)> = body
        .iter()
        .filter_map(|s| match s {
            IrStmt::Instruction(IrInstruction::ExtractFile {
                output_name,
                add_size,
                ..
            }) => Some((output_name.as_str(), *add_size)),
            _ => None,
        })
        .collect();
    assert!(files.contains(&("price$$1.txt", true)));
    assert!(files.contains(&("keep.txt", true)));
    assert!(!files.iter().any(|(n, _)| n.contains("drop") || n.contains("secret")));

    // `/a` emitted `SetFileAttributes "."` for created directories and file attributes for files.
    assert!(body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::SetFileAttributes { path, .. }) if path.as_str() == "."
    )));
    assert!(body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::SetFileAttributes { path, .. }) if path.as_str() == "price$$1.txt"
    )));

    // 2. Wildcard `File /r "pkg\*"` omits top folder `"pkg"`.
    let script_star = r#"
OutFile "file_r_star.exe"
Section "Files"
  SetOutPath "$INSTDIR"
  File /r /x "skip_dir" "pkg\*"
SectionEnd
"#;
    let res2 = fe
        .compile_str_detailed(script_star, "file_r_star.nsi", &opts)
        .unwrap();
    let dirs2: Vec<&str> = res2.ir.install.sections[0]
        .body
        .iter()
        .filter_map(|s| match s {
            IrStmt::Instruction(IrInstruction::CreateDir { path, .. }) => Some(path.as_str()),
            _ => None,
        })
        .collect();
    assert!(!dirs2.contains(&"$_OUTDIR\\pkg"));
    assert!(dirs2.contains(&"$_OUTDIR\\empty_sub"));
    assert!(dirs2.contains(&"$_OUTDIR\\sub"));

    // 3. Reject unknown switch and `/x` after `/oname=`
    assert!(fe
        .compile_str_detailed(
            "OutFile x.exe\nSection S\nFile /bogus \"pkg\\price$1.txt\"\nSectionEnd\n",
            "bad1.nsi",
            &opts
        )
        .is_err());
    assert!(fe
        .compile_str_detailed(
            "OutFile x.exe\nSection S\nFile /oname=out.txt /x \"*.log\" \"pkg\\price$1.txt\"\nSectionEnd\n",
            "bad2.nsi",
            &opts
        )
        .is_err());
}

#[test]
fn c5_intptrop_x64_and_h7_plugin_add_size_false_and_target_arch_override() {
    let dir = tempfile::tempdir().unwrap();
    let plug_x64 = dir.path().join("Plugins").join("amd64-unicode");
    fs::create_dir_all(&plug_x64).unwrap();
    fs::write(plug_x64.join("System.dll"), make_minimal_pe64_dll("Int64Op")).unwrap();

    // Test CLI hook #1 (`target_arch_override`) + C5 (`IntPtrOp` on 64-bit) + H7 (`add_size: false`)
    let script = r#"
!assert ${NSIS_PTR_SIZE} = 8 "target_arch_override sets NSIS_PTR_SIZE=8 before script"
!assert "${NSIS_CPU}" == "amd64" "target_arch_override sets NSIS_CPU=amd64"
!ifdef NSIS_AMD64 & NSIS_UNICODE
  !define OVERRIDE_OK 1
!endif
!assert ${OVERRIDE_OK} = 1 "target_arch_override sets NSIS_AMD64 and NSIS_UNICODE"

OutFile "x64_intptr.exe"
Section "Main"
  IntPtrOp $0 $1 + 16
  IntPtrOp $2 $0 ~
  IntPtrOp $3 $2 !
SectionEnd
"#;

    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        target_arch_override: Some(TargetArch::X64),
        ..Default::default()
    };
    let fe = NsiFrontend::with_nsis_dir(dir.path()).no_config(true);
    let res = fe
        .compile_str_detailed(script, "x64_intptr.nsi", &opts)
        .unwrap();

    assert_eq!(res.ir.config.target_arch, TargetArch::X64);
    assert!(res.ir.config.unicode);
    let body = &res.ir.install.sections[0].body;

    // C5: Should have emitted 3 `System::Int64Op` calls + 3 `Pop`s, and NO `IrInstruction::IntOp`.
    assert!(!body
        .iter()
        .any(|s| matches!(s, IrStmt::Instruction(IrInstruction::IntOp { .. }))));
    let dll_calls = body
        .iter()
        .filter(|s| matches!(
            s,
            IrStmt::Instruction(IrInstruction::RegisterDll { function, .. })
                if function.as_str() == "Int64Op"
        ))
        .count();
    assert_eq!(dll_calls, 3);
    // C5 `~` expands to `^ 0xFFFFFFFFFFFFFFFF`
    assert!(body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Push(expr)))
            if expr.as_str() == "0xFFFFFFFFFFFFFFFF"
    )));
    assert!(body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::PushPop(PushPopOp::Pop(VarRef::Builtin(BuiltinVar::V0))))
    )));
    // H7: Plugin DLL `ExtractFile` must have `add_size == false`
    assert!(body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::ExtractFile {
            add_size: false,
            ..
        })
    )));
}

#[test]
fn h1_to_h18_and_m_parity_edge_cases() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("res.bin"), b"DATA").unwrap();

    // H8: `!appendfile` inspects existing UTF-8 BOM and UTF-16LE BOM before falling back to ACP
    let bom_utf16 = dir.path().join("bom16.txt");
    fs::write(&bom_utf16, [0xFF, 0xFE, b'A', 0x00]).unwrap();

    // H15: Synthetic SLTG typelib file encoding version 7.13
    let mut sltg = vec![0u8; 96];
    sltg[0..4].copy_from_slice(b"SLTG");
    sltg[4..6].copy_from_slice(&1u16.to_le_bytes()); // stream count = 1
    sltg[6..8].copy_from_slice(&0u16.to_le_bytes()); // compobj footer
    sltg[8..10].copy_from_slice(&0u16.to_le_bytes()); // compobj header
    sltg[10..12].copy_from_slice(&0u16.to_le_bytes()); // first = 0
    sltg[12..16].copy_from_slice(&0x0002_04FFu32.to_le_bytes());
    sltg[16..20].copy_from_slice(&0u32.to_le_bytes());
    sltg[20..24].copy_from_slice(&0x0000_00C0u32.to_le_bytes());
    sltg[24..28].copy_from_slice(&0x4600_0000u32.to_le_bytes());
    // Stream descriptor 0 @ 28..36 (size=50, unk=0, next=0xFFFF)
    sltg[28..32].copy_from_slice(&50u32.to_le_bytes());
    sltg[34..36].copy_from_slice(&0xFFFFu16.to_le_bytes());
    // LIBATTR block @ 36: sig=0x51CC, unk[2]=0, 3 empty counted strings (0xFFFF each -> 6 bytes) => footer @ 36+12=48
    sltg[36..38].copy_from_slice(&0x51CCu16.to_le_bytes());
    sltg[42..44].copy_from_slice(&0xFFFFu16.to_le_bytes());
    sltg[44..46].copy_from_slice(&0xFFFFu16.to_le_bytes());
    sltg[46..48].copy_from_slice(&0xFFFFu16.to_le_bytes());
    // Footer @ 48..82: ver_maj @ 48+14=62, ver_min @ 48+16=64
    sltg[62..64].copy_from_slice(&7u16.to_le_bytes());
    sltg[64..66].copy_from_slice(&13u16.to_le_bytes());
    fs::write(dir.path().join("legacy.tlb"), &sltg).unwrap();

    let script = r#"
OutFile "h_parity.exe"
SetCompressor /FINAL lzma
SetCompressor zlib ; H13: ignored with warning

AddBrandingImage top 48u 2u
PEAddResource "res.bin" RCDATA 100 1033
PEAddResource /REPLACE "res.bin" RCDATA 101 1033
PEAddResource /OVERWRITE "res.bin" RCDATA 102 ANY
PEDllCharacteristics 0x0140 0x0000
PEDllCharacteristics 0x0000 0x0040 ; M: last-write-wins clears 0x0040 from add
ManifestMaxVersionTested "10.0.19041.0"
ManifestMaxVersionTested none ; M: clears to None
BrandingText "/literal-slash-text"

; H8: append without /CHARSET= preserves UTF-16LE BOM
!appendfile /RAWNL "bom16.txt" "B"

; H9: empty capture slot "" and /noerrors tail capture
!searchparse "a=1;b=2" "a=" "" ";" TAIL_B
!assert "${TAIL_B}" == "b=2" "H9 empty slot"
!searchparse /noerrors "prefix:rest_val" "prefix:" TAIL_REM "MISSING_DELIM"
!assert "${TAIL_REM}" == "rest_val" "H9 /noerrors tail"

; H10: quoted strings with parens/!/~ are not split in !if
!if "(hello)" == "(hello)" && "!bang" == "!bang" && "~tilde" == "~tilde"
  !define QUOTED_EXPR_OK 1
!endif
!assert ${QUOTED_EXPR_OK} = 1 "H10 quoted expr"
!if (~0 >>> 60) = 15
  !define SHIFT64_OK 1
!endif
!assert ${SHIFT64_OK} = 1 "H10 64-bit shift and bitnot"

; H15: SLTG typelib version
!gettlbversion "legacy.tlb" TLB_V
!assert ${TLB_V1} = 7 "SLTG major"
!assert ${TLB_V2} = 13 "SLTG minor"

; M3: Windows %# date modifier + intfmt I64 / %#o / %c
!define /date DAY_NO_PAD "%#d"
!define /intfmt OCT_ALT "%#o" 8
!define /intfmt I64_HEX "%I64X" 255
!assert "${OCT_ALT}" == "010" "M3 %#o"
!assert "${I64_HEX}" == "FF" "M3 I64"

; M4: brace matching counts `${` only + invalid ${U+D800} unexpanded
!define "A{B" "brace_val"
!assert "${A{B}" == "brace_val" "M4 brace matching"
!define BAD_U "${U+D800}"
!assert "${BAD_U}" == "${U+D800}" "M4 invalid surrogate unexpanded"

; M2: /memfile sets __FILE__="<memory>"
!appendmemfile MF
!appendmemfile MF '!define MEM_FILE_NAME "${$}{__FILE__}"$\n'
!include /memfile MF
!appendmemfile "" MF
!assert "${MEM_FILE_NAME}" == "<memory>" "M2 memfile __FILE__"

; H17: two atomic tempfiles are distinct
!tempfile TF1
!tempfile TF2
!assert "${TF1}" != "${TF2}" "H17 distinct tempfiles"

; H1: __PAGEEX__, __SECTION__, __FUNCTION__ strip prefixes
PageEx un.instfiles
  !assert "${__PAGEEX__}" == "instfiles" "H1 __PAGEEX__"
PageExEnd

Section "-!MySec"
  !assert "${__SECTION__}" == "MySec" "H1 __SECTION__"
  ; H2: SetOutPath "-" -> "$INSTDIR", CreateDirectory strips trailing slash
  SetOutPath "-"
  CreateDirectory "$INSTDIR\foo\\\"
  WriteUninstaller "$INSTDIR\uninst.exe"
SectionEnd

Section "un.Cleanup"
  !assert "${__SECTION__}" == "Cleanup" "H1 un.__SECTION__"
SectionEnd

Function un.MyHelper
  !assert "${__FUNCTION__}" == "MyHelper" "H1 un.__FUNCTION__"
FunctionEnd
"#;

    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let fe = NsiFrontend::new().no_config(true);
    let res = fe
        .compile_str_detailed(script, "h_parity.nsi", &opts)
        .unwrap();

    // H13: SetCompressor /FINAL kept lzma and emitted warning
    assert_eq!(res.ir.config.compression, CompressionMethod::Lzma);
    assert!(res.warnings.iter().any(|w| w.message.contains("/FINAL")));

    // H12: LayoutUnit::DialogUnits
    assert_eq!(res.ir.resources.branding_images[0].unit, LayoutUnit::DialogUnits);

    // H18: 3-state AddResourceMode
    assert!(matches!(
        res.ir.resources.resource_patches[0],
        ResourcePatch::Add { mode: AddResourceMode::FailIfExists, .. }
    ));
    assert!(matches!(
        res.ir.resources.resource_patches[1],
        ResourcePatch::Add { mode: AddResourceMode::ReplaceOnly, .. }
    ));
    assert!(matches!(
        res.ir.resources.resource_patches[2],
        ResourcePatch::Add { mode: AddResourceMode::Overwrite, .. }
    ));

    // PEDllCharacteristics last-write-wins: 0x0140 then remove 0x0040 => add=0x0100, remove=0x0040
    assert_eq!(res.ir.config.pe_dll_characteristics_add, 0x0100);
    assert_eq!(res.ir.config.pe_dll_characteristics_remove, 0x0040);
    assert_eq!(res.ir.resources.manifest.max_version_tested, None);
    assert_eq!(
        res.ir.config.branding_text.as_deref(),
        Some("/literal-slash-text")
    );

    // H8: `bom16.txt` has UTF-16LE `A` + UTF-16LE `B`
    assert_eq!(
        fs::read(&bom_utf16).unwrap(),
        vec![0xFF, 0xFE, b'A', 0x00, b'B', 0x00]
    );

    // H2: SetOutPath "-" -> "$INSTDIR", CreateDirectory stripped trailing slashes
    let body = &res.ir.install.sections[0].body;
    assert!(body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::CreateDir {
            path,
            set_out_path: true,
            ..
        }) if path.as_str() == "$INSTDIR"
    )));
    assert!(body.iter().any(|s| matches!(
        s,
        IrStmt::Instruction(IrInstruction::CreateDir {
            path,
            set_out_path: false,
            ..
        }) if path.as_str() == "$INSTDIR\\foo"
    )));

    // M3: `format_intfmt` edge cases
    assert_eq!(format_intfmt("%#o", 0), "0");
    assert_eq!(format_intfmt("%#.0o", 0), "0");
    assert_eq!(format_intfmt("%#o", 8), "010");
    assert_eq!(format_intfmt("%05c", 65), "    A");
    assert_eq!(format_intfmt("%c", 0), "");

    // M2: ANSI default decoding vs PEP263 with non-UTF-8 bytes
    let span = SourceSpan::new("m2", 1);
    let ansi_bytes = [0xC3, 0xA9]; // UTF-8 for 'é', but CP1252 for "Ã©"
    assert_eq!(
        decode_bytes_with_default(&ansi_bytes, CharsetSpec::Auto, false, &span).unwrap(),
        "Ã©"
    );
    let pep_bytes = b"# \xE9 coding: cp1252\ncaf\xE9";
    assert_eq!(
        decode_bytes_with_default(pep_bytes, CharsetSpec::Auto, true, &span).unwrap(),
        "# é coding: cp1252\ncafé"
    );

    // Error-rejection checks (H10, H11, H12, H16, H18, M-validations)
    let must_fail = [
        // H10: `!assert` disallows leading `!`
        "OutFile x.exe\n!assert ! 0 \"bad\"\nSection S\nSectionEnd\n",
        // H11: `WriteUninstaller` without Uninstall section
        "OutFile x.exe\nSection S\nWriteUninstaller \"$INSTDIR\\u.exe\"\nSectionEnd\n",
        // H12: mixed units in AddBrandingImage
        "OutFile x.exe\nAddBrandingImage top 48 2u\nSection S\nSectionEnd\n",
        // H16: duplicate Var & shell constant Var
        "OutFile x.exe\nVar Foo\nVar Foo\nSection S\nSectionEnd\n",
        "OutFile x.exe\nVar PROGRAMFILES\nSection S\nSectionEnd\n",
        // H18: PEAddResource ALL / missing file, PERemoveResource ANY
        "OutFile x.exe\nPEAddResource \"res.bin\" RCDATA 1 ALL\nSection S\nSectionEnd\n",
        "OutFile x.exe\nPEAddResource \"missing.bin\" RCDATA 1 1033\nSection S\nSectionEnd\n",
        "OutFile x.exe\nPERemoveResource RCDATA 1 ANY\nSection S\nSectionEnd\n",
        // M3: combining /ifndef and /redef
        "OutFile x.exe\n!define /ifndef /redef X 1\nSection S\nSectionEnd\n",
        // M5+: InstallDirRegKey SHCTX & HKLM64, duplicate VI*, SetFont invalid, DirShow, LogSet, ReadEnvStr empty, MessageBox /SD 0, duplicate label, Call $CMDLINE
        "OutFile x.exe\nInstallDirRegKey SHCTX \"Software\\X\" \"Dir\"\nSection S\nSectionEnd\n",
        "OutFile x.exe\nInstallDirRegKey HKLM64 \"Software\\X\" \"Dir\"\nSection S\nSectionEnd\n",
        "OutFile x.exe\nVIProductVersion 1.0.0.0\nVIProductVersion 2.0.0.0\nSection S\nSectionEnd\n",
        "OutFile x.exe\nVIAddVersionKey \"ProductName\" \"A\"\nVIAddVersionKey \"productname\" \"B\"\nSection S\nSectionEnd\n",
        "OutFile x.exe\nSetFont \"Arial\" badsize\nSection S\nSectionEnd\n",
        "OutFile x.exe\nDirShow\nSection S\nSectionEnd\n",
        "OutFile x.exe\nSection S\nLogSet on\nSectionEnd\n",
        "OutFile x.exe\nSection S\nReadEnvStr $0 \"\"\nSectionEnd\n",
        "OutFile x.exe\nSection S\nMessageBox MB_OK \"hi\" /SD 0\nSectionEnd\n",
        "OutFile x.exe\nSection S\ndup:\ndup:\nSectionEnd\n",
        "OutFile x.exe\nSection S\nCall $HWNDPARENT\nSectionEnd\n",
    ];
    for (idx, bad) in must_fail.iter().enumerate() {
        assert!(
            fe.compile_str_detailed(bad, "bad.nsi", &opts).is_err(),
            "case #{idx} must fail: {bad}"
        );
    }
}

#[test]
fn cli_ppo_and_safeppo_preprocess_modes() {
    let dir = tempfile::tempdir().unwrap();
    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let fe = NsiFrontend::new().no_config(true);

    let script = r#"
!define APP "PreprocDemo"
!macro SAY MSG
  DetailPrint "${MSG}"
!macroend
!finalize "sign.exe %1"
Name "${APP}"
!if 1
  OutFile "${APP}.exe"
!else
  OutFile "never.exe"
!endif
!appendfile "ppo_side_effect.txt" "hello"
Section "Main"
lbl:
  !insertmacro SAY "Hello ${APP}"
SectionEnd
"#;

    // 1. `/SAFEPPO` (`safe_mode = true`) blocks `!appendfile` from creating any file and emits it verbatim.
    let safe_out = fe
        .preprocess_str(script, "demo.nsi", &opts, true)
        .expect("/SAFEPPO should succeed");
    assert!(!dir.path().join("ppo_side_effect.txt").exists());
    assert!(safe_out.contains("Name \"PreprocDemo\""));
    assert!(safe_out.contains("OutFile \"PreprocDemo.exe\""));
    assert!(!safe_out.contains("never.exe"));
    assert!(safe_out.contains("!finalize \"sign.exe %1\""));
    assert!(safe_out.contains("!appendfile \"ppo_side_effect.txt\" \"hello\""));
    assert!(safe_out.contains("lbl:\n"));
    assert!(safe_out.contains("DetailPrint \"Hello PreprocDemo\""));

    // 2. `/PPO` (`safe_mode = false`) executes `!appendfile` and omits it from PPO output (while still emitting `!finalize`).
    let ppo_file = dir.path().join("input.nsi");
    fs::write(&ppo_file, script).unwrap();
    let full_out = fe
        .preprocess_file(&ppo_file, &opts, false)
        .expect("/PPO should succeed");
    assert!(dir.path().join("ppo_side_effect.txt").exists());
    assert!(full_out.contains("!finalize \"sign.exe %1\""));
    assert!(!full_out.contains("!appendfile"));
    assert!(full_out.contains("DetailPrint \"Hello PreprocDemo\""));
}

#[test]
fn h6_h11_warn_h14_m1_and_plugin_override_eviction() {
    let dir = tempfile::tempdir().unwrap();

    // H11 warning when Uninstall section exists without WriteUninstaller
    let fe = NsiFrontend::new().no_config(true);
    let warn_res = fe
        .compile_str_detailed(
            "OutFile w.exe\nSection Main\nNop\nSectionEnd\nSection Uninstall\nNop\nSectionEnd\n",
            "uninst_warn.nsi",
            &FrontendOptions::default(),
        )
        .unwrap();
    assert!(warn_res
        .warnings
        .iter()
        .any(|w| w.message.contains("WriteUninstaller never used")));

    // H6: `!addplugindir` without target switch defaults to current target ONLY (x86-unicode, not x64)
    // Plus M-plugin override: second dir's `Demo.dll` exporting `NewFunc` evicts first dir's `OldFunc`!
    // Plus `ReserveFile /plugin *.dll` finds DLLs in `!addplugindir` dirs!
    let pdir1 = dir.path().join("p1");
    let pdir2 = dir.path().join("p2");
    fs::create_dir_all(&pdir1).unwrap();
    fs::create_dir_all(&pdir2).unwrap();
    fs::write(pdir1.join("Demo.dll"), make_minimal_pe64_dll("OldFunc")).unwrap();
    fs::write(pdir2.join("Demo.dll"), make_minimal_pe64_dll("NewFunc")).unwrap();

    let opts_x64 = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        target_arch_override: Some(TargetArch::X64),
        ..Default::default()
    };
    let ok_script = r#"
OutFile "plug_ovr.exe"
!addplugindir "p1"
!addplugindir "p2"
ReserveFile /plugin *.dll
Section "Main"
  Demo::NewFunc
SectionEnd
"#;
    let res_ok = fe
        .compile_str_detailed(ok_script, "plug_ovr.nsi", &opts_x64)
        .unwrap();
    assert!(!res_ok.ir.datablock.is_empty());

    // Stale `OldFunc` from overridden `p1/Demo.dll` must have been evicted!
    let stale_script = r#"
OutFile "plug_stale.exe"
!addplugindir "p1"
!addplugindir "p2"
Section "Main"
  Demo::OldFunc
SectionEnd
"#;
    assert!(fe
        .compile_str_detailed(stale_script, "plug_stale.nsi", &opts_x64)
        .is_err());

    // H14: `!execute` spawns directly without `cmd /C`, so shell built-in `"exit 0"` returns -1
    // (whereas `!system "exit 0"` runs through `cmd /C` and returns 0).
    let exec_script = r#"
OutFile "exec_direct.exe"
!system "exit 0" SYS_RC
!execute "exit 0" EXEC_RC
!assert ${SYS_RC} = 0 "!system uses shell"
!assert ${EXEC_RC} = -1 "!execute spawns directly without shell"
Section "S"
SectionEnd
"#;
    fe.compile_str_detailed(exec_script, "exec_direct.nsi", &FrontendOptions::default())
        .unwrap();

    // M1: FAT 2-second rounding on `File` timestamp (`ticks % 20_000_000 == 0`)
    fs::write(dir.path().join("ts.bin"), b"timestamp").unwrap();
    let ts_res = fe
        .compile_str_detailed(
            "OutFile ts.exe\nSection S\nSetDateSave on\nFile \"ts.bin\"\nGetFileTimeLocal \"ts.bin\" $0 $1\nSectionEnd\n",
            "ts.nsi",
            &FrontendOptions {
                base_dir: Some(dir.path().to_path_buf()),
                ..Default::default()
            },
        )
        .unwrap();
    let file_ts = ts_res.ir.install.sections[0]
        .body
        .iter()
        .find_map(|s| match s {
            IrStmt::Instruction(IrInstruction::ExtractFile { timestamp, .. }) => *timestamp,
            _ => None,
        })
        .expect("File must record timestamp");
    let ticks = ((file_ts.high as u64) << 32) | (file_ts.low as u64);
    assert_eq!(ticks % 20_000_000, 0, "File timestamp must be rounded to 2s FAT boundary");
}

/// Build a minimal valid PE32+ (64-bit) DLL with an explicit COFF `Machine` (`AMD64` or `ARM64`)
/// exporting a single named function (`func_name`).
fn make_minimal_pe64_dll_with_machine(machine: u16, func_name: &str) -> Vec<u8> {
    let mut buf = make_minimal_pe64_dll(func_name);
    let coff = 0x80usize + 4;
    buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    buf
}

#[test]
fn wave2b_per_file_compression_scoping_uninstaller_flag_warnings_and_filebufsize() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("f1.bin"), b"one").unwrap();
    fs::write(dir.path().join("f2.bin"), b"two").unwrap();
    fs::write(dir.path().join("u1.bin"), b"uninstall-data").unwrap();

    let script = r#"
OutFile "scoped_comp.exe"
SetCompressor zlib
SetCompress auto
SetDatablockOptimize on
SetCompressionLevel 7
FileBufSize 64

; Setting dict size on non-LZMA emits warning 8026
SetCompressorDictSize 16

Section "Install"
  SetOutPath "$INSTDIR"
  File "f1.bin"
  ; Section-local overrides must NOT clobber global ir.config.*
  SetCompress off
  SetDatablockOptimize off
  SetCompressionLevel 3
  File "f2.bin"
  WriteUninstaller "$INSTDIR\uninst.exe"
SectionEnd

Section "Uninstall"
  SetCompress force
  SetDatablockOptimize on
  SetCompressionLevel 9
  ReserveFile "u1.bin"
  File "u1.bin"
SectionEnd
"#;

    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let fe = NsiFrontend::new().no_config(true);
    let res = fe
        .compile_str_detailed(script, "scoped.nsi", &opts)
        .expect("script must compile cleanly");
    let ir = &res.ir;

    // Default XPStyle off must remain unchanged!
    assert!(!ir.config.xp_style);
    assert!(!ir.resources.manifest.xp_style);

    // Global config reflects global-scope settings ONLY (NOT section-local SetCompress off / level 3 / opt off)
    assert_eq!(ir.config.compress_mode, CompressMode::Auto);
    assert!(ir.config.datablock_optimize);
    assert_eq!(ir.config.compress_level, 7);
    assert_eq!(ir.config.file_buf_size_mb, Some(64));

    // Warning 8026 for SetCompressorDictSize on non-LZMA
    assert!(
        res.warnings
            .iter()
            .any(|w| w.code == Some(8026) && w.message.contains("not set to LZMA")),
        "expected SetCompressorDictSize warning 8026, got: {:?}",
        res.warnings
    );

    // Verify per-asset snapshotted fields and `for_uninstaller`
    assert_eq!(ir.datablock.len(), 4);

    // Asset 0: install f1.bin (Auto, opt=true, level=7, for_uninstaller=false)
    assert_eq!(ir.datablock[0].compress_mode, Some(CompressMode::Auto));
    assert!(!ir.datablock[0].no_compress);
    assert_eq!(ir.datablock[0].datablock_optimize, Some(true));
    assert_eq!(ir.datablock[0].compress_level, Some(7));
    assert!(!ir.datablock[0].for_uninstaller);

    // Asset 1: install f2.bin (Off, opt=false, level=3, for_uninstaller=false)
    assert_eq!(ir.datablock[1].compress_mode, Some(CompressMode::Off));
    assert!(ir.datablock[1].no_compress);
    assert_eq!(ir.datablock[1].datablock_optimize, Some(false));
    assert_eq!(ir.datablock[1].compress_level, Some(3));
    assert!(!ir.datablock[1].for_uninstaller);

    // Assets 2 & 3: uninstall ReserveFile + File (Force, opt=true, level=9, for_uninstaller=true)
    assert!(ir.datablock[2].reserve);
    assert!(ir.datablock[2].for_uninstaller);
    assert_eq!(ir.datablock[2].compress_mode, Some(CompressMode::Force));
    assert_eq!(ir.datablock[2].datablock_optimize, Some(true));
    assert_eq!(ir.datablock[2].compress_level, Some(9));
    assert!(!ir.datablock[3].reserve);
    assert!(ir.datablock[3].for_uninstaller);
    assert_eq!(ir.datablock[3].compress_mode, Some(CompressMode::Force));

    // Solid + LZMA warnings: SetCompressionLevel with LZMA (8025) & SetCompress off in solid mode (8021)
    let warn_script = r#"
OutFile "lzma_solid_warn.exe"
SetCompressor /SOLID lzma
SetCompressionLevel 5
SetCompress off
Section "S"
SectionEnd
"#;
    let warn_res = fe
        .compile_str_detailed(warn_script, "lzma_warn.nsi", &opts)
        .unwrap();
    assert!(
        warn_res
            .warnings
            .iter()
            .any(|w| w.code == Some(8025) && w.message.contains("LZMA")),
        "expected SetCompressionLevel LZMA warning 8025, got: {:?}",
        warn_res.warnings
    );
    assert!(
        warn_res
            .warnings
            .iter()
            .any(|w| w.code == Some(8021) && w.message.contains("whole compression")),
        "expected SetCompress off solid warning 8021, got: {:?}",
        warn_res.warnings
    );
}

#[test]
fn wave2b_source_date_epoch_determinism_and_pre_1970_filetime() {
    let dir = tempfile::tempdir().unwrap();
    let data_file = dir.path().join("payload.bin");
    fs::write(&data_file, b"reproducible payload").unwrap();

    // Fixed UTC epoch: 2023-11-14 22:13:20 UTC (`1_700_000_000` — even number of seconds)
    let epoch: i64 = 1_700_000_000;
    let script_path = dir.path().join("repro.nsi");
    let script = r#"
OutFile "repro.exe"
!assert "${__DATE__}" S== "2023-11-14" "__DATE__ matches SOURCE_DATE_EPOCH"
!assert "${__TIME__}" S== "22:13:20" "__TIME__ matches SOURCE_DATE_EPOCH"
!assert "${__TIMESTAMP__}" S== "2023-11-14 22:13:20" "__TIMESTAMP__ matches SOURCE_DATE_EPOCH"
!define /date D_LOCAL "%Y-%m-%d %H:%M:%S"
!define /utcdate D_UTC "%Y-%m-%d %H:%M:%S"
!assert "${D_LOCAL}" S== "2023-11-14 22:13:20" "!define /date uses SOURCE_DATE_EPOCH"
!assert "${D_UTC}" S== "2023-11-14 22:13:20" "!define /utcdate uses SOURCE_DATE_EPOCH"
!ifdef __LINE__
  !define HAS_LINE_DEF 1
!endif
!assert ${HAS_LINE_DEF} = 1 "__LINE__ visible in !ifdef"

Section "Main"
  SetDateSave on
  SetOutPath "$INSTDIR"
  File "payload.bin"
SectionEnd
"#;
    fs::write(&script_path, script).unwrap();

    // 1. Via FrontendOptions::defines ("SOURCE_DATE_EPOCH") — parallel-test safe!
    let mut opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    opts.defines
        .insert("SOURCE_DATE_EPOCH".into(), epoch.to_string());
    let fe = NsiFrontend::new().no_config(true);
    let res1 = fe.compile_file_detailed(&script_path, &opts).unwrap();
    assert_eq!(res1.ir.config.source_date_epoch, Some(epoch));

    // 2. Via NsiFrontend::source_date_epoch(Some(epoch)) builder override
    let opts_plain = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let fe_pinned = NsiFrontend::new()
        .no_config(true)
        .source_date_epoch(Some(epoch));
    let res2 = fe_pinned
        .compile_file_detailed(&script_path, &opts_plain)
        .unwrap();
    assert_eq!(res2.ir.config.source_date_epoch, Some(epoch));

    // Clamped SetDateSave FILETIME must match exact epoch timestamp identically across both runs
    let expected_ft = unix_secs_to_filetime(epoch, true);
    assert_eq!(res1.ir.datablock[0].timestamp, Some(expected_ft));
    assert_eq!(res2.ir.datablock[0].timestamp, Some(expected_ft));
    assert_eq!(res1.ir, res2.ir);

    // 3. Direct `SOURCE_DATE_EPOCH` environment variable path (with RAII cleanup)
    struct EnvRestore(Option<std::ffi::OsString>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.0 {
                Some(prev) => std::env::set_var("SOURCE_DATE_EPOCH", prev),
                None => std::env::remove_var("SOURCE_DATE_EPOCH"),
            }
        }
    }
    let _guard = EnvRestore(std::env::var_os("SOURCE_DATE_EPOCH"));
    std::env::set_var("SOURCE_DATE_EPOCH", epoch.to_string());
    let res_env = fe.compile_file_detailed(&script_path, &opts_plain).unwrap();
    drop(_guard);
    assert_eq!(res_env.ir.config.source_date_epoch, Some(epoch));
    assert_eq!(res_env.ir.datablock[0].timestamp, Some(expected_ft));
    assert_eq!(res_env.ir, res1.ir);

    // 4. Direct pre-1970 FILETIME calculation tests (1601..1969):
    // 1969-12-31 23:59:59 UTC = UNIX_EPOCH - 1s => 116_444_736_000_000_000 - 10_000_000
    let dec31_1969 = UNIX_EPOCH - Duration::from_secs(1);
    let ft_unrounded = system_time_to_filetime(dec31_1969, false);
    let ticks_unrounded = ((ft_unrounded.high as u64) << 32) | (ft_unrounded.low as u64);
    assert_eq!(ticks_unrounded, 116_444_735_990_000_000);

    // With FAT 2-second rounding, odd second rounds down to 1969-12-31 23:59:58 UTC
    let ft_rounded = system_time_to_filetime(dec31_1969, true);
    let ticks_rounded = ((ft_rounded.high as u64) << 32) | (ft_rounded.low as u64);
    assert_eq!(ticks_rounded, 116_444_735_980_000_000);
    assert_eq!(ticks_rounded % 20_000_000, 0);

    // 1601-01-01 00:00:00 UTC => FILETIME 0
    let epoch_1601 = UNIX_EPOCH - Duration::from_secs(11_644_473_600);
    let ft_1601 = system_time_to_filetime(epoch_1601, false);
    assert_eq!(ft_1601.high, 0);
    assert_eq!(ft_1601.low, 0);
}

#[test]
fn wave2b_arm64_target_and_plugin_machine_validation() {
    let dir = tempfile::tempdir().unwrap();
    let plug_arm64 = dir.path().join("Plugins").join("arm64-unicode");
    let plug_amd64 = dir.path().join("Plugins").join("amd64-unicode");
    fs::create_dir_all(&plug_arm64).unwrap();
    fs::create_dir_all(&plug_amd64).unwrap();

    // Place a valid ARM64 DLL and a MISMATCHED AMD64 DLL inside `Plugins/arm64-unicode/`
    fs::write(
        plug_arm64.join("GoodArm.dll"),
        make_minimal_pe64_dll_with_machine(IMAGE_FILE_MACHINE_ARM64, "HelloArm"),
    )
    .unwrap();
    fs::write(
        plug_arm64.join("WrongAmd.dll"),
        make_minimal_pe64_dll_with_machine(IMAGE_FILE_MACHINE_AMD64, "HelloAmd"),
    )
    .unwrap();
    // Place a MISMATCHED ARM64 DLL inside `Plugins/amd64-unicode/`
    fs::write(
        plug_amd64.join("WrongArm.dll"),
        make_minimal_pe64_dll_with_machine(IMAGE_FILE_MACHINE_ARM64, "HelloArm"),
    )
    .unwrap();

    assert_eq!(
        PluginTarget::parse_nsis("arm64-unicode"),
        Some(PluginTarget::Arm64Unicode)
    );
    assert_eq!(PluginTarget::Arm64Unicode.dir_name(), "arm64-unicode");

    let fe = NsiFrontend::with_nsis_dir(dir.path()).no_config(true);
    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };

    // 1. `CPU arm64` sets TargetArch::Arm64, Unicode=true, NSIS_CPU="arm64", NSIS_PTR_SIZE=8, NSIS_ARM64=1,
    //    and loads valid ARM64 plugin DLL.
    let arm64_ok = r#"
CPU arm64
!assert "${NSIS_CPU}" S== "arm64" "NSIS_CPU"
!assert ${NSIS_PTR_SIZE} = 8 "NSIS_PTR_SIZE"
!assert ${NSIS_ARM64} = 1 "NSIS_ARM64"
!ifdef NSIS_UNICODE
  !define ARM64_UNI 1
!endif
!assert ${ARM64_UNI} = 1 "ARM64 implies Unicode"
!ifdef NSIS_AMD64 | NSIS_IX86
  !error "NSIS_AMD64 and NSIS_IX86 must NOT be defined on arm64"
!endif

OutFile "arm64_app.exe"
Section "Main"
  GoodArm::HelloArm
SectionEnd
"#;
    let res = fe
        .compile_str_detailed(arm64_ok, "arm64.nsi", &opts)
        .expect("ARM64 script with matching ARM64 plugin must compile");
    assert_eq!(res.ir.config.target_arch, TargetArch::Arm64);
    assert!(res.ir.config.unicode);
    assert!(res
        .ir
        .plugins
        .iter()
        .any(|p| p.name == "GoodArm" && p.target_arch == Some(TargetArch::Arm64)));

    // 2. `Unicode false` on ARM64 must be rejected (`target_arch.is_64bit()`)
    let arm64_ansi_err = "CPU arm64\nUnicode false\nOutFile x.exe\nSection S\nSectionEnd\n";
    assert!(fe
        .compile_str_detailed(arm64_ansi_err, "arm64_ansi.nsi", &opts)
        .is_err());

    // 3. Mismatched AMD64 DLL in `Plugins/arm64-unicode/` must NOT be accepted on ARM64 target!
    let arm64_wrong_dll = "Target arm64-unicode\nOutFile x.exe\nSection S\nWrongAmd::HelloAmd\nSectionEnd\n";
    assert!(
        fe.compile_str_detailed(arm64_wrong_dll, "wrong_amd.nsi", &opts)
            .is_err(),
        "AMD64 DLL must be rejected for ARM64 target"
    );

    // 4. Mismatched ARM64 DLL in `Plugins/amd64-unicode/` must NOT be accepted on AMD64 target!
    let amd64_wrong_dll = "Target amd64-unicode\nOutFile x.exe\nSection S\nWrongArm::HelloArm\nSectionEnd\n";
    assert!(
        fe.compile_str_detailed(amd64_wrong_dll, "wrong_arm.nsi", &opts)
            .is_err(),
        "ARM64 DLL must be rejected for AMD64 target"
    );
}

/// Build a minimal valid PE32 executable containing an `.rsrc` section with `RT_DIALOG` `IDD_INST`.
fn make_minimal_ui_pe() -> Vec<u8> {
    let mut buf = vec![0u8; 0x400];
    // DOS header
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // PE signature + COFF header at 0x80
    let pe = 0x80usize;
    buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    buf[coff..coff + 2].copy_from_slice(&0x014Cu16.to_le_bytes()); // IMAGE_FILE_MACHINE_I386
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    buf[coff + 16..coff + 18].copy_from_slice(&0xE0u16.to_le_bytes()); // SizeOfOptionalHeader = 224
    buf[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes()); // EXECUTABLE_IMAGE | 32BIT_MACHINE

    // PE32 Optional Header at coff + 20 = 0x98
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32 magic
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    buf[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Resource DataDirectory (index 2) at opt + 96 + 2*8 = opt + 112
    buf[opt + 112..opt + 116].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 116..opt + 120].copy_from_slice(&0x10u32.to_le_bytes());

    // Section header `.rsrc` at opt + 0xE0 = 0x178
    let sec = opt + 0xE0;
    buf[sec..sec + 5].copy_from_slice(b".rsrc");
    buf[sec + 8..sec + 12].copy_from_slice(&0x10u32.to_le_bytes()); // VirtualSize (16-byte empty root dir)
    buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    buf[sec + 36..sec + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes()); // INITIALIZED_DATA | MEM_READ

    // Insert a valid minimal 24-byte `DLGTEMPLATE` at `RT_DIALOG` / `IDD_INST`
    let mut re = ResourceEditor::from_pe_bytes(&buf).unwrap();
    re.update_resource(RT_DIALOG, IDD_INST, NSIS_DEFAULT_LANG, vec![0u8; 24]);
    re.save().unwrap()
}

#[test]
fn wave2b_changeui_contrib_uis_and_loadlanguagefile_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let nsis_dir = dir.path().join("nsis_root");
    let uis_dir = nsis_dir.join("Contrib").join("UIs");
    let langs_dir = nsis_dir.join("Contrib").join("Language files");
    fs::create_dir_all(&uis_dir).unwrap();
    fs::create_dir_all(&langs_dir).unwrap();

    // Synthesize a minimal valid PE executable with an `RT_DIALOG` `IDD_INST` resource
    let ui_pe = make_minimal_ui_pe();
    let ui_file = uis_dir.join("custom_test_ui.exe");
    fs::write(&ui_file, &ui_pe).unwrap();

    // Synthesize a minimal valid `.nlf` v6 file in `Contrib/Language files/`
    let mut nlf = String::from("NLF v6\n1033\n-\n-\n1252\n-\n");
    for i in 0..190 {
        nlf.push_str(&format!("Str{i}\n"));
    }
    let nlf_file = langs_dir.join("CustomEnglish.nlf");
    fs::write(&nlf_file, nlf).unwrap();

    let script = r#"
OutFile "ui_fallback.exe"
ChangeUI all "custom_test_ui.exe"
LoadLanguageFile "CustomEnglish.nlf"
Section "Main"
  Nop
SectionEnd
"#;
    let fe = NsiFrontend::with_nsis_dir(&nsis_dir).no_config(true);
    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let res = fe
        .compile_str_detailed(script, "ui_fallback.nsi", &opts)
        .expect("ChangeUI Contrib/UIs and LoadLanguageFile Contrib/Language files fallbacks must resolve");

    assert_eq!(res.ir.resources.ui_file.as_deref(), Some(ui_file.as_path()));
    assert_eq!(res.ir.languages.language_count(), 1);
}

#[test]
fn wave2b_macro_and_include_error_callstack_diagnostics_and_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let inc_path = dir.path().join("macros.nsh");
    fs::write(
        &inc_path,
        concat!(
            "!macro INNER_FAIL MSG\n",
            "  Nop\n",
            "  BadUnknownCommand \"${MSG}\"\n",
            "!macroend\n",
            "!macro OUTER_WRAP MSG\n",
            "  !insertmacro INNER_FAIL \"${MSG}\"\n",
            "!macroend\n",
        ),
    )
    .unwrap();

    let script = concat!(
        "OutFile \"err_stack.exe\"\n",
        "!include \"macros.nsh\"\n",
        "Section \"Main\"\n",
        "  !insertmacro OUTER_WRAP \"oops\"\n",
        "SectionEnd\n",
    );

    let fe = NsiFrontend::new().no_config(true);
    let opts = FrontendOptions {
        base_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let err = fe
        .compile_str_detailed(script, "entry.nsi", &opts)
        .expect_err("unknown command inside nested macro must fail");

    let rendered = err.to_string();
    match &err {
        NsiError::InvalidCommand { span, command } => {
            assert_eq!(command, "BadUnknownCommand");
            assert_eq!(span.file, "macro:INNER_FAIL");
            assert_eq!(span.line, 2);
            assert!(
                span.snippet()
                    .is_some_and(|s| s.contains("BadUnknownCommand")),
                "expected source snippet, got {:?}",
                span.snippet()
            );
            assert_eq!(span.callstack().len(), 2, "expected 2 macro caller frames");
            assert_eq!(span.callstack()[0].file, "macro:OUTER_WRAP");
            assert_eq!(span.callstack()[0].line, 1);
            assert_eq!(span.callstack()[1].file, "entry.nsi");
            assert_eq!(span.callstack()[1].line, 4);
        }
        other => panic!("expected InvalidCommand, got {other:?}"),
    }

    assert!(
        rendered.contains("macro:INNER_FAIL:2")
            && rendered.contains("BadUnknownCommand")
            && rendered.contains("macro:OUTER_WRAP:1")
            && rendered.contains("entry.nsi:4"),
        "formatted error must show macro line, snippet, and caller file:line; got:\n{rendered}"
    );

    // Also test `!include` callstack frame propagation & host predefines
    let bad_inc = dir.path().join("bad_inc.nsh");
    fs::write(&bad_inc, "; ok\n!error \"boom inside include\"\n").unwrap();
    let inc_script = "OutFile x.exe\n!include \"bad_inc.nsh\"\nSection S\nSectionEnd\n";
    let inc_err = fe
        .compile_str_detailed(inc_script, "root.nsi", &opts)
        .expect_err("error inside !include must fail");
    let inc_span = inc_err.span().expect("error must carry span");
    assert_eq!(inc_span.line, 2);
    assert_eq!(inc_span.callstack().len(), 1);
    assert_eq!(inc_span.callstack()[0].file, "root.nsi");
    assert_eq!(inc_span.callstack()[0].line, 2);
    assert!(inc_err.to_string().contains("root.nsi:2"));

    // Verify host platform predefines (`NSIS_WIN32_MAKENSIS` on Windows, `NSIS_MAKENSIS64` on 64-bit)
    let pp = PreprocState::new(dir.path().to_path_buf(), None, TargetArch::X86, true);
    assert_eq!(pp.defines.contains("NSIS_WIN32_MAKENSIS"), cfg!(windows));
    assert_eq!(
        pp.defines.contains("NSIS_MAKENSIS64"),
        cfg!(target_pointer_width = "64")
    );

    // Also verify CompileResult post-build hooks helper & serialization compatibility
    let hook_script = r#"
OutFile "hooks.exe"
!packhdr "hdr.tmp" "upx.exe hdr.tmp"
!finalize 'sign.exe "%1"' = 0
!uninstfinalize 'sign.exe "%1"' <> 1
Section "S"
SectionEnd
"#;
    let hook_res = fe
        .compile_str_detailed(hook_script, "hooks.nsi", &opts)
        .unwrap();
    assert!(hook_res.has_post_build_hooks());
    assert_eq!(hook_res.pack_hdr.as_ref().unwrap().temp_file, "hdr.tmp");
    assert_eq!(hook_res.finalize_cmds.len(), 1);
    assert!(hook_res.finalize_cmds[0].check_exit_code(0));
    assert!(!hook_res.finalize_cmds[0].check_exit_code(1));
    assert_eq!(hook_res.uninst_finalize_cmds.len(), 1);
    assert!(hook_res.uninst_finalize_cmds[0].check_exit_code(0));
    assert!(!hook_res.uninst_finalize_cmds[0].check_exit_code(1));

    #[cfg(feature = "compiler")]
    {
        let mut comp_opts = rsis::compiler::CompileOptions::new();
        hook_res.apply_hooks_to(&mut comp_opts);
        assert_eq!(
            comp_opts.pack_hdr.as_ref().map(|h| h.temp_file.as_str()),
            Some("hdr.tmp")
        );
        assert_eq!(comp_opts.finalize.len(), 1);
        assert_eq!(comp_opts.finalize[0].cmp_op, rsis::compiler::HookExitCmp::Equal);
        assert_eq!(comp_opts.uninst_finalize.len(), 1);
        assert_eq!(
            comp_opts.uninst_finalize[0].cmp_op,
            rsis::compiler::HookExitCmp::NotEqual
        );
    }
}
