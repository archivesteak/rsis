use std::fs;
use std::path::PathBuf;

use rsis::compress::CompressionMethod;
use rsis::ir::{
    BrandingTrimMode, BuiltinVar, CallTarget, CompressMode, CrcCheckMode, DirVerifyMode,
    FrontendKind, FrontendOptions, InstallColorsSpec, InstallerFrontend, IntOpKind, IrInstruction,
    IrStmt, JumpTarget, LicenseBgColor, LicenseData, LicenseForceSelection, MessageBoxFlags,
    MessageBoxReturn, PageKind, PushPopOp, RegRoot, RegWriteValue, SectionRef, SectionSetMode,
    ShowDetailsMode, SilentInstallMode, SilentUninstallMode, TargetArch, VarRef,
};
use rsis::nsi::error::SourceSpan;
use rsis::nsi::lexer::{
    decode_bytes, parse_float, parse_hex_bytes, parse_int, parse_intx, parse_number,
    unescape_nsis_escapes, CharsetSpec, LineParseError, LineParser,
};
use rsis::nsi::preproc::{format_intfmt, PreprocState};
use rsis::nsi::{NsiError, NsiFrontend};
use rsis::pe::{DpiAware, ExecutionLevel, LongPathAware};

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

    // Standalone escape helper
    assert_eq!(
        unescape_nsis_escapes(r#"a$\rb$\nc$\td$$e$\"f$\'g$\`h"#),
        "a\rb\nc\td$e\"f'g`h"
    );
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
    assert_eq!(ir.install.sections[1].extra_size_kb, 138); // 128 AddSize + 10 CopyFiles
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
