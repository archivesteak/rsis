//! Comprehensive integration tests for `rsis::ir`:
//! 1. Exhaustive 72-opcode coverage (`0..=71`) and lossless JSON roundtrip of every instruction.
//! 2. Pure-Rust multi-page, multi-section installer + uninstaller via `InstallerIrBuilder` +
//!    `ProgrammaticLanguageSource` (ZERO `.nsi`, ZERO `.nlf`).
//! 3. Full positive and negative validation tests (`validate()` / `validate_all()`).
//! 4. Full `serde_json` & disk roundtrip via `IrJsonFrontend`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use rsis::compress::CompressionMethod;
use rsis::format::exec_flags::ExecFlagId;
use rsis::format::header::{CallbackKind, CH_FLAGS_AUTO_CLOSE, NSIS_MAX_INST_TYPES};
use rsis::format::opcode::{Opcode, CS_II_MAX};
use rsis::format::section::{SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED};
use rsis::format::strings::INST_BASE_VARS_NUM;
use rsis::format::ui::BgFont;
use rsis::ir::{
    colorref_from_nsis_rgb, colorref_rgb, BrandingTrimMode, BuiltinVar, CallTarget, CompressMode,
    CrcCheckMode, CtlColorsIr, DatablockRef, DelRegAction, DetailsPrintMode, DirVerifyMode,
    DllCallMode, FileAttributes, FileOpenMode, FileSeekOrigin, FileTimestamp, FlagValue,
    FrontendInput, FrontendKind, FrontendOptions, FunctionRef, GetOsInfoOp, ImageControlTarget,
    ImageId, ImageType, IniWriteAction, InstTypeSetMode, InstallColorsSpec, InstallerFrontend,
    InstallerIr, InstallerIrBuilder, IntCmpWidth, IntFmtMode, IntOpKind, IrError, IrInstruction,
    IrJsonFrontend, IrStmt, JumpTarget, LicenseBgColor, LicenseData, MessageBoxFlags,
    MessageBoxReturn, OverwriteMode, PageBuilder, PageKind, PluginSpec, PushPopOp, RegBinaryData,
    RegRoot, RegView, RegWriteValue, SectionIr, SectionRef, SectionSetMode, SendMessageParam,
    ShellVarContext, ShowDetailsMode, ShowWindowCmd, ShowWindowState, SilentInstallMode,
    SpaceTexts, StringExpr, SupportedOsSpec, TargetArch, UiDialogTarget, VarRef, VarScope,
    VersionInfoSpec, WinVerField,
};
use rsis::lang::{NlfStringId, ProgrammaticLanguageSource};
use rsis::pe::{BrandingPosition, DpiAware, ExecutionLevel, LongPathAware, SupportedOs};

/// Build one representative `IrInstruction` for every single one of the 72 `rsis::format::Opcode`
/// discriminants (`0..=71`), plus `Goto` (which shares `Opcode::Nop`).
fn all_72_opcode_instructions() -> Vec<IrInstruction> {
    vec![
        // 0: InvalidOpcode
        IrInstruction::InvalidOpcode,
        // 1: Ret
        IrInstruction::Ret,
        // 2: Nop (+ Goto)
        IrInstruction::Nop,
        IrInstruction::Goto {
            target: JumpTarget::Label("done".into()),
        },
        // 3: Abort
        IrInstruction::Abort {
            message: Some("Aborted".into()),
        },
        // 4: Quit
        IrInstruction::Quit,
        // 5: Call
        IrInstruction::Call {
            target: CallTarget::Function(FunctionRef::new("HelperFn")),
        },
        // 6: UpdateText
        IrInstruction::DetailPrint {
            text: "Installing files...".into(),
            update_flag: None,
        },
        // 7: Sleep
        IrInstruction::Sleep {
            duration_ms: 250u32.into(),
        },
        // 8: BringToFront
        IrInstruction::BringToFront,
        // 9: ChDetailsView
        IrInstruction::set_details_view_show(),
        // 10: SetFileAttributes
        IrInstruction::SetFileAttributes {
            path: "$INSTDIR\\app.exe".into(),
            attributes: FileAttributes::READONLY | FileAttributes::ARCHIVE,
        },
        // 11: CreateDir
        IrInstruction::set_out_path("$INSTDIR"),
        // 12: IfFileExists
        IrInstruction::IfFileExists {
            path: "$INSTDIR\\app.exe".into(),
            if_exists: JumpTarget::Label("done".into()),
            if_not_exists: JumpTarget::Next,
        },
        // 13: SetFlag
        IrInstruction::set_reg_view(RegView::View64),
        // 14: IfFlag
        IrInstruction::if_errors(JumpTarget::Label("done".into()), JumpTarget::Next),
        // 15: GetFlag
        IrInstruction::GetFlag {
            output: VarRef::r0(),
            flag: ExecFlagId::ErrLvl,
        },
        // 16: Rename
        IrInstruction::Rename {
            source: "$INSTDIR\\old.bin".into(),
            dest: "$INSTDIR\\new.bin".into(),
            reboot_ok: true,
        },
        // 17: GetFullPathName
        IrInstruction::GetFullPathName {
            output: VarRef::r1(),
            input: "$INSTDIR".into(),
            short_name: false,
        },
        // 18: SearchPath
        IrInstruction::SearchPath {
            output: VarRef::r2(),
            filename: "notepad.exe".into(),
        },
        // 19: GetTempFileName
        IrInstruction::GetTempFileName {
            output: VarRef::r3(),
            base_dir: "$TEMP".into(),
        },
        // 20: ExtractFile
        IrInstruction::ExtractFile {
            output_name: "app.exe".into(),
            asset: DatablockRef(0),
            overwrite: OverwriteMode::IfNewer,
            allow_skip_files: true,
            timestamp: Some(FileTimestamp {
                low: 0x1234_5678,
                high: 0x01DB_0001,
            }),
        },
        // 21: DeleteFile
        IrInstruction::DeleteFile {
            path: "$INSTDIR\\temp.tmp".into(),
            reboot_ok: true,
        },
        // 22: MessageBox
        IrInstruction::MessageBox {
            flags: MessageBoxFlags::MB_YESNO | MessageBoxFlags::MB_ICONQUESTION,
            text: "Continue?".into(),
            silent_default: Some(MessageBoxReturn::IdYes),
            on_return1: Some((MessageBoxReturn::IdYes, JumpTarget::Label("done".into()))),
            on_return2: Some((MessageBoxReturn::IdNo, JumpTarget::Return)),
        },
        // 23: RmDir
        IrInstruction::RmDir {
            path: "$INSTDIR\\cache".into(),
            recursive: true,
            reboot_ok: false,
        },
        // 24: StrLen
        IrInstruction::StrLen {
            output: VarRef::v0(),
            input: "$INSTDIR".into(),
        },
        // 25: AssignVar
        IrInstruction::AssignVar {
            target: VarRef::v1(),
            value: "$INSTDIR".into(),
            max_len: Some(16u32.into()),
            start_offset: Some(0u32.into()),
            unsafe_write: false,
        },
        // 26: StrCmp
        IrInstruction::StrCmp {
            lhs: "$0".into(),
            rhs: "ok".into(),
            if_equal: JumpTarget::Label("done".into()),
            if_not_equal: JumpTarget::Next,
            case_sensitive: true,
        },
        // 27: ReadEnvStr
        IrInstruction::ReadEnvStr {
            output: VarRef::v2(),
            input: "%PATH%".into(),
            fail_if_unexpanded: true,
        },
        // 28: IntCmp
        IrInstruction::IntCmp {
            lhs: "$0".into(),
            rhs: "42".into(),
            if_equal: JumpTarget::Label("done".into()),
            if_less: JumpTarget::Next,
            if_greater: JumpTarget::Relative(1),
            unsigned: true,
            width: IntCmpWidth::Bits32,
        },
        // 29: IntOp
        IrInstruction::IntOp {
            output: VarRef::v3(),
            lhs: "$0".into(),
            rhs: Some("1".into()),
            op: IntOpKind::Add,
        },
        // 30: IntFmt
        IrInstruction::IntFmt {
            output: VarRef::v4(),
            format: "0x%08X".into(),
            input: "$3".into(),
            mode: IntFmtMode::Int32,
        },
        // 31: PushPop
        IrInstruction::PushPop(PushPopOp::Push("hello".into())),
        // 32: FindWindow
        IrInstruction::FindWindow {
            output: VarRef::v5(),
            class: "#32770".into(),
            title: Some("MyApp".into()),
            parent: None,
            after: None,
        },
        // 33: SendMessage
        IrInstruction::SendMessage {
            output: Some(VarRef::v6()),
            hwnd: "$HWNDPARENT".into(),
            msg: "0x0010".into(),
            wparam: SendMessageParam::Int("0".into()),
            lparam: SendMessageParam::Str("payload".into()),
            timeout_ms: Some(5000),
        },
        // 34: IsWindow
        IrInstruction::IsWindow {
            hwnd: "$5".into(),
            if_window: JumpTarget::Label("done".into()),
            if_not_window: JumpTarget::Next,
        },
        // 35: GetDlgItem
        IrInstruction::GetDlgItem {
            output: VarRef::v7(),
            dialog: "$HWNDPARENT".into(),
            item_id: "1".into(),
        },
        // 36: SetCtlColors
        IrInstruction::SetCtlColors {
            hwnd: "$7".into(),
            colors_index: 0,
        },
        // 37: LoadAndSetImage
        IrInstruction::LoadAndSetImage {
            control: ImageControlTarget::DefaultBrandingImage,
            image_type: ImageType::Bitmap,
            lr_flags: rsis::format::LASIF_LR_LOADFROMFILE,
            image_id: ImageId::String("$PLUGINSDIR\\banner.bmp".into()),
            exe_resource: false,
            fit_width: true,
            fit_height: true,
            output: Some(VarRef::v8()),
        },
        // 38: CreateFont
        IrInstruction::CreateFont {
            output: VarRef::v9(),
            face_name: "Segoe UI".into(),
            height: Some("10".into()),
            weight: Some("700".into()),
            italic: false,
            underline: false,
            strike_out: false,
        },
        // 39: ShowWindow
        IrInstruction::ShowWindow {
            hwnd: "$7".into(),
            state: ShowWindowState::Cmd(ShowWindowCmd::Show),
            is_hide_window: false,
            enable_window: false,
        },
        // 40: ShellExec
        IrInstruction::ShellExec {
            verb: "open".into(),
            file: "https://example.com".into(),
            parameters: None,
            show_cmd: ShowWindowCmd::ShowNormal,
            wait: false,
            see_mask_flags: 0,
        },
        // 41: Execute
        IrInstruction::Execute {
            command_line: "\"$INSTDIR\\app.exe\" --register".into(),
            wait: true,
            exit_code_output: Some(VarRef::r4()),
        },
        // 42: GetFileTime
        IrInstruction::GetFileTime {
            file: "$INSTDIR\\app.exe".into(),
            high_output: VarRef::r5(),
            low_output: VarRef::r6(),
        },
        // 43: GetDllVersion
        IrInstruction::GetDllVersion {
            file: "$INSTDIR\\app.exe".into(),
            high_output: VarRef::r5(),
            low_output: VarRef::r6(),
            product_version: true,
        },
        // 44: RegisterDll
        IrInstruction::RegisterDll {
            dll_path: "$PLUGINSDIR\\System.dll".into(),
            function: "Call".into(),
            mode: DllCallMode::PluginCall,
            no_unload: false,
            use_loaded_module: false,
        },
        // 45: CreateShortcut
        IrInstruction::CreateShortcut {
            link_path: "$DESKTOP\\MyApp.lnk".into(),
            target_path: "$INSTDIR\\app.exe".into(),
            parameters: Some("--gui".into()),
            icon_file: Some("$INSTDIR\\app.exe".into()),
            icon_index: 0,
            show_cmd: Some(ShowWindowCmd::ShowNormal),
            hotkey: 0,
            description: Some("Launch MyApp".into()),
            no_working_dir: false,
        },
        // 46: CopyFiles
        IrInstruction::CopyFiles {
            source: "$EXEDIR\\extra\\*.*".into(),
            dest: "$INSTDIR\\extra".into(),
            silent: true,
            files_only: true,
            size_kb: Some(128),
        },
        // 47: Reboot
        IrInstruction::Reboot,
        // 48: WriteIni
        IrInstruction::WriteIni {
            ini_file: "$INSTDIR\\config.ini".into(),
            action: IniWriteAction::WriteStr {
                section: "General".into(),
                key: "Version".into(),
                value: "1.0".into(),
            },
        },
        // 49: ReadIniStr
        IrInstruction::ReadIniStr {
            output: VarRef::r7(),
            ini_file: "$INSTDIR\\config.ini".into(),
            section: "General".into(),
            key: "Version".into(),
        },
        // 50: DelReg
        IrInstruction::DelReg {
            root: RegRoot::Hkcu,
            subkey: "Software\\MyApp".into(),
            action: DelRegAction::Value("OldSetting".into()),
        },
        // 51: WriteReg
        IrInstruction::WriteReg {
            root: RegRoot::Hklm,
            subkey: "Software\\MyApp".into(),
            value_name: "InstallDir".into(),
            value: RegWriteValue::Str("$INSTDIR".into()),
        },
        // 52: ReadRegStr
        IrInstruction::ReadRegStr {
            output: VarRef::r8(),
            root: RegRoot::Hklm,
            subkey: "Software\\MyApp".into(),
            value_name: "InstallDir".into(),
            as_dword: false,
        },
        // 53: RegEnum
        IrInstruction::RegEnum {
            output: VarRef::r9(),
            root: RegRoot::Hklm,
            subkey: "Software\\MyApp".into(),
            index: "0".into(),
            enumerate_keys: true,
        },
        // 54: FClose
        IrInstruction::FileClose {
            handle: VarRef::r0(),
        },
        // 55: FOpen
        IrInstruction::FileOpen {
            handle_output: VarRef::r0(),
            path: "$INSTDIR\\log.txt".into(),
            mode: FileOpenMode::Write,
        },
        // 56: FPuts
        IrInstruction::FileWrite {
            handle: VarRef::r0(),
            data: "hello\r\n".into(),
            write_byte: false,
        },
        // 57: FGets
        IrInstruction::FileRead {
            handle: VarRef::r0(),
            output: VarRef::r1(),
            max_len: Some("256".into()),
            read_byte: false,
        },
        // 58: FSeek
        IrInstruction::FileSeek {
            handle: VarRef::r0(),
            offset: "0".into(),
            origin: FileSeekOrigin::Set,
            position_output: Some(VarRef::r2()),
        },
        // 59: FindClose
        IrInstruction::FindClose {
            handle: VarRef::r3(),
        },
        // 60: FindNext
        IrInstruction::FindNext {
            handle: VarRef::r3(),
            filename_output: VarRef::r4(),
        },
        // 61: FindFirst
        IrInstruction::FindFirst {
            handle_output: VarRef::r3(),
            filename_output: VarRef::r4(),
            filespec: "$INSTDIR\\*.dll".into(),
        },
        // 62: WriteUninstaller
        IrInstruction::WriteUninstaller {
            path: "$INSTDIR\\Uninstall.exe".into(),
        },
        // 63: SectionSet
        IrInstruction::SectionSet {
            section: SectionRef::Index(0),
            mode: SectionSetMode::GetFlags(VarRef::r5()),
        },
        // 64: InstTypeSet
        IrInstruction::InstTypeSet {
            mode: InstTypeSetMode::GetCurrent {
                output: VarRef::r6(),
            },
        },
        // 65: GetOsInfo
        IrInstruction::GetOsInfo {
            output: VarRef::r7(),
            op: GetOsInfoOp::WinVer(WinVerField::Build),
        },
        // 66: ReservedOpcode
        IrInstruction::ReservedOpcode {
            operands: [1, 2, 3, 4, 5, 6],
        },
        // 67: LockWindow
        IrInstruction::LockWindow { locked: true },
        // 68: FPutWs
        IrInstruction::FileWriteUtf16Le {
            handle: VarRef::r0(),
            data: "Unicode text".into(),
            write_word: false,
            write_bom: true,
        },
        // 69: FGetWs
        IrInstruction::FileReadUtf16Le {
            handle: VarRef::r0(),
            output: VarRef::r1(),
            max_len: Some("128".into()),
            read_word: false,
        },
        // 70: GetLabelAddr
        IrInstruction::GetLabelAddr {
            output: VarRef::r8(),
            target: JumpTarget::Label("done".into()),
        },
        // 71: GetFunctionAddr
        IrInstruction::GetFunctionAddr {
            output: VarRef::r9(),
            function: FunctionRef::new("HelperFn"),
        },
    ]
}

#[test]
fn exhaustive_all_72_opcodes_covered_and_json_roundtrip() {
    let instructions = all_72_opcode_instructions();

    // Collect every discriminant produced by IrInstruction::opcode().
    let mut covered = BTreeSet::new();
    for inst in &instructions {
        let op = inst.opcode();
        covered.insert(op.to_u32());
    }

    // Verify exact 1:1 coverage of all 72 rsis::format::Opcode discriminants (0..=71).
    let expected: BTreeSet<u32> = (0u32..=71).collect();
    for disc in 0u32..=71 {
        assert!(
            Opcode::from_u32(disc).is_some(),
            "expected rsis::format::Opcode discriminant {disc} to exist"
        );
    }
    assert!(
        Opcode::from_u32(72).is_none(),
        "rsis::format::Opcode has more than 72 variants; update IrInstruction!"
    );
    assert_eq!(covered.len(), 72);
    assert_eq!(covered, expected);

    // Verify lossless serde_json roundtrip of every single instruction variant.
    let json = serde_json::to_string_pretty(&instructions).expect("serialize all instructions");
    let decoded: Vec<IrInstruction> =
        serde_json::from_str(&json).expect("deserialize all instructions");
    assert_eq!(decoded, instructions);
}

/// Helper building a rich multi-page, multi-section installer + uninstaller purely via
/// `InstallerIrBuilder` + `ProgrammaticLanguageSource` (ZERO `.nsi`, ZERO `.nlf`).
fn build_rich_pure_rust_installer() -> InstallerIr {
    let mut builder = InstallerIrBuilder::new("Acme Studio", "dist/AcmeStudioSetup.exe")
        .caption("Acme Studio 2.0 Setup")
        .unicode(true)
        .target_arch(TargetArch::X64)
        .compression(CompressionMethod::Lzma)
        .solid(true)
        .compress_mode(CompressMode::Auto)
        .compress_level(9)
        .dict_size_mb(16)
        .datablock_optimize(true)
        .crc_check(CrcCheckMode::Force)
        .silent_install(SilentInstallMode::Normal)
        .auto_close(false)
        .show_inst_details(ShowDetailsMode::Show)
        .show_uninst_details(ShowDetailsMode::Hide)
        .allow_root_dir(false)
        .allow_skip_files(true)
        .install_dir("$PROGRAMFILES64\\Acme Studio")
        .install_dir_reg_key(RegRoot::Hklm64, "Software\\Acme\\Studio", "InstallDir")
        .bg_gradient(
            colorref_from_nsis_rgb(0x102040),
            colorref_from_nsis_rgb(0x000000),
            Some(colorref_rgb(255, 255, 255)),
        )
        .bg_font(BgFont::default())
        .install_colors(InstallColorsSpec::Custom {
            foreground: colorref_rgb(0, 255, 128),
            background: colorref_rgb(16, 16, 24),
        })
        .license_bg(LicenseBgColor::windows())
        .inst_progress_flags(true, true)
        .window_icon(true)
        .xp_style(true)
        .set_font("Segoe UI", 9)
        .branding_text_trimmed("Acme Corp — Powered by RSIS", BrandingTrimMode::Right)
        .space_texts(SpaceTexts::Custom {
            required: Some("Required: ".into()),
            available: Some("Available: ".into()),
        })
        .uninstall_caption("Uninstall Acme Studio 2.0")
        .uninstall_text(
            "This will uninstall Acme Studio from your computer.",
            Some("Uninstalling from:".into()),
        )
        .subcaption(0, ": License Agreement")
        .uninstall_subcaption(0, ": Confirm Removal")
        .request_execution_level(ExecutionLevel::Admin)
        .add_branding_image(BrandingPosition::Top, 48, Some(4))
        .change_ui(UiDialogTarget::All, "ui/modern.exe")
        .version_info(
            VersionInfoSpec::new("2.0.1.0")
                .with_file_version("2.0.1.0")
                .with_key_default("ProductName", "Acme Studio")
                .with_key_default("FileDescription", "Acme Studio Installer")
                .with_key_default("FileVersion", "2.0.1.0")
                .with_key_default("LegalCopyright", "Copyright (c) 2026 Acme Corp"),
        );

    // Customize manifest directly as well.
    let mut manifest = rsis::ir::ManifestSpec {
        xp_style: true,
        execution_level: ExecutionLevel::Admin,
        dpi_aware: DpiAware::PerMonitor,
        dpi_awareness: Some("PerMonitorV2".into()),
        long_path_aware: LongPathAware::True,
        supported_os: SupportedOsSpec::Explicit(vec![SupportedOs::Win10]),
        ..Default::default()
    };
    manifest.gdi_scaling = false;
    builder = builder.manifest(manifest);

    // Add German purely via ProgrammaticLanguageSource (ZERO .nlf files!).
    let german = ProgrammaticLanguageSource::from_english(1031)
        .name("German")
        .string(NlfStringId::BtnNext, "&Weiter >")
        .string(NlfStringId::BtnInstall, "&Installieren")
        .string(NlfStringId::BtnCancel, "Abbrechen");
    builder
        .add_language_source(&german)
        .expect("register German programmatically");

    // Multi-language LangStrings and LicenseLangStrings (ZERO .nlf files!).
    builder
        .define_lang_string("WelcomeLog", 1033, "Starting Acme Studio installation...")
        .define_lang_string("WelcomeLog", 1031, "Acme Studio Installation wird gestartet...")
        .define_license_lang_string("AppLicense", 1033, "MIT License (English)\r\nCopyright 2026 Acme.")
        .define_license_lang_string("AppLicense", 1031, "MIT-Lizenz (Deutsch)\r\nCopyright 2026 Acme.");
    builder = builder.license_lang_string("AppLicense");

    // Declare user variables (indices start at INST_BASE_VARS_NUM = 32).
    let idx_log = builder
        .declare_global_var("InstallLogPath")
        .expect("declare global var");
    let idx_custom = builder
        .declare_section_var("ScratchDir")
        .expect("declare section var");
    assert_eq!(idx_log, INST_BASE_VARS_NUM);
    assert_eq!(idx_custom, INST_BASE_VARS_NUM + 1);

    // Register in-memory datablock assets (ZERO external files needed!).
    let exe_asset = builder.add_asset_bytes(b"MZ\x90\x00FAKE_ACME_EXE_PAYLOAD".to_vec());
    let docs_asset = builder.add_asset_bytes(b"# Acme Studio User Guide\r\nWelcome!".to_vec());
    let plugin_asset = builder.add_asset_bytes_reserved(b"MZ\x90\x00FAKE_PLUGIN_DLL".to_vec());
    let reg_bin_asset = builder.add_asset_bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]);

    builder.add_plugin(PluginSpec {
        name: "AcmeHelper".into(),
        dll_path: None,
        target_arch: Some(TargetArch::X64),
        unicode: Some(true),
        datablock_asset: Some(plugin_asset),
        functions: vec!["CheckEnv".into()],
    });

    // Configure installer program.
    builder.install(|p| {
        let banner_color = p.add_ctl_colors(CtlColorsIr::solid(
            colorref_rgb(255, 255, 255),
            colorref_rgb(24, 64, 128),
        ));

        p.inst_type("Full")
            .inst_type("Minimal")
            .custom_inst_type_text("Custom Setup")
            .page(
                PageBuilder::license()
                    .checkbox_accept("I accept the terms of the License Agreement")
                    .pre_func("LicensePre"),
            )
            .page(PageBuilder::components())
            .page(
                PageBuilder::directory()
                    .dir_var(VarRef::instdir())
                    .dir_verify(DirVerifyMode::Auto),
            )
            .page(PageBuilder::inst_files())
            .callback(CallbackKind::OnInit, |c| {
                c.str_cpy(VarRef::user("InstallLogPath"), "$TEMP\\acme_install.log")
                    .set_reg_view(RegView::View64)
                    .set_shell_var_context(ShellVarContext::All)
                    .get_win_ver(VarRef::r0(), WinVerField::Major)
                    .int_cmp(
                        VarRef::r0(),
                        "10",
                        JumpTarget::label("win_ok"),
                        JumpTarget::label("win_old"),
                        JumpTarget::label("win_ok"),
                    )
                    .label("win_old")
                    .detail_print("Running on older Windows version")
                    .label("win_ok")
                    .ret();
            })
            .callback(CallbackKind::OnGuiInit, |c| {
                c.get_dlg_item(VarRef::r1(), "$HWNDPARENT", "1028")
                    .set_ctl_colors("$R1", banner_color)
                    .ret();
            })
            .function("LicensePre", |c| {
                c.detail_print("$(WelcomeLog)").ret();
            })
            .function("VerifyInstallDir", |c| {
                c.if_file_exists(
                    "$INSTDIR\\AcmeStudio.exe",
                    JumpTarget::label("already_present"),
                    JumpTarget::label("fresh"),
                )
                .label("already_present")
                .detail_print("Upgrading existing installation...")
                .goto_label("done")
                .label("fresh")
                .detail_print("Performing fresh installation...")
                .label("done")
                .ret();
            })
            .section_group("Acme Suite", true, |g| {
                g.section("Core Application", |s| {
                    s.id("SEC_CORE")
                        .read_only()
                        .bold()
                        .inst_types(&[0, 1])
                        .extra_size_kb(64)
                        .body(|c| {
                            c.call_fn("VerifyInstallDir")
                                .set_details_print(DetailsPrintMode::Both)
                                .set_out_path("$INSTDIR")
                                .extract_file("AcmeStudio.exe", exe_asset, OverwriteMode::On)
                                .write_reg_str(
                                    RegRoot::Hklm64,
                                    "Software\\Acme\\Studio",
                                    "InstallDir",
                                    "$INSTDIR",
                                )
                                .write_reg_dword(
                                    RegRoot::Hklm64,
                                    "Software\\Acme\\Studio",
                                    "VersionMajor",
                                    "2",
                                )
                                .write_reg_bin(
                                    RegRoot::Hklm64,
                                    "Software\\Acme\\Studio",
                                    "Signature",
                                    RegBinaryData::Asset(reg_bin_asset),
                                )
                                .create_shortcut_full(
                                    "$SMPROGRAMS\\Acme Studio.lnk",
                                    "$INSTDIR\\AcmeStudio.exe",
                                    Some("--launch".into()),
                                    Some("$INSTDIR\\AcmeStudio.exe".into()),
                                    0,
                                    Some(ShowWindowCmd::ShowNormal),
                                    0,
                                    Some("Acme Studio 2.0".into()),
                                    false,
                                )
                                .section_set(
                                    SectionRef::named("SEC_DOCS"),
                                    SectionSetMode::GetFlags(VarRef::r2()),
                                )
                                .write_uninstaller("$INSTDIR\\Uninstall.exe");
                        });
                })
                .section("Documentation", |s| {
                    s.id("SEC_DOCS").optional().inst_types(&[0]).body(|c| {
                        c.str_cpy(VarRef::user("ScratchDir"), "$INSTDIR\\docs")
                            .set_out_path("$ScratchDir")
                            .extract_file("README.md", docs_asset, OverwriteMode::IfNewer);
                    });
                });
            });
    });

    // Configure uninstaller program.
    builder.uninstall(|p| {
        p.page(PageBuilder::uninst_confirm())
            .page(PageBuilder::inst_files())
            .callback(CallbackKind::OnInit, |c| {
                c.message_box(
                    MessageBoxFlags::MB_YESNO | MessageBoxFlags::MB_ICONQUESTION,
                    "Remove Acme Studio?",
                    Some((MessageBoxReturn::IdYes, JumpTarget::label("proceed"))),
                    None,
                )
                .abort(Some("Uninstall cancelled by user."))
                .label("proceed")
                .ret();
            })
            .section("Uninstall", |s| {
                s.id("UNSEC_MAIN").body(|c| {
                    c.delete_file("$SMPROGRAMS\\Acme Studio.lnk", false)
                        .delete_file("$INSTDIR\\AcmeStudio.exe", false)
                        .delete_file("$INSTDIR\\docs\\README.md", false)
                        .rm_dir("$INSTDIR\\docs", false, false)
                        .delete_file("$INSTDIR\\Uninstall.exe", false)
                        .rm_dir("$INSTDIR", false, false)
                        .delete_reg_key(RegRoot::Hklm64, "Software\\Acme\\Studio", false, false);
                });
            });
    });

    builder
        .build_validated()
        .expect("pure-Rust installer IR should validate cleanly")
}

#[test]
fn pure_rust_builder_installer_and_uninstaller() {
    let ir = build_rich_pure_rust_installer();

    // Config & header flag checks
    assert_eq!(ir.config.name, "Acme Studio");
    assert_eq!(ir.config.out_file, PathBuf::from("dist/AcmeStudioSetup.exe"));
    assert!(ir.config.unicode);
    assert_eq!(ir.config.target_arch, TargetArch::X64);
    assert_eq!(ir.config.compression, CompressionMethod::Lzma);
    assert!(ir.config.solid);
    assert_eq!(ir.config.dict_size_mb, 16);
    assert_eq!(ir.config.common_flags & CH_FLAGS_AUTO_CLOSE, 0);

    // Languages: built-in English (1033) + programmatic German (1031), zero .nlf files!
    assert_eq!(ir.languages.language_count(), 2);
    assert!(ir.languages.contains_language(1033));
    assert!(ir.languages.contains_language(1031));
    assert_eq!(
        ir.languages.resolve_lang_string("WelcomeLog", 1031).value,
        "Acme Studio Installation wird gestartet..."
    );

    // Variables: 32 built-ins + 2 user vars
    assert_eq!(ir.variables.user_var_count(), 2);
    assert_eq!(ir.variables.total_var_count(), 34);
    assert_eq!(ir.variables.resolve(&VarRef::instdir()), Some(21));
    assert_eq!(
        ir.variables.resolve(&VarRef::user("installlogpath")),
        Some(32)
    );
    assert_eq!(ir.variables.resolve(&VarRef::user("ScratchDir")), Some(33));

    // Install program layout
    assert_eq!(ir.install.pages.len(), 4);
    assert_eq!(ir.install.pages[0].kind, PageKind::License);
    assert_eq!(
        ir.install.pages[0].effective_dlg_id(),
        rsis::pe::IDD_LICENSE_FSCB as i32
    );
    assert_eq!(ir.install.sections.len(), 4); // GroupStart, Core, Docs, GroupEnd
    assert!(ir.install.sections[0].is_group_start());
    assert!(ir.install.sections[3].is_group_end());
    assert_eq!(ir.install.sections[1].flags & (SF_SELECTED | SF_RO), SF_SELECTED | SF_RO);
    assert!(ir.install.get_callback(CallbackKind::OnInit, false).is_some());
    assert!(ir.install.get_callback(CallbackKind::OnGuiInit, false).is_some());

    // Uninstall program layout
    let uninst = ir.uninstall.as_ref().expect("uninstaller present");
    assert_eq!(uninst.pages.len(), 2);
    assert_eq!(uninst.pages[0].kind, PageKind::UninstConfirm);
    assert!(uninst.get_callback(CallbackKind::OnInit, true).is_some());

    // Datablock assets & plugins
    assert_eq!(ir.datablock.len(), 4);
    assert!(ir.datablock[2].reserve);
    assert_eq!(ir.plugins.len(), 1);

    // Manifest & version info lower cleanly into rsis::pe builders
    let manifest_xml = ir
        .resources
        .manifest
        .to_builder()
        .expect("valid manifest")
        .generate();
    assert!(manifest_xml.contains("requireAdministrator"));
    assert!(manifest_xml.contains("PerMonitorV2"));
    assert!(manifest_xml.contains("longPathAware"));

    let vi_builder = ir
        .resources
        .version_info
        .as_ref()
        .unwrap()
        .to_builder()
        .expect("valid version info");
    assert_eq!(vi_builder.fixed_info().product_version_quad(), (2, 0, 1, 0));
    assert_eq!(
        vi_builder.find_key(1033, "ProductName"),
        Some("Acme Studio")
    );
}

#[test]
fn ir_json_frontend_roundtrip_memory_and_disk() {
    let original = build_rich_pure_rust_installer();
    let frontend = IrJsonFrontend::new();

    assert_eq!(frontend.kind(), FrontendKind::IrJson);
    assert_eq!(
        FrontendKind::from_path(&PathBuf::from("installer.ir.json")),
        Some(FrontendKind::IrJson)
    );
    assert_eq!(
        FrontendKind::from_path(&PathBuf::from("installer.nsi")),
        Some(FrontendKind::Nsi)
    );

    // In-memory JSON roundtrip (including UTF-8 BOM stripping)
    let json = IrJsonFrontend::to_json_pretty(&original).expect("serialize IR to pretty JSON");
    let with_bom = format!("\u{FEFF}{json}");
    let loaded_mem = frontend
        .load_str(&with_bom, "mem.ir.json", &FrontendOptions::default())
        .expect("load IR from JSON string");
    assert_eq!(loaded_mem, original);

    // Disk save + load via tempfile
    let tmp = tempfile::tempdir().expect("create temp dir");
    let ir_path = tmp.path().join("acme.ir.json");
    frontend.save(&original, &ir_path).expect("save IR to disk");

    let input = FrontendInput::file(&ir_path);
    assert_eq!(input.kind(), Some(FrontendKind::IrJson));

    let loaded_disk = frontend
        .load_default(&ir_path)
        .expect("load IR from disk");
    assert_eq!(loaded_disk, original);

    // Test out_file_override option
    let opts = FrontendOptions {
        out_file_override: Some(PathBuf::from("custom_out.exe")),
        ..Default::default()
    };
    let overridden = frontend
        .load(&ir_path, &opts)
        .expect("load with out_file_override");
    assert_eq!(overridden.config.out_file, PathBuf::from("custom_out.exe"));
}

#[test]
fn validation_catches_invalid_ir_errors() {
    // 1. Broken label reference
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body.push(IrStmt::Instruction(IrInstruction::Goto {
        target: JumpTarget::Label("missing_label".into()),
    }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidLabel { ref label, .. }) if label == "missing_label"
    ));

    // 2. Duplicate local label
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body.push(IrStmt::Label("dup".into()));
    sec.body.push(IrStmt::Label("DUP".into()));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::DuplicateLabel { .. })
    ));

    // 3. Invalid datablock index
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body
        .push(IrStmt::Instruction(IrInstruction::ExtractFile {
            output_name: "foo.dll".into(),
            asset: DatablockRef(99),
            overwrite: OverwriteMode::On,
            allow_skip_files: true,
            timestamp: None,
        }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidDatablockAsset { index: 99, len: 0, .. })
    ));

    // 4. Unmatched SectionGroupEnd
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.install.sections.push(SectionIr::group_end());
    assert!(matches!(
        ir.validate(),
        Err(IrError::UnbalancedSectionGroup { .. })
    ));

    // 5. Unclosed SectionGroup
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.install
        .sections
        .push(SectionIr::group_start("Unclosed", true));
    ir.install.sections.push(SectionIr::new("Child"));
    assert!(matches!(
        ir.validate(),
        Err(IrError::UnbalancedSectionGroup { .. })
    ));

    // 6. Conflicting SF_SECGRP | SF_SECGRPEND on one section
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut bad_sec = SectionIr::new("Broken");
    bad_sec.flags = SF_SECGRP | SF_SECGRPEND;
    ir.install.sections.push(bad_sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidSectionConfig { .. })
    ));

    // 7. Too many InstTypes (> 32)
    let mut ir = InstallerIr::new("Test", "out.exe");
    for i in 0..=NSIS_MAX_INST_TYPES {
        ir.install.inst_types.push(format!("Type {i}"));
    }
    assert!(matches!(
        ir.validate(),
        Err(IrError::TooManyInstTypes { count: 33, max: 32, .. })
    ));

    // 8. Undefined page callback function
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.install
        .pages
        .push(PageBuilder::license().pre_func("NoSuchFn").build());
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidFunction { ref function, .. }) if function == "NoSuchFn"
    ));

    // 9. Undeclared user variable
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body
        .push(IrStmt::Instruction(IrInstruction::AssignVar {
            target: VarRef::user("UndeclaredVar"),
            value: "abc".into(),
            max_len: None,
            start_offset: None,
            unsafe_write: false,
        }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidVariable { ref name, .. }) if name == "$UndeclaredVar"
    ));

    // 10. Invalid CtlColors index
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body
        .push(IrStmt::Instruction(IrInstruction::SetCtlColors {
            hwnd: "$0".into(),
            colors_index: 3,
        }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidCtlColors { index: 3, len: 0, .. })
    ));

    // 11. Invalid symbolic section reference
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body
        .push(IrStmt::Instruction(IrInstruction::SectionSet {
            section: SectionRef::named("NO_SUCH_SEC"),
            mode: SectionSetMode::GetFlags(VarRef::r0()),
        }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidSection { ref section, .. }) if section == "NO_SUCH_SEC"
    ));

    // 12. Unicode-only opcode in ANSI installer
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.config.unicode = false;
    let mut sec = SectionIr::new("Main");
    sec.body
        .push(IrStmt::Instruction(IrInstruction::FileWriteUtf16Le {
            handle: VarRef::r0(),
            data: "hi".into(),
            write_word: false,
            write_bom: false,
        }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::UnicodeOnlyOpcodeInAnsi {
            opcode: "EW_FPUTWS",
            ..
        })
    ));

    // 13. 64-bit Int64Fmt on x86 target
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.config.target_arch = TargetArch::X86;
    let mut sec = SectionIr::new("Main");
    sec.body.push(IrStmt::Instruction(IrInstruction::IntFmt {
        output: VarRef::r0(),
        format: "%I64d".into(),
        input: "123".into(),
        mode: IntFmtMode::Int64,
    }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::Require64BitTarget { .. })
    ));

    // 14. ANSI on X64 target
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.config.target_arch = TargetArch::X64;
    ir.config.unicode = false;
    assert!(matches!(
        ir.validate(),
        Err(IrError::AnsiNotSupportedOnArch)
    ));

    // 15. WriteUninstaller without uninstall program
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body
        .push(IrStmt::Instruction(IrInstruction::WriteUninstaller {
            path: "$INSTDIR\\uninst.exe".into(),
        }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::MissingUninstallerProgram { .. })
    ));

    // 16. WriteUninstaller inside uninstaller program
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut uninst = rsis::ir::ProgramIr::new();
    let mut usec = SectionIr::new("Uninstall");
    usec.body
        .push(IrStmt::Instruction(IrInstruction::WriteUninstaller {
            path: "bad.exe".into(),
        }));
    uninst.sections.push(usec);
    ir.uninstall = Some(uninst);
    assert!(matches!(
        ir.validate(),
        Err(IrError::WriteUninstallerInUninstaller { .. })
    ));

    // 17. Shortcut icon index overflow (> CS_II_MAX = 4095)
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body
        .push(IrStmt::Instruction(IrInstruction::CreateShortcut {
            link_path: "$DESKTOP\\a.lnk".into(),
            target_path: "$INSTDIR\\a.exe".into(),
            parameters: None,
            icon_file: None,
            icon_index: (CS_II_MAX + 1) as u16,
            show_cmd: None,
            hotkey: 0,
            description: None,
            no_working_dir: false,
        }));
    ir.install.sections.push(sec);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidShortcutIconIndex { .. })
    ));

    // 18. Undefined LicenseLangString
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.resources.license_data = Some(LicenseData::LangString("MissingLicense".into()));
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidLicenseLangString { ref name }) if name == "MissingLicense"
    ));

    // 19. Empty out_file + multiple errors via validate_all()
    let mut ir = InstallerIr::new("Test", "");
    ir.config.compress_level = 99;
    let all_errs = ir.validate_all();
    assert!(all_errs.iter().any(|e| matches!(e, IrError::EmptyOutFile)));
    assert!(all_errs
        .iter()
        .any(|e| matches!(e, IrError::InvalidCompressionLevel(99))));
}

#[test]
fn builtin_variables_and_global_labels_validation() {
    // Verify all 32 BuiltinVars match rsis::format indices 0..32
    assert_eq!(BuiltinVar::ALL.len(), INST_BASE_VARS_NUM as usize);
    for (idx, var) in BuiltinVar::ALL.iter().enumerate() {
        assert_eq!(var.index(), idx as u16);
        assert_eq!(BuiltinVar::from_index(idx as u16), Some(*var));
        assert_eq!(BuiltinVar::from_name(var.name()), Some(*var));
        assert_eq!(
            BuiltinVar::from_name(&format!("${}", var.name())),
            Some(*var)
        );
    }

    // Verify user variable collision with built-in is rejected
    let mut builder = InstallerIrBuilder::new("Test", "out.exe");
    assert!(matches!(
        builder.declare_var("INSTDIR", VarScope::Global),
        Err(IrError::InvalidVariableDecl { .. })
    ));

    // Verify cross-function global label (starting with `.`) validates cleanly!
    builder.install(|p| {
        p.section("Main", |s| {
            s.body(|c| {
                c.goto_label(".shared_exit").ret();
            });
        })
        .function("Cleanup", |c| {
            c.label(".shared_exit")
                .detail_print("Reached global label")
                .ret();
        });
    });
    let ir = builder
        .build_validated()
        .expect("global label jump across section/function should validate");
    assert_eq!(ir.install.sections.len(), 1);
}

#[test]
fn helper_encodings_match_nsis_semantics() {
    // RegRoot raw encodings
    assert_eq!(RegRoot::Hkcr.to_nsis_raw(), 0x8000_0000);
    assert_eq!(RegRoot::Hkcu.to_nsis_raw(), 0x8000_0001);
    assert_eq!(RegRoot::Hklm.to_nsis_raw(), 0x8000_0002);
    assert_eq!(RegRoot::Hklm32.to_nsis_raw(), 0xC000_0002);
    assert_eq!(RegRoot::Hklm64.to_nsis_raw(), 0xA000_0002);
    assert_eq!(RegRoot::ShCtx.to_nsis_raw(), 0x0000_0000);
    assert_eq!(RegRoot::parse_nsis("HKEY_LOCAL_MACHINE"), Some(RegRoot::Hklm));
    assert_eq!(RegRoot::parse_nsis("SHCTX64"), Some(RegRoot::ShCtx64));

    // FlagValue & ExecFlagId convenience constructors
    let set_rv = IrInstruction::set_reg_view(RegView::View64);
    assert_eq!(set_rv.opcode(), Opcode::SetFlag);
    assert_eq!(
        set_rv,
        IrInstruction::SetFlag {
            flag: ExecFlagId::AlterRegView,
            value: FlagValue::RegView(RegView::View64),
        }
    );

    // StringExpr LangString extraction
    let expr = StringExpr::from("Prefix $(Welcome) and $(^Name) $$literal");
    assert_eq!(
        expr.referenced_lang_strings(),
        vec!["Welcome".to_string(), "^Name".to_string()]
    );
}
