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
use rsis::format::header::{
    CallbackKind, CH_FLAGS_AUTO_CLOSE, CH_FLAGS_NO_ROOT_DIR, NSIS_MAX_INST_TYPES,
};
use rsis::format::opcode::{Opcode, CS_II_MAX};
use rsis::format::page::PageWndProc;
use rsis::format::section::{SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED};
use rsis::format::strings::{builtin_var_index, INST_BASE_VARS_NUM};
use rsis::format::ui::BgFont;
use rsis::ir::{
    colorref_from_nsis_rgb, colorref_rgb, is_shell_constant, AddResourceMode, BrandingImageSpec,
    BrandingTrimMode, BuiltinVar, CallTarget, CompressMode, CrcCheckMode, CtlColorsIr,
    DatablockAsset, DatablockRef, DatablockSource, DelRegAction, DetailsPrintMode, DirVerifyMode,
    DllCallMode, FileAttributes, FileOpenMode, FileSeekOrigin, FileTimestamp, FlagValue,
    FrontendInput, FrontendKind, FrontendOptions, FunctionIr, FunctionRef, GetOsInfoOp,
    ImageControlTarget, ImageId, ImageType, IniWriteAction, InstTypeSetMode, InstallColorsSpec,
    InstallerConfig, InstallerFrontend, InstallerIr, InstallerIrBuilder, IntCmpWidth, IntFmtMode,
    IntOpKind, IrError, IrInstruction, IrJsonFrontend, IrStmt, JumpTarget, LayoutUnit,
    LicenseBgColor, LicenseData, ManifestSpec, MessageBoxFlags, MessageBoxReturn, OverwriteMode,
    PageBuilder, PageIr, PageKind, PluginSpec, ProgramIr, PushPopOp, RegBinaryData, RegRoot,
    RegView, RegWriteValue, ResourcePatch, ResourcePatchData, ResourcePatchId, SectionIr,
    SectionRef, SectionSetMode, SendMessageParam, ShellVarContext, ShowDetailsMode, ShowWindowCmd,
    ShowWindowState, SilentInstallMode, SpaceTexts, StringExpr, SupportedOsSpec, TargetArch,
    UiDialogTarget, UserVarDecl, VarRef, VarScope, VariableTable, VersionInfoSpec, WinVerField,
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
            add_size: true,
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
            allow_error_ui: false,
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
    let mut expected_disk = original.clone();
    expected_disk.resources.ui_dialog_overrides[0].ui_file = tmp.path().join("ui/modern.exe");
    assert_eq!(loaded_disk, expected_disk);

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
            add_size: true,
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

#[test]
fn config_and_section_semantic_fixes() {
    // 1. compress_options(): solid == true preserves codec even when compress_mode == Off
    let mut cfg = InstallerConfig {
        compression: CompressionMethod::Lzma,
        compress_mode: CompressMode::Off,
        solid: false,
        ..Default::default()
    };
    assert_eq!(cfg.compress_options().method, CompressionMethod::None);

    cfg.solid = true;
    assert_eq!(cfg.compress_options().method, CompressionMethod::Lzma);

    cfg.compress_mode = CompressMode::Auto;
    cfg.solid = false;
    assert_eq!(cfg.compress_options().method, CompressionMethod::Lzma);

    // 2. effective_common_flags(is_uninstall):
    //    CH_FLAGS_AUTO_CLOSE only on installer; CH_FLAGS_NO_ROOT_DIR on BOTH installer & uninstaller.
    let mut cfg = InstallerConfig {
        auto_close: true,
        allow_root_dir: false,
        ..Default::default()
    };
    let inst_flags = cfg.effective_common_flags(false);
    let uninst_flags = cfg.effective_common_flags(true);
    assert_ne!(inst_flags & CH_FLAGS_AUTO_CLOSE, 0);
    assert_eq!(uninst_flags & CH_FLAGS_AUTO_CLOSE, 0);
    assert_ne!(inst_flags & CH_FLAGS_NO_ROOT_DIR, 0);
    assert_ne!(uninst_flags & CH_FLAGS_NO_ROOT_DIR, 0);

    cfg.allow_root_dir = true;
    assert_eq!(cfg.effective_common_flags(false) & CH_FLAGS_NO_ROOT_DIR, 0);
    assert_eq!(cfg.effective_common_flags(true) & CH_FLAGS_NO_ROOT_DIR, 0);

    // 3. SectionIr::group_end() and SectionIr::hidden() flags + inst_types_mask
    let end = SectionIr::group_end();
    assert_eq!(end.flags, SF_SELECTED | SF_SECGRPEND);
    assert_eq!(end.inst_types_mask, u32::MAX);

    let hidden = SectionIr::hidden();
    assert_eq!(hidden.name, "");
    assert_eq!(hidden.flags, SF_SELECTED);
    assert_eq!(hidden.inst_types_mask, u32::MAX);

    // ProgramBuilder::hidden_section() matches SectionIr::hidden()
    let mut b = InstallerIrBuilder::new("HiddenTest", "out.exe");
    b.install(|p| {
        p.hidden_section(|s| {
            s.body(|c| {
                c.nop();
            });
        });
    });
    let ir = b.build_validated().expect("hidden section validates");
    assert_eq!(ir.install.sections[0].inst_types_mask, u32::MAX);
    assert_eq!(ir.install.sections[0].flags, SF_SELECTED);
}

#[test]
fn ir_expressiveness_additions_and_serde_defaults() {
    // 1. ExtractFile::add_size defaults to true when omitted and roundtrips false
    let extract_no_size = IrInstruction::ExtractFile {
        output_name: "$PLUGINSDIR\\System.dll".into(),
        asset: DatablockRef(0),
        overwrite: OverwriteMode::On,
        allow_skip_files: false,
        timestamp: None,
        add_size: false,
    };
    let json = serde_json::to_string(&extract_no_size).unwrap();
    let decoded: IrInstruction = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, extract_no_size);

    let legacy_extract_json = r#"{
        "ExtractFile": {
            "output_name": "app.exe",
            "asset": 0
        }
    }"#;
    let decoded_default: IrInstruction = serde_json::from_str(legacy_extract_json).unwrap();
    assert!(matches!(
        decoded_default,
        IrInstruction::ExtractFile {
            add_size: true,
            allow_skip_files: true,
            ..
        }
    ));

    // 2. ShellExec::allow_error_ui defaults to false and roundtrips true
    let shell_with_ui = IrInstruction::ShellExec {
        verb: "open".into(),
        file: "readme.txt".into(),
        parameters: None,
        show_cmd: ShowWindowCmd::ShowNormal,
        wait: false,
        see_mask_flags: 0,
        allow_error_ui: true,
    };
    let json = serde_json::to_string(&shell_with_ui).unwrap();
    let decoded: IrInstruction = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, shell_with_ui);

    let legacy_shell_json = r#"{
        "ShellExec": {
            "verb": "open",
            "file": "https://example.com"
        }
    }"#;
    let decoded_shell: IrInstruction = serde_json::from_str(legacy_shell_json).unwrap();
    assert!(matches!(
        decoded_shell,
        IrInstruction::ShellExec {
            allow_error_ui: false,
            ..
        }
    ));

    // 3. CallTarget::Relative(i32) validates cleanly and roundtrips
    let mut b = InstallerIrBuilder::new("RelCall", "out.exe");
    b.install(|p| {
        p.section("Main", |s| {
            s.body(|c| {
                c.call_relative(2).nop().call_relative(-1).ret();
            });
        });
    });
    let ir = b.build_validated().expect("relative calls validate");
    assert_eq!(
        ir.install.sections[0].body[0],
        IrStmt::Instruction(IrInstruction::Call {
            target: CallTarget::Relative(2),
        })
    );
    let json = IrJsonFrontend::to_json_pretty(&ir).unwrap();
    let reloaded = IrJsonFrontend::from_json(&json).unwrap();
    assert_eq!(reloaded, ir);

    // 4. LayoutUnit + BrandingImageSpec::unit
    let branding_dlu = BrandingImageSpec {
        position: BrandingPosition::Top,
        size: 40,
        padding: Some(2),
        unit: LayoutUnit::DialogUnits,
    };
    let json = serde_json::to_string(&branding_dlu).unwrap();
    assert_eq!(
        serde_json::from_str::<BrandingImageSpec>(&json).unwrap(),
        branding_dlu
    );
    let legacy_branding_json = r#"{"position":"Left","size":120}"#;
    let decoded_branding: BrandingImageSpec = serde_json::from_str(legacy_branding_json).unwrap();
    assert_eq!(decoded_branding.unit, LayoutUnit::Pixels);

    // 5. AddResourceMode on ResourcePatch::Add (all variants + default Overwrite)
    for mode in [
        AddResourceMode::FailIfExists,
        AddResourceMode::ReplaceOnly,
        AddResourceMode::Overwrite,
    ] {
        let patch = ResourcePatch::Add {
            res_type: ResourcePatchId::Id(10),
            res_name: ResourcePatchId::Name("BLOB".into()),
            lang_id: 1033,
            data: ResourcePatchData::Bytes(vec![1, 2, 3]),
            mode,
        };
        let j = serde_json::to_string(&patch).unwrap();
        assert_eq!(serde_json::from_str::<ResourcePatch>(&j).unwrap(), patch);
    }
    let omitted_mode_json = r#"{
        "Add": {
            "res_type": {"Id": 10},
            "res_name": {"Name": "BLOB"},
            "lang_id": 1033,
            "data": {"Bytes": [4, 5]}
        }
    }"#;
    let decoded_patch: ResourcePatch = serde_json::from_str(omitted_mode_json).unwrap();
    assert!(matches!(
        decoded_patch,
        ResourcePatch::Add {
            mode: AddResourceMode::Overwrite,
            ..
        }
    ));
}

#[test]
fn ir_json_frontend_resolves_relative_paths_and_arch_override() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let project_dir = tmp.path().join("project");
    let override_base = tmp.path().join("custom_base");
    let abs_dir = tmp.path().join("absolute_assets");
    std::fs::create_dir_all(&project_dir).unwrap();
    let abs_icon = abs_dir.join("abs.ico");

    let mut b = InstallerIrBuilder::new("PathResolve", "dist/out.exe")
        .unicode(false)
        .target_arch(TargetArch::X86)
        .icon("assets/app.ico")
        .uninstall_icon(&abs_icon)
        .check_bitmap("assets/checks.bmp")
        .ui_file("ui/default.exe")
        .change_ui(UiDialogTarget::DialogId(105), "ui/inst.exe")
        .license_file("docs/LICENSE.txt")
        .extra_icon(200, "assets/extra.ico", None)
        .resource_patch(ResourcePatch::Add {
            res_type: ResourcePatchId::Id(10),
            res_name: ResourcePatchId::Name("DATA".into()),
            lang_id: 1033,
            data: ResourcePatchData::File(PathBuf::from("res/blob.bin")),
            mode: AddResourceMode::FailIfExists,
        });
    let rel_asset = b.add_asset_path("payload/app.exe");
    let abs_asset_path = abs_dir.join("shared.dll");
    let _abs_asset = b.add_asset_path(&abs_asset_path);
    b.add_plugin(PluginSpec {
        name: "MyPlugin".into(),
        dll_path: Some(PathBuf::from("plugins/MyPlugin.dll")),
        target_arch: None,
        unicode: None,
        datablock_asset: None,
        functions: vec![],
    });
    b.install(|p| {
        p.page(PageBuilder::license().license_data(LicenseData::File(PathBuf::from(
            "docs/page_license.rtf",
        ))))
        .section("Main", |s| {
            s.body(|c| {
                c.extract_file("app.exe", rel_asset, OverwriteMode::On);
            });
        });
    });

    let ir = b.build_validated().expect("initial IR valid");
    let ir_path = project_dir.join("installer.ir.json");
    let frontend = IrJsonFrontend::new();
    frontend.save(&ir, &ir_path).unwrap();

    // 1. Default load resolves relative paths against `.ir.json` parent dir, leaving absolute paths and out_file intact
    let loaded = frontend.load_default(&ir_path).unwrap();
    assert_eq!(loaded.config.out_file, PathBuf::from("dist/out.exe"));
    assert_eq!(
        loaded.datablock[0].source,
        DatablockSource::FilePath(project_dir.join("payload/app.exe"))
    );
    assert_eq!(
        loaded.datablock[1].source,
        DatablockSource::FilePath(abs_asset_path.clone())
    );
    assert_eq!(loaded.resources.icon, Some(project_dir.join("assets/app.ico")));
    assert_eq!(loaded.resources.uninstall_icon, Some(abs_icon.clone()));
    assert_eq!(
        loaded.resources.check_bitmap,
        Some(project_dir.join("assets/checks.bmp"))
    );
    assert_eq!(
        loaded.resources.ui_file,
        Some(project_dir.join("ui/default.exe"))
    );
    assert_eq!(
        loaded.resources.ui_dialog_overrides[0].ui_file,
        project_dir.join("ui/inst.exe")
    );
    assert_eq!(
        loaded.resources.license_data,
        Some(LicenseData::File(project_dir.join("docs/LICENSE.txt")))
    );
    assert_eq!(
        loaded.resources.extra_icons[0].path,
        project_dir.join("assets/extra.ico")
    );
    assert!(matches!(
        &loaded.resources.resource_patches[0],
        ResourcePatch::Add {
            data: ResourcePatchData::File(p),
            ..
        } if *p == project_dir.join("res/blob.bin")
    ));
    assert_eq!(
        loaded.install.pages[0].license_data,
        Some(LicenseData::File(project_dir.join("docs/page_license.rtf")))
    );
    assert_eq!(
        loaded.plugins[0].dll_path,
        Some(project_dir.join("plugins/MyPlugin.dll"))
    );

    // 2. Explicit `options.base_dir` overrides `.ir.json` parent dir, and `target_arch_override: X64` promotes to Unicode X64
    let opts = FrontendOptions {
        base_dir: Some(override_base.clone()),
        target_arch_override: Some(TargetArch::X64),
        ..Default::default()
    };
    let loaded_custom = frontend.load(&ir_path, &opts).unwrap();
    assert_eq!(loaded_custom.config.target_arch, TargetArch::X64);
    assert!(loaded_custom.config.unicode);
    assert_eq!(
        loaded_custom.resources.icon,
        Some(override_base.join("assets/app.ico"))
    );
    assert_eq!(
        loaded_custom.datablock[0].source,
        DatablockSource::FilePath(override_base.join("payload/app.exe"))
    );
}

#[test]
fn strict_validation_readonly_vars_and_instruction_rules() {
    let make_with_inst = |inst: IrInstruction| {
        let mut ir = InstallerIr::new("Test", "out.exe");
        let mut sec = SectionIr::new("Main");
        sec.body.push(IrStmt::Label("lbl".into()));
        sec.body.push(IrStmt::Instruction(inst));
        ir.install.sections.push(sec);
        ir.install.functions.insert("Fn".into(), FunctionIr::new("Fn"));
        ir
    };

    // Read-only built-in writes rejected across instruction families
    let readonly_cases: Vec<IrInstruction> = vec![
        IrInstruction::AssignVar {
            target: VarRef::temp(),
            value: "x".into(),
            max_len: None,
            start_offset: None,
            unsafe_write: false,
        },
        // Even if encoded as VarRef::User("TEMP"), it resolves to BuiltinVar::Temp and is rejected!
        IrInstruction::AssignVar {
            target: VarRef::User("TEMP".into()),
            value: "x".into(),
            max_len: None,
            start_offset: None,
            unsafe_write: false,
        },
        IrInstruction::StrLen {
            output: VarRef::plugins_dir(),
            input: "abc".into(),
        },
        IrInstruction::IntOp {
            output: VarRef::exe_path(),
            lhs: "1".into(),
            rhs: Some("2".into()),
            op: IntOpKind::Add,
        },
        IrInstruction::IntFmt {
            output: VarRef::exe_file(),
            format: "%d".into(),
            input: "1".into(),
            mode: IntFmtMode::Int32,
        },
        IrInstruction::ReadRegStr {
            output: VarRef::hwnd_parent(),
            root: RegRoot::Hkcu,
            subkey: "Software\\A".into(),
            value_name: "V".into(),
            as_dword: false,
        },
        IrInstruction::ReadIniStr {
            output: VarRef::click(),
            ini_file: "a.ini".into(),
            section: "S".into(),
            key: "K".into(),
        },
        IrInstruction::ReadEnvStr {
            output: VarRef::temp(),
            input: "PATH".into(),
            fail_if_unexpanded: true,
        },
        IrInstruction::ReadEnvStr {
            output: VarRef::temp(),
            input: "%PATH%".into(),
            fail_if_unexpanded: false,
        },
        IrInstruction::PushPop(PushPopOp::Pop(VarRef::temp())),
        IrInstruction::PushPop(PushPopOp::ExchVar(VarRef::plugins_dir())),
        IrInstruction::FindFirst {
            handle_output: VarRef::temp(),
            filename_output: VarRef::r0(),
            filespec: "*.*".into(),
        },
        IrInstruction::FindNext {
            handle: VarRef::r0(),
            filename_output: VarRef::temp(),
        },
        IrInstruction::FileOpen {
            handle_output: VarRef::temp(),
            path: "a.txt".into(),
            mode: FileOpenMode::Read,
        },
        IrInstruction::FileRead {
            handle: VarRef::r0(),
            output: VarRef::temp(),
            max_len: None,
            read_byte: false,
        },
        IrInstruction::FileReadUtf16Le {
            handle: VarRef::r0(),
            output: VarRef::temp(),
            max_len: None,
            read_word: false,
        },
        IrInstruction::FileSeek {
            handle: VarRef::r0(),
            offset: "0".into(),
            origin: FileSeekOrigin::Set,
            position_output: Some(VarRef::temp()),
        },
        IrInstruction::GetFullPathName {
            output: VarRef::temp(),
            input: ".".into(),
            short_name: false,
        },
        IrInstruction::SearchPath {
            output: VarRef::temp(),
            filename: "cmd.exe".into(),
        },
        IrInstruction::GetTempFileName {
            output: VarRef::temp(),
            base_dir: "$TEMP".into(),
        },
        IrInstruction::GetFileTime {
            file: "a.exe".into(),
            high_output: VarRef::r0(),
            low_output: VarRef::temp(),
        },
        IrInstruction::GetDllVersion {
            file: "a.dll".into(),
            high_output: VarRef::temp(),
            low_output: VarRef::r0(),
            product_version: false,
        },
        IrInstruction::GetLabelAddr {
            output: VarRef::temp(),
            target: JumpTarget::Relative(0),
        },
        IrInstruction::GetFunctionAddr {
            output: VarRef::temp(),
            function: FunctionRef::new("Fn"),
        },
        IrInstruction::SectionSet {
            section: SectionRef::Index(0),
            mode: SectionSetMode::GetFlags(VarRef::temp()),
        },
        IrInstruction::InstTypeSet {
            mode: InstTypeSetMode::GetText {
                index: "0".into(),
                output: VarRef::temp(),
            },
        },
        IrInstruction::GetOsInfo {
            output: VarRef::temp(),
            op: GetOsInfoOp::WinVer(WinVerField::Major),
        },
        IrInstruction::GetFlag {
            output: VarRef::temp(),
            flag: ExecFlagId::ErrLvl,
        },
        IrInstruction::Execute {
            command_line: "cmd.exe".into(),
            wait: true,
            exit_code_output: Some(VarRef::temp()),
        },
    ];

    for inst in readonly_cases {
        let ir = make_with_inst(inst.clone());
        assert!(
            matches!(ir.validate(), Err(IrError::ReadOnlyVariable { .. })),
            "expected ReadOnlyVariable for {inst:?}, got {:?}",
            ir.validate()
        );
    }

    // UnsafeStrCpy (unsafe_write: true) IS permitted on read-only built-ins!
    let unsafe_ok = make_with_inst(IrInstruction::AssignVar {
        target: VarRef::temp(),
        value: "C:\\Temp".into(),
        max_len: None,
        start_offset: None,
        unsafe_write: true,
    });
    assert!(unsafe_ok.validate().is_ok());

    // Read-only built-in used as READ operand (e.g. FileClose, Goto $var, Call $var) IS permitted!
    assert!(make_with_inst(IrInstruction::FileClose {
        handle: VarRef::temp(),
    })
    .validate()
    .is_ok());
    assert!(make_with_inst(IrInstruction::Goto {
        target: JumpTarget::Var(VarRef::hwnd_parent()),
    })
    .validate()
    .is_ok());
    assert!(make_with_inst(IrInstruction::Call {
        target: CallTarget::Var(VarRef::hwnd_parent()),
    })
    .validate()
    .is_ok());

    // DirVar (config & page) rejects read-only built-in
    let mut bad_cfg_dir = InstallerIr::new("Test", "out.exe");
    bad_cfg_dir.config.dir_var = Some(VarRef::temp());
    assert!(matches!(
        bad_cfg_dir.validate(),
        Err(IrError::ReadOnlyVariable { .. })
    ));

    let mut bad_page_dir = InstallerIr::new("Test", "out.exe");
    bad_page_dir
        .install
        .pages
        .push(PageBuilder::directory().dir_var(VarRef::plugins_dir()).build());
    assert!(matches!(
        bad_page_dir.validate(),
        Err(IrError::ReadOnlyVariable { .. })
    ));

    // Binary IntOp without rhs is rejected; unary IntOp without rhs is accepted
    let bad_intop = make_with_inst(IrInstruction::IntOp {
        output: VarRef::r0(),
        lhs: "1".into(),
        rhs: None,
        op: IntOpKind::Add,
    });
    assert!(matches!(
        bad_intop.validate(),
        Err(IrError::InvalidInstruction {
            opcode: "EW_INTOP",
            ..
        })
    ));

    for unary in [IntOpKind::LogicalNot, IntOpKind::BitNot] {
        let ok_unary = make_with_inst(IrInstruction::IntOp {
            output: VarRef::r0(),
            lhs: "1".into(),
            rhs: None,
            op: unary,
        });
        assert!(ok_unary.validate().is_ok());
    }

    // InvalidOpcode is rejected
    let bad_op = make_with_inst(IrInstruction::InvalidOpcode);
    assert!(matches!(
        bad_op.validate(),
        Err(IrError::InvalidInstruction {
            opcode: "EW_INVALID_OPCODE",
            ..
        })
    ));
}

#[test]
fn strict_validation_dict_bounds_functions_vars_labels_sections_and_pages() {
    // 1. dict_size_mb bounds: x86 1..=128, x64 1..=256
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.config.target_arch = TargetArch::X86;
    ir.config.dict_size_mb = 0;
    assert!(matches!(ir.validate(), Err(IrError::InvalidDictSize(0))));
    ir.config.dict_size_mb = 128;
    assert!(ir.validate().is_ok());
    ir.config.dict_size_mb = 129;
    assert!(matches!(ir.validate(), Err(IrError::InvalidDictSize(129))));

    ir.config.target_arch = TargetArch::X64;
    ir.config.unicode = true;
    ir.config.dict_size_mb = 129;
    assert!(ir.validate().is_ok());
    ir.config.dict_size_mb = 256;
    assert!(ir.validate().is_ok());
    ir.config.dict_size_mb = 257;
    assert!(matches!(ir.validate(), Err(IrError::InvalidDictSize(257))));

    // 2. Duplicate function names (case-insensitive)
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.install
        .functions
        .insert("Helper".into(), FunctionIr::new("Helper"));
    ir.install
        .functions
        .insert("helper".into(), FunctionIr::new("helper"));
    assert!(matches!(
        ir.validate(),
        Err(IrError::DuplicateFunction { .. })
    ));

    // 3. Function map key != FunctionIr::name (including case mismatch)
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.install
        .functions
        .insert("Helper".into(), FunctionIr::new("helper"));
    assert!(matches!(
        ir.validate(),
        Err(IrError::FunctionNameMismatch { .. })
    ));

    // 4. Duplicate callbacks (explicit + implicit, and uninstaller alias)
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.install
        .functions
        .insert(".onInit".into(), FunctionIr::new(".onInit"));
    let mut custom_cb = FunctionIr::new("MyInit");
    custom_cb.callback = Some(CallbackKind::OnInit);
    ir.install.functions.insert("MyInit".into(), custom_cb);
    assert!(matches!(
        ir.validate(),
        Err(IrError::DuplicateCallback { .. })
    ));

    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut uninst = ProgramIr::new();
    uninst
        .functions
        .insert("un.onUninstSuccess".into(), FunctionIr::new("un.onUninstSuccess"));
    uninst
        .functions
        .insert("un.onInstSuccess".into(), FunctionIr::new("un.onInstSuccess"));
    ir.uninstall = Some(uninst);
    assert!(matches!(
        ir.validate(),
        Err(IrError::DuplicateCallback { .. })
    ));

    // 5. UserVarDecl names: empty, leading '$', whitespace, NUL, shell constants, duplicates
    assert!(is_shell_constant("PROGRAMFILES"));
    assert!(is_shell_constant("$desktop"));
    assert!(!is_shell_constant("MyCustomVar"));

    for bad_name in ["", "$BadVar", "has space", "has\ttab", "has\0nul", "PROGRAMFILES", "desktop", "INSTDIR"] {
        let mut ir = InstallerIr::new("Test", "out.exe");
        ir.variables.user_vars.push(UserVarDecl {
            name: bad_name.into(),
            scope: VarScope::Global,
        });
        assert!(
            matches!(ir.validate(), Err(IrError::InvalidVariableDecl { .. })),
            "expected InvalidVariableDecl for '{bad_name}'"
        );
    }

    // VariableTable::declare rejects shell constants, whitespace, NUL, and duplicates
    let mut vt = VariableTable::new();
    assert!(matches!(
        vt.declare("PROGRAMFILES", VarScope::Global),
        Err(IrError::InvalidVariableDecl { .. })
    ));
    assert!(matches!(
        vt.declare("has space", VarScope::Global),
        Err(IrError::InvalidVariableDecl { .. })
    ));
    assert!(matches!(
        vt.declare("has\0nul", VarScope::Global),
        Err(IrError::InvalidVariableDecl { .. })
    ));
    assert!(vt.declare("GoodVar", VarScope::Global).is_ok());
    assert!(matches!(
        vt.declare("goodvar", VarScope::Global),
        Err(IrError::InvalidVariableDecl { .. })
    ));

    // 6. Empty labels ("", ".")
    for empty_lbl in ["", "."] {
        let mut ir = InstallerIr::new("Test", "out.exe");
        let mut sec = SectionIr::new("Main");
        sec.body.push(IrStmt::Label(empty_lbl.into()));
        ir.install.sections.push(sec);
        assert!(
            matches!(ir.validate(), Err(IrError::InvalidLabel { .. })),
            "expected InvalidLabel for definition '{empty_lbl}'"
        );
    }

    // 7. Non-empty SectionGroup / SectionGroupEnd bodies
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut grp = SectionIr::group_start("Grp", true);
    grp.body.push(IrStmt::Instruction(IrInstruction::Nop));
    ir.install.sections.push(grp);
    ir.install.sections.push(SectionIr::group_end());
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidSectionConfig { .. })
    ));

    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.install.sections.push(SectionIr::group_start("Grp", true));
    let mut end = SectionIr::group_end();
    end.body.push(IrStmt::Instruction(IrInstruction::Nop));
    ir.install.sections.push(end);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidSectionConfig { .. })
    ));

    // 8. WriteUninstaller when uninstall is Some(ProgramIr) with zero sections
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body
        .push(IrStmt::Instruction(IrInstruction::WriteUninstaller {
            path: "$INSTDIR\\Uninstall.exe".into(),
        }));
    ir.install.sections.push(sec);
    ir.uninstall = Some(ProgramIr::new());
    assert!(matches!(
        ir.validate(),
        Err(IrError::MissingUninstallerProgram { .. })
    ));

    // 9. PageIr::kind contradicting wndproc_id triggers IrError::InvalidPageConfig
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut bad_page = PageIr::new(PageKind::License);
    bad_page.wndproc_id = PageWndProc::Dir;
    ir.install.pages.push(bad_page);
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidPageConfig { .. })
    ));
}

#[test]
fn target_arch_arm64_helpers_validation_and_serde() {
    // 64-bit classification and canonical target / CPU labels
    assert!(!TargetArch::X86.is_64bit());
    assert!(TargetArch::X64.is_64bit());
    assert!(TargetArch::Arm64.is_64bit());

    assert_eq!(TargetArch::X86.nsis_target_name(true), "x86-unicode");
    assert_eq!(TargetArch::X86.nsis_target_name(false), "x86-ansi");
    assert_eq!(TargetArch::X64.nsis_target_name(true), "amd64-unicode");
    assert_eq!(TargetArch::X64.nsis_target_name(false), "amd64-unicode");
    assert_eq!(TargetArch::Arm64.nsis_target_name(true), "arm64-unicode");
    assert_eq!(TargetArch::Arm64.nsis_target_name(false), "arm64-unicode");

    assert_eq!(TargetArch::X86.nsis_cpu_name(), "x86");
    assert_eq!(TargetArch::X64.nsis_cpu_name(), "amd64");
    assert_eq!(TargetArch::Arm64.nsis_cpu_name(), "arm64");

    // Serde roundtrip matches existing PascalCase convention, plus alias deserialization
    let json = serde_json::to_string(&TargetArch::Arm64).unwrap();
    assert_eq!(json, "\"Arm64\"");
    assert_eq!(
        serde_json::from_str::<TargetArch>(&json).unwrap(),
        TargetArch::Arm64
    );
    for alias in ["\"arm64\"", "\"arm64-unicode\"", "\"aarch64\""] {
        assert_eq!(
            serde_json::from_str::<TargetArch>(alias).unwrap(),
            TargetArch::Arm64,
            "alias {alias} should deserialize to TargetArch::Arm64"
        );
    }

    // Validation parity with X64: Unicode required, dict_size_mb 1..=256, 64-bit instructions allowed
    let mut ir = InstallerIr::new("Arm64App", "arm64_setup.exe");
    ir.config.target_arch = TargetArch::Arm64;
    ir.config.unicode = false;
    assert!(matches!(ir.validate(), Err(IrError::AnsiNotSupportedOnArch)));

    ir.config.unicode = true;
    ir.config.dict_size_mb = 0;
    assert!(matches!(ir.validate(), Err(IrError::InvalidDictSize(0))));
    ir.config.dict_size_mb = 129;
    assert!(ir.validate().is_ok());
    ir.config.dict_size_mb = 256;
    assert!(ir.validate().is_ok());
    ir.config.dict_size_mb = 257;
    assert!(matches!(ir.validate(), Err(IrError::InvalidDictSize(257))));

    ir.config.dict_size_mb = 16;
    let mut sec = SectionIr::new("Main");
    sec.body.push(IrStmt::Instruction(IrInstruction::IntFmt {
        output: VarRef::r0(),
        format: "%I64d".into(),
        input: "42".into(),
        mode: IntFmtMode::Int64,
    }));
    sec.body.push(IrStmt::Instruction(IrInstruction::IntCmp {
        lhs: "$R0".into(),
        rhs: "42".into(),
        if_equal: JumpTarget::Next,
        if_less: JumpTarget::Next,
        if_greater: JumpTarget::Next,
        unsigned: false,
        width: IntCmpWidth::Bits64,
    }));
    ir.install.sections.push(sec);
    assert!(ir.validate().is_ok());

    // IrJsonFrontend target_arch_override: Arm64 promotes ANSI IR to Unicode Arm64
    let mut ansi_x86 = InstallerIr::new("Legacy", "out.exe");
    ansi_x86.config.unicode = false;
    let ansi_json = IrJsonFrontend::to_json_pretty(&ansi_x86).unwrap();
    let loaded = IrJsonFrontend::new()
        .load_str(
            &ansi_json,
            "legacy.ir.json",
            &FrontendOptions {
                target_arch_override: Some(TargetArch::Arm64),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(loaded.config.target_arch, TargetArch::Arm64);
    assert!(loaded.config.unicode);
}

#[test]
fn config_file_buf_size_and_source_date_epoch_serde_and_validation() {
    // Defaults are None and omitted from serialized JSON; XPStyle stays off by default
    let default_cfg = InstallerConfig::default();
    assert_eq!(default_cfg.file_buf_size_mb, None);
    assert_eq!(default_cfg.source_date_epoch, None);
    assert!(!default_cfg.xp_style);

    let default_json = serde_json::to_string(&default_cfg).unwrap();
    assert!(!default_json.contains("file_buf_size_mb"));
    assert!(!default_json.contains("source_date_epoch"));

    // Legacy JSON without the new fields deserializes cleanly
    let legacy_cfg_json = r#"{"out_file":"legacy.exe"}"#;
    let decoded_legacy: InstallerConfig = serde_json::from_str(legacy_cfg_json).unwrap();
    assert_eq!(decoded_legacy.file_buf_size_mb, None);
    assert_eq!(decoded_legacy.source_date_epoch, None);
    assert!(!decoded_legacy.xp_style);

    // Builder setters + JSON roundtrip
    let ir = InstallerIrBuilder::new("Repro", "repro.exe")
        .file_buf_size_mb(64)
        .source_date_epoch(1_700_000_000)
        .build_validated()
        .expect("valid file_buf_size_mb and source_date_epoch");
    assert_eq!(ir.config.file_buf_size_mb, Some(64));
    assert_eq!(ir.config.source_date_epoch, Some(1_700_000_000));

    let json = IrJsonFrontend::to_json_pretty(&ir).unwrap();
    assert!(json.contains("\"file_buf_size_mb\": 64"));
    assert!(json.contains("\"source_date_epoch\": 1700000000"));
    let roundtripped = IrJsonFrontend::from_json(&json).unwrap();
    assert_eq!(roundtripped, ir);

    // file_buf_size_mb == Some(0) is rejected; Some(1) and negative/zero epoch are valid
    let mut bad = InstallerIr::new("BadBuf", "out.exe");
    bad.config.file_buf_size_mb = Some(0);
    assert!(matches!(
        bad.validate(),
        Err(IrError::InvalidFileBufSize(0))
    ));

    bad.config.file_buf_size_mb = Some(1);
    bad.config.source_date_epoch = Some(0);
    assert!(bad.validate().is_ok());
}

#[test]
fn datablock_asset_per_asset_fields_legacy_json_and_validation() {
    // Legacy JSON without per-asset compression/uninstaller fields deserializes cleanly
    let legacy_json = r#"{
        "source": {"Bytes": [1, 2, 3, 4]},
        "reserve": true,
        "no_compress": true
    }"#;
    let legacy: DatablockAsset = serde_json::from_str(legacy_json).unwrap();
    assert!(legacy.reserve);
    assert!(legacy.no_compress);
    assert_eq!(legacy.compress_mode, None);
    assert_eq!(legacy.datablock_optimize, None);
    assert_eq!(legacy.compress_level, None);
    assert!(!legacy.for_uninstaller);
    assert_eq!(
        legacy.effective_compress_mode(CompressMode::Auto),
        CompressMode::Off
    );
    assert!(legacy.effective_datablock_optimize(true));
    assert_eq!(legacy.effective_compress_level(9), 9);

    // Default asset omits optional per-asset fields when serialized
    let basic = DatablockAsset::from_bytes(vec![10, 20]);
    let basic_json = serde_json::to_string(&basic).unwrap();
    assert!(!basic_json.contains("compress_mode"));
    assert!(!basic_json.contains("datablock_optimize"));
    assert!(!basic_json.contains("compress_level"));

    // Per-asset overrides roundtrip losslessly and resolve effective values
    let custom = DatablockAsset::from_bytes(b"uninstaller payload".to_vec())
        .with_reserve(true)
        .with_compress_mode(CompressMode::Force)
        .with_datablock_optimize(false)
        .with_compress_level(5)
        .with_for_uninstaller(true);
    assert!(!custom.no_compress);
    assert_eq!(custom.compress_mode, Some(CompressMode::Force));
    assert_eq!(custom.datablock_optimize, Some(false));
    assert_eq!(custom.compress_level, Some(5));
    assert!(custom.for_uninstaller);
    assert_eq!(
        custom.effective_compress_mode(CompressMode::Auto),
        CompressMode::Force
    );
    assert!(!custom.effective_datablock_optimize(true));
    assert_eq!(custom.effective_compress_level(9), 5);

    let custom_json = serde_json::to_string(&custom).unwrap();
    let decoded_custom: DatablockAsset = serde_json::from_str(&custom_json).unwrap();
    assert_eq!(decoded_custom, custom);

    // with_compress_mode(Off) keeps legacy no_compress synchronized
    let off_asset = DatablockAsset::from_path("data.bin").with_compress_mode(CompressMode::Off);
    assert!(off_asset.no_compress);
    assert_eq!(off_asset.compress_mode, Some(CompressMode::Off));
    assert_eq!(
        off_asset.effective_compress_mode(CompressMode::Force),
        CompressMode::Off
    );

    // Invalid per-asset compress_level (> 9) is rejected by validation
    let mut ir = InstallerIr::new("AssetVal", "out.exe");
    ir.add_asset(DatablockAsset::from_bytes(vec![1, 2, 3]).with_compress_level(10));
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidCompressionLevel(10))
    ));
}

#[test]
fn manifest_spec_segment_heap_and_active_code_page_defaults_and_serde() {
    // Opt-in defaults: xp_style=false, segment_heap=false, active_code_page=None
    let default_spec = ManifestSpec::default();
    assert!(!default_spec.xp_style);
    assert!(!default_spec.segment_heap);
    assert_eq!(default_spec.active_code_page, None);

    let default_json = serde_json::to_string(&default_spec).unwrap();
    assert!(!default_json.contains("active_code_page"));

    // Legacy JSON without segment_heap / active_code_page deserializes cleanly
    let legacy_json = r#"{"execution_level":"Admin"}"#;
    let decoded_legacy: ManifestSpec = serde_json::from_str(legacy_json).unwrap();
    assert!(!decoded_legacy.xp_style);
    assert!(!decoded_legacy.segment_heap);
    assert_eq!(decoded_legacy.active_code_page, None);
    assert_eq!(decoded_legacy.execution_level, ExecutionLevel::Admin);

    // Opt-in values serialize, roundtrip, and still compile through to_builder()
    let custom = ManifestSpec {
        segment_heap: true,
        active_code_page: Some("UTF-8".into()),
        ..ManifestSpec::default()
    };
    assert!(!custom.xp_style);
    let json = serde_json::to_string(&custom).unwrap();
    assert!(json.contains("\"segment_heap\":true"));
    assert!(json.contains("\"active_code_page\":\"UTF-8\""));
    let decoded: ManifestSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, custom);
    assert!(decoded.to_builder().is_ok());
}

#[test]
fn fast_builtin_and_user_variable_lookup_parity() {
    // 1. Exhaustive BuiltinVar::from_name parity against format::strings::builtin_var_index
    for (idx, &var) in BuiltinVar::ALL.iter().enumerate() {
        let canonical = var.name();
        let lower = canonical.to_ascii_lowercase();
        let mixed: String = canonical
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect();

        for probe in [
            canonical.to_string(),
            lower.clone(),
            mixed.clone(),
            format!("${canonical}"),
            format!("${lower}"),
            format!("${mixed}"),
        ] {
            let expected = builtin_var_index(probe.strip_prefix('$').unwrap_or(&probe))
                .and_then(BuiltinVar::from_index);
            assert_eq!(
                BuiltinVar::from_name(&probe),
                expected,
                "mismatch for probe '{probe}'"
            );
            assert_eq!(BuiltinVar::from_name(&probe), Some(var));
            assert_eq!(var.index(), idx as u16);
        }
    }

    for non_builtin in [
        "",
        "$",
        "10",
        "R10",
        "R",
        "TEMP2",
        "OUTDI",
        "OUTDIRX",
        "EXEFILE2",
        "EXEPAT",
        "_OUT",
        "_CLICK2",
        "LANGUAGES",
        "PLUGINSDIR2",
        "HWNDPAREN",
        "MyUserVar",
    ] {
        assert_eq!(
            BuiltinVar::from_name(non_builtin),
            None,
            "unexpected built-in match for '{non_builtin}'"
        );
    }

    // 2. VariableTable O(1) lookup: many vars, case-insensitive, >64-byte name, JSON roundtrip, direct mutation fallback
    let mut vt = VariableTable::new();
    let long_name = format!("VeryLongUserVariableName_{}", "X".repeat(80));
    let mut expected_indices = Vec::new();
    for i in 0..150u16 {
        let name = format!("MyVar_{i}_CamelCase");
        let idx = vt.declare(&name, VarScope::Global).unwrap();
        assert_eq!(idx, INST_BASE_VARS_NUM + i);
        expected_indices.push((name, idx));
    }
    let long_idx = vt.declare(&long_name, VarScope::Section).unwrap();
    expected_indices.push((long_name.clone(), long_idx));

    // Duplicate detection (case-insensitive)
    assert!(matches!(
        vt.declare("myvar_42_camelcase", VarScope::Global),
        Err(IrError::InvalidVariableDecl { .. })
    ));

    // Lookup via resolve_name and user_var_index in various cases & with leading '$'
    for (name, expected_idx) in &expected_indices {
        assert_eq!(vt.resolve_name(name), Some(*expected_idx));
        assert_eq!(
            vt.resolve_name(&name.to_ascii_lowercase()),
            Some(*expected_idx)
        );
        assert_eq!(
            vt.resolve_name(&format!("${}", name.to_ascii_uppercase())),
            Some(*expected_idx)
        );
        assert_eq!(
            vt.user_var_index(&name.to_ascii_lowercase()),
            Some(*expected_idx)
        );
    }
    assert_eq!(vt.resolve_name("$instdir"), Some(BuiltinVar::InstDir.index()));
    assert_eq!(vt.resolve_name("r9"), Some(BuiltinVar::R9.index()));
    assert_eq!(vt.resolve_name("NoSuchVar"), None);

    // Serde roundtrip populates O(1) index and preserves equality
    let vt_json = serde_json::to_string(&vt).unwrap();
    let vt_reloaded: VariableTable = serde_json::from_str(&vt_json).unwrap();
    assert_eq!(vt_reloaded, vt);
    for (name, expected_idx) in &expected_indices {
        assert_eq!(
            vt_reloaded.resolve_name(&name.to_ascii_lowercase()),
            Some(*expected_idx)
        );
    }
    assert_eq!(vt_reloaded.resolve_name("NoSuchVar"), None);

    // Direct push into public `user_vars` still resolves accurately via fallback and rebuild_index
    let mut vt_mut = vt.clone();
    let direct_expected = INST_BASE_VARS_NUM + vt_mut.user_vars.len() as u16;
    vt_mut.user_vars.push(UserVarDecl {
        name: "DirectPushedVar".into(),
        scope: VarScope::Global,
    });
    assert_eq!(vt_mut.resolve_name("directpushedvar"), Some(direct_expected));
    vt_mut.rebuild_index();
    assert_eq!(vt_mut.resolve_name("DIRECTPUSHEDVAR"), Some(direct_expected));
}
