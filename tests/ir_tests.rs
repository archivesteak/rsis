//! Comprehensive integration tests for `rsis::ir`:
//! 1. Exhaustive `IrInstruction` variant coverage (including native `BuiltinPluginCall`)
//!    and lossless serde roundtrip.
//! 2. Pure-Rust multi-page, multi-section installer + uninstaller `InstallerIr` with
//!    `ProgrammaticLanguageSource` (ZERO `.nsi`, ZERO `.nlf`) + lowering to `BuildUnit`.
//! 3. Full positive and negative validation tests (`validate()` / `validate_all()`).
//! 4. Config, variable table, section, datablock asset, and PE manifest spec semantics.

use std::collections::BTreeSet;
use std::path::PathBuf;

use rsis::common::{
    BgFont, CallbackKind, ExecFlagId, CH_FLAGS_AUTO_CLOSE, CH_FLAGS_NO_ROOT_DIR, CS_II_MAX,
    LASIF_LR_LOADFROMFILE, NSIS_MAX_INST_TYPES, SF_BOLD, SF_RO, SF_SECGRP, SF_SECGRPEND,
    SF_SELECTED,
};
use rsis::compiler::lower_nsi_ir;
use rsis::compress::CompressionMethod;
use rsis::ir::variable::INST_BASE_VARS_NUM;
use rsis::ir::{
    colorref_from_nsis_rgb, colorref_rgb, is_shell_constant, AddResourceMode, BrandingImageSpec,
    BrandingTrimMode, BuiltinPluginCall, BuiltinVar, CallTarget, CompressMode, CrcCheckMode,
    CtlColorsIr, DatablockAsset, DatablockRef, DelRegAction, DetailsPrintMode, DirVerifyMode,
    DllCallMode, FileAttributes, FileOpenMode, FileSeekOrigin, FileTimestamp, FlagValue,
    FrontendInput, FrontendKind, FunctionIr, FunctionRef, GetOsInfoOp, ImageControlTarget, ImageId,
    ImageType, IniWriteAction, InstProgressFlags, InstTypeSetMode, InstallColorsSpec,
    InstallDirRegKey, InstallerConfig, InstallerIr, IntCmpWidth, IntFmtMode, IntOpKind, IntWidth,
    IrError, IrInstruction, IrStmt, JumpTarget, LayoutUnit, LicenseBgColor, LicenseData,
    LicenseForceSelection, ManifestSpec, MessageBoxFlags, MessageBoxReturn, OverwriteMode, PageIr,
    PageKind, PluginSpec, ProgramIr, PushPopOp, RegBinaryData, RegRoot, RegView, RegWriteValue,
    ResourcePatch, ResourcePatchData, ResourcePatchId, SectionIr, SectionRef, SectionSetMode,
    SendMessageParam, ShellVarContext, ShowDetailsMode, ShowWindowCmd, ShowWindowState,
    SilentInstallMode, SpaceTexts, StringExpr, SupportedOsSpec, TargetArch, UiDialogOverride,
    UiDialogTarget, UninstallTextSpec, UserVarDecl, VarRef, VarScope, VariableTable,
    VersionInfoSpec, WinVerField,
};
use rsis::lang::{NlfStringId, ProgrammaticLanguageSource};
use rsis::pe::{BrandingPosition, DpiAware, ExecutionLevel, LongPathAware, SupportedOs};
use rsis::vm::{NsDialogOp, StartMenuOp, SystemIntrinsicOp, UserInfoOp};

/// Build one representative `IrInstruction` for every instruction family in RSIS IR,
/// including `BuiltinPluginCall`.
fn all_representative_instructions() -> Vec<IrInstruction> {
    vec![
        IrInstruction::InvalidOpcode,
        IrInstruction::Ret,
        IrInstruction::Nop,
        IrInstruction::Goto {
            target: JumpTarget::Label("done".into()),
        },
        IrInstruction::Abort {
            message: Some("Aborted".into()),
        },
        IrInstruction::Quit,
        IrInstruction::Call {
            target: CallTarget::Function(FunctionRef::new("HelperFn")),
        },
        IrInstruction::DetailPrint {
            text: "Installing files...".into(),
            update_flag: None,
        },
        IrInstruction::Sleep {
            duration_ms: 250u32.into(),
        },
        IrInstruction::BringToFront,
        IrInstruction::set_details_view_show(),
        IrInstruction::SetFileAttributes {
            path: "$INSTDIR\\app.exe".into(),
            attributes: FileAttributes::READONLY | FileAttributes::ARCHIVE,
        },
        IrInstruction::set_out_path("$INSTDIR"),
        IrInstruction::IfFileExists {
            path: "$INSTDIR\\app.exe".into(),
            if_exists: JumpTarget::Label("done".into()),
            if_not_exists: JumpTarget::Next,
        },
        IrInstruction::set_reg_view(RegView::View64),
        IrInstruction::if_errors(JumpTarget::Label("done".into()), JumpTarget::Next),
        IrInstruction::GetFlag {
            output: VarRef::r0(),
            flag: ExecFlagId::ErrLvl,
        },
        IrInstruction::Rename {
            source: "$INSTDIR\\old.bin".into(),
            dest: "$INSTDIR\\new.bin".into(),
            reboot_ok: true,
        },
        IrInstruction::GetFullPathName {
            output: VarRef::r1(),
            input: "$INSTDIR".into(),
            short_name: false,
        },
        IrInstruction::SearchPath {
            output: VarRef::r2(),
            filename: "notepad.exe".into(),
        },
        IrInstruction::GetTempFileName {
            output: VarRef::r3(),
            base_dir: "$TEMP".into(),
        },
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
        IrInstruction::DeleteFile {
            path: "$INSTDIR\\temp.tmp".into(),
            reboot_ok: true,
        },
        IrInstruction::MessageBox {
            flags: MessageBoxFlags::MB_YESNO | MessageBoxFlags::MB_ICONQUESTION,
            text: "Continue?".into(),
            silent_default: Some(MessageBoxReturn::IdYes),
            on_return1: Some((MessageBoxReturn::IdYes, JumpTarget::Label("done".into()))),
            on_return2: Some((MessageBoxReturn::IdNo, JumpTarget::Return)),
        },
        IrInstruction::RmDir {
            path: "$INSTDIR\\cache".into(),
            recursive: true,
            reboot_ok: false,
        },
        IrInstruction::StrLen {
            output: VarRef::v0(),
            input: "$INSTDIR".into(),
        },
        IrInstruction::AssignVar {
            target: VarRef::v1(),
            value: "$INSTDIR".into(),
            max_len: Some(16u32.into()),
            start_offset: Some(0u32.into()),
            unsafe_write: false,
        },
        IrInstruction::StrCmp {
            lhs: "$0".into(),
            rhs: "ok".into(),
            if_equal: JumpTarget::Label("done".into()),
            if_not_equal: JumpTarget::Next,
            case_sensitive: true,
        },
        IrInstruction::ReadEnvStr {
            output: VarRef::v2(),
            input: "%PATH%".into(),
            fail_if_unexpanded: true,
        },
        IrInstruction::IntCmp {
            lhs: "$0".into(),
            rhs: "42".into(),
            if_equal: JumpTarget::Label("done".into()),
            if_less: JumpTarget::Next,
            if_greater: JumpTarget::Relative(1),
            unsigned: true,
            width: IntCmpWidth::Bits32,
        },
        IrInstruction::IntOp {
            output: VarRef::v3(),
            lhs: "$0".into(),
            rhs: Some("1".into()),
            op: IntOpKind::Add,
            width: IntWidth::Bits32,
        },
        IrInstruction::IntFmt {
            output: VarRef::v4(),
            format: "0x%08X".into(),
            input: "$3".into(),
            mode: IntFmtMode::Int32,
        },
        IrInstruction::PushPop(PushPopOp::Push("hello".into())),
        IrInstruction::FindWindow {
            output: VarRef::v5(),
            class: "#32770".into(),
            title: Some("MyApp".into()),
            parent: None,
            after: None,
        },
        IrInstruction::SendMessage {
            output: Some(VarRef::v6()),
            hwnd: "$HWNDPARENT".into(),
            msg: "0x0010".into(),
            wparam: SendMessageParam::Int("0".into()),
            lparam: SendMessageParam::Str("payload".into()),
            timeout_ms: Some(5000),
        },
        IrInstruction::IsWindow {
            hwnd: "$5".into(),
            if_window: JumpTarget::Label("done".into()),
            if_not_window: JumpTarget::Next,
        },
        IrInstruction::GetDlgItem {
            output: VarRef::v7(),
            dialog: "$HWNDPARENT".into(),
            item_id: "1".into(),
        },
        IrInstruction::SetCtlColors {
            hwnd: "$7".into(),
            colors_index: 0,
        },
        IrInstruction::LoadAndSetImage {
            control: ImageControlTarget::DefaultBrandingImage,
            image_type: ImageType::Bitmap,
            lr_flags: LASIF_LR_LOADFROMFILE,
            image_id: ImageId::String("$PLUGINSDIR\\banner.bmp".into()),
            exe_resource: false,
            fit_width: true,
            fit_height: true,
            output: Some(VarRef::v8()),
        },
        IrInstruction::CreateFont {
            output: VarRef::v9(),
            face_name: "Segoe UI".into(),
            height: Some("10".into()),
            weight: Some("700".into()),
            italic: false,
            underline: false,
            strike_out: false,
        },
        IrInstruction::ShowWindow {
            hwnd: "$7".into(),
            state: ShowWindowState::Cmd(ShowWindowCmd::Show),
            is_hide_window: false,
            enable_window: false,
        },
        IrInstruction::ShellExec {
            verb: "open".into(),
            file: "https://example.com".into(),
            parameters: None,
            show_cmd: ShowWindowCmd::ShowNormal,
            wait: false,
            see_mask_flags: 0,
            allow_error_ui: false,
        },
        IrInstruction::Execute {
            command_line: "\"$INSTDIR\\app.exe\" --register".into(),
            wait: true,
            exit_code_output: Some(VarRef::r4()),
        },
        IrInstruction::GetFileTime {
            file: "$INSTDIR\\app.exe".into(),
            high_output: VarRef::r5(),
            low_output: VarRef::r6(),
        },
        IrInstruction::GetDllVersion {
            file: "$INSTDIR\\app.exe".into(),
            high_output: VarRef::r5(),
            low_output: VarRef::r6(),
            product_version: true,
        },
        IrInstruction::RegisterDll {
            dll_path: "$INSTDIR\\helper.dll".into(),
            function: "DllRegisterServer".into(),
            mode: DllCallMode::Register,
            no_unload: false,
            use_loaded_module: false,
        },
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
        IrInstruction::CopyFiles {
            source: "$EXEDIR\\extra\\*.*".into(),
            dest: "$INSTDIR\\extra".into(),
            silent: true,
            files_only: true,
            size_kb: Some(128),
        },
        IrInstruction::Reboot,
        IrInstruction::WriteIni {
            ini_file: "$INSTDIR\\config.ini".into(),
            action: IniWriteAction::WriteStr {
                section: "General".into(),
                key: "Version".into(),
                value: "1.0".into(),
            },
        },
        IrInstruction::ReadIniStr {
            output: VarRef::r7(),
            ini_file: "$INSTDIR\\config.ini".into(),
            section: "General".into(),
            key: "Version".into(),
        },
        IrInstruction::DelReg {
            root: RegRoot::Hkcu,
            subkey: "Software\\MyApp".into(),
            action: DelRegAction::Value("OldSetting".into()),
        },
        IrInstruction::WriteReg {
            root: RegRoot::Hklm,
            subkey: "Software\\MyApp".into(),
            value_name: "InstallDir".into(),
            value: RegWriteValue::Str("$INSTDIR".into()),
        },
        IrInstruction::ReadRegStr {
            output: VarRef::r8(),
            root: RegRoot::Hklm,
            subkey: "Software\\MyApp".into(),
            value_name: "InstallDir".into(),
            as_dword: false,
        },
        IrInstruction::RegEnum {
            output: VarRef::r9(),
            root: RegRoot::Hklm,
            subkey: "Software\\MyApp".into(),
            index: "0".into(),
            enumerate_keys: true,
        },
        IrInstruction::FileClose {
            handle: VarRef::r0(),
        },
        IrInstruction::FileOpen {
            handle_output: VarRef::r0(),
            path: "$INSTDIR\\log.txt".into(),
            mode: FileOpenMode::Write,
        },
        IrInstruction::FileWrite {
            handle: VarRef::r0(),
            data: "hello\r\n".into(),
            write_byte: false,
        },
        IrInstruction::FileRead {
            handle: VarRef::r0(),
            output: VarRef::r1(),
            max_len: Some("256".into()),
            read_byte: false,
        },
        IrInstruction::FileSeek {
            handle: VarRef::r0(),
            offset: "0".into(),
            origin: FileSeekOrigin::Set,
            position_output: Some(VarRef::r2()),
        },
        IrInstruction::FindClose {
            handle: VarRef::r3(),
        },
        IrInstruction::FindNext {
            handle: VarRef::r3(),
            filename_output: VarRef::r4(),
        },
        IrInstruction::FindFirst {
            handle_output: VarRef::r3(),
            filename_output: VarRef::r4(),
            filespec: "$INSTDIR\\*.dll".into(),
        },
        IrInstruction::WriteUninstaller {
            path: "$INSTDIR\\Uninstall.exe".into(),
        },
        IrInstruction::SectionSet {
            section: SectionRef::Index(0),
            mode: SectionSetMode::GetFlags(VarRef::r5()),
        },
        IrInstruction::InstTypeSet {
            mode: InstTypeSetMode::GetCurrent {
                output: VarRef::r6(),
            },
        },
        IrInstruction::GetOsInfo {
            output: VarRef::r7(),
            op: GetOsInfoOp::WinVer(WinVerField::Build),
        },
        IrInstruction::ReservedOpcode {
            operands: [1, 2, 3, 4, 5, 6],
        },
        IrInstruction::LockWindow { locked: true },
        IrInstruction::FileWriteUtf16Le {
            handle: VarRef::r0(),
            data: "Unicode text".into(),
            write_word: false,
            write_bom: true,
        },
        IrInstruction::FileReadUtf16Le {
            handle: VarRef::r0(),
            output: VarRef::r1(),
            max_len: Some("128".into()),
            read_word: false,
        },
        IrInstruction::GetLabelAddr {
            output: VarRef::r8(),
            target: JumpTarget::Label("done".into()),
        },
        IrInstruction::GetFunctionAddr {
            output: VarRef::r9(),
            function: FunctionRef::new("HelperFn"),
        },
        IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::NsDialogs(NsDialogOp::Create),
            args: vec!["1018".into()],
            no_unload: false,
        },
        IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::StartMenu(StartMenuOp::Show),
            args: vec!["/noicon".into(), "MyApp".into()],
            no_unload: false,
        },
        IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::LangDllDialog,
            args: vec!["Installer Language".into()],
            no_unload: false,
        },
        IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::UserInfo(UserInfoOp::GetAccountType),
            args: vec![],
            no_unload: false,
        },
        IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::System(SystemIntrinsicOp::Int64Op),
            args: vec!["40".into(), "+".into(), "2".into()],
            no_unload: false,
        },
    ]
}

#[test]
fn exhaustive_ir_instructions_and_json_roundtrip() {
    let instructions = all_representative_instructions();
    let names: BTreeSet<&'static str> = instructions.iter().map(IrInstruction::name).collect();

    // All 74 distinct IrInstruction variant names are covered.
    assert_eq!(names.len(), 74);
    assert!(names.contains("BuiltinPluginCall"));
    assert!(names.contains("ExtractFile"));
    assert!(names.contains("WriteUninstaller"));

    // Verify lossless serde_json roundtrip of every single instruction variant.
    let json = serde_json::to_string_pretty(&instructions).expect("serialize all instructions");
    let decoded: Vec<IrInstruction> =
        serde_json::from_str(&json).expect("deserialize all instructions");
    assert_eq!(decoded, instructions);
}

/// Helper building a rich multi-page, multi-section installer + uninstaller purely via
/// direct `InstallerIr` structs + `ProgrammaticLanguageSource` (ZERO `.nsi`, ZERO `.nlf`).
fn build_rich_pure_rust_ir() -> InstallerIr {
    let mut ir = InstallerIr::new("Acme Studio", "dist/AcmeStudioSetup.exe");
    ir.config.caption = Some("Acme Studio 2.0 Setup".into());
    ir.config.unicode = true;
    ir.config.target_arch = TargetArch::X64;
    ir.config.compression = CompressionMethod::Lzma;
    ir.config.solid = true;
    ir.config.compress_mode = CompressMode::Auto;
    ir.config.compress_level = 9;
    ir.config.dict_size_mb = 16;
    ir.config.datablock_optimize = true;
    ir.config.crc_check = CrcCheckMode::Force;
    ir.config.silent_install = SilentInstallMode::Normal;
    ir.config.auto_close = false;
    ir.config.show_inst_details = ShowDetailsMode::Show;
    ir.config.show_uninst_details = ShowDetailsMode::Hide;
    ir.config.allow_root_dir = false;
    ir.config.allow_skip_files = true;
    ir.config.install_dir = Some("$PROGRAMFILES64\\Acme Studio".into());
    ir.config.install_dir_reg_key = Some(InstallDirRegKey {
        root: RegRoot::Hklm64,
        subkey: "Software\\Acme\\Studio".into(),
        value_name: "InstallDir".into(),
    });
    ir.config.bg_gradient = Some(rsis::ir::BgGradientSpec {
        top_color: colorref_from_nsis_rgb(0x102040),
        bottom_color: colorref_from_nsis_rgb(0x000000),
        text_color: Some(colorref_rgb(255, 255, 255)),
    });
    ir.config.bg_font = Some(BgFont::default());
    ir.config.install_colors = Some(InstallColorsSpec::Custom {
        foreground: colorref_rgb(0, 255, 128),
        background: colorref_rgb(16, 16, 24),
    });
    ir.config.license_bg = Some(LicenseBgColor::windows());
    ir.config.inst_progress_flags = InstProgressFlags {
        smooth: true,
        colored: true,
    };
    ir.config.window_icon = true;
    ir.config.xp_style = true;
    ir.config.set_font = Some(rsis::ir::FontSpec {
        face_name: "Segoe UI".into(),
        size: 9,
    });
    ir.config.branding_text = Some("Acme Corp - Powered by RSIS".into());
    ir.config.branding_text_trim = BrandingTrimMode::Right;
    ir.config.space_texts = Some(SpaceTexts::Custom {
        required: Some("Required: ".into()),
        available: Some("Available: ".into()),
    });
    ir.config.uninstall_caption = Some("Uninstall Acme Studio 2.0".into());
    ir.config.uninstall_text = Some(UninstallTextSpec {
        text: "This will uninstall Acme Studio from your computer.".into(),
        subtext: Some("Uninstalling from:".into()),
    });
    ir.config.subcaptions[0] = Some(": License Agreement".into());
    ir.config.uninstall_subcaptions[0] = Some(": Confirm Removal".into());

    ir.resources.branding_images.push(BrandingImageSpec {
        position: BrandingPosition::Top,
        size: 48,
        padding: Some(4),
        unit: LayoutUnit::Pixels,
    });
    ir.resources.ui_dialog_overrides.push(UiDialogOverride {
        target: UiDialogTarget::All,
        ui_file: PathBuf::from("ui/modern.exe"),
    });
    ir.resources.version_info = Some(
        VersionInfoSpec::new("2.0.1.0")
            .with_file_version("2.0.1.0")
            .with_key_default("ProductName", "Acme Studio")
            .with_key_default("FileDescription", "Acme Studio Installer")
            .with_key_default("FileVersion", "2.0.1.0")
            .with_key_default("LegalCopyright", "Copyright (c) 2026 Acme Corp"),
    );
    ir.resources.manifest = ManifestSpec {
        xp_style: true,
        execution_level: ExecutionLevel::Admin,
        dpi_aware: DpiAware::PerMonitor,
        dpi_awareness: Some("PerMonitorV2".into()),
        long_path_aware: LongPathAware::True,
        supported_os: SupportedOsSpec::Explicit(vec![SupportedOs::Win10]),
        gdi_scaling: false,
        ..Default::default()
    };

    // Add German purely via ProgrammaticLanguageSource (ZERO .nlf files!).
    let german = ProgrammaticLanguageSource::from_english(1031)
        .name("German")
        .string(NlfStringId::BtnNext, "&Weiter >")
        .string(NlfStringId::BtnInstall, "&Installieren")
        .string(NlfStringId::BtnCancel, "Abbrechen");
    ir.languages
        .upsert_source(&german)
        .expect("register German programmatically");

    ir.languages
        .define_lang_string("WelcomeLog", 1033, "Starting Acme Studio installation...");
    ir.languages
        .define_lang_string("WelcomeLog", 1031, "Acme Studio Installation wird gestartet...");
    ir.languages.define_license_lang_string(
        "AppLicense",
        1033,
        "MIT License (English)\r\nCopyright 2026 Acme.",
    );
    ir.languages.define_license_lang_string(
        "AppLicense",
        1031,
        "MIT-Lizenz (Deutsch)\r\nCopyright 2026 Acme.",
    );
    ir.resources.license_data = Some(LicenseData::LangString("AppLicense".into()));

    // Declare user variables (indices start at INST_BASE_VARS_NUM = 32).
    let idx_log = ir
        .variables
        .declare("InstallLogPath", VarScope::Global)
        .expect("declare global var");
    let idx_custom = ir
        .variables
        .declare("ScratchDir", VarScope::Section)
        .expect("declare section var");
    assert_eq!(idx_log, INST_BASE_VARS_NUM);
    assert_eq!(idx_custom, INST_BASE_VARS_NUM + 1);

    // Register in-memory datablock assets (ZERO external files needed!).
    let exe_asset = ir.add_asset(DatablockAsset::from_bytes(
        b"MZ\x90\x00FAKE_ACME_EXE_PAYLOAD".to_vec(),
    ));
    let docs_asset = ir.add_asset(DatablockAsset::from_bytes(
        b"# Acme Studio User Guide\r\nWelcome!".to_vec(),
    ));
    let reserved_asset = ir.add_asset(
        DatablockAsset::from_bytes(b"RESERVED_BANNER_DATA".to_vec()).with_reserve(true),
    );
    let reg_bin_asset = ir.add_asset(DatablockAsset::from_bytes(vec![0xDE, 0xAD, 0xBE, 0xEF]));

    ir.plugins.push(PluginSpec {
        name: "nsDialogs".into(),
        dll_path: None,
        target_arch: Some(TargetArch::X64),
        unicode: Some(true),
        datablock_asset: Some(reserved_asset),
        functions: vec!["Create".into()],
    });

    // Configure installer program.
    let banner_color = ir.install.ctl_colors.len();
    ir.install.ctl_colors.push(CtlColorsIr::solid(
        colorref_rgb(255, 255, 255),
        colorref_rgb(24, 64, 128),
    ));
    ir.install.inst_types.push("Full".into());
    ir.install.inst_types.push("Minimal".into());
    ir.install.custom_inst_type_text = Some("Custom Setup".into());

    let mut lic_page = PageIr::new(PageKind::License);
    lic_page.license_force_selection = Some(LicenseForceSelection::Checkbox {
        accept_text: Some("I accept the terms of the License Agreement".into()),
    });
    lic_page.pre_func = Some(FunctionRef::new("LicensePre"));
    ir.install.pages.push(lic_page);
    ir.install.pages.push(PageIr::new(PageKind::Components));
    let mut dir_page = PageIr::new(PageKind::Directory);
    dir_page.dir_verify_var = Some(VarRef::instdir());
    dir_page.dir_verify_mode = Some(DirVerifyMode::Auto);
    ir.install.pages.push(dir_page);
    ir.install.pages.push(PageIr::new(PageKind::InstFiles));

    let mut on_init = FunctionIr::new(".onInit");
    on_init.body = vec![
        IrStmt::Instruction(IrInstruction::AssignVar {
            target: VarRef::user("InstallLogPath"),
            value: "$TEMP\\acme_install.log".into(),
            max_len: None,
            start_offset: None,
            unsafe_write: false,
        }),
        IrStmt::Instruction(IrInstruction::set_reg_view(RegView::View64)),
        IrStmt::Instruction(IrInstruction::set_shell_var_context(ShellVarContext::All)),
        IrStmt::Instruction(IrInstruction::GetOsInfo {
            output: VarRef::r0(),
            op: GetOsInfoOp::WinVer(WinVerField::Major),
        }),
        IrStmt::Instruction(IrInstruction::IntCmp {
            lhs: "$R0".into(),
            rhs: "10".into(),
            if_equal: JumpTarget::label("win_ok"),
            if_less: JumpTarget::label("win_old"),
            if_greater: JumpTarget::label("win_ok"),
            unsigned: false,
            width: IntWidth::Bits32,
        }),
        IrStmt::Label("win_old".into()),
        IrStmt::Instruction(IrInstruction::DetailPrint {
            text: "Running on older Windows version".into(),
            update_flag: None,
        }),
        IrStmt::Label("win_ok".into()),
        IrStmt::Instruction(IrInstruction::Ret),
    ];
    ir.install.functions.insert(".onInit".into(), on_init);

    let mut on_gui_init = FunctionIr::new(".onGUIInit");
    on_gui_init.body = vec![
        IrStmt::Instruction(IrInstruction::GetDlgItem {
            output: VarRef::r1(),
            dialog: "$HWNDPARENT".into(),
            item_id: "1028".into(),
        }),
        IrStmt::Instruction(IrInstruction::SetCtlColors {
            hwnd: "$R1".into(),
            colors_index: banner_color,
        }),
        IrStmt::Instruction(IrInstruction::Ret),
    ];
    ir.install.functions.insert(".onGUIInit".into(), on_gui_init);

    let mut lic_pre = FunctionIr::new("LicensePre");
    lic_pre.body = vec![
        IrStmt::Instruction(IrInstruction::DetailPrint {
            text: "$(WelcomeLog)".into(),
            update_flag: None,
        }),
        IrStmt::Instruction(IrInstruction::Ret),
    ];
    ir.install.functions.insert("LicensePre".into(), lic_pre);

    let mut verify_fn = FunctionIr::new("VerifyInstallDir");
    verify_fn.body = vec![
        IrStmt::Instruction(IrInstruction::IfFileExists {
            path: "$INSTDIR\\AcmeStudio.exe".into(),
            if_exists: JumpTarget::label("already_present"),
            if_not_exists: JumpTarget::label("fresh"),
        }),
        IrStmt::Label("already_present".into()),
        IrStmt::Instruction(IrInstruction::DetailPrint {
            text: "Upgrading existing installation...".into(),
            update_flag: None,
        }),
        IrStmt::Instruction(IrInstruction::Goto {
            target: JumpTarget::label("done"),
        }),
        IrStmt::Label("fresh".into()),
        IrStmt::Instruction(IrInstruction::DetailPrint {
            text: "Performing fresh installation...".into(),
            update_flag: None,
        }),
        IrStmt::Label("done".into()),
        IrStmt::Instruction(IrInstruction::Ret),
    ];
    ir.install
        .functions
        .insert("VerifyInstallDir".into(), verify_fn);

    ir.install
        .sections
        .push(SectionIr::group_start("Acme Suite", true));

    let mut core_sec = SectionIr::read_only("Core Application");
    core_sec.id = Some("SEC_CORE".into());
    core_sec.flags |= SF_BOLD;
    core_sec.inst_types_mask = 0b11;
    core_sec.extra_size_kb = 64;
    core_sec.body = vec![
        IrStmt::Instruction(IrInstruction::Call {
            target: CallTarget::Function(FunctionRef::new("VerifyInstallDir")),
        }),
        IrStmt::Instruction(IrInstruction::set_details_print(DetailsPrintMode::Both)),
        IrStmt::Instruction(IrInstruction::set_out_path("$INSTDIR")),
        IrStmt::Instruction(IrInstruction::ExtractFile {
            output_name: "AcmeStudio.exe".into(),
            asset: exe_asset,
            overwrite: OverwriteMode::On,
            allow_skip_files: true,
            timestamp: None,
            add_size: true,
        }),
        IrStmt::Instruction(IrInstruction::WriteReg {
            root: RegRoot::Hklm64,
            subkey: "Software\\Acme\\Studio".into(),
            value_name: "InstallDir".into(),
            value: RegWriteValue::Str("$INSTDIR".into()),
        }),
        IrStmt::Instruction(IrInstruction::WriteReg {
            root: RegRoot::Hklm64,
            subkey: "Software\\Acme\\Studio".into(),
            value_name: "VersionMajor".into(),
            value: RegWriteValue::Dword("2".into()),
        }),
        IrStmt::Instruction(IrInstruction::WriteReg {
            root: RegRoot::Hklm64,
            subkey: "Software\\Acme\\Studio".into(),
            value_name: "Signature".into(),
            value: RegWriteValue::Binary(RegBinaryData::Asset(reg_bin_asset)),
        }),
        IrStmt::Instruction(IrInstruction::CreateShortcut {
            link_path: "$SMPROGRAMS\\Acme Studio.lnk".into(),
            target_path: "$INSTDIR\\AcmeStudio.exe".into(),
            parameters: Some("--launch".into()),
            icon_file: Some("$INSTDIR\\AcmeStudio.exe".into()),
            icon_index: 0,
            show_cmd: Some(ShowWindowCmd::ShowNormal),
            hotkey: 0,
            description: Some("Acme Studio 2.0".into()),
            no_working_dir: false,
        }),
        IrStmt::Instruction(IrInstruction::SectionSet {
            section: SectionRef::named("SEC_DOCS"),
            mode: SectionSetMode::GetFlags(VarRef::r2()),
        }),
        IrStmt::Instruction(IrInstruction::WriteUninstaller {
            path: "$INSTDIR\\Uninstall.exe".into(),
        }),
    ];
    ir.install.sections.push(core_sec);

    let mut docs_sec = SectionIr::optional("Documentation");
    docs_sec.id = Some("SEC_DOCS".into());
    docs_sec.inst_types_mask = 0b01;
    docs_sec.body = vec![
        IrStmt::Instruction(IrInstruction::AssignVar {
            target: VarRef::user("ScratchDir"),
            value: "$INSTDIR\\docs".into(),
            max_len: None,
            start_offset: None,
            unsafe_write: false,
        }),
        IrStmt::Instruction(IrInstruction::set_out_path("$ScratchDir")),
        IrStmt::Instruction(IrInstruction::ExtractFile {
            output_name: "README.md".into(),
            asset: docs_asset,
            overwrite: OverwriteMode::IfNewer,
            allow_skip_files: true,
            timestamp: None,
            add_size: true,
        }),
    ];
    ir.install.sections.push(docs_sec);
    ir.install.sections.push(SectionIr::group_end());

    // Configure uninstaller program.
    let mut uninst = ProgramIr::new();
    uninst.pages.push(PageIr::new(PageKind::UninstConfirm));
    uninst.pages.push(PageIr::new(PageKind::InstFiles));
    let mut un_init = FunctionIr::new("un.onInit");
    un_init.body = vec![
        IrStmt::Instruction(IrInstruction::MessageBox {
            flags: MessageBoxFlags::MB_YESNO | MessageBoxFlags::MB_ICONQUESTION,
            text: "Remove Acme Studio?".into(),
            silent_default: None,
            on_return1: Some((MessageBoxReturn::IdYes, JumpTarget::label("proceed"))),
            on_return2: None,
        }),
        IrStmt::Instruction(IrInstruction::Abort {
            message: Some("Uninstall cancelled by user.".into()),
        }),
        IrStmt::Label("proceed".into()),
        IrStmt::Instruction(IrInstruction::Ret),
    ];
    uninst.functions.insert("un.onInit".into(), un_init);

    let mut un_sec = SectionIr::new("Uninstall");
    un_sec.id = Some("UNSEC_MAIN".into());
    un_sec.body = vec![
        IrStmt::Instruction(IrInstruction::DeleteFile {
            path: "$SMPROGRAMS\\Acme Studio.lnk".into(),
            reboot_ok: false,
        }),
        IrStmt::Instruction(IrInstruction::DeleteFile {
            path: "$INSTDIR\\AcmeStudio.exe".into(),
            reboot_ok: false,
        }),
        IrStmt::Instruction(IrInstruction::DeleteFile {
            path: "$INSTDIR\\docs\\README.md".into(),
            reboot_ok: false,
        }),
        IrStmt::Instruction(IrInstruction::RmDir {
            path: "$INSTDIR\\docs".into(),
            recursive: false,
            reboot_ok: false,
        }),
        IrStmt::Instruction(IrInstruction::DeleteFile {
            path: "$INSTDIR\\Uninstall.exe".into(),
            reboot_ok: false,
        }),
        IrStmt::Instruction(IrInstruction::RmDir {
            path: "$INSTDIR".into(),
            recursive: false,
            reboot_ok: false,
        }),
        IrStmt::Instruction(IrInstruction::DelReg {
            root: RegRoot::Hklm64,
            subkey: "Software\\Acme\\Studio".into(),
            action: DelRegAction::Key {
                only_if_no_subkeys: false,
                only_if_no_values: false,
            },
        }),
    ];
    uninst.sections.push(un_sec);
    ir.uninstall = Some(uninst);

    ir.validate()
        .expect("pure-Rust installer IR should validate cleanly");
    ir
}

#[test]
fn pure_rust_ir_installer_uninstaller_and_build_unit_lowering() {
    let ir = build_rich_pure_rust_ir();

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
    assert_eq!(
        ir.install.sections[1].flags & (SF_SELECTED | SF_RO),
        SF_SELECTED | SF_RO
    );
    assert!(ir.install.get_callback(CallbackKind::OnInit, false).is_some());
    assert!(ir
        .install
        .get_callback(CallbackKind::OnGuiInit, false)
        .is_some());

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

    // Lossless JSON serde roundtrip of entire InstallerIr
    let json = serde_json::to_string_pretty(&ir).expect("serialize InstallerIr");
    let decoded: InstallerIr = serde_json::from_str(&json).expect("deserialize InstallerIr");
    assert_eq!(decoded, ir);

    // Lower InstallerIr -> BuildUnit -> RsisManifest + VmModule cleanly.
    // Lowering appends a trailing `PageKind::Completed` page after `InstFiles`.
    let unit = lower_nsi_ir(&ir).expect("lower_nsi_ir should succeed");
    assert_eq!(unit.config.name, "Acme Studio");
    assert_eq!(unit.install_manifest.pages.len(), 5);
    assert_eq!(
        unit.install_manifest.pages.last().map(|p| p.kind),
        Some(PageKind::Completed)
    );
    assert_eq!(unit.install_manifest.sections.len(), 4);
    assert_eq!(unit.install_manifest.languages.len(), 2);
    assert!(!unit.install_manifest.vm.functions.is_empty());
    let uninst_manifest = unit
        .uninstall_manifest
        .as_ref()
        .expect("lowered uninstaller manifest");
    assert_eq!(uninst_manifest.pages.len(), 3);
    assert_eq!(
        uninst_manifest.pages.last().map(|p| p.kind),
        Some(PageKind::Completed)
    );
    assert!(!uninst_manifest.vm.functions.is_empty());

    // FrontendKind only recognizes .nsi at the IR layer
    assert_eq!(
        FrontendKind::from_path(&PathBuf::from("installer.nsi")),
        Some(FrontendKind::Nsi)
    );
    assert_eq!(
        FrontendKind::from_path(&PathBuf::from("installer.json")),
        None
    );
    let prog_input = FrontendInput::programmatic(ir);
    assert_eq!(prog_input.kind(), Some(FrontendKind::Programmatic));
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
    let mut bad_page = PageIr::new(PageKind::License);
    bad_page.pre_func = Some(FunctionRef::new("NoSuchFn"));
    ir.install.pages.push(bad_page);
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

    // 12. WriteUninstaller without uninstall program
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

    // 13. WriteUninstaller inside uninstaller program
    let mut ir = InstallerIr::new("Test", "out.exe");
    let mut uninst = ProgramIr::new();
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

    // 14. Shortcut icon index overflow (> CS_II_MAX = 4095)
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

    // 15. Undefined LicenseLangString
    let mut ir = InstallerIr::new("Test", "out.exe");
    ir.resources.license_data = Some(LicenseData::LangString("MissingLicense".into()));
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidLicenseLangString { ref name }) if name == "MissingLicense"
    ));

    // 16. Codec-specific compression level bounds (Zstd 0..=22, LZMA 0..=9)
    let mut zstd_ir = InstallerIr::new("Zstd", "out.exe");
    zstd_ir.config.compression = CompressionMethod::Zstd;
    zstd_ir.config.compress_level = 22;
    assert!(zstd_ir.validate().is_ok());
    zstd_ir.config.compress_level = 23;
    assert!(matches!(
        zstd_ir.validate(),
        Err(IrError::InvalidCompressionLevel(23))
    ));

    let mut lzma_ir = InstallerIr::new("Lzma", "out.exe");
    lzma_ir.config.compression = CompressionMethod::Lzma;
    lzma_ir.config.compress_level = 9;
    assert!(lzma_ir.validate().is_ok());
    lzma_ir.config.compress_level = 10;
    assert!(matches!(
        lzma_ir.validate(),
        Err(IrError::InvalidCompressionLevel(10))
    ));

    // 17. Empty out_file + multiple errors via validate_all()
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
    // Verify all 32 BuiltinVars match indices 0..32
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
    let mut ir = InstallerIr::new("Test", "out.exe");
    assert!(matches!(
        ir.variables.declare("INSTDIR", VarScope::Global),
        Err(IrError::InvalidVariableDecl { .. })
    ));

    // Verify cross-function global label (starting with `.`) validates cleanly!
    let mut main_sec = SectionIr::new("Main");
    main_sec.body = vec![
        IrStmt::Instruction(IrInstruction::Goto {
            target: JumpTarget::label(".shared_exit"),
        }),
        IrStmt::Instruction(IrInstruction::Ret),
    ];
    ir.install.sections.push(main_sec);

    let mut cleanup = FunctionIr::new("Cleanup");
    cleanup.body = vec![
        IrStmt::Label(".shared_exit".into()),
        IrStmt::Instruction(IrInstruction::DetailPrint {
            text: "Reached global label".into(),
            update_flag: None,
        }),
        IrStmt::Instruction(IrInstruction::Ret),
    ];
    ir.install.functions.insert("Cleanup".into(), cleanup);

    ir.validate()
        .expect("global label jump across section/function should validate");
    assert_eq!(ir.install.sections.len(), 1);
}

#[test]
fn helper_encodings_match_expected_semantics() {
    // RegRoot raw encodings
    assert_eq!(RegRoot::Hkcr.to_raw_with_view(), 0x8000_0000);
    assert_eq!(RegRoot::Hkcu.to_raw_with_view(), 0x8000_0001);
    assert_eq!(RegRoot::Hklm.to_raw_with_view(), 0x8000_0002);
    assert_eq!(RegRoot::Hklm32.to_raw_with_view(), 0xC000_0002);
    assert_eq!(RegRoot::Hklm64.to_raw_with_view(), 0xA000_0002);
    assert_eq!(RegRoot::ShCtx.to_raw_with_view(), 0x0000_0000);
    assert_eq!(
        RegRoot::parse_nsis("HKEY_LOCAL_MACHINE"),
        Some(RegRoot::Hklm)
    );
    assert_eq!(RegRoot::parse_nsis("SHCTX64"), Some(RegRoot::ShCtx64));

    // FlagValue & ExecFlagId convenience constructors
    let set_rv = IrInstruction::set_reg_view(RegView::View64);
    assert_eq!(set_rv.name(), "SetFlag");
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
fn config_and_section_semantic_invariants() {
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
}

#[test]
fn ir_expressiveness_additions_and_serde_defaults() {
    // 1. ExtractFile::add_size defaults to true when omitted and roundtrips false
    let extract_no_size = IrInstruction::ExtractFile {
        output_name: "$TEMP\\helper.dat".into(),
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
    let mut ir = InstallerIr::new("RelCall", "out.exe");
    let mut sec = SectionIr::new("Main");
    sec.body = vec![
        IrStmt::Instruction(IrInstruction::Call {
            target: CallTarget::relative(2),
        }),
        IrStmt::Instruction(IrInstruction::Nop),
        IrStmt::Instruction(IrInstruction::Call {
            target: CallTarget::relative(-1),
        }),
        IrStmt::Instruction(IrInstruction::Ret),
    ];
    ir.install.sections.push(sec);
    ir.validate().expect("relative calls validate");
    assert_eq!(
        ir.install.sections[0].body[0],
        IrStmt::Instruction(IrInstruction::Call {
            target: CallTarget::Relative(2),
        })
    );
    let json = serde_json::to_string_pretty(&ir).unwrap();
    let reloaded: InstallerIr = serde_json::from_str(&json).unwrap();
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
            width: IntWidth::Bits32,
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

    // Read-only built-in used as READ operand IS permitted!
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
    let mut dir_page = PageIr::new(PageKind::Directory);
    dir_page.dir_verify_var = Some(VarRef::plugins_dir());
    bad_page_dir.install.pages.push(dir_page);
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
        width: IntWidth::Bits32,
    });
    assert!(matches!(
        bad_intop.validate(),
        Err(IrError::InvalidInstruction {
            opcode: "IntOp",
            ..
        })
    ));

    for unary in [IntOpKind::LogicalNot, IntOpKind::BitNot] {
        let ok_unary = make_with_inst(IrInstruction::IntOp {
            output: VarRef::r0(),
            lhs: "1".into(),
            rhs: None,
            op: unary,
            width: IntWidth::Bits32,
        });
        assert!(ok_unary.validate().is_ok());
    }

    // InvalidOpcode is rejected
    let bad_op = make_with_inst(IrInstruction::InvalidOpcode);
    assert!(matches!(
        bad_op.validate(),
        Err(IrError::InvalidInstruction {
            opcode: "InvalidOpcode",
            ..
        })
    ));
}

#[test]
fn strict_validation_dict_bounds_functions_vars_labels_and_sections() {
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
    uninst.functions.insert(
        "un.onUninstSuccess".into(),
        FunctionIr::new("un.onUninstSuccess"),
    );
    uninst.functions.insert(
        "un.onInstSuccess".into(),
        FunctionIr::new("un.onInstSuccess"),
    );
    ir.uninstall = Some(uninst);
    assert!(matches!(
        ir.validate(),
        Err(IrError::DuplicateCallback { .. })
    ));

    // 5. UserVarDecl names: empty, leading '$', whitespace, NUL, shell constants, duplicates
    assert!(is_shell_constant("PROGRAMFILES"));
    assert!(is_shell_constant("$desktop"));
    assert!(!is_shell_constant("MyCustomVar"));

    for bad_name in [
        "",
        "$BadVar",
        "has space",
        "has\ttab",
        "has\0nul",
        "PROGRAMFILES",
        "desktop",
        "INSTDIR",
    ] {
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
}

#[test]
fn target_arch_arm64_helpers_validation_and_serde() {
    assert!(!TargetArch::X86.is_64bit());
    assert!(TargetArch::X64.is_64bit());
    assert!(TargetArch::Arm64.is_64bit());

    // RSIS builds Unicode-only installers for all targets.
    assert_eq!(TargetArch::X86.nsis_target_name(true), "x86-unicode");
    assert_eq!(TargetArch::X86.nsis_target_name(false), "x86-unicode");
    assert_eq!(TargetArch::X64.nsis_target_name(true), "amd64-unicode");
    assert_eq!(TargetArch::Arm64.nsis_target_name(true), "arm64-unicode");

    assert_eq!(TargetArch::X86.nsis_cpu_name(), "x86");
    assert_eq!(TargetArch::X64.nsis_cpu_name(), "amd64");
    assert_eq!(TargetArch::Arm64.nsis_cpu_name(), "arm64");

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

    let mut ir = InstallerIr::new("Arm64App", "arm64_setup.exe");
    ir.config.target_arch = TargetArch::Arm64;
    ir.config.dict_size_mb = 0;
    assert!(matches!(ir.validate(), Err(IrError::InvalidDictSize(0))));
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
}

#[test]
fn config_file_buf_size_and_source_date_epoch_serde_and_validation() {
    let default_cfg = InstallerConfig::default();
    assert_eq!(default_cfg.compression, CompressionMethod::Zstd);
    assert_eq!(default_cfg.file_buf_size_mb, None);
    assert_eq!(default_cfg.source_date_epoch, None);
    assert!(!default_cfg.xp_style);

    let default_json = serde_json::to_string(&default_cfg).unwrap();
    assert!(!default_json.contains("file_buf_size_mb"));
    assert!(!default_json.contains("source_date_epoch"));

    let legacy_cfg_json = r#"{"out_file":"legacy.exe"}"#;
    let decoded_legacy: InstallerConfig = serde_json::from_str(legacy_cfg_json).unwrap();
    assert_eq!(decoded_legacy.file_buf_size_mb, None);
    assert_eq!(decoded_legacy.source_date_epoch, None);
    assert!(!decoded_legacy.xp_style);

    let mut ir = InstallerIr::new("Repro", "repro.exe");
    ir.config.file_buf_size_mb = Some(64);
    ir.config.source_date_epoch = Some(1_700_000_000);
    ir.validate().expect("valid file_buf_size_mb and source_date_epoch");

    let json = serde_json::to_string_pretty(&ir).unwrap();
    assert!(json.contains("\"file_buf_size_mb\": 64"));
    assert!(json.contains("\"source_date_epoch\": 1700000000"));
    let roundtripped: InstallerIr = serde_json::from_str(&json).unwrap();
    assert_eq!(roundtripped, ir);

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

    let basic = DatablockAsset::from_bytes(vec![10, 20]);
    let basic_json = serde_json::to_string(&basic).unwrap();
    assert!(!basic_json.contains("compress_mode"));
    assert!(!basic_json.contains("datablock_optimize"));
    assert!(!basic_json.contains("compress_level"));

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

    let off_asset = DatablockAsset::from_path("data.bin").with_compress_mode(CompressMode::Off);
    assert!(off_asset.no_compress);
    assert_eq!(off_asset.compress_mode, Some(CompressMode::Off));
    assert_eq!(
        off_asset.effective_compress_mode(CompressMode::Force),
        CompressMode::Off
    );

    // Invalid per-asset compress_level (> 9 for LZMA, > 22 for Zstd)
    let mut ir = InstallerIr::new("AssetVal", "out.exe");
    ir.config.compression = CompressionMethod::Lzma;
    ir.add_asset(DatablockAsset::from_bytes(vec![1, 2, 3]).with_compress_level(10));
    assert!(matches!(
        ir.validate(),
        Err(IrError::InvalidCompressionLevel(10))
    ));
}

#[test]
fn manifest_spec_segment_heap_and_active_code_page_defaults_and_serde() {
    let default_spec = ManifestSpec::default();
    assert!(!default_spec.xp_style);
    assert!(!default_spec.segment_heap);
    assert_eq!(default_spec.active_code_page, None);

    let default_json = serde_json::to_string(&default_spec).unwrap();
    assert!(!default_json.contains("active_code_page"));

    let legacy_json = r#"{"execution_level":"Admin"}"#;
    let decoded_legacy: ManifestSpec = serde_json::from_str(legacy_json).unwrap();
    assert!(!decoded_legacy.xp_style);
    assert!(!decoded_legacy.segment_heap);
    assert_eq!(decoded_legacy.active_code_page, None);
    assert_eq!(decoded_legacy.execution_level, ExecutionLevel::Admin);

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
            assert_eq!(
                BuiltinVar::from_name(&probe),
                Some(var),
                "mismatch for probe '{probe}'"
            );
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

    // VariableTable O(1) lookup: many vars, case-insensitive, >64-byte name, JSON roundtrip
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

    assert!(matches!(
        vt.declare("myvar_42_camelcase", VarScope::Global),
        Err(IrError::InvalidVariableDecl { .. })
    ));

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
    assert_eq!(
        vt.resolve_name("$instdir"),
        Some(BuiltinVar::InstDir.index())
    );
    assert_eq!(vt.resolve_name("r9"), Some(BuiltinVar::R9.index()));
    assert_eq!(vt.resolve_name("NoSuchVar"), None);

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
    assert_eq!(
        vt_mut.resolve_name("directpushedvar"),
        Some(direct_expected)
    );
    vt_mut.rebuild_index();
    assert_eq!(
        vt_mut.resolve_name("DIRECTPUSHEDVAR"),
        Some(direct_expected)
    );
}

#[test]
fn h1_function_ir_new_non_ascii_name_does_not_panic() {
    let f = FunctionIr::new("éé");
    assert_eq!(f.name, "éé");
    assert_eq!(f.callback, None);
}

#[test]
fn m5_validate_checks_arch_unicode_relative_jumps_handles_and_languages() {
    // 1. X64 with unicode = false must fail validate()
    let mut ir = InstallerIr::new("X64Ansi", "out.exe");
    ir.config.target_arch = TargetArch::X64;
    ir.config.unicode = false;
    assert!(ir.validate().is_err(), "X64 + !unicode must fail validation");

    // 2. FileWriteUtf16Le / FileReadUtf16Le (non-word) with unicode = false must fail validate()
    let mut ir_u16 = InstallerIr::new("AnsiUtf16", "out.exe");
    ir_u16.config.unicode = false;
    let mut sec = SectionIr::new("Main");
    sec.body.push(IrStmt::Instruction(IrInstruction::FileWriteUtf16Le {
        handle: VarRef::v0(),
        data: "hi".into(),
        write_word: false,
        write_bom: false,
    }));
    ir_u16.install.sections.push(sec);
    assert!(
        ir_u16.validate().is_err(),
        "FileWriteUtf16Le + !unicode must fail validation"
    );

    // 3. ANSI mode + Unicode-only language (codepage 1200) must fail validate()
    let mut ir_lang = InstallerIr::new("AnsiUniLang", "out.exe");
    ir_lang.config.unicode = false;
    let mut uni_spec = rsis::lang::LanguageSpec::new(1067);
    uni_spec.codepage = 1200;
    ir_lang.languages.add_language(uni_spec).unwrap();
    assert!(
        ir_lang.validate().is_err(),
        "ANSI mode with Unicode-only language must fail validation"
    );

    // 4. Out-of-bounds and zero Relative jumps must fail validate()
    let mut ir_rel = InstallerIr::new("RelOob", "out.exe");
    let mut rel_sec = SectionIr::new("Main");
    rel_sec.body.push(IrStmt::Instruction(IrInstruction::Goto {
        target: JumpTarget::Relative(99),
    }));
    ir_rel.install.sections.push(rel_sec);
    assert!(
        ir_rel.validate().is_err(),
        "out-of-bounds Relative jump must fail validation"
    );

    let mut ir_zero = InstallerIr::new("RelZero", "out.exe");
    let mut zero_sec = SectionIr::new("Main");
    zero_sec.body.push(IrStmt::Instruction(IrInstruction::Goto {
        target: JumpTarget::Relative(0),
    }));
    ir_zero.install.sections.push(zero_sec);
    assert!(
        ir_zero.validate().is_err(),
        "Relative(0) Goto must fail validation"
    );

    // 5. Deserialized lang_id == 0 must fail validate()
    let mut ir_l0 = InstallerIr::new("LangZero", "out.exe");
    let json = serde_json::to_string(&ir_l0).unwrap().replace("1033", "0");
    ir_l0 = serde_json::from_str(&json).unwrap();
    assert!(ir_l0.validate().is_err(), "lang_id == 0 must fail validation");

    // 6. Handle operands are read-only in NSIS (matching script.cpp GetUserVarIndex),
    //    while `FileWriteWord` remains permitted in ANSI mode.
    let mut ir_ro = InstallerIr::new("RoHandle", "out.exe");
    let mut ro_sec = SectionIr::new("Main");
    ro_sec.body.push(IrStmt::Instruction(IrInstruction::FileClose {
        handle: VarRef::temp(),
    }));
    ir_ro.install.sections.push(ro_sec);
    assert!(
        ir_ro.validate().is_ok(),
        "read-only built-in handle in FileClose is permitted"
    );

    let mut ir_word = InstallerIr::new("AnsiWord", "out.exe");
    ir_word.config.unicode = false;
    let mut word_sec = SectionIr::new("Main");
    word_sec.body.push(IrStmt::Instruction(IrInstruction::FileWriteUtf16Le {
        handle: VarRef::v0(),
        data: "65".into(),
        write_word: true,
        write_bom: false,
    }));
    ir_word.install.sections.push(word_sec);
    assert!(
        ir_word.validate().is_ok(),
        "FileWriteWord (write_word=true) remains valid in ANSI mode"
    );
}
