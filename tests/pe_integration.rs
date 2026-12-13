use std::fs;
use std::path::Path;

use rsis::pe::binary::{
    align_up_u32, decode_windows_codepage, encode_windows_codepage, BinaryWriter,
};
use rsis::pe::{
    apply_font_to_dialogs, calculate_pe_checksum_auto, copy_ui_dialogs, generate_unicons_offsets,
    BitmapEditor, BrandingPosition, DialogItemTemplate, DialogStringOrId, DialogTemplate,
    DllExportReader, DpiAware, ExecutionLevel, IconEditor, IconEntry, IconGroup, IconMeta,
    LongPathAware, Machine, ManifestBuilder, ParsedVersionInfo, PeError, PeFile, PeFormat,
    ResourceEditor, ResourceId, SupportedOs, VersionInfoBuilder, ALL_LANG_ID,
    ALL_UI_DIALOG_MAPPINGS, ANY_LANG_ID, ATOM_CLASS_BUTTON, ATOM_CLASS_EDIT, ATOM_CLASS_STATIC,
    BS_CHECKBOX, BS_LEFT, BS_LEFTTEXT, BS_RIGHT, DS_SETFONT, DS_SHELLFONT, ES_RIGHT, GUID_WIN_10,
    GUID_WIN_7, GUID_WIN_8, GUID_WIN_8_1, GUID_WIN_VISTA, ICO_TYPE_ICON, IDB_BITMAP1,
    IDC_BRANDIMAGE, IDC_DIR, IDC_EDIT1, IDC_TREE1, IDD_DIR, IDD_INST, IDD_INSTFILES, IDD_LICENSE,
    IDD_SELCOM, IDI_ICON2, IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DIRECTORY_ENTRY_RESOURCE,
    IMAGE_DOS_SIGNATURE, IMAGE_FILE_DLL, IMAGE_FILE_MACHINE_AMD64, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
    IMAGE_NT_SIGNATURE, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_READ, NSIS_DEFAULT_LANG, NSIS_VARS_SECTION, RT_BITMAP,
    RT_DIALOG, RT_GROUP_ICON, RT_MANIFEST, RT_MANIFEST_ID, RT_RCDATA, RT_VERSION, SS_LEFT,
    SS_RIGHT, VS_FFI_SIGNATURE, VS_VERSION_INFO_ID, WS_CHILD, WS_EX_LAYOUTRTL,
    WS_EX_LEFTSCROLLBAR, WS_EX_RIGHT, WS_EX_RTLREADING, WS_VISIBLE,
};

const STUB_ZLIB_UNICODE: &str = r"D:\NSIS\Stubs\zlib-x86-unicode";
const UI_MODERN: &str = r"D:\NSIS\Contrib\UIs\modern.exe";
const UI_DEFAULT: &str = r"D:\NSIS\Contrib\UIs\default.exe";
const UI_TINY: &str = r"D:\NSIS\Contrib\UIs\sdbarker_tiny.exe";
const ICO_NSIS: &str = r"D:\Downoloads\rsis\ref\nsis\Source\exehead\nsis.ico";
const ICO_UNINST: &str = r"D:\Downoloads\rsis\ref\nsis\Source\exehead\uninst.ico";
const BMP_CHECK: &str = r"D:\Downoloads\rsis\ref\nsis\Source\exehead\bitmap1.bmp";
const PLUGINS_UNICODE_DIR: &str = r"D:\NSIS\Plugins\x86-unicode";
const PLUGINS_ANSI_DIR: &str = r"D:\NSIS\Plugins\x86-ansi";

/// Verifies every PE structural invariant on a saved PE image.
fn assert_pe_invariants(pe_bytes: &[u8]) {
    let pe = PeFile::parse(pe_bytes).expect("re-parse modified PE");
    let hdr = pe.headers();
    let opt = &hdr.optional_header;

    assert_eq!(hdr.dos_header.e_magic, IMAGE_DOS_SIGNATURE);
    assert!(opt.file_alignment > 0 && opt.file_alignment.is_power_of_two());
    assert!(opt.section_alignment > 0 && opt.section_alignment.is_power_of_two());
    assert_eq!(
        opt.size_of_image % opt.section_alignment,
        0,
        "SizeOfImage must be SectionAlignment-aligned"
    );

    // Check section ordering, alignment, raw bounds, and non-overlap
    let mut expected_size_of_image = align_up_u32(opt.size_of_headers, opt.section_alignment);
    let mut expected_init_data = 0u32;
    for (idx, sec) in hdr.sections.iter().enumerate() {
        assert_eq!(
            sec.virtual_address % opt.section_alignment,
            0,
            "section {} VA must be SectionAlignment-aligned",
            sec.name()
        );
        if sec.size_of_raw_data > 0 {
            assert_eq!(
                sec.size_of_raw_data % opt.file_alignment,
                0,
                "section {} SizeOfRawData must be FileAlignment-aligned",
                sec.name()
            );
            assert!(
                (sec.pointer_to_raw_data as usize) + (sec.size_of_raw_data as usize)
                    <= pe_bytes.len(),
                "section {} raw data extends past EOF",
                sec.name()
            );
        }
        if idx > 0 {
            let prev = &hdr.sections[idx - 1];
            let prev_end = align_up_u32(
                prev.virtual_address + prev.virtual_span(),
                opt.section_alignment,
            );
            assert!(
                sec.virtual_address >= prev_end,
                "section {} VA 0x{:X} overlaps previous section {} end 0x{:X}",
                sec.name(),
                sec.virtual_address,
                prev.name(),
                prev_end
            );
        }
        let sec_end = align_up_u32(
            sec.virtual_address + sec.virtual_span(),
            opt.section_alignment,
        );
        expected_size_of_image = expected_size_of_image.max(sec_end);
        if (sec.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 {
            expected_init_data += align_up_u32(sec.virtual_span(), opt.file_alignment);
        }
    }

    assert_eq!(opt.size_of_image, expected_size_of_image);
    assert_eq!(opt.size_of_initialized_data, expected_init_data);

    // Check DataDirectory[2] matches `.rsrc` section
    let rsrc_idx = hdr.resource_section_index().expect("has .rsrc section");
    let rsrc_sec = &hdr.sections[rsrc_idx];
    let rsrc_dd = hdr
        .data_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)
        .expect("has resource data directory");
    assert_eq!(rsrc_dd.virtual_address, rsrc_sec.virtual_address);
    assert_eq!(rsrc_dd.size, rsrc_sec.virtual_size);

    // Check PE CheckSum matches exact Windows calculation
    assert!(pe.verify_checksum(), "PE CheckSum mismatch");
    let auto_csum = calculate_pe_checksum_auto(pe_bytes).expect("auto checksum");
    assert_eq!(opt.checksum, auto_csum);
    assert_ne!(opt.checksum, 0);
}

#[test]
fn parse_real_nsis_stub_and_ui_executables() {
    let stub_bytes = fs::read(STUB_ZLIB_UNICODE).expect("read zlib-x86-unicode");
    let stub_pe = PeFile::parse(&stub_bytes).expect("parse zlib-x86-unicode");
    assert_eq!(stub_pe.format(), PeFormat::Pe32);
    assert_eq!(stub_pe.machine(), Machine::I386);
    assert!(!stub_pe.is_dll());
    assert!(stub_pe.headers().section_by_name(".rsrc").is_some());
    assert!(stub_pe.headers().section_by_name(NSIS_VARS_SECTION).is_some());

    let stub_re = ResourceEditor::from_pe(stub_pe).expect("open stub resources");
    let list = stub_re.list_resources();
    assert!(!list.is_empty());
    assert!(stub_re.get_resource(RT_DIALOG, IDD_INST, NSIS_DEFAULT_LANG).is_some());
    assert!(stub_re.get_resource(RT_GROUP_ICON, IDI_ICON2, NSIS_DEFAULT_LANG).is_some());
    assert!(stub_re.get_resource(RT_BITMAP, IDB_BITMAP1, NSIS_DEFAULT_LANG).is_some());

    // Parse all standard NSIS UI EXEs and verify all 9 dialogs round-trip cleanly
    for ui_path in [UI_MODERN, UI_DEFAULT, UI_TINY] {
        let ui_bytes = fs::read(ui_path).unwrap_or_else(|e| panic!("read {ui_path}: {e}"));
        let ui_re = ResourceEditor::from_pe_bytes(&ui_bytes)
            .unwrap_or_else(|e| panic!("parse {ui_path}: {e}"));
        for &(dlg_id, _) in ALL_UI_DIALOG_MAPPINGS {
            let raw = ui_re
                .get_resource(RT_DIALOG, dlg_id, ANY_LANG_ID)
                .unwrap_or_else(|| panic!("missing dialog {dlg_id} in {ui_path}"));
            let parsed = DialogTemplate::parse(raw)
                .unwrap_or_else(|e| panic!("parse dialog {dlg_id} in {ui_path}: {e}"));
            assert!(parsed.width() > 0 && parsed.height() > 0);
            let reserialized = parsed.to_bytes();
            let reparsed = DialogTemplate::parse(&reserialized).expect("reparse dialog");
            assert_eq!(parsed, reparsed, "dialog {dlg_id} in {ui_path} round-trip");
        }
    }
}

#[test]
fn full_nsis_stub_transformation_changeui_manifest_version_icon_bitmap_ndata() {
    let stub_bytes = fs::read(STUB_ZLIB_UNICODE).expect("read stub");
    let modern_bytes = fs::read(UI_MODERN).expect("read modern.exe");
    let nsis_ico = fs::read(ICO_NSIS).expect("read nsis.ico");
    let uninst_ico = fs::read(ICO_UNINST).expect("read uninst.ico");
    let check_bmp = fs::read(BMP_CHECK).expect("read bitmap1.bmp");

    let mut editor = ResourceEditor::from_pe_bytes(&stub_bytes).expect("open stub");

    // 1. ChangeUI: copy all dialogs from modern.exe
    let ui_res = copy_ui_dialogs(&mut editor, &modern_bytes, ALL_UI_DIALOG_MAPPINGS)
        .expect("copy_ui_dialogs from modern.exe");
    assert_eq!(ui_res.copied_count, ALL_UI_DIALOG_MAPPINGS.len());

    // Verify RichEdit20A -> RichEdit20W transmutation on IDD_LICENSE
    let lic_dlg = DialogTemplate::parse(
        editor
            .get_resource(RT_DIALOG, IDD_LICENSE, NSIS_DEFAULT_LANG)
            .expect("IDD_LICENSE present"),
    )
    .expect("parse IDD_LICENSE");
    let edit_ctrl = lic_dlg.get_item(IDC_EDIT1).expect("IDC_EDIT1 present");
    assert_eq!(
        edit_ctrl.class,
        DialogStringOrId::Text("RichEdit20W".to_string())
    );

    // 2. Apply SetFont across copied dialogs
    let updated_fonts = apply_font_to_dialogs(
        &mut editor,
        &[IDD_INST, IDD_LICENSE, IDD_DIR, IDD_SELCOM, IDD_INSTFILES],
        "Segoe UI",
        9,
        true,
        NSIS_DEFAULT_LANG,
    )
    .expect("apply font");
    assert_eq!(updated_fonts, 5);

    // 3. Replace RT_MANIFEST (ID 1)
    let mut manifest = ManifestBuilder::new();
    manifest
        .xp_style(true)
        .request_execution_level(ExecutionLevel::Admin)
        .dpi_aware(DpiAware::PerMonitor)
        .dpi_awareness("PerMonitorV2, PerMonitor")
        .long_path_aware(LongPathAware::True)
        .max_version_tested("10.0.19041.0")
        .gdi_scaling(true)
        .disable_window_filtering(true)
        .add_all_supported_os();
    let expected_manifest = manifest.generate();
    assert!(manifest.apply_to_pe_default_lang(&mut editor));

    // 4. Replace RT_VERSION (ID 1)
    let mut ver = VersionInfoBuilder::new();
    ver.set_product_version_str("3.11.2.42").unwrap();
    ver.set_file_version_str("1.2.3.4").unwrap();
    ver.add_version_key_default("ProductName", "RSIS Test Installer")
        .unwrap();
    ver.add_version_key_default("CompanyName", "RSIS Contributors")
        .unwrap();
    ver.add_version_key_default("FileDescription", "RSIS PE Integration Test")
        .unwrap();
    ver.add_version_key_default("FileVersion", "1.2.3.4")
        .unwrap();
    ver.add_version_key_default("LegalCopyright", "Copyright (C) 2026 RSIS")
        .unwrap();
    assert_eq!(ver.apply_to_pe(&mut editor), 1);

    // 5. Replace RT_GROUP_ICON (103) + RT_ICON (1..=N) reserving slots for uninst.ico
    let inst_group = IconEditor::parse_ico(&nsis_ico).expect("parse nsis.ico");
    let uninst_group = IconEditor::parse_ico(&uninst_ico).expect("parse uninst.ico");
    IconEditor::set_main_icon(&mut editor, IDI_ICON2, &inst_group, Some(&uninst_group))
        .expect("set_main_icon");

    // 6. Replace RT_BITMAP (IDB_BITMAP1 = 110)
    let bmp_info =
        BitmapEditor::update_check_bitmap(&mut editor, &check_bmp).expect("update_check_bitmap");
    assert_eq!(bmp_info.width, 96);
    assert_eq!(bmp_info.height, 16);
    assert!(bmp_info.bpp <= 8);

    // 7. Also add a named string resource to verify UTF-16LE string resource names survive rebuild
    editor.update_resource("RSIS_CUSTOM", "HELLO_WORLD", NSIS_DEFAULT_LANG, b"payload-123".to_vec());

    // 8. Resize `.ndata` like NSIS SetVarsSection (e.g. 64 user vars * 2048 bytes = 131072 bytes)
    let old_rsrc_va = editor.resource_section_va();
    editor
        .set_section_virtual_size(NSIS_VARS_SECTION, 64 * 2048)
        .expect("resize .ndata");
    assert!(
        editor.resource_section_va() > old_rsrc_va,
        ".rsrc VA should shift after expanding .ndata"
    );

    // 9. Save to temp file, read back from disk, and verify every invariant!
    let modified_bytes = editor.save().expect("save modified PE");
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    fs::write(tmp.path(), &modified_bytes).expect("write modified PE");
    let disk_bytes = fs::read(tmp.path()).expect("read modified PE back");

    assert_pe_invariants(&disk_bytes);

    let reparsed = ResourceEditor::from_pe_bytes(&disk_bytes).expect("reparse modified PE");

    // Verify `.ndata` virtual size updated & DISCARDABLE cleared
    let (_, ndata_sec) = reparsed
        .headers()
        .section_by_name(NSIS_VARS_SECTION)
        .expect(".ndata present");
    assert_eq!(ndata_sec.virtual_size, 64 * 2048);
    assert_eq!(ndata_sec.characteristics & IMAGE_SCN_MEM_DISCARDABLE, 0);

    // Verify manifest bytes exact match
    let saved_manifest = reparsed
        .get_resource(RT_MANIFEST, RT_MANIFEST_ID, NSIS_DEFAULT_LANG)
        .expect("RT_MANIFEST present");
    assert_eq!(std::str::from_utf8(saved_manifest).unwrap(), expected_manifest);

    // Verify RT_VERSION parses cleanly and matches every version field & string key
    let saved_ver_bytes = reparsed
        .get_resource(RT_VERSION, VS_VERSION_INFO_ID, NSIS_DEFAULT_LANG)
        .expect("RT_VERSION present");
    let parsed_ver = ParsedVersionInfo::parse(saved_ver_bytes).expect("parse RT_VERSION");
    let ffi = parsed_ver.fixed_info.expect("VS_FIXEDFILEINFO present");
    assert_eq!(ffi.signature, VS_FFI_SIGNATURE);
    assert_eq!(ffi.product_version_quad(), (3, 11, 2, 42));
    assert_eq!(ffi.file_version_quad(), (1, 2, 3, 4));
    assert_eq!(parsed_ver.string_tables.len(), 1);
    let st = &parsed_ver.string_tables[0];
    assert_eq!(st.lang_id, NSIS_DEFAULT_LANG);
    assert_eq!(st.find_key("ProductName"), Some("RSIS Test Installer"));
    assert_eq!(st.find_key("CompanyName"), Some("RSIS Contributors"));
    assert_eq!(st.find_key("FileDescription"), Some("RSIS PE Integration Test"));
    assert_eq!(st.find_key("LegalCopyright"), Some("Copyright (C) 2026 RSIS"));
    assert_eq!(parsed_ver.translations, vec![(NSIS_DEFAULT_LANG, 1200)]);

    // Verify bitmap resource equals bitmap1.bmp minus 14-byte BITMAPFILEHEADER
    let saved_bmp = reparsed
        .get_resource(RT_BITMAP, IDB_BITMAP1, NSIS_DEFAULT_LANG)
        .expect("RT_BITMAP present");
    assert_eq!(saved_bmp, &check_bmp[14..]);

    // Verify named string resource survived round-trip
    let saved_custom = reparsed
        .get_resource("RSIS_CUSTOM", "HELLO_WORLD", NSIS_DEFAULT_LANG)
        .expect("custom named resource present");
    assert_eq!(saved_custom, b"payload-123");

    // Verify dialogs copied from modern.exe + font updated to Segoe UI 9
    for &(dlg_id, _) in ALL_UI_DIALOG_MAPPINGS {
        let dlg_bytes = reparsed
            .get_resource(RT_DIALOG, dlg_id, NSIS_DEFAULT_LANG)
            .unwrap_or_else(|| panic!("dialog {dlg_id} missing after save"));
        let dlg = DialogTemplate::parse(dlg_bytes).expect("reparse saved dialog");
        if matches!(
            dlg_id,
            IDD_INST | IDD_LICENSE | IDD_DIR | IDD_SELCOM | IDD_INSTFILES
        ) {
            assert_eq!(dlg.font(), Some(("Segoe UI", 9)));
        }
    }

    // Verify installer icon group matches nsis.ico
    let saved_inst_icon =
        IconGroup::from_pe_resource(&reparsed, IDI_ICON2, NSIS_DEFAULT_LANG).expect("load inst icon");
    assert_eq!(saved_inst_icon.len(), inst_group.len());
    for (a, b) in saved_inst_icon.icons.iter().zip(inst_group.icons.iter()) {
        assert_eq!(a.meta, b.meta);
        assert_eq!(a.data, b.data);
    }

    // 10. Test `generate_unicons_offsets` (both raw `.ico` input AND pre-built stream input!)
    //     and simulate NSIS `WriteUninstaller` icon patching!
    let patch_from_ico =
        generate_unicons_offsets(&disk_bytes, &uninst_ico, IDI_ICON2).expect("unicons from .ico");
    let raw_stream = IconEditor::generate_uninstall_icon_data(&inst_group, &uninst_group);
    let patch_from_stream =
        generate_unicons_offsets(&disk_bytes, &raw_stream, IDI_ICON2).expect("unicons from stream");
    assert_eq!(
        patch_from_ico, patch_from_stream,
        "both input modes must yield identical uninstaller icon patch bytes"
    );

    // Apply patch to a copy of the installer PE (just like NSIS WriteUninstaller does!)
    let mut uninst_pe_bytes = disk_bytes.clone();
    IconEditor::apply_uninstaller_icon_patch(&mut uninst_pe_bytes, &patch_from_ico)
        .expect("apply uninstaller icon patch");

    // Re-parse the patched uninstaller PE and verify its icon now matches uninst.ico byte-for-byte!
    let uninst_re = ResourceEditor::from_pe_bytes(&uninst_pe_bytes).expect("reparse uninst PE");
    let patched_icon =
        IconGroup::from_pe_resource(&uninst_re, IDI_ICON2, NSIS_DEFAULT_LANG)
            .expect("load patched uninst icon");
    assert_eq!(patched_icon.len(), uninst_group.len());
    for (a, b) in patched_icon.icons.iter().zip(uninst_group.icons.iter()) {
        assert_eq!(a.meta, b.meta);
        assert_eq!(a.data, b.data);
    }
}

#[test]
fn parse_real_nsis_plugin_dll_exports() {
    let cases: &[(&str, &[&str])] = &[
        (
            "nsDialogs.dll",
            &[
                "Create",
                "CreateControl",
                "CreateTimer",
                "KillTimer",
                "Show",
                "SelectFileDialog",
                "SelectFolderDialog",
                "SetRTL",
                "GetUserData",
                "SetUserData",
                "OnClick",
                "OnChange",
                "OnNotify",
                "OnBack",
            ],
        ),
        (
            "UserInfo.dll",
            &["GetName", "GetAccountType", "GetOriginalAccountType"],
        ),
        ("System.dll", &["Alloc", "Call", "Copy", "Free", "Get", "Int64Op", "Store", "StrAlloc"]),
        ("nsExec.dll", &["Exec", "ExecToLog", "ExecToStack"]),
    ];

    for &(dll_name, expected_exports) in cases {
        let unicode_path = Path::new(PLUGINS_UNICODE_DIR).join(dll_name);
        let info = DllExportReader::read_file(&unicode_path)
            .unwrap_or_else(|e| panic!("read exports of {}: {e}", unicode_path.display()));
        assert_eq!(info.machine, Machine::I386, "{dll_name} machine");
        assert_eq!(info.format, PeFormat::Pe32, "{dll_name} format");
        assert!(info.is_dll, "{dll_name} should have IMAGE_FILE_DLL");

        for &sym in expected_exports {
            assert!(
                info.has_export(sym),
                "expected export '{sym}' in {} (found: {:?})",
                unicode_path.display(),
                info.export_names()
            );
        }

        // Also check the ANSI plugin counterpart if present
        let ansi_path = Path::new(PLUGINS_ANSI_DIR).join(dll_name);
        if ansi_path.exists() {
            let ansi_info = DllExportReader::read_file(&ansi_path).expect("read ANSI plugin");
            assert_eq!(ansi_info.machine, Machine::I386);
            assert!(ansi_info.is_dll);
            for &sym in expected_exports {
                assert!(
                    ansi_info.has_export(sym),
                    "expected export '{sym}' in ANSI {dll_name}"
                );
            }
        }
    }
}

#[test]
fn dialog_template_ex_rtl_and_branding_image() {
    // Build a synthetic DLGTEMPLATEEX with Button, Edit, Static, SysTreeView32, and creation_data
    let orig = DialogTemplate {
        extended: true,
        help_id: 0x1234,
        style: DS_SHELLFONT | WS_VISIBLE,
        ex_style: 0,
        x: 10,
        y: 20,
        width: 300,
        height: 200,
        menu: DialogStringOrId::None,
        class: DialogStringOrId::None,
        title: DialogStringOrId::Text("Installer Title".into()),
        font_size: 8,
        font_weight: 400,
        font_italic: 0,
        font_charset: 1,
        font_name: DialogStringOrId::Text("MS Shell Dlg".into()),
        items: vec![
            DialogItemTemplate {
                help_id: 1,
                style: WS_CHILD | WS_VISIBLE | BS_CHECKBOX | BS_LEFT,
                ex_style: 0,
                x: 10,
                y: 10,
                width: 80,
                height: 14,
                id: 100,
                id_high: 0,
                class: DialogStringOrId::Id(ATOM_CLASS_BUTTON),
                title: DialogStringOrId::Text("Accept".into()),
                creation_data: vec![0xDE, 0xAD, 0xBE, 0xEF],
            },
            DialogItemTemplate {
                help_id: 2,
                style: WS_CHILD | WS_VISIBLE,
                ex_style: 0,
                x: 10,
                y: 30,
                width: 120,
                height: 14,
                id: IDC_DIR,
                id_high: 0,
                class: DialogStringOrId::Id(ATOM_CLASS_EDIT),
                title: DialogStringOrId::None,
                creation_data: Vec::new(),
            },
            DialogItemTemplate {
                help_id: 3,
                style: WS_CHILD | WS_VISIBLE | SS_LEFT,
                ex_style: 0,
                x: 10,
                y: 50,
                width: 100,
                height: 12,
                id: 0xFFFF,
                id_high: 0xFFFF,
                class: DialogStringOrId::Id(ATOM_CLASS_STATIC),
                title: DialogStringOrId::Text("Label".into()),
                creation_data: Vec::new(),
            },
            DialogItemTemplate {
                help_id: 4,
                style: WS_CHILD | WS_VISIBLE,
                ex_style: 0,
                x: 20,
                y: 70,
                width: 150,
                height: 80,
                id: IDC_TREE1,
                id_high: 0,
                class: DialogStringOrId::Text("SysTreeView32".into()),
                title: DialogStringOrId::None,
                creation_data: Vec::new(),
            },
        ],
    };

    let bytes = orig.to_bytes();
    let parsed = DialogTemplate::parse(&bytes).expect("parse DLGTEMPLATEEX");
    assert_eq!(parsed, orig);

    // Test AddBrandingImage (left)
    let mut branded = parsed.clone();
    let ctl = branded.add_branding_image(BrandingPosition::Left, 60, 4);
    assert_eq!(ctl.id, IDC_BRANDIMAGE);
    assert_eq!(branded.width, 300 + 60 + 8);
    assert_eq!(branded.find_branding_image_id(), Some(IDC_BRANDIMAGE));
    assert_eq!(branded.get_item(100).unwrap().x, 10 + 68);

    // Test ConvertToRTL
    let mut rtl = parsed.clone();
    rtl.convert_to_rtl();
    assert_eq!(
        rtl.ex_style & (WS_EX_RIGHT | WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR),
        WS_EX_RIGHT | WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR
    );
    let btn = rtl.get_item(100).unwrap();
    assert_eq!(btn.x, 300 - 80 - 10);
    assert_ne!(btn.style & BS_LEFTTEXT, 0);
    assert_ne!(btn.style & BS_RIGHT, 0);
    assert_eq!(btn.style & BS_LEFT, 0);

    let edit = rtl.get_item(IDC_DIR).unwrap();
    assert_ne!(edit.style & ES_RIGHT, 0);

    let label = rtl.get_item(0xFFFF).unwrap();
    assert_eq!(label.style & 0x1F, SS_RIGHT);

    let tree = rtl.get_item(IDC_TREE1).unwrap();
    assert_ne!(tree.ex_style & WS_EX_LAYOUTRTL, 0);
    assert_ne!(tree.ex_style & WS_EX_RIGHT, 0);
    assert_eq!(tree.ex_style & WS_EX_LEFTSCROLLBAR, 0);

    // Test SetFont toggling DS_SHELLFONT
    let mut font_dlg = parsed.clone();
    font_dlg.set_font("Tahoma", 10);
    assert_eq!(font_dlg.style & DS_SHELLFONT, DS_SETFONT);
    assert_eq!(font_dlg.font(), Some(("Tahoma", 10)));
    font_dlg.set_font("MS Shell Dlg", 8);
    assert_eq!(font_dlg.style & DS_SHELLFONT, DS_SHELLFONT);
}

#[test]
fn manifest_builder_matches_nsis_semantics() {
    // 1. Default builder emits admin UAC + Win7..Win10 supportedOS
    let def_xml = ManifestBuilder::new().generate();
    assert!(def_xml.contains("level=\"requireAdministrator\""));
    assert!(def_xml.contains(GUID_WIN_7));
    assert!(def_xml.contains(GUID_WIN_8));
    assert!(def_xml.contains(GUID_WIN_8_1));
    assert!(def_xml.contains(GUID_WIN_10));
    assert!(!def_xml.contains(GUID_WIN_VISTA));
    assert!(!def_xml.contains("Microsoft.Windows.Common-Controls"));

    // 2. Old comctl + exec_level_none + default supportedOS + no DPI => empty manifest
    let mut empty = ManifestBuilder::new();
    empty.request_execution_level(ExecutionLevel::None);
    assert_eq!(empty.generate(), "");

    // 3. All features enabled + custom GUID + custom append
    let mut full = ManifestBuilder::new();
    full.xp_style(true)
        .request_execution_level(ExecutionLevel::Highest)
        .dpi_aware(DpiAware::True)
        .dpi_awareness("PerMonitorV2")
        .long_path_aware(LongPathAware::True)
        .max_version_tested("10.0.22621.0")
        .gdi_scaling(true)
        .disable_window_filtering(true)
        .set_supported_os_tokens(&[
            "WinVista",
            "Win10",
            "{12345678-1234-1234-1234-1234567890ab}",
        ])
        .unwrap()
        .append_custom_string("/assembly", "<!--custom-->")
        .unwrap();

    let xml = full.generate();
    assert!(xml.contains("Microsoft.Windows.Common-Controls"));
    assert!(xml.contains("level=\"highestAvailable\""));
    assert!(xml.contains(GUID_WIN_VISTA));
    assert!(xml.contains(GUID_WIN_10));
    assert!(xml.contains("{12345678-1234-1234-1234-1234567890ab}"));
    assert!(xml.contains("<maxVersionTested Id=\"10.0.22621.0\"/>"));
    assert!(xml.contains("<disableWindowFiltering xmlns=\"http://schemas.microsoft.com/SMI/2011/WindowsSettings\">true</disableWindowFiltering>"));
    assert!(xml.contains("<gdiScaling xmlns=\"http://schemas.microsoft.com/SMI/2017/WindowsSettings\">true</gdiScaling>"));
    assert!(xml.contains("<dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware>"));
    assert!(xml.contains("<dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">PerMonitorV2</dpiAwareness>"));
    assert!(xml.contains("<longPathAware xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">true</longPathAware>"));
    assert!(xml.contains("<!--custom--></assembly>"));

    // Reject invalid GUID
    assert!(SupportedOs::parse_nsis("{not-a-guid}").is_err());
}

#[test]
fn version_info_multi_language_and_duplicate_key_error() {
    let mut vi = VersionInfoBuilder::new();
    vi.set_product_version_str("2.0.1.0").unwrap();
    // FileVersion should default to ProductVersion when unset
    assert_eq!(vi.fixed_info().file_version_quad(), (2, 0, 1, 0));

    vi.add_version_key(1033, 1200, "FileDescription", "English Desc")
        .unwrap();
    vi.add_version_key(1031, 1200, "FileDescription", "Deutsche Beschreibung")
        .unwrap();

    // Duplicate key (case-insensitive) for same language fails
    let dup = vi.add_version_key(1033, 1200, "filedescription", "Other");
    assert!(matches!(dup, Err(PeError::DuplicateVersionKey { .. })));

    let built = vi.build_all();
    assert_eq!(built.len(), 2);
    // Tables sorted by lang_id ascending: 1031 then 1033
    assert_eq!(built[0].0, 1031);
    assert_eq!(built[1].0, 1033);

    let parsed_de = ParsedVersionInfo::parse(&built[0].1).unwrap();
    assert_eq!(
        parsed_de.string_tables[0].find_key("FileDescription"),
        Some("Deutsche Beschreibung")
    );
    // Selected language (1031) appears first in VarFileInfo Translation
    assert_eq!(parsed_de.translations, vec![(1031, 1200), (1033, 1200)]);

    let parsed_en = ParsedVersionInfo::parse(&built[1].1).unwrap();
    assert_eq!(
        parsed_en.string_tables[0].find_key("FileDescription"),
        Some("English Desc")
    );
    assert_eq!(parsed_en.translations, vec![(1033, 1200), (1031, 1200)]);
}

#[test]
fn resource_editor_delete_prunes_empty_dirs_and_preserves_trailing_overlay() {
    let stub_bytes = fs::read(STUB_ZLIB_UNICODE).expect("read stub");
    let overlay = b"RSIS_TRAILING_INSTALLER_PAYLOAD_MAGIC_1234567890";
    let mut stub_with_overlay = stub_bytes.clone();
    stub_with_overlay.extend_from_slice(overlay);

    let mut editor = ResourceEditor::from_pe_bytes(&stub_with_overlay).expect("open stub+overlay");
    editor.update_resource(RT_RCDATA, 999, 1033, vec![1, 2, 3, 4]);
    editor.update_resource(RT_RCDATA, 999, 1031, vec![5, 6, 7, 8]);
    assert!(editor.delete_resource(RT_RCDATA, 999, ALL_LANG_ID));
    assert!(editor.get_resource(RT_RCDATA, 999, ANY_LANG_ID).is_none());
    // Type directory RT_RCDATA should have been pruned completely
    assert!(editor.root().get(&ResourceId::Id(RT_RCDATA)).is_none());

    // Delete an unused dialog like ProcessPages does
    assert!(editor.delete_resource(RT_DIALOG, IDD_LICENSE, NSIS_DEFAULT_LANG));

    let saved = editor.save().expect("save with overlay");
    assert!(
        saved.ends_with(overlay),
        "trailing installer overlay bytes must be preserved verbatim"
    );
    assert_pe_invariants(&saved);
}

#[test]
fn pe32_plus_synthetic_exports_and_trailing_section_shift() {
    // Build a minimal valid PE32+ (AMD64) DLL with 3 sections:
    // 0: .text  (VA 0x1000, RawPtr 0x400, RawSz 0x200)
    // 1: .rsrc  (VA 0x2000, RawPtr 0x600, RawSz 0x200)  <-- middle section!
    // 2: .edata (VA 0x3000, RawPtr 0x800, RawSz 0x200)  <-- trailing export section!
    let mut img = vec![0u8; 0xA00];

    // DOS header
    img[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
    let pe_off: usize = 0x80;
    img[60..64].copy_from_slice(&(pe_off as u32).to_le_bytes());

    // NT signature + COFF FileHeader
    img[pe_off..pe_off + 4].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());
    let fh = pe_off + 4;
    img[fh..fh + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    img[fh + 2..fh + 4].copy_from_slice(&3u16.to_le_bytes()); // 3 sections
    img[fh + 16..fh + 18].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader (PE32+ with 16 DDs)
    img[fh + 18..fh + 20].copy_from_slice(&(IMAGE_FILE_DLL | 0x0022).to_le_bytes());

    // PE32+ OptionalHeader (starts at fh + 20 = 0x98, size 240 -> ends at 0x188)
    let oh = fh + 20;
    img[oh..oh + 2].copy_from_slice(&IMAGE_NT_OPTIONAL_HDR64_MAGIC.to_le_bytes());
    img[oh + 16..oh + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint
    img[oh + 20..oh + 24].copy_from_slice(&0x1000u32.to_le_bytes()); // BaseOfCode
    img[oh + 24..oh + 32].copy_from_slice(&0x0000_0001_8000_0000u64.to_le_bytes()); // ImageBase
    img[oh + 32..oh + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    img[oh + 36..oh + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    img[oh + 56..oh + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
    img[oh + 60..oh + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
    img[oh + 108..oh + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // DataDirectory[0] = Export at VA 0x3000, size 0x100
    let dd_off = oh + 112;
    img[dd_off..dd_off + 4].copy_from_slice(&0x3000u32.to_le_bytes());
    img[dd_off + 4..dd_off + 8].copy_from_slice(&0x100u32.to_le_bytes());
    // DataDirectory[2] = Resource at VA 0x2000, size 0x10
    img[dd_off + 16..dd_off + 20].copy_from_slice(&0x2000u32.to_le_bytes());
    img[dd_off + 20..dd_off + 24].copy_from_slice(&0x10u32.to_le_bytes());

    // Section headers at oh + 240
    let sh = oh + 240;
    let write_sec = |buf: &mut [u8], idx: usize, name: &[u8; 8], vs: u32, va: u32, raw_sz: u32, raw_ptr: u32, ch: u32| {
        let o = sh + idx * 40;
        buf[o..o + 8].copy_from_slice(name);
        buf[o + 8..o + 12].copy_from_slice(&vs.to_le_bytes());
        buf[o + 12..o + 16].copy_from_slice(&va.to_le_bytes());
        buf[o + 16..o + 20].copy_from_slice(&raw_sz.to_le_bytes());
        buf[o + 20..o + 24].copy_from_slice(&raw_ptr.to_le_bytes());
        buf[o + 36..o + 40].copy_from_slice(&ch.to_le_bytes());
    };
    write_sec(&mut img, 0, b".text\0\0\0", 0x100, 0x1000, 0x200, 0x400, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ);
    write_sec(&mut img, 1, b".rsrc\0\0\0", 0x10, 0x2000, 0x200, 0x600, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);
    write_sec(&mut img, 2, b".edata\0\0", 0x100, 0x3000, 0x200, 0x800, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);

    // Populate `.edata` at file offset 0x800 (RVA 0x3000) with 2 exported functions
    let mut ed = BinaryWriter::new();
    ed.write_u32(0); // Characteristics
    ed.write_u32(0); // TimeDateStamp
    ed.write_u16(0); // MajorVersion
    ed.write_u16(0); // MinorVersion
    ed.write_u32(0x3060); // Name RVA ("test64.dll")
    ed.write_u32(1); // Base ordinal
    ed.write_u32(2); // NumberOfFunctions
    ed.write_u32(2); // NumberOfNames
    ed.write_u32(0x3030); // AddressOfFunctions
    ed.write_u32(0x3040); // AddressOfNames
    ed.write_u32(0x3050); // AddressOfNameOrdinals
    ed.write_zeros(0x30 - ed.len());
    // AddressOfFunctions @ 0x3030
    ed.write_u32(0x1010);
    ed.write_u32(0x1020);
    ed.write_zeros(0x40 - ed.len());
    // AddressOfNames @ 0x3040
    ed.write_u32(0x3070);
    ed.write_u32(0x3080);
    ed.write_zeros(0x50 - ed.len());
    // AddressOfNameOrdinals @ 0x3050
    ed.write_u16(0);
    ed.write_u16(1);
    ed.write_zeros(0x60 - ed.len());
    // DLL Name @ 0x3060
    ed.write_bytes(b"test64.dll\0");
    ed.write_zeros(0x70 - ed.len());
    // Export 0 @ 0x3070
    ed.write_bytes(b"InitPlugin\0");
    ed.write_zeros(0x80 - ed.len());
    // Export 1 @ 0x3080
    ed.write_bytes(b"RunAction\0");
    img[0x800..0x800 + ed.len()].copy_from_slice(ed.as_slice());

    // 1. Read exports from the PE32+ DLL
    let exports = DllExportReader::read(&img).expect("read PE32+ exports");
    assert_eq!(exports.format, PeFormat::Pe32Plus);
    assert_eq!(exports.machine, Machine::Amd64);
    assert!(exports.is_dll);
    assert_eq!(exports.dll_name.as_deref(), Some("test64.dll"));
    assert_eq!(exports.export_names(), vec!["InitPlugin", "RunAction"]);
    assert_eq!(exports.exports[0].ordinal, 1);
    assert_eq!(exports.exports[0].rva, 0x1010);
    assert_eq!(exports.exports[1].ordinal, 2);
    assert_eq!(exports.exports[1].rva, 0x1020);

    // 2. Grow the middle `.rsrc` section past 0x1000 bytes so trailing `.edata` must shift both
    //    its PointerToRawData AND its VirtualAddress + DataDirectory[0]!
    let mut editor = ResourceEditor::from_pe_bytes(&img).expect("open PE32+ resources");
    let big_blob = vec![0xABu8; 0x1500];
    editor.update_resource(RT_RCDATA, 1, NSIS_DEFAULT_LANG, big_blob.clone());
    let saved = editor.save().expect("save resized PE32+");

    assert_pe_invariants(&saved);
    let reparsed = ResourceEditor::from_pe_bytes(&saved).expect("reparse PE32+");
    assert_eq!(
        reparsed.get_resource(RT_RCDATA, 1, NSIS_DEFAULT_LANG),
        Some(big_blob.as_slice())
    );
    // `.edata` section header & DataDirectory[0] should have shifted from VA 0x3000 -> 0x4000
    let (_, edata_sec) = reparsed.headers().section_by_name(".edata").unwrap();
    assert_eq!(edata_sec.virtual_address, 0x4000);
    assert!(edata_sec.pointer_to_raw_data > 0x800);
    let exp_dd = reparsed
        .headers()
        .data_directory(IMAGE_DIRECTORY_ENTRY_EXPORT)
        .unwrap();
    assert_eq!(exp_dd.virtual_address, 0x4000);
}

#[test]
fn icon_mismatched_counts_png_and_extra_icon() {
    let stub_bytes = fs::read(STUB_ZLIB_UNICODE).expect("read stub");

    // Helper to synthesize a valid-header IconEntry
    let make_entry = |idx: usize, w: u8, h: u8, payload: Vec<u8>| IconEntry {
        index: idx,
        meta: IconMeta {
            width: w,
            height: h,
            palette_entries: 0,
            reserved: 0,
            planes: 1,
            bits_per_pixel: 32,
            raw_size: payload.len() as u32,
        },
        data: payload,
    };

    // Case A: installer has FEWER images (2) than uninstaller (4, including a PNG blob)
    let mut png_blob = b"\x89PNG\r\n\x1a\n".to_vec();
    png_blob.extend_from_slice(&[0x42u8; 300]);
    let inst_2 = IconGroup {
        icon_type: ICO_TYPE_ICON,
        icons: vec![
            make_entry(0, 16, 16, vec![0x11; 128]),
            make_entry(1, 32, 32, vec![0x22; 512]),
        ],
    };
    let uninst_4 = IconGroup {
        icon_type: ICO_TYPE_ICON,
        icons: vec![
            make_entry(0, 0, 0, png_blob.clone()), // 256x256 PNG
            make_entry(1, 48, 48, vec![0xAA; 700]),
            make_entry(2, 32, 32, vec![0xBB; 256]),
            make_entry(3, 16, 16, vec![0xCC; 64]),
        ],
    };
    assert!(uninst_4.icons[0].is_png());

    // Round-trip `.ico` serialization
    let uninst_ico_bytes = uninst_4.to_ico_bytes();
    let reparsed_uninst = IconGroup::from_ico_bytes(&uninst_ico_bytes).expect("reparse .ico");
    assert_eq!(reparsed_uninst, uninst_4);

    let mut editor = ResourceEditor::from_pe_bytes(&stub_bytes).expect("open stub");
    IconEditor::set_main_icon(&mut editor, IDI_ICON2, &inst_2, Some(&uninst_4))
        .expect("set_main_icon 2 vs 4");
    // Also attach an extra icon at ID 200 (uses RT_ICON >= 100)
    IconEditor::set_extra_icon(&mut editor, 200, NSIS_DEFAULT_LANG, &uninst_ico_bytes)
        .expect("set_extra_icon");

    let saved = editor.save().expect("save PE");
    assert_pe_invariants(&saved);

    // Generate offsets directly from raw `.ico` and patch a copy for uninstaller
    let patch = generate_unicons_offsets(&saved, &uninst_ico_bytes, IDI_ICON2)
        .expect("generate_unicons_offsets 2 vs 4");
    let mut uninst_pe = saved.clone();
    IconEditor::apply_uninstaller_icon_patch(&mut uninst_pe, &patch)
        .expect("apply_uninstaller_icon_patch");

    let uninst_re = ResourceEditor::from_pe_bytes(&uninst_pe).expect("reparse uninst PE");
    let loaded_uninst = IconGroup::from_pe_resource(&uninst_re, IDI_ICON2, NSIS_DEFAULT_LANG)
        .expect("load patched 4-image uninst icon");
    assert_eq!(loaded_uninst, uninst_4);

    // Extra icon at ID 200 also intact!
    let loaded_extra = IconGroup::from_pe_resource(&uninst_re, 200, NSIS_DEFAULT_LANG)
        .expect("load extra icon 200");
    assert_eq!(loaded_extra, uninst_4);

    // Case B: installer has MORE images (4) than uninstaller (2)
    let mut editor2 = ResourceEditor::from_pe_bytes(&stub_bytes).expect("open stub");
    IconEditor::set_main_icon(&mut editor2, IDI_ICON2, &uninst_4, Some(&inst_2))
        .expect("set_main_icon 4 vs 2");
    let saved2 = editor2.save().expect("save PE 2");
    assert_pe_invariants(&saved2);

    let inst_2_ico = inst_2.to_ico_bytes();
    let patch2 = generate_unicons_offsets(&saved2, &inst_2_ico, IDI_ICON2)
        .expect("generate_unicons_offsets 4 vs 2");
    let mut uninst_pe2 = saved2.clone();
    IconEditor::apply_uninstaller_icon_patch(&mut uninst_pe2, &patch2).expect("patch 4 vs 2");
    let uninst_re2 = ResourceEditor::from_pe_bytes(&uninst_pe2).expect("reparse");
    let loaded_uninst2 = IconGroup::from_pe_resource(&uninst_re2, IDI_ICON2, NSIS_DEFAULT_LANG)
        .expect("load patched 2-image uninst icon");
    assert_eq!(loaded_uninst2, inst_2);
}

#[test]
fn bitmap_validation_and_all_nsis_stubs_and_uis() {
    // Reject non-BMP and invalid CheckBitmap dimensions / bpp
    assert!(matches!(
        BitmapEditor::bmp_to_resource(b"NOT_A_BMP_FILE_12345678901234567890"),
        Err(PeError::InvalidBitmap(_))
    ));

    // Synthesize a 24-bpp 96x16 BMP (valid BMP, but rejected by CheckBitmap's <=8bpp rule)
    let mut bmp24 = BinaryWriter::new();
    bmp24.write_bytes(b"BM");
    bmp24.write_u32(14 + 40 + 4);
    bmp24.write_u16(0);
    bmp24.write_u16(0);
    bmp24.write_u32(14 + 40);
    bmp24.write_u32(40); // BITMAPINFOHEADER
    bmp24.write_i32(96); // width
    bmp24.write_i32(16); // height (bottom-up)
    bmp24.write_u16(1); // planes
    bmp24.write_u16(24); // bpp (> 8!)
    bmp24.write_zeros(24 + 4);
    let bmp24_bytes = bmp24.into_vec();
    let info24 = BitmapEditor::parse_bmp_info(&bmp24_bytes).expect("parse 24bpp bmp");
    assert_eq!((info24.width, info24.height, info24.bpp), (96, 16, 24));
    assert_eq!(
        BitmapEditor::bmp_to_resource(&bmp24_bytes).unwrap(),
        &bmp24_bytes[14..]
    );

    let stub_bytes = fs::read(STUB_ZLIB_UNICODE).expect("read stub");
    let mut editor = ResourceEditor::from_pe_bytes(&stub_bytes).expect("open stub");
    assert!(matches!(
        BitmapEditor::update_check_bitmap(&mut editor, &bmp24_bytes),
        Err(PeError::InvalidBitmap(_))
    ));

    // Verify modern_headerbmp.exe detects a branding image holder via copy_ui_dialogs
    let headerbmp_path = Path::new(r"D:\NSIS\Contrib\UIs\modern_headerbmp.exe");
    if headerbmp_path.exists() {
        let ui_bytes = fs::read(headerbmp_path).expect("read modern_headerbmp.exe");
        let res = copy_ui_dialogs(&mut editor, &ui_bytes, &[(IDD_INST, IDD_INST)])
            .expect("copy IDD_INST from modern_headerbmp.exe");
        assert_eq!(res.copied_count, 1);
        assert!(
            res.branding_image_id.is_some(),
            "modern_headerbmp.exe IDD_INST should have a branding image Static SS_BITMAP control"
        );
    }

    // Verify all NSIS stubs in D:\NSIS\Stubs parse cleanly and pass save_and_reload invariants
    for entry in fs::read_dir(r"D:\NSIS\Stubs").expect("read Stubs dir") {
        let path = entry.unwrap().path();
        if path.file_name().and_then(|n| n.to_str()) == Some("uninst") {
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        let mut re = ResourceEditor::from_pe_bytes(&bytes)
            .unwrap_or_else(|e| panic!("parse stub {}: {e}", path.display()));
        re.update_resource("TEST_TYPE", "UTF16_NAME_Ü", NSIS_DEFAULT_LANG, vec![9, 8, 7]);
        let saved = re.save_and_reload().expect("save_and_reload stub");
        assert_pe_invariants(&saved);
        assert_eq!(
            re.get_resource("TEST_TYPE", "UTF16_NAME_Ü", NSIS_DEFAULT_LANG),
            Some(&[9u8, 8, 7][..])
        );
        // Verify updated file offset actually points to [9, 8, 7] inside `saved`
        let off = re
            .get_resource_offset("TEST_TYPE", "UTF16_NAME_Ü", NSIS_DEFAULT_LANG)
            .expect("offset populated after save_and_reload") as usize;
        assert_eq!(&saved[off..off + 3], &[9, 8, 7]);
    }
}

#[test]
fn windows_system_pe32_plus_checksum_and_exports_and_codepages() {
    // Verify our PE CheckSum matches Microsoft's own signed PE32+ executable
    let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
    if notepad.exists() {
        let bytes = fs::read(notepad).expect("read notepad.exe");
        let pe = PeFile::parse(&bytes).expect("parse notepad.exe");
        assert_eq!(pe.format(), PeFormat::Pe32Plus);
        assert!(pe.verify_checksum(), "notepad.exe PE CheckSum must match");
    }

    // Verify PE32+ DLL export parsing (including forwarded exports) on kernel32.dll
    let kernel32 = Path::new(r"C:\Windows\System32\kernel32.dll");
    if kernel32.exists() {
        let info = DllExportReader::read_file(kernel32).expect("read kernel32.dll exports");
        assert_eq!(info.format, PeFormat::Pe32Plus);
        assert!(info.is_dll);
        assert!(info.has_export("CreateFileW"));
        assert!(info.has_export("GetProcAddress"));
        assert!(info.has_export("LoadLibraryW"));
        // Verify forwarded export detection works (e.g., HeapAlloc -> NTDLL.RtlAllocateHeap)
        let has_forwarder = info.exports.iter().any(|e| e.forwarder.is_some());
        assert!(has_forwarder, "kernel32.dll should have forwarded exports");
    }

    // Verify Windows codepage encoding/decoding helpers
    let enc_1252 = encode_windows_codepage("Café €", 1252);
    assert_eq!(decode_windows_codepage(&enc_1252, 1252), "Café €");
    let enc_1251 = encode_windows_codepage("Привет", 1251);
    assert_eq!(decode_windows_codepage(&enc_1251, 1251), "Привет");
}
