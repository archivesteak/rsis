//! Comprehensive PE32/PE32+ resource editing, dialog template, icon/bitmap/version/manifest,
//! and parser hardening integration tests for `rsis::pe`.

use std::fs;
use std::path::PathBuf;

use rsis::pe::binary::{
    checked_align_up_u32, read_u16_at, read_u32_at, write_u16_at, write_u32_at, BinaryWriter,
};

#[inline]
fn align_up_u32(value: u32, align: u32) -> u32 {
    checked_align_up_u32(value, align).expect("align_up_u32 overflow in test")
}
use rsis::pe::{
    apply_font_to_dialogs, calculate_pe_checksum_auto, copy_ui_dialogs, generate_unicons_offsets,
    BitmapEditor, BrandingPosition, DialogItemTemplate, DialogStringOrId, DialogTemplate, DpiAware,
    ExecutionLevel, IconEditor, IconEntry, IconGroup, IconMeta, LongPathAware, Machine,
    ManifestBuilder, ParsedVersionInfo, PeError, PeFile, PeFormat, ResourceEditor, ResourceId,
    SupportedOs, VersionInfoBuilder, ALL_LANG_ID, ALL_UI_DIALOG_MAPPINGS, ANY_LANG_ID,
    ATOM_CLASS_BUTTON, ATOM_CLASS_EDIT, ATOM_CLASS_STATIC, BS_CHECKBOX, BS_LEFT, BS_LEFTTEXT,
    BS_RIGHT, DEFAULT_LANG_ID, DEFAULT_RSIS_VERSION, DS_SETFONT, DS_SHELLFONT, ES_RIGHT,
    GUID_WIN_10, GUID_WIN_7, GUID_WIN_8, GUID_WIN_8_1, GUID_WIN_VISTA, ICO_TYPE_ICON, IDB_BITMAP1,
    IDC_BRANDIMAGE, IDC_DIR, IDC_EDIT1, IDC_TREE1, IDD_DIR, IDD_INST, IDD_INSTFILES, IDD_LICENSE,
    IDD_SELCOM, IDI_ICON2, IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS,
    IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_DEBUG, IMAGE_DIRECTORY_ENTRY_EXPORT,
    IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, IMAGE_DIRECTORY_ENTRY_RESOURCE,
    IMAGE_DLLCHARACTERISTICS_APPCONTAINER, IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT,
    IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY, IMAGE_DLLCHARACTERISTICS_GUARD_CF,
    IMAGE_DOS_SIGNATURE, IMAGE_FILE_DLL, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386,
    IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_NT_SIGNATURE,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, MAX_RSRC_NODES,
    RT_BITMAP, RT_DIALOG, RT_GROUP_ICON, RT_ICON, RT_MANIFEST, RT_MANIFEST_ID, RT_RCDATA,
    RT_VERSION, SS_LEFT, SS_RIGHT, VS_FFI_SIGNATURE, VS_VERSION_INFO_ID, WS_CHILD, WS_EX_LAYOUTRTL,
    WS_EX_LEFTSCROLLBAR, WS_EX_RIGHT, WS_EX_RTLREADING, WS_VISIBLE,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rsis_stub_x64() -> PathBuf {
    repo_root().join("target").join("stubs").join("zstd-x64.exe")
}

fn rsis_stub_x86() -> PathBuf {
    repo_root().join("target").join("stubs").join("zstd-x86.exe")
}

fn stub_resource(name: &str) -> PathBuf {
    repo_root()
        .join("crates")
        .join("rsis-stub")
        .join("resources")
        .join(name)
}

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

    let rsrc_idx = hdr.resource_section_index().expect("has .rsrc section");
    let rsrc_sec = &hdr.sections[rsrc_idx];
    let rsrc_dd = hdr
        .data_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)
        .expect("has resource data directory");
    assert_eq!(rsrc_dd.virtual_address, rsrc_sec.virtual_address);
    assert_eq!(rsrc_dd.size, rsrc_sec.virtual_size);

    assert!(pe.verify_checksum(), "PE CheckSum mismatch");
    let auto_csum = calculate_pe_checksum_auto(pe_bytes).expect("auto checksum");
    assert_eq!(opt.checksum, auto_csum);
    assert_ne!(opt.checksum, 0);
}

#[test]
fn parse_compiled_rust_stubs_and_all_dialog_resources() {
    for (path, expected_fmt, expected_mach) in [
        (rsis_stub_x64(), PeFormat::Pe32Plus, Machine::Amd64),
        (rsis_stub_x86(), PeFormat::Pe32, Machine::I386),
    ] {
        let stub_bytes = fs::read(&path)
            .unwrap_or_else(|e| panic!("read stub '{}': {e}", path.display()));
        let stub_pe = PeFile::parse(&stub_bytes).expect("parse Rust stub PE");
        assert_eq!(stub_pe.format(), expected_fmt);
        assert_eq!(stub_pe.machine(), expected_mach);
        assert!(!stub_pe.is_dll());
        assert!(stub_pe.headers().section_by_name(".rsrc").is_some());

        let stub_re = ResourceEditor::from_pe(stub_pe).expect("open stub resources");
        assert!(stub_re.get_resource(RT_GROUP_ICON, IDI_ICON2, ANY_LANG_ID).is_some());
        assert!(stub_re.get_resource(RT_BITMAP, IDB_BITMAP1, ANY_LANG_ID).is_some());

        // Classic dialogs 102..=111 AND native RSIS dialogs 112..=114 must all parse and round-trip!
        for dlg_id in [102u16, 103, 104, 105, 106, 107, 108, 109, 111, 112, 113, 114] {
            let raw = stub_re
                .get_resource(RT_DIALOG, dlg_id, ANY_LANG_ID)
                .unwrap_or_else(|| panic!("missing dialog {dlg_id} in '{}'", path.display()));
            let parsed = DialogTemplate::parse(raw)
                .unwrap_or_else(|e| panic!("parse dialog {dlg_id}: {e}"));
            assert!(parsed.width() > 0 && parsed.height() > 0);
            let reserialized = parsed.to_bytes().expect("serialize dialog");
            let reparsed = DialogTemplate::parse(&reserialized).expect("reparse dialog");
            assert_eq!(parsed, reparsed, "dialog {dlg_id} round-trip mismatch");
        }
    }

    // Optionally also verify NSIS Contrib\UIs\modern.exe when configured/installed on host.
    if let Some(modern_path) = optional_host_nsis_modern_ui() {
        let ui_bytes = fs::read(&modern_path).expect("read modern.exe");
        let ui_re = ResourceEditor::from_pe_bytes(&ui_bytes).expect("parse modern.exe");
        for &(dlg_id, _) in ALL_UI_DIALOG_MAPPINGS {
            let raw = ui_re
                .get_resource(RT_DIALOG, dlg_id, ANY_LANG_ID)
                .unwrap_or_else(|| panic!("missing dialog {dlg_id} in modern.exe"));
            let parsed = DialogTemplate::parse(raw).expect("parse modern.exe dialog");
            let reparsed =
                DialogTemplate::parse(&parsed.to_bytes().expect("serialize")).expect("reparse");
            assert_eq!(parsed, reparsed);
        }
    }
}

fn optional_host_nsis_modern_ui() -> Option<PathBuf> {
    for var in ["RSIS_TEST_NSIS_DIR", "NSISDIR"] {
        if let Some(val) = std::env::var_os(var) {
            let p = PathBuf::from(val).join("Contrib").join("UIs").join("modern.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(pf) = std::env::var_os(var) {
            let p = PathBuf::from(pf)
                .join("NSIS")
                .join("Contrib")
                .join("UIs")
                .join("modern.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

#[test]
fn full_stub_transformation_manifest_version_icon_bitmap_font_and_unicon_patch() {
    let stub_bytes = fs::read(rsis_stub_x64()).expect("read zstd-x64.exe");
    let inst_ico =
        fs::read(stub_resource("rsis.ico")).expect("read crates/rsis-stub/resources/rsis.ico");
    let uninst_ico =
        fs::read(stub_resource("uninst.ico")).expect("read crates/rsis-stub/resources/uninst.ico");
    let check_bmp = fs::read(stub_resource("bitmap1.bmp"))
        .expect("read crates/rsis-stub/resources/bitmap1.bmp");

    let mut editor = ResourceEditor::from_pe_bytes(&stub_bytes).expect("open stub");

    // 1. Copy dialogs (from modern.exe if present, else self-copy from zstd-x86.exe)
    let ui_src = if let Some(modern_path) = optional_host_nsis_modern_ui() {
        fs::read(&modern_path).expect("read modern.exe")
    } else {
        fs::read(rsis_stub_x86()).expect("read zstd-x86.exe")
    };
    let ui_res = copy_ui_dialogs(&mut editor, &ui_src, ALL_UI_DIALOG_MAPPINGS)
        .expect("copy_ui_dialogs");
    assert_eq!(ui_res.copied_count, ALL_UI_DIALOG_MAPPINGS.len());

    // Verify RichEdit20W on IDD_LICENSE
    let lic_dlg = DialogTemplate::parse(
        editor
            .get_resource(RT_DIALOG, IDD_LICENSE, DEFAULT_LANG_ID)
            .expect("IDD_LICENSE present"),
    )
    .expect("parse IDD_LICENSE");
    let edit_ctrl = lic_dlg.get_item(IDC_EDIT1).expect("IDC_EDIT1 present");
    assert_eq!(
        edit_ctrl.class,
        DialogStringOrId::Text("RichEdit20W".to_string())
    );

    // 2. Apply SetFont across dialogs
    let updated_fonts = apply_font_to_dialogs(
        &mut editor,
        &[IDD_INST, IDD_LICENSE, IDD_DIR, IDD_SELCOM, IDD_INSTFILES],
        "Segoe UI",
        9,
        DEFAULT_LANG_ID,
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
    assert!(manifest.apply_to_pe_default_lang(&mut editor).unwrap());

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
    assert_eq!(ver.apply_to_pe(&mut editor).unwrap(), 1);

    // 5. Replace RT_GROUP_ICON (103) + RT_ICON reserving slots for uninst.ico
    let inst_group = IconEditor::parse_ico(&inst_ico).expect("parse rsis.ico");
    let uninst_group = IconEditor::parse_ico(&uninst_ico).expect("parse uninst.ico");
    IconEditor::set_main_icon(&mut editor, IDI_ICON2, &inst_group, Some(&uninst_group))
        .expect("set_main_icon");

    // 6. Replace RT_BITMAP (IDB_BITMAP1 = 110)
    let bmp_info =
        BitmapEditor::update_check_bitmap(&mut editor, &check_bmp).expect("update_check_bitmap");
    assert_eq!(bmp_info.width, 96);
    assert_eq!(bmp_info.height, 16);
    assert!(bmp_info.bpp <= 8);

    // 7. Add UTF-16LE named string resource
    editor
        .update_resource(
            "RSIS_CUSTOM",
            "HELLO_WORLD",
            DEFAULT_LANG_ID,
            b"payload-123".to_vec(),
        )
        .unwrap();

    // 8. Save to disk, reload, and verify every PE invariant
    let modified_bytes = editor.save().expect("save modified PE");
    let tmp = tempfile::NamedTempFile::new().expect("create temp file");
    fs::write(tmp.path(), &modified_bytes).expect("write modified PE");
    let disk_bytes = fs::read(tmp.path()).expect("read modified PE back");

    assert_pe_invariants(&disk_bytes);

    let reparsed = ResourceEditor::from_pe_bytes(&disk_bytes).expect("reparse modified PE");
    let saved_manifest = reparsed
        .get_resource(RT_MANIFEST, RT_MANIFEST_ID, DEFAULT_LANG_ID)
        .expect("RT_MANIFEST present");
    assert_eq!(std::str::from_utf8(saved_manifest).unwrap(), expected_manifest);

    let saved_ver_bytes = reparsed
        .get_resource(RT_VERSION, VS_VERSION_INFO_ID, DEFAULT_LANG_ID)
        .expect("RT_VERSION present");
    let parsed_ver = ParsedVersionInfo::parse(saved_ver_bytes).expect("parse RT_VERSION");
    let ffi = parsed_ver.fixed_info.expect("VS_FIXEDFILEINFO present");
    assert_eq!(ffi.signature, VS_FFI_SIGNATURE);
    assert_eq!(ffi.product_version_quad(), (3, 11, 2, 42));
    assert_eq!(ffi.file_version_quad(), (1, 2, 3, 4));
    assert_eq!(parsed_ver.string_tables[0].find_key("ProductName"), Some("RSIS Test Installer"));

    let saved_bmp = reparsed
        .get_resource(RT_BITMAP, IDB_BITMAP1, DEFAULT_LANG_ID)
        .expect("RT_BITMAP present");
    assert_eq!(saved_bmp, &check_bmp[14..]);

    let saved_custom = reparsed
        .get_resource("RSIS_CUSTOM", "HELLO_WORLD", DEFAULT_LANG_ID)
        .expect("custom named resource present");
    assert_eq!(saved_custom, b"payload-123");

    for dlg_id in [IDD_INST, IDD_LICENSE, IDD_DIR, IDD_SELCOM, IDD_INSTFILES] {
        let dlg_bytes = reparsed
            .get_resource(RT_DIALOG, dlg_id, DEFAULT_LANG_ID)
            .unwrap();
        let dlg = DialogTemplate::parse(dlg_bytes).unwrap();
        assert_eq!(dlg.font(), Some(("Segoe UI", 9)));
    }

    // 9. Verify uninstaller icon patching round-trip
    let patch_from_ico =
        generate_unicons_offsets(&disk_bytes, &uninst_ico, IDI_ICON2).expect("unicons from .ico");
    let raw_stream = IconEditor::generate_uninstall_icon_data(&inst_group, &uninst_group);
    let patch_from_stream =
        generate_unicons_offsets(&disk_bytes, &raw_stream, IDI_ICON2).expect("unicons from stream");
    assert_eq!(patch_from_ico, patch_from_stream);

    let mut uninst_pe_bytes = disk_bytes.clone();
    IconEditor::apply_uninstaller_icon_patch(&mut uninst_pe_bytes, &patch_from_ico)
        .expect("apply uninstaller icon patch");
    assert_pe_invariants(&uninst_pe_bytes);

    let uninst_re = ResourceEditor::from_pe_bytes(&uninst_pe_bytes).expect("reparse uninst PE");
    let patched_icon = IconGroup::from_pe_resource(&uninst_re, IDI_ICON2, DEFAULT_LANG_ID)
        .expect("load patched uninst icon");
    assert_eq!(patched_icon.len(), uninst_group.len());
    for (a, b) in patched_icon.icons.iter().zip(uninst_group.icons.iter()) {
        assert_eq!(a.meta, b.meta);
        assert_eq!(a.data, b.data);
    }
}

#[test]
fn dialog_template_ex_rtl_branding_and_dlu_conversion() {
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

    let bytes = orig.to_bytes().expect("serialize DLGTEMPLATEEX");
    let parsed = DialogTemplate::parse(&bytes).expect("parse DLGTEMPLATEEX");
    assert_eq!(parsed, orig);

    // AddBrandingImage (left)
    let mut branded = parsed.clone();
    let ctl = branded.add_branding_image(BrandingPosition::Left, 60, 4);
    assert_eq!(ctl.id, IDC_BRANDIMAGE);
    assert_eq!(branded.width, 300 + 60 + 8);
    assert_eq!(branded.find_branding_image_id(), Some(IDC_BRANDIMAGE));
    assert_eq!(branded.get_item(100).unwrap().x, 10 + 68);

    // ConvertToRTL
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
    assert_ne!(rtl.get_item(IDC_DIR).unwrap().style & ES_RIGHT, 0);
    assert_eq!(rtl.get_item(0xFFFF).unwrap().style & 0x1F, SS_RIGHT);
    let tree = rtl.get_item(IDC_TREE1).unwrap();
    assert_ne!(tree.ex_style & WS_EX_LAYOUTRTL, 0);

    // SetFont toggling DS_SHELLFONT
    let mut font_dlg = parsed.clone();
    font_dlg.set_font("Tahoma", 10);
    assert_eq!(font_dlg.style & DS_SHELLFONT, DS_SETFONT);
    assert_eq!(font_dlg.font(), Some(("Tahoma", 10)));
    font_dlg.set_font("MS Shell Dlg", 8);
    assert_eq!(font_dlg.style & DS_SHELLFONT, DS_SHELLFONT);

    // pixels_to_dlg_units
    assert_eq!(font_dlg.pixels_to_dlg_units(6, 13), (4, 8));
    font_dlg.set_font("MS Shell Dlg", 16);
    assert_eq!(font_dlg.pixels_to_dlg_units(12, 26), (4, 8));
}

#[test]
fn manifest_builder_clean_rsis_branding_and_xml_escaping() {
    assert_eq!(DEFAULT_RSIS_VERSION, "0.2.0");
    let def_xml = ManifestBuilder::new().generate();
    assert!(def_xml.contains("name=\"RSIS.Installer.Stub\""));
    assert!(def_xml.contains("<description>RSIS Windows Installer 0.2.0</description>"));
    assert!(!def_xml.contains("Nullsoft"));
    assert!(def_xml.contains("level=\"requireAdministrator\""));
    assert!(def_xml.contains(GUID_WIN_7));
    assert!(def_xml.contains(GUID_WIN_8));
    assert!(def_xml.contains(GUID_WIN_8_1));
    assert!(def_xml.contains(GUID_WIN_10));
    assert!(!def_xml.contains(GUID_WIN_VISTA));

    let mut empty = ManifestBuilder::new();
    empty.request_execution_level(ExecutionLevel::None);
    assert_eq!(empty.generate(), "");

    let mut full = ManifestBuilder::new();
    full.xp_style(true)
        .request_execution_level(ExecutionLevel::Highest)
        .dpi_aware(DpiAware::True)
        .dpi_awareness("PerMonitorV2")
        .long_path_aware(LongPathAware::True)
        .max_version_tested("10.0.22621.0")
        .gdi_scaling(true)
        .disable_window_filtering(true)
        .active_code_page("UTF-8")
        .segment_heap(true)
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
    assert!(xml.contains("SegmentHeap"));
    assert!(xml.contains("UTF-8"));
    assert!(xml.contains("<!--custom--></assembly>"));

    // XML escaping check
    let mut escaped = ManifestBuilder::new();
    escaped
        .rsis_version("0.2.0 <alpha> & \"beta\" 'gamma'")
        .max_version_tested("10.0\"/><evil & 'x'")
        .dpi_awareness("PerMonitorV2 & <Custom> \"dpi\" '1'");
    let escaped_xml = escaped.generate();
    assert!(escaped_xml.contains(
        "<description>RSIS Windows Installer 0.2.0 &lt;alpha&gt; &amp; &quot;beta&quot; &apos;gamma&apos;</description>"
    ));
    assert!(escaped_xml.contains(
        "<maxVersionTested Id=\"10.0&quot;/&gt;&lt;evil &amp; &apos;x&apos;\"/>"
    ));

    assert!(SupportedOs::parse("{not-a-guid}").is_err());
}

#[test]
fn version_info_multi_language_and_duplicate_key_error() {
    let mut vi = VersionInfoBuilder::new();
    vi.set_product_version_str("2.0.1.0").unwrap();
    assert_eq!(vi.fixed_info().file_version_quad(), (2, 0, 1, 0));

    vi.add_version_key(1033, 1200, "FileDescription", "English Desc")
        .unwrap();
    vi.add_version_key(1031, 1200, "FileDescription", "Deutsche Beschreibung")
        .unwrap();

    let dup = vi.add_version_key(1033, 1200, "filedescription", "Other");
    assert!(matches!(dup, Err(PeError::DuplicateVersionKey { .. })));

    let built = vi.build_all().unwrap();
    assert_eq!(built.len(), 2);
    assert_eq!(built[0].0, 1031);
    assert_eq!(built[1].0, 1033);

    let parsed_de = ParsedVersionInfo::parse(&built[0].1).unwrap();
    assert_eq!(
        parsed_de.string_tables[0].find_key("FileDescription"),
        Some("Deutsche Beschreibung")
    );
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
    let stub_bytes = fs::read(rsis_stub_x64()).expect("read stub");
    let overlay = b"RSIS_TRAILING_INSTALLER_PAYLOAD_MAGIC_1234567890";
    let mut stub_with_overlay = stub_bytes.clone();
    stub_with_overlay.extend_from_slice(overlay);

    let mut editor = ResourceEditor::from_pe_bytes(&stub_with_overlay).expect("open stub+overlay");
    editor.update_resource(RT_RCDATA, 999, 1033, vec![1, 2, 3, 4]).unwrap();
    editor.update_resource(RT_RCDATA, 999, 1031, vec![5, 6, 7, 8]).unwrap();
    assert!(editor.delete_resource(RT_RCDATA, 999, ALL_LANG_ID));
    assert!(editor.get_resource(RT_RCDATA, 999, ANY_LANG_ID).is_none());
    assert!(editor.root().get(&ResourceId::Id(RT_RCDATA)).is_none());

    assert!(editor.delete_resource(RT_DIALOG, IDD_LICENSE, DEFAULT_LANG_ID));

    let saved = editor.save().expect("save with overlay");
    assert!(saved.ends_with(overlay));
    assert_pe_invariants(&saved);
}

#[test]
fn icon_mismatched_counts_png_extra_icon_and_langid_zero() {
    let stub_bytes = fs::read(rsis_stub_x64()).expect("read stub");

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
            make_entry(0, 0, 0, png_blob),
            make_entry(1, 48, 48, vec![0xAA; 700]),
            make_entry(2, 32, 32, vec![0xBB; 256]),
            make_entry(3, 16, 16, vec![0xCC; 64]),
        ],
    };
    assert!(uninst_4.icons[0].is_png());

    let uninst_ico_bytes = uninst_4.to_ico_bytes().unwrap();
    assert_eq!(IconGroup::from_ico_bytes(&uninst_ico_bytes).unwrap(), uninst_4);

    // Case A: 2 installer images vs 4 uninstaller images + extra icon
    let mut editor = ResourceEditor::from_pe_bytes(&stub_bytes).expect("open stub");
    IconEditor::set_main_icon(&mut editor, IDI_ICON2, &inst_2, Some(&uninst_4))
        .expect("set_main_icon 2 vs 4");
    IconEditor::set_extra_icon(&mut editor, 200, DEFAULT_LANG_ID, &uninst_ico_bytes)
        .expect("set_extra_icon");
    let saved = editor.save().expect("save PE");
    assert_pe_invariants(&saved);

    let patch = generate_unicons_offsets(&saved, &uninst_ico_bytes, IDI_ICON2).expect("offsets");
    let mut uninst_pe = saved.clone();
    IconEditor::apply_uninstaller_icon_patch(&mut uninst_pe, &patch).expect("patch");
    let uninst_re = ResourceEditor::from_pe_bytes(&uninst_pe).expect("reparse");
    assert_eq!(
        IconGroup::from_pe_resource(&uninst_re, IDI_ICON2, DEFAULT_LANG_ID).unwrap(),
        uninst_4
    );
    assert_eq!(
        IconGroup::from_pe_resource(&uninst_re, 200, DEFAULT_LANG_ID).unwrap(),
        uninst_4
    );

    // Case B: LANGID=0 icons
    let mut ed0 = ResourceEditor::from_pe_bytes(&stub_bytes).expect("open stub");
    ed0.delete_resource(RT_GROUP_ICON, IDI_ICON2, ALL_LANG_ID);
    for id in 1..=99 {
        ed0.delete_resource(RT_ICON, id, ALL_LANG_ID);
    }
    IconEditor::set_main_icon_with_lang(&mut ed0, IDI_ICON2, 0, &inst_2, Some(&uninst_4))
        .expect("set_main_icon LANGID=0");
    let saved0 = ed0.save().expect("save LANGID=0");
    assert_pe_invariants(&saved0);
    let patch0 = generate_unicons_offsets(&saved0, &uninst_ico_bytes, IDI_ICON2).unwrap();
    let mut uninst0 = saved0.clone();
    IconEditor::apply_uninstaller_icon_patch(&mut uninst0, &patch0).unwrap();
    let re0 = ResourceEditor::from_pe_bytes(&uninst0).unwrap();
    assert_eq!(
        IconGroup::from_pe_resource(&re0, IDI_ICON2, 0).unwrap(),
        uninst_4
    );
}

#[test]
fn bitmap_validation_and_all_compiled_rust_stubs_save_and_reload() {
    assert!(matches!(
        BitmapEditor::bmp_to_resource(b"NOT_A_BMP_FILE_12345678901234567890"),
        Err(PeError::InvalidBitmap(_))
    ));

    let mut bmp24 = BinaryWriter::new();
    bmp24.write_bytes(b"BM");
    bmp24.write_u32(14 + 40 + 4);
    bmp24.write_u16(0);
    bmp24.write_u16(0);
    bmp24.write_u32(14 + 40);
    bmp24.write_u32(40);
    bmp24.write_i32(96);
    bmp24.write_i32(16);
    bmp24.write_u16(1);
    bmp24.write_u16(24);
    bmp24.write_zeros(24 + 4);
    let bmp24_bytes = bmp24.into_vec();

    let stub_bytes = fs::read(rsis_stub_x64()).expect("read stub");
    let mut editor = ResourceEditor::from_pe_bytes(&stub_bytes).expect("open stub");
    assert!(matches!(
        BitmapEditor::update_check_bitmap(&mut editor, &bmp24_bytes),
        Err(PeError::InvalidBitmap(_))
    ));

    // Verify all 6 compiled lean Rust stubs in target/stubs survive save_and_reload cleanly.
    let stubs_dir = repo_root().join("target").join("stubs");
    for name in [
        "zstd-x64.exe",
        "lzma-x64.exe",
        "stub-x64.exe",
        "zstd-x86.exe",
        "lzma-x86.exe",
        "stub-x86.exe",
    ] {
        let path = stubs_dir.join(name);
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
        let mut re = ResourceEditor::from_pe_bytes(&bytes)
            .unwrap_or_else(|e| panic!("parse stub {name}: {e}"));
        re.update_resource("TEST_TYPE", "UTF16_NAME_Ü", DEFAULT_LANG_ID, vec![9, 8, 7])
            .unwrap();
        let saved = re.save_and_reload().expect("save_and_reload stub");
        assert_pe_invariants(&saved);
        let off = re
            .get_resource_offset("TEST_TYPE", "UTF16_NAME_Ü", DEFAULT_LANG_ID)
            .expect("offset populated") as usize;
        assert_eq!(&saved[off..off + 3], &[9, 8, 7]);
    }
}

struct SyntheticSection {
    name: &'static [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
}

fn build_synthetic_pe32_plus(
    sections: &[SyntheticSection],
    data_dirs: &[(usize, u32, u32)],
    pointer_to_symbol_table: u32,
    total_size: usize,
) -> Vec<u8> {
    let mut img = vec![0u8; total_size];
    img[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
    let pe_off: usize = 0x80;
    img[60..64].copy_from_slice(&(pe_off as u32).to_le_bytes());

    img[pe_off..pe_off + 4].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());
    let fh = pe_off + 4;
    img[fh..fh + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    img[fh + 2..fh + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    img[fh + 8..fh + 12].copy_from_slice(&pointer_to_symbol_table.to_le_bytes());
    img[fh + 16..fh + 18].copy_from_slice(&240u16.to_le_bytes());
    img[fh + 18..fh + 20].copy_from_slice(&(IMAGE_FILE_DLL | 0x0022).to_le_bytes());

    let oh = fh + 20;
    img[oh..oh + 2].copy_from_slice(&IMAGE_NT_OPTIONAL_HDR64_MAGIC.to_le_bytes());
    img[oh + 16..oh + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    img[oh + 20..oh + 24].copy_from_slice(&0x1000u32.to_le_bytes());
    img[oh + 24..oh + 32].copy_from_slice(&0x0000_0001_8000_0000u64.to_le_bytes());
    img[oh + 32..oh + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    img[oh + 36..oh + 40].copy_from_slice(&0x200u32.to_le_bytes());
    let max_end = sections
        .iter()
        .map(|s| align_up_u32(s.virtual_address + s.virtual_size.max(s.raw_size), 0x1000))
        .max()
        .unwrap_or(0x2000);
    img[oh + 56..oh + 60].copy_from_slice(&max_end.to_le_bytes());
    img[oh + 60..oh + 64].copy_from_slice(&0x400u32.to_le_bytes());
    img[oh + 108..oh + 112].copy_from_slice(&16u32.to_le_bytes());

    let dd_off = oh + 112;
    for &(idx, va, sz) in data_dirs {
        let o = dd_off + idx * 8;
        img[o..o + 4].copy_from_slice(&va.to_le_bytes());
        img[o + 4..o + 8].copy_from_slice(&sz.to_le_bytes());
    }

    let sh = oh + 240;
    for (idx, sec) in sections.iter().enumerate() {
        let o = sh + idx * 40;
        img[o..o + 8].copy_from_slice(sec.name);
        img[o + 8..o + 12].copy_from_slice(&sec.virtual_size.to_le_bytes());
        img[o + 12..o + 16].copy_from_slice(&sec.virtual_address.to_le_bytes());
        img[o + 16..o + 20].copy_from_slice(&sec.raw_size.to_le_bytes());
        img[o + 20..o + 24].copy_from_slice(&sec.raw_ptr.to_le_bytes());
        img[o + 36..o + 40].copy_from_slice(&sec.characteristics.to_le_bytes());
    }
    img
}

fn build_synthetic_pe32(
    sections: &[SyntheticSection],
    data_dirs: &[(usize, u32, u32)],
    total_size: usize,
) -> Vec<u8> {
    let mut img = vec![0u8; total_size];
    img[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
    let pe_off: usize = 0x80;
    img[60..64].copy_from_slice(&(pe_off as u32).to_le_bytes());

    img[pe_off..pe_off + 4].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());
    let fh = pe_off + 4;
    img[fh..fh + 2].copy_from_slice(&IMAGE_FILE_MACHINE_I386.to_le_bytes());
    img[fh + 2..fh + 4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    img[fh + 16..fh + 18].copy_from_slice(&224u16.to_le_bytes());
    img[fh + 18..fh + 20].copy_from_slice(&0x0102u16.to_le_bytes());

    let oh = fh + 20;
    img[oh..oh + 2].copy_from_slice(&IMAGE_NT_OPTIONAL_HDR32_MAGIC.to_le_bytes());
    img[oh + 16..oh + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    img[oh + 20..oh + 24].copy_from_slice(&0x1000u32.to_le_bytes());
    img[oh + 24..oh + 28].copy_from_slice(&0x2000u32.to_le_bytes());
    img[oh + 28..oh + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
    img[oh + 32..oh + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    img[oh + 36..oh + 40].copy_from_slice(&0x200u32.to_le_bytes());
    let max_end = sections
        .iter()
        .map(|s| align_up_u32(s.virtual_address + s.virtual_size.max(s.raw_size), 0x1000))
        .max()
        .unwrap_or(0x2000);
    img[oh + 56..oh + 60].copy_from_slice(&max_end.to_le_bytes());
    img[oh + 60..oh + 64].copy_from_slice(&0x400u32.to_le_bytes());
    img[oh + 92..oh + 96].copy_from_slice(&16u32.to_le_bytes());

    let dd_off = oh + 96;
    for &(idx, va, sz) in data_dirs {
        let o = dd_off + idx * 8;
        img[o..o + 4].copy_from_slice(&va.to_le_bytes());
        img[o + 4..o + 8].copy_from_slice(&sz.to_le_bytes());
    }

    let sh = oh + 224;
    for (idx, sec) in sections.iter().enumerate() {
        let o = sh + idx * 40;
        img[o..o + 8].copy_from_slice(sec.name);
        img[o + 8..o + 12].copy_from_slice(&sec.virtual_size.to_le_bytes());
        img[o + 12..o + 16].copy_from_slice(&sec.virtual_address.to_le_bytes());
        img[o + 16..o + 20].copy_from_slice(&sec.raw_size.to_le_bytes());
        img[o + 20..o + 24].copy_from_slice(&sec.raw_ptr.to_le_bytes());
        img[o + 36..o + 40].copy_from_slice(&sec.characteristics.to_le_bytes());
    }
    img
}

#[test]
fn multi_trailing_section_shift_no_double_shift_and_debug_symtab() {
    let mut img = build_synthetic_pe32_plus(
        &[
            SyntheticSection {
                name: b".text\0\0\0",
                virtual_size: 0x100,
                virtual_address: 0x1000,
                raw_size: 0x200,
                raw_ptr: 0x400,
                characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ,
            },
            SyntheticSection {
                name: b".rsrc\0\0\0",
                virtual_size: 0x10,
                virtual_address: 0x2000,
                raw_size: 0x200,
                raw_ptr: 0x600,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
            SyntheticSection {
                name: b".edata\0\0",
                virtual_size: 0x100,
                virtual_address: 0x3000,
                raw_size: 0x200,
                raw_ptr: 0x800,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
            SyntheticSection {
                name: b".reloc\0\0",
                virtual_size: 0x100,
                virtual_address: 0x4000,
                raw_size: 0x200,
                raw_ptr: 0xA00,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
        ],
        &[
            (IMAGE_DIRECTORY_ENTRY_EXPORT, 0x3000, 0x100),
            (IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x2000, 0x10),
            (IMAGE_DIRECTORY_ENTRY_BASERELOC, 0x4000, 0x100),
            (IMAGE_DIRECTORY_ENTRY_DEBUG, 0x1020, 28),
        ],
        0xC00,
        0xC40,
    );

    let dbg_off = 0x420;
    img[dbg_off + 12..dbg_off + 16].copy_from_slice(&2u32.to_le_bytes());
    img[dbg_off + 16..dbg_off + 20].copy_from_slice(&0x20u32.to_le_bytes());
    img[dbg_off + 20..dbg_off + 24].copy_from_slice(&0x4040u32.to_le_bytes());
    img[dbg_off + 24..dbg_off + 28].copy_from_slice(&0xA40u32.to_le_bytes());

    let mut editor = ResourceEditor::from_pe_bytes(&img).expect("open synthetic PE");
    editor
        .update_resource(RT_RCDATA, 1, DEFAULT_LANG_ID, vec![0xCDu8; 0x1500])
        .unwrap();
    let saved = editor.save().expect("save resized .rsrc");
    assert_pe_invariants(&saved);

    let pe = PeFile::parse(&saved).expect("reparse saved PE");
    let hdr = pe.headers();
    let (_, rsrc_sec) = hdr.section_by_name(".rsrc").unwrap();
    let (_, edata_sec) = hdr.section_by_name(".edata").unwrap();
    let (_, reloc_sec) = hdr.section_by_name(".reloc").unwrap();

    let raw_delta = rsrc_sec.size_of_raw_data as i64 - 0x200;
    assert!(raw_delta > 0);
    assert_eq!(rsrc_sec.virtual_address, 0x2000);
    assert_eq!(edata_sec.virtual_address, 0x4000);
    assert_eq!(reloc_sec.virtual_address, 0x5000);
    assert_eq!(
        hdr.data_directory(IMAGE_DIRECTORY_ENTRY_EXPORT)
            .unwrap()
            .virtual_address,
        0x4000
    );
    assert_eq!(
        hdr.data_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC)
            .unwrap()
            .virtual_address,
        0x5000
    );
    assert_eq!(
        hdr.file_header.pointer_to_symbol_table,
        (0xC00i64 + raw_delta) as u32
    );
    assert_eq!(
        read_u32_at(&saved, dbg_off + 20, "debug AddressOfRawData").unwrap(),
        0x5040
    );
    assert_eq!(
        read_u32_at(&saved, dbg_off + 24, "debug PointerToRawData").unwrap(),
        (0xA40i64 + raw_delta) as u32
    );
}

#[test]
fn pe_hardening_constants_timestamp_relocs_safe_seh_and_dag_budget() {
    assert_eq!(IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY, 0x0080u16);
    assert_eq!(IMAGE_DLLCHARACTERISTICS_APPCONTAINER, 0x1000u16);
    assert_eq!(IMAGE_DLLCHARACTERISTICS_GUARD_CF, 0x4000u16);
    assert_eq!(IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS, 20u32);
    assert_eq!(IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT, 0x0001u32);

    let with_reloc = build_synthetic_pe32(
        &[SyntheticSection {
            name: b".reloc\0\0",
            virtual_size: 0x40,
            virtual_address: 0x1000,
            raw_size: 0x200,
            raw_ptr: 0x400,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        }],
        &[(IMAGE_DIRECTORY_ENTRY_BASERELOC, 0x1000, 0x40)],
        0x600,
    );
    let mut pe = PeFile::parse(&with_reloc).unwrap();
    assert!(pe.headers().has_base_relocations());

    pe.update_checksum().unwrap();
    assert!(pe.verify_checksum());
    pe.set_time_date_stamp(0x1122_3344).unwrap();
    assert_eq!(pe.headers().file_header.time_date_stamp, 0x1122_3344);
    assert!(pe.verify_checksum());

    // SafeSEH detection
    let mut lc_img = build_synthetic_pe32(
        &[SyntheticSection {
            name: b".rdata\0\0",
            virtual_size: 0x100,
            virtual_address: 0x1000,
            raw_size: 0x200,
            raw_ptr: 0x400,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        }],
        &[(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, 0x1000, 72)],
        0x600,
    );
    lc_img[0x400..0x404].copy_from_slice(&72u32.to_le_bytes());
    lc_img[0x440..0x444].copy_from_slice(&0x0040_1080u32.to_le_bytes());
    lc_img[0x444..0x448].copy_from_slice(&2u32.to_le_bytes());
    assert!(PeFile::from_vec(lc_img).unwrap().has_safe_seh_handlers());

    // Resource directory 3-level DAG zip-bomb rejected cleanly at MAX_RSRC_NODES
    assert_eq!(MAX_RSRC_NODES, 65_536);
    let mut rsrc_dag = BinaryWriter::new();
    let fan0: u16 = 16;
    let fan1: u16 = 64;
    let fan2: u16 = 64;
    let dir0_off: u32 = 0;
    let dir1_off: u32 = dir0_off + 16 + (fan0 as u32) * 8;
    let dir2_off: u32 = dir1_off + 16 + (fan1 as u32) * 8;
    let leaf_entry_off: u32 = dir2_off + 16 + (fan2 as u32) * 8;
    let leaf_payload_off: u32 = leaf_entry_off + 16;
    let rsrc_va: u32 = 0x1000;
    for (fanout, target_offset) in [
        (fan0, 0x8000_0000 | dir1_off),
        (fan1, 0x8000_0000 | dir2_off),
        (fan2, leaf_entry_off),
    ] {
        rsrc_dag.write_u32(0);
        rsrc_dag.write_u32(0);
        rsrc_dag.write_u16(0);
        rsrc_dag.write_u16(0);
        rsrc_dag.write_u16(0);
        rsrc_dag.write_u16(fanout);
        for id in 1..=fanout {
            rsrc_dag.write_u32(id as u32);
            rsrc_dag.write_u32(target_offset);
        }
    }
    rsrc_dag.write_u32(rsrc_va + leaf_payload_off);
    rsrc_dag.write_u32(4);
    rsrc_dag.write_u32(0);
    rsrc_dag.write_u32(0);
    rsrc_dag.write_bytes(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let rsrc_raw_size = align_up_u32(rsrc_dag.len() as u32, 0x200);
    let mut dag_pe = build_synthetic_pe32_plus(
        &[SyntheticSection {
            name: b".rsrc\0\0\0",
            virtual_size: rsrc_dag.len() as u32,
            virtual_address: rsrc_va,
            raw_size: rsrc_raw_size,
            raw_ptr: 0x400,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        }],
        &[(IMAGE_DIRECTORY_ENTRY_RESOURCE, rsrc_va, rsrc_dag.len() as u32)],
        0,
        0x400 + rsrc_raw_size as usize,
    );
    dag_pe[0x400..0x400 + rsrc_dag.len()].copy_from_slice(rsrc_dag.as_slice());

    let dag_err = ResourceEditor::from_pe_bytes(&dag_pe).unwrap_err();
    assert!(matches!(dag_err, PeError::InvalidResourceSection(ref msg) if msg.contains("budget")));

    // binary.rs checked_add guards
    let mut small = [0u8; 8];
    assert!(matches!(
        read_u16_at(&small, usize::MAX, "overflow"),
        Err(PeError::InvalidOffset { .. })
    ));
    assert!(matches!(
        read_u32_at(&small, usize::MAX - 3, "overflow"),
        Err(PeError::InvalidOffset { .. })
    ));
    assert!(matches!(
        write_u16_at(&mut small, usize::MAX, 1, "overflow"),
        Err(PeError::InvalidOffset { .. })
    ));
    assert!(matches!(
        write_u32_at(&mut small, usize::MAX - 2, 1, "overflow"),
        Err(PeError::InvalidOffset { .. })
    ));

    // version_info.rs u16 block-length overflow rejection
    let mut vi_overflow = VersionInfoBuilder::new();
    vi_overflow
        .add_version_key_default("FileDescription", "A".repeat(33_000))
        .unwrap();
    assert!(matches!(
        vi_overflow.export_table(0),
        Err(PeError::InvalidResourceSection(_))
    ));
}

#[test]
fn repro_pe_rs_security_and_correctness_bugs() {
    // 1. Depth 0/1 data leaf must be rejected in scan_directory (no panic in update_resource).
    let mut rsrc_depth0_leaf = BinaryWriter::new();
    rsrc_depth0_leaf.write_u32(0);
    rsrc_depth0_leaf.write_u32(0);
    rsrc_depth0_leaf.write_u16(0);
    rsrc_depth0_leaf.write_u16(0);
    rsrc_depth0_leaf.write_u16(0);
    rsrc_depth0_leaf.write_u16(1);
    rsrc_depth0_leaf.write_u32(RT_RCDATA as u32);
    rsrc_depth0_leaf.write_u32(24); // NOT a directory!
    rsrc_depth0_leaf.write_u32(0x1000 + 40);
    rsrc_depth0_leaf.write_u32(4);
    rsrc_depth0_leaf.write_u32(0);
    rsrc_depth0_leaf.write_u32(0);
    rsrc_depth0_leaf.write_bytes(&[1, 2, 3, 4]);
    let raw_sz = align_up_u32(rsrc_depth0_leaf.len() as u32, 0x200);
    let mut pe0 = build_synthetic_pe32_plus(
        &[SyntheticSection {
            name: b".rsrc\0\0\0",
            virtual_size: rsrc_depth0_leaf.len() as u32,
            virtual_address: 0x1000,
            raw_size: raw_sz,
            raw_ptr: 0x400,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        }],
        &[(IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x1000, rsrc_depth0_leaf.len() as u32)],
        0,
        0x400 + raw_sz as usize,
    );
    pe0[0x400..0x400 + rsrc_depth0_leaf.len()].copy_from_slice(rsrc_depth0_leaf.as_slice());
    assert!(matches!(
        ResourceEditor::from_pe_bytes(&pe0),
        Err(PeError::InvalidResourceSection(_))
    ));

    // 2. DialogTemplate::convert_to_rtl UTF-8 slicing & i16 overflow safety.
    let mut rtl_dlg = DialogTemplate {
        extended: false,
        help_id: 0,
        style: DS_SHELLFONT | WS_VISIBLE,
        ex_style: 0,
        x: 0,
        y: 0,
        width: -30_000,
        height: 100,
        menu: DialogStringOrId::None,
        class: DialogStringOrId::None,
        title: DialogStringOrId::None,
        font_size: 8,
        font_weight: 0,
        font_italic: 0,
        font_charset: 1,
        font_name: DialogStringOrId::Text("MS Shell Dlg".into()),
        items: vec![DialogItemTemplate {
            help_id: 0,
            style: WS_CHILD | WS_VISIBLE,
            ex_style: 0,
            x: 100,
            y: 10,
            width: 10_000,
            height: 10,
            id: 1,
            id_high: 0,
            // 9 ASCII bytes + 2-byte UTF-8 'é' => byte 10 splits a UTF-8 char!
            class: DialogStringOrId::Text("123456789é".into()),
            title: DialogStringOrId::None,
            creation_data: Vec::new(),
        }],
    };
    rtl_dlg.convert_to_rtl();

    // 3. mui2::build_mui2_dialogs_with_options extreme custom_size must not overflow i16.
    let big_dialogs = rsis::pe::build_mui2_dialogs_with_options(
        rsis::pe::Mui2HeaderMode::Icon,
        Some((i16::MAX, i16::MAX)),
        false,
    );
    assert!(!big_dialogs.is_empty());

    // 4. ParsedVersionInfo::parse with 8-byte non-ASCII StringTable key must not panic,
    //    and child_len < header_size must return Err instead of rewinding.
    let mut vi_bad_key = BinaryWriter::new();
    vi_bad_key.write_u16(0); // root wLength patched later
    vi_bad_key.write_u16(0); // wValueLength
    vi_bad_key.write_u16(0); // wType
    vi_bad_key.write_utf16le_nul("VS_VERSION_INFO");
    vi_bad_key.align_to(4);
    let sfi_pos = vi_bad_key.len();
    vi_bad_key.write_u16(0);
    vi_bad_key.write_u16(0);
    vi_bad_key.write_u16(0);
    vi_bad_key.write_utf16le_nul("StringFileInfo");
    vi_bad_key.align_to(4);
    let st_pos = vi_bad_key.len();
    vi_bad_key.write_u16(0);
    vi_bad_key.write_u16(0);
    vi_bad_key.write_u16(0);
    vi_bad_key.write_utf16le_nul("abééé"); // 8 UTF-8 bytes, splits at byte 4!
    vi_bad_key.align_to(4);
    let st_len = (vi_bad_key.len() - st_pos) as u16;
    vi_bad_key.patch_u16(st_pos, st_len);
    let sfi_len = (vi_bad_key.len() - sfi_pos) as u16;
    vi_bad_key.patch_u16(sfi_pos, sfi_len);
    let root_len = vi_bad_key.len() as u16;
    vi_bad_key.patch_u16(0, root_len);
    assert!(ParsedVersionInfo::parse(vi_bad_key.as_slice()).is_ok());

    // child_len == 4 < header_size
    let mut vi_rewind = vi_bad_key.into_vec();
    vi_rewind[sfi_pos..sfi_pos + 2].copy_from_slice(&4u16.to_le_bytes());
    assert!(ParsedVersionInfo::parse(&vi_rewind).is_err());

    // 5. Truncated 16-byte BITMAPINFOHEADER declaring biSize=40 must be rejected.
    let mut trunc_dib = BinaryWriter::new();
    trunc_dib.write_u32(40);
    trunc_dib.write_i32(16);
    trunc_dib.write_i32(16);
    trunc_dib.write_u16(1);
    trunc_dib.write_u16(24);
    assert!(matches!(
        BitmapEditor::parse_dib_info(trunc_dib.as_slice()),
        Err(PeError::InvalidBitmap(_))
    ));

    // 6. IconGroup::from_ico_bytes with idCount=65535 on 6-byte buffer fails cleanly.
    let tiny_ico = [0, 0, 1, 0, 0xFF, 0xFF];
    assert!(matches!(
        IconGroup::from_ico_bytes(&tiny_ico),
        Err(PeError::InvalidIcon(_))
    ));

    // 7. ResourceEditor::save() clears DataDirectory[4] (Authenticode) and strips EOF cert blob.
    let mut signed_pe = build_synthetic_pe32_plus(
        &[
            SyntheticSection {
                name: b".text\0\0\0",
                virtual_size: 0x10,
                virtual_address: 0x1000,
                raw_size: 0x200,
                raw_ptr: 0x400,
                characteristics: IMAGE_SCN_CNT_CODE
                    | rsis::pe::IMAGE_SCN_MEM_EXECUTE
                    | IMAGE_SCN_MEM_READ,
            },
            SyntheticSection {
                name: b".rsrc\0\0\0",
                virtual_size: 0x10,
                virtual_address: 0x2000,
                raw_size: 0x200,
                raw_ptr: 0x600,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
        ],
        &[
            (IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x2000, 0x10),
            (rsis::pe::IMAGE_DIRECTORY_ENTRY_SECURITY, 0x800, 0x40),
        ],
        0,
        0x840,
    );
    // Minimal empty root dir in .rsrc at 0x600; trailing cert blob at 0x800..0x840
    signed_pe[0x800..0x840].fill(0xAA);
    let mut re = ResourceEditor::from_pe_bytes(&signed_pe).unwrap();
    re.update_resource(RT_RCDATA, 1, DEFAULT_LANG_ID, vec![1, 2, 3, 4]).unwrap();
    let resaved = re.save().unwrap();
    assert_pe_invariants(&resaved);
    let resaved_pe = PeFile::parse(&resaved).unwrap();
    let sec_dd = resaved_pe
        .headers()
        .data_directory(rsis::pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
        .unwrap();
    assert_eq!(sec_dd.virtual_address, 0);
    assert_eq!(sec_dd.size, 0);

    // 8. Conflicting codepage in VersionInfoBuilder::add_version_key must error.
    let mut vi_cp = VersionInfoBuilder::new();
    vi_cp.add_version_key(1033, 1200, "ProductName", "A").unwrap();
    assert!(vi_cp.add_version_key(1033, 1252, "CompanyName", "B").is_err());

    // 9. rva_to_file_offset must NOT map pointer_to_raw_data == 0 section onto DOS header.
    let bss_pe = build_synthetic_pe32_plus(
        &[SyntheticSection {
            name: b".weird\0\0",
            virtual_size: 0x1000,
            virtual_address: 0x1000,
            raw_size: 0x200,
            raw_ptr: 0,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        }],
        &[],
        0,
        0x600,
    );
    let parsed_bss = PeFile::parse(&bss_pe).unwrap();
    assert_eq!(parsed_bss.headers().rva_to_file_offset(0x1000), None);

    // 10. SupportedOs dedup must be case-insensitive.
    let mut mb = ManifestBuilder::new();
    mb.clear_supported_os()
        .add_supported_os(SupportedOs::parse("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}").unwrap())
        .add_supported_os(SupportedOs::parse("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}").unwrap());
    let xml = mb.generate();
    assert_eq!(xml.matches("<supportedOS ").count(), 1);

    // 11. .rsrc aliasing payload bomb blocked by cumulative byte budget (even well below MAX_RSRC_NODES).
    let mut rsrc_alias = BinaryWriter::new();
    let blob_size: u32 = 128 * 1024;
    let alias_count: u16 = 32; // 32 * 128 KiB = 4 MiB >> 4 * ~132 KiB
    let d0 = 0u32;
    let d1 = d0 + 16 + 8;
    let d2 = d1 + 16 + 8;
    let de = d2 + 16 + (alias_count as u32) * 8;
    let blob_off = de + 16;
    // level 0
    rsrc_alias.write_u32(0);
    rsrc_alias.write_u32(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(1);
    rsrc_alias.write_u32(RT_RCDATA as u32);
    rsrc_alias.write_u32(0x8000_0000 | d1);
    // level 1
    rsrc_alias.write_u32(0);
    rsrc_alias.write_u32(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(1);
    rsrc_alias.write_u32(1);
    rsrc_alias.write_u32(0x8000_0000 | d2);
    // level 2: 32 entries aliasing the same 128 KiB data entry
    rsrc_alias.write_u32(0);
    rsrc_alias.write_u32(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(0);
    rsrc_alias.write_u16(alias_count);
    for id in 1..=alias_count {
        rsrc_alias.write_u32(id as u32);
        rsrc_alias.write_u32(de);
    }
    rsrc_alias.write_u32(0x1000 + blob_off);
    rsrc_alias.write_u32(blob_size);
    rsrc_alias.write_u32(0);
    rsrc_alias.write_u32(0);
    rsrc_alias.write_zeros(blob_size as usize);
    let alias_raw = align_up_u32(rsrc_alias.len() as u32, 0x200);
    let mut alias_pe = build_synthetic_pe32_plus(
        &[SyntheticSection {
            name: b".rsrc\0\0\0",
            virtual_size: rsrc_alias.len() as u32,
            virtual_address: 0x1000,
            raw_size: alias_raw,
            raw_ptr: 0x400,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        }],
        &[(IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x1000, rsrc_alias.len() as u32)],
        0,
        0x400 + alias_raw as usize,
    );
    alias_pe[0x400..0x400 + rsrc_alias.len()].copy_from_slice(rsrc_alias.as_slice());
    let alias_err = ResourceEditor::from_pe_bytes(&alias_pe).unwrap_err();
    assert!(matches!(alias_err, PeError::InvalidResourceSection(ref msg) if msg.contains("byte budget")));

    // 12. VersionInfoBuilder::try_build_all returns Err instead of panicking on >64 KiB table.
    let mut vi_big = VersionInfoBuilder::new();
    vi_big
        .add_version_key_default("FileDescription", "X".repeat(33_000))
        .unwrap();
    assert!(matches!(
        vi_big.try_build_all(),
        Err(PeError::InvalidResourceSection(_))
    ));

    // 13. Zero-byte icon payload rejected.
    let mut zero_ico = BinaryWriter::new();
    zero_ico.write_u16(0);
    zero_ico.write_u16(ICO_TYPE_ICON);
    zero_ico.write_u16(1);
    zero_ico.write_u8(16);
    zero_ico.write_u8(16);
    zero_ico.write_u8(0);
    zero_ico.write_u8(0);
    zero_ico.write_u16(1);
    zero_ico.write_u16(32);
    zero_ico.write_u32(0); // zero bytes
    zero_ico.write_u32(22);
    assert!(matches!(
        IconGroup::from_ico_bytes(zero_ico.as_slice()),
        Err(PeError::InvalidIcon(_))
    ));

    // 14. Unsorted section table in shift_sections_after shifts higher-VA section, not lower-VA.
    let mut unsorted = build_synthetic_pe32_plus(
        &[
            SyntheticSection {
                name: b".high\0\0\0",
                virtual_size: 0x100,
                virtual_address: 0x4000,
                raw_size: 0x200,
                raw_ptr: 0x800,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
            SyntheticSection {
                name: b".rsrc\0\0\0",
                virtual_size: 0x100,
                virtual_address: 0x2000,
                raw_size: 0x200,
                raw_ptr: 0x600,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
            SyntheticSection {
                name: b".low\0\0\0\0",
                virtual_size: 0x100,
                virtual_address: 0x1000,
                raw_size: 0x200,
                raw_ptr: 0x400,
                characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ,
            },
        ],
        &[(IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x2000, 0x100)],
        0,
        0xA00,
    );
    let mut hdrs = rsis::pe::PeHeaders::parse(&unsorted).unwrap();
    hdrs.shift_sections_after(1, 0x1000, 0, 0x800).unwrap();
    assert_eq!(hdrs.sections[0].virtual_address, 0x5000); // .high shifted
    assert_eq!(hdrs.sections[1].virtual_address, 0x2000); // .rsrc anchor unchanged
    assert_eq!(hdrs.sections[2].virtual_address, 0x1000); // .low unchanged
    unsorted.clear();

    // 15. Bounded read_utf16le_nul rejects missing NUL beyond cap.
    let no_nul = vec![0x41u8, 0x00].repeat(40);
    let mut br = rsis::pe::binary::BinaryReader::new(&no_nul);
    assert!(br.read_utf16le_nul_bounded(16, "test").is_err());

    // 16. set_section_virtual_size shifts IMAGE_DEBUG_DIRECTORY.AddressOfRawData atomically.
    let mut dbg_pe = build_synthetic_pe32_plus(
        &[
            SyntheticSection {
                name: b".text\0\0\0",
                virtual_size: 0x100,
                virtual_address: 0x1000,
                raw_size: 0x200,
                raw_ptr: 0x400,
                characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ,
            },
            SyntheticSection {
                name: b".rsrc\0\0\0",
                virtual_size: 0x10,
                virtual_address: 0x2000,
                raw_size: 0x200,
                raw_ptr: 0x600,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
        ],
        &[
            (IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x2000, 0x10),
            (IMAGE_DIRECTORY_ENTRY_DEBUG, 0x1020, 28),
        ],
        0,
        0x800,
    );
    dbg_pe[0x420 + 20..0x420 + 24].copy_from_slice(&0x2010u32.to_le_bytes());
    let mut dbg_re = ResourceEditor::from_pe_bytes(&dbg_pe).unwrap();
    dbg_re.set_section_virtual_size(".text", 0x1500).unwrap();
    assert_eq!(
        read_u32_at(dbg_re.raw_bytes(), 0x420 + 20, "shifted debug RVA").unwrap(),
        0x3010
    );

    // 17. checked_align_up_u32 returns None on overflow instead of unaligned MAX.
    assert_eq!(rsis::pe::binary::checked_align_up_u32(u32::MAX, 0x1000), None);
}

#[test]
fn audit_regressions_pe_001_002_003_comp_010_012() {
    use rsis::pe::{
        build_mui2_dialogs, build_mui2_dialogs_with_options, normalize_debug_directory_timestamps,
        Mui2HeaderMode, StreamingPeChecksum, IDD_DIR, IDD_INSTFILES, IDD_LICENSE, IDD_SELCOM,
        IDD_UNINST, IMAGE_SCN_MEM_EXECUTE,
    };

    // PE-001: ResourceEditor::save() MUST reject overwriting a merged/shared .rsrc section
    // (where AddressOfEntryPoint or another non-resource data directory resides inside .rsrc).
    let merged_pe = build_synthetic_pe32_plus(
        &[SyntheticSection {
            name: b".rsrc\0\0\0",
            virtual_size: 0x100,
            virtual_address: 0x1000, // collides with AddressOfEntryPoint = 0x1000
            raw_size: 0x200,
            raw_ptr: 0x400,
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        }],
        &[(IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x1000, 0x10)],
        0,
        0x600,
    );
    let mut merged_re = ResourceEditor::from_pe_bytes(&merged_pe).unwrap();
    merged_re.update_resource(RT_RCDATA, 1, DEFAULT_LANG_ID, vec![1, 2, 3]).unwrap();
    assert!(
        matches!(merged_re.save(), Err(PeError::InvalidResourceSection(_))),
        "PE-001: save() must refuse in-place overwrite of merged .rsrc containing entrypoint"
    );

    // PE-002: Truncated .rsrc section (raw_ptr + raw_size > file.len()) must fail cleanly,
    // not produce a wrong raw_delta or panic.
    let mut trunc_pe = build_synthetic_pe32_plus(
        &[
            SyntheticSection {
                name: b".text\0\0\0",
                virtual_size: 0x10,
                virtual_address: 0x1000,
                raw_size: 0x200,
                raw_ptr: 0x400,
                characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            },
            SyntheticSection {
                name: b".rsrc\0\0\0",
                virtual_size: 0x10,
                virtual_address: 0x2000,
                raw_size: 0x400, // claims 0x400 bytes at 0x600..0xA00
                raw_ptr: 0x600,
                characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            },
        ],
        &[(IMAGE_DIRECTORY_ENTRY_RESOURCE, 0x2000, 0x10)],
        0,
        0x700, // truncated inside .rsrc
    );
    let mut trunc_re = ResourceEditor::from_pe_bytes(&trunc_pe).unwrap();
    trunc_re.update_resource(RT_RCDATA, 1, DEFAULT_LANG_ID, vec![9, 8, 7]).unwrap();
    assert!(
        trunc_re.save().is_err(),
        "PE-002: truncated .rsrc section must fail cleanly"
    );
    trunc_pe.clear();

    // PE-003: MUI2 standard inner pages scale with custom windowSize AND remain bit-identical at default (331x222).
    let def_a = build_mui2_dialogs(Mui2HeaderMode::Icon);
    let def_b = build_mui2_dialogs_with_options(Mui2HeaderMode::Icon, Some((331, 222)), false);
    assert_eq!(def_a, def_b, "PE-003: dx=0, dy=0 must be bit-identical");

    let big = build_mui2_dialogs_with_options(Mui2HeaderMode::Icon, Some((411, 262)), false);
    for id in [IDD_LICENSE, IDD_DIR, IDD_SELCOM, IDD_INSTFILES, IDD_UNINST] {
        let std_tpl = &def_a.iter().find(|(i, _)| *i == id).unwrap().1;
        let big_tpl = &big.iter().find(|(i, _)| *i == id).unwrap().1;
        assert_eq!(big_tpl.width, std_tpl.width + 80, "dialog {id} width scaled");
        assert_eq!(
            big_tpl.height,
            std_tpl.height + 40,
            "dialog {id} height scaled"
        );
    }

    // COMP-010: StreamingPeChecksum::append_aligned matches calculate_pe_checksum_auto bit-for-bit
    // for both even and odd trailing overlay lengths.
    let stub = fs::read(rsis_stub_x64()).expect("read stub");
    for extra_len in [0usize, 1, 17, 128, 513, 4096] {
        let mut full = stub.clone();
        let extra: Vec<u8> = (0..extra_len).map(|i| (i.wrapping_mul(37) ^ 0x5A) as u8).collect();
        full.extend_from_slice(&extra);
        let pe = PeFile::parse(&full).unwrap();
        let csum_off = pe.headers().checksum_offset as u64;
        let expected = calculate_pe_checksum_auto(&full).unwrap();

        let mut head = StreamingPeChecksum::new(csum_off);
        head.update(&stub);
        let mut tail = StreamingPeChecksum::new(u64::MAX);
        tail.update(&extra);
        head.append_aligned(tail);
        assert_eq!(
            head.finalize(),
            expected,
            "COMP-010: streaming checksum mismatch for extra_len={extra_len}"
        );
    }

    // COMP-012: normalize_debug_directory_timestamps zeros/normalizes IMAGE_DEBUG_DIRECTORY.TimeDateStamp.
    let mut dbg_pe = build_synthetic_pe32_plus(
        &[
            SyntheticSection {
                name: b".text\0\0\0",
                virtual_size: 0x100,
                virtual_address: 0x1000,
                raw_size: 0x200,
                raw_ptr: 0x400,
                characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            },
        ],
        &[(IMAGE_DIRECTORY_ENTRY_DEBUG, 0x1020, 28)],
        0,
        0x600,
    );
    // Write a non-deterministic TimeDateStamp at offset +4 of the 28-byte IMAGE_DEBUG_DIRECTORY
    dbg_pe[0x420 + 4..0x420 + 8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let dbg_hdrs = rsis::pe::PeHeaders::parse(&dbg_pe).unwrap();
    normalize_debug_directory_timestamps(&mut dbg_pe, &dbg_hdrs, 1_700_000_000).unwrap();
    assert_eq!(
        read_u32_at(&dbg_pe, 0x420 + 4, "debug timestamp").unwrap(),
        1_700_000_000
    );
}
