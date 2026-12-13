//! Comprehensive end-to-end tests for `rsis::compiler`.
//!
//! Zero `.nsi` scripts and zero `.nlf` files are used anywhere: every installer is constructed
//! purely programmatically via `rsis::ir::InstallerIrBuilder` + `rsis::lang::ProgrammaticLanguageSource`,
//! compiled with `rsis::compiler::compile_ir` / `compile_ir_to_bytes`, and fully parsed back and
//! verified with `rsis_format`, `rsis_compress`, and `rsis_pe`.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use rsis::compiler::{
    compile_ir, compile_ir_to_bytes, compile_ir_to_writer, CompileError, CompileOptions,
    FinalizeHook, HookExitCmp, PackHdrHook,
};
use rsis::compress::{decompress_nsis_payload, parse_chunk_header, CompressionMethod};
use rsis::format::header::{
    BlockKind, CallbackKind, CommonHeader, BLOCKS_NUM, CH_FLAGS_AUTO_CLOSE,
    CH_FLAGS_DETAILS_SHOWDETAILS, COMMON_HEADER_SIZE, COMMON_HEADER_SIZE_64, FH_FLAGS_FORCE_CRC,
    FH_FLAGS_NO_CRC, FH_FLAGS_UNINSTALL, NSIS_MAX_INST_TYPES, NSIS_MAX_STRLEN,
};
use rsis::format::lang::{LangTable, LANG_TABLE_HEADER_SIZE};
use rsis::format::opcode::{Entry, Opcode, DELREGKEYFLAGSSHIFT, DELREGKEY_ONLYIFNOSUBKEYS, DELREG_KEY, ENTRY_SIZE};
use rsis::format::overlay::parse_installer_overlay;
use rsis::format::page::{Page, PageWndProc, PF_LICENSE_FORCE_SELECTION, PAGE_SIZE};
use rsis::format::section::{
    Section, SECTION_SIZE_ANSI, SECTION_SIZE_UNICODE, SF_RO, SF_SECGRPEND, SF_SELECTED,
};
use rsis::format::strings::{NsisToken, StringTable};
use rsis::format::ui::{BgFont, CtlColors, CTLCOLORS_SIZE_32, CTLCOLORS_SIZE_64};
use rsis::format::FormatError;
use rsis::ir::{
    colorref_from_nsis_rgb, AddResourceMode, BrandingTrimMode, BuiltinVar, CallTarget,
    CompressMode, CrcCheckMode, CtlColorsIr, DelRegAction, DirTextSpec, InstallerIrBuilder,
    IntCmpWidth, IntFmtMode, IntOpKind, IrInstruction, IrStmt, JumpTarget, LayoutUnit, LicenseData,
    LicenseForceSelection, ManifestSpec, OverwriteMode, PageBuilder, PageKind, RegBinaryData,
    RegRoot, RegView, RegWriteValue, ResourcePatch, ResourcePatchData, ResourcePatchId, SectionIr,
    SectionRef, SectionSetMode, ShowDetailsMode, ShowWindowCmd, SupportedOsSpec, TargetArch,
    VarRef, VersionInfoSpec,
};
use rsis::lang::{JsonLanguageSource, NlfStringId, ProgrammaticLanguageSource};
use rsis::pe::{
    calculate_pe_checksum_auto, serialize_rsrc_section, BrandingPosition, DialogItemTemplate,
    DialogStringOrId, DialogTemplate, DpiAware, ExecutionLevel, IconEditor, IconGroup,
    LongPathAware, ParsedVersionInfo, PeError, PeFile, ResourceDataEntry, ResourceDirectory,
    ResourceDirectoryEntry, ResourceEditor, ResourceId, ResourceNode, ATOM_CLASS_EDIT,
    ATOM_CLASS_STATIC, DS_SETFONT, ES_LEFT, ES_RIGHT, IDC_BRANDIMAGE, IDC_DIR, IDC_VERSTR, IDD_DIR,
    IDD_INST, IDD_INSTFILES, IDD_LICENSE, IDD_LICENSE_FSCB, IDD_SELCOM, IDD_UNINST, IDD_VERIFY,
    IDI_ICON2, IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_GUARD_CF,
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, IMAGE_DLLCHARACTERISTICS_NO_SEH,
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT, IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE,
    IMAGE_DOS_SIGNATURE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386,
    IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_NT_SIGNATURE,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    NSIS_DEFAULT_LANG, NSIS_VARS_SECTION, RT_DIALOG, RT_MANIFEST, RT_MANIFEST_ID, RT_RCDATA,
    RT_VERSION, SS_CENTER, VS_VERSION_INFO_ID, WS_CHILD, WS_EX_LEFTSCROLLBAR, WS_EX_RTLREADING,
    WS_VISIBLE,
};

const HOST_NSIS_DIR: &str = r"D:\NSIS";

fn host_nsis_dir() -> Option<PathBuf> {
    let p = PathBuf::from(HOST_NSIS_DIR);
    if p.join("Stubs").is_dir() {
        Some(p)
    } else {
        None
    }
}

/// Build a valid minimal PE32 (x86) or PE32+ (x64) executable WITHOUT `.ndata`
/// (matching Rust `stub` section layout: `.text` + `.rsrc` only).
fn build_synthetic_pe_stub(is_64bit: bool) -> Vec<u8> {
    const FILE_ALIGN: u32 = 0x200;
    const SEC_ALIGN: u32 = 0x1000;
    const HEADERS_RAW_SIZE: u32 = 0x200;
    const TEXT_RVA: u32 = 0x1000;
    const TEXT_RAW_PTR: u32 = 0x200;
    const TEXT_RAW_SIZE: u32 = 0x200;
    const RSRC_RVA: u32 = 0x2000;
    const RSRC_RAW_PTR: u32 = 0x400;

    // Minimal valid .rsrc tree with one dummy RCDATA resource
    let mut root = ResourceDirectory::new();
    let mut name_dir = ResourceDirectory::new();
    let mut lang_dir = ResourceDirectory::new();
    lang_dir.insert_entry(ResourceDirectoryEntry {
        id: ResourceId::Id(NSIS_DEFAULT_LANG),
        node: ResourceNode::Data(ResourceDataEntry::new(b"RSIS_SYNTHETIC_STUB".to_vec())),
    });
    name_dir.insert_entry(ResourceDirectoryEntry {
        id: ResourceId::Id(1),
        node: ResourceNode::Directory(lang_dir),
    });
    root.insert_entry(ResourceDirectoryEntry {
        id: ResourceId::Id(RT_RCDATA),
        node: ResourceNode::Directory(name_dir),
    });

    let rsrc_bytes = serialize_rsrc_section(&root, RSRC_RVA);
    let rsrc_vs = rsrc_bytes.len() as u32;
    let rsrc_raw_size = rsrc_vs.div_ceil(FILE_ALIGN) * FILE_ALIGN;
    let rsrc_va_size = rsrc_vs.div_ceil(SEC_ALIGN) * SEC_ALIGN;
    let size_of_image = RSRC_RVA + rsrc_va_size;

    let mut pe = vec![0u8; (RSRC_RAW_PTR + rsrc_raw_size) as usize];

    // DOS header
    pe[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
    let pe_off: u32 = 0x80;
    pe[60..64].copy_from_slice(&pe_off.to_le_bytes());

    let mut pos = pe_off as usize;
    let put_u16 = |buf: &mut [u8], p: &mut usize, v: u16| {
        buf[*p..*p + 2].copy_from_slice(&v.to_le_bytes());
        *p += 2;
    };
    let put_u32 = |buf: &mut [u8], p: &mut usize, v: u32| {
        buf[*p..*p + 4].copy_from_slice(&v.to_le_bytes());
        *p += 4;
    };
    let put_u64 = |buf: &mut [u8], p: &mut usize, v: u64| {
        buf[*p..*p + 8].copy_from_slice(&v.to_le_bytes());
        *p += 8;
    };

    // NT Signature
    put_u32(&mut pe, &mut pos, IMAGE_NT_SIGNATURE);

    // IMAGE_FILE_HEADER (20 bytes)
    let opt_hdr_size: u16 = if is_64bit { 240 } else { 224 };
    put_u16(
        &mut pe,
        &mut pos,
        if is_64bit {
            IMAGE_FILE_MACHINE_AMD64
        } else {
            IMAGE_FILE_MACHINE_I386
        },
    );
    put_u16(&mut pe, &mut pos, 2); // NumberOfSections: .text, .rsrc
    put_u32(&mut pe, &mut pos, 0); // TimeDateStamp
    put_u32(&mut pe, &mut pos, 0); // PointerToSymbolTable
    put_u32(&mut pe, &mut pos, 0); // NumberOfSymbols
    put_u16(&mut pe, &mut pos, opt_hdr_size);
    put_u16(&mut pe, &mut pos, if is_64bit { 0x0022 } else { 0x0102 }); // Characteristics

    // IMAGE_OPTIONAL_HEADER32 / 64
    let opt_start = pos;
    put_u16(
        &mut pe,
        &mut pos,
        if is_64bit {
            IMAGE_NT_OPTIONAL_HDR64_MAGIC
        } else {
            IMAGE_NT_OPTIONAL_HDR32_MAGIC
        },
    );
    pe[pos] = 14;
    pe[pos + 1] = 0;
    pos += 2;
    put_u32(&mut pe, &mut pos, TEXT_RAW_SIZE); // SizeOfCode
    put_u32(&mut pe, &mut pos, rsrc_raw_size); // SizeOfInitializedData
    put_u32(&mut pe, &mut pos, 0); // SizeOfUninitializedData
    put_u32(&mut pe, &mut pos, TEXT_RVA); // AddressOfEntryPoint
    put_u32(&mut pe, &mut pos, TEXT_RVA); // BaseOfCode
    if is_64bit {
        put_u64(&mut pe, &mut pos, 0x0000_0001_4000_0000); // ImageBase
    } else {
        put_u32(&mut pe, &mut pos, RSRC_RVA); // BaseOfData
        put_u32(&mut pe, &mut pos, 0x0040_0000); // ImageBase
    }
    put_u32(&mut pe, &mut pos, SEC_ALIGN); // SectionAlignment
    put_u32(&mut pe, &mut pos, FILE_ALIGN); // FileAlignment
    put_u16(&mut pe, &mut pos, 6); // MajorOSVersion
    put_u16(&mut pe, &mut pos, 0); // MinorOSVersion
    put_u16(&mut pe, &mut pos, 0); // MajorImageVersion
    put_u16(&mut pe, &mut pos, 0); // MinorImageVersion
    put_u16(&mut pe, &mut pos, 6); // MajorSubsystemVersion
    put_u16(&mut pe, &mut pos, 0); // MinorSubsystemVersion
    put_u32(&mut pe, &mut pos, 0); // Win32VersionValue
    put_u32(&mut pe, &mut pos, size_of_image);
    put_u32(&mut pe, &mut pos, HEADERS_RAW_SIZE);
    let checksum_pos = pos;
    put_u32(&mut pe, &mut pos, 0); // CheckSum
    put_u16(&mut pe, &mut pos, 2); // Subsystem = WINDOWS_GUI
    put_u16(&mut pe, &mut pos, 0x8140); // DllCharacteristics
    if is_64bit {
        put_u64(&mut pe, &mut pos, 0x10_0000); // StackReserve
        put_u64(&mut pe, &mut pos, 0x1000); // StackCommit
        put_u64(&mut pe, &mut pos, 0x10_0000); // HeapReserve
        put_u64(&mut pe, &mut pos, 0x1000); // HeapCommit
    } else {
        put_u32(&mut pe, &mut pos, 0x10_0000);
        put_u32(&mut pe, &mut pos, 0x1000);
        put_u32(&mut pe, &mut pos, 0x10_0000);
        put_u32(&mut pe, &mut pos, 0x1000);
    }
    put_u32(&mut pe, &mut pos, 0); // LoaderFlags
    put_u32(&mut pe, &mut pos, 16); // NumberOfRvaAndSizes

    // 16 Data Directories (only index 2 = RESOURCE is populated)
    for dd_idx in 0..16 {
        if dd_idx == 2 {
            put_u32(&mut pe, &mut pos, RSRC_RVA);
            put_u32(&mut pe, &mut pos, rsrc_vs);
        } else {
            put_u32(&mut pe, &mut pos, 0);
            put_u32(&mut pe, &mut pos, 0);
        }
    }
    assert_eq!(pos - opt_start, opt_hdr_size as usize);

    // Section 0: .text
    pe[pos..pos + 5].copy_from_slice(b".text");
    pos += 8;
    put_u32(&mut pe, &mut pos, 16); // VirtualSize
    put_u32(&mut pe, &mut pos, TEXT_RVA);
    put_u32(&mut pe, &mut pos, TEXT_RAW_SIZE);
    put_u32(&mut pe, &mut pos, TEXT_RAW_PTR);
    pos += 12; // relocs/linenums
    put_u32(
        &mut pe,
        &mut pos,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    );

    // Section 1: .rsrc
    pe[pos..pos + 5].copy_from_slice(b".rsrc");
    pos += 8;
    put_u32(&mut pe, &mut pos, rsrc_vs);
    put_u32(&mut pe, &mut pos, RSRC_RVA);
    put_u32(&mut pe, &mut pos, rsrc_raw_size);
    put_u32(&mut pe, &mut pos, RSRC_RAW_PTR);
    pos += 12;
    put_u32(
        &mut pe,
        &mut pos,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );

    // Minimal .text payload (RET instruction)
    pe[TEXT_RAW_PTR as usize] = 0xC3;
    // Write .rsrc payload
    pe[RSRC_RAW_PTR as usize..RSRC_RAW_PTR as usize + rsrc_bytes.len()]
        .copy_from_slice(&rsrc_bytes);

    let csum = calculate_pe_checksum_auto(&pe).expect("synthetic PE checksum");
    pe[checksum_pos..checksum_pos + 4].copy_from_slice(&csum.to_le_bytes());

    // Sanity check our synthetic stub parses cleanly
    PeFile::parse(&pe).expect("synthetic PE must parse");
    pe
}

/// Build a valid standalone 16x16 32-bit `.ico` byte vector filled with `(r, g, b)`.
fn build_synthetic_ico(r: u8, g: u8, b: u8) -> Vec<u8> {
    let width: u32 = 16;
    let height: u32 = 16;
    let dib_header_size: u32 = 40;
    let xor_size = (width * height * 4) as usize;
    let and_row_bytes = width.div_ceil(32) * 4;
    let and_size = (and_row_bytes * height) as usize;
    let img_size = dib_header_size as usize + xor_size + and_size;

    let mut ico = Vec::with_capacity(6 + 16 + img_size);
    // ICONDIR
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes()); // ICO_TYPE_ICON
    ico.extend_from_slice(&1u16.to_le_bytes()); // count = 1
    // ICONDIRENTRY
    ico.push(width as u8);
    ico.push(height as u8);
    ico.push(0); // color count
    ico.push(0); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // planes
    ico.extend_from_slice(&32u16.to_le_bytes()); // bpp
    ico.extend_from_slice(&(img_size as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes()); // offset = 6 + 16
    // BITMAPINFOHEADER
    ico.extend_from_slice(&dib_header_size.to_le_bytes());
    ico.extend_from_slice(&(width as i32).to_le_bytes());
    ico.extend_from_slice(&((height * 2) as i32).to_le_bytes()); // XOR + AND height
    ico.extend_from_slice(&1u16.to_le_bytes()); // planes
    ico.extend_from_slice(&32u16.to_le_bytes()); // bpp
    ico.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    ico.extend_from_slice(&(xor_size as u32).to_le_bytes());
    ico.extend_from_slice(&0i32.to_le_bytes());
    ico.extend_from_slice(&0i32.to_le_bytes());
    ico.extend_from_slice(&0u32.to_le_bytes());
    ico.extend_from_slice(&0u32.to_le_bytes());
    // BGRA pixels
    for _ in 0..(width * height) {
        ico.extend_from_slice(&[b, g, r, 0xFF]);
    }
    // AND mask (all opaque = 0)
    ico.resize(ico.len() + and_size, 0);
    ico
}

/// Helper to parse all header blocks from a decompressed NSIS header byte slice.
struct ParsedHeaderBlocks {
    header: CommonHeader,
    pages: Vec<Page>,
    sections: Vec<Section>,
    entries: Vec<Entry>,
    strings: StringTable,
    lang_tables: Vec<LangTable>,
    ctl_colors: Vec<CtlColors>,
    bg_font: Option<BgFont>,
}

fn parse_header_blocks(header_bytes: &[u8], unicode: bool, is_64bit: bool) -> ParsedHeaderBlocks {
    let header = if is_64bit {
        assert!(header_bytes.len() >= COMMON_HEADER_SIZE_64);
        CommonHeader::from_le_bytes_64(header_bytes).expect("parse 64-bit CommonHeader")
    } else {
        assert!(header_bytes.len() >= COMMON_HEADER_SIZE);
        CommonHeader::from_le_bytes(header_bytes).expect("parse 32-bit CommonHeader")
    };

    // Pages
    let pb = header.block(BlockKind::Pages);
    let mut pages = Vec::with_capacity(pb.num as usize);
    for i in 0..pb.num as usize {
        let off = pb.offset as usize + i * PAGE_SIZE;
        pages.push(Page::from_le_bytes(&header_bytes[off..]).expect("parse Page"));
    }

    // Sections
    let sb = header.block(BlockKind::Sections);
    let sec_stride = if unicode {
        SECTION_SIZE_UNICODE
    } else {
        SECTION_SIZE_ANSI
    };
    let mut sections = Vec::with_capacity(sb.num as usize);
    for i in 0..sb.num as usize {
        let off = sb.offset as usize + i * sec_stride;
        sections.push(Section::from_le_bytes(&header_bytes[off..], unicode).expect("parse Section"));
    }

    // Entries
    let eb = header.block(BlockKind::Entries);
    let mut entries = Vec::with_capacity(eb.num as usize);
    for i in 0..eb.num as usize {
        let off = eb.offset as usize + i * ENTRY_SIZE;
        entries.push(Entry::from_le_bytes(&header_bytes[off..]).expect("parse Entry"));
    }

    // Strings (`NB_STRINGS` extends up to `NB_LANGTABLES.offset`)
    let str_off = header.block(BlockKind::Strings).offset as usize;
    let lt_off = header.block(BlockKind::LangTables).offset as usize;
    let strings =
        StringTable::from_bytes(header_bytes[str_off..lt_off].to_vec(), unicode).expect("parse StringTable");

    // LangTables
    let ltb = header.block(BlockKind::LangTables);
    let lt_size = header.langtable_size as usize;
    assert!(lt_size >= LANG_TABLE_HEADER_SIZE);
    let mut lang_tables = Vec::with_capacity(ltb.num as usize);
    for i in 0..ltb.num as usize {
        let off = ltb.offset as usize + i * lt_size;
        lang_tables.push(
            LangTable::from_le_bytes(&header_bytes[off..off + lt_size], lt_size)
                .expect("parse LangTable"),
        );
    }

    // CtlColors (upstream `build.cpp:2364-2365` emits `blocks[NB_CTLCOLORS].num == 0`)
    let ccb = header.block(BlockKind::CtlColors);
    assert_eq!(
        ccb.num, 0,
        "NB_CTLCOLORS.num must be 0 matching upstream makensis"
    );
    let cc_stride = if is_64bit {
        CTLCOLORS_SIZE_64
    } else {
        CTLCOLORS_SIZE_32
    };
    let cc_off = ccb.offset as usize;
    let cc_end = if header.has_bg_gradient() {
        header.block(BlockKind::BgFont).offset as usize
    } else {
        header_bytes.len()
    };
    assert!(cc_end >= cc_off);
    assert_eq!((cc_end - cc_off) % cc_stride, 0);
    let cc_count = (cc_end - cc_off) / cc_stride;
    let mut ctl_colors = Vec::with_capacity(cc_count);
    for i in 0..cc_count {
        let off = cc_off + i * cc_stride;
        let cc = if is_64bit {
            CtlColors::from_le_bytes_64(&header_bytes[off..]).expect("parse CtlColors64")
        } else {
            CtlColors::from_le_bytes(&header_bytes[off..]).expect("parse CtlColors32")
        };
        ctl_colors.push(cc);
    }

    // BgFont
    let bg_font = if header.has_bg_gradient() {
        let bf_off = header.block(BlockKind::BgFont).offset as usize;
        assert!(bf_off > 0);
        Some(BgFont::from_le_bytes(&header_bytes[bf_off..], unicode).expect("parse BgFont"))
    } else {
        None
    };

    // NB_DATA stays zeroed
    assert_eq!(header.blocks[BLOCKS_NUM - 1].offset, 0);
    assert_eq!(header.blocks[BLOCKS_NUM - 1].num, 0);

    ParsedHeaderBlocks {
        header,
        pages,
        sections,
        entries,
        strings,
        lang_tables,
        ctl_colors,
        bg_font,
    }
}

/// Helper to build a rich programmatic InstallerIr (with zero `.nsi` and zero `.nlf`).
fn build_rich_installer_ir(
    method: CompressionMethod,
    solid: bool,
    unicode: bool,
    arch: TargetArch,
    icon_path: Option<&Path>,
    uninst_icon_path: Option<&Path>,
) -> (rsis::ir::InstallerIr, Vec<u8>, Vec<u8>, Vec<u8>) {
    let payload_app = b"RSIS Application Binary Payload -- repetitive repetitive repetitive data!"
        .repeat(32);
    let payload_readme = b"Welcome to RSIS! Pure Rust programmatic installer with zero NSI.".to_vec();
    let payload_reserved = b"RESERVED_PLUGIN_OR_CONFIG_PAYLOAD_FIRST".to_vec();

    let mut b = InstallerIrBuilder::new("RSIS Demo & Test", "demo_setup.exe")
        .unicode(unicode)
        .target_arch(arch)
        .compression(method)
        .solid(solid)
        .compress_mode(CompressMode::Auto)
        .datablock_optimize(true)
        .crc_check(CrcCheckMode::On)
        .auto_close(true)
        .show_inst_details(ShowDetailsMode::Show)
        .install_dir("$PROGRAMFILES\\RsisDemo")
        .install_dir_reg_key(RegRoot::Hklm, "Software\\RsisDemo", "InstallDir")
        .bg_gradient(
            colorref_from_nsis_rgb(0x102040),
            colorref_from_nsis_rgb(0x000000),
            Some(colorref_from_nsis_rgb(0xFFFFFF)),
        )
        .bg_font(BgFont {
            face_name: "Segoe UI".to_string(),
            height: 36,
            ..BgFont::default()
        })
        .license_text("End User License Agreement for RSIS Demo.")
        .version_info(
            VersionInfoSpec::new("2.4.6.8")
                .with_file_version("2.4.6.9")
                .with_key_default("ProductName", "RSIS Demo")
                .with_key_default("CompanyName", "RSIS Project")
                .with_key_default("FileDescription", "RSIS Programmatic Installer")
                .with_key_default("FileVersion", "2.4.6.9")
                .with_key_default("LegalCopyright", "MIT"),
        )
        .manifest(ManifestSpec {
            xp_style: true,
            execution_level: ExecutionLevel::Admin,
            dpi_aware: DpiAware::True,
            ..ManifestSpec::default()
        });

    if let Some(p) = icon_path {
        b = b.icon(p);
    }
    if let Some(p) = uninst_icon_path {
        b = b.uninstall_icon(p);
    }

    // Add a second language (French) and an RTL language (Arabic) purely programmatically (ZERO .nlf!)
    let french = ProgrammaticLanguageSource::new(1036)
        .name("French")
        .codepage(1252)
        .string(NlfStringId::BtnNext, "&Suivant >")
        .string(NlfStringId::BtnInstall, "&Installer");
    b.add_language_source(&french).expect("add French");

    if unicode {
        let arabic = ProgrammaticLanguageSource::new(1025)
            .name("Arabic")
            .codepage(1200)
            .rtl(true)
            .string(NlfStringId::BtnNext, "Next-AR");
        b.add_language_source(&arabic).expect("add Arabic");
    }

    b.define_lang_string("WelcomeMsg", 1033, "Hello from $INSTDIR!")
        .define_lang_string("WelcomeMsg", 1036, "Bonjour depuis $INSTDIR!");
    if unicode {
        b.define_lang_string("WelcomeMsg", 1025, "Marhaba from $INSTDIR!");
    }

    // Declare user variables (tests `.ndata` resizing on NSIS stubs AND dynamic vars on non-`.ndata` stubs)
    b.declare_global_var("MyCustomPath").unwrap();
    b.declare_global_var("SavedAddr").unwrap();

    // Assets: regular, duplicate of regular (tests SHA-256 dedup), and reserved (must be placed at offset 0!)
    let asset_app = b.add_asset_bytes(payload_app.clone());
    let asset_app_dup = b.add_asset_bytes(payload_app.clone());
    let asset_readme = b.add_asset_bytes(payload_readme.clone());
    let asset_reserved = b.add_asset_bytes_reserved(payload_reserved.clone());

    let reg_bin_inline = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];

    b.install(|prog| {
        let cc_idx = prog.add_ctl_colors(CtlColorsIr::solid(
            colorref_from_nsis_rgb(0x00FF00),
            colorref_from_nsis_rgb(0x111111),
        ));

        prog.inst_type("Full")
            .inst_type("Minimal")
            .page(
                PageBuilder::license()
                    .pre_func("LicPre")
                    .leave_func("LicLeave")
                    .checkbox_accept("I accept the RSIS terms"),
            )
            .page(PageBuilder::components())
            .page(PageBuilder::directory().show_func("DirShow"))
            .page(PageBuilder::inst_files())
            .callback(CallbackKind::OnInit, |cb| {
                cb.str_cpy(VarRef::user("MyCustomPath"), "$INSTDIR\\data")
                    .read_env_str(VarRef::r0(), "PATH")
                    .emit(IrInstruction::LockWindow { locked: true })
                    .emit(IrInstruction::LockWindow { locked: false })
                    .emit(IrInstruction::SetCtlColors {
                        hwnd: "$HWNDPARENT".into(),
                        colors_index: cc_idx,
                    });
            })
            .callback(CallbackKind::OnInstSuccess, |cb| {
                cb.detail_print("$(WelcomeMsg)");
            })
            .function("LicPre", |cb| {
                cb.nop();
            })
            .function("LicLeave", |cb| {
                cb.nop();
            })
            .function("DirShow", |cb| {
                cb.nop();
            })
            .function("HelperFn", |cb| {
                cb.label(".GlobalSharedLabel")
                    .detail_print("Inside HelperFn: $MyCustomPath");
            })
            .section("Core Application", |sec| {
                sec.id("SEC_CORE")
                    .inst_types_mask(0b11)
                    .body(|cb| {
                        cb.set_out_path("$INSTDIR")
                            .extract_file("reserved.bin", asset_reserved, OverwriteMode::On)
                            .extract_file("app.bin", asset_app, OverwriteMode::On)
                            .extract_file("app_copy.bin", asset_app_dup, OverwriteMode::IfNewer)
                            .extract_file("readme.txt", asset_readme, OverwriteMode::On)
                            // Test relative jump over multi-entry ExchVar (3 entries) & BringToFront (2 entries)
                            .goto(JumpTarget::Relative(3))
                            .exch_var(VarRef::r0())
                            .emit(IrInstruction::BringToFront)
                            .label("after_rel")
                            .call_fn("HelperFn")
                            .goto(JumpTarget::Label("after_global".into()))
                            .label("skipped_branch")
                            .goto(JumpTarget::Label(".GlobalSharedLabel".into()))
                            .label("after_global")
                            .emit(IrInstruction::GetFunctionAddr {
                                output: VarRef::user("SavedAddr"),
                                function: "HelperFn".into(),
                            })
                            .emit(IrInstruction::GetLabelAddr {
                                output: VarRef::r1(),
                                target: JumpTarget::Label("after_rel".into()),
                            })
                            .emit(IrInstruction::Call {
                                target: CallTarget::Var(VarRef::user("SavedAddr")),
                            })
                            .emit(IrInstruction::WriteReg {
                                root: RegRoot::Hklm,
                                subkey: "Software\\RsisDemo".into(),
                                value_name: "BinaryFlag".into(),
                                value: RegWriteValue::Binary(RegBinaryData::Inline(
                                    reg_bin_inline.clone(),
                                )),
                            })
                            .emit(IrInstruction::SectionSet {
                                section: SectionRef::Named("SEC_CORE".into()),
                                mode: SectionSetMode::GetFlags(VarRef::r2()),
                            })
                            .write_uninstaller("uninst.exe");
                    });
            });
    });

    // Uninstaller program (also extracts `asset_readme` so uninstaller datablock is non-empty too!)
    b.uninstall(|uprog| {
        uprog
            .page(PageBuilder::uninst_confirm())
            .page(PageBuilder::inst_files())
            .callback(CallbackKind::OnInit, |cb| {
                cb.detail_print("Starting uninstall");
            })
            .callback(CallbackKind::OnInstSuccess, |cb| {
                cb.detail_print("Uninstall finished");
            })
            .section("Uninstall", |sec| {
                sec.body(|cb| {
                    cb.set_out_path("$TEMP")
                        .extract_file("uninst_note.txt", asset_readme, OverwriteMode::On)
                        .delete_file("$INSTDIR\\app.bin", false)
                        .emit(IrInstruction::DelReg {
                            root: RegRoot::Hklm64,
                            subkey: "Software\\RsisDemo".into(),
                            action: DelRegAction::Key {
                                only_if_no_subkeys: true,
                                only_if_no_values: false,
                            },
                        })
                        .rm_dir("$INSTDIR", true, false);
                });
            });
    });

    let ir = b.build_validated().expect("rich IR must validate");
    (ir, payload_app, payload_readme, payload_reserved)
}

/// Full binary + uninstaller round-trip verifier shared across codecs, solid/non-solid, and stubs.
#[allow(clippy::too_many_arguments)]
fn verify_full_roundtrip(
    exe_bytes: &[u8],
    report: &rsis::compiler::CompileReport,
    method: CompressionMethod,
    solid: bool,
    unicode: bool,
    is_64bit: bool,
    expected_app: &[u8],
    expected_readme: &[u8],
    expected_reserved: &[u8],
    expect_uninst_icon_patch: bool,
) {
    // 1. PE parse & PE CheckSum check
    let pe = PeFile::parse(&exe_bytes[..report.overlay_offset]).expect("PE headers valid");
    let expected_csum =
        calculate_pe_checksum_auto(&exe_bytes[..report.overlay_offset]).expect("PE checksum");
    assert_eq!(
        pe.headers().optional_header.checksum, expected_csum,
        "PE CheckSum must match computed checksum"
    );

    // 2. Overlay parse & CRC32 check
    let overlay = parse_installer_overlay(exe_bytes).expect("parse_installer_overlay must succeed");
    assert_eq!(overlay.overlay_offset, report.overlay_offset);
    assert_eq!(overlay.overlay_offset % 512, 0);
    assert_eq!(overlay.crc32, report.crc32);
    assert!(!overlay.first_header.is_uninstall());
    assert_eq!(
        overlay.first_header.length_of_header as usize,
        report.install.uncompressed_header_bytes
    );

    // 3. Decompress installer payload
    let payload =
        decompress_nsis_payload(overlay.payload(exe_bytes), method, solid).expect("decompress installer payload");
    assert_eq!(
        payload.header.len(),
        overlay.first_header.length_of_header as usize
    );

    let parsed = parse_header_blocks(&payload.header, unicode, is_64bit);

    // 4. Verify CommonHeader fields & callbacks
    assert_ne!(parsed.header.flags & CH_FLAGS_AUTO_CLOSE, 0);
    assert_ne!(parsed.header.flags & CH_FLAGS_DETAILS_SHOWDETAILS, 0);
    assert!(parsed.header.code_on_init >= 0, ".onInit must be resolved (0-based)");
    assert!(
        parsed.header.code_on_inst_success >= 0,
        ".onInstSuccess must be resolved (0-based)"
    );
    assert_eq!(parsed.header.code_on_gui_init, -1, "unset callback must be -1");
    assert!(parsed.header.install_directory_ptr > 0);
    assert!(parsed.header.install_directory_auto_append > 0);
    assert_eq!(parsed.header.install_reg_rootkey, RegRoot::Hklm.to_nsis_raw());
    assert!(parsed.header.install_reg_key_ptr > 0);
    assert!(parsed.header.install_reg_value_ptr > 0);
    assert_eq!(parsed.header.langtable_size, report.install.lang_table_size);

    // Check auto-append string equals "RsisDemo"
    let auto_tokens = parsed
        .strings
        .get_tokens(parsed.header.install_directory_auto_append as u32)
        .expect("decode auto_append");
    assert_eq!(auto_tokens, vec![NsisToken::Literal("RsisDemo".into())]);

    // Check BgFont
    let bg_font = parsed.bg_font.as_ref().expect("BgFont must be present");
    assert_eq!(bg_font.face_name, "Segoe UI");
    assert_eq!(bg_font.height, 36);

    // Check CtlColors
    assert_eq!(parsed.ctl_colors.len(), 1);

    // 5. Verify Pages (License, Components, Directory, InstFiles, auto-appended Completed)
    assert_eq!(parsed.pages.len(), 5);
    assert_eq!(parsed.pages[0].wndproc(), Some(PageWndProc::License));
    assert_eq!(parsed.pages[0].dlg_id, IDD_LICENSE as i32 + 7); // IDD_LICENSE_FSCB = 109
    assert!(parsed.pages[0].prefunc >= 0);
    assert!(parsed.pages[0].leavefunc >= 0);
    assert_eq!(parsed.pages[1].wndproc(), Some(PageWndProc::SelCom));
    assert_eq!(parsed.pages[2].wndproc(), Some(PageWndProc::Dir));
    assert!(parsed.pages[2].showfunc >= 0);
    assert_eq!(parsed.pages[3].wndproc(), Some(PageWndProc::InstFiles));
    assert_eq!(parsed.pages[4].wndproc(), Some(PageWndProc::Completed));
    assert_eq!(parsed.pages[4].dlg_id, -1);

    // 6. Verify LangTables reverse binary order
    if unicode {
        assert_eq!(parsed.lang_tables.len(), 3);
        assert_eq!(parsed.lang_tables[0].lang_id, 1025); // Arabic RTL first in binary
        assert_eq!(parsed.lang_tables[0].rtl, 1);
        assert_eq!(parsed.lang_tables[0].dlg_offset, 100);
        assert_eq!(parsed.lang_tables[1].lang_id, 1036); // French
        assert_eq!(parsed.lang_tables[1].rtl, 0);
        assert_eq!(parsed.lang_tables[2].lang_id, 1033); // English last in binary (default fallback)
    } else {
        assert_eq!(parsed.lang_tables.len(), 2);
        assert_eq!(parsed.lang_tables[0].lang_id, 1036);
        assert_eq!(parsed.lang_tables[1].lang_id, 1033);
    }

    // 7. Verify Entries: ExtractFile datablock offsets, ReserveFile at offset 0, SHA-256 dedup!
    let extracts: Vec<&Entry> = parsed
        .entries
        .iter()
        .filter(|e| e.which == Opcode::ExtractFile)
        .collect();
    assert_eq!(extracts.len(), 4);
    let reserved_off = extracts[0].offsets[2] as u32;
    let app_off = extracts[1].offsets[2] as u32;
    let app_dup_off = extracts[2].offsets[2] as u32;
    let readme_off = extracts[3].offsets[2] as u32;

    assert_eq!(reserved_off, 0, "ReserveFile asset MUST be placed first at offset 0");
    assert_eq!(
        app_off, app_dup_off,
        "identical assets MUST deduplicate to the same datablock offset"
    );
    assert_eq!(report.datablock_deduplicated_assets, 1);

    assert_eq!(payload.entry_at(reserved_off).unwrap(), expected_reserved);
    assert_eq!(payload.entry_at(app_off).unwrap(), expected_app);
    assert_eq!(payload.entry_at(readme_off).unwrap(), expected_readme);

    // Verify relative jump skipped over 3-entry ExchVar + 2-entry BringToFront!
    let sec0 = parsed.sections[0];
    let sec_entries = &parsed.entries[sec0.code as usize..(sec0.code + sec0.code_size) as usize];
    // Layout in section 0:
    // 0: CreateDir (SetOutPath)
    // 1..4: 4 ExtractFile entries
    // 5: Goto Relative(+3)
    // 6,7,8: ExchVar (3 entries; 7 & 8 skipped)
    // 9,10: BringToFront = ShowWindow + BringToFront (2 entries; 10 skipped)
    // 11: Call HelperFn (`after_rel` label!)
    assert_eq!(sec_entries[5].which, Opcode::Nop);
    assert_eq!(
        sec_entries[5].offsets[0],
        (sec0.code + 11) + 1,
        "Goto +3 must skip multi-entry ExchVar (3) & BringToFront (2) and land on entry 11 (+1)"
    );
    assert_eq!(sec_entries[11].which, Opcode::Call);

    // Verify ReadEnvStr wrapped "PATH" -> "%PATH%"
    let read_env = parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::ReadEnvStr)
        .expect("ReadEnvStr entry");
    let env_tokens = parsed
        .strings
        .get_tokens(read_env.offsets[1] as u32)
        .expect("decode ReadEnvStr input");
    assert_eq!(env_tokens, vec![NsisToken::Literal("%PATH%".into())]);
    assert_eq!(read_env.offsets[2], 1);

    // Verify LockWindow on=0, off=1
    let lock_ops: Vec<i32> = parsed
        .entries
        .iter()
        .filter(|e| e.which == Opcode::LockWindow)
        .map(|e| e.offsets[0])
        .collect();
    assert_eq!(lock_ops, vec![0, 1]);

    // Verify GetFunctionAddr & GetLabelAddr were lowered to AssignVar (0 pseudo-opcodes left!)
    assert!(
        !parsed
            .entries
            .iter()
            .any(|e| matches!(e.which, Opcode::GetFunctionAddr | Opcode::GetLabelAddr)),
        "pseudo-opcodes must be completely lowered to AssignVar"
    );

    // 8. Verify PE resources: VersionInfo + Manifest
    let re = ResourceEditor::from_pe_bytes(&exe_bytes[..report.overlay_offset])
        .expect("ResourceEditor on output PE");
    let vi_raw = re
        .get_resource(RT_VERSION, VS_VERSION_INFO_ID, NSIS_DEFAULT_LANG)
        .expect("RT_VERSION resource must exist");
    let vi = ParsedVersionInfo::parse(vi_raw).expect("parse RT_VERSION");
    let fixed = vi.fixed_info.expect("VS_FIXEDFILEINFO");
    assert_eq!(fixed.product_version_quad(), (2, 4, 6, 8));
    assert_eq!(fixed.file_version_quad(), (2, 4, 6, 9));
    assert_eq!(
        vi.string_tables[0].find_key("ProductName"),
        Some("RSIS Demo")
    );
    assert_eq!(
        vi.string_tables[0].find_key("CompanyName"),
        Some("RSIS Project")
    );

    let manifest_raw = re
        .get_resource(RT_MANIFEST, RT_MANIFEST_ID, NSIS_DEFAULT_LANG)
        .expect("RT_MANIFEST resource must exist");
    let manifest_xml = std::str::from_utf8(manifest_raw).expect("UTF-8 manifest");
    assert!(manifest_xml.contains("requireAdministrator"));
    assert!(manifest_xml.contains("Microsoft.Windows.Common-Controls"));
    assert!(manifest_xml.contains("<dpiAware"));

    // 9. FULL UNINSTALLER ROUND-TRIP!
    let wu = parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::WriteUninstaller)
        .expect("EW_WRITEUNINSTALLER must exist");
    let uninst_off = wu.offsets[1] as u32;
    let unicon_len = wu.offsets[2] as usize;
    assert!(unicon_len >= 4);

    let unicon_pos = payload
        .entries
        .iter()
        .position(|e| e.offset == uninst_off)
        .expect("unicon_data entry at EW_WRITEUNINSTALLER offset");
    let unicon_data = &payload.entries[unicon_pos].data;
    assert_eq!(unicon_data.len(), unicon_len);
    if expect_uninst_icon_patch {
        assert!(unicon_len > 4, "real icon patch must contain icon data");
    }

    // `udata` MUST be the very next entry immediately following `unicon_data`!
    let udata = &payload
        .entries
        .get(unicon_pos + 1)
        .expect("udata must immediately follow unicon_data")
        .data;

    // Simulate exehead's `WriteUninstaller`: copy installer PE, apply unicon patch, append udata!
    let mut uninst_exe = exe_bytes[..report.overlay_offset].to_vec();
    IconEditor::apply_uninstaller_icon_patch(&mut uninst_exe, unicon_data)
        .expect("apply_uninstaller_icon_patch must succeed");
    uninst_exe.extend_from_slice(udata);

    // Parse & CRC-verify the reconstructed standalone uninstaller executable!
    let uninst_overlay =
        parse_installer_overlay(&uninst_exe).expect("reconstructed uninstaller overlay + CRC32 must verify 100%!");
    assert!(uninst_overlay.first_header.is_uninstall());
    assert_ne!(uninst_overlay.first_header.flags & FH_FLAGS_UNINSTALL, 0);

    let uninst_payload = decompress_nsis_payload(
        uninst_overlay.payload(&uninst_exe),
        method,
        solid,
    )
    .expect("decompress uninstaller payload");

    let uninst_parsed = parse_header_blocks(&uninst_payload.header, unicode, is_64bit);
    assert!(uninst_parsed.header.str_uninstchild > 0);
    assert!(uninst_parsed.header.str_uninstcmd > 0);
    assert!(uninst_parsed.header.code_on_init >= 0);
    assert!(uninst_parsed.header.code_on_inst_success >= 0);
    assert_eq!(uninst_parsed.pages.len(), 3); // UninstConfirm, InstFiles, Completed
    assert_eq!(uninst_parsed.pages[0].dlg_id, IDD_UNINST as i32);
    assert_eq!(uninst_parsed.pages[1].dlg_id, IDD_INSTFILES as i32);
    assert_eq!(uninst_parsed.pages[2].wndproc(), Some(PageWndProc::Completed));

    // Verify uninstaller extracted its own datablock asset cleanly (NOT installer's large app.bin!)
    assert_eq!(
        uninst_payload.entries.len(),
        1,
        "uninstaller datablock should only contain assets referenced by uninstaller"
    );
    let u_extract = uninst_parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::ExtractFile)
        .expect("uninstaller ExtractFile");
    assert_eq!(
        uninst_payload
            .entry_at(u_extract.offsets[2] as u32)
            .expect("uninstaller asset"),
        expected_readme
    );

    // Verify DelRegKey with Hklm64 & only_if_no_subkeys shifted view + flag bits properly
    let del_reg = uninst_parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::DelReg)
        .expect("DelReg entry");
    assert_eq!(del_reg.offsets[1], RegRoot::Hklm64.base_raw() as i32);
    let expected_del_flags = DELREG_KEY
        | (RegRoot::Hklm64.sam_view_bits() << DELREGKEYFLAGSSHIFT)
        | (DELREGKEY_ONLYIFNOSUBKEYS << DELREGKEYFLAGSSHIFT);
    assert_eq!(del_reg.offsets[4], expected_del_flags as i32);
}

#[test]
fn compile_real_nsis_stubs_matrix_with_ndata_and_uninstaller() {
    let Some(nsis_dir) = host_nsis_dir() else {
        eprintln!("Skipping real NSIS stub test: D:\\NSIS\\Stubs not present");
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let inst_ico_path = tmp.path().join("inst.ico");
    let uninst_ico_path = tmp.path().join("uninst.ico");
    std::fs::write(&inst_ico_path, build_synthetic_ico(0x20, 0x80, 0xFF)).unwrap();
    std::fs::write(&uninst_ico_path, build_synthetic_ico(0xFF, 0x30, 0x20)).unwrap();

    let matrix = [
        (CompressionMethod::Zlib, false, true),
        (CompressionMethod::Zlib, true, true),
        (CompressionMethod::Zlib, false, false), // ANSI stub!
        (CompressionMethod::Bzip2, false, true),
        (CompressionMethod::Bzip2, true, true),
        (CompressionMethod::Lzma, false, true),
        (CompressionMethod::Lzma, true, true),
    ];

    for (method, solid, unicode) in matrix {
        let (ir, app, readme, reserved) = build_rich_installer_ir(
            method,
            solid,
            unicode,
            TargetArch::X86,
            Some(&inst_ico_path),
            Some(&uninst_ico_path),
        );

        let opts = CompileOptions::new()
            .with_nsis_dir(&nsis_dir)
            .write_output(false);

        let (exe_bytes, report) =
            compile_ir_to_bytes(&ir, &opts).unwrap_or_else(|e| {
                panic!("compile failed for ({method:?}, solid={solid}, unicode={unicode}): {e}")
            });

        assert!(
            report.resized_ndata,
            "NSIS C stub must trigger .ndata virtual size resize"
        );

        // Verify .ndata virtual size matches total_var_count * 1024 * char_size (section-aligned)
        let pe = PeFile::parse(&exe_bytes[..report.overlay_offset]).unwrap();
        let (_, ndata) = pe
            .headers()
            .section_by_name(NSIS_VARS_SECTION)
            .expect(".ndata exists");
        let char_size = if unicode { 2 } else { 1 };
        let expected_min = (ir.variables.total_var_count() * NSIS_MAX_STRLEN * char_size) as u32;
        assert!(ndata.virtual_size >= expected_min);

        // Verify RTL cloned dialog on Unicode builds (`IDD_DIR + 100` with IDC_DIR kept LTR!)
        if unicode {
            let re = ResourceEditor::from_pe_bytes(&exe_bytes[..report.overlay_offset]).unwrap();
            let rtl_dir_raw = re
                .get_resource(RT_DIALOG, IDD_DIR + 100, NSIS_DEFAULT_LANG)
                .expect("Arabic RTL cloned IDD_DIR at IDD_DIR + 100");
            let rtl_dir = DialogTemplate::parse(rtl_dir_raw).unwrap();
            assert_ne!(rtl_dir.ex_style & WS_EX_RTLREADING, 0);
            let dir_edit = rtl_dir.get_item(IDC_DIR).expect("IDC_DIR in RTL IDD_DIR");
            assert_eq!(
                dir_edit.ex_style & WS_EX_RTLREADING,
                0,
                "IDC_DIR edit control must stay LTR in RTL dialog"
            );
            assert_eq!(dir_edit.style & ES_RIGHT, 0);
        }

        // Verify custom installer icon embedded at IDI_ICON2
        let re = ResourceEditor::from_pe_bytes(&exe_bytes[..report.overlay_offset]).unwrap();
        let grp = IconGroup::from_pe_resource(&re, IDI_ICON2, NSIS_DEFAULT_LANG)
            .expect("IDI_ICON2 embedded");
        assert_eq!(grp.len(), 1);

        verify_full_roundtrip(
            &exe_bytes,
            &report,
            method,
            solid,
            unicode,
            false,
            &app,
            &readme,
            &reserved,
            true,
        );
    }
}

#[test]
fn compile_synthetic_no_ndata_stub_x86_and_x64() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let inst_ico_path = tmp.path().join("inst.ico");
    let uninst_ico_path = tmp.path().join("uninst.ico");
    std::fs::write(&inst_ico_path, build_synthetic_ico(0x11, 0xCC, 0x55)).unwrap();
    std::fs::write(&uninst_ico_path, build_synthetic_ico(0xCC, 0x11, 0x22)).unwrap();

    // Test BOTH PE32 (x86) and PE32+ (x64) synthetic stubs WITHOUT `.ndata`!
    for (arch, is_64bit, method, solid) in [
        (TargetArch::X86, false, CompressionMethod::Zlib, false),
        (TargetArch::X86, false, CompressionMethod::Lzma, true),
        (TargetArch::X64, true, CompressionMethod::Zlib, false),
        (TargetArch::X64, true, CompressionMethod::Bzip2, true),
    ] {
        let stub = build_synthetic_pe_stub(is_64bit);
        let (mut ir, app, readme, reserved) = build_rich_installer_ir(
            method,
            solid,
            true,
            arch,
            Some(&inst_ico_path),
            Some(&uninst_ico_path),
        );

        // On 64-bit, also exercise Int64Cmp + Int64Fmt + IntOp BitNot + RegView!
        if is_64bit {
            ir.install.sections[0]
                .body
                .push(rsis::ir::IrStmt::Instruction(IrInstruction::IntCmp {
                    lhs: "100".into(),
                    rhs: "200".into(),
                    if_equal: JumpTarget::Next,
                    if_less: JumpTarget::Next,
                    if_greater: JumpTarget::Next,
                    unsigned: true,
                    width: IntCmpWidth::Bits64,
                }));
            ir.install.sections[0]
                .body
                .push(rsis::ir::IrStmt::Instruction(IrInstruction::IntFmt {
                    output: VarRef::r3(),
                    format: "%I64u".into(),
                    input: "123456789012".into(),
                    mode: IntFmtMode::Int64,
                }));
            ir.install.sections[0]
                .body
                .push(rsis::ir::IrStmt::Instruction(IrInstruction::IntOp {
                    output: VarRef::r4(),
                    lhs: "0".into(),
                    rhs: None,
                    op: IntOpKind::BitNot,
                }));
            ir.install.sections[0]
                .body
                .push(rsis::ir::IrStmt::Instruction(IrInstruction::SetFlag {
                    flag: rsis::format::ExecFlagId::AlterRegView,
                    value: rsis::ir::FlagValue::RegView(RegView::View32),
                }));
        }

        let opts = CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false);

        let (exe_bytes, report) = compile_ir_to_bytes(&ir, &opts)
            .unwrap_or_else(|e| panic!("non-.ndata compile failed for {arch:?}: {e}"));

        assert!(
            !report.resized_ndata,
            "non-.ndata stub MUST NOT fail and MUST report resized_ndata = false"
        );
        assert_eq!(report.stub_source, "<in-memory>");

        verify_full_roundtrip(
            &exe_bytes,
            &report,
            method,
            solid,
            true,
            is_64bit,
            &app,
            &readme,
            &reserved,
            true,
        );
    }
}

#[test]
fn compile_iconless_synthetic_stub_with_uninstaller_and_file_write() {
    let stub = build_synthetic_pe_stub(false);
    let tmp = tempfile::tempdir().expect("tempdir");
    let stub_dir = tmp.path().join("stubs");
    std::fs::create_dir_all(&stub_dir).unwrap();
    // Test universal `stub.exe` discovery fallback!
    std::fs::write(stub_dir.join("stub.exe"), &stub).unwrap();

    let out_exe = tmp.path().join("dist").join("my_app_setup.exe");

    let mut b = InstallerIrBuilder::new("Iconless Test", "ignored.exe")
        .compression(CompressionMethod::Zlib)
        .solid(false)
        .crc_check(CrcCheckMode::Force);
    let asset = b.add_asset_bytes(b"hello world".to_vec());
    b.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                cb.set_out_path("$INSTDIR")
                    .extract_file("hello.txt", asset, OverwriteMode::On)
                    .write_uninstaller("uninst.exe");
            });
        });
    });
    b.uninstall(|u| {
        u.section("Uninstall", |s| {
            s.body(|cb| {
                cb.delete_file("$INSTDIR\\hello.txt", false);
            });
        });
    });
    let ir = b.build_validated().unwrap();

    let opts = CompileOptions::new()
        .with_stub_dir(&stub_dir)
        .with_out_path(&out_exe)
        .write_output(true);

    let report = compile_ir(&ir, &opts).expect("compile_ir must succeed");
    assert!(report.wrote_file);
    assert_eq!(report.out_path, out_exe);
    assert!(out_exe.is_file());
    assert!(report.stub_source.ends_with("stub.exe"));
    assert!(!report.resized_ndata);

    let disk_bytes = std::fs::read(&out_exe).unwrap();
    let overlay = parse_installer_overlay(&disk_bytes).expect("valid overlay on disk");
    assert_ne!(overlay.first_header.flags & FH_FLAGS_FORCE_CRC, 0);
    assert!(overlay.crc32.is_some());

    // Reconstruct uninstaller even with zero icons in stub (4-byte [0,0,0,0] unicon_data)
    let payload = decompress_nsis_payload(overlay.payload(&disk_bytes), CompressionMethod::Zlib, false).unwrap();
    let parsed = parse_header_blocks(&payload.header, true, false);
    let wu = parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::WriteUninstaller)
        .unwrap();
    assert_eq!(wu.offsets[2], 4, "iconless stub uses 4-byte zero unicon terminator");
    let unicon_pos = payload
        .entries
        .iter()
        .position(|e| e.offset == wu.offsets[1] as u32)
        .unwrap();
    let mut uninst_exe = disk_bytes[..overlay.overlay_offset].to_vec();
    IconEditor::apply_uninstaller_icon_patch(&mut uninst_exe, &payload.entries[unicon_pos].data)
        .unwrap();
    uninst_exe.extend_from_slice(&payload.entries[unicon_pos + 1].data);
    let u_ov = parse_installer_overlay(&uninst_exe).expect("iconless uninstaller CRC passes");
    assert!(u_ov.first_header.is_uninstall());
}

#[test]
fn compile_crc_off_and_datablock_optimize_off_and_pe_dialog_customizations() {
    let Some(nsis_dir) = host_nsis_dir() else {
        return;
    };

    let mut b = InstallerIrBuilder::new("Custom UI & CRC Off", "custom.exe")
        .compression(CompressionMethod::Zlib)
        .compress_mode(CompressMode::Off)
        .datablock_optimize(false)
        .crc_check(CrcCheckMode::Off)
        .window_icon(false)
        .inst_progress_flags(true, true)
        .set_font("Tahoma", 9)
        .add_branding_image(BrandingPosition::Top, 40, Some(4))
        .dir_text(DirTextSpec {
            text: Some("Choose destination".into()),
            ..Default::default()
        })
        .license_rtf("{\\rtf1\\ansi Hello RTF License!}")
        .license_force_selection(LicenseForceSelection::RadioButtons {
            accept_text: Some("Accept".into()),
            decline_text: Some("Decline".into()),
        });

    let dup1 = b.add_asset_bytes(b"IDENTICAL_BYTES_NO_DEDUP".to_vec());
    let dup2 = b.add_asset_bytes(b"IDENTICAL_BYTES_NO_DEDUP".to_vec());

    b.install(|p| {
        p.page(PageBuilder::license())
            .page(PageBuilder::directory())
            .page(PageBuilder::inst_files())
            .section("Files", |s| {
                s.body(|cb| {
                    cb.extract_file("a.bin", dup1, OverwriteMode::On)
                        .extract_file("b.bin", dup2, OverwriteMode::On)
                        .emit(IrInstruction::LoadAndSetImage {
                            control: rsis::ir::ImageControlTarget::DefaultBrandingImage,
                            image_type: rsis::ir::ImageType::Bitmap,
                            lr_flags: 0x0010,
                            image_id: rsis::ir::ImageId::String("$PLUGINSDIR\\brand.bmp".into()),
                            exe_resource: false,
                            fit_width: true,
                            fit_height: true,
                            output: None,
                        });
                });
            });
    });

    let ir = b.build_validated().unwrap();
    let opts = CompileOptions::new()
        .with_nsis_dir(&nsis_dir)
        .write_output(false);
    let (exe_bytes, report) = compile_ir_to_bytes(&ir, &opts).unwrap();

    // CRC check off
    assert!(report.crc32.is_none());
    let overlay = parse_installer_overlay(&exe_bytes).unwrap();
    assert_ne!(overlay.first_header.flags & FH_FLAGS_NO_CRC, 0);
    assert!(overlay.crc32.is_none());

    // Datablock optimize off -> 2 distinct offsets
    assert_eq!(report.datablock_deduplicated_assets, 0);
    let payload =
        decompress_nsis_payload(overlay.payload(&exe_bytes), CompressionMethod::None, false).unwrap();
    let parsed = parse_header_blocks(&payload.header, true, false);
    let extracts: Vec<&Entry> = parsed
        .entries
        .iter()
        .filter(|e| e.which == Opcode::ExtractFile)
        .collect();
    assert_ne!(extracts[0].offsets[2], extracts[1].offsets[2]);

    // DefaultBrandingImage patched to IDC_BRANDIMAGE
    let img_entry = parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::LoadAndSetImage)
        .unwrap();
    assert_eq!(img_entry.offsets[2], IDC_BRANDIMAGE as i32);

    // Check SetFont ("Tahoma", 9) and AddBrandingImage on IDD_INST
    let re = ResourceEditor::from_pe_bytes(&exe_bytes[..report.overlay_offset]).unwrap();
    let inst_dlg = DialogTemplate::parse(
        re.get_resource(RT_DIALOG, IDD_INST, NSIS_DEFAULT_LANG)
            .expect("IDD_INST present"),
    )
    .unwrap();
    assert_eq!(inst_dlg.font(), Some(("Tahoma", 9)));
    assert!(
        inst_dlg.get_item(IDC_BRANDIMAGE).is_some(),
        "AddBrandingImage control must be present in IDD_INST"
    );

    // Check WindowIcon off removed IDC_ULICON from IDD_DIR
    let dir_dlg = DialogTemplate::parse(
        re.get_resource(RT_DIALOG, IDD_DIR, NSIS_DEFAULT_LANG)
            .expect("IDD_DIR present"),
    )
    .unwrap();
    assert!(dir_dlg.get_item(rsis::pe::IDC_ULICON).is_none());

    // Check unused IDD_SELCOM was pruned
    assert!(re
        .get_resource(RT_DIALOG, rsis::pe::IDD_SELCOM, NSIS_DEFAULT_LANG)
        .is_none());

    // Check LicenseData RTF prefix (u16 = 0x0002 = SF_RTF) in NB_STRINGS
    let lic_ref = parsed.pages[0].parms[1];
    assert!(lic_ref < 0, "global LicenseData uses LangTable ref");
    let lic_slot = (-lic_ref - 1) as usize;
    let lic_str_off = parsed.lang_tables[0].strings[lic_slot] as usize;
    let raw_str_bytes = parsed.strings.as_bytes();
    let prefix_u16 = u16::from_le_bytes([
        raw_str_bytes[lic_str_off * 2],
        raw_str_bytes[lic_str_off * 2 + 1],
    ]);
    assert_eq!(prefix_u16, 0x0002, "RTF license must start with SF_RTF (0x0002)");

    // Silence unused imports check if needed
    let _ = BuiltinVar::R0;
    let _ = LicenseData::Text(String::new());
}

#[test]
fn stub_discovery_supports_exe_and_extensionless_and_reports_error_when_missing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let stub = build_synthetic_pe_stub(false);

    // Extensionless stub filename (NSIS convention: `lzma_solid-x86-unicode`)
    let extless_dir = tmp.path().join("extless");
    std::fs::create_dir_all(&extless_dir).unwrap();
    std::fs::write(extless_dir.join("lzma_solid-x86-unicode"), &stub).unwrap();

    // `.exe` stub filename (`lzma_solid-x86-unicode.exe`)
    let exe_dir = tmp.path().join("with_exe");
    std::fs::create_dir_all(&exe_dir).unwrap();
    std::fs::write(exe_dir.join("lzma_solid-x86-unicode.exe"), &stub).unwrap();

    let mut b = InstallerIrBuilder::new("Stub Discovery", "out.exe")
        .compression(CompressionMethod::Lzma)
        .solid(true);
    b.install(|p| {
        p.section("S", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });
    let ir = b.build_validated().unwrap();

    let (_, r1) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_dir(&extless_dir)
            .write_output(false),
    )
    .expect("extensionless stub discovery");
    assert!(r1.stub_source.ends_with("lzma_solid-x86-unicode"));

    let (_, r2) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_dir(&exe_dir)
            .write_output(false),
    )
    .expect(".exe stub discovery");
    assert!(r2.stub_source.ends_with("lzma_solid-x86-unicode.exe"));

    // Empty dir -> structured StubNotFound error
    let empty_dir = tmp.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let err = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_dir(&empty_dir)
            .write_output(false),
    )
    .unwrap_err();
    assert!(matches!(err, rsis::compiler::CompileError::StubNotFound { .. }));
}

/// Build a valid bottom-up 96x16 8bpp `.bmp` file matching NSIS `CheckBitmap` constraints.
fn build_synthetic_check_bitmap() -> Vec<u8> {
    let width: u32 = 96;
    let height: u32 = 16;
    let palette_size: usize = 256 * 4;
    let pixel_size: usize = (width * height) as usize;
    let bits_offset: u32 = 14 + 40 + palette_size as u32;
    let file_size: u32 = bits_offset + pixel_size as u32;

    let mut bmp = Vec::with_capacity(file_size as usize);
    // BITMAPFILEHEADER (14 bytes)
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&bits_offset.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(width as i32).to_le_bytes());
    bmp.extend_from_slice(&(height as i32).to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
    bmp.extend_from_slice(&8u16.to_le_bytes()); // 8 bpp
    bmp.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    bmp.extend_from_slice(&(pixel_size as u32).to_le_bytes());
    bmp.extend_from_slice(&0i32.to_le_bytes());
    bmp.extend_from_slice(&0i32.to_le_bytes());
    bmp.extend_from_slice(&256u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    // 256-entry RGBQUAD palette + pixels
    bmp.resize(file_size as usize, 0);
    bmp
}

#[test]
fn codegen_jumps_calls_shell_constants_and_error_paths() {
    let stub = build_synthetic_pe_stub(false);

    let mut b = InstallerIrBuilder::new("Codegen Deep Test", "deep.exe")
        .silent_install(rsis::ir::SilentInstallMode::Silent)
        .compression(CompressionMethod::Zlib);
    b.define_lang_string("Greet", 1033, "Hello!");
    b.declare_global_var("TargetAddr").unwrap();

    b.install(|p| {
        p.function("SubFn", |cb| {
            cb.label("inner_lbl")
                .detail_print("$(Greet)") // Direct `$(Greet)` -> negative LangTable ref!
                .detail_print("Prefix $(Greet) $$ $WINDIR $PROGRAMFILES $USERAPPDATA $QUICKLAUNCH $TargetAddr")
                .goto(JumpTarget::Return);
        })
        .section("Main", |s| {
            s.body(|cb| {
                // Entry 0: Nop (label `loop_top`)
                // Entry 1..=3: ExchVar (3 entries; 2 & 3 skipped)
                // Entry 4: Goto Relative(-2) -> steps back over ExchVar to entry 0 (`0 + 1 = 1`)!
                // Entry 5: Call :after_call
                // Entry 6: GetFunctionAddr $TargetAddr SubFn
                // Entry 7: Goto $TargetAddr
                // Entry 8: label `after_call` -> Nop
                // Entry 9: implicit trailing EW_RET
                cb.label("loop_top")
                    .nop()
                    .exch_var(VarRef::r0())
                    .goto(JumpTarget::Relative(-2))
                    .emit(IrInstruction::Call {
                        target: CallTarget::Label("after_call".into()),
                    })
                    .emit(IrInstruction::GetFunctionAddr {
                        output: VarRef::user("TargetAddr"),
                        function: "SubFn".into(),
                    })
                    .goto(JumpTarget::Var(VarRef::user("TargetAddr")))
                    .label("after_call")
                    .nop();
            });
        });
    });

    let ir = b.build_validated().unwrap();
    let opts = CompileOptions::new().with_stub_bytes(stub.clone()).write_output(false);
    let (exe_bytes, report) = compile_ir_to_bytes(&ir, &opts).unwrap();

    // Silent installer -> FH_FLAGS_SILENT, 0 pages
    let overlay = parse_installer_overlay(&exe_bytes).unwrap();
    assert!(overlay.first_header.is_silent());
    let payload =
        decompress_nsis_payload(overlay.payload(&exe_bytes), CompressionMethod::Zlib, false).unwrap();
    let parsed = parse_header_blocks(&payload.header, true, false);
    assert_eq!(parsed.pages.len(), 0);
    assert_eq!(report.install.page_count, 0);

    // Check section 0 entry encodings
    assert_eq!(parsed.sections[0].code, 0);
    assert_eq!(parsed.sections[0].code_size, 9); // entries 0..9, trailing EW_RET at index 9
    assert_eq!(parsed.entries[9].which, Opcode::Ret);

    // Entry 4: Goto Relative(-2) skipped backward over ExchVar(1,2,3) -> entry 0 (+1 = 1)
    assert_eq!(parsed.entries[4].which, Opcode::Nop);
    assert_eq!(parsed.entries[4].offsets[0], 1);

    // Entry 5: Call :after_call (entry 8 -> 9, offsets[1] = 1 for label call)
    assert_eq!(parsed.entries[5].which, Opcode::Call);
    assert_eq!(parsed.entries[5].offsets[0], 9);
    assert_eq!(parsed.entries[5].offsets[1], 1);

    // Entry 6: GetFunctionAddr -> AssignVar($TargetAddr, "11") since SubFn starts at entry 10 (+1 = 11)
    assert_eq!(parsed.entries[6].which, Opcode::AssignVar);
    assert_eq!(parsed.entries[6].offsets[0], 32); // first user var = INST_BASE_VARS_NUM (32)
    let fn_addr_tokens = parsed
        .strings
        .get_tokens(parsed.entries[6].offsets[1] as u32)
        .unwrap();
    assert_eq!(fn_addr_tokens, vec![NsisToken::Literal("11".into())]);

    // Entry 7: Goto $TargetAddr -> -(32) - 1 = -33
    assert_eq!(parsed.entries[7].which, Opcode::Nop);
    assert_eq!(parsed.entries[7].offsets[0], -33);

    // SubFn starts at entry 10:
    // Entry 10: DetailPrint "$(Greet)" -> direct negative LangTable reference (< 0)!
    assert_eq!(parsed.entries[10].which, Opcode::UpdateText);
    assert!(
        parsed.entries[10].offsets[0] < 0,
        "direct $(Greet) must optimize to negative LangTable ref"
    );

    // Entry 11: DetailPrint with embedded $(Greet), $$, shell constants, and $TargetAddr
    let complex_tokens = parsed
        .strings
        .get_tokens(parsed.entries[11].offsets[0] as u32)
        .unwrap();
    assert!(complex_tokens.iter().any(|t| matches!(t, NsisToken::LangString(_))));
    assert!(complex_tokens.contains(&NsisToken::Shell {
        current_user: 0x24,
        all_users: 0x24
    })); // $WINDIR
    assert!(complex_tokens.contains(&NsisToken::Shell {
        current_user: 0x1A,
        all_users: 0x1A | 0x40
    })); // $USERAPPDATA
    assert!(complex_tokens.contains(&NsisToken::Shell {
        current_user: 0x1A,
        all_users: 0x1A
    })); // $QUICKLAUNCH
    assert!(complex_tokens.contains(&NsisToken::Var(32))); // $TargetAddr

    // Entry 12: Goto Return inside SubFn -> points to SubFn's trailing EW_RET at entry 13 (+1 = 14)
    assert_eq!(parsed.entries[12].which, Opcode::Nop);
    assert_eq!(parsed.entries[12].offsets[0], 14);
    assert_eq!(parsed.entries[13].which, Opcode::Ret);

    // Out-of-bounds relative jump returns clean CompileError::InvalidRelativeJump
    let mut bad_jmp = InstallerIrBuilder::new("Bad Jump", "bad.exe");
    bad_jmp.install(|p| {
        p.section("S", |s| {
            s.body(|cb| {
                cb.goto(JumpTarget::Relative(99));
            });
        });
    });
    let err = compile_ir_to_bytes(&bad_jmp.build(), &CompileOptions::new().with_stub_bytes(stub.clone()))
        .unwrap_err();
    assert!(matches!(err, rsis::compiler::CompileError::InvalidRelativeJump { .. }));

    // Invalid IR (empty OutFile) returns CompileError::Ir before stub resolution
    let mut invalid_ir = InstallerIrBuilder::new("Invalid", "").build();
    invalid_ir.config.out_file = PathBuf::new();
    let err = compile_ir_to_bytes(&invalid_ir, &CompileOptions::new()).unwrap_err();
    assert!(matches!(err, rsis::compiler::CompileError::Ir(_)));
}

#[test]
fn compile_change_ui_check_bitmap_extra_icon_and_resource_patches() {
    let Some(nsis_dir) = host_nsis_dir() else {
        return;
    };
    let modern_ui = nsis_dir.join("Contrib").join("UIs").join("modern.exe");
    if !modern_ui.is_file() {
        return;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let bmp_path = tmp.path().join("checks.bmp");
    let extra_ico_path = tmp.path().join("extra.ico");
    std::fs::write(&bmp_path, build_synthetic_check_bitmap()).unwrap();
    std::fs::write(&extra_ico_path, build_synthetic_ico(0x00, 0xAA, 0x44)).unwrap();

    let mut b = InstallerIrBuilder::new("PE Patches Test", "patched.exe")
        .ui_file("modern.exe")
        .check_bitmap(&bmp_path)
        .extra_icon(200, &extra_ico_path, None)
        .resource_patch(ResourcePatch::Add {
            res_type: ResourcePatchId::Id(RT_RCDATA),
            res_name: ResourcePatchId::Name("CUSTOM_BLOB".into()),
            lang_id: NSIS_DEFAULT_LANG,
            data: ResourcePatchData::Bytes(b"HELLO_RCDATA_PAYLOAD".to_vec()),
            mode: AddResourceMode::Overwrite,
        });

    b.install(|p| {
        p.page(PageBuilder::components())
            .page(PageBuilder::inst_files())
            .section("Main", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
    });

    let ir = b.build_validated().unwrap();
    let opts = CompileOptions::new()
        .with_nsis_dir(&nsis_dir)
        .write_output(false);
    let (exe_bytes, report) = compile_ir_to_bytes(&ir, &opts).expect("compile with ChangeUI + patches");

    let overlay = parse_installer_overlay(&exe_bytes).expect("valid overlay");
    assert_eq!(overlay.overlay_offset, report.overlay_offset);

    let re = ResourceEditor::from_pe_bytes(&exe_bytes[..report.overlay_offset]).unwrap();
    // Custom RCDATA resource present
    assert_eq!(
        re.get_resource(RT_RCDATA, "CUSTOM_BLOB", NSIS_DEFAULT_LANG),
        Some(b"HELLO_RCDATA_PAYLOAD".as_slice())
    );
    // CheckBitmap present at IDB_BITMAP1 (110)
    assert!(re
        .get_resource(rsis::pe::RT_BITMAP, rsis::pe::IDB_BITMAP1, NSIS_DEFAULT_LANG)
        .is_some());
    // ExtraIcon present at resource ID 200
    let extra_grp = IconGroup::from_pe_resource(&re, 200, NSIS_DEFAULT_LANG).expect("extra icon #200");
    assert_eq!(extra_grp.len(), 1);
}

/// Build a synthetic PE32 stub populated with standard NSIS dialogs (`IDD_INST`, `IDD_DIR`,
/// `IDD_INSTFILES`, `IDD_VERIFY`) and an initial `RT_MANIFEST` so dialog/PE parity tests run
/// deterministically without external NSIS installations.
fn build_synthetic_dialog_stub(dir_edit_style: u32, with_initial_manifest: bool) -> Vec<u8> {
    let base = build_synthetic_pe_stub(false);
    let mut editor = ResourceEditor::from_pe_bytes(&base).expect("parse synthetic stub");

    let mk_dialog = |width: i16, height: i16, items: Vec<DialogItemTemplate>| -> DialogTemplate {
        DialogTemplate {
            extended: true,
            help_id: 0,
            style: DS_SETFONT,
            ex_style: 0,
            x: 0,
            y: 0,
            width,
            height,
            menu: DialogStringOrId::None,
            class: DialogStringOrId::None,
            title: DialogStringOrId::None,
            font_size: 8,
            font_weight: 0,
            font_italic: 0,
            font_charset: 1,
            font_name: DialogStringOrId::Text("MS Shell Dlg".to_string()),
            items,
        }
    };

    let inst_dlg = mk_dialog(
        280,
        162,
        vec![DialogItemTemplate {
            style: WS_CHILD | WS_VISIBLE | SS_CENTER,
            x: 59,
            y: 145,
            width: 108,
            height: 8,
            id: IDC_VERSTR,
            class: DialogStringOrId::Id(ATOM_CLASS_STATIC),
            ..DialogItemTemplate::default()
        }],
    );
    editor.update_resource(RT_DIALOG, IDD_INST, NSIS_DEFAULT_LANG, inst_dlg.to_bytes());

    let dir_dlg = mk_dialog(
        266,
        130,
        vec![DialogItemTemplate {
            style: WS_CHILD | WS_VISIBLE | dir_edit_style,
            x: 10,
            y: 60,
            width: 180,
            height: 12,
            id: IDC_DIR,
            class: DialogStringOrId::Id(ATOM_CLASS_EDIT),
            ..DialogItemTemplate::default()
        }],
    );
    editor.update_resource(RT_DIALOG, IDD_DIR, NSIS_DEFAULT_LANG, dir_dlg.to_bytes());

    let instfiles_dlg = mk_dialog(266, 130, Vec::new());
    editor.update_resource(
        RT_DIALOG,
        IDD_INSTFILES,
        NSIS_DEFAULT_LANG,
        instfiles_dlg.to_bytes(),
    );

    let verify_dlg = mk_dialog(160, 40, Vec::new());
    editor.update_resource(
        RT_DIALOG,
        IDD_VERIFY,
        NSIS_DEFAULT_LANG,
        verify_dlg.to_bytes(),
    );

    if with_initial_manifest {
        editor.update_resource(
            RT_MANIFEST,
            RT_MANIFEST_ID,
            NSIS_DEFAULT_LANG,
            b"<assembly>stub-default</assembly>".to_vec(),
        );
    }

    editor.save().expect("save synthetic dialog stub")
}

#[test]
fn prepare_inst_types_always_sets_custom_and_handles_section_group_and_hidden() {
    let stub = build_synthetic_pe_stub(false);

    // 1. Empty `inst_types` with default flags still sets `install_types[NSIS_MAX_INST_TYPES]` to CompCustom (< 0)
    let mut b_empty = InstallerIrBuilder::new("No InstTypes", "no_it.exe");
    b_empty.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });
    let ir_empty = b_empty.build_validated().unwrap();
    let (exe_empty, _) = compile_ir_to_bytes(
        &ir_empty,
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap();
    let ov_empty = parse_installer_overlay(&exe_empty).unwrap();
    let pl_empty =
        decompress_nsis_payload(ov_empty.payload(&exe_empty), CompressionMethod::Zlib, false)
            .unwrap();
    let parsed_empty = parse_header_blocks(&pl_empty.header, true, false);
    assert!(
        parsed_empty.header.install_types[NSIS_MAX_INST_TYPES] < 0,
        "install_types[NSIS_MAX_INST_TYPES] must default to CompCustom lang ref even with no InstType"
    );

    // 2. `no_custom_inst_type(true)` keeps `install_types[NSIS_MAX_INST_TYPES] == 0`
    let mut b_nocust = InstallerIrBuilder::new("No Custom", "no_cust.exe")
        .no_custom_inst_type(true);
    b_nocust.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });
    let ir_nocust = b_nocust.build_validated().unwrap();
    let (exe_nocust, _) = compile_ir_to_bytes(
        &ir_nocust,
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap();
    let ov_nocust = parse_installer_overlay(&exe_nocust).unwrap();
    let pl_nocust =
        decompress_nsis_payload(ov_nocust.payload(&exe_nocust), CompressionMethod::Zlib, false)
            .unwrap();
    let parsed_nocust = parse_header_blocks(&pl_nocust.header, true, false);
    assert_eq!(parsed_nocust.header.install_types[NSIS_MAX_INST_TYPES], 0);

    // 3. SectionGroup + SectionGroupEnd (without SF_SELECTED and inst_types_mask = 0) + hidden section
    //    (empty name, inst_types_mask = 0) + RO section + InstType 1 / InstType 2 sections
    let mut b = InstallerIrBuilder::new("InstTypes Parity", "insttypes.exe");
    b.install(|p| {
        p.inst_type("Minimal")
            .inst_type("Full")
            .section_group_start("Features", true)
            .section("Core", |s| {
                s.inst_types_mask(0b01).body(|cb| {
                    cb.nop();
                });
            })
            .section("Extras", |s| {
                s.inst_types_mask(0b10).body(|cb| {
                    cb.nop();
                });
            });
    });
    let mut ir = b.build();
    // Manually push a SectionGroupEnd with flags = SF_SECGRPEND (no SF_SELECTED) and mask = 0,
    // plus a hidden section with mask = 0 and a read-only section with mask = 0.
    ir.install.sections.push(SectionIr {
        id: None,
        name: String::new(),
        flags: SF_SECGRPEND,
        inst_types_mask: 0,
        extra_size_kb: 0,
        body: Vec::new(),
    });
    ir.install.sections.push(SectionIr {
        id: None,
        name: String::new(),
        flags: SF_SELECTED,
        inst_types_mask: 0,
        extra_size_kb: 0,
        body: vec![IrStmt::Instruction(IrInstruction::Nop)],
    });
    ir.install.sections.push(SectionIr {
        id: None,
        name: "Mandatory".into(),
        flags: SF_SELECTED | SF_RO,
        inst_types_mask: 0,
        extra_size_kb: 0,
        body: vec![IrStmt::Instruction(IrInstruction::Nop)],
    });
    ir.validate().expect("valid IR");

    let (exe, _) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap();
    let ov = parse_installer_overlay(&exe).unwrap();
    let pl = decompress_nsis_payload(ov.payload(&exe), CompressionMethod::Zlib, false).unwrap();
    let parsed = parse_header_blocks(&pl.header, true, false);

    // sections: [0]=GroupStart, [1]=Core (mask 0b01), [2]=Extras (mask 0b10), [3]=GroupEnd, [4]=Hidden, [5]=RO
    // Upstream `build.cpp:1280-1333` & `PrepareInstTypes`: SF_SECGRPEND stores `name = "\x1F"`,
    // `install_types = 0`, and has `SF_SELECTED` cleared when `install_types[0] != 0`.
    assert_eq!(parsed.sections[3].install_types, 0, "SF_SECGRPEND keeps install_types = 0");
    assert_eq!(parsed.sections[3].flags, SF_SECGRPEND, "SF_SECGRPEND clears SF_SELECTED under InstType");
    assert!(parsed.sections[3].name_ptr > 0, "SF_SECGRPEND emits non-empty \\x1F name");
    assert_eq!(
        parsed.strings.get_tokens(parsed.sections[3].name_ptr as u32).unwrap(),
        vec![NsisToken::Literal("\x1F".into())]
    );
    assert_eq!(parsed.sections[4].install_types, u32::MAX, "hidden section normalized to u32::MAX");
    assert_eq!(parsed.sections[5].install_types, u32::MAX, "SF_RO section normalized to u32::MAX");

    // SF_SECGRPEND lacking SF_SELECTED must NOT disable InstType 1 auto-selection!
    assert_ne!(parsed.sections[1].flags & SF_SELECTED, 0, "Core (InstType 1) stays selected");
    assert_eq!(
        parsed.sections[2].flags & SF_SELECTED,
        0,
        "Extras (InstType 2 only) must be deselected when InstType 1 is applied"
    );
    assert_ne!(parsed.sections[4].flags & SF_SELECTED, 0, "hidden section stays selected");
    assert_ne!(parsed.sections[5].flags & SF_SELECTED, 0, "RO section stays selected");
}

#[test]
fn warnings_for_solid_compress_off_and_unused_uninstaller_code() {
    let stub = build_synthetic_pe_stub(false);

    let mut b = InstallerIrBuilder::new("Warnings Test", "warn.exe")
        .compression(CompressionMethod::Zlib)
        .solid(true)
        .compress_mode(CompressMode::Off);
    let asset = b.add_asset_bytes(b"solid payload compressed despite SetCompress off".to_vec());
    b.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                cb.extract_file("data.bin", asset, OverwriteMode::On);
            });
        });
    });
    // Define uninstaller code without ever emitting `WriteUninstaller`
    b.uninstall(|u| {
        u.section("Uninstall", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });

    let ir = b.build_validated().unwrap();
    let (exe, report) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap();

    assert!(
        report.warnings.iter().any(|w| w.contains("'SetCompress off' encountered, and in whole compression mode. Effectively ignored.")),
        "expected SetCompress off + /SOLID warning, got: {:?}",
        report.warnings
    );
    assert!(
        report.warnings.iter().any(|w| w.contains("WriteUninstaller never used")),
        "expected DW_UNCODE_WITHOUT_UNEXE warning, got: {:?}",
        report.warnings
    );
    assert!(report.uninstall.is_none(), "no uninstaller should be generated without WriteUninstaller");

    // Verify solid payload still decompresses with Zlib
    let ov = parse_installer_overlay(&exe).unwrap();
    let pl = decompress_nsis_payload(ov.payload(&exe), CompressionMethod::Zlib, true)
        .expect("solid stream must still use Zlib when SetCompress off");
    assert_eq!(pl.entries[0].data, b"solid payload compressed despite SetCompress off");
}

#[test]
fn add_branding_image_pixels_vs_dlus_and_branding_text_trim() {
    let stub = build_synthetic_dialog_stub(ES_LEFT, false);

    // 1. AddBrandingImage Top: 65px vs 65 DLUs
    let compile_branding = |pos: BrandingPosition, size: u16, unit: LayoutUnit| -> DialogTemplate {
        let mut b = InstallerIrBuilder::new("Brand Unit", "brand.exe")
            .add_branding_image_with_unit(pos, size, Some(2), unit);
        b.install(|p| {
            p.page(PageBuilder::inst_files()).section("S", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
        });
        let ir = b.build_validated().unwrap();
        let (exe, report) = compile_ir_to_bytes(
            &ir,
            &CompileOptions::new()
                .with_stub_bytes(stub.clone())
                .write_output(false),
        )
        .unwrap();
        let re = ResourceEditor::from_pe_bytes(&exe[..report.overlay_offset]).unwrap();
        DialogTemplate::parse(re.get_resource(RT_DIALOG, IDD_INST, NSIS_DEFAULT_LANG).unwrap())
            .unwrap()
    };

    // At 8pt MS Shell Dlg: baseunit_y = 13 -> round(65 * 8 / 13) = 40 DLUs
    let dlg_px_top = compile_branding(BrandingPosition::Top, 65, LayoutUnit::Pixels);
    let ctl_px_top = dlg_px_top.get_item(IDC_BRANDIMAGE).unwrap();
    assert_eq!(ctl_px_top.height, 40, "65px top branding image must convert to 40 DLUs");
    assert_eq!(dlg_px_top.height(), 162 + 40 + 4);

    // DialogUnits passes 65 directly without pixel conversion
    let dlg_dlu_top = compile_branding(BrandingPosition::Top, 65, LayoutUnit::DialogUnits);
    let ctl_dlu_top = dlg_dlu_top.get_item(IDC_BRANDIMAGE).unwrap();
    assert_eq!(ctl_dlu_top.height, 65, "65u top branding image must remain 65 DLUs");
    assert_eq!(dlg_dlu_top.height(), 162 + 65 + 4);

    // At 8pt MS Shell Dlg: baseunit_x = 6 -> round(60 * 4 / 6) = 40 DLUs for Left
    let dlg_px_left = compile_branding(BrandingPosition::Left, 60, LayoutUnit::Pixels);
    let ctl_px_left = dlg_px_left.get_item(IDC_BRANDIMAGE).unwrap();
    assert_eq!(ctl_px_left.width, 40, "60px left branding image must convert via X baseunit to 40 DLUs");
    assert_eq!(dlg_px_left.width(), 280 + 40 + 4);

    // 2. BrandingText /TRIMRIGHT, /TRIMLEFT, /TRIMCENTER on IDC_VERSTR (initial x=59, width=108)
    let compile_trim = |trim: BrandingTrimMode| -> DialogItemTemplate {
        let mut b = InstallerIrBuilder::new("Brand Trim", "trim.exe")
            .branding_text_trimmed("Short", trim);
        b.install(|p| {
            p.page(PageBuilder::inst_files()).section("S", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
        });
        let ir = b.build_validated().unwrap();
        let (exe, report) = compile_ir_to_bytes(
            &ir,
            &CompileOptions::new()
                .with_stub_bytes(stub.clone())
                .write_output(false),
        )
        .unwrap();
        let re = ResourceEditor::from_pe_bytes(&exe[..report.overlay_offset]).unwrap();
        let dlg =
            DialogTemplate::parse(re.get_resource(RT_DIALOG, IDD_INST, NSIS_DEFAULT_LANG).unwrap())
                .unwrap();
        dlg.get_item(IDC_VERSTR).unwrap().clone()
    };

    let right_trimmed = compile_trim(BrandingTrimMode::Right);
    assert_eq!(right_trimmed.x, 59, "/TRIMRIGHT preserves left edge x");
    assert!(right_trimmed.width < 108 && right_trimmed.width > 0);

    let left_trimmed = compile_trim(BrandingTrimMode::Left);
    assert_eq!(
        left_trimmed.x + left_trimmed.width,
        59 + 108,
        "/TRIMLEFT preserves right edge (x + width)"
    );
    assert!(left_trimmed.x > 59);
    assert_eq!(left_trimmed.width, right_trimmed.width);

    let center_trimmed = compile_trim(BrandingTrimMode::Center);
    assert!(center_trimmed.x > 59 && center_trimmed.x < left_trimmed.x);
    assert_eq!(center_trimmed.width, right_trimmed.width);
    assert_eq!(center_trimmed.x, 59 + (108 / 2) - (center_trimmed.width / 2));
}

#[test]
fn idd_verify_retained_in_solid_crc_off_and_pruned_in_nonsolid_crc_off() {
    let stub = build_synthetic_dialog_stub(ES_LEFT, false);

    let compile_with_solid = |solid: bool| -> bool {
        let mut b = InstallerIrBuilder::new("Verify Dialog", "verify.exe")
            .compression(CompressionMethod::Zlib)
            .solid(solid)
            .crc_check(CrcCheckMode::Off);
        b.install(|p| {
            p.page(PageBuilder::inst_files()).section("S", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
        });
        let ir = b.build_validated().unwrap();
        let (exe, report) = compile_ir_to_bytes(
            &ir,
            &CompileOptions::new()
                .with_stub_bytes(stub.clone())
                .write_output(false),
        )
        .unwrap();
        let re = ResourceEditor::from_pe_bytes(&exe[..report.overlay_offset]).unwrap();
        re.get_resource(RT_DIALOG, IDD_VERIFY, NSIS_DEFAULT_LANG)
            .is_some()
    };

    assert!(
        compile_with_solid(true),
        "IDD_VERIFY must be retained in solid mode even when CRCCheck off"
    );
    assert!(
        !compile_with_solid(false),
        "IDD_VERIFY should be pruned in non-solid mode when CRCCheck off"
    );
}

#[test]
fn ansi_string_pool_uses_catalog_default_codepage_and_errors_on_unmappable_chars() {
    let stub = build_synthetic_pe_stub(false);

    // 1. ANSI CP1252 + unmappable Cyrillic in raw unprocessed string (`InstallDirRegKey`) -> AnsiEncodingFailed
    let mut b_bad_raw = InstallerIrBuilder::new("ANSI Error", "ansi_err.exe")
        .unicode(false)
        .install_dir_reg_key(RegRoot::Hklm, "Software\\Привет", "Dir");
    b_bad_raw.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });
    let err_raw = compile_ir_to_bytes(
        &b_bad_raw.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap_err();
    assert!(
        matches!(
            err_raw,
            CompileError::Format(FormatError::AnsiEncodingFailed { .. })
        ),
        "expected FormatError::AnsiEncodingFailed on unmappable raw ANSI chars, got: {err_raw:?}"
    );

    // 2. ANSI CP1252 + unmappable Japanese in `LicenseData` -> AnsiEncodingFailed
    let mut b_bad_lic = InstallerIrBuilder::new("ANSI Lic Error", "ansi_lic.exe")
        .unicode(false)
        .license_text("日本語ライセンス");
    b_bad_lic.install(|p| {
        p.page(PageBuilder::license())
            .page(PageBuilder::inst_files())
            .section("Main", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
    });
    let err_lic = compile_ir_to_bytes(
        &b_bad_lic.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap_err();
    assert!(
        matches!(
            err_lic,
            CompileError::Format(FormatError::AnsiEncodingFailed { .. })
        ),
        "expected FormatError::AnsiEncodingFailed on unmappable license ANSI chars, got: {err_lic:?}"
    );

    // 3. ANSI installer whose first language is Russian (CP1251) encodes Cyrillic cleanly via `catalog.default_codepage()`
    let russian = ProgrammaticLanguageSource::new(1049)
        .name("Russian")
        .codepage(1251)
        .string(NlfStringId::BtnNext, "Далее >");
    let mut cat = rsis::lang::LanguageCatalog::new();
    cat.add_source(&russian).unwrap();

    let mut b_ru = InstallerIrBuilder::new("Русский", "ru_ansi.exe")
        .unicode(false)
        .with_languages(cat)
        .install_dir_reg_key(RegRoot::Hklm, "Software\\Привет", "Путь");
    b_ru.install(|p| {
        p.section("Основной", |s| {
            s.body(|cb| {
                cb.detail_print("Установка завершена");
            });
        });
    });
    let (exe_ru, _) = compile_ir_to_bytes(
        &b_ru.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .expect("CP1251 ANSI installer must encode Cyrillic using catalog.default_codepage()");
    let ov_ru = parse_installer_overlay(&exe_ru).unwrap();
    let pl_ru =
        decompress_nsis_payload(ov_ru.payload(&exe_ru), CompressionMethod::Zlib, false).unwrap();
    let parsed_ru = parse_header_blocks(&pl_ru.header, false, false);
    assert_eq!(parsed_ru.lang_tables[0].lang_id, 1049);
    assert!(parsed_ru.header.install_reg_key_ptr > 0);
}

#[test]
fn codegen_extract_add_size_shellexec_allow_error_ui_and_call_relative() {
    let stub = build_synthetic_pe_stub(false);

    let mut b = InstallerIrBuilder::new("Codegen Parity", "cg.exe");
    let asset_counted = b.add_asset_bytes(vec![0xAA; 4096]); // 4 KiB
    let asset_plugin = b.add_asset_bytes(vec![0xBB; 8192]); // 8 KiB (add_size = false!)

    b.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                // Entry 0: ExtractFile with add_size = true (+4 KiB)
                cb.emit(IrInstruction::ExtractFile {
                    output_name: "counted.bin".into(),
                    asset: asset_counted,
                    overwrite: OverwriteMode::On,
                    allow_skip_files: true,
                    timestamp: None,
                    add_size: true,
                })
                // Entry 1: ExtractFile with add_size = false (+0 KiB)
                .emit(IrInstruction::ExtractFile {
                    output_name: "$PLUGINSDIR\\plugin.dll".into(),
                    asset: asset_plugin,
                    overwrite: OverwriteMode::On,
                    allow_skip_files: true,
                    timestamp: None,
                    add_size: false,
                })
                // Entry 2: ShellExec with allow_error_ui = false (SEE_MASK_FLAG_NO_UI set)
                .emit(IrInstruction::ShellExec {
                    verb: "open".into(),
                    file: "https://example.com".into(),
                    parameters: None,
                    show_cmd: ShowWindowCmd::ShowNormal,
                    wait: false,
                    see_mask_flags: 0,
                    allow_error_ui: false,
                })
                // Entry 3: ShellExec with allow_error_ui = true (SEE_MASK_FLAG_NO_UI omitted)
                .emit(IrInstruction::ShellExec {
                    verb: "open".into(),
                    file: "https://example.com".into(),
                    parameters: None,
                    show_cmd: ShowWindowCmd::ShowNormal,
                    wait: true,
                    see_mask_flags: 0,
                    allow_error_ui: true,
                })
                // Entry 4: Call :+2 (skips over 3-entry ExchVar at 5,6,7 -> lands on Entry 8 (+1 = 9)!)
                .emit(IrInstruction::Call {
                    target: CallTarget::Relative(2),
                })
                // Entries 5, 6, 7: ExchVar (6 & 7 marked continuation in skip_map)
                .exch_var(VarRef::r0())
                // Entry 8: Ret (target of Call :+2)
                .ret();
            });
        });
    });

    let ir = b.build_validated().unwrap();
    let (exe, _) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap();
    let ov = parse_installer_overlay(&exe).unwrap();
    let pl = decompress_nsis_payload(ov.payload(&exe), CompressionMethod::Zlib, false).unwrap();
    let parsed = parse_header_blocks(&pl.header, true, false);

    // 1. ExtractFile::add_size = false must NOT contribute to section.size_kb
    assert_eq!(parsed.sections[0].size_kb, 4, "only add_size=true file (4 KiB) should count");

    // 2. ShellExec allow_error_ui toggles SEE_MASK_FLAG_NO_UI (0x0400)
    const SEE_MASK_FLAG_DDEWAIT: i32 = 0x0100;
    const SEE_MASK_FLAG_NO_UI: i32 = 0x0400;
    const SEE_MASK_NOCLOSEPROCESS: i32 = 0x0040;
    assert_eq!(parsed.entries[2].which, Opcode::ShellExec);
    assert_ne!(parsed.entries[2].offsets[4] & SEE_MASK_FLAG_DDEWAIT, 0);
    assert_ne!(
        parsed.entries[2].offsets[4] & SEE_MASK_FLAG_NO_UI,
        0,
        "allow_error_ui=false must set SEE_MASK_FLAG_NO_UI"
    );
    assert_eq!(parsed.entries[3].which, Opcode::ShellExec);
    assert_ne!(parsed.entries[3].offsets[4] & SEE_MASK_FLAG_DDEWAIT, 0);
    assert_ne!(parsed.entries[3].offsets[4] & SEE_MASK_NOCLOSEPROCESS, 0);
    assert_eq!(
        parsed.entries[3].offsets[4] & SEE_MASK_FLAG_NO_UI,
        0,
        "allow_error_ui=true must omit SEE_MASK_FLAG_NO_UI"
    );

    // 3. CallTarget::Relative(2) skipped over ExchVar(5,6,7) -> entry 8 (1-based = 9), offsets[1] = 1
    assert_eq!(parsed.entries[4].which, Opcode::Call);
    assert_eq!(parsed.entries[4].offsets[0], 9);
    assert_eq!(parsed.entries[4].offsets[1], 1);

    // Out-of-bounds CallTarget::Relative returns InvalidRelativeJump
    let mut b_oob = InstallerIrBuilder::new("Bad Rel Call", "badcall.exe");
    b_oob.install(|p| {
        p.section("S", |s| {
            s.body(|cb| {
                cb.call_relative(50);
            });
        });
    });
    let err_oob = compile_ir_to_bytes(
        &b_oob.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap_err();
    assert!(matches!(err_oob, CompileError::InvalidRelativeJump { .. }));
}

#[test]
fn resource_patch_add_mode_replace_only_and_fail_if_exists() {
    let stub = build_synthetic_pe_stub(false);

    // 1. ReplaceOnly on missing resource fails with PeError::ResourceNotFound
    let mut b_missing = InstallerIrBuilder::new("Replace Missing", "rep_miss.exe")
        .resource_patch(ResourcePatch::Add {
            res_type: ResourcePatchId::Id(RT_RCDATA),
            res_name: ResourcePatchId::Name("DOES_NOT_EXIST".into()),
            lang_id: NSIS_DEFAULT_LANG,
            data: ResourcePatchData::Bytes(b"NEW".to_vec()),
            mode: AddResourceMode::ReplaceOnly,
        });
    b_missing.install(|p| {
        p.section("S", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });
    let err_miss = compile_ir_to_bytes(
        &b_missing.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap_err();
    assert!(
        matches!(err_miss, CompileError::Pe(PeError::ResourceNotFound { .. })),
        "ReplaceOnly on missing resource must return PeError::ResourceNotFound, got: {err_miss:?}"
    );

    // 2. ReplaceOnly on existing resource `(RT_RCDATA, 1, 1033)` succeeds and replaces bytes
    let mut b_ok = InstallerIrBuilder::new("Replace Existing", "rep_ok.exe").resource_patch(
        ResourcePatch::Add {
            res_type: ResourcePatchId::Id(RT_RCDATA),
            res_name: ResourcePatchId::Id(1),
            lang_id: NSIS_DEFAULT_LANG,
            data: ResourcePatchData::Bytes(b"REPLACED_PAYLOAD".to_vec()),
            mode: AddResourceMode::ReplaceOnly,
        },
    );
    b_ok.install(|p| {
        p.section("S", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });
    let (exe_ok, rep_ok) = compile_ir_to_bytes(
        &b_ok.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap();
    let re = ResourceEditor::from_pe_bytes(&exe_ok[..rep_ok.overlay_offset]).unwrap();
    assert_eq!(
        re.get_resource(RT_RCDATA, 1, NSIS_DEFAULT_LANG),
        Some(b"REPLACED_PAYLOAD".as_slice())
    );

    // 3. FailIfExists on existing resource `(RT_RCDATA, 1, 1033)` fails with InvalidConfig
    let mut b_dup = InstallerIrBuilder::new("Fail Dup", "dup.exe").resource_patch(
        ResourcePatch::Add {
            res_type: ResourcePatchId::Id(RT_RCDATA),
            res_name: ResourcePatchId::Id(1),
            lang_id: NSIS_DEFAULT_LANG,
            data: ResourcePatchData::Bytes(b"CONFLICT".to_vec()),
            mode: AddResourceMode::FailIfExists,
        },
    );
    b_dup.install(|p| {
        p.section("S", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });
    let err_dup = compile_ir_to_bytes(
        &b_dup.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap_err();
    assert!(matches!(err_dup, CompileError::InvalidConfig(_)));
}

#[test]
fn page_ctl_colors_and_nb_langtables_resolved_name_da_and_preserved_localization() {
    let stub = build_synthetic_pe_stub(false);

    // Add French via JsonLanguageSource (zero .nlf!) with localized Caption & BtnNext
    let french_json = r#"{
        "lang_id": 1036,
        "name": "French",
        "codepage": 1252,
        "strings": {
            "^SetupCaption": "Installation de $(^Name)",
            "^NextBtn": "&Suivant >"
        }
    }"#;
    let fr_src = JsonLanguageSource::from_json(french_json);

    let prog_cc = CtlColorsIr::solid(
        colorref_from_nsis_rgb(0xFF0000),
        colorref_from_nsis_rgb(0x000000),
    );
    let page_cc = CtlColorsIr::transparent(colorref_from_nsis_rgb(0x00AAFF));

    // Name WITHOUT '&' -> `^NameDA` defaults to `"$(^Name)"` and MUST resolve in `NB_LANGTABLES`
    // to a non-negative `NB_STRINGS` offset pointing directly to `"PlainApp"`!
    let mut b = InstallerIrBuilder::new("PlainApp", "plain.exe");
    b.add_language_source(&fr_src).unwrap();
    // Explicitly put default English Caption in config; `prepare_language_catalog` MUST NOT clobber French!
    let mut ir = b.build();
    ir.config.caption = Some("$(^Name) Setup".to_string());
    let mut pb = InstallerIrBuilder::from_ir(ir);
    pb.install(|p| {
        let idx = p.add_ctl_colors(prog_cc);
        p.page(
            PageBuilder::directory()
                .ctl_colors(page_cc)
                .ctl_colors(prog_cc), // duplicate of prog_cc -> deduplicated!
        )
        .page(PageBuilder::inst_files())
        .section("Main", |s| {
            s.body(|cb| {
                cb.set_ctl_colors("$HWNDPARENT", idx);
            });
        });
    });

    let ir = pb.build_validated().unwrap();
    let (exe, report) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap();
    let ov = parse_installer_overlay(&exe).unwrap();
    let pl = decompress_nsis_payload(ov.payload(&exe), CompressionMethod::Zlib, false).unwrap();
    let parsed = parse_header_blocks(&pl.header, true, false);

    // 1. PageIr::ctl_colors wired into NB_CTLCOLORS (deduplicated; index 0 preserved for SetCtlColors)
    assert_eq!(report.install.ctl_colors_count, 2);
    assert_eq!(parsed.ctl_colors.len(), 2);
    assert_eq!(parsed.ctl_colors[0], prog_cc.to_format());
    assert_eq!(parsed.ctl_colors[1], page_cc.to_format());
    let set_cc = parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::SetCtlColors)
        .unwrap();
    assert_eq!(set_cc.offsets[1], 0, "program.ctl_colors[0] offset must remain 0");

    // 2. NB_LANGTABLES has NO negative alias refs AND `^NameDA` resolves to `"PlainApp"`
    for lt in &parsed.lang_tables {
        for (slot, &off) in lt.strings.iter().enumerate() {
            assert!(
                off >= 0,
                "NB_LANGTABLES lang {} slot {} must not contain unresolved negative alias ref {}",
                lt.lang_id,
                slot,
                off
            );
        }
    }
    // Find French (1036) table and verify localized Caption was NOT clobbered by default English!
    let fr_table = parsed
        .lang_tables
        .iter()
        .find(|t| t.lang_id == 1036)
        .expect("French lang table");
    // Static slot 1 = LANG_CAPTION (-2), slot 2 = LANG_NAME (-3)
    let fr_cap_off = fr_table.strings[1] as u32;
    let fr_cap_tokens = parsed.strings.get_tokens(fr_cap_off).unwrap();
    assert!(
        fr_cap_tokens
            .iter()
            .any(|t| matches!(t, NsisToken::Literal(s) if s.contains("Installation de "))),
        "French ^SetupCaption must be preserved, got: {fr_cap_tokens:?}"
    );
    let fr_name_off = fr_table.strings[2] as u32;
    assert_eq!(
        parsed.strings.get_tokens(fr_name_off).unwrap(),
        vec![NsisToken::Literal("PlainApp".into())]
    );

    // Verify `^NameDA` slot (referenced by default DirText `"Setup will install $(^NameDA)..."`)
    // resolves directly to the same `"PlainApp"` string offset as `^Name`!
    let en_table = parsed
        .lang_tables
        .iter()
        .find(|t| t.lang_id == 1033)
        .expect("English lang table");
    let en_name_off = en_table.strings[2];
    assert!(
        en_table.strings[36..].contains(&en_name_off),
        "resolved ^NameDA slot in NB_LANGTABLES must dereference $(^Name) to PlainApp offset ({en_name_off})"
    );

    // 3. Name WITH '&' ("Rock & Roll") -> ^NameDA resolves to "Rock && Roll"
    let mut b_amp = InstallerIrBuilder::new("Rock & Roll", "rock.exe");
    b_amp.install(|p| {
        p.page(PageBuilder::directory())
            .page(PageBuilder::inst_files())
            .section("S", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
    });
    let (exe_amp, _) = compile_ir_to_bytes(
        &b_amp.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap();
    let ov_amp = parse_installer_overlay(&exe_amp).unwrap();
    let pl_amp =
        decompress_nsis_payload(ov_amp.payload(&exe_amp), CompressionMethod::Zlib, false).unwrap();
    let parsed_amp = parse_header_blocks(&pl_amp.header, true, false);
    let amp_en = &parsed_amp.lang_tables[0];
    let has_doubled = amp_en.strings.iter().any(|&off| {
        off > 0
            && parsed_amp
                .strings
                .get_tokens(off as u32)
                .is_ok_and(|toks| toks == vec![NsisToken::Literal("Rock && Roll".into())])
    });
    assert!(
        has_doubled,
        "NB_LANGTABLES must contain resolved ^NameDA 'Rock && Roll'"
    );
}

#[test]
fn manifest_ansi_long_path_rejected_disabled_manifest_stripped_and_rtl_dir_xor() {
    // 1. ANSI + ManifestLongPathAware::True must be rejected
    let stub = build_synthetic_dialog_stub(ES_RIGHT, true);
    let mut b_lpa = InstallerIrBuilder::new("ANSI LPA", "lpa.exe")
        .unicode(false)
        .manifest(ManifestSpec {
            long_path_aware: LongPathAware::True,
            ..ManifestSpec::default()
        });
    b_lpa.install(|p| {
        p.section("S", |s| {
            s.body(|cb| {
                cb.nop();
            });
        });
    });
    let err_lpa = compile_ir_to_bytes(
        &b_lpa.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap_err();
    assert!(
        matches!(err_lpa, CompileError::InvalidConfig(_)),
        "ANSI + LongPathAware::True must fail with InvalidConfig, got: {err_lpa:?}"
    );

    // 2. Disabled manifest strips pre-existing stub `RT_MANIFEST`, AND RTL `IDC_DIR` XOR preserves initial `ES_RIGHT`
    let arabic = ProgrammaticLanguageSource::new(1025)
        .name("Arabic")
        .codepage(1200)
        .rtl(true);
    let mut b_strip = InstallerIrBuilder::new("Manifest Strip & RTL", "strip.exe")
        .manifest(ManifestSpec {
            xp_style: false,
            execution_level: ExecutionLevel::None,
            supported_os: SupportedOsSpec::None,
            ..ManifestSpec::default()
        });
    b_strip.add_language_source(&arabic).unwrap();
    b_strip.install(|p| {
        p.page(PageBuilder::directory())
            .page(PageBuilder::inst_files())
            .section("S", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
    });
    let (exe_strip, rep_strip) = compile_ir_to_bytes(
        &b_strip.build_validated().unwrap(),
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap();
    let re = ResourceEditor::from_pe_bytes(&exe_strip[..rep_strip.overlay_offset]).unwrap();
    assert!(
        re.get_resource(RT_MANIFEST, RT_MANIFEST_ID, NSIS_DEFAULT_LANG)
            .is_none(),
        "disabled manifest must remove pre-existing stub RT_MANIFEST"
    );

    // RTL cloned IDD_DIR at IDD_DIR + 100: original IDC_DIR had ES_RIGHT; ConvertToRTL XORed it off,
    // and exact lang.cpp:779 XOR restores ES_RIGHT while clearing WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR!
    let rtl_dir = DialogTemplate::parse(
        re.get_resource(RT_DIALOG, IDD_DIR + 100, NSIS_DEFAULT_LANG)
            .expect("RTL IDD_DIR cloned"),
    )
    .unwrap();
    let dir_edit = rtl_dir.get_item(IDC_DIR).expect("IDC_DIR present");
    assert_ne!(
        dir_edit.style & ES_RIGHT,
        0,
        "exact XOR on ES_RIGHT IDC_DIR must restore ES_RIGHT"
    );
    assert_eq!(dir_edit.ex_style & (WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR), 0);
}

#[test]
fn process_pages_default_synthesis_from_catalog_and_global_lfs_and_uninst_subcaptions() {
    let stub = build_synthetic_pe_stub(false);

    // 1. Default page synthesis via `catalog.has_inner_override(...)` + global LicenseForceSelection
    let mut b = InstallerIrBuilder::new("Default Pages", "defpages.exe")
        .license_force_selection(LicenseForceSelection::Checkbox {
            accept_text: Some("I Agree".into()),
        });
    b.set_inner_string(NlfStringId::LicenseText, "Read license")
        .set_inner_string(NlfStringId::LicenseData, "Terms body")
        .set_inner_string(NlfStringId::CompText, "Pick components")
        .set_inner_string(NlfStringId::DirText, "Pick dir");
    b.install(|p| {
        // Note: `p.pages` left EMPTY so ProcessPages synthesizes default pages!
        p.section("S", |s| {
            s.body(|cb| {
                cb.write_uninstaller("uninst.exe");
            });
        });
    });
    // Also test uninstall `SelCom` & `Dir` pages use `SubCaptionOptions` / `SubCaptionDir` (`build.cpp:2022-2025`)
    b.uninstall(|u| {
        u.page(PageBuilder::components())
            .page(PageBuilder::directory())
            .page(PageBuilder::inst_files())
            .section("Uninstall", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
    });
    // Override SubCaptionOptions (index 1) and SubCaptionDir (index 2)
    let mut ir = b.build();
    ir.config.subcaptions[1] = Some(": Custom Options SubCap".into());
    ir.config.subcaptions[2] = Some(": Custom Dir SubCap".into());
    ir.validate().unwrap();

    let (exe, _) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap();
    let ov = parse_installer_overlay(&exe).unwrap();
    let pl = decompress_nsis_payload(ov.payload(&exe), CompressionMethod::Zlib, false).unwrap();
    let parsed = parse_header_blocks(&pl.header, true, false);

    // Synthesized: License (IDD_LICENSE_FSCB via global LFS!), Components, Directory, InstFiles, Completed
    assert_eq!(parsed.pages.len(), 5);
    assert_eq!(parsed.pages[0].wndproc(), Some(PageWndProc::License));
    assert_eq!(parsed.pages[0].dlg_id, IDD_LICENSE_FSCB as i32);
    assert_ne!(parsed.pages[0].flags & PF_LICENSE_FORCE_SELECTION, 0);
    assert_eq!(parsed.pages[1].wndproc(), Some(PageWndProc::SelCom));
    assert_eq!(parsed.pages[1].dlg_id, IDD_SELCOM as i32);
    assert_eq!(parsed.pages[2].wndproc(), Some(PageWndProc::Dir));
    assert_eq!(parsed.pages[2].dlg_id, IDD_DIR as i32);
    assert_eq!(parsed.pages[3].wndproc(), Some(PageWndProc::InstFiles));
    assert_eq!(parsed.pages[4].wndproc(), Some(PageWndProc::Completed));

    // Reconstruct uninstaller and verify its SelCom & Dir captions used SubCaptionOptions & SubCaptionDir!
    let wu = parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::WriteUninstaller)
        .unwrap();
    let unicon_pos = pl
        .entries
        .iter()
        .position(|e| e.offset == wu.offsets[1] as u32)
        .unwrap();
    let mut u_exe = exe[..ov.overlay_offset].to_vec();
    IconEditor::apply_uninstaller_icon_patch(&mut u_exe, &pl.entries[unicon_pos].data).unwrap();
    u_exe.extend_from_slice(&pl.entries[unicon_pos + 1].data);
    let u_ov = parse_installer_overlay(&u_exe).unwrap();
    let u_pl =
        decompress_nsis_payload(u_ov.payload(&u_exe), CompressionMethod::Zlib, false).unwrap();
    let u_parsed = parse_header_blocks(&u_pl.header, true, false);
    assert_eq!(u_parsed.pages[0].wndproc(), Some(PageWndProc::SelCom));
    assert_eq!(u_parsed.pages[1].wndproc(), Some(PageWndProc::Dir));

    let resolve_page_caption = |cap_ref: i32| -> Vec<NsisToken> {
        let slot = (-cap_ref - 1) as usize;
        let off = u_parsed.lang_tables[0].strings[slot] as u32;
        u_parsed.strings.get_tokens(off).unwrap()
    };
    assert_eq!(
        resolve_page_caption(u_parsed.pages[0].caption),
        vec![NsisToken::Literal(": Custom Options SubCap".into())],
        "uninstall Components page must use SubCaptionOptions (build.cpp:2023)"
    );
    assert_eq!(
        resolve_page_caption(u_parsed.pages[1].caption),
        vec![NsisToken::Literal(": Custom Dir SubCap".into())],
        "uninstall Directory page must use SubCaptionDir (build.cpp:2025)"
    );

    // Silence unused import warning if PageKind isn't otherwise named directly
    let _ = PageKind::License;
}

/// Build a customizable synthetic PE32 / PE32+ stub without `.ndata` to test PE hardening
/// (`DllCharacteristics` baseline, SafeSEH preservation, base relocations, `TimeDateStamp`).
fn build_synthetic_pe_stub_custom(
    is_64bit: bool,
    initial_dc: u16,
    with_base_relocs: bool,
    with_safe_seh: bool,
) -> Vec<u8> {
    const FILE_ALIGN: u32 = 0x200;
    const SEC_ALIGN: u32 = 0x1000;
    const HEADERS_RAW_SIZE: u32 = 0x200;
    const TEXT_RVA: u32 = 0x1000;
    const TEXT_RAW_PTR: u32 = 0x200;
    const TEXT_RAW_SIZE: u32 = 0x200;
    const RSRC_RVA: u32 = 0x2000;
    const RSRC_RAW_PTR: u32 = 0x400;

    let mut root = ResourceDirectory::new();
    let mut name_dir = ResourceDirectory::new();
    let mut lang_dir = ResourceDirectory::new();
    lang_dir.insert_entry(ResourceDirectoryEntry {
        id: ResourceId::Id(NSIS_DEFAULT_LANG),
        node: ResourceNode::Data(ResourceDataEntry::new(b"RSIS_HARDENING_STUB".to_vec())),
    });
    name_dir.insert_entry(ResourceDirectoryEntry {
        id: ResourceId::Id(1),
        node: ResourceNode::Directory(lang_dir),
    });
    root.insert_entry(ResourceDirectoryEntry {
        id: ResourceId::Id(RT_RCDATA),
        node: ResourceNode::Directory(name_dir),
    });

    let rsrc_bytes = serialize_rsrc_section(&root, RSRC_RVA);
    let rsrc_vs = rsrc_bytes.len() as u32;
    let rsrc_raw_size = rsrc_vs.div_ceil(FILE_ALIGN) * FILE_ALIGN;
    let rsrc_va_size = rsrc_vs.div_ceil(SEC_ALIGN) * SEC_ALIGN;
    let size_of_image = RSRC_RVA + rsrc_va_size;

    let mut pe = vec![0u8; (RSRC_RAW_PTR + rsrc_raw_size) as usize];

    pe[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
    let pe_off: u32 = 0x80;
    pe[60..64].copy_from_slice(&pe_off.to_le_bytes());

    let mut pos = pe_off as usize;
    let put_u16 = |buf: &mut [u8], p: &mut usize, v: u16| {
        buf[*p..*p + 2].copy_from_slice(&v.to_le_bytes());
        *p += 2;
    };
    let put_u32 = |buf: &mut [u8], p: &mut usize, v: u32| {
        buf[*p..*p + 4].copy_from_slice(&v.to_le_bytes());
        *p += 4;
    };
    let put_u64 = |buf: &mut [u8], p: &mut usize, v: u64| {
        buf[*p..*p + 8].copy_from_slice(&v.to_le_bytes());
        *p += 8;
    };

    put_u32(&mut pe, &mut pos, IMAGE_NT_SIGNATURE);
    let opt_hdr_size: u16 = if is_64bit { 240 } else { 224 };
    put_u16(
        &mut pe,
        &mut pos,
        if is_64bit {
            IMAGE_FILE_MACHINE_AMD64
        } else {
            IMAGE_FILE_MACHINE_I386
        },
    );
    put_u16(&mut pe, &mut pos, 2);
    put_u32(&mut pe, &mut pos, 0x1122_3344); // Initial TimeDateStamp
    put_u32(&mut pe, &mut pos, 0);
    put_u32(&mut pe, &mut pos, 0);
    put_u16(&mut pe, &mut pos, opt_hdr_size);
    put_u16(&mut pe, &mut pos, if is_64bit { 0x0022 } else { 0x0102 });

    let opt_start = pos;
    put_u16(
        &mut pe,
        &mut pos,
        if is_64bit {
            IMAGE_NT_OPTIONAL_HDR64_MAGIC
        } else {
            IMAGE_NT_OPTIONAL_HDR32_MAGIC
        },
    );
    pe[pos] = 14;
    pe[pos + 1] = 0;
    pos += 2;
    put_u32(&mut pe, &mut pos, TEXT_RAW_SIZE);
    put_u32(&mut pe, &mut pos, rsrc_raw_size);
    put_u32(&mut pe, &mut pos, 0);
    put_u32(&mut pe, &mut pos, TEXT_RVA);
    put_u32(&mut pe, &mut pos, TEXT_RVA);
    if is_64bit {
        put_u64(&mut pe, &mut pos, 0x0000_0001_4000_0000);
    } else {
        put_u32(&mut pe, &mut pos, RSRC_RVA);
        put_u32(&mut pe, &mut pos, 0x0040_0000);
    }
    put_u32(&mut pe, &mut pos, SEC_ALIGN);
    put_u32(&mut pe, &mut pos, FILE_ALIGN);
    put_u16(&mut pe, &mut pos, 6);
    put_u16(&mut pe, &mut pos, 0);
    put_u16(&mut pe, &mut pos, 0);
    put_u16(&mut pe, &mut pos, 0);
    put_u16(&mut pe, &mut pos, 5); // SubsystemVersion 5.01 / 5.02 preserved when unset
    put_u16(&mut pe, &mut pos, if is_64bit { 2 } else { 1 });
    put_u32(&mut pe, &mut pos, 0);
    put_u32(&mut pe, &mut pos, size_of_image);
    put_u32(&mut pe, &mut pos, HEADERS_RAW_SIZE);
    let checksum_pos = pos;
    put_u32(&mut pe, &mut pos, 0);
    put_u16(&mut pe, &mut pos, 2);
    put_u16(&mut pe, &mut pos, initial_dc);
    if is_64bit {
        put_u64(&mut pe, &mut pos, 0x10_0000);
        put_u64(&mut pe, &mut pos, 0x1000);
        put_u64(&mut pe, &mut pos, 0x10_0000);
        put_u64(&mut pe, &mut pos, 0x1000);
    } else {
        put_u32(&mut pe, &mut pos, 0x10_0000);
        put_u32(&mut pe, &mut pos, 0x1000);
        put_u32(&mut pe, &mut pos, 0x10_0000);
        put_u32(&mut pe, &mut pos, 0x1000);
    }
    put_u32(&mut pe, &mut pos, 0);
    put_u32(&mut pe, &mut pos, 16);

    for dd_idx in 0..16 {
        match dd_idx {
            2 => {
                put_u32(&mut pe, &mut pos, RSRC_RVA);
                put_u32(&mut pe, &mut pos, rsrc_vs);
            }
            5 if with_base_relocs => {
                put_u32(&mut pe, &mut pos, TEXT_RVA + 8);
                put_u32(&mut pe, &mut pos, 8);
            }
            10 if !is_64bit && with_safe_seh => {
                put_u32(&mut pe, &mut pos, TEXT_RVA + 16);
                put_u32(&mut pe, &mut pos, 72);
            }
            _ => {
                put_u32(&mut pe, &mut pos, 0);
                put_u32(&mut pe, &mut pos, 0);
            }
        }
    }
    assert_eq!(pos - opt_start, opt_hdr_size as usize);

    // .text
    pe[pos..pos + 5].copy_from_slice(b".text");
    pos += 8;
    put_u32(&mut pe, &mut pos, 0x100);
    put_u32(&mut pe, &mut pos, TEXT_RVA);
    put_u32(&mut pe, &mut pos, TEXT_RAW_SIZE);
    put_u32(&mut pe, &mut pos, TEXT_RAW_PTR);
    pos += 12;
    put_u32(
        &mut pe,
        &mut pos,
        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    );

    // .rsrc
    pe[pos..pos + 5].copy_from_slice(b".rsrc");
    pos += 8;
    put_u32(&mut pe, &mut pos, rsrc_vs);
    put_u32(&mut pe, &mut pos, RSRC_RVA);
    put_u32(&mut pe, &mut pos, rsrc_raw_size);
    put_u32(&mut pe, &mut pos, RSRC_RAW_PTR);
    pos += 12;
    put_u32(
        &mut pe,
        &mut pos,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );

    pe[TEXT_RAW_PTR as usize] = 0xC3;
    if with_base_relocs {
        let reloc_off = (TEXT_RAW_PTR + 8) as usize;
        pe[reloc_off..reloc_off + 4].copy_from_slice(&TEXT_RVA.to_le_bytes());
        pe[reloc_off + 4..reloc_off + 8].copy_from_slice(&8u32.to_le_bytes());
    }
    if !is_64bit && with_safe_seh {
        let lc_off = (TEXT_RAW_PTR + 16) as usize;
        pe[lc_off..lc_off + 4].copy_from_slice(&72u32.to_le_bytes()); // Size
        pe[lc_off + 0x40..lc_off + 0x44].copy_from_slice(&0x0040_1000u32.to_le_bytes()); // SEHandlerTable
        pe[lc_off + 0x44..lc_off + 0x48].copy_from_slice(&2u32.to_le_bytes()); // SEHandlerCount
    }
    pe[RSRC_RAW_PTR as usize..RSRC_RAW_PTR as usize + rsrc_bytes.len()]
        .copy_from_slice(&rsrc_bytes);

    let csum = calculate_pe_checksum_auto(&pe).expect("synthetic PE checksum");
    pe[checksum_pos..checksum_pos + 4].copy_from_slice(&csum.to_le_bytes());
    PeFile::parse(&pe).expect("custom synthetic PE must parse");
    pe
}

#[test]
fn uninstaller_only_assets_excluded_from_installer_datablock_and_udata_not_recompressed() {
    let stub = build_synthetic_pe_stub(false);

    let inst_payload = b"INSTALLER_ONLY_FILE_DATA_1234567890".repeat(16);
    let uninst_only_payload = b"UNINSTALLER_ONLY_PLUGIN_OR_HELPER_PAYLOAD_XYZ".repeat(40);
    let uninst_reserved_payload = b"UNINSTALLER_RESERVED_ONLY_BLOB_NEVER_IN_INSTALLER".repeat(20);
    let inst_reserved_payload = b"INSTALLER_RESERVED_PLUGIN_BLOB_FIRST".to_vec();

    let mut b = InstallerIrBuilder::new("Uninst Filter", "filter.exe")
        .compression(CompressionMethod::Zlib)
        .solid(false)
        .compress_mode(CompressMode::Force);

    let a_inst = b.add_asset_bytes(inst_payload.clone());
    let a_uninst_only = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(uninst_only_payload.clone())
            .with_for_uninstaller(true),
    );
    let _a_uninst_reserved = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(uninst_reserved_payload.clone())
            .with_reserve(true)
            .with_for_uninstaller(true),
    );
    let _a_inst_reserved = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(inst_reserved_payload.clone())
            .with_reserve(true)
            .with_for_uninstaller(false),
    );

    b.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                cb.set_out_path("$INSTDIR")
                    .extract_file("app.bin", a_inst, OverwriteMode::On)
                    .write_uninstaller("uninst.exe");
            });
        });
    });
    b.uninstall(|u| {
        u.section("Uninstall", |s| {
            s.body(|cb| {
                cb.set_out_path("$TEMP")
                    .extract_file("helper.dll", a_uninst_only, OverwriteMode::On);
            });
        });
    });

    let ir = b.build_validated().unwrap();
    let (exe, report) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap();

    let ov = parse_installer_overlay(&exe).unwrap();
    let raw_payload = ov.payload(&exe);
    let pl = decompress_nsis_payload(raw_payload, CompressionMethod::Zlib, false).unwrap();

    // Installer datablock entries:
    // [0] inst_reserved_payload (`reserve && !for_uninstaller`)
    // [1] inst_payload (referenced by ir.install)
    // [2] unicon_data (4-byte zero terminator)
    // [3] udata (embedded uninstaller overlay)
    // Neither `uninst_only_payload` nor `uninst_reserved_payload` may appear as dead entries!
    assert_eq!(pl.entries.len(), 4);
    assert_eq!(report.datablock_unique_chunks, 4);
    assert_eq!(pl.entries[0].data, inst_reserved_payload);
    assert_eq!(pl.entries[1].data, inst_payload);
    assert!(!pl.entries.iter().any(|e| e.data == uninst_only_payload));
    assert!(!pl.entries.iter().any(|e| e.data == uninst_reserved_payload));

    // Verify `udata` (entry [3]) was stored UNCOMPRESSED (`ChunkHeader::compressed == false`)
    // in non-solid mode even though global `compress_mode == CompressMode::Force`!
    let header_chunk_hdr = parse_chunk_header(raw_payload).unwrap();
    let db_start = header_chunk_hdr.total_len();
    let udata_off = pl.entries[3].offset as usize;
    let udata_chunk_hdr = parse_chunk_header(&raw_payload[db_start + udata_off..]).unwrap();
    assert!(
        !udata_chunk_hdr.compressed,
        "already-compressed non-solid udata must be stored with ChunkCompressPolicy::Off"
    );

    // Reconstruct standalone uninstaller and verify it contains BOTH `uninst_reserved_payload`
    // (at offset 0) and `uninst_only_payload`!
    let mut u_exe = exe[..ov.overlay_offset].to_vec();
    IconEditor::apply_uninstaller_icon_patch(&mut u_exe, &pl.entries[2].data).unwrap();
    u_exe.extend_from_slice(&pl.entries[3].data);
    let u_ov = parse_installer_overlay(&u_exe).unwrap();
    let u_pl =
        decompress_nsis_payload(u_ov.payload(&u_exe), CompressionMethod::Zlib, false).unwrap();
    assert_eq!(u_pl.entries.len(), 2);
    assert_eq!(u_pl.entries[0].offset, 0);
    assert_eq!(u_pl.entries[0].data, uninst_reserved_payload);
    assert_eq!(u_pl.entries[1].data, uninst_only_payload);
}

#[test]
fn per_asset_compress_mode_level_optimize_legacy_no_compress_and_cross_policy_dedup() {
    let stub = build_synthetic_pe_stub(false);

    let compressible = b"RSIS_COMPRESSIBLE_PATTERN_ABCDEFGHIJKLMNOPQRSTUVWXYZ_".repeat(120);
    // High-entropy incompressible 256-byte blob (xorshift64)
    let mut incompressible = Vec::with_capacity(256);
    let mut x = 0xCAFE_BABE_DEAD_BEEFu64;
    for _ in 0..256 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        incompressible.push((x >> 56) as u8);
    }

    // Global config has `compress_mode = Off`, `compress_level = 9`, `datablock_optimize = true`,
    // `compression = Zlib`. Per-asset overrides MUST be honored without clobbering globals!
    let mut b = InstallerIrBuilder::new("Per-Asset Overrides", "per_asset.exe")
        .compression(CompressionMethod::Zlib)
        .solid(false)
        .compress_mode(CompressMode::Off)
        .compress_level(9)
        .datablock_optimize(true);

    // 0: Inherits global `Off` -> stored uncompressed
    let a_inherit_off = b.add_asset(rsis::ir::DatablockAsset::from_bytes(compressible.clone()));
    // 1: Explicit `Auto` + level 9 -> compressed with Zlib (despite global `Off`!)
    let a_auto_l9 = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(compressible.clone())
            .with_compress_mode(CompressMode::Auto)
            .with_compress_level(9),
    );
    // 2: Explicit `Force` + level 9 (same bytes) -> cross-policy dedup against `a_auto_l9`!
    let a_force_l9 = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(compressible.clone())
            .with_compress_mode(CompressMode::Force)
            .with_compress_level(9),
    );
    // 3: Explicit `Auto` + level 0 (store-only deflate) + `datablock_optimize = false` -> distinct chunk!
    let a_force_l1_nodedup = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(compressible.clone())
            .with_compress_mode(CompressMode::Force)
            .with_compress_level(1)
            .with_datablock_optimize(false),
    );
    // 4: Same `Auto` + level 9 bytes with `datablock_optimize = false` -> NOT deduplicated!
    let a_auto_l9_nodedup = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(compressible.clone())
            .with_compress_mode(CompressMode::Auto)
            .with_compress_level(9)
            .with_datablock_optimize(false),
    );
    // 5: Legacy `no_compress: true` with `compress_mode: None` (incompressible bytes)
    let mut legacy_no_comp = rsis::ir::DatablockAsset::from_bytes(incompressible.clone());
    legacy_no_comp.no_compress = true;
    legacy_no_comp.compress_mode = None;
    let a_legacy_off = b.add_asset(legacy_no_comp);
    // 6: Same incompressible bytes with `Auto` -> falls back to raw -> cross-policy dedup against #5!
    let a_incomp_auto = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(incompressible.clone())
            .with_compress_mode(CompressMode::Auto),
    );
    // 7: Same incompressible bytes with `Force` -> stored compressed (bit 31 set), distinct from #5!
    let a_incomp_force = b.add_asset(
        rsis::ir::DatablockAsset::from_bytes(incompressible.clone())
            .with_compress_mode(CompressMode::Force),
    );

    b.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                cb.set_out_path("$INSTDIR")
                    .extract_file("f0.bin", a_inherit_off, OverwriteMode::On)
                    .extract_file("f1.bin", a_auto_l9, OverwriteMode::On)
                    .extract_file("f2.bin", a_force_l9, OverwriteMode::On)
                    .extract_file("f3.bin", a_force_l1_nodedup, OverwriteMode::On)
                    .extract_file("f4.bin", a_auto_l9_nodedup, OverwriteMode::On)
                    .extract_file("f5.bin", a_legacy_off, OverwriteMode::On)
                    .extract_file("f6.bin", a_incomp_auto, OverwriteMode::On)
                    .extract_file("f7.bin", a_incomp_force, OverwriteMode::On);
            });
        });
    });

    let ir = b.build_validated().unwrap();
    let (exe, report) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .write_output(false),
    )
    .unwrap();

    let ov = parse_installer_overlay(&exe).unwrap();
    let raw_payload = ov.payload(&exe);
    let header_hdr = parse_chunk_header(raw_payload).unwrap();
    assert!(
        !header_hdr.compressed,
        "global compress_mode=Off must keep header chunk uncompressed"
    );
    let db_start = header_hdr.total_len();

    let pl = decompress_nsis_payload(raw_payload, CompressionMethod::Zlib, false).unwrap();
    let parsed = parse_header_blocks(&pl.header, true, false);
    let offs: Vec<u32> = parsed
        .entries
        .iter()
        .filter(|e| e.which == Opcode::ExtractFile)
        .map(|e| e.offsets[2] as u32)
        .collect();
    assert_eq!(offs.len(), 8);

    let chunk_hdr_at = |off: u32| parse_chunk_header(&raw_payload[db_start + off as usize..]).unwrap();

    // f0: inherited Off -> uncompressed
    assert!(!chunk_hdr_at(offs[0]).compressed);
    // f1: per-asset Auto+level9 -> compressed!
    assert!(chunk_hdr_at(offs[1]).compressed);
    assert!(chunk_hdr_at(offs[1]).len < compressible.len() as u32);
    // f2: per-asset Force+level9 -> deduplicated against f1!
    assert_eq!(offs[2], offs[1], "Auto and Force producing identical compressed bytes must deduplicate");
    // f3: per-asset Force+level1 -> compressed, distinct offset from f1
    assert!(chunk_hdr_at(offs[3]).compressed);
    assert_ne!(offs[3], offs[1]);
    // f4: per-asset Auto+level9 with datablock_optimize=false -> NOT deduplicated!
    assert_ne!(offs[4], offs[1], "per-asset datablock_optimize=false must not deduplicate");
    // f5: legacy no_compress=true -> uncompressed
    assert!(!chunk_hdr_at(offs[5]).compressed);
    // f6: incompressible Auto -> fell back to raw -> cross-policy dedup with f5!
    assert_eq!(offs[6], offs[5], "Off and incompressible Auto fallback must cross-policy deduplicate");
    // f7: incompressible Force -> compressed bit set, distinct from f5!
    assert!(chunk_hdr_at(offs[7]).compressed);
    assert_ne!(offs[7], offs[5]);

    assert_eq!(report.datablock_deduplicated_assets, 2);
    assert_eq!(report.datablock_unique_chunks, 6);

    // Every single extracted asset round-trips to its exact original bytes!
    for &off in &offs[0..5] {
        assert_eq!(pl.entry_at(off).unwrap(), compressible.as_slice());
    }
    for &off in &offs[5..8] {
        assert_eq!(pl.entry_at(off).unwrap(), incompressible.as_slice());
    }
}

#[test]
fn parallel_vs_sequential_determinism_and_streaming_writer_parity() {
    let stub = build_synthetic_pe_stub(false);

    // Build an installer with 24 assets (mix of reserved, duplicates, distinct sizes, and
    // per-asset levels/policies) so parallel hashing + parallel compression are heavily exercised.
    for (method, solid) in [
        (CompressionMethod::Zlib, false),
        (CompressionMethod::Zlib, true),
        (CompressionMethod::Lzma, false),
        (CompressionMethod::Lzma, true),
    ] {
        let mut b = InstallerIrBuilder::new("Parallel & Stream", "par_stream.exe")
            .compression(method)
            .solid(solid)
            .file_buf_size_mb(2);

        let mut refs = Vec::new();
        for i in 0u32..24 {
            let body = if i % 4 == 0 {
                // Deliberate duplicates across indices (same size & content)
                format!("DUPLICATE_BUCKET_{}_", i / 8).repeat(90).into_bytes()
            } else if i % 4 == 1 {
                // Same size as another asset, different content (size collision, hash differs)
                let mut v = vec![b'A' + (i as u8 % 20); 1024];
                v[0] = i as u8;
                v
            } else {
                // Unique sizes (size-prefiltered, skips raw SHA-256!)
                format!("UNIQUE_ASSET_{i}_").repeat(30 + i as usize * 3).into_bytes()
            };
            let mut asset = rsis::ir::DatablockAsset::from_bytes(body);
            if i == 5 || i == 17 {
                asset = asset.with_reserve(true);
            }
            if i == 3 {
                asset = asset.with_compress_mode(CompressMode::Off);
            }
            refs.push(b.add_asset(asset));
        }

        b.install(|p| {
            p.section("Main", |s| {
                s.body(|cb| {
                    cb.set_out_path("$INSTDIR");
                    for (i, &r) in refs.iter().enumerate() {
                        cb.extract_file(format!("file_{i}.dat"), r, OverwriteMode::On);
                    }
                });
            });
        });

        let ir = b.build_validated().unwrap();

        // 1. Sequential (`max_threads = 1`) vs parallel (`max_threads = 4`) MUST be byte-identical!
        let (seq_bytes, seq_report) = compile_ir_to_bytes(
            &ir,
            &CompileOptions::new()
                .with_stub_bytes(stub.clone())
                .with_max_threads(1)
                .write_output(false),
        )
        .unwrap();

        let (par_bytes, par_report) = compile_ir_to_bytes(
            &ir,
            &CompileOptions::new()
                .with_stub_bytes(stub.clone())
                .with_max_threads(4)
                .write_output(false),
        )
        .unwrap();

        assert_eq!(
            seq_bytes, par_bytes,
            "parallel and sequential builds MUST be byte-for-byte identical ({method:?}, solid={solid})"
        );
        assert_eq!(seq_report, par_report);

        // 2. Streaming `compile_ir_to_writer` (both from offset 0 and from a Cursor/File) MUST
        //    match `compile_ir_to_bytes` byte-for-byte!
        let mut cursor = Cursor::new(Vec::new());
        let stream_report = compile_ir_to_writer(
            &ir,
            &CompileOptions::new()
                .with_stub_bytes(stub.clone())
                .write_output(false),
            &mut cursor,
        )
        .unwrap();
        let stream_bytes = cursor.into_inner();
        assert_eq!(stream_bytes, par_bytes);
        assert_eq!(stream_report, par_report);

        // 3. Streaming `compile_ir` to a real disk `BufWriter<File>` honoring `file_buf_size_mb`!
        let tmp = tempfile::tempdir().unwrap();
        let out_file = tmp.path().join("streamed.exe");
        let file_report = compile_ir(
            &ir,
            &CompileOptions::new()
                .with_stub_bytes(stub.clone())
                .with_out_path(&out_file)
                .write_output(true),
        )
        .unwrap();
        assert!(file_report.wrote_file);
        let disk_bytes = std::fs::read(&out_file).unwrap();
        assert_eq!(disk_bytes, par_bytes);

        // 4. Verify overlay, CRC32, and decompressed payload
        let ov = parse_installer_overlay(&disk_bytes).unwrap();
        assert_eq!(ov.crc32, file_report.crc32);
        let pl = decompress_nsis_payload(ov.payload(&disk_bytes), method, solid).unwrap();
        assert_eq!(pl.entries.len(), file_report.datablock_unique_chunks);
    }
}

#[test]
fn pe_hardening_baseline_on_no_ndata_stubs_and_source_date_epoch() {
    let compile_stub = |stub: Vec<u8>,
                        arch: TargetArch,
                        epoch: Option<i64>,
                        dc_add: u16,
                        dc_remove: u16|
     -> PeFile {
        let mut b = InstallerIrBuilder::new("PE Hardening", "hardened.exe").target_arch(arch);
        if let Some(ts) = epoch {
            b = b.source_date_epoch(ts);
        }
        if dc_add != 0 || dc_remove != 0 {
            b = b.pe_dll_characteristics(dc_add, dc_remove);
        }
        b.install(|p| {
            p.section("S", |s| {
                s.body(|cb| {
                    cb.nop();
                });
            });
        });
        let ir = b.build_validated().unwrap();
        let (exe, rep) = compile_ir_to_bytes(
            &ir,
            &CompileOptions::new()
                .with_stub_bytes(stub)
                .write_output(false),
        )
        .unwrap();
        assert!(!rep.resized_ndata);
        let pe = PeFile::parse(&exe[..rep.overlay_offset]).unwrap();
        assert!(pe.verify_checksum(), "patched PE checksum must verify");
        pe
    };

    // 1. x86 stub WITH SafeSEH handlers + NO relocs + existing GUARD_CF + stale NO_SEH
    let x86_safeseh = build_synthetic_pe_stub_custom(
        false,
        IMAGE_DLLCHARACTERISTICS_GUARD_CF | IMAGE_DLLCHARACTERISTICS_NO_SEH,
        false,
        true,
    );
    assert!(PeFile::parse(&x86_safeseh).unwrap().has_safe_seh_handlers());
    let pe1 = compile_stub(x86_safeseh, TargetArch::X86, Some(1_700_000_000), 0, 0);
    let dc1 = pe1.headers().optional_header.dll_characteristics;
    assert_ne!(dc1 & IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE, 0);
    assert_ne!(dc1 & IMAGE_DLLCHARACTERISTICS_NX_COMPAT, 0);
    assert_ne!(dc1 & IMAGE_DLLCHARACTERISTICS_GUARD_CF, 0, "existing GUARD_CF must be preserved");
    assert_eq!(dc1 & IMAGE_DLLCHARACTERISTICS_NO_SEH, 0, "SafeSEH stub must NEVER have NO_SEH set");
    assert_eq!(dc1 & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, 0, "stub without relocs must not enable DYNAMIC_BASE");
    assert_eq!(dc1 & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, 0);
    assert_eq!(pe1.headers().file_header.time_date_stamp, 1_700_000_000);
    // Subsystem 5.01 preserved when `pe_subsys_version` is unset
    assert_eq!(pe1.headers().optional_header.major_subsystem_version, 5);
    assert_eq!(pe1.headers().optional_header.minor_subsystem_version, 1);

    // 2. x86 stub WITH SafeSEH + WITH base relocations -> DYNAMIC_BASE enabled, no HEVA, no NO_SEH
    let x86_reloc_safeseh = build_synthetic_pe_stub_custom(false, 0, true, true);
    let pe2 = compile_stub(x86_reloc_safeseh, TargetArch::X86, None, 0, 0);
    let dc2 = pe2.headers().optional_header.dll_characteristics;
    assert_eq!(
        dc2,
        IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE
            | IMAGE_DLLCHARACTERISTICS_NX_COMPAT
            | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    );
    assert_eq!(pe2.headers().file_header.time_date_stamp, 0x1122_3344);

    // 3. x64 stub WITH base relocations + GUARD_CF -> enables TSA | NX | DYNAMIC_BASE | HEVA | GUARD_CF
    let x64_reloc = build_synthetic_pe_stub_custom(true, IMAGE_DLLCHARACTERISTICS_GUARD_CF, true, false);
    let pe3 = compile_stub(x64_reloc, TargetArch::X64, Some(0), 0, 0);
    let dc3 = pe3.headers().optional_header.dll_characteristics;
    assert_eq!(
        dc3,
        IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE
            | IMAGE_DLLCHARACTERISTICS_NX_COMPAT
            | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
            | IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
            | IMAGE_DLLCHARACTERISTICS_GUARD_CF
    );
    assert_eq!(pe3.headers().file_header.time_date_stamp, 0);
    assert_eq!(pe3.headers().optional_header.major_subsystem_version, 5);
    assert_eq!(pe3.headers().optional_header.minor_subsystem_version, 2);

    // 4. `pe_dll_characteristics_remove` & negative/oversized `source_date_epoch` clamping
    let x64_reloc2 = build_synthetic_pe_stub_custom(true, 0, true, false);
    let pe4 = compile_stub(
        x64_reloc2,
        TargetArch::X64,
        Some(i64::from(u32::MAX) + 500),
        0,
        IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,
    );
    let dc4 = pe4.headers().optional_header.dll_characteristics;
    assert_eq!(dc4 & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, 0);
    assert_ne!(dc4 & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, 0);
    assert_eq!(pe4.headers().file_header.time_date_stamp, u32::MAX);
}

#[test]
fn hooks_packhdr_uninstfinalize_and_finalize_execution() {
    let stub = build_synthetic_pe_stub(false);
    let tmp = tempfile::tempdir().expect("tempdir");
    // Deliberately include a space in the directory name to verify Windows `sane_system` quoting!
    let work_dir = tmp.path().join("hook dir");
    std::fs::create_dir_all(&work_dir).unwrap();
    let out_exe = work_dir.join("signed setup.exe");

    let mut b = InstallerIrBuilder::new("Hooks Test", "hooks.exe")
        .compression(CompressionMethod::Zlib)
        .solid(false);
    let asset = b.add_asset_bytes(b"payload for hooks test".to_vec());
    b.install(|p| {
        p.section("Main", |s| {
            s.body(|cb| {
                cb.set_out_path("$INSTDIR")
                    .extract_file("data.txt", asset, OverwriteMode::On)
                    .write_uninstaller("uninst.exe");
            });
        });
    });
    b.uninstall(|u| {
        u.section("Uninstall", |s| {
            s.body(|cb| {
                cb.delete_file("$INSTDIR\\data.txt", false);
            });
        });
    });
    let ir = b.build_validated().unwrap();

    // Baseline without hooks to measure original overlay offset
    let (_, base_rep) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .write_output(false),
    )
    .unwrap();

    #[cfg(windows)]
    let (pack_cmd, uninst_cmd, fin_cmd, exit3_cmd, exit7_cmd) = (
        "echo PACKHDR_MARKER_17>>\"%1\"",
        "echo UNINST_SIGNED_TAG>>\"%1\"",
        "echo FINAL_SIGNED_TAG>>\"%1\"",
        "exit /b 3",
        "exit /b 7",
    );
    #[cfg(not(windows))]
    let (pack_cmd, uninst_cmd, fin_cmd, exit3_cmd, exit7_cmd) = (
        "printf 'PACKHDR_MARKER_17\\n' >> \"%1\"",
        "printf 'UNINST_SIGNED_TAG\\n' >> \"%1\"",
        "printf 'FINAL_SIGNED_TAG\\n' >> \"%1\"",
        "exit 3",
        "exit 7",
    );

    // 1. Full pipeline with `!packhdr`, `!uninstfinalize`, and `!finalize`
    let opts = CompileOptions::new()
        .with_stub_bytes(stub.clone())
        .with_out_path(&out_exe)
        .with_hook_cwd(&work_dir)
        .with_pack_hdr(PackHdrHook::from_command(pack_cmd))
        .with_uninst_finalize([FinalizeHook::require_zero(uninst_cmd)])
        .with_finalize([
            FinalizeHook::new(fin_cmd, HookExitCmp::Equal, 0),
            FinalizeHook::new(exit3_cmd, HookExitCmp::Less, 5),
            FinalizeHook::new(exit3_cmd, HookExitCmp::Greater, 1),
            FinalizeHook::new(exit3_cmd, HookExitCmp::NotEqual, 0),
            FinalizeHook::ignore_exit(exit7_cmd),
        ])
        .write_output(true);

    let report = compile_ir(&ir, &opts).expect("compile with all 3 hooks must succeed");
    assert!(report.wrote_file);
    assert_eq!(report.overlay_offset % 512, 0);
    assert_eq!(
        report.overlay_offset,
        base_rep.overlay_offset + 512,
        "!packhdr appending non-512-aligned bytes must re-pad stub to next 512-byte boundary"
    );

    let disk_bytes = std::fs::read(&out_exe).unwrap();
    assert_eq!(report.total_size, disk_bytes.len());

    // Verify `!packhdr` marker sits at `base_rep.overlay_offset` inside the packed stub PE
    assert!(
        disk_bytes[base_rep.overlay_offset..report.overlay_offset]
            .windows(b"PACKHDR_MARKER_17".len())
            .any(|w| w == b"PACKHDR_MARKER_17"),
        "!packhdr mutation must be present in emitted stub prefix"
    );

    // Verify `!finalize` appended trailing marker AFTER file handle was closed
    let fin_tail_pos = disk_bytes
        .windows(b"FINAL_SIGNED_TAG".len())
        .rposition(|w| w == b"FINAL_SIGNED_TAG")
        .expect("!finalize must have appended marker to output exe");
    assert!(fin_tail_pos >= report.overlay_offset + report.payload_size);

    // Parse installer overlay (ignoring the trailing `!finalize` bytes just like Authenticode)
    let signed_prefix_end = fin_tail_pos;
    let ov = parse_installer_overlay(&disk_bytes[..signed_prefix_end])
        .expect("installer overlay + CRC32 must still verify after !packhdr");
    assert_eq!(ov.overlay_offset, report.overlay_offset);
    let pl = decompress_nsis_payload(ov.payload(&disk_bytes[..signed_prefix_end]), CompressionMethod::Zlib, false)
        .unwrap();
    let parsed = parse_header_blocks(&pl.header, true, false);

    // Verify `!uninstfinalize` switched EW_WRITEUNINSTALLER to standalone mode (`offsets[2] == 0`)
    let wu = parsed
        .entries
        .iter()
        .find(|e| e.which == Opcode::WriteUninstaller)
        .unwrap();
    assert_eq!(
        wu.offsets[2], 0,
        "!uninstfinalize must set EW_WRITEUNINSTALLER offsets[2] = 0 for standalone uninstaller"
    );
    let standalone_uninst = pl.entry_at(wu.offsets[1] as u32).unwrap();
    assert_eq!(&standalone_uninst[0..2], b"MZ");
    let uninst_tag_pos = standalone_uninst
        .windows(b"UNINST_SIGNED_TAG".len())
        .rposition(|w| w == b"UNINST_SIGNED_TAG")
        .expect("!uninstfinalize marker must be embedded in standalone uninstaller");
    // Strip the simulated trailing signature and verify the uninstaller's NSIS overlay + CRC32!
    let u_ov = parse_installer_overlay(&standalone_uninst[..uninst_tag_pos])
        .expect("standalone uninstaller overlay + CRC32 must verify");
    assert!(u_ov.first_header.is_uninstall());
    assert_eq!(u_ov.overlay_offset, report.overlay_offset);

    // 2. `!packhdr` explicit 2-arg NSIS syntax (`!packhdr temp_file cmd`) + non-zero exit warning
    let pack_tmp = work_dir.join("explicit_hdr.tmp");
    let pack_tmp_str = pack_tmp.to_string_lossy().into_owned();
    #[cfg(windows)]
    let explicit_cmd = format!("echo EXPLICIT_PACK>>\"{pack_tmp_str}\" & exit /b 2");
    #[cfg(not(windows))]
    let explicit_cmd = format!("printf 'EXPLICIT_PACK\\n' >> \"{pack_tmp_str}\"; exit 2");

    let (_, warn_rep) = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .with_hook_cwd(&work_dir)
            .with_pack_hdr(PackHdrHook::new(&pack_tmp_str, explicit_cmd))
            .write_output(false),
    )
    .expect("non-zero !packhdr exit should warn and continue like NSIS");
    assert!(
        warn_rep.warnings.iter().any(|w| w.contains("Packer returned 2")),
        "expected DW_PACKHDR_RETNONZERO warning, got: {:?}",
        warn_rep.warnings
    );
    assert!(!pack_tmp.exists(), "!packhdr temporary file must be cleaned up");

    // 3. Failing `!uninstfinalize` exit-code check returns CompileError::HookFailed
    let err_uninst = compile_ir_to_bytes(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub.clone())
            .with_uninst_finalize([FinalizeHook::new(exit7_cmd, HookExitCmp::Equal, 0)])
            .write_output(false),
    )
    .unwrap_err();
    assert!(
        matches!(
            err_uninst,
            CompileError::HookFailed {
                kind: "UninstFinalize",
                exit_code: Some(7),
                ..
            }
        ),
        "expected UninstFinalize HookFailed(7), got: {err_uninst:?}"
    );

    // 4. Failing `!finalize` exit-code check returns CompileError::HookFailed
    let fail_exe = work_dir.join("fail_finalize.exe");
    let err_fin = compile_ir(
        &ir,
        &CompileOptions::new()
            .with_stub_bytes(stub)
            .with_out_path(&fail_exe)
            .with_finalize([FinalizeHook::new(exit7_cmd, HookExitCmp::Less, 7)])
            .write_output(true),
    )
    .unwrap_err();
    assert!(
        matches!(
            err_fin,
            CompileError::HookFailed {
                kind: "Finalize",
                exit_code: Some(7),
                ..
            }
        ),
        "expected Finalize HookFailed(7), got: {err_fin:?}"
    );
}

