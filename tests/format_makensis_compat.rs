//! End-to-end binary compatibility tests against `D:\NSIS\makensis.exe` (v3.12).

use std::fs;
use std::path::Path;
use std::process::Command;

use rsis::format::*;

const MAKENSIS_PATH: &str = r"D:\NSIS\makensis.exe";
const EXAMPLE1_NSI: &str = r"D:\NSIS\Examples\example1.nsi";

fn compile_nsi(script_path: &Path) {
    let output = Command::new(MAKENSIS_PATH)
        .arg("/V2")
        .arg(script_path)
        .output()
        .expect("failed to execute makensis.exe");
    assert!(
        output.status.success(),
        "makensis.exe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn parse_example1_compiled_by_makensis() {
    assert!(
        Path::new(MAKENSIS_PATH).exists(),
        "expected NSIS compiler at {MAKENSIS_PATH}"
    );
    let dir = tempfile::tempdir().unwrap();
    let nsi_dst = dir.path().join("example1.nsi");
    fs::copy(EXAMPLE1_NSI, &nsi_dst).unwrap();

    compile_nsi(&nsi_dst);

    let exe_bytes = fs::read(dir.path().join("example1.exe")).unwrap();
    let overlay = parse_installer_overlay(&exe_bytes).unwrap();

    assert_eq!(overlay.overlay_offset % OVERLAY_ALIGNMENT, 0);
    assert!(overlay.overlay_offset >= OVERLAY_ALIGNMENT);
    assert_eq!(overlay.first_header.siginfo, FIRST_HEADER_SIGNATURE);
    assert_eq!(overlay.first_header.flags, 0);
    assert!(overlay.first_header.length_of_header >= COMMON_HEADER_SIZE as u32);
    assert_eq!(overlay.overlay_end, exe_bytes.len());
    assert!(!overlay.has_trailing_data(&exe_bytes));

    // Verify independent nsis_crc32 matches the trailer exactly.
    let crc_off = overlay.crc_offset.expect("example1.exe has CRC enabled");
    let computed = nsis_crc32(0, &exe_bytes[CRC_SKIP_PREFIX_BYTES..crc_off]);
    assert_eq!(overlay.crc32, Some(computed));

    // Verify Authenticode-style trailing bytes are accepted and tampering inside 512..crc fails.
    let mut signed = exe_bytes.clone();
    signed[64] ^= 0x55; // First 512 bytes ignored by standard NSIS CRC.
    signed.extend_from_slice(b"FAKE_AUTHENTICODE_CERT_DATA");
    let parsed_signed = parse_installer_overlay(&signed).unwrap();
    assert!(parsed_signed.has_trailing_data(&signed));
    assert_eq!(parsed_signed.crc32, Some(computed));

    let mut tampered = exe_bytes;
    tampered[overlay.data_offset] ^= 0x01;
    assert!(matches!(
        parse_installer_overlay(&tampered),
        Err(FormatError::CrcMismatch { .. })
    ));
}

#[test]
fn parse_uncompressed_unicode_installer_headers_and_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let nsi = dir.path().join("unicode_compat.nsi");
    fs::write(
        &nsi,
        r#"
Name "UnicodeCompat"
OutFile "unicode_compat.exe"
Unicode True
SetCompress off
InstallDir "$DESKTOP\CompatApp"
BGGradient 000080 000000 FFFFFF
BGFont "Times New Roman" 24 700
LangString MyLang 1033 "Hello Unicode"

Page directory
Page instfiles

Section "Main"
  SetOutPath "$INSTDIR"
  DetailPrint "$INSTDIR $DESKTOP $(MyLang)"
  LockWindow on
  FileOpen $0 "$INSTDIR\out.txt" w
  FileWriteUTF16LE $0 "hi"
  FileReadUTF16LE $0 $1
  FileClose $0
  SectionSetText 0 "Renamed"
  InstTypeSetText 0 "Full"
  GetKnownFolderPath $0 "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"
  WriteUninstaller "$INSTDIR\uninst.exe"
SectionEnd

Section "Uninstall"
  Nop
SectionEnd
"#,
    )
    .unwrap();

    compile_nsi(&nsi);

    let exe_bytes = fs::read(dir.path().join("unicode_compat.exe")).unwrap();
    let overlay = parse_installer_overlay(&exe_bytes).unwrap();
    assert!(overlay.crc32.is_some());

    // With `SetCompress off`, the payload starts with a 4-byte uncompressed length (top bit 0)
    // equal to `first_header.length_of_header`, followed immediately by the raw header bytes.
    let payload = overlay.payload(&exe_bytes);
    let raw_len = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    assert_eq!(raw_len & 0x8000_0000, 0, "expected uncompressed header");
    assert_eq!(raw_len, overlay.first_header.length_of_header);
    let raw_hdr = &payload[4..4 + raw_len as usize];

    // Parse CommonHeader (300 bytes).
    let common = CommonHeader::from_le_bytes(raw_hdr).unwrap();
    assert_eq!(common.block(BlockKind::Pages).offset, COMMON_HEADER_SIZE as u32);
    assert!(common.has_bg_gradient());
    assert_eq!(common.bg_color1, 0x0080_0000); // RGB(0, 0, 0x80) -> 0x00800000
    assert_eq!(common.bg_color2, 0x0000_0000);
    assert_eq!(common.bg_textcolor, 0x00FF_FFFF);

    // Parse Pages (64 bytes each).
    let pages_blk = common.block(BlockKind::Pages);
    assert_eq!(pages_blk.num, 3); // directory + instfiles + completed
    let mut pages = Vec::new();
    for i in 0..pages_blk.num as usize {
        let off = pages_blk.offset as usize + i * PAGE_SIZE;
        pages.push(Page::from_le_bytes(&raw_hdr[off..]).unwrap());
    }
    assert_eq!(pages[0].wndproc(), Some(PageWndProc::Dir));
    assert_eq!(pages[1].wndproc(), Some(PageWndProc::InstFiles));
    assert_eq!(pages[2].wndproc(), Some(PageWndProc::Completed));

    // Parse Sections (2072 bytes each in Unicode mode).
    let sec_blk = common.block(BlockKind::Sections);
    assert_eq!(sec_blk.num, 1);
    let ent_blk = common.block(BlockKind::Entries);
    assert_eq!(
        (ent_blk.offset - sec_blk.offset) as usize,
        SECTION_SIZE_UNICODE
    );
    let sec = Section::from_le_bytes_unicode(&raw_hdr[sec_blk.offset as usize..]).unwrap();
    assert_ne!(sec.flags & SF_SELECTED, 0);
    assert!(sec.code_size > 0);

    // Parse Entries (28 bytes each) and verify exact NSIS 3.12 opcodes.
    let mut opcodes = Vec::new();
    let mut entries = Vec::new();
    for i in 0..ent_blk.num as usize {
        let off = ent_blk.offset as usize + i * ENTRY_SIZE;
        let entry = Entry::from_le_bytes(&raw_hdr[off..]).unwrap();
        opcodes.push(entry.which);
        entries.push(entry);
    }
    assert_eq!(
        opcodes,
        vec![
            Opcode::CreateDir,        // SetOutPath
            Opcode::UpdateText,       // DetailPrint
            Opcode::LockWindow,       // LockWindow on
            Opcode::FOpen,            // FileOpen
            Opcode::FPutWs,           // FileWriteUTF16LE
            Opcode::FGetWs,           // FileReadUTF16LE
            Opcode::FClose,           // FileClose
            Opcode::SectionSet,       // SectionSetText
            Opcode::InstTypeSet,      // InstTypeSetText
            Opcode::GetOsInfo,        // GetKnownFolderPath
            Opcode::WriteUninstaller, // WriteUninstaller
            Opcode::Ret,
        ]
    );

    // Parse Strings block (Unicode UTF-16LE).
    let str_off = common.block(BlockKind::Strings).offset as usize;
    let lt_off = common.block(BlockKind::LangTables).offset as usize;
    let st = StringTable::from_bytes(raw_hdr[str_off..lt_off].to_vec(), true).unwrap();

    // Verify `InstallDir "$DESKTOP\CompatApp"`.
    let instdir_tokens = st
        .get_tokens(common.install_directory_ptr as u32)
        .unwrap();
    assert_eq!(
        instdir_tokens,
        vec![
            NsisToken::Shell {
                current_user: 0x10,
                all_users: 0x19,
            },
            NsisToken::Literal("\\CompatApp".into()),
        ]
    );

    // Verify `DetailPrint "$INSTDIR $DESKTOP $(MyLang)"`.
    let dp_str_off = entries[1].offsets[0] as u32;
    let dp_tokens = st.get_tokens(dp_str_off).unwrap();
    assert_eq!(
        dp_tokens,
        vec![
            NsisToken::Var(INST_INSTDIR),
            NsisToken::Literal(" ".into()),
            NsisToken::Shell {
                current_user: 0x10,
                all_users: 0x19,
            },
            NsisToken::Literal(" ".into()),
            NsisToken::LangString(36),
        ]
    );

    // Parse LangTable.
    let lt_blk = common.block(BlockKind::LangTables);
    assert_eq!(lt_blk.num, 1);
    let lt = LangTable::from_le_bytes(
        &raw_hdr[lt_blk.offset as usize..],
        common.langtable_size as usize,
    )
    .unwrap();
    assert_eq!(lt.lang_id, NSIS_DEFAULT_LANG);
    assert_eq!(lt.rtl, 0);
    // Index 36 is our `MyLang` LangString!
    assert_eq!(
        st.get_tokens(lt.strings[36] as u32).unwrap(),
        vec![NsisToken::Literal("Hello Unicode".into())]
    );

    // Parse BgFont (92 bytes in Unicode mode).
    let bg_off = common.block(BlockKind::BgFont).offset as usize;
    assert_eq!(raw_hdr.len() - bg_off, BGFONT_SIZE_UNICODE);
    let bg_font = BgFont::from_le_bytes_unicode(&raw_hdr[bg_off..]).unwrap();
    assert_eq!(bg_font.height, 24);
    assert_eq!(bg_font.weight, FW_BOLD);
    assert_eq!(bg_font.face_name, "Times New Roman");

    // Cross-check shared ParsedHeaderBlocks against real makensis.exe Unicode BGGradient output
    // (where NB_CTLCOLORS.num == 0 && NB_CTLCOLORS.offset == NB_BGFONT.offset).
    let parsed = ParsedHeaderBlocks::parse(raw_hdr, false, true).unwrap();
    assert_eq!(parsed.pages, pages);
    assert_eq!(parsed.sections, vec![sec]);
    assert_eq!(parsed.entries, entries);
    assert_eq!(parsed.lang_tables, vec![lt]);
    assert!(parsed.ctl_colors.is_empty());
    assert_eq!(parsed.bg_font, Some(bg_font));
}

#[test]
fn parse_uncompressed_ansi_installer_headers_and_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let nsi = dir.path().join("ansi_compat.nsi");
    fs::write(
        &nsi,
        r#"
Name "AnsiCompat"
OutFile "ansi_compat.exe"
Unicode False
SetCompress off
BGGradient 000080 000000 FFFFFF
BGFont "Arial" 18 400
LangString MyLang 1033 "Hello ANSI"

Section "SecA"
  DetailPrint "$INSTDIR $DESKTOP $(MyLang)"
SectionEnd
"#,
    )
    .unwrap();

    compile_nsi(&nsi);

    let exe_bytes = fs::read(dir.path().join("ansi_compat.exe")).unwrap();
    let overlay = parse_installer_overlay(&exe_bytes).unwrap();
    assert!(overlay.crc32.is_some());

    let payload = overlay.payload(&exe_bytes);
    let raw_len = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    assert_eq!(raw_len & 0x8000_0000, 0);
    assert_eq!(raw_len, overlay.first_header.length_of_header);
    let raw_hdr = &payload[4..4 + raw_len as usize];

    let common = CommonHeader::from_le_bytes(raw_hdr).unwrap();

    // Verify ANSI Section size (1048 bytes).
    let sec_blk = common.block(BlockKind::Sections);
    let ent_blk = common.block(BlockKind::Entries);
    assert_eq!(sec_blk.num, 1);
    assert_eq!((ent_blk.offset - sec_blk.offset) as usize, SECTION_SIZE_ANSI);
    let sec = Section::from_le_bytes_ansi(&raw_hdr[sec_blk.offset as usize..]).unwrap();
    assert_ne!(sec.flags & SF_SELECTED, 0);

    // Verify DetailPrint entry and ANSI string tokens.
    let entry0 = Entry::from_le_bytes(&raw_hdr[ent_blk.offset as usize..]).unwrap();
    assert_eq!(entry0.which, Opcode::UpdateText);

    let str_off = common.block(BlockKind::Strings).offset as usize;
    let lt_off = common.block(BlockKind::LangTables).offset as usize;
    let st = StringTable::from_bytes(raw_hdr[str_off..lt_off].to_vec(), false).unwrap();

    assert_eq!(
        st.get_tokens(entry0.offsets[0] as u32).unwrap(),
        vec![
            NsisToken::Var(INST_INSTDIR),
            NsisToken::Literal(" ".into()),
            NsisToken::Shell {
                current_user: 0x10,
                all_users: 0x19,
            },
            NsisToken::Literal(" ".into()),
            NsisToken::LangString(36),
        ]
    );
    assert_eq!(
        st.get_tokens(sec.name_ptr as u32).unwrap(),
        vec![NsisToken::Literal("SecA".into())]
    );

    // Verify ANSI BgFont (60 bytes).
    let bg_off = common.block(BlockKind::BgFont).offset as usize;
    assert_eq!(raw_hdr.len() - bg_off, BGFONT_SIZE_ANSI);
    let bg_font = BgFont::from_le_bytes_ansi(&raw_hdr[bg_off..]).unwrap();
    assert_eq!(bg_font.height, 18);
    assert_eq!(bg_font.weight, FW_NORMAL);
    assert_eq!(bg_font.face_name, "Arial");

    // Cross-check shared ParsedHeaderBlocks on ANSI BGGradient output.
    let parsed = ParsedHeaderBlocks::parse(raw_hdr, false, false).unwrap();
    assert!(parsed.ctl_colors.is_empty());
    assert_eq!(parsed.bg_font, Some(bg_font));
    assert_eq!(parsed.sections, vec![sec]);
}

#[test]
fn parse_ctlcolors_and_first_header_flags_from_makensis() {
    // 1. CtlColors + SilentInstall + CRCCheck force (uncompressed).
    let dir = tempfile::tempdir().unwrap();
    let nsi1 = dir.path().join("ctl_flags.nsi");
    fs::write(
        &nsi1,
        r#"
Name "CtlFlags"
OutFile "ctl_flags.exe"
Unicode True
SetCompress off
CRCCheck force
SilentInstall silent
Section ""
  SetCtlColors $HWNDPARENT 0000FF FFFF00
SectionEnd
"#,
    )
    .unwrap();
    compile_nsi(&nsi1);

    let exe1 = fs::read(dir.path().join("ctl_flags.exe")).unwrap();
    let ov1 = parse_installer_overlay(&exe1).unwrap();
    assert_eq!(
        ov1.first_header.flags,
        FH_FLAGS_SILENT | FH_FLAGS_FORCE_CRC
    );
    assert!(ov1.first_header.is_silent());
    assert!(ov1.first_header.has_crc());
    assert!(ov1.crc32.is_some());

    let payload = ov1.payload(&exe1);
    let raw_len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
    let raw_hdr = &payload[4..4 + raw_len];
    let common = CommonHeader::from_le_bytes(raw_hdr).unwrap();
    assert_ne!(common.flags & CH_FLAGS_SILENT, 0);

    let cc_blk = common.block(BlockKind::CtlColors);
    assert_eq!(raw_hdr.len() - cc_blk.offset as usize, CTLCOLORS_SIZE_32);
    let cc = CtlColors::from_le_bytes(&raw_hdr[cc_blk.offset as usize..]).unwrap();
    // NSIS parses RRGGBB hex into Win32 COLORREF 0x00BBGGRR:
    // 0000FF (blue) -> 0x00FF0000, FFFF00 (yellow) -> 0x0000FFFF.
    assert_eq!(cc.text, 0x00FF_0000);
    assert_eq!(cc.bkc, 0x0000_FFFF);
    assert_eq!(cc.lb_style, BS_SOLID);
    assert_eq!(cc.bkb, 0);
    assert_eq!(cc.bkmode, OPAQUE);
    assert_eq!(cc.flags, CC_TEXT | CC_BK | CC_BKB);

    // Cross-check ParsedHeaderBlocks infers CtlColors when makensis leaves NB_CTLCOLORS.num == 0.
    let parsed = ParsedHeaderBlocks::parse(raw_hdr, false, true).unwrap();
    assert_eq!(parsed.ctl_colors, vec![cc]);
    assert_eq!(parsed.bg_font, None);

    // 2. CRCCheck off -> FH_FLAGS_NO_CRC, no trailing CRC32.
    let nsi2 = dir.path().join("nocrc.nsi");
    fs::write(
        &nsi2,
        r#"
Name "NoCrc"
OutFile "nocrc.exe"
Unicode True
CRCCheck off
Section ""
  Nop
SectionEnd
"#,
    )
    .unwrap();
    compile_nsi(&nsi2);

    let exe2 = fs::read(dir.path().join("nocrc.exe")).unwrap();
    let ov2 = parse_installer_overlay(&exe2).unwrap();
    assert_eq!(ov2.first_header.flags, FH_FLAGS_NO_CRC);
    assert!(!ov2.first_header.has_crc());
    assert_eq!(ov2.crc32, None);
    assert_eq!(ov2.crc_offset, None);
    assert_eq!(ov2.payload_end, ov2.overlay_end);
    assert_eq!(ov2.overlay_end, exe2.len());
}

