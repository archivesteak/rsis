//! Comprehensive unit tests for `rsis::format` covering exact byte sizes,
//! field offsets, round-trips, opcodes, strings (Unicode & ANSI), and CRC32.

use std::mem::{offset_of, size_of};

use encoding_rs::WINDOWS_1251;
use rsis::format::*;

/// Direct line-for-line port of `CRC32` from `D:\Downoloads\rsis\ref\nsis\Source\crc32.c`
/// used to cross-check `nsis_crc32`.
fn reference_nsis_crc32(mut crc: u32, data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for n in 0..256u32 {
        let mut c = n;
        for _ in 0..8 {
            c = (c >> 1) ^ if (c & 1) != 0 { 0xEDB8_8320 } else { 0 };
        }
        table[n as usize] = c;
    }
    crc ^= 0xFFFF_FFFF;
    for &b in data {
        crc = table[((crc ^ (b as u32)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[test]
fn exact_struct_and_constant_sizes() {
    assert_eq!(FIRST_HEADER_SIZE, 28);
    assert_eq!(BLOCK_HEADER_SIZE, 8);
    assert_eq!(BLOCK_HEADER_SIZE_64, 12);
    assert_eq!(BLOCKS_NUM, 8);
    assert_eq!(COMMON_HEADER_SIZE, 300);
    assert_eq!(COMMON_HEADER_SIZE_64, 332);
    assert_eq!(PAGE_SIZE, 64);
    assert_eq!(SECTION_HEADER_SIZE, 24);
    assert_eq!(SECTION_SIZE_UNICODE, 2072);
    assert_eq!(SECTION_SIZE_ANSI, 1048);
    assert_eq!(ENTRY_SIZE, 28);
    assert_eq!(CTLCOLORS_SIZE_32, 24);
    assert_eq!(CTLCOLORS_SIZE_64, 28);
    assert_eq!(BGFONT_SIZE_UNICODE, 92);
    assert_eq!(BGFONT_SIZE_ANSI, 60);
    assert_eq!(EXEC_FLAGS_SIZE, 56);
    assert_eq!(size_of::<ExecFlags>(), 56);
    assert_eq!(size_of::<OsInfo>(), 8);
    assert_eq!(ABI_OSINFOOFFSET, 56);
}

#[test]
fn first_header_signature_flags_and_roundtrip() {
    let fh = FirstHeader::new(FH_FLAGS_SILENT | FH_FLAGS_FORCE_CRC, 4592, 1450);
    assert!(fh.is_valid_signature());
    assert!(fh.is_valid());
    assert!(fh.validate().is_ok());
    assert!(!fh.is_uninstall());
    assert!(fh.is_silent());
    assert!(fh.has_crc());

    let bytes = fh.to_le_bytes();
    assert_eq!(bytes.len(), 28);
    // Flags at 0..4
    assert_eq!(
        u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        FH_FLAGS_SILENT | FH_FLAGS_FORCE_CRC
    );
    // 0xDEADBEEF at 4..8
    assert_eq!(
        u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        0xDEAD_BEEF
    );
    // "NullsoftInst" at 8..20
    assert_eq!(&bytes[8..20], b"NullsoftInst");
    // length_of_header at 20..24
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 4592);
    // length_of_all_following_data at 24..28
    assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 1450);

    let parsed = FirstHeader::from_le_bytes(&bytes).unwrap();
    assert_eq!(parsed, fh);

    // NO_CRC disables CRC unless FORCE_CRC is also set.
    assert!(!FirstHeader::new(FH_FLAGS_NO_CRC, 0, 0).has_crc());
    assert!(FirstHeader::new(FH_FLAGS_NO_CRC | FH_FLAGS_FORCE_CRC, 0, 0).has_crc());
    assert!(FirstHeader::new(FH_FLAGS_UNINSTALL, 0, 0).is_uninstall());

    // Invalid flag bit outside FH_FLAGS_MASK (15).
    let bad_flags = FirstHeader::new(0x10, 0, 0);
    assert!(!bad_flags.is_valid());
    assert_eq!(
        bad_flags.validate(),
        Err(FormatError::InvalidFirstHeaderFlags(0x10))
    );

    // Invalid signature.
    let mut bad_sig = fh;
    bad_sig.siginfo[0] = 0x1234_5678;
    assert!(!bad_sig.is_valid());
    assert_eq!(
        bad_sig.validate(),
        Err(FormatError::InvalidSignature(bad_sig.siginfo))
    );

    // Buffer too short.
    assert_eq!(
        FirstHeader::from_le_bytes(&bytes[..27]),
        Err(FormatError::BufferTooShort {
            expected: 28,
            actual: 27
        })
    );
}

#[test]
fn block_kind_and_block_header_roundtrip() {
    assert_eq!(BlockKind::Pages as usize, 0);
    assert_eq!(BlockKind::Sections as usize, 1);
    assert_eq!(BlockKind::Entries as usize, 2);
    assert_eq!(BlockKind::Strings as usize, 3);
    assert_eq!(BlockKind::LangTables as usize, 4);
    assert_eq!(BlockKind::CtlColors as usize, 5);
    assert_eq!(BlockKind::BgFont as usize, 6);
    assert_eq!(BlockKind::Data as usize, 7);
    for (i, &kind) in BlockKind::ALL.iter().enumerate() {
        assert_eq!(BlockKind::from_index(i), Some(kind));
        assert_eq!(kind.as_index(), i);
    }
    assert_eq!(BlockKind::from_index(8), None);

    let bh = BlockHeader {
        offset: 0x1234_5678,
        num: 42,
    };
    assert_eq!(
        BlockHeader::from_le_bytes(&bh.to_le_bytes()).unwrap(),
        bh
    );
    let b64 = bh.to_le_bytes_64();
    assert_eq!(b64.len(), 12);
    assert_eq!(BlockHeader::from_le_bytes_64(&b64).unwrap(), bh);

    // Overflow check for 64-bit block offset > u32::MAX.
    let mut overflow = [0u8; 12];
    overflow[0..8].copy_from_slice(&(u64::from(u32::MAX) + 1).to_le_bytes());
    assert_eq!(
        BlockHeader::from_le_bytes_64(&overflow),
        Err(FormatError::OffsetOverflow(u64::from(u32::MAX) + 1))
    );
}

#[test]
fn common_header_exact_field_offsets_and_roundtrip() {
    let mut hdr = CommonHeader::installer_default();
    assert_eq!(hdr.flags, CH_FLAGS_NO_ROOT_DIR);
    assert_eq!(hdr.bg_color1, -1);
    assert!(!hdr.has_bg_gradient());
    assert_eq!(hdr.lb_fg, 0x0000_FF00);
    assert_eq!(hdr.license_bg, -15);
    assert_eq!(hdr.code_on_init, -1);
    assert_eq!(CommonHeader::uninstaller_default().flags, 0);

    hdr.flags = CH_FLAGS_DETAILS_SHOWDETAILS | CH_FLAGS_AUTO_CLOSE | CH_FLAGS_NO_CUSTOM;
    for (i, kind) in BlockKind::ALL.into_iter().enumerate() {
        *hdr.block_mut(kind) = BlockHeader {
            offset: (300 + i * 100) as u32,
            num: (i + 1) as u32,
        };
    }
    hdr.install_reg_rootkey = 0x8000_0002; // HKEY_LOCAL_MACHINE
    hdr.install_reg_key_ptr = 101;
    hdr.install_reg_value_ptr = 102;
    hdr.bg_color1 = 0x0080_0000;
    hdr.bg_color2 = 0x0000_0000;
    hdr.bg_textcolor = 0x00FF_FFFF;
    hdr.lb_bg = 0x0011_2233;
    hdr.lb_fg = 0x0044_5566;
    hdr.langtable_size = 230;
    hdr.license_bg = 0x00AA_BBCC;
    hdr.set_callback(CallbackKind::OnInit, 10);
    hdr.set_callback(CallbackKind::OnInstSuccess, 11);
    hdr.set_callback(CallbackKind::OnInstFailed, 12);
    hdr.set_callback(CallbackKind::OnUserAbort, 13);
    hdr.set_callback(CallbackKind::OnGuiInit, 14);
    hdr.set_callback(CallbackKind::OnGuiEnd, 15);
    hdr.set_callback(CallbackKind::OnMouseOverSection, 16);
    hdr.set_callback(CallbackKind::OnVerifyInstDir, 17);
    hdr.set_callback(CallbackKind::OnSelChange, 18);
    hdr.set_callback(CallbackKind::OnRebootFailed, 19);
    for (i, slot) in hdr.install_types.iter_mut().enumerate() {
        *slot = -(i as i32) - 1;
    }
    hdr.install_directory_ptr = 71;
    hdr.install_directory_auto_append = 74;
    hdr.str_uninstchild = 200;
    hdr.str_uninstcmd = 201;
    hdr.str_wininit = 842;

    assert!(hdr.has_bg_gradient());
    assert_eq!(hdr.callback(CallbackKind::OnInit), 10);
    assert_eq!(hdr.callback(CallbackKind::OnRebootFailed), 19);

    let bytes32 = hdr.to_le_bytes();
    assert_eq!(bytes32.len(), 300);

    let r_u32 = |off: usize| u32::from_le_bytes(bytes32[off..off + 4].try_into().unwrap());
    let r_i32 = |off: usize| i32::from_le_bytes(bytes32[off..off + 4].try_into().unwrap());

    // Verify every key byte offset against `Source/exehead/fileform.h`.
    assert_eq!(r_u32(0), hdr.flags);
    assert_eq!(r_u32(4), 300); // blocks[0].offset
    assert_eq!(r_u32(60), 1000); // blocks[7].offset
    assert_eq!(r_u32(64), 8); // blocks[7].num
    assert_eq!(r_u32(68), 0x8000_0002); // install_reg_rootkey
    assert_eq!(r_i32(72), 101); // install_reg_key_ptr
    assert_eq!(r_i32(76), 102); // install_reg_value_ptr
    assert_eq!(r_i32(80), 0x0080_0000); // bg_color1
    assert_eq!(r_i32(84), 0); // bg_color2
    assert_eq!(r_i32(88), 0x00FF_FFFF); // bg_textcolor
    assert_eq!(r_u32(92), 0x0011_2233); // lb_bg
    assert_eq!(r_u32(96), 0x0044_5566); // lb_fg
    assert_eq!(r_u32(100), 230); // langtable_size
    assert_eq!(r_i32(104), 0x00AA_BBCC); // license_bg
    assert_eq!(r_i32(108), 10); // code_onInit
    assert_eq!(r_i32(144), 19); // code_onRebootFailed
    assert_eq!(r_i32(148), -1); // install_types[0]
    assert_eq!(r_i32(276), -33); // install_types[32]
    assert_eq!(r_i32(280), 71); // install_directory_ptr
    assert_eq!(r_i32(284), 74); // install_directory_auto_append
    assert_eq!(r_i32(288), 200); // str_uninstchild
    assert_eq!(r_i32(292), 201); // str_uninstcmd
    assert_eq!(r_i32(296), 842); // str_wininit

    assert_eq!(CommonHeader::from_le_bytes(&bytes32).unwrap(), hdr);

    let bytes64 = hdr.to_le_bytes_64();
    assert_eq!(bytes64.len(), 332);
    assert_eq!(CommonHeader::from_le_bytes_64(&bytes64).unwrap(), hdr);
}

#[test]
fn opcode_discriminants_exhaustive_nsis_3_12() {
    let expected: &[(u32, Opcode, &str)] = &[
        (0, Opcode::InvalidOpcode, "EW_INVALID_OPCODE"),
        (1, Opcode::Ret, "EW_RET"),
        (2, Opcode::Nop, "EW_NOP"),
        (3, Opcode::Abort, "EW_ABORT"),
        (4, Opcode::Quit, "EW_QUIT"),
        (5, Opcode::Call, "EW_CALL"),
        (6, Opcode::UpdateText, "EW_UPDATETEXT"),
        (7, Opcode::Sleep, "EW_SLEEP"),
        (8, Opcode::BringToFront, "EW_BRINGTOFRONT"),
        (9, Opcode::ChDetailsView, "EW_CHDETAILSVIEW"),
        (10, Opcode::SetFileAttributes, "EW_SETFILEATTRIBUTES"),
        (11, Opcode::CreateDir, "EW_CREATEDIR"),
        (12, Opcode::IfFileExists, "EW_IFFILEEXISTS"),
        (13, Opcode::SetFlag, "EW_SETFLAG"),
        (14, Opcode::IfFlag, "EW_IFFLAG"),
        (15, Opcode::GetFlag, "EW_GETFLAG"),
        (16, Opcode::Rename, "EW_RENAME"),
        (17, Opcode::GetFullPathName, "EW_GETFULLPATHNAME"),
        (18, Opcode::SearchPath, "EW_SEARCHPATH"),
        (19, Opcode::GetTempFileName, "EW_GETTEMPFILENAME"),
        (20, Opcode::ExtractFile, "EW_EXTRACTFILE"),
        (21, Opcode::DeleteFile, "EW_DELETEFILE"),
        (22, Opcode::MessageBox, "EW_MESSAGEBOX"),
        (23, Opcode::RmDir, "EW_RMDIR"),
        (24, Opcode::StrLen, "EW_STRLEN"),
        (25, Opcode::AssignVar, "EW_ASSIGNVAR"),
        (26, Opcode::StrCmp, "EW_STRCMP"),
        (27, Opcode::ReadEnvStr, "EW_READENVSTR"),
        (28, Opcode::IntCmp, "EW_INTCMP"),
        (29, Opcode::IntOp, "EW_INTOP"),
        (30, Opcode::IntFmt, "EW_INTFMT"),
        (31, Opcode::PushPop, "EW_PUSHPOP"),
        (32, Opcode::FindWindow, "EW_FINDWINDOW"),
        (33, Opcode::SendMessage, "EW_SENDMESSAGE"),
        (34, Opcode::IsWindow, "EW_ISWINDOW"),
        (35, Opcode::GetDlgItem, "EW_GETDLGITEM"),
        (36, Opcode::SetCtlColors, "EW_SETCTLCOLORS"),
        (37, Opcode::LoadAndSetImage, "EW_LOADANDSETIMAGE"),
        (38, Opcode::CreateFont, "EW_CREATEFONT"),
        (39, Opcode::ShowWindow, "EW_SHOWWINDOW"),
        (40, Opcode::ShellExec, "EW_SHELLEXEC"),
        (41, Opcode::Execute, "EW_EXECUTE"),
        (42, Opcode::GetFileTime, "EW_GETFILETIME"),
        (43, Opcode::GetDllVersion, "EW_GETDLLVERSION"),
        (44, Opcode::RegisterDll, "EW_REGISTERDLL"),
        (45, Opcode::CreateShortcut, "EW_CREATESHORTCUT"),
        (46, Opcode::CopyFiles, "EW_COPYFILES"),
        (47, Opcode::Reboot, "EW_REBOOT"),
        (48, Opcode::WriteIni, "EW_WRITEINI"),
        (49, Opcode::ReadIniStr, "EW_READINISTR"),
        (50, Opcode::DelReg, "EW_DELREG"),
        (51, Opcode::WriteReg, "EW_WRITEREG"),
        (52, Opcode::ReadRegStr, "EW_READREGSTR"),
        (53, Opcode::RegEnum, "EW_REGENUM"),
        (54, Opcode::FClose, "EW_FCLOSE"),
        (55, Opcode::FOpen, "EW_FOPEN"),
        (56, Opcode::FPuts, "EW_FPUTS"),
        (57, Opcode::FGets, "EW_FGETS"),
        (58, Opcode::FSeek, "EW_FSEEK"),
        (59, Opcode::FindClose, "EW_FINDCLOSE"),
        (60, Opcode::FindNext, "EW_FINDNEXT"),
        (61, Opcode::FindFirst, "EW_FINDFIRST"),
        (62, Opcode::WriteUninstaller, "EW_WRITEUNINSTALLER"),
        (63, Opcode::SectionSet, "EW_SECTIONSET"),
        (64, Opcode::InstTypeSet, "EW_INSTTYPESET"),
        (65, Opcode::GetOsInfo, "EW_GETOSINFO"),
        (66, Opcode::ReservedOpcode, "EW_RESERVEDOPCODE"),
        (67, Opcode::LockWindow, "EW_LOCKWINDOW"),
        (68, Opcode::FPutWs, "EW_FPUTWS"),
        (69, Opcode::FGetWs, "EW_FGETWS"),
        (70, Opcode::GetLabelAddr, "EW_GETLABELADDR"),
        (71, Opcode::GetFunctionAddr, "EW_GETFUNCTIONADDR"),
    ];

    assert_eq!(expected.len(), 72);
    for &(disc, op, name) in expected {
        assert_eq!(op.to_u32(), disc);
        assert_eq!(u32::from(op), disc);
        assert_eq!(Opcode::from_u32(disc), Some(op));
        assert_eq!(Opcode::try_from(disc), Ok(op));
        assert_eq!(op.nsis_name(), name);
    }

    assert_eq!(EW_WRITEUNINSTALLER, 62);
    assert_eq!(EW_SECTIONSET, 63);
    assert_eq!(EW_LOCKWINDOW, 67);
    assert_eq!(EW_FPUTWS, 68);
    assert_eq!(EW_FGETWS, 69);
    assert!(Opcode::FPutWs.is_unicode_only());
    assert!(Opcode::FGetWs.is_unicode_only());
    assert!(!Opcode::LockWindow.is_unicode_only());
    assert!(Opcode::GetLabelAddr.is_compiler_only());
    assert!(Opcode::GetFunctionAddr.is_compiler_only());

    assert_eq!(Opcode::from_u32(72), None);
    assert_eq!(Opcode::try_from(72), Err(FormatError::UnknownOpcode(72)));
    assert_eq!(Opcode::from_u32(u32::MAX), None);
}

#[test]
fn entry_page_section_ctlcolors_bgfont_langtable_roundtrips() {
    // Entry
    let entry = Entry::new(Opcode::ExtractFile, [0x0500_0090, 86, 0, -1262704640, 30906839, -37]);
    let eb = entry.to_le_bytes();
    assert_eq!(eb.len(), 28);
    assert_eq!(Entry::from_le_bytes(&eb).unwrap(), entry);
    let mut bad_entry = eb;
    bad_entry[0..4].copy_from_slice(&999u32.to_le_bytes());
    assert_eq!(Entry::from_le_bytes(&bad_entry), Err(FormatError::UnknownOpcode(999)));

    // Page
    let page = Page {
        dlg_id: 103,
        wndproc_id: PWP_DIR,
        prefunc: -1,
        showfunc: 4,
        leavefunc: 8,
        flags: PF_NEXT_ENABLE | PF_CANCEL_ENABLE | PF_BACK_SHOW,
        caption: -40,
        back: -45,
        next: -46,
        clicknext: -47,
        cancel: -39,
        parms: [-41, -42, -43, -44, 21],
    };
    assert_eq!(page.wndproc(), Some(PageWndProc::Dir));
    let pb = page.to_le_bytes();
    assert_eq!(pb.len(), 64);
    assert_eq!(Page::from_le_bytes(&pb).unwrap(), page);

    // Section (Unicode & ANSI)
    let sec = Section {
        name_ptr: 74,
        install_types: 0xFFFF_FFFF,
        flags: SF_SELECTED | SF_RO | SF_BOLD,
        code: 10,
        code_size: 25,
        size_kb: 128,
    };
    let su = sec.to_le_bytes_unicode();
    assert_eq!(su.len(), 2072);
    assert!(su[24..].iter().all(|&b| b == 0));
    assert_eq!(Section::from_le_bytes_unicode(&su).unwrap(), sec);

    let sa = sec.to_le_bytes_ansi();
    assert_eq!(sa.len(), 1048);
    assert!(sa[24..].iter().all(|&b| b == 0));
    assert_eq!(Section::from_le_bytes_ansi(&sa).unwrap(), sec);

    let su_named = sec.to_le_bytes_unicode_with_name("Core");
    assert_eq!(&su_named[24..34], b"C\0o\0r\0e\0\0\0");
    assert_eq!(Section::from_le_bytes_unicode(&su_named).unwrap(), sec);

    // CtlColors (32-bit vs 64-bit layout swap)
    let cc = CtlColors {
        text: 0x00FF_0000,
        bkc: 0x0000_FFFF,
        lb_style: BS_SOLID,
        bkb: 0,
        bkmode: OPAQUE,
        flags: CC_TEXT | CC_BK | CC_BKB,
    };
    let cc32 = cc.to_le_bytes();
    assert_eq!(cc32.len(), 24);
    assert_eq!(CtlColors::from_le_bytes(&cc32).unwrap(), cc);

    let cc64 = cc.to_le_bytes_64();
    assert_eq!(cc64.len(), 28);
    // In 64-bit layout, bytes 8..16 are `bkb` (i64) and bytes 16..20 are `lb_style` (u32).
    assert_eq!(i64::from_le_bytes(cc64[8..16].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(cc64[16..20].try_into().unwrap()), BS_SOLID);
    assert_eq!(CtlColors::from_le_bytes_64(&cc64).unwrap(), cc);

    // BgFont (Unicode 92B & ANSI 60B)
    let font = BgFont::default();
    assert_eq!(font.height, 40);
    assert_eq!(font.weight, FW_BOLD);
    assert_eq!(font.italic, 1);
    assert_eq!(font.face_name, "Times New Roman");

    let fu = font.to_le_bytes_unicode();
    assert_eq!(fu.len(), 92);
    assert_eq!(BgFont::from_le_bytes_unicode(&fu).unwrap(), font);

    let fa = font.to_le_bytes_ansi();
    assert_eq!(fa.len(), 60);
    assert_eq!(BgFont::from_le_bytes_ansi(&fa).unwrap(), font);

    // Long face name must truncate to LF_FACESIZE - 1 (31) with trailing NUL.
    let mut long_font = font.clone();
    long_font.face_name = "A".repeat(40);
    let fu_long = long_font.to_le_bytes_unicode();
    assert_eq!(&fu_long[90..92], &[0, 0]);
    assert_eq!(BgFont::from_le_bytes_unicode(&fu_long).unwrap().face_name.len(), 31);
    let fa_long = long_font.to_le_bytes_ansi();
    assert_eq!(fa_long[59], 0);
    assert_eq!(BgFont::from_le_bytes_ansi(&fa_long).unwrap().face_name.len(), 31);

    // LangTable
    let lt = LangTable {
        lang_id: NSIS_DEFAULT_LANG,
        dlg_offset: 0,
        rtl: 0,
        strings: vec![10, 20, 30, 40],
    };
    assert_eq!(lt.byte_size(), 26);
    assert_eq!(lang_str_tab_index(LANG_BRANDING), Some(0));
    assert_eq!(lang_str_tab_index(LANG_GIGA), Some(35));
    assert_eq!(lang_str_tab_index(0), None);
    let ltb = lt.to_le_bytes();
    assert_eq!(LangTable::from_le_bytes(&ltb, 26).unwrap(), lt);
}

#[test]
fn exec_flags_repr_c_layout_and_roundtrip() {
    assert_eq!(offset_of!(ExecFlags, autoclose), 0);
    assert_eq!(offset_of!(ExecFlags, all_user_var), 4);
    assert_eq!(offset_of!(ExecFlags, exec_error), 8);
    assert_eq!(offset_of!(ExecFlags, abort), 12);
    assert_eq!(offset_of!(ExecFlags, exec_reboot), 16);
    assert_eq!(offset_of!(ExecFlags, reboot_called), 20);
    assert_eq!(offset_of!(ExecFlags, cur_insttype), 24);
    assert_eq!(offset_of!(ExecFlags, plugin_api_version), 28);
    assert_eq!(offset_of!(ExecFlags, silent), 32);
    assert_eq!(offset_of!(ExecFlags, instdir_error), 36);
    assert_eq!(offset_of!(ExecFlags, rtl), 40);
    assert_eq!(offset_of!(ExecFlags, errlvl), 44);
    assert_eq!(offset_of!(ExecFlags, alter_reg_view), 48);
    assert_eq!(offset_of!(ExecFlags, status_update), 52);

    let mut flags = ExecFlags::default();
    assert_eq!(flags.plugin_api_version, NSISPIAPIVER_CURR);
    for id in 0..14u32 {
        let fid = ExecFlagId::from_u32(id).unwrap();
        flags.set_field(fid, (id as i32) * 10 - 5);
        assert_eq!(flags.get_field(fid), (id as i32) * 10 - 5);
    }
    assert_eq!(ExecFlagId::from_u32(14), None);

    let bytes = flags.to_le_bytes();
    assert_eq!(bytes.len(), 56);
    assert_eq!(ExecFlags::from_le_bytes(&bytes).unwrap(), flags);
}

#[test]
fn nsis_string_codes_short_encoding_and_vars() {
    assert_eq!(NS_CODES_START, 0x01);
    assert_eq!(NS_LANG_CODE, 0x01);
    assert_eq!(NS_SHELL_CODE, 0x02);
    assert_eq!(NS_VAR_CODE, 0x03);
    assert_eq!(NS_SKIP_CODE, 0x04);
    assert_eq!(MAX_CODED, 0x3FFF);

    // Exhaustively test every valid coded short 0..=0x3FFF.
    for val in 0..=MAX_CODED {
        let encoded = code_short(val).unwrap();
        let [lo, hi] = encoded.to_le_bytes();
        assert_ne!(lo, 0, "lo byte must never be NUL for val={val}");
        assert_ne!(hi, 0, "hi byte must never be NUL for val={val}");
        assert_eq!(lo & 0x80, 0x80);
        assert_eq!(hi & 0x80, 0x80);
        assert_eq!(decode_short(lo, hi), val);
        assert_eq!(decode_short_u16(encoded), val);
    }
    assert_eq!(
        code_short(MAX_CODED + 1),
        Err(FormatError::CodedValueOutOfRange(0x4000))
    );

    // Specific known values observed in makensis.exe output:
    assert_eq!(code_short(INST_INSTDIR).unwrap(), 0x8095);
    assert_eq!(code_short(36).unwrap(), 0x80A4);

    // Built-in variables.
    assert_eq!(INST_0, 0);
    assert_eq!(INST_9, 9);
    assert_eq!(INST_R0, 10);
    assert_eq!(INST_R9, 19);
    assert_eq!(INST_CMDLINE, 20);
    assert_eq!(INST_INSTDIR, 21);
    assert_eq!(INST_OUTDIR, 22);
    assert_eq!(INST_EXEDIR, 23);
    assert_eq!(INST_LANG, 24);
    assert_eq!(INST_LAST, 25);
    assert_eq!(INST_TEMP, 25);
    assert_eq!(INST_PLUGINSDIR, 26);
    assert_eq!(INST_EXEPATH, 27);
    assert_eq!(INST_EXEFILE, 28);
    assert_eq!(INST_HWNDPARENT, 29);
    assert_eq!(INST_CLICK, 30);
    assert_eq!(INST_OUTDIR_ORIG, 31);
    assert_eq!(INST_BASE_VARS_NUM, 32);

    for i in 0..INST_BASE_VARS_NUM {
        let name = builtin_var_name(i).unwrap();
        assert_eq!(builtin_var_index(name), Some(i));
        assert_eq!(builtin_var_index(&name.to_lowercase()), Some(i));
    }
    assert_eq!(builtin_var_index("nonexistent"), None);
    assert_eq!(builtin_var_name(32), None);
}

#[test]
fn nsis_string_encode_decode_unicode_and_ansi() {
    // Exact byte match against makensis.exe for `$INSTDIR $DESKTOP $(MyLang)` (lang idx 36).
    let tokens = vec![
        NsisToken::Var(INST_INSTDIR),
        NsisToken::Literal(" ".into()),
        NsisToken::Shell {
            current_user: 0x10,
            all_users: 0x19,
        },
        NsisToken::Literal(" ".into()),
        NsisToken::LangString(36),
    ];

    let ansi = encode_nsis_string_ansi(&tokens).unwrap();
    assert_eq!(
        ansi,
        vec![0x03, 0x95, 0x80, 0x20, 0x02, 0x10, 0x19, 0x20, 0x01, 0xA4, 0x80]
    );
    assert_eq!(decode_nsis_string_ansi(&ansi).unwrap(), tokens);

    let uni = encode_nsis_string_unicode(&tokens).unwrap();
    assert_eq!(
        uni,
        vec![
            0x03, 0x00, 0x95, 0x80, // NS_VAR_CODE + CODE_SHORT(21)
            0x20, 0x00, // ' '
            0x02, 0x00, 0x10, 0x19, // NS_SHELL_CODE + MAKEWORD(0x10, 0x19)
            0x20, 0x00, // ' '
            0x01, 0x00, 0xA4, 0x80, // NS_LANG_CODE + CODE_SHORT(36)
        ]
    );
    assert_eq!(decode_nsis_string_unicode(&uni).unwrap(), tokens);

    // Control characters 0x01..=0x04 must be escaped with NS_SKIP_CODE (0x04).
    let ctrl_tokens = vec![NsisToken::Literal("\x01\x02\x03\x04ok".into())];
    let ansi_ctrl = encode_nsis_string_ansi(&ctrl_tokens).unwrap();
    assert_eq!(
        ansi_ctrl,
        vec![0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x04, 0x04, b'o', b'k']
    );
    assert_eq!(decode_nsis_string_ansi(&ansi_ctrl).unwrap(), ctrl_tokens);

    let uni_ctrl = encode_nsis_string_unicode(&ctrl_tokens).unwrap();
    assert_eq!(
        uni_ctrl,
        vec![
            0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02, 0x00, 0x04, 0x00, 0x03, 0x00, 0x04, 0x00,
            0x04, 0x00, b'o', 0x00, b'k', 0x00,
        ]
    );
    assert_eq!(decode_nsis_string_unicode(&uni_ctrl).unwrap(), ctrl_tokens);

    // Full Unicode characters including surrogate pair (emoji) and Cyrillic.
    let rich = vec![
        NsisToken::Literal("Привет 🌍 €".into()),
        NsisToken::Var(42),
    ];
    let rich_uni = encode_nsis_string_unicode(&rich).unwrap();
    assert_eq!(decode_nsis_string_unicode(&rich_uni).unwrap(), rich);

    // Windows-1252 extended ANSI (€, é, ß) and Windows-1251 Cyrillic.
    let w1252 = vec![NsisToken::Literal("Café 10€ ß".into())];
    let w1252_bytes = encode_nsis_string_ansi(&w1252).unwrap();
    assert_eq!(decode_nsis_string_ansi(&w1252_bytes).unwrap(), w1252);

    let w1251 = vec![NsisToken::Literal("Привет".into()), NsisToken::Var(0)];
    let w1251_bytes = encode_nsis_string_ansi_with_encoding(&w1251, WINDOWS_1251).unwrap();
    assert_eq!(
        decode_nsis_string_ansi_with_encoding(&w1251_bytes, WINDOWS_1251).unwrap(),
        w1251
    );

    // Unmappable Cyrillic in Windows-1252 returns AnsiEncodingFailed.
    assert!(matches!(
        encode_nsis_string_ansi(&[NsisToken::Literal("Привет".into())]),
        Err(FormatError::AnsiEncodingFailed { .. })
    ));

    // Embedded NUL rejected.
    assert_eq!(
        encode_nsis_string_unicode(&[NsisToken::Literal("a\0b".into())]),
        Err(FormatError::EmbeddedNull)
    );
    assert_eq!(
        encode_nsis_string_ansi(&[NsisToken::Literal("a\0b".into())]),
        Err(FormatError::EmbeddedNull)
    );

    // Decoding stops cleanly at NUL terminator.
    let mut nul_terminated = ansi.clone();
    nul_terminated.push(0);
    nul_terminated.extend_from_slice(b"IGNORED");
    assert_eq!(decode_nsis_string_ansi(&nul_terminated).unwrap(), tokens);

    let mut uni_nul = uni.clone();
    uni_nul.extend_from_slice(&[0, 0, b'X', 0]);
    assert_eq!(decode_nsis_string_unicode(&uni_nul).unwrap(), tokens);

    // Truncated escape sequence errors.
    assert_eq!(
        decode_nsis_string_ansi(&[NS_VAR_CODE, 0x95]),
        Err(FormatError::TruncatedEscapeSequence { code: NS_VAR_CODE })
    );
    assert_eq!(
        decode_nsis_string_unicode(&[NS_SKIP_CODE, 0x00]),
        Err(FormatError::TruncatedEscapeSequence { code: NS_SKIP_CODE })
    );
    assert_eq!(
        decode_nsis_string_unicode(&[0x41, 0x00, 0x42]),
        Err(FormatError::OddUnicodeByteLength(3))
    );
}

#[test]
fn string_table_dedup_unicode_and_ansi() {
    for unicode in [true, false] {
        let mut st = StringTable::new(unicode);
        // Empty string is always offset 0.
        assert_eq!(st.add_tokens(&[]).unwrap(), 0);
        assert_eq!(st.get_tokens(0).unwrap(), vec![]);

        let full = st
            .add_tokens(&[NsisToken::Literal("C:\\Program Files\\App".into())])
            .unwrap();
        assert_eq!(full, 1);

        // Exact duplicate returns the same offset.
        let dup = st
            .add_tokens(&[NsisToken::Literal("C:\\Program Files\\App".into())])
            .unwrap();
        assert_eq!(dup, full);

        // Suffix "App" deduplicates into the tail of "C:\\Program Files\\App".
        let suffix = st.add_tokens(&[NsisToken::Literal("App".into())]).unwrap();
        assert_eq!(suffix, full + ("C:\\Program Files\\".len() as u32));
        assert_eq!(
            st.get_tokens(suffix).unwrap(),
            vec![NsisToken::Literal("App".into())]
        );
    }
}

#[test]
fn nsis_crc32_matches_reference_c_implementation() {
    assert_eq!(nsis_crc32(0, b""), 0);
    assert_eq!(nsis_crc32(0, b"123456789"), 0xCBF4_3926);
    assert_eq!(nsis_crc32(0, b"123456789"), reference_nsis_crc32(0, b"123456789"));

    // Streaming / seeded equivalence across chunks.
    let sample: Vec<u8> = (0..1024).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    let one_shot = nsis_crc32(0, &sample);
    assert_eq!(one_shot, reference_nsis_crc32(0, &sample));

    let part1 = nsis_crc32(0, &sample[..333]);
    let part2 = nsis_crc32(part1, &sample[333..777]);
    let part3 = nsis_crc32(part2, &sample[777..]);
    assert_eq!(part3, one_shot);
    assert_eq!(
        nsis_crc32(0x1234_5678, &sample[10..99]),
        reference_nsis_crc32(0x1234_5678, &sample[10..99])
    );
}

#[test]
fn parse_installer_overlay_synthetic_cases() {
    // Build a minimal synthetic installer: 1024-byte PE stub + FirstHeader + 64B payload + 4B CRC.
    let build_exe = |flags: u32, payload: &[u8], append_crc: bool| -> Vec<u8> {
        let mut exe = vec![0xAAu8; 1024];
        // Distinct first 512 bytes (excluded from CRC).
        exe[0..2].copy_from_slice(b"MZ");
        let total = (FIRST_HEADER_SIZE + payload.len() + if append_crc { 4 } else { 0 }) as u32;
        let fh = FirstHeader::new(flags, 300, total);
        exe.extend_from_slice(&fh.to_le_bytes());
        exe.extend_from_slice(payload);
        if append_crc {
            let crc = compute_installer_crc32(&exe).unwrap();
            exe.extend_from_slice(&crc.to_le_bytes());
        }
        exe
    };

    let payload = b"synthetic-compressed-header-and-datablock";
    let exe = build_exe(0, payload, true);
    let parsed = parse_installer_overlay(&exe).unwrap();
    assert_eq!(parsed.overlay_offset, 1024);
    assert_eq!(parsed.data_offset, 1024 + 28);
    assert_eq!(parsed.payload(&exe), payload);
    assert_eq!(parsed.overlay_end, exe.len());
    assert!(!parsed.has_trailing_data(&exe));
    assert!(parsed.crc32.is_some());

    // Modifying bytes in 0..512 must NOT break standard NSIS CRC.
    let mut signed_header = exe.clone();
    signed_header[128] ^= 0xFF;
    assert_eq!(
        parse_installer_overlay(&signed_header).unwrap().crc32,
        parsed.crc32
    );

    // Appending Authenticode trailing bytes after overlay_end must STILL pass.
    let mut with_sig = exe.clone();
    with_sig.extend_from_slice(&[0x55; 128]);
    let parsed_sig = parse_installer_overlay(&with_sig).unwrap();
    assert!(parsed_sig.has_trailing_data(&with_sig));
    assert_eq!(parsed_sig.overlay_end, exe.len());
    assert_eq!(parsed_sig.crc32, parsed.crc32);

    // Flipping a byte in 512..crc_offset must fail with CrcMismatch.
    let mut corrupted = exe.clone();
    corrupted[600] ^= 0x01;
    assert!(matches!(
        parse_installer_overlay(&corrupted),
        Err(FormatError::CrcMismatch { .. })
    ));

    // FH_FLAGS_NO_CRC skips CRC validation.
    let no_crc_exe = build_exe(FH_FLAGS_NO_CRC, payload, false);
    let parsed_no_crc = parse_installer_overlay(&no_crc_exe).unwrap();
    assert_eq!(parsed_no_crc.crc32, None);
    assert_eq!(parsed_no_crc.crc_offset, None);
    assert_eq!(parsed_no_crc.payload(&no_crc_exe), payload);

    // FH_FLAGS_NO_CRC | FH_FLAGS_FORCE_CRC enforces CRC.
    let force_crc_exe = build_exe(FH_FLAGS_NO_CRC | FH_FLAGS_FORCE_CRC, payload, true);
    assert!(parse_installer_overlay(&force_crc_exe).unwrap().crc32.is_some());

    // FirstHeader at offset 0 is never valid in NSIS.
    let mut at_zero = vec![0u8; 1024];
    at_zero[..28].copy_from_slice(&FirstHeader::new(FH_FLAGS_NO_CRC, 300, 64).to_le_bytes());
    assert_eq!(
        parse_installer_overlay(&at_zero),
        Err(FormatError::HeaderNotFound)
    );

    // Truncated overlay fails with InvalidOverlayLength.
    let truncated = &exe[..exe.len() - 5];
    assert!(matches!(
        parse_installer_overlay(truncated),
        Err(FormatError::InvalidOverlayLength { .. })
    ));
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_header_buffer(
    is_64bit: bool,
    unicode: bool,
    mut header: CommonHeader,
    pages: &[Page],
    sections: &[Section],
    entries: &[Entry],
    strings_raw: &[u8],
    lang_tables: &[LangTable],
    ctl_colors: &[CtlColors],
    emit_ctlcolors_num: bool,
    bg_font: Option<&BgFont>,
) -> Vec<u8> {
    let hdr_size = if is_64bit {
        COMMON_HEADER_SIZE_64
    } else {
        COMMON_HEADER_SIZE
    };
    let mut blocks_buf = Vec::new();

    *header.block_mut(BlockKind::Pages) = BlockHeader {
        offset: (hdr_size + blocks_buf.len()) as u32,
        num: pages.len() as u32,
    };
    for p in pages {
        blocks_buf.extend_from_slice(&p.to_le_bytes());
    }

    *header.block_mut(BlockKind::Sections) = BlockHeader {
        offset: (hdr_size + blocks_buf.len()) as u32,
        num: sections.len() as u32,
    };
    for s in sections {
        blocks_buf.extend_from_slice(&s.to_le_bytes(unicode));
    }

    *header.block_mut(BlockKind::Entries) = BlockHeader {
        offset: (hdr_size + blocks_buf.len()) as u32,
        num: entries.len() as u32,
    };
    for e in entries {
        blocks_buf.extend_from_slice(&e.to_le_bytes());
    }

    *header.block_mut(BlockKind::Strings) = BlockHeader {
        offset: (hdr_size + blocks_buf.len()) as u32,
        num: 0,
    };
    blocks_buf.extend_from_slice(strings_raw);

    *header.block_mut(BlockKind::LangTables) = BlockHeader {
        offset: (hdr_size + blocks_buf.len()) as u32,
        num: lang_tables.len() as u32,
    };
    if let Some(first) = lang_tables.first() {
        header.langtable_size = first.byte_size() as u32;
    }
    for lt in lang_tables {
        blocks_buf.extend_from_slice(&lt.to_le_bytes());
    }

    *header.block_mut(BlockKind::CtlColors) = BlockHeader {
        offset: (hdr_size + blocks_buf.len()) as u32,
        num: if emit_ctlcolors_num {
            ctl_colors.len() as u32
        } else {
            0
        },
    };
    for cc in ctl_colors {
        if is_64bit {
            blocks_buf.extend_from_slice(&cc.to_le_bytes_64());
        } else {
            blocks_buf.extend_from_slice(&cc.to_le_bytes());
        }
    }

    if let Some(font) = bg_font {
        *header.block_mut(BlockKind::BgFont) = BlockHeader {
            offset: (hdr_size + blocks_buf.len()) as u32,
            num: 0,
        };
        blocks_buf.extend_from_slice(&font.to_le_bytes(unicode));
    }

    let mut out = Vec::with_capacity(hdr_size + blocks_buf.len());
    if is_64bit {
        out.extend_from_slice(&header.to_le_bytes_64());
    } else {
        out.extend_from_slice(&header.to_le_bytes());
    }
    out.extend_from_slice(&blocks_buf);
    out
}

#[test]
fn parsed_header_blocks_64bit_bggradient_with_zero_ctlcolors_num() {
    // Regression test for Review A C3:
    // Upstream makensis.exe emits `NB_CTLCOLORS.num == 0` and sets
    // `NB_CTLCOLORS.offset == NB_BGFONT.offset` when BGGradient is enabled without SetCtlColors.
    // On 64-bit targets, misreading `LOGFONTW` bytes as `ctlcolors64` previously panicked or failed
    // with `FormatError::BrushValueOverflow` because bytes 8..16 (`escapement`/`orientation`) were
    // interpreted as a 64-bit `bkb` handle.
    let mut hdr = CommonHeader::installer_default();
    hdr.bg_color1 = 0x0080_0000;
    hdr.bg_color2 = 0x0000_0000;
    hdr.bg_textcolor = 0x00FF_FFFF;

    let page = Page {
        dlg_id: 103,
        wndproc_id: PWP_DIR,
        flags: PF_NEXT_ENABLE | PF_CANCEL_ENABLE,
        ..Page::default()
    };
    let section = Section {
        name_ptr: 1,
        install_types: 1,
        flags: SF_SELECTED,
        code: 0,
        code_size: 2,
        size_kb: 4,
    };
    let entries = vec![
        Entry::new(Opcode::Nop, [0; 6]),
        Entry::new(Opcode::Ret, [0; 6]),
    ];
    let mut st = StringTable::new(true);
    let _ = st.add_tokens(&[NsisToken::Literal("Core".into())]).unwrap();
    let lt = LangTable {
        lang_id: NSIS_DEFAULT_LANG,
        dlg_offset: 0,
        rtl: 0,
        strings: vec![0, 1, 1],
    };
    // Give `orientation = 1` so `i64::from_le_bytes(logfont[8..16]) = 1 << 32 > i32::MAX`,
    // guaranteeing `BrushValueOverflow` if `LOGFONTW` were mistakenly parsed as `CtlColors`.
    let font = BgFont {
        height: 24,
        width: 0,
        escapement: 0,
        orientation: 1,
        weight: FW_BOLD,
        italic: 1,
        face_name: "Segoe UI".into(),
        ..BgFont::default()
    };

    let buf = build_synthetic_header_buffer(
        true,
        true,
        hdr.clone(),
        &[page],
        &[section],
        &entries,
        st.as_bytes(),
        std::slice::from_ref(&lt),
        &[],
        false, // makensis-style NB_CTLCOLORS.num == 0
        Some(&font),
    );

    let parsed = ParsedHeaderBlocks::parse(&buf, true, true).unwrap();
    assert_eq!(
        parsed.header.block(BlockKind::CtlColors).num,
        0,
        "expected makensis-style num == 0"
    );
    assert_eq!(
        parsed.header.block(BlockKind::CtlColors).offset,
        parsed.header.block(BlockKind::BgFont).offset
    );
    assert!(parsed.ctl_colors.is_empty());
    assert_eq!(parsed.bg_font.as_ref(), Some(&font));
    assert_eq!(parsed.pages, vec![page]);
    assert_eq!(parsed.sections, vec![section]);
    assert_eq!(parsed.entries, entries);
    assert_eq!(parsed.strings_raw, st.as_bytes());
    assert_eq!(parsed.lang_tables, vec![lt.clone()]);

    // Also verify 64-bit BGGradient WITH 2 SetCtlColors and `NB_CTLCOLORS.num == 0` (makensis)
    // AND `NB_CTLCOLORS.num == 2` (RSIS).
    let colors = vec![
        CtlColors {
            text: 0x00FF_0000,
            bkc: 0x0000_FFFF,
            lb_style: BS_SOLID,
            bkb: 0,
            bkmode: OPAQUE,
            flags: CC_TEXT | CC_BK | CC_BKB,
        },
        CtlColors {
            text: 0x0000_FF00,
            bkc: 0x0010_2030,
            lb_style: BS_NULL,
            bkb: 0,
            bkmode: TRANSPARENT,
            flags: CC_TEXT,
        },
    ];
    for emit_num in [false, true] {
        let buf_cc = build_synthetic_header_buffer(
            true,
            true,
            hdr.clone(),
            &[page],
            &[section],
            &entries,
            st.as_bytes(),
            std::slice::from_ref(&lt),
            &colors,
            emit_num,
            Some(&font),
        );
        let parsed_cc = ParsedHeaderBlocks::parse(&buf_cc, true, true).unwrap();
        assert_eq!(parsed_cc.ctl_colors, colors);
        assert_eq!(parsed_cc.bg_font.as_ref(), Some(&font));
    }

    // Verify guard `bg_off >= min_hdr_size`: when `has_bg_gradient()` is true but
    // `NB_BGFONT.offset == 0`, `bg_font` must be `None` (never parse CommonHeader bytes as BgFont).
    let buf_no_bgfont = build_synthetic_header_buffer(
        true,
        true,
        hdr,
        &[page],
        &[section],
        &entries,
        st.as_bytes(),
        &[lt],
        &[],
        false,
        None,
    );
    let parsed_no_bgfont = ParsedHeaderBlocks::parse(&buf_no_bgfont, true, true).unwrap();
    assert_eq!(parsed_no_bgfont.header.block(BlockKind::BgFont).offset, 0);
    assert_eq!(parsed_no_bgfont.bg_font, None);
    assert!(parsed_no_bgfont.ctl_colors.is_empty());
}

#[test]
fn parsed_header_blocks_rejects_corrupt_and_truncated_headers_without_panicking() {
    // 1. Empty / too-short buffers
    assert!(matches!(
        ParsedHeaderBlocks::parse(&[], false, true),
        Err(FormatError::BufferTooShort {
            expected: COMMON_HEADER_SIZE,
            actual: 0
        })
    ));
    assert!(matches!(
        ParsedHeaderBlocks::parse(&vec![0u8; COMMON_HEADER_SIZE_64 - 1], true, true),
        Err(FormatError::BufferTooShort {
            expected: COMMON_HEADER_SIZE_64,
            actual: 331
        })
    ));

    // 2. Block offset past end of buffer
    let mut hdr = CommonHeader::installer_default();
    hdr.block_mut(BlockKind::Pages).offset = 9999;
    assert!(matches!(
        ParsedHeaderBlocks::parse(&hdr.to_le_bytes(), false, true),
        Err(FormatError::InvalidBlockBounds {
            block: BlockKind::Pages,
            ..
        })
    ));

    // 3. Block offset inside CommonHeader (`0 < offset < min_hdr_size`)
    let mut hdr_inside = CommonHeader::installer_default();
    hdr_inside.block_mut(BlockKind::Strings).offset = 16;
    assert!(matches!(
        ParsedHeaderBlocks::parse(&hdr_inside.to_le_bytes(), false, true),
        Err(FormatError::InvalidBlockBounds {
            block: BlockKind::Strings,
            ..
        })
    ));
    // 32-bit header offset (300) rejected when parsed as 64-bit (min_hdr_size = 332)
    let mut hdr_300 = CommonHeader::installer_default();
    hdr_300.block_mut(BlockKind::Pages).offset = COMMON_HEADER_SIZE as u32;
    assert!(matches!(
        ParsedHeaderBlocks::parse(&hdr_300.to_le_bytes_64(), true, true),
        Err(FormatError::InvalidBlockBounds {
            block: BlockKind::Pages,
            ..
        })
    ));

    // 4. Huge `num = u32::MAX` (must fail with checked arithmetic before any Vec allocation!)
    for kind in [
        BlockKind::Pages,
        BlockKind::Sections,
        BlockKind::Entries,
        BlockKind::LangTables,
        BlockKind::CtlColors,
    ] {
        let mut h = CommonHeader::installer_default();
        h.langtable_size = LANG_TABLE_HEADER_SIZE as u32;
        *h.block_mut(kind) = BlockHeader {
            offset: COMMON_HEADER_SIZE as u32,
            num: u32::MAX,
        };
        assert!(
            matches!(
                ParsedHeaderBlocks::parse(&h.to_le_bytes(), false, true),
                Err(FormatError::InvalidBlockBounds { block, .. }) if block == kind
            ),
            "expected InvalidBlockBounds for {kind:?} with num=u32::MAX"
        );
    }

    // 5. `num > 0` with `offset == 0`
    let mut hdr_zero_off = CommonHeader::installer_default();
    *hdr_zero_off.block_mut(BlockKind::Entries) = BlockHeader { offset: 0, num: 1 };
    assert!(matches!(
        ParsedHeaderBlocks::parse(&hdr_zero_off.to_le_bytes(), false, true),
        Err(FormatError::InvalidBlockBounds {
            block: BlockKind::Entries,
            ..
        })
    ));

    // 6. Invalid `langtable_size` when `NB_LANGTABLES.num > 0`
    let mut hdr_bad_lt = CommonHeader::installer_default();
    hdr_bad_lt.langtable_size = 12; // not 10 + 4*k
    *hdr_bad_lt.block_mut(BlockKind::LangTables) = BlockHeader {
        offset: COMMON_HEADER_SIZE as u32,
        num: 1,
    };
    let mut buf_bad_lt = hdr_bad_lt.to_le_bytes().to_vec();
    buf_bad_lt.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        ParsedHeaderBlocks::parse(&buf_bad_lt, false, true),
        Err(FormatError::InvalidLangTableSize(12))
    );

    // 7. Truncated BgFont when BGGradient is active
    let mut hdr_trunc_bg = CommonHeader::installer_default();
    hdr_trunc_bg.bg_color1 = 0x0011_2233;
    *hdr_trunc_bg.block_mut(BlockKind::CtlColors) = BlockHeader {
        offset: COMMON_HEADER_SIZE as u32,
        num: 0,
    };
    *hdr_trunc_bg.block_mut(BlockKind::BgFont) = BlockHeader {
        offset: COMMON_HEADER_SIZE as u32,
        num: 0,
    };
    let mut buf_trunc_bg = hdr_trunc_bg.to_le_bytes().to_vec();
    buf_trunc_bg.extend_from_slice(&[0u8; BGFONT_SIZE_UNICODE - 1]);
    assert!(matches!(
        ParsedHeaderBlocks::parse(&buf_trunc_bg, false, true),
        Err(FormatError::InvalidBlockBounds {
            block: BlockKind::BgFont,
            ..
        })
    ));

    // 8. Truncated/misaligned CtlColors block with `num == 0`
    let mut hdr_trunc_cc = CommonHeader::installer_default();
    *hdr_trunc_cc.block_mut(BlockKind::CtlColors) = BlockHeader {
        offset: COMMON_HEADER_SIZE as u32,
        num: 0,
    };
    let mut buf_trunc_cc = hdr_trunc_cc.to_le_bytes().to_vec();
    buf_trunc_cc.extend_from_slice(&[0u8; CTLCOLORS_SIZE_32 - 4]);
    assert!(matches!(
        ParsedHeaderBlocks::parse(&buf_trunc_cc, false, true),
        Err(FormatError::InvalidBlockBounds {
            block: BlockKind::CtlColors,
            ..
        })
    ));

    // 9. Out-of-order `NB_BGFONT.offset < NB_CTLCOLORS.offset` when BGGradient is active
    let mut hdr_ooo = CommonHeader::installer_default();
    hdr_ooo.bg_color1 = 0x0011_2233;
    *hdr_ooo.block_mut(BlockKind::BgFont) = BlockHeader {
        offset: COMMON_HEADER_SIZE as u32,
        num: 0,
    };
    *hdr_ooo.block_mut(BlockKind::CtlColors) = BlockHeader {
        offset: (COMMON_HEADER_SIZE + BGFONT_SIZE_UNICODE) as u32,
        num: 0,
    };
    let mut buf_ooo = hdr_ooo.to_le_bytes().to_vec();
    buf_ooo.extend_from_slice(&BgFont::default().to_le_bytes_unicode());
    assert!(matches!(
        ParsedHeaderBlocks::parse(&buf_ooo, false, true),
        Err(FormatError::InvalidBlockBounds {
            block: BlockKind::BgFont,
            ..
        })
    ));

    // 10. Truncated valid header at every prefix length must never panic
    let mut full_hdr = CommonHeader::installer_default();
    full_hdr.bg_color1 = 0x0080_0000;
    let st = StringTable::new(true);
    let lt = LangTable {
        lang_id: NSIS_DEFAULT_LANG,
        dlg_offset: 0,
        rtl: 0,
        strings: vec![0, 0],
    };
    let full_buf = build_synthetic_header_buffer(
        false,
        true,
        full_hdr,
        &[Page::default()],
        &[Section::default()],
        &[Entry::new(Opcode::Ret, [0; 6])],
        st.as_bytes(),
        &[lt],
        &[CtlColors::default()],
        true,
        Some(&BgFont::default()),
    );
    assert!(ParsedHeaderBlocks::parse(&full_buf, false, true).is_ok());
    for trunc_len in [
        0,
        1,
        COMMON_HEADER_SIZE - 1,
        COMMON_HEADER_SIZE,
        COMMON_HEADER_SIZE + PAGE_SIZE - 1,
        full_buf.len() - 1,
    ] {
        assert!(
            ParsedHeaderBlocks::parse(&full_buf[..trunc_len], false, true).is_err(),
            "expected Err for truncated length {trunc_len}"
        );
    }
}
