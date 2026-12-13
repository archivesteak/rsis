//! Comprehensive unit tests for `stub` ABI layouts, command-line parsing,
//! string/variable/shell expansion, overlay & decompression hooks, components, and VM opcodes.

use std::io::Cursor;
use std::mem::{offset_of, size_of};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicI32, Ordering};

use rsis::compress::{compress_nsis_payload, CompressOptions, CompressionMethod};
use rsis::format::{
    compute_installer_crc32, BlockHeader, BlockKind, CommonHeader, CtlColors, Entry, ExecFlagId,
    ExecFlags, FirstHeader, LangTable, NsisToken, Opcode, OsInfo, Page, Section, StringTable,
    ABI_OSINFOADDRESS, ABI_OSINFOOFFSET, DEL_DIR, DEL_RECURSE, EXEC_FLAGS_SIZE, FH_FLAGS_FORCE_CRC,
    FH_FLAGS_NO_CRC, GETOSINFO_READMEMORY, INST_0, INST_1, INST_EXEDIR, INST_HWNDPARENT,
    INST_INSTDIR, INST_OUTDIR, INST_R0, NSIS_DEFAULT_LANG, NSIS_MAX_STRLEN, SF_PSELECTED, SF_RO,
    SF_SECGRP, SF_SECGRPEND, SF_SELECTED,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HWND};
use windows_sys::Win32::Storage::FileSystem::{CREATE_ALWAYS, FILE_BEGIN, OPEN_EXISTING};
use windows_sys::Win32::UI::Shell::{CSIDL_APPDATA, CSIDL_DESKTOPDIRECTORY, CSIDL_SYSTEM, CSIDL_WINDOWS};

use crate::cmdline::{extract_uninstaller_orig_dir, parse_command_line};
use crate::components::{get_inst_type, refresh_section_groups, section_flags_changed, set_inst_type};
use crate::exec::{apply_uninstaller_icon_patches, execute_code_segment};
use crate::fileform::{load_headers_from_source, ImageSource};
use crate::plugin::{
    exch_stack, free_all_stack, pop_stack, push_stack, ExtraParameters, PluginRegistry, StackT,
    NSPIM_GUIUNLOAD, NSPIM_UNLOAD,
};
use crate::state::{ExecFlagsAndOsInfo, RuntimeCtlColors, RuntimeSection, StubState};
use crate::string_eval::get_nsis_string;
use crate::tchar::{
    format_nsis_int, myatoi, read_tstr_ptr, strtoiptr, tstr_len, validate_filename_str,
    validpathspec, write_tstr, IS_UNICODE, TChar,
};

// ============================================================================
// 1. ABI Layout, Struct Sizes, and Field Offset Verification
// ============================================================================

#[test]
fn abi_exec_flags_and_osinfo_layout() {
    assert_eq!(size_of::<ExecFlags>(), EXEC_FLAGS_SIZE);
    assert_eq!(size_of::<ExecFlags>(), 56);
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

    assert_eq!(size_of::<OsInfo>(), 8);
    assert_eq!(size_of::<ExecFlagsAndOsInfo>(), 64);
    assert_eq!(offset_of!(ExecFlagsAndOsInfo, exec_flags), 0);
    assert_eq!(offset_of!(ExecFlagsAndOsInfo, os_info), ABI_OSINFOOFFSET);
    assert_eq!(offset_of!(ExecFlagsAndOsInfo, os_info), 56);
}

#[test]
fn abi_extra_parameters_layout() {
    let ptr_sz = size_of::<usize>();
    assert_eq!(size_of::<ExtraParameters>(), 4 * ptr_sz);
    assert_eq!(offset_of!(ExtraParameters, exec_flags), 0);
    assert_eq!(offset_of!(ExtraParameters, execute_code_segment), ptr_sz);
    assert_eq!(offset_of!(ExtraParameters, validate_filename), 2 * ptr_sz);
    assert_eq!(
        offset_of!(ExtraParameters, register_plugin_callback),
        3 * ptr_sz
    );
}

#[test]
fn abi_stack_t_layout() {
    let ptr_sz = size_of::<usize>();
    let tchar_sz = size_of::<TChar>();
    assert_eq!(offset_of!(StackT, next), 0);
    assert_eq!(offset_of!(StackT, text), ptr_sz);
    assert_eq!(size_of::<StackT>(), ptr_sz + NSIS_MAX_STRLEN * tchar_sz);
}

#[test]
fn abi_ctl_colors_layout() {
    assert_eq!(offset_of!(RuntimeCtlColors, text), 0);
    assert_eq!(offset_of!(RuntimeCtlColors, bkc), 4);
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(offset_of!(RuntimeCtlColors, lb_style), 8);
        assert_eq!(offset_of!(RuntimeCtlColors, bkb), 12);
        assert_eq!(offset_of!(RuntimeCtlColors, bkmode), 16);
        assert_eq!(offset_of!(RuntimeCtlColors, flags), 20);
        assert_eq!(size_of::<RuntimeCtlColors>(), rsis::format::CTLCOLORS_SIZE_32);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(offset_of!(RuntimeCtlColors, bkb), 8);
        assert_eq!(offset_of!(RuntimeCtlColors, lb_style), 16);
        assert_eq!(offset_of!(RuntimeCtlColors, bkmode), 20);
        assert_eq!(offset_of!(RuntimeCtlColors, flags), 24);
        assert_eq!(RuntimeCtlColors::disk_size(), rsis::format::CTLCOLORS_SIZE_64);
    }
}

// ============================================================================
// 2. Win32 GlobalAlloc/GlobalFree Stack & Plugin Registry Tests
// ============================================================================

#[test]
fn win32_stack_push_pop_exch() {
    let mut top: *mut StackT = null_mut();
    assert_eq!(pop_stack(&mut top), None);
    assert!(exch_stack(&mut top, 1).is_err());

    push_stack(&mut top, "first");
    push_stack(&mut top, "second");
    push_stack(&mut top, "third");

    // Exch 1 swaps top ("third") with next ("second")
    assert!(exch_stack(&mut top, 1).is_ok());
    assert_eq!(pop_stack(&mut top).as_deref(), Some("second"));

    // Exch 1 swaps "third" with "first"
    assert!(exch_stack(&mut top, 1).is_ok());
    assert_eq!(pop_stack(&mut top).as_deref(), Some("first"));
    assert_eq!(pop_stack(&mut top).as_deref(), Some("third"));
    assert_eq!(pop_stack(&mut top), None);

    // Push a few and clean up via free_all_stack
    push_stack(&mut top, "a");
    push_stack(&mut top, "b");
    free_all_stack(&mut top);
    assert!(top.is_null());
}

#[test]
fn plugin_abi_validate_filename_and_registry() {
    let mut state = StubState::new(null_mut(), OsInfo::default());
    let mut buf = [0 as TChar; NSIS_MAX_STRLEN];
    write_tstr(&mut buf, r"C:\My*App?\SubDir\   ");
    assert!(tstr_len(&buf) > 0);
    unsafe {
        (state.extra_params.validate_filename)(buf.as_mut_ptr());
        let cleaned = read_tstr_ptr(buf.as_ptr());
        assert_eq!(cleaned, r"C:\MyApp\SubDir");
    }

    static LAST_MSG: AtomicI32 = AtomicI32::new(-1);
    unsafe extern "C" fn dummy_cb(msg: i32) -> usize {
        LAST_MSG.store(msg, Ordering::SeqCst);
        0
    }

    let mut reg = PluginRegistry::new();
    let fake_hmod = 0x1234usize as _;
    assert!(reg.can_unload(fake_hmod));
    assert_eq!(reg.register(fake_hmod, dummy_cb), 0);
    assert_eq!(reg.register(fake_hmod, dummy_cb), 1); // Already registered
    assert!(!reg.can_unload(fake_hmod));

    reg.send_msg_to_all(NSPIM_GUIUNLOAD);
    assert_eq!(LAST_MSG.load(Ordering::SeqCst), NSPIM_GUIUNLOAD);
    reg.send_msg_to_all(NSPIM_UNLOAD);
    assert_eq!(LAST_MSG.load(Ordering::SeqCst), NSPIM_UNLOAD);

    // Clear without calling FreeLibrary on fake handle
    let _ = state.var_ptr_mut(0);
    let _ = state.os_info_mut();
    state.set_plugins_dir("");
    let _ = state.exe_file();
}

// ============================================================================
// 3. Command-Line Parsing & Path Utility Tests
// ============================================================================

#[test]
fn cmdline_parsing_switches_and_install_dir() {
    let parsed = parse_command_line(r#""C:\My Folder\setup.exe" /S /NCRC /D=C:\Program Files\My App"#);
    assert!(parsed.silent);
    assert_eq!(parsed.cl_flags, FH_FLAGS_NO_CRC);
    assert_eq!(
        parsed.install_dir.as_deref(),
        Some(r"C:\Program Files\My App")
    );
    // /D= must be stripped from $CMDLINE
    assert_eq!(
        parsed.state_command_line,
        r#""C:\My Folder\setup.exe" /S /NCRC"#
    );
    assert_eq!(parsed.real_cmds.trim(), "/S /NCRC");

    let simple = parse_command_line(r"setup.exe /S");
    assert!(simple.silent);
    assert_eq!(simple.cl_flags, 0);
    assert_eq!(simple.install_dir, None);

    let uninst = r#""C:\Temp\~nsu1.tmp\Un.exe" /S _?=C:\Program Files\Target"#;
    let (prefix, orig) = extract_uninstaller_orig_dir(uninst).expect("expected _?=");
    assert_eq!(prefix, r#""C:\Temp\~nsu1.tmp\Un.exe" /S"#);
    assert_eq!(orig, r"C:\Program Files\Target");
}

#[test]
fn number_and_path_helpers() {
    assert_eq!(strtoiptr("42"), 42);
    assert_eq!(strtoiptr("-123"), -123);
    assert_eq!(strtoiptr("0x1F"), 31);
    assert_eq!(strtoiptr("0Xff"), 255);
    assert_eq!(strtoiptr("010"), 8);
    assert_eq!(myatoi("-0x10"), -16);

    assert!(validpathspec(r"C:\test"));
    assert!(validpathspec(r"\\server\share"));
    assert!(!validpathspec("relative/path"));

    assert_eq!(validate_filename_str(r"C:\foo\bar\\ "), r"C:\foo\bar");
    assert_eq!(validate_filename_str(r"\\?\C:\a*b?c\"), r"\\?\C:\abc");
    assert_eq!(validate_filename_str(r"C:\"), r"C:");

    assert_eq!(format_nsis_int("%d", -42, false), "-42");
    assert_eq!(format_nsis_int("%08X", 0xBEEF, false), "0000BEEF");
    assert_eq!(format_nsis_int("%#x", 255, false), "0xff");
    assert_eq!(format_nsis_int("%-5u!", 7, false), "7    !");
    assert_eq!(format_nsis_int("100%% %c", b'A' as isize, false), "100% A");
}

// ============================================================================
// 4. String, Variable, Language, and Shell Folder Expansion
// ============================================================================

#[test]
fn string_and_var_and_shell_expansion() {
    let mut st = StringTable::new(IS_UNICODE);

    // Offset for "ProgramFilesDir" must fit in 6 bits (0..63) for NS_SHELL_CODE registry lookup!
    let pf_reg_val = st
        .add_tokens(&[NsisToken::Literal("ProgramFilesDir".into())])
        .unwrap();
    assert!(pf_reg_val < 64);

    let pf_fallback = st
        .add_tokens(&[NsisToken::Literal(r"C:\Program Files".into())])
        .unwrap();

    let hello_lang = st
        .add_tokens(&[
            NsisToken::Literal("Hello ".into()),
            NsisToken::Var(INST_0),
        ])
        .unwrap();

    let combined = st
        .add_tokens(&[
            NsisToken::LangString(0),
            NsisToken::Literal(" @ ".into()),
            NsisToken::Var(INST_INSTDIR),
            NsisToken::Literal(" hwnd=".into()),
            NsisToken::Var(INST_HWNDPARENT),
            NsisToken::Literal(" esc=".into()),
            NsisToken::Literal("\x03".into()),
        ])
        .unwrap();

    let shell_windir = st
        .add_tokens(&[NsisToken::Shell {
            current_user: CSIDL_WINDOWS as u8,
            all_users: CSIDL_WINDOWS as u8,
        }])
        .unwrap();

    let shell_sysdir = st
        .add_tokens(&[NsisToken::Shell {
            current_user: CSIDL_SYSTEM as u8,
            all_users: CSIDL_SYSTEM as u8,
        }])
        .unwrap();

    let shell_desktop = st
        .add_tokens(&[NsisToken::Shell {
            current_user: CSIDL_DESKTOPDIRECTORY as u8,
            all_users: CSIDL_DESKTOPDIRECTORY as u8,
        }])
        .unwrap();

    let shell_pf = st
        .add_tokens(&[NsisToken::Shell {
            current_user: (0x80 | pf_reg_val as u8),
            all_users: pf_fallback as u8,
        }])
        .unwrap();

    let shell_quicklaunch = st
        .add_tokens(&[NsisToken::Shell {
            current_user: CSIDL_APPDATA as u8,
            all_users: CSIDL_APPDATA as u8,
        }])
        .unwrap();

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.strings_raw = st.into_bytes();
    state.lang_tables = vec![LangTable {
        lang_id: NSIS_DEFAULT_LANG,
        dlg_offset: 0,
        rtl: 0,
        strings: vec![hello_lang as i32],
    }];
    state.set_var(INST_0 as usize, "World");
    state.set_instdir(r"C:\My*App\ ");
    state.hwnd_parent = 0x1020usize as HWND;

    let expanded = get_nsis_string(&state, combined as i32);
    assert_eq!(expanded, "Hello World @ C:\\MyApp hwnd=4128 esc=\x03");

    let windir = get_nsis_string(&state, shell_windir as i32);
    assert!(!windir.is_empty() && validpathspec(&windir));

    let sysdir = get_nsis_string(&state, shell_sysdir as i32);
    assert!(!sysdir.is_empty() && validpathspec(&sysdir));

    let desktop = get_nsis_string(&state, shell_desktop as i32);
    assert!(!desktop.is_empty() && validpathspec(&desktop));

    let pf = get_nsis_string(&state, shell_pf as i32);
    assert!(!pf.is_empty() && validpathspec(&pf));

    let ql = get_nsis_string(&state, shell_quicklaunch as i32);
    assert!(ql.ends_with(r"Microsoft\Internet Explorer\Quick Launch"));
}

// ============================================================================
// 5. Overlay Discovery, CRC32 Verification, & Decompression Hooks (All Codecs)
// ============================================================================

/// Builds a synthetic binary-exact NSIS installer image in memory for testing `fileform.rs`.
fn build_synthetic_installer(
    method: CompressionMethod,
    solid: bool,
    fh_flags: u32,
    entries_data: &[&[u8]],
    trailing_sig: &[u8],
) -> (Vec<u8>, Vec<u32>) {
    let mut strtab = StringTable::new(IS_UNICODE);
    let cap_off = strtab
        .add_tokens(&[NsisToken::Literal("Test Installer".into())])
        .unwrap();
    let sec_name_off = strtab
        .add_tokens(&[NsisToken::Literal("Main Section".into())])
        .unwrap();

    let pages = vec![Page::default()];
    let sections = vec![Section {
        name_ptr: sec_name_off as i32,
        install_types: 1,
        flags: SF_SELECTED,
        code: 0,
        code_size: 1,
        size_kb: 16,
    }];
    let vm_entries = vec![Entry::new(Opcode::Ret, [0; 6])];
    let strings_bytes = strtab.into_bytes();
    let lang_table = LangTable {
        lang_id: NSIS_DEFAULT_LANG,
        dlg_offset: 0,
        rtl: 0,
        strings: vec![0, cap_off as i32],
    };
    let ctl_colors = vec![CtlColors {
        text: 0x00FF_0000,
        bkc: 0x0000_00FF,
        lb_style: 0,
        bkb: 0,
        bkmode: 2,
        flags: 1,
    }];

    // Serialize header buffer with exact target pointer width & unicode mode
    let mut header = CommonHeader::installer_default();
    header.langtable_size = lang_table.byte_size() as u32;

    let hdr_prefix_len = if cfg!(target_pointer_width = "64") {
        rsis::format::COMMON_HEADER_SIZE_64
    } else {
        rsis::format::COMMON_HEADER_SIZE
    };
    let mut raw_header = vec![0u8; hdr_prefix_len];

    header.blocks[BlockKind::Pages.as_index()] = BlockHeader {
        offset: raw_header.len() as u32,
        num: pages.len() as u32,
    };
    for p in &pages {
        raw_header.extend_from_slice(&p.to_le_bytes());
    }

    header.blocks[BlockKind::Sections.as_index()] = BlockHeader {
        offset: raw_header.len() as u32,
        num: sections.len() as u32,
    };
    for s in &sections {
        raw_header.extend_from_slice(&s.to_le_bytes(IS_UNICODE));
    }

    header.blocks[BlockKind::Entries.as_index()] = BlockHeader {
        offset: raw_header.len() as u32,
        num: vm_entries.len() as u32,
    };
    for e in &vm_entries {
        raw_header.extend_from_slice(&e.to_le_bytes());
    }

    header.blocks[BlockKind::Strings.as_index()] = BlockHeader {
        offset: raw_header.len() as u32,
        num: 0,
    };
    raw_header.extend_from_slice(&strings_bytes);

    header.blocks[BlockKind::LangTables.as_index()] = BlockHeader {
        offset: raw_header.len() as u32,
        num: 1,
    };
    raw_header.extend_from_slice(&lang_table.to_le_bytes());

    header.blocks[BlockKind::CtlColors.as_index()] = BlockHeader {
        offset: raw_header.len() as u32,
        num: ctl_colors.len() as u32,
    };
    for c in &ctl_colors {
        if cfg!(target_pointer_width = "64") {
            raw_header.extend_from_slice(&c.to_le_bytes_64());
        } else {
            raw_header.extend_from_slice(&c.to_le_bytes());
        }
    }

    header.blocks[BlockKind::BgFont.as_index()] = BlockHeader {
        offset: raw_header.len() as u32,
        num: 0,
    };

    if cfg!(target_pointer_width = "64") {
        raw_header[..hdr_prefix_len].copy_from_slice(&header.to_le_bytes_64());
    } else {
        raw_header[..hdr_prefix_len].copy_from_slice(&header.to_le_bytes());
    }

    let opts = CompressOptions::new(method);
    let (payload, offsets) =
        compress_nsis_payload(&raw_header, entries_data, &opts, solid).expect("compress payload");

    let has_crc = (fh_flags & FH_FLAGS_FORCE_CRC) != 0 || (fh_flags & FH_FLAGS_NO_CRC) == 0;
    let total_following =
        (rsis::format::FIRST_HEADER_SIZE + payload.len() + if has_crc { 4 } else { 0 }) as u32;
    let fh = FirstHeader::new(fh_flags, raw_header.len() as u32, total_following);

    // 1024-byte dummy stub PE prefix (512-byte aligned)
    let mut exe = vec![0x5Au8; 1024];
    exe[0] = b'M';
    exe[1] = b'Z';
    exe.extend_from_slice(&fh.to_le_bytes());
    exe.extend_from_slice(&payload);
    if has_crc {
        let crc = compute_installer_crc32(&exe).unwrap();
        exe.extend_from_slice(&crc.to_le_bytes());
    }
    exe.extend_from_slice(trailing_sig);

    (exe, offsets)
}

#[test]
fn decompression_hooks_all_codecs_nonsolid_and_solid() {
    let payload1 = b"Hello RSIS installer payload chunk 1! ".repeat(40);
    let payload2 = b"Second datablock entry with different content 1234567890!".repeat(25);
    let entries: [&[u8]; 2] = [&payload1, &payload2];

    let mut cases: Vec<(CompressionMethod, bool)> = Vec::new();
    #[cfg(not(feature = "solid"))]
    cases.push((CompressionMethod::None, false));
    #[cfg(all(feature = "zlib", not(feature = "solid")))]
    cases.push((CompressionMethod::Zlib, false));
    #[cfg(all(feature = "bzip2", not(feature = "solid")))]
    cases.push((CompressionMethod::Bzip2, false));
    #[cfg(all(feature = "lzma", not(feature = "solid")))]
    cases.push((CompressionMethod::Lzma, false));
    #[cfg(all(feature = "zlib", any(feature = "solid", feature = "all-codecs")))]
    cases.push((CompressionMethod::Zlib, true));
    #[cfg(all(feature = "bzip2", any(feature = "solid", feature = "all-codecs")))]
    cases.push((CompressionMethod::Bzip2, true));
    #[cfg(all(feature = "lzma", any(feature = "solid", feature = "all-codecs")))]
    cases.push((CompressionMethod::Lzma, true));

    for (method, solid) in cases {
        let (exe, offsets) =
            build_synthetic_installer(method, solid, 0, &entries, b"AUTHENTICODE_CERT_TAIL");
        let mut loaded = load_headers_from_source(
            ImageSource::Memory(Cursor::new(exe)),
            0,
            null_mut(),
            None,
            true,
        )
        .unwrap_or_else(|e| panic!("failed for method={method:?} solid={solid}: {e}"));

        assert_eq!(loaded.datablock.file_hdr_size, 1024);
        assert_eq!(loaded.datablock.is_solid(), solid);
        if method != CompressionMethod::None {
            assert_eq!(loaded.datablock.compression_method(), Some(method));
        }
        assert_eq!(loaded.blocks.pages.len(), 1);
        assert_eq!(loaded.blocks.sections.len(), 1);
        assert_eq!(loaded.blocks.entries.len(), 1);
        assert_eq!(loaded.blocks.lang_tables.len(), 1);
        assert_eq!(loaded.blocks.ctl_colors.len(), 1);

        // Extract entry 0 by offset, then entry 1 via sequential `-1` cursor!
        let got0 = loaded.datablock.read_entry_vec(offsets[0] as i32).unwrap();
        assert_eq!(got0, payload1);
        let got1_seq = loaded.datablock.read_entry_vec(-1).unwrap();
        assert_eq!(got1_seq, payload2);
        // Random-access re-read of entry 0
        let got0_again = loaded.datablock.read_entry_vec(offsets[0] as i32).unwrap();
        assert_eq!(got0_again, payload1);
    }
}

#[test]
fn crc_mismatch_and_ncrc_override() {
    let method = if cfg!(feature = "zlib") {
        CompressionMethod::Zlib
    } else if cfg!(feature = "bzip2") {
        CompressionMethod::Bzip2
    } else if cfg!(feature = "lzma") {
        CompressionMethod::Lzma
    } else {
        CompressionMethod::None
    };
    let solid = cfg!(feature = "solid");

    let (mut exe, _) = build_synthetic_installer(method, solid, 0, &[b"abc"], &[]);
    // Corrupt last byte of CRC32
    let last = exe.len() - 1;
    exe[last] ^= 0xFF;

    // Must fail CRC check by default
    assert!(load_headers_from_source(
        ImageSource::Memory(Cursor::new(exe.clone())),
        0,
        null_mut(),
        None,
        true,
    )
    .is_err());

    // Must succeed when /NCRC is passed
    assert!(load_headers_from_source(
        ImageSource::Memory(Cursor::new(exe)),
        FH_FLAGS_NO_CRC,
        null_mut(),
        None,
        true,
    )
    .is_ok());

    // FH_FLAGS_FORCE_CRC overrides /NCRC
    let (mut forced_exe, _) =
        build_synthetic_installer(method, solid, FH_FLAGS_FORCE_CRC, &[b"abc"], &[]);
    let last_f = forced_exe.len() - 1;
    forced_exe[last_f] ^= 0xFF;
    assert!(load_headers_from_source(
        ImageSource::Memory(Cursor::new(forced_exe)),
        FH_FLAGS_NO_CRC,
        null_mut(),
        None,
        true,
    )
    .is_err());
}

#[test]
fn uninstaller_icon_patch_stream() {
    let mut stub = vec![0xAAu8; 64];
    let mut patch = Vec::new();
    // Patch 4 bytes at offset 12
    patch.extend_from_slice(&4u32.to_le_bytes());
    patch.extend_from_slice(&12u32.to_le_bytes());
    patch.extend_from_slice(&[1, 2, 3, 4]);
    // Patch 2 bytes at offset 40
    patch.extend_from_slice(&2u32.to_le_bytes());
    patch.extend_from_slice(&40u32.to_le_bytes());
    patch.extend_from_slice(&[0xDE, 0xAD]);
    // Terminator
    patch.extend_from_slice(&0u32.to_le_bytes());

    apply_uninstaller_icon_patches(&mut stub, &patch);
    assert_eq!(&stub[12..16], &[1, 2, 3, 4]);
    assert_eq!(&stub[40..42], &[0xDE, 0xAD]);
    assert_eq!(stub[11], 0xAA);
    assert_eq!(stub[16], 0xAA);
}

// ============================================================================
// 6. Components Tree State & VM Bytecode Execution Tests
// ============================================================================

#[test]
fn components_hierarchy_and_insttypes() {
    let mut header = CommonHeader::installer_default();
    header.install_types[0] = 10; // Full
    header.install_types[1] = 20; // Minimal

    let make_sec = |flags: u32, install_types: u32| {
        RuntimeSection::from_meta(Section {
            name_ptr: 0,
            install_types,
            flags,
            code: 0,
            code_size: 0,
            size_kb: 100,
        })
    };

    let mut sections = vec![
        make_sec(SF_SECGRP, 0),
        make_sec(SF_SELECTED, 0b11),         // Both Full & Minimal
        make_sec(SF_SELECTED | SF_RO, 0b11), // Readonly
        make_sec(SF_SELECTED, 0b01),         // Full only
        make_sec(SF_SECGRPEND, 0),
    ];

    refresh_section_groups(&mut sections);
    assert_ne!(sections[0].meta.flags & SF_SELECTED, 0);
    assert_eq!(sections[0].meta.flags & SF_PSELECTED, 0);
    assert_eq!(get_inst_type(&header, &sections, None), 0);

    // Switch to Minimal -> section 3 becomes deselected -> group becomes partially selected
    set_inst_type(&mut sections, 1);
    refresh_section_groups(&mut sections);
    assert_eq!(sections[3].meta.flags & SF_SELECTED, 0);
    assert_ne!(sections[0].meta.flags & SF_PSELECTED, 0);
    assert_eq!(get_inst_type(&header, &sections, None), 1);

    // Unchecking the group propagates to non-RO children only
    sections[0].meta.flags &= !SF_SELECTED;
    section_flags_changed(&mut sections, 0);
    assert_eq!(sections[1].meta.flags & SF_SELECTED, 0);
    assert_ne!(sections[2].meta.flags & SF_SELECTED, 0); // RO preserved!
}

#[test]
fn vm_arithmetic_strings_stack_flags_and_osinfo() {
    let mut st = StringTable::new(IS_UNICODE);
    let s_10 = st.add_tokens(&[NsisToken::Literal("10".into())]).unwrap() as i32;
    let s_3 = st.add_tokens(&[NsisToken::Literal("3".into())]).unwrap() as i32;
    let s_0 = st.add_tokens(&[NsisToken::Literal("0".into())]).unwrap() as i32;
    let s_hex_fmt = st.add_tokens(&[NsisToken::Literal("0x%04X".into())]).unwrap() as i32;
    let s_var0 = st.add_tokens(&[NsisToken::Var(INST_0)]).unwrap() as i32;
    let s_hello = st
        .add_tokens(&[NsisToken::Literal("HelloWorld".into())])
        .unwrap() as i32;
    let s_5 = st.add_tokens(&[NsisToken::Literal("5".into())]).unwrap() as i32;
    let s_abi_addr = st
        .add_tokens(&[NsisToken::Literal(ABI_OSINFOADDRESS.to_string())])
        .unwrap() as i32;
    // Read 1 byte at offset ABI_OSINFOOFFSET + 7 (wv_maj)
    let spec_val = ((ABI_OSINFOOFFSET + 7) << 24) | 1;
    let s_spec = st
        .add_tokens(&[NsisToken::Literal(spec_val.to_string())])
        .unwrap() as i32;

    let mut state = StubState::new(
        null_mut(),
        OsInfo {
            wv_build: 26100,
            wv_prod: 1,
            wv_sp: 0,
            wv_min: 0,
            wv_maj: 10,
        },
    );
    state.strings_raw = st.into_bytes();

    state.entries = vec![
        // 0: IntOp $0 = 10 + 3 (= 13)
        Entry::new(Opcode::IntOp, [INST_0 as i32, s_10, s_3, 0, 0, 0]),
        // 1: IntFmt $1 = "0x%04X" $0 (= "0x000D")
        Entry::new(Opcode::IntFmt, [INST_1 as i32, s_hex_fmt, s_var0, 0, 0, 0]),
        // 2: Push $1
        Entry::new(Opcode::PushPop, [s_var0, 0, 0, 0, 0, 0]),
        // 3: Pop $R0
        Entry::new(Opcode::PushPop, [INST_R0 as i32, 1, 0, 0, 0, 0]),
        // 4: StrCpy $0 "HelloWorld" 5 5 -> "World"
        Entry::new(Opcode::AssignVar, [INST_0 as i32, s_hello, s_5, s_5, 0, 0]),
        // 5: StrLen $1 $0 -> "5"
        Entry::new(Opcode::StrLen, [INST_1 as i32, s_var0, 0, 0, 0, 0]),
        // 6: IntOp $R0 = 10 / 0 -> sets exec_error
        Entry::new(Opcode::IntOp, [INST_R0 as i32, s_10, s_0, 3, 0, 0]),
        // 7: GetOsInfo READMEMORY -> $R0 = wv_maj (10)
        Entry::new(
            Opcode::GetOsInfo,
            [0, INST_R0 as i32, s_abi_addr, GETOSINFO_READMEMORY, s_spec, 0],
        ),
        // 8: Ret
        Entry::new(Opcode::Ret, [0; 6]),
    ];

    assert_eq!(execute_code_segment(&mut state, 0, null_mut()), 0);
    assert_eq!(state.get_var(INST_0 as usize), "World");
    assert_eq!(state.get_var(INST_1 as usize), "5");
    assert_eq!(state.get_var(INST_R0 as usize), "10");
    assert_eq!(state.exec_flags().exec_error, 1);

    // Verify GetFlag & IfFlag clears error flag
    state.entries = vec![
        Entry::new(Opcode::GetFlag, [INST_0 as i32, ExecFlagId::ExecError as i32, 0, 0, 0, 0]),
        Entry::new(Opcode::IfFlag, [3, 4, ExecFlagId::ExecError as i32, 0, 0, 0]),
        Entry::new(Opcode::StrLen, [INST_1 as i32, s_hello, 0, 0, 0, 0]), // jumped to (index 2 => target 3)
        Entry::new(Opcode::Ret, [0; 6]),
    ];
    assert_eq!(execute_code_segment(&mut state, 0, null_mut()), 0);
    assert_eq!(state.get_var(INST_0 as usize), "1");
    assert_eq!(state.get_var(INST_1 as usize), "10");
    assert_eq!(state.exec_flags().exec_error, 0);
}

#[test]
fn vm_filesystem_and_ini_and_fileio_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sub_dir = dir.path().join("sub\\nested");
    let txt_file = sub_dir.join("hello.txt");
    let ini_file = sub_dir.join("cfg.ini");

    let mut st = StringTable::new(IS_UNICODE);
    let s_sub = st
        .add_tokens(&[NsisToken::Literal(sub_dir.to_string_lossy().into_owned())])
        .unwrap() as i32;
    let s_txt = st
        .add_tokens(&[NsisToken::Literal(txt_file.to_string_lossy().into_owned())])
        .unwrap() as i32;
    let s_ini = st
        .add_tokens(&[NsisToken::Literal(ini_file.to_string_lossy().into_owned())])
        .unwrap() as i32;
    let s_line = st
        .add_tokens(&[NsisToken::Literal("Hello RSIS\r\nLine2".into())])
        .unwrap() as i32;
    let s_100 = st.add_tokens(&[NsisToken::Literal("100".into())]).unwrap() as i32;
    let s_0 = st.add_tokens(&[NsisToken::Literal("0".into())]).unwrap() as i32;
    let s_sec = st.add_tokens(&[NsisToken::Literal("Main".into())]).unwrap() as i32;
    let s_key = st.add_tokens(&[NsisToken::Literal("Greeting".into())]).unwrap() as i32;
    let s_val = st.add_tokens(&[NsisToken::Literal("Welcome".into())]).unwrap() as i32;

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.strings_raw = st.into_bytes();

    state.entries = vec![
        // CreateDir sub\nested and set $OUTDIR (parm1 = 1)
        Entry::new(Opcode::CreateDir, [s_sub, 1, 0, 0, 0, 0]),
        // FileOpen $0 (write)
        Entry::new(
            Opcode::FOpen,
            [
                INST_0 as i32,
                (GENERIC_READ | GENERIC_WRITE) as i32,
                CREATE_ALWAYS as i32,
                s_txt,
                0,
                0,
            ],
        ),
        // FileWrite $0 "Hello RSIS\r\nLine2"
        Entry::new(Opcode::FPuts, [INST_0 as i32, s_line, 0, 0, 0, 0]),
        // FileSeek $0 0 SET
        Entry::new(Opcode::FSeek, [INST_0 as i32, -1, s_0, FILE_BEGIN as i32, 0, 0]),
        // FileRead $0 $1 100 -> "Hello RSIS\r\n"
        Entry::new(Opcode::FGets, [INST_0 as i32, INST_1 as i32, s_100, 0, 0, 0]),
        // FileRead $0 $R0 100 -> "Line2"
        Entry::new(Opcode::FGets, [INST_0 as i32, INST_R0 as i32, s_100, 0, 0, 0]),
        // FileClose $0
        Entry::new(Opcode::FClose, [INST_0 as i32, 0, 0, 0, 0, 0]),
        // WriteINIStr cfg.ini Main Greeting Welcome
        Entry::new(Opcode::WriteIni, [s_sec, s_key, s_val, s_ini, 1, 0]),
        // ReadINIStr $0 cfg.ini Main Greeting
        Entry::new(Opcode::ReadIniStr, [INST_0 as i32, s_sec, s_key, s_ini, 0, 0]),
        Entry::new(Opcode::Ret, [0; 6]),
    ];

    assert_eq!(execute_code_segment(&mut state, 0, null_mut()), 0);
    assert_eq!(state.exec_flags().exec_error, 0);
    assert_eq!(state.get_var(INST_1 as usize), "Hello RSIS\r\n");
    assert_eq!(state.get_var(INST_R0 as usize), "Line2");
    assert_eq!(state.get_var(INST_0 as usize), "Welcome");
    assert_eq!(state.get_var(INST_OUTDIR as usize), sub_dir.to_string_lossy());
    assert_eq!(state.get_var(INST_EXEDIR as usize), "");

    // Clean up via RMDir /r
    let s_root = {
        let mut st2 = StringTable::new(IS_UNICODE);
        let off = st2
            .add_tokens(&[NsisToken::Literal(
                dir.path().join("sub").to_string_lossy().into_owned(),
            )])
            .unwrap() as i32;
        state.strings_raw = st2.into_bytes();
        off
    };
    state.entries = vec![
        Entry::new(Opcode::RmDir, [s_root, (DEL_DIR | DEL_RECURSE) as i32, 0, 0, 0, 0]),
        Entry::new(Opcode::Ret, [0; 6]),
    ];
    // Reset current directory so Windows allows removing sub_dir
    let _ = std::env::set_current_dir(dir.path());
    assert_eq!(execute_code_segment(&mut state, 0, null_mut()), 0);
    assert!(!sub_dir.exists());
    let _ = OPEN_EXISTING;
}
