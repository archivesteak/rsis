//! Comprehensive unit tests for `stub` ABI layouts, command-line parsing,
//! string/variable/shell expansion, overlay & decompression hooks, components, and VM opcodes.

use std::mem::{offset_of, size_of};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicI32, Ordering};

use rsis::compress::{compress_nsis_payload, CompressOptions, CompressionMethod};
use rsis::format::{
    compute_installer_crc32, BgFont, BlockHeader, BlockKind, CommonHeader, CtlColors, Entry,
    ExecFlagId, ExecFlags, FirstHeader, LangTable, NsisToken, Opcode, OsInfo, Page, Section,
    StringTable, ABI_OSINFOADDRESS, ABI_OSINFOOFFSET, DEL_DIR, DEL_RECURSE, EXEC_FLAGS_SIZE,
    FH_FLAGS_FORCE_CRC, FH_FLAGS_NO_CRC, GETOSINFO_READMEMORY, INST_0, INST_1, INST_EXEDIR,
    INST_HWNDPARENT, INST_INSTDIR, INST_OUTDIR, INST_R0, NSIS_DEFAULT_LANG, NSIS_MAX_STRLEN,
    REGROOTVIEW64, SF_PSELECTED, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED,
};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HWND};
use windows_sys::Win32::Storage::FileSystem::{CREATE_ALWAYS, FILE_BEGIN};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows_sys::Win32::UI::Shell::{CSIDL_APPDATA, CSIDL_DESKTOPDIRECTORY, CSIDL_SYSTEM, CSIDL_WINDOWS};

use crate::cmdline::{extract_uninstaller_orig_dir, parse_command_line};
use crate::components::{get_inst_type, refresh_section_groups, section_flags_changed, set_inst_type};
use crate::exec::{
    apply_uninstaller_icon_patches, execute_code_segment, strip_pe_authenticode_header,
};
use crate::fileform::{
    compute_crc32_with, load_headers_from_source, parse_header_blocks, resolve_rtl_compute_crc32,
    ImageSource, PeChecksum, SolidVerifyCtx,
};
use crate::plugin::{
    exch_stack, free_all_stack, pop_stack, push_stack, ExtraParameters, PluginRegistry, StackT,
    NSPIM_GUIUNLOAD, NSPIM_UNLOAD,
};
use crate::state::{
    compute_needed_vars, ActiveStateGuard, ExecFlagsAndOsInfo, RuntimeCtlColors, RuntimeSection,
    StubState,
};
use crate::string_eval::get_nsis_string;
use crate::tchar::{
    format_nsis_int, myatoi, read_tstr_ptr, strtoiptr, tstr_eq_ignore_case, tstr_len,
    validate_filename_str, validpathspec, write_tstr, IS_UNICODE, TChar,
};
use crate::ui::is_allowed_link_url;
use crate::win32_util::{
    create_restricted_directory, get_reg_key_and_sam, get_reg_root_key, my_delete,
    my_get_temp_file_name, restricted_security_descriptor, G_RESTRICTED_ACL, KEY_FROMSCRIPT,
    SE_DACL_PROTECTED_FLAG,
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

    // Exch 0 is a no-op when non-empty (must not UB on self-swap!) and Err when empty
    assert!(exch_stack(&mut top, 0).is_err());

    push_stack(&mut top, "first");
    push_stack(&mut top, "second");
    push_stack(&mut top, "third");

    assert!(exch_stack(&mut top, 0).is_ok());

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
        let ep = &*state.extra_params_ptr();
        (ep.validate_filename)(buf.as_mut_ptr());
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
    state.set_hwnd_parent(0x1020usize as HWND);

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
            ImageSource::from_memory(exe),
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

        let verify = SolidVerifyCtx::default();
        // Extract entry 0 by offset, then entry 1 via sequential `-1` cursor!
        let got0 = loaded
            .datablock
            .read_entry_vec(offsets[0] as i32, verify)
            .unwrap();
        assert_eq!(got0, payload1);
        let got1_seq = loaded.datablock.read_entry_vec(-1, verify).unwrap();
        assert_eq!(got1_seq, payload2);
        // Random-access re-read of entry 0
        let got0_again = loaded
            .datablock
            .read_entry_vec(offsets[0] as i32, verify)
            .unwrap();
        assert_eq!(got0_again, payload1);
        // Stub PE prefix works in BOTH non-solid and solid modes via shared handle (H8)!
        let prefix = loaded.datablock.read_stub_pe_prefix().unwrap();
        assert_eq!(prefix.len(), 1024);
        assert_eq!(&prefix[..2], b"MZ");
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
        ImageSource::from_memory(exe.clone()),
        0,
        null_mut(),
        None,
        true,
    )
    .is_err());

    // Must succeed when /NCRC is passed
    assert!(load_headers_from_source(
        ImageSource::from_memory(exe),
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
        ImageSource::from_memory(forced_exe),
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

    assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
    assert_eq!(state.get_var(INST_0 as usize), "World");
    assert_eq!(state.get_var(INST_1 as usize), "5");
    assert_eq!(state.get_var(INST_R0 as usize), "10");
    assert_eq!(state.exec_flags_snapshot().exec_error, 1);

    // Verify GetFlag & IfFlag clears error flag
    state.entries = vec![
        Entry::new(Opcode::GetFlag, [INST_0 as i32, ExecFlagId::ExecError as i32, 0, 0, 0, 0]),
        Entry::new(Opcode::IfFlag, [3, 4, ExecFlagId::ExecError as i32, 0, 0, 0]),
        Entry::new(Opcode::StrLen, [INST_1 as i32, s_hello, 0, 0, 0, 0]), // jumped to (index 2 => target 3)
        Entry::new(Opcode::Ret, [0; 6]),
    ];
    assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
    assert_eq!(state.get_var(INST_0 as usize), "1");
    assert_eq!(state.get_var(INST_1 as usize), "10");
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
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

    assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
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
    assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
    assert!(!sub_dir.exists());
}

// ============================================================================
// 7. Review A Regression Tests (C2, C3, C4, H1, H2, H6, H8, M1, M2, M3)
// ============================================================================

#[test]
fn c2_reentrant_plugin_callbacks_and_cross_thread_access() {
    static CB_CALLS: AtomicI32 = AtomicI32::new(0);
    static REENTRANT_HMOD_2: usize = 0x5678;

    unsafe extern "C" fn secondary_cb(_msg: i32) -> usize {
        CB_CALLS.fetch_add(10, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn reentrant_cb(_msg: i32) -> usize {
        CB_CALLS.fetch_add(1, Ordering::SeqCst);
        // Re-entrantly register another plugin callback AND invoke ExecuteCodeSegment!
        crate::state::with_active_state(|s| {
            let ep = &*s.extra_params_ptr();
            let reg_res = (ep.register_plugin_callback)(REENTRANT_HMOD_2 as _, secondary_cb);
            assert_eq!(reg_res, 0);
            let exec_res = (ep.execute_code_segment)(0, null_mut());
            assert_eq!(exec_res, 0);
        });
        0
    }

    let mut st = StringTable::new(IS_UNICODE);
    let s_42 = st.add_tokens(&[NsisToken::Literal("42".into())]).unwrap() as i32;
    let s_0 = st.add_tokens(&[NsisToken::Literal("0".into())]).unwrap() as i32;

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.strings_raw = st.into_bytes();
    state.entries = vec![
        Entry::new(Opcode::IntOp, [INST_0 as i32, s_42, s_0, 0, 0, 0]),
        Entry::new(Opcode::Ret, [0; 6]),
    ];

    let state = state;
    let _guard = ActiveStateGuard::install(&state);

    let fake_hmod_1 = 0x1234usize as _;
    assert_eq!(state.register_plugin_callback(fake_hmod_1, reentrant_cb), 0);

    CB_CALLS.store(0, Ordering::SeqCst);
    state.send_plugin_msg(NSPIM_GUIUNLOAD);
    assert_eq!(CB_CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(state.get_var(INST_0 as usize), "42");
    // Secondary callback registered during iteration must now be active on next dispatch.
    assert!(!state.can_unload_plugin(REENTRANT_HMOD_2 as _));

    // Concurrent read/write across threads must be race-free and deadlock-free.
    let worker = std::thread::spawn(|| {
        crate::state::with_active_state(|s| {
            s.set_hwnd_parent(0xCAFEusize as HWND);
            s.set_var(INST_1 as usize, "from_worker");
            let _ = execute_code_segment(s, 0, null_mut());
        });
    });
    for _ in 0..50 {
        let _ = state.hwnd_parent();
        let _ = state.exec_flags_snapshot();
        let _ = state.caption();
    }
    worker.join().unwrap();
    assert_eq!(state.hwnd_parent(), 0xCAFEusize as HWND);
    assert_eq!(state.get_var(INST_1 as usize), "from_worker");
}

#[test]
fn c3_bg_gradient_without_ctlcolors_parses_cleanly() {
    let mut header = CommonHeader::installer_default();
    header.bg_color1 = 0x00FF_0000;
    header.bg_color2 = 0x0000_0000;
    header.bg_textcolor = 0x00FF_FFFF;

    let hdr_prefix_len = if cfg!(target_pointer_width = "64") {
        rsis::format::COMMON_HEADER_SIZE_64
    } else {
        rsis::format::COMMON_HEADER_SIZE
    };
    let mut raw = vec![0u8; hdr_prefix_len];

    // All empty blocks point to current offset; NB_CTLCOLORS.num == 0 and shares offset with NB_BGFONT!
    for kind in [
        BlockKind::Pages,
        BlockKind::Sections,
        BlockKind::Entries,
        BlockKind::Strings,
        BlockKind::LangTables,
        BlockKind::CtlColors,
        BlockKind::BgFont,
    ] {
        header.blocks[kind.as_index()] = BlockHeader {
            offset: raw.len() as u32,
            num: 0,
        };
    }

    let bg_font = BgFont {
        height: 40,
        weight: 700,
        italic: 1,
        face_name: "Times New Roman".into(),
        ..BgFont::default()
    };
    raw.extend_from_slice(&bg_font.to_le_bytes(IS_UNICODE));

    if cfg!(target_pointer_width = "64") {
        raw[..hdr_prefix_len].copy_from_slice(&header.to_le_bytes_64());
    } else {
        raw[..hdr_prefix_len].copy_from_slice(&header.to_le_bytes());
    }

    let parsed = parse_header_blocks(&raw).expect("BGGradient without SetCtlColors must parse");
    assert!(parsed.ctl_colors.is_empty());
    let got_font = parsed.bg_font.expect("expected BgFont");
    assert_eq!(got_font.height, 40);
    assert_eq!(got_font.face_name, "Times New Roman");
}

#[cfg(all(feature = "bzip2", any(feature = "solid", feature = "all-codecs")))]
#[test]
fn c4_large_block_solid_bzip2_no_probe_truncation() {
    // Generate 160 KiB of pseudo-random incompressible data so the first solid BZip2 block
    // exceeds the old `2*hdr + 64 KiB` probe truncation limit!
    let mut big_payload = vec![0u8; 160 * 1024];
    let mut x: u32 = 0x1234_5678;
    for b in &mut big_payload {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = (x & 0xFF) as u8;
    }
    let second = b"tail entry after large solid bzip2 block";
    let entries: [&[u8]; 2] = [&big_payload, second];

    let (exe, offsets) = build_synthetic_installer(CompressionMethod::Bzip2, true, 0, &entries, &[]);
    let mut loaded =
        load_headers_from_source(ImageSource::from_memory(exe), 0, null_mut(), None, true)
            .expect("large-block solid bzip2 must load without probe truncation");

    assert!(loaded.datablock.is_solid());
    assert_eq!(
        loaded.datablock.compression_method(),
        Some(CompressionMethod::Bzip2)
    );
    let verify = SolidVerifyCtx::default();
    assert_eq!(
        loaded
            .datablock
            .read_entry_vec(offsets[0] as i32, verify)
            .unwrap(),
        big_payload
    );
    assert_eq!(
        loaded
            .datablock
            .read_entry_vec(offsets[1] as i32, verify)
            .unwrap(),
        second
    );
}

#[test]
fn h6_compute_needed_vars_no_overallocation_on_set() {
    let entries = vec![
        // SectionSet SET (p[2] < 0): p[1] = 16000 is a string-table offset, NOT a variable!
        Entry::new(Opcode::SectionSet, [0, 16000, -2, 0, 0, 0]),
        // InstTypeSet SET (p[2] != 0): p[1] = 16000 is a string-table offset, NOT a variable!
        Entry::new(Opcode::InstTypeSet, [0, 16000, 1, 0, 0, 0]),
    ];
    assert_eq!(compute_needed_vars(&[], &entries, &[]), 256);

    // GET variants (SectionSet p[2] >= 0, InstTypeSet p[2] == 0) MUST observe p[1].
    let get_entries = vec![
        Entry::new(Opcode::SectionSet, [0, 300, 2, 0, 0, 0]),
        Entry::new(Opcode::InstTypeSet, [0, 310, 0, 0, 0, 0]),
    ];
    assert_eq!(compute_needed_vars(&[], &get_entries, &[]), 311);
}

#[test]
fn h8_icon_patch_checked_overflow_safe() {
    let mut stub = vec![0xAAu8; 32];
    let mut patch = Vec::new();
    // Malicious patch with `offset + size` overflowing 32-bit usize
    patch.extend_from_slice(&8u32.to_le_bytes());
    patch.extend_from_slice(&(u32::MAX - 4).to_le_bytes());
    patch.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    patch.extend_from_slice(&0u32.to_le_bytes());
    apply_uninstaller_icon_patches(&mut stub, &patch);
    assert!(stub.iter().all(|&b| b == 0xAA));
}

#[cfg(all(feature = "zlib", any(feature = "solid", feature = "all-codecs")))]
#[test]
fn h8_write_uninstaller_solid_uses_shared_handle_and_fails_on_bad_unicon() {
    let mut patch = Vec::new();
    patch.extend_from_slice(&4u32.to_le_bytes());
    patch.extend_from_slice(&16u32.to_le_bytes());
    patch.extend_from_slice(b"ICON");
    patch.extend_from_slice(&0u32.to_le_bytes());

    let uninst_tail = b"UNINST_DATA_PAYLOAD";
    let entries: [&[u8]; 2] = [&patch, uninst_tail];
    let (exe, offsets) = build_synthetic_installer(CompressionMethod::Zlib, true, 0, &entries, &[]);
    let loaded =
        load_headers_from_source(ImageSource::from_memory(exe), 0, null_mut(), None, true)
            .expect("load solid installer");

    let dir = tempfile::tempdir().expect("tempdir");
    let ok_path = dir.path().join("uninstall_ok.exe");
    let bad_path = dir.path().join("uninstall_bad.exe");

    let mut st = StringTable::new(IS_UNICODE);
    let s_ok = st
        .add_tokens(&[NsisToken::Literal(ok_path.to_string_lossy().into_owned())])
        .unwrap() as i32;
    let s_bad = st
        .add_tokens(&[NsisToken::Literal(bad_path.to_string_lossy().into_owned())])
        .unwrap() as i32;

    let mut state = StubState::new(null_mut(), OsInfo::default());
    // Deliberately leave $EXEPATH empty so any `File::open(exe_path)` fallback would fail!
    state.apply_parsed_headers(loaded.first_header, loaded.blocks, loaded.datablock);
    state.strings_raw = st.into_bytes();
    state.entries = vec![
        Entry::new(
            Opcode::WriteUninstaller,
            [s_ok, offsets[0] as i32, patch.len() as i32, s_ok, 0, 0],
        ),
        Entry::new(Opcode::Ret, [0; 6]),
    ];

    assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
    let written = std::fs::read(&ok_path).expect("uninstaller written");
    assert_eq!(written.len(), 1024 + uninst_tail.len());
    assert_eq!(&written[0..2], b"MZ");
    assert_eq!(&written[16..20], b"ICON");
    assert_eq!(&written[1024..], uninst_tail);

    // Corrupt/out-of-bounds unicon_data offset MUST fail and delete partial file!
    state.entries = vec![
        Entry::new(
            Opcode::WriteUninstaller,
            [s_bad, 0x0100_0000, patch.len() as i32, s_bad, 0, 0],
        ),
        Entry::new(Opcode::Ret, [0; 6]),
    ];
    assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
    assert_eq!(state.exec_flags_snapshot().exec_error, 1);
    assert!(!bad_path.exists());
}

#[test]
fn m1_lstrcmpi_and_m2_hkey_sign_extension_and_m3_string_truncation() {
    // M1: Win32 lstrcmpi case-insensitive comparison
    assert!(tstr_eq_ignore_case("HelloWorld", "hElLoWoRlD"));
    assert!(!tstr_eq_ignore_case("Hello", "World"));

    // M2: Predefined HKEY sign-extension on 32-bit and 64-bit
    let hklm_i32 = 0x8000_0002u32 as i32;
    let hkcu_i32 = 0x8000_0001u32 as i32;
    assert_eq!(get_reg_root_key(hklm_i32, 0), HKEY_LOCAL_MACHINE);
    assert_eq!(get_reg_root_key(hkcu_i32, 0), HKEY_CURRENT_USER);
    assert_eq!(get_reg_root_key(0, 1), HKEY_LOCAL_MACHINE);

    // Forced view bit masked off cleanly while preserving sign-extended HKEY_LOCAL_MACHINE
    let hklm_64_i32 = (0x8000_0002u32 | REGROOTVIEW64) as i32;
    let root_with_view = get_reg_root_key(hklm_64_i32, 0);
    let osi = OsInfo {
        wv_maj: 10,
        wv_prod: 0x81, // WoW64 flag set on 32-bit so alt reg view is supported
        ..OsInfo::default()
    };
    let (cleaned_key, _) =
        get_reg_key_and_sam(&osi, 0, root_with_view, KEY_FROMSCRIPT).expect("valid HKEY");
    assert_eq!(cleaned_key, HKEY_LOCAL_MACHINE);

    // M3: O(N) truncation at NSIS_MAX_STRLEN - 1 TChar units
    let long_literal = "A".repeat(NSIS_MAX_STRLEN + 500);
    let mut st = StringTable::new(IS_UNICODE);
    let off = st
        .add_tokens(&[NsisToken::Literal(long_literal)])
        .unwrap() as i32;
    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.strings_raw = st.into_bytes();
    let expanded = get_nsis_string(&state, off);
    assert_eq!(expanded.len(), NSIS_MAX_STRLEN - 1);
}

// ============================================================================
// 8. Wave 2C Security, Authenticode DD[4], CRC32 Parity & Bounds Tests
// ============================================================================

#[test]
fn wave2c_my_delete_does_not_recurse_into_ntfs_junction() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("victim_target");
    std::fs::create_dir(&target).expect("create victim_target");
    let canary = target.join("canary.txt");
    std::fs::write(&canary, b"DO NOT DELETE").expect("write canary");

    let parent = dir.path().join("install_parent");
    std::fs::create_dir(&parent).expect("create install_parent");
    std::fs::write(parent.join("normal.txt"), b"ok to delete").expect("write normal.txt");

    let nested_junc = parent.join("nested_junc");
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &nested_junc.to_string_lossy(),
            &target.to_string_lossy(),
        ])
        .status()
        .expect("invoke mklink /J");
    assert!(status.success(), "mklink /J failed: {status}");
    assert!(nested_junc.join("canary.txt").exists());

    // 1. Recursive delete of parent containing a nested junction must unlink the junction
    //    without touching the junction target or its canary file.
    let state = StubState::new(null_mut(), OsInfo::default());
    my_delete(&state, &parent.to_string_lossy(), DEL_DIR | DEL_RECURSE);
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
    assert!(!parent.exists());
    assert!(target.exists(), "junction target directory was deleted!");
    assert_eq!(
        std::fs::read(&canary).expect("canary must survive"),
        b"DO NOT DELETE"
    );

    // 2. Root path itself is a junction with a trailing backslash: must unlink directly
    //    without recursing into target!
    let root_junc = dir.path().join("root_junc");
    let status2 = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &root_junc.to_string_lossy(),
            &target.to_string_lossy(),
        ])
        .status()
        .expect("invoke mklink /J (root)");
    assert!(status2.success());
    let root_with_slash = format!("{}\\", root_junc.to_string_lossy());
    my_delete(&state, &root_with_slash, DEL_DIR | DEL_RECURSE);
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
    assert!(!root_junc.exists());
    assert!(target.exists(), "root junction target directory was deleted!");
    assert_eq!(
        std::fs::read(&canary).expect("canary must survive root junction unlink"),
        b"DO NOT DELETE"
    );
}

#[test]
fn wave2c_restricted_acl_protected_and_no_delete_child() {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::{IsValidAcl, IsValidSecurityDescriptor, SE_DACL_PRESENT};

    let sd = restricted_security_descriptor();
    assert_eq!(sd.Control, SE_DACL_PRESENT | SE_DACL_PROTECTED_FLAG);
    assert_eq!(sd.Control, 0x1004);
    assert!(sd.Owner.is_null());
    assert!(sd.Group.is_null());
    assert!(!sd.Dacl.is_null());

    // Windows itself must accept both the DACL and the Security Descriptor.
    assert_ne!(unsafe { IsValidAcl(sd.Dacl) }, 0);
    assert_ne!(
        unsafe { IsValidSecurityDescriptor(&sd as *const _ as *mut _) },
        0
    );

    // Verify 3-ACE header and exact access masks:
    // Header: AclRevision=2, AclSize=72 (0x48), AceCount=3
    assert_eq!(G_RESTRICTED_ACL[0], 0x0048_0002);
    assert_eq!(G_RESTRICTED_ACL[1], 0x0000_0003);
    // ACE 1 (NT AUTHORITY\SYSTEM): GENERIC_ALL
    assert_eq!(G_RESTRICTED_ACL[3], 0x1000_0000);
    // ACE 2 (BUILTIN\Administrators): GENERIC_ALL
    assert_eq!(G_RESTRICTED_ACL[8], 0x1000_0000);
    // ACE 3 (WORLD\Everyone): RX (0x0012_00A9), ZERO FILE_DELETE_CHILD (0x40), ZERO write bits
    let everyone_mask = G_RESTRICTED_ACL[14];
    assert_eq!(everyone_mask, 0x0012_00A9);
    const FILE_DELETE_CHILD: u32 = 0x0000_0040;
    const WRITE_AND_DELETE_BITS: u32 =
        0x0000_0002 | 0x0000_0004 | 0x0000_0010 | 0x0000_0040 | 0x0000_0100 | 0x0001_0000
            | 0x0004_0000 | 0x0008_0000;
    assert_eq!(everyone_mask & FILE_DELETE_CHILD, 0);
    assert_eq!(everyone_mask & WRITE_AND_DELETE_BITS, 0);

    // Verify CreateDirectoryW succeeds with our protected 3-ACE DACL.
    let dir = tempfile::tempdir().expect("tempdir");
    let restricted = dir.path().join("restricted_dir");
    let ec = create_restricted_directory(&restricted.to_string_lossy());
    assert_eq!(ec, ERROR_SUCCESS);
    assert!(restricted.is_dir());

    // Also verify atomic CSPRNG temp file creation produces unique files.
    let f1 = my_get_temp_file_name(&dir.path().to_string_lossy()).expect("temp file 1");
    let f2 = my_get_temp_file_name(&dir.path().to_string_lossy()).expect("temp file 2");
    assert_ne!(f1, f2);
    assert!(std::path::Path::new(&f1).is_file());
    assert!(std::path::Path::new(&f2).is_file());
}

#[test]
fn wave2c_format_nsis_int_rejects_cwe134_unsafe_specifiers() {
    // Safe integer formats still work identically (exact Win32 wsprintf semantics).
    assert_eq!(format_nsis_int("%d", -42, false), "-42");
    assert_eq!(format_nsis_int("%06i", 7, false), "000007");
    assert_eq!(format_nsis_int("%#08x", 0xAB, false), "0x000000ab");
    assert_eq!(
        format_nsis_int("%I64d", -12345, cfg!(target_pointer_width = "64")),
        "-12345"
    );
    assert_eq!(format_nsis_int("plain 100%%", 123, false), "plain 100%");

    // Unsafe / varargs-overread / write specifiers MUST be rejected cleanly without crashing!
    for bad in [
        "%s",
        "%S",
        "%ls",
        "%hs",
        "%n",
        "%hn",
        "%p",
        "%f",
        "%g",
        "%d %d",
        "%x%u",
        "%*d",
        "%.*d",
        "%10s",
        "dangling %",
        "%I64c",
    ] {
        assert_eq!(
            format_nsis_int(bad, 0x4141_4141usize as isize, false),
            "",
            "unsafe IntFmt {bad:?} must be rejected"
        );
    }
}

/// Builds a minimal valid PE32 (`0x010B`) or PE32+ (`0x020B`) stub prefix with a synthetic
/// non-zero `OptionalHeader.CheckSum` and `DataDirectory[4]` (Authenticode Certificate Table).
fn build_synthetic_signed_pe(is_pe64: bool) -> (Vec<u8>, usize, usize) {
    let mut pe = vec![0u8; 1024];
    pe[0] = b'M';
    pe[1] = b'Z';
    let e_lfanew = 0x80usize;
    pe[60..64].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
    pe[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
    let opt_size: u16 = if is_pe64 { 240 } else { 224 };
    pe[e_lfanew + 20..e_lfanew + 22].copy_from_slice(&opt_size.to_le_bytes());

    let opt_off = e_lfanew + 24;
    let magic: u16 = if is_pe64 { 0x020B } else { 0x010B };
    pe[opt_off..opt_off + 2].copy_from_slice(&magic.to_le_bytes());

    let csum_off = opt_off + 64;
    pe[csum_off..csum_off + 4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

    let (num_rva_rel, dd_base_rel) = if is_pe64 { (108, 112) } else { (92, 96) };
    pe[opt_off + num_rva_rel..opt_off + num_rva_rel + 4].copy_from_slice(&16u32.to_le_bytes());

    let dd4_off = opt_off + dd_base_rel + 4 * 8;
    pe[dd4_off..dd4_off + 4].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    pe[dd4_off + 4..dd4_off + 8].copy_from_slice(&0x0000_2400u32.to_le_bytes());

    (pe, csum_off, dd4_off)
}

#[test]
fn wave2c_write_uninstaller_zeroes_authenticode_dd4_and_updates_checksum() {
    // 1. Unit-test strip_pe_authenticode_header on both PE32 and PE32+.
    for is_pe64 in [false, true] {
        let (mut pe, csum_off, dd4_off) = build_synthetic_signed_pe(is_pe64);
        assert_eq!(strip_pe_authenticode_header(&mut pe), Some(csum_off));
        assert_eq!(&pe[dd4_off..dd4_off + 8], &[0u8; 8]);
        assert_eq!(&pe[csum_off..csum_off + 4], &[0u8; 4]);
    }

    // 2. Malformed / truncated / huge e_lfanew must return None without panicking.
    let mut bad = vec![0u8; 64];
    bad[0] = b'M';
    bad[1] = b'Z';
    bad[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(strip_pe_authenticode_header(&mut bad), None);
    assert_eq!(strip_pe_authenticode_header(&mut [0u8; 16]), None);

    // 3. End-to-end Opcode::WriteUninstaller with a signed PE32+ stub prefix.
    #[cfg(feature = "zlib")]
    {
        let mut patch = Vec::new();
        patch.extend_from_slice(&4u32.to_le_bytes());
        patch.extend_from_slice(&512u32.to_le_bytes());
        patch.extend_from_slice(b"UICO");
        patch.extend_from_slice(&0u32.to_le_bytes());

        let uninst_tail = b"UNINST_OVERLAY_CONTENT_1234567890";
        let entries: [&[u8]; 2] = [&patch, uninst_tail];
        let (mut exe, offsets) = build_synthetic_installer(
            CompressionMethod::Zlib,
            cfg!(feature = "solid"),
            0,
            &entries,
            &[],
        );

        // Replace the 1024-byte dummy prefix with a valid signed PE32+ header & recompute NSIS CRC.
        let (signed_pe, csum_off, dd4_off) = build_synthetic_signed_pe(true);
        exe[..1024].copy_from_slice(&signed_pe);
        let crc_pos = exe.len() - 4;
        let new_crc = compute_installer_crc32(&exe[..crc_pos]).unwrap();
        exe[crc_pos..].copy_from_slice(&new_crc.to_le_bytes());

        let loaded =
            load_headers_from_source(ImageSource::from_memory(exe), 0, null_mut(), None, true)
                .expect("load signed synthetic installer");

        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("uninstall_unsigned.exe");
        let mut st = StringTable::new(IS_UNICODE);
        let s_out = st
            .add_tokens(&[NsisToken::Literal(out_path.to_string_lossy().into_owned())])
            .unwrap() as i32;

        let mut state = StubState::new(null_mut(), OsInfo::default());
        state.apply_parsed_headers(loaded.first_header, loaded.blocks, loaded.datablock);
        state.strings_raw = st.into_bytes();
        state.entries = vec![
            Entry::new(
                Opcode::WriteUninstaller,
                [s_out, offsets[0] as i32, patch.len() as i32, s_out, 0, 0],
            ),
            Entry::new(Opcode::Ret, [0; 6]),
        ];

        assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
        assert_eq!(state.exec_flags_snapshot().exec_error, 0);

        let written = std::fs::read(&out_path).expect("uninstaller written");
        assert_eq!(&written[dd4_off..dd4_off + 8], &[0u8; 8]);
        assert_eq!(&written[512..516], b"UICO");
        assert_eq!(&written[1024..], uninst_tail);

        // Verify stored CheckSum matches exact Windows PE CheckSum over the full uninstaller.
        let stored_csum = u32::from_le_bytes([
            written[csum_off],
            written[csum_off + 1],
            written[csum_off + 2],
            written[csum_off + 3],
        ]);
        let mut zeroed_copy = written.clone();
        zeroed_copy[csum_off..csum_off + 4].fill(0);
        let mut expected = PeChecksum::new();
        expected.update(&zeroed_copy);
        assert_eq!(stored_csum, expected.finalize());
    }
}

#[test]
fn wave2c_rtl_compute_crc32_matches_nsis_crc32() {
    let rtl = resolve_rtl_compute_crc32().expect("ntdll!RtlComputeCrc32 must resolve on Windows");
    assert_eq!(compute_crc32_with(Some(rtl), 0, b""), 0);
    assert_eq!(compute_crc32_with(Some(rtl), 0, b"123456789"), 0xCBF4_3926);
    assert_eq!(
        compute_crc32_with(Some(rtl), 0, b"123456789"),
        rsis::format::nsis_crc32(0, b"123456789")
    );

    // 70 KiB pseudo-random buffer tested one-shot, with non-zero seed, and chunked.
    let mut data = vec![0u8; 70 * 1024 + 13];
    let mut x = 0xA55A_1234u32;
    for b in &mut data {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = (x & 0xFF) as u8;
    }

    let one_shot_rtl = compute_crc32_with(Some(rtl), 0, &data);
    let one_shot_ref = rsis::format::nsis_crc32(0, &data);
    assert_eq!(one_shot_rtl, one_shot_ref);

    let seeded_rtl = compute_crc32_with(Some(rtl), 0x1357_9BDF, &data[7..4099]);
    let seeded_ref = rsis::format::nsis_crc32(0x1357_9BDF, &data[7..4099]);
    assert_eq!(seeded_rtl, seeded_ref);

    let mut streamed = 0u32;
    for chunk in data.chunks(1021) {
        streamed = compute_crc32_with(Some(rtl), streamed, chunk);
    }
    assert_eq!(streamed, one_shot_ref);
}

#[test]
fn wave2c_richedit_url_scheme_filter_and_readmemory_bounds() {
    assert!(is_allowed_link_url("http://nsis.sf.net/NSIS_Error"));
    assert!(is_allowed_link_url("https://example.com/license?v=1"));
    assert!(is_allowed_link_url("HTTPS://EXAMPLE.ORG"));
    assert!(is_allowed_link_url("mailto:support@example.com"));
    assert!(is_allowed_link_url("MAILTO:info@example.org"));

    for blocked in [
        "",
        "http://",
        "https://",
        "mailto:",
        "file:///C:/Windows/win.ini",
        r"\\evil-host\share\payload.exe",
        "javascript:alert(1)",
        "ms-msdt:/id",
        "cmd.exe",
        "https://example.com\r\n",
        "https://example.com\0bad",
    ] {
        assert!(!is_allowed_link_url(blocked), "must reject {blocked:?}");
    }

    // GETOSINFO_READMEMORY out-of-bounds offset or non-ABI address must safely yield 0.
    let mut st = StringTable::new(IS_UNICODE);
    let s_abi = st
        .add_tokens(&[NsisToken::Literal(ABI_OSINFOADDRESS.to_string())])
        .unwrap() as i32;
    let s_bad_addr = st
        .add_tokens(&[NsisToken::Literal("0x1000".into())])
        .unwrap() as i32;
    // offset = 64 == size_of::<ExecFlagsAndOsInfo>(), cb = 4 -> OOB!
    let oob_spec = (size_of::<ExecFlagsAndOsInfo>() << 24) | 4;
    let s_oob_spec = st
        .add_tokens(&[NsisToken::Literal(oob_spec.to_string())])
        .unwrap() as i32;
    let valid_spec = 4usize;
    let s_valid_spec = st
        .add_tokens(&[NsisToken::Literal(valid_spec.to_string())])
        .unwrap() as i32;

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.strings_raw = st.into_bytes();
    state.entries = vec![
        Entry::new(
            Opcode::GetOsInfo,
            [0, INST_0 as i32, s_abi, GETOSINFO_READMEMORY, s_oob_spec, 0],
        ),
        Entry::new(
            Opcode::GetOsInfo,
            [
                0,
                INST_1 as i32,
                s_bad_addr,
                GETOSINFO_READMEMORY,
                s_valid_spec,
                0,
            ],
        ),
        Entry::new(Opcode::Ret, [0; 6]),
    ];
    assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
    assert_eq!(state.get_var(INST_0 as usize), "0");
    assert_eq!(state.get_var(INST_1 as usize), "0");
}

#[cfg(feature = "zlib")]
#[test]
fn wave2c_extract_to_memory_cap_and_uninstaller_parm2_cap() {
    let big = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".repeat(300); // 10,800 bytes
    let tail = b"TAIL";
    let entries: [&[u8]; 2] = [&big, tail];
    let (exe, offsets) = build_synthetic_installer(
        CompressionMethod::Zlib,
        cfg!(feature = "solid"),
        0,
        &entries,
        &[],
    );
    let mut loaded =
        load_headers_from_source(ImageSource::from_memory(exe), 0, null_mut(), None, true)
            .expect("load installer");

    // Extract 10,800-byte entry into a 16-byte buffer: must cap cleanly at 16 bytes
    // and still leave the sequential `-1` cursor positioned cleanly at entry 1!
    let verify = SolidVerifyCtx::default();
    let mut tiny = [0u8; 16];
    let n = loaded
        .datablock
        .extract_to_memory(offsets[0] as i32, &mut tiny, verify)
        .expect("capped extract_to_memory");
    assert_eq!(n, 16);
    assert_eq!(&tiny, &big[..16]);

    let next_entry = loaded
        .datablock
        .read_entry_vec(-1, verify)
        .expect("sequential read after capped extract_to_memory");
    assert_eq!(next_entry, tail);

    // Oversized WriteUninstaller parm2 (> file_hdr_size) must fail safely without OOM!
    let dir = tempfile::tempdir().expect("tempdir");
    let bad_uninst = dir.path().join("bad_parm2.exe");
    let mut st = StringTable::new(IS_UNICODE);
    let s_bad = st
        .add_tokens(&[NsisToken::Literal(bad_uninst.to_string_lossy().into_owned())])
        .unwrap() as i32;
    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_parsed_headers(loaded.first_header, loaded.blocks, loaded.datablock);
    state.strings_raw = st.into_bytes();
    state.entries = vec![
        Entry::new(
            Opcode::WriteUninstaller,
            [s_bad, 0, i32::MAX, s_bad, 0, 0],
        ),
        Entry::new(Opcode::Ret, [0; 6]),
    ];
    assert_eq!(execute_code_segment(&state, 0, null_mut()), 0);
    assert_eq!(state.exec_flags_snapshot().exec_error, 1);
    assert!(!bad_uninst.exists());
}
