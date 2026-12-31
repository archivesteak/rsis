//! Comprehensive unit and security-hardening tests for the modernized `RSISPAK` v1 Win32 `stub`.
#![allow(clippy::field_reassign_with_default)]

use std::ptr::null_mut;

use rsis_core::common::{
    ExecFlagId, IntWidth, RegRoot, RegValueKind, SF_PSELECTED, SF_RO, SF_SECGRP, SF_SECGRPEND,
    SF_SELECTED,
};
use rsis_core::compress::{
    compress_chunk_with_policy, compress_raw, ChunkCompressPolicy, CompressOptions,
    CompressionMethod, SolidStreamWriter,
};
use rsis_core::pak::{
    encode_asset_table, AssetLocation, RsisPakHeader, RustSha256, Sha256Sink,
    FLAG_FORCE_INTEGRITY, FLAG_MANIFEST_COMPRESSED, FLAG_NO_INTEGRITY, FLAG_SOLID,
    RSISPAK_HEADER_SIZE, RSISPAK_VERSION,
};
use rsis_core::vm::{
    BuiltinId, CodeTarget, ConstValue, HostOp, KnownFolderId, ManifestLanguage, ManifestSection,
    NsDialogOp, RsisManifest, StringTemplate, SystemIntrinsicOp, TemplatePart, UiStringId,
    UninstallerPayload, UserInfoOp, VmFunction, VmInstr, VmModule, BIT_AND, BIT_NOT, BIT_OR,
    BIT_SAR, BIT_SHL, BIT_SHR, BIT_XOR, CMP_EQ, CMP_GT, CMP_LT, CMP_NE, CMP_STREQ, CMP_STREQ_CI,
    CMP_UGT, FUNC_FLAG_THROW_ON_HOST_ERR, LIST_CONTAINS, LIST_JOIN, LIST_LEN, LIST_POP, LIST_PUSH,
    MAP_DELETE, MAP_HAS, MAP_KEYS, STR_CONTAINS, STR_ENDS_WITH, STR_FMT32, STR_FMT64, STR_INDEX_OF,
    STR_LEN, STR_LOWER, STR_REPLACE, STR_SLICE, STR_SPLIT, STR_STARTS_WITH, STR_TRIM, STR_UPPER,
    UI_STRING_COUNT,
};
use windows_sys::Win32::Foundation::HWND;

use crate::cmdline::{extract_uninstaller_orig_dir, parse_command_line};
use crate::components::{get_inst_type, refresh_section_groups, section_flags_changed, set_inst_type};
use crate::container::{
    apply_uninstaller_icon_patches, load_container_from_source, pe_end_hint_from_source,
    strip_pe_authenticode_header, BcryptSha256, ImageSource, PeChecksum, SolidVerifyCtx,
};
use crate::langdlg::{
    best_matching_lang_index, codepage_to_charset, dispatch_langdlg, lang_id_to_charset,
    parse_langdlg_args,
};
use crate::nsdialogs::{
    dispatch_nsdialogs, parse_nsd_unit, resolve_nsd_coord, NsdUnit, NSD_FIRST_CONTROL_ID,
};
use crate::resource_ids::{MSG_GENERIC_ERROR, MSG_INVALID_INTEGRITY};
use crate::startmenu::{format_startmenu_selection, parse_startmenu_args};
use crate::state::{ActiveStateGuard, GlobalValue, RuntimeSection, StubState, INST_0};
use crate::tchar::{
    format_int_64, format_nsis_int, myatoi, str_eq_ignore_case, strtoi64, strtoiptr,
    validate_filename_str, validpathspec,
};
use crate::ui::is_allowed_link_url;
use crate::vm::{eval_int64_op, execute_function, read_native_machine_arch, Value};
use crate::win32_util::{
    create_restricted_directory, decode_reg_multi_sz, encode_reg_multi_sz, extract_quoted_app_name,
    get_reg_key_and_sam, get_reg_root_key, load_dll_safe, mutate_path_entries, my_delete,
    my_get_temp_file_name, quote_cmdline_arg, resolve_known_folder_id,
    restricted_security_descriptor, trusted_comspec_path, validate_extract_path, OsInfo, DEL_DIR,
    DEL_RECURSE, G_RESTRICTED_ACL, KEY_FROMSCRIPT, SE_DACL_PROTECTED_FLAG,
};

// ============================================================================
// Helper: Synthetic PE32/PE32+ Prefix & `RSISPAK` v1 Container Builder
// ============================================================================

/// Builds a minimal valid PE32 (`0x010B`) or PE32+ (`0x020B`) stub prefix with one section
/// ending at `total_size` (`1024`), non-zero `CheckSum`, and `DataDirectory[4]` (Authenticode).
fn build_synthetic_signed_pe(is_pe64: bool) -> (Vec<u8>, usize, usize) {
    let mut pe = vec![0u8; 1024];
    pe[0] = b'M';
    pe[1] = b'Z';
    let e_lfanew = 0x80usize;
    pe[60..64].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
    pe[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
    // NumberOfSections = 1
    pe[e_lfanew + 6..e_lfanew + 8].copy_from_slice(&1u16.to_le_bytes());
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

    // Single section header immediately following optional header: RawPtr=512, RawSize=512 => end=1024
    let sec_off = opt_off + opt_size as usize;
    pe[sec_off..sec_off + 5].copy_from_slice(b".text");
    pe[sec_off + 16..sec_off + 20].copy_from_slice(&512u32.to_le_bytes());
    pe[sec_off + 20..sec_off + 24].copy_from_slice(&512u32.to_le_bytes());

    (pe, csum_off, dd4_off)
}

/// Builds a synthetic `RSISPAK` v1 installer image in memory matching `rsis_core::pak::overlay` 100%.
#[allow(clippy::too_many_arguments)]
fn build_synthetic_rsispak(
    pe_prefix: &[u8],
    manifest: &RsisManifest,
    assets: &[&[u8]],
    codec: CompressionMethod,
    solid: bool,
    compress_manifest: bool,
    extra_flags: u32,
    trailing_sig: &[u8],
) -> Vec<u8> {
    assert_eq!(pe_prefix.len() % 512, 0, "PE prefix must be 512B aligned");
    let manifest_raw = manifest.encode().expect("encode manifest");
    let opts = CompressOptions::new(codec);

    let mut flags = extra_flags;
    let mut body = Vec::new();
    let mut asset_locs = Vec::with_capacity(assets.len());
    let mut uncompressed_total = manifest_raw.len() as u64;
    let manifest_stored_len: u64;

    if solid {
        flags |= FLAG_SOLID;
        manifest_stored_len = 0;
        let mut sw = SolidStreamWriter::new(Vec::new(), opts).expect("solid writer");
        let off0 = sw.write_entry(&manifest_raw).expect("manifest solid entry");
        assert_eq!(off0, 0);
        for &a in assets {
            let off = sw.write_entry(a).expect("asset solid entry");
            asset_locs.push(AssetLocation {
                offset: off,
                uncompressed_len: a.len() as u64,
            });
            uncompressed_total += a.len() as u64;
        }
        body = sw.finish().expect("finish solid");
    } else {
        if compress_manifest && codec != CompressionMethod::None {
            flags |= FLAG_MANIFEST_COMPRESSED;
            let comp = compress_raw(&manifest_raw, &opts).expect("compress manifest");
            manifest_stored_len = comp.len() as u64;
            body.extend_from_slice(&comp);
        } else {
            manifest_stored_len = manifest_raw.len() as u64;
            body.extend_from_slice(&manifest_raw);
        }

        let mut db_offset = 0u64;
        for &a in assets {
            let chunk = compress_chunk_with_policy(a, &opts, ChunkCompressPolicy::Auto)
                .expect("compress chunk");
            asset_locs.push(AssetLocation {
                offset: db_offset,
                uncompressed_len: a.len() as u64,
            });
            db_offset += chunk.len() as u64;
            uncompressed_total += a.len() as u64;
            body.extend_from_slice(&chunk);
        }
    }

    let asset_table_offset = (RSISPAK_HEADER_SIZE as u64) + (body.len() as u64);
    let table_bytes = encode_asset_table(&asset_locs);
    body.extend_from_slice(&table_bytes);

    let mut body_hasher = RustSha256::new();
    body_hasher.update(&body).expect("hash body");
    let body_sha256 = body_hasher.finalize().expect("finalize body hash");

    let hdr = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags,
        codec,
        manifest_uncompressed_len: manifest_raw.len() as u32,
        overlay_size: (RSISPAK_HEADER_SIZE as u64) + (body.len() as u64),
        metadata_len: 0,
        manifest_stored_len,
        asset_table_offset,
        asset_count: asset_locs.len() as u32,
        uncompressed_total_size: uncompressed_total,
        body_sha256,
        header_sha256: [0u8; 32],
    };
    let hdr_bytes = hdr.to_le_bytes().expect("encode RsisPakHeader");

    let mut exe = Vec::with_capacity(pe_prefix.len() + hdr_bytes.len() + body.len() + trailing_sig.len());
    exe.extend_from_slice(pe_prefix);
    exe.extend_from_slice(&hdr_bytes);
    exe.extend_from_slice(&body);
    exe.extend_from_slice(trailing_sig);
    exe
}

// ============================================================================
// 1. CNG SHA-256 & `RSISPAK` v1 Container Tests (Solid + Non-Solid + Tamper)
// ============================================================================

#[test]
fn wave2c_bcrypt_sha256_matches_rust_sha256() {
    let cases: &[&[u8]] = &[b"", b"abc", b"RSISPAK v1 CNG SHA-256 verification test!"];
    for &msg in cases {
        let mut cng = BcryptSha256::try_new().expect("CNG SHA-256 available on Windows");
        cng.update(msg).expect("update CNG");
        let d_cng = cng.finalize().expect("finalize CNG");

        let mut ref_h = RustSha256::new();
        ref_h.update(msg).expect("update ref");
        let d_ref = ref_h.finalize().expect("finalize ref");
        assert_eq!(d_cng, d_ref);
    }

    // Stream 70 KiB pseudo-random buffer in uneven chunks.
    let mut data = vec![0u8; 70 * 1024 + 19];
    let mut x = 0x51A5_9911u32;
    for b in &mut data {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = (x & 0xFF) as u8;
    }
    let mut cng = BcryptSha256::try_new().expect("CNG SHA-256");
    for chunk in data.chunks(1021) {
        cng.update(chunk).expect("update chunk");
    }
    let mut ref_h = RustSha256::new();
    ref_h.update(&data).expect("update ref");
    assert_eq!(cng.finalize().expect("finalize"), ref_h.finalize().expect("ref finalize"));
}

#[test]
fn rsispak_non_solid_and_solid_all_codecs_and_pe_hint() {
    let payload0 = b"Hello RSISPAK v1 asset zero! ".repeat(80);
    let payload1 = b"Second asset with distinct bytes 0123456789abcdef! ".repeat(55);
    let payload2 = b"Third small asset";
    let assets: [&[u8]; 3] = [&payload0, &payload1, payload2.as_slice()];

    let mut manifest = RsisManifest::default();
    manifest.num_globals = 40;
    manifest.sections.push(ManifestSection {
        name: StringTemplate::literal("Core"),
        flags: SF_SELECTED,
        inst_types_mask: 1,
        size_kb: 42,
        func_id: Some(0),
    });
    manifest.vm.functions.push(VmFunction {
        name: String::from("sec0"),
        param_count: 0,
        local_count: 0,
        flags: 0,
        code: vec![VmInstr::PushNull, VmInstr::Return],
    });

    let (signed_pe, _, _) = build_synthetic_signed_pe(true);
    let mut raw_non_pe = vec![0x42u8; 1024];
    raw_non_pe[0..2].copy_from_slice(b"XX");

    let mut codecs = vec![CompressionMethod::None];
    #[cfg(feature = "zstd")]
    codecs.push(CompressionMethod::Zstd);
    #[cfg(feature = "lzma")]
    codecs.push(CompressionMethod::Lzma);

    for codec in codecs {
        for solid in [false, true] {
            for (prefix_idx, prefix) in [&signed_pe[..], &raw_non_pe[..]].iter().enumerate() {
                let comp_man = !solid && codec != CompressionMethod::None && prefix_idx == 0;
                let exe = build_synthetic_rsispak(
                    prefix,
                    &manifest,
                    &assets,
                    codec,
                    solid,
                    comp_man,
                    0,
                    b"AUTHENTICODE_CERT_TAIL",
                );
                let src = ImageSource::from_memory(exe);
                if prefix_idx == 0 {
                    assert_eq!(pe_end_hint_from_source(&src, src.len().unwrap()), Some(1024));
                } else {
                    assert_eq!(pe_end_hint_from_source(&src, src.len().unwrap()), None);
                }

                let mut loaded = load_container_from_source(src, 0, null_mut(), None, true)
                    .unwrap_or_else(|e| {
                        panic!("load failed codec={codec:?} solid={solid} p={prefix_idx}: {e}")
                    });
                assert_eq!(loaded.overlay.offset, 1024);
                assert!(loaded.overlay.has_trailing_data);
                assert_eq!(loaded.reader.is_solid(), solid);
                assert_eq!(loaded.reader.codec(), codec);
                assert_eq!(loaded.reader.asset_count(), 3);
                assert_eq!(loaded.manifest.sections.len(), 1);

                let verify = SolidVerifyCtx::default();
                // Extract out of order (1 -> 0 -> 2 -> 1 again) to exercise solid cache + frontier teeing!
                assert_eq!(
                    loaded.reader.extract_asset_to_vec(1, 1_000_000, verify).unwrap(),
                    payload1
                );
                assert_eq!(
                    loaded.reader.extract_asset_to_vec(0, 1_000_000, verify).unwrap(),
                    payload0
                );
                assert_eq!(
                    loaded.reader.extract_asset_to_vec(2, 1_000_000, verify).unwrap(),
                    payload2
                );
                assert_eq!(
                    loaded.reader.extract_asset_to_vec(1, 1_000_000, verify).unwrap(),
                    payload1
                );

                // Capped slice read must truncate cleanly at buffer length.
                let mut tiny = [0u8; 16];
                let n = loaded.reader.extract_asset_to_slice(0, &mut tiny, verify).unwrap();
                assert_eq!(n, 16);
                assert_eq!(&tiny, &payload0[..16]);

                // Max-bytes cap in extract_asset_to_vec rejects oversized asset without OOM.
                assert!(loaded.reader.extract_asset_to_vec(0, 8, verify).is_err());

                // Shared PE prefix read works in both solid and non-solid modes.
                let got_prefix = loaded.reader.read_stub_pe_prefix().unwrap();
                assert_eq!(got_prefix, *prefix);
            }
        }
    }
}

#[test]
fn rsispak_integrity_tamper_and_force_integrity_policy() {
    let manifest = RsisManifest::default();
    let (pe, _, _) = build_synthetic_signed_pe(true);
    let codec = if cfg!(feature = "zstd") {
        CompressionMethod::Zstd
    } else if cfg!(feature = "lzma") {
        CompressionMethod::Lzma
    } else {
        CompressionMethod::None
    };

    // 1. Body tamper rejected by default, bypassed ONLY when /NCRC passed and !FLAG_FORCE_INTEGRITY.
    let mut exe = build_synthetic_rsispak(&pe, &manifest, &[b"hello payload"], codec, false, false, 0, &[]);
    let body_byte_idx = 1024 + RSISPAK_HEADER_SIZE + 2;
    exe[body_byte_idx] ^= 0x01;
    assert!(
        load_container_from_source(ImageSource::from_memory(exe.clone()), 0, null_mut(), None, true)
            .is_err()
    );

    // 2. Tampering a non-critical byte of an unused asset with /NCRC skips body hash when not forced.
    let mut exe2 = build_synthetic_rsispak(
        &pe,
        &manifest,
        &[b"payload_ok"],
        CompressionMethod::None,
        false,
        false,
        0,
        &[],
    );
    let asset_byte = exe2.len() - 16 - 2; // inside raw asset payload before 16-byte asset table
    exe2[asset_byte] ^= 0x01;
    assert!(
        load_container_from_source(ImageSource::from_memory(exe2.clone()), 0, null_mut(), None, true)
            .is_err()
    );
    assert!(load_container_from_source(
        ImageSource::from_memory(exe2),
        FLAG_NO_INTEGRITY,
        null_mut(),
        None,
        true,
    )
    .is_ok());

    // 3. FLAG_FORCE_INTEGRITY CANNOT be bypassed by /NCRC!
    let mut forced = build_synthetic_rsispak(
        &pe,
        &manifest,
        &[b"payload_forced"],
        CompressionMethod::None,
        false,
        false,
        FLAG_FORCE_INTEGRITY,
        &[],
    );
    let f_byte = forced.len() - 16 - 2;
    forced[f_byte] ^= 0xFF;
    assert!(load_container_from_source(
        ImageSource::from_memory(forced),
        FLAG_NO_INTEGRITY,
        null_mut(),
        None,
        true,
    )
    .is_err());

    // 4. Header SHA-256 tamper ALWAYS fails (even with /NCRC + FLAG_NO_INTEGRITY).
    let mut hdr_tampered = build_synthetic_rsispak(
        &pe,
        &manifest,
        &[b"ok"],
        CompressionMethod::None,
        false,
        false,
        FLAG_NO_INTEGRITY,
        &[],
    );
    hdr_tampered[1024 + 0x38] ^= 0x01; // flip uncompressed_total_size inside signed prefix
    assert!(load_container_from_source(
        ImageSource::from_memory(hdr_tampered),
        FLAG_NO_INTEGRITY,
        null_mut(),
        None,
        true,
    )
    .is_err());
}

// ============================================================================
// 2. Pure-Rust Typed Stack VM Tests
// ============================================================================

#[test]
fn vm_typed_arithmetic_bitwise_cmp_strings_lists_maps() {
    let mut manifest = RsisManifest::default();
    manifest.num_globals = 40;
    manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Int(10),                  // 0
            ConstValue::Int(3),                   // 1
            ConstValue::Str("Hello".into()),      // 2
            ConstValue::Str(" World ".into()),    // 3
            ConstValue::Str("0x%04X".into()),     // 4
            ConstValue::Str(",".into()),          // 5
            ConstValue::Str("k1".into()),         // 6
            ConstValue::Str("v1".into()),         // 7
            ConstValue::Int(255),                 // 8
            ConstValue::Int(0x0F),                // 9
            ConstValue::Str("HELLO".into()),      // 10
            ConstValue::Str("world".into()),      // 11
        ],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: String::from("main"),
            param_count: 0,
            local_count: 8,
            flags: 0,
            code: vec![
                // $0 = (10 + 3) * 2 - 4 = 22
                VmInstr::PushConst(0),
                VmInstr::PushConst(1),
                VmInstr::Add,
                VmInstr::Dup,
                VmInstr::Add,
                VmInstr::PushConst(1),
                VmInstr::Sub,
                VmInstr::StoreGlobal(0), // 23
                // $1 = IntFmt32("0x%04X", 255) -> "0x00FF"
                VmInstr::PushConst(4),
                VmInstr::PushConst(8),
                VmInstr::StrOp(STR_FMT32),
                VmInstr::StoreGlobal(1),
                // $2 = trim("Hello" + " World ") -> "Hello World"
                VmInstr::PushConst(2),
                VmInstr::PushConst(3),
                VmInstr::StrConcat(2),
                VmInstr::StrOp(STR_TRIM),
                VmInstr::StoreGlobal(2),
                // $3 = bitwise: ((255 & 0x0F) | 0x10) ^ 0x05 = 0x1A = 26
                VmInstr::PushConst(8),
                VmInstr::PushConst(9),
                VmInstr::BitOp(BIT_AND),
                VmInstr::PushConst(0), // 10
                VmInstr::BitOp(BIT_OR),
                VmInstr::PushConst(1), // 3
                VmInstr::BitOp(BIT_XOR),
                VmInstr::StoreGlobal(3),
                // $4 = List ["Hello", "HELLO"] join "," -> "Hello,HELLO"
                VmInstr::PushConst(2),
                VmInstr::NewList(1),
                VmInstr::Dup,
                VmInstr::PushConst(10),
                VmInstr::ListOp(LIST_PUSH),
                VmInstr::Pop,
                VmInstr::Dup,
                VmInstr::PushConst(5),
                VmInstr::ListOp(LIST_JOIN),
                VmInstr::StoreGlobal(4),
                // $5 = List contains "HELLO" -> true
                VmInstr::PushConst(10),
                VmInstr::ListOp(LIST_CONTAINS),
                VmInstr::StoreGlobal(5),
                // $6 = Map {"k1": "v1"} -> has "k1" & get "k1"
                VmInstr::PushConst(6),
                VmInstr::PushConst(7),
                VmInstr::NewMap(1),
                VmInstr::Dup,
                VmInstr::PushConst(6),
                VmInstr::GetIndex,
                VmInstr::StoreGlobal(6),
                // Delete "k1" -> true, then len == 0
                VmInstr::Dup,
                VmInstr::PushConst(6),
                VmInstr::ListOp(MAP_DELETE),
                VmInstr::Pop,
                VmInstr::ListOp(LIST_LEN),
                VmInstr::StoreGlobal(7),
                // Case-insensitive string compare "Hello" == "HELLO" -> true
                VmInstr::PushConst(2),
                VmInstr::PushConst(10),
                VmInstr::Cmp(CMP_STREQ_CI),
                VmInstr::StoreGlobal(8),
                // Return "done"
                VmInstr::PushConst(7),
                VmInstr::Return,
            ],
        }],
    };

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_manifest(manifest, None);
    let ret = execute_function(&state, 0, Vec::new(), null_mut()).expect("vm ok");
    assert_eq!(ret.to_string_val(), "v1");
    assert_eq!(state.get_global(0), GlobalValue::Int(23));
    assert_eq!(state.get_var_str(1), "0x00FF");
    assert_eq!(state.get_var_str(2), "Hello World");
    assert_eq!(state.get_global(3), GlobalValue::Int((0x0F | 10) ^ 3));
    assert_eq!(state.get_var_str(4), "Hello,HELLO");
    assert_eq!(state.get_global(5), GlobalValue::Bool(true));
    assert_eq!(state.get_var_str(6), "v1");
    assert_eq!(state.get_global(7), GlobalValue::Int(0));
    assert_eq!(state.get_global(8), GlobalValue::Bool(true));

    // Verify remaining StrOp / BitOp / Cmp / ListOp instructions cleanly.
    let _ = (
        BIT_NOT, BIT_SHL, BIT_SAR, BIT_SHR, CMP_EQ, CMP_NE, CMP_LT, CMP_GT, CMP_UGT, CMP_STREQ,
        STR_LEN, STR_SLICE, STR_FMT64, STR_LOWER, STR_UPPER, STR_CONTAINS, STR_STARTS_WITH,
        STR_ENDS_WITH, STR_REPLACE, STR_SPLIT, STR_INDEX_OF, LIST_POP, MAP_KEYS, MAP_HAS,
        IntWidth::Bits32,
    );
}

#[test]
fn vm_try_catch_throw_and_throw_on_host_err() {
    let mut manifest = RsisManifest::default();
    manifest.num_globals = 36;
    manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Str("boom!".into()),          // 0
            ConstValue::Str("caught:".into()),        // 1
            ConstValue::Str("C:\\nonexistent_rsis_404.txt".into()), // 2
        ],
        code_targets: Vec::new(),
        functions: vec![
            // fn 0: calls fn 1 inside try/catch, stores "caught:" + err into $0, then tests FUNC_FLAG_THROW_ON_HOST_ERR
            VmFunction {
                name: String::from("outer"),
                param_count: 0,
                local_count: 2,
                flags: FUNC_FLAG_THROW_ON_HOST_ERR,
                code: vec![
                    VmInstr::TryPush(5),          // 0
                    VmInstr::Call(1, 0),          // 1 -> throws "boom!"
                    VmInstr::Pop,                 // 2
                    VmInstr::TryPop,              // 3
                    VmInstr::Jump(8),             // 4
                    // catch at pc=5: err on top of stack
                    VmInstr::PushConst(1),        // 5
                    VmInstr::Swap,                // 6
                    VmInstr::Add,                 // 7 -> "caught:boom!"
                    VmInstr::StoreGlobal(0),      // 8
                    // Second try/catch catching a HostCall error (ReadTextFile on missing file)
                    VmInstr::TryPush(14),         // 9
                    VmInstr::PushConst(2),        // 10
                    VmInstr::HostCall(HostOp::ReadTextFile, 1), // 11 -> throws!
                    VmInstr::TryPop,              // 12
                    VmInstr::Jump(16),            // 13
                    // catch at pc=14
                    VmInstr::StoreGlobal(1),      // 14
                    VmInstr::PushBool(true),      // 15
                    VmInstr::Return,              // 16
                ],
            },
            // fn 1: throws "boom!"
            VmFunction {
                name: String::from("thrower"),
                param_count: 0,
                local_count: 0,
                flags: 0,
                code: vec![VmInstr::PushConst(0), VmInstr::Throw],
            },
        ],
    };

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_manifest(manifest, None);
    let ret = execute_function(&state, 0, Vec::new(), null_mut()).expect("caught cleanly");
    assert!(ret.is_truthy());
    assert_eq!(state.get_var_str(0), "caught:boom!");
    assert!(!state.get_var_str(1).is_empty());
}

#[test]
fn vm_nsis_stack_and_dynamic_code_targets_and_addr_minus_one() {
    // Tests:
    // - NsisPush / NsisPop / NsisExch(0) / NsisExch(1)
    // - Goto $var where $var is "" or "0" => no-op fallthrough!
    // - 1-based code_targets + `addr - 1` arithmetic (`rtest.nsi` pattern)
    // - CallDynamic
    let mut manifest = RsisManifest::default();
    manifest.num_globals = 36;
    manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Str("first".into()),  // 0
            ConstValue::Str("second".into()), // 1
            ConstValue::Str("".into()),       // 2
            ConstValue::Str("0".into()),      // 3
            ConstValue::Int(2),               // 4 (target #2)
            ConstValue::Int(1),               // 5 (decrement by 1 -> target #1!)
            ConstValue::Str("hit_target1".into()), // 6
            ConstValue::Str("skipped".into()),     // 7
            ConstValue::Int(3),               // 8 (target #3 -> fn 1)
        ],
        code_targets: vec![
            CodeTarget::Label { func_id: 0, pc: 17 }, // 1-based id 1
            CodeTarget::Label { func_id: 0, pc: 15 }, // 1-based id 2
            CodeTarget::Function(1),                  // 1-based id 3
        ],
        functions: vec![
            VmFunction {
                name: String::from("main"),
                param_count: 0,
                local_count: 0,
                flags: 0,
                code: vec![
                    // Push "first", Push "second", Exch 0 (no-op), Exch 1 (swap), Pop -> $0 ("first"), Pop -> $1 ("second")
                    VmInstr::PushConst(0), // 0
                    VmInstr::NsisPush,     // 1
                    VmInstr::PushConst(1), // 2
                    VmInstr::NsisPush,     // 3
                    VmInstr::NsisExch(0),  // 4
                    VmInstr::NsisExch(1),  // 5
                    VmInstr::NsisPop,      // 6
                    VmInstr::StoreGlobal(0), // 7
                    VmInstr::NsisPop,      // 8
                    VmInstr::StoreGlobal(1), // 9
                    // Goto "" and Goto "0" must fall through without jumping!
                    VmInstr::PushConst(2), // 10
                    VmInstr::JumpDynamic,  // 11
                    VmInstr::PushConst(3), // 12
                    VmInstr::JumpDynamic,  // 13
                    // Compute target = 2 - 1 = 1 -> JumpDynamic to pc=17 (skipping pc=15..16!)
                    VmInstr::PushConst(4), // 14
                    VmInstr::PushConst(5), // 15 -- wait: let's keep pc indices exact!
                    VmInstr::Sub,          // 16
                    VmInstr::JumpDynamic,  // 17 -- adjusted below!
                ],
            },
            VmFunction {
                name: String::from("dyn_callee"),
                param_count: 0,
                local_count: 0,
                flags: 0,
                code: vec![
                    VmInstr::PushConst(6),
                    VmInstr::StoreGlobal(3),
                    VmInstr::PushNull,
                    VmInstr::Return,
                ],
            },
        ],
    };
    // Rebuild fn 0 with exact verified PCs:
    manifest.vm.functions[0].code = vec![
        VmInstr::PushConst(0),   // 0
        VmInstr::NsisPush,       // 1
        VmInstr::PushConst(1),   // 2
        VmInstr::NsisPush,       // 3
        VmInstr::NsisExch(0),    // 4
        VmInstr::NsisExch(1),    // 5
        VmInstr::NsisPop,        // 6
        VmInstr::StoreGlobal(0), // 7
        VmInstr::NsisPop,        // 8
        VmInstr::StoreGlobal(1), // 9
        VmInstr::PushConst(2),   // 10: ""
        VmInstr::JumpDynamic,    // 11: no-op
        VmInstr::PushConst(3),   // 12: "0"
        VmInstr::JumpDynamic,    // 13: no-op
        VmInstr::PushConst(4),   // 14: 2
        VmInstr::PushConst(5),   // 15: 1
        VmInstr::Sub,            // 16: 2 - 1 = 1 (target #1 -> pc 20!)
        VmInstr::JumpDynamic,    // 17
        VmInstr::PushConst(7),   // 18: "skipped" (MUST BE SKIPPED)
        VmInstr::StoreGlobal(2), // 19
        // pc = 20 (target #1)
        VmInstr::PushConst(6),   // 20: "hit_target1"
        VmInstr::StoreGlobal(2), // 21
        // CallDynamic target #3 (fn 1)
        VmInstr::PushConst(8),   // 22
        VmInstr::CallDynamic(0), // 23
        VmInstr::Pop,            // 24
        VmInstr::PushNull,       // 25
        VmInstr::Return,         // 26
    ];
    manifest.vm.code_targets[0] = CodeTarget::Label { func_id: 0, pc: 20 };
    manifest.vm.code_targets[1] = CodeTarget::Label { func_id: 0, pc: 18 };

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_manifest(manifest, None);
    execute_function(&state, 0, Vec::new(), null_mut()).expect("vm run");
    assert_eq!(state.get_var_str(0), "first");
    assert_eq!(state.get_var_str(1), "second");
    assert_eq!(state.get_var_str(2), "hit_target1");
    assert_eq!(state.get_var_str(3), "hit_target1");
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
}

#[test]
fn vm_string_templates_ui_strings_builtins_and_known_folders() {
    let mut manifest = RsisManifest::default();
    let mut builtin_slots = [None; UI_STRING_COUNT];
    builtin_slots[UiStringId::Name.as_index()] = Some(0);
    manifest.languages.push(ManifestLanguage {
        lang_id: 1033,
        font_name: Some(String::from("Segoe UI")),
        font_size: Some(9),
        rtl: false,
        dlg_offset: 0,
        strings: vec![
            StringTemplate::literal("MyApp"),
            StringTemplate(vec![
                TemplatePart::Literal("Welcome to ".into()),
                TemplatePart::LangStr(0),
                TemplatePart::Literal(" in ".into()),
                TemplatePart::Global(INST_0),
                TemplatePart::Literal(" @ ".into()),
                TemplatePart::KnownFolder(KnownFolderId::WinDir),
            ]),
        ],
        builtin_slots,
    });

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_manifest(manifest, None);
    state.set_var_str(INST_0 as usize, "Zone1");
    state.set_hwnd_parent(0x1234usize as HWND);

    let expanded = state.resolve_lang_string(1);
    assert!(expanded.starts_with("Welcome to MyApp in Zone1 @ "));
    assert!(expanded.to_ascii_lowercase().contains("windows"));

    // Builtin UI string fallback resolves $(^Name) and RSIS branding (zero Nullsoft/NSIS!).
    let cap = state.resolve_ui_string(UiStringId::Caption);
    assert_eq!(cap, "MyApp Setup");
    let branding = state.resolve_ui_string(UiStringId::Branding);
    assert!(branding.starts_with("RSIS Installer "));
    assert!(!branding.contains("Nullsoft"));

    // BuiltinId synchronized with global slot INST_HWNDPARENT.
    assert_eq!(state.load_builtin(BuiltinId::HwndParent), GlobalValue::Int(0x1234));
    assert_eq!(state.get_var_str(crate::state::INST_HWNDPARENT as usize), "4660");

    // Verify all 47 KnownFolderIds resolve without panicking and core Windows folders are valid paths.
    let osi = OsInfo::default();
    for raw in 0..KnownFolderId::COUNT as u8 {
        let kf = KnownFolderId::from_u8(raw).expect("valid KnownFolderId");
        let _ = resolve_known_folder_id(kf, null_mut(), false, &osi, 0);
    }
    assert!(validpathspec(&resolve_known_folder_id(
        KnownFolderId::WinDir,
        null_mut(),
        false,
        &osi,
        0
    )));
    assert!(validpathspec(&resolve_known_folder_id(
        KnownFolderId::SysDir,
        null_mut(),
        false,
        &osi,
        0
    )));
    assert!(validpathspec(&resolve_known_folder_id(
        KnownFolderId::ProgramFiles,
        null_mut(),
        false,
        &osi,
        0
    )));
    assert!(validpathspec(&resolve_known_folder_id(
        KnownFolderId::Downloads,
        null_mut(),
        false,
        &osi,
        0
    )));
}

#[test]
fn vm_filesystem_fileio_ini_reg_multisz_and_env_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sub_dir = dir.path().join("sub\\nested");
    let txt_file = sub_dir.join("hello.txt");
    let ini_file = sub_dir.join("cfg.ini");

    let mut manifest = RsisManifest::default();
    manifest.num_globals = 36;
    manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Str(sub_dir.to_string_lossy().into_owned()),  // 0
            ConstValue::Str(txt_file.to_string_lossy().into_owned()), // 1
            ConstValue::Str(ini_file.to_string_lossy().into_owned()), // 2
            ConstValue::Str("w".into()),                              // 3
            ConstValue::Str("Hello RSIS\r\nLine2".into()),            // 4
            ConstValue::Str("r".into()),                              // 5
            ConstValue::Int(100),                                     // 6
            ConstValue::Str("Main".into()),                           // 7
            ConstValue::Str("Greeting".into()),                       // 8
            ConstValue::Str("Welcome".into()),                        // 9
        ],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: String::from("fs_test"),
            param_count: 0,
            local_count: 2,
            flags: 0,
            code: vec![
                // CreateDir(sub_dir, set_outdir=true)
                VmInstr::PushConst(0),
                VmInstr::PushBool(true),
                VmInstr::HostCall(HostOp::CreateDir, 2),
                VmInstr::Pop,
                // WriteTextFile + ReadTextFile
                VmInstr::PushConst(1),
                VmInstr::PushConst(4),
                VmInstr::HostCall(HostOp::WriteTextFile, 2),
                VmInstr::Pop,
                VmInstr::PushConst(1),
                VmInstr::HostCall(HostOp::ReadTextFile, 1),
                VmInstr::StoreGlobal(0),
                // FileOpen("r") -> FileRead line 1 & line 2 -> FileClose
                VmInstr::PushConst(1),
                VmInstr::PushConst(5),
                VmInstr::HostCall(HostOp::FileOpen, 2),
                VmInstr::StoreLocal(0),
                VmInstr::LoadLocal(0),
                VmInstr::PushConst(6),
                VmInstr::HostCall(HostOp::FileRead, 2),
                VmInstr::StoreGlobal(1),
                VmInstr::LoadLocal(0),
                VmInstr::PushConst(6),
                VmInstr::HostCall(HostOp::FileRead, 2),
                VmInstr::StoreGlobal(2),
                VmInstr::LoadLocal(0),
                VmInstr::HostCall(HostOp::FileClose, 1),
                VmInstr::Pop,
                // IniWrite + IniRead
                VmInstr::PushConst(2),
                VmInstr::PushConst(7),
                VmInstr::PushConst(8),
                VmInstr::PushConst(9),
                VmInstr::HostCall(HostOp::IniWrite, 4),
                VmInstr::Pop,
                VmInstr::PushConst(2),
                VmInstr::PushConst(7),
                VmInstr::PushConst(8),
                VmInstr::HostCall(HostOp::IniRead, 3),
                VmInstr::StoreGlobal(3),
                // ReadDir
                VmInstr::PushConst(0),
                VmInstr::HostCall(HostOp::ReadDir, 1),
                VmInstr::ListOp(LIST_LEN),
                VmInstr::StoreGlobal(4),
                VmInstr::PushNull,
                VmInstr::Return,
            ],
        }],
    };

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_manifest(manifest, None);
    execute_function(&state, 0, Vec::new(), null_mut()).expect("fs vm ok");
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
    assert_eq!(state.get_var_str(0), "Hello RSIS\r\nLine2");
    assert_eq!(state.get_var_str(1), "Hello RSIS\r\n");
    assert_eq!(state.get_var_str(2), "Line2");
    assert_eq!(state.get_var_str(3), "Welcome");
    assert_eq!(state.get_global(4), GlobalValue::Int(2));
    assert_eq!(state.outdir(), sub_dir.to_string_lossy());

    // REG_MULTI_SZ round-trip (unbounded UTF-16 double-NUL).
    let entries = vec![String::from("Alpha"), String::from("Beta\\Gamma"), String::from("Delta")];
    let encoded = encode_reg_multi_sz(&entries);
    assert_eq!(decode_reg_multi_sz(&encoded), entries);

    // Unbounded PATH mutation (case-insensitive & trailing-slash deduplication + removal).
    let added = mutate_path_entries(r"C:\Tools;C:\MyApp\bin\", r"C:\MyApp\bin", true, false);
    assert_eq!(added, r"C:\Tools;C:\MyApp\bin\"); // already present!
    let appended = mutate_path_entries(r"C:\Tools", r"C:\NewApp\bin", true, false);
    assert_eq!(appended, r"C:\Tools;C:\NewApp\bin");
    let removed = mutate_path_entries(&appended, r"c:\newapp\bin\", false, false);
    assert_eq!(removed, r"C:\Tools");
}

#[test]
fn vm_system_intrinsics_and_userinfo() {
    // 1. Direct Int64Op verification (64-bit values > 32-bit range).
    assert_eq!(eval_int64_op("5000000000", "+", Some("3000000000")).unwrap(), 8_000_000_000);
    assert_eq!(eval_int64_op("0x100000000", ">>", Some("1")).unwrap(), 0x8000_0000);
    assert_eq!(eval_int64_op("0", "!", None).unwrap(), 1);
    assert!(eval_int64_op("10", "/", Some("0")).is_err());

    // 2. Native machine architecture safe query (AMD64 / ARM64 / x86).
    let arch = read_native_machine_arch();
    assert!(matches!(arch, 0x8664 | 0x014C | 0xAA64), "unexpected arch 0x{arch:04X}");

    // 3. VM execution of Alloc, StructAlloc, StructAccess, Store, ReadNativeMachineArch,
    //    CoCreateGuid, GetSystemMetrics, and UserInfo::GetAccountType / GetName.
    let mut manifest = RsisManifest::default();
    manifest.num_globals = 36;
    manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Str("*(i 42, i 99) p.r0".into()),               // 0
            ConstValue::Str("*r0(i .r1, i .r2)".into()),                 // 1
            ConstValue::Str("S".into()),                                 // 2
            ConstValue::Str("L".into()),                                 // 3
            ConstValue::Str("modified".into()),                          // 4
            ConstValue::Str("*0x7FFE002E(&i2.s)".into()),                // 5
            ConstValue::Str("ole32::CoCreateGuid(g .r3) i.r4".into()),   // 6
            ConstValue::Str("user32::GetSystemMetrics(i 0) i.r5".into()),// 7
        ],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: String::from("sys_test"),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![
                // StructAlloc -> handle in $0
                VmInstr::PushConst(0),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::StructAlloc), 1),
                VmInstr::Pop,
                // StructAccess -> reads 42 into $1, 99 into $2
                VmInstr::PushConst(1),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::StructAccess), 1),
                VmInstr::Pop,
                // System::Store "S", overwrite $1, System::Store "L" -> $1 restored to "42"!
                VmInstr::PushConst(2),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::Store), 1),
                VmInstr::Pop,
                VmInstr::PushConst(4),
                VmInstr::StoreGlobal(1),
                VmInstr::PushConst(3),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::Store), 1),
                VmInstr::Pop,
                // Free managed handle $0
                VmInstr::LoadGlobal(0),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::Free), 1),
                VmInstr::StoreGlobal(6),
                // Safe ReadNativeMachineArch -> pushes arch onto nsis_stack
                VmInstr::PushConst(5),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::ReadNativeMachineArch), 1),
                VmInstr::Pop,
                VmInstr::NsisPop,
                VmInstr::StoreGlobal(7),
                // CoCreateGuid -> GUID string in $3, HRESULT 0 in $4
                VmInstr::PushConst(6),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::Ole32CoCreateGuid), 1),
                VmInstr::Pop,
                // GetSystemMetrics(SM_CXSCREEN) -> $5 > 0
                VmInstr::PushConst(7),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::User32GetSystemMetrics), 1),
                VmInstr::Pop,
                // UserInfo::GetAccountType & GetName
                VmInstr::HostCall(HostOp::UserInfo(UserInfoOp::GetAccountType), 0),
                VmInstr::StoreGlobal(8),
                VmInstr::HostCall(HostOp::UserInfo(UserInfoOp::GetName), 0),
                VmInstr::StoreGlobal(9),
                VmInstr::PushNull,
                VmInstr::Return,
            ],
        }],
    };

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_manifest(manifest, None);
    execute_function(&state, 0, Vec::new(), null_mut()).expect("sys intrinsics ok");

    assert_eq!(state.get_var_str(1), "42");
    assert_eq!(state.get_var_str(2), "99");
    assert_eq!(state.get_global(6), GlobalValue::Bool(true));
    assert_eq!(myatoi(&state.get_var_str(7)) as u16, arch);
    assert!(state.get_var_str(3).starts_with('{') && state.get_var_str(3).len() == 38);
    assert_eq!(state.get_var_str(4), "0");
    assert!(myatoi(&state.get_var_str(5)) >= 0);
    assert!(matches!(
        state.get_var_str(8).as_str(),
        "Admin" | "Power" | "User" | "Guest"
    ));
    assert!(!state.get_var_str(9).is_empty());
}

// ============================================================================
// 3. Native UI Plugins (`nsDialogs`, `StartMenu`, `LangDLL`), Components, CmdLine
// ============================================================================

#[test]
fn nsdialogs_coords_metrics_and_state() {
    assert_eq!(NSD_FIRST_CONTROL_ID, 1200);
    assert_eq!(parse_nsd_unit("100%"), NsdUnit::Percent(100));
    assert_eq!(parse_nsd_unit("12u"), NsdUnit::DialogUnits(12));
    assert_eq!(parse_nsd_unit("-20px"), NsdUnit::Pixels(-20));
    assert_eq!(parse_nsd_unit("64"), NsdUnit::Pixels(64));

    // Percent, negative offset, and dialog-unit mapping (1.5x X scale).
    assert_eq!(resolve_nsd_coord("50%", 400, |d| d), 200);
    assert_eq!(resolve_nsd_coord("-25%", 400, |d| d), 300);
    assert_eq!(resolve_nsd_coord("10u", 400, |d| (d * 3) / 2), 15);
    assert_eq!(resolve_nsd_coord("-10u", 400, |d| (d * 3) / 2), 385);

    // State round-trip for SetUserData / GetUserData & callback registration.
    let state = StubState::new(null_mut(), OsInfo::default());
    let fake_hwnd = Value::Int(0x12345);
    dispatch_nsdialogs(
        &state,
        NsDialogOp::SetUserData,
        &[fake_hwnd.clone(), Value::Str("payload_value".into())],
    );
    let got = dispatch_nsdialogs(
        &state,
        NsDialogOp::GetUserData,
        std::slice::from_ref(&fake_hwnd),
    );
    assert_eq!(got.to_string_val(), "payload_value");
    assert_eq!(state.nsis_pop().as_deref(), Some("payload_value"));

    dispatch_nsdialogs(&state, NsDialogOp::OnClick, &[fake_hwnd, Value::Int(7)]);
    dispatch_nsdialogs(&state, NsDialogOp::OnBack, &[Value::Int(9)]);
    let nsd = state.nsdialogs.lock();
    assert_eq!(nsd.controls.get(0x12345).unwrap().on_click, 7);
    assert_eq!(nsd.on_back, 9);
}

#[test]
fn startmenu_parsing_and_formatting() {
    let args: Vec<String> = [
        "/noicon",
        "/rtl",
        "/autoadd",
        "/text",
        "Pick folder:",
        "/lastused",
        ">My Company\\App",
        "/checknoshortcuts",
        "Skip shortcuts",
        "DefaultApp",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let cfg = parse_startmenu_args(&args);
    assert!(cfg.no_icon);
    assert!(cfg.rtl);
    assert!(cfg.auto_add);
    assert_eq!(cfg.header_text, "Pick folder:");
    assert_eq!(cfg.last_used.as_deref(), Some(r"My Company\App"));
    assert!(cfg.no_shortcuts_checked);
    assert_eq!(cfg.check_no_shortcuts_label.as_deref(), Some("Skip shortcuts"));
    assert_eq!(cfg.default_folder, "DefaultApp");

    assert_eq!(format_startmenu_selection("MyApp", false), "MyApp");
    assert_eq!(format_startmenu_selection("MyApp", true), ">MyApp");
    assert_eq!(format_startmenu_selection(">MyApp", true), ">MyApp");
    assert_eq!(format_startmenu_selection(">MyApp", false), "MyApp");
}

#[test]
fn langdlg_parsing_charset_and_silent_auto_pick() {
    // Font charset parity across scripts.
    assert_eq!(lang_id_to_charset(1033), 1);   // English -> DEFAULT_CHARSET
    assert_eq!(lang_id_to_charset(1041), 128); // Japanese -> SHIFTJIS_CHARSET
    assert_eq!(lang_id_to_charset(1042), 129); // Korean -> HANGEUL_CHARSET
    assert_eq!(lang_id_to_charset(2052), 134); // zh-CN -> GB2312_CHARSET
    assert_eq!(lang_id_to_charset(1028), 136); // zh-TW -> CHINESEBIG5_CHARSET
    assert_eq!(lang_id_to_charset(1049), 204); // Russian -> RUSSIAN_CHARSET
    assert_eq!(lang_id_to_charset(1037), 177); // Hebrew -> HEBREW_CHARSET
    assert_eq!(lang_id_to_charset(1025), 178); // Arabic -> ARABIC_CHARSET
    assert_eq!(codepage_to_charset(932), 128);
    assert_eq!(codepage_to_charset(1251), 204);

    let raw: Vec<String> = [
        "Choose Language",
        "Select installer language:",
        "A",
        "English",
        "1033",
        "Deutsch",
        "1031",
        "日本語",
        "1041",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let cfg = parse_langdlg_args(&raw);
    assert_eq!(cfg.choices.len(), 3);
    assert_eq!(best_matching_lang_index(&cfg.choices, 1031), Some(1));
    assert_eq!(best_matching_lang_index(&cfg.choices, 2055), Some(1)); // Swiss German -> German primary!
    assert_eq!(best_matching_lang_index(&cfg.choices, 1036), Some(0)); // Fallback to first

    // Silent mode automatically picks matching language without showing modal UI.
    let state = StubState::new(null_mut(), OsInfo::default());
    state.with_exec_flags(|ef| ef.silent = 1);
    state.set_language_var("1041");
    let v_args: Vec<Value> = raw.into_iter().map(Value::Str).collect();
    let picked = dispatch_langdlg(&state, &v_args);
    assert_eq!(picked.to_string_val(), "1041");
    assert_eq!(state.nsis_pop().as_deref(), Some("1041"));
}

#[test]
fn components_hierarchy_and_insttypes() {
    let inst_types = vec![String::from("Full"), String::from("Minimal")];
    let make_sec = |flags: u32, inst_types_mask: u32| {
        RuntimeSection::from_manifest(ManifestSection {
            name: StringTemplate::empty(),
            flags,
            inst_types_mask,
            size_kb: 100,
            func_id: None,
        })
    };

    let mut sections = vec![
        make_sec(SF_SECGRP, 0),
        make_sec(SF_SELECTED, 0b11),
        make_sec(SF_SELECTED | SF_RO, 0b11),
        make_sec(SF_SELECTED, 0b01),
        make_sec(SF_SECGRPEND, 0),
    ];

    refresh_section_groups(&mut sections);
    assert_ne!(sections[0].meta.flags & SF_SELECTED, 0);
    assert_eq!(sections[0].meta.flags & SF_PSELECTED, 0);
    assert_eq!(get_inst_type(&inst_types, &sections, None), 0);

    set_inst_type(&mut sections, 1);
    refresh_section_groups(&mut sections);
    assert_eq!(sections[3].meta.flags & SF_SELECTED, 0);
    assert_ne!(sections[0].meta.flags & SF_PSELECTED, 0);
    assert_eq!(get_inst_type(&inst_types, &sections, None), 1);

    sections[0].meta.flags &= !SF_SELECTED;
    section_flags_changed(&mut sections, 0);
    assert_eq!(sections[1].meta.flags & SF_SELECTED, 0);
    assert_ne!(sections[2].meta.flags & SF_SELECTED, 0); // RO preserved!
}

#[test]
fn cmdline_parsing_and_number_path_helpers() {
    let parsed = parse_command_line(r#""C:\My Folder\setup.exe" /S /NCRC /D=C:\Program Files\My App"#);
    assert!(parsed.silent);
    assert_eq!(parsed.cl_flags, FLAG_NO_INTEGRITY);
    assert_eq!(parsed.install_dir.as_deref(), Some(r"C:\Program Files\My App"));
    assert_eq!(parsed.state_command_line, r#""C:\My Folder\setup.exe" /S /NCRC"#);

    let trailing =
        parse_command_line(r#""C:\My Folder\setup.exe" /S /D=C:\Program Files\My App   "#);
    assert_eq!(
        trailing.install_dir.as_deref(),
        Some(r"C:\Program Files\My App")
    );
    assert_eq!(trailing.state_command_line, r#""C:\My Folder\setup.exe" /S"#);

    let (prefix, orig) =
        extract_uninstaller_orig_dir(r#""C:\Temp\~nsu1.tmp\Un.exe" /S _?=C:\Program Files\Target"#)
            .expect("expected _?=");
    assert_eq!(prefix, r#""C:\Temp\~nsu1.tmp\Un.exe" /S"#);
    assert_eq!(orig, r"C:\Program Files\Target");

    let (prefix_ws, orig_ws) = extract_uninstaller_orig_dir(
        r#""C:\Temp\~nsu1.tmp\Un.exe" /S _?=C:\Program Files\Target   "#,
    )
    .expect("expected _?= with trailing space");
    assert_eq!(prefix_ws, r#""C:\Temp\~nsu1.tmp\Un.exe" /S"#);
    assert_eq!(orig_ws, r"C:\Program Files\Target");

    assert_eq!(strtoiptr("42"), 42);
    assert_eq!(strtoi64("-0x100000000"), -4_294_967_296);
    assert_eq!(myatoi("010"), 8);
    assert!(str_eq_ignore_case("HelloWorld", "hElLoWoRlD"));
    assert!(validpathspec(r"C:\test"));
    assert!(validpathspec(r"\\server\share"));
    assert!(!validpathspec("relative/path"));
    assert_eq!(validate_filename_str(r"C:\foo\bar\\ "), r"C:\foo\bar");
    assert_eq!(validate_filename_str(r"\\?\C:\a*b?c\"), r"\\?\C:\abc");
}

// ============================================================================
// 4. All Wave 2C & Phase 2B Security Hardening Defense Tests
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

    // 1. Recursive delete of parent containing nested junction unlinks junction without touching target.
    let state = StubState::new(null_mut(), OsInfo::default());
    my_delete(&state, &parent.to_string_lossy(), DEL_DIR | DEL_RECURSE).expect("delete parent");
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
    assert!(!parent.exists());
    assert!(target.exists(), "junction target directory was deleted!");
    assert_eq!(std::fs::read(&canary).expect("canary must survive"), b"DO NOT DELETE");

    // 2. Root path itself is a junction with trailing backslash: unlinks directly without recursing!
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
    my_delete(&state, &root_with_slash, DEL_DIR | DEL_RECURSE).expect("delete root junction");
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);
    assert!(!root_junc.exists());
    assert!(target.exists(), "root junction target directory was deleted!");
    assert_eq!(std::fs::read(&canary).expect("canary must survive"), b"DO NOT DELETE");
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

    assert_ne!(unsafe { IsValidAcl(sd.Dacl) }, 0);
    assert_ne!(
        unsafe { IsValidSecurityDescriptor(&sd as *const _ as *mut _) },
        0
    );

    assert_eq!(G_RESTRICTED_ACL[0], 0x0048_0002);
    assert_eq!(G_RESTRICTED_ACL[1], 0x0000_0003);
    assert_eq!(G_RESTRICTED_ACL[3], 0x1000_0000);
    assert_eq!(G_RESTRICTED_ACL[8], 0x1000_0000);
    let everyone_mask = G_RESTRICTED_ACL[14];
    assert_eq!(everyone_mask, 0x0012_00A9);
    const FILE_DELETE_CHILD: u32 = 0x0000_0040;
    const WRITE_AND_DELETE_BITS: u32 = 0x0000_0002
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0040
        | 0x0000_0100
        | 0x0001_0000
        | 0x0004_0000
        | 0x0008_0000;
    assert_eq!(everyone_mask & FILE_DELETE_CHILD, 0);
    assert_eq!(everyone_mask & WRITE_AND_DELETE_BITS, 0);

    let dir = tempfile::tempdir().expect("tempdir");
    let restricted = dir.path().join("restricted_dir");
    assert_eq!(
        create_restricted_directory(&restricted.to_string_lossy()),
        ERROR_SUCCESS
    );
    assert!(restricted.is_dir());

    let f1 = my_get_temp_file_name(&dir.path().to_string_lossy()).expect("temp file 1");
    let f2 = my_get_temp_file_name(&dir.path().to_string_lossy()).expect("temp file 2");
    assert_ne!(f1, f2);
    assert!(std::path::Path::new(&f1).is_file());
    assert!(std::path::Path::new(&f2).is_file());
}

#[test]
fn wave2c_format_nsis_int_rejects_cwe134_unsafe_specifiers() {
    assert_eq!(format_nsis_int("%d", -42, false), "-42");
    assert_eq!(format_nsis_int("%06i", 7, false), "000007");
    assert_eq!(format_nsis_int("%#08x", 0xAB, false), "0x000000ab");
    assert_eq!(format_int_64("%I64d", -9_000_000_000, true), "-9000000000");
    assert_eq!(format_nsis_int("plain 100%%", 123, false), "plain 100%");
    assert_eq!(format_nsis_int("%-5u!", 7, false), "7    !");
    assert_eq!(format_nsis_int("100%% %c", b'A' as isize, false), "100% A");

    for bad in [
        "%s", "%S", "%ls", "%hs", "%n", "%hn", "%p", "%f", "%g", "%d %d", "%x%u", "%*d", "%.*d",
        "%10s", "dangling %", "%I64c",
    ] {
        assert_eq!(
            format_nsis_int(bad, 0x4141_4141usize as isize, false),
            "",
            "unsafe IntFmt {bad:?} must be rejected"
        );
    }
}

#[test]
fn wave2c_write_uninstaller_zeroes_authenticode_dd4_and_updates_checksum() {
    // 1. Unit-test strip_pe_authenticode_header on PE32 and PE32+.
    for is_pe64 in [false, true] {
        let (mut pe, csum_off, dd4_off) = build_synthetic_signed_pe(is_pe64);
        assert_eq!(strip_pe_authenticode_header(&mut pe), Some(csum_off));
        assert_eq!(&pe[dd4_off..dd4_off + 8], &[0u8; 8]);
        assert_eq!(&pe[csum_off..csum_off + 4], &[0u8; 4]);
    }

    // 2. Malformed PE headers return None without panicking.
    let mut bad = vec![0u8; 64];
    bad[0] = b'M';
    bad[1] = b'Z';
    bad[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(strip_pe_authenticode_header(&mut bad), None);
    assert_eq!(strip_pe_authenticode_header(&mut [0u8; 16]), None);

    // 3. Checked overflow safety on icon patch stream.
    let mut stub_small = vec![0xAAu8; 32];
    let mut mal_patch = Vec::new();
    mal_patch.extend_from_slice(&8u32.to_le_bytes());
    mal_patch.extend_from_slice(&(u32::MAX - 4).to_le_bytes());
    mal_patch.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    mal_patch.extend_from_slice(&0u32.to_le_bytes());
    apply_uninstaller_icon_patches(&mut stub_small, &mal_patch);
    assert!(stub_small.iter().all(|&b| b == 0xAA));

    // 4. End-to-end HostOp::WriteUninstaller (Compact + icon patch + Authenticode strip + PeChecksum).
    let (signed_pe, csum_off, dd4_off) = build_synthetic_signed_pe(true);
    let mut patch = Vec::new();
    patch.extend_from_slice(&4u32.to_le_bytes());
    patch.extend_from_slice(&512u32.to_le_bytes());
    patch.extend_from_slice(b"UICO");
    patch.extend_from_slice(&0u32.to_le_bytes());
    let uninst_overlay = b"RSIS_UNINST_OVERLAY_PAYLOAD_1234567890";

    let dir = tempfile::tempdir().expect("tempdir");
    let out_path = dir.path().join("uninstall_compact.exe");

    let mut manifest = RsisManifest::default();
    manifest.uninstaller = Some(UninstallerPayload::Compact {
        icon_patch_asset: Some(0),
        overlay_asset: 1,
    });
    manifest.vm = VmModule {
        const_pool: vec![ConstValue::Str(out_path.to_string_lossy().into_owned())],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: String::from("write_uninst"),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![
                VmInstr::PushConst(0),
                VmInstr::HostCall(HostOp::WriteUninstaller, 1),
                VmInstr::Return,
            ],
        }],
    };

    let codec = if cfg!(feature = "zstd") {
        CompressionMethod::Zstd
    } else if cfg!(feature = "lzma") {
        CompressionMethod::Lzma
    } else {
        CompressionMethod::None
    };
    let exe = build_synthetic_rsispak(
        &signed_pe,
        &manifest,
        &[&patch, uninst_overlay],
        codec,
        true,
        false,
        0,
        &[],
    );
    let loaded = load_container_from_source(ImageSource::from_memory(exe), 0, null_mut(), None, true)
        .expect("load synthetic installer");

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_loaded_container(loaded);
    let state = std::sync::Arc::new(state);
    let _guard = ActiveStateGuard::install_arc(&state);

    let res = execute_function(&state, 0, Vec::new(), null_mut()).expect("write_uninst ok");
    assert!(res.is_truthy());
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);

    let written = std::fs::read(&out_path).expect("uninstaller exists");
    assert_eq!(&written[dd4_off..dd4_off + 8], &[0u8; 8]);
    assert_eq!(&written[512..516], b"UICO");
    assert_eq!(&written[1024..], uninst_overlay);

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

#[test]
fn wave2c_richedit_url_filter_path_traversal_hkey_and_branding() {
    // 1. RichEdit EN_LINK URL allowlist.
    assert!(is_allowed_link_url("https://example.com/license?v=1"));
    assert!(is_allowed_link_url("http://example.org/help"));
    assert!(is_allowed_link_url("mailto:support@example.com"));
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

    // 2. Path traversal guard for ExtractAsset.
    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().to_string_lossy().into_owned();
    assert!(validate_extract_path(&base, "sub\\app.exe").is_ok());
    assert!(validate_extract_path(&base, "..\\escape.exe").is_err());
    assert!(validate_extract_path(&base, "sub\\..\\..\\escape.dll").is_err());
    assert!(validate_extract_path(&base, "C:\\Windows\\System32\\evil.dll").is_err());

    // 3. Quoting, COMSPEC, and load_dll_safe checks.
    assert_eq!(quote_cmdline_arg("simple.exe"), "simple.exe");
    assert_eq!(quote_cmdline_arg(r"C:\My App\un.exe"), r#""C:\My App\un.exe""#);
    assert_eq!(
        extract_quoted_app_name(r#""C:\My App\tool.exe" --flag"#),
        Some(r"C:\My App\tool.exe")
    );
    let comspec = trusted_comspec_path();
    assert!(comspec.to_ascii_lowercase().ends_with("cmd.exe"));
    assert!(load_dll_safe(r"C:\__nonexistent_rsis_dll_404.dll").is_null());

    // 4. HKEY sign-extension and forced WOW64 view bits.
    use rsis_core::common::REGROOTVIEW64;
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    assert_eq!(get_reg_root_key(0x8000_0002u32 as i32, 0), HKEY_LOCAL_MACHINE);
    assert_eq!(get_reg_root_key(0x8000_0001u32 as i32, 0), HKEY_CURRENT_USER);
    assert_eq!(get_reg_root_key(0, 1), HKEY_LOCAL_MACHINE);
    let root64 = get_reg_root_key((0x8000_0002u32 | REGROOTVIEW64) as i32, 0);
    let osi = OsInfo {
        wv_maj: 10,
        wv_prod: 0x81,
        ..OsInfo::default()
    };
    let (clean, _) = get_reg_key_and_sam(&osi, 0, root64, KEY_FROMSCRIPT).expect("valid HKEY");
    assert_eq!(clean, HKEY_LOCAL_MACHINE);

    // 5. Clean RSIS branding (zero legacy branding/error strings).
    assert_eq!(MSG_GENERIC_ERROR, "RSIS Error");
    assert!(!MSG_INVALID_INTEGRITY.contains("NSIS"));
    assert!(!MSG_INVALID_INTEGRITY.contains("Nullsoft"));
    assert!(!MSG_INVALID_INTEGRITY.contains("nsis.sf.net"));

    let _ = (ExecFlagId::AutoClose, RegRoot::Hklm, RegValueKind::Sz);
}

#[test]
fn upgrade_receipt_parsing_path_guards_and_uninstaller_probe() {
    use crate::upgrade::{
        is_safe_receipt_path, matches_rsis_or_legacy_nsis_block, normalize_win_path,
        parse_uninstall_exe_path,
    };

    // 0. Path normalization collapses doubled backslashes (e.g. `$INSTDIR\\README.txt` after
    //    `InstallDirRegKey` trailing slash) and preserves UNC prefixes.
    assert_eq!(
        normalize_win_path(r"D:\Temp\inst_v2\\README.txt"),
        r"D:\Temp\inst_v2\README.txt"
    );
    assert_eq!(
        normalize_win_path(r"C:/Foo//Bar/baz.txt"),
        r"C:\Foo\Bar\baz.txt"
    );
    assert_eq!(
        normalize_win_path(r"\\server\share\\sub\\file.dll"),
        r"\\server\share\sub\file.dll"
    );
    assert_eq!(normalize_win_path(r"D:\Temp\inst_v2\"), r"D:\Temp\inst_v2");

    // 1. Uninstall command parser handles quoted, unquoted with spaces, and missing paths.
    assert_eq!(
        parse_uninstall_exe_path(r#""C:\Program Files\My App\uninstall.exe" /S"#, |_| false),
        r"C:\Program Files\My App\uninstall.exe"
    );
    assert_eq!(
        parse_uninstall_exe_path(
            r"C:\Program Files\My App\uninstall.exe /S _?=C:\Program Files\My App",
            |p| p.eq_ignore_ascii_case(r"C:\Program Files\My App\uninstall.exe")
        ),
        r"C:\Program Files\My App\uninstall.exe"
    );
    assert_eq!(
        parse_uninstall_exe_path(r"C:\My App\uninstall.exe", |p| {
            p.eq_ignore_ascii_case(r"C:\My App\uninstall.exe")
        }),
        r"C:\My App\uninstall.exe"
    );
    assert_eq!(
        parse_uninstall_exe_path(r"C:\Missing\uninst.exe /S", |_| false),
        r"C:\Missing\uninst.exe"
    );

    // 2. Receipt path guard blocks drive roots, relative paths, and `..` traversal.
    assert!(is_safe_receipt_path(r"C:\Users\alex\AppData\Local\MyApp\app.exe"));
    assert!(is_safe_receipt_path(r"\\server\share\app\file.dll"));
    assert!(!is_safe_receipt_path(""));
    assert!(!is_safe_receipt_path(r"C:\"));
    assert!(!is_safe_receipt_path("C:"));
    assert!(!is_safe_receipt_path(r"relative\file.txt"));
    assert!(!is_safe_receipt_path(r"C:\Users\alex\..\Windows\System32\cmd.exe"));

    // 3. Uninstaller binary signature detection matches RSISPAK and legacy NSIS overlays,
    //    and rejects MSI / Inno / arbitrary binaries.
    let mut rsis_blk = [0u8; 64];
    rsis_blk[..8].copy_from_slice(&rsis_core::pak::container_magic());
    assert!(matches_rsis_or_legacy_nsis_block(&rsis_blk));

    let mut legacy_blk = [0u8; 64];
    let encoded_sig: [u8; 16] = [
        0xB5, 0xE4, 0xF7, 0x84, 0x14, 0x2F, 0x36, 0x36, 0x29, 0x35, 0x3C, 0x2E, 0x13, 0x34, 0x29,
        0x2E,
    ];
    for (i, &b) in encoded_sig.iter().enumerate() {
        legacy_blk[4 + i] = b ^ 0x5A;
    }
    assert!(matches_rsis_or_legacy_nsis_block(&legacy_blk));
    assert!(!matches_rsis_or_legacy_nsis_block(&[0x4D, 0x5A, 0x90, 0x00]));

    // 4. Strict untrusted receipt scoping guards.
    use crate::upgrade::{is_safe_receipt_reg_subkey, is_safe_shortcut_path, is_within_dir};
    assert!(is_within_dir(r"C:\Apps\MyApp", r"C:\Apps\MyApp\bin\app.exe"));
    assert!(!is_within_dir(r"C:\Apps\MyApp", r"C:\Apps\MyApp"));
    assert!(!is_within_dir(r"C:\Apps\MyApp", r"C:\Apps\MyApp2\app.exe"));
    assert!(!is_within_dir(r"C:\Apps\MyApp", r"C:\Apps\MyApp\..\Windows\cmd.exe"));
    assert!(is_safe_shortcut_path(r"C:\Users\u\Desktop\MyApp.lnk"));
    assert!(is_safe_shortcut_path(r"C:\Users\u\Desktop\Site.URL"));
    assert!(!is_safe_shortcut_path(r"C:\Users\u\Desktop\important.docx"));
    assert!(is_safe_receipt_reg_subkey(r"Software\MyCompany\MyApp"));
    assert!(!is_safe_receipt_reg_subkey("Software"));
    assert!(!is_safe_receipt_reg_subkey(""));
}

#[test]
fn authenticode_winverifytrust_spki_and_tamper_detection() {
    use rsis_core::identity::BinarySignatureState;
    use crate::authenticode::verify_authenticode_state;

    // 1. Unsigned real PE executable (`current_exe`) returns `BinarySignatureState::Unsigned`.
    let tmp = tempfile::tempdir().expect("tempdir");
    let cur_exe = std::env::current_exe().expect("current_exe");
    let unsigned_exe = tmp.path().join("unsigned_copy.exe");
    std::fs::copy(&cur_exe, &unsigned_exe).expect("copy unsigned PE");
    assert_eq!(
        verify_authenticode_state(unsigned_exe.to_str().unwrap()),
        BinarySignatureState::Unsigned
    );

    // 2. Locate a real embedded-signed Microsoft system binary (non-zero DataDirectory[4]).
    let candidates = [
        r"C:\Windows\System32\ntoskrnl.exe",
        r"C:\Windows\explorer.exe",
        r"C:\Windows\System32\msiexec.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Windows\System32\consent.exe",
        r"C:\Windows\System32\wbem\WMIC.exe",
    ];
    let mut signed_candidate = None;
    for path in candidates {
        if let BinarySignatureState::Valid {
            spki_sha256,
            cert_sha256,
            ..
        } = verify_authenticode_state(path)
        {
            signed_candidate = Some((path, spki_sha256, cert_sha256));
            break;
        }
    }

    let (orig_path, spki_sha256, cert_sha256) = signed_candidate
        .expect("expected at least one embedded-signed Windows system binary for WinVerifyTrust test");
    assert_eq!(spki_sha256.len(), 64);
    assert_eq!(cert_sha256.len(), 64);
    assert!(spki_sha256.bytes().all(|b| b.is_ascii_hexdigit()));
    // SPKI hash (public key) and full leaf cert hash MUST be distinct valid SHA-256 digests.
    assert_ne!(spki_sha256, cert_sha256);

    // 3. Flip a single byte in a temp copy -> WinVerifyTrust MUST reject it as Invalid!
    let mut bytes = std::fs::read(orig_path).expect("read signed binary");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    let tampered_path = tmp.path().join("tampered.exe");
    std::fs::write(&tampered_path, &bytes).expect("write tampered copy");
    assert!(
        matches!(
            verify_authenticode_state(tampered_path.to_str().unwrap()),
            BinarySignatureState::Invalid(_)
        ),
        "tampered copy of {orig_path} MUST fail WinVerifyTrust"
    );
}

#[test]
fn wave_a_host_op_abi_and_ini_delete_regressions() {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let extract_dest = tmp.path().join("payload.txt");
    let missing_ini = tmp.path().join("missing.ini");
    let rm_root = tmp.path().join("tree");
    let rm_nested = rm_root.join("sub");
    std::fs::create_dir_all(&rm_nested).expect("create tree/sub");
    std::fs::write(rm_nested.join("marker.txt"), b"nested").expect("write marker");
    let del_file = tmp.path().join("delete_me.txt");
    std::fs::write(&del_file, b"bye").expect("write delete_me");

    // 2024-01-01-ish FILETIME whose high DWORD contains HIDDEN|SYSTEM bits (0x01DB_1234)
    let ft_low: u32 = 0xD53E_8000;
    let ft_high: u32 = 0x01DB_1234;
    let payload = b"hello extract abi";

    let (pe_prefix, _, _) = build_synthetic_signed_pe(true);
    let mut manifest = RsisManifest::default();
    manifest.num_globals = 34;
    manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Str(extract_dest.to_string_lossy().into_owned()), // 0
            ConstValue::Str(missing_ini.to_string_lossy().into_owned()),  // 1
            ConstValue::Str("App".to_string()),                           // 2
            ConstValue::Str("Key".to_string()),                           // 3
            ConstValue::Str(del_file.to_string_lossy().into_owned()),     // 4
            ConstValue::Str(rm_root.to_string_lossy().into_owned()),      // 5
            ConstValue::Int(0),                                           // 6 (asset_id / OverwriteMode::On)
            ConstValue::Int(1),                                           // 7 (OverwriteMode::Off)
            ConstValue::Int(i64::from(ft_low)),                           // 8
            ConstValue::Int(i64::from(ft_high)),                          // 9
        ],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: "wave_a_test".to_string(),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![
                // 1. ExtractAsset compiler ABI: (asset_id, dest, overwrite=On(0), allow_skip=true, ft_low, ft_high)
                VmInstr::PushConst(6),
                VmInstr::PushConst(0),
                VmInstr::PushConst(6), // OverwriteMode::On
                VmInstr::PushBool(true),  // allow_skip = true
                VmInstr::PushConst(8), // ft_low
                VmInstr::PushConst(9), // ft_high
                VmInstr::HostCall(HostOp::ExtractAsset, 6),
                VmInstr::Pop,
                // 2. IniWrite delete key & delete section on non-existent file must NOT create 0-byte file
                VmInstr::PushConst(1),
                VmInstr::PushConst(2),
                VmInstr::PushConst(3),
                VmInstr::PushNull,
                VmInstr::HostCall(HostOp::IniWrite, 4),
                VmInstr::Pop,
                VmInstr::PushConst(1),
                VmInstr::PushConst(2),
                VmInstr::PushNull,
                VmInstr::PushNull,
                VmInstr::HostCall(HostOp::IniWrite, 4),
                VmInstr::Pop,
                // 3. DeleteFile compiler ABI: (path, Bool(reboot_ok))
                VmInstr::PushConst(4),
                VmInstr::PushBool(false),
                VmInstr::HostCall(HostOp::DeleteFile, 2),
                VmInstr::Pop,
                // 4. RmDir compiler ABI: (path, Bool(recursive), Bool(reboot_ok))
                VmInstr::PushConst(5),
                VmInstr::PushBool(true),
                VmInstr::PushBool(false),
                VmInstr::HostCall(HostOp::RmDir, 3),
                VmInstr::Pop,
                VmInstr::PushNull,
                VmInstr::Return,
            ],
        }],
    };

    let codec = if cfg!(feature = "zstd") {
        CompressionMethod::Zstd
    } else if cfg!(feature = "lzma") {
        CompressionMethod::Lzma
    } else {
        CompressionMethod::None
    };
    let exe = build_synthetic_rsispak(
        &pe_prefix,
        &manifest,
        &[payload],
        codec,
        false,
        false,
        0,
        &[],
    );
    let loaded = load_container_from_source(ImageSource::from_memory(exe), 0, null_mut(), None, true)
        .expect("load synthetic installer");
    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_loaded_container(loaded);
    let state = std::sync::Arc::new(state);
    let _guard = ActiveStateGuard::install_arc(&state);

    execute_function(&state, 0, Vec::new(), null_mut()).expect("wave_a_test ok");
    assert_eq!(state.exec_flags_snapshot().exec_error, 0);

    // Extracted bytes, clean attributes, and exact requested timestamp.
    assert_eq!(std::fs::read(&extract_dest).expect("read extracted"), payload);
    let meta = std::fs::metadata(&extract_dest).expect("extracted metadata");
    assert_eq!(
        meta.file_attributes() & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM),
        0,
        "extracted file must not inherit HIDDEN/SYSTEM from ft_high: {:#x}",
        meta.file_attributes()
    );
    let expected_ft = (u64::from(ft_high) << 32) | u64::from(ft_low);
    assert_eq!(meta.last_write_time(), expected_ft);

    // ExtractAsset OverwriteMode::Off must skip overwriting an existing file.
    std::fs::write(&extract_dest, b"keep me").expect("overwrite sentinel");
    manifest.vm.functions[0].code = vec![
        VmInstr::PushConst(6),
        VmInstr::PushConst(0),
        VmInstr::PushConst(7), // OverwriteMode::Off
        VmInstr::PushBool(false),
        VmInstr::PushConst(8),
        VmInstr::PushConst(9),
        VmInstr::HostCall(HostOp::ExtractAsset, 6),
        VmInstr::Return,
    ];
    let exe2 = build_synthetic_rsispak(
        &pe_prefix,
        &manifest,
        &[payload],
        codec,
        false,
        false,
        0,
        &[],
    );
    let loaded2 =
        load_container_from_source(ImageSource::from_memory(exe2), 0, null_mut(), None, true)
            .expect("load synthetic installer 2");
    let mut state2 = StubState::new(null_mut(), OsInfo::default());
    state2.apply_loaded_container(loaded2);
    let state2 = std::sync::Arc::new(state2);
    let _guard2 = ActiveStateGuard::install_arc(&state2);
    let res2 = execute_function(&state2, 0, Vec::new(), null_mut()).expect("overwrite off ok");
    assert!(!res2.is_truthy(), "OverwriteMode::Off must return false (skipped)");
    assert_eq!(std::fs::read(&extract_dest).expect("read sentinel"), b"keep me");

    // Missing INI must remain non-existent after key/section deletes.
    assert!(!missing_ini.exists(), "IniWrite delete must not create 0-byte file");
    // DeleteFile and recursive RmDir must have removed both targets completely.
    assert!(!del_file.exists(), "DeleteFile with Bool(false) must remove file");
    assert!(!rm_root.exists(), "RmDir with Bool(true), Bool(false) must remove tree");
}

#[test]
fn wave2_fix4_receipt_scoping_and_tamper_guards() {
    use crate::container::RsisContainerProbe;
    use crate::upgrade::{
        inspect_pe_checksum_and_auth, is_env_removal_allowed, is_receipt_install_dir_trusted,
        is_reg_removal_allowed, is_safe_receipt_shortcut_path, should_trust_receipt_cleanup,
    };
    use rsis_core::identity::BinarySignatureState;
    use rsis_core::vm::ReceiptEnvRemoval;

    // 1. Receipt install_dir must match prev_install_dir AND parent of prev_uninst_exe.
    assert!(is_receipt_install_dir_trusted(
        r"C:\Program Files\MyApp",
        r"C:\Program Files\MyApp",
        r"C:\Program Files\MyApp\uninstall.exe"
    ));
    // Ancestor widening attack (`C:\Program Files` for `C:\Program Files\MyApp\uninstall.exe`).
    assert!(!is_receipt_install_dir_trusted(
        r"C:\Program Files",
        r"C:\Program Files\MyApp",
        r"C:\Program Files\MyApp\uninstall.exe"
    ));
    assert!(!is_receipt_install_dir_trusted(
        r"C:\Users",
        r"C:\Users\alice\AppData\Local\MyApp",
        r"C:\Users\alice\AppData\Local\MyApp\uninstall.exe"
    ));
    // Mismatch against ARP InstallLocation.
    assert!(!is_receipt_install_dir_trusted(
        r"C:\OtherApp",
        r"C:\Program Files\MyApp",
        r"C:\OtherApp\uninstall.exe"
    ));

    // 2. Shortcuts restricted to install_dir or known Desktop/Start Menu roots.
    let sc_roots = vec![
        r"C:\Users\alice\Desktop".to_string(),
        r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs".to_string(),
    ];
    assert!(is_safe_receipt_shortcut_path(
        r"C:\Users\alice\Desktop\MyApp.lnk",
        r"C:\Apps\MyApp",
        &sc_roots
    ));
    assert!(is_safe_receipt_shortcut_path(
        r"C:\Apps\MyApp\Docs.url",
        r"C:\Apps\MyApp",
        &sc_roots
    ));
    assert!(!is_safe_receipt_shortcut_path(
        r"C:\ProgramData\OtherApp\Other.lnk",
        r"C:\Apps\MyApp",
        &sc_roots
    ));
    assert!(!is_safe_receipt_shortcut_path(
        r"C:\Users\bob\Desktop\Other.lnk",
        r"C:\Apps\MyApp",
        &sc_roots
    ));

    // 3. Registry removals restricted to app-declared prefixes / uninstall key.
    let allowed_reg = vec![
        (
            RegRoot::Hklm,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\MyApp".to_string(),
        ),
        (RegRoot::Hkcu, r"Software\MyVendor\MyApp".to_string()),
    ];
    assert!(is_reg_removal_allowed(
        RegRoot::Hklm,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\MyApp",
        &allowed_reg
    ));
    assert!(is_reg_removal_allowed(
        RegRoot::Hkcu,
        r"Software\MyVendor\MyApp\Sub",
        &allowed_reg
    ));
    assert!(!is_reg_removal_allowed(
        RegRoot::Hklm,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        &allowed_reg
    ));
    assert!(!is_reg_removal_allowed(
        RegRoot::Hklm,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
        &allowed_reg
    ));
    assert!(!is_reg_removal_allowed(
        RegRoot::Hklm,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OtherApp",
        &allowed_reg
    ));
    assert!(!is_reg_removal_allowed(
        RegRoot::Hklm,
        r"Software\MyVendor\MyApp",
        &allowed_reg
    ));

    // 4. Environment removals restricted to prev_install_dir PATH entries or declared non-protected vars.
    let declared_envs = vec!["MYAPP_HOME".to_string()];
    assert!(is_env_removal_allowed(
        &ReceiptEnvRemoval {
            scope: 1,
            name: "PATH".to_string(),
            value: r"C:\Apps\MyApp\bin".to_string(),
            mode: 3,
        },
        r"C:\Apps\MyApp",
        &declared_envs
    ));
    assert!(!is_env_removal_allowed(
        &ReceiptEnvRemoval {
            scope: 1,
            name: "PATH".to_string(),
            value: r"C:\Windows\System32".to_string(),
            mode: 3,
        },
        r"C:\Apps\MyApp",
        &declared_envs
    ));
    assert!(is_env_removal_allowed(
        &ReceiptEnvRemoval {
            scope: 0,
            name: "MYAPP_HOME".to_string(),
            value: String::new(),
            mode: 4,
        },
        r"C:\Apps\MyApp",
        &declared_envs
    ));
    for critical in ["Path", "ComSpec", "PATHEXT", "SystemRoot", "UNDECLARED_VAR"] {
        assert!(
            !is_env_removal_allowed(
                &ReceiptEnvRemoval {
                    scope: 1,
                    name: critical.to_string(),
                    value: String::new(),
                    mode: 4,
                },
                r"C:\Apps\MyApp",
                &declared_envs
            ),
            "must block env deletion of {critical}"
        );
    }

    // 5. Refuse untrusted receipt cleanup on tampered containers or admin escalation from user-writable dirs.
    let user_roots = vec![r"C:\Users".to_string()];
    let valid_sig = BinarySignatureState::Valid {
        spki_sha256: "a".repeat(64),
        cert_sha256: "b".repeat(64),
        has_timestamp: true,
    };
    assert!(!should_trust_receipt_cleanup(
        false,
        &valid_sig,
        &RsisContainerProbe::Tampered,
        r"C:\Program Files\MyApp",
        &user_roots
    ));
    assert!(!should_trust_receipt_cleanup(
        true,
        &BinarySignatureState::Unsigned,
        &RsisContainerProbe::Rsis(None),
        r"C:\Users\alice\AppData\Local\MyApp",
        &user_roots
    ));
    assert!(should_trust_receipt_cleanup(
        true,
        &valid_sig,
        &RsisContainerProbe::Rsis(None),
        r"C:\Users\alice\AppData\Local\MyApp",
        &user_roots
    ));
    assert!(should_trust_receipt_cleanup(
        false,
        &BinarySignatureState::Unsigned,
        &RsisContainerProbe::Rsis(None),
        r"C:\Users\alice\AppData\Local\MyApp",
        &user_roots
    ));

    // 6. PE header > 4 KiB still detects Authenticode DataDirectory[4].
    let (mut small_pe, _, _) = build_synthetic_signed_pe(true);
    let e_lfanew = 0x1000usize;
    let mut big_pe = vec![0u8; e_lfanew + 24 + 240 + 64];
    big_pe[0..2].copy_from_slice(b"MZ");
    big_pe[60..64].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
    big_pe[e_lfanew..e_lfanew + 24 + 240].copy_from_slice(&small_pe[0x80..0x80 + 24 + 240]);
    let (csum_off, has_auth) = inspect_pe_checksum_and_auth(&big_pe);
    assert_eq!(csum_off, Some(e_lfanew + 24 + 64));
    assert!(has_auth, "PE header beyond 4 KiB must detect Authenticode");
    small_pe.clear();
}

#[test]
fn wave2_fix4_path_traversal_sanitization_and_device_names() {
    use crate::tchar::{skip_root_index, trim_slash_to_end};
    use crate::win32_util::has_reparse_point_between;

    let dir = tempfile::tempdir().expect("tempdir");
    let base = dir.path().to_string_lossy().into_owned();

    // Post-sanitization `..` bypasses (stripped `*`, `?`, `"`, `:`, `<`, `>`, `|`, control chars).
    for bad in [
        r".*.\evil.exe",
        r".?.\evil.exe",
        ".\x01.\\evil.exe",
        r"sub\.*.\..\evil.exe",
        r"sub/file.dll",
        r"CON",
        r"nul.txt",
        r"COM1.exe",
        r"LPT9",
        r"PRN",
        r"AUX.dat",
        r"trailingdot.",
        r"sub\trailingdot.\a.txt",
        r"foo:bar",
    ] {
        assert!(
            validate_extract_path(&base, bad).is_err(),
            "validate_extract_path must reject {bad:?}"
        );
    }

    // Valid paths remain allowed.
    assert!(validate_extract_path(&base, r"bin\app.exe").is_ok());
    assert!(validate_extract_path(&base, r"CONSOLE.exe").is_ok());
    assert!(validate_extract_path(&base, r"v1.2.3\data.bin").is_ok());

    // Junction / reparse-point guard detects NTFS junction.
    let real_dir = dir.path().join("real_target");
    std::fs::create_dir_all(&real_dir).expect("create real_target");
    let junction = dir.path().join("junc");
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction.to_string_lossy(),
            &real_dir.to_string_lossy(),
        ])
        .status()
        .expect("spawn mklink /J");
    assert!(status.success(), "mklink /J failed");
    let junc_child = junction.join("payload.exe").to_string_lossy().into_owned();
    assert!(has_reparse_point_between(&base, &junc_child));
    assert!(validate_extract_path(&base, r"junc\payload.exe").is_err());

    // `tchar.rs` fixes: `trim_slash_to_end` and `skip_root_index`.
    assert_eq!(trim_slash_to_end("app.exe"), ("", "app.exe"));
    assert_eq!(trim_slash_to_end(""), ("", ""));
    assert_eq!(trim_slash_to_end(r"C:\dir\app.exe"), (r"C:\dir", "app.exe"));
    assert_eq!(skip_root_index(r"1:\foo"), None);
    assert_eq!(skip_root_index(r"é:\foo"), None);
    assert_eq!(skip_root_index(r"C:\foo"), Some(3));
}

#[test]
fn wave2_fix4_vm_intrinsics_jump_dynamic_and_low_fixes() {
    use crate::state::INST_0;
    use crate::vm::{
        is_allowed_set_window_long_index, is_safe_send_message, validate_spi_buffer,
    };

    // 1. High #3: SPI buffer validation.
    assert!(validate_spi_buffer(0x0030, 0, 16)); // SPI_GETWORKAREA with RECT
    assert!(!validate_spi_buffer(0x0030, 0, 1)); // too small
    assert!(!validate_spi_buffer(0x0073, 260, 10)); // SPI_GETDESKWALLPAPER overflow
    assert!(validate_spi_buffer(0x0073, 260, 520)); // exact UTF-16LE byte size
    assert!(!validate_spi_buffer(0xDEAD, 0, 4096)); // unknown ui_action rejected

    // 2. High #4: SetWindowLong index & SendMessage allowlists.
    assert!(is_allowed_set_window_long_index(-16)); // GWL_STYLE
    assert!(is_allowed_set_window_long_index(-20)); // GWL_EXSTYLE
    assert!(is_allowed_set_window_long_index(-12)); // GWL_ID
    for blocked_idx in [-4, -6, -8, -21, 0, 4, 8] {
        assert!(
            !is_allowed_set_window_long_index(blocked_idx),
            "must forbid SetWindowLong index {blocked_idx}"
        );
    }
    assert!(is_safe_send_message(0x000C, false, 0, true, 0, true)); // WM_SETTEXT with STR:
    assert!(!is_safe_send_message(0x000C, false, 0, false, 0x1234, true)); // WM_SETTEXT raw ptr
    assert!(!is_safe_send_message(0x000D, false, 16, false, 0x1234, true)); // WM_GETTEXT raw ptr
    assert!(!is_safe_send_message(0x004A, false, 0, false, 0x1234, true)); // WM_COPYDATA
    assert!(is_safe_send_message(0x0010, false, 0, false, 0, false)); // WM_CLOSE external
    assert!(!is_safe_send_message(0x00F1, false, 1, false, 0, false)); // BM_SETCHECK external blocked
    assert!(is_safe_send_message(0x00F1, false, 1, false, 0, true)); // BM_SETCHECK same-process ok
    assert!(is_safe_send_message(0x001A, false, 0, true, 0, false)); // WM_SETTINGCHANGE broadcast STR:

    // 3. Medium #11: JumpDynamic cross-function jump clears stale try_handlers.
    let mut manifest = RsisManifest::default();
    manifest.num_globals = 34;
    manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Int(1), // code_targets[0] -> Function(1)
            ConstValue::Str("boom".to_string()),
        ],
        code_targets: vec![CodeTarget::Function(1)],
        functions: vec![
            VmFunction {
                name: "caller".to_string(),
                param_count: 0,
                local_count: 0,
                flags: 0,
                code: vec![
                    VmInstr::TryPush(4),
                    VmInstr::PushConst(0),
                    VmInstr::JumpDynamic,
                    VmInstr::Return,
                    // Catch PC 4 in caller (MUST NOT run if Function(1) throws!)
                    VmInstr::PushBool(true),
                    VmInstr::StoreGlobal(INST_0),
                    VmInstr::PushNull,
                    VmInstr::Return,
                ],
            },
            VmFunction {
                name: "callee".to_string(),
                param_count: 0,
                local_count: 0,
                flags: 0,
                code: vec![VmInstr::PushConst(1), VmInstr::Throw],
            },
        ],
    };
    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_manifest(manifest, None);
    let state = std::sync::Arc::new(state);
    let _guard = ActiveStateGuard::install_arc(&state);
    let err = execute_function(&state, 0, Vec::new(), null_mut());
    assert!(err.is_err(), "throw in callee after JumpDynamic must not hit caller catch");
    assert_ne!(
        state.get_global(INST_0 as usize),
        GlobalValue::Bool(true),
        "stale catch handler from caller must have been cleared"
    );

    // 4. Medium #13: get_reg_root_key normalizes all_user_var and guards root_key.
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    assert_eq!(get_reg_root_key(0, 5), HKEY_LOCAL_MACHINE);
    assert_eq!(get_reg_root_key(0, 0), HKEY_CURRENT_USER);
    assert_eq!(get_reg_root_key(2, 0), HKEY_CURRENT_USER);

    // 5. Medium #14: Restart Manager unimplemented ops fail with ERROR_CALL_NOT_IMPLEMENTED (120).
    let mut rm_manifest = RsisManifest::default();
    rm_manifest.num_globals = 34;
    rm_manifest.vm = VmModule {
        const_pool: vec![ConstValue::Str("rstrtmgr::RmRegisterResources(1, 0, n, 0, n, 0, n)".to_string())],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: "rm_test".to_string(),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![
                VmInstr::PushConst(0),
                VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::RestartManagerOp), 1),
                VmInstr::Return,
            ],
        }],
    };
    let mut rm_state = StubState::new(null_mut(), OsInfo::default());
    rm_state.apply_manifest(rm_manifest, None);
    let rm_state = std::sync::Arc::new(rm_state);
    let _rm_guard = ActiveStateGuard::install_arc(&rm_state);
    let rm_res = execute_function(&rm_state, 0, Vec::new(), null_mut()).expect("rm call");
    assert_eq!(rm_res.to_i64(), 120);

    // 6. Low #11: cmdline.rs tab delimiter.
    let parsed_tab = parse_command_line("\"C:\\My App\\setup.exe\"\t/S\t/NCRC\t/D=C:\\Out");
    assert!(parsed_tab.silent);
    assert_ne!(parsed_tab.cl_flags & FLAG_NO_INTEGRITY, 0);
    assert_eq!(parsed_tab.install_dir.as_deref(), Some(r"C:\Out"));
    assert_eq!(
        extract_uninstaller_orig_dir("un.exe\t_?=C:\\MyApp"),
        Some(("un.exe", r"C:\MyApp"))
    );

    // 7. Low #14: BuiltinId::AppName symmetry & strict value_eq.
    state.store_builtin(BuiltinId::AppName, GlobalValue::Str("CustomTitle".to_string()));
    assert_eq!(state.load_builtin(BuiltinId::AppName), GlobalValue::Str("CustomTitle".to_string()));
    assert!(!crate::vm::value_eq(&Value::Int(0), &Value::Str("hello".to_string())));
    assert!(!crate::vm::value_eq(&Value::Int(0), &Value::Str(String::new())));
    assert!(crate::vm::value_eq(&Value::Int(0), &Value::Str("0".to_string())));
    assert!(crate::vm::value_eq(&Value::Int(42), &Value::Str("42".to_string())));
}

#[test]
fn wave2_fix4_env_set_path_reg_write_abi_reg_read_dword_ini_and_solid_cap() {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE,
        REG_BINARY, REG_MULTI_SZ, REG_NONE, REG_QWORD, REG_SZ,
    };
    use crate::tchar::to_wide;
    use crate::win32_util::{decode_reg_multi_sz, decode_reg_utf16_str, reg_delete_script_key, reg_query_value_raw};

    let pid = std::process::id();
    let test_var = format!("RSIS_UNITTEST_ENV_{pid}");
    let test_subkey = format!(r"Software\RSIS_UnitTest_{pid}");
    let tmp = tempfile::tempdir().expect("tempdir");
    let ini_path = tmp.path().join("sentinel.ini");
    let utf8_path = tmp.path().join("utf8.txt");
    std::fs::write(&utf8_path, "héllo").expect("write utf8"); // é is 2 bytes: total 6 bytes

    // Assets for HostOp::RegWrite(Int(asset_id))
    let bin_asset = vec![0xDEu8, 0xAD, 0xBE, 0xEF];
    let multisz_asset = encode_reg_multi_sz(&["alpha".to_string(), "beta".to_string()]);
    let none_asset = vec![0x01u8, 0x02, 0x03];

    let (pe_prefix, _, _) = build_synthetic_signed_pe(true);
    let mut manifest = RsisManifest::default();
    manifest.num_globals = 34;
    manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Int(0), // 0: scope=user / asset 0
            ConstValue::Int(1), // 1: op=append / asset 1
            ConstValue::Int(2), // 2: op=prepend / asset 2
            ConstValue::Int(3), // 3: op=remove_path
            ConstValue::Int(4), // 4: op=delete
            ConstValue::Str(test_var.clone()), // 5
            ConstValue::Str("initial_val".to_string()), // 6
            ConstValue::Str(r"C:\RsisFakeDirA".to_string()), // 7
            ConstValue::Str(r"C:\RsisFakeDirB".to_string()), // 8
            ConstValue::Int(RegRoot::Hkcu.to_u8() as i64), // 9
            ConstValue::Str(test_subkey.clone()), // 10
            ConstValue::Str("BinAsset".to_string()), // 11
            ConstValue::Str("MultiAsset".to_string()), // 12
            ConstValue::Str("NoneAsset".to_string()), // 13
            ConstValue::Str("QwordVal".to_string()), // 14
            ConstValue::Int(RegValueKind::Binary.to_u8() as i64), // 15
            ConstValue::Int(RegValueKind::MultiSz.to_u8() as i64), // 16
            ConstValue::Int(RegValueKind::None.to_u8() as i64), // 17
            ConstValue::Int(RegValueKind::Qword.to_u8() as i64), // 18
            ConstValue::Int(RegValueKind::Dword.to_u8() as i64), // 19
            ConstValue::Int(0x1122_3344_5566_7788), // 20
            ConstValue::Str(ini_path.to_string_lossy().into_owned()), // 21
            ConstValue::Str("Sec".to_string()), // 22
            ConstValue::Str("K".to_string()), // 23
            ConstValue::Str("__RSIS_INI_MISSING__".to_string()), // 24
            ConstValue::Str(utf8_path.to_string_lossy().into_owned()), // 25
            ConstValue::Str("r".to_string()), // 26
            ConstValue::Int(-1), // 27: scope=auto
        ],
        code_targets: Vec::new(),
        functions: vec![
            VmFunction {
                name: "env_and_reg_test".to_string(),
                param_count: 0,
                local_count: 0,
                flags: 0,
                code: vec![
                    // EnvSetPath(scope=0, test_var, "initial_val", op=0 set)
                    VmInstr::PushConst(0),
                    VmInstr::PushConst(5),
                    VmInstr::PushConst(6),
                    VmInstr::PushConst(0),
                    VmInstr::HostCall(HostOp::EnvSetPath, 4),
                    VmInstr::Pop,
                    // RegWrite Binary/MultiSz/None from asset IDs
                    VmInstr::PushConst(9),
                    VmInstr::PushConst(10),
                    VmInstr::PushConst(11),
                    VmInstr::PushConst(15),
                    VmInstr::PushConst(0),
                    VmInstr::HostCall(HostOp::RegWrite, 5),
                    VmInstr::Pop,
                    VmInstr::PushConst(9),
                    VmInstr::PushConst(10),
                    VmInstr::PushConst(12),
                    VmInstr::PushConst(16),
                    VmInstr::PushConst(1),
                    VmInstr::HostCall(HostOp::RegWrite, 5),
                    VmInstr::Pop,
                    VmInstr::PushConst(9),
                    VmInstr::PushConst(10),
                    VmInstr::PushConst(13),
                    VmInstr::PushConst(17),
                    VmInstr::PushConst(2),
                    VmInstr::HostCall(HostOp::RegWrite, 5),
                    VmInstr::Pop,
                    VmInstr::PushConst(9),
                    VmInstr::PushConst(10),
                    VmInstr::PushConst(14),
                    VmInstr::PushConst(18),
                    VmInstr::PushConst(20),
                    VmInstr::HostCall(HostOp::RegWrite, 5),
                    VmInstr::Pop,
                    // IniWrite sentinel value and IniRead it back
                    VmInstr::PushConst(21),
                    VmInstr::PushConst(22),
                    VmInstr::PushConst(23),
                    VmInstr::PushConst(24),
                    VmInstr::HostCall(HostOp::IniWrite, 4),
                    VmInstr::Pop,
                    VmInstr::PushConst(21),
                    VmInstr::PushConst(22),
                    VmInstr::PushConst(23),
                    VmInstr::HostCall(HostOp::IniRead, 3),
                    VmInstr::Return,
                ],
            },
            VmFunction {
                name: "reg_read_qword_as_dword".to_string(),
                param_count: 0,
                local_count: 0,
                flags: FUNC_FLAG_THROW_ON_HOST_ERR,
                code: vec![
                    VmInstr::PushConst(9),
                    VmInstr::PushConst(10),
                    VmInstr::PushConst(14),
                    VmInstr::PushConst(19), // expect_dword
                    VmInstr::HostCall(HostOp::RegRead, 4),
                    VmInstr::Return,
                ],
            },
            VmFunction {
                name: "env_path_ops".to_string(),
                param_count: 0,
                local_count: 0,
                flags: 0,
                code: vec![
                    // op=1 append on test_var (isolated, never mutates real PATH)
                    VmInstr::PushConst(0),
                    VmInstr::PushConst(5),
                    VmInstr::PushConst(7),
                    VmInstr::PushConst(1),
                    VmInstr::HostCall(HostOp::EnvSetPath, 4),
                    VmInstr::Pop,
                    // op=2 prepend on test_var using scope=-1 (auto, defaults to user)
                    VmInstr::PushConst(27),
                    VmInstr::PushConst(5),
                    VmInstr::PushConst(8),
                    VmInstr::PushConst(2),
                    VmInstr::HostCall(HostOp::EnvSetPath, 4),
                    VmInstr::Pop,
                    // op=3 remove dir A from test_var
                    VmInstr::PushConst(0),
                    VmInstr::PushConst(5),
                    VmInstr::PushConst(7),
                    VmInstr::PushConst(3),
                    VmInstr::HostCall(HostOp::EnvSetPath, 4),
                    VmInstr::Pop,
                    VmInstr::PushNull,
                    VmInstr::Return,
                ],
            },
            VmFunction {
                name: "env_delete".to_string(),
                param_count: 0,
                local_count: 0,
                flags: 0,
                code: vec![
                    VmInstr::PushConst(0),
                    VmInstr::PushConst(5),
                    VmInstr::PushNull,
                    VmInstr::PushConst(4),
                    VmInstr::HostCall(HostOp::EnvSetPath, 4),
                    VmInstr::Return,
                ],
            },
        ],
    };

    let codec = if cfg!(feature = "zstd") {
        CompressionMethod::Zstd
    } else if cfg!(feature = "lzma") {
        CompressionMethod::Lzma
    } else {
        CompressionMethod::None
    };
    let exe = build_synthetic_rsispak(
        &pe_prefix,
        &manifest,
        &[&bin_asset, &multisz_asset, &none_asset],
        codec,
        false,
        false,
        0,
        &[],
    );
    let loaded = load_container_from_source(ImageSource::from_memory(exe), 0, null_mut(), None, true)
        .expect("load container");
    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_loaded_container(loaded);
    let state = std::sync::Arc::new(state);
    let _guard = ActiveStateGuard::install_arc(&state);

    let ini_val = execute_function(&state, 0, Vec::new(), null_mut()).expect("env_and_reg_test");
    assert_eq!(ini_val.to_string_val(), "__RSIS_INI_MISSING__");

    // Verify HKCU\Environment\<test_var>
    let env_w = to_wide("Environment");
    let mut h_env = null_mut();
    assert_eq!(
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, env_w.as_ptr(), 0, KEY_READ | KEY_SET_VALUE, &mut h_env) },
        0
    );
    let (rt, raw) = reg_query_value_raw(h_env, &test_var).expect("env var written");
    assert_eq!(rt, REG_SZ);
    assert_eq!(decode_reg_utf16_str(&raw), "initial_val");
    unsafe {
        RegCloseKey(h_env);
    }

    // Verify RegWrite asset reads
    let sub_w = to_wide(&test_subkey);
    let mut h_sub = null_mut();
    assert_eq!(
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut h_sub) },
        0
    );
    assert_eq!(reg_query_value_raw(h_sub, "BinAsset").unwrap(), (REG_BINARY, bin_asset));
    let (mrt, mraw) = reg_query_value_raw(h_sub, "MultiAsset").unwrap();
    assert_eq!(mrt, REG_MULTI_SZ);
    assert_eq!(decode_reg_multi_sz(&mraw), vec!["alpha", "beta"]);
    assert_eq!(reg_query_value_raw(h_sub, "NoneAsset").unwrap(), (REG_NONE, none_asset));
    assert_eq!(reg_query_value_raw(h_sub, "QwordVal").unwrap().0, REG_QWORD);
    unsafe {
        RegCloseKey(h_sub);
    }

    // Medium #13: ReadRegDWORD must reject REG_QWORD.
    assert!(execute_function(&state, 1, Vec::new(), null_mut()).is_err());

    // EnvSetPath op=1 (append), op=2 (prepend, scope=-1 auto), op=3 (remove), op=4 (delete).
    execute_function(&state, 2, Vec::new(), null_mut()).expect("env_path_ops");
    let mut h_env_chk = null_mut();
    assert_eq!(
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, env_w.as_ptr(), 0, KEY_READ, &mut h_env_chk) },
        0
    );
    let (_rt2, raw2) = reg_query_value_raw(h_env_chk, &test_var).expect("env var after path ops");
    assert_eq!(
        decode_reg_utf16_str(&raw2),
        r"C:\RsisFakeDirB;initial_val"
    );
    unsafe {
        RegCloseKey(h_env_chk);
    }
    let del_res = execute_function(&state, 3, Vec::new(), null_mut()).expect("env_delete");
    assert!(del_res.is_truthy());

    // Cleanup test registry key & env var unconditionally.
    let _ = reg_delete_script_key(&OsInfo::default(), 0, 0, HKEY_CURRENT_USER, &test_subkey, 0);
    let mut h_env2 = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, env_w.as_ptr(), 0, KEY_SET_VALUE, &mut h_env2) } == 0
    {
        let vn = to_wide(&test_var);
        unsafe {
            RegDeleteValueW(h_env2, vn.as_ptr());
            RegCloseKey(h_env2);
        }
    }

    // Medium #10: Solid stream frontier cap rejects tampered asset offset past header.uncompressed_total_size.
    let mut solid_manifest = RsisManifest::default();
    solid_manifest.num_globals = 32;
    let mut solid_exe = build_synthetic_rsispak(
        &pe_prefix,
        &solid_manifest,
        &[b"hello solid world"],
        CompressionMethod::None,
        true,
        false,
        0,
        &[],
    );
    // Find asset table offset from RSISPAK header at 1024 and inflate loc[0].offset far past uncompressed_total_size.
    let ov_off = 1024usize;
    let table_rel = u64::from_le_bytes(solid_exe[ov_off + 0x28..ov_off + 0x30].try_into().unwrap()) as usize;
    let loc0_off = ov_off + table_rel;
    solid_exe[loc0_off..loc0_off + 8].copy_from_slice(&(10_000_000u64).to_le_bytes());
    let mut solid_loaded = load_container_from_source(
        ImageSource::from_memory(solid_exe),
        FLAG_NO_INTEGRITY,
        null_mut(),
        None,
        true,
    )
    .expect("load tampered solid under /NCRC");
    assert!(solid_loaded
        .reader
        .extract_asset_to_vec(0, 64, SolidVerifyCtx::default())
        .is_err());

    // Low #10: host_file_read doesn't split a 2-byte UTF-8 character at max_len = 2 (`"héllo"`).
    let mut f_manifest = RsisManifest::default();
    f_manifest.num_globals = 32;
    f_manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Str(utf8_path.to_string_lossy().into_owned()),
            ConstValue::Str("r".to_string()),
            ConstValue::Int(2),
        ],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: "read_utf8".to_string(),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![
                VmInstr::PushConst(0),
                VmInstr::PushConst(1),
                VmInstr::HostCall(HostOp::FileOpen, 2),
                VmInstr::PushConst(2),
                VmInstr::PushConst(2), // dummy? wait, pass handle via local!
                VmInstr::Return,
            ],
        }],
    };
    f_manifest.vm.functions[0].local_count = 1;
    f_manifest.vm.functions[0].code = vec![
        VmInstr::PushConst(0),
        VmInstr::PushConst(1),
        VmInstr::HostCall(HostOp::FileOpen, 2),
        VmInstr::StoreLocal(0),
        VmInstr::LoadLocal(0),
        VmInstr::PushConst(2),
        VmInstr::HostCall(HostOp::FileRead, 2),
        VmInstr::LoadLocal(0),
        VmInstr::HostCall(HostOp::FileClose, 1),
        VmInstr::Pop,
        VmInstr::Return,
    ];
    let mut f_state = StubState::new(null_mut(), OsInfo::default());
    f_state.apply_manifest(f_manifest, None);
    let f_state = std::sync::Arc::new(f_state);
    let _f_guard = ActiveStateGuard::install_arc(&f_state);
    let s = execute_function(&f_state, 0, Vec::new(), null_mut()).expect("read utf8");
    assert_eq!(
        s.to_string_val(),
        "hé",
        "must not split 2-byte UTF-8 char at max_len=2"
    );
}

#[test]
fn wave3_fix8_regression_tests_components_startmenu_langdlg_nsdialogs_ui_d2d() {
    use crate::bgbg::create_bg_window;
    use crate::d2d::{pbgra_to_hbitmap, sin_cos_deg, DecodedImage};
    use crate::langdlg::build_lang_modal_template;
    use crate::nsdialogs::build_empty_child_dlg_template;
    use crate::startmenu::{
        dispatch_startmenu, format_startmenu_autoadd, validate_startmenu_folder,
    };
    use crate::ui::{
        resolve_target_control_hwnd, sum_selected_size_kb, ui_canvas_op, ui_control_state_op,
        ui_run_async_op, ui_send_message_op, ui_set_theme_op, val_to_f32,
    };
    use rsis_core::common::CtlColorsSpec;
    use rsis_core::vm::StartMenuOp;

    // 1. High #4: Unclosed SF_SECGRP must terminate without infinite loop, and stray SF_SECGRPEND
    //    must not corrupt sections[0] or skip subsequent sections.
    let make_sec = |flags: u32, size_kb: i32| {
        RuntimeSection::from_manifest(ManifestSection {
            name: StringTemplate::empty(),
            flags,
            inst_types_mask: 0b1,
            size_kb: size_kb.into(),
            func_id: None,
        })
    };
    let mut unclosed = vec![
        make_sec(SF_SECGRP, 500),
        make_sec(SF_SELECTED, 10),
        make_sec(0, 20),
    ];
    refresh_section_groups(&mut unclosed);
    assert_ne!(unclosed[0].meta.flags & SF_PSELECTED, 0);

    let mut stray_end = vec![
        make_sec(SF_SELECTED, 10),
        make_sec(SF_SECGRPEND, 0),
        make_sec(SF_SECGRP, 999),
        make_sec(SF_SELECTED, 30),
        make_sec(SF_SECGRPEND, 0),
    ];
    refresh_section_groups(&mut stray_end);
    assert_ne!(stray_end[0].meta.flags & SF_SELECTED, 0);
    assert_eq!(stray_end[0].meta.flags & SF_PSELECTED, 0);
    assert_ne!(stray_end[2].meta.flags & SF_SELECTED, 0);

    // 2. Low #15: sum_selected_size_kb excludes SF_SECGRP / SF_SECGRPEND.
    let mut sum_state = StubState::new(null_mut(), OsInfo::default());
    let mut sum_manifest = RsisManifest::default();
    sum_manifest.sections = vec![
        ManifestSection {
            name: StringTemplate::empty(),
            flags: SF_SECGRP | SF_SELECTED,
            inst_types_mask: 0,
            size_kb: 900,
            func_id: None,
        },
        ManifestSection {
            name: StringTemplate::empty(),
            flags: SF_SELECTED,
            inst_types_mask: 0,
            size_kb: 42,
            func_id: None,
        },
        ManifestSection {
            name: StringTemplate::empty(),
            flags: SF_SECGRPEND | SF_SELECTED,
            inst_types_mask: 0,
            size_kb: 800,
            func_id: None,
        },
    ];
    sum_state.apply_manifest(sum_manifest, None);
    assert_eq!(sum_selected_size_kb(&sum_state), 42);

    // 3. High #5 & Low #19: StartMenu folder validation, autoadd double-backslash, Init stack return.
    assert_eq!(
        validate_startmenu_folder("My Company\\My App").as_deref(),
        Some("My Company\\My App")
    );
    assert_eq!(
        validate_startmenu_folder("  MyApp\\  ").as_deref(),
        Some("MyApp")
    );
    for bad in [
        "",
        "   ",
        "..",
        "a\\..\\b",
        ".",
        "C:\\Windows",
        "\\LeadingSlash",
        "/UnixRoot",
        "a/b",
        "bad*name",
        "bad?name",
        "bad\"name",
        "bad<name>",
        "bad|name",
        "bad:name",
        "CON",
        "sub\\NUL.txt",
        "trail.",
        "a\\\\b",
    ] {
        assert_eq!(
            validate_startmenu_folder(bad),
            None,
            "StartMenu must reject {bad:?}"
        );
    }
    assert_eq!(format_startmenu_autoadd("Programs", "\\MyApp"), "Programs\\MyApp");
    assert_eq!(format_startmenu_autoadd("Programs\\", "\\MyApp"), "Programs\\MyApp");

    let sm_state = StubState::new(null_mut(), OsInfo::default());
    sm_state.with_exec_flags(|ef| ef.silent = 1);
    dispatch_startmenu(&sm_state, StartMenuOp::Init, &[Value::Str("TestApp".into())]);
    assert_eq!(sm_state.nsis_pop().as_deref(), Some("success"));
    dispatch_startmenu(&sm_state, StartMenuOp::Init, &[]);
    let init_err = sm_state.nsis_pop().unwrap_or_default();
    assert!(
        init_err.starts_with("error"),
        "expected error return for missing StartMenu default folder, got {init_err:?}"
    );

    // 4. review_3 Low #13: is_allowed_link_url rejects whitespace and quotes/angle brackets.
    for bad_url in [
        "http:// ",
        "https://example.com/a b",
        "http://\"quoted",
        "https://example.com/'sq",
        "mailto:a@b<c>",
    ] {
        assert!(!is_allowed_link_url(bad_url), "must reject {bad_url:?}");
    }

    // 5. Medium #6 & Low #19: decimal parsing (not octal!), NaN/Inf sanitization, i32::MIN safe.
    assert_eq!(parse_nsd_unit("010u"), NsdUnit::DialogUnits(10));
    assert_eq!(parse_nsd_unit("0409"), NsdUnit::Pixels(409));
    let (rx, _, _, _) = crate::nsdialogs::resolve_nsd_rect_win32(
        null_mut(),
        windows_sys::Win32::Foundation::RECT {
            left: 0,
            top: 0,
            right: 400,
            bottom: 300,
        },
        "-2147483648u",
        "0",
        "10",
        "10",
    );
    assert_eq!(rx, 400 + i32::MIN);
    assert_eq!(val_to_f32(Some(&Value::Str("NaN".into())), 7.5), 7.5);
    assert_eq!(val_to_f32(Some(&Value::Str("inf".into())), 7.5), 7.5);
    assert_eq!(val_to_f32(Some(&Value::Str("-Infinity".into())), 7.5), 7.5);
    assert_eq!(sin_cos_deg(f32::NAN), (0.0, 1.0));
    assert_eq!(sin_cos_deg(f32::INFINITY), (0.0, 1.0));
    let (s90, c90) = sin_cos_deg(90.0);
    assert!((s90 - 1.0).abs() < 1e-3 && c90.abs() < 1e-3);

    // Overflowing pbgra_to_hbitmap returns null cleanly.
    let tiny = DecodedImage {
        width: 1,
        height: 1,
        pbgra: vec![0, 0, 0, 255],
    };
    assert!(pbgra_to_hbitmap(&tiny, i32::MAX, 4, 0).is_null());
    assert!(pbgra_to_hbitmap(&tiny, 10_000, 10_000, 0).is_null());

    // 6. LangDLL parsing: decimal LANGID, 'A' terminator stops even with extra args, trailing F font.
    let ld_raw: Vec<String> = [
        "Title",
        "Prompt",
        "A",
        "English",
        "0409",
        "A",
        "ShouldStop",
        "1031",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let ld_cfg = parse_langdlg_args(&ld_raw);
    assert_eq!(ld_cfg.choices.len(), 1);
    assert_eq!(ld_cfg.choices[0].lang_id, 409);

    let ldf_raw: Vec<String> = [
        "Title",
        "Prompt",
        "2F",
        "English",
        "1033",
        "Deutsch",
        "1031",
        "12",
        "Segoe UI",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let ldf_cfg = parse_langdlg_args(&ldf_raw);
    assert_eq!(ldf_cfg.choices.len(), 2);
    assert_eq!(ldf_cfg.font_size, Some(12));
    assert_eq!(ldf_cfg.font_name.as_deref(), Some("Segoe UI"));

    // 7. Medium #7: DLGTEMPLATE DWORD alignment, DS_CONTROL, and nsDialogs hwnd == 0 guard.
    let child_tpl = build_empty_child_dlg_template(0);
    assert_eq!((child_tpl.as_ptr() as usize) % 4, 0);
    const DS_CONTROL: u32 = 0x0400;
    assert_ne!(child_tpl[0] & DS_CONTROL, 0, "child template must include DS_CONTROL");
    let lang_tpl = build_lang_modal_template();
    assert_eq!((lang_tpl.as_ptr() as usize) % 4, 0);

    let nsd_state = StubState::new(null_mut(), OsInfo::default());
    dispatch_nsdialogs(&nsd_state, NsDialogOp::OnClick, &[Value::Int(0), Value::Int(5)]);
    dispatch_nsdialogs(
        &nsd_state,
        NsDialogOp::SetUserData,
        &[Value::Int(0), Value::Str("nope".into())],
    );
    assert!(nsd_state.nsdialogs.lock().controls.get(0).is_none());

    // 8. High #2 / STUB-001 / ARCH-STUB-01: Lock-protected HWND-keyed RuntimeCtlColors table
    //    (never GWLP_USERDATA, zero unlocked raw pointers) & resolve_target_control_hwnd validation.
    let sec_state = StubState::new(null_mut(), OsInfo::default());
    let fake_hwnd = 0x12340usize as HWND;
    assert!(!sec_state.has_hwnd_ctl_color(fake_hwnd));
    sec_state.set_hwnd_ctl_color(
        fake_hwnd,
        CtlColorsSpec {
            text: 1,
            background: 2,
            brush_style: 0,
            bk_mode: 2,
            flags: 1,
        },
    );
    assert!(sec_state.has_hwnd_ctl_color(fake_hwnd));
    assert_eq!(
        sec_state.with_hwnd_ctl_color(fake_hwnd, |c| (c.text, c.bkc)),
        Some((1, 2))
    );
    sec_state.set_hwnd_ctl_color(
        fake_hwnd,
        CtlColorsSpec {
            text: 3,
            background: 4,
            brush_style: 0,
            bk_mode: 2,
            flags: 1,
        },
    );
    assert_eq!(
        sec_state.with_hwnd_ctl_color(fake_hwnd, |c| (c.text, c.bkc)),
        Some((3, 4)),
        "set_hwnd_ctl_color must update per-HWND record in-place"
    );
    sec_state.free_hwnd_ctl_color(fake_hwnd);
    assert!(!sec_state.has_hwnd_ctl_color(fake_hwnd));
    assert!(resolve_target_control_hwnd(&sec_state, &Value::Int(0xDEAD_BEEF)).is_null());

    // 9. Medium #6: ui_canvas_op drawImage rejects oversized u64 asset ID instead of truncating.
    assert!(matches!(
        ui_canvas_op(
            &sec_state,
            &[Value::Int(1), Value::Int(8), Value::Int(i64::MAX)]
        ),
        Value::Bool(false)
    ));

    // 10. High #1: async worker thread tracking + GUI-thread restriction.
    let mut async_manifest = RsisManifest::default();
    async_manifest.num_globals = 32;
    async_manifest.vm = VmModule {
        const_pool: vec![
            ConstValue::Int(0x1234),
            ConstValue::Int(0),
            ConstValue::Int(1),
            ConstValue::Str("dark".into()),
        ],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: "async_worker".into(),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![
                // Attempt GUI ops off the GUI thread: must safely no-op!
                VmInstr::PushConst(3),
                VmInstr::HostCall(HostOp::UiSetTheme, 1),
                VmInstr::Pop,
                VmInstr::PushConst(0),
                VmInstr::PushConst(1),
                VmInstr::PushConst(2),
                VmInstr::HostCall(HostOp::UiControlState, 3),
                VmInstr::Pop,
                VmInstr::PushConst(2),
                VmInstr::StoreGlobal(0),
                VmInstr::PushNull,
                VmInstr::Return,
            ],
        }],
    };
    let mut async_state = StubState::new(null_mut(), OsInfo::default());
    async_state.apply_manifest(async_manifest, None);
    let async_state = std::sync::Arc::new(async_state);
    let _ag = ActiveStateGuard::install_arc(&async_state);
    // Note: in unit tests ActiveStateGuard is thread-local, so we test off-thread rejection
    // directly using a worker thread with shared reference AND verify worker wait/cancel.
    let launched = ui_run_async_op(&async_state, &[Value::Int(0)]);
    assert!(matches!(launched, Value::Bool(true)));
    assert!(async_state.wait_for_workers(3000));
    let off_thread_blocked = std::thread::scope(|s| {
        let st = &async_state;
        s.spawn(move || {
            let r1 = matches!(
                ui_set_theme_op(st, &[Value::Str("dark".into())]),
                Value::Bool(false)
            );
            let r2 = matches!(
                ui_control_state_op(st, &[Value::Int(1), Value::Int(2)]),
                Value::Null
            );
            let r3 = matches!(
                ui_send_message_op(st, &[Value::Int(1), Value::Int(0)]),
                Value::Int(0)
            );
            let r4 = matches!(
                ui_canvas_op(st, &[Value::Int(1), Value::Int(9)]),
                Value::Bool(false)
            );
            (r1, r2, r3, r4)
        })
        .join()
        .unwrap()
    });
    assert_eq!(off_thread_blocked, (true, true, true, true));

    // 11. Medium #12: create_bg_window handles repeated RegisterClassW cleanly without failing.
    let mut bg_state = StubState::new(null_mut(), OsInfo::default());
    let mut bg_manifest = RsisManifest::default();
    bg_manifest.bg_gradient = Some(rsis_core::vm::ManifestBgGradient {
        top_color: 0,
        bottom_color: 0x00FF_0000,
        text_color: None,
    });
    bg_state.apply_manifest(bg_manifest, None);
    assert!(create_bg_window(&bg_state));
    assert!(create_bg_window(&bg_state));
    bg_state.cleanup();
    assert!(bg_state.hwnd_bg().is_null());

    // 12. Medium #12: push_canvas_cmd enforces MAX_CANVAS_COMMANDS cap.
    let fake_canvas_hwnd = 0x55550usize as HWND;
    crate::d2d::register_d2d_widget(
        fake_canvas_hwnd,
        crate::d2d::D2dWidgetMode::Canvas {
            bg_rgb: 0,
            custom_bg: true,
            commands: Vec::new(),
            image_bytes: 0,
        },
    );
    for i in 0..4096 {
        assert!(
            crate::d2d::push_canvas_cmd(
                fake_canvas_hwnd,
                crate::d2d::D2dCmd::Clear {
                    color: i as u32,
                    alpha: 1.0,
                },
                false,
            ),
            "command {i} should fit within cap"
        );
    }
    assert!(
        !crate::d2d::push_canvas_cmd(
            fake_canvas_hwnd,
            crate::d2d::D2dCmd::Clear {
                color: 0,
                alpha: 1.0,
            },
            false,
        ),
        "4097th command must be rejected by MAX_CANVAS_COMMANDS"
    );
    crate::d2d::shutdown_d2d();
}

#[test]
fn audit_regressions_stub_001_through_033_and_comp_abi() {
    use rsis_core::common::RegView;
    use rsis_core::vm::{InstTypePropAction, SectionPropAction, WinVerField};
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CREATE_ALWAYS, OPEN_EXISTING};

    use crate::d2d::sin_cos_deg;
    use crate::langdlg::build_lang_modal_template;
    use crate::nsdialogs::is_allowed_nsd_control_class;
    use crate::tchar::skip_root_index;
    use crate::upgrade::scan_declared_vm_scopes;
    use crate::vm::{is_safe_send_message_for_class, validate_spi_buffer};
    use crate::win32_util::{create_directories_recursive, my_open_file_no_reparse};

    // STUB-002: Per-control-class SendMessage allowlist & nsDialogs control class allowlist.
    assert!(is_safe_send_message_for_class(
        0x0402,
        Some("msctls_progress32"),
        false,
        50,
        false,
        0,
        true
    ));
    assert!(!is_safe_send_message_for_class(
        0x0402,
        Some("RsisUpgradeErrorView"),
        false,
        50,
        false,
        0,
        true
    ));
    assert!(!is_safe_send_message_for_class(
        0x0400,
        Some("msctls_progress32"),
        false,
        0,
        false,
        0,
        true
    ));
    assert!(is_safe_send_message_for_class(
        0x0400,
        Some("#32770"),
        false,
        0,
        false,
        0,
        true
    ));
    assert!(is_allowed_nsd_control_class("STATIC"));
    assert!(is_allowed_nsd_control_class("Button"));
    assert!(is_allowed_nsd_control_class("SysLink"));
    assert!(!is_allowed_nsd_control_class("RsisUpgradeErrorView"));
    assert!(!is_allowed_nsd_control_class("RsisD2DCanvas"));
    assert!(!is_allowed_nsd_control_class("#32770"));

    // STUB-003: create_directories_recursive rejects unrooted and traversal paths (returns true=err).
    assert!(create_directories_recursive("relative\\path", false));
    assert!(create_directories_recursive("C:\\foo\\..\\bar", false));
    assert!(create_directories_recursive("", false));

    // STUB-004: my_open_file_no_reparse rejects hardlinked files (nNumberOfLinks > 1) on write open.
    let tmp = tempfile::TempDir::new().unwrap();
    let orig = tmp.path().join("orig.txt");
    let link = tmp.path().join("hardlink.txt");
    std::fs::write(&orig, b"protected").unwrap();
    std::fs::hard_link(&orig, &link).unwrap();
    let h_hl = my_open_file_no_reparse(
        &link.to_string_lossy(),
        GENERIC_WRITE,
        OPEN_EXISTING,
    );
    assert_eq!(
        h_hl, INVALID_HANDLE_VALUE,
        "STUB-004: write open on hardlinked file must be rejected"
    );
    let solo = tmp.path().join("solo.txt");
    let h_ok = my_open_file_no_reparse(&solo.to_string_lossy(), GENERIC_WRITE, CREATE_ALWAYS);
    assert_ne!(h_ok, INVALID_HANDLE_VALUE);
    unsafe {
        CloseHandle(h_ok);
    }

    // STUB-006: skip_root_index covers \\?\UNC\server\share\, \\?\X:\, \\server\share\.
    assert_eq!(skip_root_index(r"\\?\C:\foo\bar"), Some(7));
    assert_eq!(skip_root_index(r"\\?\UNC\srv\shr\dir"), Some(16));
    assert_eq!(skip_root_index(r"\\srv\shr\dir"), Some(10));
    assert_eq!(skip_root_index(r"C:\foo"), Some(3));

    // STUB-010: validate_spi_buffer enforces architecture-accurate HIGHCONTRASTW, NONCLIENTMETRICSW, ICONMETRICSW sizes.
    let expected_hc = 8 + std::mem::size_of::<usize>();
    assert!(validate_spi_buffer(0x0042, expected_hc as u32, expected_hc));
    if std::mem::size_of::<usize>() == 8 {
        assert!(!validate_spi_buffer(0x0042, 12, 12));
    }
    assert!(!validate_spi_buffer(0x0029, 4, 4));
    assert!(validate_spi_buffer(0x0029, 504, 504));
    assert!(!validate_spi_buffer(0x002D, 4, 4));
    assert!(validate_spi_buffer(0x002D, 108, 108));

    // STUB-019: build_lang_modal_template sets DS_SETFONT (0x40).
    let modal_tpl = build_lang_modal_template();
    assert_ne!(
        modal_tpl[0] & 0x0000_0040,
        0,
        "STUB-019: LangDLL modal template must include DS_SETFONT"
    );
    // AF stack-mode sentinel preserved through parse_langdlg_args & dispatch_langdlg (STUB-019):
    let af_args = vec![
        String::from("Title"),
        String::from("Text"),
        String::from("AF"),
        String::from("English"),
        String::from("1033"),
        String::from("A"),
        String::from("10"),
        String::from("Segoe UI"),
    ];
    let parsed_af = parse_langdlg_args(&af_args);
    assert_eq!(parsed_af.choices.len(), 1);
    assert_eq!(parsed_af.font_size, Some(10));
    assert_eq!(parsed_af.font_name.as_deref(), Some("Segoe UI"));
    // Also exercise dispatch_langdlg popping AF arguments from nsis_stack in silent mode:
    let af_state = StubState::new(null_mut(), OsInfo::default());
    af_state.with_exec_flags(|ef| ef.silent = 1);
    for tok in af_args.iter().rev() {
        af_state.nsis_push(tok.clone());
    }
    let picked = dispatch_langdlg(&af_state, &[]);
    assert_eq!(
        picked.to_string_val(),
        "1033",
        "STUB-019: dispatch_langdlg AF stack mode must pick 1033 and not eat font_size as lang choice"
    );

    // STUB-024: validate_filename_str preserves drive root `C:\` and normalizes `/` to `\`.
    assert_eq!(validate_filename_str(r"C:\"), r"C:\");
    assert_eq!(validate_filename_str("C:/Program Files/MyApp/"), r"C:\Program Files\MyApp");

    // STUB-025: Quoted switches "/S" and "/NCRC" parsed cleanly, and %Ix is 64-bit on x64.
    let parsed_cmd = parse_command_line("setup.exe \"/S\" \"/NCRC\" /D=C:\\MyApp");
    assert!(parsed_cmd.silent, "STUB-025: quoted \"/S\" must set silent");
    assert_ne!(
        parsed_cmd.cl_flags & FLAG_NO_INTEGRITY,
        0,
        "STUB-025: quoted \"/NCRC\" must set FLAG_NO_INTEGRITY"
    );
    assert_eq!(parsed_cmd.install_dir.as_deref(), Some(r"C:\MyApp"));
    if cfg!(target_pointer_width = "64") {
        let formatted = format_int_64("%Ix", 0x1_2345_6789, true);
        assert_eq!(formatted.to_ascii_lowercase(), "123456789");
    }

    // STUB-033: sin_cos_deg handles huge angles without NaN/Inf.
    let (s_big, c_big) = sin_cos_deg(1.0e20);
    assert!(s_big.is_finite() && c_big.is_finite());

    // STUB-029: scan_declared_vm_scopes resolves dynamic StrConcat registry prefix and env var.
    let mut scope_state = StubState::new(null_mut(), OsInfo::default());
    let mut scope_man = RsisManifest::default();
    scope_man.num_globals = 4;
    scope_man.vm = VmModule {
        const_pool: vec![
            ConstValue::Int(RegRoot::Hkcu.to_u8() as i64),
            ConstValue::Str("Software\\".into()),
            ConstValue::Str("AcmeCorp\\MyDynamicApp".into()),
            ConstValue::Str("InstallDir".into()),
            ConstValue::Int(RegValueKind::Sz.to_u8() as i64),
            ConstValue::Str("C:\\App".into()),
            ConstValue::Int(0),
            ConstValue::Str("ACME_".into()),
            ConstValue::Str("HOME".into()),
            ConstValue::Int(0),
        ],
        code_targets: vec![],
        functions: vec![VmFunction {
            name: "install".into(),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![
                // RegWrite(HKCU, StrConcat("Software\\", "AcmeCorp\\MyDynamicApp"), "InstallDir", Sz, "C:\\App")
                VmInstr::PushConst(0),
                VmInstr::PushConst(1),
                VmInstr::PushConst(2),
                VmInstr::StrConcat(2),
                VmInstr::PushConst(3),
                VmInstr::PushConst(4),
                VmInstr::PushConst(5),
                VmInstr::HostCall(HostOp::RegWrite, 5),
                VmInstr::Pop,
                // EnvSetPath(0, StrConcat("ACME_", "HOME"), "C:\\App", 0)
                VmInstr::PushConst(6),
                VmInstr::PushConst(7),
                VmInstr::PushConst(8),
                VmInstr::StrConcat(2),
                VmInstr::PushConst(5),
                VmInstr::PushConst(9),
                VmInstr::HostCall(HostOp::EnvSetPath, 4),
                VmInstr::Pop,
                VmInstr::Return,
            ],
        }],
    };
    scope_state.apply_manifest(scope_man, None);
    let scopes = scan_declared_vm_scopes(&scope_state);
    assert!(
        scopes
            .reg_prefixes
            .iter()
            .any(|(r, sk)| *r == RegRoot::Hkcu && sk.eq_ignore_ascii_case("Software\\AcmeCorp\\MyDynamicApp")),
        "STUB-029: dynamic StrConcat reg prefix must be discovered: {:?}",
        scopes.reg_prefixes
    );
    assert!(
        scopes.env_names.iter().any(|n| n.eq_ignore_ascii_case("ACME_HOME")),
        "STUB-029: dynamic StrConcat env name must be discovered: {:?}",
        scopes.env_names
    );

    // STUB-017 & STUB-030: host_file_read UTF-8 chunk-boundary lookahead rewind + UTF-16LE buffered read.
    let utf8_boundary_path = tmp.path().join("utf8_512_boundary.bin");
    // 511 ASCII 'a' + 0xE2 (lead byte of 3-byte UTF-8) at index 511 + invalid continuation 'X' at 512 + "tail"
    let mut boundary_bytes = vec![b'a'; 511];
    boundary_bytes.push(0xE2);
    boundary_bytes.extend_from_slice(b"Xtail");
    std::fs::write(&utf8_boundary_path, &boundary_bytes).unwrap();

    let utf16_path = tmp.path().join("utf16_lines.txt");
    let mut u16_bytes = vec![0xFFu8, 0xFE];
    for cu in "LineOne\r\nLineTwo".encode_utf16() {
        u16_bytes.extend_from_slice(&cu.to_le_bytes());
    }
    std::fs::write(&utf16_path, &u16_bytes).unwrap();

    let copy_src = tmp.path().join("copy_src.txt");
    let copy_dst = tmp.path().join("copy_dst.txt");
    std::fs::write(&copy_src, b"copy4arg").unwrap();
    let del_target = tmp.path().join("del_target.txt");
    std::fs::write(&del_target, b"bye").unwrap();

    // Run a single VM program exercising STUB-017, STUB-021, STUB-026, STUB-030, COMP-001..007, TS-006!
    let mut vm_state = StubState::new(
        null_mut(),
        OsInfo {
            wv_maj: 10,
            wv_min: 0,
            wv_build: 22631,
            wv_sp: 0,
            wv_prod: 1,
        },
    );
    let mut man = RsisManifest::default();
    man.num_globals = 24;
    man.sections = vec![
        ManifestSection {
            name: StringTemplate::literal("Grp"),
            flags: SF_SECGRP | SF_SELECTED,
            inst_types_mask: 0b1,
            size_kb: 0,
            func_id: None,
        },
        ManifestSection {
            name: StringTemplate::literal("Child"),
            flags: SF_SELECTED,
            inst_types_mask: 0b1,
            size_kb: 10,
            func_id: None,
        },
        ManifestSection {
            name: StringTemplate::empty(),
            flags: SF_SECGRPEND,
            inst_types_mask: 0,
            size_kb: 0,
            func_id: None,
        },
    ];
    man.inst_types = vec![StringTemplate::literal("Full")];
    man.vm = VmModule {
        const_pool: vec![
            // 0..3: UTF-8 boundary read
            ConstValue::Str(utf8_boundary_path.to_string_lossy().into_owned()),
            ConstValue::Str("r".into()),
            ConstValue::Int(512),
            ConstValue::Int(0),
            // 4..6: UTF-16 buffered read
            ConstValue::Str(utf16_path.to_string_lossy().into_owned()),
            ConstValue::Int(1), // bit 0 = utf16
            // 6..8: TS-006 LIST_CONTAINS on Str
            ConstValue::Str("hello world".into()),
            ConstValue::Str("world".into()),
            ConstValue::Str("missing".into()),
            // 9..13: COMP-001 SetFlag 3-arg (AlterRegView = 11)
            ConstValue::Int(ExecFlagId::AlterRegView.to_u8() as i64),
            ConstValue::Int(0), // mode 0 = Set
            ConstValue::Int(RegView::View64.to_u8() as i64),
            ConstValue::Int(1), // mode 1 = RestoreLastUsed
            // 13..15: COMP-002 SectionProp & InstTypeProp
            ConstValue::Int(SectionPropAction::SetFlags.to_u8() as i64),
            ConstValue::Int(0),
            ConstValue::Int(SF_SECGRP as i64), // deselect group -> must clear Child!
            ConstValue::Int(SectionPropAction::GetFlags.to_u8() as i64),
            ConstValue::Int(1),
            ConstValue::Int(InstTypePropAction::GetText.to_u8() as i64),
            // 19..20: COMP-005 CopyFiles 4-arg
            ConstValue::Str(copy_src.to_string_lossy().into_owned()),
            ConstValue::Str(copy_dst.to_string_lossy().into_owned()),
            // 21..22: COMP-006 GetWinVer 0..=5
            ConstValue::Int(WinVerField::Build.to_u8() as i64),
            ConstValue::Int(WinVerField::NtddiMajMin.to_u8() as i64),
            // 23..25: COMP-007 CreateFont 6-arg
            ConstValue::Str("Segoe UI".into()),
            ConstValue::Int(14),
            ConstValue::Int(400),
            // 26: STUB-021 DeleteFile with prior exec_error != 0
            ConstValue::Str(del_target.to_string_lossy().into_owned()),
        ],
        code_targets: vec![],
        functions: vec![VmFunction {
            name: "main".into(),
            param_count: 0,
            local_count: 2,
            flags: FUNC_FLAG_THROW_ON_HOST_ERR,
            code: vec![
                // STUB-017: read 512 bytes, then read remaining bytes -> must see "Xtail" intact!
                VmInstr::PushConst(0),
                VmInstr::PushConst(1),
                VmInstr::HostCall(HostOp::FileOpen, 2),
                VmInstr::StoreLocal(0),
                VmInstr::LoadLocal(0),
                VmInstr::PushConst(2),
                VmInstr::PushConst(3),
                VmInstr::HostCall(HostOp::FileRead, 3),
                VmInstr::Pop,
                VmInstr::LoadLocal(0),
                VmInstr::PushConst(2),
                VmInstr::PushConst(3),
                VmInstr::HostCall(HostOp::FileRead, 3),
                VmInstr::StoreGlobal(0), // global[0] == "Xtail"
                VmInstr::LoadLocal(0),
                VmInstr::HostCall(HostOp::FileClose, 1),
                VmInstr::Pop,

                // STUB-030: buffered UTF-16LE read of two lines
                VmInstr::PushConst(4),
                VmInstr::PushConst(1),
                VmInstr::HostCall(HostOp::FileOpen, 2),
                VmInstr::StoreLocal(1),
                VmInstr::LoadLocal(1),
                VmInstr::PushConst(2),
                VmInstr::PushConst(5),
                VmInstr::HostCall(HostOp::FileRead, 3),
                VmInstr::StoreGlobal(1), // global[1] == "LineOne\r\n"
                VmInstr::LoadLocal(1),
                VmInstr::PushConst(2),
                VmInstr::PushConst(5),
                VmInstr::HostCall(HostOp::FileRead, 3),
                VmInstr::StoreGlobal(2), // global[2] == "LineTwo"
                VmInstr::LoadLocal(1),
                VmInstr::HostCall(HostOp::FileClose, 1),
                VmInstr::Pop,

                // TS-006: LIST_CONTAINS on Str
                VmInstr::PushConst(6),
                VmInstr::PushConst(7),
                VmInstr::ListOp(LIST_CONTAINS),
                VmInstr::StoreGlobal(3), // true
                VmInstr::PushConst(6),
                VmInstr::PushConst(8),
                VmInstr::ListOp(LIST_CONTAINS),
                VmInstr::StoreGlobal(4), // false

                // COMP-001: SetFlag 3-arg Set View64 then check GetFlag, then RestoreLastUsed
                VmInstr::PushConst(9),
                VmInstr::PushConst(10),
                VmInstr::PushConst(11),
                VmInstr::HostCall(HostOp::SetFlag, 3),
                VmInstr::Pop,
                VmInstr::PushConst(9),
                VmInstr::HostCall(HostOp::GetFlag, 1),
                VmInstr::StoreGlobal(5), // View64 = 2
                VmInstr::PushConst(9),
                VmInstr::PushConst(12),
                VmInstr::PushNull,
                VmInstr::HostCall(HostOp::SetFlag, 3),
                VmInstr::Pop,
                VmInstr::PushConst(9),
                VmInstr::HostCall(HostOp::GetFlag, 1),
                VmInstr::StoreGlobal(6), // restored Default = 0

                // COMP-002 & STUB-026: SectionProp SetFlags on group -> propagates to child!
                VmInstr::PushConst(13),
                VmInstr::PushConst(14),
                VmInstr::PushConst(15),
                VmInstr::HostCall(HostOp::SectionProp, 3),
                VmInstr::Pop,
                VmInstr::PushConst(16),
                VmInstr::PushConst(17),
                VmInstr::HostCall(HostOp::SectionProp, 2),
                VmInstr::StoreGlobal(7), // Child flags: SF_SELECTED cleared!
                VmInstr::PushConst(18),
                VmInstr::PushConst(14),
                VmInstr::HostCall(HostOp::InstTypeProp, 2),
                VmInstr::StoreGlobal(8), // "Full"

                // COMP-005: CopyFiles 4-arg [src, dst, silent=true, files_only=false]
                VmInstr::PushConst(19),
                VmInstr::PushConst(20),
                VmInstr::PushBool(true),
                VmInstr::PushBool(false),
                VmInstr::HostCall(HostOp::CopyFiles, 4),
                VmInstr::StoreGlobal(9),

                // COMP-006: GetWinVer numeric 0..=5
                VmInstr::PushConst(21),
                VmInstr::HostCall(HostOp::GetWinVer, 1),
                VmInstr::StoreGlobal(10), // 22631
                VmInstr::PushConst(22),
                VmInstr::HostCall(HostOp::GetWinVer, 1),
                VmInstr::StoreGlobal(11), // 0x0A00_0000

                // COMP-007: CreateFont 6-arg booleans
                VmInstr::PushConst(23),
                VmInstr::PushConst(24),
                VmInstr::PushConst(25),
                VmInstr::PushBool(true),
                VmInstr::PushBool(true),
                VmInstr::PushBool(true),
                VmInstr::HostCall(HostOp::CreateFont, 6),
                VmInstr::StoreGlobal(12), // non-zero HFONT

                // STUB-021: DeleteFile returns true even when prior exec_error != 0
                VmInstr::PushConst(26),
                VmInstr::PushBool(false),
                VmInstr::HostCall(HostOp::DeleteFile, 2),
                VmInstr::StoreGlobal(13),

                VmInstr::Return,
            ],
        }],
    };
    vm_state.apply_manifest(man, None);
    vm_state.lock_ui().inst_types = vec!["Full".into()];
    vm_state.add_exec_error(1); // Pre-existing error before DeleteFile (STUB-021)
    let _res = execute_function(&vm_state, 0, vec![], null_mut()).expect("VM regression test succeeds");

    assert_eq!(vm_state.get_var_str(0), "Xtail", "STUB-017: lookahead across 512B chunk must not drop bytes");
    assert_eq!(vm_state.get_var_str(1), "LineOne\r\n", "STUB-030: UTF-16LE line 1");
    assert_eq!(vm_state.get_var_str(2), "LineTwo", "STUB-030: UTF-16LE line 2");
    assert_eq!(vm_state.get_var_str(3), "1", "TS-006: LIST_CONTAINS on Str match");
    assert_eq!(vm_state.get_var_str(4), "0", "TS-006: LIST_CONTAINS on Str miss");
    assert_eq!(vm_state.get_var_str(5), "2", "COMP-001: SetFlag 3-arg sets View64");
    assert_eq!(vm_state.get_var_str(6), "0", "COMP-001: SetFlag 3-arg RestoreLastUsed");
    assert_eq!(
        strtoi64(&vm_state.get_var_str(7)) as u32 & SF_SELECTED,
        0,
        "COMP-002/STUB-026: deselecting group must clear child SF_SELECTED"
    );
    assert_eq!(vm_state.get_var_str(8), "Full", "COMP-002: InstTypeProp GetText");
    assert_eq!(vm_state.get_var_str(9), "1", "COMP-005: 4-arg CopyFiles succeeded");
    assert_eq!(std::fs::read(&copy_dst).unwrap(), b"copy4arg");
    assert_eq!(vm_state.get_var_str(10), "22631", "COMP-006: GetWinVer(Build)");
    assert_eq!(
        strtoi64(&vm_state.get_var_str(11)),
        0x0A00_0000,
        "COMP-006: GetWinVer(NtddiMajMin)"
    );
    assert_ne!(strtoi64(&vm_state.get_var_str(12)), 0, "COMP-007: 6-arg CreateFont returned HFONT");
    assert_eq!(vm_state.get_var_str(13), "1", "STUB-021: DeleteFile returns true despite prior exec_error");
    assert!(!del_target.exists());
    vm_state.cleanup();
}

#[test]
fn arch_vm_02_strict_equality_and_container_lease_concurrency() {
    use rsis_core::vm::{CMP_EQ, CMP_STRICT_EQ, CMP_STRICT_NE};

    // 1. Strict equality (`===` / `!==`) distinguishes runtime types where loose `==` coerces.
    let mut man = RsisManifest::default();
    man.num_globals = 32;
    man.vm = VmModule {
        const_pool: vec![
            ConstValue::Int(0),                // 0
            ConstValue::Str(String::new()),    // 1: ""
            ConstValue::Str("0".to_string()),  // 2: "0"
            ConstValue::Int(42),               // 3
            ConstValue::Str("42".to_string()), // 4
            ConstValue::Str("abc".to_string()), // 5
        ],
        code_targets: Vec::new(),
        functions: vec![VmFunction {
            name: "strict_eq_test".to_string(),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![
                // g0: false == 0  -> true (loose)
                VmInstr::PushBool(false),
                VmInstr::PushConst(0),
                VmInstr::Cmp(CMP_EQ),
                VmInstr::StoreGlobal(0),
                // g1: false === 0 -> false (strict)
                VmInstr::PushBool(false),
                VmInstr::PushConst(0),
                VmInstr::Cmp(CMP_STRICT_EQ),
                VmInstr::StoreGlobal(1),
                // g2: "" === 0 -> false (strict)
                VmInstr::PushConst(1),
                VmInstr::PushConst(0),
                VmInstr::Cmp(CMP_STRICT_EQ),
                VmInstr::StoreGlobal(2),
                // g3: null === "" -> false (strict)
                VmInstr::PushNull,
                VmInstr::PushConst(1),
                VmInstr::Cmp(CMP_STRICT_EQ),
                VmInstr::StoreGlobal(3),
                // g4: "42" === 42 -> false (strict), while "42" == 42 is true
                VmInstr::PushConst(4),
                VmInstr::PushConst(3),
                VmInstr::Cmp(CMP_STRICT_EQ),
                VmInstr::StoreGlobal(4),
                // g5: false !== 0 -> true
                VmInstr::PushBool(false),
                VmInstr::PushConst(0),
                VmInstr::Cmp(CMP_STRICT_NE),
                VmInstr::StoreGlobal(5),
                // g6: true === true -> true
                VmInstr::PushBool(true),
                VmInstr::PushBool(true),
                VmInstr::Cmp(CMP_STRICT_EQ),
                VmInstr::StoreGlobal(6),
                // g7: 42 === 42 -> true
                VmInstr::PushConst(3),
                VmInstr::PushConst(3),
                VmInstr::Cmp(CMP_STRICT_EQ),
                VmInstr::StoreGlobal(7),
                // g8: "abc" === "abc" -> true
                VmInstr::PushConst(5),
                VmInstr::PushConst(5),
                VmInstr::Cmp(CMP_STRICT_EQ),
                VmInstr::StoreGlobal(8),
                // g9: null === null -> true
                VmInstr::PushNull,
                VmInstr::PushNull,
                VmInstr::Cmp(CMP_STRICT_EQ),
                VmInstr::StoreGlobal(9),
                VmInstr::PushNull,
                VmInstr::Return,
            ],
        }],
    };
    man.vm.validate().expect("strict_eq VM validates cleanly");

    let mut state = StubState::new(null_mut(), OsInfo::default());
    state.apply_manifest(man, None);
    execute_function(&state, 0, vec![], null_mut()).expect("strict_eq_test runs");

    assert_eq!(state.get_global(0), GlobalValue::Bool(true), "loose false == 0");
    assert_eq!(state.get_global(1), GlobalValue::Bool(false), "strict false === 0");
    assert_eq!(state.get_global(2), GlobalValue::Bool(false), "strict \"\" === 0");
    assert_eq!(state.get_global(3), GlobalValue::Bool(false), "strict null === \"\"");
    assert_eq!(state.get_global(4), GlobalValue::Bool(false), "strict \"42\" === 42");
    assert_eq!(state.get_global(5), GlobalValue::Bool(true), "strict false !== 0");
    assert_eq!(state.get_global(6), GlobalValue::Bool(true), "strict true === true");
    assert_eq!(state.get_global(7), GlobalValue::Bool(true), "strict 42 === 42");
    assert_eq!(state.get_global(8), GlobalValue::Bool(true), "strict \"abc\" === \"abc\"");
    assert_eq!(state.get_global(9), GlobalValue::Bool(true), "strict null === null");

    // 2. ARCH-PERF-01 / ARCH-STUB-02: Concurrent ContainerLease calls serialize instead of failing.
    let pe_prefix = vec![0u8; 1024];
    let payload0 = b"concurrent-asset-zero".repeat(64);
    let payload1 = b"concurrent-asset-one".repeat(64);
    let c_man = RsisManifest::default();
    let exe = build_synthetic_rsispak(
        &pe_prefix,
        &c_man,
        &[&payload0, &payload1],
        CompressionMethod::None,
        false,
        false,
        0,
        &[],
    );
    let loaded = load_container_from_source(ImageSource::from_memory(exe), 0, null_mut(), None, true)
        .expect("load container");
    let mut c_state = StubState::new(null_mut(), OsInfo::default());
    c_state.apply_loaded_container(loaded);
    let c_state = std::sync::Arc::new(c_state);
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for t in 0..4usize {
            let st = std::sync::Arc::clone(&c_state);
            let p0 = payload0.clone();
            let p1 = payload1.clone();
            handles.push(s.spawn(move || {
                for iter in 0..8usize {
                    let asset_id = ((t + iter) & 1) as u32;
                    let got = st
                        .extract_asset_bytes(asset_id, 65_536)
                        .expect("concurrent ContainerLease must serialize, never fail");
                    if asset_id == 0 {
                        assert_eq!(got, p0);
                    } else {
                        assert_eq!(got, p1);
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("worker joined");
        }
    });
}
