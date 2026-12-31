//! Comprehensive binary container, VM ISA, manifest, and shared runtime constant tests
//! for `rsis::pak`, `rsis::vm`, and `rsis::common`.

use std::io::Cursor;

use rsis::common::{
    colorref_from_nsis_rgb, colorref_rgb, unix_secs_to_filetime, BgFont, CallbackKind,
    ContainerError, CtlColorsSpec, CustomControlKind, ExecFlagId,
    FileTimestamp, IntWidth, OverwriteMode, PageKind, RegRoot, RegValueKind, RegView,
    ShowWindowCmd, CH_FLAGS_AUTO_CLOSE, CH_FLAGS_NO_ROOT_DIR, DEFAULT_LANG_ID,
    PF_LICENSE_FORCE_SELECTION, PF_NEXT_ENABLE, SF_RO, SF_SELECTED,
};
use rsis::compress::CompressionMethod;
use rsis::pak::{
    align_up_512, container_magic, decode_asset_table, encode_asset_table, find_overlay,
    is_valid_magic, verify_overlay_body, AssetLocation, RsisPakHeader, RustSha256, Sha256Sink,
    ASSET_LOCATION_SIZE, FLAG_FORCE_INTEGRITY, FLAG_MANIFEST_COMPRESSED, FLAG_NO_INTEGRITY,
    FLAG_SILENT, FLAG_SOLID, FLAG_UNINSTALLER, KNOWN_FLAGS_MASK, MAX_ASSET_COUNT,
    MAX_MANIFEST_LEN, OVERLAY_ALIGNMENT, RSISPAK_HEADER_HASHED_LEN, RSISPAK_HEADER_SIZE,
    RSISPAK_VERSION,
};
use rsis::vm::{
    BuiltinId, CodeTarget, ConstValue, CustomControlLayout, HostOp, KnownFolderId, LicenseBody,
    ManifestBgGradient, ManifestInstallColors, ManifestInstallDirReg, ManifestLanguage,
    ManifestPage, ManifestSection, NsDialogOp, RsisManifest, StartMenuOp, StringTemplate,
    SystemIntrinsicOp, TemplatePart, UiStringId, UninstallerPayload, UserInfoOp, VmFunction,
    VmInstr, VmModule, BIT_AND, BIT_NOT, BIT_OR, BIT_XOR, CMP_EQ, CMP_LT, CMP_STREQ_CI,
    DEFAULT_BRANDING_VERSION, FUNC_FLAG_THROW_ON_HOST_ERR, LIST_JOIN, LIST_PUSH, STR_FMT64,
    STR_LEN, UI_STRING_COUNT,
};

#[test]
fn rsispak_constants_magic_and_alignment() {
    assert_eq!(RSISPAK_VERSION, 1);
    assert_eq!(RSISPAK_HEADER_SIZE, 128);
    assert_eq!(RSISPAK_HEADER_HASHED_LEN, 96);
    assert_eq!(OVERLAY_ALIGNMENT, 512);
    assert_eq!(ASSET_LOCATION_SIZE, 16);
    assert_eq!(KNOWN_FLAGS_MASK, 0x007F);

    let magic = container_magic();
    assert_eq!(&magic, b"RSISPAK\0");
    assert!(is_valid_magic(&magic));
    assert!(!is_valid_magic(b"RSISPAK!"));
    assert!(!is_valid_magic(b"\0\0\0\0\0\0\0\0"));

    assert_eq!(align_up_512(0), Some(0));
    assert_eq!(align_up_512(1), Some(512));
    assert_eq!(align_up_512(512), Some(512));
    assert_eq!(align_up_512(513), Some(1024));
    assert_eq!(align_up_512(u64::MAX), None);
}

#[test]
fn rsispak_header_layout_validation_flags_and_tamper_detection() {
    let mut body_hasher = RustSha256::new();
    body_hasher.update(b"synthetic-overlay-body").unwrap();
    let body_sha256 = body_hasher.finalize().unwrap();

    let hdr = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags: FLAG_MANIFEST_COMPRESSED | FLAG_SILENT,
        codec: CompressionMethod::Zstd,
        manifest_uncompressed_len: 1024,
        overlay_size: 128 + 512 + 32,
        metadata_len: 0,
        manifest_stored_len: 256,
        asset_table_offset: 128 + 512,
        asset_count: 2,
        uncompressed_total_size: 4096,
        body_sha256,
        header_sha256: [0u8; 32],
    };

    assert!(!hdr.is_uninstaller());
    assert!(hdr.is_silent());
    assert!(!hdr.is_solid());
    assert!(hdr.is_manifest_compressed());
    assert!(hdr.should_verify_body(false));
    assert!(!hdr.should_verify_body(true));

    let raw = hdr.to_le_bytes().expect("encode RsisPakHeader");
    assert_eq!(raw.len(), RSISPAK_HEADER_SIZE);
    assert_eq!(&raw[0x00..0x08], b"RSISPAK\0");
    assert_eq!(u16::from_le_bytes(raw[0x08..0x0A].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(raw[0x0A..0x0C].try_into().unwrap()), 128);
    assert_eq!(
        u32::from_le_bytes(raw[0x0C..0x10].try_into().unwrap()),
        FLAG_MANIFEST_COMPRESSED | FLAG_SILENT
    );
    assert_eq!(raw[0x10], CompressionMethod::Zstd.to_u8());
    assert_eq!(raw[0x11], 0);
    assert_eq!(u16::from_le_bytes(raw[0x12..0x14].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(raw[0x14..0x18].try_into().unwrap()), 1024);
    assert_eq!(u64::from_le_bytes(raw[0x18..0x20].try_into().unwrap()), 128 + 512 + 32);
    assert_eq!(u64::from_le_bytes(raw[0x20..0x28].try_into().unwrap()), 256);
    assert_eq!(u64::from_le_bytes(raw[0x28..0x30].try_into().unwrap()), 128 + 512);
    assert_eq!(u32::from_le_bytes(raw[0x30..0x34].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw[0x34..0x38].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(raw[0x38..0x40].try_into().unwrap()), 4096);
    assert_eq!(&raw[0x40..0x60], &body_sha256);

    let parsed = RsisPakHeader::from_le_bytes(&raw, RustSha256::new()).expect("parse header");
    assert_eq!(parsed.version, RSISPAK_VERSION);
    assert_eq!(parsed.codec, CompressionMethod::Zstd);
    assert_eq!(parsed.body_sha256, body_sha256);
    assert_eq!(&raw[0x60..0x80], &parsed.header_sha256);

    // Flipping any byte in 0x00..0x60 or 0x60..0x80 must fail header_sha256 verification.
    let mut tampered = raw;
    tampered[0x14] ^= 0x01;
    assert!(matches!(
        RsisPakHeader::from_le_bytes(&tampered, RustSha256::new()),
        Err(ContainerError::IntegrityFailed(_))
    ));
    let mut tampered_hash = raw;
    tampered_hash[0x7F] ^= 0x80;
    assert!(matches!(
        RsisPakHeader::from_le_bytes(&tampered_hash, RustSha256::new()),
        Err(ContainerError::IntegrityFailed(_))
    ));

    // Integrity policy checks: FORCE_INTEGRITY overrides /NCRC; NO_INTEGRITY skips; both together invalid.
    let mut force_hdr = hdr;
    force_hdr.flags = FLAG_FORCE_INTEGRITY | FLAG_MANIFEST_COMPRESSED;
    assert!(force_hdr.should_verify_body(true));
    assert!(force_hdr.should_verify_body(false));

    let mut no_int_hdr = hdr;
    no_int_hdr.flags = FLAG_NO_INTEGRITY | FLAG_MANIFEST_COMPRESSED;
    assert!(!no_int_hdr.should_verify_body(false));

    let mut conflict = hdr;
    conflict.flags = FLAG_FORCE_INTEGRITY | FLAG_NO_INTEGRITY;
    assert!(matches!(conflict.validate(), Err(ContainerError::InvalidFlags(_))));

    // Unknown flag bit rejected.
    let mut bad_flag = hdr;
    bad_flag.flags = 1 << 31;
    assert!(matches!(bad_flag.validate(), Err(ContainerError::InvalidFlags(_))));

    // Solid header requires manifest_stored_len == 0.
    let mut bad_solid = hdr;
    bad_solid.flags = FLAG_SOLID;
    bad_solid.manifest_stored_len = 12;
    assert!(matches!(bad_solid.validate(), Err(ContainerError::InvalidLayout(_))));

    // Manifest length > MAX_MANIFEST_LEN rejected.
    let mut big_man = hdr;
    big_man.manifest_uncompressed_len = MAX_MANIFEST_LEN + 1;
    assert!(matches!(big_man.validate(), Err(ContainerError::LimitExceeded { .. })));

    // Non-zero reserved byte rejected.
    let mut bad_res = raw;
    bad_res[0x11] = 1;
    assert!(matches!(
        RsisPakHeader::from_le_bytes(&bad_res, RustSha256::new()),
        Err(ContainerError::InvalidLayout(_))
    ));
}

#[test]
fn asset_table_and_overlay_scanner_with_authenticode_trailing_bytes() {
    let assets = vec![
        AssetLocation {
            offset: 0,
            uncompressed_len: 123,
        },
        AssetLocation {
            offset: 4096,
            uncompressed_len: 987_654,
        },
        AssetLocation {
            offset: 1_000_000_000_000, // > 4 GiB 64-bit offset
            uncompressed_len: 42,
        },
    ];
    let encoded_tbl = encode_asset_table(&assets);
    assert_eq!(encoded_tbl.len(), assets.len() * ASSET_LOCATION_SIZE);
    let decoded_tbl =
        decode_asset_table(&encoded_tbl, assets.len() as u32).expect("decode asset table");
    assert_eq!(decoded_tbl, assets);

    // Asset count above MAX_ASSET_COUNT rejected without allocation.
    assert!(matches!(
        decode_asset_table(&[], MAX_ASSET_COUNT + 1),
        Err(ContainerError::LimitExceeded { .. })
    ));

    // Build synthetic executable: 1024 B stub prefix (with a decoy magic at offset 512!)
    // followed by a genuine RSISPAK v1 overlay at offset 1024 and trailing Authenticode bytes.
    let mut exe = vec![0xCCu8; 1024];
    exe[0..2].copy_from_slice(b"MZ");
    // Decoy magic at offset 512 with invalid header_sha256 -> scanner MUST skip it!
    exe[512..520].copy_from_slice(b"RSISPAK\0");

    let manifest_payload = b"synthetic-manifest-payload";
    let mut body = Vec::new();
    body.extend_from_slice(manifest_payload);
    body.extend_from_slice(&encoded_tbl);

    let mut hasher = RustSha256::new();
    hasher.update(&body).unwrap();
    let body_sha256 = hasher.finalize().unwrap();

    let hdr = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags: FLAG_UNINSTALLER,
        codec: CompressionMethod::None,
        manifest_uncompressed_len: manifest_payload.len() as u32,
        overlay_size: (RSISPAK_HEADER_SIZE + body.len()) as u64,
        metadata_len: 0,
        manifest_stored_len: manifest_payload.len() as u64,
        asset_table_offset: (RSISPAK_HEADER_SIZE + manifest_payload.len()) as u64,
        asset_count: assets.len() as u32,
        uncompressed_total_size: 1024,
        body_sha256,
        header_sha256: [0u8; 32],
    };
    let hdr_bytes = hdr.to_le_bytes().expect("encode header");
    exe.extend_from_slice(&hdr_bytes);
    exe.extend_from_slice(&body);
    let overlay_end = exe.len();
    // Trailing Authenticode signature bytes
    exe.extend_from_slice(&[0x55; 256]);

    // 1. O(1) hint lookup
    let mut cur = Cursor::new(&exe);
    let loc_hint =
        find_overlay(&mut cur, exe.len() as u64, Some(1020), RustSha256::new).expect("hint hit");
    assert_eq!(loc_hint.offset, 1024);
    assert!(loc_hint.has_trailing_data);
    assert!(loc_hint.header.is_uninstaller());
    assert_eq!((loc_hint.offset + loc_hint.header.overlay_size) as usize, overlay_end);

    // 2. Fallback scan without hint (must skip decoy at 512 and locate 1024!)
    let loc_scan =
        find_overlay(&mut cur, exe.len() as u64, None, RustSha256::new).expect("scan hit");
    assert_eq!(loc_scan, loc_hint);

    // 3. Body SHA-256 verification with progress callback
    let mut last_progress = (0u64, 0u64);
    verify_overlay_body(&mut cur, &loc_scan, RustSha256::new(), |done, total| {
        last_progress = (done, total);
    })
    .expect("verify_overlay_body");
    assert_eq!(last_progress.0, body.len() as u64);
    assert_eq!(last_progress.1, body.len() as u64);

    // 4. Flipping one byte inside overlay body fails verify_overlay_body
    let mut bad_body = exe.clone();
    bad_body[1024 + RSISPAK_HEADER_SIZE + 3] ^= 0x01;
    let mut bad_cur = Cursor::new(&bad_body);
    assert!(matches!(
        verify_overlay_body(&mut bad_cur, &loc_scan, RustSha256::new(), |_, _| {}),
        Err(ContainerError::IntegrityFailed(_))
    ));
}

#[test]
fn vm_module_and_rsis_manifest_binary_roundtrip_and_ui_strings() {
    // Verify clean RSIS UI strings (93 variants, zero legacy Nullsoft branding).
    assert_eq!(UI_STRING_COUNT, 93);
    assert_eq!(UiStringId::ALL.len(), UI_STRING_COUNT);
    assert_eq!(
        UiStringId::Branding.default_english(),
        "RSIS Installer %s"
    );
    assert_eq!(DEFAULT_BRANDING_VERSION, "0.2.0");
    for (idx, &id) in UiStringId::ALL.iter().enumerate() {
        assert_eq!(id.as_index(), idx);
        assert_eq!(UiStringId::from_u8(idx as u8), Some(id));
        assert!(
            !id.default_english().contains("Nullsoft"),
            "UiStringId::{id:?} must not contain legacy Nullsoft branding"
        );
    }
    assert_eq!(UiStringId::from_u8(93), None);

    // Build a rich VmModule covering typed instructions, host ops, and dynamic code targets.
    let mut vm = VmModule::new();
    vm.const_pool = vec![
        ConstValue::Int(42),
        ConstValue::Str("hello".into()),
        ConstValue::Int(-1),
    ];
    vm.code_targets = vec![
        CodeTarget::Function(0),
        CodeTarget::Label { func_id: 0, pc: 5 },
    ];
    vm.functions.push(VmFunction {
        name: "main_sec".into(),
        param_count: 1,
        local_count: 3,
        flags: FUNC_FLAG_THROW_ON_HOST_ERR,
        code: vec![
            VmInstr::PushNull,
            VmInstr::PushBool(true),
            VmInstr::PushConst(0),
            VmInstr::PushConst(0),
            VmInstr::Add,
            VmInstr::ToInt(IntWidth::Bits64),
            VmInstr::BitOp(BIT_AND),
            VmInstr::BitOp(BIT_OR),
            VmInstr::BitOp(BIT_XOR),
            VmInstr::BitOp(BIT_NOT),
            VmInstr::Cmp(CMP_EQ),
            VmInstr::Cmp(CMP_LT),
            VmInstr::Cmp(CMP_STREQ_CI),
            VmInstr::StrOp(STR_LEN),
            VmInstr::StrOp(STR_FMT64),
            VmInstr::ListOp(LIST_PUSH),
            VmInstr::ListOp(LIST_JOIN),
            VmInstr::LoadBuiltin(BuiltinId::InstDir),
            VmInstr::LoadKnownFolder(KnownFolderId::LocalAppData),
            VmInstr::HostCall(HostOp::ExtractAsset, 6),
            VmInstr::HostCall(HostOp::NsDialogs(NsDialogOp::Create), 1),
            VmInstr::HostCall(HostOp::StartMenu(StartMenuOp::Show), 2),
            VmInstr::HostCall(HostOp::UserInfo(UserInfoOp::GetAccountType), 0),
            VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::Int64Op), 0),
            VmInstr::Return,
        ],
    });

    let vm_bytes = vm.encode().expect("encode VmModule");
    let vm_rt = VmModule::decode(&vm_bytes).expect("decode VmModule");
    assert_eq!(vm_rt, vm);
    assert!(vm_rt.disassemble().contains("main_sec"));

    // Build a full RsisManifest and round-trip encode -> decode.
    let mut builtin_slots = [None; UI_STRING_COUNT];
    builtin_slots[UiStringId::Branding.as_index()] = Some(0);
    builtin_slots[UiStringId::Caption.as_index()] = Some(1);

    let manifest = RsisManifest {
        ui_flags: CH_FLAGS_AUTO_CLOSE | CH_FLAGS_NO_ROOT_DIR,
        install_dir_default: Some(StringTemplate(vec![
            TemplatePart::KnownFolder(KnownFolderId::ProgramFiles64),
            TemplatePart::Literal("\\Demo".into()),
        ])),
        install_dir_auto_append: Some("Demo".into()),
        install_dir_reg: Some(ManifestInstallDirReg {
            root: RegRoot::Hkcu,
            subkey: "Software\\Demo".into(),
            value_name: "InstallDir".into(),
        }),
        bg_gradient: Some(ManifestBgGradient {
            top_color: colorref_from_nsis_rgb(0x102040),
            bottom_color: colorref_rgb(0, 0, 0),
            text_color: Some(colorref_rgb(255, 255, 255)),
        }),
        bg_font: Some(BgFont::default()),
        install_colors: Some(ManifestInstallColors::Custom {
            foreground: colorref_rgb(0, 255, 0),
            background: colorref_rgb(0, 0, 0),
        }),
        license_bg: -15,
        ctl_colors: vec![CtlColorsSpec::solid(
            colorref_rgb(255, 255, 255),
            colorref_rgb(16, 32, 64),
        )],
        callbacks: [
            Some(0),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        ],
        pages: vec![
            ManifestPage {
                kind: PageKind::License,
                dlg_id: 109,
                flags: PF_NEXT_ENABLE | PF_LICENSE_FORCE_SELECTION,
                pre_func: Some(0),
                show_func: None,
                leave_func: None,
                caption: Some(StringTemplate::literal("License")),
                back_text: None,
                next_text: None,
                click_next_text: None,
                cancel_text: None,
                parms: Default::default(),
                license_body: Some(LicenseBody::Text("MIT License".into())),
                dir_var_global: 0,
                controls: Vec::new(),
            },
            ManifestPage {
                kind: PageKind::NativeCustom,
                dlg_id: 114,
                flags: PF_NEXT_ENABLE,
                pre_func: None,
                show_func: None,
                leave_func: None,
                caption: Some(StringTemplate::literal("Options")),
                back_text: None,
                next_text: None,
                click_next_text: None,
                cancel_text: None,
                parms: Default::default(),
                license_body: None,
                dir_var_global: 0,
                controls: vec![CustomControlLayout {
                    id: "chk_desktop".into(),
                    kind: CustomControlKind::Checkbox,
                    x: 10,
                    y: 20,
                    width: 180,
                    height: 14,
                    text: StringTemplate::literal("Create desktop shortcut"),
                    bind_global: Some(0),
                    options: Vec::new(),
                    flags: 1,
                    on_change_func: None,
                    on_click_func: None,
                }],
            },
        ],
        sections: vec![ManifestSection {
            name: StringTemplate::literal("Core"),
            flags: SF_SELECTED | SF_RO,
            inst_types_mask: 0b11,
            size_kb: 256,
            func_id: Some(0),
        }],
        inst_types: vec![StringTemplate::literal("Full")],
        custom_inst_type_text: Some(StringTemplate::literal("Custom")),
        languages: vec![ManifestLanguage {
            lang_id: DEFAULT_LANG_ID,
            font_name: Some("Segoe UI".into()),
            font_size: Some(9),
            rtl: false,
            dlg_offset: 0,
            strings: vec![
                StringTemplate::literal("RSIS Installer 0.2.0"),
                StringTemplate(vec![
                    TemplatePart::LangStr(0),
                    TemplatePart::Literal(" Setup".into()),
                ]),
            ],
            builtin_slots,
        }],
        num_globals: 4,
        uninstaller: Some(UninstallerPayload::Compact {
            icon_patch_asset: Some(0),
            overlay_asset: 1,
        }),
        vm,
        identity: None,
        mui2_meta: None,
        upgrade_plans: Vec::new(),
    };

    let encoded = manifest.encode().expect("encode RsisManifest");
    let decoded = RsisManifest::decode(&encoded).expect("RsisManifest::decode");
    assert_eq!(decoded, manifest);

    // Corrupted magic rejected cleanly.
    let mut bad_man = encoded.clone();
    bad_man[0] = b'X';
    assert!(matches!(
        RsisManifest::decode(&bad_man),
        Err(ContainerError::InvalidMagic)
    ));
}

#[test]
fn common_runtime_enums_timestamps_and_cursor_helpers() {
    // ExecFlagId 0..=13
    for i in 0..=13u8 {
        let f = ExecFlagId::from_u8(i).expect("valid ExecFlagId");
        assert_eq!(f.to_u8(), i);
    }
    assert_eq!(ExecFlagId::from_u8(14), None);

    // CallbackKind 0..=9
    assert_eq!(CallbackKind::ALL.len(), CallbackKind::COUNT);
    for (i, &cb) in CallbackKind::ALL.iter().enumerate() {
        assert_eq!(cb.as_index(), i);
        assert_eq!(CallbackKind::from_u8(i as u8), Some(cb));
        assert_eq!(CallbackKind::detect(cb.nsis_name(false), false), Some(cb));
        assert_eq!(CallbackKind::detect(cb.nsis_name(true), true), Some(cb));
    }

    // PageKind 0..=9
    for i in 0..=9u8 {
        let p = PageKind::from_u8(i).expect("valid PageKind");
        assert_eq!(p.to_u8(), i);
    }
    assert_eq!(PageKind::from_u8(10), None);

    // RegRoot / RegView / RegValueKind / OverwriteMode / ShowWindowCmd
    assert_eq!(RegRoot::parse_nsis("HKCU"), Some(RegRoot::Hkcu));
    assert_eq!(RegRoot::parse_nsis("HKLM64"), Some(RegRoot::Hklm64));
    assert_eq!(RegView::from_u8(RegView::View64.to_u8()), Some(RegView::View64));
    assert_eq!(
        RegValueKind::from_u8(RegValueKind::Dword.to_u8()),
        Some(RegValueKind::Dword)
    );
    assert_eq!(
        OverwriteMode::from_u8(OverwriteMode::IfNewer.to_u8()),
        Some(OverwriteMode::IfNewer)
    );
    let _ = ShowWindowCmd::ShowNormal;

    // FileTimestamp roundtrip and deterministic unix_secs_to_filetime
    let ft = unix_secs_to_filetime(1_700_000_000, true);
    assert_eq!(FileTimestamp::from_u64(ft.to_u64()), ft);
    assert!(ft.to_u64() > 0);
}

#[test]
fn repro_manifest_vm_overlay_trailing_bytes_duplicate_tags_and_solid_empty() {
    use rsis_core::common::{CursorWriter, TLV_FLAG_CRITICAL};
    use rsis_core::identity::RsisAppIdentity;
    use rsis_core::vm::{
        ManifestMui2Meta, MANIFEST_TLV_TAG_IDENTITY, MANIFEST_TLV_TAG_UI_V2,
    };

    // 1. RsisManifest with identity + mui2_meta round-trips cleanly in v2 TLV framing.
    let manifest = RsisManifest {
        identity: Some(RsisAppIdentity {
            app_id: "com.example.App".into(),
            version: "1.2.3".into(),
            authorized_spki_sha256: vec!["ab".repeat(32)],
            min_upgrade_version: Some("1.0.0".into()),
            allow_downgrade: false,
        }),
        mui2_meta: Some(ManifestMui2Meta::default()),
        ..RsisManifest::default()
    };
    let encoded = manifest.encode().expect("encode manifest");
    assert_eq!(&encoded[0..8], b"RSISMAN\x02");
    let decoded = RsisManifest::decode(&encoded).expect("decode manifest with extensions");
    assert_eq!(decoded, manifest);

    // 1b. Forward-compatibility: unknown non-critical TLV extension tags are skipped cleanly,
    //     while unknown critical TLV tags fail closed.
    let mut with_future_tlv = encoded.clone();
    let mut fw = CursorWriter::new();
    fw.try_write_tlv(*b"FUTR", 0, &[0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
    with_future_tlv.extend_from_slice(fw.as_slice());
    let decoded_future =
        RsisManifest::decode(&with_future_tlv).expect("unknown non-critical TLV must be skipped");
    assert_eq!(decoded_future, manifest);

    let mut with_crit_tlv = encoded.clone();
    let mut cw_crit = CursorWriter::new();
    cw_crit
        .try_write_tlv(*b"FUTR", TLV_FLAG_CRITICAL, &[1, 2, 3, 4])
        .unwrap();
    with_crit_tlv.extend_from_slice(cw_crit.as_slice());
    assert!(
        RsisManifest::decode(&with_crit_tlv).is_err(),
        "unknown critical TLV must be rejected"
    );

    // 2. 1..=7 trailing garbage bytes on RsisManifest must be rejected.
    let mut trailing = encoded.clone();
    trailing.extend_from_slice(&[1, 2, 3]);
    assert!(RsisManifest::decode(&trailing).is_err());

    // 3. Duplicate identity TLV extension block must be rejected.
    let mut dup_id = encoded.clone();
    let mut id_cw = CursorWriter::new();
    manifest.identity.as_ref().unwrap().write_to(&mut id_cw).unwrap();
    let mut tlv_cw = CursorWriter::new();
    tlv_cw
        .try_write_tlv(MANIFEST_TLV_TAG_IDENTITY, 0, id_cw.as_slice())
        .unwrap();
    dup_id.extend_from_slice(tlv_cw.as_slice());
    assert!(RsisManifest::decode(&dup_id).is_err());

    // 4. Duplicate mui2_meta TLV extension block must be rejected.
    let mut dup_ui = encoded;
    let mut ui_tlv = CursorWriter::new();
    ui_tlv.try_write_tlv(MANIFEST_TLV_TAG_UI_V2, 0, &[]).unwrap();
    dup_ui.extend_from_slice(ui_tlv.as_slice());
    assert!(RsisManifest::decode(&dup_ui).is_err());

    // 5. VmModule trailing bytes must be rejected.
    let mut vm_bytes = VmModule::new().encode().expect("encode empty VM");
    vm_bytes.push(0xFF);
    assert!(VmModule::decode(&vm_bytes).is_err());

    // 6. RsisPakHeader with FLAG_SOLID and asset_table_offset == 128 (zero-byte solid body) rejected.
    let solid_empty = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags: FLAG_SOLID,
        codec: CompressionMethod::Zstd,
        manifest_uncompressed_len: 16,
        overlay_size: RSISPAK_HEADER_SIZE as u64,
        metadata_len: 0,
        manifest_stored_len: 0,
        asset_table_offset: RSISPAK_HEADER_SIZE as u64,
        asset_count: 0,
        uncompressed_total_size: 16,
        body_sha256: [0u8; 32],
        header_sha256: [0u8; 32],
    };
    assert!(matches!(
        solid_empty.validate(),
        Err(ContainerError::InvalidLayout(_))
    ));
}

#[test]
fn audit_regressions_core_003_004_005_006_007() {
    use rsis_core::common::layout::{
        solve_layout, LayoutKind, LayoutMetrics, LayoutNode, MAX_LAYOUT_CHILDREN,
    };
    use rsis_core::ed25519::Ed25519SigningKey;
    use rsis_core::identity::{
        evaluate_upgrade_auth, BinarySignatureState, RsisAppIdentity, UpgradeAuthOutcome,
        UpgradeAuthRequest, LEGACY_MIGRATION_AUTO, UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED,
    };
    use rsis_core::update::{
        sign_envelope, verify_release_with_options, ReleaseArtifact, ReleaseMetadata,
        ReleaseVerifyOptions, RootMetadata, UpdateError, UPDATE_METADATA_SPEC_VERSION,
    };

    // CORE-004: FLAG_MANIFEST_COMPRESSED rejected with FLAG_SOLID or CompressionMethod::None.
    for (flags, codec) in [
        (FLAG_SOLID | FLAG_MANIFEST_COMPRESSED, CompressionMethod::Zstd),
        (FLAG_MANIFEST_COMPRESSED, CompressionMethod::None),
    ] {
        let bad = RsisPakHeader {
            version: RSISPAK_VERSION,
            header_size: RSISPAK_HEADER_SIZE as u16,
            flags,
            codec,
            manifest_uncompressed_len: 16,
            overlay_size: RSISPAK_HEADER_SIZE as u64 + 64,
            metadata_len: 0,
            manifest_stored_len: 16,
            asset_table_offset: RSISPAK_HEADER_SIZE as u64 + 64,
            asset_count: 0,
            uncompressed_total_size: 16,
            body_sha256: [0u8; 32],
            header_sha256: [0u8; 32],
        };
        assert!(
            bad.validate().is_err(),
            "CORE-004: flags={flags:#x} codec={codec:?} must be rejected"
        );
    }

    // CORE-005: Grid with columns=0 defaults cleanly to 2 columns without panicking, and
    // LayoutNode::validate catches excessive columns/depth.
    let grid = LayoutNode {
        kind: LayoutKind::Grid,
        columns: 0,
        gap: 4,
        children: vec![LayoutNode {
            kind: LayoutKind::Control,
            control_index: Some(0),
            min_width: 10,
            min_height: 10,
            flex: 1,
            ..LayoutNode::default()
        }],
        ..LayoutNode::default()
    };
    let placed = solve_layout(&grid, 100, 100, LayoutMetrics::default());
    assert_eq!(placed.len(), 1);
    let bad_grid = LayoutNode {
        kind: LayoutKind::Grid,
        columns: (MAX_LAYOUT_CHILDREN + 1) as u16,
        ..LayoutNode::default()
    };
    assert!(
        bad_grid.validate().is_err(),
        "CORE-005: excessive Grid columns must fail validate()"
    );

    // CORE-006 / ARCH-CORE-04: Both encode() AND decode() invoke validate() and reject out-of-range targets.
    let bad_vm = VmModule {
        const_pool: vec![],
        code_targets: vec![],
        functions: vec![VmFunction {
            name: "bad".into(),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![VmInstr::PushConst(99)],
        }],
    };
    assert!(
        bad_vm.encode().is_err(),
        "ARCH-CORE-04: out-of-range PushConst must fail encode() too"
    );
    // Also verify decode() rejects an externally corrupted binary stream containing PushConst(99).
    let good_vm = VmModule {
        const_pool: vec![ConstValue::Int(1)],
        code_targets: vec![],
        functions: vec![VmFunction {
            name: "ok".into(),
            param_count: 0,
            local_count: 0,
            flags: 0,
            code: vec![VmInstr::PushConst(0)],
        }],
    };
    let mut bad_vm_bytes = good_vm.encode().expect("encode valid VM");
    // Patch the trailing PushConst(0) u32 operand to 99 so decode() must catch it!
    let len = bad_vm_bytes.len();
    bad_vm_bytes[len - 4..len].copy_from_slice(&99u32.to_le_bytes());
    assert!(
        VmModule::decode(&bad_vm_bytes).is_err(),
        "CORE-006: out-of-range PushConst in binary stream must fail decode()"
    );
    let mut bad_man = RsisManifest::default();
    bad_man.vm = bad_vm;
    assert!(
        bad_man.encode().is_err(),
        "ARCH-CORE-04: invalid VM inside manifest must fail RsisManifest::encode()"
    );
    let mut good_man = RsisManifest::default();
    good_man.vm = good_vm;
    let mut bad_man_bytes = good_man.encode().expect("encode valid manifest");
    let mlen = bad_man_bytes.len();
    bad_man_bytes[mlen - 4..mlen].copy_from_slice(&99u32.to_le_bytes());
    assert!(
        RsisManifest::decode(&bad_man_bytes).is_err(),
        "CORE-006: corrupted VM inside manifest stream must fail RsisManifest::decode()"
    );

    // CORE-007: min_upgrade_version floor enforced even when existing version is empty.
    let existing_id = RsisAppIdentity {
        app_id: "com.acme.Demo".into(),
        version: String::new(),
        authorized_spki_sha256: vec![],
        min_upgrade_version: Some("1.5.0".into()),
        allow_downgrade: false,
    };
    let incoming_id = RsisAppIdentity {
        app_id: "com.acme.Demo".into(),
        version: "1.2.0".into(),
        authorized_spki_sha256: vec![],
        min_upgrade_version: None,
        allow_downgrade: false,
    };
    let outcome = evaluate_upgrade_auth(&UpgradeAuthRequest {
        verify_publisher: false,
        existing_is_legacy_non_rsis: false,
        legacy_migration: LEGACY_MIGRATION_AUTO,
        existing_sig: &BinarySignatureState::Unsigned,
        incoming_sig: &BinarySignatureState::Unsigned,
        existing_identity: Some(&existing_id),
        existing_fallback_version: "",
        existing_fallback_app_id: "",
        incoming_identity: Some(&incoming_id),
        allow_downgrade: false,
    });
    assert_eq!(
        outcome,
        UpgradeAuthOutcome::Block(UPGRADE_ERR_AUTH_DOWNGRADE_BLOCKED),
        "CORE-007: min_upgrade_version must block older incoming version even when prev_ver is empty"
    );

    // CORE-003: verify_release_with_options rejects downgrade when allow_downgrade=false
    // AND rejects !authenticode_required when root pins authorized_authenticode_spki_sha256.
    let root_k = Ed25519SigningKey::from_seed([7u8; 32]);
    let rel_k = Ed25519SigningKey::from_seed([8u8; 32]);
    let root = RootMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.Core003".into(),
        version: 1,
        expires_unix: 2_000_000_000,
        root_threshold: 1,
        root_keys: vec![root_k.public_key().to_hex()],
        release_threshold: 1,
        release_keys: vec![rel_k.public_key().to_hex()],
        authorized_authenticode_spki_sha256: vec!["aa".repeat(32)],
    };
    let rel_no_auth = ReleaseMetadata {
        spec_version: UPDATE_METADATA_SPEC_VERSION,
        app_id: "com.acme.Core003".into(),
        channel: "stable".into(),
        metadata_version: 1,
        version: "2.0.0".into(),
        expires_unix: 2_000_000_000,
        min_from_version: None,
        allow_downgrade: false,
        notes: None,
        artifacts: vec![ReleaseArtifact {
            arch: "x64".into(),
            url: "https://example.invalid/app.exe".into(),
            size: 1024,
            sha256: "11".repeat(32),
            authenticode_required: false,
            spki_sha256: vec![],
        }],
    };
    let env_no_auth = sign_envelope(rel_no_auth, &[&rel_k]).unwrap();
    let res = verify_release_with_options(
        &root,
        &env_no_auth,
        &ReleaseVerifyOptions {
            current_installed_version: "1.0.0",
            expected_channel: Some("stable"),
            min_metadata_version: 1,
            now_unix: 1_700_000_100,
            allow_downgrade: false,
        },
    );
    assert!(
        matches!(res, Err(UpdateError::InvalidMetadata(_))),
        "CORE-003: !authenticode_required must be rejected when root pins SPKI: got {res:?}"
    );

    #[allow(deprecated)]
    {
        let mut rel_down = env_no_auth.signed.clone();
        rel_down.version = "1.0.0".into();
        rel_down.allow_downgrade = true;
        rel_down.artifacts[0].authenticode_required = true;
        let env_down = sign_envelope(rel_down, &[&rel_k]).unwrap();
        let down_res = rsis_core::update::verify_release(&root, &env_down, "2.0.0", 1, 1_700_000_100);
        assert!(
            matches!(down_res, Err(UpdateError::VersionDowngrade { .. })),
            "CORE-003: verify_release must NOT allow downgrade by default: got {down_res:?}"
        );
    }
}

#[test]
fn pass1_arch_invariants_tlv_identity_hostop_arities_manifest_validation_and_stub_discovery() {
    use rsis::compiler::{CompileError, CompileOptions};
    use rsis_core::identity::RsisAppIdentity;
    use rsis_core::pak::{
        encode_pak_metadata_identity, read_overlay_identity, FLAG_HAS_METADATA_TLV,
    };
    use rsis_core::vm::{
        LegacyMigrationPolicy, ManifestMui2Meta, ManifestMui2PageMeta, ManifestPage,
        ManifestUpgradePlan, UpgradeMode, CMP_STRICT_EQ, CMP_STRICT_NE,
    };

    // 1. ARCH-CORE-01: Uncompressed pre-manifest TLV identity block readable in O(1) without codec decompression.
    let expected_id = RsisAppIdentity {
        app_id: "com.acme.FastProbe".into(),
        version: "4.2.0".into(),
        authorized_spki_sha256: vec!["cd".repeat(32)],
        min_upgrade_version: Some("3.0.0".into()),
        allow_downgrade: false,
    };
    let meta_tlv = encode_pak_metadata_identity(&expected_id).expect("encode metadata TLV");
    let opaque_compressed_payload = b"OPAQUE_ZSTD_OR_LZMA_STREAM_NOT_DECOMPRESSED";
    let mut body = Vec::new();
    body.extend_from_slice(&meta_tlv);
    body.extend_from_slice(opaque_compressed_payload);
    let mut body_hasher = RustSha256::new();
    body_hasher.update(&body).unwrap();
    let body_sha256 = body_hasher.finalize().unwrap();
    let hdr = RsisPakHeader {
        version: RSISPAK_VERSION,
        header_size: RSISPAK_HEADER_SIZE as u16,
        flags: FLAG_SOLID | FLAG_HAS_METADATA_TLV,
        codec: CompressionMethod::Lzma,
        manifest_uncompressed_len: 128,
        overlay_size: (RSISPAK_HEADER_SIZE + body.len()) as u64,
        metadata_len: meta_tlv.len() as u32,
        manifest_stored_len: 0,
        asset_table_offset: (RSISPAK_HEADER_SIZE + body.len()) as u64,
        asset_count: 0,
        uncompressed_total_size: 128,
        body_sha256,
        header_sha256: [0u8; 32],
    };
    let mut exe = vec![0u8; 512];
    exe.extend_from_slice(&hdr.to_le_bytes().expect("encode hdr"));
    exe.extend_from_slice(&body);
    let mut cur = Cursor::new(&exe);
    let loc = find_overlay(&mut cur, exe.len() as u64, Some(512), RustSha256::new).unwrap();
    assert_eq!(loc.payload_offset(), 512 + RSISPAK_HEADER_SIZE as u64 + meta_tlv.len() as u64);
    let probed = read_overlay_identity(&mut cur, &loc).expect("probe identity");
    assert_eq!(probed, Some(expected_id));

    // 2. ARCH-VM-01 & ARCH-VM-02: VmModule::validate() enforces HostOp arities & CMP_STRICT_EQ/NE.
    let mut bad_arity_vm = VmModule::new();
    bad_arity_vm.functions.push(VmFunction {
        name: "bad_arity".into(),
        param_count: 0,
        local_count: 0,
        flags: 0,
        code: vec![VmInstr::HostCall(HostOp::UpgradePrevious, 11)], // canonical arity is 1!
    });
    assert!(
        bad_arity_vm.validate().is_err(),
        "ARCH-VM-01: HostOp::UpgradePrevious with legacy 11 args must fail VmModule::validate()"
    );

    let mut strict_vm = VmModule::new();
    strict_vm.functions.push(VmFunction {
        name: "strict_cmp".into(),
        param_count: 0,
        local_count: 0,
        flags: 0,
        code: vec![
            VmInstr::PushBool(false),
            VmInstr::PushNull,
            VmInstr::Cmp(CMP_STRICT_EQ),
            VmInstr::PushBool(true),
            VmInstr::Cmp(CMP_STRICT_NE),
            VmInstr::Return,
        ],
    });
    let strict_bytes = strict_vm.encode().expect("encode strict VM");
    assert_eq!(VmModule::decode(&strict_bytes).unwrap(), strict_vm);

    // 3. ARCH-CORE-02 & ARCH-CORE-04: RsisManifest::validate() enforces parallel-array & upgrade_plans consistency.
    let mut bad_mui_man = RsisManifest::default();
    bad_mui_man.mui2_meta = Some(ManifestMui2Meta {
        pages: vec![ManifestMui2PageMeta::default()], // 1 page_meta for 0 pages!
        ..ManifestMui2Meta::default()
    });
    assert!(
        bad_mui_man.validate().is_err(),
        "ARCH-CORE-02: mismatched mui2_meta.pages.len() != pages.len() must fail validate()"
    );

    let mut ok_plan_man = RsisManifest::default();
    ok_plan_man.pages.push(ManifestPage {
        kind: PageKind::Completed,
        dlg_id: 105,
        flags: 0,
        pre_func: None,
        show_func: None,
        leave_func: None,
        caption: None,
        back_text: None,
        next_text: None,
        click_next_text: None,
        cancel_text: None,
        parms: Default::default(),
        license_body: None,
        dir_var_global: 0,
        controls: Vec::new(),
    });
    ok_plan_man.upgrade_plans.push(ManifestUpgradePlan {
        mode: UpgradeMode::InPlace,
        registry_root: RegRoot::Hkcu,
        registry_subkey: StringTemplate::literal(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Demo",
        ),
        close_processes: vec![StringTemplate::literal("demo.exe")],
        process_close_timeout_ms: 5000,
        uninstaller_rel_path: "uninstall.exe".into(),
        verify_publisher: true,
        legacy_migration: LegacyMigrationPolicy::Auto,
        allow_downgrade: false,
        authorized_spki_sha256: Vec::new(),
        verify_target: String::new(),
    });
    let enc_plan = ok_plan_man.encode().expect("encode manifest with upgrade_plans");
    assert_eq!(RsisManifest::decode(&enc_plan).unwrap(), ok_plan_man);

    // 4. API-02 / CLI-UX-01: Library-level CompileOptions::discover() + actionable StubNotFound hints.
    let opts = CompileOptions::discover();
    let _ = opts.stub_dir; // callable directly from rsis::compiler without CLI feature
    let err = CompileError::StubNotFound {
        target: "amd64-unicode".into(),
        codec: "zstd".into(),
        searched: vec![std::path::PathBuf::from("target/stubs")],
    };
    let msg = err.to_string();
    assert!(msg.contains("rsis build-stubs"), "missing build-stubs hint: {msg}");
    assert!(msg.contains("RSIS_STUBS_DIR"), "missing RSIS_STUBS_DIR hint: {msg}");
    assert!(msg.contains("--stub-dir"), "missing --stub-dir hint: {msg}");
}
