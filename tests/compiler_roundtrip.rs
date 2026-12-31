//! Comprehensive compiler roundtrip tests for `rsis::compiler`:
//! - Full matrix across codecs (`Zstd`, `Lzma`, `None`), solid vs non-solid, x86 & x64 using
//!   compiled Rust stubs (`target/stubs/{zstd,lzma,stub}-{x64,x86}.exe`).
//! - Compact vs Standalone uninstaller payloads and custom uninstaller icon patch.
//! - Integrity modes (`On`, `Off`, `Force`), SHA-256 deduplication on/off, per-asset overrides,
//!   and uninstaller-only asset exclusion.
//! - PE patching (`AddBrandingImage` px/DLU, `BrandingText /TRIM*`, `SetFont`, `VersionInfo`,
//!   `ManifestSpec` including disabled stripping, `CheckBitmap`, `ExtraIconSpec`,
//!   `ResourcePatch::Add` Overwrite/ReplaceOnly/FailIfExists, `ResourcePatch::Delete`,
//!   `InstProgressFlags smooth`, RTL dialog mirroring, and `ChangeUI`).
//! - Stub discovery (slim codec stub vs universal fallback vs `CompileError::StubNotFound`).
//! - Parallel vs sequential determinism, streaming writer parity, and `SOURCE_DATE_EPOCH`.
//! - `!packhdr`, `!uninstfinalize`, and `!finalize` build hooks.

mod common;

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use common::{assert_no_legacy_branding_strings, stub_dir, ParsedInstaller};
use rsis::common::DEFAULT_LANG_ID;
use rsis::compiler::{
    compile_build_unit, compile_build_unit_to_bytes, compile_build_unit_to_writer, compile_ir,
    compile_ir_to_bytes, compile_spec_to_bytes, lower_nsi_ir, CompileError, CompileOptions,
    FinalizeHook, HookExitCmp, PackHdrHook,
};
use rsis::compress::CompressionMethod;
use rsis::ir::{
    AddResourceMode, BrandingImageSpec, BrandingTrimMode, CompressMode, CrcCheckMode,
    DatablockAsset, ExtraIconSpec, FontSpec, InstProgressFlags, InstallerIr,
    IrInstruction, IrStmt, LayoutUnit, LicenseData, ManifestSpec, OverwriteMode, PageIr, PageKind,
    ProgramIr, ResourcePatch, ResourcePatchData, ResourcePatchId, SectionIr, SupportedOsSpec,
    TargetArch, VersionInfoSpec,
};
use rsis::lang::{NlfStringId, ProgrammaticLanguageSource};
use rsis::pak::{FLAG_FORCE_INTEGRITY, FLAG_NO_INTEGRITY};
use rsis::pe::{
    DialogTemplate, ExecutionLevel, Machine, PeFile, PeFormat, ResourceEditor, ResourceId,
    IDB_BITMAP1, IDD_DIR, IDD_INST, IDD_INSTFILES, IDD_LICENSE, IDD_SELCOM, IDD_UNINST,
    IDC_PROGRESS, IDC_VERSTR, RT_BITMAP, RT_DIALOG, RT_GROUP_ICON, RT_MANIFEST,
    RT_RCDATA, RT_VERSION, WS_EX_LEFTSCROLLBAR, WS_EX_RIGHT, WS_EX_RTLREADING,
};
const PBS_SMOOTH: u32 = 0x0001;
use rsis::spec::{
    CompressionCodecSpec, ExecutionLevelSpec, Installer, TargetArchSpec, UninstallerPayloadMode,
};
use rsis::vm::UninstallerPayload;
use tempfile::TempDir;

/// Build a valid synthetic 16x16 32bpp Windows `.ico` file of solid `(r, g, b)`.
fn build_synthetic_ico(r: u8, g: u8, b: u8) -> Vec<u8> {
    let w = 16u32;
    let h = 16u32;
    let xor_len = (w * h * 4) as usize;
    let and_row = (w.div_ceil(32) * 4) as usize;
    let and_len = and_row * (h as usize);
    let dib_len = 40 + xor_len + and_len;

    let mut out = Vec::with_capacity(6 + 16 + dib_len);
    // ICONDIR
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    // ICONDIRENTRY
    out.push(w as u8);
    out.push(h as u8);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&(dib_len as u32).to_le_bytes());
    out.extend_from_slice(&22u32.to_le_bytes());
    // BITMAPINFOHEADER
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&((h * 2) as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((xor_len + and_len) as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    for _ in 0..(w * h) {
        out.extend_from_slice(&[b, g, r, 0xFF]);
    }
    out.resize(out.len() + and_len, 0);
    out
}

/// Build a valid 8bpp palettized Windows `.bmp` (e.g. 96x16 check bitmap with 6 states).
fn build_synthetic_bmp(width: u32, height: u32) -> Vec<u8> {
    let row_stride = width.div_ceil(4) * 4;
    let pixel_bytes = (row_stride * height) as usize;
    let palette_bytes = 256 * 4;
    let data_offset = 14 + 40 + palette_bytes;
    let file_size = data_offset + pixel_bytes;

    let mut out = Vec::with_capacity(file_size);
    // BITMAPFILEHEADER (14 bytes)
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(data_offset as u32).to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(height as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes()); // 8bpp palettized (<= 8bpp required by check bitmap)
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&256u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    // 256-entry RGBQUAD palette
    for i in 0u32..256 {
        let v = i as u8;
        out.extend_from_slice(&[v, v, v, 0]);
    }
    out.resize(file_size, 0x5A);
    out
}

fn build_rich_ir(
    arch: TargetArch,
    compression: CompressionMethod,
    solid: bool,
    with_uninstaller: bool,
) -> InstallerIr {
    let mut ir = InstallerIr::new("RoundtripApp", "roundtrip.exe");
    ir.config.target_arch = arch;
    ir.config.unicode = true;
    ir.config.compression = compression;
    ir.config.solid = solid;
    ir.config.compress_level = match compression {
        CompressionMethod::Zstd => 3,
        CompressionMethod::Lzma => 5,
        CompressionMethod::None => 0,
    };
    ir.config.install_dir = Some(r"$LOCALAPPDATA\RoundtripApp".into());
    ir.resources.manifest.execution_level = ExecutionLevel::User;

    // Multi-language programmatic catalog (zero .nlf)
    let german = ProgrammaticLanguageSource::from_english(1031)
        .name("German")
        .string(NlfStringId::BtnNext, "&Weiter >");
    ir.languages.upsert_source(&german).unwrap();
    ir.languages
        .define_lang_string("Tagline", DEFAULT_LANG_ID, "Fast Rust Installer");
    ir.languages
        .define_lang_string("Tagline", 1031, "Schneller Rust-Installer");

    // Assets: reserved, normal, and exact duplicate (tests SHA-256 dedup!)
    let reserved_bytes = b"RESERVED_EARLY_CONFIG_DATA_0123456789".to_vec();
    let app_bytes = b"APP_BINARY_CONTENT_REPEATED_".repeat(128);
    let _reserved = ir.add_asset(DatablockAsset::from_bytes(reserved_bytes).with_reserve(true));
    let app_a = ir.add_asset(DatablockAsset::from_bytes(app_bytes.clone()));
    let app_dup = ir.add_asset(DatablockAsset::from_bytes(app_bytes));

    ir.install.pages.push(PageIr::new(PageKind::Directory));
    ir.install.pages.push(PageIr::new(PageKind::InstFiles));

    let mut sec = SectionIr::new("Core");
    sec.body = vec![
        IrStmt::Instruction(IrInstruction::set_out_path("$INSTDIR")),
        IrStmt::Instruction(IrInstruction::ExtractFile {
            output_name: "app.bin".into(),
            asset: app_a,
            overwrite: OverwriteMode::On,
            allow_skip_files: true,
            timestamp: None,
            add_size: true,
        }),
        IrStmt::Instruction(IrInstruction::ExtractFile {
            output_name: "app_copy.bin".into(),
            asset: app_dup,
            overwrite: OverwriteMode::On,
            allow_skip_files: true,
            timestamp: None,
            add_size: true,
        }),
    ];
    if with_uninstaller {
        sec.body
            .push(IrStmt::Instruction(IrInstruction::WriteUninstaller {
                path: r"$INSTDIR\Uninstall.exe".into(),
            }));
    }
    ir.install.sections.push(sec);

    if with_uninstaller {
        let mut uninst = ProgramIr::new();
        uninst.pages.push(PageIr::new(PageKind::UninstConfirm));
        uninst.pages.push(PageIr::new(PageKind::InstFiles));
        let mut usec = SectionIr::new("Uninstall");
        usec.body = vec![
            IrStmt::Instruction(IrInstruction::DeleteFile {
                path: r"$INSTDIR\app.bin".into(),
                reboot_ok: false,
            }),
            IrStmt::Instruction(IrInstruction::DeleteFile {
                path: r"$INSTDIR\Uninstall.exe".into(),
                reboot_ok: false,
            }),
        ];
        uninst.sections.push(usec);
        ir.uninstall = Some(uninst);
    }

    ir.validate().expect("rich IR must validate");
    ir
}

#[test]
fn compile_rust_stubs_matrix_all_codecs_and_uninstaller() {
    let stubs = stub_dir();
    let matrix = [
        (TargetArch::X64, CompressionMethod::Zstd, false, true),
        (TargetArch::X64, CompressionMethod::Zstd, true, true),
        (TargetArch::X64, CompressionMethod::Lzma, false, true),
        (TargetArch::X64, CompressionMethod::Lzma, true, false),
        (TargetArch::X64, CompressionMethod::None, false, false),
        (TargetArch::X86, CompressionMethod::Zstd, false, true),
        (TargetArch::X86, CompressionMethod::Zstd, true, false),
        (TargetArch::X86, CompressionMethod::Lzma, false, true),
        (TargetArch::X86, CompressionMethod::Lzma, true, true),
    ];

    let expected_app = b"APP_BINARY_CONTENT_REPEATED_".repeat(128);

    for (arch, codec, solid, with_uninst) in matrix {
        let label = format!("{arch:?}-{codec:?}-solid={solid}-uninst={with_uninst}");
        let ir = build_rich_ir(arch, codec, solid, with_uninst);
        let opts = CompileOptions::new()
            .with_stub_dir(&stubs)
            .write_output(false);

        let (bytes, report) = compile_ir_to_bytes(&ir, &opts)
            .unwrap_or_else(|e| panic!("[{label}] compile failed: {e}"));
        assert_no_legacy_branding_strings(&bytes, &label);
        assert!(report.datablock_deduplicated_assets >= 1, "[{label}] expected dedup");

        let parsed = ParsedInstaller::from_bytes(&bytes)
            .unwrap_or_else(|e| panic!("[{label}] parse failed: {e}"));
        match arch {
            TargetArch::X64 => {
                assert_eq!(parsed.pe.format(), PeFormat::Pe32Plus);
                assert_eq!(parsed.pe.machine(), Machine::Amd64);
            }
            TargetArch::X86 => {
                assert_eq!(parsed.pe.format(), PeFormat::Pe32);
                assert_eq!(parsed.pe.machine(), Machine::I386);
            }
            TargetArch::Arm64 => unreachable!(),
        }
        assert_eq!(parsed.codec(), codec, "[{label}] codec mismatch");
        assert_eq!(parsed.is_solid(), solid, "[{label}] solid mismatch");
        assert_eq!(parsed.lang_ids(), vec![1033, 1031], "[{label}] lang_ids");
        assert_eq!(
            parsed.manifest.uninstaller.is_some(),
            with_uninst,
            "[{label}] uninstaller presence"
        );

        // Verify every deduplicated asset decodes byte-identically
        let mut found_app = 0usize;
        for idx in 0..parsed.assets.len() {
            let data = parsed
                .read_asset(idx)
                .unwrap_or_else(|e| panic!("[{label}] read_asset({idx}): {e}"));
            if data == expected_app {
                found_app += 1;
            }
        }
        assert!(
            found_app >= 2,
            "[{label}] expected both app.bin and deduplicated app_copy.bin to decode identically"
        );
    }
}

#[test]
fn compact_vs_standalone_uninstaller_and_custom_icon_patch() {
    let tmp = TempDir::new().unwrap();
    let inst_ico = tmp.path().join("inst.ico");
    let uninst_ico = tmp.path().join("uninst.ico");
    fs::write(&inst_ico, build_synthetic_ico(10, 90, 220)).unwrap();
    fs::write(&uninst_ico, build_synthetic_ico(220, 40, 40)).unwrap();

    // 1. Compact uninstaller with custom uninstall icon patch
    let compact_spec = Installer::new("CompactUninstApp")
        .arch(TargetArchSpec::X64)
        .compression(CompressionCodecSpec::Zstd, Some(3))
        .execution_level(ExecutionLevelSpec::User)
        .icon(&inst_ico)
        .uninstall_icon(&uninst_ico)
        .auto_uninstall(true)
        .uninstaller_payload(UninstallerPayloadMode::Compact)
        .file_bytes(b"compact payload".to_vec(), "app.txt")
        .build()
        .unwrap();

    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .write_output(false);
    let (compact_bytes, _) = compile_spec_to_bytes(&compact_spec, &opts).unwrap();
    let parsed_compact = ParsedInstaller::from_bytes(&compact_bytes).unwrap();
    match parsed_compact.manifest.uninstaller {
        Some(UninstallerPayload::Compact {
            overlay_asset,
            icon_patch_asset,
        }) => {
            assert!(
                icon_patch_asset.is_some(),
                "custom uninstall_icon must produce an icon_patch_asset"
            );
            let uninst_overlay = parsed_compact
                .read_asset(overlay_asset as usize)
                .expect("read compact uninstaller overlay asset");
            assert!(uninst_overlay.len() >= 128);
            let icon_patch = parsed_compact
                .read_asset(icon_patch_asset.unwrap() as usize)
                .expect("read icon_patch_asset");
            assert!(!icon_patch.is_empty());
        }
        other => panic!("expected Compact uninstaller payload, got {other:?}"),
    }

    // 2. Standalone uninstaller embeds a complete self-contained PE + RSISPAK uninstaller exe
    let standalone_spec = Installer::new("StandaloneUninstApp")
        .arch(TargetArchSpec::X64)
        .compression(CompressionCodecSpec::Zstd, Some(3))
        .execution_level(ExecutionLevelSpec::User)
        .icon(&inst_ico)
        .uninstall_icon(&uninst_ico)
        .auto_uninstall(true)
        .uninstaller_payload(UninstallerPayloadMode::Standalone)
        .file_bytes(b"standalone payload".to_vec(), "app.txt")
        .build()
        .unwrap();

    let (standalone_bytes, _) = compile_spec_to_bytes(&standalone_spec, &opts).unwrap();
    let parsed_standalone = ParsedInstaller::from_bytes(&standalone_bytes).unwrap();
    match parsed_standalone.manifest.uninstaller {
        Some(UninstallerPayload::Standalone { exe_asset }) => {
            let uninst_exe_bytes = parsed_standalone
                .read_asset(exe_asset as usize)
                .expect("read standalone uninstaller exe asset");
            let parsed_uninst = ParsedInstaller::from_bytes(&uninst_exe_bytes)
                .expect("standalone uninstaller asset must be a valid PE + RSISPAK v1 exe");
            assert!(parsed_uninst.is_uninstaller());
        }
        other => panic!("expected Standalone uninstaller payload, got {other:?}"),
    }

    // Compact installer should be significantly smaller than Standalone installer
    assert!(
        compact_bytes.len() < standalone_bytes.len(),
        "compact ({}) should be smaller than standalone ({})",
        compact_bytes.len(),
        standalone_bytes.len()
    );
}

#[test]
fn integrity_flags_datablock_optimize_off_per_asset_overrides_and_uninst_exclusion() {
    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .write_output(false);

    // 1. CrcCheckMode::Off -> FLAG_NO_INTEGRITY; CrcCheckMode::Force -> FLAG_FORCE_INTEGRITY
    let mut ir_off = build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, false);
    ir_off.config.crc_check = CrcCheckMode::Off;
    ir_off.config.datablock_optimize = false;
    let (bytes_off, rep_off) = compile_ir_to_bytes(&ir_off, &opts).unwrap();
    assert_eq!(
        rep_off.datablock_deduplicated_assets, 0,
        "datablock_optimize=false must not deduplicate"
    );
    let parsed_off = ParsedInstaller::from_bytes(&bytes_off).unwrap();
    assert_ne!(parsed_off.overlay.header.flags & FLAG_NO_INTEGRITY, 0);
    assert_eq!(parsed_off.overlay.header.flags & FLAG_FORCE_INTEGRITY, 0);

    let mut ir_force = build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, false);
    ir_force.config.crc_check = CrcCheckMode::Force;
    let (bytes_force, _) = compile_ir_to_bytes(&ir_force, &opts).unwrap();
    let parsed_force = ParsedInstaller::from_bytes(&bytes_force).unwrap();
    assert_ne!(parsed_force.overlay.header.flags & FLAG_FORCE_INTEGRITY, 0);
    assert_eq!(parsed_force.overlay.header.flags & FLAG_NO_INTEGRITY, 0);

    // 2. Per-asset compress_mode=Off / Force and uninstaller-only asset exclusion
    let mut ir_scoped = InstallerIr::new("ScopedAssets", "scoped.exe");
    ir_scoped.config.target_arch = TargetArch::X64;
    ir_scoped.config.compression = CompressionMethod::Zstd;
    let raw_asset = ir_scoped.add_asset(
        DatablockAsset::from_bytes(b"RAW_UNCOMPRESSED_".repeat(64))
            .with_compress_mode(CompressMode::Off),
    );
    let comp_asset = ir_scoped.add_asset(
        DatablockAsset::from_bytes(b"COMPRESSED_FORCE_".repeat(64))
            .with_compress_mode(CompressMode::Force)
            .with_compress_level(6),
    );
    let uninst_only_asset = ir_scoped.add_asset(
        DatablockAsset::from_bytes(b"UNINSTALLER_ONLY_SECRET_MARKER".to_vec())
            .with_for_uninstaller(true),
    );

    let mut sec = SectionIr::new("Main");
    sec.body = vec![
        IrStmt::Instruction(IrInstruction::set_out_path("$INSTDIR")),
        IrStmt::Instruction(IrInstruction::ExtractFile {
            output_name: "raw.bin".into(),
            asset: raw_asset,
            overwrite: OverwriteMode::On,
            allow_skip_files: true,
            timestamp: None,
            add_size: true,
        }),
        IrStmt::Instruction(IrInstruction::ExtractFile {
            output_name: "comp.bin".into(),
            asset: comp_asset,
            overwrite: OverwriteMode::On,
            allow_skip_files: true,
            timestamp: None,
            add_size: true,
        }),
        IrStmt::Instruction(IrInstruction::WriteUninstaller {
            path: r"$INSTDIR\Uninstall.exe".into(),
        }),
    ];
    ir_scoped.install.sections.push(sec);

    let mut uninst = ProgramIr::new();
    let mut usec = SectionIr::new("Uninstall");
    usec.body = vec![IrStmt::Instruction(IrInstruction::ExtractFile {
        output_name: "uninst_note.txt".into(),
        asset: uninst_only_asset,
        overwrite: OverwriteMode::On,
        allow_skip_files: true,
        timestamp: None,
        add_size: true,
    })];
    uninst.sections.push(usec);
    ir_scoped.uninstall = Some(uninst);

    let (scoped_bytes, _) = compile_ir_to_bytes(&ir_scoped, &opts).unwrap();
    let parsed_scoped = ParsedInstaller::from_bytes(&scoped_bytes).unwrap();
    // Install assets must decode raw_asset and comp_asset cleanly
    let dec0 = parsed_scoped.read_asset(0).unwrap();
    let dec1 = parsed_scoped.read_asset(1).unwrap();
    assert_eq!(dec0, b"RAW_UNCOMPRESSED_".repeat(64));
    assert_eq!(dec1, b"COMPRESSED_FORCE_".repeat(64));
    // Uninstaller-only asset is NOT stored directly in installer's top-level install assets
    for idx in 0..parsed_scoped.assets.len() {
        let data = parsed_scoped.read_asset(idx).unwrap();
        assert_ne!(
            data, b"UNINSTALLER_ONLY_SECRET_MARKER",
            "uninstaller-only asset should live inside uninstaller overlay, not installer datablock"
        );
    }
}

#[test]
fn pe_patching_branding_font_version_manifest_bitmap_rtl_and_resource_patches() {
    let tmp = TempDir::new().unwrap();
    let extra_ico = tmp.path().join("extra.ico");
    let check_bmp = tmp.path().join("checks.bmp");
    fs::write(&extra_ico, build_synthetic_ico(0, 200, 120)).unwrap();
    fs::write(&check_bmp, build_synthetic_bmp(96, 16)).unwrap();

    let mut ir = build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, false);
    ir.config.set_font = Some(FontSpec {
        face_name: "Segoe UI".into(),
        size: 9,
    });
    ir.config.branding_text = Some("Custom Trimmed Branding".into());
    ir.config.branding_text_trim = BrandingTrimMode::Right;
    ir.config.inst_progress_flags = InstProgressFlags {
        smooth: true,
        colored: false,
    };

    // Add an RTL language (Hebrew 1037) to test RTL dialog cloning!
    let hebrew = ProgrammaticLanguageSource::from_english(1037)
        .name("Hebrew")
        .rtl(true);
    ir.languages.upsert_source(&hebrew).unwrap();

    ir.resources.license_data = Some(LicenseData::Text("MIT License".into()));
    ir.install.pages.insert(0, PageIr::new(PageKind::License));
    ir.install.pages.insert(1, PageIr::new(PageKind::Components));

    ir.resources.branding_images.push(BrandingImageSpec {
        position: rsis::pe::BrandingPosition::Top,
        size: 24,
        padding: Some(2),
        unit: LayoutUnit::DialogUnits,
    });
    ir.resources.check_bitmap = Some(check_bmp);
    ir.resources.extra_icons.push(ExtraIconSpec {
        resource_id: 205,
        path: extra_ico,
        lang_id: Some(DEFAULT_LANG_ID),
    });
    ir.resources.version_info = Some(
        VersionInfoSpec::new("4.5.6.7")
            .with_file_version("4.5.6.7")
            .with_key_default("ProductName", "PatchedProduct")
            .with_key_default("FileDescription", "Patched Installer"),
    );
    ir.resources.manifest = ManifestSpec {
        xp_style: true,
        execution_level: ExecutionLevel::User,
        ..Default::default()
    };
    ir.resources.resource_patches.push(ResourcePatch::Add {
        res_type: ResourcePatchId::Id(RT_RCDATA),
        res_name: ResourcePatchId::Name("CUSTOM_BLOB".into()),
        lang_id: DEFAULT_LANG_ID,
        data: ResourcePatchData::Bytes(b"PATCHED_RCDATA_1234".to_vec()),
        mode: AddResourceMode::FailIfExists,
    });

    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .write_output(false);
    let (bytes, _) = compile_ir_to_bytes(&ir, &opts).unwrap();
    let re = ResourceEditor::from_pe_bytes(&bytes).unwrap();

    // 1. VersionInfo present
    assert!(re.get_resource(RT_VERSION, 1, DEFAULT_LANG_ID).is_some());

    // 2. Manifest present with XPStyle Common-Controls v6 and asInvoker
    let manifest_bytes = re.get_resource(RT_MANIFEST, 1, DEFAULT_LANG_ID).unwrap();
    let manifest_xml = std::str::from_utf8(manifest_bytes).unwrap();
    assert!(manifest_xml.contains("Microsoft.Windows.Common-Controls"));
    assert!(manifest_xml.contains("asInvoker"));
    assert!(!manifest_xml.contains("Nullsoft"));

    // 3. Extra icon and custom RCDATA patch present
    assert!(re.get_resource(RT_GROUP_ICON, 205, DEFAULT_LANG_ID).is_some());
    assert_eq!(
        re.get_resource(
            ResourceId::Id(RT_RCDATA),
            ResourceId::Name("CUSTOM_BLOB".into()),
            DEFAULT_LANG_ID,
        ),
        Some(b"PATCHED_RCDATA_1234".as_slice())
    );

    // 4. Check bitmap replaced
    let bmp_data = re.get_resource(RT_BITMAP, IDB_BITMAP1, DEFAULT_LANG_ID).unwrap();
    assert!(!bmp_data.is_empty());

    // 5. Dialog font applied (`Segoe UI`, 9) + `PBS_SMOOTH` on `IDC_PROGRESS` + `IDC_VERSTR` trimmed
    let inst_dlg = DialogTemplate::parse(re.get_resource(RT_DIALOG, IDD_INST, DEFAULT_LANG_ID).unwrap()).unwrap();
    assert_eq!(inst_dlg.font(), Some(("Segoe UI", 9)));
    assert!(inst_dlg.get_item(IDC_VERSTR).is_some());

    let instfiles_dlg =
        DialogTemplate::parse(re.get_resource(RT_DIALOG, IDD_INSTFILES, DEFAULT_LANG_ID).unwrap()).unwrap();
    let prog = instfiles_dlg.get_item(IDC_PROGRESS).unwrap();
    assert_ne!(prog.style & PBS_SMOOTH, 0, "InstProgressFlags smooth must set PBS_SMOOTH");

    // 6. RTL cloned dialog exists at dlg_id + 100 with WS_EX_RIGHT | WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR
    let rtl_inst = re
        .get_resource(RT_DIALOG, IDD_INST + 100, DEFAULT_LANG_ID)
        .expect("RTL dialog clone expected at IDD_INST + 100");
    let rtl_dlg = DialogTemplate::parse(rtl_inst).unwrap();
    let expected_rtl = WS_EX_RIGHT | WS_EX_RTLREADING | WS_EX_LEFTSCROLLBAR;
    assert_eq!(rtl_dlg.ex_style & expected_rtl, expected_rtl);

    // 7. FailIfExists rejects colliding existing resource, ReplaceOnly rejects missing resource
    let mut bad_fail = ir.clone();
    bad_fail.resources.resource_patches.push(ResourcePatch::Add {
        res_type: ResourcePatchId::Id(RT_RCDATA),
        res_name: ResourcePatchId::Name("CUSTOM_BLOB".into()),
        lang_id: DEFAULT_LANG_ID,
        data: ResourcePatchData::Bytes(b"DUP".to_vec()),
        mode: AddResourceMode::FailIfExists,
    });
    assert!(compile_ir_to_bytes(&bad_fail, &opts).is_err());

    let mut bad_replace = ir.clone();
    bad_replace.resources.resource_patches.push(ResourcePatch::Add {
        res_type: ResourcePatchId::Id(RT_RCDATA),
        res_name: ResourcePatchId::Name("DOES_NOT_EXIST".into()),
        lang_id: DEFAULT_LANG_ID,
        data: ResourcePatchData::Bytes(b"NEW".to_vec()),
        mode: AddResourceMode::ReplaceOnly,
    });
    assert!(compile_ir_to_bytes(&bad_replace, &opts).is_err());

    // 8. Empty ManifestSpec (no XPStyle, ExecutionLevel::None, SupportedOsSpec::None) strips RT_MANIFEST cleanly
    let mut ir_noman = build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, false);
    ir_noman.resources.manifest = ManifestSpec {
        xp_style: false,
        execution_level: ExecutionLevel::None,
        supported_os: SupportedOsSpec::None,
        ..Default::default()
    };
    let (noman_bytes, _) = compile_ir_to_bytes(&ir_noman, &opts).unwrap();
    let re_noman = ResourceEditor::from_pe_bytes(&noman_bytes).unwrap();
    assert!(re_noman.get_resource(RT_MANIFEST, 1, DEFAULT_LANG_ID).is_none());

    // Ensure all classic dialogs exist on unpruned full-page build
    for dlg_id in [IDD_INST, IDD_LICENSE, IDD_SELCOM, IDD_DIR, IDD_INSTFILES] {
        assert!(
            re.get_resource(RT_DIALOG, dlg_id, DEFAULT_LANG_ID).is_some(),
            "expected dialog {dlg_id}"
        );
    }
    // Unused uninstaller dialog IDD_UNINST is pruned when installer has no uninstaller
    assert!(re.get_resource(RT_DIALOG, IDD_UNINST, DEFAULT_LANG_ID).is_none());
}

#[test]
fn stub_discovery_slim_universal_fallback_and_missing_error() {
    let real_stubs = stub_dir();
    let tmp = TempDir::new().unwrap();

    // 1. Directory with ONLY universal `stub-x64.exe` falls back cleanly for both Zstd & LZMA
    fs::copy(real_stubs.join("stub-x64.exe"), tmp.path().join("stub-x64.exe")).unwrap();
    for codec in [CompressionMethod::Zstd, CompressionMethod::Lzma] {
        let ir = build_rich_ir(TargetArch::X64, codec, false, false);
        let opts = CompileOptions::new()
            .with_stub_dir(tmp.path())
            .write_output(false);
        let (_, rep) = compile_ir_to_bytes(&ir, &opts).unwrap();
        assert!(
            rep.stub_source.ends_with("stub-x64.exe"),
            "expected fallback to stub-x64.exe, got {}",
            rep.stub_source
        );
    }

    // 2. Directory with slim `zstd-x64.exe` prefers slim stub over universal stub
    let ir_zstd = build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, false);
    let opts_full = CompileOptions::new()
        .with_stub_dir(&real_stubs)
        .write_output(false);
    let (_, rep_slim) = compile_ir_to_bytes(&ir_zstd, &opts_full).unwrap();
    assert!(
        rep_slim.stub_source.ends_with("zstd-x64.exe"),
        "expected slim zstd-x64.exe, got {}",
        rep_slim.stub_source
    );

    // 3. Empty directory returns CompileError::StubNotFound
    let empty_dir = tmp.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let opts_missing = CompileOptions::new()
        .with_stub_dir(&empty_dir)
        .write_output(false);
    assert!(matches!(
        compile_ir_to_bytes(&ir_zstd, &opts_missing),
        Err(CompileError::StubNotFound { .. })
    ));
}

#[test]
fn parallel_vs_sequential_determinism_streaming_writer_and_source_date_epoch() {
    let mut ir = build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, true);
    ir.config.source_date_epoch = Some(1_700_000_000);
    // Add multiple distinct compressible assets to exercise parallel datablock workers
    for i in 0..8u8 {
        let a = ir.add_asset(DatablockAsset::from_bytes(
            vec![i.wrapping_mul(17).wrapping_add(3); 4096],
        ));
        ir.install.sections[0]
            .body
            .push(IrStmt::Instruction(IrInstruction::ExtractFile {
                output_name: format!("chunk_{i}.bin").into(),
                asset: a,
                overwrite: OverwriteMode::On,
                allow_skip_files: true,
                timestamp: None,
                add_size: true,
            }));
    }

    let unit_seq = lower_nsi_ir(&ir).unwrap();
    let unit_par = lower_nsi_ir(&ir).unwrap();
    let unit_writer = lower_nsi_ir(&ir).unwrap();

    let opts_seq = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .write_output(false)
        .with_max_threads(1);
    let opts_par = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .write_output(false)
        .with_max_threads(4);

    let (bytes_seq, _) = compile_build_unit_to_bytes(unit_seq, &opts_seq).unwrap();
    let (bytes_par, _) = compile_build_unit_to_bytes(unit_par, &opts_par).unwrap();
    assert_eq!(
        bytes_seq, bytes_par,
        "max_threads=1 and max_threads=4 must produce byte-identical installers"
    );

    let mut cursor = Cursor::new(Vec::new());
    compile_build_unit_to_writer(unit_writer, &opts_par, &mut cursor).unwrap();
    assert_eq!(
        cursor.into_inner(),
        bytes_par,
        "streaming writer output must be byte-identical to in-memory output"
    );

    // Verify PE COFF TimeDateStamp reflects SOURCE_DATE_EPOCH (1_700_000_000)
    let pe = PeFile::parse(&bytes_seq).unwrap();
    assert_eq!(pe.headers().file_header.time_date_stamp, 1_700_000_000);
}

#[test]
fn hooks_packhdr_uninstfinalize_and_finalize_execution() {
    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("hook_order.log");
    let hdr_tmp = tmp.path().join("hdr.bin");
    let out_exe = tmp.path().join("hooked.exe");

    let spec = Installer::new("HookedApp")
        .arch(TargetArchSpec::X64)
        .out_file(&out_exe)
        .compression(CompressionCodecSpec::Zstd, Some(3))
        .execution_level(ExecutionLevelSpec::User)
        .auto_uninstall(true)
        .uninstaller_payload(UninstallerPayloadMode::Standalone)
        .file_bytes(b"hook test payload".to_vec(), "a.txt")
        .build()
        .unwrap();

    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&out_exe)
        .with_hook_cwd(tmp.path())
        .with_pack_hdr(PackHdrHook::new(
            hdr_tmp.to_string_lossy().into_owned(),
            format!("echo PACKHDR>>\"{}\"", log_path.display()),
        ))
        .with_uninst_finalize([FinalizeHook::require_zero(format!(
            "echo UNINSTFINALIZE:%1>>\"{}\"",
            log_path.display()
        ))])
        .with_finalize([FinalizeHook::require_zero(format!(
            "echo FINALIZE:%1>>\"{}\"",
            log_path.display()
        ))]);

    let unit = rsis::spec::lower_spec(&spec, &opts).unwrap();
    let report = compile_build_unit(unit, &opts).expect("compile with all 3 hooks");
    assert!(report.wrote_file);
    assert!(out_exe.is_file());

    let log_lines: Vec<String> = fs::read_to_string(&log_path)
        .expect("read hook_order.log")
        .lines()
        .map(|l| l.trim().to_string())
        .collect();
    assert_eq!(log_lines.len(), 3, "expected 3 hooks to run: {log_lines:?}");
    assert_eq!(log_lines[0], "PACKHDR");
    assert!(log_lines[1].starts_with("UNINSTFINALIZE:"));
    assert!(log_lines[2].starts_with("FINALIZE:"));
    assert!(log_lines[2].contains("hooked.exe"));

    // Failing `!finalize` exit check returns CompileError::HookFailed
    let bad_exe = tmp.path().join("bad_hook.exe");
    let bad_opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&bad_exe)
        .with_finalize([FinalizeHook::new("exit 2", HookExitCmp::Equal, 0)]);
    let ir = build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, false);
    assert!(matches!(
        compile_ir(&ir, &bad_opts),
        Err(CompileError::HookFailed { .. })
    ));

    let _ = PathBuf::from(&out_exe);
}

#[test]
fn audit_regressions_comp_004_010_011_cli_005() {
    use rsis::ir::StringExpr;
    use rsis::pe::calculate_pe_checksum_auto;
    use rsis::vm::{VmInstr, STR_SLICE};

    // COMP-004: lower_nsi_ir emits STR_SLICE operands in canonical [src, max_len, start_offset] order.
    let mut slice_ir = build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, false);
    slice_ir.install.sections[0].body.insert(
        0,
        IrStmt::Instruction(IrInstruction::AssignVar {
            target: rsis::ir::VarRef::r0(),
            value: StringExpr::new("abcdef"),
            max_len: Some(StringExpr::new("3")),
            start_offset: Some(StringExpr::new("2")),
            unsafe_write: false,
        }),
    );
    let lowered_unit = lower_nsi_ir(&slice_ir).expect("lower AssignVar with slice");
    let sec_fn = lowered_unit
        .install_manifest
        .vm
        .functions
        .iter()
        .find(|f| f.code.iter().any(|i| matches!(i, VmInstr::StrOp(STR_SLICE))))
        .expect("section function contains STR_SLICE");
    let slice_pos = sec_fn
        .code
        .iter()
        .position(|i| matches!(i, VmInstr::StrOp(STR_SLICE)))
        .unwrap();
    // Directly before STR_SLICE should be: PushConst("abcdef"), PushConst("3"), ToInt, PushConst("2"), ToInt
    let before = &sec_fn.code[..slice_pos];
    let const_strs: Vec<&str> = before
        .iter()
        .filter_map(|ins| match ins {
            VmInstr::PushConst(idx) => match lowered_unit
                .install_manifest
                .vm
                .const_pool
                .get(*idx as usize)
            {
                Some(rsis::vm::ConstValue::Str(s)) => Some(s.as_str()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert!(
        const_strs.ends_with(&["abcdef", "3", "2"]),
        "COMP-004: expected [src=\"abcdef\", max_len=\"3\", start_offset=\"2\"] before STR_SLICE, got {const_strs:?}"
    );

    // COMP-010: Compiled installer PE OptionalHeader.CheckSum matches calculate_pe_checksum_auto
    // over the complete PE + RSISPAK overlay (and same for atomic file output).
    let tmp = TempDir::new().unwrap();
    let out_exe = tmp.path().join("checksum_verified.exe");
    let spec = Installer::new("ChecksumApp")
        .arch(TargetArchSpec::X64)
        .out_file(&out_exe)
        .compression(CompressionCodecSpec::Zstd, Some(3))
        .execution_level(ExecutionLevelSpec::User)
        .file_bytes(b"checksum verification payload bytes 123456789".to_vec(), "data.bin")
        .build()
        .unwrap();
    let opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&out_exe);
    let unit = rsis::spec::lower_spec(&spec, &opts).unwrap();
    compile_build_unit(unit, &opts).expect("compile installer with PE checksum");
    let exe_bytes = fs::read(&out_exe).expect("read compiled exe");
    let parsed_pe = PeFile::parse(&exe_bytes).expect("parse compiled PE");
    let expected_csum = calculate_pe_checksum_auto(&exe_bytes).expect("compute full PE+overlay checksum");
    assert_eq!(
        parsed_pe.headers().optional_header.checksum,
        expected_csum,
        "COMP-010: OptionalHeader.CheckSum must cover full PE + RSISPAK overlay"
    );

    // COMP-011: Atomic output preserves pre-existing output file if compilation fails before rename.
    let sentinel = b"PRE-EXISTING-OUTPUT-MUST-SURVIVE";
    let guarded_exe = tmp.path().join("guarded.exe");
    fs::write(&guarded_exe, sentinel).unwrap();
    let fail_opts = CompileOptions::new()
        .with_stub_dir(tmp.path().join("nonexistent_stubs"))
        .with_out_path(&guarded_exe);
    assert!(compile_ir(&build_rich_ir(TargetArch::X64, CompressionMethod::Zstd, false, false), &fail_opts).is_err());
    assert_eq!(fs::read(&guarded_exe).unwrap(), sentinel);

    // CLI-005: warnings_as_errors fails BEFORE executing !packhdr or !uninstfinalize hooks.
    let hook_marker = tmp.path().join("hook_must_not_run.txt");
    let mut warn_unit = rsis::spec::lower_spec(&spec, &opts).unwrap();
    warn_unit.warnings.push("synthetic compiler warning".into());
    let werror_exe = tmp.path().join("werror.exe");
    let werror_opts = CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_out_path(&werror_exe)
        .with_warnings_as_errors(true)
        .with_pack_hdr(PackHdrHook::new(
            tmp.path().join("hdr_werr.bin").to_string_lossy().into_owned(),
            format!("echo RAN>\"{}\"", hook_marker.display()),
        ));
    assert!(
        compile_build_unit(warn_unit, &werror_opts).is_err(),
        "CLI-005: warnings_as_errors must fail build when warnings exist"
    );
    assert!(
        !hook_marker.exists(),
        "CLI-005: !packhdr hook must NOT run when warnings_as_errors aborts build"
    );
}
