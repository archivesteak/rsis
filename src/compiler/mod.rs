//! Unified RSIS installer backend compiler & `RSISPAK` v1 PE packer (`rsis::compiler`).
//!
//! Compiles either a declarative [`crate::spec::InstallerSpec`] or a legacy `.nsi`
//! [`nsi_rs::ir::InstallerIr`] through a single [`BuildUnit`] pipeline into a hardened Windows
//! PE executable carrying a single-pass authenticated `RSISPAK` v1 container (`RsisManifest` +
//! `VmModule` + deduplicated 64-bit `Zstd` / `Lzma` / `None` datablock + trailing `AssetLocation`
//! table + `body_sha256` / `header_sha256`).

pub mod error;
pub mod lower_nsi_ir;
pub mod options;

mod datablock;
pub(crate) mod hooks;
mod pe_patch;

use std::fs::File;
use std::io::{BufWriter, Cursor, Seek, Write};
use std::path::PathBuf;

use rsis_core::compress::CompressionMethod;
use nsi_rs::ir::{CompressMode, DatablockAsset, InstallerIr};
use pe_rs::{IconEditor, IDI_ICON2};
use crate::spec::{InstallerSpec, UninstallerPayloadMode};
use rsis_core::vm::{ConstValue, UninstallerPayload};

use crate::compiler::datablock::DatablockPacker;
use crate::compiler::hooks::{
    make_unique_temp_path, run_finalize_hooks, run_pack_hdr_hook, TempFileGuard,
};
use crate::compiler::options::resolve_stub_bytes;
use crate::compiler::pe_patch::{patch_stub_pe, PePatchResult};

pub use crate::compiler::error::CompileError;
pub use crate::compiler::lower_nsi_ir::lower_nsi_ir;
pub use crate::compiler::options::{
    CompileOptions, CompileReport, FinalizeHook, HookExitCmp, PackHdrHook, ProgramReport,
};
#[cfg(feature = "nsi")]
pub use crate::compiler::options::NsiCompileResultHooksExt;
pub use crate::spec::{lower_spec, BuildUnit, PlannedLanguageInfo, UsedDialogs};

/// Default file writer buffer capacity (`256 KiB`) when `config.file_buf_size_mb` is unset.
const DEFAULT_FILE_BUF_BYTES: usize = 256 * 1024;
/// Upper cap on `config.file_buf_size_mb` (`64 MiB`) for `BufWriter<File>`.
const MAX_FILE_BUF_SIZE_MB: u32 = 64;

/// Finalized build artifacts ready to stream to any `Write + Seek` destination.
struct PreparedBuild {
    unit: BuildUnit,
    out_path: PathBuf,
    stub_source: String,
    pe_bytes_padded: Vec<u8>,
    install_manifest_bytes: Vec<u8>,
    install_report: ProgramReport,
    uninstall_report: Option<ProgramReport>,
}

// ============================================================================
// Public Compilation Entrypoints
// ============================================================================

/// Compile a lowered [`BuildUnit`] into a standalone Windows PE + `RSISPAK` v1 installer
/// executable and (when `opts.write_output` is `true`) write it directly to disk.
///
/// Build hooks execute in strict order:
/// 1. [`CompileOptions::pack_hdr`] (`!packhdr`) after stub PE patching and before uninstaller embedding.
/// 2. [`CompileOptions::uninst_finalize`] (`!uninstfinalize`) on the standalone uninstaller `.exe`.
/// 3. [`CompileOptions::finalize`] (`!finalize`) on the final installer `.exe` AFTER closing the
///    output file handle (`drop(writer)`).
pub fn compile_build_unit(
    unit: BuildUnit,
    opts: &CompileOptions,
) -> Result<CompileReport, CompileError> {
    if !opts.write_output {
        let (_, report) = compile_build_unit_to_bytes(unit, opts)?;
        return Ok(report);
    }

    let prepared = prepare_build(unit, opts)?;
    let out_path = prepared.out_path.clone();
    let buf_cap = file_buf_capacity(prepared.unit.config.file_buf_size_mb);

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| {
                CompileError::io(
                    format!("creating output directory '{}'", parent.display()),
                    err,
                )
            })?;
        }
    }

    let file = File::create(&out_path).map_err(|err| {
        CompileError::io(
            format!("creating installer executable '{}'", out_path.display()),
            err,
        )
    })?;
    let mut writer = BufWriter::with_capacity(buf_cap, file);

    let write_res = write_prepared_build(prepared, opts.max_threads, &mut writer).and_then(|report| {
        writer.flush().map_err(|err| {
            CompileError::io(
                format!("flushing installer executable '{}'", out_path.display()),
                err,
            )
        })?;
        Ok(report)
    });

    // Explicitly close the OS file handle before invoking `!finalize` hooks (required on Windows
    // so external signing/post-processing tools can open and modify the output `.exe`).
    drop(writer);

    let mut report = match write_res {
        Ok(r) => r,
        Err(err) => {
            let _ = std::fs::remove_file(&out_path);
            return Err(err);
        }
    };
    report.wrote_file = true;

    if !opts.finalize.is_empty() {
        run_finalize_hooks(
            "Finalize",
            &opts.finalize,
            &out_path,
            opts.hook_cwd.as_deref(),
        )?;
        if let Ok(meta) = std::fs::metadata(&out_path) {
            report.total_size = meta.len();
        }
    }

    Ok(report)
}

/// Compile a lowered [`BuildUnit`] and stream the PE + `RSISPAK` v1 installer directly to `out`.
pub fn compile_build_unit_to_writer<W: Write + Seek>(
    unit: BuildUnit,
    opts: &CompileOptions,
    out: &mut W,
) -> Result<CompileReport, CompileError> {
    let prepared = prepare_build(unit, opts)?;
    write_prepared_build(prepared, opts.max_threads, out)
}

/// Compile a lowered [`BuildUnit`] into in-memory PE + `RSISPAK` v1 executable bytes without
/// touching the output path on disk.
pub fn compile_build_unit_to_bytes(
    unit: BuildUnit,
    opts: &CompileOptions,
) -> Result<(Vec<u8>, CompileReport), CompileError> {
    let mut cursor = Cursor::new(Vec::new());
    let report = compile_build_unit_to_writer(unit, opts, &mut cursor)?;
    Ok((cursor.into_inner(), report))
}

/// Validate, lower, and compile a declarative [`InstallerSpec`] into a Windows installer executable.
pub fn compile_spec(
    spec: &InstallerSpec,
    opts: &CompileOptions,
) -> Result<CompileReport, CompileError> {
    let unit = lower_spec(spec, opts)?;
    compile_build_unit(unit, opts)
}

/// Validate, lower, and stream a declarative [`InstallerSpec`] directly into `out`.
pub fn compile_spec_to_writer<W: Write + Seek>(
    spec: &InstallerSpec,
    opts: &CompileOptions,
    out: &mut W,
) -> Result<CompileReport, CompileError> {
    let unit = lower_spec(spec, opts)?;
    compile_build_unit_to_writer(unit, opts, out)
}

/// Validate, lower, and compile a declarative [`InstallerSpec`] into in-memory executable bytes.
pub fn compile_spec_to_bytes(
    spec: &InstallerSpec,
    opts: &CompileOptions,
) -> Result<(Vec<u8>, CompileReport), CompileError> {
    let unit = lower_spec(spec, opts)?;
    compile_build_unit_to_bytes(unit, opts)
}

/// Validate, lower, and compile a legacy `.nsi` [`InstallerIr`] into a Windows installer executable.
pub fn compile_ir(ir: &InstallerIr, opts: &CompileOptions) -> Result<CompileReport, CompileError> {
    let unit = lower_nsi_ir(ir)?;
    compile_build_unit(unit, opts)
}

/// Validate, lower, and stream a legacy `.nsi` [`InstallerIr`] directly into `out`.
pub fn compile_ir_to_writer<W: Write + Seek>(
    ir: &InstallerIr,
    opts: &CompileOptions,
    out: &mut W,
) -> Result<CompileReport, CompileError> {
    let unit = lower_nsi_ir(ir)?;
    compile_build_unit_to_writer(unit, opts, out)
}

/// Validate, lower, and compile a legacy `.nsi` [`InstallerIr`] into in-memory executable bytes.
pub fn compile_ir_to_bytes(
    ir: &InstallerIr,
    opts: &CompileOptions,
) -> Result<(Vec<u8>, CompileReport), CompileError> {
    let unit = lower_nsi_ir(ir)?;
    compile_build_unit_to_bytes(unit, opts)
}

// ============================================================================
// Build Pipeline Implementation
// ============================================================================

fn prepare_build(
    mut unit: BuildUnit,
    opts: &CompileOptions,
) -> Result<PreparedBuild, CompileError> {
    // 1. Resolve PE stub executable bytes.
    let resolved_stub = resolve_stub_bytes(&unit.config, opts)?;
    let has_uninstaller = unit.has_uninstaller();

    // 2. Patch stub PE resources, dialogs, icons, manifest, version info, and PE hardening.
    let mut pe_result = patch_stub_pe(
        &resolved_stub.bytes,
        &unit.config,
        &unit.resources,
        unit.mui2_preset,
        opts,
        unit.used_dialogs,
        &unit.planned_languages,
        has_uninstaller,
    )?;
    unit.warnings.extend(pe_result.warnings.iter().cloned());

    // 3. Run optional `!packhdr` hook BEFORE embedding the uninstaller.
    if let Some(ref pack_hook) = opts.pack_hdr {
        pe_result.pe_bytes_padded = run_pack_hdr_hook(
            pe_result.pe_bytes_padded,
            pack_hook,
            opts.hook_cwd.as_deref(),
            &mut unit.warnings,
        )?;
    }

    // 4. Patch any `DefaultBrandingImage` constant-pool slots with the discovered control ID.
    if let Some(brand_id) = pe_result.branding_image_id {
        for &slot in &unit.branding_image_const_slots {
            if let Some(c) = unit.install_manifest.vm.const_pool.get_mut(slot as usize) {
                *c = ConstValue::Int(i64::from(brand_id));
            }
        }
        if let Some(ref mut uninst_man) = unit.uninstall_manifest {
            for &slot in &unit.uninstall_branding_image_const_slots {
                if let Some(c) = uninst_man.vm.const_pool.get_mut(slot as usize) {
                    *c = ConstValue::Int(i64::from(brand_id));
                }
            }
        }
    }

    // 5. Generate and embed uninstaller (Compact or Standalone / `!uninstfinalize`).
    let uninstall_report = if has_uninstaller {
        Some(embed_uninstaller(&mut unit, opts, &pe_result)?)
    } else {
        None
    };

    // 6. Encode finalized installer `RsisManifest` (now containing `uninstaller` asset IDs).
    let install_manifest_bytes = unit.install_manifest.encode();
    let install_report =
        ProgramReport::from_manifest(&unit.install_manifest, install_manifest_bytes.len());

    let out_path = opts
        .out_path_override
        .clone()
        .unwrap_or_else(|| unit.config.out_file.clone());

    Ok(PreparedBuild {
        unit,
        out_path,
        stub_source: resolved_stub.source,
        pe_bytes_padded: pe_result.pe_bytes_padded,
        install_manifest_bytes,
        install_report,
        uninstall_report,
    })
}

fn embed_uninstaller(
    unit: &mut BuildUnit,
    opts: &CompileOptions,
    pe_result: &PePatchResult,
) -> Result<ProgramReport, CompileError> {
    let uninst_manifest = unit
        .uninstall_manifest
        .as_ref()
        .expect("caller checked has_uninstaller");

    // 1. Encode uninstaller `RsisManifest` and pack its `RSISPAK` v1 overlay.
    let uninst_manifest_bytes = uninst_manifest.encode();
    let uninst_report = ProgramReport::from_manifest(uninst_manifest, uninst_manifest_bytes.len());
    // Pack the compact uninstaller overlay uncompressed when the outer installer is solid so the
    // solid stream compresses the uninstaller payload once instead of double-compressing it.
    let mut uninst_cfg = unit.config.clone();
    if unit.config.solid && unit.uninstaller_mode == UninstallerPayloadMode::Compact {
        uninst_cfg.compression = CompressionMethod::None;
        uninst_cfg.solid = false;
    }
    let (uninst_overlay_bytes, _overlay_rep) = DatablockPacker::pack_overlay_to_vec(
        &uninst_cfg,
        &uninst_manifest_bytes,
        &unit.uninstall_assets,
        true,
        opts.max_threads,
    )?;

    // 2. Build optional icon offset patch stream when both installer & uninstaller icons exist.
    let unicon_patch: Option<Vec<u8>> = match (&pe_result.inst_icon, &pe_result.uninst_icon) {
        (Some(inst_icon), Some(uninst_icon)) if inst_icon != uninst_icon => {
            let raw_stream = IconEditor::generate_uninstall_icon_data(inst_icon, uninst_icon);
            Some(IconEditor::generate_unicons_offsets(
                &pe_result.pe_bytes_padded,
                &raw_stream,
                IDI_ICON2,
            )?)
        }
        _ => None,
    };

    let use_standalone = unit.uninstaller_mode == UninstallerPayloadMode::Standalone
        || !opts.uninst_finalize.is_empty();

    if use_standalone {
        // Standalone uninstaller: assemble complete PE + optional icon patch + RSISPAK overlay,
        // run optional `!uninstfinalize` hooks, and embed as a single installer asset.
        let mut standalone = pe_result.pe_bytes_padded.clone();
        if let Some(ref patch) = unicon_patch {
            IconEditor::apply_uninstaller_icon_patch(&mut standalone, patch)?;
        }
        standalone.extend_from_slice(&uninst_overlay_bytes);

        let final_exe = if !opts.uninst_finalize.is_empty() {
            let temp_path = make_unique_temp_path("rsis_uninst", "exe");
            std::fs::write(&temp_path, &standalone).map_err(|err| {
                CompileError::io(
                    format!(
                        "writing temporary standalone uninstaller '{}' for !uninstfinalize",
                        temp_path.display()
                    ),
                    err,
                )
            })?;
            let guard = TempFileGuard::new(temp_path);
            run_finalize_hooks(
                "UninstFinalize",
                &opts.uninst_finalize,
                guard.path(),
                opts.hook_cwd.as_deref(),
            )?;
            let signed = std::fs::read(guard.path()).map_err(|err| {
                CompileError::io(
                    format!(
                        "reading finalized standalone uninstaller '{}'",
                        guard.path().display()
                    ),
                    err,
                )
            })?;
            drop(guard);
            if signed.is_empty() {
                return Err(CompileError::HookFailed {
                    kind: "UninstFinalize",
                    command: opts
                        .uninst_finalize
                        .last()
                        .map(|h| h.command.clone())
                        .unwrap_or_default(),
                    exit_code: Some(0),
                    detail: "finalized uninstaller file is empty".to_string(),
                });
            }
            signed
        } else {
            standalone
        };

        let exe_asset = unit.install_assets.len() as u32;
        unit.install_assets
            .push(DatablockAsset::from_bytes(final_exe).with_datablock_optimize(false));
        unit.install_manifest.uninstaller = Some(UninstallerPayload::Standalone { exe_asset });
    } else {
        // Compact uninstaller: reuse the installer's stub PE + optional icon patch asset +
        // pre-compressed uninstaller `RSISPAK` v1 overlay asset.
        let icon_patch_asset = unicon_patch.map(|patch_bytes| {
            let id = unit.install_assets.len() as u32;
            unit.install_assets
                .push(DatablockAsset::from_bytes(patch_bytes).with_datablock_optimize(false));
            id
        });

        let overlay_asset = unit.install_assets.len() as u32;
        let mut ov_asset =
            DatablockAsset::from_bytes(uninst_overlay_bytes).with_datablock_optimize(false);
        // Avoid double-compressing an already-compressed non-solid uninstaller overlay.
        if !unit.config.solid && unit.config.compression != CompressionMethod::None {
            ov_asset = ov_asset.with_compress_mode(CompressMode::Off);
        }
        unit.install_assets.push(ov_asset);

        unit.install_manifest.uninstaller = Some(UninstallerPayload::Compact {
            icon_patch_asset,
            overlay_asset,
        });
    }

    Ok(uninst_report)
}

fn write_prepared_build<W: Write + Seek>(
    prepared: PreparedBuild,
    max_threads: Option<usize>,
    out: &mut W,
) -> Result<CompileReport, CompileError> {
    let overlay_offset = prepared.pe_bytes_padded.len() as u64;

    // 1. Write 512-byte-aligned hardened stub PE prefix.
    out.write_all(&prepared.pe_bytes_padded)
        .map_err(|err| CompileError::io("writing stub PE prefix", err))?;

    // 2. Stream single-pass authenticated `RSISPAK` v1 overlay (header + body + asset table).
    let overlay = DatablockPacker::write_overlay(
        &prepared.unit.config,
        &prepared.install_manifest_bytes,
        &prepared.unit.install_assets,
        false,
        max_threads,
        out,
    )?;

    out.flush()
        .map_err(|err| CompileError::io("flushing installer output stream", err))?;

    let total_size = overlay_offset
        .checked_add(overlay.overlay_size)
        .ok_or_else(|| CompileError::Overflow("installer total executable size overflow".into()))?;

    Ok(CompileReport {
        out_path: prepared.out_path,
        wrote_file: false,
        stub_source: prepared.stub_source,
        total_size,
        overlay_offset,
        overlay_size: overlay.overlay_size,
        payload_size: overlay.payload_size,
        uncompressed_total_size: overlay.uncompressed_total_size,
        body_sha256: overlay.body_sha256,
        header_sha256: overlay.header_sha256,
        datablock_unique_assets: overlay.unique_assets,
        datablock_deduplicated_assets: overlay.deduplicated_assets,
        install: prepared.install_report,
        uninstall: prepared.uninstall_report,
        lang_warnings: prepared.unit.lang_warnings,
        warnings: prepared.unit.warnings,
    })
}

#[inline]
fn file_buf_capacity(file_buf_size_mb: Option<u32>) -> usize {
    match file_buf_size_mb {
        Some(mb) => (mb.clamp(1, MAX_FILE_BUF_SIZE_MB) as usize) * 1024 * 1024,
        None => DEFAULT_FILE_BUF_BYTES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsis_core::compress::{decompress_raw, NonSolidReader, SolidStreamReader};
    use nsi_rs::ir::{
        BuiltinPluginCall, FunctionIr, GetOsInfoOp, InstallerConfig, InstallerIr, IrInstruction,
        IrStmt, JumpTarget, PushPopOp, SectionIr, StringExpr, VarRef,
    };
    use rsis_core::pak::{
        decode_asset_table, find_overlay, verify_overlay_body, RustSha256, RSISPAK_HEADER_SIZE,
    };
    use rsis_core::vm::{HostOp, NsDialogOp, RsisManifest, SystemIntrinsicOp, VmInstr};

    #[test]
    fn datablock_packer_roundtrips_non_solid_and_solid_with_dedup_and_sha256() {
        let manifest = RsisManifest::default();
        let manifest_bytes = manifest.encode();
        let assets = vec![
            DatablockAsset::from_bytes(b"duplicate payload bytes 1234567890".to_vec()),
            DatablockAsset::from_bytes(b"reserved early payload".to_vec()).with_reserve(true),
            DatablockAsset::from_bytes(b"duplicate payload bytes 1234567890".to_vec()),
        ];

        for (codec, solid) in [
            (CompressionMethod::Zstd, false),
            (CompressionMethod::Zstd, true),
            (CompressionMethod::Lzma, false),
            (CompressionMethod::None, false),
        ] {
            let cfg = InstallerConfig {
                compression: codec,
                solid,
                compress_level: if codec == CompressionMethod::Lzma { 5 } else { 3 },
                ..InstallerConfig::default()
            };

            // Prepend 512 bytes of stub padding to verify overlay scanning and body verification.
            let mut buf = vec![0xAAu8; 512];
            let mut cursor = Cursor::new(&mut buf);
            cursor.set_position(512);
            let rep = DatablockPacker::write_overlay(
                &cfg,
                &manifest_bytes,
                &assets,
                false,
                Some(2),
                &mut cursor,
            )
            .expect("write_overlay");

            assert_eq!(rep.unique_assets, 2);
            assert_eq!(rep.deduplicated_assets, 1);

            let total_len = buf.len() as u64;
            let mut reader = Cursor::new(&buf);
            let loc = find_overlay(&mut reader, total_len, Some(512), RustSha256::new)
                .expect("find_overlay");
            assert_eq!(loc.offset, 512);
            assert_eq!(loc.header.codec, codec);
            assert_eq!(loc.header.is_solid(), solid);
            assert_eq!(loc.header.asset_count, 3);
            assert_eq!(loc.header.body_sha256, rep.body_sha256);
            assert_eq!(loc.header.header_sha256, rep.header_sha256);

            verify_overlay_body(&mut reader, &loc, RustSha256::new(), |_, _| {})
                .expect("verify_overlay_body");

            let tbl_start = loc.asset_table_file_offset() as usize;
            let table = decode_asset_table(&buf[tbl_start..], loc.header.asset_count)
                .expect("decode_asset_table");
            assert_eq!(table.len(), 3);
            // Asset 0 and Asset 2 deduplicated to identical offset & length; Asset 1 was reserved first.
            assert_eq!(table[0], table[2]);
            assert!(table[1].offset < table[0].offset);

            if solid {
                let body = &buf[loc.body_offset() as usize..tbl_start];
                let mut sr = SolidStreamReader::new(Cursor::new(body), codec).expect("solid reader");
                let dec_man = sr.read_entry_required().expect("entry 0 manifest");
                assert_eq!(dec_man, manifest_bytes);
                let e1 = sr.read_entry_required().expect("entry 1 reserved");
                assert_eq!(e1, b"reserved early payload");
                let e2 = sr.read_entry_required().expect("entry 2 dup");
                assert_eq!(e2, b"duplicate payload bytes 1234567890");
            } else {
                let man_start = (loc.offset as usize) + RSISPAK_HEADER_SIZE;
                let man_end = man_start + (loc.header.manifest_stored_len as usize);
                let dec_man = if loc.header.is_manifest_compressed() {
                    decompress_raw(&buf[man_start..man_end], codec).expect("decompress manifest")
                } else {
                    buf[man_start..man_end].to_vec()
                };
                assert_eq!(dec_man, manifest_bytes);

                let db_start = loc.datablock_offset() as usize;
                let mut nsr = NonSolidReader::new(Cursor::new(&buf[db_start..tbl_start]), codec);
                assert_eq!(
                    nsr.read_chunk_at(table[0].offset).expect("asset 0"),
                    b"duplicate payload bytes 1234567890"
                );
                assert_eq!(
                    nsr.read_chunk_at(table[1].offset).expect("asset 1"),
                    b"reserved early payload"
                );
                assert_eq!(
                    nsr.read_chunk_at(table[2].offset).expect("asset 2"),
                    b"duplicate payload bytes 1234567890"
                );
            }
        }
    }

    #[test]
    fn lower_nsi_ir_preserves_labels_nsis_stack_plugins_and_native_arch_probe() {
        let mut ir = InstallerIr::new("LegacyApp", "legacy.exe");
        let mut helper = FunctionIr::new("MyHelper");
        helper.body.push(IrStmt::Instruction(IrInstruction::PushPop(
            PushPopOp::Pop(VarRef::v0()),
        )));
        helper.body.push(IrStmt::Instruction(
            IrInstruction::BuiltinPluginCall {
                plugin: BuiltinPluginCall::System(SystemIntrinsicOp::Int64Op),
                args: vec![StringExpr::from("10"), StringExpr::from("+"), StringExpr::from("20")],
                no_unload: false,
            },
        ));
        ir.install.functions.insert("MyHelper".to_string(), helper);

        let mut sec = SectionIr::new("Core");
        sec.body.push(IrStmt::Instruction(IrInstruction::GetFunctionAddr {
            output: VarRef::v1(),
            function: "MyHelper".into(),
        }));
        sec.body.push(IrStmt::Instruction(IrInstruction::GetLabelAddr {
            output: VarRef::v2(),
            target: JumpTarget::label("done"),
        }));
        sec.body.push(IrStmt::Instruction(IrInstruction::Goto {
            target: JumpTarget::var(VarRef::v2()),
        }));
        sec.body.push(IrStmt::Instruction(IrInstruction::BuiltinPluginCall {
            plugin: BuiltinPluginCall::NsDialogs(NsDialogOp::Create),
            args: vec![StringExpr::from("1018")],
            no_unload: false,
        }));
        sec.body.push(IrStmt::Instruction(IrInstruction::GetOsInfo {
            output: VarRef::v3(),
            op: GetOsInfoOp::ReadMemory {
                address: StringExpr::from("0x7FFE002E"),
                spec: StringExpr::from("i2"),
            },
        }));
        sec.body.push(IrStmt::Label("done".to_string()));
        ir.install.sections.push(sec);

        let unit = lower_nsi_ir(&ir).expect("lower_nsi_ir succeeds");
        assert_eq!(unit.install_manifest.vm.code_targets.len(), 2);
        // Verify helper contains NsisPop and SystemIntrinsic(Int64Op)
        let helper_fn = unit
            .install_manifest
            .vm
            .functions
            .iter()
            .find(|f| f.name == "MyHelper")
            .expect("MyHelper present");
        assert!(helper_fn.code.contains(&VmInstr::NsisPop));
        assert!(helper_fn
            .code
            .contains(&VmInstr::HostCall(HostOp::SystemIntrinsic(SystemIntrinsicOp::Int64Op), 0)));

        // Verify section contains JumpDynamic and ReadNativeMachineArch
        let sec_fn = &unit.install_manifest.vm.functions[1];
        assert!(sec_fn.code.contains(&VmInstr::JumpDynamic));
        assert!(sec_fn.code.contains(&VmInstr::HostCall(
            HostOp::SystemIntrinsic(SystemIntrinsicOp::ReadNativeMachineArch),
            0
        )));

        // Verify arbitrary ReadMemory address is rejected
        let mut bad_ir = InstallerIr::new("Bad", "bad.exe");
        let mut bad_sec = SectionIr::new("BadSec");
        bad_sec.body.push(IrStmt::Instruction(IrInstruction::GetOsInfo {
            output: VarRef::v0(),
            op: GetOsInfoOp::ReadMemory {
                address: StringExpr::from("0x12345678"),
                spec: StringExpr::from("i4"),
            },
        }));
        bad_ir.install.sections.push(bad_sec);
        assert!(lower_nsi_ir(&bad_ir).is_err());
    }

    #[test]
    fn lower_spec_and_nsi_hooks_adapters_work() {
        let spec = crate::spec::Installer::new("AdapterDemo")
            .version("1.0.0")
            .file_bytes(b"payload".to_vec(), "$INSTDIR\\app.bin")
            .build()
            .expect("build spec");
        let mut opts = CompileOptions::new();
        let unit = crate::spec::lower_spec(&spec, &opts).expect("lower_spec");
        assert_eq!(unit.install_assets.len(), 1);

        let compile_err = crate::spec::Installer::new("DirectCompileDemo")
            .version("1.0.0")
            .file_bytes(b"payload".to_vec(), "$INSTDIR\\app.bin")
            .compile(&opts)
            .expect_err("compile without stub should report StubNotFound");
        assert!(matches!(compile_err, CompileError::StubNotFound { .. }));

        #[cfg(feature = "nsi")]
        {
            let script = r#"
Name "HookDemo"
OutFile "HookDemo.exe"
!packhdr "hdr.tmp" "upx.exe hdr.tmp"
!finalize 'sign.exe "%1"' = 0
!uninstfinalize 'sign.exe "%1"' <> 1
Section "Main"
SectionEnd
"#;
            let res = nsi_rs::parse_str(script).expect("parse_str");
            res.apply_hooks_to(&mut opts);
            assert_eq!(
                opts.pack_hdr.as_ref().map(|h| h.temp_file.as_str()),
                Some("hdr.tmp")
            );
            assert_eq!(opts.finalize.len(), 1);
            assert_eq!(opts.finalize[0].cmp_op, HookExitCmp::Equal);
            assert_eq!(opts.uninst_finalize.len(), 1);
            assert_eq!(opts.uninst_finalize[0].cmp_op, HookExitCmp::NotEqual);
        }
    }
}
