//! NSI-agnostic and NLF-agnostic NSIS v3.12 backend compiler and PE packer (`rsis::compiler`).
//!
//! Takes a validated [`crate::ir::InstallerIr`] and compiles it into a complete, executable
//! Windows NSIS v3.12 installer binary (`.exe`), supporting:
//! - Both Unicode (`UTF-16LE`) and ANSI codepage string pools (`NB_STRINGS`)
//! - 32-bit (`x86`) and 64-bit (`x64`) NSIS binary header layouts
//! - Multi-language `NB_LANGTABLES` generation via `rsis::lang`
//! - All 72 NSIS VM opcodes (`EW_*`), symbolic/global/relative jumps, calls, callbacks, and pages
//! - `zlib`, `bzip2`, `lzma`, and uncompressed streams in both solid and non-solid framing
//! - `ReserveFile` priority ordering and SHA-256 datablock deduplication (`SetDatablockOptimize`)
//! - Full embedded uninstaller generation (`uninstall_generate` + icon offset patching + CRC32)
//! - Complete PE patching via `rsis::pe` (compatible with both `.ndata` NSIS C stubs and
//!   non-`.ndata` Rust `stub` executables)

pub mod error;
pub mod options;

mod codegen;
mod datablock;
mod pe_patch;
mod strings;

use crate::format::crc32::{nsis_crc32, CRC_SKIP_PREFIX_BYTES};
use crate::format::header::{FirstHeader, FIRST_HEADER_SIZE};
use crate::format::overlay::CRC32_TRAILER_SIZE;
use crate::ir::{CompressMode, CrcCheckMode, InstallerIr};
use crate::pe::{IconEditor, IDI_ICON2};

use crate::compiler::codegen::{
    collect_referenced_assets, compile_program, prepare_language_catalog, CompiledProgram,
    UsedDialogs,
};
use crate::compiler::datablock::DatablockPacker;
use crate::compiler::options::resolve_stub_bytes;
use crate::compiler::pe_patch::{patch_stub_pe, PePatchResult};

pub use crate::compiler::error::CompileError;
pub use crate::compiler::options::{CompileOptions, CompileReport, ProgramReport};

/// Compile `ir` into a standalone Windows NSIS executable and (when `opts.write_output` is
/// `true`) write it to disk, returning the [`CompileReport`].
pub fn compile_ir(ir: &InstallerIr, opts: &CompileOptions) -> Result<CompileReport, CompileError> {
    let (exe_bytes, mut report) = compile_ir_to_bytes(ir, opts)?;
    if opts.write_output {
        if let Some(parent) = report.out_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    CompileError::io(
                        format!("creating output directory '{}'", parent.display()),
                        err,
                    )
                })?;
            }
        }
        std::fs::write(&report.out_path, &exe_bytes).map_err(|err| {
            CompileError::io(
                format!("writing installer executable '{}'", report.out_path.display()),
                err,
            )
        })?;
        report.wrote_file = true;
    }
    Ok(report)
}

/// Compile `ir` into in-memory Windows NSIS executable bytes without touching the output path
/// on disk, returning `(exe_bytes, CompileReport)`.
pub fn compile_ir_to_bytes(
    ir: &InstallerIr,
    opts: &CompileOptions,
) -> Result<(Vec<u8>, CompileReport), CompileError> {
    // 1. Validate IR before doing any work
    ir.validate()?;

    let config = &ir.config;
    let unicode = config.unicode;
    let is_64bit = config.target_arch.is_64bit();
    let mut warnings: Vec<String> = Vec::new();

    if config.solid && config.compress_mode == CompressMode::Off {
        warnings.push(
            "'SetCompress off' encountered, and in whole compression mode. Effectively ignored."
                .to_string(),
        );
    }

    // 2. Resolve PE stub executable bytes
    let resolved_stub = resolve_stub_bytes(config, opts)?;

    // 3. Pack installer datablock assets (`reserve: true` first, optional SHA-256 dedup)
    let mut install_packer = DatablockPacker::pack_assets(config, &ir.datablock)?;

    // 4. Prepare effective LanguageCatalog (applying all InstallerConfig & LicenseData overrides)
    let catalog = prepare_language_catalog(ir)?;

    // 5. Lower installer program (`ProgramIr` -> `CompiledProgram`)
    let mut install_prog = compile_program(ir, &ir.install, &catalog, &mut install_packer, false)?;
    let mut combined_dialogs: UsedDialogs = install_prog.used_dialogs;
    let mut lang_warnings = install_prog.resolved_lang_tables.warnings.clone();

    // 6. Lower optional uninstaller program if present and referenced by `WriteUninstaller`
    let mut compiled_uninst: Option<(CompiledProgram, DatablockPacker)> =
        if let Some(ref uninst_ir) = ir.uninstall {
            if install_prog.write_uninstaller_entries.is_empty() {
                if !uninst_ir.sections.is_empty() || !uninst_ir.functions.is_empty() {
                    warnings.push(
                        "Uninstaller script code found but WriteUninstaller never used - no uninstaller will be created."
                            .to_string(),
                    );
                }
                None
            } else {
                let selected = collect_referenced_assets(uninst_ir, ir.datablock.len());
                let mut uninst_packer =
                    DatablockPacker::pack_selected_assets(config, &ir.datablock, &selected)?;
                let uninst_prog =
                    compile_program(ir, uninst_ir, &catalog, &mut uninst_packer, true)?;
                combined_dialogs.merge(uninst_prog.used_dialogs);
                lang_warnings.extend(uninst_prog.resolved_lang_tables.warnings.iter().cloned());
                Some((uninst_prog, uninst_packer))
            }
        } else {
            None
        };

    let will_emit_uninstaller = compiled_uninst.is_some();

    // 7. Patch stub PE resources, dialogs, icons, manifest, version info, and optional `.ndata`
    let pe_result = patch_stub_pe(
        &resolved_stub.bytes,
        ir,
        opts,
        combined_dialogs,
        &install_prog.resolved_lang_tables,
        will_emit_uninstaller,
    )?;
    warnings.extend(pe_result.warnings.iter().cloned());

    // 8. Patch any `DefaultBrandingImage` entries with the resolved control ID
    install_prog.patch_branding_image_id(pe_result.branding_image_id);
    if let Some((ref mut uninst_prog, _)) = compiled_uninst {
        uninst_prog.patch_branding_image_id(pe_result.branding_image_id);
    }

    // 9. Generate embedded uninstaller (exact `CEXEBuild::uninstall_generate` port)
    let uninstall_report = if will_emit_uninstaller {
        let (mut uninst_prog, uninst_packer) = compiled_uninst.take().expect("checked is_some");
        let report = embed_uninstaller(
            ir,
            &pe_result,
            &mut install_prog,
            &mut install_packer,
            &mut uninst_prog,
            &uninst_packer,
        )?;
        Some(report)
    } else {
        None
    };

    // 10. Serialize finalized installer header block (`PrepareHeaders`)
    let install_header_bytes = install_prog.serialize_header_block(unicode, is_64bit)?;
    let install_report = install_prog.report(install_header_bytes.len());

    // 11. Build compressed installer payload (`FirstHeader` + payload + optional CRC32)
    let payload = install_packer.build_payload(&install_header_bytes)?;
    let has_crc = config.crc_check != CrcCheckMode::Off;
    let overlay_offset = pe_result.pe_bytes_padded.len();
    let total_following = FIRST_HEADER_SIZE
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(if has_crc { CRC32_TRAILER_SIZE } else { 0 }))
        .ok_or_else(|| CompileError::Overflow("installer overlay size overflow".into()))?;

    let fh = FirstHeader::new(
        config.first_header_flags(false),
        checked_u31(install_header_bytes.len(), "FirstHeader::length_of_header")?,
        checked_u31(
            total_following,
            "FirstHeader::length_of_all_following_data",
        )?,
    );

    let mut exe_bytes = Vec::with_capacity(overlay_offset + total_following);
    exe_bytes.extend_from_slice(&pe_result.pe_bytes_padded);
    exe_bytes.extend_from_slice(&fh.to_le_bytes());
    exe_bytes.extend_from_slice(&payload);

    let crc32 = if has_crc {
        if exe_bytes.len() < CRC_SKIP_PREFIX_BYTES {
            return Err(CompileError::InvalidConfig(format!(
                "stub PE shorter than {CRC_SKIP_PREFIX_BYTES} bytes; cannot compute NSIS CRC32"
            )));
        }
        let crc = nsis_crc32(0, &exe_bytes[CRC_SKIP_PREFIX_BYTES..]);
        exe_bytes.extend_from_slice(&crc.to_le_bytes());
        Some(crc)
    } else {
        None
    };

    let out_path = opts
        .out_path_override
        .clone()
        .unwrap_or_else(|| config.out_file.clone());

    let report = CompileReport {
        out_path,
        wrote_file: false,
        stub_source: resolved_stub.source,
        total_size: exe_bytes.len(),
        overlay_offset,
        payload_size: payload.len(),
        crc32,
        resized_ndata: pe_result.resized_ndata,
        datablock_unique_chunks: install_packer.unique_chunks(),
        datablock_deduplicated_assets: install_packer.deduplicated_count(),
        install: install_report,
        uninstall: uninstall_report,
        lang_warnings,
        warnings,
    };

    Ok((exe_bytes, report))
}

/// Exact port of `CEXEBuild::uninstall_generate` (`ref/nsis/Source/build.cpp:3068-3359`).
fn embed_uninstaller(
    ir: &InstallerIr,
    pe_result: &PePatchResult,
    install_prog: &mut CompiledProgram,
    install_packer: &mut DatablockPacker,
    uninst_prog: &mut CompiledProgram,
    uninst_packer: &DatablockPacker,
) -> Result<ProgramReport, CompileError> {
    let config = &ir.config;
    let unicode = config.unicode;
    let is_64bit = config.target_arch.is_64bit();
    let has_crc = config.crc_check != CrcCheckMode::Off;

    // 1. Serialize uninstaller header block & compress uninstaller payload
    let uninst_header_bytes = uninst_prog.serialize_header_block(unicode, is_64bit)?;
    let uninst_report = uninst_prog.report(uninst_header_bytes.len());
    let uninst_payload = uninst_packer.build_payload(&uninst_header_bytes)?;

    // 2. Build uninstaller icon offset patch stream
    let unicon_data = match (&pe_result.inst_icon, &pe_result.uninst_icon) {
        (Some(inst_icon), Some(uninst_icon)) => {
            let raw_stream = IconEditor::generate_uninstall_icon_data(inst_icon, uninst_icon);
            IconEditor::generate_unicons_offsets(&pe_result.pe_bytes_padded, &raw_stream, IDI_ICON2)?
        }
        _ => {
            // Synthetic / iconless stub fallback: 4-byte zero terminator so exehead writes
            // unmodified PE header without patching any icon offsets.
            vec![0u8; 4]
        }
    };

    // 3. Construct uninstall overlay `udata`:
    //    `[uninstall FirstHeader][uninstall payload][optional 4-byte uninstall CRC32]`
    let uninst_total_following = FIRST_HEADER_SIZE
        .checked_add(uninst_payload.len())
        .and_then(|n| n.checked_add(if has_crc { CRC32_TRAILER_SIZE } else { 0 }))
        .ok_or_else(|| CompileError::Overflow("uninstaller overlay size overflow".into()))?;

    let uninst_fh = FirstHeader::new(
        config.first_header_flags(true),
        checked_u31(
            uninst_header_bytes.len(),
            "uninstall FirstHeader::length_of_header",
        )?,
        checked_u31(
            uninst_total_following,
            "uninstall FirstHeader::length_of_all_following_data",
        )?,
    );

    let mut udata = Vec::with_capacity(uninst_total_following);
    udata.extend_from_slice(&uninst_fh.to_le_bytes());
    udata.extend_from_slice(&uninst_payload);

    if has_crc {
        let mut uninst_pe = pe_result.pe_bytes_padded.clone();
        IconEditor::apply_uninstaller_icon_patch(&mut uninst_pe, &unicon_data)?;
        if uninst_pe.len() < CRC_SKIP_PREFIX_BYTES {
            return Err(CompileError::InvalidConfig(format!(
                "stub PE shorter than {CRC_SKIP_PREFIX_BYTES} bytes; cannot compute uninstaller CRC32"
            )));
        }
        let crc = nsis_crc32(0, &uninst_pe[CRC_SKIP_PREFIX_BYTES..]);
        let crc = nsis_crc32(crc, &udata);
        udata.extend_from_slice(&crc.to_le_bytes());
    }

    // 4. Append `unicon_data` immediately followed by `udata` into the installer datablock
    //    (without deduplication so `GetCompressedDataFromDataBlock(-1, ...)` finds `udata` right
    //    after `unicon_data`), and patch all `EW_WRITEUNINSTALLER` entries.
    let uninstdata_offset = install_packer.append_uninstaller_chunk(&unicon_data)?;
    let _udata_offset = install_packer.append_uninstaller_chunk(&udata)?;
    install_prog.patch_write_uninstaller(uninstdata_offset, unicon_data.len())?;

    Ok(uninst_report)
}

/// Enforce NSIS's 31-bit signed limit (`i32::MAX` = `0x7FFF_FFFF`) on header/overlay lengths
/// and datablock offsets.
#[inline]
pub(crate) fn checked_u31(val: usize, what: &str) -> Result<u32, CompileError> {
    if val > i32::MAX as usize {
        return Err(CompileError::Overflow(format!(
            "{what} ({val}) exceeds 31-bit signed NSIS limit (0x7FFF_FFFF)"
        )));
    }
    Ok(val as u32)
}

#[inline]
pub(crate) fn checked_u32(val: usize, what: &str) -> Result<u32, CompileError> {
    u32::try_from(val)
        .map_err(|_| CompileError::Overflow(format!("{what} ({val}) exceeds u32::MAX")))
}

#[inline]
pub(crate) fn checked_i32(val: usize, what: &str) -> Result<i32, CompileError> {
    i32::try_from(val)
        .map_err(|_| CompileError::Overflow(format!("{what} ({val}) exceeds i32::MAX")))
}
