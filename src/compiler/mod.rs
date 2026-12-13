//! NSI-agnostic and NLF-agnostic NSIS v3.12 backend compiler and PE packer (`rsis::compiler`).
//!
//! Takes a validated [`crate::ir::InstallerIr`] and compiles it into a complete, executable
//! Windows NSIS v3.12 installer binary (`.exe`), supporting:
//! - Both Unicode (`UTF-16LE`) and ANSI codepage string pools (`NB_STRINGS`)
//! - 32-bit (`x86`) and 64-bit (`x64` / `arm64`) NSIS binary header layouts
//! - Multi-language `NB_LANGTABLES` generation via `rsis::lang`
//! - All 72 NSIS VM opcodes (`EW_*`), symbolic/global/relative jumps, calls, callbacks, and pages
//! - `zlib`, `bzip2`, `lzma`, and uncompressed streams in both solid and non-solid framing
//! - Per-asset `SetCompress`, `SetCompressionLevel`, and `SetDatablockOptimize` overrides
//! - `ReserveFile` priority ordering, size-prefiltered parallel SHA-256 + non-solid compression,
//!   and cross-policy datablock deduplication
//! - Streaming I/O (`compile_ir_to_writer`) with single-pass streaming CRC32 and solid `FirstHeader`
//!   backpatching
//! - External build hooks (`!packhdr`, `!uninstfinalize`, `!finalize`) in exact NSIS order
//! - Full embedded uninstaller generation (`uninstall_generate` + icon offset patching + CRC32)
//! - Complete PE patching via `rsis::pe` (compatible with both `.ndata` NSIS C stubs and
//!   non-`.ndata` Rust `stub` executables)

pub mod error;
pub mod options;

mod codegen;
mod datablock;
mod hooks;
mod pe_patch;
mod strings;

use std::fs::File;
use std::io::{self, BufWriter, Cursor, Seek, SeekFrom, Write};
use std::path::PathBuf;

use crate::compress::{ChunkCompressPolicy, CompressionMethod, SolidStreamWriter};
use crate::format::crc32::{nsis_crc32, CRC_SKIP_PREFIX_BYTES};
use crate::format::header::{FirstHeader, FIRST_HEADER_SIZE};
use crate::format::overlay::CRC32_TRAILER_SIZE;
use crate::ir::{CompressMode, CrcCheckMode, InstallerIr};
use crate::lang::LangWarning;
use crate::pe::{IconEditor, IDI_ICON2};

use crate::compiler::codegen::{
    collect_referenced_assets, compile_program, prepare_language_catalog, CompiledProgram,
    UsedDialogs,
};
use crate::compiler::datablock::DatablockPacker;
use crate::compiler::hooks::{
    make_unique_temp_path, run_finalize_hooks, run_pack_hdr_hook, TempFileGuard,
};
use crate::compiler::options::resolve_stub_bytes;
use crate::compiler::pe_patch::{patch_stub_pe, PePatchResult};

pub use crate::compiler::error::CompileError;
pub use crate::compiler::options::{
    CompileOptions, CompileReport, FinalizeHook, HookExitCmp, PackHdrHook, ProgramReport,
};

/// Default file writer buffer capacity (`256 KiB`) when `ir.config.file_buf_size_mb` is unset.
const DEFAULT_FILE_BUF_BYTES: usize = 256 * 1024;
/// Upper cap on `ir.config.file_buf_size_mb` (`64 MiB`) for `BufWriter<File>`.
const MAX_FILE_BUF_SIZE_MB: u32 = 64;

/// Finalized installer components ready to stream to any `Write + Seek` destination.
struct PreparedBuild<'a> {
    ir: &'a InstallerIr,
    out_path: PathBuf,
    stub_source: String,
    pe_bytes_padded: Vec<u8>,
    resized_ndata: bool,
    install_packer: DatablockPacker,
    install_header_bytes: Vec<u8>,
    install_report: ProgramReport,
    uninstall_report: Option<ProgramReport>,
    lang_warnings: Vec<LangWarning>,
    warnings: Vec<String>,
}

/// Compile `ir` into a standalone Windows NSIS executable and (when `opts.write_output` is
/// `true`) stream it directly to disk using a `BufWriter<File>` sized from
/// `ir.config.file_buf_size_mb`, returning the [`CompileReport`].
///
/// Build hooks execute in exact upstream NSIS order:
/// 1. [`CompileOptions::pack_hdr`] (`!packhdr`) after stub PE patching and before uninstaller
///    generation.
/// 2. [`CompileOptions::uninst_finalize`] (`!uninstfinalize`) on the standalone uninstaller `.exe`
///    before embedding it into the installer datablock.
/// 3. [`CompileOptions::finalize`] (`!finalize`) on the final written installer `.exe` after
///    flushing and closing the output file handle (only when `opts.write_output == true`).
pub fn compile_ir(ir: &InstallerIr, opts: &CompileOptions) -> Result<CompileReport, CompileError> {
    if !opts.write_output {
        let (_, report) = compile_ir_to_bytes(ir, opts)?;
        return Ok(report);
    }

    let prepared = prepare_build(ir, opts)?;
    let out_path = prepared.out_path.clone();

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
    let buf_cap = file_buf_capacity(ir.config.file_buf_size_mb);
    let mut writer = BufWriter::with_capacity(buf_cap, file);

    let write_res = write_prepared_build(prepared, &mut writer).and_then(|report| {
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
        run_finalize_hooks("Finalize", &opts.finalize, &out_path, opts.hook_cwd.as_deref())?;
        if let Ok(meta) = std::fs::metadata(&out_path) {
            if let Ok(sz) = usize::try_from(meta.len()) {
                report.total_size = sz;
            }
        }
    }

    Ok(report)
}

/// Compile `ir` and stream the complete Windows NSIS executable directly to `out`.
///
/// Avoids buffering full-file copies in RAM: in solid mode, the solid stream compresses directly
/// into `out` while computing streaming CRC32, backpatching `FirstHeader` in place via `Seek`
/// once the compressed payload length is known, and combining CRC32 algebraically without
/// re-reading `out`.
///
/// Note: `!packhdr` and `!uninstfinalize` hooks operate on temporary files and run here as well,
/// while file-based [`CompileOptions::finalize`] (`!finalize`) hooks require a concrete output
/// path on disk and are executed by [`compile_ir`] after closing the output file handle.
pub fn compile_ir_to_writer<W: Write + Seek>(
    ir: &InstallerIr,
    opts: &CompileOptions,
    out: &mut W,
) -> Result<CompileReport, CompileError> {
    let prepared = prepare_build(ir, opts)?;
    write_prepared_build(prepared, out)
}

/// Compile `ir` into in-memory Windows NSIS executable bytes without touching the output path
/// on disk, returning `(exe_bytes, CompileReport)`.
///
/// Delegates directly to [`compile_ir_to_writer`] over `std::io::Cursor<Vec<u8>>`.
pub fn compile_ir_to_bytes(
    ir: &InstallerIr,
    opts: &CompileOptions,
) -> Result<(Vec<u8>, CompileReport), CompileError> {
    let mut cursor = Cursor::new(Vec::new());
    let report = compile_ir_to_writer(ir, opts, &mut cursor)?;
    Ok((cursor.into_inner(), report))
}

fn prepare_build<'a>(
    ir: &'a InstallerIr,
    opts: &CompileOptions,
) -> Result<PreparedBuild<'a>, CompileError> {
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

    // 3. Filter and pack installer datablock assets (`reserve: true && !for_uninstaller` first,
    //    followed by installer-referenced assets in canonical order) so uninstaller-only assets
    //    are never embedded dead inside the installer datablock.
    let mut install_selected = collect_referenced_assets(&ir.install, ir.datablock.len());
    for (sel, asset) in install_selected.iter_mut().zip(&ir.datablock) {
        if asset.reserve && !asset.for_uninstaller {
            *sel = true;
        }
    }
    let mut install_packer = DatablockPacker::pack_selected_assets(
        config,
        &ir.datablock,
        &install_selected,
        opts.max_threads,
    )?;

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
                let mut uninst_selected = collect_referenced_assets(uninst_ir, ir.datablock.len());
                for (sel, asset) in uninst_selected.iter_mut().zip(&ir.datablock) {
                    if asset.reserve && asset.for_uninstaller {
                        *sel = true;
                    }
                }
                let mut uninst_packer = DatablockPacker::pack_selected_assets(
                    config,
                    &ir.datablock,
                    &uninst_selected,
                    opts.max_threads,
                )?;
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

    // 7. Patch stub PE resources, dialogs, icons, manifest, version info, metadata, and optional `.ndata`
    let mut pe_result = patch_stub_pe(
        &resolved_stub.bytes,
        ir,
        opts,
        combined_dialogs,
        &install_prog.resolved_lang_tables,
        will_emit_uninstaller,
    )?;
    warnings.extend(pe_result.warnings.iter().cloned());

    // 7b. Run optional `!packhdr` hook BEFORE `uninstall_generate` (`ref/nsis/Source/build.cpp:2662-2669`)
    if let Some(ref pack_hook) = opts.pack_hdr {
        pe_result.pe_bytes_padded = run_pack_hdr_hook(
            pe_result.pe_bytes_padded,
            pack_hook,
            opts.hook_cwd.as_deref(),
            &mut warnings,
        )?;
    }

    // 8. Patch any `DefaultBrandingImage` entries with the resolved control ID
    install_prog.patch_branding_image_id(pe_result.branding_image_id);
    if let Some((ref mut uninst_prog, _)) = compiled_uninst {
        uninst_prog.patch_branding_image_id(pe_result.branding_image_id);
    }

    // 9. Generate embedded uninstaller (exact `CEXEBuild::uninstall_generate` port, including
    //    optional `!uninstfinalize` hooks)
    let uninstall_report = if will_emit_uninstaller {
        let (mut uninst_prog, uninst_packer) = compiled_uninst.take().expect("checked is_some");
        let report = embed_uninstaller(
            ir,
            opts,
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

    let out_path = opts
        .out_path_override
        .clone()
        .unwrap_or_else(|| config.out_file.clone());

    Ok(PreparedBuild {
        ir,
        out_path,
        stub_source: resolved_stub.source,
        pe_bytes_padded: pe_result.pe_bytes_padded,
        resized_ndata: pe_result.resized_ndata,
        install_packer,
        install_header_bytes,
        install_report,
        uninstall_report,
        lang_warnings,
        warnings,
    })
}

fn write_prepared_build<W: Write + Seek>(
    prepared: PreparedBuild<'_>,
    out: &mut W,
) -> Result<CompileReport, CompileError> {
    let config = &prepared.ir.config;
    let has_crc = config.crc_check != CrcCheckMode::Off;
    let overlay_offset = prepared.pe_bytes_padded.len();

    if has_crc && overlay_offset < CRC_SKIP_PREFIX_BYTES {
        return Err(CompileError::InvalidConfig(format!(
            "stub PE shorter than {CRC_SKIP_PREFIX_BYTES} bytes; cannot compute NSIS CRC32"
        )));
    }

    let crc_pe = if has_crc {
        nsis_crc32(0, &prepared.pe_bytes_padded[CRC_SKIP_PREFIX_BYTES..])
    } else {
        0
    };

    // 1. Write 512-byte-aligned patched (and optionally `!packhdr`-packed) stub PE
    out.write_all(&prepared.pe_bytes_padded)
        .map_err(|err| CompileError::io("writing stub PE prefix", err))?;

    let fh_pos = out
        .stream_position()
        .map_err(|err| CompileError::io("recording FirstHeader stream offset", err))?;

    let header_len_u31 = checked_u31(
        prepared.install_header_bytes.len(),
        "FirstHeader::length_of_header",
    )?;
    let fh_flags = config.first_header_flags(false);

    let (payload_size, total_following, crc32) = if config.solid {
        // 2a. Solid mode: write placeholder FirstHeader, stream solid compressed payload directly
        //     into `out` through `CrcCountingWriter` (passing `expected_len` to
        //     `SolidStreamWriter::with_size_hint`), backpatch `FirstHeader` in place, and combine
        //     CRC32 in O(log payload_len) without re-reading `out`.
        let total_uncompressed = 4usize
            .checked_add(prepared.install_header_bytes.len())
            .and_then(|n| n.checked_add(prepared.install_packer.datablock_len()))
            .ok_or_else(|| {
                CompileError::Overflow("solid stream uncompressed length overflow".into())
            })?;
        checked_u31(total_uncompressed, "solid stream uncompressed length")?;

        out.write_all(&[0u8; FIRST_HEADER_SIZE])
            .map_err(|err| CompileError::io("writing solid FirstHeader placeholder", err))?;

        let crc_writer = CrcCountingWriter::new(&mut *out, has_crc);
        let mut solid_writer = SolidStreamWriter::with_size_hint(
            crc_writer,
            prepared.install_packer.compress_opts(),
            Some(total_uncompressed as u64),
        )?;
        solid_writer.write_header(&prepared.install_header_bytes)?;
        solid_writer
            .write_all(prepared.install_packer.datablock_bytes())
            .map_err(|err| CompileError::io("streaming solid datablock payload", err))?;
        let crc_writer = solid_writer.finish()?;

        let payload_len_u64 = crc_writer.bytes_written();
        let payload_size = usize::try_from(payload_len_u64)
            .map_err(|_| CompileError::Overflow("solid payload length exceeds usize".into()))?;
        checked_u31(payload_size, "solid compressed payload length")?;
        let payload_crc = crc_writer.crc();

        let end_of_payload_pos = out
            .stream_position()
            .map_err(|err| CompileError::io("recording solid payload end offset", err))?;

        let total_following = FIRST_HEADER_SIZE
            .checked_add(payload_size)
            .and_then(|n| n.checked_add(if has_crc { CRC32_TRAILER_SIZE } else { 0 }))
            .ok_or_else(|| CompileError::Overflow("installer overlay size overflow".into()))?;

        let fh = FirstHeader::new(
            fh_flags,
            header_len_u31,
            checked_u31(
                total_following,
                "FirstHeader::length_of_all_following_data",
            )?,
        );
        let fh_bytes = fh.to_le_bytes();

        // Backpatch `FirstHeader` at `fh_pos`, then return to the end of the payload.
        out.seek(SeekFrom::Start(fh_pos))
            .map_err(|err| CompileError::io("seeking to FirstHeader for backpatch", err))?;
        out.write_all(&fh_bytes)
            .map_err(|err| CompileError::io("backpatching solid FirstHeader", err))?;
        out.seek(SeekFrom::Start(end_of_payload_pos))
            .map_err(|err| CompileError::io("seeking to end of solid payload", err))?;

        let final_crc = if has_crc {
            let crc_before_payload = nsis_crc32(crc_pe, &fh_bytes);
            let combined = crc32_combine(crc_before_payload, payload_crc, payload_len_u64);
            out.write_all(&combined.to_le_bytes())
                .map_err(|err| CompileError::io("writing solid installer CRC32 trailer", err))?;
            Some(combined)
        } else {
            None
        };

        (payload_size, total_following, final_crc)
    } else {
        // 2b. Non-solid mode: stream FirstHeader + compressed header chunk + datablock chunks
        //     directly into `out` while folding streaming CRC32 (zero full-file RAM copy).
        let compressed_header = prepared
            .install_packer
            .compress_header(&prepared.install_header_bytes)?;
        let datablock = prepared.install_packer.datablock_bytes();
        let payload_size = compressed_header
            .len()
            .checked_add(datablock.len())
            .ok_or_else(|| CompileError::Overflow("non-solid payload length overflow".into()))?;
        checked_u31(payload_size, "non-solid payload length")?;

        let total_following = FIRST_HEADER_SIZE
            .checked_add(payload_size)
            .and_then(|n| n.checked_add(if has_crc { CRC32_TRAILER_SIZE } else { 0 }))
            .ok_or_else(|| CompileError::Overflow("installer overlay size overflow".into()))?;

        let fh = FirstHeader::new(
            fh_flags,
            header_len_u31,
            checked_u31(
                total_following,
                "FirstHeader::length_of_all_following_data",
            )?,
        );
        let fh_bytes = fh.to_le_bytes();

        out.write_all(&fh_bytes)
            .map_err(|err| CompileError::io("writing installer FirstHeader", err))?;
        out.write_all(&compressed_header)
            .map_err(|err| CompileError::io("writing installer header chunk", err))?;
        out.write_all(datablock)
            .map_err(|err| CompileError::io("writing installer datablock", err))?;

        let final_crc = if has_crc {
            let mut crc = nsis_crc32(crc_pe, &fh_bytes);
            crc = nsis_crc32(crc, &compressed_header);
            crc = nsis_crc32(crc, datablock);
            out.write_all(&crc.to_le_bytes())
                .map_err(|err| CompileError::io("writing installer CRC32 trailer", err))?;
            Some(crc)
        } else {
            None
        };

        (payload_size, total_following, final_crc)
    };

    out.flush()
        .map_err(|err| CompileError::io("flushing installer output stream", err))?;

    let total_size = overlay_offset
        .checked_add(total_following)
        .ok_or_else(|| CompileError::Overflow("installer total size overflow".into()))?;

    Ok(CompileReport {
        out_path: prepared.out_path,
        wrote_file: false,
        stub_source: prepared.stub_source,
        total_size,
        overlay_offset,
        payload_size,
        crc32,
        resized_ndata: prepared.resized_ndata,
        datablock_unique_chunks: prepared.install_packer.unique_chunks(),
        datablock_deduplicated_assets: prepared.install_packer.deduplicated_count(),
        install: prepared.install_report,
        uninstall: prepared.uninstall_report,
        lang_warnings: prepared.lang_warnings,
        warnings: prepared.warnings,
    })
}

/// Exact port of `CEXEBuild::uninstall_generate` (`ref/nsis/Source/build.cpp:3068-3359`),
/// supporting both the compact `(unicon_data, udata)` split mode and the `!uninstfinalize`
/// standalone signed-uninstaller mode (`offsets[2] = 0`).
#[allow(clippy::too_many_arguments)]
fn embed_uninstaller(
    ir: &InstallerIr,
    opts: &CompileOptions,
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
    let has_uninst_finalize = !opts.uninst_finalize.is_empty();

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

    let patched_uninst_pe = if has_crc || has_uninst_finalize {
        let mut uninst_pe = pe_result.pe_bytes_padded.clone();
        IconEditor::apply_uninstaller_icon_patch(&mut uninst_pe, &unicon_data)?;
        if has_crc {
            if uninst_pe.len() < CRC_SKIP_PREFIX_BYTES {
                return Err(CompileError::InvalidConfig(format!(
                    "stub PE shorter than {CRC_SKIP_PREFIX_BYTES} bytes; cannot compute uninstaller CRC32"
                )));
            }
            let crc = nsis_crc32(0, &uninst_pe[CRC_SKIP_PREFIX_BYTES..]);
            let crc = nsis_crc32(crc, &udata);
            udata.extend_from_slice(&crc.to_le_bytes());
        }
        Some(uninst_pe)
    } else {
        None
    };

    if has_uninst_finalize {
        // Exact `ref/nsis/Source/build.cpp:3075, 3119, 3166-3167, 3300-3343`:
        // Write standalone uninstaller PE + overlay to a temp `.exe`, run `!uninstfinalize` hooks,
        // re-read the finalized/signed standalone `.exe`, embed it as a single datablock chunk,
        // and patch `EW_WRITEUNINSTALLER` with `offsets[2] = 0` so exehead writes it verbatim.
        let mut standalone = patched_uninst_pe.expect("constructed when has_uninst_finalize");
        standalone.extend_from_slice(&udata);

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

        let finalized_uninst = std::fs::read(guard.path()).map_err(|err| {
            CompileError::io(
                format!(
                    "reading finalized standalone uninstaller '{}'",
                    guard.path().display()
                ),
                err,
            )
        })?;
        drop(guard);

        if finalized_uninst.is_empty() {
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
        checked_u31(finalized_uninst.len(), "finalized uninstaller size")?;

        let uninstdata_offset = install_packer.append_uninstaller_chunk(&finalized_uninst)?;
        install_prog.patch_write_uninstaller(uninstdata_offset, 0)?;
    } else {
        // 4. Append `unicon_data` immediately followed by `udata` into the installer datablock
        //    (without deduplication so `GetCompressedDataFromDataBlock(-1, ...)` finds `udata`
        //    right after `unicon_data`), and patch all `EW_WRITEUNINSTALLER` entries.
        //
        //    In non-solid mode when `compression != None`, `udata` is already compressed; store
        //    it with `ChunkCompressPolicy::Off` so we don't waste CPU re-compressing only to
        //    discard.
        let uninstdata_offset = install_packer.append_uninstaller_chunk(&unicon_data)?;
        let udata_policy = if !config.solid && config.compression != CompressionMethod::None {
            ChunkCompressPolicy::Off
        } else {
            install_packer.default_policy()
        };
        let _udata_offset =
            install_packer.append_uninstaller_chunk_with_policy(&udata, udata_policy)?;
        install_prog.patch_write_uninstaller(uninstdata_offset, unicon_data.len())?;
    }

    Ok(uninst_report)
}

#[inline]
fn file_buf_capacity(file_buf_size_mb: Option<u32>) -> usize {
    match file_buf_size_mb {
        Some(mb) => (mb.clamp(1, MAX_FILE_BUF_SIZE_MB) as usize) * 1024 * 1024,
        None => DEFAULT_FILE_BUF_BYTES,
    }
}

/// Streaming writer adapter that forwards writes to `inner` while tracking exact byte count
/// and optionally folding IEEE 802.3 / NSIS CRC32 on the fly.
struct CrcCountingWriter<W> {
    inner: W,
    bytes_written: u64,
    crc: u32,
    compute_crc: bool,
}

impl<W> CrcCountingWriter<W> {
    #[inline]
    fn new(inner: W, compute_crc: bool) -> Self {
        Self {
            inner,
            bytes_written: 0,
            crc: 0,
            compute_crc,
        }
    }

    #[inline]
    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    #[inline]
    fn crc(&self) -> u32 {
        self.crc
    }
}

impl<W: Write> Write for CrcCountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes_written += n as u64;
        if self.compute_crc && n > 0 {
            self.crc = nsis_crc32(self.crc, &buf[..n]);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Combine two IEEE 802.3 CRC32 values (`crc1 = CRC32(A)`, `crc2 = CRC32(B)`) into
/// `CRC32(A || B)` in O(log `len2`) time using GF(2) matrix squaring (exact zlib `crc32_combine`).
fn crc32_combine(mut crc1: u32, crc2: u32, mut len2: u64) -> u32 {
    if len2 == 0 {
        return crc1;
    }

    let mut odd = [0u32; 32];
    let mut even = [0u32; 32];

    // Operator for one zero bit (`0xEDB8_8320` reflected IEEE 802.3 polynomial)
    odd[0] = 0xEDB8_8320;
    let mut row = 1u32;
    for slot in &mut odd[1..] {
        *slot = row;
        row <<= 1;
    }

    // Operator for two zero bits, then four zero bits
    gf2_matrix_square(&mut even, &odd);
    gf2_matrix_square(&mut odd, &even);

    // Apply `len2` zero bytes (8 * len2 zero bits) to `crc1`
    loop {
        gf2_matrix_square(&mut even, &odd);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times(&even, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }

        gf2_matrix_square(&mut odd, &even);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times(&odd, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
    }

    crc1 ^ crc2
}

#[inline]
fn gf2_matrix_times(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

#[inline]
fn gf2_matrix_square(square: &mut [u32; 32], mat: &[u32; 32]) {
    for (dst, &row) in square.iter_mut().zip(mat.iter()) {
        *dst = gf2_matrix_times(mat, row);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_combine_matches_contiguous_nsis_crc32() {
        let mut data = Vec::with_capacity(8192);
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..8192 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            data.push((x >> 56) as u8);
        }

        let full = nsis_crc32(0, &data);
        for split in [0usize, 1, 2, 3, 7, 8, 28, 512, 1023, 4096, 8191, 8192] {
            let c1 = nsis_crc32(0, &data[..split]);
            let c2 = nsis_crc32(0, &data[split..]);
            let combined = crc32_combine(c1, c2, (data.len() - split) as u64);
            assert_eq!(combined, full, "mismatch at split={split}");
        }
    }
}
