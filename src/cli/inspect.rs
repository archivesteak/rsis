//! `rsis inspect <installer.exe> [--json] [--ignore-crc] [--disasm] [--breakdown]` binary inspector.
//!
//! Parses PE metadata (`rsis::pe::PeFile`), locates and verifies the NSIS overlay & CRC32
//! (`rsis::format::parse_installer_overlay`), auto-detects compression codec and framing while
//! streaming datablock lengths with constant memory, and decodes `CommonHeader` plus all blocks
//! via `rsis::format::ParsedHeaderBlocks::parse`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use crate::compress::{
    parse_chunk_header, CompressionMethod, NsisDecoder, SolidStreamReader, COMPRESSED_FLAG,
};
use crate::format::{
    builtin_var_name, lang_str_tab_index, parse_installer_overlay, BgFont, BlockKind, CallbackKind,
    CommonHeader, CtlColors, Entry, ExecFlagId, FirstHeader, FormatError, LangTable, NsisToken,
    Opcode, PageWndProc, ParsedHeaderBlocks, ParsedOverlay, Section, StringTable, BGFONT_SIZE_ANSI,
    BGFONT_SIZE_UNICODE, CH_FLAGS_AUTO_CLOSE, CH_FLAGS_COMP_ONLY_ON_CUSTOM,
    CH_FLAGS_DETAILS_NEVERSHOW, CH_FLAGS_DETAILS_SHOWDETAILS, CH_FLAGS_DIR_NO_SHOW,
    CH_FLAGS_NO_CUSTOM, CH_FLAGS_NO_ROOT_DIR, CH_FLAGS_PROGRESS_COLORED, CH_FLAGS_SILENT,
    CH_FLAGS_SILENT_LOG, COMMON_HEADER_SIZE, COMMON_HEADER_SIZE_64, CRC32_TRAILER_SIZE,
    CTLCOLORS_SIZE_32, CTLCOLORS_SIZE_64, ENTRY_SIZE, FH_FLAGS_FORCE_CRC, FIRST_HEADER_SIZE,
    LASIF_HWND, LASIF_STRID, OVERLAY_ALIGNMENT, PAGE_SIZE, REGROOTVIEW32, REGROOTVIEW64,
    SECTION_SIZE_ANSI, SECTION_SIZE_UNICODE, SF_BOLD, SF_EXPAND, SF_RO, SF_SECGRP, SF_SECGRPEND,
    SF_SELECTED,
};
use crate::ir::callback_name;
use crate::pe::{
    calculate_pe_checksum, Machine, PeFile, PeFormat, ResourceEditor, ResourceEntryInfo,
    IMAGE_DIRECTORY_ENTRY_RESOURCE,
};
use serde::Serialize;

use crate::cli::args::InspectArgs;
use crate::cli::error::{CliError, Result};

/// Safety cap (`64 MiB`) on `FirstHeader::length_of_header` before allocating decompression buffers.
pub const MAX_INSPECT_HEADER_BYTES: usize = 64 * 1024 * 1024;

/// Options controlling `inspect_file_detailed`.
#[derive(Debug, Clone, Copy, Default)]
pub struct InspectOptions {
    pub ignore_crc: bool,
    pub disasm: bool,
    pub breakdown: bool,
}

/// Complete structured inspection report for an NSIS installer executable.
#[derive(Debug, Serialize)]
pub struct InspectReport {
    pub path: String,
    pub file_size: usize,
    pub pe: PeSummary,
    pub overlay: OverlaySummary,
    pub compression: CompressionSummary,
    pub header: HeaderSummary,
    pub blocks: BlocksSummary,
    pub datablock: DatablockSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disassembly: Option<Vec<DisasmEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakdown: Option<BreakdownSummary>,
}

/// Single disassembled `NB_ENTRIES` VM instruction.
#[derive(Debug, Clone, Serialize)]
pub struct DisasmEntry {
    pub index: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    pub opcode: String,
    pub operands: String,
    pub raw_offsets: [i32; 6],
}

/// Per-chunk datablock size metadata gathered while streaming the datablock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DatablockChunkInfo {
    pub offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_payload_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_total_bytes: Option<u32>,
    pub compressed: bool,
    pub uncompressed_bytes: u64,
}

/// Breakdown of an embedded uninstaller inside the installer datablock.
#[derive(Debug, Clone, Serialize)]
pub struct UninstallerBreakdown {
    pub datablock_offset: u32,
    pub icon_patch_bytes: i32,
    pub chunk_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_bytes: Option<u64>,
    pub uncompressed_bytes: u64,
}

/// Breakdown of a single `EW_EXTRACTFILE` instruction and its datablock chunk.
#[derive(Debug, Clone, Serialize)]
pub struct FileBreakdownEntry {
    pub entry_index: usize,
    pub filename: String,
    pub datablock_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_total_bytes: Option<u64>,
    pub chunk_compressed: bool,
    pub uncompressed_bytes: Option<u64>,
    pub deduplicated: bool,
}

/// Full byte-level installer size breakdown (`--breakdown` / `build --stats`).
#[derive(Debug, Clone, Serialize)]
pub struct BreakdownSummary {
    pub total_file_bytes: usize,
    pub pe_stub_code_bytes: usize,
    pub pe_rsrc_bytes: usize,
    pub alignment_padding_bytes: usize,
    pub first_header_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_compressed_bytes: Option<usize>,
    pub header_uncompressed_bytes: usize,
    pub header_common_bytes: usize,
    pub header_pages_bytes: usize,
    pub header_sections_bytes: usize,
    pub header_entries_bytes: usize,
    pub header_strings_bytes: usize,
    pub header_lang_tables_bytes: usize,
    pub header_ctl_colors_bytes: usize,
    pub header_bg_font_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datablock_stored_bytes: Option<usize>,
    pub datablock_uncompressed_bytes: u64,
    pub payload_compressed_bytes: usize,
    pub total_uncompressed_payload_bytes: u64,
    pub crc32_bytes: usize,
    pub trailing_data_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded_uninstaller: Option<UninstallerBreakdown>,
    pub files: Vec<FileBreakdownEntry>,
    pub dedup_reference_count: usize,
    pub dedup_saved_uncompressed_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dedup_saved_stored_bytes: Option<u64>,
}

/// Rich parsed data retained for `rsis diff`.
pub(crate) struct DetailedInspectData {
    pub report: InspectReport,
    pub parsed: ParsedHeaderBlocks,
    pub string_table: StringTable,
    pub datablock_chunks: Vec<DatablockChunkInfo>,
    pub resources: Vec<(ResourceEntryInfo, Vec<u8>)>,
}

#[derive(Debug, Serialize)]
pub struct PeSummary {
    pub format: String,
    pub machine: String,
    pub is_64bit: bool,
    pub subsystem: u16,
    pub image_base: u64,
    pub entry_point_rva: u32,
    pub size_of_image: u32,
    pub checksum: u32,
    pub stub_checksum_valid: bool,
    pub full_checksum_valid: bool,
    pub dll_characteristics: u16,
    pub has_ndata: bool,
    pub resource_dir_rva: u32,
    pub resource_dir_size: u32,
    pub sections: Vec<PeSectionSummary>,
}

#[derive(Debug, Serialize)]
pub struct PeSectionSummary {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Serialize)]
pub struct OverlaySummary {
    pub overlay_offset: usize,
    pub data_offset: usize,
    pub payload_end: usize,
    pub overlay_end: usize,
    pub payload_size: usize,
    pub first_header_flags: u32,
    pub is_uninstall: bool,
    pub is_silent: bool,
    pub crc_enabled: bool,
    pub crc_forced: bool,
    pub crc32: Option<u32>,
    pub crc32_hex: Option<String>,
    pub crc_verified: bool,
    pub length_of_header: u32,
    pub length_of_all_following_data: u32,
    pub has_trailing_data: bool,
    pub trailing_data_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct CompressionSummary {
    pub codec: String,
    pub solid: bool,
    pub header_uncompressed_bytes: usize,
    pub full_datablock_decompressed: bool,
}

#[derive(Debug, Serialize)]
pub struct HeaderSummary {
    pub is_64bit: bool,
    pub unicode: bool,
    pub target: String,
    pub flags: u32,
    pub flag_names: Vec<String>,
    pub langtable_size: u32,
    pub has_bg_gradient: bool,
    pub install_dir: Option<String>,
    pub callbacks: BTreeMap<String, i32>,
}

#[derive(Debug, Serialize)]
pub struct BlocksSummary {
    pub pages: Vec<PageSummary>,
    pub sections: Vec<SectionSummary>,
    pub entries: EntriesSummary,
    pub strings: StringsSummary,
    pub lang_tables: Vec<LangTableSummary>,
    pub ctl_colors: Vec<CtlColors>,
    pub bg_font: Option<BgFont>,
}

#[derive(Debug, Serialize)]
pub struct PageSummary {
    pub index: usize,
    pub dlg_id: i32,
    pub wndproc_id: i32,
    pub wndproc: String,
    pub flags: u32,
    pub prefunc: i32,
    pub showfunc: i32,
    pub leavefunc: i32,
    pub caption: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SectionSummary {
    pub index: usize,
    pub name: String,
    pub name_ptr: i32,
    pub flags: u32,
    pub flag_names: Vec<String>,
    pub install_types: u32,
    pub code: i32,
    pub code_size: i32,
    pub size_kb: i32,
}

#[derive(Debug, Serialize)]
pub struct EntriesSummary {
    pub count: usize,
    pub bytes: usize,
    pub has_write_uninstaller: bool,
    pub opcode_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Serialize)]
pub struct StringsSummary {
    pub offset: u32,
    pub bytes: usize,
    pub string_count: usize,
    pub unicode: bool,
}

#[derive(Debug, Serialize)]
pub struct LangTableSummary {
    pub lang_id: u16,
    pub dlg_offset: i32,
    pub rtl: bool,
    pub string_slots: usize,
    pub name: Option<String>,
    pub caption: Option<String>,
    pub branding: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DatablockSummary {
    pub entry_count: Option<usize>,
    pub total_uncompressed_bytes: Option<u64>,
}

/// Execute `rsis inspect <installer.exe> [--json] [--ignore-crc] [--disasm] [--breakdown]`.
pub fn run_inspect(args: InspectArgs) -> Result<()> {
    if !args.installer.is_file() {
        return Err(CliError::InputNotFound(args.installer));
    }

    let report = inspect_file_detailed(
        &args.installer,
        InspectOptions {
            ignore_crc: args.ignore_crc,
            disasm: args.disasm,
            breakdown: args.breakdown,
        },
    )?;

    if args.json {
        let json = serde_json::to_string_pretty(&report)?;
        println!("{json}");
    } else {
        print_human_report(&report);
    }

    Ok(())
}

/// Parse and inspect an NSIS installer executable from disk (strict CRC verification).
pub fn inspect_file(path: &Path) -> Result<InspectReport> {
    inspect_file_with_options(path, false)
}

/// Parse and inspect an NSIS installer executable from disk, optionally ignoring CRC32 mismatches.
pub fn inspect_file_with_options(path: &Path, ignore_crc: bool) -> Result<InspectReport> {
    inspect_file_detailed(
        path,
        InspectOptions {
            ignore_crc,
            disasm: false,
            breakdown: false,
        },
    )
}

/// Parse and inspect an NSIS installer executable with full optional `--disasm` and `--breakdown` output.
pub fn inspect_file_detailed(path: &Path, opts: InspectOptions) -> Result<InspectReport> {
    let full = inspect_file_internal(path, opts, false)?;
    Ok(full.report)
}

/// Parse and inspect an NSIS installer executable, retaining raw blocks, string table, chunks,
/// and PE resources for `rsis diff`.
pub(crate) fn inspect_file_full(path: &Path, ignore_crc: bool) -> Result<DetailedInspectData> {
    inspect_file_internal(
        path,
        InspectOptions {
            ignore_crc,
            disasm: false,
            breakdown: false,
        },
        true,
    )
}

fn inspect_file_internal(
    path: &Path,
    opts: InspectOptions,
    collect_resources: bool,
) -> Result<DetailedInspectData> {
    let bytes = fs::read(path)
        .map_err(|err| CliError::io(format!("reading installer '{}'", path.display()), err))?;

    // 1. Parse PE metadata
    let pe = PeFile::parse(&bytes)?;
    let pe_headers = pe.headers();
    let opt = &pe_headers.optional_header;
    let pe_is_64bit = pe.format().is_64bit();

    let format_str = match pe.format() {
        PeFormat::Pe32 => "PE32",
        PeFormat::Pe32Plus => "PE32+",
    }
    .to_string();

    let machine_str = match pe.machine() {
        Machine::I386 => "i386".to_string(),
        Machine::Amd64 => "amd64".to_string(),
        Machine::Arm64 => "arm64".to_string(),
        Machine::ArmNt => "armnt".to_string(),
        Machine::Unknown(v) => format!("0x{v:04X}"),
    };

    let res_dd = pe_headers
        .data_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)
        .unwrap_or_default();

    let pe_sections: Vec<PeSectionSummary> = pe_headers
        .sections
        .iter()
        .map(|s| PeSectionSummary {
            name: s.name().to_string(),
            virtual_address: s.virtual_address,
            virtual_size: s.virtual_size,
            raw_offset: s.pointer_to_raw_data,
            raw_size: s.size_of_raw_data,
            characteristics: s.characteristics,
        })
        .collect();

    let resources = if collect_resources {
        collect_pe_resources(&bytes)
    } else {
        Vec::new()
    };

    // 2. Locate NSIS overlay and verify CRC32 (unless `--ignore-crc` is set)
    let (overlay, crc_verified) = parse_overlay_maybe_ignore_crc(&bytes, opts.ignore_crc)?;
    let fh = overlay.first_header;
    let payload_slice = overlay.payload(&bytes);

    let stub_checksum =
        calculate_pe_checksum(&bytes[..overlay.overlay_offset], pe_headers.checksum_offset);

    let pe_summary = PeSummary {
        format: format_str,
        machine: machine_str,
        is_64bit: pe_is_64bit,
        subsystem: opt.subsystem,
        image_base: opt.image_base,
        entry_point_rva: opt.address_of_entry_point,
        size_of_image: opt.size_of_image,
        checksum: opt.checksum,
        stub_checksum_valid: opt.checksum == stub_checksum,
        full_checksum_valid: pe.verify_checksum(),
        dll_characteristics: opt.dll_characteristics,
        has_ndata: pe_headers.section_by_name(".ndata").is_some(),
        resource_dir_rva: res_dd.virtual_address,
        resource_dir_size: res_dd.size,
        sections: pe_sections,
    };

    let overlay_summary = OverlaySummary {
        overlay_offset: overlay.overlay_offset,
        data_offset: overlay.data_offset,
        payload_end: overlay.payload_end,
        overlay_end: overlay.overlay_end,
        payload_size: payload_slice.len(),
        first_header_flags: fh.flags,
        is_uninstall: fh.is_uninstall(),
        is_silent: fh.is_silent(),
        crc_enabled: fh.has_crc(),
        crc_forced: (fh.flags & FH_FLAGS_FORCE_CRC) != 0,
        crc32: overlay.crc32,
        crc32_hex: overlay.crc32.map(|c| format!("0x{c:08X}")),
        crc_verified,
        length_of_header: fh.length_of_header,
        length_of_all_following_data: fh.length_of_all_following_data,
        has_trailing_data: overlay.has_trailing_data(&bytes),
        trailing_data_bytes: bytes.len().saturating_sub(overlay.overlay_end),
    };

    // 3. Decompress header (with 64 MiB safety cap), parse via `ParsedHeaderBlocks::parse`,
    //    and stream datablock chunk metadata in constant memory.
    let decomp =
        decompress_and_parse_auto(payload_slice, fh.length_of_header as usize, pe_is_64bit)?;
    let parsed = &decomp.parsed;
    let is_64bit = decomp.is_64bit;
    let unicode = decomp.unicode;

    let target = match (pe.machine(), is_64bit, unicode) {
        (Machine::Arm64, _, _) => "arm64-unicode",
        (_, true, _) => "amd64-unicode",
        (_, false, true) => "x86-unicode",
        (_, false, false) => "x86-ansi",
    }
    .to_string();

    let string_table = StringTable::from_bytes(parsed.strings_raw.clone(), unicode)?;
    let default_lang_table = parsed.lang_tables.last();

    let install_dir = if parsed.header.install_directory_ptr != 0 {
        resolve_str_ref(
            parsed.header.install_directory_ptr,
            Some(&string_table),
            default_lang_table,
        )
    } else {
        None
    };

    let callbacks = collect_callbacks(&parsed.header, fh.is_uninstall());
    let header_summary = HeaderSummary {
        is_64bit,
        unicode,
        target,
        flags: parsed.header.flags,
        flag_names: decode_common_flags(parsed.header.flags),
        langtable_size: parsed.header.langtable_size,
        has_bg_gradient: parsed.header.has_bg_gradient(),
        install_dir,
        callbacks,
    };

    let blocks = summarize_blocks(parsed, &string_table, unicode);

    let compression_summary = CompressionSummary {
        codec: decomp.method.as_str().to_string(),
        solid: decomp.solid,
        header_uncompressed_bytes: decomp.header_uncompressed_bytes,
        full_datablock_decompressed: decomp.datablock_entry_count.is_some(),
    };

    let datablock_summary = DatablockSummary {
        entry_count: decomp.datablock_entry_count,
        total_uncompressed_bytes: decomp.datablock_uncompressed_bytes,
    };

    let disassembly = if opts.disasm {
        Some(disassemble_entries(
            parsed,
            &string_table,
            fh.is_uninstall(),
            &decomp.datablock_chunks,
        ))
    } else {
        None
    };

    let breakdown = if opts.breakdown {
        Some(compute_breakdown(
            bytes.len(),
            &pe_summary,
            opt.size_of_headers,
            &overlay_summary,
            &decomp,
            parsed,
            &string_table,
        ))
    } else {
        None
    };

    let report = InspectReport {
        path: path.display().to_string(),
        file_size: bytes.len(),
        pe: pe_summary,
        overlay: overlay_summary,
        compression: compression_summary,
        header: header_summary,
        blocks,
        datablock: datablock_summary,
        disassembly,
        breakdown,
    };

    Ok(DetailedInspectData {
        report,
        parsed: decomp.parsed,
        string_table,
        datablock_chunks: decomp.datablock_chunks,
        resources,
    })
}

fn collect_pe_resources(pe_bytes: &[u8]) -> Vec<(ResourceEntryInfo, Vec<u8>)> {
    let Ok(editor) = ResourceEditor::from_pe_bytes(pe_bytes) else {
        return Vec::new();
    };
    editor
        .list_resources()
        .into_iter()
        .map(|info| {
            let data = editor
                .get_resource(info.res_type.clone(), info.name.clone(), info.lang)
                .unwrap_or(&[])
                .to_vec();
            (info, data)
        })
        .collect()
}

fn parse_overlay_maybe_ignore_crc(
    exe_bytes: &[u8],
    ignore_crc: bool,
) -> Result<(ParsedOverlay, bool)> {
    match parse_installer_overlay(exe_bytes) {
        Ok(overlay) => {
            let verified = overlay.crc32.is_some();
            Ok((overlay, verified))
        }
        Err(FormatError::CrcMismatch { .. }) if ignore_crc => {
            let overlay = parse_overlay_unchecked_crc(exe_bytes)?;
            Ok((overlay, false))
        }
        Err(err) => Err(err.into()),
    }
}

fn parse_overlay_unchecked_crc(exe_bytes: &[u8]) -> Result<ParsedOverlay> {
    if exe_bytes.len() < OVERLAY_ALIGNMENT + FIRST_HEADER_SIZE {
        return Err(FormatError::HeaderNotFound.into());
    }
    let mut found = None;
    let mut offset = OVERLAY_ALIGNMENT;
    while offset + FIRST_HEADER_SIZE <= exe_bytes.len() {
        let fh = FirstHeader::from_le_bytes(&exe_bytes[offset..offset + FIRST_HEADER_SIZE])?;
        if fh.is_valid() {
            found = Some((offset, fh));
            break;
        }
        offset += OVERLAY_ALIGNMENT;
    }
    let (overlay_offset, first_header) = found.ok_or(FormatError::HeaderNotFound)?;
    let has_crc = first_header.has_crc();
    let min_overlay_len = FIRST_HEADER_SIZE + if has_crc { CRC32_TRAILER_SIZE } else { 0 };
    let total_len = first_header.length_of_all_following_data as usize;
    let overlay_end = match overlay_offset.checked_add(total_len) {
        Some(end) if total_len >= min_overlay_len && end <= exe_bytes.len() => end,
        _ => {
            return Err(FormatError::InvalidOverlayLength {
                overlay_offset,
                length: first_header.length_of_all_following_data,
                file_len: exe_bytes.len(),
            }
            .into());
        }
    };
    let data_offset = overlay_offset + FIRST_HEADER_SIZE;
    let (payload_end, crc_offset, crc32) = if has_crc {
        let crc_off = overlay_end - CRC32_TRAILER_SIZE;
        let stored = u32::from_le_bytes([
            exe_bytes[crc_off],
            exe_bytes[crc_off + 1],
            exe_bytes[crc_off + 2],
            exe_bytes[crc_off + 3],
        ]);
        (crc_off, Some(crc_off), Some(stored))
    } else {
        (overlay_end, None, None)
    };
    Ok(ParsedOverlay {
        overlay_offset,
        data_offset,
        payload_end,
        overlay_end,
        crc_offset,
        crc32,
        first_header,
    })
}

struct DecompressedHeader {
    method: CompressionMethod,
    solid: bool,
    header_uncompressed_bytes: usize,
    header_compressed_bytes: Option<usize>,
    parsed: ParsedHeaderBlocks,
    is_64bit: bool,
    unicode: bool,
    datablock_entry_count: Option<usize>,
    datablock_uncompressed_bytes: Option<u64>,
    datablock_chunks: Vec<DatablockChunkInfo>,
}

fn decompress_chunk_bounded(
    payload: &[u8],
    method: CompressionMethod,
    expected_header_len: usize,
) -> Option<(Vec<u8>, usize)> {
    let ch = parse_chunk_header(payload).ok()?;
    let consumed = 4usize.checked_add(ch.len as usize)?;
    if consumed > payload.len() {
        return None;
    }
    let chunk_payload = &payload[4..consumed];
    if !ch.compressed {
        if chunk_payload.len() != expected_header_len {
            return None;
        }
        return Some((chunk_payload.to_vec(), consumed));
    }
    if method == CompressionMethod::None {
        return None;
    }
    let dec = NsisDecoder::new(chunk_payload, method).ok()?;
    let limit = (expected_header_len as u64).saturating_add(1);
    let mut hdr = Vec::with_capacity(expected_header_len.min(64 * 1024));
    dec.take(limit).read_to_end(&mut hdr).ok()?;
    if hdr.len() != expected_header_len {
        return None;
    }
    Some((hdr, consumed))
}

fn decompress_and_parse_auto(
    payload: &[u8],
    expected_header_len: usize,
    pe_is_64bit: bool,
) -> Result<DecompressedHeader> {
    if expected_header_len > MAX_INSPECT_HEADER_BYTES {
        return Err(CliError::Compress(
            crate::compress::CompressError::InvalidData(format!(
                "NSIS header length ({expected_header_len} bytes) exceeds 64 MiB safety cap ({MAX_INSPECT_HEADER_BYTES} bytes)"
            )),
        ));
    }

    let first_chunk = parse_chunk_header(payload).ok();
    let non_solid_uncompressed =
        first_chunk.is_some_and(|ch| !ch.compressed && ch.len as usize == expected_header_len);

    let mut non_solid_methods = Vec::with_capacity(4);
    if non_solid_uncompressed {
        non_solid_methods.push(CompressionMethod::None);
    }
    non_solid_methods.extend_from_slice(&[
        CompressionMethod::Zlib,
        CompressionMethod::Bzip2,
        CompressionMethod::Lzma,
    ]);

    let mut fallback: Option<DecompressedHeader> = None;

    // 1. Try non-solid framing (streaming datablock stats in constant memory).
    if let Some(ch) = first_chunk {
        if 4usize.saturating_add(ch.len as usize) <= payload.len() {
            for &method in &non_solid_methods {
                let Some((hdr, consumed)) =
                    decompress_chunk_bounded(payload, method, expected_header_len)
                else {
                    continue;
                };
                let Ok((parsed, is_64bit, unicode)) = parse_header_blocks_auto(&hdr, pe_is_64bit)
                else {
                    continue;
                };
                if let Some((cnt, total, chunks)) =
                    stream_nonsolid_datablock_stats(&payload[consumed..], method)
                {
                    return Ok(DecompressedHeader {
                        method,
                        solid: false,
                        header_uncompressed_bytes: hdr.len(),
                        header_compressed_bytes: Some(consumed),
                        parsed,
                        is_64bit,
                        unicode,
                        datablock_entry_count: Some(cnt),
                        datablock_uncompressed_bytes: Some(total),
                        datablock_chunks: chunks,
                    });
                }
                if fallback.is_none() {
                    fallback = Some(DecompressedHeader {
                        method,
                        solid: false,
                        header_uncompressed_bytes: hdr.len(),
                        header_compressed_bytes: Some(consumed),
                        parsed,
                        is_64bit,
                        unicode,
                        datablock_entry_count: None,
                        datablock_uncompressed_bytes: None,
                        datablock_chunks: Vec::new(),
                    });
                }
            }
        }
    }

    // 2. Try solid framing (reading header with exact length check and streaming datablock lengths).
    let solid_methods = [
        CompressionMethod::Zlib,
        CompressionMethod::Bzip2,
        CompressionMethod::Lzma,
        CompressionMethod::None,
    ];
    for &method in &solid_methods {
        let Ok(mut reader) = SolidStreamReader::new(payload, method) else {
            continue;
        };
        let Some(hdr) = read_solid_header_checked(&mut reader, expected_header_len) else {
            continue;
        };
        let Ok((parsed, is_64bit, unicode)) = parse_header_blocks_auto(&hdr, pe_is_64bit) else {
            continue;
        };
        if let Some((cnt, total, chunks)) = stream_solid_datablock_stats(&mut reader) {
            return Ok(DecompressedHeader {
                method,
                solid: true,
                header_uncompressed_bytes: hdr.len(),
                header_compressed_bytes: None,
                parsed,
                is_64bit,
                unicode,
                datablock_entry_count: Some(cnt),
                datablock_uncompressed_bytes: Some(total),
                datablock_chunks: chunks,
            });
        }
        if fallback.is_none() {
            fallback = Some(DecompressedHeader {
                method,
                solid: true,
                header_uncompressed_bytes: hdr.len(),
                header_compressed_bytes: None,
                parsed,
                is_64bit,
                unicode,
                datablock_entry_count: None,
                datablock_uncompressed_bytes: None,
                datablock_chunks: Vec::new(),
            });
        }
    }

    if let Some(fb) = fallback {
        return Ok(fb);
    }

    Err(CliError::Compress(
        crate::compress::CompressError::InvalidData(format!(
            "failed to decompress NSIS header ({expected_header_len} bytes expected) with any supported codec (none/zlib/bzip2/lzma, solid/non-solid)"
        )),
    ))
}

fn read_exact_retry<R: Read>(reader: &mut R, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_solid_header_checked<R: Read>(
    reader: &mut SolidStreamReader<R>,
    expected_header_len: usize,
) -> Option<Vec<u8>> {
    if expected_header_len > MAX_INSPECT_HEADER_BYTES {
        return None;
    }
    let mut len_buf = [0u8; 4];
    read_exact_retry(reader, &mut len_buf).ok()?;
    let raw_len = u32::from_le_bytes(len_buf);
    if (raw_len & COMPRESSED_FLAG) != 0 || raw_len as usize != expected_header_len {
        return None;
    }
    let mut hdr = vec![0u8; expected_header_len];
    read_exact_retry(reader, &mut hdr).ok()?;
    Some(hdr)
}

/// Streams a solid datablock counting entries, uncompressed bytes, and per-chunk offsets with constant RAM usage.
fn stream_solid_datablock_stats<R: Read>(
    reader: &mut SolidStreamReader<R>,
) -> Option<(usize, u64, Vec<DatablockChunkInfo>)> {
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    let mut cur_offset = 0u64;
    let mut chunks = Vec::new();
    let mut len_buf = [0u8; 4];
    let mut scratch = [0u8; 8192];

    loop {
        let mut got = 0usize;
        while got < 4 {
            match reader.read(&mut len_buf[got..]) {
                Ok(0) => {
                    return if got == 0 {
                        Some((entry_count, total_bytes, chunks))
                    } else {
                        None
                    };
                }
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        let raw_len = u32::from_le_bytes(len_buf);
        if (raw_len & COMPRESSED_FLAG) != 0 {
            return None;
        }
        let mut remaining = raw_len as u64;
        while remaining > 0 {
            let want = (remaining as usize).min(scratch.len());
            match reader.read(&mut scratch[..want]) {
                Ok(0) => return None,
                Ok(n) => remaining -= n as u64,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        if let Ok(off_u32) = u32::try_from(cur_offset) {
            chunks.push(DatablockChunkInfo {
                offset: off_u32,
                stored_payload_bytes: None,
                stored_total_bytes: None,
                compressed: false,
                uncompressed_bytes: raw_len as u64,
            });
        }
        cur_offset = cur_offset.checked_add(4)?.checked_add(raw_len as u64)?;
        entry_count += 1;
        total_bytes = total_bytes.checked_add(raw_len as u64)?;
    }
}

/// Streams a non-solid datablock counting entries, uncompressed bytes, and per-chunk sizes with constant RAM usage.
fn stream_nonsolid_datablock_stats(
    mut rest: &[u8],
    method: CompressionMethod,
) -> Option<(usize, u64, Vec<DatablockChunkInfo>)> {
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    let mut cur_offset = 0u64;
    let mut chunks = Vec::new();
    let mut scratch = [0u8; 8192];

    while !rest.is_empty() {
        let ch = parse_chunk_header(rest).ok()?;
        let total = 4usize.checked_add(ch.len as usize)?;
        if rest.len() < total {
            return None;
        }
        let chunk_payload = &rest[4..total];
        rest = &rest[total..];

        let uncompressed_len = if ch.compressed {
            if method == CompressionMethod::None {
                return None;
            }
            let mut dec = NsisDecoder::new(chunk_payload, method).ok()?;
            let mut n_total = 0u64;
            loop {
                match dec.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(n) => n_total = n_total.checked_add(n as u64)?,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
            n_total
        } else {
            ch.len as u64
        };

        if let (Ok(off_u32), Ok(total_u32)) = (u32::try_from(cur_offset), u32::try_from(total)) {
            chunks.push(DatablockChunkInfo {
                offset: off_u32,
                stored_payload_bytes: Some(ch.len),
                stored_total_bytes: Some(total_u32),
                compressed: ch.compressed,
                uncompressed_bytes: uncompressed_len,
            });
        }
        cur_offset = cur_offset.checked_add(total as u64)?;
        entry_count += 1;
        total_bytes = total_bytes.checked_add(uncompressed_len)?;
    }

    Some((entry_count, total_bytes, chunks))
}

fn parse_header_blocks_auto(
    header_bytes: &[u8],
    pe_is_64bit: bool,
) -> Result<(ParsedHeaderBlocks, bool, bool)> {
    let width_order = if pe_is_64bit {
        [true, false]
    } else {
        [false, true]
    };

    for is_64 in width_order {
        let hdr = if is_64 {
            CommonHeader::from_le_bytes_64(header_bytes)
        } else {
            CommonHeader::from_le_bytes(header_bytes)
        };
        let Ok(hdr) = hdr else {
            continue;
        };
        let preferred_unicode = detect_unicode(header_bytes, &hdr, is_64);
        let unicode_candidates: &[bool] = if is_64 {
            &[true]
        } else if preferred_unicode {
            &[true, false]
        } else {
            &[false, true]
        };
        for &unicode in unicode_candidates {
            if let Ok(parsed) = ParsedHeaderBlocks::parse(header_bytes, is_64, unicode) {
                return Ok((parsed, is_64, unicode));
            }
        }
    }

    let parsed = ParsedHeaderBlocks::parse(header_bytes, pe_is_64bit, true)?;
    Ok((parsed, pe_is_64bit, true))
}

fn detect_unicode(header_bytes: &[u8], header: &CommonHeader, is_64bit: bool) -> bool {
    if is_64bit {
        return true;
    }

    // 1. Exact section stride check (`NB_SECTIONS` immediately precedes `NB_ENTRIES`)
    let sec_blk = header.block(BlockKind::Sections);
    let ent_blk = header.block(BlockKind::Entries);
    if sec_blk.num > 0 && ent_blk.offset >= sec_blk.offset {
        let sec_span = (ent_blk.offset - sec_blk.offset) as usize;
        let count = sec_blk.num as usize;
        if sec_span == count.saturating_mul(SECTION_SIZE_UNICODE) {
            return true;
        }
        if sec_span == count.saturating_mul(SECTION_SIZE_ANSI) {
            return false;
        }
    }

    // 2. Check `NB_BGFONT` block size if present
    let bg_blk = header.block(BlockKind::BgFont);
    if header.has_bg_gradient() && bg_blk.offset != 0 {
        let rem = header_bytes.len().saturating_sub(bg_blk.offset as usize);
        if rem == BGFONT_SIZE_UNICODE {
            return true;
        }
        if rem == BGFONT_SIZE_ANSI {
            return false;
        }
    }

    // 3. Inspect `NB_STRINGS` leading NUL and UTF-16LE stride
    let str_off = header.block(BlockKind::Strings).offset as usize;
    if str_off < header_bytes.len() {
        let mut end = header_bytes.len();
        for kind in [BlockKind::LangTables, BlockKind::CtlColors, BlockKind::BgFont] {
            let off = header.block(kind).offset as usize;
            if off >= str_off && off < end {
                end = off;
            }
        }
        let strings = &header_bytes[str_off..end];
        if strings.len() >= 4
            && strings.len().is_multiple_of(2)
            && strings[0] == 0
            && strings[1] == 0
        {
            return true;
        }
        if strings.len() >= 2 && strings[0] == 0 && strings[1] != 0 {
            return false;
        }
    }

    true
}

fn summarize_blocks(
    parsed: &ParsedHeaderBlocks,
    string_table: &StringTable,
    unicode: bool,
) -> BlocksSummary {
    let default_lang_table = parsed.lang_tables.last();

    let strings_summary = StringsSummary {
        offset: parsed.header.block(BlockKind::Strings).offset,
        bytes: parsed.strings_raw.len(),
        string_count: count_strings_in_table(&parsed.strings_raw, unicode),
        unicode,
    };

    let lang_tables: Vec<LangTableSummary> = parsed
        .lang_tables
        .iter()
        .map(|lt| {
            let branding = lt
                .strings
                .first()
                .and_then(|&off| resolve_str_ref(off, Some(string_table), Some(lt)));
            let caption = lt
                .strings
                .get(1)
                .and_then(|&off| resolve_str_ref(off, Some(string_table), Some(lt)));
            let name = lt
                .strings
                .get(2)
                .and_then(|&off| resolve_str_ref(off, Some(string_table), Some(lt)));
            LangTableSummary {
                lang_id: lt.lang_id,
                dlg_offset: lt.dlg_offset,
                rtl: lt.rtl != 0,
                string_slots: lt.strings.len(),
                name,
                caption,
                branding,
            }
        })
        .collect();

    let pages: Vec<PageSummary> = parsed
        .pages
        .iter()
        .enumerate()
        .map(|(idx, page)| {
            let wndproc = match page.wndproc() {
                Some(PageWndProc::License) => "License".to_string(),
                Some(PageWndProc::SelCom) => "Components".to_string(),
                Some(PageWndProc::Dir) => "Directory".to_string(),
                Some(PageWndProc::InstFiles) => "InstFiles".to_string(),
                Some(PageWndProc::Uninst) => "UninstConfirm".to_string(),
                Some(PageWndProc::Completed) => "Completed".to_string(),
                Some(PageWndProc::Custom) => "Custom".to_string(),
                None => format!("Unknown({})", page.wndproc_id),
            };
            let caption = if page.caption != 0 {
                resolve_str_ref(page.caption, Some(string_table), default_lang_table)
            } else {
                None
            };
            PageSummary {
                index: idx,
                dlg_id: page.dlg_id,
                wndproc_id: page.wndproc_id,
                wndproc,
                flags: page.flags,
                prefunc: page.prefunc,
                showfunc: page.showfunc,
                leavefunc: page.leavefunc,
                caption,
            }
        })
        .collect();

    let sections: Vec<SectionSummary> = parsed
        .sections
        .iter()
        .enumerate()
        .map(|(idx, sec)| {
            let name = if sec.name_ptr != 0 {
                resolve_str_ref(sec.name_ptr, Some(string_table), default_lang_table)
                    .unwrap_or_default()
            } else {
                String::new()
            };
            SectionSummary {
                index: idx,
                name,
                name_ptr: sec.name_ptr,
                flags: sec.flags,
                flag_names: decode_section_flags(sec.flags),
                install_types: sec.install_types,
                code: sec.code,
                code_size: sec.code_size,
                size_kb: sec.size_kb,
            }
        })
        .collect();

    let mut opcode_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut has_write_uninstaller = false;
    for entry in &parsed.entries {
        if entry.which == Opcode::WriteUninstaller {
            has_write_uninstaller = true;
        }
        *opcode_counts
            .entry(entry.which.nsis_name().to_string())
            .or_insert(0) += 1;
    }
    let entries_summary = EntriesSummary {
        count: parsed.entries.len(),
        bytes: parsed.entries.len() * ENTRY_SIZE,
        has_write_uninstaller,
        opcode_counts,
    };

    BlocksSummary {
        pages,
        sections,
        entries: entries_summary,
        strings: strings_summary,
        lang_tables,
        ctl_colors: parsed.ctl_colors.clone(),
        bg_font: parsed.bg_font.clone(),
    }
}

fn count_strings_in_table(data: &[u8], unicode: bool) -> usize {
    if unicode {
        let mut count = 0usize;
        let mut i = 0usize;
        while i + 1 < data.len() {
            let start = i;
            while i + 1 < data.len() && !(data[i] == 0 && data[i + 1] == 0) {
                i += 2;
            }
            if i > start {
                count += 1;
            }
            i += 2;
        }
        count
    } else {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < data.len() {
            let start = i;
            while i < data.len() && data[i] != 0 {
                i += 1;
            }
            if i > start {
                count += 1;
            }
            i += 1;
        }
        count
    }
}

pub(crate) fn resolve_str_ref(
    raw_ref: i32,
    string_table: Option<&StringTable>,
    lang_table: Option<&LangTable>,
) -> Option<String> {
    resolve_str_ref_depth(raw_ref, string_table, lang_table, 0)
}

/// Extract all decoded non-empty strings from `NB_STRINGS` in table order (for `rsis diff`).
pub(crate) fn extract_all_strings(
    strings_raw: &[u8],
    string_table: &StringTable,
    lang_table: Option<&LangTable>,
    unicode: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if unicode {
        let mut i = 0usize;
        while i + 1 < strings_raw.len() {
            let start = i;
            while i + 1 < strings_raw.len() && !(strings_raw[i] == 0 && strings_raw[i + 1] == 0) {
                i += 2;
            }
            if i > start {
                let char_off = (start / 2) as i32;
                if let Some(s) = resolve_str_ref(char_off, Some(string_table), lang_table) {
                    out.push(s);
                }
            }
            i += 2;
        }
    } else {
        let mut i = 0usize;
        while i < strings_raw.len() {
            let start = i;
            while i < strings_raw.len() && strings_raw[i] != 0 {
                i += 1;
            }
            if i > start {
                let off = start as i32;
                if let Some(s) = resolve_str_ref(off, Some(string_table), lang_table) {
                    out.push(s);
                }
            }
            i += 1;
        }
    }
    out
}

fn resolve_str_ref_depth(
    raw_ref: i32,
    string_table: Option<&StringTable>,
    lang_table: Option<&LangTable>,
    depth: usize,
) -> Option<String> {
    if depth > 6 || raw_ref == 0 {
        return None;
    }
    if let Some(slot) = lang_str_tab_index(raw_ref) {
        let target = *lang_table?.strings.get(slot)?;
        return resolve_str_ref_depth(target, string_table, lang_table, depth + 1);
    }
    let st = string_table?;
    let tokens = st.get_tokens(raw_ref as u32).ok()?;
    let mut out = String::new();
    for tok in tokens {
        match tok {
            NsisToken::Literal(s) => out.push_str(&s),
            NsisToken::Var(idx) => {
                if let Some(name) = builtin_var_name(idx) {
                    out.push('$');
                    out.push_str(name);
                } else {
                    out.push_str(&format!("$var_{idx}"));
                }
            }
            NsisToken::Shell {
                current_user,
                all_users,
            } => {
                out.push_str(&format!("$SHELL({current_user},{all_users})"));
            }
            NsisToken::LangString(idx) => {
                let neg = -(idx as i32) - 1;
                if let Some(expanded) =
                    resolve_str_ref_depth(neg, string_table, lang_table, depth + 1)
                {
                    out.push_str(&expanded);
                } else {
                    out.push_str(&format!("$(lang#{idx})"));
                }
            }
        }
    }
    Some(out)
}

fn collect_callbacks(header: &CommonHeader, is_uninstall: bool) -> BTreeMap<String, i32> {
    const ALL_KINDS: &[CallbackKind] = &[
        CallbackKind::OnInit,
        CallbackKind::OnInstSuccess,
        CallbackKind::OnInstFailed,
        CallbackKind::OnUserAbort,
        CallbackKind::OnGuiInit,
        CallbackKind::OnGuiEnd,
        CallbackKind::OnMouseOverSection,
        CallbackKind::OnVerifyInstDir,
        CallbackKind::OnSelChange,
        CallbackKind::OnRebootFailed,
    ];
    let mut map = BTreeMap::new();
    for &kind in ALL_KINDS {
        let addr = header.callback(kind);
        if addr >= 0 {
            map.insert(callback_name(kind, is_uninstall).to_string(), addr);
        }
    }
    map
}

fn decode_common_flags(flags: u32) -> Vec<String> {
    let mut names = Vec::new();
    if (flags & CH_FLAGS_DETAILS_SHOWDETAILS) != 0 {
        names.push("SHOWDETAILS".into());
    }
    if (flags & CH_FLAGS_DETAILS_NEVERSHOW) != 0 {
        names.push("NEVERSHOW".into());
    }
    if (flags & CH_FLAGS_PROGRESS_COLORED) != 0 {
        names.push("PROGRESS_COLORED".into());
    }
    if (flags & CH_FLAGS_SILENT) != 0 {
        names.push("SILENT".into());
    }
    if (flags & CH_FLAGS_SILENT_LOG) != 0 {
        names.push("SILENT_LOG".into());
    }
    if (flags & CH_FLAGS_AUTO_CLOSE) != 0 {
        names.push("AUTO_CLOSE".into());
    }
    if (flags & CH_FLAGS_DIR_NO_SHOW) != 0 {
        names.push("DIR_NO_SHOW".into());
    }
    if (flags & CH_FLAGS_NO_ROOT_DIR) != 0 {
        names.push("NO_ROOT_DIR".into());
    }
    if (flags & CH_FLAGS_COMP_ONLY_ON_CUSTOM) != 0 {
        names.push("COMP_ONLY_ON_CUSTOM".into());
    }
    if (flags & CH_FLAGS_NO_CUSTOM) != 0 {
        names.push("NO_CUSTOM".into());
    }
    names
}

fn decode_section_flags(flags: u32) -> Vec<String> {
    let mut names = Vec::new();
    if (flags & SF_SELECTED) != 0 {
        names.push("SELECTED".into());
    }
    if (flags & SF_SECGRP) != 0 {
        names.push("SECGRP".into());
    }
    if (flags & SF_SECGRPEND) != 0 {
        names.push("SECGRPEND".into());
    }
    if (flags & SF_BOLD) != 0 {
        names.push("BOLD".into());
    }
    if (flags & SF_RO) != 0 {
        names.push("RO".into());
    }
    if (flags & SF_EXPAND) != 0 {
        names.push("EXPAND".into());
    }
    names
}

fn print_human_report(r: &InspectReport) {
    println!("=== RSIS Installer Inspection ===");
    println!("File:         {} ({} bytes)", r.path, r.file_size);

    println!("\n[PE Metadata]");
    println!(
        "  Format:     {} ({}), Subsystem: {}, ImageBase: 0x{:X}",
        r.pe.format, r.pe.machine, r.pe.subsystem, r.pe.image_base
    );
    let csum_status = if r.pe.full_checksum_valid {
        "valid (full)"
    } else if r.pe.stub_checksum_valid {
        "valid (stub)"
    } else if r.pe.checksum == 0 {
        "unset"
    } else {
        "mismatch"
    };
    println!(
        "  CheckSum:   0x{:08X} ({csum_status}), .ndata: {}",
        r.pe.checksum,
        if r.pe.has_ndata { "present" } else { "absent" }
    );
    println!(
        "  Sections:   {} ({})",
        r.pe.sections.len(),
        r.pe.sections
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );

    println!("\n[NSIS Overlay]");
    println!(
        "  Offset:     0x{:X} .. 0x{:X} (payload {} bytes)",
        r.overlay.overlay_offset, r.overlay.overlay_end, r.overlay.payload_size
    );
    println!(
        "  Flags:      0x{:08X} (uninstall={}, silent={}, crc={})",
        r.overlay.first_header_flags,
        r.overlay.is_uninstall,
        r.overlay.is_silent,
        if r.overlay.crc_forced {
            "force"
        } else if r.overlay.crc_enabled {
            "on"
        } else {
            "off"
        }
    );
    match (&r.overlay.crc32_hex, r.overlay.crc_verified) {
        (Some(hex), true) => println!("  CRC32:      {hex} (verified OK)"),
        (Some(hex), false) => {
            println!("  CRC32:      {hex} (MISMATCH - ignored via --ignore-crc)")
        }
        (None, _) => println!("  CRC32:      disabled"),
    }
    if r.overlay.has_trailing_data {
        println!(
            "  Trailing:   {} bytes after overlay (e.g., Authenticode signature)",
            r.overlay.trailing_data_bytes
        );
    }

    println!("\n[Compression & Header]");
    println!(
        "  Codec:      {} ({}), uncompressed header {} bytes",
        r.compression.codec,
        if r.compression.solid {
            "solid"
        } else {
            "non-solid"
        },
        r.compression.header_uncompressed_bytes
    );
    println!(
        "  Target:     {} (64-bit={}, unicode={})",
        r.header.target, r.header.is_64bit, r.header.unicode
    );
    if !r.header.flag_names.is_empty() {
        println!("  Flags:      {}", r.header.flag_names.join(" | "));
    }
    if let Some(ref dir) = r.header.install_dir {
        println!("  InstallDir: {dir}");
    }
    if !r.header.callbacks.is_empty() {
        let cbs: Vec<String> = r
            .header
            .callbacks
            .iter()
            .map(|(k, v)| format!("{k}@{v}"))
            .collect();
        println!("  Callbacks:  {}", cbs.join(", "));
    }

    println!("\n[Blocks]");
    println!("  Pages:      {}", r.blocks.pages.len());
    for p in &r.blocks.pages {
        println!(
            "    #{}: {} (dlg={}, flags=0x{:X}, pre={}, show={}, leave={})",
            p.index, p.wndproc, p.dlg_id, p.flags, p.prefunc, p.showfunc, p.leavefunc
        );
    }
    println!("  Sections:   {}", r.blocks.sections.len());
    for s in &r.blocks.sections {
        let label = if s.name.is_empty() {
            "<hidden>"
        } else {
            s.name.as_str()
        };
        println!(
            "    #{}: \"{}\" (code={}..+{}, size={} KiB, flags=[{}])",
            s.index,
            label,
            s.code,
            s.code_size,
            s.size_kb,
            s.flag_names.join(",")
        );
    }
    println!(
        "  Entries:    {} instruction(s) ({} bytes, uninstaller={})",
        r.blocks.entries.count, r.blocks.entries.bytes, r.blocks.entries.has_write_uninstaller
    );
    println!(
        "  Strings:    {} bytes ({} string(s), {})",
        r.blocks.strings.bytes,
        r.blocks.strings.string_count,
        if r.blocks.strings.unicode {
            "UTF-16LE"
        } else {
            "ANSI"
        }
    );
    println!(
        "  LangTables: {} table(s) ({} bytes each)",
        r.blocks.lang_tables.len(),
        r.header.langtable_size
    );
    for lt in &r.blocks.lang_tables {
        println!(
            "    LANGID {} (slots={}, rtl={}, name={:?}, caption={:?})",
            lt.lang_id,
            lt.string_slots,
            lt.rtl,
            lt.name.as_deref().unwrap_or(""),
            lt.caption.as_deref().unwrap_or("")
        );
    }
    println!("  CtlColors:  {}", r.blocks.ctl_colors.len());
    match &r.blocks.bg_font {
        Some(f) => println!(
            "  BgFont:     \"{}\" (height={}, weight={})",
            f.face_name, f.height, f.weight
        ),
        None => println!("  BgFont:     none"),
    }

    if let (Some(cnt), Some(total)) = (
        r.datablock.entry_count,
        r.datablock.total_uncompressed_bytes,
    ) {
        println!("\n[Datablock]");
        println!("  Entries:    {cnt} chunk(s), {total} uncompressed bytes");
    }

    if let Some(ref bd) = r.breakdown {
        print_human_breakdown(bd);
    }

    if let Some(ref disasm) = r.disassembly {
        print_human_disasm(disasm);
    }
}

fn add_label(labels: &mut BTreeMap<usize, Vec<String>>, idx: usize, label: String, max_len: usize) {
    if idx >= max_len {
        return;
    }
    let list = labels.entry(idx).or_default();
    if !list.contains(&label) {
        list.push(label);
    }
}

fn collect_disasm_labels(
    parsed: &ParsedHeaderBlocks,
    string_table: &StringTable,
    is_uninstall: bool,
) -> BTreeMap<usize, Vec<String>> {
    let mut labels: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let max_len = parsed.entries.len();
    let default_lt = parsed.lang_tables.last();

    // 1. Named callbacks (`.onInit`, `un.onInit`, etc.)
    for (name, addr) in collect_callbacks(&parsed.header, is_uninstall) {
        if addr >= 0 {
            add_label(&mut labels, addr as usize, name, max_len);
        }
    }

    // 2. Page callbacks (pre/show/leave)
    for (idx, page) in parsed.pages.iter().enumerate() {
        let kind = match page.wndproc() {
            Some(PageWndProc::License) => "license",
            Some(PageWndProc::SelCom) => "components",
            Some(PageWndProc::Dir) => "directory",
            Some(PageWndProc::InstFiles) => "instfiles",
            Some(PageWndProc::Uninst) => "uninstconfirm",
            Some(PageWndProc::Completed) => "completed",
            Some(PageWndProc::Custom) => "custom",
            None => "page",
        };
        if page.prefunc >= 0 {
            add_label(
                &mut labels,
                page.prefunc as usize,
                format!("page#{idx}_{kind}_pre"),
                max_len,
            );
        }
        if page.showfunc >= 0 {
            add_label(
                &mut labels,
                page.showfunc as usize,
                format!("page#{idx}_{kind}_show"),
                max_len,
            );
        }
        if page.leavefunc >= 0 {
            add_label(
                &mut labels,
                page.leavefunc as usize,
                format!("page#{idx}_{kind}_leave"),
                max_len,
            );
        }
    }

    // 3. Sections (skip group markers without bodies)
    for (idx, sec) in parsed.sections.iter().enumerate() {
        if (sec.flags & (SF_SECGRP | SF_SECGRPEND)) != 0 || sec.code < 0 {
            continue;
        }
        let sec_name = if sec.name_ptr != 0 {
            resolve_str_ref(sec.name_ptr, Some(string_table), default_lt).unwrap_or_default()
        } else {
            String::new()
        };
        let label = if sec_name.is_empty() {
            format!("section#{idx}")
        } else {
            format!("section#{idx} {sec_name:?}")
        };
        add_label(&mut labels, sec.code as usize, label, max_len);
    }

    // 4. Static call targets (`EW_CALL`)
    for entry in &parsed.entries {
        if entry.which == Opcode::Call && entry.offsets[0] > 0 {
            let target = (entry.offsets[0] - 1) as usize;
            if !labels.contains_key(&target) {
                let kind = if entry.offsets[1] != 0 {
                    format!("label_{target}")
                } else {
                    format!("func_{target}")
                };
                add_label(&mut labels, target, kind, max_len);
            }
        }
    }

    // 5. Static jump targets
    for entry in &parsed.entries {
        let jump_slots: &[i32] = match entry.which {
            Opcode::Nop => &entry.offsets[0..1],
            Opcode::IfFileExists | Opcode::IsWindow => &entry.offsets[1..3],
            Opcode::IfFlag => &entry.offsets[0..2],
            Opcode::StrCmp => &entry.offsets[2..4],
            Opcode::IntCmp => &entry.offsets[2..5],
            Opcode::MessageBox => &[entry.offsets[3], entry.offsets[5]],
            _ => &[],
        };
        for &raw in jump_slots {
            if raw > 0 {
                let target = (raw - 1) as usize;
                if !labels.contains_key(&target) {
                    add_label(&mut labels, target, format!("L_{target}"), max_len);
                }
            }
        }
    }

    labels
}

fn format_var_idx(idx: i32) -> String {
    if idx < 0 {
        return "<none>".to_string();
    }
    if let Ok(u) = u16::try_from(idx) {
        if let Some(name) = builtin_var_name(u) {
            return format!("${name}");
        }
    }
    format!("$var_{idx}")
}

fn truncate_display_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

fn format_str_operand(raw: i32, st: &StringTable, lt: Option<&LangTable>) -> String {
    if raw == 0 {
        return "\"\"".to_string();
    }
    if let Some(slot) = lang_str_tab_index(raw) {
        return match resolve_str_ref(raw, Some(st), lt) {
            Some(resolved) => format!("$(lang#{slot}:{:?})", truncate_display_str(&resolved, 96)),
            None => format!("$(lang#{slot})"),
        };
    }
    match resolve_str_ref(raw, Some(st), lt) {
        Some(resolved) => format!("{:?}", truncate_display_str(&resolved, 96)),
        None => format!("str@{raw}"),
    }
}

fn format_jump_operand(raw: i32, labels: &BTreeMap<usize, Vec<String>>) -> String {
    if raw == 0 {
        "<next>".to_string()
    } else if raw > 0 {
        let target = (raw - 1) as usize;
        if let Some(lbls) = labels.get(&target) {
            format!("@{target} ({})", lbls[0])
        } else {
            format!("@{target}")
        }
    } else {
        format_var_idx(-raw - 1)
    }
}

fn format_flag_id(id: i32) -> String {
    if let Ok(u) = u32::try_from(id) {
        if let Some(flag) = ExecFlagId::from_u32(u) {
            return format!("{flag:?}");
        }
    }
    format!("flag#{id}")
}

fn format_reg_root(raw: i32) -> String {
    let bits = raw as u32;
    let view = if (bits & REGROOTVIEW64) != 0 {
        "64"
    } else if (bits & REGROOTVIEW32) != 0 {
        "32"
    } else {
        ""
    };
    let base = bits & !(REGROOTVIEW32 | REGROOTVIEW64);
    let name = match base {
        0 => "SHCTX",
        0x8000_0000 => "HKCR",
        0x8000_0001 => "HKCU",
        0x8000_0002 => "HKLM",
        0x8000_0003 => "HKU",
        0x8000_0004 => "HKPD",
        0x8000_0005 => "HKCC",
        0x8000_0006 => "HKDD",
        _ => return format!("0x{bits:08X}"),
    };
    format!("{name}{view}")
}

fn format_db_offset(off: i32, chunk_map: &BTreeMap<u32, &DatablockChunkInfo>) -> String {
    if off < 0 {
        return format!("db@{off}");
    }
    let u = off as u32;
    if let Some(chunk) = chunk_map.get(&u) {
        match chunk.stored_payload_bytes {
            Some(stored) => format!(
                "db@0x{u:X} ({}={} B, raw={} B)",
                if chunk.compressed { "comp" } else { "stored" },
                stored,
                chunk.uncompressed_bytes
            ),
            None => format!("db@0x{u:X} (raw={} B)", chunk.uncompressed_bytes),
        }
    } else {
        format!("db@0x{u:X}")
    }
}

fn format_intop_kind(code: i32) -> &'static str {
    match code {
        0 => "+",
        1 => "-",
        2 => "*",
        3 => "/",
        4 => "|",
        5 => "&",
        6 => "^",
        7 => "!",
        8 => "||",
        9 => "&&",
        10 => "%",
        11 => "<<",
        12 => ">>",
        13 => ">>>",
        _ => "?",
    }
}

fn disassemble_entry_operands(
    entry: &Entry,
    st: &StringTable,
    lt: Option<&LangTable>,
    labels: &BTreeMap<usize, Vec<String>>,
    chunk_map: &BTreeMap<u32, &DatablockChunkInfo>,
) -> String {
    let o = entry.offsets;
    let s = |v: i32| format_str_operand(v, st, lt);
    let j = |v: i32| format_jump_operand(v, labels);
    let v = format_var_idx;
    let db = |off: i32| format_db_offset(off, chunk_map);

    match entry.which {
        Opcode::Ret | Opcode::Quit | Opcode::BringToFront => String::new(),
        Opcode::Nop => {
            if o[0] == 0 {
                String::new()
            } else {
                format!("goto {}", j(o[0]))
            }
        }
        Opcode::Abort => {
            if o[0] == 0 {
                String::new()
            } else {
                format!("msg={}", s(o[0]))
            }
        }
        Opcode::Call => {
            if o[1] != 0 {
                format!("target={} [label]", j(o[0]))
            } else {
                format!("target={}", j(o[0]))
            }
        }
        Opcode::UpdateText => format!("text={} flag={}", s(o[0]), o[1]),
        Opcode::Sleep => format!("ms={}", s(o[0])),
        Opcode::ChDetailsView => format!("list={} button={}", o[0], o[1]),
        Opcode::SetFileAttributes => format!("file={} attrs=0x{:X}", s(o[0]), o[1]),
        Opcode::CreateDir => {
            let mut out = format!("path={} set_out_path={}", s(o[0]), o[1] != 0);
            if o[2] != 0 {
                out.push_str(" restrict_acl=true");
            }
            out
        }
        Opcode::IfFileExists => {
            format!("path={} exists={} not_exists={}", s(o[0]), j(o[1]), j(o[2]))
        }
        Opcode::SetFlag => {
            if o[2] == 1 {
                format!("flag={} <restore>", format_flag_id(o[0]))
            } else {
                format!("flag={} val={}", format_flag_id(o[0]), s(o[1]))
            }
        }
        Opcode::IfFlag => format!(
            "flag={} on={} off={} mask=0x{:X}",
            format_flag_id(o[2]),
            j(o[0]),
            j(o[1]),
            o[3]
        ),
        Opcode::GetFlag => format!("out={} flag={}", v(o[0]), format_flag_id(o[1])),
        Opcode::Rename => format!("src={} dst={} rebootok={}", s(o[0]), s(o[1]), o[2] != 0),
        Opcode::GetFullPathName => {
            format!("out={} in={} lfn={}", v(o[1]), s(o[0]), o[2] != 0)
        }
        Opcode::SearchPath => format!("out={} file={}", v(o[0]), s(o[1])),
        Opcode::GetTempFileName => format!("out={} dir={}", v(o[0]), s(o[1])),
        Opcode::ExtractFile => format!(
            "file={} {} overwrite={}",
            s(o[1]),
            db(o[2]),
            o[0] & 0x7
        ),
        Opcode::DeleteFile => format!("file={} flags=0x{:X}", s(o[0]), o[1]),
        Opcode::MessageBox => format!(
            "flags=0x{:X} text={} ret1={}->{} ret2={}->{}",
            o[0],
            s(o[1]),
            o[2],
            j(o[3]),
            o[4],
            j(o[5])
        ),
        Opcode::RmDir => format!("path={} flags=0x{:X}", s(o[0]), o[1]),
        Opcode::StrLen => format!("out={} in={}", v(o[0]), s(o[1])),
        Opcode::AssignVar => {
            let mut out = format!("dst={} val={}", v(o[0]), s(o[1]));
            if o[2] != 0 {
                out.push_str(&format!(" maxlen={}", s(o[2])));
            }
            if o[3] != 0 {
                out.push_str(&format!(" start={}", s(o[3])));
            }
            out
        }
        Opcode::StrCmp => format!(
            "a={} b={} eq={} ne={} case_sensitive={}",
            s(o[0]),
            s(o[1]),
            j(o[2]),
            j(o[3]),
            o[4] != 0
        ),
        Opcode::ReadEnvStr => format!(
            "out={} str={} read_mode={}",
            v(o[0]),
            s(o[1]),
            o[2] != 0
        ),
        Opcode::IntCmp => format!(
            "a={} b={} eq={} lt={} gt={} flags=0x{:X}",
            s(o[0]),
            s(o[1]),
            j(o[2]),
            j(o[3]),
            j(o[4]),
            o[5]
        ),
        Opcode::IntOp => format!(
            "out={} a={} op={} b={}",
            v(o[0]),
            s(o[1]),
            format_intop_kind(o[3]),
            s(o[2])
        ),
        Opcode::IntFmt => format!(
            "out={} fmt={} in={} is64={}",
            v(o[0]),
            s(o[1]),
            s(o[2]),
            o[3] != 0
        ),
        Opcode::PushPop => {
            if o[2] != 0 {
                format!("exch depth={}", o[2])
            } else if o[1] != 0 {
                format!("pop {}", v(o[0]))
            } else {
                format!("push {}", s(o[0]))
            }
        }
        Opcode::FindWindow => format!(
            "out={} class={} title={} parent={} after={}",
            v(o[0]),
            s(o[1]),
            s(o[2]),
            s(o[3]),
            s(o[4])
        ),
        Opcode::SendMessage => format!(
            "out={} hwnd={} msg={} wp={} lp={} flags=0x{:X}",
            v(o[0]),
            s(o[1]),
            s(o[2]),
            s(o[3]),
            s(o[4]),
            o[5]
        ),
        Opcode::IsWindow => format!("hwnd={} yes={} no={}", s(o[0]), j(o[1]), j(o[2])),
        Opcode::GetDlgItem => format!("out={} dlg={} item={}", v(o[0]), s(o[1]), s(o[2])),
        Opcode::SetCtlColors => format!("hwnd={} ctlcolors_off=0x{:X}", s(o[0]), o[1]),
        Opcode::LoadAndSetImage => {
            let flags = o[3] as u32;
            let img = if (flags & LASIF_STRID) != 0 {
                s(o[1])
            } else {
                format!("#{}", o[1])
            };
            let ctrl = if (flags & LASIF_HWND) != 0 {
                s(o[2])
            } else {
                format!("#{}", o[2])
            };
            format!("out={} img={img} ctrl={ctrl} flags=0x{flags:X}", v(o[0]))
        }
        Opcode::CreateFont => format!(
            "out={} face={} h={} w={} flags=0x{:X}",
            v(o[0]),
            s(o[1]),
            s(o[2]),
            s(o[3]),
            o[4]
        ),
        Opcode::ShowWindow => format!(
            "hwnd={} state={} hide={} enable={}",
            s(o[0]),
            s(o[1]),
            o[2] != 0,
            o[3] != 0
        ),
        Opcode::ShellExec => format!(
            "verb={} file={} params={} show={} mask=0x{:X}",
            s(o[0]),
            s(o[1]),
            s(o[2]),
            o[3],
            o[4]
        ),
        Opcode::Execute => format!("cmd={} out={} wait={}", s(o[0]), v(o[1]), o[2] != 0),
        Opcode::GetFileTime => format!("hi={} lo={} file={}", v(o[0]), v(o[1]), s(o[2])),
        Opcode::GetDllVersion => format!(
            "hi={} lo={} file={} pv={}",
            v(o[0]),
            v(o[1]),
            s(o[2]),
            o[3]
        ),
        Opcode::RegisterDll => format!(
            "dll={} func={} mode={} no_unload={}",
            s(o[0]),
            s(o[1]),
            o[2],
            o[3] != 0
        ),
        Opcode::CreateShortcut => format!(
            "link={} target={} params={} icon={}",
            s(o[0]),
            s(o[1]),
            s(o[2]),
            s(o[3])
        ),
        Opcode::CopyFiles => format!("src={} dst={} flags=0x{:X}", s(o[0]), s(o[1]), o[2]),
        Opcode::Reboot => format!("magic=0x{:08X}", o[0] as u32),
        Opcode::WriteIni => format!(
            "sec={} key={} val={} file={}",
            s(o[0]),
            s(o[1]),
            s(o[2]),
            s(o[3])
        ),
        Opcode::ReadIniStr => format!(
            "out={} sec={} key={} file={}",
            v(o[0]),
            s(o[1]),
            s(o[2]),
            s(o[3])
        ),
        Opcode::DelReg => format!(
            "root={} key={} val={} flags=0x{:X}",
            format_reg_root(o[1]),
            s(o[2]),
            s(o[3]),
            o[4]
        ),
        Opcode::WriteReg => {
            let val = if o[4] == 3 { db(o[3]) } else { s(o[3]) };
            format!(
                "root={} key={} name={} val={} type={}",
                format_reg_root(o[0]),
                s(o[1]),
                s(o[2]),
                val,
                o[5]
            )
        }
        Opcode::ReadRegStr => format!(
            "out={} root={} key={} name={} dword={}",
            v(o[0]),
            format_reg_root(o[1]),
            s(o[2]),
            s(o[3]),
            o[4] != 0
        ),
        Opcode::RegEnum => format!(
            "out={} root={} key={} idx={} keys={}",
            v(o[0]),
            format_reg_root(o[1]),
            s(o[2]),
            s(o[3]),
            o[4] != 0
        ),
        Opcode::FClose => format!("handle={}", v(o[0])),
        Opcode::FOpen => format!(
            "out={} file={} access=0x{:X} disp={}",
            v(o[0]),
            s(o[3]),
            o[1],
            o[2]
        ),
        Opcode::FPuts => format!("handle={} data={} byte={}", v(o[0]), s(o[1]), o[2] != 0),
        Opcode::FGets => format!(
            "handle={} out={} maxlen={} byte={}",
            v(o[0]),
            v(o[1]),
            s(o[2]),
            o[3] != 0
        ),
        Opcode::FSeek => format!(
            "handle={} pos_out={} off={} mode={}",
            v(o[0]),
            v(o[1]),
            s(o[2]),
            o[3]
        ),
        Opcode::FindClose => format!("handle={}", v(o[0])),
        Opcode::FindNext => format!("out={} handle={}", v(o[0]), v(o[1])),
        Opcode::FindFirst => format!("out={} handle_out={} spec={}", v(o[0]), v(o[1]), s(o[2])),
        Opcode::WriteUninstaller => {
            format!("name={} {} icon_size={}", s(o[0]), db(o[1]), o[2])
        }
        Opcode::SectionSet => match o[2] {
            0 | 1 | 2 | 5 => format!("sec={} out={} get_op={}", s(o[0]), v(o[1]), o[2]),
            -1 => format!("sec={} text={} set_op=-1", s(o[0]), s(o[4])),
            _ => format!("sec={} val={} set_op={}", s(o[0]), s(o[1]), o[2]),
        },
        Opcode::InstTypeSet => {
            if o[2] == 0 {
                format!("idx={} out={} cur={}", s(o[0]), v(o[1]), o[3] != 0)
            } else {
                format!("idx={} text={} cur={}", s(o[0]), s(o[1]), o[3] != 0)
            }
        }
        Opcode::GetOsInfo => format!("out={} arg={} op={}", v(o[1]), s(o[2]), o[3]),
        Opcode::LockWindow => format!("lock={}", o[0] == 0),
        Opcode::FPutWs => format!(
            "handle={} data={} word={} bom={}",
            v(o[0]),
            s(o[1]),
            o[2] != 0,
            o[3] != 0
        ),
        Opcode::FGetWs => format!(
            "handle={} out={} maxlen={} word={}",
            v(o[0]),
            v(o[1]),
            s(o[2]),
            o[3] != 0
        ),
        Opcode::InvalidOpcode
        | Opcode::ReservedOpcode
        | Opcode::GetLabelAddr
        | Opcode::GetFunctionAddr => format!("{o:?}"),
    }
}

fn disassemble_entries(
    parsed: &ParsedHeaderBlocks,
    string_table: &StringTable,
    is_uninstall: bool,
    chunks: &[DatablockChunkInfo],
) -> Vec<DisasmEntry> {
    let labels = collect_disasm_labels(parsed, string_table, is_uninstall);
    let default_lt = parsed.lang_tables.last();
    let chunk_map: BTreeMap<u32, &DatablockChunkInfo> =
        chunks.iter().map(|c| (c.offset, c)).collect();

    parsed
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| DisasmEntry {
            index,
            labels: labels.get(&index).cloned().unwrap_or_default(),
            opcode: entry.which.nsis_name().to_string(),
            operands: disassemble_entry_operands(entry, string_table, default_lt, &labels, &chunk_map),
            raw_offsets: entry.offsets,
        })
        .collect()
}

fn compute_breakdown(
    total_file_bytes: usize,
    pe: &PeSummary,
    size_of_headers: u32,
    overlay: &OverlaySummary,
    decomp: &DecompressedHeader,
    parsed: &ParsedHeaderBlocks,
    string_table: &StringTable,
) -> BreakdownSummary {
    let pe_rsrc_bytes = pe
        .sections
        .iter()
        .find(|s| s.name == ".rsrc")
        .map(|s| s.raw_size as usize)
        .unwrap_or(pe.resource_dir_size as usize);

    let pe_raw_end = pe
        .sections
        .iter()
        .map(|s| s.raw_offset.saturating_add(s.raw_size) as usize)
        .max()
        .unwrap_or(size_of_headers as usize)
        .min(overlay.overlay_offset);

    let alignment_padding_bytes = overlay.overlay_offset.saturating_sub(pe_raw_end);
    let pe_stub_code_bytes = pe_raw_end.saturating_sub(pe_rsrc_bytes);

    let first_header_bytes = FIRST_HEADER_SIZE;
    let crc32_bytes = if overlay.crc32.is_some() {
        CRC32_TRAILER_SIZE
    } else {
        0
    };

    let header_common_bytes = if decomp.is_64bit {
        COMMON_HEADER_SIZE_64
    } else {
        COMMON_HEADER_SIZE
    };
    let header_pages_bytes = parsed.pages.len() * PAGE_SIZE;
    let header_sections_bytes = parsed.sections.len() * Section::serialized_size(decomp.unicode);
    let header_entries_bytes = parsed.entries.len() * ENTRY_SIZE;
    let header_strings_bytes = parsed.strings_raw.len();
    let header_lang_tables_bytes =
        parsed.lang_tables.len() * (parsed.header.langtable_size as usize);
    let header_ctl_colors_bytes = parsed.ctl_colors.len()
        * if decomp.is_64bit {
            CTLCOLORS_SIZE_64
        } else {
            CTLCOLORS_SIZE_32
        };
    let header_bg_font_bytes = if parsed.bg_font.is_some() {
        BgFont::serialized_size(decomp.unicode)
    } else {
        0
    };

    let datablock_stored_bytes = decomp
        .header_compressed_bytes
        .map(|hdr_comp| overlay.payload_size.saturating_sub(hdr_comp));
    let datablock_uncompressed_bytes = decomp.datablock_uncompressed_bytes.unwrap_or(0);
    let total_uncompressed_payload_bytes =
        (decomp.header_uncompressed_bytes as u64).saturating_add(datablock_uncompressed_bytes);

    let chunk_index_by_offset: BTreeMap<u32, usize> = decomp
        .datablock_chunks
        .iter()
        .enumerate()
        .map(|(i, c)| (c.offset, i))
        .collect();

    // Embedded uninstaller (inferred from `EW_WRITEUNINSTALLER`)
    let mut embedded_uninstaller: Option<UninstallerBreakdown> = None;
    for entry in &parsed.entries {
        if entry.which == Opcode::WriteUninstaller && entry.offsets[1] >= 0 {
            let off = entry.offsets[1] as u32;
            let icon_size = entry.offsets[2];
            if let Some(&chunk_idx) = chunk_index_by_offset.get(&off) {
                let first_chunk = &decomp.datablock_chunks[chunk_idx];
                let (chunk_count, stored_bytes, uncompressed_bytes) = if icon_size > 0 {
                    if let Some(second_chunk) = decomp.datablock_chunks.get(chunk_idx + 1) {
                        let stored = match (
                            first_chunk.stored_total_bytes,
                            second_chunk.stored_total_bytes,
                        ) {
                            (Some(a), Some(b)) => Some((a as u64).saturating_add(b as u64)),
                            _ => None,
                        };
                        (
                            2,
                            stored,
                            first_chunk
                                .uncompressed_bytes
                                .saturating_add(second_chunk.uncompressed_bytes),
                        )
                    } else {
                        (
                            1,
                            first_chunk.stored_total_bytes.map(u64::from),
                            first_chunk.uncompressed_bytes,
                        )
                    }
                } else {
                    (
                        1,
                        first_chunk.stored_total_bytes.map(u64::from),
                        first_chunk.uncompressed_bytes,
                    )
                };
                embedded_uninstaller = Some(UninstallerBreakdown {
                    datablock_offset: off,
                    icon_patch_bytes: icon_size,
                    chunk_count,
                    stored_bytes,
                    uncompressed_bytes,
                });
                break;
            }
        }
    }

    // Per-file breakdown & deduplication savings inferred from `EW_EXTRACTFILE`
    let default_lt = parsed.lang_tables.last();
    let mut seen_offsets: HashSet<u32> = HashSet::new();
    let mut files: Vec<FileBreakdownEntry> = Vec::new();
    let mut dedup_reference_count = 0usize;
    let mut dedup_saved_uncompressed_bytes = 0u64;
    let mut dedup_saved_stored_bytes_acc = 0u64;
    let has_stored_sizes = !decomp.solid;

    for (entry_index, entry) in parsed.entries.iter().enumerate() {
        if entry.which != Opcode::ExtractFile || entry.offsets[2] < 0 {
            continue;
        }
        let off = entry.offsets[2] as u32;
        let filename = resolve_str_ref(entry.offsets[1], Some(string_table), default_lt)
            .unwrap_or_else(|| format!("str@{}", entry.offsets[1]));
        let chunk = chunk_index_by_offset
            .get(&off)
            .and_then(|&idx| decomp.datablock_chunks.get(idx));
        let deduplicated = !seen_offsets.insert(off);
        if deduplicated {
            dedup_reference_count += 1;
            if let Some(ch) = chunk {
                dedup_saved_uncompressed_bytes =
                    dedup_saved_uncompressed_bytes.saturating_add(ch.uncompressed_bytes);
                if let Some(st) = ch.stored_total_bytes {
                    dedup_saved_stored_bytes_acc =
                        dedup_saved_stored_bytes_acc.saturating_add(st as u64);
                }
            }
        }
        files.push(FileBreakdownEntry {
            entry_index,
            filename,
            datablock_offset: off,
            compressed_bytes: chunk.and_then(|c| c.stored_payload_bytes.map(u64::from)),
            stored_total_bytes: chunk.and_then(|c| c.stored_total_bytes.map(u64::from)),
            chunk_compressed: chunk.is_some_and(|c| c.compressed),
            uncompressed_bytes: chunk.map(|c| c.uncompressed_bytes),
            deduplicated,
        });
    }

    BreakdownSummary {
        total_file_bytes,
        pe_stub_code_bytes,
        pe_rsrc_bytes,
        alignment_padding_bytes,
        first_header_bytes,
        header_compressed_bytes: decomp.header_compressed_bytes,
        header_uncompressed_bytes: decomp.header_uncompressed_bytes,
        header_common_bytes,
        header_pages_bytes,
        header_sections_bytes,
        header_entries_bytes,
        header_strings_bytes,
        header_lang_tables_bytes,
        header_ctl_colors_bytes,
        header_bg_font_bytes,
        datablock_stored_bytes,
        datablock_uncompressed_bytes,
        payload_compressed_bytes: overlay.payload_size,
        total_uncompressed_payload_bytes,
        crc32_bytes,
        trailing_data_bytes: overlay.trailing_data_bytes,
        embedded_uninstaller,
        files,
        dedup_reference_count,
        dedup_saved_uncompressed_bytes,
        dedup_saved_stored_bytes: if has_stored_sizes {
            Some(dedup_saved_stored_bytes_acc)
        } else {
            None
        },
    }
}

fn print_human_breakdown(bd: &BreakdownSummary) {
    let total = bd.total_file_bytes.max(1) as f64;
    let pct = |bytes: u64| (bytes as f64 / total) * 100.0;

    println!("\n[Breakdown]");
    println!(
        "  PE stub code:   {:>10} B ({:5.1}%)",
        bd.pe_stub_code_bytes,
        pct(bd.pe_stub_code_bytes as u64)
    );
    println!(
        "  PE .rsrc:       {:>10} B ({:5.1}%)",
        bd.pe_rsrc_bytes,
        pct(bd.pe_rsrc_bytes as u64)
    );
    println!(
        "  PE alignment:   {:>10} B ({:5.1}%)",
        bd.alignment_padding_bytes,
        pct(bd.alignment_padding_bytes as u64)
    );
    println!(
        "  FirstHeader:    {:>10} B",
        bd.first_header_bytes
    );
    match bd.header_compressed_bytes {
        Some(comp) => println!(
            "  Header:         {:>10} B compressed ({} B uncompressed)",
            comp, bd.header_uncompressed_bytes
        ),
        None => println!(
            "  Header:         {:>10} B uncompressed (inside solid stream)",
            bd.header_uncompressed_bytes
        ),
    }
    println!(
        "    CommonHeader: {:>10} B | Pages: {} B | Sections: {} B | Entries: {} B",
        bd.header_common_bytes,
        bd.header_pages_bytes,
        bd.header_sections_bytes,
        bd.header_entries_bytes
    );
    println!(
        "    NB_STRINGS:   {:>10} B | NB_LANGTABLES: {} B | CtlColors: {} B | BgFont: {} B",
        bd.header_strings_bytes,
        bd.header_lang_tables_bytes,
        bd.header_ctl_colors_bytes,
        bd.header_bg_font_bytes
    );
    match bd.datablock_stored_bytes {
        Some(stored) => println!(
            "  Datablock:      {:>10} B stored ({} B uncompressed)",
            stored, bd.datablock_uncompressed_bytes
        ),
        None => println!(
            "  Datablock:      {:>10} B uncompressed (inside solid stream)",
            bd.datablock_uncompressed_bytes
        ),
    }
    if let Some(ref uninst) = bd.embedded_uninstaller {
        match uninst.stored_bytes {
            Some(stored) => println!(
                "  Uninstaller:    {:>10} B stored ({} B uncompressed, {} chunk(s), db@0x{:X})",
                stored, uninst.uncompressed_bytes, uninst.chunk_count, uninst.datablock_offset
            ),
            None => println!(
                "  Uninstaller:    {:>10} B uncompressed ({} chunk(s), db@0x{:X})",
                uninst.uncompressed_bytes, uninst.chunk_count, uninst.datablock_offset
            ),
        }
    } else {
        println!("  Uninstaller:    none");
    }
    if bd.crc32_bytes > 0 || bd.trailing_data_bytes > 0 {
        println!(
            "  Trailer:        {:>10} B (CRC32 {} B, trailing {} B)",
            bd.crc32_bytes + bd.trailing_data_bytes,
            bd.crc32_bytes,
            bd.trailing_data_bytes
        );
    }
    if bd.total_uncompressed_payload_bytes > 0 {
        let ratio = (bd.payload_compressed_bytes as f64
            / bd.total_uncompressed_payload_bytes as f64)
            * 100.0;
        let saved = bd
            .total_uncompressed_payload_bytes
            .saturating_sub(bd.payload_compressed_bytes as u64);
        println!(
            "  Payload ratio:  {} B / {} B ({:.1}%, saved {} B)",
            bd.payload_compressed_bytes, bd.total_uncompressed_payload_bytes, ratio, saved
        );
    }
    if !bd.files.is_empty() {
        println!("  Extracted files ({}):", bd.files.len());
        for f in &bd.files {
            let dedup_tag = if f.deduplicated { " [DEDUP]" } else { "" };
            let raw_str = f
                .uncompressed_bytes
                .map(|n| format!("{n} B"))
                .unwrap_or_else(|| "?".to_string());
            let comp_str = match f.compressed_bytes {
                Some(c) if f.chunk_compressed => format!("{c} B comp"),
                Some(c) => format!("{c} B raw"),
                None => "solid".to_string(),
            };
            println!(
                "    @{:04} {:?} -> db@0x{:X} ({comp_str} / {raw_str}){dedup_tag}",
                f.entry_index, f.filename, f.datablock_offset
            );
        }
        if bd.dedup_reference_count > 0 {
            match bd.dedup_saved_stored_bytes {
                Some(saved_stored) => println!(
                    "  Dedup savings:  {} duplicate file ref(s), saved {} B uncompressed ({} B stored)",
                    bd.dedup_reference_count, bd.dedup_saved_uncompressed_bytes, saved_stored
                ),
                None => println!(
                    "  Dedup savings:  {} duplicate file ref(s), saved {} B uncompressed",
                    bd.dedup_reference_count, bd.dedup_saved_uncompressed_bytes
                ),
            }
        }
    }
    println!("  Total EXE:      {:>10} B", bd.total_file_bytes);
}

fn print_human_disasm(disasm: &[DisasmEntry]) {
    println!("\n[Disassembly] ({} instruction(s))", disasm.len());
    for entry in disasm {
        for lbl in &entry.labels {
            println!("  {lbl}:");
        }
        if entry.operands.is_empty() {
            println!("    {:04}: {}", entry.index, entry.opcode);
        } else {
            println!(
                "    {:04}: {} {}",
                entry.index, entry.opcode, entry.operands
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompress_auto_rejects_header_over_64_mib_cap() {
        let err = decompress_and_parse_auto(&[0u8; 16], MAX_INSPECT_HEADER_BYTES + 1, false)
            .err()
            .expect("expected 64 MiB cap error");
        let msg = err.to_string();
        assert!(
            msg.contains("64 MiB"),
            "expected 64 MiB safety cap error, got: {msg}"
        );
    }
}
