//! `rsis inspect <installer.exe> [--json] [--ignore-crc]` binary inspector.
//!
//! Parses PE metadata (`rsis::pe::PeFile`), locates and verifies the NSIS overlay & CRC32
//! (`rsis::format::parse_installer_overlay`), auto-detects compression codec and framing while
//! streaming datablock lengths with constant memory, and decodes `CommonHeader` plus all blocks
//! via `rsis::format::ParsedHeaderBlocks::parse`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use crate::compress::{
    decompress_chunk_with_consumed, parse_chunk_header, CompressionMethod, NsisDecoder,
    SolidStreamReader, COMPRESSED_FLAG,
};
use crate::format::{
    builtin_var_name, lang_str_tab_index, parse_installer_overlay, BgFont, BlockKind, CallbackKind,
    CommonHeader, CtlColors, FirstHeader, FormatError, LangTable, NsisToken, Opcode, PageWndProc,
    ParsedHeaderBlocks, ParsedOverlay, StringTable, BGFONT_SIZE_ANSI, BGFONT_SIZE_UNICODE,
    CH_FLAGS_AUTO_CLOSE, CH_FLAGS_COMP_ONLY_ON_CUSTOM, CH_FLAGS_DETAILS_NEVERSHOW,
    CH_FLAGS_DETAILS_SHOWDETAILS, CH_FLAGS_DIR_NO_SHOW, CH_FLAGS_NO_CUSTOM, CH_FLAGS_NO_ROOT_DIR,
    CH_FLAGS_PROGRESS_COLORED, CH_FLAGS_SILENT, CH_FLAGS_SILENT_LOG, CRC32_TRAILER_SIZE,
    ENTRY_SIZE, FH_FLAGS_FORCE_CRC, FIRST_HEADER_SIZE, OVERLAY_ALIGNMENT, SECTION_SIZE_ANSI,
    SECTION_SIZE_UNICODE, SF_BOLD, SF_EXPAND, SF_RO, SF_SECGRP, SF_SECGRPEND, SF_SELECTED,
};
use crate::ir::callback_name;
use crate::pe::{
    calculate_pe_checksum, Machine, PeFile, PeFormat, IMAGE_DIRECTORY_ENTRY_RESOURCE,
};
use serde::Serialize;

use crate::cli::args::InspectArgs;
use crate::cli::error::{CliError, Result};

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

/// Execute `rsis inspect <installer.exe> [--json] [--ignore-crc]`.
pub fn run_inspect(args: InspectArgs) -> Result<()> {
    if !args.installer.is_file() {
        return Err(CliError::InputNotFound(args.installer));
    }

    let report = inspect_file_with_options(&args.installer, args.ignore_crc)?;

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

    // 2. Locate NSIS overlay and verify CRC32 (unless `--ignore-crc` is set)
    let (overlay, crc_verified) = parse_overlay_maybe_ignore_crc(&bytes, ignore_crc)?;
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

    // 3. Decompress header, parse via `ParsedHeaderBlocks::parse`, and stream datablock stats
    let decomp =
        decompress_and_parse_auto(payload_slice, fh.length_of_header as usize, pe_is_64bit)?;
    let parsed = decomp.parsed;
    let is_64bit = decomp.is_64bit;
    let unicode = decomp.unicode;

    let target = match (is_64bit, unicode) {
        (true, _) => "amd64-unicode",
        (false, true) => "x86-unicode",
        (false, false) => "x86-ansi",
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

    let blocks = summarize_blocks(&parsed, &string_table, unicode);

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

    Ok(InspectReport {
        path: path.display().to_string(),
        file_size: bytes.len(),
        pe: pe_summary,
        overlay: overlay_summary,
        compression: compression_summary,
        header: header_summary,
        blocks,
        datablock: datablock_summary,
    })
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
    parsed: ParsedHeaderBlocks,
    is_64bit: bool,
    unicode: bool,
    datablock_entry_count: Option<usize>,
    datablock_uncompressed_bytes: Option<u64>,
}

fn decompress_and_parse_auto(
    payload: &[u8],
    expected_header_len: usize,
    pe_is_64bit: bool,
) -> Result<DecompressedHeader> {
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
                let Ok((hdr, consumed)) = decompress_chunk_with_consumed(payload, method) else {
                    continue;
                };
                if hdr.len() != expected_header_len {
                    continue;
                }
                let Ok((parsed, is_64bit, unicode)) = parse_header_blocks_auto(&hdr, pe_is_64bit)
                else {
                    continue;
                };
                if let Some((cnt, total)) =
                    stream_nonsolid_datablock_stats(&payload[consumed..], method)
                {
                    return Ok(DecompressedHeader {
                        method,
                        solid: false,
                        header_uncompressed_bytes: hdr.len(),
                        parsed,
                        is_64bit,
                        unicode,
                        datablock_entry_count: Some(cnt),
                        datablock_uncompressed_bytes: Some(total),
                    });
                }
                if fallback.is_none() {
                    fallback = Some(DecompressedHeader {
                        method,
                        solid: false,
                        header_uncompressed_bytes: hdr.len(),
                        parsed,
                        is_64bit,
                        unicode,
                        datablock_entry_count: None,
                        datablock_uncompressed_bytes: None,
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
        if let Some((cnt, total)) = stream_solid_datablock_stats(&mut reader) {
            return Ok(DecompressedHeader {
                method,
                solid: true,
                header_uncompressed_bytes: hdr.len(),
                parsed,
                is_64bit,
                unicode,
                datablock_entry_count: Some(cnt),
                datablock_uncompressed_bytes: Some(total),
            });
        }
        if fallback.is_none() {
            fallback = Some(DecompressedHeader {
                method,
                solid: true,
                header_uncompressed_bytes: hdr.len(),
                parsed,
                is_64bit,
                unicode,
                datablock_entry_count: None,
                datablock_uncompressed_bytes: None,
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

/// Streams a solid datablock counting entries and uncompressed bytes with constant RAM usage.
fn stream_solid_datablock_stats<R: Read>(reader: &mut SolidStreamReader<R>) -> Option<(usize, u64)> {
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    let mut len_buf = [0u8; 4];
    let mut scratch = [0u8; 8192];

    loop {
        let mut got = 0usize;
        while got < 4 {
            match reader.read(&mut len_buf[got..]) {
                Ok(0) => {
                    return if got == 0 {
                        Some((entry_count, total_bytes))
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
        entry_count += 1;
        total_bytes = total_bytes.checked_add(raw_len as u64)?;
    }
}

/// Streams a non-solid datablock counting entries and uncompressed bytes with constant RAM usage.
fn stream_nonsolid_datablock_stats(
    mut rest: &[u8],
    method: CompressionMethod,
) -> Option<(usize, u64)> {
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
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

        entry_count += 1;
        total_bytes = total_bytes.checked_add(uncompressed_len)?;
    }

    Some((entry_count, total_bytes))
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

fn resolve_str_ref(
    raw_ref: i32,
    string_table: Option<&StringTable>,
    lang_table: Option<&LangTable>,
) -> Option<String> {
    resolve_str_ref_depth(raw_ref, string_table, lang_table, 0)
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
}
