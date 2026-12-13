//! `rsis inspect <installer.exe> [--json]` binary inspector.
//!
//! Parses PE metadata (`rsis::pe::PeFile`), locates and verifies the NSIS overlay & CRC32
//! (`rsis::format::parse_installer_overlay`), auto-detects compression codec and framing
//! (`rsis::compress::decompress_nsis_payload`), and decodes `CommonHeader` plus all blocks
//! (`Pages`, `Sections`, `Entries`, `Strings`, `LangTables`, `CtlColors`, `BgFont`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::compress::{
    decompress_chunk_with_consumed, decompress_nsis_payload, parse_chunk_header, CompressionMethod,
    SolidStreamReader,
};
use crate::format::{
    builtin_var_name, lang_str_tab_index, parse_installer_overlay, BgFont, BlockKind, CallbackKind,
    CommonHeader, CtlColors, Entry, LangTable, NsisToken, Opcode, Page, PageWndProc, Section,
    StringTable, BGFONT_SIZE_ANSI, BGFONT_SIZE_UNICODE, CH_FLAGS_AUTO_CLOSE,
    CH_FLAGS_COMP_ONLY_ON_CUSTOM, CH_FLAGS_DETAILS_NEVERSHOW, CH_FLAGS_DETAILS_SHOWDETAILS,
    CH_FLAGS_DIR_NO_SHOW, CH_FLAGS_NO_CUSTOM, CH_FLAGS_NO_ROOT_DIR, CH_FLAGS_PROGRESS_COLORED,
    CH_FLAGS_SILENT, CH_FLAGS_SILENT_LOG, COMMON_HEADER_SIZE, COMMON_HEADER_SIZE_64,
    CTLCOLORS_SIZE_32, CTLCOLORS_SIZE_64, ENTRY_SIZE, FH_FLAGS_FORCE_CRC, LANG_TABLE_HEADER_SIZE,
    PAGE_SIZE, SECTION_SIZE_ANSI, SECTION_SIZE_UNICODE, SF_BOLD, SF_EXPAND, SF_RO, SF_SECGRP,
    SF_SECGRPEND, SF_SELECTED,
};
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
    pub total_uncompressed_bytes: Option<usize>,
}

/// Execute `rsis inspect <installer.exe> [--json]`.
pub fn run_inspect(args: InspectArgs) -> Result<()> {
    if !args.installer.is_file() {
        return Err(CliError::InputNotFound(args.installer));
    }

    let report = inspect_file(&args.installer)?;

    if args.json {
        let json = serde_json::to_string_pretty(&report)?;
        println!("{json}");
    } else {
        print_human_report(&report);
    }

    Ok(())
}

/// Parse and inspect an NSIS installer executable from disk.
pub fn inspect_file(path: &Path) -> Result<InspectReport> {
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

    // 2. Locate NSIS overlay and verify CRC32
    let overlay = parse_installer_overlay(&bytes)?;
    let fh = overlay.first_header;
    let payload_slice = overlay.payload(&bytes);

    let stub_checksum = calculate_pe_checksum(
        &bytes[..overlay.overlay_offset],
        pe_headers.checksum_offset,
    );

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
        crc_verified: overlay.crc32.is_some(),
        length_of_header: fh.length_of_header,
        length_of_all_following_data: fh.length_of_all_following_data,
        has_trailing_data: overlay.has_trailing_data(&bytes),
        trailing_data_bytes: bytes.len().saturating_sub(overlay.overlay_end),
    };

    // 3. Decompress payload (trying codecs & solid/non-solid automatically)
    let decomp = decompress_auto(payload_slice, fh.length_of_header as usize, pe_is_64bit)?;

    // 4. Parse CommonHeader & all blocks
    let (common_header, is_64bit) = parse_common_header_checked(&decomp.header_bytes, pe_is_64bit)?;
    let unicode = detect_unicode(&decomp.header_bytes, &common_header, is_64bit);

    let target = match (is_64bit, unicode) {
        (true, _) => "amd64-unicode",
        (false, true) => "x86-unicode",
        (false, false) => "x86-ansi",
    }
    .to_string();

    let blocks = parse_all_blocks(&decomp.header_bytes, &common_header, is_64bit, unicode)?;

    let strings_slice = extract_strings_slice(&decomp.header_bytes, &common_header);
    let string_table = StringTable::from_bytes(strings_slice.to_vec(), unicode).ok();
    let first_lang_table = parse_lang_tables_raw(&decomp.header_bytes, &common_header)
        .ok()
        .and_then(|v| v.into_iter().last());

    let install_dir = if common_header.install_directory_ptr != 0 {
        resolve_str_ref(
            common_header.install_directory_ptr,
            string_table.as_ref(),
            first_lang_table.as_ref(),
        )
    } else {
        None
    };

    let callbacks = collect_callbacks(&common_header);
    let header_summary = HeaderSummary {
        is_64bit,
        unicode,
        target,
        flags: common_header.flags,
        flag_names: decode_common_flags(common_header.flags),
        langtable_size: common_header.langtable_size,
        has_bg_gradient: common_header.has_bg_gradient(),
        install_dir,
        callbacks,
    };

    let compression_summary = CompressionSummary {
        codec: decomp.method.as_str().to_string(),
        solid: decomp.solid,
        header_uncompressed_bytes: decomp.header_bytes.len(),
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

struct DecompressedPayload {
    method: CompressionMethod,
    solid: bool,
    header_bytes: Vec<u8>,
    datablock_entry_count: Option<usize>,
    datablock_uncompressed_bytes: Option<usize>,
}

fn decompress_auto(
    payload: &[u8],
    expected_header_len: usize,
    pe_is_64bit: bool,
) -> Result<DecompressedPayload> {
    // Determine whether the first 4 bytes look like a plausible non-solid chunk header.
    let first_chunk = parse_chunk_header(payload).ok();
    let non_solid_uncompressed = first_chunk
        .is_some_and(|ch| !ch.compressed && ch.len as usize == expected_header_len);

    // Phase 1: try full `decompress_nsis_payload` (non-solid then solid).
    let mut non_solid_methods = Vec::with_capacity(4);
    if non_solid_uncompressed {
        non_solid_methods.push(CompressionMethod::None);
    }
    non_solid_methods.extend_from_slice(&[
        CompressionMethod::Zlib,
        CompressionMethod::Bzip2,
        CompressionMethod::Lzma,
    ]);

    if let Some(ch) = first_chunk {
        if 4usize.saturating_add(ch.len as usize) <= payload.len() {
            for method in &non_solid_methods {
                if let Ok(nsis) = decompress_nsis_payload(payload, *method, false) {
                    if nsis.header.len() == expected_header_len
                        && header_layout_plausible(&nsis.header, pe_is_64bit)
                    {
                        let total_db: usize = nsis.entries.iter().map(|e| e.data.len()).sum();
                        return Ok(DecompressedPayload {
                            method: *method,
                            solid: false,
                            header_bytes: nsis.header,
                            datablock_entry_count: Some(nsis.entries.len()),
                            datablock_uncompressed_bytes: Some(total_db),
                        });
                    }
                }
            }
        }
    }

    let solid_methods = [
        CompressionMethod::Zlib,
        CompressionMethod::Bzip2,
        CompressionMethod::Lzma,
        CompressionMethod::None,
    ];
    for method in &solid_methods {
        if let Ok(nsis) = decompress_nsis_payload(payload, *method, true) {
            if nsis.header.len() == expected_header_len
                && header_layout_plausible(&nsis.header, pe_is_64bit)
            {
                let total_db: usize = nsis.entries.iter().map(|e| e.data.len()).sum();
                return Ok(DecompressedPayload {
                    method: *method,
                    solid: true,
                    header_bytes: nsis.header,
                    datablock_entry_count: Some(nsis.entries.len()),
                    datablock_uncompressed_bytes: Some(total_db),
                });
            }
        }
    }

    // Phase 2: fallback to header-only decompression if trailing datablock had non-standard data.
    if let Some(ch) = first_chunk {
        if 4usize.saturating_add(ch.len as usize) <= payload.len() {
            for method in &non_solid_methods {
                if let Ok((hdr, _)) = decompress_chunk_with_consumed(payload, *method) {
                    if hdr.len() == expected_header_len
                        && header_layout_plausible(&hdr, pe_is_64bit)
                    {
                        return Ok(DecompressedPayload {
                            method: *method,
                            solid: false,
                            header_bytes: hdr,
                            datablock_entry_count: None,
                            datablock_uncompressed_bytes: None,
                        });
                    }
                }
            }
        }
    }

    for method in &solid_methods {
        if let Ok(mut reader) = SolidStreamReader::new(payload, *method) {
            if let Ok(hdr) = reader.read_header() {
                if hdr.len() == expected_header_len && header_layout_plausible(&hdr, pe_is_64bit) {
                    return Ok(DecompressedPayload {
                        method: *method,
                        solid: true,
                        header_bytes: hdr,
                        datablock_entry_count: None,
                        datablock_uncompressed_bytes: None,
                    });
                }
            }
        }
    }

    Err(CliError::Compress(crate::compress::CompressError::InvalidData(
        format!(
            "failed to decompress NSIS header ({expected_header_len} bytes expected) with any supported codec (none/zlib/bzip2/lzma, solid/non-solid)"
        ),
    )))
}

fn validate_common_header_bounds(header: &CommonHeader, total_len: usize, is_64bit: bool) -> bool {
    let min_hdr = if is_64bit {
        COMMON_HEADER_SIZE_64
    } else {
        COMMON_HEADER_SIZE
    };
    if total_len < min_hdr {
        return false;
    }

    for kind in BlockKind::ALL {
        if kind == BlockKind::Data {
            continue;
        }
        let blk = header.block(kind);
        if blk.offset as usize > total_len {
            return false;
        }
    }

    let pages = header.block(BlockKind::Pages);
    if (pages.offset as usize) < min_hdr {
        return false;
    }
    if (pages.offset as usize)
        .checked_add((pages.num as usize).saturating_mul(PAGE_SIZE))
        .is_none_or(|end| end > total_len)
    {
        return false;
    }

    let entries = header.block(BlockKind::Entries);
    if (entries.offset as usize)
        .checked_add((entries.num as usize).saturating_mul(ENTRY_SIZE))
        .is_none_or(|end| end > total_len)
    {
        return false;
    }

    let langs = header.block(BlockKind::LangTables);
    if langs.num > 0 {
        let lt_sz = header.langtable_size as usize;
        if lt_sz < LANG_TABLE_HEADER_SIZE || !(lt_sz - LANG_TABLE_HEADER_SIZE).is_multiple_of(4) {
            return false;
        }
        if (langs.offset as usize)
            .checked_add((langs.num as usize).saturating_mul(lt_sz))
            .is_none_or(|end| end > total_len)
        {
            return false;
        }
    }

    true
}

fn header_layout_plausible(bytes: &[u8], prefer_64bit: bool) -> bool {
    parse_common_header_checked(bytes, prefer_64bit).is_ok()
}

fn parse_common_header_checked(bytes: &[u8], prefer_64bit: bool) -> Result<(CommonHeader, bool)> {
    let order = if prefer_64bit {
        [true, false]
    } else {
        [false, true]
    };

    for is_64 in order {
        let parsed = if is_64 {
            CommonHeader::from_le_bytes_64(bytes)
        } else {
            CommonHeader::from_le_bytes(bytes)
        };
        if let Ok(hdr) = parsed {
            if validate_common_header_bounds(&hdr, bytes.len(), is_64) {
                return Ok((hdr, is_64));
            }
        }
    }

    // Fall back to direct error from preferred width
    let hdr = if prefer_64bit {
        CommonHeader::from_le_bytes_64(bytes)?
    } else {
        CommonHeader::from_le_bytes(bytes)?
    };
    Ok((hdr, prefer_64bit))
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
        if sec_span == count * SECTION_SIZE_UNICODE {
            return true;
        }
        if sec_span == count * SECTION_SIZE_ANSI {
            return false;
        }
    }

    // 2. Check `NB_BGFONT` block size if present
    let bg_blk = header.block(BlockKind::BgFont);
    if bg_blk.offset != 0 {
        let rem = header_bytes.len().saturating_sub(bg_blk.offset as usize);
        if rem == BGFONT_SIZE_UNICODE {
            return true;
        }
        if rem == BGFONT_SIZE_ANSI {
            return false;
        }
    }

    // 3. Inspect `NB_STRINGS` leading NUL and UTF-16LE stride
    let strings = extract_strings_slice(header_bytes, header);
    if strings.len() >= 4 && strings.len().is_multiple_of(2) && strings[0] == 0 && strings[1] == 0 {
        // Unicode empty string is 2 bytes (`\0\0`); ANSI empty string is 1 byte (`\0`) followed by non-NUL.
        return true;
    }
    if strings.len() >= 2 && strings[0] == 0 && strings[1] != 0 {
        return false;
    }

    true
}

fn extract_strings_slice<'a>(header_bytes: &'a [u8], header: &CommonHeader) -> &'a [u8] {
    let str_off = header.block(BlockKind::Strings).offset as usize;
    if str_off >= header_bytes.len() {
        return &[];
    }
    let mut end = header_bytes.len();
    for kind in [BlockKind::LangTables, BlockKind::CtlColors, BlockKind::BgFont] {
        let off = header.block(kind).offset as usize;
        if off >= str_off && off < end {
            end = off;
        }
    }
    &header_bytes[str_off..end]
}

fn parse_lang_tables_raw(header_bytes: &[u8], header: &CommonHeader) -> Result<Vec<LangTable>> {
    let blk = header.block(BlockKind::LangTables);
    let count = blk.num as usize;
    let off = blk.offset as usize;
    let table_sz = header.langtable_size as usize;
    let mut tables = Vec::with_capacity(count);
    for i in 0..count {
        let start = off + i * table_sz;
        let end = start + table_sz;
        if end > header_bytes.len() {
            return Err(CliError::Format(crate::format::FormatError::BufferTooShort {
                expected: end,
                actual: header_bytes.len(),
            }));
        }
        tables.push(LangTable::from_le_bytes(&header_bytes[start..end], table_sz)?);
    }
    Ok(tables)
}

fn parse_all_blocks(
    header_bytes: &[u8],
    header: &CommonHeader,
    is_64bit: bool,
    unicode: bool,
) -> Result<BlocksSummary> {
    // Strings
    let strings_slice = extract_strings_slice(header_bytes, header);
    let string_table = StringTable::from_bytes(strings_slice.to_vec(), unicode)?;
    let string_count = count_strings_in_table(strings_slice, unicode);
    let strings_summary = StringsSummary {
        offset: header.block(BlockKind::Strings).offset,
        bytes: strings_slice.len(),
        string_count,
        unicode,
    };

    // LangTables (note: NSIS writes them in reverse registration order, so the last table is the default/primary one)
    let raw_lang_tables = parse_lang_tables_raw(header_bytes, header)?;
    let default_lang_table = raw_lang_tables.last();

    let lang_tables: Vec<LangTableSummary> = raw_lang_tables
        .iter()
        .map(|lt| {
            let branding = lt
                .strings
                .first()
                .and_then(|&off| resolve_str_ref(off, Some(&string_table), Some(lt)));
            let caption = lt
                .strings
                .get(1)
                .and_then(|&off| resolve_str_ref(off, Some(&string_table), Some(lt)));
            let name = lt
                .strings
                .get(2)
                .and_then(|&off| resolve_str_ref(off, Some(&string_table), Some(lt)));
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

    // Pages
    let pages_blk = header.block(BlockKind::Pages);
    let mut pages = Vec::with_capacity(pages_blk.num as usize);
    for idx in 0..pages_blk.num as usize {
        let start = pages_blk.offset as usize + idx * PAGE_SIZE;
        let page = Page::from_le_bytes(&header_bytes[start..start + PAGE_SIZE])?;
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
            resolve_str_ref(page.caption, Some(&string_table), default_lang_table)
        } else {
            None
        };
        pages.push(PageSummary {
            index: idx,
            dlg_id: page.dlg_id,
            wndproc_id: page.wndproc_id,
            wndproc,
            flags: page.flags,
            prefunc: page.prefunc,
            showfunc: page.showfunc,
            leavefunc: page.leavefunc,
            caption,
        });
    }

    // Sections
    let sec_blk = header.block(BlockKind::Sections);
    let sec_sz = Section::serialized_size(unicode);
    let mut sections = Vec::with_capacity(sec_blk.num as usize);
    for idx in 0..sec_blk.num as usize {
        let start = sec_blk.offset as usize + idx * sec_sz;
        let end = start + sec_sz;
        if end > header_bytes.len() {
            return Err(CliError::Format(crate::format::FormatError::BufferTooShort {
                expected: end,
                actual: header_bytes.len(),
            }));
        }
        let sec = Section::from_le_bytes(&header_bytes[start..end], unicode)?;
        let name = if sec.name_ptr != 0 {
            resolve_str_ref(sec.name_ptr, Some(&string_table), default_lang_table)
                .unwrap_or_default()
        } else {
            String::new()
        };
        sections.push(SectionSummary {
            index: idx,
            name,
            name_ptr: sec.name_ptr,
            flags: sec.flags,
            flag_names: decode_section_flags(sec.flags),
            install_types: sec.install_types,
            code: sec.code,
            code_size: sec.code_size,
            size_kb: sec.size_kb,
        });
    }

    // Entries
    let ent_blk = header.block(BlockKind::Entries);
    let ent_count = ent_blk.num as usize;
    let mut opcode_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut has_write_uninstaller = false;
    for idx in 0..ent_count {
        let start = ent_blk.offset as usize + idx * ENTRY_SIZE;
        let entry = Entry::from_le_bytes(&header_bytes[start..start + ENTRY_SIZE])?;
        if entry.which == Opcode::WriteUninstaller {
            has_write_uninstaller = true;
        }
        *opcode_counts
            .entry(entry.which.nsis_name().to_string())
            .or_insert(0) += 1;
    }
    let entries_summary = EntriesSummary {
        count: ent_count,
        bytes: ent_count * ENTRY_SIZE,
        has_write_uninstaller,
        opcode_counts,
    };

    // CtlColors
    let cc_blk = header.block(BlockKind::CtlColors);
    let cc_sz = if is_64bit {
        CTLCOLORS_SIZE_64
    } else {
        CTLCOLORS_SIZE_32
    };
    let mut ctl_colors = Vec::with_capacity(cc_blk.num as usize);
    for idx in 0..cc_blk.num as usize {
        let start = cc_blk.offset as usize + idx * cc_sz;
        let end = start + cc_sz;
        if end > header_bytes.len() {
            return Err(CliError::Format(crate::format::FormatError::BufferTooShort {
                expected: end,
                actual: header_bytes.len(),
            }));
        }
        let cc = if is_64bit {
            CtlColors::from_le_bytes_64(&header_bytes[start..end])?
        } else {
            CtlColors::from_le_bytes(&header_bytes[start..end])?
        };
        ctl_colors.push(cc);
    }

    // BgFont
    let bg_blk = header.block(BlockKind::BgFont);
    let bg_sz = BgFont::serialized_size(unicode);
    let bg_font = if bg_blk.offset != 0
        && (bg_blk.offset as usize).saturating_add(bg_sz) <= header_bytes.len()
    {
        let start = bg_blk.offset as usize;
        Some(BgFont::from_le_bytes(
            &header_bytes[start..start + bg_sz],
            unicode,
        )?)
    } else {
        None
    };

    Ok(BlocksSummary {
        pages,
        sections,
        entries: entries_summary,
        strings: strings_summary,
        lang_tables,
        ctl_colors,
        bg_font,
    })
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

fn collect_callbacks(header: &CommonHeader) -> BTreeMap<String, i32> {
    const ALL_CBS: &[(CallbackKind, &str)] = &[
        (CallbackKind::OnInit, ".onInit"),
        (CallbackKind::OnInstSuccess, ".onInstSuccess"),
        (CallbackKind::OnInstFailed, ".onInstFailed"),
        (CallbackKind::OnUserAbort, ".onUserAbort"),
        (CallbackKind::OnGuiInit, ".onGUIInit"),
        (CallbackKind::OnGuiEnd, ".onGUIEnd"),
        (CallbackKind::OnMouseOverSection, ".onMouseOverSection"),
        (CallbackKind::OnVerifyInstDir, ".onVerifyInstDir"),
        (CallbackKind::OnSelChange, ".onSelChange"),
        (CallbackKind::OnRebootFailed, ".onRebootFailed"),
    ];
    let mut map = BTreeMap::new();
    for &(kind, name) in ALL_CBS {
        let addr = header.callback(kind);
        if addr >= 0 {
            map.insert(name.to_string(), addr);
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
    match &r.overlay.crc32_hex {
        Some(hex) => println!("  CRC32:      {hex} (verified OK)"),
        None => println!("  CRC32:      disabled"),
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
        Some(f) => println!("  BgFont:     \"{}\" (height={}, weight={})", f.face_name, f.height, f.weight),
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
