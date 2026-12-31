//! `rsis inspect <installer.exe> [--json] [--disasm] [--breakdown] [--ignore-integrity]`
//! binary inspector for compiled PE + `RSISPAK` v1 installers.
//!
//! Parses PE metadata (`rsis::pe::PeFile`), locates the 512-byte-aligned `RSISPAK` v1 overlay,
//! verifies both `header_sha256` and `body_sha256`, decodes the trailing `AssetLocation` table
//! and binary `RsisManifest` + `VmModule`, and emits human-readable or JSON reports.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cli::args::InspectArgs;
use crate::cli::error::{CliError, Result};
use crate::common::{
    CallbackKind, ContainerError, CH_FLAGS_AUTO_CLOSE, CH_FLAGS_COMP_ONLY_ON_CUSTOM,
    CH_FLAGS_DETAILS_NEVERSHOW, CH_FLAGS_DETAILS_SHOWDETAILS, CH_FLAGS_DIR_NO_SHOW,
    CH_FLAGS_MUI2, CH_FLAGS_NO_CUSTOM, CH_FLAGS_NO_ROOT_DIR, CH_FLAGS_PROGRESS_COLORED,
    CH_FLAGS_SILENT, CH_FLAGS_SILENT_LOG, SF_BOLD, SF_EXPAND, SF_RO, SF_SECGRP, SF_SECGRPEND,
    SF_SELECTED,
};
use crate::compress::{
    parse_chunk_header, CompressionMethod, StreamDecoder, CHUNK_HEADER_SIZE, MAX_CHUNK_LEN,
};
use crate::pak::{
    decode_asset_table, find_overlay, pe_end_hint_from_slice, verify_overlay_body, RustSha256,
    StreamingPeChecksum, ASSET_LOCATION_SIZE, FLAG_FORCE_INTEGRITY, FLAG_HAS_METADATA_TLV,
    FLAG_MANIFEST_COMPRESSED, FLAG_NO_INTEGRITY, FLAG_SILENT, FLAG_SOLID, FLAG_UNINSTALLER,
    RSISPAK_HEADER_SIZE,
};
use crate::pe::{
    calculate_pe_checksum, Machine, PeFile, PeFormat, ResourceEditor, ResourceEntryInfo,
    IMAGE_DIRECTORY_ENTRY_RESOURCE,
};
use rsis_core::identity::RsisAppIdentity;
use rsis_updater::{verify_authenticode_file, AuthenticodeReport};
use crate::vm::{RsisManifest, StringTemplate, TemplatePart, UninstallerPayload};

/// Maximum PE stub prefix loaded into memory for PE/resource/section inspection (`64 MiB`).
const MAX_PE_STUB_PREFIX_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum initial header window scanned to compute O(1) PE raw section end (`64 KiB`).
const MAX_PE_HEADER_SCAN_BYTES: u64 = 64 * 1024;
/// Maximum initial allocation cap for incremental manifest reads (`64 KiB`).
const MAX_INITIAL_MANIFEST_CAP: usize = 64 * 1024;

/// Options controlling [`inspect_file_detailed`] and [`inspect_bytes_detailed`].
#[derive(Debug, Clone, Copy, Default)]
pub struct InspectOptions {
    pub ignore_integrity: bool,
    pub disasm: bool,
    pub breakdown: bool,
}

/// Complete structured inspection report for a PE + `RSISPAK` v1 installer executable.
#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub path: String,
    pub file_size: u64,
    pub pe: PeSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticode: Option<AuthenticodeReport>,
    pub overlay: OverlaySummary,
    pub manifest: ManifestSummary,
    pub assets: Vec<AssetSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disassembly: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakdown: Option<BreakdownSummary>,
}

#[derive(Debug, Clone, Serialize)]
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
    pub resource_dir_rva: u32,
    pub resource_dir_size: u32,
    pub sections: Vec<PeSectionSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeSectionSummary {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverlaySummary {
    pub offset: u64,
    pub overlay_size: u64,
    pub body_offset: u64,
    pub body_len: u64,
    pub version: u16,
    pub header_size: u16,
    pub flags: u32,
    pub flag_names: Vec<String>,
    pub codec: String,
    pub solid: bool,
    pub is_uninstaller: bool,
    pub is_silent: bool,
    pub manifest_compressed: bool,
    pub metadata_len: u32,
    pub manifest_uncompressed_len: u32,
    pub manifest_stored_len: u64,
    pub asset_table_offset: u64,
    pub asset_count: u32,
    pub uncompressed_total_size: u64,
    pub header_sha256: String,
    pub header_sha256_verified: bool,
    pub body_sha256: String,
    pub body_sha256_verified: bool,
    pub has_trailing_data: bool,
    pub trailing_data_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestSummary {
    pub ui_flags: u32,
    pub ui_flag_names: Vec<String>,
    pub install_dir_default: Option<String>,
    pub install_dir_auto_append: Option<String>,
    pub has_install_dir_reg: bool,
    pub has_bg_gradient: bool,
    pub has_bg_font: bool,
    pub ctl_colors_count: usize,
    pub num_globals: u16,
    pub callbacks: BTreeMap<String, u32>,
    pub pages: Vec<PageSummary>,
    pub sections: Vec<SectionSummary>,
    pub inst_types: Vec<String>,
    pub languages: Vec<LanguageSummary>,
    pub uninstaller: Option<UninstallerSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<RsisAppIdentity>,
    pub vm: VmSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct PageSummary {
    pub index: usize,
    pub kind: String,
    pub dlg_id: i32,
    pub flags: u32,
    pub pre_func: Option<u32>,
    pub show_func: Option<u32>,
    pub leave_func: Option<u32>,
    pub caption: Option<String>,
    pub control_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionSummary {
    pub index: usize,
    pub name: String,
    pub flags: u32,
    pub flag_names: Vec<String>,
    pub inst_types_mask: u32,
    pub size_kb: i64,
    pub func_id: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LanguageSummary {
    pub lang_id: u16,
    pub font_name: Option<String>,
    pub font_size: Option<u16>,
    pub rtl: bool,
    pub dlg_offset: i32,
    pub string_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallerSummary {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_patch_asset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_asset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_asset: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VmSummary {
    pub const_count: usize,
    pub code_target_count: usize,
    pub function_count: usize,
    pub total_instructions: usize,
    pub functions: Vec<VmFunctionSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VmFunctionSummary {
    pub id: usize,
    pub name: String,
    pub param_count: u8,
    pub local_count: u16,
    pub flags: u8,
    pub instruction_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetSummary {
    pub id: usize,
    pub offset: u64,
    pub uncompressed_len: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_len: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed: Option<bool>,
    pub deduplicated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BreakdownSummary {
    pub total_file_bytes: u64,
    pub pe_stub_code_bytes: u64,
    pub pe_rsrc_bytes: u64,
    pub alignment_padding_bytes: u64,
    pub pak_header_bytes: u64,
    pub manifest_uncompressed_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_stored_bytes: Option<u64>,
    pub datablock_stored_bytes: u64,
    pub datablock_uncompressed_bytes: u64,
    pub asset_table_bytes: u64,
    pub trailing_data_bytes: u64,
    pub unique_asset_count: usize,
    pub deduplicated_asset_count: usize,
    pub dedup_saved_uncompressed_bytes: u64,
    pub compression_ratio_pct: f64,
}

/// Full parsed data retained for `rsis diff`.
pub(crate) struct DetailedInspectData {
    pub report: InspectReport,
    pub manifest: RsisManifest,
    pub resources: Vec<(ResourceEntryInfo, Vec<u8>)>,
    pub pe_subsystem_version: (u16, u16),
    /// Per-section `(raw_size, sha256_hex)` for every non-`.rsrc` PE section.
    pub pe_section_digests: BTreeMap<String, (u32, String)>,
}

/// Execute `rsis inspect <installer.exe>`.
pub fn run_inspect(args: InspectArgs) -> Result<()> {
    if !args.installer.is_file() {
        return Err(CliError::InputNotFound(args.installer));
    }

    let report = inspect_file_detailed(
        &args.installer,
        InspectOptions {
            ignore_integrity: args.ignore_integrity,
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

/// Parse and inspect an `RSISPAK` v1 installer executable on disk using streaming `Read + Seek`
/// I/O (never buffering multi-GiB overlay payloads into RAM).
pub fn inspect_file_detailed(path: &Path, opts: InspectOptions) -> Result<InspectReport> {
    let mut file = File::open(path)
        .map_err(|err| CliError::io(format!("opening installer '{}'", path.display()), err))?;
    let file_size = file
        .metadata()
        .map_err(|err| CliError::io(format!("reading metadata for '{}'", path.display()), err))?
        .len();
    let mut full =
        inspect_reader_internal(&path.display().to_string(), &mut file, file_size, opts, false)?;
    full.report.authenticode = Some(verify_authenticode_file(path));
    Ok(full.report)
}

/// Parse and inspect an in-memory PE + `RSISPAK` v1 installer executable.
pub fn inspect_bytes_detailed(
    label: &str,
    bytes: &[u8],
    opts: InspectOptions,
) -> Result<InspectReport> {
    let mut cursor = Cursor::new(bytes);
    let full = inspect_reader_internal(label, &mut cursor, bytes.len() as u64, opts, false)?;
    Ok(full.report)
}

/// Parse and inspect an installer on disk via streaming `Read + Seek`, retaining raw `RsisManifest`,
/// non-`.rsrc` PE section digests, and PE resources for `rsis diff`.
pub(crate) fn inspect_file_full(path: &Path, ignore_integrity: bool) -> Result<DetailedInspectData> {
    let mut file = File::open(path)
        .map_err(|err| CliError::io(format!("opening installer '{}'", path.display()), err))?;
    let file_size = file
        .metadata()
        .map_err(|err| CliError::io(format!("reading metadata for '{}'", path.display()), err))?
        .len();
    inspect_reader_internal(
        &path.display().to_string(),
        &mut file,
        file_size,
        InspectOptions {
            ignore_integrity,
            disasm: false,
            breakdown: false,
        },
        true,
    )
}

pub(crate) fn inspect_bytes_full(
    label: &str,
    bytes: &[u8],
    ignore_integrity: bool,
) -> Result<DetailedInspectData> {
    let mut cursor = Cursor::new(bytes);
    inspect_reader_internal(
        label,
        &mut cursor,
        bytes.len() as u64,
        InspectOptions {
            ignore_integrity,
            disasm: false,
            breakdown: false,
        },
        true,
    )
}

fn read_exact_bounded_incremental<R: Read>(
    reader: &mut R,
    expected_len: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len.min(MAX_INITIAL_MANIFEST_CAP));
    let mut limited = reader.take(expected_len as u64);
    limited
        .read_to_end(&mut out)
        .map_err(|err| CliError::io("reading manifest payload", err))?;
    if out.len() != expected_len {
        return Err(CliError::Container(ContainerError::InvalidLayout(
            "unexpected EOF reading manifest payload",
        )));
    }
    Ok(out)
}

fn decompress_raw_bounded(
    raw: &[u8],
    codec: CompressionMethod,
    max_output_len: u64,
) -> Result<Vec<u8>> {
    let cap = max_output_len.min(MAX_CHUNK_LEN);
    match codec {
        CompressionMethod::None => {
            if (raw.len() as u64) > cap {
                return Err(CliError::Container(ContainerError::InvalidLayout(
                    "uncompressed manifest exceeds limit",
                )));
            }
            Ok(raw.to_vec())
        }
        CompressionMethod::Zstd => Ok(rsis_core::compress::zstd::decompress_with_limit(raw, cap)?),
        CompressionMethod::Lzma => Ok(rsis_core::compress::lzma::decompress_with_limit(raw, cap)?),
    }
}

fn streaming_pe_checksum<R: Read + Seek>(
    reader: &mut R,
    file_size: u64,
    checksum_offset: u64,
) -> Result<u32> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|err| CliError::io("seeking for PE checksum verification", err))?;
    let mut csum = StreamingPeChecksum::new(checksum_offset);
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = file_size;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..to_read])
            .map_err(|err| CliError::io("reading installer for PE checksum", err))?;
        if n == 0 {
            break;
        }
        csum.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(csum.finalize())
}

fn inspect_reader_internal<R: Read + Seek>(
    label: &str,
    reader: &mut R,
    file_size: u64,
    opts: InspectOptions,
    collect_resources: bool,
) -> Result<DetailedInspectData> {
    // 1. Scan initial PE header prefix to compute O(1) section end hint without loading the file.
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|err| CliError::io("seeking PE header prefix", err))?;
    let hdr_scan_len = usize::try_from(file_size.min(MAX_PE_HEADER_SCAN_BYTES)).unwrap_or(0);
    let mut hdr_prefix = vec![0u8; hdr_scan_len];
    reader
        .read_exact(&mut hdr_prefix)
        .map_err(|err| CliError::io("reading PE header prefix", err))?;
    let pe_end_hint = pe_end_hint_from_slice(&hdr_prefix, file_size);

    // 2. Locate `RSISPAK` v1 overlay via Seek + 128-byte header read (verifies `header_sha256`).
    let loc = find_overlay(reader, file_size, pe_end_hint, RustSha256::new)?;
    let hdr = loc.header;

    // 3. Read ONLY the PE stub prefix (`0..loc.offset`, bounded) for PE/resource/section parsing.
    let stub_prefix_u64 = loc.offset.min(file_size);
    if stub_prefix_u64 > MAX_PE_STUB_PREFIX_BYTES {
        return Err(CliError::Container(ContainerError::InvalidLayout(
            "PE stub prefix exceeds 64 MiB safety limit",
        )));
    }
    let stub_prefix_len = usize::try_from(stub_prefix_u64)
        .map_err(|_| CliError::Container(ContainerError::InvalidLayout("PE stub length overflow")))?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|err| CliError::io("seeking PE stub prefix", err))?;
    let mut stub_bytes = vec![0u8; stub_prefix_len];
    reader
        .read_exact(&mut stub_bytes)
        .map_err(|err| CliError::io("reading PE stub prefix", err))?;

    let pe = PeFile::parse(&stub_bytes)?;
    let pe_headers = pe.headers();
    let opt = &pe_headers.optional_header;
    let pe_is_64bit = pe.format().is_64bit();
    let pe_subsystem_version = (opt.major_subsystem_version, opt.minor_subsystem_version);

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

    let mut pe_raw_end = u64::from(opt.size_of_headers);
    let mut pe_rsrc_bytes = 0u64;
    let mut pe_sections = Vec::with_capacity(pe_headers.sections.len());
    let mut pe_section_digests: BTreeMap<String, (u32, String)> = BTreeMap::new();
    for (sec_idx, s) in pe_headers.sections.iter().enumerate() {
        let sec_name = s.name().to_string();
        if sec_name.eq_ignore_ascii_case(".rsrc") {
            pe_rsrc_bytes = pe_rsrc_bytes.saturating_add(u64::from(s.size_of_raw_data));
        } else if collect_resources {
            let raw_start = s.pointer_to_raw_data as usize;
            let raw_len = s.size_of_raw_data as usize;
            let sec_bytes = raw_start
                .checked_add(raw_len)
                .filter(|&e| e <= stub_bytes.len())
                .map(|e| &stub_bytes[raw_start..e])
                .unwrap_or(&[]);
            let digest: [u8; 32] = Sha256::digest(sec_bytes).into();
            let key = if pe_section_digests.contains_key(&sec_name) {
                format!("{sec_name}#{sec_idx}")
            } else {
                sec_name.clone()
            };
            pe_section_digests.insert(key, (s.size_of_raw_data, hex_32(&digest)));
        }
        let sec_end = u64::from(s.pointer_to_raw_data).saturating_add(u64::from(s.size_of_raw_data));
        if sec_end > pe_raw_end {
            pe_raw_end = sec_end;
        }
        pe_sections.push(PeSectionSummary {
            name: sec_name,
            virtual_address: s.virtual_address,
            virtual_size: s.virtual_size,
            raw_offset: s.pointer_to_raw_data,
            raw_size: s.size_of_raw_data,
            characteristics: s.characteristics,
        });
    }

    let resources = if collect_resources {
        collect_pe_resources(&stub_bytes)
    } else {
        Vec::new()
    };

    let stub_checksum = calculate_pe_checksum(&stub_bytes, pe_headers.checksum_offset);
    let full_checksum = streaming_pe_checksum(reader, file_size, pe_headers.checksum_offset as u64)?;
    drop(stub_bytes);

    // 4. Verify `body_sha256` (streams in 64 KiB chunks directly from `reader`).
    let body_sha256_verified =
        match verify_overlay_body(reader, &loc, RustSha256::new(), |_, _| {}) {
            Ok(()) => true,
            Err(ContainerError::IntegrityFailed(_)) if opts.ignore_integrity => false,
            Err(err) => return Err(err.into()),
        };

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
        full_checksum_valid: opt.checksum == full_checksum,
        dll_characteristics: opt.dll_characteristics,
        resource_dir_rva: res_dd.virtual_address,
        resource_dir_size: res_dd.size,
        sections: pe_sections,
    };

    let overlay_end = loc.offset.saturating_add(hdr.overlay_size);
    let trailing_data_bytes = file_size.saturating_sub(overlay_end);

    let overlay_summary = OverlaySummary {
        offset: loc.offset,
        overlay_size: hdr.overlay_size,
        body_offset: loc.body_offset(),
        body_len: loc.body_len(),
        version: hdr.version,
        header_size: hdr.header_size,
        flags: hdr.flags,
        flag_names: decode_pak_flags(hdr.flags),
        codec: hdr.codec.as_str().to_string(),
        solid: hdr.is_solid(),
        is_uninstaller: hdr.is_uninstaller(),
        is_silent: hdr.is_silent(),
        manifest_compressed: hdr.is_manifest_compressed(),
        metadata_len: hdr.metadata_len,
        manifest_uncompressed_len: hdr.manifest_uncompressed_len,
        manifest_stored_len: hdr.manifest_stored_len,
        asset_table_offset: hdr.asset_table_offset,
        asset_count: hdr.asset_count,
        uncompressed_total_size: hdr.uncompressed_total_size,
        header_sha256: hex_32(&hdr.header_sha256),
        header_sha256_verified: true,
        body_sha256: hex_32(&hdr.body_sha256),
        body_sha256_verified,
        has_trailing_data: loc.has_trailing_data,
        trailing_data_bytes,
    };

    // 5. Decode trailing AssetLocation table (read only the exact asset table range).
    let tbl_start_u64 = loc.asset_table_file_offset();
    let tbl_len_u64 = overlay_end.checked_sub(tbl_start_u64).ok_or(CliError::Container(
        ContainerError::InvalidLayout("asset table offset exceeds overlay end"),
    ))?;
    let expected_tbl_bytes = u64::from(hdr.asset_count)
        .checked_mul(ASSET_LOCATION_SIZE as u64)
        .ok_or(CliError::Container(ContainerError::InvalidLayout(
            "asset table size overflow",
        )))?;
    if tbl_len_u64 < expected_tbl_bytes || expected_tbl_bytes > MAX_CHUNK_LEN {
        return Err(CliError::Container(ContainerError::InvalidLayout(
            "asset table length out of bounds",
        )));
    }
    let tbl_len = usize::try_from(tbl_len_u64)
        .map_err(|_| CliError::Container(ContainerError::InvalidLayout("asset table length overflow")))?;
    reader
        .seek(SeekFrom::Start(tbl_start_u64))
        .map_err(|err| CliError::io("seeking asset table", err))?;
    let mut tbl_bytes = vec![0u8; tbl_len];
    reader
        .read_exact(&mut tbl_bytes)
        .map_err(|err| CliError::io("reading asset table", err))?;
    let assets = decode_asset_table(&tbl_bytes, hdr.asset_count)?;

    // 6. Decode RsisManifest (solid vs non-solid), strictly bounded to `hdr.manifest_uncompressed_len.min(MAX_CHUNK_LEN)`.
    let manifest_limit = u64::from(hdr.manifest_uncompressed_len).min(MAX_CHUNK_LEN);
    if u64::from(hdr.manifest_uncompressed_len) > MAX_CHUNK_LEN {
        return Err(CliError::Container(ContainerError::InvalidLayout(
            "manifest_uncompressed_len exceeds MAX_CHUNK_LEN",
        )));
    }
    let manifest_expected = usize::try_from(hdr.manifest_uncompressed_len)
        .map_err(|_| CliError::Container(ContainerError::InvalidLayout("manifest length overflow")))?;

    let manifest_raw = if hdr.is_solid() {
        let payload_start = loc.payload_offset();
        let solid_len = tbl_start_u64.checked_sub(payload_start).ok_or(CliError::Container(
            ContainerError::InvalidLayout("payload offset exceeds asset table offset"),
        ))?;
        reader
            .seek(SeekFrom::Start(payload_start))
            .map_err(|err| CliError::io("seeking solid stream", err))?;
        let limited = reader.by_ref().take(solid_len);
        let mut decoder = StreamDecoder::new(BufReader::new(limited), hdr.codec)?;
        let mut len_buf = [0u8; 8];
        decoder
            .read_exact(&mut len_buf)
            .map_err(|err| CliError::io("reading solid manifest length prefix", err))?;
        let entry_len = u64::from_le_bytes(len_buf);
        if entry_len != u64::from(hdr.manifest_uncompressed_len) || entry_len > manifest_limit {
            return Err(CliError::Container(ContainerError::InvalidLayout(
                "solid manifest length prefix does not match header manifest_uncompressed_len",
            )));
        }
        read_exact_bounded_incremental(&mut decoder, manifest_expected)?
    } else {
        let man_start = loc.payload_offset();
        let man_end = man_start
            .checked_add(hdr.manifest_stored_len)
            .filter(|&e| e <= tbl_start_u64)
            .ok_or(CliError::Container(ContainerError::InvalidLayout(
                "manifest slice out of bounds",
            )))?;
        if hdr.manifest_stored_len > MAX_CHUNK_LEN {
            return Err(CliError::Container(ContainerError::InvalidLayout(
                "manifest stored length exceeds MAX_CHUNK_LEN",
            )));
        }
        let man_len = usize::try_from(man_end - man_start)
            .map_err(|_| CliError::Container(ContainerError::InvalidLayout("manifest length overflow")))?;
        reader
            .seek(SeekFrom::Start(man_start))
            .map_err(|err| CliError::io("seeking manifest", err))?;
        let mut raw_slice = vec![0u8; man_len];
        reader
            .read_exact(&mut raw_slice)
            .map_err(|err| CliError::io("reading manifest bytes", err))?;
        if hdr.is_manifest_compressed() {
            decompress_raw_bounded(&raw_slice, hdr.codec, manifest_limit)?
        } else {
            raw_slice
        }
    };

    if manifest_raw.len() != manifest_expected {
        return Err(CliError::Container(ContainerError::InvalidLayout(
            "decoded manifest length does not match header manifest_uncompressed_len",
        )));
    }
    let manifest = RsisManifest::decode(&manifest_raw)?;

    // 7. Build AssetSummary list & deduplication stats (reads only 8-byte chunk headers per non-solid asset).
    let db_start_u64 = loc.datablock_offset();
    let mut seen_offsets: HashSet<(u64, u64)> = HashSet::new();
    let mut asset_summaries = Vec::with_capacity(assets.len());
    let mut unique_asset_count = 0usize;
    let mut deduplicated_asset_count = 0usize;
    let mut dedup_saved_uncompressed_bytes = 0u64;
    let mut unique_uncompressed_assets = 0u64;

    for (idx, a) in assets.iter().enumerate() {
        let is_dup = !seen_offsets.insert((a.offset, a.uncompressed_len));
        if is_dup {
            deduplicated_asset_count += 1;
            dedup_saved_uncompressed_bytes =
                dedup_saved_uncompressed_bytes.saturating_add(a.uncompressed_len);
        } else {
            unique_asset_count += 1;
            unique_uncompressed_assets =
                unique_uncompressed_assets.saturating_add(a.uncompressed_len);
        }

        let (stored_len, compressed) = if !hdr.is_solid() {
            let chunk_pos = db_start_u64.checked_add(a.offset);
            if let Some(pos) = chunk_pos {
                if pos
                    .checked_add(CHUNK_HEADER_SIZE as u64)
                    .is_some_and(|end| end <= tbl_start_u64)
                {
                    let mut ch_buf = [0u8; CHUNK_HEADER_SIZE];
                    if reader.seek(SeekFrom::Start(pos)).is_ok()
                        && reader.read_exact(&mut ch_buf).is_ok()
                    {
                        if let Ok(ch) = parse_chunk_header(&ch_buf) {
                            (Some(ch.stored_len), Some(ch.compressed))
                        } else {
                            (None, None)
                        }
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        asset_summaries.push(AssetSummary {
            id: idx,
            offset: a.offset,
            uncompressed_len: a.uncompressed_len,
            stored_len,
            compressed,
            deduplicated: is_dup,
        });
    }

    let manifest_summary = summarize_manifest(&manifest, hdr.is_uninstaller());
    let disassembly = if opts.disasm {
        Some(manifest.vm.disassemble())
    } else {
        None
    };

    let breakdown = if opts.breakdown {
        let alignment_padding_bytes = loc.offset.saturating_sub(pe_raw_end);
        let pe_stub_code_bytes = pe_raw_end.saturating_sub(pe_rsrc_bytes);
        let asset_table_bytes = (hdr.asset_count as u64) * (ASSET_LOCATION_SIZE as u64);
        let (manifest_stored_bytes, datablock_stored_bytes) = if hdr.is_solid() {
            let solid_stream_bytes = loc
                .asset_table_file_offset()
                .saturating_sub(loc.payload_offset());
            (None, solid_stream_bytes)
        } else {
            let db_bytes = loc
                .asset_table_file_offset()
                .saturating_sub(loc.datablock_offset());
            (Some(hdr.manifest_stored_len), db_bytes)
        };
        let payload_stored = loc
            .asset_table_file_offset()
            .saturating_sub(loc.payload_offset());
        let total_uncompressed = u64::from(hdr.manifest_uncompressed_len)
            .saturating_add(unique_uncompressed_assets);
        let compression_ratio_pct = if total_uncompressed > 0 {
            (payload_stored as f64 / total_uncompressed as f64) * 100.0
        } else {
            100.0
        };

        Some(BreakdownSummary {
            total_file_bytes: file_size,
            pe_stub_code_bytes,
            pe_rsrc_bytes,
            alignment_padding_bytes,
            pak_header_bytes: RSISPAK_HEADER_SIZE as u64,
            manifest_uncompressed_bytes: u64::from(hdr.manifest_uncompressed_len),
            manifest_stored_bytes,
            datablock_stored_bytes,
            datablock_uncompressed_bytes: unique_uncompressed_assets,
            asset_table_bytes,
            trailing_data_bytes,
            unique_asset_count,
            deduplicated_asset_count,
            dedup_saved_uncompressed_bytes,
            compression_ratio_pct,
        })
    } else {
        None
    };

    let report = InspectReport {
        path: label.to_string(),
        file_size,
        pe: pe_summary,
        authenticode: None,
        overlay: overlay_summary,
        manifest: manifest_summary,
        assets: asset_summaries,
        disassembly,
        breakdown,
    };

    Ok(DetailedInspectData {
        report,
        manifest,
        resources,
        pe_subsystem_version,
        pe_section_digests,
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

pub(crate) fn hex_32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) fn format_template(tpl: &StringTemplate) -> String {
    let mut out = String::new();
    for part in &tpl.0 {
        match part {
            TemplatePart::Literal(s) => out.push_str(s),
            TemplatePart::Global(slot) => {
                use std::fmt::Write as _;
                let _ = write!(out, "${{global:{slot}}}");
            }
            TemplatePart::KnownFolder(id) => {
                out.push('$');
                out.push_str(id.nsis_name());
            }
            TemplatePart::LangStr(slot) => {
                use std::fmt::Write as _;
                let _ = write!(out, "$(lang:{slot})");
            }
        }
    }
    out
}

fn decode_pak_flags(flags: u32) -> Vec<String> {
    let mut names = Vec::new();
    if (flags & FLAG_UNINSTALLER) != 0 {
        names.push("UNINSTALLER".to_string());
    }
    if (flags & FLAG_SILENT) != 0 {
        names.push("SILENT".to_string());
    }
    if (flags & FLAG_SOLID) != 0 {
        names.push("SOLID".to_string());
    }
    if (flags & FLAG_FORCE_INTEGRITY) != 0 {
        names.push("FORCE_INTEGRITY".to_string());
    }
    if (flags & FLAG_NO_INTEGRITY) != 0 {
        names.push("NO_INTEGRITY".to_string());
    }
    if (flags & FLAG_MANIFEST_COMPRESSED) != 0 {
        names.push("MANIFEST_COMPRESSED".to_string());
    }
    if (flags & FLAG_HAS_METADATA_TLV) != 0 {
        names.push("HAS_METADATA_TLV".to_string());
    }
    names
}

fn decode_ui_flags(flags: u32) -> Vec<String> {
    let mut names = Vec::new();
    if (flags & CH_FLAGS_DETAILS_SHOWDETAILS) != 0 {
        names.push("DETAILS_SHOW".to_string());
    }
    if (flags & CH_FLAGS_DETAILS_NEVERSHOW) != 0 {
        names.push("DETAILS_NEVERSHOW".to_string());
    }
    if (flags & CH_FLAGS_PROGRESS_COLORED) != 0 {
        names.push("PROGRESS_COLORED".to_string());
    }
    if (flags & CH_FLAGS_SILENT) != 0 {
        names.push("SILENT".to_string());
    }
    if (flags & CH_FLAGS_SILENT_LOG) != 0 {
        names.push("SILENT_LOG".to_string());
    }
    if (flags & CH_FLAGS_AUTO_CLOSE) != 0 {
        names.push("AUTO_CLOSE".to_string());
    }
    if (flags & CH_FLAGS_DIR_NO_SHOW) != 0 {
        names.push("DIR_NO_SHOW".to_string());
    }
    if (flags & CH_FLAGS_NO_ROOT_DIR) != 0 {
        names.push("NO_ROOT_DIR".to_string());
    }
    if (flags & CH_FLAGS_COMP_ONLY_ON_CUSTOM) != 0 {
        names.push("COMP_ONLY_ON_CUSTOM".to_string());
    }
    if (flags & CH_FLAGS_NO_CUSTOM) != 0 {
        names.push("NO_CUSTOM".to_string());
    }
    if (flags & CH_FLAGS_MUI2) != 0 {
        names.push("MUI2".to_string());
    }
    names
}

fn decode_section_flags(flags: u32) -> Vec<String> {
    let mut names = Vec::new();
    if (flags & SF_SELECTED) != 0 {
        names.push("SELECTED".to_string());
    }
    if (flags & SF_SECGRP) != 0 {
        names.push("SECGRP".to_string());
    }
    if (flags & SF_SECGRPEND) != 0 {
        names.push("SECGRPEND".to_string());
    }
    if (flags & SF_BOLD) != 0 {
        names.push("BOLD".to_string());
    }
    if (flags & SF_RO) != 0 {
        names.push("RO".to_string());
    }
    if (flags & SF_EXPAND) != 0 {
        names.push("EXPAND".to_string());
    }
    names
}

fn summarize_manifest(manifest: &RsisManifest, is_uninstaller: bool) -> ManifestSummary {
    let mut callbacks = BTreeMap::new();
    for kind in CallbackKind::ALL {
        if let Some(fid) = manifest.callbacks[kind.as_index()] {
            callbacks.insert(kind.nsis_name(is_uninstaller).to_string(), fid);
        }
    }

    let pages = manifest
        .pages
        .iter()
        .enumerate()
        .map(|(index, p)| PageSummary {
            index,
            kind: format!("{:?}", p.kind),
            dlg_id: p.dlg_id,
            flags: p.flags,
            pre_func: p.pre_func,
            show_func: p.show_func,
            leave_func: p.leave_func,
            caption: p.caption.as_ref().map(format_template),
            control_count: p.controls.len(),
        })
        .collect();

    let sections = manifest
        .sections
        .iter()
        .enumerate()
        .map(|(index, s)| SectionSummary {
            index,
            name: format_template(&s.name),
            flags: s.flags,
            flag_names: decode_section_flags(s.flags),
            inst_types_mask: s.inst_types_mask,
            size_kb: s.size_kb,
            func_id: s.func_id,
        })
        .collect();

    let inst_types = manifest.inst_types.iter().map(format_template).collect();

    let languages = manifest
        .languages
        .iter()
        .map(|l| LanguageSummary {
            lang_id: l.lang_id,
            font_name: l.font_name.clone(),
            font_size: l.font_size,
            rtl: l.rtl,
            dlg_offset: l.dlg_offset,
            string_count: l.strings.len(),
        })
        .collect();

    let uninstaller = manifest.uninstaller.map(|u| match u {
        UninstallerPayload::Compact {
            icon_patch_asset,
            overlay_asset,
        } => UninstallerSummary {
            mode: "compact".to_string(),
            icon_patch_asset,
            overlay_asset: Some(overlay_asset),
            exe_asset: None,
        },
        UninstallerPayload::Standalone { exe_asset } => UninstallerSummary {
            mode: "standalone".to_string(),
            icon_patch_asset: None,
            overlay_asset: None,
            exe_asset: Some(exe_asset),
        },
    });

    let functions: Vec<VmFunctionSummary> = manifest
        .vm
        .functions
        .iter()
        .enumerate()
        .map(|(id, f)| VmFunctionSummary {
            id,
            name: f.name.clone(),
            param_count: f.param_count,
            local_count: f.local_count,
            flags: f.flags,
            instruction_count: f.code.len(),
        })
        .collect();
    let total_instructions = functions.iter().map(|f| f.instruction_count).sum();

    ManifestSummary {
        ui_flags: manifest.ui_flags,
        ui_flag_names: decode_ui_flags(manifest.ui_flags),
        install_dir_default: manifest.install_dir_default.as_ref().map(format_template),
        install_dir_auto_append: manifest.install_dir_auto_append.clone(),
        has_install_dir_reg: manifest.install_dir_reg.is_some(),
        has_bg_gradient: manifest.bg_gradient.is_some(),
        has_bg_font: manifest.bg_font.is_some(),
        ctl_colors_count: manifest.ctl_colors.len(),
        num_globals: manifest.num_globals,
        callbacks,
        pages,
        sections,
        inst_types,
        languages,
        uninstaller,
        identity: manifest.identity.clone(),
        vm: VmSummary {
            const_count: manifest.vm.const_pool.len(),
            code_target_count: manifest.vm.code_targets.len(),
            function_count: functions.len(),
            total_instructions,
            functions,
        },
    }
}

fn print_human_report(report: &InspectReport) {
    println!("File:        {} ({} bytes)", report.path, report.file_size);
    println!(
        "PE:          {} ({}) subsystem={} dll_chars=0x{:04X} checksum=0x{:08X} (stub:{}, full:{})",
        report.pe.format,
        report.pe.machine,
        report.pe.subsystem,
        report.pe.dll_characteristics,
        report.pe.checksum,
        if report.pe.stub_checksum_valid { "ok" } else { "mismatch" },
        if report.pe.full_checksum_valid { "ok" } else { "mismatch" }
    );
    let sec_names: Vec<&str> = report.pe.sections.iter().map(|s| s.name.as_str()).collect();
    println!("PE sections: {}", sec_names.join(", "));
    if let Some(ref auth) = report.authenticode {
        if auth.signed {
            println!(
                "Authenticode: SIGNED (spki={}, timestamped={})",
                auth.spki_sha256, auth.has_timestamp
            );
        } else if auth.unsigned {
            println!("Authenticode: UNSIGNED");
        } else {
            println!("Authenticode: INVALID (0x{:08X})", auth.win32_status);
        }
    }

    let ov = &report.overlay;
    println!("\n[RSISPAK v{} Overlay]", ov.version);
    println!(
        "  Offset:       0x{:X} (overlay {} B, body {} B, trailing {} B)",
        ov.offset, ov.overlay_size, ov.body_len, ov.trailing_data_bytes
    );
    println!(
        "  Compression:  {} ({})",
        ov.codec,
        if ov.solid { "solid" } else { "non-solid" }
    );
    println!(
        "  Flags:        0x{:08X} [{}]",
        ov.flags,
        ov.flag_names.join("|")
    );
    println!(
        "  Header SHA256: {} ({})",
        ov.header_sha256,
        if ov.header_sha256_verified { "VERIFIED" } else { "MISMATCH" }
    );
    println!(
        "  Body SHA256:   {} ({})",
        ov.body_sha256,
        if ov.body_sha256_verified { "VERIFIED" } else { "MISMATCH" }
    );
    println!(
        "  Manifest:     {} B uncompressed ({} B stored)",
        ov.manifest_uncompressed_len, ov.manifest_stored_len
    );
    println!(
        "  Assets:       {} entry(ies) at overlay+0x{:X} (uncompressed total {} B)",
        ov.asset_count, ov.asset_table_offset, ov.uncompressed_total_size
    );

    let m = &report.manifest;
    println!("\n[Manifest]");
    if let Some(ref id) = m.identity {
        if !id.app_id.is_empty() {
            println!("  App ID:       {}", id.app_id);
        }
        if !id.version.is_empty() {
            println!("  Version:      {}", id.version);
        }
        if !id.authorized_spki_sha256.is_empty() {
            println!("  Auth SPKIs:   {}", id.authorized_spki_sha256.join(", "));
        }
        println!("  Downgrades:   {}", if id.allow_downgrade { "allowed" } else { "blocked" });
    }
    if let Some(ref dir) = m.install_dir_default {
        println!("  InstallDir:   {dir}");
    }
    println!(
        "  UI Flags:     0x{:08X} [{}]",
        m.ui_flags,
        m.ui_flag_names.join("|")
    );
    println!(
        "  Summary:      {} page(s), {} section(s), {} language(s), {} global(s), {} ctl_color(s)",
        m.pages.len(),
        m.sections.len(),
        m.languages.len(),
        m.num_globals,
        m.ctl_colors_count
    );
    if !m.callbacks.is_empty() {
        let cb_list: Vec<String> = m
            .callbacks
            .iter()
            .map(|(k, v)| format!("{k}=fn#{v}"))
            .collect();
        println!("  Callbacks:    {}", cb_list.join(", "));
    }
    if let Some(ref u) = m.uninstaller {
        match u.mode.as_str() {
            "compact" => println!(
                "  Uninstaller:  compact (overlay_asset={:?}, icon_patch_asset={:?})",
                u.overlay_asset, u.icon_patch_asset
            ),
            _ => println!("  Uninstaller:  standalone (exe_asset={:?})", u.exe_asset),
        }
    }
    println!(
        "  VM Module:    {} function(s), {} instruction(s), {} const(s), {} target(s)",
        m.vm.function_count, m.vm.total_instructions, m.vm.const_count, m.vm.code_target_count
    );

    if !m.pages.is_empty() {
        println!("\n[Pages]");
        for p in &m.pages {
            println!(
                "  #{:<2} {:<13} dlg={:<4} flags=0x{:04X} pre={:?} show={:?} leave={:?} ctrls={}",
                p.index, p.kind, p.dlg_id, p.flags, p.pre_func, p.show_func, p.leave_func, p.control_count
            );
        }
    }

    if !m.sections.is_empty() {
        println!("\n[Sections]");
        for s in &m.sections {
            println!(
                "  #{:<2} {:?} flags=[{}] inst_types=0x{:X} size={} KiB fn={:?}",
                s.index,
                s.name,
                s.flag_names.join(","),
                s.inst_types_mask,
                s.size_kb,
                s.func_id
            );
        }
    }

    if !report.assets.is_empty() {
        println!("\n[Asset Table ({})]", report.assets.len());
        for a in &report.assets {
            let stored = match (a.stored_len, a.compressed) {
                (Some(s), Some(true)) => format!("stored={s} B (compressed)"),
                (Some(s), Some(false)) => format!("stored={s} B (raw)"),
                _ => "solid-stream".to_string(),
            };
            let dup = if a.deduplicated { " [DEDUP]" } else { "" };
            println!(
                "  asset[{:<3}] offset=0x{:08X} raw={:>10} B  {}{}",
                a.id, a.offset, a.uncompressed_len, stored, dup
            );
        }
    }

    if let Some(ref bd) = report.breakdown {
        let total = bd.total_file_bytes.max(1) as f64;
        let pct = |b: u64| (b as f64 / total) * 100.0;
        println!("\n[Size Breakdown]");
        println!(
            "  PE stub:      {:>10} B ({:5.1}%)",
            bd.pe_stub_code_bytes,
            pct(bd.pe_stub_code_bytes)
        );
        println!(
            "  PE .rsrc:     {:>10} B ({:5.1}%)",
            bd.pe_rsrc_bytes,
            pct(bd.pe_rsrc_bytes)
        );
        println!(
            "  Padding:      {:>10} B ({:5.1}%)",
            bd.alignment_padding_bytes,
            pct(bd.alignment_padding_bytes)
        );
        println!(
            "  PAK header:   {:>10} B ({:5.1}%)",
            bd.pak_header_bytes,
            pct(bd.pak_header_bytes)
        );
        match bd.manifest_stored_bytes {
            Some(ms) => println!(
                "  Manifest:     {:>10} B stored / {} B uncompressed",
                ms, bd.manifest_uncompressed_bytes
            ),
            None => println!(
                "  Manifest:     {} B uncompressed (inside solid stream)",
                bd.manifest_uncompressed_bytes
            ),
        }
        println!(
            "  Datablock:    {:>10} B stored / {} B unique uncompressed ({} unique, {} dedup, saved {} B)",
            bd.datablock_stored_bytes,
            bd.datablock_uncompressed_bytes,
            bd.unique_asset_count,
            bd.deduplicated_asset_count,
            bd.dedup_saved_uncompressed_bytes
        );
        println!(
            "  Asset table:  {:>10} B ({:5.1}%)",
            bd.asset_table_bytes,
            pct(bd.asset_table_bytes)
        );
        if bd.trailing_data_bytes > 0 {
            println!(
                "  Trailing:     {:>10} B ({:5.1}%)",
                bd.trailing_data_bytes,
                pct(bd.trailing_data_bytes)
            );
        }
        println!("  Ratio:        {:>9.1}%", bd.compression_ratio_pct);
        println!("  Total EXE:    {:>10} B (100.0%)", bd.total_file_bytes);
    }

    if let Some(ref disasm) = report.disassembly {
        println!("\n[VM Disassembly]\n{disasm}");
    }
}
