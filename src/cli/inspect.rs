//! `rsis inspect <installer.exe> [--json] [--disasm] [--breakdown] [--ignore-integrity]`
//! binary inspector for compiled PE + `RSISPAK` v1 installers.
//!
//! Parses PE metadata (`rsis::pe::PeFile`), locates the 512-byte-aligned `RSISPAK` v1 overlay,
//! verifies both `header_sha256` and `body_sha256`, decodes the trailing `AssetLocation` table
//! and binary `RsisManifest` + `VmModule`, and emits human-readable or JSON reports.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::path::Path;

use serde::Serialize;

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
    decompress_raw, parse_chunk_header, SolidStreamReader, CHUNK_HEADER_SIZE,
};
use crate::pak::{
    decode_asset_table, find_overlay, verify_overlay_body, RustSha256,
    ASSET_LOCATION_SIZE, FLAG_FORCE_INTEGRITY, FLAG_MANIFEST_COMPRESSED, FLAG_NO_INTEGRITY,
    FLAG_SILENT, FLAG_SOLID, FLAG_UNINSTALLER, RSISPAK_HEADER_SIZE,
};
use crate::pe::{
    calculate_pe_checksum, Machine, PeFile, PeFormat, ResourceEditor, ResourceEntryInfo,
    IMAGE_DIRECTORY_ENTRY_RESOURCE,
};
use rsis_core::identity::RsisAppIdentity;
use rsis_updater::{verify_authenticode_file, AuthenticodeReport};
use crate::vm::{RsisManifest, StringTemplate, TemplatePart, UninstallerPayload};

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

/// Parse and inspect an `RSISPAK` v1 installer executable on disk.
pub fn inspect_file_detailed(path: &Path, opts: InspectOptions) -> Result<InspectReport> {
    let bytes = fs::read(path)
        .map_err(|err| CliError::io(format!("reading installer '{}'", path.display()), err))?;
    let mut full = inspect_bytes_internal(&path.display().to_string(), &bytes, opts, false)?;
    full.report.authenticode = Some(verify_authenticode_file(path));
    Ok(full.report)
}

/// Parse and inspect an in-memory PE + `RSISPAK` v1 installer executable.
pub fn inspect_bytes_detailed(
    label: &str,
    bytes: &[u8],
    opts: InspectOptions,
) -> Result<InspectReport> {
    let full = inspect_bytes_internal(label, bytes, opts, false)?;
    Ok(full.report)
}

/// Parse and inspect an installer on disk, retaining raw `RsisManifest`, `AssetLocation`s, and PE
/// resources for `rsis diff`.
pub(crate) fn inspect_file_full(path: &Path, ignore_integrity: bool) -> Result<DetailedInspectData> {
    let bytes = fs::read(path)
        .map_err(|err| CliError::io(format!("reading installer '{}'", path.display()), err))?;
    inspect_bytes_internal(
        &path.display().to_string(),
        &bytes,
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
    inspect_bytes_internal(
        label,
        bytes,
        InspectOptions {
            ignore_integrity,
            disasm: false,
            breakdown: false,
        },
        true,
    )
}

fn inspect_bytes_internal(
    label: &str,
    bytes: &[u8],
    opts: InspectOptions,
    collect_resources: bool,
) -> Result<DetailedInspectData> {
    let file_size = bytes.len() as u64;

    // 1. Parse PE metadata
    let pe = PeFile::parse(bytes)?;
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

    let mut pe_raw_end = u64::from(opt.size_of_headers);
    let mut pe_rsrc_bytes = 0u64;
    let mut pe_sections = Vec::with_capacity(pe_headers.sections.len());
    for s in &pe_headers.sections {
        let sec_name = s.name().to_string();
        if sec_name.eq_ignore_ascii_case(".rsrc") {
            pe_rsrc_bytes = pe_rsrc_bytes.saturating_add(u64::from(s.size_of_raw_data));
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
        collect_pe_resources(bytes)
    } else {
        Vec::new()
    };

    // 2. Locate `RSISPAK` v1 overlay (verifies `header_sha256` unconditionally)
    let mut cursor = Cursor::new(bytes);
    let loc = find_overlay(&mut cursor, file_size, Some(pe_raw_end), RustSha256::new)?;
    let hdr = loc.header;

    // 3. Verify `body_sha256`
    let body_sha256_verified = match verify_overlay_body(&mut cursor, &loc, RustSha256::new(), |_, _| {}) {
        Ok(()) => true,
        Err(ContainerError::IntegrityFailed(_)) if opts.ignore_integrity => false,
        Err(err) => return Err(err.into()),
    };

    let stub_prefix_len = usize::try_from(loc.offset).unwrap_or(bytes.len()).min(bytes.len());
    let stub_checksum =
        calculate_pe_checksum(&bytes[..stub_prefix_len], pe_headers.checksum_offset);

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

    // 4. Decode trailing AssetLocation table
    let tbl_start = usize::try_from(loc.asset_table_file_offset())
        .map_err(|_| CliError::Container(ContainerError::InvalidLayout("asset table offset overflow")))?;
    let ov_end_usize = usize::try_from(overlay_end)
        .map_err(|_| CliError::Container(ContainerError::InvalidLayout("overlay end overflow")))?;
    let assets = decode_asset_table(&bytes[tbl_start..ov_end_usize], hdr.asset_count)?;

    // 5. Decode RsisManifest (solid vs non-solid)
    let manifest_raw = if hdr.is_solid() {
        let body_start = usize::try_from(loc.body_offset())
            .map_err(|_| CliError::Container(ContainerError::InvalidLayout("body offset overflow")))?;
        let mut sr = SolidStreamReader::new(Cursor::new(&bytes[body_start..tbl_start]), hdr.codec)?;
        sr.read_entry_required()?
    } else {
        let man_start = usize::try_from(loc.body_offset())
            .map_err(|_| CliError::Container(ContainerError::InvalidLayout("manifest offset overflow")))?;
        let man_len = usize::try_from(hdr.manifest_stored_len)
            .map_err(|_| CliError::Container(ContainerError::InvalidLayout("manifest length overflow")))?;
        let man_end = man_start
            .checked_add(man_len)
            .filter(|&e| e <= tbl_start)
            .ok_or(CliError::Container(ContainerError::InvalidLayout(
                "manifest slice out of bounds",
            )))?;
        let raw_slice = &bytes[man_start..man_end];
        if hdr.is_manifest_compressed() {
            decompress_raw(raw_slice, hdr.codec)?
        } else {
            raw_slice.to_vec()
        }
    };

    if manifest_raw.len() != hdr.manifest_uncompressed_len as usize {
        return Err(CliError::Container(ContainerError::InvalidLayout(
            "decoded manifest length does not match header manifest_uncompressed_len",
        )));
    }
    let manifest = RsisManifest::decode(&manifest_raw)?;

    // 6. Build AssetSummary list & deduplication stats
    let db_start = usize::try_from(loc.datablock_offset()).unwrap_or(tbl_start);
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
            let chunk_pos = usize::try_from(a.offset)
                .ok()
                .and_then(|off| db_start.checked_add(off));
            if let Some(pos) = chunk_pos {
                if pos
                    .checked_add(CHUNK_HEADER_SIZE)
                    .is_some_and(|end| end <= tbl_start)
                {
                    if let Ok(ch) = parse_chunk_header(&bytes[pos..tbl_start]) {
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
                .saturating_sub(loc.body_offset());
            (None, solid_stream_bytes)
        } else {
            let db_bytes = loc
                .asset_table_file_offset()
                .saturating_sub(loc.datablock_offset());
            (Some(hdr.manifest_stored_len), db_bytes)
        };
        let payload_stored = loc
            .asset_table_file_offset()
            .saturating_sub(loc.body_offset());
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
