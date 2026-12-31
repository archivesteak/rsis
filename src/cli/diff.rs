//! `rsis diff <left.exe> <right.exe> [--json] [--ignore-integrity]` structural diff for
//! compiled PE + `RSISPAK` v1 installers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cli::args::DiffArgs;
use crate::cli::error::{CliError, Result};
use crate::cli::inspect::{
    format_template, inspect_bytes_full, inspect_file_full, DetailedInspectData, PageSummary,
    SectionSummary,
};
use crate::pe::{
    ResourceId, RT_ACCELERATOR, RT_BITMAP, RT_CURSOR, RT_DIALOG, RT_FONT, RT_FONTDIR,
    RT_GROUP_CURSOR, RT_GROUP_ICON, RT_HTML, RT_ICON, RT_MANIFEST, RT_MENU, RT_MESSAGETABLE,
    RT_RCDATA, RT_STRING, RT_VERSION,
};

const MAX_DETAILED_ITEMS_PER_GROUP: usize = 32;

/// A single structural difference between two `RSISPAK` v1 installers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffItem {
    pub category: String,
    pub field: String,
    pub left: String,
    pub right: String,
}

/// Complete structural diff report between two compiled `RSISPAK` v1 installers.
#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub left: String,
    pub right: String,
    pub equivalent: bool,
    pub diff_count: usize,
    pub left_file_size: u64,
    pub right_file_size: u64,
    pub category_counts: BTreeMap<String, usize>,
    pub differences: Vec<DiffItem>,
}

/// Execute `rsis diff <left.exe> <right.exe> [--json] [--ignore-integrity]`.
///
/// Exits `0` when both installers are structurally equivalent and `1` when differences exist.
pub fn run_diff(args: DiffArgs) -> Result<ExitCode> {
    if !args.left.is_file() {
        return Err(CliError::InputNotFound(args.left));
    }
    if !args.right.is_file() {
        return Err(CliError::InputNotFound(args.right));
    }

    let report = diff_files(&args.left, &args.right, args.ignore_integrity)?;

    if args.json {
        let json = serde_json::to_string_pretty(&report)?;
        println!("{json}");
    } else {
        print_human_diff(&report);
    }

    if report.equivalent {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

/// Structurally compare two compiled `RSISPAK` v1 installers on disk.
pub fn diff_files(left_path: &Path, right_path: &Path, ignore_integrity: bool) -> Result<DiffReport> {
    let left = inspect_file_full(left_path, ignore_integrity)?;
    let right = inspect_file_full(right_path, ignore_integrity)?;
    Ok(compare_installers(&left, &right))
}

/// Structurally compare two in-memory `RSISPAK` v1 installers (convenient for testing).
pub fn diff_bytes(
    left_label: &str,
    left_bytes: &[u8],
    right_label: &str,
    right_bytes: &[u8],
    ignore_integrity: bool,
) -> Result<DiffReport> {
    let left = inspect_bytes_full(left_label, left_bytes, ignore_integrity)?;
    let right = inspect_bytes_full(right_label, right_bytes, ignore_integrity)?;
    Ok(compare_installers(&left, &right))
}

fn push_diff(
    diffs: &mut Vec<DiffItem>,
    category: &str,
    field: impl Into<String>,
    left: impl Into<String>,
    right: impl Into<String>,
) {
    diffs.push(DiffItem {
        category: category.to_string(),
        field: field.into(),
        left: left.into(),
        right: right.into(),
    });
}

fn compare_installers(left: &DetailedInspectData, right: &DetailedInspectData) -> DiffReport {
    let mut diffs = Vec::new();

    compare_pe(left, right, &mut diffs);
    compare_resources(left, right, &mut diffs);
    compare_overlay(left, right, &mut diffs);
    compare_manifest(left, right, &mut diffs);
    compare_pages(left, right, &mut diffs);
    compare_sections(
        &left.report.manifest.sections,
        &right.report.manifest.sections,
        &mut diffs,
    );
    compare_languages(left, right, &mut diffs);
    compare_vm(left, right, &mut diffs);
    compare_assets(left, right, &mut diffs);

    let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
    for item in &diffs {
        *category_counts.entry(item.category.clone()).or_insert(0) += 1;
    }

    DiffReport {
        left: left.report.path.clone(),
        right: right.report.path.clone(),
        equivalent: diffs.is_empty(),
        diff_count: diffs.len(),
        left_file_size: left.report.file_size,
        right_file_size: right.report.file_size,
        category_counts,
        differences: diffs,
    }
}

fn compare_pe(left: &DetailedInspectData, right: &DetailedInspectData, diffs: &mut Vec<DiffItem>) {
    let lp = &left.report.pe;
    let rp = &right.report.pe;

    if lp.format != rp.format {
        push_diff(diffs, "pe", "format", &lp.format, &rp.format);
    }
    if lp.machine != rp.machine {
        push_diff(diffs, "pe", "machine", &lp.machine, &rp.machine);
    }
    if lp.subsystem != rp.subsystem {
        push_diff(
            diffs,
            "pe",
            "subsystem",
            lp.subsystem.to_string(),
            rp.subsystem.to_string(),
        );
    }
    if left.pe_subsystem_version != right.pe_subsystem_version {
        push_diff(
            diffs,
            "pe",
            "subsystem_version",
            format!("{}.{}", left.pe_subsystem_version.0, left.pe_subsystem_version.1),
            format!("{}.{}", right.pe_subsystem_version.0, right.pe_subsystem_version.1),
        );
    }
    if lp.entry_point_rva != rp.entry_point_rva {
        push_diff(
            diffs,
            "pe",
            "entry_point_rva",
            format!("0x{:08X}", lp.entry_point_rva),
            format!("0x{:08X}", rp.entry_point_rva),
        );
    }
    if lp.image_base != rp.image_base {
        push_diff(
            diffs,
            "pe",
            "image_base",
            format!("0x{:016X}", lp.image_base),
            format!("0x{:016X}", rp.image_base),
        );
    }
    if lp.size_of_image != rp.size_of_image {
        push_diff(
            diffs,
            "pe",
            "size_of_image",
            format!("0x{:08X}", lp.size_of_image),
            format!("0x{:08X}", rp.size_of_image),
        );
    }
    if lp.full_checksum_valid != rp.full_checksum_valid {
        push_diff(
            diffs,
            "pe",
            "full_checksum_valid",
            lp.full_checksum_valid.to_string(),
            rp.full_checksum_valid.to_string(),
        );
    }
    if lp.stub_checksum_valid != rp.stub_checksum_valid {
        push_diff(
            diffs,
            "pe",
            "stub_checksum_valid",
            lp.stub_checksum_valid.to_string(),
            rp.stub_checksum_valid.to_string(),
        );
    }
    if lp.dll_characteristics != rp.dll_characteristics {
        push_diff(
            diffs,
            "pe",
            "dll_characteristics",
            format!("0x{:04X}", lp.dll_characteristics),
            format!("0x{:04X}", rp.dll_characteristics),
        );
    }
    let l_secs: Vec<&str> = lp.sections.iter().map(|s| s.name.as_str()).collect();
    let r_secs: Vec<&str> = rp.sections.iter().map(|s| s.name.as_str()).collect();
    if l_secs != r_secs {
        push_diff(diffs, "pe", "sections", l_secs.join(", "), r_secs.join(", "));
    }

    // Compare raw bytes (SHA-256) of every non-`.rsrc` PE section (`.text`, `.rdata`, `.data`, etc.).
    let sec_keys: BTreeSet<&String> = left
        .pe_section_digests
        .keys()
        .chain(right.pe_section_digests.keys())
        .collect();
    for key in sec_keys {
        match (
            left.pe_section_digests.get(key),
            right.pe_section_digests.get(key),
        ) {
            (Some((ls, lh)), None) => {
                push_diff(
                    diffs,
                    "pe",
                    format!("section.{key}"),
                    format!("{ls} B (sha256:{})", &lh[..12.min(lh.len())]),
                    "<absent>",
                );
            }
            (None, Some((rs, rh))) => {
                push_diff(
                    diffs,
                    "pe",
                    format!("section.{key}"),
                    "<absent>",
                    format!("{rs} B (sha256:{})", &rh[..12.min(rh.len())]),
                );
            }
            (Some((ls, lh)), Some((rs, rh))) if ls != rs || lh != rh => {
                push_diff(
                    diffs,
                    "pe",
                    format!("section.{key}"),
                    format!("{ls} B (sha256:{})", &lh[..12.min(lh.len())]),
                    format!("{rs} B (sha256:{})", &rh[..12.min(rh.len())]),
                );
            }
            _ => {}
        }
    }
}

fn format_res_type(id: &ResourceId) -> String {
    match id {
        ResourceId::Name(s) => s.clone(),
        ResourceId::Id(n) => match *n {
            RT_CURSOR => "RT_CURSOR".to_string(),
            RT_BITMAP => "RT_BITMAP".to_string(),
            RT_ICON => "RT_ICON".to_string(),
            RT_MENU => "RT_MENU".to_string(),
            RT_DIALOG => "RT_DIALOG".to_string(),
            RT_STRING => "RT_STRING".to_string(),
            RT_FONTDIR => "RT_FONTDIR".to_string(),
            RT_FONT => "RT_FONT".to_string(),
            RT_ACCELERATOR => "RT_ACCELERATOR".to_string(),
            RT_RCDATA => "RT_RCDATA".to_string(),
            RT_MESSAGETABLE => "RT_MESSAGETABLE".to_string(),
            RT_GROUP_CURSOR => "RT_GROUP_CURSOR".to_string(),
            RT_GROUP_ICON => "RT_GROUP_ICON".to_string(),
            RT_VERSION => "RT_VERSION".to_string(),
            RT_HTML => "RT_HTML".to_string(),
            RT_MANIFEST => "RT_MANIFEST".to_string(),
            other => format!("#{other}"),
        },
    }
}

fn sha256_short(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d[0], d[1], d[2], d[3], d[4], d[5]
    )
}

fn compare_resources(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let build_map = |d: &DetailedInspectData| {
        let mut map: BTreeMap<String, (usize, [u8; 32], String)> = BTreeMap::new();
        for (info, data) in &d.resources {
            let key = format!(
                "{}/{}/lang={}",
                format_res_type(&info.res_type),
                info.name,
                info.lang
            );
            let hash: [u8; 32] = Sha256::digest(data).into();
            map.insert(key, (data.len(), hash, sha256_short(data)));
        }
        map
    };

    let lmap = build_map(left);
    let rmap = build_map(right);
    let all_keys: BTreeSet<&String> = lmap.keys().chain(rmap.keys()).collect();
    let mut emitted = 0usize;
    let mut suppressed = 0usize;

    for key in all_keys {
        let pair = match (lmap.get(key), rmap.get(key)) {
            (Some((ls, _, lh)), None) => {
                Some((format!("{ls} B (sha256:{lh})"), "<absent>".to_string()))
            }
            (None, Some((rs, _, rh))) => {
                Some(("<absent>".to_string(), format!("{rs} B (sha256:{rh})")))
            }
            (Some((ls, lhash, lh)), Some((rs, rhash, rh))) if ls != rs || lhash != rhash => Some((
                format!("{ls} B (sha256:{lh})"),
                format!("{rs} B (sha256:{rh})"),
            )),
            _ => None,
        };
        if let Some((lv, rv)) = pair {
            if emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                push_diff(diffs, "resources", key.clone(), lv, rv);
                emitted += 1;
            } else {
                suppressed += 1;
            }
        }
    }
    if suppressed > 0 {
        push_diff(
            diffs,
            "resources",
            "additional_diffs",
            format!("{suppressed} more resource diff(s) omitted"),
            String::new(),
        );
    }
}

fn compare_overlay(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let lo = &left.report.overlay;
    let ro = &right.report.overlay;

    if lo.version != ro.version {
        push_diff(diffs, "overlay", "version", lo.version.to_string(), ro.version.to_string());
    }
    if lo.flags != ro.flags {
        push_diff(
            diffs,
            "overlay",
            "flags",
            format!("0x{:08X} [{}]", lo.flags, lo.flag_names.join("|")),
            format!("0x{:08X} [{}]", ro.flags, ro.flag_names.join("|")),
        );
    }
    if lo.codec != ro.codec {
        push_diff(diffs, "overlay", "codec", &lo.codec, &ro.codec);
    }
    if lo.solid != ro.solid {
        push_diff(diffs, "overlay", "solid", lo.solid.to_string(), ro.solid.to_string());
    }
    if lo.body_sha256 != ro.body_sha256 {
        push_diff(diffs, "overlay", "body_sha256", &lo.body_sha256, &ro.body_sha256);
    }
    if lo.header_sha256 != ro.header_sha256 {
        push_diff(
            diffs,
            "overlay",
            "header_sha256",
            &lo.header_sha256,
            &ro.header_sha256,
        );
    }
    if lo.asset_count != ro.asset_count {
        push_diff(
            diffs,
            "overlay",
            "asset_count",
            lo.asset_count.to_string(),
            ro.asset_count.to_string(),
        );
    }
}

fn compare_manifest(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let lm = &left.manifest;
    let rm = &right.manifest;

    if lm.ui_flags != rm.ui_flags {
        push_diff(
            diffs,
            "manifest",
            "ui_flags",
            format!(
                "0x{:08X} [{}]",
                lm.ui_flags,
                left.report.manifest.ui_flag_names.join("|")
            ),
            format!(
                "0x{:08X} [{}]",
                rm.ui_flags,
                right.report.manifest.ui_flag_names.join("|")
            ),
        );
    }
    if lm.install_dir_default != rm.install_dir_default {
        push_diff(
            diffs,
            "manifest",
            "install_dir_default",
            lm.install_dir_default
                .as_ref()
                .map(format_template)
                .unwrap_or_else(|| "<none>".to_string()),
            rm.install_dir_default
                .as_ref()
                .map(format_template)
                .unwrap_or_else(|| "<none>".to_string()),
        );
    }
    if lm.install_dir_auto_append != rm.install_dir_auto_append {
        push_diff(
            diffs,
            "manifest",
            "install_dir_auto_append",
            format!("{:?}", lm.install_dir_auto_append),
            format!("{:?}", rm.install_dir_auto_append),
        );
    }
    if lm.install_dir_reg != rm.install_dir_reg {
        push_diff(
            diffs,
            "manifest",
            "install_dir_reg",
            format!("{:?}", lm.install_dir_reg),
            format!("{:?}", rm.install_dir_reg),
        );
    }
    if lm.bg_gradient != rm.bg_gradient {
        push_diff(
            diffs,
            "manifest",
            "bg_gradient",
            format!("{:?}", lm.bg_gradient),
            format!("{:?}", rm.bg_gradient),
        );
    }
    if lm.bg_font != rm.bg_font {
        push_diff(
            diffs,
            "manifest",
            "bg_font",
            format!("{:?}", lm.bg_font),
            format!("{:?}", rm.bg_font),
        );
    }
    if lm.ctl_colors != rm.ctl_colors {
        let first_diff = lm
            .ctl_colors
            .iter()
            .zip(&rm.ctl_colors)
            .position(|(a, b)| a != b);
        let (l_desc, r_desc) = match first_diff {
            Some(idx) => (
                format!(
                    "{} record(s), [{}]={:?}",
                    lm.ctl_colors.len(),
                    idx,
                    lm.ctl_colors[idx]
                ),
                format!(
                    "{} record(s), [{}]={:?}",
                    rm.ctl_colors.len(),
                    idx,
                    rm.ctl_colors[idx]
                ),
            ),
            None => (
                format!("{} record(s)", lm.ctl_colors.len()),
                format!("{} record(s)", rm.ctl_colors.len()),
            ),
        };
        push_diff(diffs, "manifest", "ctl_colors", l_desc, r_desc);
    }
    if lm.num_globals != rm.num_globals {
        push_diff(
            diffs,
            "manifest",
            "num_globals",
            lm.num_globals.to_string(),
            rm.num_globals.to_string(),
        );
    }
    if lm.identity != rm.identity {
        push_diff(
            diffs,
            "manifest",
            "identity",
            format!("{:?}", lm.identity),
            format!("{:?}", rm.identity),
        );
    }
    if lm.install_colors != rm.install_colors {
        push_diff(
            diffs,
            "manifest",
            "install_colors",
            format!("{:?}", lm.install_colors),
            format!("{:?}", rm.install_colors),
        );
    }
    if lm.license_bg != rm.license_bg {
        push_diff(
            diffs,
            "manifest",
            "license_bg",
            format!("{:?}", lm.license_bg),
            format!("{:?}", rm.license_bg),
        );
    }
    if lm.inst_types != rm.inst_types {
        push_diff(
            diffs,
            "manifest",
            "inst_types",
            format!("{:?}", lm.inst_types),
            format!("{:?}", rm.inst_types),
        );
    }
    if lm.custom_inst_type_text != rm.custom_inst_type_text {
        push_diff(
            diffs,
            "manifest",
            "custom_inst_type_text",
            format!("{:?}", lm.custom_inst_type_text),
            format!("{:?}", rm.custom_inst_type_text),
        );
    }
    if lm.mui2_meta != rm.mui2_meta {
        push_diff(
            diffs,
            "manifest",
            "mui2_meta",
            format!("{:?}", lm.mui2_meta),
            format!("{:?}", rm.mui2_meta),
        );
    }
    if lm.uninstaller != rm.uninstaller {
        push_diff(
            diffs,
            "manifest",
            "uninstaller",
            format!("{:?}", lm.uninstaller),
            format!("{:?}", rm.uninstaller),
        );
    }

    let lcb = &left.report.manifest.callbacks;
    let rcb = &right.report.manifest.callbacks;
    let keys: BTreeSet<&String> = lcb.keys().chain(rcb.keys()).collect();
    for key in keys {
        if lcb.get(key) != rcb.get(key) {
            push_diff(
                diffs,
                "manifest",
                format!("callback.{key}"),
                lcb.get(key)
                    .map(|v| format!("fn#{v}"))
                    .unwrap_or_else(|| "<absent>".to_string()),
                rcb.get(key)
                    .map(|v| format!("fn#{v}"))
                    .unwrap_or_else(|| "<absent>".to_string()),
            );
        }
    }
}

fn format_page(p: &PageSummary) -> String {
    format!(
        "{} (dlg={}, flags=0x{:X}, pre={:?}, show={:?}, leave={:?}, ctrls={})",
        p.kind, p.dlg_id, p.flags, p.pre_func, p.show_func, p.leave_func, p.control_count
    )
}

fn compare_pages(left: &DetailedInspectData, right: &DetailedInspectData, diffs: &mut Vec<DiffItem>) {
    let l_sum = &left.report.manifest.pages;
    let r_sum = &right.report.manifest.pages;
    let l_raw = &left.manifest.pages;
    let r_raw = &right.manifest.pages;
    if l_sum.len() != r_sum.len() {
        push_diff(
            diffs,
            "pages",
            "count",
            l_sum.len().to_string(),
            r_sum.len().to_string(),
        );
    }
    for i in 0..l_sum.len().max(r_sum.len()) {
        match (l_sum.get(i), r_sum.get(i)) {
            (Some(l), Some(r)) => {
                if (
                    &l.kind,
                    l.dlg_id,
                    l.flags,
                    l.pre_func,
                    l.show_func,
                    l.leave_func,
                    &l.caption,
                    l.control_count,
                ) != (
                    &r.kind,
                    r.dlg_id,
                    r.flags,
                    r.pre_func,
                    r.show_func,
                    r.leave_func,
                    &r.caption,
                    r.control_count,
                ) {
                    push_diff(diffs, "pages", format!("page#{i}"), format_page(l), format_page(r));
                }
                if let (Some(lp), Some(rp)) = (l_raw.get(i), r_raw.get(i)) {
                    if lp.parms != rp.parms {
                        push_diff(
                            diffs,
                            "pages",
                            format!("page#{i}.parms"),
                            format!("{:?}", lp.parms),
                            format!("{:?}", rp.parms),
                        );
                    }
                    if lp.controls != rp.controls {
                        push_diff(
                            diffs,
                            "pages",
                            format!("page#{i}.controls"),
                            format!("{:?}", lp.controls),
                            format!("{:?}", rp.controls),
                        );
                    }
                    if lp.license_body != rp.license_body {
                        push_diff(
                            diffs,
                            "pages",
                            format!("page#{i}.license_body"),
                            format!("{:?}", lp.license_body),
                            format!("{:?}", rp.license_body),
                        );
                    }
                    if lp.back_text != rp.back_text {
                        push_diff(
                            diffs,
                            "pages",
                            format!("page#{i}.back_text"),
                            format!("{:?}", lp.back_text.as_ref().map(format_template)),
                            format!("{:?}", rp.back_text.as_ref().map(format_template)),
                        );
                    }
                    if lp.next_text != rp.next_text {
                        push_diff(
                            diffs,
                            "pages",
                            format!("page#{i}.next_text"),
                            format!("{:?}", lp.next_text.as_ref().map(format_template)),
                            format!("{:?}", rp.next_text.as_ref().map(format_template)),
                        );
                    }
                    if lp.click_next_text != rp.click_next_text {
                        push_diff(
                            diffs,
                            "pages",
                            format!("page#{i}.click_next_text"),
                            format!("{:?}", lp.click_next_text.as_ref().map(format_template)),
                            format!("{:?}", rp.click_next_text.as_ref().map(format_template)),
                        );
                    }
                    if lp.cancel_text != rp.cancel_text {
                        push_diff(
                            diffs,
                            "pages",
                            format!("page#{i}.cancel_text"),
                            format!("{:?}", lp.cancel_text.as_ref().map(format_template)),
                            format!("{:?}", rp.cancel_text.as_ref().map(format_template)),
                        );
                    }
                    if lp.dir_var_global != rp.dir_var_global {
                        push_diff(
                            diffs,
                            "pages",
                            format!("page#{i}.dir_var_global"),
                            lp.dir_var_global.to_string(),
                            rp.dir_var_global.to_string(),
                        );
                    }
                }
            }
            (Some(l), None) => {
                push_diff(diffs, "pages", format!("page#{i}"), format_page(l), "<absent>");
            }
            (None, Some(r)) => {
                push_diff(diffs, "pages", format!("page#{i}"), "<absent>", format_page(r));
            }
            (None, None) => {}
        }
    }
}

fn format_section(s: &SectionSummary) -> String {
    format!(
        "{:?} (flags=0x{:X} [{}], inst_types=0x{:X}, size={} KiB, fn={:?})",
        s.name,
        s.flags,
        s.flag_names.join(","),
        s.inst_types_mask,
        s.size_kb,
        s.func_id
    )
}

fn compare_sections(left: &[SectionSummary], right: &[SectionSummary], diffs: &mut Vec<DiffItem>) {
    if left.len() != right.len() {
        push_diff(
            diffs,
            "sections",
            "count",
            left.len().to_string(),
            right.len().to_string(),
        );
    }
    for i in 0..left.len().max(right.len()) {
        match (left.get(i), right.get(i)) {
            (Some(l), Some(r)) => {
                if (&l.name, l.flags, l.inst_types_mask, l.size_kb, l.func_id)
                    != (&r.name, r.flags, r.inst_types_mask, r.size_kb, r.func_id)
                {
                    push_diff(
                        diffs,
                        "sections",
                        format!("section#{i}"),
                        format_section(l),
                        format_section(r),
                    );
                }
            }
            (Some(l), None) => {
                push_diff(
                    diffs,
                    "sections",
                    format!("section#{i}"),
                    format_section(l),
                    "<absent>",
                );
            }
            (None, Some(r)) => {
                push_diff(
                    diffs,
                    "sections",
                    format!("section#{i}"),
                    "<absent>",
                    format_section(r),
                );
            }
            (None, None) => {}
        }
    }
}

fn compare_languages(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let ll = &left.manifest.languages;
    let rl = &right.manifest.languages;

    if ll.len() != rl.len() {
        push_diff(
            diffs,
            "languages",
            "count",
            ll.len().to_string(),
            rl.len().to_string(),
        );
    }

    let l_by_id: BTreeMap<u16, &crate::vm::ManifestLanguage> =
        ll.iter().map(|l| (l.lang_id, l)).collect();
    let r_by_id: BTreeMap<u16, &crate::vm::ManifestLanguage> =
        rl.iter().map(|l| (l.lang_id, l)).collect();

    let ids: BTreeSet<u16> = l_by_id.keys().chain(r_by_id.keys()).copied().collect();
    for id in ids {
        match (l_by_id.get(&id), r_by_id.get(&id)) {
            (Some(l), None) => {
                push_diff(
                    diffs,
                    "languages",
                    format!("LANGID {id}"),
                    format!("present ({} strings)", l.strings.len()),
                    "<absent>",
                );
            }
            (None, Some(r)) => {
                push_diff(
                    diffs,
                    "languages",
                    format!("LANGID {id}"),
                    "<absent>",
                    format!("present ({} strings)", r.strings.len()),
                );
            }
            (Some(l), Some(r)) => {
                if l.font_name != r.font_name {
                    push_diff(
                        diffs,
                        "languages",
                        format!("LANGID {id}.font_name"),
                        format!("{:?}", l.font_name),
                        format!("{:?}", r.font_name),
                    );
                }
                if l.font_size != r.font_size {
                    push_diff(
                        diffs,
                        "languages",
                        format!("LANGID {id}.font_size"),
                        format!("{:?}", l.font_size),
                        format!("{:?}", r.font_size),
                    );
                }
                if l.dlg_offset != r.dlg_offset {
                    push_diff(
                        diffs,
                        "languages",
                        format!("LANGID {id}.dlg_offset"),
                        l.dlg_offset.to_string(),
                        r.dlg_offset.to_string(),
                    );
                }
                if l.rtl != r.rtl {
                    push_diff(
                        diffs,
                        "languages",
                        format!("LANGID {id}.rtl"),
                        l.rtl.to_string(),
                        r.rtl.to_string(),
                    );
                }
                if l.strings.len() != r.strings.len() {
                    push_diff(
                        diffs,
                        "languages",
                        format!("LANGID {id}.string_count"),
                        l.strings.len().to_string(),
                        r.strings.len().to_string(),
                    );
                }
                let common = l.strings.len().min(r.strings.len());
                let mut emitted = 0usize;
                let mut suppressed = 0usize;
                for idx in 0..common {
                    if l.strings[idx] != r.strings[idx] {
                        if emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                            push_diff(
                                diffs,
                                "languages",
                                format!("LANGID {id}.str[{idx}]"),
                                format!("{:?}", format_template(&l.strings[idx])),
                                format!("{:?}", format_template(&r.strings[idx])),
                            );
                            emitted += 1;
                        } else {
                            suppressed += 1;
                        }
                    }
                }
                if suppressed > 0 {
                    push_diff(
                        diffs,
                        "languages",
                        format!("LANGID {id}.additional_string_diffs"),
                        format!("{suppressed} more language string diff(s) omitted"),
                        String::new(),
                    );
                }
            }
            (None, None) => {}
        }
    }
}

fn compare_vm(left: &DetailedInspectData, right: &DetailedInspectData, diffs: &mut Vec<DiffItem>) {
    let lvm = &left.manifest.vm;
    let rvm = &right.manifest.vm;

    if lvm.const_pool.len() != rvm.const_pool.len() {
        push_diff(
            diffs,
            "vm",
            "const_pool.len",
            lvm.const_pool.len().to_string(),
            rvm.const_pool.len().to_string(),
        );
    } else if lvm.const_pool != rvm.const_pool {
        let mut emitted = 0usize;
        for (idx, (lc, rc)) in lvm.const_pool.iter().zip(&rvm.const_pool).enumerate() {
            if lc != rc && emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                push_diff(
                    diffs,
                    "vm",
                    format!("const_pool[{idx}]"),
                    format!("{lc:?}"),
                    format!("{rc:?}"),
                );
                emitted += 1;
            }
        }
    }
    if lvm.code_targets != rvm.code_targets {
        let first_diff = lvm
            .code_targets
            .iter()
            .zip(&rvm.code_targets)
            .position(|(a, b)| a != b);
        let (l_desc, r_desc) = match first_diff {
            Some(idx) => (
                format!(
                    "{} target(s), [{}]={:?}",
                    lvm.code_targets.len(),
                    idx,
                    lvm.code_targets[idx]
                ),
                format!(
                    "{} target(s), [{}]={:?}",
                    rvm.code_targets.len(),
                    idx,
                    rvm.code_targets[idx]
                ),
            ),
            None => (
                format!("{} target(s)", lvm.code_targets.len()),
                format!("{} target(s)", rvm.code_targets.len()),
            ),
        };
        push_diff(diffs, "vm", "code_targets", l_desc, r_desc);
    }
    if lvm.functions.len() != rvm.functions.len() {
        push_diff(
            diffs,
            "vm",
            "functions.len",
            lvm.functions.len().to_string(),
            rvm.functions.len().to_string(),
        );
    }

    let mut emitted = 0usize;
    let mut suppressed = 0usize;
    for i in 0..lvm.functions.len().max(rvm.functions.len()) {
        match (lvm.functions.get(i), rvm.functions.get(i)) {
            (Some(lf), Some(rf)) if lf != rf => {
                if emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                    push_diff(
                        diffs,
                        "vm",
                        format!("fn#{i}"),
                        format!(
                            "{:?} (params={}, locals={}, {} instrs)",
                            lf.name,
                            lf.param_count,
                            lf.local_count,
                            lf.code.len()
                        ),
                        format!(
                            "{:?} (params={}, locals={}, {} instrs)",
                            rf.name,
                            rf.param_count,
                            rf.local_count,
                            rf.code.len()
                        ),
                    );
                    emitted += 1;
                } else {
                    suppressed += 1;
                }
            }
            (Some(lf), None) => {
                push_diff(diffs, "vm", format!("fn#{i}"), format!("{:?}", lf.name), "<absent>");
            }
            (None, Some(rf)) => {
                push_diff(diffs, "vm", format!("fn#{i}"), "<absent>", format!("{:?}", rf.name));
            }
            _ => {}
        }
    }
    if suppressed > 0 {
        push_diff(
            diffs,
            "vm",
            "additional_fn_diffs",
            format!("{suppressed} more VM function diff(s) omitted"),
            String::new(),
        );
    }
}

fn compare_assets(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let la = &left.report.assets;
    let ra = &right.report.assets;

    if la.len() != ra.len() {
        push_diff(
            diffs,
            "assets",
            "count",
            la.len().to_string(),
            ra.len().to_string(),
        );
    }

    let mut emitted = 0usize;
    let mut suppressed = 0usize;
    for i in 0..la.len().max(ra.len()) {
        match (la.get(i), ra.get(i)) {
            (Some(l), Some(r)) if l != r => {
                if emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                    push_diff(
                        diffs,
                        "assets",
                        format!("asset[{i}]"),
                        format!(
                            "offset=0x{:X} raw={} B stored={:?} dedup={}",
                            l.offset, l.uncompressed_len, l.stored_len, l.deduplicated
                        ),
                        format!(
                            "offset=0x{:X} raw={} B stored={:?} dedup={}",
                            r.offset, r.uncompressed_len, r.stored_len, r.deduplicated
                        ),
                    );
                    emitted += 1;
                } else {
                    suppressed += 1;
                }
            }
            (Some(l), None) => {
                push_diff(
                    diffs,
                    "assets",
                    format!("asset[{i}]"),
                    format!("raw={} B", l.uncompressed_len),
                    "<absent>",
                );
            }
            (None, Some(r)) => {
                push_diff(
                    diffs,
                    "assets",
                    format!("asset[{i}]"),
                    "<absent>",
                    format!("raw={} B", r.uncompressed_len),
                );
            }
            _ => {}
        }
    }
    if suppressed > 0 {
        push_diff(
            diffs,
            "assets",
            "additional_asset_diffs",
            format!("{suppressed} more asset diff(s) omitted"),
            String::new(),
        );
    }
}

fn print_human_diff(report: &DiffReport) {
    println!(
        "Left:  {} ({} bytes)",
        report.left, report.left_file_size
    );
    println!(
        "Right: {} ({} bytes)",
        report.right, report.right_file_size
    );
    if report.equivalent {
        println!("\nInstallers are structurally equivalent (0 differences).");
        return;
    }

    println!("\nFound {} structural difference(s):", report.diff_count);
    for (cat, cnt) in &report.category_counts {
        println!("  {cat}: {cnt}");
    }
    println!();
    for item in &report.differences {
        println!("[{}] {}", item.category, item.field);
        println!("  - left:  {}", item.left);
        println!("  + right: {}", item.right);
    }
}
