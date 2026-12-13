//! `rsis diff <left.exe> <right.exe> [--json] [--ignore-crc]` structural installer diff.
//!
//! Structurally compares two NSIS/RSIS executables across PE metadata & resources, overlay flags,
//! CRC32, compression codec/solid framing, header blocks, pages, sections, `NB_ENTRIES` counts &
//! opcodes, `NB_STRINGS`, `NB_LANGTABLES`, and datablock chunk counts/sizes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;

use crate::pe::{
    ResourceId, RT_ACCELERATOR, RT_BITMAP, RT_CURSOR, RT_DIALOG, RT_FONT, RT_FONTDIR,
    RT_GROUP_CURSOR, RT_GROUP_ICON, RT_HTML, RT_ICON, RT_MANIFEST, RT_MENU, RT_MESSAGETABLE,
    RT_RCDATA, RT_STRING, RT_VERSION,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cli::args::DiffArgs;
use crate::cli::error::{CliError, Result};
use crate::cli::inspect::{
    extract_all_strings, inspect_file_full, resolve_str_ref, DatablockChunkInfo,
    DetailedInspectData, PageSummary, SectionSummary,
};

const MAX_DETAILED_ITEMS_PER_GROUP: usize = 24;

/// A single structural difference between two installers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffItem {
    pub category: String,
    pub field: String,
    pub left: String,
    pub right: String,
}

/// Complete structural diff report between two NSIS/RSIS installer executables.
#[derive(Debug, Serialize)]
pub struct DiffReport {
    pub left: String,
    pub right: String,
    pub equivalent: bool,
    pub diff_count: usize,
    pub left_file_size: usize,
    pub right_file_size: usize,
    pub category_counts: BTreeMap<String, usize>,
    pub differences: Vec<DiffItem>,
}

/// Execute `rsis diff <left.exe> <right.exe> [--json] [--ignore-crc]`.
///
/// Exits `0` when both installers are structurally equivalent and `1` when differences exist.
pub fn run_diff(args: DiffArgs) -> Result<ExitCode> {
    if !args.left.is_file() {
        return Err(CliError::InputNotFound(args.left));
    }
    if !args.right.is_file() {
        return Err(CliError::InputNotFound(args.right));
    }

    let report = diff_files(&args.left, &args.right, args.ignore_crc)?;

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

/// Structurally compare two NSIS/RSIS executables on disk.
pub fn diff_files(left_path: &Path, right_path: &Path, ignore_crc: bool) -> Result<DiffReport> {
    let left = inspect_file_full(left_path, ignore_crc)?;
    let right = inspect_file_full(right_path, ignore_crc)?;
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
    let mut diffs: Vec<DiffItem> = Vec::new();

    compare_pe(left, right, &mut diffs);
    compare_resources(left, right, &mut diffs);
    compare_overlay(left, right, &mut diffs);
    compare_header(left, right, &mut diffs);
    compare_pages(&left.report.blocks.pages, &right.report.blocks.pages, &mut diffs);
    compare_sections(
        &left.report.blocks.sections,
        &right.report.blocks.sections,
        &mut diffs,
    );
    compare_entries(left, right, &mut diffs);
    compare_strings(left, right, &mut diffs);
    compare_lang_tables(left, right, &mut diffs);
    compare_datablock(left, right, &mut diffs);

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
    if lp.dll_characteristics != rp.dll_characteristics {
        push_diff(
            diffs,
            "pe",
            "dll_characteristics",
            format!("0x{:04X}", lp.dll_characteristics),
            format!("0x{:04X}", rp.dll_characteristics),
        );
    }
    if lp.has_ndata != rp.has_ndata {
        push_diff(
            diffs,
            "pe",
            "has_ndata",
            lp.has_ndata.to_string(),
            rp.has_ndata.to_string(),
        );
    }

    let l_secs: Vec<&str> = lp.sections.iter().map(|s| s.name.as_str()).collect();
    let r_secs: Vec<&str> = rp.sections.iter().map(|s| s.name.as_str()).collect();
    if l_secs != r_secs {
        push_diff(diffs, "pe", "sections", l_secs.join(", "), r_secs.join(", "));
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
    let digest = Sha256::digest(data);
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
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
        let diff_pair = match (lmap.get(key), rmap.get(key)) {
            (Some((ls, _, lh)), None) => {
                Some((format!("{ls} B (sha256:{lh})"), "<absent>".to_string()))
            }
            (None, Some((rs, _, rh))) => {
                Some(("<absent>".to_string(), format!("{rs} B (sha256:{rh})")))
            }
            (Some((ls, lhash, lh)), Some((rs, rhash, rh))) if ls != rs || lhash != rhash => {
                Some((
                    format!("{ls} B (sha256:{lh})"),
                    format!("{rs} B (sha256:{rh})"),
                ))
            }
            _ => None,
        };

        if let Some((lv, rv)) = diff_pair {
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
    let lc = &left.report.compression;
    let rc = &right.report.compression;

    if lo.first_header_flags != ro.first_header_flags {
        push_diff(
            diffs,
            "overlay",
            "first_header_flags",
            format!("0x{:08X}", lo.first_header_flags),
            format!("0x{:08X}", ro.first_header_flags),
        );
    }
    if lo.crc_enabled != ro.crc_enabled {
        push_diff(
            diffs,
            "overlay",
            "crc_enabled",
            lo.crc_enabled.to_string(),
            ro.crc_enabled.to_string(),
        );
    }
    if lo.crc32 != ro.crc32 {
        push_diff(
            diffs,
            "overlay",
            "crc32",
            lo.crc32_hex.clone().unwrap_or_else(|| "none".to_string()),
            ro.crc32_hex.clone().unwrap_or_else(|| "none".to_string()),
        );
    }
    if lc.codec != rc.codec {
        push_diff(diffs, "overlay", "codec", &lc.codec, &rc.codec);
    }
    if lc.solid != rc.solid {
        push_diff(
            diffs,
            "overlay",
            "solid",
            lc.solid.to_string(),
            rc.solid.to_string(),
        );
    }
}

fn compare_header(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let lh = &left.report.header;
    let rh = &right.report.header;

    if lh.target != rh.target {
        push_diff(diffs, "header", "target", &lh.target, &rh.target);
    }
    if lh.flags != rh.flags {
        push_diff(
            diffs,
            "header",
            "flags",
            format!("0x{:08X} [{}]", lh.flags, lh.flag_names.join("|")),
            format!("0x{:08X} [{}]", rh.flags, rh.flag_names.join("|")),
        );
    }
    if lh.langtable_size != rh.langtable_size {
        push_diff(
            diffs,
            "header",
            "langtable_size",
            lh.langtable_size.to_string(),
            rh.langtable_size.to_string(),
        );
    }
    if lh.has_bg_gradient != rh.has_bg_gradient {
        push_diff(
            diffs,
            "header",
            "has_bg_gradient",
            lh.has_bg_gradient.to_string(),
            rh.has_bg_gradient.to_string(),
        );
    }
    if lh.install_dir != rh.install_dir {
        push_diff(
            diffs,
            "header",
            "install_dir",
            lh.install_dir
                .as_deref()
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|| "<none>".to_string()),
            rh.install_dir
                .as_deref()
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|| "<none>".to_string()),
        );
    }

    let cb_keys: BTreeSet<&String> = lh.callbacks.keys().chain(rh.callbacks.keys()).collect();
    for key in cb_keys {
        let lv = lh.callbacks.get(key);
        let rv = rh.callbacks.get(key);
        if lv != rv {
            push_diff(
                diffs,
                "header",
                format!("callback.{key}"),
                lv.map(|v| format!("@{v}")).unwrap_or_else(|| "<absent>".to_string()),
                rv.map(|v| format!("@{v}")).unwrap_or_else(|| "<absent>".to_string()),
            );
        }
    }

    if left.report.blocks.ctl_colors != right.report.blocks.ctl_colors {
        push_diff(
            diffs,
            "header",
            "ctl_colors",
            format!("{} record(s)", left.report.blocks.ctl_colors.len()),
            format!("{} record(s)", right.report.blocks.ctl_colors.len()),
        );
    }

    if left.report.blocks.bg_font != right.report.blocks.bg_font {
        let fmt_font = |f: &Option<crate::format::BgFont>| match f {
            Some(font) => format!(
                "{:?} (height={}, weight={})",
                font.face_name, font.height, font.weight
            ),
            None => "none".to_string(),
        };
        push_diff(
            diffs,
            "header",
            "bg_font",
            fmt_font(&left.report.blocks.bg_font),
            fmt_font(&right.report.blocks.bg_font),
        );
    }
}

fn format_page(p: &PageSummary) -> String {
    format!(
        "{} (dlg={}, flags=0x{:X}, pre={}, show={}, leave={}, caption={:?})",
        p.wndproc,
        p.dlg_id,
        p.flags,
        p.prefunc,
        p.showfunc,
        p.leavefunc,
        p.caption.as_deref().unwrap_or("")
    )
}

fn compare_pages(left: &[PageSummary], right: &[PageSummary], diffs: &mut Vec<DiffItem>) {
    if left.len() != right.len() {
        push_diff(
            diffs,
            "pages",
            "count",
            left.len().to_string(),
            right.len().to_string(),
        );
    }
    let max_len = left.len().max(right.len());
    for i in 0..max_len {
        match (left.get(i), right.get(i)) {
            (Some(l), Some(r)) => {
                if (l.dlg_id, &l.wndproc, l.flags, l.prefunc, l.showfunc, l.leavefunc, &l.caption)
                    != (r.dlg_id, &r.wndproc, r.flags, r.prefunc, r.showfunc, r.leavefunc, &r.caption)
                {
                    push_diff(diffs, "pages", format!("page#{i}"), format_page(l), format_page(r));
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
        "{:?} (flags=0x{:X} [{}], inst_types=0x{:X}, code={}..+{}, size={} KiB)",
        s.name,
        s.flags,
        s.flag_names.join(","),
        s.install_types,
        s.code,
        s.code_size,
        s.size_kb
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
    let max_len = left.len().max(right.len());
    for i in 0..max_len {
        match (left.get(i), right.get(i)) {
            (Some(l), Some(r)) => {
                if (&l.name, l.flags, l.install_types, l.code, l.code_size, l.size_kb)
                    != (&r.name, r.flags, r.install_types, r.code, r.code_size, r.size_kb)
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

fn compare_entries(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let le = &left.report.blocks.entries;
    let re = &right.report.blocks.entries;

    if le.count != re.count {
        push_diff(
            diffs,
            "entries",
            "count",
            le.count.to_string(),
            re.count.to_string(),
        );
    }
    if le.has_write_uninstaller != re.has_write_uninstaller {
        push_diff(
            diffs,
            "entries",
            "has_write_uninstaller",
            le.has_write_uninstaller.to_string(),
            re.has_write_uninstaller.to_string(),
        );
    }

    let op_keys: BTreeSet<&String> = le
        .opcode_counts
        .keys()
        .chain(re.opcode_counts.keys())
        .collect();
    for op in op_keys {
        let lc = le.opcode_counts.get(op).copied().unwrap_or(0);
        let rc = re.opcode_counts.get(op).copied().unwrap_or(0);
        if lc != rc {
            push_diff(
                diffs,
                "entries",
                format!("opcode_count.{op}"),
                lc.to_string(),
                rc.to_string(),
            );
        }
    }

    let common_len = left.parsed.entries.len().min(right.parsed.entries.len());
    let mut emitted = 0usize;
    let mut suppressed = 0usize;
    for idx in 0..common_len {
        let l = &left.parsed.entries[idx];
        let r = &right.parsed.entries[idx];
        if l != r {
            if emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                push_diff(
                    diffs,
                    "entries",
                    format!("entry@{idx}"),
                    format!("{} {:?}", l.which.nsis_name(), l.offsets),
                    format!("{} {:?}", r.which.nsis_name(), r.offsets),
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
            "entries",
            "additional_entry_diffs",
            format!("{suppressed} more instruction diff(s) omitted"),
            String::new(),
        );
    }
}

fn compare_strings(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let ls = &left.report.blocks.strings;
    let rs = &right.report.blocks.strings;

    if ls.unicode != rs.unicode {
        push_diff(
            diffs,
            "strings",
            "unicode",
            ls.unicode.to_string(),
            rs.unicode.to_string(),
        );
    }
    if ls.bytes != rs.bytes {
        push_diff(
            diffs,
            "strings",
            "bytes",
            ls.bytes.to_string(),
            rs.bytes.to_string(),
        );
    }
    if ls.string_count != rs.string_count {
        push_diff(
            diffs,
            "strings",
            "string_count",
            ls.string_count.to_string(),
            rs.string_count.to_string(),
        );
    }

    if left.parsed.strings_raw != right.parsed.strings_raw {
        let l_set: BTreeSet<String> = extract_all_strings(
            &left.parsed.strings_raw,
            &left.string_table,
            left.parsed.lang_tables.last(),
            ls.unicode,
        )
        .into_iter()
        .collect();
        let r_set: BTreeSet<String> = extract_all_strings(
            &right.parsed.strings_raw,
            &right.string_table,
            right.parsed.lang_tables.last(),
            rs.unicode,
        )
        .into_iter()
        .collect();

        let mut emitted = 0usize;
        let mut suppressed = 0usize;
        for removed in l_set.difference(&r_set) {
            if emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                push_diff(diffs, "strings", "string", format!("{removed:?}"), "<removed>");
                emitted += 1;
            } else {
                suppressed += 1;
            }
        }
        for added in r_set.difference(&l_set) {
            if emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                push_diff(diffs, "strings", "string", "<absent>", format!("{added:?}"));
                emitted += 1;
            } else {
                suppressed += 1;
            }
        }
        if suppressed > 0 {
            push_diff(
                diffs,
                "strings",
                "additional_string_diffs",
                format!("{suppressed} more string diff(s) omitted"),
                String::new(),
            );
        }
    }
}

fn compare_lang_tables(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let lts = &left.report.blocks.lang_tables;
    let rts = &right.report.blocks.lang_tables;

    if lts.len() != rts.len() {
        push_diff(
            diffs,
            "lang_tables",
            "count",
            lts.len().to_string(),
            rts.len().to_string(),
        );
    }

    let l_by_id: BTreeMap<u16, (&crate::cli::inspect::LangTableSummary, &crate::format::LangTable)> =
        lts.iter()
            .zip(left.parsed.lang_tables.iter())
            .map(|(sum, raw)| (sum.lang_id, (sum, raw)))
            .collect();
    let r_by_id: BTreeMap<u16, (&crate::cli::inspect::LangTableSummary, &crate::format::LangTable)> =
        rts.iter()
            .zip(right.parsed.lang_tables.iter())
            .map(|(sum, raw)| (sum.lang_id, (sum, raw)))
            .collect();

    let all_ids: BTreeSet<u16> = l_by_id.keys().chain(r_by_id.keys()).copied().collect();
    for lang_id in all_ids {
        match (l_by_id.get(&lang_id), r_by_id.get(&lang_id)) {
            (Some((ls, _)), None) => {
                push_diff(
                    diffs,
                    "lang_tables",
                    format!("LANGID {lang_id}"),
                    format!("present (slots={}, name={:?})", ls.string_slots, ls.name.as_deref().unwrap_or("")),
                    "<absent>",
                );
            }
            (None, Some((rs, _))) => {
                push_diff(
                    diffs,
                    "lang_tables",
                    format!("LANGID {lang_id}"),
                    "<absent>",
                    format!("present (slots={}, name={:?})", rs.string_slots, rs.name.as_deref().unwrap_or("")),
                );
            }
            (Some((ls, lraw)), Some((rs, rraw))) => {
                if ls.rtl != rs.rtl {
                    push_diff(
                        diffs,
                        "lang_tables",
                        format!("LANGID {lang_id}.rtl"),
                        ls.rtl.to_string(),
                        rs.rtl.to_string(),
                    );
                }
                if ls.string_slots != rs.string_slots {
                    push_diff(
                        diffs,
                        "lang_tables",
                        format!("LANGID {lang_id}.string_slots"),
                        ls.string_slots.to_string(),
                        rs.string_slots.to_string(),
                    );
                }
                if ls.name != rs.name {
                    push_diff(
                        diffs,
                        "lang_tables",
                        format!("LANGID {lang_id}.name"),
                        format!("{:?}", ls.name.as_deref().unwrap_or("")),
                        format!("{:?}", rs.name.as_deref().unwrap_or("")),
                    );
                }
                if ls.caption != rs.caption {
                    push_diff(
                        diffs,
                        "lang_tables",
                        format!("LANGID {lang_id}.caption"),
                        format!("{:?}", ls.caption.as_deref().unwrap_or("")),
                        format!("{:?}", rs.caption.as_deref().unwrap_or("")),
                    );
                }
                if ls.branding != rs.branding {
                    push_diff(
                        diffs,
                        "lang_tables",
                        format!("LANGID {lang_id}.branding"),
                        format!("{:?}", ls.branding.as_deref().unwrap_or("")),
                        format!("{:?}", rs.branding.as_deref().unwrap_or("")),
                    );
                }

                // Compare remaining resolved langstring slots
                let common_slots = lraw.strings.len().min(rraw.strings.len());
                let mut slot_emitted = 0usize;
                for slot in 3..common_slots {
                    let lv = resolve_str_ref(lraw.strings[slot], Some(&left.string_table), Some(lraw));
                    let rv =
                        resolve_str_ref(rraw.strings[slot], Some(&right.string_table), Some(rraw));
                    if lv != rv && slot_emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                        push_diff(
                            diffs,
                            "lang_tables",
                            format!("LANGID {lang_id}.slot#{slot}"),
                            format!("{:?}", lv.as_deref().unwrap_or("")),
                            format!("{:?}", rv.as_deref().unwrap_or("")),
                        );
                        slot_emitted += 1;
                    }
                }
            }
            (None, None) => {}
        }
    }
}

fn format_chunk(c: &DatablockChunkInfo) -> String {
    match c.stored_payload_bytes {
        Some(stored) => format!(
            "offset=0x{:X} ({}={} B, raw={} B)",
            c.offset,
            if c.compressed { "comp" } else { "stored" },
            stored,
            c.uncompressed_bytes
        ),
        None => format!("offset=0x{:X} (raw={} B)", c.offset, c.uncompressed_bytes),
    }
}

fn compare_datablock(
    left: &DetailedInspectData,
    right: &DetailedInspectData,
    diffs: &mut Vec<DiffItem>,
) {
    let ld = &left.report.datablock;
    let rd = &right.report.datablock;

    if ld.entry_count != rd.entry_count {
        push_diff(
            diffs,
            "datablock",
            "chunk_count",
            ld.entry_count
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            rd.entry_count
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
        );
    }
    if ld.total_uncompressed_bytes != rd.total_uncompressed_bytes {
        push_diff(
            diffs,
            "datablock",
            "total_uncompressed_bytes",
            ld.total_uncompressed_bytes
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            rd.total_uncompressed_bytes
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
        );
    }

    let max_chunks = left.datablock_chunks.len().max(right.datablock_chunks.len());
    let mut emitted = 0usize;
    let mut suppressed = 0usize;
    for i in 0..max_chunks {
        let l = left.datablock_chunks.get(i);
        let r = right.datablock_chunks.get(i);
        if l != r {
            if emitted < MAX_DETAILED_ITEMS_PER_GROUP {
                push_diff(
                    diffs,
                    "datablock",
                    format!("chunk#{i}"),
                    l.map(format_chunk).unwrap_or_else(|| "<absent>".to_string()),
                    r.map(format_chunk).unwrap_or_else(|| "<absent>".to_string()),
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
            "datablock",
            "additional_chunk_diffs",
            format!("{suppressed} more chunk diff(s) omitted"),
            String::new(),
        );
    }
}

fn print_human_diff(report: &DiffReport) {
    println!("=== RSIS Installer Diff ===");
    println!("Left:   {} ({} bytes)", report.left, report.left_file_size);
    println!("Right:  {} ({} bytes)", report.right, report.right_file_size);

    if report.equivalent {
        println!("\nResult: structurally equivalent (0 differences)");
        return;
    }

    println!(
        "\nResult: {} difference(s) across {} category(s)",
        report.diff_count,
        report.category_counts.len()
    );

    const CATEGORY_ORDER: &[(&str, &str)] = &[
        ("pe", "PE Metadata"),
        ("resources", "PE Resources"),
        ("overlay", "NSIS Overlay"),
        ("header", "Header"),
        ("pages", "Pages"),
        ("sections", "Sections"),
        ("entries", "Entries"),
        ("strings", "Strings"),
        ("lang_tables", "Language Tables"),
        ("datablock", "Datablock"),
    ];

    for &(cat_key, cat_title) in CATEGORY_ORDER {
        let items: Vec<&DiffItem> = report
            .differences
            .iter()
            .filter(|d| d.category == cat_key)
            .collect();
        if items.is_empty() {
            continue;
        }
        println!("\n[{cat_title}] ({})", items.len());
        for item in items {
            if item.right.is_empty() {
                println!("  * {}: {}", item.field, item.left);
            } else {
                println!("  * {}:", item.field);
                println!("      - {}", item.left);
                println!("      + {}", item.right);
            }
        }
    }
}
