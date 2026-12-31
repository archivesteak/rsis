//! Section tree, file/glob, registry, INI, shortcut, and environment variable lowering.

use std::collections::BTreeSet;

use nsi_rs::ir::{CompressMode, DatablockAsset, FileTimestamp};
use rsis_core::common::{
    OverwriteMode, RegRoot, RegValueKind, ShowWindowCmd, SF_BOLD, SF_EXPAND, SF_RO, SF_SECGRP,
    SF_SECGRPEND, SF_SELECTED,
};
use rsis_core::vm::{
    BuiltinId, EnvAction, HostOp, ManifestSection, ReceiptRecordKind, StringTemplate, VmInstr,
};

use crate::spec::error::SpecError;
use crate::spec::lower::arp_uninstall::{
    emit_receipt_record_path, emit_receipt_record_reg_value, AutoUninstallInventory,
};
use crate::spec::lower::vm_emit::FnEmitter;
use crate::spec::lower::ProgramLowerer;
use crate::spec::model::{
    EnvVarSpec, FileEntrySpec, FileGlobSpec, IniEntrySpec, InstallerSpec, RegEntrySpec,
    RegValueKindSpec, ShortcutSpec, SpecSection,
};
use crate::spec::resolve::{
    expand_file_glob_checked, normalize_win_dest_path, resolve_file_timestamp,
    resolve_host_path_checked,
};
use crate::spec::validate::MAX_SPEC_DEPTH;

pub(super) fn collect_effective_sections(spec: &InstallerSpec) -> Vec<SpecSection> {
    let has_top_level = !spec.files.is_empty()
        || !spec.files_glob.is_empty()
        || !spec.dirs.is_empty()
        || !spec.registry.is_empty()
        || !spec.ini.is_empty()
        || !spec.shortcuts.is_empty()
        || !spec.env_vars.is_empty()
        || !spec.steps.is_empty();

    let mut out = Vec::with_capacity(spec.sections.len() + usize::from(has_top_level));
    if has_top_level {
        let install_types = if !spec.install_types.is_empty() {
            (1..=spec.install_types.len().min(32)).collect()
        } else {
            Vec::new()
        };
        out.push(SpecSection {
            id: Some("MAIN".to_string()),
            name: spec.name.clone(),
            description: spec.description.clone(),
            selected: true,
            read_only: true,
            bold: false,
            hidden: spec.sections.is_empty(),
            expanded: false,
            group: false,
            children: Vec::new(),
            install_types,
            extra_size_kb: 0,
            files: spec.files.clone(),
            files_glob: spec.files_glob.clone(),
            dirs: spec.dirs.clone(),
            registry: spec.registry.clone(),
            ini: spec.ini.clone(),
            shortcuts: spec.shortcuts.clone(),
            env_vars: spec.env_vars.clone(),
            steps: spec.steps.clone(),
        });
    }
    out.extend(spec.sections.iter().cloned());
    if out.is_empty() {
        out.push(SpecSection {
            hidden: true,
            ..SpecSection::new(spec.name.clone())
        });
    }
    out
}

pub(super) struct SectionLoweringOut<'a> {
    pub sections: &'a mut Vec<ManifestSection>,
    pub descriptions: &'a mut Vec<Option<StringTemplate>>,
    pub inv: &'a mut AutoUninstallInventory,
    pub total_installed_bytes: &'a mut u64,
    pub emit_receipt: bool,
}

impl ProgramLowerer<'_, '_, '_> {
    pub(super) fn lower_section_tree(
        &mut self,
        sec: &SpecSection,
        field_path: &str,
        out: &mut SectionLoweringOut<'_>,
        depth: usize,
    ) -> Result<(), SpecError> {
        if depth >= MAX_SPEC_DEPTH {
            return Err(SpecError::Lower(format!(
                "{field_path}: section group nesting exceeds maximum depth of {MAX_SPEC_DEPTH}"
            )));
        }
        let name_tpl = if sec.hidden {
            StringTemplate::empty()
        } else {
            self.vm.parse_template(&sec.name)
        };
        let desc_tpl = sec
            .description
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(|d| self.vm.parse_template(d));

        if sec.is_group() {
            let mut flags = SF_SECGRP | SF_SELECTED;
            if sec.expanded {
                flags |= SF_EXPAND;
            }
            if sec.bold {
                flags |= SF_BOLD;
            }
            out.sections.push(ManifestSection {
                name: name_tpl,
                flags,
                inst_types_mask: 0,
                size_kb: 0,
                func_id: None,
            });
            out.descriptions.push(desc_tpl);
            for (ci, child) in sec.children.iter().enumerate() {
                self.lower_section_tree(
                    child,
                    &format!("{field_path}.children[{ci}]"),
                    out,
                    depth + 1,
                )?;
            }
            out.sections.push(ManifestSection {
                name: StringTemplate::empty(),
                flags: SF_SELECTED | SF_SECGRPEND,
                inst_types_mask: 0,
                size_kb: 0,
                func_id: None,
            });
            out.descriptions.push(None);
            return Ok(());
        }

        let mut flags = 0u32;
        if sec.selected || sec.hidden {
            flags |= SF_SELECTED;
        }
        if sec.read_only {
            flags |= SF_RO;
        }
        if sec.bold {
            flags |= SF_BOLD;
        }

        let mut inst_types_mask = 0u32;
        if sec.hidden || sec.read_only {
            inst_types_mask = u32::MAX;
        }
        for &it in &sec.install_types {
            if (1..=32).contains(&it) {
                inst_types_mask |= 1u32 << (it - 1);
            }
        }

        let is_uninstall = self.is_uninstall;
        let emit_receipt = out.emit_receipt;
        let sec_fn_name = format!(
            "__rsis_sec_{}_{}",
            if is_uninstall { "un" } else { "in" },
            out.sections.len()
        );
        let fid = self.vm.reserve_function(&sec_fn_name, 0);
        let mut section_bytes: u64 = 0;

        let mut emitter = self.emitter(&[]).with_receipt(emit_receipt && !is_uninstall);

        // Default `$OUTDIR = $INSTDIR` at start of installer section
        if !is_uninstall {
            emitter.emit(VmInstr::LoadBuiltin(BuiltinId::InstDir));
            emitter.emit(VmInstr::PushBool(true));
            emitter.emit(VmInstr::PushBool(false));
            emitter.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
            emitter.emit(VmInstr::Pop);
        }

        // 1. Explicit dirs
        for dir in &sec.dirs {
            let norm = normalize_win_dest_path(dir);
            emitter.emit_template_str(&norm);
            emitter.emit(VmInstr::PushBool(false));
            emitter.emit(VmInstr::PushBool(false));
            emitter.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
            emitter.emit(VmInstr::Pop);
            if !is_uninstall {
                out.inv.record_dir(&norm);
                if emit_receipt {
                    emit_receipt_record_path(&mut emitter, ReceiptRecordKind::Dir, &norm);
                }
            }
        }

        // 2. Explicit files
        for (fi, file) in sec.files.iter().enumerate() {
            let size = emit_file_entry(
                &mut emitter,
                file,
                &format!("{field_path}.files[{fi}]"),
                out.inv,
                is_uninstall,
                emit_receipt,
            )?;
            section_bytes = section_bytes.saturating_add(size);
        }

        // 3. Deterministic file globs
        for (gi, glob) in sec.files_glob.iter().enumerate() {
            let size = emit_file_glob(
                &mut emitter,
                glob,
                &format!("{field_path}.filesGlob[{gi}]"),
                out.inv,
                is_uninstall,
                emit_receipt,
            )?;
            section_bytes = section_bytes.saturating_add(size);
        }

        // 4. Registry entries
        for (ri, reg) in sec.registry.iter().enumerate() {
            emit_reg_entry(
                &mut emitter,
                reg,
                &format!("{field_path}.registry[{ri}]"),
                out.inv,
                is_uninstall,
                emit_receipt,
            )?;
        }

        // 5. INI entries
        for ini in &sec.ini {
            emit_ini_entry(&mut emitter, ini, out.inv, is_uninstall, emit_receipt);
        }

        // 6. Shortcuts
        for sc in &sec.shortcuts {
            emit_shortcut_entry(&mut emitter, sc, out.inv, is_uninstall, emit_receipt);
        }

        // 7. Environment / PATH entries
        for ev in &sec.env_vars {
            emit_env_var_entry(&mut emitter, ev, out.inv, is_uninstall, emit_receipt);
        }

        // 8. Declarative statements
        emitter.emit_stmts(&sec.steps)?;
        section_bytes = section_bytes.saturating_add(emitter.extracted_bytes);

        emitter.finish_into(fid, 0);

        *out.total_installed_bytes = out.total_installed_bytes.saturating_add(section_bytes);
        let size_kb = (section_bytes.div_ceil(1024) as i64).saturating_add(sec.extra_size_kb);

        out.sections.push(ManifestSection {
            name: name_tpl,
            flags,
            inst_types_mask,
            size_kb,
            func_id: Some(fid),
        });
        out.descriptions.push(desc_tpl);

        Ok(())
    }
}

pub(super) fn emit_file_entry(
    emitter: &mut FnEmitter<'_, '_, '_>,
    file: &FileEntrySpec,
    field_path: &str,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) -> Result<u64, SpecError> {
    let dest = normalize_win_dest_path(&file.dest);
    let (asset, size, ts) = if let Some(inline_bytes) = file.effective_inline_bytes() {
        let ts = emitter
            .source_date_epoch
            .map(|e| rsis_core::common::unix_secs_to_filetime(e, true));
        let mut a = DatablockAsset::from_bytes(inline_bytes.to_vec());
        a.reserve = file.reserve;
        a.no_compress = file.no_compress;
        if file.no_compress {
            a.compress_mode = Some(CompressMode::Off);
        }
        a.compress_level = file.compress_level;
        a.for_uninstaller = is_uninstall;
        a.timestamp = ts;
        (a, inline_bytes.len() as u64, ts)
    } else if let Some(ref src) = file.source {
        let host = resolve_host_path_checked(
            src,
            emitter.base_dir,
            emitter.allowed_roots,
            &format!("{field_path}.source"),
        )?;
        let meta = std::fs::metadata(&host).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                SpecError::MissingFile {
                    kind: "section file",
                    path: host.clone(),
                }
            } else {
                SpecError::io(
                    format!("reading file metadata at {field_path} ('{}')", host.display()),
                    err,
                )
            }
        })?;
        let ts = resolve_file_timestamp(&host, emitter.source_date_epoch);
        let mut a = DatablockAsset::from_path(&host);
        a.reserve = file.reserve;
        a.no_compress = file.no_compress;
        if file.no_compress {
            a.compress_mode = Some(CompressMode::Off);
        }
        a.compress_level = file.compress_level;
        a.for_uninstaller = is_uninstall;
        a.timestamp = ts;
        a.file_size = Some(meta.len());
        (a, meta.len(), ts)
    } else {
        return Err(SpecError::validation(
            field_path,
            "file entry requires 'source', 'inlineBytes', or 'inlineText'",
        ));
    };

    let asset_id = emitter.add_asset(asset);
    emit_ensure_parent_dir(emitter, &dest);
    emit_extract_asset_call(emitter, asset_id, &dest, file.overwrite.into(), true, ts);

    if let Some(attrs) = file.attributes {
        emitter.emit_template_str(&dest);
        emitter.emit_const_int(attrs as i64);
        emitter.emit(VmInstr::HostCall(HostOp::SetFileAttributes, 2));
        emitter.emit(VmInstr::Pop);
    }

    if !is_uninstall {
        inv.record_file(&dest);
        if emit_receipt {
            emit_receipt_record_path(emitter, ReceiptRecordKind::File, &dest);
        }
    }
    Ok(size)
}

fn emit_file_glob(
    emitter: &mut FnEmitter<'_, '_, '_>,
    glob: &FileGlobSpec,
    field_path: &str,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) -> Result<u64, SpecError> {
    let resolved = expand_file_glob_checked(
        glob,
        emitter.base_dir,
        emitter.allowed_roots,
        field_path,
        emitter.source_date_epoch,
    )?;
    let mut total = 0u64;
    let mut created_dirs: BTreeSet<String> = BTreeSet::new();

    for rf in resolved {
        let mut a = DatablockAsset::from_path(&rf.host_path);
        a.reserve = rf.reserve;
        a.no_compress = rf.no_compress;
        if rf.no_compress {
            a.compress_mode = Some(CompressMode::Off);
        }
        a.for_uninstaller = is_uninstall;
        a.timestamp = rf.timestamp;
        a.file_size = Some(rf.size);
        let asset_id = emitter.add_asset(a);

        if let Some(pos) = rf.dest_path.rfind('\\') {
            let parent = &rf.dest_path[..pos];
            if !parent.is_empty() && created_dirs.insert(parent.to_string()) {
                emitter.emit_template_str(parent);
                emitter.emit(VmInstr::PushBool(false));
                emitter.emit(VmInstr::PushBool(false));
                emitter.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
                emitter.emit(VmInstr::Pop);
            }
        }

        emit_extract_asset_call(
            emitter,
            asset_id,
            &rf.dest_path,
            rf.overwrite.into(),
            true,
            rf.timestamp,
        );
        if !is_uninstall {
            inv.record_file(&rf.dest_path);
            if emit_receipt {
                emit_receipt_record_path(emitter, ReceiptRecordKind::File, &rf.dest_path);
            }
        }
        total = total.saturating_add(rf.size);
    }
    Ok(total)
}

pub(super) fn emit_ensure_parent_dir(emitter: &mut FnEmitter<'_, '_, '_>, dest: &str) {
    if let Some(pos) = dest.rfind('\\') {
        let parent = &dest[..pos];
        if !parent.is_empty() && !parent.eq_ignore_ascii_case("$INSTDIR") {
            emitter.emit_template_str(parent);
            emitter.emit(VmInstr::PushBool(false));
            emitter.emit(VmInstr::PushBool(false));
            emitter.emit(VmInstr::HostCall(HostOp::CreateDir, 3));
            emitter.emit(VmInstr::Pop);
        }
    }
}

fn emit_extract_asset_call(
    emitter: &mut FnEmitter<'_, '_, '_>,
    asset_id: u32,
    dest: &str,
    overwrite: OverwriteMode,
    allow_skip: bool,
    ts: Option<FileTimestamp>,
) {
    let (ft_low, ft_high) = ts.map_or((0i64, 0i64), |t| (t.low as i64, t.high as i64));
    emitter.emit_const_int(asset_id as i64);
    emitter.emit_template_str(dest);
    emitter.emit_const_int(overwrite.to_u8() as i64);
    emitter.emit(VmInstr::PushBool(allow_skip));
    emitter.emit_const_int(ft_low);
    emitter.emit_const_int(ft_high);
    emitter.emit(VmInstr::HostCall(HostOp::ExtractAsset, 6));
    emitter.emit(VmInstr::Pop);
}

fn emit_reg_entry(
    emitter: &mut FnEmitter<'_, '_, '_>,
    reg: &RegEntrySpec,
    field_path: &str,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) -> Result<(), SpecError> {
    let root = RegRoot::from(reg.root);
    let kind = RegValueKind::from(reg.kind);
    emitter.emit_const_int(root.to_u8() as i64);
    emitter.emit_template_str(&reg.subkey);
    emitter.emit_template_str(&reg.name);
    emitter.emit_const_int(kind.to_u8() as i64);

    match reg.kind {
        RegValueKindSpec::Binary | RegValueKindSpec::None => {
            let bytes = decode_reg_binary_hex(&reg.value, field_path)?;
            let mut asset = DatablockAsset::from_bytes(bytes);
            asset.for_uninstaller = is_uninstall;
            let asset_id = emitter.add_asset(asset);
            emitter.emit_const_int(asset_id as i64);
        }
        RegValueKindSpec::MultiSz => {
            let bytes = encode_reg_multi_sz_bytes(&reg.value);
            let mut asset = DatablockAsset::from_bytes(bytes);
            asset.for_uninstaller = is_uninstall;
            let asset_id = emitter.add_asset(asset);
            emitter.emit_const_int(asset_id as i64);
        }
        RegValueKindSpec::Dword | RegValueKindSpec::Qword => {
            emitter.emit_template_str(&reg.value);
            emitter.emit(VmInstr::ToInt(rsis_core::common::IntWidth::Bits64));
        }
        RegValueKindSpec::Sz | RegValueKindSpec::ExpandSz => {
            emitter.emit_template_str(&reg.value);
        }
    }

    emitter.emit(VmInstr::HostCall(HostOp::RegWrite, 5));
    emitter.emit(VmInstr::Pop);

    if !is_uninstall && reg.remove_on_uninstall {
        inv.reg_values
            .push((root, reg.subkey.clone(), reg.name.clone()));
        if emit_receipt {
            emit_receipt_record_reg_value(emitter, root, &reg.subkey, &reg.name);
        }
    }
    Ok(())
}

fn emit_ini_entry(
    emitter: &mut FnEmitter<'_, '_, '_>,
    ini: &IniEntrySpec,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) {
    let norm_file = normalize_win_dest_path(&ini.file);
    emitter.emit_template_str(&norm_file);
    emitter.emit_template_str(&ini.section);
    emitter.emit_template_str(&ini.key);
    emitter.emit_template_str(&ini.value);
    emitter.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
    emitter.emit(VmInstr::Pop);

    if !is_uninstall && ini.remove_on_uninstall {
        inv.ini_keys
            .push((norm_file.clone(), ini.section.clone(), ini.key.clone()));
        if emit_receipt {
            emitter.emit_const_int(ReceiptRecordKind::Ini.to_u8() as i64);
            emitter.emit_template_str(&norm_file);
            emitter.emit_template_str(&ini.section);
            emitter.emit_template_str(&ini.key);
            emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 4));
            emitter.emit(VmInstr::Pop);
        }
    }
}

pub(super) fn emit_shortcut_entry(
    emitter: &mut FnEmitter<'_, '_, '_>,
    sc: &ShortcutSpec,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) {
    let norm_link = normalize_win_dest_path(&sc.link);
    emit_ensure_parent_dir(emitter, &norm_link);
    emitter.emit_template_str(&norm_link);
    emitter.emit_template_str(&sc.target);
    emitter.emit_template_str(sc.parameters.as_deref().unwrap_or(""));
    emitter.emit_template_str(sc.icon_file.as_deref().unwrap_or(""));
    emitter.emit_const_int(sc.icon_index as i64);
    let show = sc
        .show_cmd
        .map(ShowWindowCmd::from)
        .unwrap_or(ShowWindowCmd::ShowNormal);
    emitter.emit_const_int(show.to_i32() as i64);
    emitter.emit_const_int(sc.hotkey as i64);
    emitter.emit_template_str(sc.description.as_deref().unwrap_or(""));
    emitter.emit(VmInstr::PushBool(sc.no_working_dir));
    emitter.emit(VmInstr::HostCall(HostOp::CreateShortcut, 9));
    emitter.emit(VmInstr::Pop);

    if !is_uninstall && sc.remove_on_uninstall {
        inv.shortcuts.push(norm_link.clone());
        inv.record_parent_dirs(&norm_link);
        if emit_receipt {
            emit_receipt_record_path(emitter, ReceiptRecordKind::Shortcut, &norm_link);
        }
    }
}

fn emit_env_var_entry(
    emitter: &mut FnEmitter<'_, '_, '_>,
    ev: &EnvVarSpec,
    inv: &mut AutoUninstallInventory,
    is_uninstall: bool,
    emit_receipt: bool,
) {
    let action = if ev.prepend_path {
        EnvAction::PrependPath
    } else if ev.append_path {
        EnvAction::AppendPath
    } else {
        EnvAction::Set
    };
    emitter.emit_const_int(ev.scope.to_id());
    emitter.emit_const_str(&ev.name);
    emitter.emit_template_str(&ev.value);
    emitter.emit_const_int(action.to_u8() as i64);
    emitter.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
    emitter.emit(VmInstr::Pop);

    if !is_uninstall && ev.remove_on_uninstall {
        inv.env_removals.push(ev.clone());
        if emit_receipt {
            let removal_action = if ev.append_path || ev.prepend_path {
                EnvAction::RemovePath
            } else {
                EnvAction::Delete
            };
            emitter.emit_const_int(ReceiptRecordKind::Env.to_u8() as i64);
            emitter.emit_const_int(ev.scope.to_id());
            emitter.emit_const_str(&ev.name);
            if removal_action == EnvAction::RemovePath {
                emitter.emit_template_str(&ev.value);
            } else {
                emitter.emit_const_str("");
            }
            emitter.emit_const_int(removal_action.to_u8() as i64);
            emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 5));
            emitter.emit(VmInstr::Pop);
        }
    }
}

fn decode_reg_binary_hex(raw: &str, field_path: &str) -> Result<Vec<u8>, SpecError> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(2) || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SpecError::validation(
            format!("{field_path}.value"),
            format!(
                "REG_BINARY/REG_NONE value must be an even-length hexadecimal string (got '{}')",
                raw
            ),
        ));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).expect("ASCII hex digits are valid UTF-8");
        let byte = u8::from_str_radix(s, 16).expect("ASCII hex digits parse as u8");
        out.push(byte);
    }
    Ok(out)
}

fn encode_reg_multi_sz_bytes(raw: &str) -> Vec<u8> {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() >= 4
        && clean.len().is_multiple_of(2)
        && clean.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut bytes = Vec::with_capacity(clean.len() / 2);
        for chunk in clean.as_bytes().as_chunks::<2>().0 {
            if let Ok(s) = std::str::from_utf8(chunk) {
                if let Ok(byte) = u8::from_str_radix(s, 16) {
                    bytes.push(byte);
                }
            }
        }
        if bytes.len() >= 4
            && bytes.len().is_multiple_of(2)
            && bytes[bytes.len() - 4..] == [0, 0, 0, 0]
        {
            return bytes;
        }
    }
    let mut out = Vec::new();
    for entry in raw.split('\0').filter(|s| !s.is_empty()) {
        for cu in entry.encode_utf16() {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    if out.is_empty() {
        out.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        out.extend_from_slice(&[0, 0]);
    }
    out
}
