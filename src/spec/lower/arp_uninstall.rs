//! Auto-uninstall inventory tracking, cleanup synthesis, receipt helpers, and ARP registration.

use std::collections::BTreeSet;

use rsis_core::common::RegRoot;
use rsis_core::vm::{BuiltinId, EnvAction, HostOp, ReceiptRecordKind, VmInstr};

use crate::spec::ast::Stmt;
use crate::spec::lower::vm_emit::FnEmitter;
use crate::spec::model::{
    ArpSpec, CallbackAction, EnvVarSpec, InstallerSpec, RegRootSpec, SpecCallbacks, SpecSection,
};
use crate::spec::validate::MAX_SPEC_DEPTH;

#[derive(Debug, Default)]
pub(super) struct AutoUninstallInventory {
    pub files: Vec<String>,
    pub dirs: BTreeSet<String>,
    pub shortcuts: Vec<String>,
    pub reg_values: Vec<(RegRoot, String, String)>,
    pub reg_keys_if_empty: Vec<(RegRoot, String)>,
    pub ini_keys: Vec<(String, String, String)>,
    pub env_removals: Vec<EnvVarSpec>,
}

impl AutoUninstallInventory {
    pub(super) fn record_file(&mut self, dest_path: &str) {
        self.files.push(dest_path.to_string());
        self.record_parent_dirs(dest_path);
    }

    pub(super) fn record_dir(&mut self, dir_path: &str) {
        let clean = dir_path.trim_end_matches('\\').to_string();
        if !clean.is_empty() && !clean.eq_ignore_ascii_case("$INSTDIR") {
            self.dirs.insert(clean.clone());
            self.record_parent_dirs(&clean);
        }
    }

    pub(super) fn record_parent_dirs(&mut self, path: &str) {
        let mut cur = path;
        while let Some(pos) = cur.rfind('\\') {
            cur = &cur[..pos];
            if cur.is_empty()
                || cur.eq_ignore_ascii_case("$INSTDIR")
                || cur.eq_ignore_ascii_case("$STARTMENU\\Programs")
                || cur.eq_ignore_ascii_case("$SMPROGRAMS")
                || cur.eq_ignore_ascii_case("$DESKTOP")
                || cur.eq_ignore_ascii_case("$QUICKLAUNCH")
                || cur.ends_with(':')
                || (cur.starts_with('$') && !cur.contains('\\'))
            {
                break;
            }
            self.dirs.insert(cur.to_string());
        }
    }
}

pub(super) fn emit_auto_uninstall_cleanup(
    emitter: &mut FnEmitter<'_, '_, '_>,
    inv: &AutoUninstallInventory,
    uninst_path: Option<&str>,
    arp_key: Option<&(RegRoot, String)>,
    delete_install_dir: bool,
) {
    // 1. Delete extracted files in reverse order
    for path in inv.files.iter().rev() {
        emitter.emit_template_str(path);
        emitter.emit(VmInstr::PushBool(false));
        emitter.emit(VmInstr::HostCall(HostOp::DeleteFile, 2));
        emitter.emit(VmInstr::Pop);
    }

    // 2. Delete created shortcuts in reverse order
    for link in inv.shortcuts.iter().rev() {
        emitter.emit_template_str(link);
        emitter.emit(VmInstr::PushBool(false));
        emitter.emit(VmInstr::HostCall(HostOp::DeleteFile, 2));
        emitter.emit(VmInstr::Pop);
    }

    // 3. Delete INI keys in reverse order
    for (file, section, key) in inv.ini_keys.iter().rev() {
        emitter.emit_template_str(file);
        emitter.emit_template_str(section);
        emitter.emit_template_str(key);
        emitter.emit(VmInstr::PushNull);
        emitter.emit(VmInstr::HostCall(HostOp::IniWrite, 4));
        emitter.emit(VmInstr::Pop);
    }

    // 4. Delete registry values in reverse order
    for (root, subkey, name) in inv.reg_values.iter().rev() {
        emitter.emit_const_int(root.to_u8() as i64);
        emitter.emit_template_str(subkey);
        emitter.emit_template_str(name);
        emitter.emit_const_int(0);
        emitter.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
        emitter.emit(VmInstr::Pop);
    }

    // 4b. Delete tracked parent registry keys only if empty
    for (root, subkey) in inv.reg_keys_if_empty.iter().rev() {
        emitter.emit_const_int(root.to_u8() as i64);
        emitter.emit_template_str(subkey);
        emitter.emit(VmInstr::PushNull);
        emitter.emit_const_int(3);
        emitter.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
        emitter.emit(VmInstr::Pop);
    }

    // 5. Undo environment variable / PATH entries
    for ev in inv.env_removals.iter().rev() {
        if ev.append_path || ev.prepend_path {
            emitter.emit_const_int(ev.scope.to_id());
            emitter.emit_const_str(&ev.name);
            emitter.emit_template_str(&ev.value);
            emitter.emit_const_int(EnvAction::RemovePath.to_u8() as i64);
            emitter.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
            emitter.emit(VmInstr::Pop);
        } else {
            emitter.emit_const_int(ev.scope.to_id());
            emitter.emit_const_str(&ev.name);
            emitter.emit(VmInstr::PushNull);
            emitter.emit_const_int(EnvAction::Delete.to_u8() as i64);
            emitter.emit(VmInstr::HostCall(HostOp::EnvSetPath, 4));
            emitter.emit(VmInstr::Pop);
        }
    }

    // 6. Delete Add/Remove Programs registry key
    if let Some((root, subkey)) = arp_key {
        emitter.emit_const_int(root.to_u8() as i64);
        emitter.emit_template_str(subkey);
        emitter.emit(VmInstr::PushNull);
        emitter.emit_const_int(0);
        emitter.emit(VmInstr::HostCall(HostOp::RegDelete, 4));
        emitter.emit(VmInstr::Pop);
    }

    // 7. Delete uninstaller executable itself
    if let Some(upath) = uninst_path {
        emitter.emit_template_str(upath);
        emitter.emit(VmInstr::PushBool(false));
        emitter.emit(VmInstr::HostCall(HostOp::DeleteFile, 2));
        emitter.emit(VmInstr::Pop);
    }

    // 8. Remove subdirectories deepest-first (non-recursive so user files stay safe)
    let mut dirs_sorted: Vec<&String> = inv.dirs.iter().collect();
    dirs_sorted.sort_by(|a, b| {
        let da = a.matches('\\').count();
        let db = b.matches('\\').count();
        db.cmp(&da).then_with(|| b.cmp(a))
    });
    for dir in dirs_sorted {
        emitter.emit_template_str(dir);
        emitter.emit(VmInstr::PushBool(false));
        emitter.emit(VmInstr::PushBool(false));
        emitter.emit(VmInstr::HostCall(HostOp::RmDir, 3));
        emitter.emit(VmInstr::Pop);
    }

    // 9. Remove `$INSTDIR` itself if empty
    if delete_install_dir {
        emitter.emit(VmInstr::LoadBuiltin(BuiltinId::InstDir));
        emitter.emit(VmInstr::PushBool(false));
        emitter.emit(VmInstr::PushBool(false));
        emitter.emit(VmInstr::HostCall(HostOp::RmDir, 3));
        emitter.emit(VmInstr::Pop);
    }
}

pub(super) fn normalize_arp_subkey(key: &str) -> String {
    if key.contains('\\') || key.contains('/') {
        key.replace('/', "\\")
    } else {
        format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{key}")
    }
}

pub(super) fn resolve_arp_subkey(spec: &InstallerSpec, arp: &ArpSpec) -> String {
    if let Some(ref key) = arp.registry_key {
        normalize_arp_subkey(key)
    } else {
        format!(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{}",
            spec.name
        )
    }
}

pub(super) fn spec_has_write_uninstaller(spec: &InstallerSpec) -> bool {
    if stmts_have_write_uninstaller(&spec.steps, 0) {
        return true;
    }
    if spec
        .functions
        .iter()
        .any(|f| stmts_have_write_uninstaller(&f.body, 0))
    {
        return true;
    }
    if callbacks_have_write_uninstaller(&spec.callbacks) {
        return true;
    }
    if spec.ui.pages.iter().any(|p| {
        stmts_have_write_uninstaller(&p.on_create, 0)
            || stmts_have_write_uninstaller(&p.on_show, 0)
            || stmts_have_write_uninstaller(&p.on_leave, 0)
    }) {
        return true;
    }
    sections_have_write_uninstaller(&spec.sections, 0)
}

fn sections_have_write_uninstaller(sections: &[SpecSection], depth: usize) -> bool {
    if depth >= MAX_SPEC_DEPTH {
        return false;
    }
    sections.iter().any(|s| {
        stmts_have_write_uninstaller(&s.steps, 0)
            || sections_have_write_uninstaller(&s.children, depth + 1)
    })
}

fn callbacks_have_write_uninstaller(cb: &SpecCallbacks) -> bool {
    [
        cb.on_init.as_ref(),
        cb.on_inst_success.as_ref(),
        cb.on_inst_failed.as_ref(),
        cb.on_user_abort.as_ref(),
        cb.on_gui_init.as_ref(),
        cb.on_gui_end.as_ref(),
        cb.on_mouse_over_section.as_ref(),
        cb.on_verify_inst_dir.as_ref(),
        cb.on_sel_change.as_ref(),
        cb.on_reboot_failed.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|action| match action {
        CallbackAction::Statements(stmts) => stmts_have_write_uninstaller(stmts, 0),
        CallbackAction::FunctionName(_) => false,
    })
}

fn stmts_have_write_uninstaller(stmts: &[Stmt], depth: usize) -> bool {
    if depth >= MAX_SPEC_DEPTH {
        return false;
    }
    stmts.iter().any(|stmt| match stmt {
        Stmt::WriteUninstaller { .. } => true,
        Stmt::If {
            then_body,
            else_body,
            ..
        } => {
            stmts_have_write_uninstaller(then_body, depth + 1)
                || stmts_have_write_uninstaller(else_body, depth + 1)
        }
        Stmt::ForEach { body, .. } | Stmt::While { body, .. } => {
            stmts_have_write_uninstaller(body, depth + 1)
        }
        Stmt::Try {
            try_body,
            catch_body,
            ..
        } => {
            stmts_have_write_uninstaller(try_body, depth + 1)
                || stmts_have_write_uninstaller(catch_body, depth + 1)
        }
        _ => false,
    })
}

pub(super) fn emit_receipt_record_path(
    emitter: &mut FnEmitter<'_, '_, '_>,
    kind: ReceiptRecordKind,
    path: &str,
) {
    emitter.emit_const_int(kind.to_u8() as i64);
    emitter.emit_template_str(path);
    emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 2));
    emitter.emit(VmInstr::Pop);
}

pub(super) fn emit_receipt_record_reg_value(
    emitter: &mut FnEmitter<'_, '_, '_>,
    root: RegRoot,
    subkey: &str,
    name: &str,
) {
    emitter.emit_const_int(ReceiptRecordKind::RegValue.to_u8() as i64);
    emitter.emit_const_int(root.to_u8() as i64);
    emitter.emit_template_str(subkey);
    emitter.emit_template_str(name);
    emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 4));
    emitter.emit(VmInstr::Pop);
}

pub(super) fn emit_receipt_record_reg_key_if_empty(
    emitter: &mut FnEmitter<'_, '_, '_>,
    root: RegRoot,
    subkey: &str,
) {
    emitter.emit_const_int(ReceiptRecordKind::RegKeyIfEmpty.to_u8() as i64);
    emitter.emit_const_int(root.to_u8() as i64);
    emitter.emit_template_str(subkey);
    emitter.emit(VmInstr::HostCall(HostOp::ReceiptRecord, 3));
    emitter.emit(VmInstr::Pop);
}

pub(super) struct ArpEmitParams<'a> {
    pub spec: &'a InstallerSpec,
    pub arp: &'a ArpSpec,
    pub root: RegRootSpec,
    pub subkey: &'a str,
    pub uninst_path: Option<&'a str>,
    pub estimated_size_kb: u64,
}

pub(super) fn emit_arp_registration(emitter: &mut FnEmitter<'_, '_, '_>, p: &ArpEmitParams<'_>) {
    let mut pairs: u16 = 0;

    let mut push_pair = |emitter: &mut FnEmitter<'_, '_, '_>,
                         key: &str,
                         push_val: &dyn Fn(&mut FnEmitter<'_, '_, '_>)| {
            emitter.emit_const_str(key);
            push_val(emitter);
            pairs += 1;
        };

    let root_u8 = RegRoot::from(p.root).to_u8() as i64;
    push_pair(emitter, "root", &|e| e.emit_const_int(root_u8));
    push_pair(emitter, "key", &|e| e.emit_template_str(p.subkey));

    let display_name = p.arp.display_name.as_deref().unwrap_or(&p.spec.name);
    push_pair(emitter, "displayName", &|e| e.emit_template_str(display_name));

    if let Some(ver) = p.arp.display_version.as_deref().or(p.spec.version.as_deref()) {
        push_pair(emitter, "displayVersion", &|e| e.emit_template_str(ver));
    }
    if let Some(pub_name) = p.arp.publisher.as_deref().or(p.spec.publisher.as_deref()) {
        push_pair(emitter, "publisher", &|e| e.emit_template_str(pub_name));
    }
    let install_loc = p.arp.install_location.as_deref().unwrap_or("$INSTDIR");
    push_pair(emitter, "installLocation", &|e| {
        e.emit_template_str(install_loc)
    });

    if let Some(icon) = p.arp.display_icon.as_deref().or(p.uninst_path) {
        push_pair(emitter, "displayIcon", &|e| e.emit_template_str(icon));
    }
    if let Some(ustr) = p
        .arp
        .uninstall_string
        .clone()
        .or_else(|| p.uninst_path.map(|path| format!("\"{path}\"")))
    {
        push_pair(emitter, "uninstallString", &|e| e.emit_template_str(&ustr));
    }
    if let Some(qstr) = p
        .arp
        .quiet_uninstall_string
        .clone()
        .or_else(|| p.uninst_path.map(|path| format!("\"{path}\" /S")))
    {
        push_pair(emitter, "quietUninstallString", &|e| {
            e.emit_template_str(&qstr)
        });
    }
    if let Some(ref url) = p.arp.url_info_about {
        push_pair(emitter, "urlInfoAbout", &|e| e.emit_template_str(url));
    }
    if let Some(ref help) = p.arp.help_link {
        push_pair(emitter, "helpLink", &|e| e.emit_template_str(help));
    }
    if let Some(ref upd) = p.arp.url_update_info {
        push_pair(emitter, "urlUpdateInfo", &|e| e.emit_template_str(upd));
    }
    if let Some(ref contact) = p.arp.contact {
        push_pair(emitter, "contact", &|e| e.emit_template_str(contact));
    }
    if let Some(ref comments) = p.arp.comments {
        push_pair(emitter, "comments", &|e| e.emit_template_str(comments));
    }
    push_pair(emitter, "estimatedSize", &|e| {
        e.emit_const_int(p.estimated_size_kb as i64)
    });
    push_pair(emitter, "noModify", &|e| {
        e.emit_const_int(i64::from(p.arp.no_modify))
    });
    push_pair(emitter, "noRepair", &|e| {
        e.emit_const_int(i64::from(p.arp.no_repair))
    });

    emitter.emit(VmInstr::NewMap(pairs));
    emitter.emit(VmInstr::HostCall(HostOp::WriteUninstallRegistry, 1));
    emitter.emit(VmInstr::Pop);
}
