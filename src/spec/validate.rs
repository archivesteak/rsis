//! Semantic validation for [`InstallerSpec`] with rich field-path diagnostics.

use std::collections::HashSet;

use rsis_core::common::{CS_II_MAX, NSIS_MAX_INST_TYPES};
use rsis_core::identity::{is_valid_app_id, normalize_sha256_hex, MAX_AUTHORIZED_SPKI_KEYS};
use pe_rs::{parse_version_quad, SupportedOs};
use crate::spec::ast::{Expr, Stmt};
use crate::spec::error::{SpecError, ValidationDiagnostic};
use crate::spec::model::{
    CallbackAction, CompressionCodecSpec, EnvVarSpec, FileEntrySpec, FileGlobSpec, IniEntrySpec,
    InstallerSpec, PageKindSpec, RegEntrySpec, ShortcutSpec, SpecCallbacks, SpecCustomControl,
    SpecFunction, SpecLayoutNode, SpecPage, SpecSection, SupportedOsListSpec, TargetArchSpec,
    UpgradeModeSpec, MAX_DICT_SIZE_MB, SPEC_SCHEMA_VERSION,
};

const MAX_FILE_BUF_SIZE_MB: u32 = 64;

impl InstallerSpec {
    /// Validate this specification and return every field-path diagnostic found.
    pub fn validate(&self) -> Result<(), SpecError> {
        let diags = self.validate_all();
        if diags.is_empty() {
            Ok(())
        } else {
            Err(SpecError::Validation(diags))
        }
    }

    /// Collect all validation diagnostics across the specification.
    pub fn validate_all(&self) -> Vec<ValidationDiagnostic> {
        let mut diags = Vec::new();

        if self.schema_version != SPEC_SCHEMA_VERSION {
            diags.push(ValidationDiagnostic::new(
                "schemaVersion",
                format!(
                    "unsupported schemaVersion {} (expected {SPEC_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }

        if let Some(ref id) = self.id {
            if !is_valid_app_id(id) {
                diags.push(ValidationDiagnostic::new(
                    "id",
                    format!(
                        "invalid application id '{id}': expected 1..=255 ASCII letters, digits, '.', '-', '_' without leading/trailing/consecutive dots"
                    ),
                ));
            }
        }

        if self.name.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                "name",
                "installer name must not be empty",
            ));
        }

        if self.out_file.as_os_str().is_empty() {
            diags.push(ValidationDiagnostic::new(
                "outFile",
                "output executable path must not be empty",
            ));
        }

        if let Some(mb) = self.file_buf_size_mb {
            if mb == 0 || mb > MAX_FILE_BUF_SIZE_MB {
                diags.push(ValidationDiagnostic::new(
                    "fileBufSizeMb",
                    format!("file buffer size {mb} must be in 1..={MAX_FILE_BUF_SIZE_MB} MiB when specified"),
                ));
            }
        }

        // Compression checks
        if let Some(level) = self.compression.level {
            match self.compression.codec {
                CompressionCodecSpec::Zstd => {
                    if !(1..=22).contains(&level) {
                        diags.push(ValidationDiagnostic::new(
                            "compression.level",
                            format!("zstd compression level {level} must be in 1..=22"),
                        ));
                    }
                }
                CompressionCodecSpec::Lzma => {
                    if level > 9 {
                        diags.push(ValidationDiagnostic::new(
                            "compression.level",
                            format!("lzma compression level {level} must be in 0..=9"),
                        ));
                    }
                }
                CompressionCodecSpec::None => {}
            }
        }

        if self.compression.codec == CompressionCodecSpec::Lzma {
            let max_dict = match self.arch {
                TargetArchSpec::X86 => 128,
                TargetArchSpec::X64 | TargetArchSpec::Arm64 => MAX_DICT_SIZE_MB,
            };
            if self.compression.dict_size_mb == 0 || self.compression.dict_size_mb > max_dict {
                diags.push(ValidationDiagnostic::new(
                    "compression.dictSizeMb",
                    format!(
                        "dictSizeMb {} must be in 1..={max_dict} for {:?}",
                        self.compression.dict_size_mb, self.arch
                    ),
                ));
            }
        }

        // PE / Manifest checks
        if let Some(ref vi) = self.pe.version_info {
            if let Some(ref pv) = vi.product_version {
                if parse_version_quad(pv).is_err() {
                    diags.push(ValidationDiagnostic::new(
                        "pe.versionInfo.productVersion",
                        format!("invalid version quad '{pv}' (expected 'A.B.C.D')"),
                    ));
                }
            }
            if let Some(ref fv) = vi.file_version {
                if parse_version_quad(fv).is_err() {
                    diags.push(ValidationDiagnostic::new(
                        "pe.versionInfo.fileVersion",
                        format!("invalid version quad '{fv}' (expected 'A.B.C.D')"),
                    ));
                }
            }
        }
        if let SupportedOsListSpec::Explicit(ref list) = self.pe.supported_os {
            for (i, tok) in list.iter().enumerate() {
                if SupportedOs::parse(tok).is_err() {
                    diags.push(ValidationDiagnostic::new(
                        format!("pe.supportedOs[{i}]"),
                        format!("invalid SupportedOS token '{tok}'"),
                    ));
                }
            }
        }
        for (i, app) in self.pe.custom_manifest_appends.iter().enumerate() {
            if !pe_rs::manifest::APPEND_PATHS
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&app.xpath))
            {
                diags.push(ValidationDiagnostic::new(
                    format!("pe.customManifestAppends[{i}].xpath"),
                    format!("unsupported manifest XPath '{}'", app.xpath),
                ));
            }
        }

        // Languages checks
        let mut seen_langs = HashSet::new();
        for (i, lang) in self.languages.iter().enumerate() {
            if lang.lang_id == 0 {
                diags.push(ValidationDiagnostic::new(
                    format!("languages[{i}].langId"),
                    "Win32 LANGID cannot be 0",
                ));
            } else if !seen_langs.insert(lang.lang_id) {
                diags.push(ValidationDiagnostic::new(
                    format!("languages[{i}].langId"),
                    format!("duplicate language ID {}", lang.lang_id),
                ));
            }
        }

        // Install types checks
        if self.install_types.len() > NSIS_MAX_INST_TYPES {
            diags.push(ValidationDiagnostic::new(
                "installTypes",
                format!(
                    "defined {} install types, exceeding maximum ({NSIS_MAX_INST_TYPES})",
                    self.install_types.len()
                ),
            ));
        }

        // Variables checks
        for var_name in self.variables.keys() {
            if var_name.trim().is_empty() || var_name.contains(char::is_whitespace) {
                diags.push(ValidationDiagnostic::new(
                    format!("variables.{var_name}"),
                    "variable name must be non-empty and contain no whitespace",
                ));
            }
        }

        // Functions checks
        let inst_fn_names = validate_functions(&self.functions, "functions", &mut diags);
        let uninst_fn_names =
            validate_functions(&self.uninstall_functions, "uninstallFunctions", &mut diags);

        // Callbacks checks
        validate_callbacks(&self.callbacks, "callbacks", &inst_fn_names, &mut diags);
        validate_callbacks(
            &self.uninstall_callbacks,
            "uninstallCallbacks",
            &uninst_fn_names,
            &mut diags,
        );

        // Pages checks
        validate_pages(&self.ui.pages, "ui.pages", &inst_fn_names, &mut diags);

        // Sections checks
        let mut seen_sec_ids = HashSet::new();
        validate_sections(
            &self.sections,
            "sections",
            self.install_types.len(),
            self.compression.codec,
            false,
            &inst_fn_names,
            &mut seen_sec_ids,
            &mut diags,
        );

        // Top-level files, globs, dirs, registry, ini, shortcuts, envVars, steps
        validate_files(&self.files, "files", self.compression.codec, &mut diags);
        validate_globs(&self.files_glob, "filesGlob", &mut diags);
        validate_dirs(&self.dirs, "dirs", &mut diags);
        validate_registry(&self.registry, "registry", &mut diags);
        validate_ini(&self.ini, "ini", &mut diags);
        validate_shortcuts(&self.shortcuts, "shortcuts", &mut diags);
        validate_env_vars(&self.env_vars, "envVars", &mut diags);
        validate_stmts(&self.steps, "steps", false, &inst_fn_names, &mut diags);

        // InstallDirRegKey checks
        if let Some(ref reg) = self.install_dir_reg_key {
            if reg.subkey.trim().is_empty() {
                diags.push(ValidationDiagnostic::new(
                    "installDirRegKey.subkey",
                    "installDirRegKey subkey must not be empty",
                ));
            }
            if reg.value_name.trim().is_empty() {
                diags.push(ValidationDiagnostic::new(
                    "installDirRegKey.valueName",
                    "installDirRegKey valueName must not be empty",
                ));
            }
        }

        // Upgrade checks
        if let Some(ref upg) = self.upgrade {
            if upg.authorized_keys.len() > MAX_AUTHORIZED_SPKI_KEYS {
                diags.push(ValidationDiagnostic::new(
                    "upgrade.authorizedKeys",
                    format!(
                        "too many authorizedKeys ({}); maximum is {MAX_AUTHORIZED_SPKI_KEYS}",
                        upg.authorized_keys.len()
                    ),
                ));
            }
            for (i, key) in upg.authorized_keys.iter().enumerate() {
                if normalize_sha256_hex(key).is_none() {
                    diags.push(ValidationDiagnostic::new(
                        format!("upgrade.authorizedKeys[{i}]"),
                        format!(
                            "invalid SHA-256 SPKI key fingerprint '{key}' (expected 64 hex characters)"
                        ),
                    ));
                }
            }
            if let Some(ref target) = upg.verify_target {
                let t = target.trim();
                let bad_abs = t.starts_with('\\')
                    || t.starts_with('/')
                    || (t.len() >= 2
                        && t.as_bytes()[0].is_ascii_alphabetic()
                        && t.as_bytes()[1] == b':');
                let has_parent = t.split(['\\', '/']).any(|seg| seg == "..");
                if t.is_empty() || bad_abs || has_parent {
                    diags.push(ValidationDiagnostic::new(
                        "upgrade.verifyTarget",
                        format!(
                            "verifyTarget '{target}' must be a non-empty relative path without '..' segments"
                        ),
                    ));
                }
            }
            for (i, proc_name) in upg.close_processes.iter().enumerate() {
                if proc_name.trim().is_empty() {
                    diags.push(ValidationDiagnostic::new(
                        format!("upgrade.closeProcesses[{i}]"),
                        "process name must not be empty",
                    ));
                }
            }
            if upg.mode != UpgradeModeSpec::None
                && self.effective_arp().is_none()
                && self.effective_uninstall().is_none()
                && upg
                    .registry_key
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                diags.push(ValidationDiagnostic::new(
                    "upgrade.mode",
                    "upgrade mode requires an uninstaller (for receipt bundling), `arp` enabled, or an explicit `upgrade.registryKey`",
                ));
            }
        }

        // Uninstaller checks
        if let Some(ref u) = self.uninstall {
            if u.enabled {
                let fname = u.filename.trim();
                if fname.is_empty() {
                    diags.push(ValidationDiagnostic::new(
                        "uninstall.filename",
                        "uninstaller filename must not be empty",
                    ));
                } else if fname.split(['\\', '/']).any(|seg| seg == "..") {
                    diags.push(ValidationDiagnostic::new(
                        "uninstall.filename",
                        format!("uninstaller filename '{}' must not contain '..' traversal segments", u.filename),
                    ));
                }
                let mut un_sec_ids = HashSet::new();
                validate_sections(
                    &u.sections,
                    "uninstall.sections",
                    0,
                    self.compression.codec,
                    true,
                    &uninst_fn_names,
                    &mut un_sec_ids,
                    &mut diags,
                );
                validate_pages(&u.pages, "uninstall.pages", &uninst_fn_names, &mut diags);
                validate_stmts(
                    &u.steps,
                    "uninstall.steps",
                    false,
                    &uninst_fn_names,
                    &mut diags,
                );
            }
        }

        diags
    }
}

fn validate_functions(
    funcs: &[SpecFunction],
    prefix: &str,
    diags: &mut Vec<ValidationDiagnostic>,
) -> HashSet<String> {
    let mut names = HashSet::new();
    for (i, func) in funcs.iter().enumerate() {
        let fpath = format!("{prefix}[{i}]");
        if func.name.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{fpath}.name"),
                "function name must not be empty",
            ));
        } else if !names.insert(func.name.to_ascii_lowercase()) {
            diags.push(ValidationDiagnostic::new(
                format!("{fpath}.name"),
                format!("duplicate function name '{}'", func.name),
            ));
        }
        if func.params.len() > u8::MAX as usize {
            diags.push(ValidationDiagnostic::new(
                format!("{fpath}.params"),
                format!("function '{}' exceeds maximum 255 parameters", func.name),
            ));
        }
    }
    for (i, func) in funcs.iter().enumerate() {
        let fpath = format!("{prefix}[{i}]");
        validate_stmts(&func.body, &format!("{fpath}.body"), false, &names, diags);
    }
    names
}

fn validate_callbacks(
    cbs: &SpecCallbacks,
    prefix: &str,
    fn_names: &HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    let slots: [(&str, Option<&CallbackAction>); 10] = [
        ("onInit", cbs.on_init.as_ref()),
        ("onInstSuccess", cbs.on_inst_success.as_ref()),
        ("onInstFailed", cbs.on_inst_failed.as_ref()),
        ("onUserAbort", cbs.on_user_abort.as_ref()),
        ("onGuiInit", cbs.on_gui_init.as_ref()),
        ("onGuiEnd", cbs.on_gui_end.as_ref()),
        ("onMouseOverSection", cbs.on_mouse_over_section.as_ref()),
        ("onVerifyInstDir", cbs.on_verify_inst_dir.as_ref()),
        ("onSelChange", cbs.on_sel_change.as_ref()),
        ("onRebootFailed", cbs.on_reboot_failed.as_ref()),
    ];
    for (field, action) in slots {
        let Some(action) = action else { continue };
        let path = format!("{prefix}.{field}");
        match action {
            CallbackAction::FunctionName(name) => {
                if !fn_names.contains(&name.to_ascii_lowercase()) {
                    diags.push(ValidationDiagnostic::new(
                        path,
                        format!("callback references undefined function '{name}'"),
                    ));
                }
            }
            CallbackAction::Statements(stmts) => {
                validate_stmts(stmts, &path, false, fn_names, diags);
            }
        }
    }
}

fn validate_pages(
    pages: &[SpecPage],
    prefix: &str,
    fn_names: &HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    for (i, page) in pages.iter().enumerate() {
        let ppath = format!("{prefix}[{i}]");
        if let Some(ref f) = page.pre_func {
            if !fn_names.contains(&f.to_ascii_lowercase()) {
                diags.push(ValidationDiagnostic::new(
                    format!("{ppath}.preFunc"),
                    format!("references undefined function '{f}'"),
                ));
            }
        }
        if let Some(ref f) = page.show_func {
            if !fn_names.contains(&f.to_ascii_lowercase()) {
                diags.push(ValidationDiagnostic::new(
                    format!("{ppath}.showFunc"),
                    format!("references undefined function '{f}'"),
                ));
            }
        }
        if let Some(ref f) = page.leave_func {
            if !fn_names.contains(&f.to_ascii_lowercase()) {
                diags.push(ValidationDiagnostic::new(
                    format!("{ppath}.leaveFunc"),
                    format!("references undefined function '{f}'"),
                ));
            }
        }
        if page.kind == PageKindSpec::Custom
            && page.pre_func.is_none()
            && page.on_create.is_empty()
        {
            diags.push(ValidationDiagnostic::new(
                ppath.clone(),
                "custom nsDialogs page requires either preFunc or onCreate statements",
            ));
        }
        if page.parms.len() > 5 {
            diags.push(ValidationDiagnostic::new(
                format!("{ppath}.parms"),
                format!("page parms has {} entries (maximum is 5)", page.parms.len()),
            ));
        }
        validate_stmts(
            &page.on_create,
            &format!("{ppath}.onCreate"),
            false,
            fn_names,
            diags,
        );
        validate_stmts(
            &page.on_leave,
            &format!("{ppath}.onLeave"),
            false,
            fn_names,
            diags,
        );

        let mut seen_ctrls = HashSet::new();
        if page.layout.is_some() && !page.controls.is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{ppath}.controls"),
                "page cannot specify both `layout` and `controls` (controls would be ignored)",
            ));
        }
        if let Some(ref root) = page.layout {
            validate_layout_node(
                root,
                &format!("{ppath}.layout"),
                fn_names,
                &mut seen_ctrls,
                diags,
            );
        }
        for (ci, ctrl) in page.controls.iter().enumerate() {
            validate_control(
                ctrl,
                &format!("{ppath}.controls[{ci}]"),
                fn_names,
                &mut seen_ctrls,
                diags,
            );
        }
    }
}

fn validate_control(
    ctrl: &SpecCustomControl,
    cpath: &str,
    fn_names: &HashSet<String>,
    seen_ctrls: &mut HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    if ctrl.id.trim().is_empty() {
        diags.push(ValidationDiagnostic::new(
            format!("{cpath}.id"),
            "control id must not be empty",
        ));
    } else if !seen_ctrls.insert(ctrl.id.to_ascii_lowercase()) {
        diags.push(ValidationDiagnostic::new(
            format!("{cpath}.id"),
            format!("duplicate control id '{}'", ctrl.id),
        ));
    }
    if let Some(ref f) = ctrl.on_change {
        if !fn_names.contains(&f.to_ascii_lowercase()) {
            diags.push(ValidationDiagnostic::new(
                format!("{cpath}.onChange"),
                format!("references undefined function '{f}'"),
            ));
        }
    }
    if let Some(ref f) = ctrl.on_click {
        if !fn_names.contains(&f.to_ascii_lowercase()) {
            diags.push(ValidationDiagnostic::new(
                format!("{cpath}.onClick"),
                format!("references undefined function '{f}'"),
            ));
        }
    }
}

fn validate_layout_node(
    node: &SpecLayoutNode,
    path: &str,
    fn_names: &HashSet<String>,
    seen_ctrls: &mut HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    match node {
        SpecLayoutNode::Container(c) => {
            if let Some(ref id) = c.id {
                if id.trim().is_empty() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{path}.id"),
                        "layout container id must not be empty",
                    ));
                } else if !seen_ctrls.insert(id.to_ascii_lowercase()) {
                    diags.push(ValidationDiagnostic::new(
                        format!("{path}.id"),
                        format!("duplicate control/container id '{id}'"),
                    ));
                }
            }
            for (i, ch) in c.children.iter().enumerate() {
                validate_layout_node(
                    ch,
                    &format!("{path}.children[{i}]"),
                    fn_names,
                    seen_ctrls,
                    diags,
                );
            }
        }
        SpecLayoutNode::Control(ctrl) => {
            validate_control(ctrl, path, fn_names, seen_ctrls, diags);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_sections(
    sections: &[SpecSection],
    prefix: &str,
    install_type_count: usize,
    codec: CompressionCodecSpec,
    is_uninstall: bool,
    fn_names: &HashSet<String>,
    seen_ids: &mut HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    for (i, sec) in sections.iter().enumerate() {
        let spath = format!("{prefix}[{i}]");
        if let Some(ref id) = sec.id {
            if id.trim().is_empty() {
                diags.push(ValidationDiagnostic::new(
                    format!("{spath}.id"),
                    "section id must not be empty",
                ));
            } else if !seen_ids.insert(id.to_ascii_lowercase()) {
                diags.push(ValidationDiagnostic::new(
                    format!("{spath}.id"),
                    format!("duplicate section id '{id}'"),
                ));
            }
        }
        if is_uninstall && !sec.install_types.is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{spath}.installTypes"),
                "uninstall sections do not support installTypes",
            ));
        }
        for (ti, &it) in sec.install_types.iter().enumerate() {
            if it == 0 || it > NSIS_MAX_INST_TYPES {
                diags.push(ValidationDiagnostic::new(
                    format!("{spath}.installTypes[{ti}]"),
                    format!("install type index {it} must be 1..={NSIS_MAX_INST_TYPES}"),
                ));
            } else if install_type_count > 0 && it > install_type_count {
                diags.push(ValidationDiagnostic::new(
                    format!("{spath}.installTypes[{ti}]"),
                    format!(
                        "install type index {it} exceeds defined installTypes count ({install_type_count})"
                    ),
                ));
            }
        }

        // Group markers have no VM function. Only their child sections can run actions.
        if sec.is_group() {
            for (field, has_actions) in [
                ("files", !sec.files.is_empty()),
                ("filesGlob", !sec.files_glob.is_empty()),
                ("dirs", !sec.dirs.is_empty()),
                ("registry", !sec.registry.is_empty()),
                ("ini", !sec.ini.is_empty()),
                ("shortcuts", !sec.shortcuts.is_empty()),
                ("envVars", !sec.env_vars.is_empty()),
                ("steps", !sec.steps.is_empty()),
            ] {
                if has_actions {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.{field}"),
                        "section groups cannot run actions; move this action to a child section",
                    ));
                }
            }
        }

        validate_files(&sec.files, &format!("{spath}.files"), codec, diags);
        validate_globs(&sec.files_glob, &format!("{spath}.filesGlob"), diags);
        validate_dirs(&sec.dirs, &format!("{spath}.dirs"), diags);
        validate_registry(&sec.registry, &format!("{spath}.registry"), diags);
        validate_ini(&sec.ini, &format!("{spath}.ini"), diags);
        validate_shortcuts(&sec.shortcuts, &format!("{spath}.shortcuts"), diags);
        validate_env_vars(&sec.env_vars, &format!("{spath}.envVars"), diags);
        validate_stmts(&sec.steps, &format!("{spath}.steps"), false, fn_names, diags);

        if !sec.children.is_empty() {
            validate_sections(
                &sec.children,
                &format!("{spath}.children"),
                install_type_count,
                codec,
                is_uninstall,
                fn_names,
                seen_ids,
                diags,
            );
        }
    }
}

fn validate_files(
    files: &[FileEntrySpec],
    prefix: &str,
    codec: CompressionCodecSpec,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    for (i, f) in files.iter().enumerate() {
        let fpath = format!("{prefix}[{i}]");
        if f.source.is_none() && f.inline_bytes.is_none() {
            diags.push(ValidationDiagnostic::new(
                fpath.clone(),
                "file entry must specify either 'source' or 'inlineBytes'",
            ));
        }
        if f.source.is_some() && f.inline_bytes.is_some() {
            diags.push(ValidationDiagnostic::new(
                fpath.clone(),
                "file entry cannot specify both 'source' and 'inlineBytes'",
            ));
        }
        if f.dest.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{fpath}.dest"),
                "destination path must not be empty",
            ));
        }
        if let Some(level) = f.compress_level {
            match codec {
                CompressionCodecSpec::Zstd if !(1..=22).contains(&level) => {
                    diags.push(ValidationDiagnostic::new(
                        format!("{fpath}.compressLevel"),
                        format!("zstd compressLevel {level} must be in 1..=22"),
                    ));
                }
                CompressionCodecSpec::Lzma if level > 9 => {
                    diags.push(ValidationDiagnostic::new(
                        format!("{fpath}.compressLevel"),
                        format!("lzma compressLevel {level} must be in 0..=9"),
                    ));
                }
                _ => {}
            }
        }
    }
}

fn validate_dirs(dirs: &[String], prefix: &str, diags: &mut Vec<ValidationDiagnostic>) {
    for (i, d) in dirs.iter().enumerate() {
        if d.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{prefix}[{i}]"),
                "directory path must not be empty",
            ));
        }
    }
}

fn validate_registry(
    entries: &[RegEntrySpec],
    prefix: &str,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    for (i, r) in entries.iter().enumerate() {
        if r.subkey.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{prefix}[{i}].subkey"),
                "registry subkey must not be empty",
            ));
        }
    }
}

fn validate_ini(entries: &[IniEntrySpec], prefix: &str, diags: &mut Vec<ValidationDiagnostic>) {
    for (i, e) in entries.iter().enumerate() {
        if e.file.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{prefix}[{i}].file"),
                "INI file path must not be empty",
            ));
        }
        if e.section.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{prefix}[{i}].section"),
                "INI section name must not be empty",
            ));
        }
        if e.key.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{prefix}[{i}].key"),
                "INI key name must not be empty",
            ));
        }
    }
}

fn validate_env_vars(
    entries: &[EnvVarSpec],
    prefix: &str,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    for (i, ev) in entries.iter().enumerate() {
        if ev.name.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{prefix}[{i}].name"),
                "environment variable name must not be empty",
            ));
        }
    }
}

fn validate_globs(globs: &[FileGlobSpec], prefix: &str, diags: &mut Vec<ValidationDiagnostic>) {
    for (i, g) in globs.iter().enumerate() {
        let gpath = format!("{prefix}[{i}]");
        if g.base_dir.as_os_str().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{gpath}.baseDir"),
                "glob baseDir must not be empty",
            ));
        }
        if g.dest_dir.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{gpath}.destDir"),
                "glob destDir must not be empty",
            ));
        }
        for (pi, pat) in g.include.iter().enumerate() {
            let normalized = pat.replace('\\', "/");
            if let Err(err) = globset::Glob::new(&normalized) {
                diags.push(ValidationDiagnostic::new(
                    format!("{gpath}.include[{pi}]"),
                    format!("invalid glob '{pat}': {err}"),
                ));
            }
        }
        for (pi, pat) in g.exclude.iter().enumerate() {
            let normalized = pat.replace('\\', "/");
            if let Err(err) = globset::Glob::new(&normalized) {
                diags.push(ValidationDiagnostic::new(
                    format!("{gpath}.exclude[{pi}]"),
                    format!("invalid glob '{pat}': {err}"),
                ));
            }
        }
    }
}

fn validate_shortcuts(
    shortcuts: &[ShortcutSpec],
    prefix: &str,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    for (i, sc) in shortcuts.iter().enumerate() {
        let spath = format!("{prefix}[{i}]");
        if sc.link.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{spath}.link"),
                "shortcut link path must not be empty",
            ));
        }
        if sc.target.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{spath}.target"),
                "shortcut target path must not be empty",
            ));
        }
        if (sc.icon_index as u32) > CS_II_MAX {
            diags.push(ValidationDiagnostic::new(
                format!("{spath}.iconIndex"),
                format!(
                    "shortcut iconIndex {} exceeds maximum ({CS_II_MAX})",
                    sc.icon_index
                ),
            ));
        }
    }
}

fn validate_stmts(
    stmts: &[Stmt],
    prefix: &str,
    in_loop: bool,
    fn_names: &HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    for (i, stmt) in stmts.iter().enumerate() {
        let spath = format!("{prefix}[{i}]");
        match stmt {
            Stmt::Break | Stmt::Continue if !in_loop => {
                diags.push(ValidationDiagnostic::new(
                    spath,
                    "break/continue is only valid inside a forEach or while loop",
                ));
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                validate_expr(cond, &spath, fn_names, diags);
                validate_stmts(
                    then_body,
                    &format!("{spath}.thenBody"),
                    in_loop,
                    fn_names,
                    diags,
                );
                validate_stmts(
                    else_body,
                    &format!("{spath}.elseBody"),
                    in_loop,
                    fn_names,
                    diags,
                );
            }
            Stmt::ForEach {
                item_var,
                iterable,
                body,
            } => {
                if item_var.trim().is_empty() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.itemVar"),
                        "forEach itemVar must not be empty",
                    ));
                }
                validate_expr(iterable, &spath, fn_names, diags);
                validate_stmts(body, &format!("{spath}.body"), true, fn_names, diags);
            }
            Stmt::While { cond, body } => {
                validate_expr(cond, &spath, fn_names, diags);
                validate_stmts(body, &format!("{spath}.body"), true, fn_names, diags);
            }
            Stmt::Try {
                try_body,
                catch_body,
                ..
            } => {
                validate_stmts(
                    try_body,
                    &format!("{spath}.tryBody"),
                    in_loop,
                    fn_names,
                    diags,
                );
                validate_stmts(
                    catch_body,
                    &format!("{spath}.catchBody"),
                    in_loop,
                    fn_names,
                    diags,
                );
            }
            Stmt::Let { name, value } | Stmt::Set { name, value } => {
                if name.trim().is_empty() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.name"),
                        "variable name must not be empty",
                    ));
                }
                validate_expr(value, &spath, fn_names, diags);
            }
            Stmt::Expr { expr } => validate_expr(expr, &spath, fn_names, diags),
            Stmt::Throw { value } => validate_expr(value, &spath, fn_names, diags),
            Stmt::Return { value: Some(v) } => validate_expr(v, &spath, fn_names, diags),
            Stmt::ExtractFile { source, dest, .. } => {
                if source.trim().is_empty() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.source"),
                        "extractFile source must not be empty",
                    ));
                }
                validate_expr(dest, &spath, fn_names, diags);
            }
            Stmt::UiRunAsync {
                task_func,
                on_done_func,
            } => {
                if !fn_names.contains(&task_func.to_ascii_lowercase()) {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.taskFunc"),
                        format!("uiRunAsync references undefined function '{task_func}'"),
                    ));
                }
                if let Some(done) = on_done_func {
                    if !fn_names.contains(&done.to_ascii_lowercase()) {
                        diags.push(ValidationDiagnostic::new(
                            format!("{spath}.onDoneFunc"),
                            format!("uiRunAsync references undefined function '{done}'"),
                        ));
                    }
                }
            }
            Stmt::CreateShortcut { shortcut } if (shortcut.icon_index as u32) > CS_II_MAX => {
                diags.push(ValidationDiagnostic::new(
                    format!("{spath}.shortcut.iconIndex"),
                    format!(
                        "shortcut iconIndex {} exceeds maximum ({CS_II_MAX})",
                        shortcut.icon_index
                    ),
                ));
            }
            Stmt::Assert { cond, message } => {
                validate_expr(cond, &spath, fn_names, diags);
                validate_expr(message, &spath, fn_names, diags);
            }
            Stmt::SetOutDir { path }
            | Stmt::CreateDir { path }
            | Stmt::DeleteFile { path, .. }
            | Stmt::RmDir { path, .. }
            | Stmt::SetFileAttributes { path, .. }
            | Stmt::RegDll { path, .. }
            | Stmt::WriteUninstaller { path } => validate_expr(path, &spath, fn_names, diags),
            Stmt::Rename { source, dest, .. } | Stmt::CopyFiles { source, dest, .. } => {
                validate_expr(source, &spath, fn_names, diags);
                validate_expr(dest, &spath, fn_names, diags);
            }
            Stmt::WriteTextFile { path, content } => {
                validate_expr(path, &spath, fn_names, diags);
                validate_expr(content, &spath, fn_names, diags);
            }
            Stmt::RegWrite {
                subkey,
                name,
                value,
                ..
            } => {
                validate_expr(subkey, &spath, fn_names, diags);
                validate_expr(name, &spath, fn_names, diags);
                validate_expr(value, &spath, fn_names, diags);
            }
            Stmt::RegDeleteValue { subkey, name, .. } => {
                validate_expr(subkey, &spath, fn_names, diags);
                validate_expr(name, &spath, fn_names, diags);
            }
            Stmt::RegDeleteKey { subkey, .. } => validate_expr(subkey, &spath, fn_names, diags),
            Stmt::IniWrite {
                file,
                section,
                key,
                value,
            } => {
                validate_expr(file, &spath, fn_names, diags);
                validate_expr(section, &spath, fn_names, diags);
                validate_expr(key, &spath, fn_names, diags);
                validate_expr(value, &spath, fn_names, diags);
            }
            Stmt::IniDeleteKey { file, section, key } => {
                validate_expr(file, &spath, fn_names, diags);
                validate_expr(section, &spath, fn_names, diags);
                validate_expr(key, &spath, fn_names, diags);
            }
            Stmt::IniDeleteSection { file, section } => {
                validate_expr(file, &spath, fn_names, diags);
                validate_expr(section, &spath, fn_names, diags);
            }
            Stmt::IniFlush { file } => validate_expr(file, &spath, fn_names, diags),
            Stmt::EnvSet { name, value, .. } => {
                validate_expr(name, &spath, fn_names, diags);
                validate_expr(value, &spath, fn_names, diags);
            }
            Stmt::EnvDelete { name, .. } => validate_expr(name, &spath, fn_names, diags),
            Stmt::EnvPathAdd { dir, .. } | Stmt::EnvPathRemove { dir, .. } => {
                validate_expr(dir, &spath, fn_names, diags);
            }
            Stmt::Exec { command, .. } => validate_expr(command, &spath, fn_names, diags),
            Stmt::ShellExec {
                verb, file, params, ..
            } => {
                validate_expr(verb, &spath, fn_names, diags);
                validate_expr(file, &spath, fn_names, diags);
                if let Some(p) = params {
                    validate_expr(p, &spath, fn_names, diags);
                }
            }
            Stmt::ProcessKill { name } => validate_expr(name, &spath, fn_names, diags),
            Stmt::Sleep { ms } => validate_expr(ms, &spath, fn_names, diags),
            Stmt::DetailPrint { text } | Stmt::SetBrandingText { text } => {
                validate_expr(text, &spath, fn_names, diags);
            }
            Stmt::MessageBox { text, .. } => validate_expr(text, &spath, fn_names, diags),
            Stmt::UiSetControl { id, value } => {
                validate_expr(id, &spath, fn_names, diags);
                validate_expr(value, &spath, fn_names, diags);
            }
            Stmt::UiSetNextEnabled { enabled } => validate_expr(enabled, &spath, fn_names, diags),
            Stmt::UiSetHeader { title, subtitle } => {
                validate_expr(title, &spath, fn_names, diags);
                validate_expr(subtitle, &spath, fn_names, diags);
            }
            Stmt::UiControlState { target, args, .. } | Stmt::UiCanvas { target, args, .. } => {
                validate_expr(target, &spath, fn_names, diags);
                for a in args {
                    validate_expr(a, &spath, fn_names, diags);
                }
            }
            Stmt::UiWizardButton { value, .. } => validate_expr(value, &spath, fn_names, diags),
            Stmt::UiSetTheme {
                color_scheme,
                backdrop,
                corner,
                accent_color,
            } => {
                validate_expr(color_scheme, &spath, fn_names, diags);
                validate_expr(backdrop, &spath, fn_names, diags);
                validate_expr(corner, &spath, fn_names, diags);
                validate_expr(accent_color, &spath, fn_names, diags);
            }
            Stmt::UiSendMessage {
                target,
                msg,
                w_param,
                l_param,
                ..
            } => {
                validate_expr(target, &spath, fn_names, diags);
                validate_expr(msg, &spath, fn_names, diags);
                validate_expr(w_param, &spath, fn_names, diags);
                validate_expr(l_param, &spath, fn_names, diags);
            }
            Stmt::SetWindowTitle { title } => validate_expr(title, &spath, fn_names, diags),
            Stmt::NsDialog { args, .. }
            | Stmt::StartMenu { args, .. }
            | Stmt::LangDialog { args, .. } => {
                for a in args {
                    validate_expr(a, &spath, fn_names, diags);
                }
            }
            Stmt::Abort { message: Some(m) } => validate_expr(m, &spath, fn_names, diags),
            Stmt::Return { value: None }
            | Stmt::Break
            | Stmt::Continue
            | Stmt::CreateShortcut { .. }
            | Stmt::UserInfo { .. }
            | Stmt::Abort { message: None }
            | Stmt::Quit
            | Stmt::Reboot => {}
        }
    }
}

fn validate_expr(
    expr: &Expr,
    path: &str,
    fn_names: &HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    match expr {
        Expr::Call { func, args } => {
            if !fn_names.contains(&func.to_ascii_lowercase()) {
                diags.push(ValidationDiagnostic::new(
                    path,
                    format!("call references undefined function '{func}'"),
                ));
            }
            for a in args {
                validate_expr(a, path, fn_names, diags);
            }
        }
        Expr::VerifySignature {
            path: sig_path,
            match_self,
            spki_sha256,
            thumbprints,
            ..
        } => {
            let modes = usize::from(*match_self)
                + usize::from(!spki_sha256.is_empty())
                + usize::from(!thumbprints.is_empty());
            if modes > 1 {
                diags.push(ValidationDiagnostic::new(
                    path,
                    "verifySignature options matchSelf, spkiSha256, and thumbprints are mutually exclusive",
                ));
            }
            validate_expr(sig_path, path, fn_names, diags);
            for k in spki_sha256 {
                validate_expr(k, path, fn_names, diags);
            }
            for k in thumbprints {
                validate_expr(k, path, fn_names, diags);
            }
        }
        Expr::List { items } | Expr::StrOp { args: items, .. } | Expr::ListOp { args: items, .. } => {
            for a in items {
                validate_expr(a, path, fn_names, diags);
            }
        }
        Expr::Map { entries } => {
            for v in entries.values() {
                validate_expr(v, path, fn_names, diags);
            }
        }
        Expr::Unary { expr: inner, .. } => validate_expr(inner, path, fn_names, diags),
        Expr::Binary { lhs, rhs, .. } => {
            validate_expr(lhs, path, fn_names, diags);
            validate_expr(rhs, path, fn_names, diags);
        }
        Expr::Index { target, index } => {
            validate_expr(target, path, fn_names, diags);
            validate_expr(index, path, fn_names, diags);
        }
        Expr::FileExists { path: p }
        | Expr::DirExists { path: p }
        | Expr::GetFileSize { path: p }
        | Expr::GetFullPath { path: p, .. }
        | Expr::ReadTextFile { path: p }
        | Expr::ReadDir { path: p }
        | Expr::GetSignerPublicKeyHash { path: p }
        | Expr::GetSignerThumbprint { path: p }
        | Expr::GetInstallerIdentity { path: p } => validate_expr(p, path, fn_names, diags),
        Expr::GetEnv { name } | Expr::ProcessRunning { name } => {
            validate_expr(name, path, fn_names, diags);
        }
        Expr::ExpandEnv { input } => validate_expr(input, path, fn_names, diags),
        Expr::RegRead { subkey, name, .. } => {
            validate_expr(subkey, path, fn_names, diags);
            validate_expr(name, path, fn_names, diags);
        }
        Expr::IniRead { file, section, key } => {
            validate_expr(file, path, fn_names, diags);
            validate_expr(section, path, fn_names, diags);
            validate_expr(key, path, fn_names, diags);
        }
        Expr::UiGetControl { id } => validate_expr(id, path, fn_names, diags),
        Expr::UiControlState { target, args, .. } => {
            validate_expr(target, path, fn_names, diags);
            for a in args {
                validate_expr(a, path, fn_names, diags);
            }
        }
        Expr::UiSendMessage {
            target,
            msg,
            w_param,
            l_param,
        } => {
            validate_expr(target, path, fn_names, diags);
            validate_expr(msg, path, fn_names, diags);
            validate_expr(w_param, path, fn_names, diags);
            validate_expr(l_param, path, fn_names, diags);
        }
        Expr::Null
        | Expr::Bool { .. }
        | Expr::Int { .. }
        | Expr::Str { .. }
        | Expr::Template { .. }
        | Expr::Var { .. }
        | Expr::Builtin { .. }
        | Expr::KnownFolder { .. }
        | Expr::LangStr { .. }
        | Expr::IsAdmin
        | Expr::IsWow64
        | Expr::GetWinVer { .. }
        | Expr::GetOsVersion => {}
    }
}
