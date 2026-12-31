//! Semantic validation for [`InstallerSpec`] with rich field-path diagnostics.

use std::collections::HashSet;

use rsis_core::common::{CS_II_MAX, NSIS_MAX_INST_TYPES};
use rsis_core::identity::{is_valid_app_id, normalize_sha256_hex, MAX_AUTHORIZED_SPKI_KEYS};
use pe_rs::{parse_version_quad, SupportedOs};
use crate::spec::ast::{Expr, Stmt};
use crate::spec::error::{SpecError, ValidationDiagnostic};
use crate::spec::model::{
    CallbackAction, CompressionCodecSpec, EnvVarSpec, FileEntrySpec, FileGlobSpec, IniEntrySpec,
    InstallerSpec, PageKindSpec, RegEntrySpec, RegValueKindSpec, ShortcutSpec, SpecCallbacks,
    SpecCustomControl, SpecFunction, SpecInstallColors, SpecLayoutNode, SpecLicenseBg, SpecPage,
    SpecSection, SupportedOsListSpec, TargetArchSpec, UpgradeModeSpec, MAX_DICT_SIZE_MB,
    SPEC_SCHEMA_VERSION,
};
use rsis_core::vm::{
    UiCanvasAction, UiControlAction, UiWizardButtonAction, UiWizardButtonId,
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
                CompressionCodecSpec::None => {
                    if level != 0 {
                        diags.push(ValidationDiagnostic::new(
                            "compression.level",
                            format!(
                                "compression.level ({level}) is invalid when compression.codec is 'none'"
                            ),
                        ));
                    }
                }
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
            for key in lang.strings.keys() {
                if key.starts_with('^') && nsi_rs::lang::BuiltinStringId::from_lang_string_name(key).is_none() {
                    diags.push(ValidationDiagnostic::new(
                        format!("languages[{i}].strings.{key}"),
                        format!("unknown built-in language string key '{key}'"),
                    ));
                }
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
        validate_ui_colors(&self.ui, &mut diags);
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
        if self.auto_uninstall == Some(true)
            && self.uninstall.as_ref().is_some_and(|u| !u.enabled)
        {
            diags.push(ValidationDiagnostic::new(
                "uninstall.enabled",
                "conflicting configuration: `autoUninstall = true` cannot be combined with `uninstall.enabled = false`",
            ));
        }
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
            &page.on_show,
            &format!("{ppath}.onShow"),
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
    check_opt_rgb(ctrl.color, &format!("{cpath}.color"), diags);
    check_opt_rgb(ctrl.bg_color, &format!("{cpath}.bgColor"), diags);
    check_opt_rgb(ctrl.border_color, &format!("{cpath}.borderColor"), diags);
    check_opt_rgb(ctrl.gradient_to, &format!("{cpath}.gradientTo"), diags);
}

fn check_rgb(rgb: u32, path: &str, diags: &mut Vec<ValidationDiagnostic>) {
    if rgb > 0x00FF_FFFF {
        diags.push(ValidationDiagnostic::new(
            path,
            format!("RGB color 0x{rgb:X} exceeds 24-bit maximum 0xFFFFFF"),
        ));
    }
}

fn check_opt_rgb(rgb: Option<u32>, path: &str, diags: &mut Vec<ValidationDiagnostic>) {
    if let Some(v) = rgb {
        check_rgb(v, path, diags);
    }
}

fn validate_ui_colors(ui: &crate::spec::model::UiSpec, diags: &mut Vec<ValidationDiagnostic>) {
    check_opt_rgb(ui.bg_color, "ui.bgColor", diags);
    check_opt_rgb(ui.text_color, "ui.textColor", diags);
    check_opt_rgb(ui.accent_color, "ui.accentColor", diags);
    if let Some(bg) = ui.bg_gradient {
        check_rgb(bg.top_rgb, "ui.bgGradient.topRgb", diags);
        check_rgb(bg.bottom_rgb, "ui.bgGradient.bottomRgb", diags);
        check_opt_rgb(bg.text_rgb, "ui.bgGradient.textRgb", diags);
    }
    if let Some(SpecInstallColors::Custom {
        foreground_rgb,
        background_rgb,
    }) = ui.install_colors
    {
        check_rgb(foreground_rgb, "ui.installColors.foregroundRgb", diags);
        check_rgb(background_rgb, "ui.installColors.backgroundRgb", diags);
    }
    if let Some(SpecLicenseBg::Rgb(rgb)) = ui.license_bg {
        check_rgb(rgb, "ui.licenseBg", diags);
    }
}

/// Maximum recursion depth for nested layouts, section trees, statements, and expressions.
pub const MAX_SPEC_DEPTH: usize = 64;

fn has_parent_traversal(path: &str) -> bool {
    path.trim().split(['\\', '/']).any(|seg| seg == "..")
}

fn validate_layout_node(
    node: &SpecLayoutNode,
    path: &str,
    fn_names: &HashSet<String>,
    seen_ctrls: &mut HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    validate_layout_node_depth(node, path, fn_names, seen_ctrls, diags, 0);
}

fn validate_layout_node_depth(
    node: &SpecLayoutNode,
    path: &str,
    fn_names: &HashSet<String>,
    seen_ctrls: &mut HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
    depth: usize,
) {
    if depth >= MAX_SPEC_DEPTH {
        diags.push(ValidationDiagnostic::new(
            path,
            format!("layout nesting depth exceeds maximum ({MAX_SPEC_DEPTH})"),
        ));
        return;
    }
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
            check_opt_rgb(c.bg_color, &format!("{path}.bgColor"), diags);
            check_opt_rgb(c.border_color, &format!("{path}.borderColor"), diags);
            check_opt_rgb(c.gradient_to, &format!("{path}.gradientTo"), diags);
            for (i, ch) in c.children.iter().enumerate() {
                validate_layout_node_depth(
                    ch,
                    &format!("{path}.children[{i}]"),
                    fn_names,
                    seen_ctrls,
                    diags,
                    depth + 1,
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
    validate_sections_depth(
        sections,
        prefix,
        install_type_count,
        codec,
        is_uninstall,
        fn_names,
        seen_ids,
        diags,
        0,
    );
}

#[allow(clippy::too_many_arguments)]
fn validate_sections_depth(
    sections: &[SpecSection],
    prefix: &str,
    install_type_count: usize,
    codec: CompressionCodecSpec,
    is_uninstall: bool,
    fn_names: &HashSet<String>,
    seen_ids: &mut HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
    depth: usize,
) {
    if depth >= MAX_SPEC_DEPTH {
        diags.push(ValidationDiagnostic::new(
            prefix,
            format!("section nesting depth exceeds maximum ({MAX_SPEC_DEPTH})"),
        ));
        return;
    }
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
            validate_sections_depth(
                &sec.children,
                &format!("{spath}.children"),
                install_type_count,
                codec,
                is_uninstall,
                fn_names,
                seen_ids,
                diags,
                depth + 1,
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
        let payload_kinds = usize::from(f.source.is_some())
            + usize::from(f.inline_bytes.is_some())
            + usize::from(f.inline_text.is_some());
        if payload_kinds == 0 {
            diags.push(ValidationDiagnostic::new(
                fpath.clone(),
                "file entry must specify one of 'source', 'inlineBytes', or 'inlineText'",
            ));
        } else if payload_kinds > 1 {
            diags.push(ValidationDiagnostic::new(
                fpath.clone(),
                "file entry cannot specify more than one of 'source', 'inlineBytes', and 'inlineText'",
            ));
        }
        if f.dest.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{fpath}.dest"),
                "destination path must not be empty",
            ));
        } else if has_parent_traversal(&f.dest) {
            diags.push(ValidationDiagnostic::new(
                format!("{fpath}.dest"),
                format!("destination path '{}' must not contain '..' traversal segments", f.dest),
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
        } else if has_parent_traversal(d) {
            diags.push(ValidationDiagnostic::new(
                format!("{prefix}[{i}]"),
                format!("directory path '{d}' must not contain '..' traversal segments"),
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
        if matches!(r.kind, RegValueKindSpec::Binary | RegValueKindSpec::None) {
            let cleaned: String = r.value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if cleaned.len() % 2 != 0 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
                diags.push(ValidationDiagnostic::new(
                    format!("{prefix}[{i}].value"),
                    format!(
                        "invalid REG_BINARY/REG_NONE hex value '{}' (expected even number of hex digits)",
                        r.value
                    ),
                ));
            }
        } else if matches!(r.kind, RegValueKindSpec::Dword | RegValueKindSpec::Qword) {
            let trimmed = r.value.trim();
            if !trimmed.contains('$') {
                let parsed_ok = if let Some(hex) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16).is_ok()
                } else {
                    trimmed.parse::<i64>().is_ok() || trimmed.parse::<u64>().is_ok()
                };
                if !parsed_ok {
                    diags.push(ValidationDiagnostic::new(
                        format!("{prefix}[{i}].value"),
                        format!(
                            "invalid {:?} integer value '{}' (expected decimal, '0x...' hex, or template string)",
                            r.kind, r.value
                        ),
                    ));
                }
            }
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
        } else if has_parent_traversal(&e.file) {
            diags.push(ValidationDiagnostic::new(
                format!("{prefix}[{i}].file"),
                format!("INI file path '{}' must not contain '..' traversal segments", e.file),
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
        let epath = format!("{prefix}[{i}]");
        if ev.name.trim().is_empty() {
            diags.push(ValidationDiagnostic::new(
                format!("{epath}.name"),
                "environment variable name must not be empty",
            ));
        }
        if ev.append_path && ev.prepend_path {
            diags.push(ValidationDiagnostic::new(
                epath.clone(),
                "environment entry cannot set both `appendPath` and `prependPath`",
            ));
        }
        if ev.name.trim().eq_ignore_ascii_case("PATH") && !ev.append_path && !ev.prepend_path {
            diags.push(ValidationDiagnostic::new(
                epath,
                "setting `PATH` directly would overwrite the entire system/user PATH; set `appendPath = true` or `prependPath = true`",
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
        } else if has_parent_traversal(&g.dest_dir) {
            diags.push(ValidationDiagnostic::new(
                format!("{gpath}.destDir"),
                format!(
                    "glob destDir '{}' must not contain '..' traversal segments",
                    g.dest_dir
                ),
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
        } else if has_parent_traversal(&sc.link) {
            diags.push(ValidationDiagnostic::new(
                format!("{spath}.link"),
                format!(
                    "shortcut link path '{}' must not contain '..' traversal segments",
                    sc.link
                ),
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
    validate_stmts_depth(stmts, prefix, in_loop, fn_names, diags, 0);
}

fn validate_stmts_depth(
    stmts: &[Stmt],
    prefix: &str,
    in_loop: bool,
    fn_names: &HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
    depth: usize,
) {
    if depth >= MAX_SPEC_DEPTH {
        diags.push(ValidationDiagnostic::new(
            prefix,
            format!("statement nesting depth exceeds maximum ({MAX_SPEC_DEPTH})"),
        ));
        return;
    }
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
                validate_expr_depth(cond, &spath, fn_names, diags, depth + 1);
                validate_stmts_depth(
                    then_body,
                    &format!("{spath}.thenBody"),
                    in_loop,
                    fn_names,
                    diags,
                    depth + 1,
                );
                validate_stmts_depth(
                    else_body,
                    &format!("{spath}.elseBody"),
                    in_loop,
                    fn_names,
                    diags,
                    depth + 1,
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
                validate_expr_depth(iterable, &spath, fn_names, diags, depth + 1);
                validate_stmts_depth(body, &format!("{spath}.body"), true, fn_names, diags, depth + 1);
            }
            Stmt::While { cond, body } => {
                validate_expr_depth(cond, &spath, fn_names, diags, depth + 1);
                validate_stmts_depth(body, &format!("{spath}.body"), true, fn_names, diags, depth + 1);
            }
            Stmt::Try {
                try_body,
                catch_body,
                ..
            } => {
                validate_stmts_depth(
                    try_body,
                    &format!("{spath}.tryBody"),
                    in_loop,
                    fn_names,
                    diags,
                    depth + 1,
                );
                validate_stmts_depth(
                    catch_body,
                    &format!("{spath}.catchBody"),
                    in_loop,
                    fn_names,
                    diags,
                    depth + 1,
                );
            }
            Stmt::Let { name, value } | Stmt::Set { name, value } => {
                if name.trim().is_empty() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.name"),
                        "variable name must not be empty",
                    ));
                }
                validate_expr_depth(value, &spath, fn_names, diags, depth + 1);
            }
            Stmt::Expr { expr } => validate_expr_depth(expr, &spath, fn_names, diags, depth + 1),
            Stmt::Throw { value } => validate_expr_depth(value, &spath, fn_names, diags, depth + 1),
            Stmt::Return { value: Some(v) } => {
                validate_expr_depth(v, &spath, fn_names, diags, depth + 1)
            }
            Stmt::ExtractFile { source, dest, .. } => {
                if source.trim().is_empty() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.source"),
                        "extractFile source must not be empty",
                    ));
                }
                validate_expr_depth(dest, &spath, fn_names, diags, depth + 1);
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
            Stmt::CreateShortcut {
                shortcut,
                link_expr,
                target_expr,
                parameters_expr,
                icon_file_expr,
                description_expr,
            } => {
                if link_expr.is_none() && has_parent_traversal(&shortcut.link) {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.shortcut.link"),
                        format!(
                            "shortcut link path '{}' must not contain '..' traversal segments",
                            shortcut.link
                        ),
                    ));
                }
                if (shortcut.icon_index as u32) > CS_II_MAX {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.shortcut.iconIndex"),
                        format!(
                            "shortcut iconIndex {} exceeds maximum ({CS_II_MAX})",
                            shortcut.icon_index
                        ),
                    ));
                }
                for e in [
                    link_expr.as_ref(),
                    target_expr.as_ref(),
                    parameters_expr.as_ref(),
                    icon_file_expr.as_ref(),
                    description_expr.as_ref(),
                ]
                .into_iter()
                .flatten()
                {
                    validate_expr_depth(e, &spath, fn_names, diags, depth + 1);
                }
            }
            Stmt::Assert { cond, message } => {
                validate_expr_depth(cond, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(message, &spath, fn_names, diags, depth + 1);
            }
            Stmt::SetOutDir { path }
            | Stmt::CreateDir { path }
            | Stmt::DeleteFile { path, .. }
            | Stmt::RmDir { path, .. }
            | Stmt::SetFileAttributes { path, .. }
            | Stmt::RegDll { path, .. }
            | Stmt::WriteUninstaller { path } => {
                validate_expr_depth(path, &spath, fn_names, diags, depth + 1)
            }
            Stmt::Rename { source, dest, .. } | Stmt::CopyFiles { source, dest, .. } => {
                validate_expr_depth(source, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(dest, &spath, fn_names, diags, depth + 1);
            }
            Stmt::WriteTextFile { path, content } => {
                validate_expr_depth(path, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(content, &spath, fn_names, diags, depth + 1);
            }
            Stmt::RegWrite {
                subkey,
                name,
                value,
                ..
            } => {
                validate_expr_depth(subkey, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(name, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(value, &spath, fn_names, diags, depth + 1);
            }
            Stmt::RegDeleteValue { subkey, name, .. } => {
                validate_expr_depth(subkey, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(name, &spath, fn_names, diags, depth + 1);
            }
            Stmt::RegDeleteKey { subkey, .. } => {
                validate_expr_depth(subkey, &spath, fn_names, diags, depth + 1)
            }
            Stmt::IniWrite {
                file,
                section,
                key,
                value,
            } => {
                validate_expr_depth(file, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(section, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(key, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(value, &spath, fn_names, diags, depth + 1);
            }
            Stmt::IniDeleteKey { file, section, key } => {
                validate_expr_depth(file, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(section, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(key, &spath, fn_names, diags, depth + 1);
            }
            Stmt::IniDeleteSection { file, section } => {
                validate_expr_depth(file, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(section, &spath, fn_names, diags, depth + 1);
            }
            Stmt::IniFlush { file } => {
                validate_expr_depth(file, &spath, fn_names, diags, depth + 1)
            }
            Stmt::EnvSet { name, value, .. } => {
                validate_expr_depth(name, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(value, &spath, fn_names, diags, depth + 1);
            }
            Stmt::EnvDelete { name, .. } => {
                validate_expr_depth(name, &spath, fn_names, diags, depth + 1)
            }
            Stmt::EnvPathAdd { dir, .. } | Stmt::EnvPathRemove { dir, .. } => {
                validate_expr_depth(dir, &spath, fn_names, diags, depth + 1);
            }
            Stmt::Exec { command, .. } => {
                validate_expr_depth(command, &spath, fn_names, diags, depth + 1)
            }
            Stmt::ShellExec {
                verb, file, params, ..
            } => {
                validate_expr_depth(verb, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(file, &spath, fn_names, diags, depth + 1);
                if let Some(p) = params {
                    validate_expr_depth(p, &spath, fn_names, diags, depth + 1);
                }
            }
            Stmt::ProcessKill { name } => {
                validate_expr_depth(name, &spath, fn_names, diags, depth + 1)
            }
            Stmt::Sleep { ms } => validate_expr_depth(ms, &spath, fn_names, diags, depth + 1),
            Stmt::DetailPrint { text } | Stmt::SetBrandingText { text } => {
                validate_expr_depth(text, &spath, fn_names, diags, depth + 1);
            }
            Stmt::MessageBox { text, .. } => {
                validate_expr_depth(text, &spath, fn_names, diags, depth + 1)
            }
            Stmt::UiSetControl { id, value } => {
                validate_expr_depth(id, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(value, &spath, fn_names, diags, depth + 1);
            }
            Stmt::UiSetNextEnabled { enabled } => {
                validate_expr_depth(enabled, &spath, fn_names, diags, depth + 1)
            }
            Stmt::UiSetHeader { title, subtitle } => {
                validate_expr_depth(title, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(subtitle, &spath, fn_names, diags, depth + 1);
            }
            Stmt::UiControlState {
                target,
                action,
                args,
                ..
            } => {
                if UiControlAction::from_u8(*action).is_none() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.action"),
                        format!("unknown uiControlState action code {action}"),
                    ));
                }
                validate_expr_depth(target, &spath, fn_names, diags, depth + 1);
                for a in args {
                    validate_expr_depth(a, &spath, fn_names, diags, depth + 1);
                }
            }
            Stmt::UiCanvas { target, op, args } => {
                if UiCanvasAction::from_u8(*op).is_none() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.op"),
                        format!("unknown uiCanvas op code {op}"),
                    ));
                }
                validate_expr_depth(target, &spath, fn_names, diags, depth + 1);
                for a in args {
                    validate_expr_depth(a, &spath, fn_names, diags, depth + 1);
                }
            }
            Stmt::UiWizardButton {
                which,
                action,
                value,
            } => {
                if UiWizardButtonId::from_u8(*which).is_none() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.which"),
                        format!("unknown uiWizardButton id {which} (expected 0=next, 1=back, 2=cancel)"),
                    ));
                }
                if UiWizardButtonAction::from_u8(*action).is_none() {
                    diags.push(ValidationDiagnostic::new(
                        format!("{spath}.action"),
                        format!("unknown uiWizardButton action {action} (expected 0=enabled, 1=visible, 2=text)"),
                    ));
                }
                validate_expr_depth(value, &spath, fn_names, diags, depth + 1);
            }
            Stmt::UiSetTheme {
                color_scheme,
                backdrop,
                corner,
                accent_color,
            } => {
                validate_expr_depth(color_scheme, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(backdrop, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(corner, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(accent_color, &spath, fn_names, diags, depth + 1);
            }
            Stmt::UiSendMessage {
                target,
                msg,
                w_param,
                l_param,
                ..
            } => {
                validate_expr_depth(target, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(msg, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(w_param, &spath, fn_names, diags, depth + 1);
                validate_expr_depth(l_param, &spath, fn_names, diags, depth + 1);
            }
            Stmt::SetWindowTitle { title } => {
                validate_expr_depth(title, &spath, fn_names, diags, depth + 1)
            }
            Stmt::NsDialog { args, .. }
            | Stmt::StartMenu { args, .. }
            | Stmt::LangDialog { args, .. } => {
                for a in args {
                    validate_expr_depth(a, &spath, fn_names, diags, depth + 1);
                }
            }
            Stmt::Abort { message: Some(m) } => {
                validate_expr_depth(m, &spath, fn_names, diags, depth + 1)
            }
            Stmt::Return { value: None }
            | Stmt::Break
            | Stmt::Continue
            | Stmt::UserInfo { .. }
            | Stmt::Abort { message: None }
            | Stmt::Quit
            | Stmt::Reboot => {}
        }
    }
}

fn validate_expr_depth(
    expr: &Expr,
    path: &str,
    fn_names: &HashSet<String>,
    diags: &mut Vec<ValidationDiagnostic>,
    depth: usize,
) {
    if depth >= MAX_SPEC_DEPTH {
        diags.push(ValidationDiagnostic::new(
            path,
            format!("expression nesting depth exceeds maximum ({MAX_SPEC_DEPTH})"),
        ));
        return;
    }
    match expr {
        Expr::Call { func, args } => {
            if !fn_names.contains(&func.to_ascii_lowercase()) {
                diags.push(ValidationDiagnostic::new(
                    path,
                    format!("call references undefined function '{func}'"),
                ));
            }
            for a in args {
                validate_expr_depth(a, path, fn_names, diags, depth + 1);
            }
        }
        Expr::VerifySignature {
            path: sig_path,
            match_self,
            spki_sha256,
            thumbprints,
            spki_sha256_list,
            thumbprints_list,
            ..
        } => {
            let has_spki = !spki_sha256.is_empty() || spki_sha256_list.is_some();
            let has_thumb = !thumbprints.is_empty() || thumbprints_list.is_some();
            let modes = usize::from(*match_self) + usize::from(has_spki) + usize::from(has_thumb);
            if modes > 1 {
                diags.push(ValidationDiagnostic::new(
                    path,
                    "verifySignature options matchSelf, spkiSha256, and thumbprints are mutually exclusive",
                ));
            }
            validate_expr_depth(sig_path, path, fn_names, diags, depth + 1);
            for k in spki_sha256 {
                validate_expr_depth(k, path, fn_names, diags, depth + 1);
            }
            for k in thumbprints {
                validate_expr_depth(k, path, fn_names, diags, depth + 1);
            }
            if let Some(list) = spki_sha256_list {
                validate_expr_depth(list, path, fn_names, diags, depth + 1);
            }
            if let Some(list) = thumbprints_list {
                validate_expr_depth(list, path, fn_names, diags, depth + 1);
            }
        }
        Expr::List { items } | Expr::StrOp { args: items, .. } | Expr::ListOp { args: items, .. } => {
            for a in items {
                validate_expr_depth(a, path, fn_names, diags, depth + 1);
            }
        }
        Expr::Map { entries } => {
            for v in entries.values() {
                validate_expr_depth(v, path, fn_names, diags, depth + 1);
            }
        }
        Expr::Unary { expr: inner, .. } => {
            validate_expr_depth(inner, path, fn_names, diags, depth + 1);
        }
        Expr::Binary { lhs, rhs, .. } => {
            validate_expr_depth(lhs, path, fn_names, diags, depth + 1);
            validate_expr_depth(rhs, path, fn_names, diags, depth + 1);
        }
        Expr::Index { target, index } => {
            validate_expr_depth(target, path, fn_names, diags, depth + 1);
            validate_expr_depth(index, path, fn_names, diags, depth + 1);
        }
        Expr::FileExists { path: p }
        | Expr::DirExists { path: p }
        | Expr::GetFileSize { path: p }
        | Expr::GetFullPath { path: p, .. }
        | Expr::ReadTextFile { path: p }
        | Expr::ReadDir { path: p }
        | Expr::GetSignerPublicKeyHash { path: p }
        | Expr::GetSignerThumbprint { path: p }
        | Expr::GetInstallerIdentity { path: p } => {
            validate_expr_depth(p, path, fn_names, diags, depth + 1);
        }
        Expr::GetEnv { name } | Expr::ProcessRunning { name } => {
            validate_expr_depth(name, path, fn_names, diags, depth + 1);
        }
        Expr::ExpandEnv { input } => validate_expr_depth(input, path, fn_names, diags, depth + 1),
        Expr::RegRead { subkey, name, .. } => {
            validate_expr_depth(subkey, path, fn_names, diags, depth + 1);
            validate_expr_depth(name, path, fn_names, diags, depth + 1);
        }
        Expr::IniRead { file, section, key } => {
            validate_expr_depth(file, path, fn_names, diags, depth + 1);
            validate_expr_depth(section, path, fn_names, diags, depth + 1);
            validate_expr_depth(key, path, fn_names, diags, depth + 1);
        }
        Expr::UiGetControl { id } => validate_expr_depth(id, path, fn_names, diags, depth + 1),
        Expr::UiControlState {
            target,
            action,
            args,
        } => {
            if UiControlAction::from_u8(*action).is_none() {
                diags.push(ValidationDiagnostic::new(
                    path,
                    format!("unknown uiControlState action code {action}"),
                ));
            }
            validate_expr_depth(target, path, fn_names, diags, depth + 1);
            for a in args {
                validate_expr_depth(a, path, fn_names, diags, depth + 1);
            }
        }
        Expr::UiSendMessage {
            target,
            msg,
            w_param,
            l_param,
        } => {
            validate_expr_depth(target, path, fn_names, diags, depth + 1);
            validate_expr_depth(msg, path, fn_names, diags, depth + 1);
            validate_expr_depth(w_param, path, fn_names, diags, depth + 1);
            validate_expr_depth(l_param, path, fn_names, diags, depth + 1);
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
