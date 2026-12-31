//! Filesystem, INI, and dynamic/static `createShortcut` host API lowering.

use oxc_ast::ast::{Argument, CallExpression, Expression, ObjectPropertyKind};
use oxc_span::GetSpan;

use crate::spec::{Expr, OverwriteModeSpec, ShortcutSpec, Stmt};
use crate::ts::error::TsError;

use super::super::ast_utils::{property_key_static_name, unwrap_ts_expr};
use super::super::FnLowerer;
use super::{parse_overwrite_mode, parse_show_window_cmd};

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_fs_ini_expr(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Expr>, TsError> {
        match (ns, method) {
            ("" | "fs", "fileExists") | ("fs", "exists") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "fileExists")?;
                let path = self.require_arg_expr(call, 0, "fileExists(path)")?;
                Ok(Some(Expr::FileExists {
                    path: Box::new(path),
                }))
            }
            ("" | "fs", "dirExists") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "dirExists")?;
                let path = self.require_arg_expr(call, 0, "dirExists(path)")?;
                Ok(Some(Expr::DirExists {
                    path: Box::new(path),
                }))
            }
            ("" | "fs", "getFileSize") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "getFileSize")?;
                let path = self.require_arg_expr(call, 0, "getFileSize(path)")?;
                Ok(Some(Expr::GetFileSize {
                    path: Box::new(path),
                }))
            }
            ("" | "fs", "getFullPath") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "getFullPath")?;
                let path = self.require_arg_expr(call, 0, "getFullPath(path, shortName?)")?;
                let short_name = self.opt_static_bool_arg(call, 1)?.unwrap_or(false);
                Ok(Some(Expr::GetFullPath {
                    path: Box::new(path),
                    short_name,
                }))
            }
            ("" | "fs", "readTextFile") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "readTextFile")?;
                let path = self.require_arg_expr(call, 0, "readTextFile(path)")?;
                Ok(Some(Expr::ReadTextFile {
                    path: Box::new(path),
                }))
            }
            ("" | "fs", "readDir") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "readDir")?;
                let path = self.require_arg_expr(call, 0, "readDir(path)")?;
                Ok(Some(Expr::ReadDir {
                    path: Box::new(path),
                }))
            }
            ("ini", "read") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.ini.read")?;
                let (file, section, key) =
                    self.lower_ordered_3(call, 0, 1, 2, "ctx.ini.read(file, section, key)")?;
                Ok(Some(Expr::IniRead {
                    file: Box::new(file),
                    section: Box::new(section),
                    key: Box::new(key),
                }))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn lower_fs_ini_stmt(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Stmt>, TsError> {
        match (ns, method) {
            ("" | "fs", "setOutDir") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "setOutDir")?;
                let path = self.require_arg_expr(call, 0, "setOutDir(path)")?;
                Ok(Some(Stmt::SetOutDir { path }))
            }
            ("" | "fs", "createDir" | "mkdir") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "createDir")?;
                let path = self.require_arg_expr(call, 0, "createDir(path)")?;
                Ok(Some(Stmt::CreateDir { path }))
            }
            ("" | "fs", "extractFile") => {
                self.check_no_unexpanded_nsis_var_arg(call, 1, "extractFile")?;
                let source =
                    self.require_static_string_arg(call, 0, "extractFile(source, dest, opts?)")?;
                let dest = self.require_arg_expr(call, 1, "extractFile(source, dest, opts?)")?;
                let opts = self.opt_static_object_arg(call, 2)?;
                let mut overwrite = OverwriteModeSpec::default();
                let mut reserve = false;
                let mut no_compress = false;
                if let Some(ref o) = opts {
                    self.validate_opt_keys(
                        o,
                        &["overwrite", "reserve", "noCompress", "no_compress"],
                        call.span,
                        "extractFile",
                    )?;
                    if let Some(s) =
                        self.opt_str_field(o, "overwrite", None, call.span, "extractFile")?
                    {
                        overwrite = parse_overwrite_mode(s, self.span(call.span))?;
                    }
                    reserve = self.opt_bool_field(o, "reserve", None, call.span, "extractFile")?;
                    no_compress = self.opt_bool_field(
                        o,
                        "noCompress",
                        Some("no_compress"),
                        call.span,
                        "extractFile",
                    )?;
                }
                Ok(Some(Stmt::ExtractFile {
                    source,
                    dest,
                    overwrite,
                    reserve,
                    no_compress,
                }))
            }
            ("" | "fs", "deleteFile" | "delete") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "deleteFile")?;
                let path = self.require_arg_expr(call, 0, "deleteFile(path, opts?)")?;
                let reboot_ok =
                    self.opt_bool_option(call, 1, "rebootOk", "reboot_ok", "deleteFile")?;
                Ok(Some(Stmt::DeleteFile { path, reboot_ok }))
            }
            ("" | "fs", "rmDir" | "rmdir") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "rmDir")?;
                let path = self.require_arg_expr(call, 0, "rmDir(path, opts?)")?;
                let opts = self.opt_static_object_arg(call, 1)?;
                let mut recursive = false;
                let mut reboot_ok = false;
                if let Some(ref o) = opts {
                    self.validate_opt_keys(
                        o,
                        &["recursive", "rebootOk", "reboot_ok"],
                        call.span,
                        "rmDir",
                    )?;
                    recursive = self.opt_bool_field(o, "recursive", None, call.span, "rmDir")?;
                    reboot_ok = self.opt_bool_field(
                        o,
                        "rebootOk",
                        Some("reboot_ok"),
                        call.span,
                        "rmDir",
                    )?;
                }
                Ok(Some(Stmt::RmDir {
                    path,
                    recursive,
                    reboot_ok,
                }))
            }
            ("" | "fs", "rename") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "rename")?;
                self.check_no_unexpanded_nsis_var_arg(call, 1, "rename")?;
                let (source, dest) =
                    self.lower_ordered_2(call, 0, 1, "rename(source, dest, opts?)")?;
                let reboot_ok = self.opt_bool_option(call, 2, "rebootOk", "reboot_ok", "rename")?;
                Ok(Some(Stmt::Rename {
                    source,
                    dest,
                    reboot_ok,
                }))
            }
            ("" | "fs", "copyFiles") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "copyFiles")?;
                self.check_no_unexpanded_nsis_var_arg(call, 1, "copyFiles")?;
                let (source, dest) =
                    self.lower_ordered_2(call, 0, 1, "copyFiles(source, dest, opts?)")?;
                let opts = self.opt_static_object_arg(call, 2)?;
                let mut silent = false;
                let mut files_only = false;
                if let Some(ref o) = opts {
                    self.validate_opt_keys(
                        o,
                        &["silent", "filesOnly", "files_only"],
                        call.span,
                        "copyFiles",
                    )?;
                    silent = self.opt_bool_field(o, "silent", None, call.span, "copyFiles")?;
                    files_only = self.opt_bool_field(
                        o,
                        "filesOnly",
                        Some("files_only"),
                        call.span,
                        "copyFiles",
                    )?;
                }
                Ok(Some(Stmt::CopyFiles {
                    source,
                    dest,
                    silent,
                    files_only,
                }))
            }
            ("" | "fs", "setFileAttributes") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "setFileAttributes")?;
                let path = self.require_arg_expr(call, 0, "setFileAttributes(path, attributes)")?;
                let attributes =
                    self.require_static_u32_arg(call, 1, "setFileAttributes(path, attributes)")?;
                Ok(Some(Stmt::SetFileAttributes { path, attributes }))
            }
            ("" | "fs", "writeTextFile") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "writeTextFile")?;
                let (path, content) =
                    self.lower_ordered_2(call, 0, 1, "writeTextFile(path, content)")?;
                Ok(Some(Stmt::WriteTextFile { path, content }))
            }

            // INI statements
            ("ini", "write") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.ini.write")?;
                let [file, section, key, value] = self.lower_ordered_4_with_defaults(
                    call,
                    0,
                    "ctx.ini.write(file, section, key, value)",
                    [None, None, None, None],
                )?;
                Ok(Some(Stmt::IniWrite {
                    file,
                    section,
                    key,
                    value,
                }))
            }
            ("ini", "deleteKey") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.ini.deleteKey")?;
                let (file, section, key) = self.lower_ordered_3(
                    call,
                    0,
                    1,
                    2,
                    "ctx.ini.deleteKey(file, section, key)",
                )?;
                Ok(Some(Stmt::IniDeleteKey { file, section, key }))
            }
            ("ini", "deleteSection") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.ini.deleteSection")?;
                let (file, section) =
                    self.lower_ordered_2(call, 0, 1, "ctx.ini.deleteSection(file, section)")?;
                Ok(Some(Stmt::IniDeleteSection { file, section }))
            }
            ("ini", "flush") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.ini.flush")?;
                let file = self.require_arg_expr(call, 0, "ctx.ini.flush(file)")?;
                Ok(Some(Stmt::IniFlush { file }))
            }

            // Shortcut statement: supports BOTH static template strings AND dynamic runtime Exprs (`SYN-TS-01`)
            ("", "createShortcut" | "shortcut") => Ok(Some(self.lower_create_shortcut_call(call)?)),

            _ => Ok(None),
        }
    }

    fn lower_create_shortcut_call(&mut self, call: &'a CallExpression<'a>) -> Result<Stmt, TsError> {
        let mut shortcut = ShortcutSpec::default();
        let mut link_expr: Option<Expr> = None;
        let mut target_expr: Option<Expr> = None;
        let mut parameters_expr: Option<Expr> = None;
        let mut icon_file_expr: Option<Expr> = None;
        let mut description_expr: Option<Expr> = None;

        // Form 1: `ctx.createShortcut({ link, target, ... })`
        if call.arguments.len() == 1 {
            let arg0 = call.arguments[0]
                .as_expression()
                .ok_or_else(|| self.err(call.arguments[0].span(), "spread argument not supported"))?;
            if let Expression::ObjectExpression(obj) = unwrap_ts_expr(arg0) {
                self.parse_shortcut_obj_expr(
                    obj,
                    &mut shortcut,
                    &mut link_expr,
                    &mut target_expr,
                    &mut parameters_expr,
                    &mut icon_file_expr,
                    &mut description_expr,
                )?;
                if shortcut.link.is_empty() && link_expr.is_none() {
                    return Err(self.err(call.span, "createShortcut requires `link`"));
                }
                if shortcut.target.is_empty() && target_expr.is_none() {
                    return Err(self.err(call.span, "createShortcut requires `target`"));
                }
                return Ok(Stmt::CreateShortcut {
                    shortcut,
                    link_expr,
                    target_expr,
                    parameters_expr,
                    icon_file_expr,
                    description_expr,
                });
            }
            if let Some(map) = self.opt_static_object_arg(call, 0)? {
                let sc = serde_json::from_value::<ShortcutSpec>(serde_json::Value::Object(map))
                    .map_err(|e| self.err(call.span, format!("invalid shortcut config: {e}")))?;
                return Ok(Stmt::CreateShortcut {
                    shortcut: sc,
                    link_expr: None,
                    target_expr: None,
                    parameters_expr: None,
                    icon_file_expr: None,
                    description_expr: None,
                });
            }
        }

        // Form 2: `ctx.createShortcut(link, target, opts?)`
        let link_arg = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .ok_or_else(|| {
                self.err(call.span, "missing `link` argument for `createShortcut(link, target, opts?)`")
            })?;
        let target_arg = call
            .arguments
            .get(1)
            .and_then(Argument::as_expression)
            .ok_or_else(|| {
                self.err(call.span, "missing `target` argument for `createShortcut(link, target, opts?)`")
            })?;

        if let Some(static_link) = self.eval_compile_time_string(link_arg) {
            shortcut.link = static_link;
        } else {
            link_expr = Some(self.lower_expr(link_arg)?);
        }

        if let Some(static_target) = self.eval_compile_time_string(target_arg) {
            shortcut.target = static_target;
        } else {
            let (t_expr, t_pre) = self.lower_expr_with_prelude(target_arg)?;
            if let Some(ref mut le) = link_expr {
                let mut prior = [std::mem::replace(le, Expr::Null)];
                self.snapshot_exprs_for_prelude(&mut prior, t_pre);
                *le = prior.into_iter().next().unwrap();
            } else {
                self.prelude.extend(t_pre);
            }
            target_expr = Some(t_expr);
        }

        if let Some(opts_arg) = call.arguments.get(2).and_then(Argument::as_expression) {
            let inner = unwrap_ts_expr(opts_arg);
            let is_undef = matches!(
                inner,
                Expression::Identifier(id)
                    if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
            );
            if !is_undef {
                if let Expression::ObjectExpression(obj) = inner {
                    self.parse_shortcut_obj_expr(
                        obj,
                        &mut shortcut,
                        &mut link_expr,
                        &mut target_expr,
                        &mut parameters_expr,
                        &mut icon_file_expr,
                        &mut description_expr,
                    )?;
                } else if let Some(mut map) = self.opt_static_object_arg(call, 2)? {
                    map.insert(
                        "link".to_string(),
                        serde_json::Value::String(if shortcut.link.is_empty() {
                            "__dynamic__".to_string()
                        } else {
                            shortcut.link.clone()
                        }),
                    );
                    map.insert(
                        "target".to_string(),
                        serde_json::Value::String(if shortcut.target.is_empty() {
                            "__dynamic__".to_string()
                        } else {
                            shortcut.target.clone()
                        }),
                    );
                    let parsed =
                        serde_json::from_value::<ShortcutSpec>(serde_json::Value::Object(map))
                            .map_err(|e| {
                                self.err(call.span, format!("invalid shortcut options: {e}"))
                            })?;
                    let saved_link = shortcut.link;
                    let saved_target = shortcut.target;
                    shortcut = parsed;
                    if link_expr.is_some() {
                        shortcut.link = saved_link;
                    }
                    if target_expr.is_some() {
                        shortcut.target = saved_target;
                    }
                }
            }
        }

        Ok(Stmt::CreateShortcut {
            shortcut,
            link_expr,
            target_expr,
            parameters_expr,
            icon_file_expr,
            description_expr,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_shortcut_obj_expr(
        &mut self,
        obj: &'a oxc_ast::ast::ObjectExpression<'a>,
        shortcut: &mut ShortcutSpec,
        link_expr: &mut Option<Expr>,
        target_expr: &mut Option<Expr>,
        parameters_expr: &mut Option<Expr>,
        icon_file_expr: &mut Option<Expr>,
        description_expr: &mut Option<Expr>,
    ) -> Result<(), TsError> {
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return Err(self.err(
                    prop.span(),
                    "spread properties are not supported in createShortcut options",
                ));
            };
            let key = property_key_static_name(&p.key).ok_or_else(|| {
                self.err(p.key.span(), "expected static property key in createShortcut")
            })?;
            match key.as_str() {
                "link" => {
                    if let Some(s) = self.eval_compile_time_string(&p.value) {
                        shortcut.link = s;
                    } else {
                        *link_expr = Some(self.lower_expr(&p.value)?);
                    }
                }
                "target" => {
                    if let Some(s) = self.eval_compile_time_string(&p.value) {
                        shortcut.target = s;
                    } else {
                        *target_expr = Some(self.lower_expr(&p.value)?);
                    }
                }
                "parameters" => {
                    if let Some(s) = self.eval_compile_time_string(&p.value) {
                        shortcut.parameters = Some(s);
                    } else {
                        *parameters_expr = Some(self.lower_expr(&p.value)?);
                    }
                }
                "iconFile" | "icon_file" => {
                    if let Some(s) = self.eval_compile_time_string(&p.value) {
                        shortcut.icon_file = Some(s);
                    } else {
                        *icon_file_expr = Some(self.lower_expr(&p.value)?);
                    }
                }
                "description" => {
                    if let Some(s) = self.eval_compile_time_string(&p.value) {
                        shortcut.description = Some(s);
                    } else {
                        *description_expr = Some(self.lower_expr(&p.value)?);
                    }
                }
                "iconIndex" | "icon_index" => {
                    let n = self.eval_compile_time_int(&p.value).ok_or_else(|| {
                        self.err(p.value.span(), "`iconIndex` must be a compile-time integer")
                    })?;
                    shortcut.icon_index = u16::try_from(n).map_err(|_| {
                        self.err(p.value.span(), format!("`iconIndex` {n} out of range for u16"))
                    })?;
                }
                "hotkey" => {
                    let n = self.eval_compile_time_int(&p.value).ok_or_else(|| {
                        self.err(p.value.span(), "`hotkey` must be a compile-time integer")
                    })?;
                    shortcut.hotkey = u16::try_from(n).map_err(|_| {
                        self.err(p.value.span(), format!("`hotkey` {n} out of range for u16"))
                    })?;
                }
                "showCmd" | "show_cmd" => {
                    let s = self.eval_compile_time_string(&p.value).ok_or_else(|| {
                        self.err(p.value.span(), "`showCmd` must be a compile-time string")
                    })?;
                    shortcut.show_cmd = Some(parse_show_window_cmd(&s, self.span(p.value.span()))?);
                }
                "noWorkingDir" | "no_working_dir" => {
                    let v = self.eval_static_json(&p.value)?;
                    shortcut.no_working_dir = v.as_bool().ok_or_else(|| {
                        self.err(p.value.span(), "`noWorkingDir` must be a boolean")
                    })?;
                }
                "removeOnUninstall" | "remove_on_uninstall" => {
                    let v = self.eval_static_json(&p.value)?;
                    shortcut.remove_on_uninstall = v.as_bool().ok_or_else(|| {
                        self.err(p.value.span(), "`removeOnUninstall` must be a boolean")
                    })?;
                }
                other => {
                    return Err(self.err(
                        p.key.span(),
                        format!("unknown createShortcut option `{other}`"),
                    ));
                }
            }
        }
        Ok(())
    }
}
