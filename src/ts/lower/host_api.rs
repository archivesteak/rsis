//! Host API (`ctx.*` / `nsDialogs` / `startMenu` / `langDll` / `userInfo`) lowering,
//! call argument extraction, and compile-time static option evaluation.

use oxc_ast::ast::{
    Argument, BinaryOperator, CallExpression, Expression, ObjectPropertyKind, UnaryOperator,
};
use oxc_span::GetSpan;

use crate::spec::{
    EnvScopeSpec, Expr, KnownFolderSpec, ListOpKind, NsDialogOpSpec, OverwriteModeSpec,
    RegRootSpec, RegValueKindSpec, ShortcutSpec, ShowWindowCmdSpec, SpecFunction, StartMenuOpSpec,
    Stmt, UserInfoOpSpec, WinVerFieldSpec,
};
use crate::ts::error::{TsError, TsSpan};

use super::ast_utils::{
    eval_static_int, eval_static_string, f64_to_exact_i64, property_key_static_name,
    string_lit_text, template_quasi_text, unwrap_ts_expr,
};
use super::bindings::ExprKindHint;
use super::{lower_arrow_body_with_synth_ids, lower_function_body_with_synth_ids, FnLowerer};

impl<'a, 'c> FnLowerer<'a, 'c> {
    /// Attempt to lower a call expression directly into a `Stmt` (when used as an expression
    /// statement or concise arrow body).
    pub(super) fn try_lower_host_call_stmt(
        &mut self,
        call: &'a CallExpression<'a>,
        result_var: Option<String>,
        out: &mut Vec<Stmt>,
    ) -> Result<bool, TsError> {
        let Some((ns, method)) = self.classify_ctx_call(call) else {
            return Ok(false);
        };
        if let Some(stmt) = self.lower_host_stmt_call(ns, method, call, result_var)? {
            self.take_prelude_into(out);
            out.push(stmt);
            return Ok(true);
        }
        Ok(false)
    }

    /// Fast path for `const name = ctx.exec(...)` / `const h = ctx.nsDialogs.create(...)` etc.
    pub(super) fn try_lower_host_call_binding(
        &mut self,
        call: &'a CallExpression<'a>,
        var_name: &str,
        out: &mut Vec<Stmt>,
    ) -> Result<Option<ExprKindHint>, TsError> {
        let Some((ns, method)) = self.classify_ctx_call(call) else {
            return Ok(None);
        };
        let Some(hint) = host_stmt_return_hint(ns, method) else {
            return Ok(None);
        };
        if let Some(stmt) =
            self.lower_host_stmt_call(ns, method, call, Some(var_name.to_string()))?
        {
            self.take_prelude_into(out);
            out.push(Stmt::Let {
                name: var_name.to_string(),
                value: Expr::Null,
            });
            out.push(stmt);
            return Ok(Some(hint));
        }
        Ok(None)
    }

    /// Fast path for `x = ctx.exec(...)` etc.
    pub(super) fn try_lower_host_call_assign(
        &mut self,
        call: &'a CallExpression<'a>,
        var_name: &str,
        out: &mut Vec<Stmt>,
    ) -> Result<Option<ExprKindHint>, TsError> {
        let Some((ns, method)) = self.classify_ctx_call(call) else {
            return Ok(None);
        };
        let Some(hint) = host_stmt_return_hint(ns, method) else {
            return Ok(None);
        };
        if let Some(stmt) =
            self.lower_host_stmt_call(ns, method, call, Some(var_name.to_string()))?
        {
            self.take_prelude_into(out);
            out.push(stmt);
            return Ok(Some(hint));
        }
        Ok(None)
    }

    /// Classify `ctx.<method>(...)`, `ctx.<ns>.<method>(...)`, `ctx.ui.canvas.<method>(...)`,
    /// or direct `dlg.<nsDialogMethod>(...)`.
    pub(super) fn classify_ctx_call(&self, call: &'a CallExpression<'a>) -> Option<(&'a str, &'a str)> {
        let Expression::StaticMemberExpression(mem) = unwrap_ts_expr(&call.callee) else {
            return None;
        };
        let method = mem.property.name.as_str();
        if self.bindings.is_ctx_ident(&mem.object) {
            if self.ctx.allow_direct_nsdialogs && is_nsdialog_method(method) {
                return Some(("nsDialogs", method));
            }
            return Some(("", method));
        }
        if let Expression::StaticMemberExpression(parent) = unwrap_ts_expr(&mem.object) {
            if self.bindings.is_ctx_ident(&parent.object) {
                return Some((parent.property.name.as_str(), method));
            }
            if let Expression::StaticMemberExpression(grand) = unwrap_ts_expr(&parent.object) {
                if self.bindings.is_ctx_ident(&grand.object)
                    && grand.property.name.as_str() == "ui"
                    && parent.property.name.as_str() == "canvas"
                {
                    return Some(("ui.canvas", method));
                }
            }
        }
        None
    }

    pub(super) fn lower_host_expr_call(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Expr>, TsError> {
        match (ns, method) {
            ("", "getVar") => {
                let name = self.require_static_string_arg(call, 0, "ctx.getVar(name)")?;
                let clean = self
                    .bindings
                    .validate_global_read(&name, true, self.span(call.span))?;
                Ok(Some(Expr::var(clean)))
            }
            ("", "knownFolder" | "folder") => {
                let name = self.require_static_string_arg(call, 0, "ctx.knownFolder(id)")?;
                let kf = parse_known_folder(&name).ok_or_else(|| {
                    self.err(call.span, format!("unknown known folder `{name}`"))
                })?;
                Ok(Some(Expr::KnownFolder { id: kf }))
            }
            ("", "langStr" | "t") => {
                let key = self.require_static_string_arg(call, 0, "ctx.langStr(key)")?;
                Ok(Some(Expr::LangStr { name: key }))
            }
            ("", "template") => {
                let raw = self.require_static_string_arg(call, 0, "ctx.template(raw)")?;
                Ok(Some(Expr::Template { value: raw }))
            }
            ("", "call") => {
                let func = self.require_static_string_arg(call, 0, "ctx.call(funcName, ...args)")?;
                let args = self.lower_call_args(call, 1)?;
                Ok(Some(Expr::Call { func, args }))
            }

            // Filesystem expressions
            ("" | "fs", "fileExists") | ("fs", "exists") => {
                let path = self.require_arg_expr(call, 0, "fileExists(path)")?;
                Ok(Some(Expr::FileExists {
                    path: Box::new(path),
                }))
            }
            ("" | "fs", "dirExists") => {
                let path = self.require_arg_expr(call, 0, "dirExists(path)")?;
                Ok(Some(Expr::DirExists {
                    path: Box::new(path),
                }))
            }
            ("" | "fs", "getFileSize") => {
                let path = self.require_arg_expr(call, 0, "getFileSize(path)")?;
                Ok(Some(Expr::GetFileSize {
                    path: Box::new(path),
                }))
            }
            ("" | "fs", "getFullPath") => {
                let path = self.require_arg_expr(call, 0, "getFullPath(path, shortName?)")?;
                let short_name = self.opt_static_bool_arg(call, 1)?.unwrap_or(false);
                Ok(Some(Expr::GetFullPath {
                    path: Box::new(path),
                    short_name,
                }))
            }
            ("" | "fs", "readTextFile") => {
                let path = self.require_arg_expr(call, 0, "readTextFile(path)")?;
                Ok(Some(Expr::ReadTextFile {
                    path: Box::new(path),
                }))
            }
            ("" | "fs", "readDir") => {
                let path = self.require_arg_expr(call, 0, "readDir(path)")?;
                Ok(Some(Expr::ReadDir {
                    path: Box::new(path),
                }))
            }

            // Env expressions
            ("env", "get") | ("", "getEnv") => {
                let name = self.require_arg_expr(call, 0, "ctx.env.get(name)")?;
                Ok(Some(Expr::GetEnv {
                    name: Box::new(name),
                }))
            }
            ("env", "expand") | ("", "expandEnv") => {
                let input = self.require_arg_expr(call, 0, "ctx.env.expand(input)")?;
                Ok(Some(Expr::ExpandEnv {
                    input: Box::new(input),
                }))
            }

            // Registry expressions
            ("reg", "read" | "readStr" | "readDword") => {
                let root = self.require_reg_root_arg(call, 0)?;
                let subkey = self.require_arg_expr(call, 1, "ctx.reg.read(root, subkey, name)")?;
                let name = self.require_arg_expr(call, 2, "ctx.reg.read(root, subkey, name)")?;
                let as_dword = method == "readDword"
                    || self.opt_static_bool_arg(call, 3)?.unwrap_or(false);
                Ok(Some(Expr::RegRead {
                    root,
                    subkey: Box::new(subkey),
                    name: Box::new(name),
                    as_dword,
                }))
            }

            // INI expressions
            ("ini", "read") => {
                let file = self.require_arg_expr(call, 0, "ctx.ini.read(file, section, key)")?;
                let section = self.require_arg_expr(call, 1, "ctx.ini.read(file, section, key)")?;
                let key = self.require_arg_expr(call, 2, "ctx.ini.read(file, section, key)")?;
                Ok(Some(Expr::IniRead {
                    file: Box::new(file),
                    section: Box::new(section),
                    key: Box::new(key),
                }))
            }

            // OS & process expressions
            ("" | "os", "isAdmin") => Ok(Some(Expr::IsAdmin)),
            ("" | "os", "isWow64") => Ok(Some(Expr::IsWow64)),
            ("", "getWinVer") | ("os", "winVer" | "getWinVer") => {
                let field_s = self.require_static_string_arg(call, 0, "getWinVer(field)")?;
                let field = parse_win_ver_field(&field_s).ok_or_else(|| {
                    self.err(call.span, format!("unknown Windows version field `{field_s}`"))
                })?;
                Ok(Some(Expr::GetWinVer { field }))
            }
            ("", "getOsVersion") | ("os", "version" | "getOsVersion") => {
                Ok(Some(Expr::GetOsVersion))
            }
            ("" | "os", "verifySignature") => {
                let path = self.require_arg_expr(call, 0, "ctx.os.verifySignature(path, opts?)")?;
                let mut match_self = false;
                let mut require_timestamp = false;
                let mut spki_sha256: Vec<Expr> = Vec::new();
                let mut thumbprints: Vec<Expr> = Vec::new();

                if let Some(arg1) = call.arguments.get(1) {
                    let arg_expr = arg1
                        .as_expression()
                        .ok_or_else(|| self.err(arg1.span(), "spread arguments are not supported"))?;
                    if let Expression::ObjectExpression(obj) = unwrap_ts_expr(arg_expr) {
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                return Err(self.err(
                                    prop.span(),
                                    "spread properties are not supported in verifySignature options",
                                ));
                            };
                            let key = property_key_static_name(&p.key).ok_or_else(|| {
                                self.err(p.key.span(), "expected static key in verifySignature options")
                            })?;
                            match key.as_str() {
                                "matchSelf" | "match_self" => {
                                    let v = self.eval_static_json(&p.value)?;
                                    match_self = v.as_bool().ok_or_else(|| {
                                        self.err(p.value.span(), "`matchSelf` must be a boolean")
                                    })?;
                                }
                                "requireTimestamp" | "require_timestamp" => {
                                    let v = self.eval_static_json(&p.value)?;
                                    require_timestamp = v.as_bool().ok_or_else(|| {
                                        self.err(
                                            p.value.span(),
                                            "`requireTimestamp` must be a boolean",
                                        )
                                    })?;
                                }
                                "spkiSha256" | "spki_sha256" | "authorizedKeys" | "authorized_keys" => {
                                    if let Expression::ArrayExpression(arr) = unwrap_ts_expr(&p.value) {
                                        for el in &arr.elements {
                                            let Some(e) = el.as_expression() else {
                                                return Err(self.err(
                                                    el.span(),
                                                    "spreads and elisions are not supported in `spkiSha256`",
                                                ));
                                            };
                                            spki_sha256.push(self.lower_expr(e)?);
                                        }
                                    } else if let Some(serde_json::Value::Array(items)) =
                                        self.resolve_captured_value(&p.value).cloned()
                                    {
                                        for item in items {
                                            let s = item.as_str().ok_or_else(|| {
                                                self.err(
                                                    p.value.span(),
                                                    "`spkiSha256` entries must be SHA-256 hex strings",
                                                )
                                            })?;
                                            spki_sha256.push(Expr::str(s.to_string()));
                                        }
                                    } else {
                                        return Err(self.err(
                                            p.value.span(),
                                            "`spkiSha256` must be an array of SHA-256 hex strings",
                                        ));
                                    }
                                }
                                "thumbprints" => {
                                    if let Expression::ArrayExpression(arr) = unwrap_ts_expr(&p.value) {
                                        for el in &arr.elements {
                                            let Some(e) = el.as_expression() else {
                                                return Err(self.err(
                                                    el.span(),
                                                    "spreads and elisions are not supported in `thumbprints`",
                                                ));
                                            };
                                            thumbprints.push(self.lower_expr(e)?);
                                        }
                                    } else if let Some(serde_json::Value::Array(items)) =
                                        self.resolve_captured_value(&p.value).cloned()
                                    {
                                        for item in items {
                                            let s = item.as_str().ok_or_else(|| {
                                                self.err(
                                                    p.value.span(),
                                                    "`thumbprints` entries must be SHA-256 hex strings",
                                                )
                                            })?;
                                            thumbprints.push(Expr::str(s.to_string()));
                                        }
                                    } else {
                                        return Err(self.err(
                                            p.value.span(),
                                            "`thumbprints` must be an array of SHA-256 hex strings",
                                        ));
                                    }
                                }
                                other => {
                                    return Err(self.err(
                                        p.key.span(),
                                        format!("unknown verifySignature option `{other}`"),
                                    ));
                                }
                            }
                        }
                    } else if let Some(opts) = self.opt_static_object_arg(call, 1)? {
                        for (k, v) in &opts {
                            match k.as_str() {
                                "matchSelf" | "match_self" => {
                                    match_self = v.as_bool().ok_or_else(|| {
                                        self.err(arg_expr.span(), "`matchSelf` must be a boolean")
                                    })?;
                                }
                                "requireTimestamp" | "require_timestamp" => {
                                    require_timestamp = v.as_bool().ok_or_else(|| {
                                        self.err(
                                            arg_expr.span(),
                                            "`requireTimestamp` must be a boolean",
                                        )
                                    })?;
                                }
                                "spkiSha256" | "spki_sha256" | "authorizedKeys" | "authorized_keys" => {
                                    let arr = v.as_array().ok_or_else(|| {
                                        self.err(
                                            arg_expr.span(),
                                            "`spkiSha256` must be an array of SHA-256 hex strings",
                                        )
                                    })?;
                                    for item in arr {
                                        let s = item.as_str().ok_or_else(|| {
                                            self.err(
                                                arg_expr.span(),
                                                "`spkiSha256` entries must be SHA-256 hex strings",
                                            )
                                        })?;
                                        spki_sha256.push(Expr::str(s.to_string()));
                                    }
                                }
                                "thumbprints" => {
                                    let arr = v.as_array().ok_or_else(|| {
                                        self.err(
                                            arg_expr.span(),
                                            "`thumbprints` must be an array of SHA-256 hex strings",
                                        )
                                    })?;
                                    for item in arr {
                                        let s = item.as_str().ok_or_else(|| {
                                            self.err(
                                                arg_expr.span(),
                                                "`thumbprints` entries must be SHA-256 hex strings",
                                            )
                                        })?;
                                        thumbprints.push(Expr::str(s.to_string()));
                                    }
                                }
                                other => {
                                    return Err(self.err(
                                        arg_expr.span(),
                                        format!("unknown verifySignature option `{other}`"),
                                    ));
                                }
                            }
                        }
                    }

                    // Reject mutually exclusive pinning modes instead of silently dropping lower-precedence pins.
                    let mode_count = usize::from(match_self)
                        + usize::from(!spki_sha256.is_empty())
                        + usize::from(!thumbprints.is_empty());
                    if mode_count > 1 {
                        return Err(self.err(
                            arg_expr.span(),
                            "`verifySignature` pinning options `matchSelf`, `spkiSha256`, and `thumbprints` are mutually exclusive; specify only one",
                        ));
                    }
                }

                Ok(Some(Expr::VerifySignature {
                    path: Box::new(path),
                    match_self,
                    spki_sha256,
                    thumbprints,
                    require_timestamp,
                }))
            }
            ("" | "os", "getSignerPublicKeyHash") => {
                let path =
                    self.require_arg_expr(call, 0, "ctx.os.getSignerPublicKeyHash(path)")?;
                Ok(Some(Expr::GetSignerPublicKeyHash {
                    path: Box::new(path),
                }))
            }
            ("" | "os", "getSignerThumbprint") => {
                let path = self.require_arg_expr(call, 0, "ctx.os.getSignerThumbprint(path)")?;
                Ok(Some(Expr::GetSignerThumbprint {
                    path: Box::new(path),
                }))
            }
            ("" | "os", "getInstallerIdentity") => {
                let path = self.require_arg_expr(call, 0, "ctx.os.getInstallerIdentity(path)")?;
                Ok(Some(Expr::GetInstallerIdentity {
                    path: Box::new(path),
                }))
            }
            ("", "processRunning") | ("process", "isRunning" | "running") => {
                let name = self.require_arg_expr(call, 0, "processRunning(name)")?;
                Ok(Some(Expr::ProcessRunning {
                    name: Box::new(name),
                }))
            }

            // UI expressions
            ("ui", "getControl") | ("", "getControl") => {
                let id = self.require_arg_expr(call, 0, "ctx.ui.getControl(id)")?;
                Ok(Some(Expr::UiGetControl { id: Box::new(id) }))
            }
            ("ui", "getControlState") | ("nsDialogs", "getState") => {
                let target = self.require_arg_expr(call, 0, "getState(target)")?;
                Ok(Some(Expr::UiControlState {
                    target: Box::new(target),
                    action: 2,
                    args: Vec::new(),
                }))
            }
            ("ui", "getControlSelection") | ("nsDialogs", "getSelection") => {
                let target = self.require_arg_expr(call, 0, "getSelection(target)")?;
                Ok(Some(Expr::UiControlState {
                    target: Box::new(target),
                    action: 7,
                    args: Vec::new(),
                }))
            }
            ("nsDialogs", "getText") => {
                let target = self.require_arg_expr(call, 0, "ctx.nsDialogs.getText(hwnd)")?;
                Ok(Some(Expr::UiControlState {
                    target: Box::new(target),
                    action: 9,
                    args: Vec::new(),
                }))
            }
            ("ui" | "nsDialogs", "sendMessage") => {
                let target = self.require_arg_expr(call, 0, "sendMessage(target, msg, wParam?, lParam?)")?;
                let msg = self.require_arg_expr(call, 1, "sendMessage(target, msg, wParam?, lParam?)")?;
                let w_param = self.opt_arg_expr(call, 2)?.unwrap_or_else(|| Expr::int(0));
                let l_param = self.opt_arg_expr(call, 3)?.unwrap_or_else(|| Expr::int(0));
                Ok(Some(Expr::UiSendMessage {
                    target: Box::new(target),
                    msg: Box::new(msg),
                    w_param: Box::new(w_param),
                    l_param: Box::new(l_param),
                }))
            }

            // Explicit map helpers
            ("map", "keys") => {
                let m = self.require_arg_expr(call, 0, "ctx.map.keys(map)")?;
                Ok(Some(Expr::ListOp {
                    op: ListOpKind::MapKeys,
                    args: vec![m],
                }))
            }
            ("map", "has") => {
                let m = self.require_arg_expr(call, 0, "ctx.map.has(map, key)")?;
                let k = self.require_arg_expr(call, 1, "ctx.map.has(map, key)")?;
                Ok(Some(Expr::ListOp {
                    op: ListOpKind::MapHas,
                    args: vec![m, k],
                }))
            }
            ("map", "delete") => {
                let m = self.require_arg_expr(call, 0, "ctx.map.delete(map, key)")?;
                let k = self.require_arg_expr(call, 1, "ctx.map.delete(map, key)")?;
                Ok(Some(Expr::ListOp {
                    op: ListOpKind::MapDelete,
                    args: vec![m, k],
                }))
            }

            _ => Ok(None),
        }
    }

    pub(super) fn lower_host_stmt_call(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
        result_var: Option<String>,
    ) -> Result<Option<Stmt>, TsError> {
        match (ns, method) {
            ("", "setVar") => {
                let name = self.require_static_string_arg(call, 0, "ctx.setVar(name, value)")?;
                let clean = self
                    .bindings
                    .validate_global_write(&name, self.span(call.span))?;
                let value = self.require_arg_expr(call, 1, "ctx.setVar(name, value)")?;
                Ok(Some(Stmt::Set { name: clean, value }))
            }

            // Filesystem statements
            ("" | "fs", "setOutDir") => {
                let path = self.require_arg_expr(call, 0, "setOutDir(path)")?;
                Ok(Some(Stmt::SetOutDir { path }))
            }
            ("" | "fs", "createDir" | "mkdir") => {
                let path = self.require_arg_expr(call, 0, "createDir(path)")?;
                Ok(Some(Stmt::CreateDir { path }))
            }
            ("" | "fs", "extractFile") => {
                let source =
                    self.require_static_string_arg(call, 0, "extractFile(source, dest, opts?)")?;
                let dest = self.require_arg_expr(call, 1, "extractFile(source, dest, opts?)")?;
                let opts = self.opt_static_object_arg(call, 2)?;
                let overwrite = opts
                    .as_ref()
                    .and_then(|o| o.get("overwrite"))
                    .and_then(|v| v.as_str())
                    .map(|s| parse_overwrite_mode(s, self.span(call.span)))
                    .transpose()?
                    .unwrap_or_default();
                let reserve = opts
                    .as_ref()
                    .and_then(|o| o.get("reserve"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let no_compress = opts
                    .as_ref()
                    .and_then(|o| o.get("noCompress").or_else(|| o.get("no_compress")))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                Ok(Some(Stmt::ExtractFile {
                    source,
                    dest,
                    overwrite,
                    reserve,
                    no_compress,
                }))
            }
            ("" | "fs", "deleteFile" | "delete") => {
                let path = self.require_arg_expr(call, 0, "deleteFile(path, opts?)")?;
                let reboot_ok = self.opt_bool_option(call, 1, "rebootOk", "reboot_ok")?;
                Ok(Some(Stmt::DeleteFile { path, reboot_ok }))
            }
            ("" | "fs", "rmDir" | "rmdir") => {
                let path = self.require_arg_expr(call, 0, "rmDir(path, opts?)")?;
                let opts = self.opt_static_object_arg(call, 1)?;
                let recursive = opts
                    .as_ref()
                    .and_then(|o| o.get("recursive"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let reboot_ok = opts
                    .as_ref()
                    .and_then(|o| o.get("rebootOk").or_else(|| o.get("reboot_ok")))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                Ok(Some(Stmt::RmDir {
                    path,
                    recursive,
                    reboot_ok,
                }))
            }
            ("" | "fs", "rename") => {
                let source = self.require_arg_expr(call, 0, "rename(source, dest, opts?)")?;
                let dest = self.require_arg_expr(call, 1, "rename(source, dest, opts?)")?;
                let reboot_ok = self.opt_bool_option(call, 2, "rebootOk", "reboot_ok")?;
                Ok(Some(Stmt::Rename {
                    source,
                    dest,
                    reboot_ok,
                }))
            }
            ("" | "fs", "copyFiles") => {
                let source = self.require_arg_expr(call, 0, "copyFiles(source, dest, opts?)")?;
                let dest = self.require_arg_expr(call, 1, "copyFiles(source, dest, opts?)")?;
                let opts = self.opt_static_object_arg(call, 2)?;
                let silent = opts
                    .as_ref()
                    .and_then(|o| o.get("silent"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let files_only = opts
                    .as_ref()
                    .and_then(|o| o.get("filesOnly").or_else(|| o.get("files_only")))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                Ok(Some(Stmt::CopyFiles {
                    source,
                    dest,
                    silent,
                    files_only,
                }))
            }
            ("" | "fs", "setFileAttributes") => {
                let path = self.require_arg_expr(call, 0, "setFileAttributes(path, attributes)")?;
                let attributes =
                    self.require_static_u32_arg(call, 1, "setFileAttributes(path, attributes)")?;
                Ok(Some(Stmt::SetFileAttributes { path, attributes }))
            }
            ("" | "fs", "writeTextFile") => {
                let path = self.require_arg_expr(call, 0, "writeTextFile(path, content)")?;
                let content = self.require_arg_expr(call, 1, "writeTextFile(path, content)")?;
                Ok(Some(Stmt::WriteTextFile { path, content }))
            }

            // Registry statements
            ("reg", "write" | "writeStr" | "writeExpandStr" | "writeDword" | "writeQword") => {
                let root = self.require_reg_root_arg(call, 0)?;
                let subkey =
                    self.require_arg_expr(call, 1, "ctx.reg.write(root, subkey, name, value)")?;
                let name =
                    self.require_arg_expr(call, 2, "ctx.reg.write(root, subkey, name, value)")?;
                let value =
                    self.require_arg_expr(call, 3, "ctx.reg.write(root, subkey, name, value)")?;
                let kind = match method {
                    "writeStr" => RegValueKindSpec::Sz,
                    "writeExpandStr" => RegValueKindSpec::ExpandSz,
                    "writeDword" => RegValueKindSpec::Dword,
                    "writeQword" => RegValueKindSpec::Qword,
                    _ => match self.opt_static_string_arg(call, 4)? {
                        Some(k) => parse_reg_value_kind(&k, self.span(call.span))?,
                        None => RegValueKindSpec::Sz,
                    },
                };
                Ok(Some(Stmt::RegWrite {
                    root,
                    subkey,
                    name,
                    kind,
                    value,
                }))
            }
            ("reg", "deleteValue") => {
                let root = self.require_reg_root_arg(call, 0)?;
                let subkey =
                    self.require_arg_expr(call, 1, "ctx.reg.deleteValue(root, subkey, name)")?;
                let name =
                    self.require_arg_expr(call, 2, "ctx.reg.deleteValue(root, subkey, name)")?;
                Ok(Some(Stmt::RegDeleteValue { root, subkey, name }))
            }
            ("reg", "deleteKey") => {
                let root = self.require_reg_root_arg(call, 0)?;
                let subkey =
                    self.require_arg_expr(call, 1, "ctx.reg.deleteKey(root, subkey, opts?)")?;
                let only_if_empty = self.opt_bool_option(call, 2, "onlyIfEmpty", "only_if_empty")?;
                Ok(Some(Stmt::RegDeleteKey {
                    root,
                    subkey,
                    only_if_empty,
                }))
            }

            // INI statements
            ("ini", "write") => {
                let file =
                    self.require_arg_expr(call, 0, "ctx.ini.write(file, section, key, value)")?;
                let section =
                    self.require_arg_expr(call, 1, "ctx.ini.write(file, section, key, value)")?;
                let key =
                    self.require_arg_expr(call, 2, "ctx.ini.write(file, section, key, value)")?;
                let value =
                    self.require_arg_expr(call, 3, "ctx.ini.write(file, section, key, value)")?;
                Ok(Some(Stmt::IniWrite {
                    file,
                    section,
                    key,
                    value,
                }))
            }
            ("ini", "deleteKey") => {
                let file =
                    self.require_arg_expr(call, 0, "ctx.ini.deleteKey(file, section, key)")?;
                let section =
                    self.require_arg_expr(call, 1, "ctx.ini.deleteKey(file, section, key)")?;
                let key =
                    self.require_arg_expr(call, 2, "ctx.ini.deleteKey(file, section, key)")?;
                Ok(Some(Stmt::IniDeleteKey { file, section, key }))
            }
            ("ini", "deleteSection") => {
                let file =
                    self.require_arg_expr(call, 0, "ctx.ini.deleteSection(file, section)")?;
                let section =
                    self.require_arg_expr(call, 1, "ctx.ini.deleteSection(file, section)")?;
                Ok(Some(Stmt::IniDeleteSection { file, section }))
            }
            ("ini", "flush") => {
                let file = self.require_arg_expr(call, 0, "ctx.ini.flush(file)")?;
                Ok(Some(Stmt::IniFlush { file }))
            }

            // Shortcut statement
            ("", "createShortcut" | "shortcut") => {
                let shortcut = self.parse_shortcut_call_args(call)?;
                Ok(Some(Stmt::CreateShortcut { shortcut }))
            }

            // Environment / PATH statements
            ("env", "set") => {
                let name = self.require_arg_expr(call, 0, "ctx.env.set(name, value, scope?)")?;
                let value = self.require_arg_expr(call, 1, "ctx.env.set(name, value, scope?)")?;
                let scope = self.opt_env_scope_arg(call, 2)?;
                Ok(Some(Stmt::EnvSet { scope, name, value }))
            }
            ("env", "delete" | "remove") => {
                let name = self.require_arg_expr(call, 0, "ctx.env.delete(name, scope?)")?;
                let scope = self.opt_env_scope_arg(call, 1)?;
                Ok(Some(Stmt::EnvDelete { scope, name }))
            }
            ("env", "addPath" | "pathAdd") => {
                let dir = self.require_arg_expr(call, 0, "ctx.env.addPath(dir, opts?)")?;
                let (scope, prepend) = if self.is_static_object_arg(call, 1) {
                    let opts = self.opt_static_object_arg(call, 1)?.unwrap_or_default();
                    let scope = opts
                        .get("scope")
                        .and_then(|v| v.as_str())
                        .map(|s| parse_env_scope(s, self.span(call.span)))
                        .transpose()?
                        .unwrap_or_default();
                    let prepend = opts
                        .get("prepend")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    (scope, prepend)
                } else {
                    (self.opt_env_scope_arg(call, 1)?, false)
                };
                Ok(Some(Stmt::EnvPathAdd {
                    scope,
                    dir,
                    prepend,
                }))
            }
            ("env", "removePath" | "pathRemove") => {
                let dir = self.require_arg_expr(call, 0, "ctx.env.removePath(dir, scope?)")?;
                let scope = if self.is_static_object_arg(call, 1) {
                    let opts = self.opt_static_object_arg(call, 1)?.unwrap_or_default();
                    opts.get("scope")
                        .and_then(|v| v.as_str())
                        .map(|s| parse_env_scope(s, self.span(call.span)))
                        .transpose()?
                        .unwrap_or_default()
                } else {
                    self.opt_env_scope_arg(call, 1)?
                };
                Ok(Some(Stmt::EnvPathRemove { scope, dir }))
            }

            // Process / OS / COM statements
            ("", "exec") => {
                let command = self.require_arg_expr(call, 0, "ctx.exec(command, opts?)")?;
                let opts = self.opt_static_object_arg(call, 1)?;
                let wait = opts
                    .as_ref()
                    .and_then(|o| o.get("wait"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                Ok(Some(Stmt::Exec {
                    command,
                    wait,
                    exit_code_var: result_var,
                }))
            }
            ("", "shellExec") => {
                let verb = self.require_arg_expr(call, 0, "ctx.shellExec(verb, file, params?)")?;
                let file = self.require_arg_expr(call, 1, "ctx.shellExec(verb, file, params?)")?;
                let params = self.opt_arg_expr(call, 2)?;
                let opts = self.opt_static_object_arg(call, 3)?;
                let show_cmd = opts
                    .as_ref()
                    .and_then(|o| o.get("showCmd").or_else(|| o.get("show_cmd")))
                    .and_then(|v| v.as_str())
                    .map(|s| parse_show_window_cmd(s, self.span(call.span)))
                    .transpose()?
                    .unwrap_or_default();
                let wait = opts
                    .as_ref()
                    .and_then(|o| o.get("wait"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                Ok(Some(Stmt::ShellExec {
                    verb,
                    file,
                    params,
                    show_cmd,
                    wait,
                }))
            }
            ("", "processKill") | ("process", "kill") => {
                let name = self.require_arg_expr(call, 0, "processKill(name)")?;
                Ok(Some(Stmt::ProcessKill { name }))
            }
            ("", "regDll") => {
                let path = self.require_arg_expr(call, 0, "ctx.regDll(path)")?;
                Ok(Some(Stmt::RegDll {
                    path,
                    unregister: false,
                }))
            }
            ("", "unregDll") => {
                let path = self.require_arg_expr(call, 0, "ctx.unregDll(path)")?;
                Ok(Some(Stmt::RegDll {
                    path,
                    unregister: true,
                }))
            }
            ("", "sleep") => {
                let ms = self.require_arg_expr(call, 0, "ctx.sleep(ms)")?;
                Ok(Some(Stmt::Sleep { ms }))
            }

            // UI statements
            ("" | "ui", "detailPrint") | ("", "log") => {
                let text = self.require_arg_expr(call, 0, "detailPrint(text)")?;
                Ok(Some(Stmt::DetailPrint { text }))
            }
            ("" | "ui", "messageBox") => {
                let text = self.require_arg_expr(call, 0, "messageBox(text, opts?)")?;
                let (flags, silent_default) = if self.is_static_object_arg(call, 1) {
                    let opts = self.opt_static_object_arg(call, 1)?.unwrap_or_default();
                    let f = opts.get("flags").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let sd = opts
                        .get("silentDefault")
                        .or_else(|| opts.get("silent_default"))
                        .and_then(|v| v.as_i64())
                        .map(|v| v as i32);
                    (f, sd)
                } else {
                    let f = self.opt_static_u32_arg(call, 1)?.unwrap_or(0);
                    (f, None)
                };
                Ok(Some(Stmt::MessageBox {
                    flags,
                    text,
                    silent_default,
                    result_var,
                }))
            }
            ("ui", "setControl") | ("", "setControl") => {
                let id = self.require_arg_expr(call, 0, "ctx.ui.setControl(id, value)")?;
                let value = self.require_arg_expr(call, 1, "ctx.ui.setControl(id, value)")?;
                Ok(Some(Stmt::UiSetControl { id, value }))
            }
            ("ui", "setNextEnabled") | ("", "setNextEnabled") => {
                let enabled = self.require_arg_expr(call, 0, "ctx.ui.setNextEnabled(enabled)")?;
                Ok(Some(Stmt::UiSetNextEnabled { enabled }))
            }
            ("ui", "setBackEnabled") => {
                let enabled = self.require_arg_expr(call, 0, "ctx.ui.setBackEnabled(enabled)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: 1,
                    action: 0,
                    value: enabled,
                }))
            }
            ("ui", "setCancelEnabled") => {
                let enabled = self.require_arg_expr(call, 0, "ctx.ui.setCancelEnabled(enabled)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: 2,
                    action: 0,
                    value: enabled,
                }))
            }
            ("ui", "setNextText") => {
                let text = self.require_arg_expr(call, 0, "ctx.ui.setNextText(text)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: 0,
                    action: 2,
                    value: text,
                }))
            }
            ("ui", "setBackText") => {
                let text = self.require_arg_expr(call, 0, "ctx.ui.setBackText(text)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: 1,
                    action: 2,
                    value: text,
                }))
            }
            ("ui", "setCancelText") => {
                let text = self.require_arg_expr(call, 0, "ctx.ui.setCancelText(text)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: 2,
                    action: 2,
                    value: text,
                }))
            }
            ("ui", "setHeader") | ("", "setHeader") => {
                let title = self.require_arg_expr(call, 0, "ctx.ui.setHeader(title, subtitle?)")?;
                let subtitle = self
                    .opt_arg_expr(call, 1)?
                    .unwrap_or_else(|| Expr::str(""));
                Ok(Some(Stmt::UiSetHeader { title, subtitle }))
            }
            ("ui", "setControlEnabled") | ("nsDialogs", "setEnabled") => {
                let target = self.require_arg_expr(call, 0, "setEnabled(target, enabled)")?;
                let en = self.require_arg_expr(call, 1, "setEnabled(target, enabled)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 0,
                    args: vec![en],
                    result_var: None,
                }))
            }
            ("ui", "setControlVisible") | ("nsDialogs", "setVisible") => {
                let target = self.require_arg_expr(call, 0, "setVisible(target, visible)")?;
                let vis = self.require_arg_expr(call, 1, "setVisible(target, visible)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 1,
                    args: vec![vis],
                    result_var: None,
                }))
            }
            ("ui", "setControlState") | ("nsDialogs", "setState") => {
                let target = self.require_arg_expr(call, 0, "setState(target, checked)")?;
                let checked = self.require_arg_expr(call, 1, "setState(target, checked)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 3,
                    args: vec![checked],
                    result_var: None,
                }))
            }
            ("ui", "setControlColors") | ("nsDialogs", "setColors") => {
                let target = self.require_arg_expr(call, 0, "setColors(target, fgRgb, bgRgb?)")?;
                let fg = self
                    .opt_arg_expr(call, 1)?
                    .unwrap_or_else(|| Expr::int(-1));
                let bg = match self.opt_static_string_arg(call, 2) {
                    Ok(Some(ref s)) if s.eq_ignore_ascii_case("transparent") => Expr::int(-1),
                    _ => self.opt_arg_expr(call, 2)?.unwrap_or_else(|| Expr::int(-1)),
                };
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 4,
                    args: vec![fg, bg],
                    result_var: None,
                }))
            }
            ("ui", "setControlFont") | ("nsDialogs", "setFont") => {
                let target = self.require_arg_expr(call, 0, "setFont(target, face, sizePt, weight?)")?;
                let face = self.require_arg_expr(call, 1, "setFont(target, face, sizePt, weight?)")?;
                let size_pt = self.require_arg_expr(call, 2, "setFont(target, face, sizePt, weight?)")?;
                let weight = self.opt_arg_expr(call, 3)?.unwrap_or_else(|| Expr::int(400));
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 5,
                    args: vec![face, size_pt, weight],
                    result_var: None,
                }))
            }
            ("ui", "addControlItem") | ("nsDialogs", "addItem") => {
                let target = self.require_arg_expr(call, 0, "addItem(target, text)")?;
                let text = self.require_arg_expr(call, 1, "addItem(target, text)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 6,
                    args: vec![text],
                    result_var: None,
                }))
            }
            ("ui", "setControlImage") | ("nsDialogs", "setImage") => {
                let target = self.require_arg_expr(call, 0, "setImage(target, resourceOrPath)")?;
                let src = self.require_arg_expr(call, 1, "setImage(target, resourceOrPath)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 8,
                    args: vec![src],
                    result_var,
                }))
            }
            ("nsDialogs", "setText") => {
                let target = self.require_arg_expr(call, 0, "ctx.nsDialogs.setText(hwnd, text)")?;
                let text = self.require_arg_expr(call, 1, "ctx.nsDialogs.setText(hwnd, text)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 10,
                    args: vec![text],
                    result_var: None,
                }))
            }
            ("ui", "setControlBounds") | ("nsDialogs", "setBounds") => {
                let target = self.require_arg_expr(call, 0, "setBounds(target, x, y, w, h, rawPx?)")?;
                let x = self.require_arg_expr(call, 1, "setBounds(target, x, y, w, h, rawPx?)")?;
                let y = self.require_arg_expr(call, 2, "setBounds(target, x, y, w, h, rawPx?)")?;
                let w = self.require_arg_expr(call, 3, "setBounds(target, x, y, w, h, rawPx?)")?;
                let h = self.require_arg_expr(call, 4, "setBounds(target, x, y, w, h, rawPx?)")?;
                let raw_px = self.opt_arg_expr(call, 5)?.unwrap_or_else(|| Expr::bool(false));
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 11,
                    args: vec![x, y, w, h, raw_px],
                    result_var: None,
                }))
            }
            ("ui", "setControlPlaceholder") | ("nsDialogs", "setPlaceholder") => {
                let target = self.require_arg_expr(call, 0, "setPlaceholder(target, text)")?;
                let text = self.require_arg_expr(call, 1, "setPlaceholder(target, text)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 12,
                    args: vec![text],
                    result_var: None,
                }))
            }
            ("ui", "setControlProgress") | ("nsDialogs", "setProgress") => {
                let target = self.require_arg_expr(call, 0, "setProgress(target, value, max?)")?;
                let value = self.require_arg_expr(call, 1, "setProgress(target, value, max?)")?;
                let mut args = vec![value];
                if let Some(m) = self.opt_arg_expr(call, 2)? {
                    args.push(m);
                }
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 13,
                    args,
                    result_var: None,
                }))
            }
            ("ui", "setControlMarquee") | ("nsDialogs", "setMarquee") => {
                let target = self.require_arg_expr(call, 0, "setMarquee(target, enabled, speedMs?)")?;
                let on = self.require_arg_expr(call, 1, "setMarquee(target, enabled, speedMs?)")?;
                let speed = self.opt_arg_expr(call, 2)?.unwrap_or_else(|| Expr::int(30));
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 14,
                    args: vec![on, speed],
                    result_var: None,
                }))
            }
            ("ui", "setControlTooltip") | ("nsDialogs", "setTooltip") => {
                let target = self.require_arg_expr(call, 0, "setTooltip(target, text)")?;
                let text = self.require_arg_expr(call, 1, "setTooltip(target, text)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: 15,
                    args: vec![text],
                    result_var: None,
                }))
            }
            ("ui" | "nsDialogs", "sendMessage") => {
                let target = self.require_arg_expr(call, 0, "sendMessage(target, msg, wParam?, lParam?)")?;
                let msg = self.require_arg_expr(call, 1, "sendMessage(target, msg, wParam?, lParam?)")?;
                let w_param = self.opt_arg_expr(call, 2)?.unwrap_or_else(|| Expr::int(0));
                let l_param = self.opt_arg_expr(call, 3)?.unwrap_or_else(|| Expr::int(0));
                Ok(Some(Stmt::UiSendMessage {
                    target,
                    msg,
                    w_param,
                    l_param,
                    result_var,
                }))
            }
            ("ui", "setTheme") => {
                let mut color_scheme = Expr::str("");
                let mut backdrop = Expr::str("");
                let mut corner = Expr::str("");
                let mut accent_color = Expr::int(-2);
                if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression) {
                    if let Expression::ObjectExpression(obj) = unwrap_ts_expr(arg0) {
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                return Err(self.err(
                                    prop.span(),
                                    "spread properties are not supported in ctx.ui.setTheme",
                                ));
                            };
                            let key = property_key_static_name(&p.key).ok_or_else(|| {
                                self.err(p.key.span(), "expected static key in ctx.ui.setTheme")
                            })?;
                            match key.as_str() {
                                "colorScheme" | "color_scheme" => {
                                    color_scheme = self.lower_expr(&p.value)?;
                                }
                                "backdrop" => {
                                    backdrop = self.lower_expr(&p.value)?;
                                }
                                "cornerPreference" | "corner_preference" => {
                                    corner = self.lower_expr(&p.value)?;
                                }
                                "accentColor" | "accent_color" => {
                                    let val_expr = unwrap_ts_expr(&p.value);
                                    accent_color = if matches!(val_expr, Expression::NullLiteral(_)) {
                                        Expr::int(-1)
                                    } else if matches!(
                                        val_expr,
                                        Expression::Identifier(id)
                                            if id.name.as_str() == "undefined"
                                                && !self.bindings.is_local_ident(id)
                                    ) {
                                        Expr::int(-2)
                                    } else {
                                        // Snapshot earlier fields before emitting the null guard prelude.
                                        let (raw_ac, ac_pre) = self.lower_expr_with_prelude(&p.value)?;
                                        let mut prior = [
                                            color_scheme,
                                            backdrop,
                                            corner,
                                        ];
                                        self.snapshot_exprs_for_prelude(&mut prior, ac_pre);
                                        let [cs, bd, cn] = prior;
                                        color_scheme = cs;
                                        backdrop = bd;
                                        corner = cn;

                                        let ac_tmp = self.bindings.fresh_tmp();
                                        let mut guard_pre = vec![
                                            Stmt::Let {
                                                name: ac_tmp.clone(),
                                                value: raw_ac,
                                            },
                                            Stmt::If {
                                                cond: Expr::Binary {
                                                    op: crate::spec::BinaryOp::Eq,
                                                    lhs: Box::new(Expr::var(ac_tmp.clone())),
                                                    rhs: Box::new(Expr::Null),
                                                },
                                                then_body: vec![Stmt::Set {
                                                    name: ac_tmp.clone(),
                                                    value: Expr::int(-1),
                                                }],
                                                else_body: Vec::new(),
                                            },
                                        ];
                                        let mut prior2 = [color_scheme, backdrop, corner];
                                        self.snapshot_exprs_for_prelude(
                                            &mut prior2,
                                            std::mem::take(&mut guard_pre),
                                        );
                                        let [cs2, bd2, cn2] = prior2;
                                        color_scheme = cs2;
                                        backdrop = bd2;
                                        corner = cn2;
                                        Expr::var(ac_tmp)
                                    };
                                }
                                other => {
                                    return Err(self.err(
                                        p.key.span(),
                                        format!("unknown ctx.ui.setTheme option `{other}`"),
                                    ));
                                }
                            }
                        }
                    } else {
                        color_scheme = self.lower_expr(arg0)?;
                    }
                }
                Ok(Some(Stmt::UiSetTheme {
                    color_scheme,
                    backdrop,
                    corner,
                    accent_color,
                }))
            }
            ("ui", "runBackground") => {
                let arg0 = call
                    .arguments
                    .first()
                    .and_then(Argument::as_expression)
                    .ok_or_else(|| {
                        self.err(call.span, "ctx.ui.runBackground(taskFn, onDoneFn?) requires taskFn")
                    })?;
                let task_func = if let Some(synth) = self.try_lower_inline_nsd_callback(arg0)? {
                    synth
                } else if let Some(s) = self.eval_compile_time_string(arg0) {
                    s
                } else {
                    return Err(self.err(
                        arg0.span(),
                        "ctx.ui.runBackground taskFn must be an inline callback or function name",
                    ));
                };
                let on_done_func = match call.arguments.get(1).and_then(Argument::as_expression) {
                    None => None,
                    Some(e) if matches!(unwrap_ts_expr(e), Expression::Identifier(id) if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)) => {
                        None
                    }
                    Some(e) => {
                        if let Some(synth) = self.try_lower_inline_nsd_callback(e)? {
                            Some(synth)
                        } else if let Some(s) = self.eval_compile_time_string(e) {
                            Some(s)
                        } else {
                            return Err(self.err(
                                e.span(),
                                "ctx.ui.runBackground onDoneFn must be an inline callback or function name",
                            ));
                        }
                    }
                };
                Ok(Some(Stmt::UiRunAsync {
                    task_func,
                    on_done_func,
                }))
            }
            ("ui.canvas", op_name) => self.lower_ui_canvas_call(op_name, call),
            ("ui", "setBrandingText") | ("", "setBrandingText") => {
                let text = self.require_arg_expr(call, 0, "ctx.ui.setBrandingText(text)")?;
                Ok(Some(Stmt::SetBrandingText { text }))
            }
            ("ui", "setWindowTitle") | ("", "setWindowTitle") => {
                let title = self.require_arg_expr(call, 0, "ctx.ui.setWindowTitle(title)")?;
                Ok(Some(Stmt::SetWindowTitle { title }))
            }

            // Built-in native nsDialogs (core ops + ergonomic widget builders + inline callbacks)
            ("nsDialogs", op_name) => {
                if let Some((cls, style, ex_style, opt_text)) = nsdialog_widget_preset(op_name) {
                    let x = self.require_arg_expr(call, 0, "createWidget(x, y, w, h, text?)")?;
                    let y = self.require_arg_expr(call, 1, "createWidget(x, y, w, h, text?)")?;
                    let w = self.require_arg_expr(call, 2, "createWidget(x, y, w, h, text?)")?;
                    let h = if op_name == "createHLine" {
                        self.opt_arg_expr(call, 3)?
                            .unwrap_or_else(|| Expr::str("1u"))
                    } else {
                        self.require_arg_expr(call, 3, "createWidget(x, y, w, h, text?)")?
                    };
                    let text = if opt_text {
                        self.opt_arg_expr(call, 4)?
                            .unwrap_or_else(|| Expr::str(""))
                    } else {
                        self.require_arg_expr(call, 4, "createWidget(x, y, w, h, text)")?
                    };
                    return Ok(Some(Stmt::NsDialog {
                        dialog_op: NsDialogOpSpec::CreateControl,
                        args: vec![
                            Expr::str(cls),
                            Expr::int(style as i64),
                            Expr::int(ex_style as i64),
                            x,
                            y,
                            w,
                            h,
                            text,
                        ],
                        result_var,
                    }));
                }

                let dialog_op = parse_nsdialog_op(op_name).ok_or_else(|| {
                    self.err(call.span, format!("unknown nsDialogs operation `{op_name}`"))
                })?;

                let cb_arg_idx: Option<usize> = match dialog_op {
                    NsDialogOpSpec::OnClick
                    | NsDialogOpSpec::OnChange
                    | NsDialogOpSpec::OnNotify => Some(1),
                    NsDialogOpSpec::OnBack
                    | NsDialogOpSpec::CreateTimer
                    | NsDialogOpSpec::KillTimer => Some(0),
                    _ => None,
                };

                let mut args = Vec::with_capacity(call.arguments.len());
                for (i, arg) in call.arguments.iter().enumerate() {
                    let Some(e) = arg.as_expression() else {
                        return Err(self.err(
                            arg.span(),
                            "spread arguments are not supported in nsDialogs calls",
                        ));
                    };
                    if dialog_op == NsDialogOpSpec::Create && i == 0 {
                        if let Expression::BooleanLiteral(b) = unwrap_ts_expr(e) {
                            args.push(Expr::int(if b.value { 1044 } else { 1018 }));
                            continue;
                        }
                    }
                    if cb_arg_idx == Some(i) {
                        if let Some(synth_name) = self.try_lower_inline_nsd_callback(e)? {
                            args.push(Expr::str(synth_name));
                            continue;
                        }
                    }
                    args.push(self.lower_expr(e)?);
                }
                if dialog_op == NsDialogOpSpec::Create && args.is_empty() {
                    args.push(Expr::int(1018));
                }
                Ok(Some(Stmt::NsDialog {
                    dialog_op,
                    args,
                    result_var,
                }))
            }

            // Built-in native StartMenu
            ("startMenu", op_name) => {
                let menu_op = match op_name {
                    "init" | "Init" => StartMenuOpSpec::Init,
                    "show" | "Show" => StartMenuOpSpec::Show,
                    _ => {
                        return Err(self.err(
                            call.span,
                            format!("unknown startMenu operation `{op_name}`"),
                        ));
                    }
                };
                let args = self.lower_call_args(call, 0)?;
                Ok(Some(Stmt::StartMenu {
                    menu_op,
                    args,
                    result_var,
                }))
            }

            // Built-in native LangDLL
            ("", "langDialog") | ("langDll", "dialog" | "langDialog") => {
                let args = self.lower_call_args(call, 0)?;
                Ok(Some(Stmt::LangDialog { args, result_var }))
            }

            // Built-in native UserInfo
            ("userInfo", op_name) => {
                let info_op = match op_name {
                    "getAccountType" | "GetAccountType" => UserInfoOpSpec::GetAccountType,
                    "getOriginalAccountType" | "GetOriginalAccountType" => {
                        UserInfoOpSpec::GetOriginalAccountType
                    }
                    "getName" | "GetName" => UserInfoOpSpec::GetName,
                    _ => {
                        return Err(self.err(
                            call.span,
                            format!("unknown userInfo operation `{op_name}`"),
                        ));
                    }
                };
                Ok(Some(Stmt::UserInfo {
                    info_op,
                    result_var,
                }))
            }

            // Lifecycle & assertions
            ("", "abort") => {
                let message = self.opt_arg_expr(call, 0)?;
                Ok(Some(Stmt::Abort { message }))
            }
            ("", "quit") => Ok(Some(Stmt::Quit)),
            ("", "reboot") => Ok(Some(Stmt::Reboot)),
            ("", "writeUninstaller") => {
                let path = self.require_arg_expr(call, 0, "ctx.writeUninstaller(path)")?;
                Ok(Some(Stmt::WriteUninstaller { path }))
            }
            ("", "assert") => {
                let cond = self.require_arg_expr(call, 0, "ctx.assert(cond, message)")?;
                let message = self
                    .opt_arg_expr(call, 1)?
                    .unwrap_or_else(|| Expr::str("Assertion failed"));
                Ok(Some(Stmt::Assert { cond, message }))
            }

            _ => Ok(None),
        }
    }

    // ========================================================================
    // Argument Extraction Helpers
    // ========================================================================

    fn lower_num_or_float_expr(&mut self, expr: &'a Expression<'a>) -> Result<Expr, TsError> {
        if let Expression::NumericLiteral(n) = unwrap_ts_expr(expr) {
            if n.value.is_finite() && n.value.fract() != 0.0 {
                return Ok(Expr::str(n.value.to_string()));
            }
        }
        self.lower_expr(expr)
    }

    fn require_f32_arg_expr(
        &mut self,
        call: &'a CallExpression<'a>,
        idx: usize,
        sig: &str,
    ) -> Result<Expr, TsError> {
        let arg = call
            .arguments
            .get(idx)
            .ok_or_else(|| self.err(call.span, format!("missing argument #{idx} for `{sig}`")))?;
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "spread argument not supported here"))?;
        self.lower_num_or_float_expr(e)
    }

    fn opt_f32_arg_expr(
        &mut self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<Option<Expr>, TsError> {
        let Some(arg) = call.arguments.get(idx) else {
            return Ok(None);
        };
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "spread argument not supported here"))?;
        if matches!(
            unwrap_ts_expr(e),
            Expression::Identifier(id) if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
        ) {
            return Ok(None);
        }
        Ok(Some(self.lower_num_or_float_expr(e)?))
    }

    fn lower_ui_canvas_call(
        &mut self,
        op_name: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Stmt>, TsError> {
        let target = self.require_arg_expr(call, 0, "ctx.ui.canvas.<op>(id, ...)")?;
        let (op, args): (u8, Vec<Expr>) = match op_name {
            "clear" => {
                let color = self.require_arg_expr(call, 1, "clear(id, color, alpha?)")?;
                let alpha = self.opt_f32_arg_expr(call, 2)?.unwrap_or_else(|| Expr::int(1));
                (0, vec![color, alpha])
            }
            "fillRect" => {
                let x = self.require_f32_arg_expr(call, 1, "fillRect(id, x, y, w, h, color, radius?, alpha?)")?;
                let y = self.require_f32_arg_expr(call, 2, "fillRect(id, x, y, w, h, color, radius?, alpha?)")?;
                let w = self.require_f32_arg_expr(call, 3, "fillRect(id, x, y, w, h, color, radius?, alpha?)")?;
                let h = self.require_f32_arg_expr(call, 4, "fillRect(id, x, y, w, h, color, radius?, alpha?)")?;
                let color = self.require_arg_expr(call, 5, "fillRect(id, x, y, w, h, color, radius?, alpha?)")?;
                let radius = self.opt_f32_arg_expr(call, 6)?.unwrap_or_else(|| Expr::int(0));
                let alpha = self.opt_f32_arg_expr(call, 7)?.unwrap_or_else(|| Expr::int(1));
                (1, vec![x, y, w, h, color, radius, alpha])
            }
            "strokeRect" => {
                let x = self.require_f32_arg_expr(call, 1, "strokeRect(id, x, y, w, h, color, strokeWidth?, radius?, alpha?)")?;
                let y = self.require_f32_arg_expr(call, 2, "strokeRect(id, x, y, w, h, color, strokeWidth?, radius?, alpha?)")?;
                let w = self.require_f32_arg_expr(call, 3, "strokeRect(id, x, y, w, h, color, strokeWidth?, radius?, alpha?)")?;
                let h = self.require_f32_arg_expr(call, 4, "strokeRect(id, x, y, w, h, color, strokeWidth?, radius?, alpha?)")?;
                let color = self.require_arg_expr(call, 5, "strokeRect(id, x, y, w, h, color, strokeWidth?, radius?, alpha?)")?;
                let sw = self.opt_f32_arg_expr(call, 6)?.unwrap_or_else(|| Expr::int(1));
                let radius = self.opt_f32_arg_expr(call, 7)?.unwrap_or_else(|| Expr::int(0));
                let alpha = self.opt_f32_arg_expr(call, 8)?.unwrap_or_else(|| Expr::int(1));
                (2, vec![x, y, w, h, color, sw, radius, alpha])
            }
            "fillGradient" => {
                let x = self.require_f32_arg_expr(call, 1, "fillGradient(id, x, y, w, h, fromColor, toColor, angleDeg?, radius?)")?;
                let y = self.require_f32_arg_expr(call, 2, "fillGradient(id, x, y, w, h, fromColor, toColor, angleDeg?, radius?)")?;
                let w = self.require_f32_arg_expr(call, 3, "fillGradient(id, x, y, w, h, fromColor, toColor, angleDeg?, radius?)")?;
                let h = self.require_f32_arg_expr(call, 4, "fillGradient(id, x, y, w, h, fromColor, toColor, angleDeg?, radius?)")?;
                let from = self.require_arg_expr(call, 5, "fillGradient(id, x, y, w, h, fromColor, toColor, angleDeg?, radius?)")?;
                let to = self.require_arg_expr(call, 6, "fillGradient(id, x, y, w, h, fromColor, toColor, angleDeg?, radius?)")?;
                let angle = self.opt_f32_arg_expr(call, 7)?.unwrap_or_else(|| Expr::int(0));
                let radius = self.opt_f32_arg_expr(call, 8)?.unwrap_or_else(|| Expr::int(0));
                (3, vec![x, y, w, h, from, to, angle, radius])
            }
            "fillCircle" => {
                let cx = self.require_f32_arg_expr(call, 1, "fillCircle(id, cx, cy, r, color, alpha?)")?;
                let cy = self.require_f32_arg_expr(call, 2, "fillCircle(id, cx, cy, r, color, alpha?)")?;
                let r = self.require_f32_arg_expr(call, 3, "fillCircle(id, cx, cy, r, color, alpha?)")?;
                let color = self.require_arg_expr(call, 4, "fillCircle(id, cx, cy, r, color, alpha?)")?;
                let alpha = self.opt_f32_arg_expr(call, 5)?.unwrap_or_else(|| Expr::int(1));
                (4, vec![cx, cy, r, color, alpha])
            }
            "strokeCircle" => {
                let cx = self.require_f32_arg_expr(call, 1, "strokeCircle(id, cx, cy, r, color, strokeWidth?, alpha?)")?;
                let cy = self.require_f32_arg_expr(call, 2, "strokeCircle(id, cx, cy, r, color, strokeWidth?, alpha?)")?;
                let r = self.require_f32_arg_expr(call, 3, "strokeCircle(id, cx, cy, r, color, strokeWidth?, alpha?)")?;
                let color = self.require_arg_expr(call, 4, "strokeCircle(id, cx, cy, r, color, strokeWidth?, alpha?)")?;
                let sw = self.opt_f32_arg_expr(call, 5)?.unwrap_or_else(|| Expr::int(1));
                let alpha = self.opt_f32_arg_expr(call, 6)?.unwrap_or_else(|| Expr::int(1));
                (5, vec![cx, cy, r, color, sw, alpha])
            }
            "drawLine" => {
                let x1 = self.require_f32_arg_expr(call, 1, "drawLine(id, x1, y1, x2, y2, color, strokeWidth?, alpha?)")?;
                let y1 = self.require_f32_arg_expr(call, 2, "drawLine(id, x1, y1, x2, y2, color, strokeWidth?, alpha?)")?;
                let x2 = self.require_f32_arg_expr(call, 3, "drawLine(id, x1, y1, x2, y2, color, strokeWidth?, alpha?)")?;
                let y2 = self.require_f32_arg_expr(call, 4, "drawLine(id, x1, y1, x2, y2, color, strokeWidth?, alpha?)")?;
                let color = self.require_arg_expr(call, 5, "drawLine(id, x1, y1, x2, y2, color, strokeWidth?, alpha?)")?;
                let sw = self.opt_f32_arg_expr(call, 6)?.unwrap_or_else(|| Expr::int(1));
                let alpha = self.opt_f32_arg_expr(call, 7)?.unwrap_or_else(|| Expr::int(1));
                (6, vec![x1, y1, x2, y2, color, sw, alpha])
            }
            "drawText" => {
                let text = self.require_arg_expr(call, 1, "drawText(id, text, x, y, w, h, color, opts?)")?;
                let x = self.require_f32_arg_expr(call, 2, "drawText(id, text, x, y, w, h, color, opts?)")?;
                let y = self.require_f32_arg_expr(call, 3, "drawText(id, text, x, y, w, h, color, opts?)")?;
                let w = self.require_f32_arg_expr(call, 4, "drawText(id, text, x, y, w, h, color, opts?)")?;
                let h = self.require_f32_arg_expr(call, 5, "drawText(id, text, x, y, w, h, color, opts?)")?;
                let color = self.require_arg_expr(call, 6, "drawText(id, text, x, y, w, h, color, opts?)")?;
                let mut font_size = Expr::int(14);
                let mut bold = Expr::bool(false);
                let mut font_name = Expr::str("Segoe UI");
                let mut align = Expr::str("left");
                if let Some(arg7) = call.arguments.get(7).and_then(Argument::as_expression) {
                    if let Expression::ObjectExpression(obj) = unwrap_ts_expr(arg7) {
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                return Err(self.err(
                                    prop.span(),
                                    "spread properties and methods are not supported in ctx.ui.canvas.drawText options",
                                ));
                            };
                            let k = property_key_static_name(&p.key).ok_or_else(|| {
                                self.err(
                                    p.key.span(),
                                    "expected static property key in ctx.ui.canvas.drawText options",
                                )
                            })?;
                            match k.as_str() {
                                "fontSize" | "font_size" => {
                                    font_size = self.lower_num_or_float_expr(&p.value)?;
                                }
                                "bold" => bold = self.lower_expr(&p.value)?,
                                "fontName" | "font_name" => {
                                    font_name = self.lower_expr(&p.value)?;
                                }
                                "align" => align = self.lower_expr(&p.value)?,
                                other => {
                                    return Err(self.err(
                                        p.key.span(),
                                        format!("unknown ctx.ui.canvas.drawText option `{other}`"),
                                    ));
                                }
                            }
                        }
                    } else {
                        font_size = self.lower_num_or_float_expr(arg7)?;
                        if let Some(b) = self.opt_arg_expr(call, 8)? {
                            bold = b;
                        }
                        if let Some(fnm) = self.opt_arg_expr(call, 9)? {
                            font_name = fnm;
                        }
                        if let Some(al) = self.opt_arg_expr(call, 10)? {
                            align = al;
                        }
                    }
                }
                (7, vec![text, x, y, w, h, color, font_size, bold, font_name, align])
            }
            "drawImage" => {
                let src = self.require_arg_expr(call, 1, "drawImage(id, path, x, y, w, h, opacity?)")?;
                let x = self.require_f32_arg_expr(call, 2, "drawImage(id, path, x, y, w, h, opacity?)")?;
                let y = self.require_f32_arg_expr(call, 3, "drawImage(id, path, x, y, w, h, opacity?)")?;
                let w = self.require_f32_arg_expr(call, 4, "drawImage(id, path, x, y, w, h, opacity?)")?;
                let h = self.require_f32_arg_expr(call, 5, "drawImage(id, path, x, y, w, h, opacity?)")?;
                let opacity = self.opt_f32_arg_expr(call, 6)?.unwrap_or_else(|| Expr::int(1));
                (8, vec![src, x, y, w, h, opacity])
            }
            "flush" => (9, Vec::new()),
            other => {
                return Err(self.err(
                    call.span,
                    format!("unknown ctx.ui.canvas method `{other}`"),
                ));
            }
        };
        Ok(Some(Stmt::UiCanvas { target, op, args }))
    }

    fn try_lower_inline_nsd_callback(
        &mut self,
        expr: &'a Expression<'a>,
    ) -> Result<Option<String>, TsError> {
        let inner = unwrap_ts_expr(expr);
        let (span_start, params, body, nested) = match inner {
            Expression::ArrowFunctionExpression(arrow) => {
                let (p, b, s) = lower_arrow_body_with_synth_ids(
                    arrow,
                    self.ctx,
                    true,
                    self.module_id,
                    self.synth_fn_counter,
                )?;
                (arrow.span.start, p, b, s)
            }
            Expression::FunctionExpression(func) => {
                let (p, b, s) = lower_function_body_with_synth_ids(
                    func,
                    self.ctx,
                    true,
                    self.module_id,
                    self.synth_fn_counter,
                )?;
                (func.span.start, p, b, s)
            }
            _ => return Ok(None),
        };
        let name = self.next_synth_cb_name(span_start);
        self.synth_fns.extend(nested);
        self.synth_fns.push(SpecFunction {
            name: name.clone(),
            params,
            body,
        });
        Ok(Some(name))
    }

    pub(super) fn lower_call_args(
        &mut self,
        call: &'a CallExpression<'a>,
        skip: usize,
    ) -> Result<Vec<Expr>, TsError> {
        let mut out = Vec::with_capacity(call.arguments.len().saturating_sub(skip));
        for arg in call.arguments.iter().skip(skip) {
            match arg {
                Argument::SpreadElement(sp) => {
                    return Err(self.err(
                        sp.span,
                        "spread arguments are not supported in runtime VM calls",
                    ));
                }
                other => {
                    if let Some(e) = other.as_expression() {
                        let (val, val_prelude) = self.lower_expr_with_prelude(e)?;
                        self.snapshot_exprs_for_prelude(&mut out, val_prelude);
                        out.push(val);
                    }
                }
            }
        }
        Ok(out)
    }

    pub(super) fn require_arg_expr_with_prelude(
        &mut self,
        call: &'a CallExpression<'a>,
        idx: usize,
        sig: &str,
    ) -> Result<(Expr, Vec<Stmt>), TsError> {
        let arg = call
            .arguments
            .get(idx)
            .ok_or_else(|| self.err(call.span, format!("missing argument #{idx} for `{sig}`")))?;
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "spread argument not supported here"))?;
        self.lower_expr_with_prelude(e)
    }

    pub(super) fn reject_extra_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
        sig: &str,
    ) -> Result<(), TsError> {
        let Some(arg) = call.arguments.get(idx) else {
            return Ok(());
        };
        let is_undef = arg.as_expression().is_some_and(|e| {
            matches!(
                unwrap_ts_expr(e),
                Expression::Identifier(id)
                    if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
            )
        });
        if is_undef {
            return Ok(());
        }
        Err(self.err(
            arg.span(),
            format!("extra argument #{idx} is not supported in runtime VM `{sig}`"),
        ))
    }

    pub(super) fn require_arg_expr(
        &mut self,
        call: &'a CallExpression<'a>,
        idx: usize,
        sig: &str,
    ) -> Result<Expr, TsError> {
        let arg = call
            .arguments
            .get(idx)
            .ok_or_else(|| self.err(call.span, format!("missing argument #{idx} for `{sig}`")))?;
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "spread argument not supported here"))?;
        self.lower_expr(e)
    }

    pub(super) fn opt_arg_expr(
        &mut self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<Option<Expr>, TsError> {
        let Some(arg) = call.arguments.get(idx) else {
            return Ok(None);
        };
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "spread argument not supported here"))?;
        if matches!(
            unwrap_ts_expr(e),
            Expression::Identifier(id) if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
        ) {
            return Ok(None);
        }
        Ok(Some(self.lower_expr(e)?))
    }

    fn require_static_string_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
        sig: &str,
    ) -> Result<String, TsError> {
        let arg = call
            .arguments
            .get(idx)
            .ok_or_else(|| self.err(call.span, format!("missing string argument for `{sig}`")))?;
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "expected static string argument"))?;
        self.eval_compile_time_string(e)
            .ok_or_else(|| self.err(e.span(), format!("argument for `{sig}` must be a static string")))
    }

    fn opt_static_string_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<Option<String>, TsError> {
        let Some(arg) = call.arguments.get(idx) else {
            return Ok(None);
        };
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "expected static string argument"))?;
        if matches!(
            unwrap_ts_expr(e),
            Expression::Identifier(id) if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
        ) {
            return Ok(None);
        }
        self.eval_compile_time_string(e)
            .map(Some)
            .ok_or_else(|| self.err(e.span(), "expected static string literal"))
    }

    fn require_static_u32_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
        sig: &str,
    ) -> Result<u32, TsError> {
        self.opt_static_u32_arg(call, idx)?
            .ok_or_else(|| self.err(call.span, format!("missing integer argument for `{sig}`")))
    }

    fn opt_static_u32_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<Option<u32>, TsError> {
        let Some(arg) = call.arguments.get(idx) else {
            return Ok(None);
        };
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "expected integer literal"))?;
        let Some(n) = self.eval_compile_time_int(e) else {
            return Err(self.err(e.span(), "expected compile-time integer constant"));
        };
        u32::try_from(n)
            .map(Some)
            .map_err(|_| self.err(e.span(), format!("integer {n} out of range for u32")))
    }

    fn opt_static_bool_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<Option<bool>, TsError> {
        let Some(arg) = call.arguments.get(idx) else {
            return Ok(None);
        };
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "expected boolean literal"))?;
        match unwrap_ts_expr(e) {
            Expression::BooleanLiteral(b) => Ok(Some(b.value)),
            Expression::Identifier(id)
                if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id) =>
            {
                Ok(None)
            }
            _ => Err(self.err(e.span(), "expected compile-time boolean literal")),
        }
    }

    fn is_static_object_arg(&self, call: &'a CallExpression<'a>, idx: usize) -> bool {
        let Some(e) = call.arguments.get(idx).and_then(Argument::as_expression) else {
            return false;
        };
        let inner = unwrap_ts_expr(e);
        matches!(inner, Expression::ObjectExpression(_))
            || matches!(
                self.resolve_captured_value(inner),
                Some(serde_json::Value::Object(_))
            )
    }

    fn opt_static_object_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<Option<serde_json::Map<String, serde_json::Value>>, TsError> {
        let Some(arg) = call.arguments.get(idx) else {
            return Ok(None);
        };
        let Some(e) = arg.as_expression() else {
            return Err(self.err(arg.span(), "expected options object"));
        };
        let inner = unwrap_ts_expr(e);
        if matches!(
            inner,
            Expression::Identifier(id)
                if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
        ) {
            return Ok(None);
        }
        if matches!(inner, Expression::ObjectExpression(_)) {
            let val = self.eval_static_json(inner)?;
            if let serde_json::Value::Object(map) = val {
                return Ok(Some(map));
            }
        }
        if let Some(serde_json::Value::Object(map)) = self.resolve_captured_value(inner) {
            return Ok(Some(map.clone()));
        }
        Err(self.err(
            inner.span(),
            "options argument must be a compile-time constant object",
        ))
    }

    fn opt_bool_option(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
        camel: &str,
        snake: &str,
    ) -> Result<bool, TsError> {
        if self.is_static_object_arg(call, idx) {
            let opts = self.opt_static_object_arg(call, idx)?.unwrap_or_default();
            return Ok(opts
                .get(camel)
                .or_else(|| opts.get(snake))
                .and_then(|v| v.as_bool())
                .unwrap_or(false));
        }
        Ok(self.opt_static_bool_arg(call, idx)?.unwrap_or(false))
    }

    fn require_reg_root_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<RegRootSpec, TsError> {
        let raw = self.require_static_string_arg(call, idx, "reg(root, ...)")?;
        serde_json::from_value::<RegRootSpec>(serde_json::Value::String(raw.clone()))
            .map_err(|_| self.err(call.span, format!("invalid registry root `{raw}`")))
    }

    fn opt_env_scope_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<EnvScopeSpec, TsError> {
        match self.opt_static_string_arg(call, idx)? {
            Some(s) => parse_env_scope(&s, self.span(call.span)),
            None => Ok(EnvScopeSpec::User),
        }
    }

    fn parse_shortcut_call_args(
        &self,
        call: &'a CallExpression<'a>,
    ) -> Result<ShortcutSpec, TsError> {
        if call.arguments.len() == 1 {
            if let Some(map) = self.opt_static_object_arg(call, 0)? {
                return serde_json::from_value::<ShortcutSpec>(serde_json::Value::Object(map))
                    .map_err(|e| self.err(call.span, format!("invalid shortcut config: {e}")));
            }
        }
        let link = self.require_static_string_arg(call, 0, "createShortcut(link, target, opts?)")?;
        let target =
            self.require_static_string_arg(call, 1, "createShortcut(link, target, opts?)")?;
        let mut map = self.opt_static_object_arg(call, 2)?.unwrap_or_default();
        map.insert("link".to_string(), serde_json::Value::String(link));
        map.insert("target".to_string(), serde_json::Value::String(target));
        serde_json::from_value::<ShortcutSpec>(serde_json::Value::Object(map))
            .map_err(|e| self.err(call.span, format!("invalid shortcut options: {e}")))
    }

    pub(super) fn eval_compile_time_string(&self, expr: &'a Expression<'a>) -> Option<String> {
        if let Some(s) = eval_static_string(expr) {
            return Some(s);
        }
        self.resolve_captured_value(expr)
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
    }

    pub(super) fn eval_compile_time_int(&self, expr: &'a Expression<'a>) -> Option<i64> {
        if let Some(n) = eval_static_int(expr) {
            return Some(n);
        }
        self.resolve_captured_value(expr).and_then(|v| v.as_i64())
    }

    fn eval_static_json(&self, expr: &'a Expression<'a>) -> Result<serde_json::Value, TsError> {
        match unwrap_ts_expr(expr) {
            Expression::NullLiteral(_) => Ok(serde_json::Value::Null),
            Expression::BooleanLiteral(b) => Ok(serde_json::Value::Bool(b.value)),
            Expression::NumericLiteral(n) => {
                if let Some(i) = f64_to_exact_i64(n.value) {
                    Ok(serde_json::Value::Number(serde_json::Number::from(i)))
                } else {
                    serde_json::Number::from_f64(n.value)
                        .map(serde_json::Value::Number)
                        .ok_or_else(|| self.err(n.span, "non-finite number in options object"))
                }
            }
            Expression::StringLiteral(s) => Ok(serde_json::Value::String(string_lit_text(s))),
            Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() => {
                let s: String = tpl.quasis.iter().map(template_quasi_text).collect();
                Ok(serde_json::Value::String(s))
            }
            Expression::UnaryExpression(un) => {
                if un.operator == UnaryOperator::UnaryNegation {
                    if let Some(n) = self.eval_compile_time_int(&un.argument) {
                        return Ok(serde_json::Value::Number(serde_json::Number::from(-n)));
                    }
                }
                Err(self.err(un.span, "non-constant unary expression in options object"))
            }
            Expression::BinaryExpression(bin) => {
                if let (Some(a), Some(b)) = (
                    self.eval_compile_time_int(&bin.left),
                    self.eval_compile_time_int(&bin.right),
                ) {
                    let v = match bin.operator {
                        BinaryOperator::BitwiseOR => Some(a | b),
                        BinaryOperator::BitwiseAnd => Some(a & b),
                        BinaryOperator::BitwiseXOR => Some(a ^ b),
                        BinaryOperator::Addition => Some(a.wrapping_add(b)),
                        BinaryOperator::Subtraction => Some(a.wrapping_sub(b)),
                        BinaryOperator::ShiftLeft => Some(a.wrapping_shl(b as u32)),
                        _ => None,
                    };
                    if let Some(v) = v {
                        return Ok(serde_json::Value::Number(serde_json::Number::from(v)));
                    }
                }
                Err(self.err(bin.span, "non-constant expression in options object"))
            }
            Expression::ArrayExpression(arr) => {
                let mut out = Vec::with_capacity(arr.elements.len());
                for el in &arr.elements {
                    let Some(e) = el.as_expression() else {
                        return Err(self.err(
                            el.span(),
                            "spread elements and elisions are not supported in static options arrays",
                        ));
                    };
                    out.push(self.eval_static_json(e)?);
                }
                Ok(serde_json::Value::Array(out))
            }
            Expression::ObjectExpression(obj) => {
                let mut map = serde_json::Map::new();
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            let k = property_key_static_name(&p.key).ok_or_else(|| {
                                self.err(p.key.span(), "expected static property key in options")
                            })?;
                            map.insert(k, self.eval_static_json(&p.value)?);
                        }
                        _ => {
                            return Err(self.err(
                                prop.span(),
                                "unsupported property in static options object",
                            ));
                        }
                    }
                }
                Ok(serde_json::Value::Object(map))
            }
            other => {
                if let Some(v) = self.resolve_captured_value(other) {
                    return Ok(v.clone());
                }
                Err(self.err(
                    other.span(),
                    "options object values must be compile-time constants",
                ))
            }
        }
    }
}

pub(super) fn host_stmt_return_hint(ns: &str, method: &str) -> Option<ExprKindHint> {
    match (ns, method) {
        ("", "exec") | ("" | "ui", "messageBox") | ("ui" | "nsDialogs", "sendMessage") => {
            Some(ExprKindHint::Int)
        }
        ("nsDialogs", m)
            if matches!(m, "create" | "createControl") || nsdialog_widget_preset(m).is_some() =>
        {
            Some(ExprKindHint::Int)
        }
        ("nsDialogs", "setImage") | ("ui", "setControlImage") => Some(ExprKindHint::Bool),
        ("nsDialogs", "getUserData" | "selectFileDialog" | "selectFolderDialog") => {
            Some(ExprKindHint::Str)
        }
        ("startMenu", "init" | "show")
        | ("", "langDialog")
        | ("langDll", "dialog" | "langDialog")
        | ("userInfo", "getAccountType" | "getOriginalAccountType" | "getName") => {
            Some(ExprKindHint::Str)
        }
        _ => None,
    }
}

fn is_nsdialog_method(name: &str) -> bool {
    parse_nsdialog_op(name).is_some()
        || nsdialog_widget_preset(name).is_some()
        || matches!(
            name,
            "getText"
                | "setText"
                | "getState"
                | "setState"
                | "setEnabled"
                | "setVisible"
                | "setColors"
                | "setFont"
                | "addItem"
                | "getSelection"
                | "setImage"
                | "setBounds"
                | "setPlaceholder"
                | "setProgress"
                | "setMarquee"
                | "setTooltip"
                | "sendMessage"
        )
}

/// Maps high-level `ctx.nsDialogs.create*` widget builders to `(className, style, exStyle, textOptional)`,
/// matching upstream `nsDialogs.nsh` Win32 control styles.
fn nsdialog_widget_preset(name: &str) -> Option<(&'static str, u32, u32, bool)> {
    // WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS = 0x5400_0000
    match name {
        "createLabel" => Some(("STATIC", 0x5400_0000, 0x0000_0020, false)),
        "createButton" => Some(("BUTTON", 0x5401_0000, 0x0000_0100, false)),
        "createText" => Some(("EDIT", 0x5401_0080, 0x0000_0200, true)),
        "createPassword" => Some(("EDIT", 0x5401_00A0, 0x0000_0200, true)),
        "createNumber" => Some(("EDIT", 0x5401_2080, 0x0000_0200, true)),
        "createCheckbox" => Some(("BUTTON", 0x5401_0003, 0x0000_0020, false)),
        "createRadioButton" => Some(("BUTTON", 0x5401_0009, 0x0000_0020, false)),
        "createGroupBox" => Some(("BUTTON", 0x5400_0007, 0x0000_0020, false)),
        "createComboBox" => Some(("COMBOBOX", 0x5421_0003, 0x0000_0200, true)),
        "createListBox" => Some(("LISTBOX", 0x5421_0001, 0x0000_0200, true)),
        "createHLine" => Some(("STATIC", 0x5400_0010, 0x0000_0000, true)),
        "createVLine" => Some(("STATIC", 0x5400_0011, 0x0000_0000, true)),
        "createLink" => Some(("STATIC", 0x5400_0100, 0x0000_0020, false)),
        "createBitmap" => Some(("STATIC", 0x5400_000E, 0x0000_0000, true)),
        "createProgressBar" => Some(("msctls_progress32", 0x5400_0000, 0x0000_0000, true)),
        _ => None,
    }
}

pub(super) fn parse_known_folder(name: &str) -> Option<KnownFolderSpec> {
    serde_json::from_value::<KnownFolderSpec>(serde_json::Value::String(name.to_string())).ok()
}

fn parse_win_ver_field(name: &str) -> Option<WinVerFieldSpec> {
    serde_json::from_value::<WinVerFieldSpec>(serde_json::Value::String(name.to_string())).ok()
}

pub(super) fn parse_nsdialog_op(name: &str) -> Option<NsDialogOpSpec> {
    match name {
        "create" | "Create" => Some(NsDialogOpSpec::Create),
        "createControl" | "CreateControl" | "createItem" => Some(NsDialogOpSpec::CreateControl),
        "setRtl" | "SetRTL" => Some(NsDialogOpSpec::SetRtl),
        "show" | "Show" => Some(NsDialogOpSpec::Show),
        "onClick" | "OnClick" => Some(NsDialogOpSpec::OnClick),
        "onChange" | "OnChange" => Some(NsDialogOpSpec::OnChange),
        "onNotify" | "OnNotify" => Some(NsDialogOpSpec::OnNotify),
        "onBack" | "OnBack" => Some(NsDialogOpSpec::OnBack),
        "setUserData" | "SetUserData" => Some(NsDialogOpSpec::SetUserData),
        "getUserData" | "GetUserData" => Some(NsDialogOpSpec::GetUserData),
        "createTimer" | "CreateTimer" => Some(NsDialogOpSpec::CreateTimer),
        "killTimer" | "KillTimer" => Some(NsDialogOpSpec::KillTimer),
        "selectFileDialog" | "SelectFileDialog" => Some(NsDialogOpSpec::SelectFileDialog),
        "selectFolderDialog" | "SelectFolderDialog" => Some(NsDialogOpSpec::SelectFolderDialog),
        _ => None,
    }
}

fn parse_overwrite_mode(raw: &str, span: TsSpan) -> Result<OverwriteModeSpec, TsError> {
    serde_json::from_value::<OverwriteModeSpec>(serde_json::Value::String(raw.to_string()))
        .map_err(|_| TsError::lower(span, format!("invalid overwrite mode `{raw}`")))
}

fn parse_reg_value_kind(raw: &str, span: TsSpan) -> Result<RegValueKindSpec, TsError> {
    serde_json::from_value::<RegValueKindSpec>(serde_json::Value::String(raw.to_string()))
        .map_err(|_| TsError::lower(span, format!("invalid registry value kind `{raw}`")))
}

fn parse_env_scope(raw: &str, span: TsSpan) -> Result<EnvScopeSpec, TsError> {
    serde_json::from_value::<EnvScopeSpec>(serde_json::Value::String(raw.to_string())).map_err(
        |_| {
            TsError::lower(
                span,
                format!("invalid env scope `{raw}` (expected 'user' or 'machine')"),
            )
        },
    )
}

fn parse_show_window_cmd(raw: &str, span: TsSpan) -> Result<ShowWindowCmdSpec, TsError> {
    serde_json::from_value::<ShowWindowCmdSpec>(serde_json::Value::String(raw.to_string()))
        .map_err(|_| TsError::lower(span, format!("invalid showCmd `{raw}`")))
}
