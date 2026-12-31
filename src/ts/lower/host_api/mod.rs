//! Modular host API (`ctx.*` / `nsDialogs` / `startMenu` / `langDll` / `userInfo`) lowering
//! decomposed by domain (`ARCH-TS-02`):
//! - `fs`: filesystem, INI, and dynamic/static `createShortcut`
//! - `reg`: registry, environment/PATH, and map helpers
//! - `sys`: OS, Authenticode `verifySignature`, process, lifecycle, StartMenu/LangDLL/UserInfo
//! - `ui`: native UI controls, wizard buttons, `setTheme`, `runBackground`
//! - `canvas`: Direct2D/DirectWrite vector canvas ops + prelude-safe arg evaluation + `draw(...)`
//! - `nsdialogs`: built-in zero-DLL `nsDialogs` ops, presets, and inline callbacks

mod canvas;
mod fs;
mod nsdialogs;
mod reg;
mod sys;
mod ui;

use oxc_ast::ast::{
    Argument, BinaryOperator, CallExpression, Expression, ObjectPropertyKind, UnaryOperator,
};
use oxc_span::GetSpan;

use crate::spec::{
    EnvScopeSpec, Expr, KnownFolderSpec, OverwriteModeSpec, RegRootSpec, RegValueKindSpec,
    ShowWindowCmdSpec, Stmt, WinVerFieldSpec,
};
use crate::ts::error::{TsError, TsSpan};

use super::ast_utils::{
    eval_static_int, eval_static_string, f64_to_exact_i64, property_key_static_name,
    string_lit_text, template_quasi_text, unwrap_ts_expr,
};
use super::bindings::ExprKindHint;
use super::FnLowerer;
use nsdialogs::{is_nsdialog_method, nsdialog_widget_preset};

/// Known NSIS/RSIS template variable prefixes that do NOT auto-expand in JS runtime string literals
/// (`SYN-TS-01`), paired with their exact runtime `InstallContext` replacement suggestion.
const RUNTIME_NSIS_VAR_SUGGESTIONS: &[(&str, &str)] = &[
    ("$INSTDIR", "${ctx.instDir}"),
    ("$OUTDIR", "${ctx.outDir}"),
    ("$EXEDIR", "${ctx.exeDir}"),
    ("$EXEPATH", "${ctx.exePath}"),
    ("$EXEFILE", "${ctx.exeFile}"),
    ("$TEMP", "${ctx.tempDir}"),
    ("$PLUGINSDIR", "${ctx.pluginsDir}"),
    ("$LOCALAPPDATA", "${ctx.folders.localAppData}"),
    ("$APPDATA", "${ctx.folders.appData}"),
    ("$PROGRAMFILES64", "${ctx.folders.programFiles64}"),
    ("$PROGRAMFILES32", "${ctx.folders.programFiles32}"),
    ("$PROGRAMFILES", "${ctx.folders.programFiles}"),
    ("$COMMONFILES64", "${ctx.folders.commonFiles64}"),
    ("$COMMONFILES32", "${ctx.folders.commonFiles32}"),
    ("$COMMONFILES", "${ctx.folders.commonFiles}"),
    ("$DESKTOP", "${ctx.folders.desktop}"),
    ("$SMPROGRAMS", "${ctx.folders.smPrograms}"),
    ("$STARTMENU", "${ctx.folders.startMenu}"),
    ("$SMSTARTUP", "${ctx.folders.smStartup}"),
    ("$DOCUMENTS", "${ctx.folders.documents}"),
    ("$WINDIR", "${ctx.folders.winDir}"),
    ("$SYSDIR", "${ctx.folders.sysDir}"),
    ("$PROFILE", "${ctx.folders.profile}"),
    ("$QUICKLAUNCH", "${ctx.folders.quickLaunch}"),
    ("$DOWNLOADS", "${ctx.folders.downloads}"),
];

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
    pub(super) fn classify_ctx_call(
        &self,
        call: &'a CallExpression<'a>,
    ) -> Option<(&'a str, &'a str)> {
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
                return Ok(Some(Expr::var(clean)));
            }
            ("", "knownFolder" | "folder") => {
                let name = self.require_static_string_arg(call, 0, "ctx.knownFolder(id)")?;
                let kf = parse_known_folder(&name).ok_or_else(|| {
                    self.err(call.span, format!("unknown known folder `{name}`"))
                })?;
                return Ok(Some(Expr::KnownFolder { id: kf }));
            }
            ("", "langStr" | "t") => {
                let key = self.require_static_string_arg(call, 0, "ctx.langStr(key)")?;
                return Ok(Some(Expr::LangStr { name: key }));
            }
            ("", "template") => {
                let raw = self.require_static_string_arg(call, 0, "ctx.template(raw)")?;
                return Ok(Some(Expr::Template { value: raw }));
            }
            ("", "call") => {
                let func = self.require_static_string_arg(call, 0, "ctx.call(funcName, ...args)")?;
                let args = self.lower_call_args(call, 1)?;
                return Ok(Some(Expr::Call { func, args }));
            }
            _ => {}
        }

        if let Some(expr) = self.lower_fs_ini_expr(ns, method, call)? {
            return Ok(Some(expr));
        }
        if let Some(expr) = self.lower_reg_env_map_expr(ns, method, call)? {
            return Ok(Some(expr));
        }
        if let Some(expr) = self.lower_sys_expr(ns, method, call)? {
            return Ok(Some(expr));
        }
        if let Some(expr) = self.lower_ui_expr(ns, method, call)? {
            return Ok(Some(expr));
        }
        Ok(None)
    }

    pub(super) fn lower_host_stmt_call(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
        result_var: Option<String>,
    ) -> Result<Option<Stmt>, TsError> {
        if ns.is_empty() && method == "setVar" {
            let name = self.require_static_string_arg(call, 0, "ctx.setVar(name, value)")?;
            let clean = self
                .bindings
                .validate_global_write(&name, self.span(call.span))?;
            let value = self.require_arg_expr(call, 1, "ctx.setVar(name, value)")?;
            return Ok(Some(Stmt::Set { name: clean, value }));
        }

        if ns == "ui.canvas" {
            return self.lower_ui_canvas_call(method, call);
        }
        if ns == "nsDialogs" {
            return self.lower_nsdialogs_stmt(method, call, result_var);
        }
        if let Some(stmt) = self.lower_fs_ini_stmt(ns, method, call)? {
            return Ok(Some(stmt));
        }
        if let Some(stmt) = self.lower_reg_env_stmt(ns, method, call)? {
            return Ok(Some(stmt));
        }
        if let Some(stmt) = self.lower_sys_stmt(ns, method, call, result_var.clone())? {
            return Ok(Some(stmt));
        }
        if let Some(stmt) = self.lower_ui_stmt(ns, method, call, result_var)? {
            return Ok(Some(stmt));
        }
        Ok(None)
    }

    // ========================================================================
    // Runtime `$INSTDIR` Literal Guard (`SYN-TS-01`)
    // ========================================================================

    /// Reject raw string literals starting with unexpanded NSIS/RSIS variables (`"$INSTDIR\\..."`,
    /// `"$LOCALAPPDATA\\..."`, etc.) in runtime path APIs, where `$VAR` is NOT auto-expanded.
    pub(super) fn check_no_unexpanded_nsis_var_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
        api_name: &str,
    ) -> Result<(), TsError> {
        let Some(arg) = call.arguments.get(idx).and_then(Argument::as_expression) else {
            return Ok(());
        };
        let Some(raw) = eval_static_string(arg) else {
            return Ok(());
        };
        let trimmed = raw.trim_start().trim_start_matches('"');
        if !trimmed.starts_with('$') {
            return Ok(());
        }
        let upper = trimmed.to_ascii_uppercase();
        for &(var_prefix, suggestion) in RUNTIME_NSIS_VAR_SUGGESTIONS {
            if let Some(rest) = upper.strip_prefix(var_prefix) {
                let boundary = rest.is_empty()
                    || matches!(
                        rest.as_bytes()[0],
                        b'\\' | b'/' | b'"' | b' ' | b';' | b'.'
                    );
                if boundary {
                    let orig_rest = &trimmed[var_prefix.len()..];
                    return Err(self.err(
                        arg.span(),
                        format!(
                            "unexpanded `{var_prefix}` string literal in runtime `{api_name}` — runtime JS callbacks do not expand `$VAR` inside plain strings; use a template literal like `` `{suggestion}{orig_rest}` `` or `ctx.template({raw:?})`"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    // ========================================================================
    // Shared Argument Extraction Helpers
    // ========================================================================

    pub(super) fn lower_ordered_slice(
        &mut self,
        call: &'a CallExpression<'a>,
        start_idx: usize,
        sig: &str,
        specs: &[Option<Expr>],
    ) -> Result<Vec<Expr>, TsError> {
        let mut out = Vec::with_capacity(specs.len());
        for (offset, default_opt) in specs.iter().enumerate() {
            let idx = start_idx + offset;
            match default_opt {
                None => {
                    let (val, pre) = self.require_arg_expr_with_prelude(call, idx, sig)?;
                    self.snapshot_exprs_for_prelude(&mut out, pre);
                    out.push(val);
                }
                Some(def) => match self.opt_arg_expr_with_prelude(call, idx)? {
                    Some((val, pre)) => {
                        self.snapshot_exprs_for_prelude(&mut out, pre);
                        out.push(val);
                    }
                    None => out.push(def.clone()),
                },
            }
        }
        Ok(out)
    }

    pub(super) fn lower_ordered_2(
        &mut self,
        call: &'a CallExpression<'a>,
        idx0: usize,
        idx1: usize,
        sig: &str,
    ) -> Result<(Expr, Expr), TsError> {
        let a = self.require_arg_expr(call, idx0, sig)?;
        let (b, b_pre) = self.require_arg_expr_with_prelude(call, idx1, sig)?;
        let mut prior = [a];
        self.snapshot_exprs_for_prelude(&mut prior, b_pre);
        let [a] = prior;
        Ok((a, b))
    }

    pub(super) fn lower_ordered_req_opt(
        &mut self,
        call: &'a CallExpression<'a>,
        idx0: usize,
        idx1: usize,
        sig: &str,
    ) -> Result<(Expr, Option<Expr>), TsError> {
        let a = self.require_arg_expr(call, idx0, sig)?;
        match self.opt_arg_expr_with_prelude(call, idx1)? {
            Some((b, b_pre)) => {
                let mut prior = [a];
                self.snapshot_exprs_for_prelude(&mut prior, b_pre);
                let [a] = prior;
                Ok((a, Some(b)))
            }
            None => Ok((a, None)),
        }
    }

    pub(super) fn lower_ordered_2_opt(
        &mut self,
        call: &'a CallExpression<'a>,
        idx0: usize,
        idx1: usize,
        idx2: usize,
        sig: &str,
    ) -> Result<(Expr, Expr, Option<Expr>), TsError> {
        let (a, b) = self.lower_ordered_2(call, idx0, idx1, sig)?;
        match self.opt_arg_expr_with_prelude(call, idx2)? {
            Some((c, c_pre)) => {
                let mut prior = [a, b];
                self.snapshot_exprs_for_prelude(&mut prior, c_pre);
                let [a, b] = prior;
                Ok((a, b, Some(c)))
            }
            None => Ok((a, b, None)),
        }
    }

    pub(super) fn lower_ordered_3(
        &mut self,
        call: &'a CallExpression<'a>,
        idx0: usize,
        idx1: usize,
        idx2: usize,
        sig: &str,
    ) -> Result<(Expr, Expr, Expr), TsError> {
        let (a, b) = self.lower_ordered_2(call, idx0, idx1, sig)?;
        let (c, c_pre) = self.require_arg_expr_with_prelude(call, idx2, sig)?;
        let mut prior = [a, b];
        self.snapshot_exprs_for_prelude(&mut prior, c_pre);
        let [a, b] = prior;
        Ok((a, b, c))
    }

    pub(super) fn lower_ordered_4_with_defaults(
        &mut self,
        call: &'a CallExpression<'a>,
        start_idx: usize,
        sig: &str,
        specs: [Option<Expr>; 4],
    ) -> Result<[Expr; 4], TsError> {
        let mut v = self.lower_ordered_slice(call, start_idx, sig, &specs)?;
        let d = v.pop().unwrap();
        let c = v.pop().unwrap();
        let b = v.pop().unwrap();
        let a = v.pop().unwrap();
        Ok([a, b, c, d])
    }

    pub(in crate::ts::lower) fn opt_arg_expr_with_prelude(
        &mut self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<Option<(Expr, Vec<Stmt>)>, TsError> {
        let Some(arg) = call.arguments.get(idx) else {
            return Ok(None);
        };
        let e = arg
            .as_expression()
            .ok_or_else(|| self.err(arg.span(), "spread argument not supported here"))?;
        if matches!(
            unwrap_ts_expr(e),
            Expression::Identifier(id)
                if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
        ) {
            return Ok(None);
        }
        Ok(Some(self.lower_expr_with_prelude(e)?))
    }

    pub(super) fn validate_opt_keys(
        &self,
        opts: &serde_json::Map<String, serde_json::Value>,
        allowed: &[&str],
        span: oxc_span::Span,
        fn_name: &str,
    ) -> Result<(), TsError> {
        for key in opts.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(self.err(
                    span,
                    format!(
                        "unknown `{fn_name}` option `{key}` (allowed: {})",
                        allowed.join(", ")
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn opt_bool_field(
        &self,
        opts: &serde_json::Map<String, serde_json::Value>,
        camel: &str,
        snake: Option<&str>,
        span: oxc_span::Span,
        fn_name: &str,
    ) -> Result<bool, TsError> {
        let val = opts.get(camel).or_else(|| snake.and_then(|s| opts.get(s)));
        match val {
            None | Some(serde_json::Value::Null) => Ok(false),
            Some(v) => v.as_bool().ok_or_else(|| {
                self.err(
                    span,
                    format!("`{fn_name}` option `{camel}` must be a boolean"),
                )
            }),
        }
    }

    pub(super) fn opt_str_field<'m>(
        &self,
        opts: &'m serde_json::Map<String, serde_json::Value>,
        camel: &str,
        snake: Option<&str>,
        span: oxc_span::Span,
        fn_name: &str,
    ) -> Result<Option<&'m str>, TsError> {
        let val = opts.get(camel).or_else(|| snake.and_then(|s| opts.get(s)));
        match val {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => v.as_str().map(Some).ok_or_else(|| {
                self.err(
                    span,
                    format!("`{fn_name}` option `{camel}` must be a string"),
                )
            }),
        }
    }

    pub(in crate::ts::lower) fn lower_call_args(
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

    pub(in crate::ts::lower) fn require_arg_expr_with_prelude(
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

    pub(in crate::ts::lower) fn reject_extra_arg(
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

    pub(in crate::ts::lower) fn require_arg_expr(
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

    pub(in crate::ts::lower) fn opt_arg_expr(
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

    pub(super) fn require_static_string_arg(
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

    pub(super) fn opt_static_string_arg(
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

    pub(super) fn require_static_u32_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
        sig: &str,
    ) -> Result<u32, TsError> {
        self.opt_static_u32_arg(call, idx)?
            .ok_or_else(|| self.err(call.span, format!("missing integer argument for `{sig}`")))
    }

    pub(super) fn opt_static_u32_arg(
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

    pub(super) fn opt_static_bool_arg(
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

    pub(super) fn is_static_object_arg(&self, call: &'a CallExpression<'a>, idx: usize) -> bool {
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

    pub(super) fn opt_static_object_arg(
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

    pub(super) fn opt_bool_option(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
        camel: &str,
        snake: &str,
        fn_name: &str,
    ) -> Result<bool, TsError> {
        if self.is_static_object_arg(call, idx) {
            let opts = self.opt_static_object_arg(call, idx)?.unwrap_or_default();
            self.validate_opt_keys(&opts, &[camel, snake], call.span, fn_name)?;
            return self.opt_bool_field(&opts, camel, Some(snake), call.span, fn_name);
        }
        Ok(self.opt_static_bool_arg(call, idx)?.unwrap_or(false))
    }

    pub(super) fn require_reg_root_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<RegRootSpec, TsError> {
        let raw = self.require_static_string_arg(call, idx, "reg(root, ...)")?;
        serde_json::from_value::<RegRootSpec>(serde_json::Value::String(raw.clone()))
            .map_err(|_| self.err(call.span, format!("invalid registry root `{raw}`")))
    }

    pub(super) fn opt_env_scope_arg(
        &self,
        call: &'a CallExpression<'a>,
        idx: usize,
    ) -> Result<EnvScopeSpec, TsError> {
        match self.opt_static_string_arg(call, idx)? {
            Some(s) => parse_env_scope(&s, self.span(call.span)),
            None => Ok(EnvScopeSpec::User),
        }
    }

    pub(in crate::ts::lower) fn eval_compile_time_string(
        &self,
        expr: &'a Expression<'a>,
    ) -> Option<String> {
        if let Some(s) = eval_static_string(expr) {
            return Some(s);
        }
        self.resolve_captured_value(expr)
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
    }

    pub(in crate::ts::lower) fn eval_compile_time_int(
        &self,
        expr: &'a Expression<'a>,
    ) -> Option<i64> {
        if let Some(n) = eval_static_int(expr) {
            return Some(n);
        }
        self.resolve_captured_value(expr).and_then(|v| v.as_i64())
    }

    pub(super) fn eval_static_json(
        &self,
        expr: &'a Expression<'a>,
    ) -> Result<serde_json::Value, TsError> {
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
                        let neg = n.checked_neg().ok_or_else(|| {
                            self.err(
                                un.span,
                                "integer overflow negating i64::MIN in options object",
                            )
                        })?;
                        return Ok(serde_json::Value::Number(serde_json::Number::from(neg)));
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

pub(in crate::ts::lower) fn host_stmt_return_hint(ns: &str, method: &str) -> Option<ExprKindHint> {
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

pub(in crate::ts::lower) fn parse_known_folder(name: &str) -> Option<KnownFolderSpec> {
    serde_json::from_value::<KnownFolderSpec>(serde_json::Value::String(name.to_string())).ok()
}

pub(super) fn parse_win_ver_field(name: &str) -> Option<WinVerFieldSpec> {
    serde_json::from_value::<WinVerFieldSpec>(serde_json::Value::String(name.to_string())).ok()
}

pub(super) fn parse_overwrite_mode(raw: &str, span: TsSpan) -> Result<OverwriteModeSpec, TsError> {
    serde_json::from_value::<OverwriteModeSpec>(serde_json::Value::String(raw.to_string()))
        .map_err(|_| TsError::lower(span, format!("invalid overwrite mode `{raw}`")))
}

pub(super) fn parse_reg_value_kind(raw: &str, span: TsSpan) -> Result<RegValueKindSpec, TsError> {
    serde_json::from_value::<RegValueKindSpec>(serde_json::Value::String(raw.to_string()))
        .map_err(|_| TsError::lower(span, format!("invalid registry value kind `{raw}`")))
}

pub(super) fn parse_env_scope(raw: &str, span: TsSpan) -> Result<EnvScopeSpec, TsError> {
    serde_json::from_value::<EnvScopeSpec>(serde_json::Value::String(raw.to_string())).map_err(
        |_| {
            TsError::lower(
                span,
                format!("invalid env scope `{raw}` (expected 'user' or 'machine')"),
            )
        },
    )
}

pub(super) fn parse_show_window_cmd(raw: &str, span: TsSpan) -> Result<ShowWindowCmdSpec, TsError> {
    serde_json::from_value::<ShowWindowCmdSpec>(serde_json::Value::String(raw.to_string()))
        .map_err(|_| TsError::lower(span, format!("invalid showCmd `{raw}`")))
}
