//! OS, Authenticode signature verification (unified parser + runtime list support),
//! process, COM DLL registration, lifecycle, StartMenu, LangDLL, and UserInfo lowering.

use oxc_ast::ast::{CallExpression, Expression, ObjectPropertyKind};
use oxc_span::GetSpan;

use crate::spec::{Expr, ShowWindowCmdSpec, StartMenuOpSpec, Stmt, UserInfoOpSpec};
use crate::ts::error::TsError;

use super::super::ast_utils::{property_key_static_name, unwrap_ts_expr};
use super::super::FnLowerer;
use super::{parse_show_window_cmd, parse_win_ver_field};

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_sys_expr(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Expr>, TsError> {
        match (ns, method) {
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
            ("" | "os", "verifySignature") => Ok(Some(self.lower_verify_signature_expr(call)?)),
            ("" | "os", "getSignerPublicKeyHash") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.os.getSignerPublicKeyHash")?;
                let path =
                    self.require_arg_expr(call, 0, "ctx.os.getSignerPublicKeyHash(path)")?;
                Ok(Some(Expr::GetSignerPublicKeyHash {
                    path: Box::new(path),
                }))
            }
            ("" | "os", "getSignerThumbprint") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.os.getSignerThumbprint")?;
                let path = self.require_arg_expr(call, 0, "ctx.os.getSignerThumbprint(path)")?;
                Ok(Some(Expr::GetSignerThumbprint {
                    path: Box::new(path),
                }))
            }
            ("" | "os", "getInstallerIdentity") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.os.getInstallerIdentity")?;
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
            _ => Ok(None),
        }
    }

    fn lower_verify_signature_expr(
        &mut self,
        call: &'a CallExpression<'a>,
    ) -> Result<Expr, TsError> {
        self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.os.verifySignature")?;
        let path = self.require_arg_expr(call, 0, "ctx.os.verifySignature(path, opts?)")?;
        let mut match_self = false;
        let mut require_timestamp = false;
        let mut spki_sha256: Vec<Expr> = Vec::new();
        let mut thumbprints: Vec<Expr> = Vec::new();
        let mut spki_sha256_list: Option<Box<Expr>> = None;
        let mut thumbprints_list: Option<Box<Expr>> = None;

        if let Some(arg1) = call.arguments.get(1) {
            let arg_expr = arg1
                .as_expression()
                .ok_or_else(|| self.err(arg1.span(), "spread arguments are not supported"))?;
            let inner = unwrap_ts_expr(arg_expr);
            let is_undef = matches!(
                inner,
                Expression::Identifier(id)
                    if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
            );
            if !is_undef {
                if let Expression::ObjectExpression(obj) = inner {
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
                            "spkiSha256" | "spki_sha256" | "authorizedKeys"
                            | "authorized_keys" => {
                                self.parse_sig_hash_list(
                                    &p.value,
                                    "spkiSha256",
                                    &mut spki_sha256,
                                    &mut spki_sha256_list,
                                )?;
                            }
                            "thumbprints" => {
                                self.parse_sig_hash_list(
                                    &p.value,
                                    "thumbprints",
                                    &mut thumbprints,
                                    &mut thumbprints_list,
                                )?;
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
                    self.validate_opt_keys(
                        &opts,
                        &[
                            "matchSelf",
                            "match_self",
                            "requireTimestamp",
                            "require_timestamp",
                            "spkiSha256",
                            "spki_sha256",
                            "authorizedKeys",
                            "authorized_keys",
                            "thumbprints",
                        ],
                        arg_expr.span(),
                        "verifySignature",
                    )?;
                    match_self = self.opt_bool_field(
                        &opts,
                        "matchSelf",
                        Some("match_self"),
                        arg_expr.span(),
                        "verifySignature",
                    )?;
                    require_timestamp = self.opt_bool_field(
                        &opts,
                        "requireTimestamp",
                        Some("require_timestamp"),
                        arg_expr.span(),
                        "verifySignature",
                    )?;
                    for (k, v) in &opts {
                        match k.as_str() {
                            "spkiSha256" | "spki_sha256" | "authorizedKeys"
                            | "authorized_keys" => {
                                spki_sha256.extend(self.parse_static_json_str_array(
                                    v,
                                    "spkiSha256",
                                    arg_expr.span(),
                                )?);
                            }
                            "thumbprints" => {
                                thumbprints.extend(self.parse_static_json_str_array(
                                    v,
                                    "thumbprints",
                                    arg_expr.span(),
                                )?);
                            }
                            _ => {}
                        }
                    }
                }

                let has_spki = !spki_sha256.is_empty() || spki_sha256_list.is_some();
                let has_thumb = !thumbprints.is_empty() || thumbprints_list.is_some();
                let mode_count =
                    usize::from(match_self) + usize::from(has_spki) + usize::from(has_thumb);
                if mode_count > 1 {
                    return Err(self.err(
                        arg_expr.span(),
                        "`verifySignature` pinning options `matchSelf`, `spkiSha256`, and `thumbprints` are mutually exclusive; specify only one",
                    ));
                }
            }
        }

        Ok(Expr::VerifySignature {
            path: Box::new(path),
            match_self,
            spki_sha256,
            thumbprints,
            spki_sha256_list,
            thumbprints_list,
            require_timestamp,
        })
    }

    /// Unified parser for `spkiSha256` / `thumbprints`: accepts array literals, captured constant
    /// arrays, OR runtime `List` expressions (`const pins = [spki];`) (`SYN-TS-05`, `ARCH-TS-02`).
    fn parse_sig_hash_list(
        &mut self,
        expr: &'a Expression<'a>,
        field: &str,
        out_items: &mut Vec<Expr>,
        out_list_expr: &mut Option<Box<Expr>>,
    ) -> Result<(), TsError> {
        let inner = unwrap_ts_expr(expr);
        if let Expression::ArrayExpression(arr) = inner {
            for el in &arr.elements {
                let Some(e) = el.as_expression() else {
                    return Err(self.err(
                        el.span(),
                        format!("spreads and elisions are not supported in `{field}`"),
                    ));
                };
                out_items.push(self.lower_expr(e)?);
            }
            return Ok(());
        }
        if let Some(captured) = self.resolve_captured_value(inner).cloned() {
            out_items.extend(self.parse_static_json_str_array(&captured, field, expr.span())?);
            return Ok(());
        }
        // Reject obvious non-array literals cleanly, otherwise allow runtime `Expr` array values!
        if matches!(
            inner,
            Expression::StringLiteral(_)
                | Expression::NumericLiteral(_)
                | Expression::BooleanLiteral(_)
                | Expression::NullLiteral(_)
                | Expression::ObjectExpression(_)
        ) {
            return Err(self.err(
                expr.span(),
                format!("`{field}` must be an array of SHA-256 hex strings"),
            ));
        }
        let list_expr = self.lower_expr(inner)?;
        *out_list_expr = Some(Box::new(list_expr));
        Ok(())
    }

    fn parse_static_json_str_array(
        &self,
        val: &serde_json::Value,
        field: &str,
        span: oxc_span::Span,
    ) -> Result<Vec<Expr>, TsError> {
        let arr = val.as_array().ok_or_else(|| {
            self.err(
                span,
                format!("`{field}` must be an array of SHA-256 hex strings"),
            )
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item.as_str().ok_or_else(|| {
                self.err(
                    span,
                    format!("`{field}` entries must be SHA-256 hex strings"),
                )
            })?;
            out.push(Expr::str(s.to_string()));
        }
        Ok(out)
    }

    pub(super) fn lower_sys_stmt(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
        result_var: Option<String>,
    ) -> Result<Option<Stmt>, TsError> {
        match (ns, method) {
            ("" | "process", "exec") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.exec")?;
                let command = self.require_arg_expr(call, 0, "ctx.exec(command, opts?)")?;
                let opts = self.opt_static_object_arg(call, 1)?;
                let mut wait = true;
                if let Some(ref o) = opts {
                    self.validate_opt_keys(o, &["wait"], call.span, "ctx.exec")?;
                    if let Some(v) = o.get("wait") {
                        wait = v.as_bool().ok_or_else(|| {
                            self.err(call.span, "`ctx.exec` option `wait` must be a boolean")
                        })?;
                    }
                }
                Ok(Some(Stmt::Exec {
                    command,
                    wait,
                    exit_code_var: result_var,
                }))
            }
            ("" | "process", "shellExec") => {
                self.check_no_unexpanded_nsis_var_arg(call, 1, "ctx.shellExec")?;
                let (verb, file, params) = self.lower_ordered_2_opt(
                    call,
                    0,
                    1,
                    2,
                    "ctx.shellExec(verb, file, params?)",
                )?;
                let opts = self.opt_static_object_arg(call, 3)?;
                let mut show_cmd = ShowWindowCmdSpec::default();
                let mut wait = false;
                if let Some(ref o) = opts {
                    self.validate_opt_keys(
                        o,
                        &["showCmd", "show_cmd", "wait"],
                        call.span,
                        "ctx.shellExec",
                    )?;
                    if let Some(s) = self.opt_str_field(
                        o,
                        "showCmd",
                        Some("show_cmd"),
                        call.span,
                        "ctx.shellExec",
                    )? {
                        show_cmd = parse_show_window_cmd(s, self.span(call.span))?;
                    }
                    wait = self.opt_bool_field(o, "wait", None, call.span, "ctx.shellExec")?;
                }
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
            ("" | "os", "regDll") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.regDll")?;
                let path = self.require_arg_expr(call, 0, "ctx.regDll(path)")?;
                Ok(Some(Stmt::RegDll {
                    path,
                    unregister: false,
                }))
            }
            ("" | "os", "unregDll") => {
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.unregDll")?;
                let path = self.require_arg_expr(call, 0, "ctx.unregDll(path)")?;
                Ok(Some(Stmt::RegDll {
                    path,
                    unregister: true,
                }))
            }
            ("" | "process", "sleep") => {
                let ms = self.require_arg_expr(call, 0, "ctx.sleep(ms)")?;
                Ok(Some(Stmt::Sleep { ms }))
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
                self.check_no_unexpanded_nsis_var_arg(call, 0, "ctx.writeUninstaller")?;
                let path = self.require_arg_expr(call, 0, "ctx.writeUninstaller(path)")?;
                Ok(Some(Stmt::WriteUninstaller { path }))
            }
            ("", "assert") => {
                let (cond, msg_opt) =
                    self.lower_ordered_req_opt(call, 0, 1, "ctx.assert(cond, message)")?;
                let message = msg_opt.unwrap_or_else(|| Expr::str("Assertion failed"));
                Ok(Some(Stmt::Assert { cond, message }))
            }
            _ => Ok(None),
        }
    }
}
