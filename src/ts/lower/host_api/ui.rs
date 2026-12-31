//! Native UI control, wizard button, theme switching (`setTheme`), and async task lowering.
//!
//! Uses Pass 1's shared `rsis_core::vm::{UiControlAction, UiWizardButtonId, UiWizardButtonAction}`
//! enums (zero raw `u8` magic numbers) and properly unpacks inline, captured, AND runtime variable
//! option objects in `ctx.ui.setTheme(optsVar)` (`SYN-TS-05`).

use oxc_ast::ast::{Argument, CallExpression, Expression, ObjectPropertyKind};
use oxc_span::GetSpan;
use rsis_core::vm::{UiControlAction, UiWizardButtonAction, UiWizardButtonId};

use crate::spec::{BinaryOp, Expr, ListOpKind, Stmt};
use crate::ts::error::TsError;

use super::super::ast_utils::{property_key_static_name, unwrap_ts_expr};
use super::super::bindings::ExprKindHint;
use super::super::FnLowerer;

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_ui_expr(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Expr>, TsError> {
        match (ns, method) {
            ("ui", "getControl") | ("", "getControl") => {
                let id = self.require_arg_expr(call, 0, "ctx.ui.getControl(id)")?;
                Ok(Some(Expr::UiGetControl { id: Box::new(id) }))
            }
            ("ui", "getControlState") | ("nsDialogs", "getState") => {
                let target = self.require_arg_expr(call, 0, "getState(target)")?;
                Ok(Some(Expr::UiControlState {
                    target: Box::new(target),
                    action: UiControlAction::GetState.to_u8(),
                    args: Vec::new(),
                }))
            }
            ("ui", "getControlSelection") | ("nsDialogs", "getSelection") => {
                let target = self.require_arg_expr(call, 0, "getSelection(target)")?;
                Ok(Some(Expr::UiControlState {
                    target: Box::new(target),
                    action: UiControlAction::GetSelection.to_u8(),
                    args: Vec::new(),
                }))
            }
            ("nsDialogs", "getText") => {
                let target = self.require_arg_expr(call, 0, "ctx.nsDialogs.getText(hwnd)")?;
                Ok(Some(Expr::UiControlState {
                    target: Box::new(target),
                    action: UiControlAction::GetText.to_u8(),
                    args: Vec::new(),
                }))
            }
            ("ui" | "nsDialogs", "sendMessage") => {
                let [target, msg, w_param, l_param] = self.lower_ordered_4_with_defaults(
                    call,
                    0,
                    "sendMessage(target, msg, wParam?, lParam?)",
                    [None, None, Some(Expr::int(0)), Some(Expr::int(0))],
                )?;
                Ok(Some(Expr::UiSendMessage {
                    target: Box::new(target),
                    msg: Box::new(msg),
                    w_param: Box::new(w_param),
                    l_param: Box::new(l_param),
                }))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn lower_ui_stmt(
        &mut self,
        ns: &str,
        method: &str,
        call: &'a CallExpression<'a>,
        result_var: Option<String>,
    ) -> Result<Option<Stmt>, TsError> {
        match (ns, method) {
            ("" | "ui", "detailPrint") | ("", "log") => {
                let text = self.require_arg_expr(call, 0, "detailPrint(text)")?;
                Ok(Some(Stmt::DetailPrint { text }))
            }
            ("" | "ui", "messageBox") => {
                let text = self.require_arg_expr(call, 0, "messageBox(text, opts?)")?;
                let (flags, silent_default) = if self.is_static_object_arg(call, 1) {
                    let opts = self.opt_static_object_arg(call, 1)?.unwrap_or_default();
                    self.validate_opt_keys(
                        &opts,
                        &["flags", "silentDefault", "silent_default"],
                        call.span,
                        "messageBox",
                    )?;
                    let f = match opts.get("flags") {
                        None | Some(serde_json::Value::Null) => 0u32,
                        Some(v) => v
                            .as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| {
                                self.err(
                                    call.span,
                                    "`messageBox` option `flags` must be a non-negative 32-bit integer",
                                )
                            })?,
                    };
                    let sd = match opts
                        .get("silentDefault")
                        .or_else(|| opts.get("silent_default"))
                    {
                        None | Some(serde_json::Value::Null) => None,
                        Some(v) => Some(
                            v.as_i64()
                                .and_then(|n| i32::try_from(n).ok())
                                .ok_or_else(|| {
                                    self.err(
                                        call.span,
                                        "`messageBox` option `silentDefault` must be a 32-bit integer",
                                    )
                                })?,
                        ),
                    };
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
                let (id, value) =
                    self.lower_ordered_2(call, 0, 1, "ctx.ui.setControl(id, value)")?;
                Ok(Some(Stmt::UiSetControl { id, value }))
            }
            ("ui", "setNextEnabled") | ("", "setNextEnabled") => {
                let enabled = self.require_arg_expr(call, 0, "ctx.ui.setNextEnabled(enabled)")?;
                Ok(Some(Stmt::UiSetNextEnabled { enabled }))
            }
            ("ui", "setBackEnabled") => {
                let enabled = self.require_arg_expr(call, 0, "ctx.ui.setBackEnabled(enabled)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: UiWizardButtonId::Back.to_u8(),
                    action: UiWizardButtonAction::SetEnabled.to_u8(),
                    value: enabled,
                }))
            }
            ("ui", "setCancelEnabled") => {
                let enabled = self.require_arg_expr(call, 0, "ctx.ui.setCancelEnabled(enabled)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: UiWizardButtonId::Cancel.to_u8(),
                    action: UiWizardButtonAction::SetEnabled.to_u8(),
                    value: enabled,
                }))
            }
            ("ui", "setNextText") => {
                let text = self.require_arg_expr(call, 0, "ctx.ui.setNextText(text)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: UiWizardButtonId::Next.to_u8(),
                    action: UiWizardButtonAction::SetText.to_u8(),
                    value: text,
                }))
            }
            ("ui", "setBackText") => {
                let text = self.require_arg_expr(call, 0, "ctx.ui.setBackText(text)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: UiWizardButtonId::Back.to_u8(),
                    action: UiWizardButtonAction::SetText.to_u8(),
                    value: text,
                }))
            }
            ("ui", "setCancelText") => {
                let text = self.require_arg_expr(call, 0, "ctx.ui.setCancelText(text)")?;
                Ok(Some(Stmt::UiWizardButton {
                    which: UiWizardButtonId::Cancel.to_u8(),
                    action: UiWizardButtonAction::SetText.to_u8(),
                    value: text,
                }))
            }
            ("ui", "setHeader") | ("", "setHeader") => {
                let (title, sub_opt) =
                    self.lower_ordered_req_opt(call, 0, 1, "ctx.ui.setHeader(title, subtitle?)")?;
                let subtitle = sub_opt.unwrap_or_else(|| Expr::str(""));
                Ok(Some(Stmt::UiSetHeader { title, subtitle }))
            }
            ("ui", "setControlEnabled") | ("nsDialogs", "setEnabled") => {
                let (target, en) = self.lower_ordered_2(call, 0, 1, "setEnabled(target, enabled)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetEnabled.to_u8(),
                    args: vec![en],
                    result_var: None,
                }))
            }
            ("ui", "setControlVisible") | ("nsDialogs", "setVisible") => {
                let (target, vis) =
                    self.lower_ordered_2(call, 0, 1, "setVisible(target, visible)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetVisible.to_u8(),
                    args: vec![vis],
                    result_var: None,
                }))
            }
            ("ui", "setControlState") | ("nsDialogs", "setState") => {
                let (target, checked) =
                    self.lower_ordered_2(call, 0, 1, "setState(target, checked)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetState.to_u8(),
                    args: vec![checked],
                    result_var: None,
                }))
            }
            ("ui", "setControlColors") | ("nsDialogs", "setColors") => {
                let (target, fg_opt) =
                    self.lower_ordered_req_opt(call, 0, 1, "setColors(target, fgRgb, bgRgb?)")?;
                let fg = fg_opt.unwrap_or_else(|| Expr::int(-1));
                let bg = match self.opt_static_string_arg(call, 2) {
                    Ok(Some(ref s)) if s.eq_ignore_ascii_case("transparent") => Expr::int(-1),
                    _ => match self.opt_arg_expr_with_prelude(call, 2)? {
                        Some((bg_e, bg_pre)) => {
                            let mut prior = [target, fg];
                            self.snapshot_exprs_for_prelude(&mut prior, bg_pre);
                            let [target2, fg2] = prior;
                            return Ok(Some(Stmt::UiControlState {
                                target: target2,
                                action: UiControlAction::SetColors.to_u8(),
                                args: vec![fg2, bg_e],
                                result_var: None,
                            }));
                        }
                        None => Expr::int(-1),
                    },
                };
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetColors.to_u8(),
                    args: vec![fg, bg],
                    result_var: None,
                }))
            }
            ("ui", "setControlFont") | ("nsDialogs", "setFont") => {
                let [target, face, size_pt, weight] = self.lower_ordered_4_with_defaults(
                    call,
                    0,
                    "setFont(target, face, sizePt, weight?)",
                    [None, None, None, Some(Expr::int(400))],
                )?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetFont.to_u8(),
                    args: vec![face, size_pt, weight],
                    result_var: None,
                }))
            }
            ("ui", "addControlItem") | ("nsDialogs", "addItem") => {
                let (target, text) = self.lower_ordered_2(call, 0, 1, "addItem(target, text)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::AddItem.to_u8(),
                    args: vec![text],
                    result_var: None,
                }))
            }
            ("ui", "setControlImage") | ("nsDialogs", "setImage") => {
                self.check_no_unexpanded_nsis_var_arg(call, 1, "setControlImage")?;
                let (target, src) =
                    self.lower_ordered_2(call, 0, 1, "setImage(target, resourceOrPath)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetImage.to_u8(),
                    args: vec![src],
                    result_var,
                }))
            }
            ("nsDialogs", "setText") => {
                let (target, text) =
                    self.lower_ordered_2(call, 0, 1, "ctx.nsDialogs.setText(hwnd, text)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetText.to_u8(),
                    args: vec![text],
                    result_var: None,
                }))
            }
            ("ui", "setControlBounds") | ("nsDialogs", "setBounds") => {
                let args_vec = self.lower_ordered_slice(
                    call,
                    0,
                    "setBounds(target, x, y, w, h, rawPx?)",
                    &[None, None, None, None, None, Some(Expr::bool(false))],
                )?;
                let mut it = args_vec.into_iter();
                let target = it.next().unwrap();
                let rest: Vec<Expr> = it.collect();
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetBounds.to_u8(),
                    args: rest,
                    result_var: None,
                }))
            }
            ("ui", "setControlPlaceholder") | ("nsDialogs", "setPlaceholder") => {
                let (target, text) =
                    self.lower_ordered_2(call, 0, 1, "setPlaceholder(target, text)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetPlaceholder.to_u8(),
                    args: vec![text],
                    result_var: None,
                }))
            }
            ("ui", "setControlProgress") | ("nsDialogs", "setProgress") => {
                let (target, value, max_opt) =
                    self.lower_ordered_2_opt(call, 0, 1, 2, "setProgress(target, value, max?)")?;
                let mut args = vec![value];
                if let Some(m) = max_opt {
                    args.push(m);
                }
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetProgress.to_u8(),
                    args,
                    result_var: None,
                }))
            }
            ("ui", "setControlMarquee") | ("nsDialogs", "setMarquee") => {
                let (target, on, speed_opt) = self.lower_ordered_2_opt(
                    call,
                    0,
                    1,
                    2,
                    "setMarquee(target, enabled, speedMs?)",
                )?;
                let speed = speed_opt.unwrap_or_else(|| Expr::int(30));
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetMarquee.to_u8(),
                    args: vec![on, speed],
                    result_var: None,
                }))
            }
            ("ui", "setControlTooltip") | ("nsDialogs", "setTooltip") => {
                let (target, text) = self.lower_ordered_2(call, 0, 1, "setTooltip(target, text)")?;
                Ok(Some(Stmt::UiControlState {
                    target,
                    action: UiControlAction::SetTooltip.to_u8(),
                    args: vec![text],
                    result_var: None,
                }))
            }
            ("ui" | "nsDialogs", "sendMessage") => {
                let [target, msg, w_param, l_param] = self.lower_ordered_4_with_defaults(
                    call,
                    0,
                    "sendMessage(target, msg, wParam?, lParam?)",
                    [None, None, Some(Expr::int(0)), Some(Expr::int(0))],
                )?;
                Ok(Some(Stmt::UiSendMessage {
                    target,
                    msg,
                    w_param,
                    l_param,
                    result_var,
                }))
            }
            ("ui", "setTheme") => self.lower_set_theme_stmt(call),
            ("ui", "runBackground") => self.lower_run_background_stmt(call),
            ("ui", "setBrandingText") | ("", "setBrandingText") => {
                let text = self.require_arg_expr(call, 0, "ctx.ui.setBrandingText(text)")?;
                Ok(Some(Stmt::SetBrandingText { text }))
            }
            ("ui", "setWindowTitle") | ("", "setWindowTitle") => {
                let title = self.require_arg_expr(call, 0, "ctx.ui.setWindowTitle(title)")?;
                Ok(Some(Stmt::SetWindowTitle { title }))
            }
            _ => Ok(None),
        }
    }

    /// Lower `ctx.ui.setTheme(...)` safely for inline objects, captured compile-time objects,
    /// runtime Map variables (`const opts = { colorScheme: "dark" }`), AND string schemes
    /// (`"dark"`/`"light"`/`"system"`), without miscompiling object variables as scalars (`SYN-TS-05`).
    fn lower_set_theme_stmt(&mut self, call: &'a CallExpression<'a>) -> Result<Option<Stmt>, TsError> {
        let mut color_scheme = Expr::str("");
        let mut backdrop = Expr::str("");
        let mut corner = Expr::str("");
        let mut accent_color = Expr::int(-2);

        if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression) {
            let inner = unwrap_ts_expr(arg0);
            if let Expression::ObjectExpression(obj) = inner {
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
                            let (v, pre) = self.lower_expr_with_prelude(&p.value)?;
                            let mut prior = [backdrop, corner, accent_color];
                            self.snapshot_exprs_for_prelude(&mut prior, pre);
                            let [bd, cn, ac] = prior;
                            backdrop = bd;
                            corner = cn;
                            accent_color = ac;
                            color_scheme = v;
                        }
                        "backdrop" => {
                            let (v, pre) = self.lower_expr_with_prelude(&p.value)?;
                            let mut prior = [color_scheme, corner, accent_color];
                            self.snapshot_exprs_for_prelude(&mut prior, pre);
                            let [cs, cn, ac] = prior;
                            color_scheme = cs;
                            corner = cn;
                            accent_color = ac;
                            backdrop = v;
                        }
                        "cornerPreference" | "corner_preference" => {
                            let (v, pre) = self.lower_expr_with_prelude(&p.value)?;
                            let mut prior = [color_scheme, backdrop, accent_color];
                            self.snapshot_exprs_for_prelude(&mut prior, pre);
                            let [cs, bd, ac] = prior;
                            color_scheme = cs;
                            backdrop = bd;
                            accent_color = ac;
                            corner = v;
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
                                let (raw_ac, ac_pre) = self.lower_expr_with_prelude(&p.value)?;
                                let mut prior = [color_scheme, backdrop, corner];
                                self.snapshot_exprs_for_prelude(&mut prior, ac_pre);
                                let [cs, bd, cn] = prior;
                                color_scheme = cs;
                                backdrop = bd;
                                corner = cn;

                                let ac_tmp = self.bindings.fresh_tmp();
                                let guard_pre = vec![
                                    Stmt::Let {
                                        name: ac_tmp.clone(),
                                        value: raw_ac,
                                    },
                                    Stmt::If {
                                        cond: Expr::Binary {
                                            op: BinaryOp::Eq,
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
                                self.snapshot_exprs_for_prelude(&mut prior2, guard_pre);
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
            } else if let Some(serde_json::Value::Object(map)) =
                self.resolve_captured_value(inner).cloned()
            {
                self.validate_opt_keys(
                    &map,
                    &[
                        "colorScheme",
                        "color_scheme",
                        "backdrop",
                        "cornerPreference",
                        "corner_preference",
                        "accentColor",
                        "accent_color",
                    ],
                    arg0.span(),
                    "ctx.ui.setTheme",
                )?;
                if let Some(s) = self.opt_str_field(
                    &map,
                    "colorScheme",
                    Some("color_scheme"),
                    arg0.span(),
                    "ctx.ui.setTheme",
                )? {
                    color_scheme = Expr::str(s);
                }
                if let Some(s) =
                    self.opt_str_field(&map, "backdrop", None, arg0.span(), "ctx.ui.setTheme")?
                {
                    backdrop = Expr::str(s);
                }
                if let Some(s) = self.opt_str_field(
                    &map,
                    "cornerPreference",
                    Some("corner_preference"),
                    arg0.span(),
                    "ctx.ui.setTheme",
                )? {
                    corner = Expr::str(s);
                }
                if let Some(v) = map.get("accentColor").or_else(|| map.get("accent_color")) {
                    accent_color = match v {
                        serde_json::Value::Null => Expr::int(-1),
                        serde_json::Value::Number(n) => {
                            let i = n.as_i64().ok_or_else(|| {
                                self.err(arg0.span(), "`accentColor` must be an integer RGB or null")
                            })?;
                            Expr::int(i)
                        }
                        _ => {
                            return Err(self.err(
                                arg0.span(),
                                "`accentColor` must be an integer RGB or null",
                            ));
                        }
                    };
                }
            } else {
                let lowered = self.lower_expr(arg0)?;
                let hint = self.infer_hint(&lowered);
                match hint {
                    ExprKindHint::Str => {
                        color_scheme = lowered;
                    }
                    ExprKindHint::Map => {
                        let map_tmp = self.bindings.fresh_tmp();
                        self.bindings.set_hint(&map_tmp, ExprKindHint::Map);
                        self.prelude.push(Stmt::Let {
                            name: map_tmp.clone(),
                            value: lowered,
                        });
                        color_scheme = self.emit_map_opt_extract(
                            &map_tmp,
                            "colorScheme",
                            "color_scheme",
                            Expr::str(""),
                            ExprKindHint::Str,
                        );
                        backdrop = self.emit_map_opt_extract(
                            &map_tmp,
                            "backdrop",
                            "backdrop",
                            Expr::str(""),
                            ExprKindHint::Str,
                        );
                        corner = self.emit_map_opt_extract(
                            &map_tmp,
                            "cornerPreference",
                            "corner_preference",
                            Expr::str(""),
                            ExprKindHint::Str,
                        );
                        accent_color = self.emit_map_accent_extract(&map_tmp);
                    }
                    ExprKindHint::Unknown => {
                        return Err(self.err(
                            arg0.span(),
                            "ambiguous variable passed to `ctx.ui.setTheme(arg)` — pass an inline options object `{ colorScheme, ... }`, a string color scheme, or annotate the parameter type (`opts: UiThemeUpdateOptions` or `scheme: string`)",
                        ));
                    }
                    _ => {
                        return Err(self.err(
                            arg0.span(),
                            "`ctx.ui.setTheme(...)` expects a color scheme string or `UiThemeUpdateOptions` object",
                        ));
                    }
                }
            }
        }
        Ok(Some(Stmt::UiSetTheme {
            color_scheme,
            backdrop,
            corner,
            accent_color,
        }))
    }

    pub(super) fn emit_map_opt_extract(
        &mut self,
        map_var: &str,
        camel: &str,
        snake: &str,
        default: Expr,
        hint: ExprKindHint,
    ) -> Expr {
        let out_tmp = self.bindings.fresh_tmp();
        self.bindings.set_hint(&out_tmp, hint);
        self.prelude.push(Stmt::Let {
            name: out_tmp.clone(),
            value: default,
        });
        self.prelude.push(Stmt::If {
            cond: Expr::ListOp {
                op: ListOpKind::MapHas,
                args: vec![Expr::var(map_var), Expr::str(camel)],
            },
            then_body: vec![Stmt::Set {
                name: out_tmp.clone(),
                value: Expr::Index {
                    target: Box::new(Expr::var(map_var)),
                    index: Box::new(Expr::str(camel)),
                },
            }],
            else_body: if snake != camel {
                vec![Stmt::If {
                    cond: Expr::ListOp {
                        op: ListOpKind::MapHas,
                        args: vec![Expr::var(map_var), Expr::str(snake)],
                    },
                    then_body: vec![Stmt::Set {
                        name: out_tmp.clone(),
                        value: Expr::Index {
                            target: Box::new(Expr::var(map_var)),
                            index: Box::new(Expr::str(snake)),
                        },
                    }],
                    else_body: Vec::new(),
                }]
            } else {
                Vec::new()
            },
        });
        Expr::var(out_tmp)
    }

    fn emit_map_accent_extract(&mut self, map_var: &str) -> Expr {
        let out_tmp = self.bindings.fresh_tmp();
        self.bindings.set_hint(&out_tmp, ExprKindHint::Int);
        self.prelude.push(Stmt::Let {
            name: out_tmp.clone(),
            value: Expr::int(-2),
        });
        for key in ["accentColor", "accent_color"] {
            let val_tmp = self.bindings.fresh_tmp();
            self.prelude.push(Stmt::If {
                cond: Expr::ListOp {
                    op: ListOpKind::MapHas,
                    args: vec![Expr::var(map_var), Expr::str(key)],
                },
                then_body: vec![
                    Stmt::Let {
                        name: val_tmp.clone(),
                        value: Expr::Index {
                            target: Box::new(Expr::var(map_var)),
                            index: Box::new(Expr::str(key)),
                        },
                    },
                    Stmt::If {
                        cond: Expr::Binary {
                            op: BinaryOp::Eq,
                            lhs: Box::new(Expr::var(val_tmp.clone())),
                            rhs: Box::new(Expr::Null),
                        },
                        then_body: vec![Stmt::Set {
                            name: out_tmp.clone(),
                            value: Expr::int(-1),
                        }],
                        else_body: vec![Stmt::Set {
                            name: out_tmp.clone(),
                            value: Expr::var(val_tmp),
                        }],
                    },
                ],
                else_body: Vec::new(),
            });
        }
        Expr::var(out_tmp)
    }

    fn lower_run_background_stmt(
        &mut self,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Stmt>, TsError> {
        let arg0 = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .ok_or_else(|| {
                self.err(
                    call.span,
                    "ctx.ui.runBackground(taskFn, onDoneFn?) requires taskFn",
                )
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
            Some(e)
                if matches!(
                    unwrap_ts_expr(e),
                    Expression::Identifier(id)
                        if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
                ) =>
            {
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
}
