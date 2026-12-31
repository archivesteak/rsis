//! Direct2D / DirectWrite / WIC vector canvas (`ctx.ui.canvas.*`) lowering:
//! - Uses Pass 1's `rsis_core::vm::UiCanvasAction` enum (zero raw `u8` magic numbers)
//! - Preserves strict left-to-right prelude snapshotting across ALL arguments (`ARCH-TS-02`)
//! - Supports negative float literals (`-0.5`) and captured float constants (`SYN-TS-04`)
//! - Unpacks inline, captured, AND runtime `CanvasTextOptions` maps cleanly (`SYN-TS-05`)
//! - Supports scoped `ctx.ui.canvas.draw(id, (c) => { c.clear(...); c.flush(); })` sugar (`SYN-TS-05`)

use oxc_ast::ast::{
    Argument, ArrowFunctionBody, BindingPattern, CallExpression, Expression, ObjectPropertyKind,
    Statement, UnaryOperator,
};
use oxc_span::GetSpan;
use rsis_core::vm::UiCanvasAction;

use crate::spec::{Expr, Stmt};
use crate::ts::error::TsError;

use super::super::ast_utils::{is_pure_literal, property_key_static_name, unwrap_ts_expr};
use super::super::bindings::ExprKindHint;
use super::super::FnLowerer;

/// Argument kind spec for prelude-safe ordered canvas argument lowering.
enum CanvasArgSpec {
    ReqInt,
    ReqF32,
    OptF32(Expr),
}

impl<'a, 'c> FnLowerer<'a, 'c> {
    fn lower_num_or_float_expr_with_prelude(
        &mut self,
        expr: &'a Expression<'a>,
    ) -> Result<(Expr, Vec<Stmt>), TsError> {
        let inner = unwrap_ts_expr(expr);
        // Positive fractional float literal (e.g. `0.5`, `1.5`)
        if let Expression::NumericLiteral(n) = inner {
            if n.value.is_finite() && n.value.fract() != 0.0 {
                return Ok((Expr::str(n.value.to_string()), Vec::new()));
            }
        }
        // Negative fractional float literal (e.g. `-0.5`) (`SYN-TS-04`)
        if let Expression::UnaryExpression(un) = inner {
            if un.operator == UnaryOperator::UnaryNegation {
                if let Expression::NumericLiteral(n) = unwrap_ts_expr(&un.argument) {
                    if n.value.is_finite() && n.value.fract() != 0.0 {
                        return Ok((Expr::str((-n.value).to_string()), Vec::new()));
                    }
                }
            }
        }
        // Captured compile-time float constant (e.g. `const ALPHA = 0.5;`) (`SYN-TS-04`)
        if let Some(serde_json::Value::Number(n)) = self.resolve_captured_value(inner) {
            if let Some(f) = n.as_f64() {
                if f.is_finite() && f.fract() != 0.0 {
                    return Ok((Expr::str(f.to_string()), Vec::new()));
                }
            }
        }
        self.lower_expr_with_prelude(expr)
    }

    /// Lower canvas positional arguments starting at `start_idx` strictly left-to-right,
    /// snapshotting `prior` (including `target`!) whenever any subsequent argument has prelude
    /// side effects (`ARCH-TS-02`).
    fn lower_canvas_ordered_args(
        &mut self,
        call: &'a CallExpression<'a>,
        start_idx: usize,
        sig: &str,
        target: Expr,
        specs: &[CanvasArgSpec],
    ) -> Result<(Expr, Vec<Expr>), TsError> {
        let mut all = Vec::with_capacity(1 + specs.len());
        all.push(target);
        for (offset, spec) in specs.iter().enumerate() {
            let idx = start_idx + offset;
            match spec {
                CanvasArgSpec::ReqInt => {
                    let (val, pre) = self.require_arg_expr_with_prelude(call, idx, sig)?;
                    self.snapshot_exprs_for_prelude(&mut all, pre);
                    all.push(val);
                }
                CanvasArgSpec::ReqF32 => {
                    let arg = call.arguments.get(idx).ok_or_else(|| {
                        self.err(call.span, format!("missing argument #{idx} for `{sig}`"))
                    })?;
                    let e = arg
                        .as_expression()
                        .ok_or_else(|| self.err(arg.span(), "spread argument not supported here"))?;
                    let (val, pre) = self.lower_num_or_float_expr_with_prelude(e)?;
                    self.snapshot_exprs_for_prelude(&mut all, pre);
                    all.push(val);
                }
                CanvasArgSpec::OptF32(default) => {
                    if let Some(arg) = call.arguments.get(idx) {
                        let e = arg.as_expression().ok_or_else(|| {
                            self.err(arg.span(), "spread argument not supported here")
                        })?;
                        let is_undef = matches!(
                            unwrap_ts_expr(e),
                            Expression::Identifier(id)
                                if id.name.as_str() == "undefined"
                                    && !self.bindings.is_local_ident(id)
                        );
                        if is_undef {
                            all.push(default.clone());
                        } else {
                            let (val, pre) = self.lower_num_or_float_expr_with_prelude(e)?;
                            self.snapshot_exprs_for_prelude(&mut all, pre);
                            all.push(val);
                        }
                    } else {
                        all.push(default.clone());
                    }
                }
            }
        }
        let target_out = all.remove(0);
        Ok((target_out, all))
    }

    pub(super) fn lower_ui_canvas_call(
        &mut self,
        op_name: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Stmt>, TsError> {
        if op_name == "draw" {
            return self.lower_ui_canvas_draw_scope(call);
        }
        let target = self.require_arg_expr(call, 0, "ctx.ui.canvas.<op>(id, ...)")?;
        self.lower_ui_canvas_op(op_name, target, call, 1)
    }

    fn lower_ui_canvas_op(
        &mut self,
        op_name: &str,
        target: Expr,
        call: &'a CallExpression<'a>,
        arg_offset: usize,
    ) -> Result<Option<Stmt>, TsError> {
        let (action, target, args): (UiCanvasAction, Expr, Vec<Expr>) = match op_name {
            "clear" => {
                let (t, a) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "clear(id, color, alpha?)",
                    target,
                    &[CanvasArgSpec::ReqInt, CanvasArgSpec::OptF32(Expr::int(1))],
                )?;
                (UiCanvasAction::Clear, t, a)
            }
            "fillRect" => {
                let (t, a) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "fillRect(id, x, y, w, h, color, radius?, alpha?)",
                    target,
                    &[
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::OptF32(Expr::int(0)),
                        CanvasArgSpec::OptF32(Expr::int(1)),
                    ],
                )?;
                (UiCanvasAction::FillRect, t, a)
            }
            "strokeRect" => {
                let (t, a) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "strokeRect(id, x, y, w, h, color, strokeWidth?, radius?, alpha?)",
                    target,
                    &[
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::OptF32(Expr::int(1)),
                        CanvasArgSpec::OptF32(Expr::int(0)),
                        CanvasArgSpec::OptF32(Expr::int(1)),
                    ],
                )?;
                (UiCanvasAction::StrokeRect, t, a)
            }
            "fillGradient" => {
                let (t, a) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "fillGradient(id, x, y, w, h, fromColor, toColor, angleDeg?, radius?)",
                    target,
                    &[
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::OptF32(Expr::int(0)),
                        CanvasArgSpec::OptF32(Expr::int(0)),
                    ],
                )?;
                (UiCanvasAction::FillGradient, t, a)
            }
            "fillCircle" => {
                let (t, a) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "fillCircle(id, cx, cy, r, color, alpha?)",
                    target,
                    &[
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::OptF32(Expr::int(1)),
                    ],
                )?;
                (UiCanvasAction::FillCircle, t, a)
            }
            "strokeCircle" => {
                let (t, a) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "strokeCircle(id, cx, cy, r, color, strokeWidth?, alpha?)",
                    target,
                    &[
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::OptF32(Expr::int(1)),
                        CanvasArgSpec::OptF32(Expr::int(1)),
                    ],
                )?;
                (UiCanvasAction::StrokeCircle, t, a)
            }
            "drawLine" => {
                let (t, a) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "drawLine(id, x1, y1, x2, y2, color, strokeWidth?, alpha?)",
                    target,
                    &[
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::OptF32(Expr::int(1)),
                        CanvasArgSpec::OptF32(Expr::int(1)),
                    ],
                )?;
                (UiCanvasAction::DrawLine, t, a)
            }
            "drawText" => {
                let (t, mut base_args) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "drawText(id, text, x, y, w, h, color, opts?)",
                    target,
                    &[
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqInt,
                    ],
                )?;
                let mut font_size = Expr::int(14);
                let mut bold = Expr::bool(false);
                let mut font_name = Expr::str("Segoe UI");
                let mut align = Expr::str("left");
                let opts_idx = arg_offset + 6;

                let mut snap_target = t;
                if let Some(arg_opts) = call.arguments.get(opts_idx).and_then(Argument::as_expression)
                {
                    let inner = unwrap_ts_expr(arg_opts);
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
                                        let (v, pre) =
                                            self.lower_num_or_float_expr_with_prelude(&p.value)?;
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut bold,
                                            &mut font_name,
                                            &mut align,
                                            pre,
                                        );
                                        font_size = v;
                                    }
                                    "bold" => {
                                        let (v, pre) = self.lower_expr_with_prelude(&p.value)?;
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut font_name,
                                            &mut align,
                                            pre,
                                        );
                                        bold = v;
                                    }
                                    "fontName" | "font_name" => {
                                        let (v, pre) = self.lower_expr_with_prelude(&p.value)?;
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut bold,
                                            &mut align,
                                            pre,
                                        );
                                        font_name = v;
                                    }
                                    "align" => {
                                        let (v, pre) = self.lower_expr_with_prelude(&p.value)?;
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut bold,
                                            &mut font_name,
                                            pre,
                                        );
                                        align = v;
                                    }
                                    other => {
                                        return Err(self.err(
                                            p.key.span(),
                                            format!(
                                                "unknown ctx.ui.canvas.drawText option `{other}`"
                                            ),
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
                                    "fontSize",
                                    "font_size",
                                    "bold",
                                    "fontName",
                                    "font_name",
                                    "align",
                                ],
                                arg_opts.span(),
                                "ctx.ui.canvas.drawText",
                            )?;
                            if let Some(v) = map.get("fontSize").or_else(|| map.get("font_size")) {
                                font_size = match v {
                                    serde_json::Value::Number(n) => {
                                        if let Some(i) = n.as_i64() {
                                            Expr::int(i)
                                        } else if let Some(f) = n.as_f64() {
                                            Expr::str(f.to_string())
                                        } else {
                                            return Err(self.err(
                                                arg_opts.span(),
                                                "`fontSize` must be a number",
                                            ));
                                        }
                                    }
                                    _ => {
                                        return Err(self.err(
                                            arg_opts.span(),
                                            "`fontSize` must be a number",
                                        ));
                                    }
                                };
                            }
                            if map.contains_key("bold") {
                                bold = Expr::bool(self.opt_bool_field(
                                    &map,
                                    "bold",
                                    None,
                                    arg_opts.span(),
                                    "ctx.ui.canvas.drawText",
                                )?);
                            }
                            if let Some(s) = self.opt_str_field(
                                &map,
                                "fontName",
                                Some("font_name"),
                                arg_opts.span(),
                                "ctx.ui.canvas.drawText",
                            )? {
                                font_name = Expr::str(s);
                            }
                            if let Some(s) = self.opt_str_field(
                                &map,
                                "align",
                                None,
                                arg_opts.span(),
                                "ctx.ui.canvas.drawText",
                            )? {
                                align = Expr::str(s);
                            }
                        } else {
                            let (val, pre) = self.lower_num_or_float_expr_with_prelude(arg_opts)?;
                            let hint = self.infer_hint(&val);
                            let has_trailing_positional = call.arguments.len() > opts_idx + 1;
                            match hint {
                                ExprKindHint::Map => {
                                    self.snapshot_canvas_draw_text_state(
                                        &mut snap_target,
                                        &mut base_args,
                                        &mut font_size,
                                        &mut bold,
                                        &mut font_name,
                                        pre,
                                    );
                                    let map_tmp = self.bindings.fresh_tmp();
                                    self.bindings.set_hint(&map_tmp, ExprKindHint::Map);
                                    self.prelude.push(Stmt::Let {
                                        name: map_tmp.clone(),
                                        value: val,
                                    });
                                    font_size = self.emit_map_opt_extract(
                                        &map_tmp,
                                        "fontSize",
                                        "font_size",
                                        Expr::int(14),
                                        ExprKindHint::Int,
                                    );
                                    bold = self.emit_map_opt_extract(
                                        &map_tmp,
                                        "bold",
                                        "bold",
                                        Expr::bool(false),
                                        ExprKindHint::Bool,
                                    );
                                    font_name = self.emit_map_opt_extract(
                                        &map_tmp,
                                        "fontName",
                                        "font_name",
                                        Expr::str("Segoe UI"),
                                        ExprKindHint::Str,
                                    );
                                    align = self.emit_map_opt_extract(
                                        &map_tmp,
                                        "align",
                                        "align",
                                        Expr::str("left"),
                                        ExprKindHint::Str,
                                    );
                                }
                                ExprKindHint::Int | ExprKindHint::Str => {
                                    self.snapshot_canvas_draw_text_state(
                                        &mut snap_target,
                                        &mut base_args,
                                        &mut bold,
                                        &mut font_name,
                                        &mut align,
                                        pre,
                                    );
                                    font_size = val;
                                    if let Some((b, b_pre)) =
                                        self.opt_arg_expr_with_prelude(call, opts_idx + 1)?
                                    {
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut font_name,
                                            &mut align,
                                            b_pre,
                                        );
                                        bold = b;
                                    }
                                    if let Some((fnm, fnm_pre)) =
                                        self.opt_arg_expr_with_prelude(call, opts_idx + 2)?
                                    {
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut bold,
                                            &mut align,
                                            fnm_pre,
                                        );
                                        font_name = fnm;
                                    }
                                    if let Some((al, al_pre)) =
                                        self.opt_arg_expr_with_prelude(call, opts_idx + 3)?
                                    {
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut bold,
                                            &mut font_name,
                                            al_pre,
                                        );
                                        align = al;
                                    }
                                }
                                ExprKindHint::Unknown if has_trailing_positional => {
                                    self.snapshot_canvas_draw_text_state(
                                        &mut snap_target,
                                        &mut base_args,
                                        &mut bold,
                                        &mut font_name,
                                        &mut align,
                                        pre,
                                    );
                                    font_size = val;
                                    if let Some((b, b_pre)) =
                                        self.opt_arg_expr_with_prelude(call, opts_idx + 1)?
                                    {
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut font_name,
                                            &mut align,
                                            b_pre,
                                        );
                                        bold = b;
                                    }
                                    if let Some((fnm, fnm_pre)) =
                                        self.opt_arg_expr_with_prelude(call, opts_idx + 2)?
                                    {
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut bold,
                                            &mut align,
                                            fnm_pre,
                                        );
                                        font_name = fnm;
                                    }
                                    if let Some((al, al_pre)) =
                                        self.opt_arg_expr_with_prelude(call, opts_idx + 3)?
                                    {
                                        self.snapshot_canvas_draw_text_state(
                                            &mut snap_target,
                                            &mut base_args,
                                            &mut font_size,
                                            &mut bold,
                                            &mut font_name,
                                            al_pre,
                                        );
                                        align = al;
                                    }
                                }
                                ExprKindHint::Unknown => {
                                    return Err(self.err(
                                        arg_opts.span(),
                                        "ambiguous variable passed as `optionsOrSize` in `ctx.ui.canvas.drawText(...)` — pass an inline `{ fontSize, ... }` object, a numeric font size, or annotate the parameter (`opts: CanvasTextOptions` or `size: number`)",
                                    ));
                                }
                                _ => {
                                    return Err(self.err(
                                        arg_opts.span(),
                                        "`ctx.ui.canvas.drawText` options argument must be a `CanvasTextOptions` object or font size number",
                                    ));
                                }
                            }
                        }
                    }
                }
                base_args.push(font_size);
                base_args.push(bold);
                base_args.push(font_name);
                base_args.push(align);
                (UiCanvasAction::DrawText, snap_target, base_args)
            }
            "drawImage" => {
                self.check_no_unexpanded_nsis_var_arg(call, arg_offset, "ctx.ui.canvas.drawImage")?;
                let (t, a) = self.lower_canvas_ordered_args(
                    call,
                    arg_offset,
                    "drawImage(id, path, x, y, w, h, opacity?)",
                    target,
                    &[
                        CanvasArgSpec::ReqInt,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::ReqF32,
                        CanvasArgSpec::OptF32(Expr::int(1)),
                    ],
                )?;
                (UiCanvasAction::DrawImage, t, a)
            }
            "flush" => (UiCanvasAction::Flush, target, Vec::new()),
            other => {
                return Err(self.err(
                    call.span,
                    format!("unknown ctx.ui.canvas method `{other}`"),
                ));
            }
        };
        Ok(Some(Stmt::UiCanvas {
            target,
            op: action.to_u8(),
            args,
        }))
    }

    fn snapshot_canvas_draw_text_state(
        &mut self,
        target: &mut Expr,
        base_args: &mut [Expr],
        a: &mut Expr,
        b: &mut Expr,
        c: &mut Expr,
        prelude: Vec<Stmt>,
    ) {
        if prelude.is_empty() {
            return;
        }
        let mut all = Vec::with_capacity(base_args.len() + 4);
        all.push(std::mem::replace(target, Expr::Null));
        for item in base_args.iter_mut() {
            all.push(std::mem::replace(item, Expr::Null));
        }
        all.push(std::mem::replace(a, Expr::Null));
        all.push(std::mem::replace(b, Expr::Null));
        all.push(std::mem::replace(c, Expr::Null));
        self.snapshot_exprs_for_prelude(&mut all, prelude);
        let mut it = all.into_iter();
        *target = it.next().unwrap();
        for item in base_args.iter_mut() {
            *item = it.next().unwrap();
        }
        *a = it.next().unwrap();
        *b = it.next().unwrap();
        *c = it.next().unwrap();
    }

    /// Scoped canvas builder sugar: `ctx.ui.canvas.draw("hero", (c) => { c.clear(...); c.flush(); })` (`SYN-TS-05`).
    fn lower_ui_canvas_draw_scope(
        &mut self,
        call: &'a CallExpression<'a>,
    ) -> Result<Option<Stmt>, TsError> {
        let target_raw = self.require_arg_expr(call, 0, "ctx.ui.canvas.draw(id, (c) => { ... })")?;
        let target = if is_pure_literal(&target_raw) || matches!(target_raw, Expr::Var { .. }) {
            target_raw
        } else {
            let tmp = self.bindings.fresh_tmp();
            let hint = self.infer_hint(&target_raw);
            self.bindings.set_hint(&tmp, hint);
            self.prelude.push(Stmt::Let {
                name: tmp.clone(),
                value: target_raw,
            });
            Expr::var(tmp)
        };

        let cb_arg = call
            .arguments
            .get(1)
            .and_then(Argument::as_expression)
            .ok_or_else(|| {
                self.err(
                    call.span,
                    "ctx.ui.canvas.draw(id, (c) => { ... }) requires a drawing callback",
                )
            })?;
        let (param_name, stmts_slice): (&str, &'a [Statement<'a>]) = match unwrap_ts_expr(cb_arg) {
            Expression::ArrowFunctionExpression(arrow) => {
                let p = arrow
                    .params
                    .items
                    .first()
                    .and_then(|item| match &item.pattern {
                        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        self.err(
                            arrow.params.span,
                            "ctx.ui.canvas.draw callback must accept a canvas parameter `(c) => { ... }`",
                        )
                    })?;
                let ArrowFunctionBody::FunctionBody(body) = &arrow.body else {
                    return Err(self.err(
                        arrow.span,
                        "ctx.ui.canvas.draw callback must use a block body `{ ... }`",
                    ));
                };
                (p, body.statements.as_slice())
            }
            Expression::FunctionExpression(func) => {
                let p = func
                    .params
                    .items
                    .first()
                    .and_then(|item| match &item.pattern {
                        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        self.err(
                            func.params.span,
                            "ctx.ui.canvas.draw callback must accept a canvas parameter",
                        )
                    })?;
                let body = func.body.as_deref().ok_or_else(|| {
                    self.err(func.span, "ctx.ui.canvas.draw callback has no body")
                })?;
                (p, body.statements.as_slice())
            }
            other => {
                return Err(self.err(
                    other.span(),
                    "ctx.ui.canvas.draw second argument must be an inline callback `(c) => { ... }`",
                ));
            }
        };

        let mut emitted = Vec::new();
        for stmt in stmts_slice {
            if let Statement::ExpressionStatement(es) = stmt {
                if let Expression::CallExpression(inner_call) = unwrap_ts_expr(&es.expression) {
                    if let Expression::StaticMemberExpression(mem) =
                        unwrap_ts_expr(&inner_call.callee)
                    {
                        if let Expression::Identifier(id) = unwrap_ts_expr(&mem.object) {
                            if id.name.as_str() == param_name {
                                let op_name = mem.property.name.as_str();
                                if let Some(s) =
                                    self.lower_ui_canvas_op(op_name, target.clone(), inner_call, 0)?
                                {
                                    self.take_prelude_into(&mut emitted);
                                    emitted.push(s);
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            self.lower_stmt(stmt, &mut emitted)?;
        }

        if emitted.is_empty() {
            return Ok(Some(Stmt::Expr { expr: Expr::Null }));
        }
        let last = emitted.pop().unwrap();
        self.prelude.extend(emitted);
        Ok(Some(last))
    }
}
