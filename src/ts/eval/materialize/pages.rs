//! Page, layout tree, and control callbacks, including native `SpecPage.on_show`,
//! conflicting-alias rejection (`SYN-TS-05`), and synthesized control handlers.

use std::collections::{HashMap, HashSet};

use super::super::{EvalEngine, EvalObjectData, EvalValue, MAX_JSON_DEPTH};
use super::spanned_de::{SpannedNode, SpannedVal};
use super::{LoweredPageHooks, LoweredSidecar};
use crate::spec::SpecFunction;
use crate::ts::error::{TsError, TsSpan};

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn lower_ui_field(
        &mut self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        sidecar: &mut LoweredSidecar,
        fallback: &TsSpan,
    ) -> Result<SpannedNode, TsError> {
        let EvalValue::Object(obj_rc) = val else {
            return self.eval_to_spanned(val, fallback);
        };
        let (entries, key_spans, val_spans, obj_span) = {
            let b = obj_rc.borrow();
            (
                b.entries.clone(),
                b.key_spans.clone(),
                b.val_spans.clone(),
                self.resolve_opt_span(b.span, fallback),
            )
        };
        let mut out = Vec::new();
        for (k, v) in &entries {
            let kspan = self.resolve_opt_span(key_spans.get(k).copied(), &obj_span);
            let vspan = self.resolve_opt_span(val_spans.get(k).copied(), &kspan);
            if k == "pages" {
                out.push((
                    "pages".to_string(),
                    kspan,
                    self.lower_pages_field(v, known_fns, fn_takes_ctx, sidecar, false, &vspan)?,
                ));
            } else if !matches!(v, EvalValue::Undefined) {
                out.push((k.clone(), kspan, self.eval_to_spanned(v, &vspan)?));
            }
        }
        Ok(SpannedNode::new(SpannedVal::Map(out), obj_span))
    }

    pub(super) fn lower_pages_field(
        &mut self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        sidecar: &mut LoweredSidecar,
        is_uninstall: bool,
        fallback: &TsSpan,
    ) -> Result<SpannedNode, TsError> {
        let EvalValue::Array(arr_rc) = val else {
            return self.eval_to_spanned(val, fallback);
        };
        let (pages, item_spans, arr_span) = {
            let b = arr_rc.borrow();
            (
                b.items.clone(),
                b.item_spans.clone(),
                self.resolve_opt_span(b.span, fallback),
            )
        };
        let mut out = Vec::with_capacity(pages.len());
        for (page_idx, page) in pages.iter().enumerate() {
            let pspan = self.resolve_opt_span(item_spans.get(page_idx).copied().flatten(), &arr_span);
            let EvalValue::Object(map_rc) = page else {
                out.push(self.eval_to_spanned(page, &pspan)?);
                continue;
            };
            let (entries, key_spans, val_spans, obj_span) = {
                let b = map_rc.borrow();
                (
                    b.entries.clone(),
                    b.key_spans.clone(),
                    b.val_spans.clone(),
                    self.resolve_opt_span(b.span, &pspan),
                )
            };

            let inferred_kind = if entries.contains_key("kind") {
                None
            } else if entries.contains_key("controls") || entries.contains_key("layout") {
                Some("nativeCustom")
            } else {
                Some("custom")
            };
            let is_custom_nsdialogs = inferred_kind == Some("custom")
                || entries.get("kind").is_some_and(|v| {
                    matches!(v, EvalValue::String(s) if s.eq_ignore_ascii_case("custom"))
                });

            let mut page_entries = Vec::new();
            if let Some(k) = inferred_kind {
                page_entries.push((
                    "kind".to_string(),
                    obj_span.clone(),
                    SpannedNode::str(k, obj_span.clone()),
                ));
            }

            let mut hooks = LoweredPageHooks::default();
            let mut seen_create: Option<String> = None;
            let mut seen_show: Option<String> = None;
            let mut seen_leave: Option<String> = None;

            let synth_fns = if is_uninstall {
                &mut sidecar.synth_uninst_fns
            } else {
                &mut sidecar.synth_inst_fns
            };

            for (k, v) in &entries {
                if matches!(v, EvalValue::Undefined) {
                    continue;
                }
                let kspan = self.resolve_opt_span(key_spans.get(k).copied(), &obj_span);
                let vspan = self.resolve_opt_span(val_spans.get(k).copied(), &kspan);
                match k.as_str() {
                    "onCreate" | "on_create" | "pre" | "preFunc" | "pre_func" => {
                        if !matches!(v, EvalValue::Null) {
                            if let Some(ref prev) = seen_create {
                                return Err(TsError::eval(
                                    kspan,
                                    format!(
                                        "page specifies conflicting create hooks `{prev}` and `{k}`; keep only one"
                                    ),
                                ));
                            }
                            seen_create = Some(k.clone());
                        }
                        if matches!(k.as_str(), "preFunc" | "pre_func") {
                            page_entries.push((
                                "preFunc".to_string(),
                                kspan,
                                self.eval_to_spanned(v, &vspan)?,
                            ));
                        } else {
                            match v {
                                EvalValue::Null => {}
                                EvalValue::Function(closure) => {
                                    let (_, stmts, nested_fns) =
                                        self.lower_closure_to_stmts_with_synth(
                                            closure,
                                            true,
                                            is_custom_nsdialogs,
                                            known_fns,
                                            fn_takes_ctx,
                                        )?;
                                    synth_fns.extend(nested_fns);
                                    hooks.on_create = Some(stmts);
                                }
                                EvalValue::String(fn_name) => {
                                    page_entries.push((
                                        "preFunc".to_string(),
                                        kspan,
                                        SpannedNode::str(fn_name.clone(), vspan),
                                    ));
                                }
                                other => {
                                    page_entries.push((
                                        "onCreate".to_string(),
                                        kspan,
                                        self.eval_to_spanned(other, &vspan)?,
                                    ));
                                }
                            }
                        }
                    }
                    "onLeave" | "on_leave" | "leave" | "leaveFunc" | "leave_func" => {
                        if !matches!(v, EvalValue::Null) {
                            if let Some(ref prev) = seen_leave {
                                return Err(TsError::eval(
                                    kspan,
                                    format!(
                                        "page specifies conflicting leave hooks `{prev}` and `{k}`; keep only one"
                                    ),
                                ));
                            }
                            seen_leave = Some(k.clone());
                        }
                        if matches!(k.as_str(), "leaveFunc" | "leave_func") {
                            page_entries.push((
                                "leaveFunc".to_string(),
                                kspan,
                                self.eval_to_spanned(v, &vspan)?,
                            ));
                        } else {
                            match v {
                                EvalValue::Null => {}
                                EvalValue::Function(closure) => {
                                    let (_, stmts, nested_fns) =
                                        self.lower_closure_to_stmts_with_synth(
                                            closure,
                                            true,
                                            is_custom_nsdialogs,
                                            known_fns,
                                            fn_takes_ctx,
                                        )?;
                                    synth_fns.extend(nested_fns);
                                    hooks.on_leave = Some(stmts);
                                }
                                EvalValue::String(fn_name) => {
                                    page_entries.push((
                                        "leaveFunc".to_string(),
                                        kspan,
                                        SpannedNode::str(fn_name.clone(), vspan),
                                    ));
                                }
                                other => {
                                    page_entries.push((
                                        "onLeave".to_string(),
                                        kspan,
                                        self.eval_to_spanned(other, &vspan)?,
                                    ));
                                }
                            }
                        }
                    }
                    "onShow" | "on_show" | "show" | "showFunc" | "show_func" => {
                        if !matches!(v, EvalValue::Null) {
                            if let Some(ref prev) = seen_show {
                                return Err(TsError::eval(
                                    kspan,
                                    format!(
                                        "page specifies conflicting show hooks `{prev}` and `{k}`; keep only one"
                                    ),
                                ));
                            }
                            seen_show = Some(k.clone());
                        }
                        if matches!(k.as_str(), "showFunc" | "show_func") {
                            page_entries.push((
                                "showFunc".to_string(),
                                kspan,
                                self.eval_to_spanned(v, &vspan)?,
                            ));
                        } else {
                            match v {
                                EvalValue::Null => {}
                                EvalValue::Function(closure) => {
                                    let (_, body, nested_fns) =
                                        self.lower_closure_to_stmts_with_synth(
                                            closure,
                                            true,
                                            is_custom_nsdialogs,
                                            known_fns,
                                            fn_takes_ctx,
                                        )?;
                                    synth_fns.extend(nested_fns);
                                    hooks.on_show = Some(body);
                                }
                                EvalValue::String(fn_name) => {
                                    page_entries.push((
                                        "showFunc".to_string(),
                                        kspan,
                                        SpannedNode::str(fn_name.clone(), vspan),
                                    ));
                                }
                                other => {
                                    return Err(TsError::eval(
                                        vspan,
                                        format!(
                                            "page `{k}` must be a function or function name string, got `{}`",
                                            other.type_of()
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                    "controls" => {
                        let ctrls = self.lower_controls_field(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            synth_fns,
                            &vspan,
                        )?;
                        page_entries.push(("controls".to_string(), kspan, ctrls));
                    }
                    "layout" => {
                        let layout = self.lower_layout_node(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            synth_fns,
                            &vspan,
                            0,
                        )?;
                        page_entries.push(("layout".to_string(), kspan, layout));
                    }
                    _ => {
                        page_entries.push((k.clone(), kspan, self.eval_to_spanned(v, &vspan)?));
                    }
                }
            }

            if hooks.on_create.is_some() || hooks.on_show.is_some() || hooks.on_leave.is_some() {
                sidecar.page_hooks.push((is_uninstall, page_idx, hooks));
            }
            out.push(SpannedNode::new(SpannedVal::Map(page_entries), obj_span));
        }
        Ok(SpannedNode::new(SpannedVal::Seq(out), arr_span))
    }

    fn lower_control_object(
        &self,
        obj: &EvalObjectData<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        fallback: &TsSpan,
        depth: usize,
    ) -> Result<SpannedNode, TsError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(TsError::eval(
                fallback.clone(),
                format!("layout/control nesting depth exceeded maximum ({MAX_JSON_DEPTH})"),
            ));
        }
        let obj_span = self.resolve_opt_span(obj.span, fallback);
        let mut out = Vec::new();
        for (k, v) in &obj.entries {
            let kspan = self.resolve_opt_span(obj.key_spans.get(k).copied(), &obj_span);
            let vspan = self.resolve_opt_span(obj.val_spans.get(k).copied(), &kspan);
            match (k.as_str(), v) {
                ("onChange" | "on_change", EvalValue::Function(closure)) => {
                    let synth_name = format!("__ts_ctrl_change_{}", self.next_synth_id());
                    let (params, body, nested) = self.lower_closure_to_stmts_with_synth(
                        closure,
                        true,
                        false,
                        known_fns,
                        fn_takes_ctx,
                    )?;
                    synth_fns.extend(nested);
                    synth_fns.push(SpecFunction {
                        name: synth_name.clone(),
                        params,
                        body,
                    });
                    out.push((
                        "onChange".to_string(),
                        kspan,
                        SpannedNode::str(synth_name, vspan),
                    ));
                }
                ("onClick" | "on_click", EvalValue::Function(closure)) => {
                    let synth_name = format!("__ts_ctrl_click_{}", self.next_synth_id());
                    let (params, body, nested) = self.lower_closure_to_stmts_with_synth(
                        closure,
                        true,
                        false,
                        known_fns,
                        fn_takes_ctx,
                    )?;
                    synth_fns.extend(nested);
                    synth_fns.push(SpecFunction {
                        name: synth_name.clone(),
                        params,
                        body,
                    });
                    out.push((
                        "onClick".to_string(),
                        kspan,
                        SpannedNode::str(synth_name, vspan),
                    ));
                }
                ("children", EvalValue::Array(children_rc)) => {
                    let cb = children_rc.borrow();
                    let arr_span = self.resolve_opt_span(cb.span, &vspan);
                    let mut out_children = Vec::with_capacity(cb.items.len());
                    for (idx, ch) in cb.items.iter().enumerate() {
                        let cspan = self.resolve_opt_span(
                            cb.item_spans.get(idx).copied().flatten(),
                            &arr_span,
                        );
                        out_children.push(self.lower_layout_node(
                            ch,
                            known_fns,
                            fn_takes_ctx,
                            synth_fns,
                            &cspan,
                            depth + 1,
                        )?);
                    }
                    out.push((
                        "children".to_string(),
                        kspan,
                        SpannedNode::new(SpannedVal::Seq(out_children), arr_span),
                    ));
                }
                (_, EvalValue::Undefined) => {}
                (_, other) => {
                    out.push((k.clone(), kspan, self.eval_to_spanned(other, &vspan)?));
                }
            }
        }
        Ok(SpannedNode::new(SpannedVal::Map(out), obj_span))
    }

    fn lower_layout_node(
        &self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        fallback: &TsSpan,
        depth: usize,
    ) -> Result<SpannedNode, TsError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(TsError::eval(
                fallback.clone(),
                format!("layout/control nesting depth exceeded maximum ({MAX_JSON_DEPTH})"),
            ));
        }
        let EvalValue::Object(map_rc) = val else {
            return self.eval_to_spanned(val, fallback);
        };
        self.lower_control_object(
            &map_rc.borrow(),
            known_fns,
            fn_takes_ctx,
            synth_fns,
            fallback,
            depth,
        )
    }

    fn lower_controls_field(
        &self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        fallback: &TsSpan,
    ) -> Result<SpannedNode, TsError> {
        let EvalValue::Array(ctrls_rc) = val else {
            return self.eval_to_spanned(val, fallback);
        };
        let b = ctrls_rc.borrow();
        let arr_span = self.resolve_opt_span(b.span, fallback);
        let mut out = Vec::with_capacity(b.items.len());
        for (idx, ctrl) in b.items.iter().enumerate() {
            let cspan =
                self.resolve_opt_span(b.item_spans.get(idx).copied().flatten(), &arr_span);
            let EvalValue::Object(map_rc) = ctrl else {
                out.push(self.eval_to_spanned(ctrl, &cspan)?);
                continue;
            };
            out.push(self.lower_control_object(
                &map_rc.borrow(),
                known_fns,
                fn_takes_ctx,
                synth_fns,
                &cspan,
                0,
            )?);
        }
        Ok(SpannedNode::new(SpannedVal::Seq(out), arr_span))
    }
}
