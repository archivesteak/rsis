//! Section trees and native `inlineText` file entries (`SYN-SPEC-04`, `ARCH-TS-01`).

use std::collections::{HashMap, HashSet};

use super::super::{EvalEngine, EvalValue, MAX_JSON_DEPTH};
use super::spanned_de::{SpannedNode, SpannedVal};
use super::LoweredSidecar;
use crate::ts::error::{TsError, TsSpan};

impl<'a> EvalEngine<'a, '_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn lower_sections_field(
        &self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        sidecar: &mut LoweredSidecar,
        is_uninstall: bool,
        section_path: &mut Vec<usize>,
        fallback: &TsSpan,
        depth: usize,
    ) -> Result<SpannedNode, TsError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(TsError::eval(
                fallback.clone(),
                format!("section nesting depth exceeded maximum ({MAX_JSON_DEPTH})"),
            ));
        }
        let EvalValue::Array(arr_rc) = val else {
            return self.eval_to_spanned(val, fallback);
        };
        let (items, item_spans, arr_span) = {
            let b = arr_rc.borrow();
            (
                b.items.clone(),
                b.item_spans.clone(),
                self.resolve_opt_span(b.span, fallback),
            )
        };
        let mut out = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let ispan =
                self.resolve_opt_span(item_spans.get(idx).copied().flatten(), &arr_span);
            section_path.push(idx);
            let res = self.lower_single_section(
                item,
                known_fns,
                fn_takes_ctx,
                sidecar,
                is_uninstall,
                section_path,
                &ispan,
                depth,
            );
            section_path.pop();
            out.push(res?);
        }
        Ok(SpannedNode::new(SpannedVal::Seq(out), arr_span))
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_single_section(
        &self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        sidecar: &mut LoweredSidecar,
        is_uninstall: bool,
        section_path: &mut Vec<usize>,
        fallback: &TsSpan,
        depth: usize,
    ) -> Result<SpannedNode, TsError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(TsError::eval(
                fallback.clone(),
                format!("section nesting depth exceeded maximum ({MAX_JSON_DEPTH})"),
            ));
        }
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
        let mut run_stmts = None;

        for (k, v) in &entries {
            let kspan = self.resolve_opt_span(key_spans.get(k).copied(), &obj_span);
            let vspan = self.resolve_opt_span(val_spans.get(k).copied(), &kspan);
            match k.as_str() {
                "children" => {
                    out.push((
                        "children".to_string(),
                        kspan,
                        self.lower_sections_field(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            sidecar,
                            is_uninstall,
                            section_path,
                            &vspan,
                            depth + 1,
                        )?,
                    ));
                }
                "files" => {
                    out.push((
                        "files".to_string(),
                        kspan,
                        self.convert_files_field(v, &vspan)?,
                    ));
                }
                "run" => {
                    if let EvalValue::Function(closure) = v {
                        let (_, stmts, nested) = self.lower_closure_to_stmts_with_synth(
                            closure,
                            true,
                            false,
                            known_fns,
                            fn_takes_ctx,
                        )?;
                        if is_uninstall {
                            sidecar.synth_uninst_fns.extend(nested);
                        } else {
                            sidecar.synth_inst_fns.extend(nested);
                        }
                        run_stmts = Some(stmts);
                    } else if !matches!(v, EvalValue::Undefined | EvalValue::Null) {
                        return Err(TsError::eval(
                            vspan,
                            "section `run` property must be a function `(ctx) => { ... }`",
                        ));
                    }
                }
                "steps" => {
                    if let EvalValue::Function(closure) = v {
                        let (_, stmts, nested) = self.lower_closure_to_stmts_with_synth(
                            closure,
                            true,
                            false,
                            known_fns,
                            fn_takes_ctx,
                        )?;
                        if is_uninstall {
                            sidecar.synth_uninst_fns.extend(nested);
                        } else {
                            sidecar.synth_inst_fns.extend(nested);
                        }
                        run_stmts = Some(stmts);
                    } else {
                        out.push((
                            "steps".to_string(),
                            kspan,
                            self.eval_to_spanned(v, &vspan)?,
                        ));
                    }
                }
                _ => {
                    if !matches!(v, EvalValue::Undefined) {
                        out.push((k.clone(), kspan, self.eval_to_spanned(v, &vspan)?));
                    }
                }
            }
        }

        if let Some(stmts) = run_stmts {
            sidecar
                .section_steps
                .push((is_uninstall, section_path.clone(), stmts));
        }

        Ok(SpannedNode::new(SpannedVal::Map(out), obj_span))
    }

    pub(super) fn convert_files_field(
        &self,
        val: &EvalValue<'a>,
        fallback: &TsSpan,
    ) -> Result<SpannedNode, TsError> {
        let EvalValue::Array(arr_rc) = val else {
            return self.eval_to_spanned(val, fallback);
        };
        let b = arr_rc.borrow();
        let arr_span = self.resolve_opt_span(b.span, fallback);
        let mut out = Vec::with_capacity(b.items.len());
        for (idx, f) in b.items.iter().enumerate() {
            let fspan =
                self.resolve_opt_span(b.item_spans.get(idx).copied().flatten(), &arr_span);
            let EvalValue::Object(map_rc) = f else {
                out.push(self.eval_to_spanned(f, &fspan)?);
                continue;
            };
            let mb = map_rc.borrow();
            let obj_span = self.resolve_opt_span(mb.span, &fspan);
            let has_inline_text = mb
                .entries
                .get("inlineText")
                .or_else(|| mb.entries.get("inline_text"))
                .is_some_and(|v| !matches!(v, EvalValue::Undefined | EvalValue::Null));
            let has_inline_bytes = mb
                .entries
                .get("inlineBytes")
                .or_else(|| mb.entries.get("inline_bytes"))
                .is_some_and(|v| !matches!(v, EvalValue::Undefined | EvalValue::Null));
            if has_inline_text && has_inline_bytes {
                return Err(TsError::eval(
                    obj_span,
                    "file entry cannot specify both `inlineText` and `inlineBytes`",
                ));
            }
            let mut entries = Vec::with_capacity(mb.entries.len());
            for (k, v) in &mb.entries {
                if matches!(v, EvalValue::Undefined) {
                    continue;
                }
                let kspan = self.resolve_opt_span(mb.key_spans.get(k).copied(), &obj_span);
                let vspan = self.resolve_opt_span(mb.val_spans.get(k).copied(), &kspan);
                if k == "inlineText" || k == "inline_text" {
                    match v {
                        EvalValue::Null => {}
                        EvalValue::String(text) => {
                            entries.push((
                                "inlineText".to_string(),
                                kspan,
                                SpannedNode::str(text.clone(), vspan),
                            ));
                        }
                        other => {
                            return Err(TsError::eval(
                                vspan,
                                format!("file `{k}` must be a string, got `{}`", other.type_of()),
                            ));
                        }
                    }
                } else {
                    entries.push((k.clone(), kspan, self.eval_to_spanned(v, &vspan)?));
                }
            }
            out.push(SpannedNode::new(SpannedVal::Map(entries), obj_span));
        }
        Ok(SpannedNode::new(SpannedVal::Seq(out), arr_span))
    }
}
