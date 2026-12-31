//! Runtime callback and function tables for install and uninstall programs.

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::BindingPattern;
use serde::Deserialize;

use super::super::{ClosureFn, EvalEngine, EvalValue, FnAst};
use super::spanned_de::{SpannedNode, SpannedVal};
use crate::spec::{SpecFunction, Stmt};
use crate::ts::error::{TsError, TsSpan};
use crate::ts::lower::{
    lower_arrow_body_with_synth_ids, lower_function_body_with_synth_ids, LowerContext,
    LoweredBodyWithSynth,
};

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn lower_closure_to_stmts_with_synth(
        &self,
        closure: &ClosureFn<'a>,
        strip_leading_ctx: bool,
        allow_direct_nsdialogs: bool,
        known_vm_functions: &HashMap<String, String>,
        vm_fn_takes_ctx: &HashSet<String>,
    ) -> Result<LoweredBodyWithSynth, TsError> {
        let m = &self.modules[closure.module_id.0];
        let lctx = LowerContext {
            file: &m.file_display,
            source: m.source,
            ctx_param: Some("ctx".to_string()),
            allow_direct_nsdialogs,
            captured_consts: self.bindings.capture_pure_consts(closure.env),
            known_vm_functions: known_vm_functions.clone(),
            vm_fn_takes_ctx: vm_fn_takes_ctx.clone(),
            scoping: Some(&m.scoping),
            declared_globals: self.declared_globals.clone(),
        };
        match closure.ast {
            FnAst::Function(func) => lower_function_body_with_synth_ids(
                func,
                &lctx,
                strip_leading_ctx,
                Some(closure.module_id.0),
                Some(&self.synth_fn_counter),
            ),
            FnAst::Arrow(arrow) => lower_arrow_body_with_synth_ids(
                arrow,
                &lctx,
                strip_leading_ctx,
                Some(closure.module_id.0),
                Some(&self.synth_fn_counter),
            ),
        }
    }

    pub(super) fn lower_functions_field(
        &self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        fallback: &TsSpan,
    ) -> Result<Vec<SpecFunction>, TsError> {
        let mut out = Vec::new();
        match val {
            EvalValue::Undefined | EvalValue::Null => {}
            EvalValue::Object(obj_rc) => {
                let b = obj_rc.borrow();
                let obj_span = self.resolve_opt_span(b.span, fallback);
                for (name, fval) in &b.entries {
                    let vspan = self.resolve_opt_span(b.val_spans.get(name).copied(), &obj_span);
                    match fval {
                        EvalValue::Function(closure) => {
                            let (params, body, nested) = self.lower_closure_to_stmts_with_synth(
                                closure,
                                false,
                                false,
                                known_fns,
                                fn_takes_ctx,
                            )?;
                            out.extend(nested);
                            out.push(SpecFunction {
                                name: name.clone(),
                                params,
                                body,
                            });
                        }
                        _ => {
                            return Err(TsError::eval(
                                vspan,
                                format!("`functions.{name}` must be a function"),
                            ));
                        }
                    }
                }
            }
            EvalValue::Array(arr_rc) => {
                let b = arr_rc.borrow();
                let arr_span = self.resolve_opt_span(b.span, fallback);
                for (idx, item) in b.items.iter().enumerate() {
                    let ispan = self.resolve_opt_span(
                        b.item_spans.get(idx).copied().flatten(),
                        &arr_span,
                    );
                    match item {
                        EvalValue::Function(closure) => {
                            let name = match closure.ast {
                                FnAst::Function(f) => f
                                    .id
                                    .as_ref()
                                    .map(|id| id.name.as_str().to_string())
                                    .ok_or_else(|| {
                                        TsError::eval(
                                            self.span(closure.module_id, closure.span),
                                            "function in `functions` array must be named",
                                        )
                                    })?,
                                FnAst::Arrow(_) => {
                                    return Err(TsError::eval(
                                        self.span(closure.module_id, closure.span),
                                        "use an object map `{ myFn(ctx) {} }` for anonymous/arrow functions",
                                    ));
                                }
                            };
                            let (params, body, nested) = self.lower_closure_to_stmts_with_synth(
                                closure,
                                false,
                                false,
                                known_fns,
                                fn_takes_ctx,
                            )?;
                            out.extend(nested);
                            out.push(SpecFunction { name, params, body });
                        }
                        EvalValue::Object(_) => {
                            let node = self.eval_to_spanned(item, &ispan)?;
                            let sf = SpecFunction::deserialize(&node).map_err(|e| {
                                TsError::eval(ispan, format!("invalid SpecFunction object: {e}"))
                            })?;
                            out.push(sf);
                        }
                        _ => {
                            return Err(TsError::eval(
                                ispan,
                                "entries in `functions` must be functions or SpecFunction objects",
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(TsError::eval(
                    fallback.clone(),
                    "`functions` must be an object map or array",
                ));
            }
        }
        Ok(out)
    }

    pub(super) fn lower_callbacks_field(
        &self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        out_callbacks: &mut Vec<(String, TsSpan, Vec<Stmt>)>,
        fallback: &TsSpan,
    ) -> Result<SpannedNode, TsError> {
        let EvalValue::Object(obj_rc) = val else {
            return self.eval_to_spanned(val, fallback);
        };
        let b = obj_rc.borrow();
        let obj_span = self.resolve_opt_span(b.span, fallback);
        let mut out = Vec::new();
        for (k, v) in &b.entries {
            let kspan = self.resolve_opt_span(b.key_spans.get(k).copied(), &obj_span);
            let vspan = self.resolve_opt_span(b.val_spans.get(k).copied(), &kspan);
            match v {
                EvalValue::Undefined | EvalValue::Null => {}
                EvalValue::Function(closure) => {
                    let (_, stmts, nested) = self.lower_closure_to_stmts_with_synth(
                        closure,
                        true,
                        false,
                        known_fns,
                        fn_takes_ctx,
                    )?;
                    synth_fns.extend(nested);
                    out_callbacks.push((k.clone(), kspan, stmts));
                }
                other => {
                    out.push((k.clone(), kspan, self.eval_to_spanned(other, &vspan)?));
                }
            }
        }
        Ok(SpannedNode::new(SpannedVal::Map(out), obj_span))
    }
}

pub(super) fn collect_function_signatures<'a>(
    val: Option<&EvalValue<'a>>,
    known: &mut HashMap<String, String>,
    takes_ctx: &mut HashSet<String>,
) {
    let Some(val) = val else { return };
    match val {
        EvalValue::Object(obj_rc) => {
            for (name, fval) in &obj_rc.borrow().entries {
                known.insert(name.to_ascii_lowercase(), name.clone());
                if let EvalValue::Function(closure) = fval {
                    if closure_first_param_is_ctx(closure) {
                        takes_ctx.insert(name.to_ascii_lowercase());
                    }
                }
            }
        }
        EvalValue::Array(arr_rc) => {
            for item in &arr_rc.borrow().items {
                match item {
                    EvalValue::Function(closure) => {
                        if let FnAst::Function(f) = closure.ast {
                            if let Some(ref id) = f.id {
                                let name = id.name.as_str().to_string();
                                known.insert(name.to_ascii_lowercase(), name.clone());
                                if closure_first_param_is_ctx(closure) {
                                    takes_ctx.insert(name.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                    EvalValue::Object(map_rc) => {
                        if let Some(EvalValue::String(name)) = map_rc.borrow().entries.get("name") {
                            known.insert(name.to_ascii_lowercase(), name.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn closure_first_param_is_ctx(closure: &ClosureFn<'_>) -> bool {
    let params = match closure.ast {
        FnAst::Function(f) => &f.params,
        FnAst::Arrow(a) => &a.params,
    };
    params.items.first().is_some_and(|p| match &p.pattern {
        BindingPattern::BindingIdentifier(id) => {
            matches!(id.name.as_str(), "ctx" | "context")
        }
        _ => false,
    })
}
