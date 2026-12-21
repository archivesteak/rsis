//! Runtime callback and function tables for install and uninstall programs.

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::BindingPattern;

use super::super::{ClosureFn, EvalEngine, EvalValue, FnAst};
use crate::spec::{CallbackAction, SpecFunction};
use crate::ts::error::{TsError, TsSpan};
use crate::ts::lower_vm::{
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
        entry_file: &str,
    ) -> Result<Vec<SpecFunction>, TsError> {
        let mut out = Vec::new();
        match val {
            EvalValue::Undefined | EvalValue::Null => {}
            EvalValue::Object(map) => {
                for (name, fval) in map {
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
                                TsSpan::file_start(entry_file),
                                format!("`functions.{name}` must be a function"),
                            ));
                        }
                    }
                }
            }
            EvalValue::Array(items) => {
                for item in items {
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
                            let jv = self.eval_to_json(item, entry_file)?;
                            let sf: SpecFunction = serde_json::from_value(jv).map_err(|e| {
                                TsError::eval(
                                    TsSpan::file_start(entry_file),
                                    format!("invalid SpecFunction object: {e}"),
                                )
                            })?;
                            out.push(sf);
                        }
                        _ => {
                            return Err(TsError::eval(
                                TsSpan::file_start(entry_file),
                                "entries in `functions` must be functions or SpecFunction objects",
                            ));
                        }
                    }
                }
            }
            _ => {
                return Err(TsError::eval(
                    TsSpan::file_start(entry_file),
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
        entry_file: &str,
    ) -> Result<serde_json::Value, TsError> {
        let EvalValue::Object(map) = val else {
            return self.eval_to_json(val, entry_file);
        };
        let mut out = serde_json::Map::new();
        for (k, v) in map {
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
                    let action = CallbackAction::Statements(stmts);
                    out.insert(
                        k.clone(),
                        serde_json::to_value(action).map_err(|e| {
                            TsError::eval(TsSpan::file_start(entry_file), e.to_string())
                        })?,
                    );
                }
                other => {
                    out.insert(k.clone(), self.eval_to_json(other, entry_file)?);
                }
            }
        }
        Ok(serde_json::Value::Object(out))
    }
}

pub(super) fn collect_function_signatures<'a>(
    val: Option<&EvalValue<'a>>,
    known: &mut HashMap<String, String>,
    takes_ctx: &mut HashSet<String>,
) {
    let Some(val) = val else { return };
    match val {
        EvalValue::Object(map) => {
            for (name, fval) in map {
                known.insert(name.to_ascii_lowercase(), name.clone());
                if let EvalValue::Function(closure) = fval {
                    if closure_first_param_is_ctx(closure) {
                        takes_ctx.insert(name.to_ascii_lowercase());
                    }
                }
            }
        }
        EvalValue::Array(items) => {
            for item in items {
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
                    EvalValue::Object(map) => {
                        if let Some(EvalValue::String(name)) = map.get("name") {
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
