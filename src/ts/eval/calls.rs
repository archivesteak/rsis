//! Compile-time function dispatch, argument binding, and recursion guards.
//!
//! Because `EvalValue::Array` and `EvalValue::Object` are `Rc<RefCell<...>>`-backed reference
//! values (`ARCH-TS-04`), in-place mutations (`push`, `pop`, `reverse`, `sort`, `Object.assign`,
//! member assignments) naturally propagate through aliases and helper function parameters.

use oxc_ast::ast::{Argument, ArrowFunctionBody, CallExpression, Expression, FormalParameters};
use oxc_span::Span;

use super::builtins::is_static_builtin;
use super::value::js_parse_int;
use super::{
    BuiltinHelper, ClosureFn, ControlFlow, EvalEngine, EvalErr, EvalValue, FnAst, ModuleId, ScopeId,
};
use crate::ts::error::TsError;
use crate::ts::lower::unwrap_ts_expr;

// Unlike loops, recursive helper calls can exhaust the Rust stack before the step budget.
const MAX_HELPER_DEPTH: usize = 32;

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn eval_call_args(
        &mut self,
        mid: ModuleId,
        call: &'a CallExpression<'a>,
        env: ScopeId,
    ) -> Result<Vec<EvalValue<'a>>, EvalErr<'a>> {
        let mut out = Vec::with_capacity(call.arguments.len());
        for arg in &call.arguments {
            match arg {
                Argument::SpreadElement(sp) => match self.eval_expr(mid, &sp.argument, env)? {
                    EvalValue::Array(arr) => {
                        let items = arr.borrow().items.clone();
                        self.check_collection_alloc(
                            mid,
                            sp.span,
                            out.len().saturating_add(items.len()),
                        )?;
                        out.extend(items);
                    }
                    _ => {
                        return Err(TsError::eval(
                            self.span(mid, sp.span),
                            "call argument spread requires an array",
                        )
                        .into());
                    }
                },
                other => {
                    if let Some(e) = other.as_expression() {
                        out.push(self.eval_expr(mid, e, env)?);
                    }
                }
            }
        }
        Ok(out)
    }

    pub(super) fn eval_call_expr(
        &mut self,
        mid: ModuleId,
        call: &'a CallExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let callee = unwrap_ts_expr(&call.callee);

        // Built-in static namespaces (`Object.*`, `Array.*`, `Math.*`, `JSON.*`) and method calls
        if let Expression::StaticMemberExpression(mem) = callee {
            let method = mem.property.name.as_str();
            if let Expression::Identifier(obj_id) = unwrap_ts_expr(&mem.object) {
                let ns = obj_id.name.as_str();
                if self.bindings.get(env, ns).is_none() && is_static_builtin(ns, method) {
                    let args = self.eval_call_args(mid, call, env)?;
                    if let Some(res) =
                        self.eval_static_builtin_call(mid, ns, method, &args, call.span)?
                    {
                        return Ok(res);
                    }
                }
            }

            let receiver = self.eval_expr(mid, &mem.object, env)?;
            if mem.optional && receiver.is_nullish() {
                return Ok(EvalValue::Undefined);
            }
            if receiver.is_nullish() {
                return Err(EvalErr::thrown(
                    self.span(mid, mem.span),
                    EvalValue::String(format!(
                        "TypeError: cannot read property `{method}` of {}",
                        receiver.to_js_string()
                    )),
                ));
            }
            let args = self.eval_call_args(mid, call, env)?;

            // Object method stored as function value
            if let EvalValue::Object(ref obj) = receiver {
                let prop_val = obj.borrow().entries.get(method).cloned();
                if let Some(prop_val) = prop_val {
                    if call.optional && prop_val.is_nullish() {
                        return Ok(EvalValue::Undefined);
                    }
                    return self.invoke_value(mid, prop_val, args, call.span);
                }
                if method == "toString" {
                    return Ok(EvalValue::String("[object Object]".to_string()));
                }
                if call.optional {
                    return Ok(EvalValue::Undefined);
                }
            }

            return self.eval_method_call(mid, receiver, method, args, call.span);
        }

        let callee_val = self.eval_expr(mid, callee, env)?;
        if call.optional && callee_val.is_nullish() {
            return Ok(EvalValue::Undefined);
        }
        let args = self.eval_call_args(mid, call, env)?;
        self.invoke_value(mid, callee_val, args, call.span)
    }

    pub(super) fn invoke_value(
        &mut self,
        call_mid: ModuleId,
        callee: EvalValue<'a>,
        args: Vec<EvalValue<'a>>,
        span: Span,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        match callee {
            EvalValue::Builtin(BuiltinHelper::Identity) => {
                Ok(args.into_iter().next().unwrap_or(EvalValue::Undefined))
            }
            EvalValue::Builtin(BuiltinHelper::StringCtor) => Ok(EvalValue::String(
                args.first()
                    .map(EvalValue::to_js_string)
                    .unwrap_or_default(),
            )),
            EvalValue::Builtin(BuiltinHelper::NumberCtor) => Ok(EvalValue::Number(match args.first() {
                None => 0.0,
                Some(v) => v.to_number().unwrap_or(f64::NAN),
            })),
            EvalValue::Builtin(BuiltinHelper::BooleanCtor) => Ok(EvalValue::Bool(
                args.first().is_some_and(EvalValue::is_truthy),
            )),
            EvalValue::Builtin(BuiltinHelper::ParseInt) => {
                let s = args
                    .first()
                    .map(EvalValue::to_js_string)
                    .unwrap_or_default();
                let radix = args.get(1).and_then(EvalValue::to_number);
                Ok(EvalValue::Number(js_parse_int(&s, radix)))
            }
            EvalValue::Builtin(BuiltinHelper::ErrorCtor) => {
                let msg = args
                    .first()
                    .filter(|v| !matches!(v, EvalValue::Undefined))
                    .map(EvalValue::to_js_string)
                    .unwrap_or_default();
                let mut map = indexmap::IndexMap::new();
                map.insert("name".to_string(), EvalValue::String("Error".to_string()));
                map.insert("message".to_string(), EvalValue::String(msg));
                Ok(EvalValue::object(map))
            }
            EvalValue::Builtin(BuiltinHelper::ConsoleNoop) => Ok(EvalValue::Undefined),
            EvalValue::Function(closure) => {
                if self.call_depth >= MAX_HELPER_DEPTH {
                    return Err(TsError::eval(
                        self.span(call_mid, span),
                        format!("compile-time helper call depth exceeded {MAX_HELPER_DEPTH}"),
                    )
                    .into());
                }
                self.call_depth += 1;
                let result = self.call_closure(&closure, args);
                self.call_depth -= 1;
                result
            }
            other => Err(EvalErr::thrown(
                self.span(call_mid, span),
                EvalValue::String(format!(
                    "TypeError: cannot invoke non-function value of type `{}`",
                    other.type_of()
                )),
            )),
        }
    }

    fn call_closure(
        &mut self,
        closure: &ClosureFn<'a>,
        args: Vec<EvalValue<'a>>,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let fn_env = self.bindings.child(closure.env);
        let mid = closure.module_id;

        match closure.ast {
            FnAst::Function(func) => {
                self.bind_formal_params(mid, &func.params, &args, fn_env)?;
                let body = func.body.as_deref().ok_or_else(|| {
                    TsError::eval(self.span(mid, func.span), "function has no body")
                })?;
                match self.eval_stmt_slice(mid, &body.statements, fn_env)? {
                    ControlFlow::Return(v) => Ok(v),
                    _ => Ok(EvalValue::Undefined),
                }
            }
            FnAst::Arrow(arrow) => {
                self.bind_formal_params(mid, &arrow.params, &args, fn_env)?;
                match &arrow.body {
                    ArrowFunctionBody::FunctionBody(body) => {
                        match self.eval_stmt_slice(mid, &body.statements, fn_env)? {
                            ControlFlow::Return(v) => Ok(v),
                            _ => Ok(EvalValue::Undefined),
                        }
                    }
                    other => {
                        let expr = other.as_expression().ok_or_else(|| {
                            TsError::eval(self.span(mid, arrow.span), "unsupported arrow body")
                        })?;
                        self.eval_expr(mid, expr, fn_env)
                    }
                }
            }
        }
    }

    fn bind_formal_params(
        &mut self,
        mid: ModuleId,
        params: &'a FormalParameters<'a>,
        args: &[EvalValue<'a>],
        env: ScopeId,
    ) -> Result<(), EvalErr<'a>> {
        for (idx, param) in params.items.iter().enumerate() {
            let mut val = args.get(idx).cloned().unwrap_or(EvalValue::Undefined);
            if matches!(val, EvalValue::Undefined) {
                if let Some(ref init) = param.initializer {
                    val = self.eval_expr(mid, init, env)?;
                }
            }
            self.bind_pattern(mid, &param.pattern, val, env)?;
        }
        if let Some(ref rest) = params.rest {
            let tail = if params.items.len() < args.len() {
                args[params.items.len()..].to_vec()
            } else {
                Vec::new()
            };
            self.bind_pattern(mid, &rest.rest.argument, EvalValue::array(tail), env)?;
        }
        Ok(())
    }
}
