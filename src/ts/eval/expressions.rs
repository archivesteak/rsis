//! Evaluation of declarative expressions, including short-circuit operators, optional chains,
//! recursion depth guards, strict undeclared assignment errors, and JS equality semantics.

use std::collections::HashMap;

use indexmap::IndexMap;
use oxc_ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentOperator, AssignmentTarget,
    BinaryExpression, BinaryOperator, ChainElement, Expression, LogicalExpression, LogicalOperator,
    ObjectExpression, ObjectPropertyKind, PropertyKey, SimpleAssignmentTarget, TemplateLiteral,
    UnaryExpression, UnaryOperator, UpdateOperator,
};
use oxc_span::{GetSpan, Span};

use super::bindings::SetBindingResult;
use super::value::utf16_char_at;
use super::{
    BuiltinHelper, ClosureFn, EvalEngine, EvalErr, EvalValue, FnAst, ModuleId, ScopeId,
    MAX_EXPR_DEPTH,
};
use crate::ts::error::TsError;
use crate::ts::lower::{
    property_key_static_name, string_lit_text, template_quasi_text, unwrap_ts_expr,
};

/// ECMA-262 `ToUint32(n)`: wraps finite numbers modulo 2^32 instead of saturating.
#[inline]
fn js_to_uint32(n: f64) -> u32 {
    if !n.is_finite() || n == 0.0 {
        return 0;
    }
    let wrapped = n.trunc().rem_euclid(4_294_967_296.0);
    (wrapped as u64) as u32
}

/// ECMA-262 `ToInt32(n)`: wraps finite numbers modulo 2^32 and reinterprets as signed `i32`.
#[inline]
fn js_to_int32(n: f64) -> i32 {
    js_to_uint32(n) as i32
}

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn eval_property_key(
        &mut self,
        mid: ModuleId,
        key: &'a PropertyKey<'a>,
        env: ScopeId,
    ) -> Result<String, EvalErr<'a>> {
        if let Some(static_name) = property_key_static_name(key) {
            return Ok(static_name);
        }
        if let Some(expr) = key.as_expression() {
            let val = self.eval_expr(mid, expr, env)?;
            return Ok(val.to_js_string());
        }
        Err(TsError::eval(self.span(mid, key.span()), "unsupported property key").into())
    }

    pub(super) fn eval_expr(
        &mut self,
        mid: ModuleId,
        expr: &'a Expression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        if self.expr_depth >= MAX_EXPR_DEPTH {
            return Err(TsError::eval(
                self.span(mid, expr.span()),
                format!("expression nesting depth exceeded maximum ({MAX_EXPR_DEPTH})"),
            )
            .into());
        }
        self.expr_depth += 1;
        let res = self.eval_expr_inner(mid, expr, env);
        self.expr_depth -= 1;
        res
    }

    fn eval_expr_inner(
        &mut self,
        mid: ModuleId,
        expr: &'a Expression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        self.bump_step(mid, expr.span())?;
        let expr = unwrap_ts_expr(expr);
        match expr {
            Expression::NullLiteral(_) => Ok(EvalValue::Null),
            Expression::BooleanLiteral(b) => Ok(EvalValue::Bool(b.value)),
            Expression::NumericLiteral(n) => Ok(EvalValue::Number(n.value)),
            Expression::StringLiteral(s) => Ok(EvalValue::String(string_lit_text(s))),
            Expression::TemplateLiteral(tpl) => self.eval_template_literal(mid, tpl, env),
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                if let Some(val) = self.bindings.get(env, name) {
                    return Ok(val.clone());
                }
                if name == "process" {
                    return Ok(self.build_process_object());
                }
                if name == "RSIS_DEFINES" {
                    return Ok(self.build_defines_object());
                }
                if name == "console" {
                    return Ok(self.build_console_object());
                }
                Err(TsError::eval(
                    self.span(mid, id.span),
                    format!("undefined identifier `{name}`"),
                )
                .into())
            }
            Expression::ArrayExpression(arr) => {
                let mut out = Vec::with_capacity(arr.elements.len());
                let mut spans = Vec::with_capacity(arr.elements.len());
                for elem in &arr.elements {
                    match elem {
                        ArrayExpressionElement::SpreadElement(sp) => {
                            let v = self.eval_expr(mid, &sp.argument, env)?;
                            match v {
                                EvalValue::Array(items_rc) => {
                                    let (items, src_spans) = {
                                        let b = items_rc.borrow();
                                        let mut sp_vec = b.item_spans.clone();
                                        sp_vec.resize(b.items.len(), Some((mid, sp.span)));
                                        (b.items.clone(), sp_vec)
                                    };
                                    self.check_collection_alloc(
                                        mid,
                                        sp.span,
                                        out.len().saturating_add(items.len()),
                                    )?;
                                    out.extend(items);
                                    spans.extend(src_spans);
                                }
                                _ => {
                                    return Err(TsError::eval(
                                        self.span(mid, sp.span),
                                        "array spread requires an array value",
                                    )
                                    .into());
                                }
                            }
                        }
                        ArrayExpressionElement::Elision(el) => {
                            self.check_collection_alloc(mid, arr.span, out.len().saturating_add(1))?;
                            out.push(EvalValue::Undefined);
                            spans.push(Some((mid, el.span)));
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                let v = self.eval_expr(mid, e, env)?;
                                self.check_collection_alloc(
                                    mid,
                                    arr.span,
                                    out.len().saturating_add(1),
                                )?;
                                out.push(v);
                                spans.push(Some((mid, e.span())));
                            }
                        }
                    }
                }
                Ok(EvalValue::array_spanned(out, spans, Some((mid, arr.span))))
            }
            Expression::ObjectExpression(obj) => self.eval_object_expr(mid, obj, env),
            Expression::ArrowFunctionExpression(arrow) => {
                Ok(EvalValue::Function(Box::new(ClosureFn {
                    module_id: mid,
                    ast: FnAst::Arrow(arrow),
                    env,
                    span: arrow.span,
                })))
            }
            Expression::FunctionExpression(func) => Ok(EvalValue::Function(Box::new(ClosureFn {
                module_id: mid,
                ast: FnAst::Function(func),
                env,
                span: func.span,
            }))),
            Expression::UnaryExpression(un) => self.eval_unary_expr(mid, un, env),
            Expression::BinaryExpression(bin) => self.eval_binary_expr(mid, bin, env),
            Expression::LogicalExpression(log) => self.eval_logical_expr(mid, log, env),
            Expression::ConditionalExpression(cond) => {
                let t = self.eval_expr(mid, &cond.test, env)?;
                if t.is_truthy() {
                    self.eval_expr(mid, &cond.consequent, env)
                } else {
                    self.eval_expr(mid, &cond.alternate, env)
                }
            }
            Expression::AssignmentExpression(assign) => self.eval_assignment(mid, assign, env),
            Expression::UpdateExpression(upd) => self.eval_update_expr(mid, upd, env),
            Expression::NewExpression(new_expr) => {
                let callee = self.eval_expr(mid, &new_expr.callee, env)?;
                if matches!(callee, EvalValue::Builtin(BuiltinHelper::ErrorCtor)) {
                    let mut args = Vec::with_capacity(new_expr.arguments.len());
                    for arg in &new_expr.arguments {
                        if let Some(e) = arg.as_expression() {
                            args.push(self.eval_expr(mid, e, env)?);
                        }
                    }
                    return self.invoke_value(mid, callee, args, new_expr.span);
                }
                Err(TsError::eval(
                    self.span(mid, new_expr.span),
                    "`new` expressions are only supported for `Error` during compile-time config evaluation",
                )
                .into())
            }
            Expression::StaticMemberExpression(mem) => {
                let obj = self.eval_expr(mid, &mem.object, env)?;
                if mem.optional && obj.is_nullish() {
                    return Ok(EvalValue::Undefined);
                }
                self.eval_member_get(mid, &obj, mem.property.name.as_str(), mem.span)
            }
            Expression::ComputedMemberExpression(mem) => {
                let obj = self.eval_expr(mid, &mem.object, env)?;
                if mem.optional && obj.is_nullish() {
                    return Ok(EvalValue::Undefined);
                }
                let key = self.eval_expr(mid, &mem.expression, env)?;
                self.eval_computed_get(mid, &obj, &key, mem.span)
            }
            Expression::ChainExpression(chain) => self.eval_chain_element(mid, &chain.expression, env),
            Expression::CallExpression(call) => self.eval_call_expr(mid, call, env),
            Expression::SequenceExpression(seq) => {
                let mut last = EvalValue::Undefined;
                for item in &seq.expressions {
                    last = self.eval_expr(mid, item, env)?;
                }
                Ok(last)
            }
            other => Err(TsError::eval(
                self.span(mid, other.span()),
                "unsupported expression during compile-time config evaluation",
            )
            .into()),
        }
    }

    fn eval_chain_element(
        &mut self,
        mid: ModuleId,
        elem: &'a ChainElement<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        match self.eval_chain_inner(mid, elem, env)? {
            Some(v) => Ok(v),
            None => Ok(EvalValue::Undefined),
        }
    }

    fn eval_chain_expr(
        &mut self,
        mid: ModuleId,
        expr: &'a Expression<'a>,
        env: ScopeId,
    ) -> Result<Option<EvalValue<'a>>, EvalErr<'a>> {
        let inner = unwrap_ts_expr(expr);
        match inner {
            Expression::StaticMemberExpression(mem) => {
                let Some(obj) = self.eval_chain_expr(mid, &mem.object, env)? else {
                    return Ok(None);
                };
                if obj.is_nullish() {
                    if mem.optional {
                        return Ok(None);
                    }
                    return Err(EvalErr::thrown(
                        self.span(mid, mem.span),
                        EvalValue::String(format!(
                            "TypeError: cannot read property `{}` of {}",
                            mem.property.name.as_str(),
                            obj.to_js_string()
                        )),
                    ));
                }
                Ok(Some(self.eval_member_get(
                    mid,
                    &obj,
                    mem.property.name.as_str(),
                    mem.span,
                )?))
            }
            Expression::ComputedMemberExpression(mem) => {
                let Some(obj) = self.eval_chain_expr(mid, &mem.object, env)? else {
                    return Ok(None);
                };
                if obj.is_nullish() {
                    if mem.optional {
                        return Ok(None);
                    }
                    return Err(EvalErr::thrown(
                        self.span(mid, mem.span),
                        EvalValue::String(format!(
                            "TypeError: cannot read computed property of {}",
                            obj.to_js_string()
                        )),
                    ));
                }
                let key = self.eval_expr(mid, &mem.expression, env)?;
                Ok(Some(self.eval_computed_get(mid, &obj, &key, mem.span)?))
            }
            Expression::CallExpression(call) => self.eval_chain_call(mid, call, env),
            _ => self.eval_expr(mid, expr, env).map(Some),
        }
    }

    fn eval_chain_call(
        &mut self,
        mid: ModuleId,
        call: &'a oxc_ast::ast::CallExpression<'a>,
        env: ScopeId,
    ) -> Result<Option<EvalValue<'a>>, EvalErr<'a>> {
        let callee = unwrap_ts_expr(&call.callee);
        match callee {
            Expression::StaticMemberExpression(mem) => {
                let Some(obj) = self.eval_chain_expr(mid, &mem.object, env)? else {
                    return Ok(None);
                };
                if obj.is_nullish() {
                    if mem.optional {
                        return Ok(None);
                    }
                    return Err(EvalErr::thrown(
                        self.span(mid, mem.span),
                        EvalValue::String(format!(
                            "TypeError: cannot read property `{}` of {}",
                            mem.property.name.as_str(),
                            obj.to_js_string()
                        )),
                    ));
                }
                let method = mem.property.name.as_str();
                let args = self.eval_call_args(mid, call, env)?;
                if let EvalValue::Object(ref obj_rc) = obj {
                    let prop_val = obj_rc.borrow().entries.get(method).cloned();
                    if let Some(prop_val) = prop_val {
                        if call.optional && prop_val.is_nullish() {
                            return Ok(None);
                        }
                        return Ok(Some(self.invoke_value(
                            mid,
                            prop_val,
                            args,
                            call.span,
                        )?));
                    }
                    if method == "toString" {
                        return Ok(Some(EvalValue::String("[object Object]".to_string())));
                    }
                    if call.optional {
                        return Ok(None);
                    }
                }
                Ok(Some(self.eval_method_call(mid, obj, method, args, call.span)?))
            }
            Expression::ComputedMemberExpression(mem) => {
                let Some(obj) = self.eval_chain_expr(mid, &mem.object, env)? else {
                    return Ok(None);
                };
                if obj.is_nullish() {
                    if mem.optional {
                        return Ok(None);
                    }
                    return Err(EvalErr::thrown(
                        self.span(mid, mem.span),
                        EvalValue::String(format!(
                            "TypeError: cannot read computed property of {}",
                            obj.to_js_string()
                        )),
                    ));
                }
                let key = self.eval_expr(mid, &mem.expression, env)?;
                let func_val = self.eval_computed_get(mid, &obj, &key, mem.span)?;
                if call.optional && func_val.is_nullish() {
                    return Ok(None);
                }
                let args = self.eval_call_args(mid, call, env)?;
                Ok(Some(self.invoke_value(mid, func_val, args, call.span)?))
            }
            _ => {
                let Some(callee_val) = self.eval_chain_expr(mid, callee, env)? else {
                    return Ok(None);
                };
                if call.optional && callee_val.is_nullish() {
                    return Ok(None);
                }
                let args = self.eval_call_args(mid, call, env)?;
                Ok(Some(self.invoke_value(mid, callee_val, args, call.span)?))
            }
        }
    }

    fn eval_chain_inner(
        &mut self,
        mid: ModuleId,
        elem: &'a ChainElement<'a>,
        env: ScopeId,
    ) -> Result<Option<EvalValue<'a>>, EvalErr<'a>> {
        match elem {
            ChainElement::StaticMemberExpression(mem) => {
                let Some(obj) = self.eval_chain_expr(mid, &mem.object, env)? else {
                    return Ok(None);
                };
                if obj.is_nullish() {
                    if mem.optional {
                        return Ok(None);
                    }
                    return Err(EvalErr::thrown(
                        self.span(mid, mem.span),
                        EvalValue::String(format!(
                            "TypeError: cannot read property `{}` of {}",
                            mem.property.name.as_str(),
                            obj.to_js_string()
                        )),
                    ));
                }
                Ok(Some(self.eval_member_get(
                    mid,
                    &obj,
                    mem.property.name.as_str(),
                    mem.span,
                )?))
            }
            ChainElement::ComputedMemberExpression(mem) => {
                let Some(obj) = self.eval_chain_expr(mid, &mem.object, env)? else {
                    return Ok(None);
                };
                if obj.is_nullish() {
                    if mem.optional {
                        return Ok(None);
                    }
                    return Err(EvalErr::thrown(
                        self.span(mid, mem.span),
                        EvalValue::String(format!(
                            "TypeError: cannot read computed property of {}",
                            obj.to_js_string()
                        )),
                    ));
                }
                let key = self.eval_expr(mid, &mem.expression, env)?;
                Ok(Some(self.eval_computed_get(mid, &obj, &key, mem.span)?))
            }
            ChainElement::CallExpression(call) => self.eval_chain_call(mid, call, env),
            ChainElement::TSNonNullExpression(nn) => self.eval_chain_expr(mid, &nn.expression, env),
            _ => Err(TsError::eval(
                self.span(mid, elem.span()),
                "unsupported optional chain expression",
            )
            .into()),
        }
    }

    fn eval_template_literal(
        &mut self,
        mid: ModuleId,
        tpl: &'a TemplateLiteral<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let mut out = String::new();
        for (idx, quasi) in tpl.quasis.iter().enumerate() {
            let qtext = template_quasi_text(quasi);
            self.check_string_alloc(mid, tpl.span, out.len().saturating_add(qtext.len()))?;
            out.push_str(&qtext);
            if let Some(expr) = tpl.expressions.get(idx) {
                let val = self.eval_expr(mid, expr, env)?;
                let s = val.to_js_string();
                self.check_string_alloc(mid, tpl.span, out.len().saturating_add(s.len()))?;
                out.push_str(&s);
            }
        }
        Ok(EvalValue::String(out))
    }

    fn eval_object_expr(
        &mut self,
        mid: ModuleId,
        obj: &'a ObjectExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let mut map = IndexMap::new();
        let mut key_spans = HashMap::new();
        let mut val_spans = HashMap::new();
        for prop in &obj.properties {
            match prop {
                ObjectPropertyKind::ObjectProperty(p) => {
                    let key = self.eval_property_key(mid, &p.key, env)?;
                    let val = self.eval_expr(mid, &p.value, env)?;
                    self.check_collection_alloc(mid, obj.span, map.len().saturating_add(1))?;
                    key_spans.insert(key.clone(), (mid, p.key.span()));
                    val_spans.insert(key.clone(), (mid, p.value.span()));
                    map.insert(key, val);
                }
                ObjectPropertyKind::MethodProperty(m) => {
                    let key = self.eval_property_key(mid, &m.key, env)?;
                    let val = EvalValue::Function(Box::new(ClosureFn {
                        module_id: mid,
                        ast: FnAst::Function(&m.value),
                        env,
                        span: m.span,
                    }));
                    self.check_collection_alloc(mid, obj.span, map.len().saturating_add(1))?;
                    key_spans.insert(key.clone(), (mid, m.key.span()));
                    val_spans.insert(key.clone(), (mid, m.span));
                    map.insert(key, val);
                }
                ObjectPropertyKind::SpreadProperty(sp) => {
                    let val = self.eval_expr(mid, &sp.argument, env)?;
                    match val {
                        EvalValue::Object(src_rc) => {
                            let (src_entries, src_kspans, src_vspans) = {
                                let sb = src_rc.borrow();
                                (
                                    sb.entries.clone(),
                                    sb.key_spans.clone(),
                                    sb.val_spans.clone(),
                                )
                            };
                            self.check_collection_alloc(
                                mid,
                                sp.span,
                                map.len().saturating_add(src_entries.len()),
                            )?;
                            for (k, v) in src_entries {
                                if let Some(&ks) = src_kspans.get(&k) {
                                    key_spans.insert(k.clone(), ks);
                                } else {
                                    key_spans.insert(k.clone(), (mid, sp.span));
                                }
                                if let Some(&vs) = src_vspans.get(&k) {
                                    val_spans.insert(k.clone(), vs);
                                } else {
                                    val_spans.insert(k.clone(), (mid, sp.span));
                                }
                                map.insert(k, v);
                            }
                        }
                        EvalValue::Null | EvalValue::Undefined => {}
                        _ => {
                            return Err(TsError::eval(
                                self.span(mid, sp.span),
                                "object spread requires an object value",
                            )
                            .into());
                        }
                    }
                }
            }
        }
        Ok(EvalValue::object_spanned(
            map,
            key_spans,
            val_spans,
            Some((mid, obj.span)),
        ))
    }

    fn eval_unary_expr(
        &mut self,
        mid: ModuleId,
        un: &'a UnaryExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        if un.operator == UnaryOperator::Typeof {
            if let Expression::Identifier(id) = unwrap_ts_expr(&un.argument) {
                let name = id.name.as_str();
                if let Some(val) = self.bindings.get(env, name) {
                    return Ok(EvalValue::String(val.type_of().to_string()));
                }
                if matches!(name, "process" | "RSIS_DEFINES" | "console") {
                    return Ok(EvalValue::String("object".to_string()));
                }
                return Ok(EvalValue::String("undefined".to_string()));
            }
            let val = self.eval_expr(mid, &un.argument, env)?;
            return Ok(EvalValue::String(val.type_of().to_string()));
        }
        if un.operator == UnaryOperator::Delete {
            return Err(TsError::eval(
                self.span(mid, un.span),
                "`delete` operator is not supported during compile-time config evaluation",
            )
            .into());
        }
        let val = self.eval_expr(mid, &un.argument, env)?;
        match un.operator {
            UnaryOperator::LogicalNot => Ok(EvalValue::Bool(!val.is_truthy())),
            UnaryOperator::UnaryNegation => {
                let n = val.to_number().ok_or_else(|| {
                    TsError::eval(self.span(mid, un.span), "unary `-` requires a numeric operand")
                })?;
                Ok(EvalValue::Number(-n))
            }
            UnaryOperator::UnaryPlus => {
                let n = val.to_number().ok_or_else(|| {
                    TsError::eval(self.span(mid, un.span), "unary `+` requires a numeric operand")
                })?;
                Ok(EvalValue::Number(n))
            }
            UnaryOperator::BitwiseNot => {
                let n = js_to_int32(val.to_number().unwrap_or(0.0));
                Ok(EvalValue::Number((!n) as f64))
            }
            UnaryOperator::Void => Ok(EvalValue::Undefined),
            UnaryOperator::Typeof | UnaryOperator::Delete => unreachable!(),
        }
    }

    fn eval_binary_expr(
        &mut self,
        mid: ModuleId,
        bin: &'a BinaryExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let lhs = self.eval_expr(mid, &bin.left, env)?;
        let rhs = self.eval_expr(mid, &bin.right, env)?;
        match bin.operator {
            BinaryOperator::Addition => match (&lhs, &rhs) {
                (EvalValue::String(_), _) | (_, EvalValue::String(_)) => {
                    let ls = lhs.to_js_string();
                    let rs = rhs.to_js_string();
                    let total = ls.len().saturating_add(rs.len());
                    self.check_string_alloc(mid, bin.span, total)?;
                    let mut out = String::with_capacity(total);
                    out.push_str(&ls);
                    out.push_str(&rs);
                    Ok(EvalValue::String(out))
                }
                _ => {
                    let a = lhs.to_number().unwrap_or(f64::NAN);
                    let b = rhs.to_number().unwrap_or(f64::NAN);
                    Ok(EvalValue::Number(a + b))
                }
            },
            BinaryOperator::Subtraction => Ok(EvalValue::Number(
                lhs.to_number().unwrap_or(f64::NAN) - rhs.to_number().unwrap_or(f64::NAN),
            )),
            BinaryOperator::Multiplication => Ok(EvalValue::Number(
                lhs.to_number().unwrap_or(f64::NAN) * rhs.to_number().unwrap_or(f64::NAN),
            )),
            BinaryOperator::Division => Ok(EvalValue::Number(
                lhs.to_number().unwrap_or(f64::NAN) / rhs.to_number().unwrap_or(f64::NAN),
            )),
            BinaryOperator::Remainder => Ok(EvalValue::Number(
                lhs.to_number().unwrap_or(f64::NAN) % rhs.to_number().unwrap_or(f64::NAN),
            )),
            BinaryOperator::Exponential => Ok(EvalValue::Number(
                lhs.to_number()
                    .unwrap_or(f64::NAN)
                    .powf(rhs.to_number().unwrap_or(f64::NAN)),
            )),
            BinaryOperator::BitwiseAnd => Ok(EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    & js_to_int32(rhs.to_number().unwrap_or(0.0))) as f64,
            )),
            BinaryOperator::BitwiseOR => Ok(EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    | js_to_int32(rhs.to_number().unwrap_or(0.0))) as f64,
            )),
            BinaryOperator::BitwiseXOR => Ok(EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    ^ js_to_int32(rhs.to_number().unwrap_or(0.0))) as f64,
            )),
            BinaryOperator::ShiftLeft => Ok(EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    << (js_to_uint32(rhs.to_number().unwrap_or(0.0)) & 31)) as f64,
            )),
            BinaryOperator::ShiftRight => Ok(EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    >> (js_to_uint32(rhs.to_number().unwrap_or(0.0)) & 31)) as f64,
            )),
            BinaryOperator::ShiftRightZeroFill => Ok(EvalValue::Number(
                (js_to_uint32(lhs.to_number().unwrap_or(0.0))
                    >> (js_to_uint32(rhs.to_number().unwrap_or(0.0)) & 31)) as f64,
            )),
            BinaryOperator::StrictEquality => Ok(EvalValue::Bool(lhs.strict_eq(&rhs))),
            BinaryOperator::StrictInequality => Ok(EvalValue::Bool(!lhs.strict_eq(&rhs))),
            BinaryOperator::Equality => Ok(EvalValue::Bool(lhs.abstract_eq(&rhs))),
            BinaryOperator::Inequality => Ok(EvalValue::Bool(!lhs.abstract_eq(&rhs))),
            BinaryOperator::LessThan => Ok(EvalValue::Bool(compare_vals(&lhs, &rhs) == Some(-1))),
            BinaryOperator::LessEqualThan => {
                Ok(EvalValue::Bool(matches!(compare_vals(&lhs, &rhs), Some(-1 | 0))))
            }
            BinaryOperator::GreaterThan => Ok(EvalValue::Bool(compare_vals(&lhs, &rhs) == Some(1))),
            BinaryOperator::GreaterEqualThan => {
                Ok(EvalValue::Bool(matches!(compare_vals(&lhs, &rhs), Some(0 | 1))))
            }
            BinaryOperator::In => {
                let found = match rhs {
                    EvalValue::Object(obj) => obj.borrow().entries.contains_key(&lhs.to_js_string()),
                    EvalValue::Array(arr_rc) => {
                        let len = arr_rc.borrow().items.len();
                        if let Some(idx) = lhs
                            .to_number()
                            .filter(|n| n.is_finite() && *n >= 0.0 && n.fract() == 0.0)
                        {
                            (idx as usize) < len
                        } else {
                            let s = lhs.to_js_string();
                            s == "length" || s.parse::<usize>().is_ok_and(|i| i < len)
                        }
                    }
                    _ => false,
                };
                Ok(EvalValue::Bool(found))
            }
            other => Err(TsError::eval(
                self.span(mid, bin.span),
                format!("unsupported binary operator `{}`", other.as_str()),
            )
            .into()),
        }
    }

    fn eval_logical_expr(
        &mut self,
        mid: ModuleId,
        log: &'a LogicalExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let lhs = self.eval_expr(mid, &log.left, env)?;
        match log.operator {
            LogicalOperator::And => {
                if lhs.is_truthy() {
                    self.eval_expr(mid, &log.right, env)
                } else {
                    Ok(lhs)
                }
            }
            LogicalOperator::Or => {
                if lhs.is_truthy() {
                    Ok(lhs)
                } else {
                    self.eval_expr(mid, &log.right, env)
                }
            }
            LogicalOperator::Coalesce => {
                if lhs.is_nullish() {
                    self.eval_expr(mid, &log.right, env)
                } else {
                    Ok(lhs)
                }
            }
        }
    }

    fn eval_update_expr(
        &mut self,
        mid: ModuleId,
        upd: &'a oxc_ast::ast::UpdateExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let delta = match upd.operator {
            UpdateOperator::Increment => 1.0,
            UpdateOperator::Decrement => -1.0,
        };
        match &upd.argument {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str().to_string();
                let existing = self.bindings.get(env, &name).cloned().ok_or_else(|| {
                    TsError::eval(
                        self.span(mid, upd.span),
                        format!("cannot update undeclared identifier `{name}`"),
                    )
                })?;
                let cur = existing.to_number().unwrap_or(f64::NAN);
                let next = cur + delta;
                match self.bindings.set_existing(env, &name, EvalValue::Number(next)) {
                    SetBindingResult::Updated => {}
                    SetBindingResult::IsConst => {
                        return Err(TsError::eval(
                            self.span(mid, upd.span),
                            format!("cannot update `const` variable `{name}`"),
                        )
                        .into());
                    }
                    SetBindingResult::NotFound => {
                        return Err(TsError::eval(
                            self.span(mid, upd.span),
                            format!("cannot update undeclared identifier `{name}`"),
                        )
                        .into());
                    }
                }
                Ok(EvalValue::Number(if upd.prefix { next } else { cur }))
            }
            SimpleAssignmentTarget::StaticMemberExpression(mem) => {
                let obj = self.eval_expr(mid, &mem.object, env)?;
                let prop = mem.property.name.as_str();
                let existing = self.eval_member_get(mid, &obj, prop, mem.span)?;
                let cur = existing.to_number().unwrap_or(f64::NAN);
                let next = cur + delta;
                self.write_member_prop(mid, &obj, prop, EvalValue::Number(next), mem.property.span, upd.span)?;
                Ok(EvalValue::Number(if upd.prefix { next } else { cur }))
            }
            SimpleAssignmentTarget::ComputedMemberExpression(mem) => {
                let obj = self.eval_expr(mid, &mem.object, env)?;
                let key = self.eval_expr(mid, &mem.expression, env)?;
                let existing = self.eval_computed_get(mid, &obj, &key, mem.span)?;
                let cur = existing.to_number().unwrap_or(f64::NAN);
                let next = cur + delta;
                self.write_computed_prop(mid, &obj, &key, EvalValue::Number(next), mem.expression.span(), upd.span)?;
                Ok(EvalValue::Number(if upd.prefix { next } else { cur }))
            }
            _ => Err(TsError::eval(
                self.span(mid, upd.span),
                "unsupported update expression target",
            )
            .into()),
        }
    }

    fn apply_compound_assign(
        &mut self,
        mid: ModuleId,
        op: AssignmentOperator,
        lhs: &EvalValue<'a>,
        rhs: EvalValue<'a>,
        span: Span,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let next = match op {
            AssignmentOperator::Assign
            | AssignmentOperator::LogicalAnd
            | AssignmentOperator::LogicalOr
            | AssignmentOperator::LogicalNullish => rhs,
            AssignmentOperator::Addition => match (lhs, &rhs) {
                (EvalValue::String(_), _) | (_, EvalValue::String(_)) => {
                    let ls = lhs.to_js_string();
                    let rs = rhs.to_js_string();
                    let total = ls.len().saturating_add(rs.len());
                    self.check_string_alloc(mid, span, total)?;
                    let mut out = String::with_capacity(total);
                    out.push_str(&ls);
                    out.push_str(&rs);
                    EvalValue::String(out)
                }
                _ => EvalValue::Number(
                    lhs.to_number().unwrap_or(f64::NAN) + rhs.to_number().unwrap_or(f64::NAN),
                ),
            },
            AssignmentOperator::Subtraction => EvalValue::Number(
                lhs.to_number().unwrap_or(f64::NAN) - rhs.to_number().unwrap_or(f64::NAN),
            ),
            AssignmentOperator::Multiplication => EvalValue::Number(
                lhs.to_number().unwrap_or(f64::NAN) * rhs.to_number().unwrap_or(f64::NAN),
            ),
            AssignmentOperator::Division => EvalValue::Number(
                lhs.to_number().unwrap_or(f64::NAN) / rhs.to_number().unwrap_or(f64::NAN),
            ),
            AssignmentOperator::Remainder => EvalValue::Number(
                lhs.to_number().unwrap_or(f64::NAN) % rhs.to_number().unwrap_or(f64::NAN),
            ),
            AssignmentOperator::Exponential => EvalValue::Number(
                lhs.to_number()
                    .unwrap_or(f64::NAN)
                    .powf(rhs.to_number().unwrap_or(f64::NAN)),
            ),
            AssignmentOperator::BitwiseAnd => EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    & js_to_int32(rhs.to_number().unwrap_or(0.0))) as f64,
            ),
            AssignmentOperator::BitwiseOR => EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    | js_to_int32(rhs.to_number().unwrap_or(0.0))) as f64,
            ),
            AssignmentOperator::BitwiseXOR => EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    ^ js_to_int32(rhs.to_number().unwrap_or(0.0))) as f64,
            ),
            AssignmentOperator::ShiftLeft => EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    << (js_to_uint32(rhs.to_number().unwrap_or(0.0)) & 31)) as f64,
            ),
            AssignmentOperator::ShiftRight => EvalValue::Number(
                (js_to_int32(lhs.to_number().unwrap_or(0.0))
                    >> (js_to_uint32(rhs.to_number().unwrap_or(0.0)) & 31)) as f64,
            ),
            AssignmentOperator::ShiftRightZeroFill => EvalValue::Number(
                (js_to_uint32(lhs.to_number().unwrap_or(0.0))
                    >> (js_to_uint32(rhs.to_number().unwrap_or(0.0)) & 31)) as f64,
            ),
        };
        Ok(next)
    }

    fn write_member_prop(
        &mut self,
        mid: ModuleId,
        obj: &EvalValue<'a>,
        prop: &str,
        val: EvalValue<'a>,
        key_span: Span,
        val_span: Span,
    ) -> Result<(), EvalErr<'a>> {
        match obj {
            EvalValue::Object(obj_rc) => {
                let projected = obj_rc.borrow().entries.len().saturating_add(1);
                self.check_collection_alloc(mid, val_span, projected)?;
                obj_rc.borrow_mut().insert_spanned(
                    prop.to_string(),
                    val,
                    Some((mid, key_span)),
                    Some((mid, val_span)),
                );
                Ok(())
            }
            EvalValue::Array(arr_rc) => {
                if prop == "length" {
                    if let Some(n) = val
                        .to_number()
                        .filter(|n| n.is_finite() && *n >= 0.0 && n.fract() == 0.0)
                    {
                        let new_len = n as usize;
                        self.check_collection_alloc(mid, val_span, new_len)?;
                        let mut arr = arr_rc.borrow_mut();
                        arr.items.resize(new_len, EvalValue::Undefined);
                        arr.item_spans.resize(new_len, None);
                    }
                    return Ok(());
                }
                Err(TsError::eval(
                    self.span(mid, key_span),
                    format!("cannot set non-index property `{prop}` on an array"),
                )
                .into())
            }
            other => Err(EvalErr::thrown(
                self.span(mid, key_span),
                EvalValue::String(format!(
                    "TypeError: cannot set property `{prop}` on value of type `{}`",
                    other.type_of()
                )),
            )),
        }
    }

    fn write_computed_prop(
        &mut self,
        mid: ModuleId,
        obj: &EvalValue<'a>,
        key: &EvalValue<'a>,
        val: EvalValue<'a>,
        key_span: Span,
        val_span: Span,
    ) -> Result<(), EvalErr<'a>> {
        match obj {
            EvalValue::Object(obj_rc) => {
                let k = key.to_js_string();
                let projected = obj_rc.borrow().entries.len().saturating_add(1);
                self.check_collection_alloc(mid, val_span, projected)?;
                obj_rc.borrow_mut().insert_spanned(
                    k,
                    val,
                    Some((mid, key_span)),
                    Some((mid, val_span)),
                );
                Ok(())
            }
            EvalValue::Array(arr_rc) => {
                if let Some(n) = key
                    .to_number()
                    .filter(|n| n.is_finite() && *n >= 0.0 && n.fract() == 0.0)
                {
                    let idx = n as usize;
                    let needed = idx.saturating_add(1);
                    self.check_collection_alloc(mid, val_span, needed)?;
                    let mut arr = arr_rc.borrow_mut();
                    if idx >= arr.items.len() {
                        arr.items.resize(needed, EvalValue::Undefined);
                        arr.item_spans.resize(needed, None);
                    }
                    arr.items[idx] = val;
                    arr.item_spans[idx] = Some((mid, val_span));
                    return Ok(());
                }
                let k = key.to_js_string();
                self.write_member_prop(mid, obj, &k, val, key_span, val_span)
            }
            other => Err(EvalErr::thrown(
                self.span(mid, key_span),
                EvalValue::String(format!(
                    "TypeError: cannot set property `{}` on value of type `{}`",
                    key.to_js_string(),
                    other.type_of()
                )),
            )),
        }
    }

    fn eval_assignment(
        &mut self,
        mid: ModuleId,
        assign: &'a AssignmentExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str();
                if !self.bindings.exists(env, name) {
                    return Err(TsError::eval(
                        self.span(mid, assign.span),
                        format!("cannot assign to undeclared identifier `{name}`"),
                    )
                    .into());
                }
                let lhs = self
                    .bindings
                    .get(env, name)
                    .cloned()
                    .unwrap_or(EvalValue::Undefined);
                match assign.operator {
                    AssignmentOperator::LogicalAnd if !lhs.is_truthy() => return Ok(lhs),
                    AssignmentOperator::LogicalOr if lhs.is_truthy() => return Ok(lhs),
                    AssignmentOperator::LogicalNullish if !lhs.is_nullish() => return Ok(lhs),
                    _ => {}
                }
                if self.bindings.is_const(env, name) {
                    return Err(TsError::eval(
                        self.span(mid, assign.span),
                        format!("cannot reassign `const` variable `{name}`"),
                    )
                    .into());
                }
                let rhs = self.eval_expr(mid, &assign.right, env)?;
                let next =
                    self.apply_compound_assign(mid, assign.operator, &lhs, rhs, assign.span)?;
                let _ = self.bindings.set_existing(env, name, next.clone());
                Ok(next)
            }
            AssignmentTarget::StaticMemberExpression(mem) => {
                let obj = self.eval_expr(mid, &mem.object, env)?;
                let prop = mem.property.name.as_str();
                let lhs = self.eval_member_get(mid, &obj, prop, mem.span)?;
                match assign.operator {
                    AssignmentOperator::LogicalAnd if !lhs.is_truthy() => return Ok(lhs),
                    AssignmentOperator::LogicalOr if lhs.is_truthy() => return Ok(lhs),
                    AssignmentOperator::LogicalNullish if !lhs.is_nullish() => return Ok(lhs),
                    _ => {}
                }
                let rhs = self.eval_expr(mid, &assign.right, env)?;
                let next =
                    self.apply_compound_assign(mid, assign.operator, &lhs, rhs, assign.span)?;
                self.write_member_prop(
                    mid,
                    &obj,
                    prop,
                    next.clone(),
                    mem.property.span,
                    assign.right.span(),
                )?;
                Ok(next)
            }
            AssignmentTarget::ComputedMemberExpression(mem) => {
                let obj = self.eval_expr(mid, &mem.object, env)?;
                let key = self.eval_expr(mid, &mem.expression, env)?;
                let lhs = self.eval_computed_get(mid, &obj, &key, mem.span)?;
                match assign.operator {
                    AssignmentOperator::LogicalAnd if !lhs.is_truthy() => return Ok(lhs),
                    AssignmentOperator::LogicalOr if lhs.is_truthy() => return Ok(lhs),
                    AssignmentOperator::LogicalNullish if !lhs.is_nullish() => return Ok(lhs),
                    _ => {}
                }
                let rhs = self.eval_expr(mid, &assign.right, env)?;
                let next =
                    self.apply_compound_assign(mid, assign.operator, &lhs, rhs, assign.span)?;
                self.write_computed_prop(
                    mid,
                    &obj,
                    &key,
                    next.clone(),
                    mem.expression.span(),
                    assign.right.span(),
                )?;
                Ok(next)
            }
            _ => Err(TsError::eval(
                self.span(mid, assign.span),
                "unsupported assignment target during compile-time evaluation",
            )
            .into()),
        }
    }

    fn eval_member_get(
        &self,
        mid: ModuleId,
        obj: &EvalValue<'a>,
        prop: &str,
        span: Span,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        match obj {
            EvalValue::Null | EvalValue::Undefined => Err(EvalErr::thrown(
                self.span(mid, span),
                EvalValue::String(format!(
                    "TypeError: cannot read property `{prop}` of {}",
                    obj.to_js_string()
                )),
            )),
            EvalValue::Object(obj_rc) => Ok(obj_rc
                .borrow()
                .entries
                .get(prop)
                .cloned()
                .unwrap_or(EvalValue::Undefined)),
            EvalValue::Array(arr_rc) if prop == "length" => {
                Ok(EvalValue::Number(arr_rc.borrow().items.len() as f64))
            }
            EvalValue::String(s) if prop == "length" => {
                Ok(EvalValue::Number(s.encode_utf16().count() as f64))
            }
            _ => Ok(EvalValue::Undefined),
        }
    }

    fn eval_computed_get(
        &self,
        mid: ModuleId,
        obj: &EvalValue<'a>,
        key: &EvalValue<'a>,
        span: Span,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        match obj {
            EvalValue::Null | EvalValue::Undefined => Err(EvalErr::thrown(
                self.span(mid, span),
                EvalValue::String(format!(
                    "TypeError: cannot read property `{}` of {}",
                    key.to_js_string(),
                    obj.to_js_string()
                )),
            )),
            EvalValue::Array(arr_rc) => {
                let b = arr_rc.borrow();
                if let Some(n) = key.to_number() {
                    if n >= 0.0 && n.fract() == 0.0 {
                        return Ok(b
                            .items
                            .get(n as usize)
                            .cloned()
                            .unwrap_or(EvalValue::Undefined));
                    }
                }
                if key.to_js_string() == "length" {
                    return Ok(EvalValue::Number(b.items.len() as f64));
                }
                Ok(EvalValue::Undefined)
            }
            EvalValue::Object(obj_rc) => {
                let k = key.to_js_string();
                Ok(obj_rc
                    .borrow()
                    .entries
                    .get(&k)
                    .cloned()
                    .unwrap_or(EvalValue::Undefined))
            }
            EvalValue::String(s) => {
                if let Some(n) = key.to_number() {
                    if n >= 0.0 && n.fract() == 0.0 {
                        if let Some(ch) = utf16_char_at(s, n as usize) {
                            return Ok(EvalValue::String(ch));
                        }
                    }
                }
                if key.to_js_string() == "length" {
                    return Ok(EvalValue::Number(s.encode_utf16().count() as f64));
                }
                Ok(EvalValue::Undefined)
            }
            _ => Ok(EvalValue::Undefined),
        }
    }
}

fn compare_vals(lhs: &EvalValue<'_>, rhs: &EvalValue<'_>) -> Option<i8> {
    match (lhs, rhs) {
        (EvalValue::String(a), EvalValue::String(b)) => Some(match a.cmp(b) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }),
        _ => {
            let a = lhs.to_number()?;
            let b = rhs.to_number()?;
            if a < b {
                Some(-1)
            } else if a > b {
                Some(1)
            } else if a == b {
                Some(0)
            } else {
                None
            }
        }
    }
}
