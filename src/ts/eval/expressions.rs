//! Evaluation of declarative expressions, including short-circuit operators, optional chains,
//! recursion depth guards, strict undeclared assignment errors, and JS equality semantics.

use indexmap::IndexMap;
use oxc_ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentOperator, AssignmentTarget,
    BinaryExpression, BinaryOperator, ChainElement, Expression, LogicalExpression, LogicalOperator,
    ObjectExpression, ObjectPropertyKind, PropertyKey, TemplateLiteral, UnaryExpression,
    UnaryOperator, UpdateOperator,
};
use oxc_span::{GetSpan, Span};

use super::value::utf16_char_at;
use super::{ClosureFn, EvalEngine, EvalErr, EvalValue, FnAst, ModuleId, ScopeId, MAX_EXPR_DEPTH};
use crate::ts::error::TsError;
use crate::ts::lower_vm::{
    property_key_static_name, string_lit_text, template_quasi_text, unwrap_ts_expr,
};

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
                Err(TsError::eval(
                    self.span(mid, id.span),
                    format!("undefined identifier `{name}`"),
                )
                .into())
            }
            Expression::ArrayExpression(arr) => {
                let mut out = Vec::with_capacity(arr.elements.len());
                for elem in &arr.elements {
                    match elem {
                        ArrayExpressionElement::SpreadElement(sp) => {
                            let v = self.eval_expr(mid, &sp.argument, env)?;
                            match v {
                                EvalValue::Array(items) => out.extend(items),
                                _ => {
                                    return Err(TsError::eval(
                                        self.span(mid, sp.span),
                                        "array spread requires an array value",
                                    )
                                    .into());
                                }
                            }
                        }
                        ArrayExpressionElement::Elision(_) => out.push(EvalValue::Undefined),
                        other => {
                            if let Some(e) = other.as_expression() {
                                out.push(self.eval_expr(mid, e, env)?);
                            }
                        }
                    }
                }
                Ok(EvalValue::Array(out))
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
            Expression::UpdateExpression(upd) => {
                let name = match &upd.argument {
                    oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                        id.name.as_str().to_string()
                    }
                    _ => {
                        return Err(TsError::eval(
                            self.span(mid, upd.span),
                            "unsupported update expression target",
                        )
                        .into());
                    }
                };
                let existing = self.bindings.get(env, &name).cloned().ok_or_else(|| {
                    TsError::eval(
                        self.span(mid, upd.span),
                        format!("cannot update undeclared identifier `{name}`"),
                    )
                })?;
                let cur = existing.to_number().unwrap_or(f64::NAN);
                let next = match upd.operator {
                    UpdateOperator::Increment => cur + 1.0,
                    UpdateOperator::Decrement => cur - 1.0,
                };
                self.bindings
                    .set_existing(env, &name, EvalValue::Number(next));
                Ok(EvalValue::Number(if upd.prefix { next } else { cur }))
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
                let mut args = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    match arg {
                        oxc_ast::ast::Argument::SpreadElement(sp) => {
                            match self.eval_expr(mid, &sp.argument, env)? {
                                EvalValue::Array(items) => args.extend(items),
                                _ => {
                                    return Err(TsError::eval(
                                        self.span(mid, sp.span),
                                        "call argument spread requires an array",
                                    )
                                    .into());
                                }
                            }
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                args.push(self.eval_expr(mid, e, env)?);
                            }
                        }
                    }
                }
                if let EvalValue::Object(ref map) = obj {
                    if let Some(prop_val) = map.get(method) {
                        if call.optional && prop_val.is_nullish() {
                            return Ok(None);
                        }
                        return Ok(Some(self.invoke_value(
                            mid,
                            prop_val.clone(),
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
                let mut args = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        args.push(self.eval_expr(mid, e, env)?);
                    }
                }
                Ok(Some(self.invoke_value(mid, func_val, args, call.span)?))
            }
            _ => {
                let Some(callee_val) = self.eval_chain_expr(mid, callee, env)? else {
                    return Ok(None);
                };
                if call.optional && callee_val.is_nullish() {
                    return Ok(None);
                }
                let mut args = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        args.push(self.eval_expr(mid, e, env)?);
                    }
                }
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
            out.push_str(&template_quasi_text(quasi));
            if let Some(expr) = tpl.expressions.get(idx) {
                let val = self.eval_expr(mid, expr, env)?;
                out.push_str(&val.to_js_string());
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
        for prop in &obj.properties {
            match prop {
                ObjectPropertyKind::ObjectProperty(p) => {
                    let key = self.eval_property_key(mid, &p.key, env)?;
                    let val = self.eval_expr(mid, &p.value, env)?;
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
                    map.insert(key, val);
                }
                ObjectPropertyKind::SpreadProperty(sp) => {
                    let val = self.eval_expr(mid, &sp.argument, env)?;
                    match val {
                        EvalValue::Object(src) => {
                            for (k, v) in src {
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
        Ok(EvalValue::Object(map))
    }

    fn eval_unary_expr(
        &mut self,
        mid: ModuleId,
        un: &'a UnaryExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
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
                let n = val.to_number().unwrap_or(0.0) as i32;
                Ok(EvalValue::Number((!n) as f64))
            }
            UnaryOperator::Typeof => Ok(EvalValue::String(val.type_of().to_string())),
            UnaryOperator::Void => Ok(EvalValue::Undefined),
            UnaryOperator::Delete => Ok(EvalValue::Bool(true)),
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
                (EvalValue::String(_), _) | (_, EvalValue::String(_)) => Ok(EvalValue::String(
                    format!("{}{}", lhs.to_js_string(), rhs.to_js_string()),
                )),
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
                ((lhs.to_number().unwrap_or(0.0) as i32) & (rhs.to_number().unwrap_or(0.0) as i32))
                    as f64,
            )),
            BinaryOperator::BitwiseOR => Ok(EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as i32) | (rhs.to_number().unwrap_or(0.0) as i32))
                    as f64,
            )),
            BinaryOperator::BitwiseXOR => Ok(EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as i32) ^ (rhs.to_number().unwrap_or(0.0) as i32))
                    as f64,
            )),
            BinaryOperator::ShiftLeft => Ok(EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as i32)
                    << ((rhs.to_number().unwrap_or(0.0) as u32) & 31)) as f64,
            )),
            BinaryOperator::ShiftRight => Ok(EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as i32)
                    >> ((rhs.to_number().unwrap_or(0.0) as u32) & 31)) as f64,
            )),
            BinaryOperator::ShiftRightZeroFill => Ok(EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as u32)
                    >> ((rhs.to_number().unwrap_or(0.0) as u32) & 31)) as f64,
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
                    EvalValue::Object(map) => map.contains_key(&lhs.to_js_string()),
                    EvalValue::Array(arr) => {
                        if let Some(idx) = lhs
                            .to_number()
                            .filter(|n| n.is_finite() && *n >= 0.0 && n.fract() == 0.0)
                        {
                            (idx as usize) < arr.len()
                        } else {
                            let s = lhs.to_js_string();
                            s == "length"
                                || s.parse::<usize>().is_ok_and(|i| i < arr.len())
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

    fn eval_assignment(
        &mut self,
        mid: ModuleId,
        assign: &'a AssignmentExpression<'a>,
        env: ScopeId,
    ) -> Result<EvalValue<'a>, EvalErr<'a>> {
        let name = match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => id.name.as_str(),
            _ => {
                return Err(TsError::eval(
                    self.span(mid, assign.span),
                    "only variable identifier assignments are supported during compile-time evaluation",
                )
                .into());
            }
        };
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
        let rhs = self.eval_expr(mid, &assign.right, env)?;
        let next = match assign.operator {
            AssignmentOperator::Assign
            | AssignmentOperator::LogicalAnd
            | AssignmentOperator::LogicalOr
            | AssignmentOperator::LogicalNullish => rhs,
            AssignmentOperator::Addition => match (&lhs, &rhs) {
                (EvalValue::String(_), _) | (_, EvalValue::String(_)) => EvalValue::String(
                    format!("{}{}", lhs.to_js_string(), rhs.to_js_string()),
                ),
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
                ((lhs.to_number().unwrap_or(0.0) as i32) & (rhs.to_number().unwrap_or(0.0) as i32))
                    as f64,
            ),
            AssignmentOperator::BitwiseOR => EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as i32) | (rhs.to_number().unwrap_or(0.0) as i32))
                    as f64,
            ),
            AssignmentOperator::BitwiseXOR => EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as i32) ^ (rhs.to_number().unwrap_or(0.0) as i32))
                    as f64,
            ),
            AssignmentOperator::ShiftLeft => EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as i32)
                    << ((rhs.to_number().unwrap_or(0.0) as u32) & 31)) as f64,
            ),
            AssignmentOperator::ShiftRight => EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as i32)
                    >> ((rhs.to_number().unwrap_or(0.0) as u32) & 31)) as f64,
            ),
            AssignmentOperator::ShiftRightZeroFill => EvalValue::Number(
                ((lhs.to_number().unwrap_or(0.0) as u32)
                    >> ((rhs.to_number().unwrap_or(0.0) as u32) & 31)) as f64,
            ),
        };
        self.bindings.set_existing(env, name, next.clone());
        Ok(next)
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
            EvalValue::Object(map) => Ok(map.get(prop).cloned().unwrap_or(EvalValue::Undefined)),
            EvalValue::Array(arr) if prop == "length" => Ok(EvalValue::Number(arr.len() as f64)),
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
            EvalValue::Array(arr) => {
                if let Some(n) = key.to_number() {
                    if n >= 0.0 && n.fract() == 0.0 {
                        return Ok(arr
                            .get(n as usize)
                            .cloned()
                            .unwrap_or(EvalValue::Undefined));
                    }
                }
                if key.to_js_string() == "length" {
                    return Ok(EvalValue::Number(arr.len() as f64));
                }
                Ok(EvalValue::Undefined)
            }
            EvalValue::Object(map) => {
                let k = key.to_js_string();
                Ok(map.get(&k).cloned().unwrap_or(EvalValue::Undefined))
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
