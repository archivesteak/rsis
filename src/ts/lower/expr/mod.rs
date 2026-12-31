//! Expression lowering into typed [`crate::spec::Expr`] nodes, decomposed by concern:
//! - `ops`: unary/binary/logical/conditional operators (`===`/`!==` -> `BinaryOp::StrictEq`/`StrictNe`) and type hint inference
//! - `chains`: optional chaining (`?.`, `?.[idx]`, `?.method()`) with branch-local short-circuiting
//! - `calls`: function calls, built-ins, and string/list method lowering

mod calls;
mod chains;
mod ops;

use indexmap::IndexMap;
use oxc_ast::ast::{
    ArrayExpressionElement, ComputedMemberExpression, Expression, ObjectExpression,
    ObjectPropertyKind, StaticMemberExpression, TemplateLiteral, UpdateOperator,
};
use oxc_span::GetSpan;

use crate::spec::{BinaryOp, Expr, ListOpKind, Stmt, StrOpKind};
use crate::ts::error::TsError;

use super::ast_utils::{
    eval_static_int, eval_static_string, f64_to_exact_i64, is_pure_literal, json_to_expr,
    property_key_static_name, string_lit_text, template_quasi_text, unwrap_ts_expr,
};
use super::bindings::{parse_builtin_var_prop, ExprKindHint, ResolvedIdent};
use super::host_api::parse_known_folder;
use super::{FnLowerer, MAX_LOWER_DEPTH};

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_expr(&mut self, expr: &'a Expression<'a>) -> Result<Expr, TsError> {
        if self.depth >= MAX_LOWER_DEPTH {
            return Err(self.err(
                expr.span(),
                format!(
                    "expression nesting depth exceeded maximum ({MAX_LOWER_DEPTH}) during VM lowering"
                ),
            ));
        }
        self.depth += 1;
        let res = self.lower_expr_inner(expr);
        self.depth -= 1;
        res
    }

    fn lower_expr_inner(&mut self, expr: &'a Expression<'a>) -> Result<Expr, TsError> {
        let expr = unwrap_ts_expr(expr);
        match expr {
            Expression::NullLiteral(_) => Ok(Expr::Null),
            Expression::BooleanLiteral(b) => Ok(Expr::bool(b.value)),
            Expression::NumericLiteral(n) => {
                let value = f64_to_exact_i64(n.value).ok_or_else(|| {
                    self.err(
                        n.span,
                        format!(
                            "numeric literal `{}` is not representable as an exact 64-bit integer in VM runtime",
                            n.value
                        ),
                    )
                })?;
                Ok(Expr::int(value))
            }
            Expression::StringLiteral(s) => Ok(Expr::str(string_lit_text(s))),
            Expression::TemplateLiteral(tpl) => self.lower_template_literal(tpl),
            Expression::Identifier(id) => {
                match self.bindings.resolve_ident_read(
                    id,
                    &self.ctx.captured_consts,
                    self.span(id.span),
                )? {
                    ResolvedIdent::Local(vm_name) => Ok(Expr::var(vm_name)),
                    ResolvedIdent::Undefined => Ok(Expr::Null),
                    ResolvedIdent::CapturedConst(lit) => Ok(lit),
                }
            }
            Expression::ArrayExpression(arr) => {
                let mut items = Vec::with_capacity(arr.elements.len());
                for elem in &arr.elements {
                    match elem {
                        ArrayExpressionElement::SpreadElement(sp) => {
                            return Err(self.err(
                                sp.span,
                                "spread syntax in runtime array literals is not supported; use a `for (const x of arr) out.push(x)` loop",
                            ));
                        }
                        ArrayExpressionElement::Elision(_) => items.push(Expr::Null),
                        other => {
                            if let Some(e) = other.as_expression() {
                                let (val, val_prelude) = self.lower_expr_with_prelude(e)?;
                                self.snapshot_exprs_for_prelude(&mut items, val_prelude);
                                items.push(val);
                            }
                        }
                    }
                }
                Ok(Expr::List { items })
            }
            Expression::ObjectExpression(obj) => self.lower_object_expr(obj),
            Expression::UnaryExpression(un) => self.lower_unary_expr(un),
            Expression::BinaryExpression(bin) => self.lower_binary_expr(bin),
            Expression::LogicalExpression(log) => self.lower_logical_expr(log),
            Expression::ConditionalExpression(cond) => self.lower_conditional_expr(cond),
            Expression::SequenceExpression(seq) => {
                if seq.expressions.is_empty() {
                    return Ok(Expr::Null);
                }
                let last_idx = seq.expressions.len() - 1;
                for item in &seq.expressions[..last_idx] {
                    let mut stmts = Vec::new();
                    self.lower_expr_stmt(item, &mut stmts)?;
                    self.prelude.extend(stmts);
                }
                self.lower_expr(&seq.expressions[last_idx])
            }
            Expression::StaticMemberExpression(mem) => self.lower_static_member(mem),
            Expression::ComputedMemberExpression(mem) => self.lower_computed_member(mem, expr),
            Expression::CallExpression(call) => self.lower_call_expr(call),
            Expression::ChainExpression(chain) => self.lower_chain_element(&chain.expression),
            Expression::NewExpression(new_expr) => {
                if let Expression::Identifier(id) = unwrap_ts_expr(&new_expr.callee) {
                    if id.name.as_str() == "Error" && !self.bindings.is_local_ident(id) {
                        if let Some(first) = new_expr.arguments.first() {
                            if let Some(arg) = first.as_expression() {
                                return self.lower_expr(arg);
                            }
                        }
                        return Ok(Expr::str("Error"));
                    }
                }
                Err(self.err(
                    new_expr.span,
                    "`new` expressions are not supported in VM runtime",
                ))
            }
            Expression::UpdateExpression(upd) => {
                let target = self.resolve_simple_assignment_target(&upd.argument, upd.span)?;
                let op = match upd.operator {
                    UpdateOperator::Increment => BinaryOp::Add,
                    UpdateOperator::Decrement => BinaryOp::Sub,
                };
                let target_name = target.vm_name().to_string();
                if target.is_local() {
                    self.bindings.set_hint(&target_name, ExprKindHint::Int);
                }
                if upd.prefix {
                    self.prelude.push(Stmt::Set {
                        name: target_name,
                        value: Expr::Binary {
                            op,
                            lhs: Box::new(target.load_expr()),
                            rhs: Box::new(Expr::int(1)),
                        },
                    });
                    Ok(target.load_expr())
                } else {
                    let prev = self.bindings.fresh_tmp();
                    self.bindings.set_hint(&prev, ExprKindHint::Int);
                    self.prelude.push(Stmt::Let {
                        name: prev.clone(),
                        value: target.load_expr(),
                    });
                    self.prelude.push(Stmt::Set {
                        name: target_name,
                        value: Expr::Binary {
                            op,
                            lhs: Box::new(target.load_expr()),
                            rhs: Box::new(Expr::int(1)),
                        },
                    });
                    Ok(Expr::var(prev))
                }
            }
            other => Err(self.err(
                other.span(),
                "unsupported expression in runtime VM callback/function",
            )),
        }
    }

    fn lower_template_literal(&mut self, tpl: &'a TemplateLiteral<'a>) -> Result<Expr, TsError> {
        let mut parts: Vec<Expr> = Vec::new();
        for (idx, quasi) in tpl.quasis.iter().enumerate() {
            let text = template_quasi_text(quasi);
            if !text.is_empty() {
                parts.push(Expr::str(text));
            }
            if let Some(expr) = tpl.expressions.get(idx) {
                let (val, val_prelude) = self.lower_expr_with_prelude(expr)?;
                if !val_prelude.is_empty() {
                    for prev in &mut parts {
                        if !is_pure_literal(prev) {
                            let snap = self.bindings.fresh_tmp();
                            let prev_expr = std::mem::replace(prev, Expr::var(snap.clone()));
                            let hint = self.infer_hint(&prev_expr);
                            self.bindings.set_hint(&snap, hint);
                            self.prelude.push(Stmt::Let {
                                name: snap,
                                value: prev_expr,
                            });
                        }
                    }
                    self.prelude.extend(val_prelude);
                }
                parts.push(val);
            }
        }
        if parts.is_empty() {
            return Ok(Expr::str(""));
        }
        let mut iter = parts.into_iter();
        let first = iter.next().unwrap();
        let folded = iter.fold(first, |acc, next| Expr::Binary {
            op: BinaryOp::Concat,
            lhs: Box::new(acc),
            rhs: Box::new(next),
        });
        Ok(folded)
    }

    fn lower_object_expr(&mut self, obj: &'a ObjectExpression<'a>) -> Result<Expr, TsError> {
        let mut keys: Vec<String> = Vec::with_capacity(obj.properties.len());
        let mut vals: Vec<Expr> = Vec::with_capacity(obj.properties.len());
        for prop in &obj.properties {
            match prop {
                ObjectPropertyKind::ObjectProperty(p) => {
                    let key = property_key_static_name(&p.key).ok_or_else(|| {
                        self.err(
                            p.key.span(),
                            "computed non-constant keys are not supported in runtime object literals",
                        )
                    })?;
                    let (val, val_prelude) = self.lower_expr_with_prelude(&p.value)?;
                    self.snapshot_exprs_for_prelude(&mut vals, val_prelude);
                    keys.push(key);
                    vals.push(val);
                }
                ObjectPropertyKind::SpreadProperty(sp) => {
                    return Err(self.err(
                        sp.span,
                        "spread properties are not supported in runtime object literals",
                    ));
                }
                ObjectPropertyKind::MethodProperty(m) => {
                    return Err(self.err(
                        m.span,
                        "methods inside runtime object literals are not supported",
                    ));
                }
            }
        }
        let mut entries = IndexMap::with_capacity(keys.len());
        for (k, v) in keys.into_iter().zip(vals.into_iter()) {
            entries.insert(k, v);
        }
        Ok(Expr::Map { entries })
    }

    fn lower_static_member(&mut self, mem: &'a StaticMemberExpression<'a>) -> Result<Expr, TsError> {
        let prop = mem.property.name.as_str();

        // 1. `ctx.<builtin>`
        if self.bindings.is_ctx_ident(&mem.object) {
            if let Some(b) = parse_builtin_var_prop(prop) {
                return Ok(Expr::Builtin { id: b });
            }
            return Err(self.err(mem.span, format!("unknown runtime property `ctx.{prop}`")));
        }

        // 2. `ctx.vars.<name>` and `ctx.folders.<knownFolder>`
        if let Expression::StaticMemberExpression(parent) = unwrap_ts_expr(&mem.object) {
            if self.bindings.is_ctx_ident(&parent.object) {
                match parent.property.name.as_str() {
                    "vars" => {
                        let clean =
                            self.bindings
                                .validate_global_read(prop, false, self.span(mem.span))?;
                        return Ok(Expr::var(clean));
                    }
                    "folders" => {
                        let kf = parse_known_folder(prop).ok_or_else(|| {
                            self.err(mem.span, format!("unknown Windows known folder `{prop}`"))
                        })?;
                        return Ok(Expr::KnownFolder { id: kf });
                    }
                    _ => {}
                }
            }
        }

        // 3. Captured compile-time constant property access (e.g. `pkg.version`, `CFG.appKey`)
        if let Some(lit) = self.try_fold_captured_member_static(&mem.object, prop) {
            return Ok(lit);
        }

        // 4. `.length` on string, list, map, or unknown
        if prop == "length" {
            let target = self.lower_expr(&mem.object)?;
            let hint = self.infer_hint(&target);
            if hint == ExprKindHint::Str {
                return Ok(Expr::StrOp {
                    op: StrOpKind::Len,
                    args: vec![target],
                });
            }
            return Ok(Expr::ListOp {
                op: ListOpKind::Len,
                args: vec![target],
            });
        }

        // 5. Generic map/object property access -> `target["prop"]`
        let target = self.lower_expr(&mem.object)?;
        Ok(Expr::Index {
            target: Box::new(target),
            index: Box::new(Expr::str(prop)),
        })
    }

    fn lower_computed_member(
        &mut self,
        mem: &'a ComputedMemberExpression<'a>,
        outer_expr: &'a Expression<'a>,
    ) -> Result<Expr, TsError> {
        if let Expression::StaticMemberExpression(parent) = unwrap_ts_expr(&mem.object) {
            if self.bindings.is_ctx_ident(&parent.object) && parent.property.name.as_str() == "vars"
            {
                let key = self.eval_compile_time_string(&mem.expression).ok_or_else(|| {
                    self.err(
                        mem.expression.span(),
                        "`ctx.vars[...]` requires a static string variable name",
                    )
                })?;
                let clean = self
                    .bindings
                    .validate_global_read(&key, false, self.span(mem.span))?;
                return Ok(Expr::var(clean));
            }
        }
        if let Some(lit) = self.try_fold_captured_member(outer_expr) {
            return Ok(lit);
        }
        let target = self.lower_expr(&mem.object)?;
        let (index, idx_prelude) = self.lower_expr_with_prelude(&mem.expression)?;
        let mut prior = [target];
        self.snapshot_exprs_for_prelude(&mut prior, idx_prelude);
        let [target] = prior;
        Ok(Expr::Index {
            target: Box::new(target),
            index: Box::new(index),
        })
    }

    pub(super) fn try_fold_captured_member_static(
        &self,
        obj: &'a Expression<'a>,
        prop: &str,
    ) -> Option<Expr> {
        let base = self.resolve_captured_value(obj)?;
        let child = base.get(prop)?;
        json_to_expr(child)
    }

    fn try_fold_captured_member(&self, expr: &'a Expression<'a>) -> Option<Expr> {
        let val = self.resolve_captured_value(expr)?;
        json_to_expr(val)
    }

    pub(super) fn resolve_captured_value<'v>(
        &'v self,
        expr: &'a Expression<'a>,
    ) -> Option<&'v serde_json::Value> {
        match unwrap_ts_expr(expr) {
            Expression::Identifier(id) => {
                if self.bindings.is_local_ident(id) {
                    return None;
                }
                self.ctx.captured_consts.get(id.name.as_str())
            }
            Expression::StaticMemberExpression(mem) => {
                let parent = self.resolve_captured_value(&mem.object)?;
                parent.get(mem.property.name.as_str())
            }
            Expression::ComputedMemberExpression(mem) => {
                let parent = self.resolve_captured_value(&mem.object)?;
                if let Some(k) = eval_static_string(&mem.expression) {
                    parent.get(&k)
                } else if let Some(idx) = eval_static_int(&mem.expression) {
                    if idx >= 0 {
                        parent.get(idx as usize)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}
