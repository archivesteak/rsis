//! Expression lowering into typed [`crate::spec::Expr`] nodes with branch-local short-circuit
//! preludes (`&&`, `||`, `??`, `?:`), null-safe equality, captured constant folding, and method calls.

use indexmap::IndexMap;
use oxc_ast::ast::{
    ArrayExpressionElement, BinaryExpression, BinaryOperator, CallExpression, ChainElement,
    ComputedMemberExpression, ConditionalExpression, Expression, LogicalExpression,
    LogicalOperator, ObjectExpression, ObjectPropertyKind, StaticMemberExpression, TemplateLiteral,
    UnaryExpression, UnaryOperator, UpdateOperator,
};
use oxc_span::GetSpan;

use crate::spec::{
    BinaryOp, BuiltinVarSpec, Expr, ListOpKind, Stmt, StrOpKind, UnaryOp,
};
use crate::ts::error::TsError;

use super::ast_utils::{
    eval_static_int, eval_static_string, f64_to_exact_i64, is_pure_literal, join_exprs_with_space,
    json_to_expr, property_key_static_name, string_lit_text, template_quasi_text, unwrap_ts_expr,
};
use super::bindings::{parse_builtin_var_prop, ExprKindHint, ResolvedIdent};
use super::host_api::{host_stmt_return_hint, parse_known_folder};
use super::FnLowerer;

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_expr(&mut self, expr: &'a Expression<'a>) -> Result<Expr, TsError> {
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
                                "spread syntax in runtime array literals is not supported",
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
                    // Snapshot earlier non-literal parts so later side effects preserve left-to-right order.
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

    fn lower_chain_element(&mut self, elem: &'a ChainElement<'a>) -> Result<Expr, TsError> {
        let out_tmp = self.bindings.fresh_tmp();
        self.prelude.push(Stmt::Let {
            name: out_tmp.clone(),
            value: Expr::Null,
        });
        let (val, body) = self.lower_chain_inner_to_tmp(elem, &out_tmp)?;
        if body.is_empty() {
            return Ok(val);
        }
        self.prelude.extend(body);
        Ok(Expr::var(out_tmp))
    }

    fn lower_chain_inner_to_tmp(
        &mut self,
        elem: &'a ChainElement<'a>,
        out_tmp: &str,
    ) -> Result<(Expr, Vec<Stmt>), TsError> {
        let saved = std::mem::take(&mut self.prelude);
        let res = match elem {
            ChainElement::StaticMemberExpression(mem) => {
                self.lower_chain_static_member(mem, out_tmp)
            }
            ChainElement::ComputedMemberExpression(mem) => {
                self.lower_chain_computed_member(mem, out_tmp)
            }
            ChainElement::CallExpression(call) => self.lower_chain_call(call, out_tmp),
            ChainElement::TSNonNullExpression(nn) => {
                self.lower_chain_subexpr(&nn.expression, out_tmp)
            }
            _ => Err(self.err(elem.span(), "unsupported optional chain expression")),
        };
        let mut stmts = std::mem::replace(&mut self.prelude, saved);
        let val = res?;
        if !stmts.is_empty() && !matches!(val, Expr::Var { ref name } if name == out_tmp) {
            stmts.push(Stmt::Set {
                name: out_tmp.to_string(),
                value: val.clone(),
            });
        }
        Ok((val, stmts))
    }

    fn lower_chain_subexpr(
        &mut self,
        expr: &'a Expression<'a>,
        out_tmp: &str,
    ) -> Result<Expr, TsError> {
        let inner = unwrap_ts_expr(expr);
        match inner {
            Expression::StaticMemberExpression(mem) if mem.optional => {
                self.lower_chain_static_member(mem, out_tmp)
            }
            Expression::ComputedMemberExpression(mem) if mem.optional => {
                self.lower_chain_computed_member(mem, out_tmp)
            }
            Expression::CallExpression(call) if call.optional => {
                self.lower_chain_call(call, out_tmp)
            }
            Expression::StaticMemberExpression(mem) => {
                let obj = self.lower_chain_subexpr(&mem.object, out_tmp)?;
                Ok(Expr::Index {
                    target: Box::new(obj),
                    index: Box::new(Expr::str(mem.property.name.as_str())),
                })
            }
            Expression::ComputedMemberExpression(mem) => {
                let obj = self.lower_chain_subexpr(&mem.object, out_tmp)?;
                let (idx, idx_pre) = self.lower_expr_with_prelude(&mem.expression)?;
                let mut prior = [obj];
                self.snapshot_exprs_for_prelude(&mut prior, idx_pre);
                let [obj] = prior;
                Ok(Expr::Index {
                    target: Box::new(obj),
                    index: Box::new(idx),
                })
            }
            _ => self.lower_expr(inner),
        }
    }

    fn lower_chain_static_member(
        &mut self,
        mem: &'a StaticMemberExpression<'a>,
        out_tmp: &str,
    ) -> Result<Expr, TsError> {
        if !mem.optional {
            let obj = self.lower_chain_subexpr(&mem.object, out_tmp)?;
            if let Some(lit) = self.try_fold_captured_member_static(&mem.object, mem.property.name.as_str()) {
                return Ok(lit);
            }
            return Ok(Expr::Index {
                target: Box::new(obj),
                index: Box::new(Expr::str(mem.property.name.as_str())),
            });
        }
        let obj = self.lower_chain_subexpr(&mem.object, out_tmp)?;
        let obj_tmp = self.bindings.fresh_tmp();
        self.prelude.push(Stmt::Let {
            name: obj_tmp.clone(),
            value: obj,
        });
        let prop = mem.property.name.as_str();
        let access = if prop == "length" {
            Expr::ListOp {
                op: ListOpKind::Len,
                args: vec![Expr::var(obj_tmp.clone())],
            }
        } else {
            Expr::Index {
                target: Box::new(Expr::var(obj_tmp.clone())),
                index: Box::new(Expr::str(prop)),
            }
        };
        self.prelude.push(Stmt::If {
            cond: Expr::Binary {
                op: BinaryOp::Ne,
                lhs: Box::new(Expr::var(obj_tmp)),
                rhs: Box::new(Expr::Null),
            },
            then_body: vec![Stmt::Set {
                name: out_tmp.to_string(),
                value: access,
            }],
            else_body: vec![Stmt::Set {
                name: out_tmp.to_string(),
                value: Expr::Null,
            }],
        });
        Ok(Expr::var(out_tmp.to_string()))
    }

    fn lower_chain_computed_member(
        &mut self,
        mem: &'a ComputedMemberExpression<'a>,
        out_tmp: &str,
    ) -> Result<Expr, TsError> {
        if !mem.optional {
            let obj = self.lower_chain_subexpr(&mem.object, out_tmp)?;
            let (idx, idx_pre) = self.lower_expr_with_prelude(&mem.expression)?;
            let mut prior = [obj];
            self.snapshot_exprs_for_prelude(&mut prior, idx_pre);
            let [obj] = prior;
            return Ok(Expr::Index {
                target: Box::new(obj),
                index: Box::new(idx),
            });
        }
        let obj = self.lower_chain_subexpr(&mem.object, out_tmp)?;
        let obj_tmp = self.bindings.fresh_tmp();
        self.prelude.push(Stmt::Let {
            name: obj_tmp.clone(),
            value: obj,
        });
        let (idx, mut then_body) = self.lower_expr_with_prelude(&mem.expression)?;
        then_body.push(Stmt::Set {
            name: out_tmp.to_string(),
            value: Expr::Index {
                target: Box::new(Expr::var(obj_tmp.clone())),
                index: Box::new(idx),
            },
        });
        self.prelude.push(Stmt::If {
            cond: Expr::Binary {
                op: BinaryOp::Ne,
                lhs: Box::new(Expr::var(obj_tmp)),
                rhs: Box::new(Expr::Null),
            },
            then_body,
            else_body: vec![Stmt::Set {
                name: out_tmp.to_string(),
                value: Expr::Null,
            }],
        });
        Ok(Expr::var(out_tmp.to_string()))
    }

    fn lower_chain_call(
        &mut self,
        call: &'a CallExpression<'a>,
        out_tmp: &str,
    ) -> Result<Expr, TsError> {
        let callee = unwrap_ts_expr(&call.callee);
        if let Expression::StaticMemberExpression(mem) = callee {
            if mem.optional {
                let obj = self.lower_chain_subexpr(&mem.object, out_tmp)?;
                let obj_tmp = self.bindings.fresh_tmp();
                self.prelude.push(Stmt::Let {
                    name: obj_tmp.clone(),
                    value: obj,
                });
                let saved = std::mem::take(&mut self.prelude);
                let call_res = self.lower_value_method_call(
                    Expr::var(obj_tmp.clone()),
                    ExprKindHint::Unknown,
                    mem.property.name.as_str(),
                    call,
                );
                let mut then_body = std::mem::replace(&mut self.prelude, saved);
                let call_val = call_res?;
                then_body.push(Stmt::Set {
                    name: out_tmp.to_string(),
                    value: call_val,
                });
                self.prelude.push(Stmt::If {
                    cond: Expr::Binary {
                        op: BinaryOp::Ne,
                        lhs: Box::new(Expr::var(obj_tmp)),
                        rhs: Box::new(Expr::Null),
                    },
                    then_body,
                    else_body: vec![Stmt::Set {
                        name: out_tmp.to_string(),
                        value: Expr::Null,
                    }],
                });
                return Ok(Expr::var(out_tmp.to_string()));
            }
        }
        if call.optional {
            return Err(self.err(
                call.span,
                "optional call `fn?.()` on dynamic values is not supported in VM runtime",
            ));
        }
        self.lower_call_expr(call)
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

    fn lower_unary_expr(&mut self, un: &'a UnaryExpression<'a>) -> Result<Expr, TsError> {
        let inner = self.lower_expr(&un.argument)?;
        match un.operator {
            UnaryOperator::UnaryNegation => {
                if let Expr::Int { value } = inner {
                    return Ok(Expr::int(value.wrapping_neg()));
                }
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(inner),
                })
            }
            UnaryOperator::UnaryPlus => Ok(Expr::Unary {
                op: UnaryOp::ToInt,
                expr: Box::new(inner),
            }),
            UnaryOperator::LogicalNot => Ok(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(inner),
            }),
            UnaryOperator::BitwiseNot => Ok(Expr::Unary {
                op: UnaryOp::BitNot,
                expr: Box::new(inner),
            }),
            UnaryOperator::Void => {
                if !is_pure_literal(&inner) {
                    self.prelude.push(Stmt::Expr { expr: inner });
                }
                Ok(Expr::Null)
            }
            other => Err(self.err(
                un.span,
                format!(
                    "unsupported unary operator `{}` in VM runtime",
                    other.as_str()
                ),
            )),
        }
    }

    fn lower_binary_expr(&mut self, bin: &'a BinaryExpression<'a>) -> Result<Expr, TsError> {
        let mut lhs = self.lower_expr(&bin.left)?;
        let (rhs, rhs_prelude) = self.lower_expr_with_prelude(&bin.right)?;
        if !rhs_prelude.is_empty() {
            if !is_pure_literal(&lhs) {
                let lhs_hint = self.infer_hint(&lhs);
                let snap = self.bindings.fresh_tmp();
                self.bindings.set_hint(&snap, lhs_hint);
                self.prelude.push(Stmt::Let {
                    name: snap.clone(),
                    value: lhs,
                });
                lhs = Expr::var(snap);
            }
            self.prelude.extend(rhs_prelude);
        }

        let lhs_hint = self.infer_hint(&lhs);
        let rhs_hint = self.infer_hint(&rhs);
        let is_str = lhs_hint == ExprKindHint::Str || rhs_hint == ExprKindHint::Str;
        let has_null = matches!(lhs, Expr::Null) || matches!(rhs, Expr::Null);

        let op = match bin.operator {
            BinaryOperator::Addition => {
                if is_str {
                    BinaryOp::Concat
                } else {
                    BinaryOp::Add
                }
            }
            BinaryOperator::Subtraction => BinaryOp::Sub,
            BinaryOperator::Multiplication => BinaryOp::Mul,
            BinaryOperator::Division => BinaryOp::Div,
            BinaryOperator::Remainder => BinaryOp::Mod,
            BinaryOperator::BitwiseAnd => BinaryOp::BitAnd,
            BinaryOperator::BitwiseOR => BinaryOp::BitOr,
            BinaryOperator::BitwiseXOR => BinaryOp::BitXor,
            BinaryOperator::ShiftLeft => BinaryOp::Shl,
            BinaryOperator::ShiftRight => BinaryOp::Sar,
            BinaryOperator::ShiftRightZeroFill => BinaryOp::Shr,
            BinaryOperator::StrictEquality | BinaryOperator::StrictInequality => {
                let negate = bin.operator == BinaryOperator::StrictInequality;
                let eq_expr = if has_null {
                    Expr::Binary {
                        op: if negate { BinaryOp::Ne } else { BinaryOp::Eq },
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    }
                } else if lhs_hint != ExprKindHint::Unknown && lhs_hint == rhs_hint {
                    Expr::Binary {
                        op: if negate { BinaryOp::Ne } else { BinaryOp::Eq },
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    }
                } else if lhs_hint != ExprKindHint::Unknown && rhs_hint != ExprKindHint::Unknown {
                    // Distinct known primitive/container types are never strictly equal in JS.
                    if !is_pure_literal(&lhs) {
                        self.prelude.push(Stmt::Expr { expr: lhs });
                    }
                    if !is_pure_literal(&rhs) {
                        self.prelude.push(Stmt::Expr { expr: rhs });
                    }
                    Expr::bool(negate)
                } else {
                    // Snapshot non-pure operands before emitting `Eq && StrEq`. That rules out
                    // VM cross-type coercions (`0 === ""`, `0 === "abc"`, `null === ""`,
                    // `false === "0"`, `true === "1"`) with existing VM opcodes.
                    let lhs_s = if is_pure_literal(&lhs) || matches!(lhs, Expr::Var { .. }) {
                        lhs
                    } else {
                        let t = self.bindings.fresh_tmp();
                        self.prelude.push(Stmt::Let {
                            name: t.clone(),
                            value: lhs,
                        });
                        Expr::var(t)
                    };
                    let rhs_s = if is_pure_literal(&rhs) || matches!(rhs, Expr::Var { .. }) {
                        rhs
                    } else {
                        let t = self.bindings.fresh_tmp();
                        self.prelude.push(Stmt::Let {
                            name: t.clone(),
                            value: rhs,
                        });
                        Expr::var(t)
                    };
                    let strict = Expr::Binary {
                        op: BinaryOp::And,
                        lhs: Box::new(Expr::Binary {
                            op: BinaryOp::Eq,
                            lhs: Box::new(lhs_s.clone()),
                            rhs: Box::new(rhs_s.clone()),
                        }),
                        rhs: Box::new(Expr::Binary {
                            op: BinaryOp::StrEq,
                            lhs: Box::new(lhs_s),
                            rhs: Box::new(rhs_s),
                        }),
                    };
                    if negate {
                        Expr::Unary {
                            op: UnaryOp::Not,
                            expr: Box::new(strict),
                        }
                    } else {
                        strict
                    }
                };
                return Ok(eq_expr);
            }
            BinaryOperator::Equality => {
                // `StrEq` coerces `Null` to `""`; use `Eq` (`value_eq`) whenever comparing with `Null`.
                if is_str && !has_null {
                    BinaryOp::StrEq
                } else {
                    BinaryOp::Eq
                }
            }
            BinaryOperator::Inequality => {
                if is_str && !has_null {
                    BinaryOp::StrNe
                } else {
                    BinaryOp::Ne
                }
            }
            BinaryOperator::LessThan => BinaryOp::Lt,
            BinaryOperator::LessEqualThan => BinaryOp::Le,
            BinaryOperator::GreaterThan => BinaryOp::Gt,
            BinaryOperator::GreaterEqualThan => BinaryOp::Ge,
            BinaryOperator::In => {
                // `key in map` -> `ListOp::MapHas(map, key)`
                return Ok(Expr::ListOp {
                    op: ListOpKind::MapHas,
                    args: vec![rhs, lhs],
                });
            }
            other => {
                return Err(self.err(
                    bin.span,
                    format!(
                        "unsupported binary operator `{}` in VM runtime",
                        other.as_str()
                    ),
                ));
            }
        };

        Ok(Expr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        })
    }

    fn lower_logical_expr(&mut self, log: &'a LogicalExpression<'a>) -> Result<Expr, TsError> {
        let lhs = self.lower_expr(&log.left)?;
        let lhs_hint = self.infer_hint(&lhs);
        let (rhs, rhs_prelude) = self.lower_expr_with_prelude(&log.right)?;
        let rhs_hint = self.infer_hint(&rhs);

        match log.operator {
            LogicalOperator::And => {
                if rhs_prelude.is_empty() {
                    return Ok(Expr::Binary {
                        op: BinaryOp::And,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    });
                }
                let tmp = self.bindings.fresh_tmp();
                let hint = if lhs_hint == rhs_hint {
                    lhs_hint
                } else {
                    ExprKindHint::Unknown
                };
                self.bindings.set_hint(&tmp, hint);
                self.prelude.push(Stmt::Let {
                    name: tmp.clone(),
                    value: lhs,
                });
                let mut then_body = rhs_prelude;
                then_body.push(Stmt::Set {
                    name: tmp.clone(),
                    value: rhs,
                });
                self.prelude.push(Stmt::If {
                    cond: Expr::var(tmp.clone()),
                    then_body,
                    else_body: Vec::new(),
                });
                Ok(Expr::var(tmp))
            }
            LogicalOperator::Or => {
                if rhs_prelude.is_empty() {
                    return Ok(Expr::Binary {
                        op: BinaryOp::Or,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    });
                }
                let tmp = self.bindings.fresh_tmp();
                let hint = if lhs_hint == rhs_hint {
                    lhs_hint
                } else {
                    ExprKindHint::Unknown
                };
                self.bindings.set_hint(&tmp, hint);
                self.prelude.push(Stmt::Let {
                    name: tmp.clone(),
                    value: lhs,
                });
                let mut then_body = rhs_prelude;
                then_body.push(Stmt::Set {
                    name: tmp.clone(),
                    value: rhs,
                });
                self.prelude.push(Stmt::If {
                    cond: Expr::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(Expr::var(tmp.clone())),
                    },
                    then_body,
                    else_body: Vec::new(),
                });
                Ok(Expr::var(tmp))
            }
            LogicalOperator::Coalesce => {
                // `??` MUST fall back ONLY on VM `Null` (`BinaryOp::Eq` uses `value_eq`,
                // preserving falsy non-null values like `0`, `""`, `"0"`, `false`, `[]`, `{}`).
                let tmp = self.bindings.fresh_tmp();
                let hint = if lhs_hint == rhs_hint || matches!(lhs, Expr::Null) {
                    rhs_hint
                } else {
                    ExprKindHint::Unknown
                };
                self.bindings.set_hint(&tmp, hint);
                self.prelude.push(Stmt::Let {
                    name: tmp.clone(),
                    value: lhs,
                });
                let mut then_body = rhs_prelude;
                then_body.push(Stmt::Set {
                    name: tmp.clone(),
                    value: rhs,
                });
                self.prelude.push(Stmt::If {
                    cond: Expr::Binary {
                        op: BinaryOp::Eq,
                        lhs: Box::new(Expr::var(tmp.clone())),
                        rhs: Box::new(Expr::Null),
                    },
                    then_body,
                    else_body: Vec::new(),
                });
                Ok(Expr::var(tmp))
            }
        }
    }

    fn lower_conditional_expr(
        &mut self,
        cond: &'a ConditionalExpression<'a>,
    ) -> Result<Expr, TsError> {
        let test = self.lower_expr(&cond.test)?;
        let (then_val, mut then_body) = self.lower_expr_with_prelude(&cond.consequent)?;
        let (else_val, mut else_body) = self.lower_expr_with_prelude(&cond.alternate)?;

        let tmp = self.bindings.fresh_tmp();
        let then_hint = self.infer_hint(&then_val);
        let else_hint = self.infer_hint(&else_val);
        if then_hint == else_hint {
            self.bindings.set_hint(&tmp, then_hint);
        }

        self.prelude.push(Stmt::Let {
            name: tmp.clone(),
            value: Expr::Null,
        });
        then_body.push(Stmt::Set {
            name: tmp.clone(),
            value: then_val,
        });
        else_body.push(Stmt::Set {
            name: tmp.clone(),
            value: else_val,
        });
        self.prelude.push(Stmt::If {
            cond: test,
            then_body,
            else_body,
        });
        Ok(Expr::var(tmp))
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

        // 4. `.length` on string, list, map, or unknown (`LIST_LEN` handles List, Map, and UTF-16 Str polymorphically)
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
        // `ctx.vars["NAME"]`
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
        // Constant object/array lookup if object is a captured compile-time value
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

    fn try_fold_captured_member_static(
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

    fn lower_call_expr(&mut self, call: &'a CallExpression<'a>) -> Result<Expr, TsError> {
        // 1. Check `ctx.*` host expressions & statement-backed host expressions
        if let Some((ns, method)) = self.classify_ctx_call(call) {
            if let Some(expr) = self.lower_host_expr_call(ns, method, call)? {
                return Ok(expr);
            }
            if let Some(hint) = host_stmt_return_hint(ns, method) {
                let tmp = self.bindings.fresh_tmp();
                if let Some(stmt) =
                    self.lower_host_stmt_call(ns, method, call, Some(tmp.clone()))?
                {
                    self.prelude.push(Stmt::Let {
                        name: tmp.clone(),
                        value: Expr::Null,
                    });
                    self.prelude.push(stmt);
                    self.bindings.set_hint(&tmp, hint);
                    return Ok(Expr::var(tmp));
                }
            }
            // Void host statement invoked in expression context -> hoist into current prelude
            // (which is branch-local inside `&&`/`||`/`??`/`?:`) and yield Null.
            if let Some(stmt) = self.lower_host_stmt_call(ns, method, call, None)? {
                self.prelude.push(stmt);
                return Ok(Expr::Null);
            }
            return Err(self.err(
                call.span,
                if ns.is_empty() {
                    format!("unknown runtime host method `ctx.{method}()`")
                } else {
                    format!("unknown runtime host method `ctx.{ns}.{method}()`")
                },
            ));
        }

        // 2. Built-in JS conversion / user VM functions
        let callee = unwrap_ts_expr(&call.callee);
        if let Expression::Identifier(id) = callee {
            let name = id.name.as_str();
            if !self.bindings.is_local_ident(id) {
                match name {
                    "String" => {
                        let arg = self.require_arg_expr(call, 0, "String(value)")?;
                        return Ok(Expr::Unary {
                            op: UnaryOp::ToStr,
                            expr: Box::new(arg),
                        });
                    }
                    "Number" => {
                        let arg = self.require_arg_expr(call, 0, "Number(value)")?;
                        return Ok(Expr::Unary {
                            op: UnaryOp::ToInt,
                            expr: Box::new(arg),
                        });
                    }
                    "parseInt" => {
                        if let Some(radix_arg) = call.arguments.get(1) {
                            let radix_expr = radix_arg.as_expression().ok_or_else(|| {
                                self.err(radix_arg.span(), "spread argument not supported in parseInt")
                            })?;
                            let is_undef = matches!(
                                unwrap_ts_expr(radix_expr),
                                Expression::Identifier(id) if id.name.as_str() == "undefined" && !self.bindings.is_local_ident(id)
                            );
                            if !is_undef {
                                let radix_val = self.eval_compile_time_int(radix_expr);
                                if radix_val != Some(10) {
                                    return Err(self.err(
                                        radix_expr.span(),
                                        "runtime VM `parseInt` only supports base-10 (omit radix or pass 10)",
                                    ));
                                }
                            }
                        }
                        let arg = self.require_arg_expr(call, 0, "parseInt(value, radix?)")?;
                        return Ok(Expr::Unary {
                            op: UnaryOp::ToInt,
                            expr: Box::new(arg),
                        });
                    }
                    "Boolean" => {
                        let arg = self.require_arg_expr(call, 0, "Boolean(value)")?;
                        return Ok(Expr::Unary {
                            op: UnaryOp::Not,
                            expr: Box::new(Expr::Unary {
                                op: UnaryOp::Not,
                                expr: Box::new(arg),
                            }),
                        });
                    }
                    _ => {
                        let lower_name = name.to_ascii_lowercase();
                        if let Some(canonical) = self.ctx.known_vm_functions.get(&lower_name) {
                            let skip_first = self.ctx.vm_fn_takes_ctx.contains(&lower_name)
                                && call
                                    .arguments
                                    .first()
                                    .and_then(|a| a.as_expression())
                                    .is_some_and(|e| self.bindings.is_ctx_ident(e));
                            let args = self.lower_call_args(call, usize::from(skip_first))?;
                            return Ok(Expr::Call {
                                func: canonical.clone(),
                                args,
                            });
                        }
                    }
                }
            }
            return Err(self.err(
                call.span,
                format!(
                    "unknown runtime function `{name}` (declare it under `functions` or call via `ctx.*`)"
                ),
            ));
        }

        // 3. Static member method calls (`Object.keys(m)`, `str.toLowerCase()`, `arr.join(",")`, etc.)
        if let Expression::StaticMemberExpression(mem) = callee {
            let method = mem.property.name.as_str();
            if let Expression::Identifier(obj_id) = unwrap_ts_expr(&mem.object) {
                if !self.bindings.is_local_ident(obj_id) {
                    match (obj_id.name.as_str(), method) {
                        ("Object", "keys") => {
                            let m = self.require_arg_expr(call, 0, "Object.keys(map)")?;
                            return Ok(Expr::ListOp {
                                op: ListOpKind::MapKeys,
                                args: vec![m],
                            });
                        }
                        ("Math", "trunc" | "floor" | "ceil" | "round") => {
                            let x = self.require_arg_expr(call, 0, "Math.trunc(x)")?;
                            return Ok(Expr::Unary {
                                op: UnaryOp::ToInt,
                                expr: Box::new(x),
                            });
                        }
                        ("console", "log" | "info" | "warn" | "error") => {
                            let msg = if call.arguments.is_empty() {
                                Expr::str("")
                            } else {
                                let args = self.lower_call_args(call, 0)?;
                                join_exprs_with_space(args)
                            };
                            self.prelude.push(Stmt::DetailPrint { text: msg });
                            return Ok(Expr::Null);
                        }
                        _ => {}
                    }
                }
            }

            let receiver = self.lower_expr(&mem.object)?;
            let recv_hint = self.infer_hint(&receiver);
            return self.lower_value_method_call(receiver, recv_hint, method, call);
        }

        Err(self.err(call.span, "unsupported function call in runtime VM body"))
    }

    fn lower_value_method_call(
        &mut self,
        receiver: Expr,
        recv_hint: ExprKindHint,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Expr, TsError> {
        match method {
            "toLowerCase" => Ok(Expr::StrOp {
                op: StrOpKind::Lower,
                args: vec![receiver],
            }),
            "toUpperCase" => Ok(Expr::StrOp {
                op: StrOpKind::Upper,
                args: vec![receiver],
            }),
            "trim" => Ok(Expr::StrOp {
                op: StrOpKind::Trim,
                args: vec![receiver],
            }),
            "startsWith" => {
                self.reject_extra_arg(call, 1, "startsWith(prefix, position?)")?;
                let (prefix, pre) = self.require_arg_expr_with_prelude(call, 0, "startsWith(prefix)")?;
                let mut prior = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior, pre);
                let [receiver] = prior;
                Ok(Expr::StrOp {
                    op: StrOpKind::StartsWith,
                    args: vec![receiver, prefix],
                })
            }
            "endsWith" => {
                self.reject_extra_arg(call, 1, "endsWith(suffix, endPosition?)")?;
                let (suffix, pre) = self.require_arg_expr_with_prelude(call, 0, "endsWith(suffix)")?;
                let mut prior = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior, pre);
                let [receiver] = prior;
                Ok(Expr::StrOp {
                    op: StrOpKind::EndsWith,
                    args: vec![receiver, suffix],
                })
            }
            "replace" => {
                let (from, from_pre) =
                    self.require_arg_expr_with_prelude(call, 0, "replace(from, to)")?;
                let mut prior1 = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior1, from_pre);
                let [receiver] = prior1;
                let (to, to_pre) =
                    self.require_arg_expr_with_prelude(call, 1, "replace(from, to)")?;
                let mut prior2 = [receiver, from];
                self.snapshot_exprs_for_prelude(&mut prior2, to_pre);
                let [receiver, from] = prior2;

                // VM `STR_REPLACE` replaces all occurrences; lower `.replace()` via `indexOf` +
                // `slice` so only the first occurrence is replaced (matching JS semantics).
                let s_tmp = self.bindings.fresh_tmp();
                let from_tmp = self.bindings.fresh_tmp();
                let to_tmp = self.bindings.fresh_tmp();
                let idx_tmp = self.bindings.fresh_tmp();
                let res_tmp = self.bindings.fresh_tmp();
                let after_tmp = self.bindings.fresh_tmp();
                self.bindings.set_hint(&s_tmp, ExprKindHint::Str);
                self.bindings.set_hint(&from_tmp, ExprKindHint::Str);
                self.bindings.set_hint(&to_tmp, ExprKindHint::Str);
                self.bindings.set_hint(&idx_tmp, ExprKindHint::Int);
                self.bindings.set_hint(&res_tmp, ExprKindHint::Str);
                self.bindings.set_hint(&after_tmp, ExprKindHint::Int);

                self.prelude.push(Stmt::Let {
                    name: s_tmp.clone(),
                    value: Expr::Unary {
                        op: UnaryOp::ToStr,
                        expr: Box::new(receiver),
                    },
                });
                self.prelude.push(Stmt::Let {
                    name: from_tmp.clone(),
                    value: Expr::Unary {
                        op: UnaryOp::ToStr,
                        expr: Box::new(from),
                    },
                });
                self.prelude.push(Stmt::Let {
                    name: to_tmp.clone(),
                    value: Expr::Unary {
                        op: UnaryOp::ToStr,
                        expr: Box::new(to),
                    },
                });
                self.prelude.push(Stmt::Let {
                    name: idx_tmp.clone(),
                    value: Expr::StrOp {
                        op: StrOpKind::IndexOf,
                        args: vec![Expr::var(s_tmp.clone()), Expr::var(from_tmp.clone())],
                    },
                });
                self.prelude.push(Stmt::Let {
                    name: res_tmp.clone(),
                    value: Expr::var(s_tmp.clone()),
                });
                let replaced = Expr::Binary {
                    op: BinaryOp::Concat,
                    lhs: Box::new(Expr::Binary {
                        op: BinaryOp::Concat,
                        lhs: Box::new(Expr::StrOp {
                            op: StrOpKind::Slice,
                            args: vec![
                                Expr::var(s_tmp.clone()),
                                Expr::var(idx_tmp.clone()),
                                Expr::int(0),
                            ],
                        }),
                        rhs: Box::new(Expr::var(to_tmp)),
                    }),
                    rhs: Box::new(Expr::StrOp {
                        op: StrOpKind::Slice,
                        args: vec![Expr::var(s_tmp), Expr::Null, Expr::var(after_tmp.clone())],
                    }),
                };
                self.prelude.push(Stmt::If {
                    cond: Expr::Binary {
                        op: BinaryOp::Ge,
                        lhs: Box::new(Expr::var(idx_tmp.clone())),
                        rhs: Box::new(Expr::int(0)),
                    },
                    then_body: vec![
                        Stmt::Let {
                            name: after_tmp,
                            value: Expr::Binary {
                                op: BinaryOp::Add,
                                lhs: Box::new(Expr::var(idx_tmp)),
                                rhs: Box::new(Expr::StrOp {
                                    op: StrOpKind::Len,
                                    args: vec![Expr::var(from_tmp)],
                                }),
                            },
                        },
                        Stmt::Set {
                            name: res_tmp.clone(),
                            value: replaced,
                        },
                    ],
                    else_body: Vec::new(),
                });
                Ok(Expr::var(res_tmp))
            }
            "replaceAll" => {
                let (from, from_pre) =
                    self.require_arg_expr_with_prelude(call, 0, "replaceAll(from, to)")?;
                let mut prior1 = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior1, from_pre);
                let [receiver] = prior1;
                let (to, to_pre) =
                    self.require_arg_expr_with_prelude(call, 1, "replaceAll(from, to)")?;
                let mut prior2 = [receiver, from];
                self.snapshot_exprs_for_prelude(&mut prior2, to_pre);
                let [receiver, from] = prior2;
                Ok(Expr::StrOp {
                    op: StrOpKind::Replace,
                    args: vec![receiver, from, to],
                })
            }
            "split" => {
                self.reject_extra_arg(call, 1, "split(sep, limit?)")?;
                let (sep, pre) = self.require_arg_expr_with_prelude(call, 0, "split(sep)")?;
                let mut prior = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior, pre);
                let [receiver] = prior;
                Ok(Expr::StrOp {
                    op: StrOpKind::Split,
                    args: vec![receiver, sep],
                })
            }
            "indexOf" => {
                self.reject_extra_arg(call, 1, "indexOf(needle, position?)")?;
                let (needle, pre) = self.require_arg_expr_with_prelude(call, 0, "indexOf(needle)")?;
                let mut prior = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior, pre);
                let [receiver] = prior;
                Ok(Expr::StrOp {
                    op: StrOpKind::IndexOf,
                    args: vec![receiver, needle],
                })
            }
            "slice" | "substring" => {
                if recv_hint == ExprKindHint::List {
                    return Err(self.err(
                        call.span,
                        format!("array `.{method}()` is not supported in VM runtime"),
                    ));
                }
                let is_substring = method == "substring";
                let s_tmp = self.bindings.fresh_tmp();
                self.bindings.set_hint(&s_tmp, ExprKindHint::Str);
                self.prelude.push(Stmt::Let {
                    name: s_tmp.clone(),
                    value: Expr::Unary {
                        op: UnaryOp::ToStr,
                        expr: Box::new(receiver),
                    },
                });

                let start_opt = self.opt_arg_expr(call, 0)?;
                let end_opt = self.opt_arg_expr(call, 1)?;
                if start_opt.is_none() && end_opt.is_none() {
                    return Ok(Expr::var(s_tmp));
                }
                let start_expr = start_opt.unwrap_or_else(|| Expr::int(0));

                let start_tmp = self.bindings.fresh_tmp();
                self.bindings.set_hint(&start_tmp, ExprKindHint::Int);
                self.prelude.push(Stmt::Let {
                    name: start_tmp.clone(),
                    value: Expr::Unary {
                        op: UnaryOp::ToInt,
                        expr: Box::new(start_expr),
                    },
                });

                let slen_tmp = self.bindings.fresh_tmp();
                self.bindings.set_hint(&slen_tmp, ExprKindHint::Int);
                self.prelude.push(Stmt::Let {
                    name: slen_tmp.clone(),
                    value: Expr::StrOp {
                        op: StrOpKind::Len,
                        args: vec![Expr::var(s_tmp.clone())],
                    },
                });

                if is_substring {
                    self.prelude.push(Stmt::If {
                        cond: Expr::Binary {
                            op: BinaryOp::Lt,
                            lhs: Box::new(Expr::var(start_tmp.clone())),
                            rhs: Box::new(Expr::int(0)),
                        },
                        then_body: vec![Stmt::Set {
                            name: start_tmp.clone(),
                            value: Expr::int(0),
                        }],
                        else_body: Vec::new(),
                    });
                } else {
                    self.prelude.push(Stmt::If {
                        cond: Expr::Binary {
                            op: BinaryOp::Lt,
                            lhs: Box::new(Expr::var(start_tmp.clone())),
                            rhs: Box::new(Expr::int(0)),
                        },
                        then_body: vec![
                            Stmt::Set {
                                name: start_tmp.clone(),
                                value: Expr::Binary {
                                    op: BinaryOp::Add,
                                    lhs: Box::new(Expr::var(slen_tmp.clone())),
                                    rhs: Box::new(Expr::var(start_tmp.clone())),
                                },
                            },
                            Stmt::If {
                                cond: Expr::Binary {
                                    op: BinaryOp::Lt,
                                    lhs: Box::new(Expr::var(start_tmp.clone())),
                                    rhs: Box::new(Expr::int(0)),
                                },
                                then_body: vec![Stmt::Set {
                                    name: start_tmp.clone(),
                                    value: Expr::int(0),
                                }],
                                else_body: Vec::new(),
                            },
                        ],
                        else_body: Vec::new(),
                    });
                }
                self.prelude.push(Stmt::If {
                    cond: Expr::Binary {
                        op: BinaryOp::Gt,
                        lhs: Box::new(Expr::var(start_tmp.clone())),
                        rhs: Box::new(Expr::var(slen_tmp.clone())),
                    },
                    then_body: vec![Stmt::Set {
                        name: start_tmp.clone(),
                        value: Expr::var(slen_tmp.clone()),
                    }],
                    else_body: Vec::new(),
                });

                let max_len_expr = if let Some(end_expr) = end_opt {
                    let end_tmp = self.bindings.fresh_tmp();
                    self.bindings.set_hint(&end_tmp, ExprKindHint::Int);
                    self.prelude.push(Stmt::Let {
                        name: end_tmp.clone(),
                        value: Expr::Unary {
                            op: UnaryOp::ToInt,
                            expr: Box::new(end_expr),
                        },
                    });
                    if is_substring {
                        self.prelude.push(Stmt::If {
                            cond: Expr::Binary {
                                op: BinaryOp::Lt,
                                lhs: Box::new(Expr::var(end_tmp.clone())),
                                rhs: Box::new(Expr::int(0)),
                            },
                            then_body: vec![Stmt::Set {
                                name: end_tmp.clone(),
                                value: Expr::int(0),
                            }],
                            else_body: Vec::new(),
                        });
                    } else {
                        self.prelude.push(Stmt::If {
                            cond: Expr::Binary {
                                op: BinaryOp::Lt,
                                lhs: Box::new(Expr::var(end_tmp.clone())),
                                rhs: Box::new(Expr::int(0)),
                            },
                            then_body: vec![
                                Stmt::Set {
                                    name: end_tmp.clone(),
                                    value: Expr::Binary {
                                        op: BinaryOp::Add,
                                        lhs: Box::new(Expr::var(slen_tmp.clone())),
                                        rhs: Box::new(Expr::var(end_tmp.clone())),
                                    },
                                },
                                Stmt::If {
                                    cond: Expr::Binary {
                                        op: BinaryOp::Lt,
                                        lhs: Box::new(Expr::var(end_tmp.clone())),
                                        rhs: Box::new(Expr::int(0)),
                                    },
                                    then_body: vec![Stmt::Set {
                                        name: end_tmp.clone(),
                                        value: Expr::int(0),
                                    }],
                                    else_body: Vec::new(),
                                },
                            ],
                            else_body: Vec::new(),
                        });
                    }
                    self.prelude.push(Stmt::If {
                        cond: Expr::Binary {
                            op: BinaryOp::Gt,
                            lhs: Box::new(Expr::var(end_tmp.clone())),
                            rhs: Box::new(Expr::var(slen_tmp.clone())),
                        },
                        then_body: vec![Stmt::Set {
                            name: end_tmp.clone(),
                            value: Expr::var(slen_tmp.clone()),
                        }],
                        else_body: Vec::new(),
                    });

                    if is_substring {
                        let swap_tmp = self.bindings.fresh_tmp();
                        self.bindings.set_hint(&swap_tmp, ExprKindHint::Int);
                        self.prelude.push(Stmt::If {
                            cond: Expr::Binary {
                                op: BinaryOp::Gt,
                                lhs: Box::new(Expr::var(start_tmp.clone())),
                                rhs: Box::new(Expr::var(end_tmp.clone())),
                            },
                            then_body: vec![
                                Stmt::Let {
                                    name: swap_tmp.clone(),
                                    value: Expr::var(start_tmp.clone()),
                                },
                                Stmt::Set {
                                    name: start_tmp.clone(),
                                    value: Expr::var(end_tmp.clone()),
                                },
                                Stmt::Set {
                                    name: end_tmp.clone(),
                                    value: Expr::var(swap_tmp),
                                },
                            ],
                            else_body: Vec::new(),
                        });
                    }

                    let count_tmp = self.bindings.fresh_tmp();
                    self.bindings.set_hint(&count_tmp, ExprKindHint::Int);
                    self.prelude.push(Stmt::Let {
                        name: count_tmp.clone(),
                        value: Expr::Binary {
                            op: BinaryOp::Sub,
                            lhs: Box::new(Expr::var(end_tmp)),
                            rhs: Box::new(Expr::var(start_tmp.clone())),
                        },
                    });
                    self.prelude.push(Stmt::If {
                        cond: Expr::Binary {
                            op: BinaryOp::Lt,
                            lhs: Box::new(Expr::var(count_tmp.clone())),
                            rhs: Box::new(Expr::int(0)),
                        },
                        then_body: vec![Stmt::Set {
                            name: count_tmp.clone(),
                            value: Expr::int(0),
                        }],
                        else_body: Vec::new(),
                    });
                    Expr::var(count_tmp)
                } else {
                    // VM `STR_SLICE` interprets `Null` max_len as "to end of string".
                    Expr::Null
                };

                // VM `STR_SLICE` pops `start` (top), `max_len` (mid), `src` (bottom).
                Ok(Expr::StrOp {
                    op: StrOpKind::Slice,
                    args: vec![Expr::var(s_tmp), max_len_expr, Expr::var(start_tmp)],
                })
            }
            "includes" => {
                self.reject_extra_arg(call, 1, "includes(needle, fromIndex?)")?;
                let (needle, pre) =
                    self.require_arg_expr_with_prelude(call, 0, "includes(needle)")?;
                let mut prior = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior, pre);
                let [receiver] = prior;
                if recv_hint == ExprKindHint::List {
                    Ok(Expr::ListOp {
                        op: ListOpKind::Contains,
                        args: vec![receiver, needle],
                    })
                } else {
                    Ok(Expr::StrOp {
                        op: StrOpKind::Contains,
                        args: vec![receiver, needle],
                    })
                }
            }
            "join" => {
                let sep = self
                    .opt_arg_expr(call, 0)?
                    .unwrap_or_else(|| Expr::str(","));
                Ok(Expr::ListOp {
                    op: ListOpKind::Join,
                    args: vec![receiver, sep],
                })
            }
            "push" => {
                if call.arguments.is_empty() {
                    return Ok(Expr::ListOp {
                        op: ListOpKind::Len,
                        args: vec![receiver],
                    });
                }
                let args = self.lower_call_args(call, 0)?;
                if args.len() == 1 {
                    return Ok(Expr::ListOp {
                        op: ListOpKind::Push,
                        args: vec![receiver, args.into_iter().next().unwrap()],
                    });
                }
                let list_tmp = self.bindings.fresh_tmp();
                let len_tmp = self.bindings.fresh_tmp();
                self.bindings.set_hint(&list_tmp, ExprKindHint::List);
                self.bindings.set_hint(&len_tmp, ExprKindHint::Int);
                self.prelude.push(Stmt::Let {
                    name: list_tmp.clone(),
                    value: receiver,
                });
                self.prelude.push(Stmt::Let {
                    name: len_tmp.clone(),
                    value: Expr::int(0),
                });
                for item in args {
                    self.prelude.push(Stmt::Set {
                        name: len_tmp.clone(),
                        value: Expr::ListOp {
                            op: ListOpKind::Push,
                            args: vec![Expr::var(list_tmp.clone()), item],
                        },
                    });
                }
                Ok(Expr::var(len_tmp))
            }
            "pop" => Ok(Expr::ListOp {
                op: ListOpKind::Pop,
                args: vec![receiver],
            }),
            "toString" => Ok(Expr::Unary {
                op: UnaryOp::ToStr,
                expr: Box::new(receiver),
            }),
            _ => Err(self.err(
                call.span,
                format!("unsupported method `.{method}()` in runtime VM code"),
            )),
        }
    }

    pub(super) fn infer_hint(&self, expr: &Expr) -> ExprKindHint {
        match expr {
            Expr::Str { .. }
            | Expr::Template { .. }
            | Expr::KnownFolder { .. }
            | Expr::LangStr { .. }
            | Expr::ReadTextFile { .. }
            | Expr::GetEnv { .. }
            | Expr::ExpandEnv { .. }
            | Expr::IniRead { .. }
            | Expr::GetOsVersion
            | Expr::GetSignerPublicKeyHash { .. }
            | Expr::GetSignerThumbprint { .. }
            | Expr::GetFullPath { .. }
            | Expr::UiGetControl { .. } => ExprKindHint::Str,
            Expr::RegRead { as_dword, .. } => {
                if *as_dword {
                    ExprKindHint::Int
                } else {
                    ExprKindHint::Str
                }
            }
            Expr::List { .. } | Expr::ReadDir { .. } => ExprKindHint::List,
            Expr::Int { .. } | Expr::GetFileSize { .. } | Expr::GetWinVer { .. } => {
                ExprKindHint::Int
            }
            Expr::Bool { .. }
            | Expr::FileExists { .. }
            | Expr::DirExists { .. }
            | Expr::IsAdmin
            | Expr::IsWow64
            | Expr::VerifySignature { .. }
            | Expr::ProcessRunning { .. } => ExprKindHint::Bool,
            Expr::Builtin { id } => match id {
                BuiltinVarSpec::Silent
                | BuiltinVarSpec::RebootFlag
                | BuiltinVarSpec::ErrorFlag
                | BuiltinVarSpec::AbortFlag
                | BuiltinVarSpec::ShellContextAllUsers
                | BuiltinVarSpec::AllowSkipFiles
                | BuiltinVarSpec::AutoClose => ExprKindHint::Bool,
                BuiltinVarSpec::Language
                | BuiltinVarSpec::HwndParent
                | BuiltinVarSpec::InstDirError
                | BuiltinVarSpec::RegView
                | BuiltinVarSpec::OverwriteMode
                | BuiltinVarSpec::DetailsPrint
                | BuiltinVarSpec::CurrentPage => ExprKindHint::Int,
                _ => ExprKindHint::Str,
            },
            Expr::Var { name } => self.bindings.hint_for(name),
            Expr::Unary { op, .. } => match op {
                UnaryOp::ToStr => ExprKindHint::Str,
                UnaryOp::ToInt | UnaryOp::Neg | UnaryOp::BitNot => ExprKindHint::Int,
                UnaryOp::Not => ExprKindHint::Bool,
            },
            Expr::Binary { op, .. } => match op {
                BinaryOp::Concat => ExprKindHint::Str,
                BinaryOp::Eq
                | BinaryOp::Ne
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge
                | BinaryOp::StrEq
                | BinaryOp::StrNe
                | BinaryOp::StrEqCi
                | BinaryOp::StrNeCi => ExprKindHint::Bool,
                BinaryOp::Add
                | BinaryOp::Sub
                | BinaryOp::Mul
                | BinaryOp::Div
                | BinaryOp::Mod
                | BinaryOp::BitAnd
                | BinaryOp::BitOr
                | BinaryOp::BitXor
                | BinaryOp::Shl
                | BinaryOp::Sar
                | BinaryOp::Shr => ExprKindHint::Int,
                BinaryOp::And | BinaryOp::Or => ExprKindHint::Unknown,
            },
            Expr::StrOp { op, .. } => match op {
                StrOpKind::Len | StrOpKind::IndexOf => ExprKindHint::Int,
                StrOpKind::Contains | StrOpKind::StartsWith | StrOpKind::EndsWith => {
                    ExprKindHint::Bool
                }
                StrOpKind::Split => ExprKindHint::List,
                StrOpKind::Slice
                | StrOpKind::Lower
                | StrOpKind::Upper
                | StrOpKind::Trim
                | StrOpKind::Replace => ExprKindHint::Str,
            },
            Expr::ListOp { op, .. } => match op {
                ListOpKind::Len => ExprKindHint::Int,
                ListOpKind::Join => ExprKindHint::Str,
                ListOpKind::Contains | ListOpKind::MapHas => ExprKindHint::Bool,
                ListOpKind::MapKeys => ExprKindHint::List,
                ListOpKind::Push | ListOpKind::Pop | ListOpKind::MapDelete => ExprKindHint::Unknown,
            },
            _ => ExprKindHint::Unknown,
        }
    }
}
