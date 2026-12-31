//! Optional chaining (`?.`, `?.[idx]`, `?.method()`) lowering with branch-local short-circuiting.

use oxc_ast::ast::{CallExpression, ChainElement, Expression};
use oxc_span::GetSpan;

use crate::spec::{BinaryOp, Expr, ListOpKind, Stmt};
use crate::ts::error::TsError;

use super::super::ast_utils::unwrap_ts_expr;
use super::super::FnLowerer;

enum ChainSeg<'a> {
    StaticProp {
        name: &'a str,
        optional: bool,
        object_expr: &'a Expression<'a>,
    },
    ComputedProp {
        index_expr: &'a Expression<'a>,
        optional: bool,
    },
    MethodCall {
        method: &'a str,
        call: &'a CallExpression<'a>,
        member_optional: bool,
        call_optional: bool,
    },
    DirectCall {
        call: &'a CallExpression<'a>,
        optional: bool,
    },
}

impl<'a> ChainSeg<'a> {
    fn is_optional(&self) -> bool {
        match self {
            Self::StaticProp { optional, .. }
            | Self::ComputedProp { optional, .. }
            | Self::DirectCall { optional, .. } => *optional,
            Self::MethodCall {
                member_optional,
                call_optional,
                ..
            } => *member_optional || *call_optional,
        }
    }
}

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_chain_element(
        &mut self,
        elem: &'a ChainElement<'a>,
    ) -> Result<Expr, TsError> {
        let mut segs: Vec<ChainSeg<'a>> = Vec::new();
        let base = self.flatten_chain_element(elem, &mut segs)?;
        segs.reverse();

        if !segs.iter().any(ChainSeg::is_optional) {
            return self.lower_chain_tail_plain(base, &segs);
        }

        let out_tmp = self.bindings.fresh_tmp();
        self.prelude.push(Stmt::Let {
            name: out_tmp.clone(),
            value: Expr::Null,
        });

        let cur = self.lower_expr(base)?;
        self.lower_chain_segments_guarded(cur, &segs, &out_tmp, false)?;
        Ok(Expr::var(out_tmp))
    }

    fn flatten_chain_element(
        &self,
        elem: &'a ChainElement<'a>,
        segs: &mut Vec<ChainSeg<'a>>,
    ) -> Result<&'a Expression<'a>, TsError> {
        match elem {
            ChainElement::StaticMemberExpression(mem) => {
                segs.push(ChainSeg::StaticProp {
                    name: mem.property.name.as_str(),
                    optional: mem.optional,
                    object_expr: &mem.object,
                });
                self.flatten_chain_expr(&mem.object, segs)
            }
            ChainElement::ComputedMemberExpression(mem) => {
                segs.push(ChainSeg::ComputedProp {
                    index_expr: &mem.expression,
                    optional: mem.optional,
                });
                self.flatten_chain_expr(&mem.object, segs)
            }
            ChainElement::CallExpression(call) => self.flatten_chain_call(call, segs),
            ChainElement::TSNonNullExpression(nn) => self.flatten_chain_expr(&nn.expression, segs),
            _ => Err(self.err(elem.span(), "unsupported optional chain expression")),
        }
    }

    fn flatten_chain_call(
        &self,
        call: &'a CallExpression<'a>,
        segs: &mut Vec<ChainSeg<'a>>,
    ) -> Result<&'a Expression<'a>, TsError> {
        let callee = unwrap_ts_expr(&call.callee);
        if let Expression::StaticMemberExpression(mem) = callee {
            segs.push(ChainSeg::MethodCall {
                method: mem.property.name.as_str(),
                call,
                member_optional: mem.optional,
                call_optional: call.optional,
            });
            self.flatten_chain_expr(&mem.object, segs)
        } else {
            segs.push(ChainSeg::DirectCall {
                call,
                optional: call.optional,
            });
            self.flatten_chain_expr(callee, segs)
        }
    }

    fn flatten_chain_expr(
        &self,
        expr: &'a Expression<'a>,
        segs: &mut Vec<ChainSeg<'a>>,
    ) -> Result<&'a Expression<'a>, TsError> {
        let inner = unwrap_ts_expr(expr);
        match inner {
            Expression::StaticMemberExpression(mem) => {
                segs.push(ChainSeg::StaticProp {
                    name: mem.property.name.as_str(),
                    optional: mem.optional,
                    object_expr: &mem.object,
                });
                self.flatten_chain_expr(&mem.object, segs)
            }
            Expression::ComputedMemberExpression(mem) => {
                segs.push(ChainSeg::ComputedProp {
                    index_expr: &mem.expression,
                    optional: mem.optional,
                });
                self.flatten_chain_expr(&mem.object, segs)
            }
            Expression::CallExpression(call) => self.flatten_chain_call(call, segs),
            _ => Ok(inner),
        }
    }

    fn lower_chain_tail_plain(
        &mut self,
        base: &'a Expression<'a>,
        segs: &[ChainSeg<'a>],
    ) -> Result<Expr, TsError> {
        let mut cur = self.lower_expr(base)?;
        for seg in segs {
            cur = self.apply_chain_segment(cur, seg)?;
        }
        Ok(cur)
    }

    fn apply_chain_segment(&mut self, cur: Expr, seg: &ChainSeg<'a>) -> Result<Expr, TsError> {
        match seg {
            ChainSeg::StaticProp {
                name, object_expr, ..
            } => {
                if !seg.is_optional() {
                    if let Some(lit) = self.try_fold_captured_member_static(object_expr, name) {
                        return Ok(lit);
                    }
                }
                if *name == "length" {
                    Ok(Expr::ListOp {
                        op: ListOpKind::Len,
                        args: vec![cur],
                    })
                } else {
                    Ok(Expr::Index {
                        target: Box::new(cur),
                        index: Box::new(Expr::str(*name)),
                    })
                }
            }
            ChainSeg::ComputedProp { index_expr, .. } => {
                let (idx, idx_pre) = self.lower_expr_with_prelude(index_expr)?;
                let mut prior = [cur];
                self.snapshot_exprs_for_prelude(&mut prior, idx_pre);
                let [cur] = prior;
                Ok(Expr::Index {
                    target: Box::new(cur),
                    index: Box::new(idx),
                })
            }
            ChainSeg::MethodCall {
                method,
                call,
                call_optional,
                ..
            } => {
                if *call_optional {
                    return Err(self.err(
                        call.span,
                        "optional call `fn?.()` on dynamic values is not supported in VM runtime",
                    ));
                }
                let hint = self.infer_hint(&cur);
                self.lower_value_method_call(cur, hint, method, call)
            }
            ChainSeg::DirectCall { call, optional } => {
                if *optional {
                    return Err(self.err(
                        call.span,
                        "optional call `fn?.()` on dynamic values is not supported in VM runtime",
                    ));
                }
                self.lower_call_expr(call)
            }
        }
    }

    fn lower_chain_segments_guarded(
        &mut self,
        mut cur: Expr,
        segs: &[ChainSeg<'a>],
        out_tmp: &str,
        inside_guard: bool,
    ) -> Result<(), TsError> {
        for (idx, seg) in segs.iter().enumerate() {
            if seg.is_optional() {
                if let ChainSeg::DirectCall {
                    call,
                    optional: true,
                }
                | ChainSeg::MethodCall {
                    call,
                    call_optional: true,
                    ..
                } = seg
                {
                    return Err(self.err(
                        call.span,
                        "optional call `fn?.()` on dynamic values is not supported in VM runtime",
                    ));
                }
                let obj_tmp = self.bindings.fresh_tmp();
                self.prelude.push(Stmt::Let {
                    name: obj_tmp.clone(),
                    value: cur,
                });
                let saved = std::mem::take(&mut self.prelude);
                let step_res = self
                    .apply_chain_segment(Expr::var(obj_tmp.clone()), seg)
                    .and_then(|next_val| {
                        self.lower_chain_segments_guarded(next_val, &segs[idx + 1..], out_tmp, true)
                    });
                let then_body = std::mem::replace(&mut self.prelude, saved);
                step_res?;
                self.prelude.push(Stmt::If {
                    cond: Expr::Binary {
                        op: BinaryOp::Ne,
                        lhs: Box::new(Expr::var(obj_tmp)),
                        rhs: Box::new(Expr::Null),
                    },
                    then_body,
                    else_body: Vec::new(),
                });
                return Ok(());
            }
            cur = self.apply_chain_segment(cur, seg)?;
        }
        if inside_guard {
            self.prelude.push(Stmt::Set {
                name: out_tmp.to_string(),
                value: cur,
            });
        }
        Ok(())
    }
}
