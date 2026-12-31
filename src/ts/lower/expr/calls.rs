//! Function call lowering, JS builtin helpers, and string/list method desugaring
//! with actionable diagnostics for compile-time-only array/string methods (`SYN-TS-04`).

use oxc_ast::ast::{CallExpression, Expression};
use oxc_span::GetSpan;

use crate::spec::{BinaryOp, Expr, ListOpKind, Stmt, StrOpKind, UnaryOp};
use crate::ts::error::TsError;

use super::super::ast_utils::{join_exprs_with_space, unwrap_ts_expr};
use super::super::bindings::ExprKindHint;
use super::super::host_api::host_stmt_return_hint;
use super::super::FnLowerer;

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_call_expr(&mut self, call: &'a CallExpression<'a>) -> Result<Expr, TsError> {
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
                                self.err(
                                    radix_arg.span(),
                                    "spread argument not supported in parseInt",
                                )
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

    pub(super) fn lower_value_method_call(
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
                let (prefix, pre) =
                    self.require_arg_expr_with_prelude(call, 0, "startsWith(prefix)")?;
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
                let (suffix, pre) =
                    self.require_arg_expr_with_prelude(call, 0, "endsWith(suffix)")?;
                let mut prior = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior, pre);
                let [receiver] = prior;
                Ok(Expr::StrOp {
                    op: StrOpKind::EndsWith,
                    args: vec![receiver, suffix],
                })
            }
            "replace" => self.lower_str_replace_first(receiver, call),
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
                let (needle, pre) =
                    self.require_arg_expr_with_prelude(call, 0, "indexOf(needle)")?;
                let mut prior = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior, pre);
                let [receiver] = prior;
                Ok(Expr::StrOp {
                    op: StrOpKind::IndexOf,
                    args: vec![receiver, needle],
                })
            }
            "slice" | "substring" => self.lower_str_slice_or_substring(receiver, recv_hint, method, call),
            "includes" => {
                self.reject_extra_arg(call, 1, "includes(needle, fromIndex?)")?;
                let (needle, pre) =
                    self.require_arg_expr_with_prelude(call, 0, "includes(needle)")?;
                let mut prior = [receiver];
                self.snapshot_exprs_for_prelude(&mut prior, pre);
                let [receiver] = prior;
                if recv_hint == ExprKindHint::Str {
                    Ok(Expr::StrOp {
                        op: StrOpKind::Contains,
                        args: vec![receiver, needle],
                    })
                } else {
                    Ok(Expr::ListOp {
                        op: ListOpKind::Contains,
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
            "map" | "flatMap" | "filter" | "find" | "findIndex" | "some" | "every" | "reduce"
            | "forEach" => Err(self.err(
                call.span,
                format!(
                    "`.{method}()` is only available during compile-time config evaluation, not inside runtime VM callbacks — use a `for (const item of arr)` loop (with `out.push(...)`) instead"
                ),
            )),
            "concat" | "reverse" | "flat" | "sort" | "shift" | "unshift" => Err(self.err(
                call.span,
                format!(
                    "array `.{method}()` is only available during compile-time config evaluation, not inside runtime VM callbacks — build the result with a `for (const x of arr)` loop and `.push()`"
                ),
            )),
            "trimStart" | "trimEnd" | "repeat" | "padStart" | "padEnd" => Err(self.err(
                call.span,
                format!(
                    "string `.{method}()` is only available during compile-time config evaluation, not inside runtime VM callbacks (runtime VM supports `.trim()`, `.slice()`, `.substring()`, `.replace()`, `.replaceAll()`, `.split()`, `.indexOf()`, `.includes()`, `.startsWith()`, `.endsWith()`, `.toLowerCase()`, `.toUpperCase()`)"
                ),
            )),
            _ => Err(self.err(
                call.span,
                format!("unsupported method `.{method}()` in runtime VM code"),
            )),
        }
    }

    fn lower_str_replace_first(
        &mut self,
        receiver: Expr,
        call: &'a CallExpression<'a>,
    ) -> Result<Expr, TsError> {
        let (from, from_pre) =
            self.require_arg_expr_with_prelude(call, 0, "replace(from, to)")?;
        let mut prior1 = [receiver];
        self.snapshot_exprs_for_prelude(&mut prior1, from_pre);
        let [receiver] = prior1;
        let (to, to_pre) = self.require_arg_expr_with_prelude(call, 1, "replace(from, to)")?;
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

    fn lower_str_slice_or_substring(
        &mut self,
        receiver: Expr,
        recv_hint: ExprKindHint,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> Result<Expr, TsError> {
        if recv_hint == ExprKindHint::List {
            return Err(self.err(
                call.span,
                format!(
                    "array `.{method}()` is not supported in VM runtime; use a `for (let i = start; i < end; i++)` loop with `.push()`"
                ),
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
        let end_opt_pre = self.opt_arg_expr_with_prelude(call, 1)?;
        let (start_opt, end_opt) = match end_opt_pre {
            Some((end_e, end_pre)) => {
                if let Some(s) = start_opt {
                    let mut prior = [s];
                    self.snapshot_exprs_for_prelude(&mut prior, end_pre);
                    let [s] = prior;
                    (Some(s), Some(end_e))
                } else {
                    self.prelude.extend(end_pre);
                    (None, Some(end_e))
                }
            }
            None => (start_opt, None),
        };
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

        self.emit_clamp_slice_bound(&start_tmp, &slen_tmp, is_substring);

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
            self.emit_clamp_slice_bound(&end_tmp, &slen_tmp, is_substring);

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
            Expr::Null
        };

        Ok(Expr::StrOp {
            op: StrOpKind::Slice,
            args: vec![Expr::var(s_tmp), max_len_expr, Expr::var(start_tmp)],
        })
    }

    fn emit_clamp_slice_bound(&mut self, bound_var: &str, slen_var: &str, is_substring: bool) {
        if is_substring {
            self.prelude.push(Stmt::If {
                cond: Expr::Binary {
                    op: BinaryOp::Lt,
                    lhs: Box::new(Expr::var(bound_var)),
                    rhs: Box::new(Expr::int(0)),
                },
                then_body: vec![Stmt::Set {
                    name: bound_var.to_string(),
                    value: Expr::int(0),
                }],
                else_body: Vec::new(),
            });
        } else {
            self.prelude.push(Stmt::If {
                cond: Expr::Binary {
                    op: BinaryOp::Lt,
                    lhs: Box::new(Expr::var(bound_var)),
                    rhs: Box::new(Expr::int(0)),
                },
                then_body: vec![
                    Stmt::Set {
                        name: bound_var.to_string(),
                        value: Expr::Binary {
                            op: BinaryOp::Add,
                            lhs: Box::new(Expr::var(slen_var)),
                            rhs: Box::new(Expr::var(bound_var)),
                        },
                    },
                    Stmt::If {
                        cond: Expr::Binary {
                            op: BinaryOp::Lt,
                            lhs: Box::new(Expr::var(bound_var)),
                            rhs: Box::new(Expr::int(0)),
                        },
                        then_body: vec![Stmt::Set {
                            name: bound_var.to_string(),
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
                lhs: Box::new(Expr::var(bound_var)),
                rhs: Box::new(Expr::var(slen_var)),
            },
            then_body: vec![Stmt::Set {
                name: bound_var.to_string(),
                value: Expr::var(slen_var),
            }],
            else_body: Vec::new(),
        });
    }
}
