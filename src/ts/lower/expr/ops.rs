//! Unary, binary (`===`/`!==` -> `BinaryOp::StrictEq`/`StrictNe`), logical short-circuit,
//! conditional (`?:`) lowering, and compile-time expression type-hint inference.

use oxc_ast::ast::{
    BinaryExpression, BinaryOperator, ConditionalExpression, LogicalExpression, LogicalOperator,
    UnaryExpression, UnaryOperator,
};

use crate::spec::{BinaryOp, BuiltinVarSpec, Expr, ListOpKind, Stmt, StrOpKind, UnaryOp};
use crate::ts::error::TsError;

use super::super::ast_utils::is_pure_literal;
use super::super::bindings::ExprKindHint;
use super::super::FnLowerer;

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_unary_expr(&mut self, un: &'a UnaryExpression<'a>) -> Result<Expr, TsError> {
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

    pub(super) fn lower_binary_expr(
        &mut self,
        bin: &'a BinaryExpression<'a>,
    ) -> Result<Expr, TsError> {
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
            // Direct VM strict equality (`CMP_STRICT_EQ` / `CMP_STRICT_NE`): exact variant match,
            // ruling out `false === 0`, `true === 1`, `0 === ""`, and `null === ""` natively!
            BinaryOperator::StrictEquality => BinaryOp::StrictEq,
            BinaryOperator::StrictInequality => BinaryOp::StrictNe,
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

    pub(super) fn lower_logical_expr(
        &mut self,
        log: &'a LogicalExpression<'a>,
    ) -> Result<Expr, TsError> {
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
                // `??` falls back ONLY on VM `Null`, preserving falsy non-null values (`0`, `""`,
                // `"0"`, `false`, `[]`, `{}`).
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

    pub(super) fn lower_conditional_expr(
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

    pub(in crate::ts::lower) fn infer_hint(&self, expr: &Expr) -> ExprKindHint {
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
            Expr::Map { .. } | Expr::GetInstallerIdentity { .. } => ExprKindHint::Map,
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
                | BinaryOp::StrictEq
                | BinaryOp::StrictNe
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
                ListOpKind::Push | ListOpKind::Pop | ListOpKind::MapDelete => {
                    ExprKindHint::Unknown
                }
            },
            _ => ExprKindHint::Unknown,
        }
    }
}
