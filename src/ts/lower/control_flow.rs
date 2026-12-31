//! Statement and control-flow lowering into typed [`crate::spec::Stmt`] nodes.
//!
//! Handles lexical block scopes, `var`/`let`/`const` declarations, assignments (including
//! branch-local `&&=`, `||=`, `??=`), updates, `if`, prelude-safe `while`/`do-while`/`for`
//! loops (preserving condition preludes across iterations and `continue`), `for...of`, and `try`.

use oxc_ast::ast::{
    AssignmentExpression, AssignmentOperator, AssignmentTarget, BindingPattern, Expression,
    ForOfStatement, ForStatement, ForStatementInit, ForStatementLeft, IfStatement,
    SimpleAssignmentTarget, Statement, TryStatement, UpdateExpression, UpdateOperator,
    VariableDeclaration, VariableDeclarationKind, WhileStatement,
};
use oxc_span::{GetSpan, Span};

use crate::spec::{BinaryOp, Expr, Stmt, UnaryOp};
use crate::ts::error::TsError;

use super::ast_utils::{is_pure_literal, unwrap_ts_expr};
use super::bindings::{
    builtin_prop_to_global_name, global_name_to_builtin_var, AssignmentSlot, ExprKindHint,
};
use super::host_api::host_stmt_return_hint;
use super::{FnLowerer, MAX_LOWER_DEPTH};

impl<'a, 'c> FnLowerer<'a, 'c> {
    pub(super) fn lower_stmt_slice(&mut self, stmts: &'a [Statement<'a>]) -> Result<Vec<Stmt>, TsError> {
        let mut out = Vec::new();
        for stmt in stmts {
            self.lower_stmt(stmt, &mut out)?;
        }
        Ok(out)
    }

    pub(super) fn lower_block_stmts(
        &mut self,
        stmts: &'a [Statement<'a>],
    ) -> Result<Vec<Stmt>, TsError> {
        self.bindings.push_scope();
        let res = self.lower_stmt_slice(stmts);
        self.bindings.pop_scope();
        res
    }

    pub(super) fn lower_stmt_or_block(&mut self, stmt: &'a Statement<'a>) -> Result<Vec<Stmt>, TsError> {
        match stmt {
            Statement::BlockStatement(block) => self.lower_block_stmts(&block.body),
            other => {
                let mut out = Vec::new();
                self.lower_stmt(other, &mut out)?;
                Ok(out)
            }
        }
    }

    /// Lower a concise arrow expression body `(ctx) => expr`.
    pub(super) fn lower_expr_as_body(&mut self, expr: &'a Expression<'a>) -> Result<Vec<Stmt>, TsError> {
        let mut out = Vec::new();
        let inner = unwrap_ts_expr(expr);
        // Only take the void host-statement fast path when the host call has no return value;
        // value-returning calls like `ctx.exec(cmd)` or `ctx.ui.messageBox(...)` must return their result.
        if let Expression::CallExpression(call) = inner {
            if self
                .classify_ctx_call(call)
                .is_some_and(|(ns, method)| host_stmt_return_hint(ns, method).is_none())
                && self.try_lower_host_call_stmt(call, None, &mut out)?
            {
                return Ok(out);
            }
        }
        let val = self.lower_expr(inner)?;
        self.take_prelude_into(&mut out);
        out.push(Stmt::Return { value: Some(val) });
        Ok(out)
    }

    pub(super) fn lower_stmt(
        &mut self,
        stmt: &'a Statement<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        if self.depth >= MAX_LOWER_DEPTH {
            return Err(self.err(
                stmt.span(),
                format!("statement nesting depth exceeded maximum ({MAX_LOWER_DEPTH}) during VM lowering"),
            ));
        }
        self.depth += 1;
        let res = self.lower_stmt_inner(stmt, out);
        self.depth -= 1;
        res
    }

    fn lower_stmt_inner(
        &mut self,
        stmt: &'a Statement<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        match stmt {
            Statement::EmptyStatement(_) => Ok(()),
            Statement::BlockStatement(block) => {
                let inner = self.lower_block_stmts(&block.body)?;
                out.extend(inner);
                Ok(())
            }
            Statement::VariableDeclaration(decl) => self.lower_var_decl(decl, out),
            Statement::ExpressionStatement(expr_stmt) => {
                self.lower_expr_stmt(&expr_stmt.expression, out)
            }
            Statement::IfStatement(if_stmt) => self.lower_if(if_stmt, out),
            Statement::ForOfStatement(for_of) => self.lower_for_of(for_of, out),
            Statement::ForStatement(for_stmt) => self.lower_for_loop(for_stmt, out),
            Statement::WhileStatement(while_stmt) => self.lower_while(while_stmt, out),
            Statement::DoWhileStatement(dw) => self.lower_do_while(dw, out),
            Statement::SwitchStatement(sw) => self.lower_switch(sw, out),
            Statement::TryStatement(try_stmt) => self.lower_try(try_stmt, out),
            Statement::ThrowStatement(throw_stmt) => {
                let value = self.lower_throw_arg(&throw_stmt.argument)?;
                self.take_prelude_into(out);
                out.push(Stmt::Throw { value });
                Ok(())
            }
            Statement::ReturnStatement(ret_stmt) => {
                let value = match &ret_stmt.argument {
                    Some(arg) => {
                        let e = self.lower_expr(arg)?;
                        self.take_prelude_into(out);
                        Some(e)
                    }
                    None => None,
                };
                out.push(Stmt::Return { value });
                Ok(())
            }
            Statement::BreakStatement(brk) => {
                if brk.label.is_some() {
                    return Err(self.err(brk.span, "labeled break is not supported in VM runtime"));
                }
                out.push(Stmt::Break);
                Ok(())
            }
            Statement::ContinueStatement(cont) => {
                if cont.label.is_some() {
                    return Err(
                        self.err(cont.span, "labeled continue is not supported in VM runtime")
                    );
                }
                out.push(Stmt::Continue);
                Ok(())
            }
            // Ignore TypeScript-only declarations inside function bodies.
            Statement::TSTypeAliasDeclaration(_) | Statement::TSInterfaceDeclaration(_) => Ok(()),
            other => Err(self.err(
                other.span(),
                "unsupported statement in runtime VM callback/function",
            )),
        }
    }

    fn lower_var_decl(
        &mut self,
        decl: &'a VariableDeclaration<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        let is_const = decl.kind == VariableDeclarationKind::Const;
        let is_var = decl.kind == VariableDeclarationKind::Var;

        for declarator in &decl.declarations {
            let id = match &declarator.id {
                BindingPattern::BindingIdentifier(id) => id.as_ref(),
                _ => {
                    return Err(self.err(
                        declarator.id.span(),
                        "destructuring declarations are not supported in runtime VM bodies",
                    ));
                }
            };

            // Hoisted or redeclared `var`: assign into the existing function-scoped slot.
            if is_var {
                if let Some(existing_vm) = self.bindings.lookup_existing_var(id) {
                    if let Some(init) = &declarator.init {
                        let inner = unwrap_ts_expr(init);
                        if let Expression::CallExpression(call) = inner {
                            if let Some(hint) =
                                self.try_lower_host_call_assign(call, &existing_vm, out)?
                            {
                                self.bindings.set_hint(&existing_vm, hint);
                                continue;
                            }
                        }
                        let expr = self.lower_expr(inner)?;
                        let hint = self.infer_hint(&expr);
                        self.take_prelude_into(out);
                        self.bindings.set_hint(&existing_vm, hint);
                        out.push(Stmt::Set {
                            name: existing_vm,
                            value: expr,
                        });
                    }
                    continue;
                }
            }

            // Reserve a collision-free VM slot name without yet exposing the binding in scope,
            // preserving TDZ semantics while lowering the initializer.
            let vm_name = self.bindings.reserve_binding_name(id.name.as_str());

            let (value, hint) = match &declarator.init {
                Some(init) => {
                    let inner = unwrap_ts_expr(init);
                    // Fast path: `const rc = ctx.exec(...)` / `const btn = ctx.messageBox(...)`
                    if let Expression::CallExpression(call) = inner {
                        if let Some(hint) =
                            self.try_lower_host_call_binding(call, &vm_name, out)?
                        {
                            self.bindings
                                .commit_local_binding(id, vm_name, is_const, hint, is_var);
                            continue;
                        }
                    }
                    let expr = self.lower_expr(inner)?;
                    let hint = self.infer_hint(&expr);
                    self.take_prelude_into(out);
                    (expr, hint)
                }
                None => (Expr::Null, ExprKindHint::Unknown),
            };

            self.bindings
                .commit_local_binding(id, vm_name.clone(), is_const, hint, is_var);
            out.push(Stmt::Let {
                name: vm_name,
                value,
            });
        }
        Ok(())
    }

    pub(super) fn lower_expr_stmt(
        &mut self,
        expr: &'a Expression<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        let expr = unwrap_ts_expr(expr);
        match expr {
            Expression::AssignmentExpression(assign) => self.lower_assignment_stmt(assign, out),
            Expression::UpdateExpression(upd) => self.lower_update_stmt(upd, out),
            Expression::CallExpression(call) => {
                if self.try_lower_host_call_stmt(call, None, out)? {
                    return Ok(());
                }
                let e = self.lower_expr(expr)?;
                let had_prelude = !self.prelude.is_empty();
                self.take_prelude_into(out);
                if !(had_prelude && is_discardable_expr(&e)) {
                    out.push(Stmt::Expr { expr: e });
                }
                Ok(())
            }
            Expression::SequenceExpression(seq) => {
                for item in &seq.expressions {
                    self.lower_expr_stmt(item, out)?;
                }
                Ok(())
            }
            other => {
                let e = self.lower_expr(other)?;
                let had_prelude = !self.prelude.is_empty();
                self.take_prelude_into(out);
                if !(had_prelude && is_discardable_expr(&e)) {
                    out.push(Stmt::Expr { expr: e });
                }
                Ok(())
            }
        }
    }

    fn lower_assignment_stmt(
        &mut self,
        assign: &'a AssignmentExpression<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        let target = self.resolve_assignment_target(&assign.left, assign.span)?;
        let target_name = target.vm_name().to_string();

        // Fast path for plain `x = ctx.exec(...)` etc.
        if assign.operator == AssignmentOperator::Assign {
            let rhs_inner = unwrap_ts_expr(&assign.right);
            if let Expression::CallExpression(call) = rhs_inner {
                if let Some(hint) = self.try_lower_host_call_assign(call, &target_name, out)? {
                    if target.is_local() {
                        self.bindings.set_hint(&target_name, hint);
                    }
                    return Ok(());
                }
            }
            let rhs = self.lower_expr(&assign.right)?;
            let hint = self.infer_hint(&rhs);
            self.take_prelude_into(out);
            if target.is_local() {
                self.bindings.set_hint(&target_name, hint);
            }
            out.push(Stmt::Set {
                name: target_name,
                value: rhs,
            });
            return Ok(());
        }

        // Short-circuiting logical compound assignments (`&&=`, `||=`, `??=`):
        // RHS (including its prelude/side effects) executes ONLY when the condition triggers.
        if matches!(
            assign.operator,
            AssignmentOperator::LogicalAnd
                | AssignmentOperator::LogicalOr
                | AssignmentOperator::LogicalNullish
        ) {
            let lhs = target.load_expr();
            let lhs_hint = self.infer_hint(&lhs);
            let (rhs, rhs_prelude) = self.lower_expr_with_prelude(&assign.right)?;
            let rhs_hint = self.infer_hint(&rhs);

            let cond = match assign.operator {
                AssignmentOperator::LogicalAnd => lhs,
                AssignmentOperator::LogicalOr => Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(lhs),
                },
                AssignmentOperator::LogicalNullish => Expr::Binary {
                    op: BinaryOp::Eq,
                    lhs: Box::new(lhs),
                    rhs: Box::new(Expr::Null),
                },
                _ => unreachable!(),
            };

            let mut branch = rhs_prelude;
            branch.push(Stmt::Set {
                name: target_name.clone(),
                value: rhs,
            });
            out.push(Stmt::If {
                cond,
                then_body: branch,
                else_body: Vec::new(),
            });

            if target.is_local() {
                let merged_hint = if lhs_hint == rhs_hint {
                    lhs_hint
                } else {
                    ExprKindHint::Unknown
                };
                self.bindings.set_hint(&target_name, merged_hint);
            }
            return Ok(());
        }

        // Arithmetic / bitwise compound assignments: preserve left-to-right evaluation when RHS
        // emits prelude statements.
        let (rhs, rhs_prelude) = self.lower_expr_with_prelude(&assign.right)?;
        let lhs = if rhs_prelude.is_empty() {
            target.load_expr()
        } else {
            let lhs_expr = target.load_expr();
            let lhs_hint = self.infer_hint(&lhs_expr);
            let lhs_tmp = self.bindings.fresh_tmp();
            self.bindings.set_hint(&lhs_tmp, lhs_hint);
            out.push(Stmt::Let {
                name: lhs_tmp.clone(),
                value: lhs_expr,
            });
            out.extend(rhs_prelude);
            Expr::var(lhs_tmp)
        };

        let bin_op = self.map_compound_assign_op(assign.operator, &lhs, &rhs, assign.span)?;
        let value = Expr::Binary {
            op: bin_op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        };
        let hint = self.infer_hint(&value);
        if target.is_local() {
            self.bindings.set_hint(&target_name, hint);
        }
        out.push(Stmt::Set {
            name: target_name,
            value,
        });
        Ok(())
    }

    fn lower_update_stmt(
        &mut self,
        upd: &'a UpdateExpression<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        let target = self.resolve_simple_assignment_target(&upd.argument, upd.span)?;
        let op = match upd.operator {
            UpdateOperator::Increment => BinaryOp::Add,
            UpdateOperator::Decrement => BinaryOp::Sub,
        };
        let lhs = target.load_expr();
        let name = target.vm_name().to_string();
        if target.is_local() {
            self.bindings.set_hint(&name, ExprKindHint::Int);
        }
        out.push(Stmt::Set {
            name,
            value: Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(Expr::int(1)),
            },
        });
        Ok(())
    }

    pub(super) fn resolve_simple_assignment_target(
        &self,
        target: &'a SimpleAssignmentTarget<'a>,
        span: Span,
    ) -> Result<AssignmentSlot, TsError> {
        match target {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                let vm_name = self.bindings.resolve_local_write(
                    id,
                    &self.ctx.captured_consts,
                    self.span(id.span),
                )?;
                Ok(AssignmentSlot::Local(vm_name))
            }
            SimpleAssignmentTarget::StaticMemberExpression(mem) => {
                self.resolve_static_member_target(mem)
            }
            SimpleAssignmentTarget::ComputedMemberExpression(mem) => {
                self.resolve_computed_member_target(mem)
            }
            SimpleAssignmentTarget::TSAsExpression(ts) => {
                self.resolve_expr_as_target(&ts.expression, span)
            }
            SimpleAssignmentTarget::TSSatisfiesExpression(ts) => {
                self.resolve_expr_as_target(&ts.expression, span)
            }
            SimpleAssignmentTarget::TSNonNullExpression(ts) => {
                self.resolve_expr_as_target(&ts.expression, span)
            }
            SimpleAssignmentTarget::TSTypeAssertion(ts) => {
                self.resolve_expr_as_target(&ts.expression, span)
            }
            _ => Err(self.err(
                span,
                "update operator (`++`/`--`) requires a variable identifier or `ctx.vars.<name>`",
            )),
        }
    }

    fn resolve_expr_as_target(
        &self,
        expr: &'a Expression<'a>,
        span: Span,
    ) -> Result<AssignmentSlot, TsError> {
        match unwrap_ts_expr(expr) {
            Expression::Identifier(id) => {
                let vm_name = self.bindings.resolve_local_write(
                    id,
                    &self.ctx.captured_consts,
                    self.span(id.span),
                )?;
                Ok(AssignmentSlot::Local(vm_name))
            }
            Expression::StaticMemberExpression(mem) => self.resolve_static_member_target(mem),
            Expression::ComputedMemberExpression(mem) => self.resolve_computed_member_target(mem),
            _ => Err(self.err(span, "unsupported assignment target in runtime VM code")),
        }
    }

    fn resolve_static_member_target(
        &self,
        mem: &'a oxc_ast::ast::StaticMemberExpression<'a>,
    ) -> Result<AssignmentSlot, TsError> {
        if self.bindings.is_ctx_ident(&mem.object) {
            if let Some(var_name) = builtin_prop_to_global_name(mem.property.name.as_str()) {
                let builtin = global_name_to_builtin_var(var_name)
                    .expect("builtin_prop_to_global_name maps to BuiltinVarSpec");
                return Ok(AssignmentSlot::Builtin {
                    global_name: var_name,
                    builtin,
                });
            }
            return Err(self.err(
                mem.span,
                format!(
                    "context property `ctx.{}` is not assignable",
                    mem.property.name.as_str()
                ),
            ));
        }
        if let Expression::StaticMemberExpression(parent) = unwrap_ts_expr(&mem.object) {
            if self.bindings.is_ctx_ident(&parent.object) && parent.property.name.as_str() == "vars"
            {
                let clean = self
                    .bindings
                    .validate_global_write(mem.property.name.as_str(), self.span(mem.span))?;
                return Ok(AssignmentSlot::Global(clean));
            }
        }
        Err(self.err(
            mem.span,
            "property assignment is only supported on `ctx.<prop>` or `ctx.vars.<name>`",
        ))
    }

    fn resolve_computed_member_target(
        &self,
        mem: &'a oxc_ast::ast::ComputedMemberExpression<'a>,
    ) -> Result<AssignmentSlot, TsError> {
        if let Expression::StaticMemberExpression(parent) = unwrap_ts_expr(&mem.object) {
            if self.bindings.is_ctx_ident(&parent.object) && parent.property.name.as_str() == "vars"
            {
                if let Some(key) = self.eval_compile_time_string(&mem.expression) {
                    let clean = self
                        .bindings
                        .validate_global_write(&key, self.span(mem.span))?;
                    return Ok(AssignmentSlot::Global(clean));
                }
            }
        }
        Err(self.err(
            mem.span,
            "computed property assignment is only supported on `ctx.vars[\"name\"]`",
        ))
    }

    fn resolve_assignment_target(
        &self,
        target: &'a AssignmentTarget<'a>,
        span: Span,
    ) -> Result<AssignmentSlot, TsError> {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let vm_name = self.bindings.resolve_local_write(
                    id,
                    &self.ctx.captured_consts,
                    self.span(id.span),
                )?;
                Ok(AssignmentSlot::Local(vm_name))
            }
            AssignmentTarget::StaticMemberExpression(mem) => self.resolve_static_member_target(mem),
            AssignmentTarget::ComputedMemberExpression(mem) => {
                self.resolve_computed_member_target(mem)
            }
            AssignmentTarget::TSAsExpression(ts) => {
                self.resolve_expr_as_target(&ts.expression, span)
            }
            AssignmentTarget::TSSatisfiesExpression(ts) => {
                self.resolve_expr_as_target(&ts.expression, span)
            }
            AssignmentTarget::TSNonNullExpression(ts) => {
                self.resolve_expr_as_target(&ts.expression, span)
            }
            AssignmentTarget::TSTypeAssertion(ts) => {
                self.resolve_expr_as_target(&ts.expression, span)
            }
            _ => Err(self.err(span, "unsupported assignment target in runtime VM code")),
        }
    }

    fn map_compound_assign_op(
        &self,
        op: AssignmentOperator,
        lhs: &Expr,
        rhs: &Expr,
        span: Span,
    ) -> Result<BinaryOp, TsError> {
        match op {
            AssignmentOperator::Addition => {
                if self.infer_hint(lhs) == ExprKindHint::Str
                    || self.infer_hint(rhs) == ExprKindHint::Str
                {
                    Ok(BinaryOp::Concat)
                } else {
                    Ok(BinaryOp::Add)
                }
            }
            AssignmentOperator::Subtraction => Ok(BinaryOp::Sub),
            AssignmentOperator::Multiplication => Ok(BinaryOp::Mul),
            AssignmentOperator::Division => Ok(BinaryOp::Div),
            AssignmentOperator::Remainder => Ok(BinaryOp::Mod),
            AssignmentOperator::BitwiseAnd => Ok(BinaryOp::BitAnd),
            AssignmentOperator::BitwiseOR => Ok(BinaryOp::BitOr),
            AssignmentOperator::BitwiseXOR => Ok(BinaryOp::BitXor),
            AssignmentOperator::ShiftLeft => Ok(BinaryOp::Shl),
            AssignmentOperator::ShiftRight => Ok(BinaryOp::Sar),
            AssignmentOperator::ShiftRightZeroFill => Ok(BinaryOp::Shr),
            _ => Err(self.err(
                span,
                format!("unsupported compound assignment operator `{}`", op.as_str()),
            )),
        }
    }

    fn lower_if(&mut self, if_stmt: &'a IfStatement<'a>, out: &mut Vec<Stmt>) -> Result<(), TsError> {
        let cond = self.lower_expr(&if_stmt.test)?;
        self.take_prelude_into(out);
        let then_body = self.lower_stmt_or_block(&if_stmt.consequent)?;
        let else_body = match &if_stmt.alternate {
            Some(alt) => self.lower_stmt_or_block(alt)?,
            None => Vec::new(),
        };
        out.push(Stmt::If {
            cond,
            then_body,
            else_body,
        });
        Ok(())
    }

    fn lower_for_of(
        &mut self,
        for_of: &'a ForOfStatement<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        if for_of.r#await {
            return Err(self.err(for_of.span, "`for await...of` is not supported in VM runtime"));
        }

        let iterable = self.lower_expr(&for_of.right)?;
        self.take_prelude_into(out);

        self.bindings.push_scope();
        let res = (|| -> Result<Stmt, TsError> {
            let (item_var, prepend_assign): (String, Option<Stmt>) = match &for_of.left {
                ForStatementLeft::VariableDeclaration(vd) => {
                    if vd.declarations.len() != 1 {
                        return Err(self.err(
                            vd.span,
                            "`for...of` must declare exactly one loop variable",
                        ));
                    }
                    let id = match &vd.declarations[0].id {
                        BindingPattern::BindingIdentifier(id) => id.as_ref(),
                        _ => {
                            return Err(self.err(
                                vd.declarations[0].id.span(),
                                "destructuring in `for...of` is not supported",
                            ));
                        }
                    };
                    let is_const = vd.kind == VariableDeclarationKind::Const;
                    let is_var = vd.kind == VariableDeclarationKind::Var;
                    if is_var {
                        if let Some(existing_vm) = self.bindings.lookup_existing_var(id) {
                            let tmp = self.bindings.fresh_tmp();
                            let assign = Stmt::Set {
                                name: existing_vm,
                                value: Expr::var(tmp.clone()),
                            };
                            (tmp, Some(assign))
                        } else {
                            let vm_name = self.bindings.reserve_binding_name(id.name.as_str());
                            self.bindings.commit_local_binding(
                                id,
                                vm_name.clone(),
                                false,
                                ExprKindHint::Unknown,
                                true,
                            );
                            (vm_name, None)
                        }
                    } else {
                        let vm_name = self.bindings.reserve_binding_name(id.name.as_str());
                        self.bindings.commit_local_binding(
                            id,
                            vm_name.clone(),
                            is_const,
                            ExprKindHint::Unknown,
                            false,
                        );
                        (vm_name, None)
                    }
                }
                ForStatementLeft::AssignmentTargetIdentifier(id) => {
                    let target_vm = self.bindings.resolve_local_write(
                        id,
                        &self.ctx.captured_consts,
                        self.span(id.span),
                    )?;
                    let tmp = self.bindings.fresh_tmp();
                    let assign = Stmt::Set {
                        name: target_vm,
                        value: Expr::var(tmp.clone()),
                    };
                    (tmp, Some(assign))
                }
                _ => {
                    return Err(self.err(for_of.span, "unsupported `for...of` target variable"));
                }
            };

            let mut body = Vec::new();
            if let Some(assign_stmt) = prepend_assign {
                body.push(assign_stmt);
            }
            body.extend(self.lower_stmt_or_block(&for_of.body)?);
            Ok(Stmt::ForEach {
                item_var,
                iterable,
                body,
            })
        })();
        self.bindings.pop_scope();

        out.push(res?);
        Ok(())
    }

    fn lower_for_loop(
        &mut self,
        for_stmt: &'a ForStatement<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        self.bindings.push_scope();
        let res = (|| -> Result<(), TsError> {
            if let Some(ref init) = for_stmt.init {
                match init {
                    ForStatementInit::VariableDeclaration(vd) => self.lower_var_decl(vd, out)?,
                    other => {
                        if let Some(e) = other.as_expression() {
                            self.lower_expr_stmt(e, out)?;
                        }
                    }
                }
            }

            let (has_test, cond, cond_prelude) = match &for_stmt.test {
                Some(test_expr) => {
                    let (c, pre) = self.lower_expr_with_prelude(test_expr)?;
                    (true, c, pre)
                }
                None => (false, Expr::bool(true), Vec::new()),
            };

            let mut body = self.lower_stmt_or_block(&for_stmt.body)?;
            let mut upd_stmts = Vec::new();
            if let Some(ref upd) = for_stmt.update {
                self.lower_expr_stmt(upd, &mut upd_stmts)?;
            }

            // Simple common case: no condition prelude and no `continue` requiring update dispatch.
            if cond_prelude.is_empty() && (upd_stmts.is_empty() || !contains_continue(&body)) {
                body.extend(upd_stmts);
                out.push(Stmt::While { cond, body });
                return Ok(());
            }

            // Condition has prelude, no update clause: evaluate prelude at loop head on every
            // iteration (including after `continue`) with zero AST duplication.
            if upd_stmts.is_empty() {
                let mut loop_body = cond_prelude;
                if has_test {
                    loop_body.push(Stmt::If {
                        cond: Expr::Unary {
                            op: UnaryOp::Not,
                            expr: Box::new(cond),
                        },
                        then_body: vec![Stmt::Break],
                        else_body: Vec::new(),
                    });
                }
                loop_body.extend(body);
                out.push(Stmt::While {
                    cond: Expr::bool(true),
                    body: loop_body,
                });
                return Ok(());
            }

            // General case: non-empty `update` with either condition prelude or `continue`.
            // Guard `update` with `__first` at the head of `while (true)` so `continue` jumps
            // directly to `update` -> `cond_prelude` -> `if (!cond) break` with single slot
            // allocation and zero statement duplication.
            let flag = self.bindings.fresh_tmp();
            out.push(Stmt::Let {
                name: flag.clone(),
                value: Expr::bool(true),
            });

            let mut loop_body = Vec::new();
            loop_body.push(Stmt::If {
                cond: Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(Expr::var(flag.clone())),
                },
                then_body: upd_stmts,
                else_body: Vec::new(),
            });
            loop_body.push(Stmt::Set {
                name: flag,
                value: Expr::bool(false),
            });
            loop_body.extend(cond_prelude);
            if has_test {
                loop_body.push(Stmt::If {
                    cond: Expr::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(cond),
                    },
                    then_body: vec![Stmt::Break],
                    else_body: Vec::new(),
                });
            }
            loop_body.extend(body);

            out.push(Stmt::While {
                cond: Expr::bool(true),
                body: loop_body,
            });
            Ok(())
        })();
        self.bindings.pop_scope();
        res
    }

    fn lower_while(
        &mut self,
        while_stmt: &'a WhileStatement<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        let (cond, cond_prelude) = self.lower_expr_with_prelude(&while_stmt.test)?;
        let body = self.lower_stmt_or_block(&while_stmt.body)?;
        if cond_prelude.is_empty() {
            out.push(Stmt::While { cond, body });
            return Ok(());
        }

        // Evaluate `cond_prelude` at the head of `while (true)` so every iteration — including
        // iterations resumed via `continue` — re-runs the prelude into the exact same VM slots.
        let mut loop_body = cond_prelude;
        loop_body.push(Stmt::If {
            cond: Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(cond),
            },
            then_body: vec![Stmt::Break],
            else_body: Vec::new(),
        });
        loop_body.extend(body);
        out.push(Stmt::While {
            cond: Expr::bool(true),
            body: loop_body,
        });
        Ok(())
    }

    fn lower_do_while(
        &mut self,
        dw: &'a oxc_ast::ast::DoWhileStatement<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        let body = self.lower_stmt_or_block(&dw.body)?;
        let (cond, cond_prelude) = self.lower_expr_with_prelude(&dw.test)?;

        let flag = self.bindings.fresh_tmp();
        out.push(Stmt::Let {
            name: flag.clone(),
            value: Expr::bool(true),
        });

        if cond_prelude.is_empty() {
            let mut loop_body = Vec::with_capacity(body.len() + 1);
            loop_body.push(Stmt::Set {
                name: flag.clone(),
                value: Expr::bool(false),
            });
            loop_body.extend(body);
            out.push(Stmt::While {
                cond: Expr::Binary {
                    op: BinaryOp::Or,
                    lhs: Box::new(Expr::var(flag)),
                    rhs: Box::new(cond),
                },
                body: loop_body,
            });
            return Ok(());
        }

        // Guard both `cond_prelude` and `cond` behind `!__first` so iteration 1 skips `test`
        // completely, while fallthrough AND `continue` both execute `cond_prelude` and exit
        // when `cond` is falsy.
        let mut check_body = cond_prelude;
        check_body.push(Stmt::If {
            cond: Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(cond),
            },
            then_body: vec![Stmt::Break],
            else_body: Vec::new(),
        });

        let mut loop_body = Vec::with_capacity(body.len() + 2);
        loop_body.push(Stmt::If {
            cond: Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(Expr::var(flag.clone())),
            },
            then_body: check_body,
            else_body: Vec::new(),
        });
        loop_body.push(Stmt::Set {
            name: flag,
            value: Expr::bool(false),
        });
        loop_body.extend(body);

        out.push(Stmt::While {
            cond: Expr::bool(true),
            body: loop_body,
        });
        Ok(())
    }

    fn lower_switch(
        &mut self,
        sw: &'a oxc_ast::ast::SwitchStatement<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        let disc = self.lower_expr(&sw.discriminant)?;
        self.take_prelude_into(out);

        let disc_tmp = self.bindings.fresh_tmp();
        let disc_hint = self.infer_hint(&disc);
        self.bindings.set_hint(&disc_tmp, disc_hint);
        out.push(Stmt::Let {
            name: disc_tmp.clone(),
            value: disc,
        });

        let hit_tmp = self.bindings.fresh_tmp();
        self.bindings.set_hint(&hit_tmp, ExprKindHint::Int);
        let mut default_idx: Option<usize> = None;
        for (i, case) in sw.cases.iter().enumerate() {
            if case.test.is_none() {
                default_idx = Some(i);
            }
        }
        out.push(Stmt::Let {
            name: hit_tmp.clone(),
            value: Expr::int(-1),
        });

        // Evaluate case tests sequentially in source order until the first strict match (`===`).
        for (i, case) in sw.cases.iter().enumerate() {
            if let Some(ref test_expr) = case.test {
                let (test_val, test_pre) = self.lower_expr_with_prelude(test_expr)?;
                let mut check_body = test_pre;
                check_body.push(Stmt::If {
                    cond: Expr::Binary {
                        op: BinaryOp::StrictEq,
                        lhs: Box::new(Expr::var(disc_tmp.clone())),
                        rhs: Box::new(test_val),
                    },
                    then_body: vec![Stmt::Set {
                        name: hit_tmp.clone(),
                        value: Expr::int(i as i64),
                    }],
                    else_body: Vec::new(),
                });
                out.push(Stmt::If {
                    cond: Expr::Binary {
                        op: BinaryOp::Eq,
                        lhs: Box::new(Expr::var(hit_tmp.clone())),
                        rhs: Box::new(Expr::int(-1)),
                    },
                    then_body: check_body,
                    else_body: Vec::new(),
                });
            }
        }
        if let Some(def_i) = default_idx {
            out.push(Stmt::If {
                cond: Expr::Binary {
                    op: BinaryOp::Eq,
                    lhs: Box::new(Expr::var(hit_tmp.clone())),
                    rhs: Box::new(Expr::int(-1)),
                },
                then_body: vec![Stmt::Set {
                    name: hit_tmp.clone(),
                    value: Expr::int(def_i as i64),
                }],
                else_body: Vec::new(),
            });
        }

        // Execute matching and fallthrough cases inside a single-iteration `while (true)` so
        // `break` exits the `switch` cleanly without disturbing outer loops.
        let active_tmp = self.bindings.fresh_tmp();
        self.bindings.set_hint(&active_tmp, ExprKindHint::Bool);
        let mut sw_body = vec![Stmt::Let {
            name: active_tmp.clone(),
            value: Expr::bool(false),
        }];

        self.bindings.push_scope();
        let res = (|| -> Result<(), TsError> {
            for (i, case) in sw.cases.iter().enumerate() {
                let stmts = self.lower_stmt_slice(&case.consequent)?;
                if contains_continue(&stmts) {
                    return Err(self.err(
                        case.span,
                        "`continue` directly inside a `switch` case targeting an outer loop is not supported in VM runtime; use `if`/`else if` inside the loop instead",
                    ));
                }
                let mut then_body = vec![Stmt::Set {
                    name: active_tmp.clone(),
                    value: Expr::bool(true),
                }];
                then_body.extend(stmts);
                sw_body.push(Stmt::If {
                    cond: Expr::Binary {
                        op: BinaryOp::Or,
                        lhs: Box::new(Expr::var(active_tmp.clone())),
                        rhs: Box::new(Expr::Binary {
                            op: BinaryOp::Eq,
                            lhs: Box::new(Expr::var(hit_tmp.clone())),
                            rhs: Box::new(Expr::int(i as i64)),
                        }),
                    },
                    then_body,
                    else_body: Vec::new(),
                });
            }
            Ok(())
        })();
        self.bindings.pop_scope();
        res?;

        sw_body.push(Stmt::Break);
        out.push(Stmt::While {
            cond: Expr::bool(true),
            body: sw_body,
        });
        Ok(())
    }

    fn lower_try(
        &mut self,
        try_stmt: &'a TryStatement<'a>,
        out: &mut Vec<Stmt>,
    ) -> Result<(), TsError> {
        if let Some(ref fin) = try_stmt.finalizer {
            return Err(self.err(
                fin.span,
                "`try...finally` is not supported in runtime VM code; use `try...catch` or run cleanup explicitly on each exit path",
            ));
        }

        let try_body = self.lower_block_stmts(&try_stmt.block.body)?;
        let (catch_var, catch_body) = match &try_stmt.handler {
            Some(handler) => {
                self.bindings.push_scope();
                let res = (|| -> Result<(Option<String>, Vec<Stmt>), TsError> {
                    let var = match &handler.param {
                        Some(param) => match &param.pattern {
                            BindingPattern::BindingIdentifier(id) => {
                                let vm_name = self.bindings.reserve_binding_name(id.name.as_str());
                                self.bindings.commit_local_binding(
                                    id,
                                    vm_name.clone(),
                                    false,
                                    ExprKindHint::Unknown,
                                    false,
                                );
                                Some(vm_name)
                            }
                            _ => {
                                return Err(self.err(
                                    param.span,
                                    "destructuring catch parameters are not supported",
                                ));
                            }
                        },
                        None => None,
                    };
                    let body = self.lower_stmt_slice(&handler.body.body)?;
                    Ok((var, body))
                })();
                self.bindings.pop_scope();
                res?
            }
            None => (None, Vec::new()),
        };

        out.push(Stmt::Try {
            try_body,
            catch_var,
            catch_body,
        });
        Ok(())
    }

    fn lower_throw_arg(&mut self, expr: &'a Expression<'a>) -> Result<Expr, TsError> {
        let inner = unwrap_ts_expr(expr);
        // Support `throw new Error("msg")` -> `Stmt::Throw { value: Expr::Str("msg") }`
        if let Expression::NewExpression(new_expr) = inner {
            if let Expression::Identifier(id) = unwrap_ts_expr(&new_expr.callee) {
                if id.name.as_str() == "Error" && !self.bindings.is_local_ident(id) {
                    if let Some(first) = new_expr.arguments.first() {
                        if let Some(arg_expr) = first.as_expression() {
                            return self.lower_expr(arg_expr);
                        }
                    }
                    return Ok(Expr::str("Error"));
                }
            }
        }
        self.lower_expr(inner)
    }
}

fn is_discardable_expr(expr: &Expr) -> bool {
    match expr {
        e if is_pure_literal(e) => true,
        Expr::Var { name } => name.starts_with("__rsis_tmp_"),
        _ => false,
    }
}

fn contains_continue(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Continue => return true,
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                if contains_continue(then_body) || contains_continue(else_body) {
                    return true;
                }
            }
            Stmt::Try {
                try_body,
                catch_body,
                ..
            } if contains_continue(try_body) || contains_continue(catch_body) => {
                return true;
            }
            _ => {}
        }
    }
    false
}
