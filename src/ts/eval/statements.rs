//! Compile-time declarations, pattern binding, and control flow with proper exception vs fatal
//! error separation and strict labeled-jump rejection.

use std::collections::HashSet;

use indexmap::IndexMap;
use oxc_ast::ast::{
    BindingPattern, ForOfStatement, ForStatement, ForStatementInit, ForStatementLeft, Statement,
    TSEnumDeclaration, TSEnumMemberName, VariableDeclaration, VariableDeclarationKind,
};
use oxc_span::GetSpan;

use super::bindings::SetBindingResult;
use super::{ClosureFn, ControlFlow, EvalEngine, EvalErr, EvalValue, FnAst, ModuleId, ScopeId};
use crate::ts::error::TsError;
use crate::ts::lower::{string_lit_text, template_quasi_text};

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn eval_ts_enum(
        &mut self,
        mid: ModuleId,
        en: &'a TSEnumDeclaration<'a>,
        env: ScopeId,
    ) -> Result<(String, EvalValue<'a>), EvalErr<'a>> {
        let mut obj = IndexMap::new();
        let mut next_num: Option<f64> = Some(0.0);
        for member in &en.body.members {
            let key = match &member.id {
                TSEnumMemberName::Identifier(id) => id.name.as_str().to_string(),
                TSEnumMemberName::String(s) => string_lit_text(s),
                TSEnumMemberName::ComputedString(s) => string_lit_text(s),
                TSEnumMemberName::ComputedTemplateString(tpl) if tpl.expressions.is_empty() => {
                    tpl.quasis.iter().map(template_quasi_text).collect()
                }
                _ => {
                    return Err(TsError::eval(
                        self.span(mid, member.span),
                        "unsupported computed enum member name",
                    )
                    .into());
                }
            };
            let val = match &member.initializer {
                Some(init) => {
                    let v = self.eval_expr(mid, init, env)?;
                    if let EvalValue::Number(n) = v {
                        next_num = Some(n + 1.0);
                    } else {
                        next_num = None;
                    }
                    v
                }
                None => {
                    let n = next_num.ok_or_else(|| {
                        TsError::eval(
                            self.span(mid, member.span),
                            "enum member must have initializer after string member",
                        )
                    })?;
                    next_num = Some(n + 1.0);
                    EvalValue::Number(n)
                }
            };
            obj.insert(key, val);
        }
        Ok((en.id.name.as_str().to_string(), EvalValue::object(obj)))
    }

    pub(super) fn eval_stmt_slice(
        &mut self,
        mid: ModuleId,
        stmts: &'a [Statement<'a>],
        env: ScopeId,
    ) -> Result<ControlFlow<'a>, EvalErr<'a>> {
        for stmt in stmts {
            let cf = self.eval_stmt(mid, stmt, env)?;
            if !matches!(cf, ControlFlow::None) {
                return Ok(cf);
            }
        }
        Ok(ControlFlow::None)
    }

    pub(super) fn eval_stmt(
        &mut self,
        mid: ModuleId,
        stmt: &'a Statement<'a>,
        env: ScopeId,
    ) -> Result<ControlFlow<'a>, EvalErr<'a>> {
        self.bump_step(mid, stmt.span())?;
        match stmt {
            Statement::EmptyStatement(_)
            | Statement::TSTypeAliasDeclaration(_)
            | Statement::TSInterfaceDeclaration(_)
            | Statement::TSNamespaceDeclaration(_)
            | Statement::TSGlobalDeclaration(_)
            | Statement::TSExternalModuleDeclaration(_) => Ok(ControlFlow::None),
            Statement::BlockStatement(block) => {
                let env = self.bindings.child(env);
                self.eval_stmt_slice(mid, &block.body, env)
            }
            Statement::VariableDeclaration(vd) => {
                self.eval_var_decl(mid, vd, env)?;
                Ok(ControlFlow::None)
            }
            Statement::FunctionDeclaration(f) => {
                if f.body.is_some() {
                    if let Some(ref id) = f.id {
                        self.bindings.define(
                            env,
                            id.name.as_str(),
                            EvalValue::Function(Box::new(ClosureFn {
                                module_id: mid,
                                ast: FnAst::Function(f),
                                env,
                                span: f.span,
                            })),
                        );
                    }
                }
                Ok(ControlFlow::None)
            }
            Statement::TSEnumDeclaration(en) => {
                let (name, val) = self.eval_ts_enum(mid, en, env)?;
                self.bindings.define(env, name, val);
                Ok(ControlFlow::None)
            }
            Statement::ExpressionStatement(es) => {
                let _ = self.eval_expr(mid, &es.expression, env)?;
                Ok(ControlFlow::None)
            }
            Statement::IfStatement(ifs) => {
                let cond = self.eval_expr(mid, &ifs.test, env)?;
                if cond.is_truthy() {
                    self.eval_stmt(mid, &ifs.consequent, env)
                } else if let Some(ref alt) = ifs.alternate {
                    self.eval_stmt(mid, alt, env)
                } else {
                    Ok(ControlFlow::None)
                }
            }
            Statement::ReturnStatement(ret) => {
                let val = match &ret.argument {
                    Some(arg) => self.eval_expr(mid, arg, env)?,
                    None => EvalValue::Undefined,
                };
                Ok(ControlFlow::Return(val))
            }
            Statement::BreakStatement(brk) => {
                if brk.label.is_some() {
                    return Err(TsError::eval(
                        self.span(mid, brk.span),
                        "labeled `break` is not supported during compile-time evaluation",
                    )
                    .into());
                }
                Ok(ControlFlow::Break)
            }
            Statement::ContinueStatement(cont) => {
                if cont.label.is_some() {
                    return Err(TsError::eval(
                        self.span(mid, cont.span),
                        "labeled `continue` is not supported during compile-time evaluation",
                    )
                    .into());
                }
                Ok(ControlFlow::Continue)
            }
            Statement::LabeledStatement(lbl) => Err(TsError::eval(
                self.span(mid, lbl.span),
                "labeled statements are not supported during compile-time evaluation",
            )
            .into()),
            Statement::WhileStatement(ws) => {
                while self.eval_expr(mid, &ws.test, env)?.is_truthy() {
                    self.bump_step(mid, ws.span)?;
                    match self.eval_stmt(mid, &ws.body, env)? {
                        ControlFlow::None | ControlFlow::Continue => {}
                        ControlFlow::Break => break,
                        ret @ ControlFlow::Return(_) => return Ok(ret),
                    }
                }
                Ok(ControlFlow::None)
            }
            Statement::DoWhileStatement(dw) => {
                loop {
                    self.bump_step(mid, dw.span)?;
                    match self.eval_stmt(mid, &dw.body, env)? {
                        ControlFlow::None | ControlFlow::Continue => {}
                        ControlFlow::Break => break,
                        ret @ ControlFlow::Return(_) => return Ok(ret),
                    }
                    if !self.eval_expr(mid, &dw.test, env)?.is_truthy() {
                        break;
                    }
                }
                Ok(ControlFlow::None)
            }
            Statement::SwitchStatement(sw) => {
                let disc = self.eval_expr(mid, &sw.discriminant, env)?;
                let switch_env = self.bindings.child(env);
                let mut matched_idx: Option<usize> = None;
                let mut default_idx: Option<usize> = None;
                for (i, case) in sw.cases.iter().enumerate() {
                    match &case.test {
                        Some(test_expr) => {
                            let test_val = self.eval_expr(mid, test_expr, switch_env)?;
                            if disc.strict_eq(&test_val) {
                                matched_idx = Some(i);
                                break;
                            }
                        }
                        None => {
                            default_idx = Some(i);
                        }
                    }
                }
                if let Some(start) = matched_idx.or(default_idx) {
                    for case in &sw.cases[start..] {
                        match self.eval_stmt_slice(mid, &case.consequent, switch_env)? {
                            ControlFlow::None => {}
                            ControlFlow::Break => break,
                            cf @ (ControlFlow::Return(_) | ControlFlow::Continue) => {
                                return Ok(cf);
                            }
                        }
                    }
                }
                Ok(ControlFlow::None)
            }
            Statement::ForOfStatement(fo) => self.eval_for_of(mid, fo, env),
            Statement::ForStatement(fs) => self.eval_for_stmt(mid, fs, env),
            Statement::ThrowStatement(th) => {
                let val = self.eval_expr(mid, &th.argument, env)?;
                Err(EvalErr::thrown(self.span(mid, th.span), val))
            }
            Statement::TryStatement(ts) => {
                let res = {
                    let try_env = self.bindings.child(env);
                    self.eval_stmt_slice(mid, &ts.block.body, try_env)
                };
                let outcome = match res {
                    Ok(cf) => Ok(cf),
                    Err(EvalErr::Throw { value, span }) => {
                        if let Some(ref handler) = ts.handler {
                            let catch_env = self.bindings.child(env);
                            if let Some(ref param) = handler.param {
                                self.bind_pattern(mid, &param.pattern, value, catch_env)?;
                            }
                            self.eval_stmt_slice(mid, &handler.body.body, catch_env)
                        } else {
                            Err(EvalErr::Throw { value, span })
                        }
                    }
                    // Never allow `try/catch` to swallow step limits, recursion limits, I/O errors,
                    // or cyclic imports.
                    Err(fatal @ EvalErr::Fatal(_)) => Err(fatal),
                };
                if let Some(ref fin) = ts.finalizer {
                    let fin_env = self.bindings.child(env);
                    let flow = self.eval_stmt_slice(mid, &fin.body, fin_env)?;
                    if !matches!(flow, ControlFlow::None) {
                        return Ok(flow);
                    }
                }
                outcome
            }
            other => Err(TsError::eval(
                self.span(mid, other.span()),
                "unsupported statement during compile-time config evaluation",
            )
            .into()),
        }
    }

    fn eval_var_decl(
        &mut self,
        mid: ModuleId,
        vd: &'a VariableDeclaration<'a>,
        env: ScopeId,
    ) -> Result<(), EvalErr<'a>> {
        let is_const = vd.kind == VariableDeclarationKind::Const;
        for declarator in &vd.declarations {
            let val = match &declarator.init {
                Some(init) => self.eval_expr(mid, init, env)?,
                None => EvalValue::Undefined,
            };
            self.bind_pattern_with_kind(mid, &declarator.id, val, env, is_const)?;
        }
        Ok(())
    }

    fn eval_for_of(
        &mut self,
        mid: ModuleId,
        fo: &'a ForOfStatement<'a>,
        env: ScopeId,
    ) -> Result<ControlFlow<'a>, EvalErr<'a>> {
        let iter_val = self.eval_expr(mid, &fo.right, env)?;
        let items: Vec<EvalValue<'a>> = match iter_val {
            EvalValue::Array(arr_rc) => arr_rc.borrow().items.clone(),
            EvalValue::String(s) => s
                .chars()
                .map(|c| EvalValue::String(c.to_string()))
                .collect(),
            _ => {
                return Err(TsError::eval(
                    self.span(mid, fo.right.span()),
                    "`for...of` requires an array or string value",
                )
                .into());
            }
        };

        for item in items {
            self.bump_step(mid, fo.span)?;
            let iter_env = self.bindings.child(env);
            match &fo.left {
                ForStatementLeft::VariableDeclaration(vd) => {
                    let is_const = vd.kind == VariableDeclarationKind::Const;
                    if let Some(d) = vd.declarations.first() {
                        self.bind_pattern_with_kind(mid, &d.id, item, iter_env, is_const)?;
                    }
                }
                ForStatementLeft::AssignmentTargetIdentifier(id) => {
                    match self.bindings.set_existing(iter_env, id.name.as_str(), item) {
                        SetBindingResult::Updated => {}
                        SetBindingResult::IsConst => {
                            return Err(TsError::eval(
                                self.span(mid, id.span),
                                format!(
                                    "cannot reassign `const` variable `{}` in `for...of`",
                                    id.name.as_str()
                                ),
                            )
                            .into());
                        }
                        SetBindingResult::NotFound => {
                            return Err(TsError::eval(
                                self.span(mid, id.span),
                                format!(
                                    "cannot assign to undeclared identifier `{}` in `for...of`",
                                    id.name.as_str()
                                ),
                            )
                            .into());
                        }
                    }
                }
                _ => {
                    return Err(TsError::eval(
                        self.span(mid, fo.span),
                        "unsupported `for...of` target",
                    )
                    .into());
                }
            }
            match self.eval_stmt(mid, &fo.body, iter_env)? {
                ControlFlow::None | ControlFlow::Continue => {}
                ControlFlow::Break => break,
                ret @ ControlFlow::Return(_) => return Ok(ret),
            }
        }
        Ok(ControlFlow::None)
    }

    fn eval_for_stmt(
        &mut self,
        mid: ModuleId,
        fs: &'a ForStatement<'a>,
        env: ScopeId,
    ) -> Result<ControlFlow<'a>, EvalErr<'a>> {
        let loop_env = self.bindings.child(env);
        if let Some(ref init) = fs.init {
            match init {
                ForStatementInit::VariableDeclaration(vd) => {
                    self.eval_var_decl(mid, vd, loop_env)?;
                }
                other => {
                    if let Some(e) = other.as_expression() {
                        let _ = self.eval_expr(mid, e, loop_env)?;
                    }
                }
            }
        }
        loop {
            self.bump_step(mid, fs.span)?;
            if let Some(ref test) = fs.test {
                if !self.eval_expr(mid, test, loop_env)?.is_truthy() {
                    break;
                }
            }
            match self.eval_stmt(mid, &fs.body, loop_env)? {
                ControlFlow::None | ControlFlow::Continue => {}
                ControlFlow::Break => break,
                ret @ ControlFlow::Return(_) => return Ok(ret),
            }
            if let Some(ref upd) = fs.update {
                let _ = self.eval_expr(mid, upd, loop_env)?;
            }
        }
        Ok(ControlFlow::None)
    }

    pub(super) fn bind_pattern(
        &mut self,
        mid: ModuleId,
        pat: &'a BindingPattern<'a>,
        val: EvalValue<'a>,
        env: ScopeId,
    ) -> Result<(), EvalErr<'a>> {
        self.bind_pattern_with_kind(mid, pat, val, env, false)
    }

    pub(super) fn bind_pattern_with_kind(
        &mut self,
        mid: ModuleId,
        pat: &'a BindingPattern<'a>,
        val: EvalValue<'a>,
        env: ScopeId,
        is_const: bool,
    ) -> Result<(), EvalErr<'a>> {
        let mut dummy = Vec::new();
        self.bind_pattern_collect_with_kind(mid, pat, val, env, is_const, &mut dummy)
    }

    pub(super) fn bind_pattern_collect_with_kind(
        &mut self,
        mid: ModuleId,
        pat: &'a BindingPattern<'a>,
        val: EvalValue<'a>,
        env: ScopeId,
        is_const: bool,
        out: &mut Vec<(String, EvalValue<'a>)>,
    ) -> Result<(), EvalErr<'a>> {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                let name = id.name.as_str().to_string();
                self.bindings
                    .define_with_kind(env, &name, val.clone(), is_const);
                out.push((name, val));
                Ok(())
            }
            BindingPattern::AssignmentPattern(ap) => {
                let effective = if matches!(val, EvalValue::Undefined) {
                    self.eval_expr(mid, &ap.right, env)?
                } else {
                    val
                };
                self.bind_pattern_collect_with_kind(mid, &ap.left, effective, env, is_const, out)
            }
            BindingPattern::ArrayPattern(arr_pat) => {
                let arr = match val {
                    EvalValue::Array(a) => a.borrow().items.clone(),
                    _ => Vec::new(),
                };
                for (i, el) in arr_pat.elements.iter().enumerate() {
                    if let Some(bp) = el.as_binding_pattern() {
                        let v = arr.get(i).cloned().unwrap_or(EvalValue::Undefined);
                        self.bind_pattern_collect_with_kind(mid, bp, v, env, is_const, out)?;
                    }
                }
                if let Some(r) = &arr_pat.rest {
                    let tail = if arr_pat.elements.len() < arr.len() {
                        arr[arr_pat.elements.len()..].to_vec()
                    } else {
                        Vec::new()
                    };
                    self.bind_pattern_collect_with_kind(
                        mid,
                        &r.argument,
                        EvalValue::array(tail),
                        env,
                        is_const,
                        out,
                    )?;
                }
                Ok(())
            }
            BindingPattern::ObjectPattern(obj_pat) => {
                let map = match val {
                    EvalValue::Object(m) => m.borrow().entries.clone(),
                    _ => IndexMap::new(),
                };
                let mut used = HashSet::new();
                for prop in &obj_pat.properties {
                    let key = self.eval_property_key(mid, &prop.key, env)?;
                    used.insert(key.clone());
                    let v = map.get(&key).cloned().unwrap_or(EvalValue::Undefined);
                    self.bind_pattern_collect_with_kind(mid, &prop.value, v, env, is_const, out)?;
                }
                if let Some(r) = &obj_pat.rest {
                    let mut rem = IndexMap::new();
                    for (k, v) in map {
                        if !used.contains(&k) {
                            rem.insert(k, v);
                        }
                    }
                    self.bind_pattern_collect_with_kind(
                        mid,
                        &r.argument,
                        EvalValue::object(rem),
                        env,
                        is_const,
                        out,
                    )?;
                }
                Ok(())
            }
        }
    }
}
