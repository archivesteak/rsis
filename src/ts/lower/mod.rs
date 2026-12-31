//! Modular runtime VM lowering for JavaScript / TypeScript callbacks, sections, pages, and
//! `nsDialogs` handlers.

mod ast_utils;
mod bindings;
mod control_flow;
mod expr;
mod host_api;

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{ArrowFunctionBody, ArrowFunctionExpression, Expression, Function};
use oxc_semantic::{ScopeId, Scoping};
use oxc_span::Span;

use crate::spec::{Expr, SpecFunction, Stmt};
use crate::ts::error::{TsError, TsSpan};

pub(crate) use ast_utils::{
    property_key_static_name, string_lit_text, template_quasi_text, unwrap_ts_expr,
};
use bindings::{extract_params, BindingEnv, ExtractedParams};

/// Maximum expression / statement recursion depth during runtime VM lowering.
pub(super) const MAX_LOWER_DEPTH: usize = 96;

/// Context passed into [`lower_function_body`] / [`lower_arrow_body`].
#[derive(Debug, Clone)]
pub struct LowerContext<'a> {
    /// Display file name for `file:line:col` diagnostics.
    pub file: &'a str,
    /// Full source text of `file` for span-to-line/col resolution.
    pub source: &'a str,
    /// Parameter name bound to `InstallContext` (e.g. `"ctx"`), if any.
    pub ctx_param: Option<String>,
    /// When `true`, direct calls like `dlg.create(...)` on `ctx_param` are also recognized as `nsDialogs`.
    pub allow_direct_nsdialogs: bool,
    /// Compile-time constants captured from enclosing TS/JS scopes (inlined into `Expr` literals).
    pub captured_consts: HashMap<String, serde_json::Value>,
    /// User-defined runtime VM functions in the same installer/uninstaller module (lowercase -> canonical name).
    pub known_vm_functions: HashMap<String, String>,
    /// Lowercase names of VM functions whose JS definition accepted `ctx` as parameter 0.
    pub vm_fn_takes_ctx: HashSet<String>,
    /// Optional Oxc semantic scoping table for exact lexical symbol resolution.
    pub scoping: Option<&'a Scoping>,
    /// Declared global variable names (lowercase, without leading `$`) from `variables`,
    /// `ui.startMenu`, `ui.pages`, and `uninstall.pages`.
    pub declared_globals: HashSet<String>,
}

/// Lowered function/arrow body: `(runtime_params, statements, synthesized_inline_callbacks)`.
pub type LoweredBodyWithSynth = (Vec<String>, Vec<Stmt>, Vec<SpecFunction>);

/// Lower a JS/TS `function` declaration or expression body into `(runtime_params, Vec<Stmt>)`.
pub fn lower_function_body<'a, 'c>(
    func: &'a Function<'a>,
    ctx: &'c LowerContext<'c>,
    strip_leading_ctx: bool,
) -> Result<(Vec<String>, Vec<Stmt>), TsError> {
    let (params, stmts, _) = lower_function_body_with_synth(func, ctx, strip_leading_ctx)?;
    Ok((params, stmts))
}

/// Lower a JS/TS `function` body, also returning any inline synthesized callback functions
/// (e.g. from `ctx.nsDialogs.onClick(btn, (ctx) => { ... })`).
pub fn lower_function_body_with_synth<'a, 'c>(
    func: &'a Function<'a>,
    ctx: &'c LowerContext<'c>,
    strip_leading_ctx: bool,
) -> Result<LoweredBodyWithSynth, TsError> {
    lower_function_body_with_synth_ids(func, ctx, strip_leading_ctx, None, None)
}

/// Like [`lower_function_body_with_synth`], with explicit module ID and shared monotonic
/// counter so inline synthesized callback names are globally unique across modules.
pub fn lower_function_body_with_synth_ids<'a, 'c>(
    func: &'a Function<'a>,
    ctx: &'c LowerContext<'c>,
    strip_leading_ctx: bool,
    module_id: Option<usize>,
    synth_fn_counter: Option<&'c Cell<usize>>,
) -> Result<LoweredBodyWithSynth, TsError> {
    lower_function_body_with_synth_ids_scoped(
        func,
        ctx,
        strip_leading_ctx,
        module_id,
        synth_fn_counter,
        &[],
    )
}

pub(super) fn lower_function_body_with_synth_ids_scoped<'a, 'c>(
    func: &'a Function<'a>,
    ctx: &'c LowerContext<'c>,
    strip_leading_ctx: bool,
    module_id: Option<usize>,
    synth_fn_counter: Option<&'c Cell<usize>>,
    enclosing_fn_scopes: &[ScopeId],
) -> Result<LoweredBodyWithSynth, TsError> {
    if func.r#async || func.generator {
        return Err(TsError::lower(
            TsSpan::from_span(ctx.file, ctx.source, func.span),
            "async and generator functions are not supported in runtime installer callbacks",
        ));
    }
    let body = func.body.as_deref().ok_or_else(|| {
        TsError::lower(
            TsSpan::from_span(ctx.file, ctx.source, func.span),
            "function declaration has no body",
        )
    })?;

    let extracted = extract_params(&func.params, ctx, strip_leading_ctx)?;
    let (mut lowerer, runtime_params) = FnLowerer::new(
        ctx,
        func.scope_id.get(),
        enclosing_fn_scopes,
        &extracted,
        module_id,
        synth_fn_counter,
    );
    let mut stmts = Vec::new();
    lowerer.bindings.hoist_function_vars(&mut stmts);
    stmts.extend(lowerer.lower_stmt_slice(&body.statements)?);
    Ok((runtime_params, stmts, lowerer.synth_fns))
}

/// Lower a JS/TS arrow function body into `(runtime_params, Vec<Stmt>)`.
pub fn lower_arrow_body<'a, 'c>(
    arrow: &'a ArrowFunctionExpression<'a>,
    ctx: &'c LowerContext<'c>,
    strip_leading_ctx: bool,
) -> Result<(Vec<String>, Vec<Stmt>), TsError> {
    let (params, stmts, _) = lower_arrow_body_with_synth(arrow, ctx, strip_leading_ctx)?;
    Ok((params, stmts))
}

/// Lower a JS/TS arrow function body, also returning any inline synthesized callback functions.
pub fn lower_arrow_body_with_synth<'a, 'c>(
    arrow: &'a ArrowFunctionExpression<'a>,
    ctx: &'c LowerContext<'c>,
    strip_leading_ctx: bool,
) -> Result<LoweredBodyWithSynth, TsError> {
    lower_arrow_body_with_synth_ids(arrow, ctx, strip_leading_ctx, None, None)
}

/// Like [`lower_arrow_body_with_synth`], with explicit module ID and shared monotonic counter.
pub fn lower_arrow_body_with_synth_ids<'a, 'c>(
    arrow: &'a ArrowFunctionExpression<'a>,
    ctx: &'c LowerContext<'c>,
    strip_leading_ctx: bool,
    module_id: Option<usize>,
    synth_fn_counter: Option<&'c Cell<usize>>,
) -> Result<LoweredBodyWithSynth, TsError> {
    lower_arrow_body_with_synth_ids_scoped(
        arrow,
        ctx,
        strip_leading_ctx,
        module_id,
        synth_fn_counter,
        &[],
    )
}

pub(super) fn lower_arrow_body_with_synth_ids_scoped<'a, 'c>(
    arrow: &'a ArrowFunctionExpression<'a>,
    ctx: &'c LowerContext<'c>,
    strip_leading_ctx: bool,
    module_id: Option<usize>,
    synth_fn_counter: Option<&'c Cell<usize>>,
    enclosing_fn_scopes: &[ScopeId],
) -> Result<LoweredBodyWithSynth, TsError> {
    if arrow.r#async {
        return Err(TsError::lower(
            TsSpan::from_span(ctx.file, ctx.source, arrow.span),
            "async arrow functions are not supported in runtime installer callbacks",
        ));
    }

    let extracted = extract_params(&arrow.params, ctx, strip_leading_ctx)?;
    let (mut lowerer, runtime_params) = FnLowerer::new(
        ctx,
        arrow.scope_id.get(),
        enclosing_fn_scopes,
        &extracted,
        module_id,
        synth_fn_counter,
    );
    let stmts = match &arrow.body {
        ArrowFunctionBody::FunctionBody(body) => {
            let mut out = Vec::new();
            lowerer.bindings.hoist_function_vars(&mut out);
            out.extend(lowerer.lower_stmt_slice(&body.statements)?);
            out
        }
        other => {
            let expr = other.as_expression().ok_or_else(|| {
                TsError::lower(
                    TsSpan::from_span(ctx.file, ctx.source, arrow.span),
                    "unsupported arrow function body",
                )
            })?;
            lowerer.lower_expr_as_body(expr)?
        }
    };
    Ok((runtime_params, stmts, lowerer.synth_fns))
}

struct FnLowerer<'a, 'c> {
    ctx: &'c LowerContext<'c>,
    bindings: BindingEnv<'c>,
    enclosing_fn_scopes: Vec<ScopeId>,
    /// Statements hoisted out of sub-expressions (e.g. `ctx.exec(...)`, `a ? b : c`, `a && b`).
    prelude: Vec<Stmt>,
    /// Inline runtime functions synthesized for `ctx.nsDialogs.onClick(btn, (ctx) => ...)` etc.
    synth_fns: Vec<SpecFunction>,
    module_id: Option<usize>,
    synth_fn_counter: Option<&'c Cell<usize>>,
    local_synth_counter: usize,
    depth: usize,
    _ast_marker: std::marker::PhantomData<&'a ()>,
}

impl<'a, 'c> FnLowerer<'a, 'c> {
    fn new(
        ctx: &'c LowerContext<'c>,
        fn_scope_id: Option<ScopeId>,
        enclosing_fn_scopes: &[ScopeId],
        extracted: &ExtractedParams<'a>,
        module_id: Option<usize>,
        synth_fn_counter: Option<&'c Cell<usize>>,
    ) -> (Self, Vec<String>) {
        let (bindings, runtime_params) =
            BindingEnv::new(ctx, fn_scope_id, enclosing_fn_scopes, extracted);
        let lowerer = Self {
            ctx,
            bindings,
            enclosing_fn_scopes: enclosing_fn_scopes.to_vec(),
            prelude: Vec::new(),
            synth_fns: Vec::new(),
            module_id,
            synth_fn_counter,
            local_synth_counter: 0,
            depth: 0,
            _ast_marker: std::marker::PhantomData,
        };
        (lowerer, runtime_params)
    }

    fn nested_enclosing_fn_scopes(&self) -> Vec<ScopeId> {
        let mut scopes = self.enclosing_fn_scopes.clone();
        if let Some(cur) = self.bindings.fn_scope_id() {
            scopes.push(cur);
        }
        scopes
    }

    fn next_synth_cb_name(&mut self, span_start: u32) -> String {
        let seq = match self.synth_fn_counter {
            Some(c) => {
                let id = c.get();
                c.set(id + 1);
                id
            }
            None => {
                let id = self.local_synth_counter;
                self.local_synth_counter += 1;
                id
            }
        };
        match self.module_id {
            Some(mid) => format!("__ts_nsd_cb_m{mid}_{span_start}_{seq}"),
            None => format!("__ts_nsd_cb_{span_start}_{seq}"),
        }
    }

    /// Snapshot earlier non-literal expressions into fresh temp slots before flushing
    /// `val_prelude` into `self.prelude`, preserving left-to-right JS evaluation order.
    fn snapshot_exprs_for_prelude(&mut self, prior: &mut [Expr], val_prelude: Vec<Stmt>) {
        if val_prelude.is_empty() {
            return;
        }
        for prev in prior {
            if !ast_utils::is_pure_literal(prev) {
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

    fn span(&self, span: Span) -> TsSpan {
        TsSpan::from_span(self.ctx.file, self.ctx.source, span)
    }

    fn err(&self, span: Span, msg: impl Into<String>) -> TsError {
        TsError::lower(self.span(span), msg)
    }

    fn take_prelude_into(&mut self, out: &mut Vec<Stmt>) {
        if !self.prelude.is_empty() {
            out.append(&mut self.prelude);
        }
    }

    /// Lower `expr` in an isolated prelude buffer so its side effects/hoisted statements remain
    /// branch-local (used by `&&`, `||`, `??`, `?:`, compound assignments, and loop conditions).
    fn lower_expr_with_prelude(
        &mut self,
        expr: &'a Expression<'a>,
    ) -> Result<(Expr, Vec<Stmt>), TsError> {
        let saved = std::mem::take(&mut self.prelude);
        let res = self.lower_expr(expr);
        let isolated = std::mem::replace(&mut self.prelude, saved);
        res.map(|e| (e, isolated))
    }
}
