//! Lexical scoping, Oxc symbol-ID binding resolution, case-safe VM slot allocation,
//! capture disambiguation, and explicit `ctx.vars` global validation.

use std::collections::{HashMap, HashSet};

use nsi_rs::ir::variable::BuiltinVar;
use oxc_ast::ast::{
    BindingIdentifier, BindingPattern, Expression, FormalParameters, IdentifierReference,
    TSType, TSTypeName,
};
use oxc_semantic::{ScopeId, Scoping, SymbolFlags, SymbolId};
use rsis_core::vm::KnownFolderId;

use crate::spec::{BuiltinVarSpec, Expr, Stmt};
use crate::ts::error::{TsError, TsSpan};

use super::ast_utils::{json_to_expr, unwrap_ts_expr};
use super::LowerContext;

/// Coarse compile-time type hint for choosing string vs integer `+` / `===` / `.length` / `.includes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExprKindHint {
    Unknown,
    Str,
    List,
    Map,
    Int,
    Bool,
}

#[derive(Debug, Clone)]
pub(super) struct LocalSlot {
    /// Lowered VM variable name (case-insensitively unique within this function and disjoint
    /// from declared globals, NSIS builtins, and known folders).
    pub(super) vm_name: String,
    pub(super) is_const: bool,
}

pub(super) enum ResolvedIdent {
    Local(String),
    Undefined,
    CapturedConst(Expr),
}

pub(super) enum AssignmentSlot {
    Local(String),
    Global(String),
    Builtin {
        global_name: &'static str,
        builtin: BuiltinVarSpec,
    },
}

impl AssignmentSlot {
    pub(super) fn vm_name(&self) -> &str {
        match self {
            Self::Local(name) | Self::Global(name) => name.as_str(),
            Self::Builtin { global_name, .. } => global_name,
        }
    }

    pub(super) fn load_expr(&self) -> Expr {
        match self {
            Self::Local(name) | Self::Global(name) => Expr::var(name.clone()),
            Self::Builtin { builtin, .. } => Expr::Builtin { id: *builtin },
        }
    }

    pub(super) fn is_local(&self) -> bool {
        matches!(self, Self::Local(_))
    }
}

pub(super) struct ExtractedParams<'a> {
    pub(super) ctx_param_name: Option<String>,
    pub(super) ctx_param_symbol: Option<SymbolId>,
    pub(super) runtime_param_ids: Vec<&'a BindingIdentifier<'a>>,
    pub(super) runtime_param_hints: Vec<ExprKindHint>,
}

fn hint_from_ts_type(ty: &TSType<'_>) -> ExprKindHint {
    match ty {
        TSType::TSStringKeyword(_) => ExprKindHint::Str,
        TSType::TSNumberKeyword(_) => ExprKindHint::Int,
        TSType::TSBooleanKeyword(_) => ExprKindHint::Bool,
        TSType::TSArrayType(_) | TSType::TSTupleType(_) => ExprKindHint::List,
        TSType::TSTypeLiteral(_) => ExprKindHint::Map,
        TSType::TSTypeOperatorType(op) => hint_from_ts_type(&op.type_annotation),
        TSType::TSTypeReference(tr) => match &tr.type_name {
            TSTypeName::IdentifierReference(id) => match id.name.as_str() {
                "Array" | "ReadonlyArray" => ExprKindHint::List,
                "UiThemeUpdateOptions" | "CanvasTextOptions" | "Record" => ExprKindHint::Map,
                _ => ExprKindHint::Unknown,
            },
            _ => ExprKindHint::Unknown,
        },
        TSType::TSParenthesizedType(p) => hint_from_ts_type(&p.type_annotation),
        _ => ExprKindHint::Unknown,
    }
}

pub(super) fn extract_params<'a>(
    params: &'a FormalParameters<'a>,
    ctx: &LowerContext<'_>,
    strip_leading_ctx: bool,
) -> Result<ExtractedParams<'a>, TsError> {
    if params.rest.is_some() {
        return Err(TsError::lower(
            TsSpan::from_span(ctx.file, ctx.source, params.span),
            "rest parameters (`...args`) are not supported in runtime VM functions",
        ));
    }

    let mut raw_ids: Vec<&'a BindingIdentifier<'a>> = Vec::with_capacity(params.items.len());
    let mut raw_hints: Vec<ExprKindHint> = Vec::with_capacity(params.items.len());
    for item in &params.items {
        let id = match &item.pattern {
            BindingPattern::BindingIdentifier(id) => id.as_ref(),
            _ => {
                return Err(TsError::lower(
                    TsSpan::from_span(ctx.file, ctx.source, item.span),
                    "only simple identifier parameters are supported in runtime VM functions",
                ));
            }
        };
        let hint = item
            .type_annotation
            .as_ref()
            .map(|ann| hint_from_ts_type(&ann.type_annotation))
            .unwrap_or(ExprKindHint::Unknown);
        raw_ids.push(id);
        raw_hints.push(hint);
    }

    if strip_leading_ctx {
        if let Some(first) = raw_ids.first().copied() {
            Ok(ExtractedParams {
                ctx_param_name: Some(first.name.as_str().to_string()),
                ctx_param_symbol: first.symbol_id.get(),
                runtime_param_ids: raw_ids[1..].to_vec(),
                runtime_param_hints: raw_hints[1..].to_vec(),
            })
        } else {
            Ok(ExtractedParams {
                ctx_param_name: ctx.ctx_param.clone().or_else(|| Some("ctx".to_string())),
                ctx_param_symbol: None,
                runtime_param_ids: Vec::new(),
                runtime_param_hints: Vec::new(),
            })
        }
    } else if let Some(first) = raw_ids
        .first()
        .copied()
        .filter(|id| matches!(id.name.as_str(), "ctx" | "context"))
    {
        Ok(ExtractedParams {
            ctx_param_name: Some(first.name.as_str().to_string()),
            ctx_param_symbol: first.symbol_id.get(),
            runtime_param_ids: raw_ids[1..].to_vec(),
            runtime_param_hints: raw_hints[1..].to_vec(),
        })
    } else {
        Ok(ExtractedParams {
            ctx_param_name: ctx.ctx_param.clone().or_else(|| Some("ctx".to_string())),
            ctx_param_symbol: None,
            runtime_param_ids: raw_ids,
            runtime_param_hints: raw_hints,
        })
    }
}

pub(super) struct BindingEnv<'c> {
    scoping: Option<&'c Scoping>,
    fn_scope_id: Option<ScopeId>,
    enclosing_fn_scopes: Vec<ScopeId>,
    ctx_param_name: Option<String>,
    ctx_param_symbol: Option<SymbolId>,
    /// Oxc `SymbolId` -> local/parameter slot within this runtime function.
    by_symbol: HashMap<SymbolId, LocalSlot>,
    /// Case-sensitive lexical scope stack (always maintained; used directly when `scoping` is `None`).
    scopes: Vec<HashMap<String, LocalSlot>>,
    /// ASCII-lowercase VM local/param/temp names already claimed in this function.
    claimed_lower_names: HashSet<String>,
    /// ASCII-lowercase declared global variable names (without leading `$`).
    declared_global_lowers: HashSet<String>,
    /// Type hints keyed by lowered `vm_name` (distinct across shadowed & case-distinct bindings).
    vm_name_hints: HashMap<String, ExprKindHint>,
    local_counter: usize,
    tmp_counter: usize,
}

impl<'c> BindingEnv<'c> {
    pub(super) fn new<'a>(
        ctx: &'c LowerContext<'c>,
        fn_scope_id: Option<ScopeId>,
        enclosing_fn_scopes: &[ScopeId],
        extracted: &ExtractedParams<'a>,
    ) -> (Self, Vec<String>) {
        let declared_global_lowers: HashSet<String> = ctx
            .declared_globals
            .iter()
            .filter_map(|raw| {
                let clean = raw.strip_prefix('$').unwrap_or(raw);
                if clean.is_empty() {
                    None
                } else {
                    Some(clean.to_ascii_lowercase())
                }
            })
            .collect();

        let mut env = Self {
            scoping: ctx.scoping,
            fn_scope_id,
            enclosing_fn_scopes: enclosing_fn_scopes.to_vec(),
            ctx_param_name: extracted.ctx_param_name.clone(),
            ctx_param_symbol: extracted.ctx_param_symbol,
            by_symbol: HashMap::new(),
            scopes: vec![HashMap::new()],
            claimed_lower_names: HashSet::new(),
            declared_global_lowers,
            vm_name_hints: HashMap::new(),
            local_counter: 0,
            tmp_counter: 0,
        };

        let mut runtime_params = Vec::with_capacity(extracted.runtime_param_ids.len());
        for (idx, param_id) in extracted.runtime_param_ids.iter().enumerate() {
            let raw_name = param_id.name.as_str();
            let vm_name = env.alloc_vm_name(raw_name);
            let slot = LocalSlot {
                vm_name: vm_name.clone(),
                is_const: false,
            };
            if let Some(sym_id) = param_id.symbol_id.get() {
                env.by_symbol.insert(sym_id, slot.clone());
            }
            env.scopes[0].insert(raw_name.to_string(), slot);
            let hint = extracted
                .runtime_param_hints
                .get(idx)
                .copied()
                .unwrap_or(ExprKindHint::Unknown);
            env.vm_name_hints.insert(vm_name.clone(), hint);
            runtime_params.push(vm_name);
        }

        (env, runtime_params)
    }

    /// Pre-allocate function-scoped `var` bindings at function entry so JS hoisting and
    /// redeclarations share one VM local slot across blocks/branches.
    pub(super) fn hoist_function_vars(&mut self, out: &mut Vec<Stmt>) {
        let (Some(scoping), Some(fn_scope)) = (self.scoping, self.fn_scope_id) else {
            return;
        };

        let mut hoisted: Vec<(SymbolId, String)> = scoping
            .get_bindings(fn_scope)
            .iter()
            .filter_map(|(name, &sym_id)| {
                if self.ctx_param_symbol == Some(sym_id) || self.by_symbol.contains_key(&sym_id) {
                    return None;
                }
                let flags = scoping.symbol_flags(sym_id);
                if flags.contains(SymbolFlags::FunctionScopedVariable) && !flags.is_catch_variable() {
                    Some((sym_id, name.as_str().to_string()))
                } else {
                    None
                }
            })
            .collect();

        // Deterministic order independent of hash randomization.
        hoisted.sort_by_key(|(sym_id, _)| sym_id.index());

        for (sym_id, raw_name) in hoisted {
            let vm_name = self.alloc_vm_name(&raw_name);
            let slot = LocalSlot {
                vm_name: vm_name.clone(),
                is_const: false,
            };
            self.by_symbol.insert(sym_id, slot.clone());
            self.scopes[0].insert(raw_name, slot);
            self.vm_name_hints
                .insert(vm_name.clone(), ExprKindHint::Unknown);
            out.push(Stmt::Let {
                name: vm_name,
                value: Expr::Null,
            });
        }
    }

    pub(super) fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    pub(super) fn pop_scope(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    fn is_reserved_lower(&self, lower: &str) -> bool {
        lower.is_empty()
            || lower.starts_with("__rsis_")
            || lower.starts_with('$')
            || self.declared_global_lowers.contains(lower)
            || BuiltinVar::from_name(lower).is_some()
            || KnownFolderId::from_nsis_name(lower).is_some()
    }

    fn alloc_vm_name(&mut self, raw_name: &str) -> String {
        let lower = raw_name.to_ascii_lowercase();
        if !self.is_reserved_lower(&lower) && !self.claimed_lower_names.contains(&lower) {
            self.claimed_lower_names.insert(lower);
            return raw_name.to_string();
        }
        loop {
            let id = self.local_counter;
            self.local_counter += 1;
            let candidate = format!("__rsis_v{id}_{raw_name}");
            let cand_lower = candidate.to_ascii_lowercase();
            if self.claimed_lower_names.insert(cand_lower) {
                return candidate;
            }
        }
    }

    pub(super) fn fresh_tmp(&mut self) -> String {
        loop {
            let id = self.tmp_counter;
            self.tmp_counter += 1;
            let candidate = format!("__rsis_tmp_{id}");
            let cand_lower = candidate.to_ascii_lowercase();
            if self.claimed_lower_names.insert(cand_lower) {
                return candidate;
            }
        }
    }

    pub(super) fn set_hint(&mut self, vm_name: &str, hint: ExprKindHint) {
        self.vm_name_hints.insert(vm_name.to_string(), hint);
    }

    pub(super) fn hint_for(&self, vm_name: &str) -> ExprKindHint {
        self.vm_name_hints
            .get(vm_name)
            .copied()
            .unwrap_or(ExprKindHint::Unknown)
    }

    /// Reserve a collision-free VM slot name without yet exposing the binding in scope
    /// (preserves TDZ while lowering a `let`/`const` initializer).
    pub(super) fn reserve_binding_name(&mut self, raw_name: &str) -> String {
        self.alloc_vm_name(raw_name)
    }

    /// Commit a newly declared local (`let`, `const`, `for..of`, `catch`, or fallback `var`).
    pub(super) fn commit_local_binding(
        &mut self,
        id: &BindingIdentifier<'_>,
        vm_name: String,
        is_const: bool,
        hint: ExprKindHint,
        is_var: bool,
    ) {
        let slot = LocalSlot {
            vm_name: vm_name.clone(),
            is_const,
        };
        if let Some(sym_id) = id.symbol_id.get() {
            self.by_symbol.insert(sym_id, slot.clone());
        }
        if is_var {
            self.scopes[0].insert(id.name.as_str().to_string(), slot);
        } else if let Some(top) = self.scopes.last_mut() {
            top.insert(id.name.as_str().to_string(), slot);
        }
        self.vm_name_hints.insert(vm_name, hint);
    }

    /// Look up an already-allocated `var` binding (hoisted via Oxc scoping or previously bound in
    /// fallback mode).
    pub(super) fn lookup_existing_var(&self, id: &BindingIdentifier<'_>) -> Option<String> {
        if let Some(sym_id) = id.symbol_id.get() {
            if let Some(slot) = self.by_symbol.get(&sym_id) {
                return Some(slot.vm_name.clone());
            }
        }
        if self.scoping.is_none() {
            if let Some(slot) = self.scopes[0].get(id.name.as_str()) {
                return Some(slot.vm_name.clone());
            }
        }
        None
    }

    fn lookup_scope_binding(&self, name: &str) -> Option<&LocalSlot> {
        for scope in self.scopes.iter().rev() {
            if let Some(slot) = scope.get(name) {
                return Some(slot);
            }
        }
        None
    }

    pub(super) fn fn_scope_id(&self) -> Option<ScopeId> {
        self.fn_scope_id
    }

    fn symbol_is_inside_fn(&self, sym_id: SymbolId) -> bool {
        let (Some(scoping), Some(fn_scope)) = (self.scoping, self.fn_scope_id) else {
            return false;
        };
        let sym_scope = scoping.symbol_scope_id(sym_id);
        scoping.scope_ancestors(sym_scope).any(|s| s == fn_scope)
    }

    fn symbol_is_in_enclosing_runtime_fn(&self, sym_id: SymbolId) -> bool {
        let Some(scoping) = self.scoping else {
            return false;
        };
        if self.enclosing_fn_scopes.is_empty() {
            return false;
        }
        let sym_scope = scoping.symbol_scope_id(sym_id);
        scoping
            .scope_ancestors(sym_scope)
            .any(|s| self.enclosing_fn_scopes.contains(&s))
    }

    fn resolve_ref_symbol(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        let scoping = self.scoping?;
        let ref_id = id.reference_id.get()?;
        scoping.get_reference(ref_id).symbol_id()
    }

    /// Returns `true` when `expr` refers to this callback's `InstallContext` parameter (and has not
    /// been shadowed by an inner lexical binding).
    pub(super) fn is_ctx_ident(&self, expr: &Expression<'_>) -> bool {
        let Expression::Identifier(id) = unwrap_ts_expr(expr) else {
            return false;
        };
        if let Some(scoping) = self.scoping {
            if let Some(ref_id) = id.reference_id.get() {
                if let Some(sym_id) = scoping.get_reference(ref_id).symbol_id() {
                    return self.ctx_param_symbol == Some(sym_id);
                }
                if self.ctx_param_symbol.is_none() {
                    let name = id.name.as_str();
                    if let Some(ref cp) = self.ctx_param_name {
                        if name == cp {
                            return true;
                        }
                    }
                    return name == "ctx";
                }
                return false;
            }
        }

        let name = id.name.as_str();
        if self.lookup_scope_binding(name).is_some() {
            return false;
        }
        if let Some(ref cp) = self.ctx_param_name {
            if name == cp {
                return true;
            }
        }
        name == "ctx"
    }

    /// Returns `true` if `id` resolves to a local variable or parameter declared inside this
    /// runtime function (including `ctx` parameter or a TDZ local), rather than an outer capture
    /// or ambient global.
    pub(super) fn is_local_ident(&self, id: &IdentifierReference<'_>) -> bool {
        if self.scoping.is_some() && id.reference_id.get().is_some() {
            if let Some(sym_id) = self.resolve_ref_symbol(id) {
                return self.ctx_param_symbol == Some(sym_id)
                    || self.by_symbol.contains_key(&sym_id)
                    || self.symbol_is_inside_fn(sym_id);
            }
            return false;
        }
        self.lookup_scope_binding(id.name.as_str()).is_some()
    }

    /// Resolve an identifier read in expression position into a local VM slot, `undefined`, or
    /// captured compile-time constant literal.
    pub(super) fn resolve_ident_read(
        &self,
        id: &IdentifierReference<'_>,
        captured_consts: &HashMap<String, serde_json::Value>,
        span: TsSpan,
    ) -> Result<ResolvedIdent, TsError> {
        let name = id.name.as_str();

        if self.scoping.is_some() && id.reference_id.get().is_some() {
            if let Some(sym_id) = self.resolve_ref_symbol(id) {
                if self.ctx_param_symbol == Some(sym_id) {
                    return Err(TsError::lower(
                        span,
                        format!(
                            "cannot use context parameter `{name}` as a standalone runtime value"
                        ),
                    ));
                }
                if let Some(slot) = self.by_symbol.get(&sym_id) {
                    return Ok(ResolvedIdent::Local(slot.vm_name.clone()));
                }
                if self.symbol_is_inside_fn(sym_id) {
                    return Err(TsError::lower(
                        span,
                        format!("cannot access local variable `{name}` before initialization"),
                    ));
                }
                if self.symbol_is_in_enclosing_runtime_fn(sym_id) {
                    return Err(TsError::lower(
                        span,
                        format!(
                            "nested runtime callback cannot capture local variable `{name}` from enclosing runtime function (use `ctx.vars.<name>` or `setUserData` to share runtime state)"
                        ),
                    ));
                }
                // Resolved to an enclosing compile-time scope -> capture only if pure JSON.
                if let Some(val) = captured_consts.get(name) {
                    return json_to_expr(val)
                        .map(ResolvedIdent::CapturedConst)
                        .ok_or_else(|| {
                            TsError::lower(
                                span,
                                format!(
                                    "captured constant `{name}` cannot be represented in integer/string VM runtime"
                                ),
                            )
                        });
                }
                return Err(TsError::lower(
                    span,
                    format!(
                        "captured outer binding `{name}` cannot be used as a runtime value (only pure compile-time constants can be captured)"
                    ),
                ));
            }

            // Unresolved identifier in Oxc scoping.
            if name == "undefined" {
                return Ok(ResolvedIdent::Undefined);
            }
            if let Some(val) = captured_consts.get(name) {
                return json_to_expr(val)
                    .map(ResolvedIdent::CapturedConst)
                    .ok_or_else(|| {
                        TsError::lower(
                            span,
                            format!(
                                "captured constant `{name}` cannot be represented in integer/string VM runtime"
                            ),
                        )
                    });
            }
            return Err(TsError::lower(
                span,
                format!(
                    "undeclared identifier `{name}` in runtime callback (declare a local variable or use `ctx.vars.{name}` for a declared global)"
                ),
            ));
        }

        // Fallback lexical scope resolution (when Oxc scoping is not provided).
        if let Some(slot) = self.lookup_scope_binding(name) {
            return Ok(ResolvedIdent::Local(slot.vm_name.clone()));
        }
        if name == "undefined" {
            return Ok(ResolvedIdent::Undefined);
        }
        if let Some(val) = captured_consts.get(name) {
            return json_to_expr(val)
                .map(ResolvedIdent::CapturedConst)
                .ok_or_else(|| {
                    TsError::lower(
                        span,
                        format!(
                            "captured constant `{name}` cannot be represented in integer/string VM runtime"
                        ),
                    )
                });
        }
        Err(TsError::lower(
            span,
            format!(
                "undeclared identifier `{name}` in runtime callback (declare a local variable or use `ctx.vars.{name}` for a declared global)"
            ),
        ))
    }

    /// Resolve a bare identifier write (`x = ...`, `x++`, `for (x of ...)`).
    pub(super) fn resolve_local_write(
        &self,
        id: &IdentifierReference<'_>,
        captured_consts: &HashMap<String, serde_json::Value>,
        span: TsSpan,
    ) -> Result<String, TsError> {
        let name = id.name.as_str();

        if self.scoping.is_some() && id.reference_id.get().is_some() {
            if let Some(sym_id) = self.resolve_ref_symbol(id) {
                if self.ctx_param_symbol == Some(sym_id) {
                    return Err(TsError::lower(
                        span,
                        format!("cannot reassign context parameter `{name}`"),
                    ));
                }
                if let Some(slot) = self.by_symbol.get(&sym_id) {
                    if slot.is_const {
                        return Err(TsError::lower(
                            span,
                            format!("cannot reassign `const` variable `{name}`"),
                        ));
                    }
                    return Ok(slot.vm_name.clone());
                }
                if self.symbol_is_inside_fn(sym_id) {
                    return Err(TsError::lower(
                        span,
                        format!("cannot assign to local variable `{name}` before initialization"),
                    ));
                }
                return Err(TsError::lower(
                    span,
                    format!(
                        "cannot assign to captured outer binding `{name}` in runtime callback (declare a local with `let` or use `ctx.vars.<name>`)"
                    ),
                ));
            }
            return Err(TsError::lower(
                span,
                format!(
                    "cannot assign to undeclared variable `{name}` (declare it with `let` or write a declared global via `ctx.vars.{name}`)"
                ),
            ));
        }

        if let Some(slot) = self.lookup_scope_binding(name) {
            if slot.is_const {
                return Err(TsError::lower(
                    span,
                    format!("cannot reassign `const` variable `{name}`"),
                ));
            }
            return Ok(slot.vm_name.clone());
        }
        if captured_consts.contains_key(name) {
            return Err(TsError::lower(
                span,
                format!(
                    "cannot assign to captured outer binding `{name}` in runtime callback (declare a local with `let` or use `ctx.vars.<name>`)"
                ),
            ));
        }
        Err(TsError::lower(
            span,
            format!(
                "cannot assign to undeclared variable `{name}` (declare it with `let` or write a declared global via `ctx.vars.{name}`)"
            ),
        ))
    }

    fn is_declared_global(&self, clean: &str) -> bool {
        !clean.is_empty()
            && (BuiltinVar::from_name(clean).is_some()
                || self
                    .declared_global_lowers
                    .contains(&clean.to_ascii_lowercase()))
    }

    /// Validate an explicit global variable write (`ctx.vars.NAME = ...`, `ctx.vars["NAME"] = ...`,
    /// `ctx.setVar("NAME", ...)`). Rejects undeclared names and read-only built-ins.
    pub(super) fn validate_global_write(
        &self,
        raw_name: &str,
        span: TsSpan,
    ) -> Result<String, TsError> {
        let clean = raw_name.strip_prefix('$').unwrap_or(raw_name);
        if let Some(bv) = BuiltinVar::from_name(clean) {
            if matches!(
                bv,
                BuiltinVar::CmdLine
                    | BuiltinVar::ExeDir
                    | BuiltinVar::ExePath
                    | BuiltinVar::ExeFile
                    | BuiltinVar::Temp
                    | BuiltinVar::PluginsDir
                    | BuiltinVar::HwndParent
                    | BuiltinVar::Click
                    | BuiltinVar::OrigOutDir
            ) {
                return Err(TsError::lower(
                    span,
                    format!("cannot write to read-only built-in variable `ctx.vars.{clean}`"),
                ));
            }
            return Ok(clean.to_string());
        }
        if self.is_declared_global(clean) {
            Ok(clean.to_string())
        } else {
            Err(TsError::lower(
                span,
                format!(
                    "undeclared global variable `ctx.vars.{raw_name}` (declare it in `variables`, `ui.startMenu`, page `dirVar`, or control `bindVar`)"
                ),
            ))
        }
    }

    /// Validate an explicit global variable read (`ctx.vars.NAME`, `ctx.vars["NAME"]`, `ctx.getVar("NAME")`).
    pub(super) fn validate_global_read(
        &self,
        raw_name: &str,
        allow_known_folder: bool,
        span: TsSpan,
    ) -> Result<String, TsError> {
        let clean = raw_name.strip_prefix('$').unwrap_or(raw_name);
        if self.is_declared_global(clean)
            || (allow_known_folder && KnownFolderId::from_nsis_name(clean).is_some())
        {
            Ok(clean.to_string())
        } else {
            Err(TsError::lower(
                span,
                format!(
                    "undeclared global variable `ctx.vars.{raw_name}` (declare it in `variables`, `ui.startMenu`, page `dirVar`, or control `bindVar`)"
                ),
            ))
        }
    }
}

pub(super) fn parse_builtin_var_prop(name: &str) -> Option<BuiltinVarSpec> {
    match name {
        "instDir" => Some(BuiltinVarSpec::InstDir),
        "outDir" => Some(BuiltinVarSpec::OutDir),
        "origOutDir" => Some(BuiltinVarSpec::OrigOutDir),
        "exeDir" => Some(BuiltinVarSpec::ExeDir),
        "exePath" => Some(BuiltinVarSpec::ExePath),
        "exeFile" => Some(BuiltinVarSpec::ExeFile),
        "tempDir" => Some(BuiltinVarSpec::TempDir),
        "pluginsDir" => Some(BuiltinVarSpec::PluginsDir),
        "language" => Some(BuiltinVarSpec::Language),
        "cmdLine" => Some(BuiltinVarSpec::CmdLine),
        "hwndParent" => Some(BuiltinVarSpec::HwndParent),
        "clickText" => Some(BuiltinVarSpec::ClickText),
        "appName" => Some(BuiltinVarSpec::AppName),
        "silent" => Some(BuiltinVarSpec::Silent),
        "rebootFlag" => Some(BuiltinVarSpec::RebootFlag),
        "errorFlag" => Some(BuiltinVarSpec::ErrorFlag),
        "abortFlag" => Some(BuiltinVarSpec::AbortFlag),
        "instDirError" => Some(BuiltinVarSpec::InstDirError),
        "shellContextAllUsers" => Some(BuiltinVarSpec::ShellContextAllUsers),
        "regView" => Some(BuiltinVarSpec::RegView),
        "overwriteMode" => Some(BuiltinVarSpec::OverwriteMode),
        "detailsPrint" => Some(BuiltinVarSpec::DetailsPrint),
        "allowSkipFiles" => Some(BuiltinVarSpec::AllowSkipFiles),
        "autoClose" => Some(BuiltinVarSpec::AutoClose),
        "currentPage" => Some(BuiltinVarSpec::CurrentPage),
        _ => None,
    }
}

pub(super) fn builtin_prop_to_global_name(prop: &str) -> Option<&'static str> {
    match prop {
        "instDir" => Some("INSTDIR"),
        "outDir" => Some("OUTDIR"),
        "language" => Some("LANGUAGE"),
        _ => None,
    }
}

pub(super) fn global_name_to_builtin_var(name: &str) -> Option<BuiltinVarSpec> {
    match name {
        "INSTDIR" => Some(BuiltinVarSpec::InstDir),
        "OUTDIR" => Some(BuiltinVarSpec::OutDir),
        "LANGUAGE" => Some(BuiltinVarSpec::Language),
        _ => None,
    }
}
