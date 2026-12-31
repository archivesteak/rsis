//! Module instantiation, imports, exports and top-level evaluation.

use std::path::Path;

use indexmap::IndexMap;
use oxc_ast::ast::{
    BindingIdentifier, Declaration, ExportDefaultDeclarationKind, ImportDeclaration,
    ImportDeclarationSpecifier, ImportOrExportKind, ModuleExportName, Program, Statement,
    VariableDeclarationKind,
};
use oxc_span::GetSpan;

use super::bindings::RSIS_HELPERS;
use super::loader::resolve_local_import;
use super::{
    BuiltinHelper, ClosureFn, EvalEngine, EvalErr, EvalValue, FnAst, ModuleExports, ModuleId,
    ScopeId,
};
use crate::ts::error::TsError;
use crate::ts::lower::string_lit_text;

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn eval_program(
        &mut self,
        mid: ModuleId,
        program: &'a Program<'a>,
        depth: usize,
    ) -> Result<ModuleExports<'a>, TsError> {
        let env = self.bindings.module();
        let mut exports = ModuleExports::default();

        // Pass 1: hoist top-level `function` declarations. Because closures capture `ScopeId`
        // rather than cloning values, hoisted functions automatically observe later `const`
        // declarations, mutations, and mutually recursive peers.
        for stmt in &program.body {
            match stmt {
                Statement::FunctionDeclaration(f) if f.body.is_some() => {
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
                Statement::ExportDeclaration(ed) => {
                    if let Declaration::FunctionDeclaration(f) = &ed.declaration {
                        if f.body.is_some() {
                            if let Some(ref id) = f.id {
                                let val = EvalValue::Function(Box::new(ClosureFn {
                                    module_id: mid,
                                    ast: FnAst::Function(f),
                                    env,
                                    span: f.span,
                                }));
                                self.bindings.define(env, id.name.as_str(), val.clone());
                                exports.named.insert(id.name.as_str().to_string(), val);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Pass 2: execute top-level imports, declarations, statements, and exports in source order.
        for stmt in &program.body {
            match stmt {
                Statement::ImportDeclaration(imp) => {
                    self.eval_import(mid, imp, env, depth)?;
                }
                Statement::ExportDefaultDeclaration(exp) => {
                    let val = match &exp.declaration {
                        ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                            let fv = EvalValue::Function(Box::new(ClosureFn {
                                module_id: mid,
                                ast: FnAst::Function(f),
                                env,
                                span: f.span,
                            }));
                            if let Some(ref id) = f.id {
                                self.bindings.define(env, id.name.as_str(), fv.clone());
                            }
                            fv
                        }
                        ExportDefaultDeclarationKind::TSInterfaceDeclaration(_) => continue,
                        other => {
                            let expr = other.as_expression().ok_or_else(|| {
                                TsError::eval(
                                    self.span(mid, exp.span),
                                    "unsupported `export default` declaration",
                                )
                            })?;
                            self.eval_expr(mid, expr, env)
                                .map_err(EvalErr::into_ts_error)?
                        }
                    };
                    exports.default = Some(val);
                }
                Statement::ExportDeclaration(exp) => {
                    self.eval_export_decl(mid, &exp.declaration, env, &mut exports)
                        .map_err(EvalErr::into_ts_error)?;
                }
                Statement::ExportNamedDeclaration(exp) => {
                    if exp.export_kind == ImportOrExportKind::Type {
                        continue;
                    }
                    for spec in &exp.specifiers {
                        if spec.export_kind == ImportOrExportKind::Type {
                            continue;
                        }
                        let local_name = module_export_name(&spec.local);
                        let exported_name = module_export_name(&spec.exported);
                        let val = self.bindings.get(env, &local_name).cloned().ok_or_else(|| {
                            TsError::eval(
                                self.span(mid, spec.span),
                                format!("cannot export undefined local binding `{local_name}`"),
                            )
                        })?;
                        if exported_name == "default" {
                            exports.default = Some(val);
                        } else {
                            exports.named.insert(exported_name, val);
                        }
                    }
                }
                Statement::ExportFromDeclaration(exp) => {
                    if exp.export_kind == ImportOrExportKind::Type {
                        continue;
                    }
                    let spec_str = string_lit_text(&exp.source);
                    let imported =
                        self.load_imported_module(mid, &spec_str, exp.source.span, depth)?;
                    for spec in &exp.specifiers {
                        if spec.export_kind == ImportOrExportKind::Type {
                            continue;
                        }
                        let local_name = module_export_name(&spec.local);
                        let exported_name = module_export_name(&spec.exported);
                        let val = if local_name == "default" {
                            imported.default.clone()
                        } else {
                            imported.named.get(&local_name).cloned()
                        };
                        let val = val.ok_or_else(|| {
                            TsError::import(
                                self.span(mid, spec.span),
                                &spec_str,
                                format!("export `{local_name}` not found"),
                            )
                        })?;
                        if exported_name == "default" {
                            exports.default = Some(val);
                        } else {
                            exports.named.insert(exported_name, val);
                        }
                    }
                }
                Statement::ExportAllDeclaration(exp) => {
                    if exp.export_kind == ImportOrExportKind::Type {
                        continue;
                    }
                    let spec_str = string_lit_text(&exp.source);
                    let imported =
                        self.load_imported_module(mid, &spec_str, exp.source.span, depth)?;
                    if let Some(ref alias) = exp.exported {
                        let mut ns = imported.named.clone();
                        if let Some(def) = imported.default {
                            ns.insert("default".to_string(), def);
                        }
                        exports
                            .named
                            .insert(module_export_name(alias), EvalValue::object(ns));
                    } else {
                        for (k, v) in imported.named {
                            exports.named.insert(k, v);
                        }
                    }
                }
                Statement::FunctionDeclaration(_) => {
                    // Already hoisted into `env` during Pass 1; its `ScopeId` sees all module bindings.
                }
                other => {
                    let _ = self
                        .eval_stmt(mid, other, env)
                        .map_err(EvalErr::into_ts_error)?;
                }
            }
        }

        Ok(exports)
    }

    fn eval_export_decl(
        &mut self,
        mid: ModuleId,
        decl: &'a Declaration<'a>,
        env: ScopeId,
        exports: &mut ModuleExports<'a>,
    ) -> Result<(), EvalErr<'a>> {
        match decl {
            Declaration::VariableDeclaration(vd) => {
                let is_const = vd.kind == VariableDeclarationKind::Const;
                for declarator in &vd.declarations {
                    let val = match &declarator.init {
                        Some(init) => self.eval_expr(mid, init, env)?,
                        None => EvalValue::Undefined,
                    };
                    let mut bound = Vec::new();
                    self.bind_pattern_collect_with_kind(
                        mid,
                        &declarator.id,
                        val,
                        env,
                        is_const,
                        &mut bound,
                    )?;
                    for (k, v) in bound {
                        exports.named.insert(k, v);
                    }
                }
                Ok(())
            }
            Declaration::FunctionDeclaration(f) => {
                if f.body.is_some() {
                    if let Some(ref id) = f.id {
                        let val = EvalValue::Function(Box::new(ClosureFn {
                            module_id: mid,
                            ast: FnAst::Function(f),
                            env,
                            span: f.span,
                        }));
                        self.bindings.define(env, id.name.as_str(), val.clone());
                        exports.named.insert(id.name.as_str().to_string(), val);
                    }
                }
                Ok(())
            }
            Declaration::TSEnumDeclaration(en) => {
                let (name, val) = self.eval_ts_enum(mid, en, env)?;
                self.bindings.define(env, &name, val.clone());
                exports.named.insert(name, val);
                Ok(())
            }
            Declaration::TSTypeAliasDeclaration(_)
            | Declaration::TSInterfaceDeclaration(_)
            | Declaration::TSNamespaceDeclaration(_)
            | Declaration::TSExternalModuleDeclaration(_)
            | Declaration::TSGlobalDeclaration(_) => Ok(()),
            other => Err(TsError::eval(
                self.span(mid, other.span()),
                "unsupported exported declaration in TS installer config",
            )
            .into()),
        }
    }

    /// Returns `true` when `oxc_semantic` proves an imported binding is referenced ONLY in
    /// TypeScript type positions (zero value references), allowing automatic type-import elision
    /// even when `import { type Foo }` was written as `import { Foo }` (`SYN-TS-06`).
    fn is_import_binding_type_only(&self, mid: ModuleId, local: &BindingIdentifier<'_>) -> bool {
        let Some(sym_id) = local.symbol_id.get() else {
            return false;
        };
        let scoping = &self.modules[mid.0].scoping;
        let mut saw_type_ref = false;
        for reference in scoping.get_resolved_references(sym_id) {
            if reference.flags().is_value() {
                return false;
            }
            if reference.flags().is_type() {
                saw_type_ref = true;
            }
        }
        saw_type_ref
    }

    fn eval_import(
        &mut self,
        mid: ModuleId,
        imp: &'a ImportDeclaration<'a>,
        env: ScopeId,
        depth: usize,
    ) -> Result<(), TsError> {
        if imp.import_kind == ImportOrExportKind::Type {
            return Ok(());
        }
        let spec_str = string_lit_text(&imp.source);
        let base_dir = self.modules[mid.0].dir.as_deref();
        let Some(ref specifiers) = imp.specifiers else {
            // Side-effect import (`import "./setup.ts"`): load and execute unless virtual `rsis`.
            if !is_virtual_rsis_import(&spec_str, base_dir) {
                let _ = self.load_imported_module(mid, &spec_str, imp.source.span, depth)?;
            }
            return Ok(());
        };
        if specifiers.is_empty() {
            if !is_virtual_rsis_import(&spec_str, base_dir) {
                let _ = self.load_imported_module(mid, &spec_str, imp.source.span, depth)?;
            }
            return Ok(());
        }

        // Skip import completely if every specifier is `type` or proven type-only by `oxc_semantic`.
        let has_value_spec = specifiers.iter().any(|s| match s {
            ImportDeclarationSpecifier::ImportSpecifier(sp) => {
                sp.import_kind != ImportOrExportKind::Type
                    && !self.is_import_binding_type_only(mid, &sp.local)
            }
            ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                !self.is_import_binding_type_only(mid, &def.local)
            }
            ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                !self.is_import_binding_type_only(mid, &ns.local)
            }
        });
        if !has_value_spec {
            return Ok(());
        }

        // Virtual RSIS helper module (`"rsis"`, `"@rsis/types"`, `"./rsis.d.ts"`, `"../../rsis"`, etc.
        // when no real `./rsis.ts`/`.js` module shadows it on disk).
        if is_virtual_rsis_import(&spec_str, base_dir) {
            let mut virtual_exports = IndexMap::new();
            for name in RSIS_HELPERS {
                virtual_exports.insert(
                    name.to_string(),
                    EvalValue::Builtin(BuiltinHelper::Identity),
                );
            }
            for s in specifiers {
                match s {
                    ImportDeclarationSpecifier::ImportSpecifier(sp) => {
                        if sp.import_kind == ImportOrExportKind::Type
                            || self.is_import_binding_type_only(mid, &sp.local)
                        {
                            continue;
                        }
                        let imported_name = module_export_name(&sp.imported);
                        let local_name = sp.local.name.as_str();
                        let val = virtual_exports.get(&imported_name).cloned().ok_or_else(|| {
                            TsError::import(
                                self.span(mid, sp.span),
                                &spec_str,
                                format!(
                                    "unknown value export `{imported_name}` in virtual `rsis` module (use `import type` for type-only imports)"
                                ),
                            )
                        })?;
                        self.bindings.define(env, local_name, val);
                    }
                    ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                        if self.is_import_binding_type_only(mid, &ns.local) {
                            continue;
                        }
                        self.bindings.define(
                            env,
                            ns.local.name.as_str(),
                            EvalValue::object(virtual_exports.clone()),
                        );
                    }
                    ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                        if self.is_import_binding_type_only(mid, &def.local) {
                            continue;
                        }
                        self.bindings.define(
                            env,
                            def.local.name.as_str(),
                            EvalValue::object(virtual_exports.clone()),
                        );
                    }
                }
            }
            return Ok(());
        }

        let loaded = self.load_imported_module(mid, &spec_str, imp.source.span, depth)?;
        for s in specifiers {
            match s {
                ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                    if self.is_import_binding_type_only(mid, &def.local) {
                        continue;
                    }
                    let val = loaded.default.clone().ok_or_else(|| {
                        TsError::import(
                            self.span(mid, def.span),
                            &spec_str,
                            "module has no default export",
                        )
                    })?;
                    self.bindings.define(env, def.local.name.as_str(), val);
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                    if self.is_import_binding_type_only(mid, &ns.local) {
                        continue;
                    }
                    let mut obj = loaded.named.clone();
                    if let Some(def) = loaded.default.clone() {
                        obj.insert("default".to_string(), def);
                    }
                    self.bindings
                        .define(env, ns.local.name.as_str(), EvalValue::object(obj));
                }
                ImportDeclarationSpecifier::ImportSpecifier(sp) => {
                    if sp.import_kind == ImportOrExportKind::Type
                        || self.is_import_binding_type_only(mid, &sp.local)
                    {
                        continue;
                    }
                    let imported_name = module_export_name(&sp.imported);
                    let val = if imported_name == "default" {
                        loaded.default.clone()
                    } else {
                        loaded.named.get(&imported_name).cloned()
                    };
                    let val = val.ok_or_else(|| {
                        TsError::import(
                            self.span(mid, sp.span),
                            &spec_str,
                            format!("exported symbol `{imported_name}` not found"),
                        )
                    })?;
                    self.bindings.define(env, sp.local.name.as_str(), val);
                }
            }
        }
        Ok(())
    }
}

fn module_export_name(name: &ModuleExportName<'_>) -> String {
    match name {
        ModuleExportName::IdentifierName(id) => id.name.as_str().to_string(),
        ModuleExportName::IdentifierReference(id) => id.name.as_str().to_string(),
        ModuleExportName::StringLiteral(s) => string_lit_text(s),
    }
}

fn is_virtual_rsis_import(specifier: &str, base_dir: Option<&Path>) -> bool {
    if matches!(specifier, "rsis" | "@rsis/types") {
        return true;
    }
    // Match `./rsis`, `../rsis`, `../../rsis`, and `.d.ts` variants at any relative parent depth.
    let mut rest = specifier;
    let mut saw_rel_prefix = false;
    while let Some(stripped) = rest
        .strip_prefix("./")
        .or_else(|| rest.strip_prefix("../"))
    {
        saw_rel_prefix = true;
        rest = stripped;
    }
    if !saw_rel_prefix {
        return false;
    }
    if rest == "rsis.d.ts" {
        return true;
    }
    if rest == "rsis" {
        // Only intercept when no real `rsis.ts`/`.mts`/`.js`/`.mjs` module exists on disk.
        if let Some(dir) = base_dir {
            let real = resolve_local_import(dir, specifier);
            if real.is_some_and(|p| {
                p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                    !e.eq_ignore_ascii_case("ts") || !p.to_string_lossy().ends_with(".d.ts")
                })
            }) {
                return false;
            }
        }
        return true;
    }
    false
}
