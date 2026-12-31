//! Portable `$script` snippet compiler backed by `oxc_parser` + `oxc_semantic` + `rsis::ts::lower_vm`.
//!
//! Compiles both full function/arrow/method syntax (e.g. `(ctx) => { ... }`, `function(ctx) { ... }`,
//! `run(ctx) { ... }`) AND bare statement bodies (e.g. `ctx.ui.detailPrint("hi");`) into typed
//! [`Stmt`] lists plus any synthesized inline callback [`SpecFunction`]s.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    BindingPattern, Expression, FormalParameters, ObjectPropertyKind, Statement,
    VariableDeclaration,
};
use oxc_parser::Parser;
use oxc_semantic::{Scoping, SemanticBuilder};
use oxc_span::SourceType;
use serde_json::Value;

use crate::sdk::{CompiledScript, SdkError};
use crate::spec::{Expr, NsDialogOpSpec, SpecFunction, Stmt};
use crate::ts::lower_vm::{
    lower_arrow_body_with_synth, lower_function_body_with_synth, LowerContext,
};

const JS_STMT_KEYWORDS: &[&str] = &[
    "if", "else", "for", "while", "do", "switch", "try", "catch", "finally", "with", "return",
    "throw", "break", "continue", "let", "const", "var", "function", "class", "async", "await",
    "yield", "new", "delete", "typeof", "void", "case", "default", "debugger", "import", "export",
];

/// Compile a portable `$script` snippet into `(runtime_params, body_stmts, synthesized_functions)`.
///
/// Accepts:
/// - Full arrow or function syntax: `(ctx) => { ... }`, `ctx => expr`, `function(ctx, a) { ... }`
/// - Object method shorthand (e.g. JS `obj.run.toString()`): `run(ctx) { ... }`
/// - Bare statement bodies: `ctx.ui.detailPrint("hello");`
pub fn compile_script_snippet(
    code: &str,
    params: &[String],
    bindings: &HashMap<String, Value>,
    declared_globals: &HashSet<String>,
    allow_direct_nsdialogs: bool,
) -> Result<CompiledScript, SdkError> {
    let known = HashMap::new();
    let takes_ctx = HashSet::new();
    compile_script_snippet_with_fns(
        code,
        params,
        bindings,
        &known,
        &takes_ctx,
        declared_globals,
        allow_direct_nsdialogs,
        true,
        "<sdk-script>",
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_script_snippet_with_fns(
    code: &str,
    params: &[String],
    bindings: &HashMap<String, Value>,
    known_vm_functions: &HashMap<String, String>,
    vm_fn_takes_ctx: &HashSet<String>,
    declared_globals: &HashSet<String>,
    allow_direct_nsdialogs: bool,
    strip_leading_ctx: bool,
    file_label: &str,
) -> Result<CompiledScript, SdkError> {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }

    // 1. Try full function/arrow expression: `const __rsis_fn = (<trimmed>);`
    if let Some(res) = try_compile_expr_form(
        trimmed,
        bindings,
        known_vm_functions,
        vm_fn_takes_ctx,
        declared_globals,
        allow_direct_nsdialogs,
        strip_leading_ctx,
        file_label,
    )? {
        return Ok(res);
    }

    // 2. Try object method shorthand (e.g. `run(ctx) { ... }`) if it doesn't start with a statement keyword.
    if looks_like_method_shorthand(trimmed) {
        if let Some(res) = try_compile_method_form(
            trimmed,
            bindings,
            known_vm_functions,
            vm_fn_takes_ctx,
            declared_globals,
            allow_direct_nsdialogs,
            strip_leading_ctx,
            file_label,
        )? {
            return Ok(res);
        }
    }

    // 3. Fallback: bare statement body auto-wrapped as `function __rsis_script(ctx, ...params) { <body> }`
    for p in params {
        if !is_valid_js_ident(p) {
            return Err(SdkError::ScriptCompile {
                label: file_label.to_string(),
                message: format!("invalid script parameter identifier '{p}'"),
            });
        }
    }
    let wrapped_params = if params.is_empty() {
        "ctx".to_string()
    } else if matches!(params[0].as_str(), "ctx" | "context") {
        params.join(", ")
    } else {
        format!("ctx, {}", params.join(", "))
    };
    let wrapped = format!("function __rsis_script({wrapped_params}) {{\n{trimmed}\n}}");

    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::ts()).parse();
    if let Some(diag) = parsed.diagnostics.first() {
        return Err(SdkError::ScriptCompile {
            label: file_label.to_string(),
            message: diag.to_string(),
        });
    }
    if parsed.fatal_error {
        return Err(SdkError::ScriptCompile {
            label: file_label.to_string(),
            message: "fatal syntax error while parsing script block".to_string(),
        });
    }
    let program = allocator.alloc(parsed.program);
    let semantic = SemanticBuilder::new()
        .with_check_syntax_error(true)
        .build(program);
    if let Some(diag) = semantic.diagnostics.first() {
        return Err(SdkError::ScriptCompile {
            label: file_label.to_string(),
            message: diag.to_string(),
        });
    }
    let scoping: Scoping = semantic.semantic.into_scoping();
    let Some(Statement::FunctionDeclaration(func)) = program.body.first() else {
        return Err(SdkError::ScriptCompile {
            label: file_label.to_string(),
            message: "internal error: wrapped script did not parse as a function declaration"
                .to_string(),
        });
    };

    let lctx = make_lower_ctx(
        file_label,
        &wrapped,
        bindings,
        known_vm_functions,
        vm_fn_takes_ctx,
        declared_globals,
        allow_direct_nsdialogs,
        &scoping,
    );
    lower_function_body_with_synth(func, &lctx, true).map_err(|err| SdkError::ScriptCompile {
        label: file_label.to_string(),
        message: err.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
fn try_compile_expr_form(
    trimmed: &str,
    bindings: &HashMap<String, Value>,
    known_vm_functions: &HashMap<String, String>,
    vm_fn_takes_ctx: &HashSet<String>,
    declared_globals: &HashSet<String>,
    allow_direct_nsdialogs: bool,
    strip_leading_ctx: bool,
    file_label: &str,
) -> Result<Option<CompiledScript>, SdkError> {
    let wrapped = format!("const __rsis_fn = (\n{trimmed}\n);");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::ts()).parse();
    if parsed.fatal_error || !parsed.diagnostics.is_empty() {
        return Ok(None);
    }
    let program = allocator.alloc(parsed.program);
    if program.body.len() != 1 {
        return Ok(None);
    }
    let Some(Statement::VariableDeclaration(var_decl)) = program.body.first() else {
        return Ok(None);
    };
    let Some(init) = first_var_init(var_decl) else {
        return Ok(None);
    };
    let inner = unwrap_parens(init);
    if !matches!(
        inner,
        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
    ) {
        return Ok(None);
    }

    let semantic = SemanticBuilder::new()
        .with_check_syntax_error(true)
        .build(program);
    if let Some(diag) = semantic.diagnostics.first() {
        return Err(SdkError::ScriptCompile {
            label: file_label.to_string(),
            message: diag.to_string(),
        });
    }
    let scoping: Scoping = semantic.semantic.into_scoping();
    let lctx = make_lower_ctx(
        file_label,
        &wrapped,
        bindings,
        known_vm_functions,
        vm_fn_takes_ctx,
        declared_globals,
        allow_direct_nsdialogs,
        &scoping,
    );

    let lowered = match inner {
        Expression::ArrowFunctionExpression(arrow) => {
            lower_arrow_body_with_synth(arrow, &lctx, strip_leading_ctx)
        }
        Expression::FunctionExpression(func) => {
            lower_function_body_with_synth(func, &lctx, strip_leading_ctx)
        }
        _ => unreachable!(),
    };
    lowered.map(Some).map_err(|err| SdkError::ScriptCompile {
        label: file_label.to_string(),
        message: err.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
fn try_compile_method_form(
    trimmed: &str,
    bindings: &HashMap<String, Value>,
    known_vm_functions: &HashMap<String, String>,
    vm_fn_takes_ctx: &HashSet<String>,
    declared_globals: &HashSet<String>,
    allow_direct_nsdialogs: bool,
    strip_leading_ctx: bool,
    file_label: &str,
) -> Result<Option<CompiledScript>, SdkError> {
    let wrapped = format!("const __rsis_obj = {{\n{trimmed}\n}};");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::ts()).parse();
    if parsed.fatal_error || !parsed.diagnostics.is_empty() {
        return Ok(None);
    }
    let program = allocator.alloc(parsed.program);
    if program.body.len() != 1 {
        return Ok(None);
    }
    let Some(Statement::VariableDeclaration(var_decl)) = program.body.first() else {
        return Ok(None);
    };
    let Some(Expression::ObjectExpression(obj)) = first_var_init(var_decl) else {
        return Ok(None);
    };
    if obj.properties.len() != 1 {
        return Ok(None);
    }
    let ObjectPropertyKind::MethodProperty(method) = &obj.properties[0] else {
        return Ok(None);
    };
    let func = &method.value;

    let semantic = SemanticBuilder::new()
        .with_check_syntax_error(true)
        .build(program);
    if let Some(diag) = semantic.diagnostics.first() {
        return Err(SdkError::ScriptCompile {
            label: file_label.to_string(),
            message: diag.to_string(),
        });
    }
    let scoping: Scoping = semantic.semantic.into_scoping();
    let lctx = make_lower_ctx(
        file_label,
        &wrapped,
        bindings,
        known_vm_functions,
        vm_fn_takes_ctx,
        declared_globals,
        allow_direct_nsdialogs,
        &scoping,
    );
    lower_function_body_with_synth(func, &lctx, strip_leading_ctx)
        .map(Some)
        .map_err(|err| SdkError::ScriptCompile {
            label: file_label.to_string(),
            message: err.to_string(),
        })
}

fn first_var_init<'a>(var_decl: &'a VariableDeclaration<'a>) -> Option<&'a Expression<'a>> {
    var_decl.declarations.first()?.init.as_ref()
}

fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn first_param_is_ctx(params: &FormalParameters<'_>) -> bool {
    let Some(first) = params.items.first() else {
        return false;
    };
    let name = match &first.pattern {
        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
        BindingPattern::AssignmentPattern(ap) => match &ap.left {
            BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
            _ => None,
        },
        _ => None,
    };
    matches!(name, Some("ctx" | "context"))
}

/// Inspect a `$script` snippet using `oxc_parser` to determine whether its leading
/// formal parameter is `ctx` or `context`. Handles comments, TypeScript parameter
/// annotations, default parameter expressions, `async` modifiers, arrow functions,
/// function expressions, and object method shorthand without string slicing.
pub(crate) fn script_code_declares_leading_ctx(code: &str) -> bool {
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return false;
    }

    // 1. Arrow / function expression form: `const __rsis_fn = (<trimmed>);`
    {
        let wrapped = format!("const __rsis_fn = (\n{trimmed}\n);");
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, &wrapped, SourceType::ts()).parse();
        if !parsed.fatal_error && parsed.diagnostics.is_empty() && parsed.program.body.len() == 1 {
            if let Some(Statement::VariableDeclaration(var_decl)) = parsed.program.body.first() {
                if let Some(init) = first_var_init(var_decl) {
                    match unwrap_parens(init) {
                        Expression::ArrowFunctionExpression(arrow) => {
                            return first_param_is_ctx(&arrow.params);
                        }
                        Expression::FunctionExpression(func) => {
                            return first_param_is_ctx(&func.params);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // 2. Object method shorthand form: `const __rsis_obj = { <trimmed> };`
    {
        let wrapped = format!("const __rsis_obj = {{\n{trimmed}\n}};");
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, &wrapped, SourceType::ts()).parse();
        if !parsed.fatal_error && parsed.diagnostics.is_empty() && parsed.program.body.len() == 1 {
            if let Some(Statement::VariableDeclaration(var_decl)) = parsed.program.body.first() {
                if let Some(Expression::ObjectExpression(obj)) = first_var_init(var_decl) {
                    if obj.properties.len() == 1 {
                        if let ObjectPropertyKind::MethodProperty(method) = &obj.properties[0] {
                            return first_param_is_ctx(&method.value.params);
                        }
                    }
                }
            }
        }
    }

    false
}

fn looks_like_method_shorthand(s: &str) -> bool {
    let mut chars = s.char_indices();
    let Some((_, first)) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    let mut end = first.len_utf8();
    for (idx, ch) in chars {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    let ident = &s[..end];
    if JS_STMT_KEYWORDS.contains(&ident) {
        return false;
    }
    let rest = s[end..].trim_start();
    rest.starts_with('(')
}

#[allow(clippy::too_many_arguments)]
fn make_lower_ctx<'a>(
    file: &'a str,
    source: &'a str,
    bindings: &HashMap<String, Value>,
    known_vm_functions: &HashMap<String, String>,
    vm_fn_takes_ctx: &HashSet<String>,
    declared_globals: &HashSet<String>,
    allow_direct_nsdialogs: bool,
    scoping: &'a Scoping,
) -> LowerContext<'a> {
    LowerContext {
        file,
        source,
        ctx_param: Some("ctx".to_string()),
        allow_direct_nsdialogs,
        captured_consts: bindings.clone(),
        known_vm_functions: known_vm_functions.clone(),
        vm_fn_takes_ctx: vm_fn_takes_ctx.clone(),
        scoping: Some(scoping),
        declared_globals: declared_globals.clone(),
    }
}

/// Rename synthesized inline callback names emitted by `lower_vm` so multiple `$script` blocks
/// within one installer never collide with each other or user-defined VM functions.
pub(crate) fn uniquify_synth_fns(
    stmts: &mut [Stmt],
    synth_fns: &mut [SpecFunction],
    counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
) {
    if synth_fns.is_empty() {
        return;
    }
    let mut renames: HashMap<String, String> = HashMap::with_capacity(synth_fns.len());
    for f in synth_fns.iter_mut() {
        let new_name = loop {
            let cand = format!("__sdk_synth_{}", *counter);
            *counter += 1;
            if used_names_lc.insert(cand.to_ascii_lowercase()) {
                break cand;
            }
        };
        renames.insert(f.name.clone(), new_name.clone());
        f.name = new_name;
    }
    for s in stmts.iter_mut() {
        rewrite_stmt_fn_names(s, &renames);
    }
    for f in synth_fns.iter_mut() {
        for s in &mut f.body {
            rewrite_stmt_fn_names(s, &renames);
        }
    }
}

fn is_valid_js_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
        && !JS_STMT_KEYWORDS.contains(&s)
}

fn rewrite_stmt_fn_names(stmt: &mut Stmt, renames: &HashMap<String, String>) {
    match stmt {
        Stmt::Let { value, .. } | Stmt::Set { value, .. } | Stmt::Throw { value } => {
            rewrite_expr_fn_names(value, renames);
        }
        Stmt::Expr { expr } => rewrite_expr_fn_names(expr, renames),
        Stmt::If {
            cond,
            then_body,
            else_body,
        } => {
            rewrite_expr_fn_names(cond, renames);
            for s in then_body {
                rewrite_stmt_fn_names(s, renames);
            }
            for s in else_body {
                rewrite_stmt_fn_names(s, renames);
            }
        }
        Stmt::ForEach { iterable, body, .. } => {
            rewrite_expr_fn_names(iterable, renames);
            for s in body {
                rewrite_stmt_fn_names(s, renames);
            }
        }
        Stmt::While { cond, body } => {
            rewrite_expr_fn_names(cond, renames);
            for s in body {
                rewrite_stmt_fn_names(s, renames);
            }
        }
        Stmt::Try {
            try_body,
            catch_body,
            ..
        } => {
            for s in try_body {
                rewrite_stmt_fn_names(s, renames);
            }
            for s in catch_body {
                rewrite_stmt_fn_names(s, renames);
            }
        }
        Stmt::Return { value: Some(v) } => rewrite_expr_fn_names(v, renames),
        Stmt::Return { value: None }
        | Stmt::Break
        | Stmt::Continue
        | Stmt::CreateShortcut { .. }
        | Stmt::UserInfo { .. }
        | Stmt::Quit
        | Stmt::Reboot
        | Stmt::Abort { message: None } => {}
        Stmt::Abort { message: Some(m) } => rewrite_expr_fn_names(m, renames),
        Stmt::Assert { cond, message } => {
            rewrite_expr_fn_names(cond, renames);
            rewrite_expr_fn_names(message, renames);
        }
        Stmt::SetOutDir { path }
        | Stmt::CreateDir { path }
        | Stmt::DeleteFile { path, .. }
        | Stmt::RmDir { path, .. }
        | Stmt::SetFileAttributes { path, .. }
        | Stmt::RegDll { path, .. }
        | Stmt::WriteUninstaller { path } => rewrite_expr_fn_names(path, renames),
        Stmt::ExtractFile { dest, .. } => rewrite_expr_fn_names(dest, renames),
        Stmt::Rename { source, dest, .. } | Stmt::CopyFiles { source, dest, .. } => {
            rewrite_expr_fn_names(source, renames);
            rewrite_expr_fn_names(dest, renames);
        }
        Stmt::WriteTextFile { path, content } => {
            rewrite_expr_fn_names(path, renames);
            rewrite_expr_fn_names(content, renames);
        }
        Stmt::RegWrite {
            subkey,
            name,
            value,
            ..
        } => {
            rewrite_expr_fn_names(subkey, renames);
            rewrite_expr_fn_names(name, renames);
            rewrite_expr_fn_names(value, renames);
        }
        Stmt::RegDeleteValue { subkey, name, .. } => {
            rewrite_expr_fn_names(subkey, renames);
            rewrite_expr_fn_names(name, renames);
        }
        Stmt::RegDeleteKey { subkey, .. } => rewrite_expr_fn_names(subkey, renames),
        Stmt::IniWrite {
            file,
            section,
            key,
            value,
        } => {
            rewrite_expr_fn_names(file, renames);
            rewrite_expr_fn_names(section, renames);
            rewrite_expr_fn_names(key, renames);
            rewrite_expr_fn_names(value, renames);
        }
        Stmt::IniDeleteKey { file, section, key } => {
            rewrite_expr_fn_names(file, renames);
            rewrite_expr_fn_names(section, renames);
            rewrite_expr_fn_names(key, renames);
        }
        Stmt::IniDeleteSection { file, section } => {
            rewrite_expr_fn_names(file, renames);
            rewrite_expr_fn_names(section, renames);
        }
        Stmt::IniFlush { file } => rewrite_expr_fn_names(file, renames),
        Stmt::EnvSet { name, value, .. } => {
            rewrite_expr_fn_names(name, renames);
            rewrite_expr_fn_names(value, renames);
        }
        Stmt::EnvDelete { name, .. } => rewrite_expr_fn_names(name, renames),
        Stmt::EnvPathAdd { dir, .. } | Stmt::EnvPathRemove { dir, .. } => {
            rewrite_expr_fn_names(dir, renames);
        }
        Stmt::Exec { command, .. } => rewrite_expr_fn_names(command, renames),
        Stmt::ShellExec {
            verb, file, params, ..
        } => {
            rewrite_expr_fn_names(verb, renames);
            rewrite_expr_fn_names(file, renames);
            if let Some(p) = params {
                rewrite_expr_fn_names(p, renames);
            }
        }
        Stmt::ProcessKill { name } => rewrite_expr_fn_names(name, renames),
        Stmt::Sleep { ms } => rewrite_expr_fn_names(ms, renames),
        Stmt::DetailPrint { text } | Stmt::SetBrandingText { text } => {
            rewrite_expr_fn_names(text, renames);
        }
        Stmt::MessageBox { text, .. } => rewrite_expr_fn_names(text, renames),
        Stmt::UiSetControl { id, value } => {
            rewrite_expr_fn_names(id, renames);
            rewrite_expr_fn_names(value, renames);
        }
        Stmt::UiSetNextEnabled { enabled } => rewrite_expr_fn_names(enabled, renames),
        Stmt::UiSetHeader { title, subtitle } => {
            rewrite_expr_fn_names(title, renames);
            rewrite_expr_fn_names(subtitle, renames);
        }
        Stmt::UiWizardButton { value, .. } => rewrite_expr_fn_names(value, renames),
        Stmt::UiSetTheme {
            color_scheme,
            backdrop,
            corner,
            accent_color,
        } => {
            rewrite_expr_fn_names(color_scheme, renames);
            rewrite_expr_fn_names(backdrop, renames);
            rewrite_expr_fn_names(corner, renames);
            rewrite_expr_fn_names(accent_color, renames);
        }
        Stmt::SetWindowTitle { title } => rewrite_expr_fn_names(title, renames),
        Stmt::UiRunAsync {
            task_func,
            on_done_func,
        } => {
            if let Some(new_name) = renames.get(task_func.as_str()) {
                *task_func = new_name.clone();
            }
            if let Some(ref mut done) = on_done_func {
                if let Some(new_name) = renames.get(done.as_str()) {
                    *done = new_name.clone();
                }
            }
        }
        Stmt::NsDialog {
            dialog_op, args, ..
        } => {
            let cb_arg_idx = match dialog_op {
                NsDialogOpSpec::OnClick | NsDialogOpSpec::OnChange | NsDialogOpSpec::OnNotify => {
                    Some(1)
                }
                NsDialogOpSpec::OnBack
                | NsDialogOpSpec::CreateTimer
                | NsDialogOpSpec::KillTimer => Some(0),
                _ => None,
            };
            for (idx, a) in args.iter_mut().enumerate() {
                if cb_arg_idx == Some(idx) {
                    if let Expr::Str { value } | Expr::Template { value } = a {
                        if let Some(new_name) = renames.get(value.as_str()) {
                            *value = new_name.clone();
                            continue;
                        }
                    }
                }
                rewrite_expr_fn_names(a, renames);
            }
        }
        Stmt::StartMenu { args, .. } | Stmt::LangDialog { args, .. } => {
            for a in args {
                rewrite_expr_fn_names(a, renames);
            }
        }
        Stmt::UiControlState { target, args, .. } | Stmt::UiCanvas { target, args, .. } => {
            rewrite_expr_fn_names(target, renames);
            for a in args {
                rewrite_expr_fn_names(a, renames);
            }
        }
        Stmt::UiSendMessage {
            target,
            msg,
            w_param,
            l_param,
            ..
        } => {
            rewrite_expr_fn_names(target, renames);
            rewrite_expr_fn_names(msg, renames);
            rewrite_expr_fn_names(w_param, renames);
            rewrite_expr_fn_names(l_param, renames);
        }
    }
}

fn rewrite_expr_fn_names(expr: &mut Expr, renames: &HashMap<String, String>) {
    match expr {
        Expr::Call { func, args } => {
            if let Some(new_name) = renames.get(func.as_str()) {
                *func = new_name.clone();
            }
            for a in args {
                rewrite_expr_fn_names(a, renames);
            }
        }
        Expr::List { items } | Expr::StrOp { args: items, .. } | Expr::ListOp { args: items, .. } => {
            for a in items {
                rewrite_expr_fn_names(a, renames);
            }
        }
        Expr::Map { entries } => {
            for v in entries.values_mut() {
                rewrite_expr_fn_names(v, renames);
            }
        }
        Expr::Unary { expr: inner, .. } => rewrite_expr_fn_names(inner, renames),
        Expr::Binary { lhs, rhs, .. } => {
            rewrite_expr_fn_names(lhs, renames);
            rewrite_expr_fn_names(rhs, renames);
        }
        Expr::Index { target, index } => {
            rewrite_expr_fn_names(target, renames);
            rewrite_expr_fn_names(index, renames);
        }
        Expr::FileExists { path }
        | Expr::DirExists { path }
        | Expr::GetFileSize { path }
        | Expr::GetFullPath { path, .. }
        | Expr::ReadTextFile { path }
        | Expr::ReadDir { path }
        | Expr::GetSignerPublicKeyHash { path }
        | Expr::GetSignerThumbprint { path }
        | Expr::GetInstallerIdentity { path } => rewrite_expr_fn_names(path, renames),
        Expr::GetEnv { name } | Expr::ProcessRunning { name } => {
            rewrite_expr_fn_names(name, renames);
        }
        Expr::ExpandEnv { input } => rewrite_expr_fn_names(input, renames),
        Expr::RegRead { subkey, name, .. } => {
            rewrite_expr_fn_names(subkey, renames);
            rewrite_expr_fn_names(name, renames);
        }
        Expr::IniRead { file, section, key } => {
            rewrite_expr_fn_names(file, renames);
            rewrite_expr_fn_names(section, renames);
            rewrite_expr_fn_names(key, renames);
        }
        Expr::VerifySignature {
            path,
            spki_sha256,
            thumbprints,
            ..
        } => {
            rewrite_expr_fn_names(path, renames);
            for k in spki_sha256 {
                rewrite_expr_fn_names(k, renames);
            }
            for k in thumbprints {
                rewrite_expr_fn_names(k, renames);
            }
        }
        Expr::UiGetControl { id } => rewrite_expr_fn_names(id, renames),
        Expr::UiControlState { target, args, .. } => {
            rewrite_expr_fn_names(target, renames);
            for a in args {
                rewrite_expr_fn_names(a, renames);
            }
        }
        Expr::UiSendMessage {
            target,
            msg,
            w_param,
            l_param,
        } => {
            rewrite_expr_fn_names(target, renames);
            rewrite_expr_fn_names(msg, renames);
            rewrite_expr_fn_names(w_param, renames);
            rewrite_expr_fn_names(l_param, renames);
        }
        Expr::Null
        | Expr::Bool { .. }
        | Expr::Int { .. }
        | Expr::Str { .. }
        | Expr::Template { .. }
        | Expr::Var { .. }
        | Expr::Builtin { .. }
        | Expr::KnownFolder { .. }
        | Expr::LangStr { .. }
        | Expr::IsAdmin
        | Expr::IsWow64
        | Expr::GetWinVer { .. }
        | Expr::GetOsVersion => {}
    }
}
