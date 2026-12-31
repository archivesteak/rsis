//! Convert evaluated installer objects and runtime callbacks directly into [`InstallerSpec`]
//! with exact `file:line:col` span preservation (`ARCH-TS-01`), zero JSON intermediate,
//! native `inline_text`, and strict unknown-field diagnostics with Levenshtein hints.

mod functions;
mod pages;
mod sections;
mod spanned_de;

use std::collections::{HashMap, HashSet};

use super::{EvalEngine, EvalObjectData, EvalValue, ModuleId, MAX_JSON_DEPTH};
use crate::spec::unknown_fields::{deserialize_tracked, format_unknown_field};
use crate::spec::{CallbackAction, InstallerSpec, SpecCallbacks, SpecFunction, SpecSection, Stmt};
use crate::ts::error::{TsError, TsSpan};
use functions::collect_function_signatures;
use spanned_de::{
    check_spanned_layout_unknown_fields, collect_path_spans, lookup_best_span, SpannedNode,
    SpannedVal,
};

#[derive(Default)]
pub(super) struct LoweredPageHooks {
    pub(super) on_create: Option<Vec<Stmt>>,
    pub(super) on_show: Option<Vec<Stmt>>,
    pub(super) on_leave: Option<Vec<Stmt>>,
}

/// Typed Rust AST sidecar populated during materialization so lowered `Stmt` / `SpecFunction`
/// trees attach directly to [`InstallerSpec`] without any JSON roundtrip (`ARCH-TS-01`).
#[derive(Default)]
pub(super) struct LoweredSidecar {
    pub(super) top_level_run_stmts: Option<Vec<Stmt>>,
    pub(super) uninstall_run_stmts: Option<Vec<Stmt>>,
    pub(super) inst_callbacks: Vec<(String, TsSpan, Vec<Stmt>)>,
    pub(super) uninst_callbacks: Vec<(String, TsSpan, Vec<Stmt>)>,
    pub(super) section_steps: Vec<(bool, Vec<usize>, Vec<Stmt>)>,
    pub(super) page_hooks: Vec<(bool, usize, LoweredPageHooks)>,
    pub(super) synth_inst_fns: Vec<SpecFunction>,
    pub(super) synth_uninst_fns: Vec<SpecFunction>,
}

impl LoweredSidecar {
    fn attach_into(self, spec: &mut InstallerSpec) -> Result<(), TsError> {
        if let Some(stmts) = self.top_level_run_stmts {
            spec.steps.extend(stmts);
        }
        if let Some(stmts) = self.uninstall_run_stmts {
            spec.uninstall.get_or_insert_with(Default::default).steps.extend(stmts);
        }

        for (cb_key, cb_span, stmts) in self.inst_callbacks {
            assign_callback_field(&mut spec.callbacks, &cb_key, stmts, &cb_span)?;
        }
        for (cb_key, cb_span, stmts) in self.uninst_callbacks {
            assign_callback_field(&mut spec.uninstall_callbacks, &cb_key, stmts, &cb_span)?;
        }

        for (is_uninstall, sec_path, stmts) in self.section_steps {
            let roots: Option<&mut [SpecSection]> = if is_uninstall {
                spec.uninstall.as_mut().map(|u| u.sections.as_mut_slice())
            } else {
                Some(spec.sections.as_mut_slice())
            };
            let Some(mut cur_slice) = roots else {
                continue;
            };
            for (step_idx, &idx) in sec_path.iter().enumerate() {
                let Some(sec) = cur_slice.get_mut(idx) else {
                    break;
                };
                if step_idx + 1 == sec_path.len() {
                    sec.steps.extend(stmts);
                    break;
                }
                cur_slice = sec.children.as_mut_slice();
            }
        }

        for (is_uninstall, page_idx, hooks) in self.page_hooks {
            let page_opt = if is_uninstall {
                spec.uninstall
                    .as_mut()
                    .and_then(|u| u.pages.get_mut(page_idx))
            } else {
                spec.ui.pages.get_mut(page_idx)
            };
            if let Some(page) = page_opt {
                if let Some(stmts) = hooks.on_create {
                    page.on_create = stmts;
                }
                if let Some(stmts) = hooks.on_show {
                    page.on_show = stmts;
                }
                if let Some(stmts) = hooks.on_leave {
                    page.on_leave = stmts;
                }
            }
        }

        spec.functions.extend(self.synth_inst_fns);
        spec.uninstall_functions.extend(self.synth_uninst_fns);
        Ok(())
    }
}

fn assign_callback_field(
    cbs: &mut SpecCallbacks,
    key: &str,
    stmts: Vec<Stmt>,
    span: &TsSpan,
) -> Result<(), TsError> {
    let slot = match key {
        "onInit" | "on_init" => &mut cbs.on_init,
        "onInstSuccess" | "on_inst_success" => &mut cbs.on_inst_success,
        "onInstFailed" | "on_inst_failed" => &mut cbs.on_inst_failed,
        "onUserAbort" | "on_user_abort" => &mut cbs.on_user_abort,
        "onGuiInit" | "on_gui_init" => &mut cbs.on_gui_init,
        "onGuiEnd" | "on_gui_end" => &mut cbs.on_gui_end,
        "onMouseOverSection" | "on_mouse_over_section" => &mut cbs.on_mouse_over_section,
        "onVerifyInstDir" | "on_verify_inst_dir" => &mut cbs.on_verify_inst_dir,
        "onSelChange" | "on_sel_change" => &mut cbs.on_sel_change,
        "onRebootFailed" | "on_reboot_failed" => &mut cbs.on_reboot_failed,
        other => {
            return Err(TsError::eval(
                span.clone(),
                format_unknown_field("callbacks", other),
            ));
        }
    };
    *slot = Some(CallbackAction::Statements(stmts));
    Ok(())
}

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn resolve_opt_span(
        &self,
        raw: Option<(ModuleId, oxc_span::Span)>,
        fallback: &TsSpan,
    ) -> TsSpan {
        raw.map(|(mid, sp)| self.span(mid, sp))
            .unwrap_or_else(|| fallback.clone())
    }

    pub(super) fn build_installer_spec(
        &mut self,
        root: &EvalValue<'a>,
        entry_file: &str,
    ) -> Result<InstallerSpec, TsError> {
        let fallback_span = TsSpan::file_start(entry_file);
        let EvalValue::Object(root_rc) = root else {
            return Err(TsError::eval(
                fallback_span,
                format!(
                    "installer configuration must evaluate to an object, got `{}`",
                    root.type_of()
                ),
            ));
        };

        // Snapshot root data so no RefCell borrow is held while lowering callbacks.
        let (root_entries, root_key_spans, root_val_spans, root_span) = {
            let b = root_rc.borrow();
            (
                b.entries.clone(),
                b.key_spans.clone(),
                b.val_spans.clone(),
                self.resolve_opt_span(b.span, &fallback_span),
            )
        };

        // 1. Pre-scan declared global variables (including `page.layout` trees) and user-defined
        //    runtime functions so callbacks can validate `ctx.vars.*` and resolve calls.
        self.declared_globals = collect_declared_globals(&root_rc.borrow());
        let mut inst_known_fns: HashMap<String, String> = HashMap::new();
        let mut inst_fn_takes_ctx: HashSet<String> = HashSet::new();
        let mut uninst_known_fns: HashMap<String, String> = HashMap::new();
        let mut uninst_fn_takes_ctx: HashSet<String> = HashSet::new();

        collect_function_signatures(
            root_entries.get("functions"),
            &mut inst_known_fns,
            &mut inst_fn_takes_ctx,
        );
        collect_function_signatures(
            root_entries
                .get("uninstallFunctions")
                .or_else(|| root_entries.get("uninstall_functions")),
            &mut uninst_known_fns,
            &mut uninst_fn_takes_ctx,
        );

        let mut sidecar = LoweredSidecar::default();

        // 2. Transform the root object into a span-preserving `SpannedNode` tree while lowering
        //    runtime closures directly into typed Rust ASTs stored in `sidecar`.
        let mut mat_entries: Vec<(String, TsSpan, SpannedNode)> = Vec::new();

        for (key, val) in &root_entries {
            let kspan = self.resolve_opt_span(root_key_spans.get(key).copied(), &root_span);
            let vspan = self.resolve_opt_span(root_val_spans.get(key).copied(), &kspan);
            match key.as_str() {
                "functions" => {
                    let fns = self.lower_functions_field(
                        val,
                        &inst_known_fns,
                        &inst_fn_takes_ctx,
                        &vspan,
                    )?;
                    sidecar.synth_inst_fns.extend(fns);
                }
                "uninstallFunctions" | "uninstall_functions" => {
                    let fns = self.lower_functions_field(
                        val,
                        &uninst_known_fns,
                        &uninst_fn_takes_ctx,
                        &vspan,
                    )?;
                    sidecar.synth_uninst_fns.extend(fns);
                }
                "callbacks" => {
                    let cb_node = self.lower_callbacks_field(
                        val,
                        &inst_known_fns,
                        &inst_fn_takes_ctx,
                        &mut sidecar.synth_inst_fns,
                        &mut sidecar.inst_callbacks,
                        &vspan,
                    )?;
                    mat_entries.push(("callbacks".to_string(), kspan, cb_node));
                }
                "uninstallCallbacks" | "uninstall_callbacks" => {
                    let cb_node = self.lower_callbacks_field(
                        val,
                        &uninst_known_fns,
                        &uninst_fn_takes_ctx,
                        &mut sidecar.synth_uninst_fns,
                        &mut sidecar.uninst_callbacks,
                        &vspan,
                    )?;
                    mat_entries.push(("uninstallCallbacks".to_string(), kspan, cb_node));
                }
                "sections" => {
                    let mut sec_path = Vec::new();
                    let sec_node = self.lower_sections_field(
                        val,
                        &inst_known_fns,
                        &inst_fn_takes_ctx,
                        &mut sidecar,
                        false,
                        &mut sec_path,
                        &vspan,
                        0,
                    )?;
                    mat_entries.push(("sections".to_string(), kspan, sec_node));
                }
                "ui" => {
                    let ui_node = self.lower_ui_field(
                        val,
                        &inst_known_fns,
                        &inst_fn_takes_ctx,
                        &mut sidecar,
                        &vspan,
                    )?;
                    mat_entries.push(("ui".to_string(), kspan, ui_node));
                }
                "uninstall" => {
                    let un_node = self.lower_uninstall_field(
                        val,
                        &uninst_known_fns,
                        &uninst_fn_takes_ctx,
                        &mut sidecar,
                        &vspan,
                    )?;
                    mat_entries.push(("uninstall".to_string(), kspan, un_node));
                }
                "files" => {
                    let files_node = self.convert_files_field(val, &vspan)?;
                    mat_entries.push(("files".to_string(), kspan, files_node));
                }
                "run" | "install" => {
                    if let EvalValue::Function(ref f) = val {
                        let (_, stmts, nested) = self.lower_closure_to_stmts_with_synth(
                            f,
                            true,
                            false,
                            &inst_known_fns,
                            &inst_fn_takes_ctx,
                        )?;
                        sidecar.synth_inst_fns.extend(nested);
                        sidecar.top_level_run_stmts = Some(stmts);
                    } else if !matches!(val, EvalValue::Undefined | EvalValue::Null) {
                        return Err(TsError::eval(
                            vspan,
                            format!("`{key}` must be a function `(ctx) => {{ ... }}`"),
                        ));
                    }
                }
                "steps" => {
                    if let EvalValue::Function(ref f) = val {
                        let (_, stmts, nested) = self.lower_closure_to_stmts_with_synth(
                            f,
                            true,
                            false,
                            &inst_known_fns,
                            &inst_fn_takes_ctx,
                        )?;
                        sidecar.synth_inst_fns.extend(nested);
                        sidecar.top_level_run_stmts = Some(stmts);
                    } else {
                        mat_entries.push((
                            "steps".to_string(),
                            kspan,
                            self.eval_to_spanned(val, &vspan)?,
                        ));
                    }
                }
                _ => {
                    if !matches!(val, EvalValue::Undefined) {
                        mat_entries.push((
                            key.clone(),
                            kspan,
                            self.eval_to_spanned(val, &vspan)?,
                        ));
                    }
                }
            }
        }

        let mat_root = SpannedNode::new(SpannedVal::Map(mat_entries), root_span.clone());
        let mut path_spans = HashMap::new();
        collect_path_spans(&mat_root, "", &mut path_spans);

        // 3. Deserialize directly from `&SpannedNode` via `deserialize_tracked`, reporting exact
        //    `file:line:col` spans + Levenshtein hints for unknown fields and schema errors!
        let tracked = deserialize_tracked::<_, InstallerSpec>(&mat_root).map_err(|err| {
            let err_span = lookup_best_span(&path_spans, &err.path, false, &root_span);
            if err.path.is_empty() {
                TsError::eval(
                    err_span,
                    format!("invalid installer specification: {}", err.error),
                )
            } else {
                TsError::eval(
                    err_span,
                    format!(
                        "invalid installer specification at `{}`: {}",
                        err.path, err.error
                    ),
                )
            }
        })?;

        let mut unknown_errs: Vec<(TsSpan, String)> = Vec::new();
        for diag in &tracked.unknown_fields {
            let span = lookup_best_span(&path_spans, &diag.path, true, &root_span);
            unknown_errs.push((span, format!("{}: {}", diag.path, diag.message)));
        }
        check_spanned_layout_unknown_fields(&mat_root, &mut unknown_errs);
        if let Some((first_span, first_msg)) = unknown_errs.first() {
            let msg = if unknown_errs.len() == 1 {
                first_msg.clone()
            } else {
                let extra = unknown_errs
                    .iter()
                    .skip(1)
                    .map(|(sp, m)| format!("  - {sp}: {m}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                format!("{first_msg}\nadditional unknown fields:\n{extra}")
            };
            return Err(TsError::eval(first_span.clone(), msg));
        }

        let mut spec = tracked.value;
        sidecar.attach_into(&mut spec)?;

        Ok(spec)
    }

    fn lower_uninstall_field(
        &mut self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        sidecar: &mut LoweredSidecar,
        fallback: &TsSpan,
    ) -> Result<SpannedNode, TsError> {
        let EvalValue::Object(obj_rc) = val else {
            return self.eval_to_spanned(val, fallback);
        };
        let (entries, key_spans, val_spans, obj_span) = {
            let b = obj_rc.borrow();
            (
                b.entries.clone(),
                b.key_spans.clone(),
                b.val_spans.clone(),
                self.resolve_opt_span(b.span, fallback),
            )
        };
        let mut out = Vec::new();

        for (k, v) in &entries {
            let kspan = self.resolve_opt_span(key_spans.get(k).copied(), &obj_span);
            let vspan = self.resolve_opt_span(val_spans.get(k).copied(), &kspan);
            match k.as_str() {
                "sections" => {
                    let mut sec_path = Vec::new();
                    out.push((
                        "sections".to_string(),
                        kspan,
                        self.lower_sections_field(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            sidecar,
                            true,
                            &mut sec_path,
                            &vspan,
                            0,
                        )?,
                    ));
                }
                "pages" => {
                    out.push((
                        "pages".to_string(),
                        kspan,
                        self.lower_pages_field(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            sidecar,
                            true,
                            &vspan,
                        )?,
                    ));
                }
                "run" => {
                    if let EvalValue::Function(closure) = v {
                        let (_, stmts, nested) = self.lower_closure_to_stmts_with_synth(
                            closure,
                            true,
                            false,
                            known_fns,
                            fn_takes_ctx,
                        )?;
                        sidecar.synth_uninst_fns.extend(nested);
                        sidecar.uninstall_run_stmts = Some(stmts);
                    } else if !matches!(v, EvalValue::Undefined | EvalValue::Null) {
                        return Err(TsError::eval(
                            vspan,
                            "`uninstall.run` must be a function `(ctx) => { ... }`",
                        ));
                    }
                }
                "steps" => {
                    if let EvalValue::Function(closure) = v {
                        let (_, stmts, nested) = self.lower_closure_to_stmts_with_synth(
                            closure,
                            true,
                            false,
                            known_fns,
                            fn_takes_ctx,
                        )?;
                        sidecar.synth_uninst_fns.extend(nested);
                        sidecar.uninstall_run_stmts = Some(stmts);
                    } else {
                        out.push((
                            "steps".to_string(),
                            kspan,
                            self.eval_to_spanned(v, &vspan)?,
                        ));
                    }
                }
                _ => {
                    if !matches!(v, EvalValue::Undefined) {
                        out.push((k.clone(), kspan, self.eval_to_spanned(v, &vspan)?));
                    }
                }
            }
        }

        Ok(SpannedNode::new(SpannedVal::Map(out), obj_span))
    }

    fn eval_to_spanned(
        &self,
        val: &EvalValue<'a>,
        fallback: &TsSpan,
    ) -> Result<SpannedNode, TsError> {
        self.eval_to_spanned_bounded(val, fallback, MAX_JSON_DEPTH)
    }

    fn eval_to_spanned_bounded(
        &self,
        val: &EvalValue<'a>,
        fallback: &TsSpan,
        remaining_depth: usize,
    ) -> Result<SpannedNode, TsError> {
        if remaining_depth == 0 {
            return Err(TsError::eval(
                fallback.clone(),
                format!("configuration nesting depth exceeded maximum ({MAX_JSON_DEPTH})"),
            ));
        }
        match val {
            EvalValue::Null | EvalValue::Undefined => Ok(SpannedNode::null(fallback.clone())),
            EvalValue::Bool(b) => Ok(SpannedNode::new(SpannedVal::Bool(*b), fallback.clone())),
            EvalValue::Number(n) => {
                if !n.is_finite() {
                    return Err(TsError::eval(
                        fallback.clone(),
                        "non-finite numeric value in installer configuration",
                    ));
                }
                if n.fract() == 0.0
                    && *n >= (i64::MIN as f64)
                    && *n < 9_223_372_036_854_775_808.0
                {
                    Ok(SpannedNode::new(
                        SpannedVal::Int(*n as i64),
                        fallback.clone(),
                    ))
                } else {
                    Ok(SpannedNode::new(SpannedVal::Float(*n), fallback.clone()))
                }
            }
            EvalValue::String(s) => Ok(SpannedNode::str(s.clone(), fallback.clone())),
            EvalValue::Array(arr_rc) => {
                let b = arr_rc.borrow();
                let arr_span = self.resolve_opt_span(b.span, fallback);
                let mut out = Vec::with_capacity(b.items.len());
                for (idx, item) in b.items.iter().enumerate() {
                    let ispan = self.resolve_opt_span(
                        b.item_spans.get(idx).copied().flatten(),
                        &arr_span,
                    );
                    out.push(self.eval_to_spanned_bounded(item, &ispan, remaining_depth - 1)?);
                }
                Ok(SpannedNode::new(SpannedVal::Seq(out), arr_span))
            }
            EvalValue::Object(obj_rc) => {
                let b = obj_rc.borrow();
                let obj_span = self.resolve_opt_span(b.span, fallback);
                let mut out = Vec::with_capacity(b.entries.len());
                for (k, v) in &b.entries {
                    if !matches!(v, EvalValue::Undefined) {
                        let kspan = self.resolve_opt_span(b.key_spans.get(k).copied(), &obj_span);
                        let vspan = self.resolve_opt_span(b.val_spans.get(k).copied(), &kspan);
                        out.push((
                            k.clone(),
                            kspan,
                            self.eval_to_spanned_bounded(v, &vspan, remaining_depth - 1)?,
                        ));
                    }
                }
                Ok(SpannedNode::new(SpannedVal::Map(out), obj_span))
            }
            EvalValue::Function(f) => Err(TsError::eval(
                self.span(f.module_id, f.span),
                "unexpected function in declarative data position (callbacks are supported on `callbacks`, `sections[].run`, `ui.pages[]`, `functions`, and top-level `run`)",
            )),
            EvalValue::Builtin(_) => Err(TsError::eval(
                fallback.clone(),
                "unexpected built-in helper function in declarative data position",
            )),
        }
    }
}

fn collect_declared_globals(root_obj: &EvalObjectData<'_>) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut add = |raw: &str| {
        let clean = raw.strip_prefix('$').unwrap_or(raw);
        if !clean.is_empty() {
            out.insert(clean.to_ascii_lowercase());
        }
    };

    if let Some(EvalValue::Object(vars)) = root_obj.entries.get("variables") {
        for name in vars.borrow().entries.keys() {
            add(name);
        }
    }

    if let Some(EvalValue::Object(ui_rc)) = root_obj.entries.get("ui") {
        let ui = ui_rc.borrow();
        if let Some(EvalValue::Object(sm_rc)) = ui
            .entries
            .get("startMenu")
            .or_else(|| ui.entries.get("start_menu"))
        {
            let sm = sm_rc.borrow();
            let var_name = sm
                .entries
                .get("varName")
                .or_else(|| sm.entries.get("var_name"))
                .and_then(|v| match v {
                    EvalValue::String(s) => Some(s.as_str()),
                    _ => None,
                })
                .unwrap_or("STARTMENU_FOLDER");
            add(var_name);
        }
        if let Some(pages) = ui.entries.get("pages") {
            collect_page_declared_globals(pages, &mut add);
        }
    }

    if let Some(EvalValue::Object(uninstall_rc)) = root_obj.entries.get("uninstall") {
        let uninstall = uninstall_rc.borrow();
        if let Some(pages) = uninstall.entries.get("pages") {
            collect_page_declared_globals(pages, &mut add);
        }
    }

    out
}

fn collect_page_declared_globals(val: &EvalValue<'_>, add: &mut impl FnMut(&str)) {
    let EvalValue::Array(pages_rc) = val else {
        return;
    };
    for page in &pages_rc.borrow().items {
        let EvalValue::Object(map_rc) = page else {
            continue;
        };
        let map = map_rc.borrow();
        if let Some(EvalValue::String(dv)) = map
            .entries
            .get("dirVar")
            .or_else(|| map.entries.get("dir_var"))
        {
            add(dv);
        }
        if let Some(EvalValue::Array(ctrls_rc)) = map.entries.get("controls") {
            for ctrl in &ctrls_rc.borrow().items {
                collect_layout_declared_globals(ctrl, add, MAX_JSON_DEPTH);
            }
        }
        if let Some(layout) = map.entries.get("layout") {
            collect_layout_declared_globals(layout, add, MAX_JSON_DEPTH);
        }
    }
}

fn collect_layout_declared_globals(
    node: &EvalValue<'_>,
    add: &mut impl FnMut(&str),
    remaining_depth: usize,
) {
    if remaining_depth == 0 {
        return;
    }
    let EvalValue::Object(map_rc) = node else {
        return;
    };
    let map = map_rc.borrow();
    if let Some(EvalValue::String(bv)) = map
        .entries
        .get("bindVar")
        .or_else(|| map.entries.get("bind_var"))
    {
        add(bv);
    }
    if let Some(EvalValue::Array(children_rc)) = map.entries.get("children") {
        for child in &children_rc.borrow().items {
            collect_layout_declared_globals(child, add, remaining_depth - 1);
        }
    }
}
