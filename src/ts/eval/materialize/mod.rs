//! Convert evaluated installer objects and runtime callbacks into a validated [`InstallerSpec`].

mod functions;
mod pages;
mod sections;

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use super::{EvalEngine, EvalValue, MAX_JSON_DEPTH};
use crate::spec::{InstallerSpec, SpecError, SpecFunction, Stmt};
use crate::ts::error::{TsError, TsSpan};
use functions::collect_function_signatures;

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn build_installer_spec(
        &mut self,
        root: &EvalValue<'a>,
        entry_file: &str,
    ) -> Result<InstallerSpec, TsError> {
        let EvalValue::Object(root_map) = root else {
            return Err(TsError::eval(
                TsSpan::file_start(entry_file),
                format!(
                    "installer configuration must evaluate to an object, got `{}`",
                    root.type_of()
                ),
            ));
        };

        // 1. Pre-scan declared global variables (including `page.layout` trees) and user-defined
        //    runtime functions so callbacks can validate `ctx.vars.*` and resolve calls.
        self.declared_globals = collect_declared_globals(root_map);
        let mut inst_known_fns: HashMap<String, String> = HashMap::new();
        let mut inst_fn_takes_ctx: HashSet<String> = HashSet::new();
        let mut uninst_known_fns: HashMap<String, String> = HashMap::new();
        let mut uninst_fn_takes_ctx: HashSet<String> = HashSet::new();

        collect_function_signatures(
            root_map.get("functions"),
            &mut inst_known_fns,
            &mut inst_fn_takes_ctx,
        );
        collect_function_signatures(
            root_map
                .get("uninstallFunctions")
                .or_else(|| root_map.get("uninstall_functions")),
            &mut uninst_known_fns,
            &mut uninst_fn_takes_ctx,
        );

        let mut synth_inst_fns: Vec<SpecFunction> = Vec::new();
        let mut synth_uninst_fns: Vec<SpecFunction> = Vec::new();

        // 2. Transform the root object into serde-compatible JSON while lowering runtime JS/TS
        //    callbacks, sections, pages, controls, layouts, and functions via `lower_vm`.
        let mut json_root = serde_json::Map::new();
        let mut top_level_run_stmts: Option<Vec<Stmt>> = None;

        for (key, val) in root_map {
            match key.as_str() {
                "functions" => {
                    let fns = self.lower_functions_field(
                        val,
                        &inst_known_fns,
                        &inst_fn_takes_ctx,
                        entry_file,
                    )?;
                    synth_inst_fns.extend(fns);
                }
                "uninstallFunctions" | "uninstall_functions" => {
                    let fns = self.lower_functions_field(
                        val,
                        &uninst_known_fns,
                        &uninst_fn_takes_ctx,
                        entry_file,
                    )?;
                    synth_uninst_fns.extend(fns);
                }
                "callbacks" => {
                    let cb_json = self.lower_callbacks_field(
                        val,
                        &inst_known_fns,
                        &inst_fn_takes_ctx,
                        &mut synth_inst_fns,
                        entry_file,
                    )?;
                    json_root.insert("callbacks".to_string(), cb_json);
                }
                "uninstallCallbacks" | "uninstall_callbacks" => {
                    let cb_json = self.lower_callbacks_field(
                        val,
                        &uninst_known_fns,
                        &uninst_fn_takes_ctx,
                        &mut synth_uninst_fns,
                        entry_file,
                    )?;
                    json_root.insert("uninstallCallbacks".to_string(), cb_json);
                }
                "sections" => {
                    let sec_json = self.lower_sections_field(
                        val,
                        &inst_known_fns,
                        &inst_fn_takes_ctx,
                        &mut synth_inst_fns,
                        entry_file,
                    )?;
                    json_root.insert("sections".to_string(), sec_json);
                }
                "ui" => {
                    let ui_json = self.lower_ui_field(
                        val,
                        &inst_known_fns,
                        &inst_fn_takes_ctx,
                        &mut synth_inst_fns,
                        entry_file,
                    )?;
                    json_root.insert("ui".to_string(), ui_json);
                }
                "uninstall" => {
                    let un_json = self.lower_uninstall_field(
                        val,
                        &uninst_known_fns,
                        &uninst_fn_takes_ctx,
                        &mut synth_uninst_fns,
                        entry_file,
                    )?;
                    json_root.insert("uninstall".to_string(), un_json);
                }
                "files" => {
                    let files_json = self.convert_files_field(val, entry_file)?;
                    json_root.insert("files".to_string(), files_json);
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
                        synth_inst_fns.extend(nested);
                        top_level_run_stmts = Some(stmts);
                    } else if !matches!(val, EvalValue::Undefined | EvalValue::Null) {
                        return Err(TsError::eval(
                            TsSpan::file_start(entry_file),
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
                        synth_inst_fns.extend(nested);
                        top_level_run_stmts = Some(stmts);
                    } else {
                        json_root.insert("steps".to_string(), self.eval_to_json(val, entry_file)?);
                    }
                }
                _ => {
                    if !matches!(val, EvalValue::Undefined) {
                        json_root.insert(key.clone(), self.eval_to_json(val, entry_file)?);
                    }
                }
            }
        }

        if let Some(run_stmts) = top_level_run_stmts {
            let mut merged = match json_root.remove("steps") {
                Some(serde_json::Value::Array(arr)) => arr,
                _ => Vec::new(),
            };
            for s in run_stmts {
                merged.push(
                    serde_json::to_value(s)
                        .map_err(|e| TsError::eval(TsSpan::file_start(entry_file), e.to_string()))?,
                );
            }
            json_root.insert("steps".to_string(), serde_json::Value::Array(merged));
        }

        if !synth_inst_fns.is_empty() {
            json_root.insert(
                "functions".to_string(),
                serde_json::to_value(&synth_inst_fns)
                    .map_err(|e| TsError::eval(TsSpan::file_start(entry_file), e.to_string()))?,
            );
        }
        if !synth_uninst_fns.is_empty() {
            json_root.insert(
                "uninstallFunctions".to_string(),
                serde_json::to_value(&synth_uninst_fns)
                    .map_err(|e| TsError::eval(TsSpan::file_start(entry_file), e.to_string()))?,
            );
        }

        let spec: InstallerSpec = serde_json::from_value(serde_json::Value::Object(json_root))
            .map_err(|err| {
                TsError::Spec(SpecError::validation(
                    "installerConfig",
                    format!("invalid installer specification: {err}"),
                ))
            })?;

        Ok(spec)
    }

    fn lower_uninstall_field(
        &mut self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        entry_file: &str,
    ) -> Result<serde_json::Value, TsError> {
        let EvalValue::Object(map) = val else {
            return self.eval_to_json(val, entry_file);
        };
        let mut out = serde_json::Map::new();
        let mut run_stmts: Option<Vec<Stmt>> = None;

        for (k, v) in map {
            match k.as_str() {
                "sections" => {
                    out.insert(
                        "sections".to_string(),
                        self.lower_sections_field(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            synth_fns,
                            entry_file,
                        )?,
                    );
                }
                "pages" => {
                    out.insert(
                        "pages".to_string(),
                        self.lower_pages_field(v, known_fns, fn_takes_ctx, synth_fns, entry_file)?,
                    );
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
                        synth_fns.extend(nested);
                        run_stmts = Some(stmts);
                    } else if !matches!(v, EvalValue::Undefined | EvalValue::Null) {
                        return Err(TsError::eval(
                            TsSpan::file_start(entry_file),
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
                        synth_fns.extend(nested);
                        run_stmts = Some(stmts);
                    } else {
                        out.insert("steps".to_string(), self.eval_to_json(v, entry_file)?);
                    }
                }
                _ => {
                    if !matches!(v, EvalValue::Undefined) {
                        out.insert(k.clone(), self.eval_to_json(v, entry_file)?);
                    }
                }
            }
        }

        if let Some(stmts) = run_stmts {
            let mut merged = match out.remove("steps") {
                Some(serde_json::Value::Array(arr)) => arr,
                _ => Vec::new(),
            };
            for s in stmts {
                merged.push(
                    serde_json::to_value(s)
                        .map_err(|e| TsError::eval(TsSpan::file_start(entry_file), e.to_string()))?,
                );
            }
            out.insert("steps".to_string(), serde_json::Value::Array(merged));
        }

        Ok(serde_json::Value::Object(out))
    }

    pub(super) fn eval_to_json(
        &self,
        val: &EvalValue<'a>,
        entry_file: &str,
    ) -> Result<serde_json::Value, TsError> {
        self.eval_to_json_bounded(val, entry_file, MAX_JSON_DEPTH)
    }

    fn eval_to_json_bounded(
        &self,
        val: &EvalValue<'a>,
        entry_file: &str,
        remaining_depth: usize,
    ) -> Result<serde_json::Value, TsError> {
        if remaining_depth == 0 {
            return Err(TsError::eval(
                TsSpan::file_start(entry_file),
                format!("configuration nesting depth exceeded maximum ({MAX_JSON_DEPTH})"),
            ));
        }
        match val {
            EvalValue::Null | EvalValue::Undefined => Ok(serde_json::Value::Null),
            EvalValue::Bool(b) => Ok(serde_json::Value::Bool(*b)),
            EvalValue::Number(n) => {
                if !n.is_finite() {
                    return Err(TsError::eval(
                        TsSpan::file_start(entry_file),
                        "non-finite numeric value in installer configuration",
                    ));
                }
                if n.fract() == 0.0 && *n >= (i64::MIN as f64) && *n < 9_223_372_036_854_775_808.0 {
                    Ok(serde_json::Value::Number(serde_json::Number::from(
                        *n as i64,
                    )))
                } else {
                    serde_json::Number::from_f64(*n)
                        .map(serde_json::Value::Number)
                        .ok_or_else(|| {
                            TsError::eval(
                                TsSpan::file_start(entry_file),
                                "invalid floating-point number in installer configuration",
                            )
                        })
                }
            }
            EvalValue::String(s) => Ok(serde_json::Value::String(s.clone())),
            EvalValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    // Preserve JS array indices: `undefined` elements serialize as `null`.
                    out.push(self.eval_to_json_bounded(item, entry_file, remaining_depth - 1)?);
                }
                Ok(serde_json::Value::Array(out))
            }
            EvalValue::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if !matches!(v, EvalValue::Undefined) {
                        out.insert(
                            k.clone(),
                            self.eval_to_json_bounded(v, entry_file, remaining_depth - 1)?,
                        );
                    }
                }
                Ok(serde_json::Value::Object(out))
            }
            EvalValue::Function(f) => Err(TsError::eval(
                self.span(f.module_id, f.span),
                "unexpected function in declarative data position (callbacks are supported on `callbacks`, `sections[].run`, `ui.pages[]`, `functions`, and top-level `run`)",
            )),
            EvalValue::Builtin(_) => Err(TsError::eval(
                TsSpan::file_start(entry_file),
                "unexpected built-in helper function in declarative data position",
            )),
        }
    }
}

fn collect_declared_globals(root_map: &IndexMap<String, EvalValue<'_>>) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut add = |raw: &str| {
        let clean = raw.strip_prefix('$').unwrap_or(raw);
        if !clean.is_empty() {
            out.insert(clean.to_ascii_lowercase());
        }
    };

    if let Some(EvalValue::Object(vars)) = root_map.get("variables") {
        for name in vars.keys() {
            add(name);
        }
    }

    if let Some(EvalValue::Object(ui)) = root_map.get("ui") {
        if let Some(EvalValue::Object(sm)) = ui.get("startMenu").or_else(|| ui.get("start_menu")) {
            let var_name = sm
                .get("varName")
                .or_else(|| sm.get("var_name"))
                .and_then(|v| match v {
                    EvalValue::String(s) => Some(s.as_str()),
                    _ => None,
                })
                .unwrap_or("STARTMENU_FOLDER");
            add(var_name);
        }
        if let Some(pages) = ui.get("pages") {
            collect_page_declared_globals(pages, &mut add);
        }
    }

    if let Some(EvalValue::Object(uninstall)) = root_map.get("uninstall") {
        if let Some(pages) = uninstall.get("pages") {
            collect_page_declared_globals(pages, &mut add);
        }
    }

    out
}

fn collect_page_declared_globals(val: &EvalValue<'_>, add: &mut impl FnMut(&str)) {
    let EvalValue::Array(pages) = val else { return };
    for page in pages {
        let EvalValue::Object(map) = page else {
            continue;
        };
        if let Some(EvalValue::String(dv)) = map.get("dirVar").or_else(|| map.get("dir_var")) {
            add(dv);
        }
        if let Some(EvalValue::Array(ctrls)) = map.get("controls") {
            for ctrl in ctrls {
                collect_layout_declared_globals(ctrl, add, MAX_JSON_DEPTH);
            }
        }
        if let Some(layout) = map.get("layout") {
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
    let EvalValue::Object(map) = node else {
        return;
    };
    if let Some(EvalValue::String(bv)) = map.get("bindVar").or_else(|| map.get("bind_var")) {
        add(bv);
    }
    if let Some(EvalValue::Array(children)) = map.get("children") {
        for child in children {
            collect_layout_declared_globals(child, add, remaining_depth - 1);
        }
    }
}
