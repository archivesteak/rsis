//! Page, layout tree, and control callbacks, including synthesized VM functions.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use super::super::{EvalEngine, EvalValue};
use crate::spec::SpecFunction;
use crate::ts::error::{TsError, TsSpan};

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn lower_ui_field(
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
        for (k, v) in map {
            if k == "pages" {
                out.insert(
                    "pages".to_string(),
                    self.lower_pages_field(v, known_fns, fn_takes_ctx, synth_fns, entry_file)?,
                );
            } else if !matches!(v, EvalValue::Undefined) {
                out.insert(k.clone(), self.eval_to_json(v, entry_file)?);
            }
        }
        Ok(serde_json::Value::Object(out))
    }

    pub(super) fn lower_pages_field(
        &mut self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        entry_file: &str,
    ) -> Result<serde_json::Value, TsError> {
        let EvalValue::Array(pages) = val else {
            return self.eval_to_json(val, entry_file);
        };
        let mut out = Vec::with_capacity(pages.len());
        for page in pages {
            let EvalValue::Object(map) = page else {
                out.push(self.eval_to_json(page, entry_file)?);
                continue;
            };
            let inferred_kind = if map.contains_key("kind") {
                None
            } else if map.contains_key("controls") || map.contains_key("layout") {
                Some("nativeCustom")
            } else {
                Some("custom")
            };
            let is_custom_nsdialogs = inferred_kind == Some("custom")
                || map.get("kind").is_some_and(|v| {
                    matches!(v, EvalValue::String(s) if s.eq_ignore_ascii_case("custom"))
                });

            let mut page_json = serde_json::Map::new();
            if let Some(k) = inferred_kind {
                page_json.insert("kind".to_string(), serde_json::Value::String(k.to_string()));
            }
            for (k, v) in map {
                match k.as_str() {
                    "onCreate" | "on_create" | "pre" => match v {
                        EvalValue::Function(closure) => {
                            let (_, stmts, nested_fns) = self.lower_closure_to_stmts_with_synth(
                                closure,
                                true,
                                is_custom_nsdialogs,
                                known_fns,
                                fn_takes_ctx,
                            )?;
                            synth_fns.extend(nested_fns);
                            page_json.insert(
                                "onCreate".to_string(),
                                serde_json::to_value(stmts).map_err(|e| {
                                    TsError::eval(TsSpan::file_start(entry_file), e.to_string())
                                })?,
                            );
                        }
                        EvalValue::String(fn_name) => {
                            page_json.insert(
                                "preFunc".to_string(),
                                serde_json::Value::String(fn_name.clone()),
                            );
                        }
                        other => {
                            page_json.insert(
                                "onCreate".to_string(),
                                self.eval_to_json(other, entry_file)?,
                            );
                        }
                    },
                    "onLeave" | "on_leave" | "leave" => match v {
                        EvalValue::Function(closure) => {
                            let (_, stmts, nested_fns) = self.lower_closure_to_stmts_with_synth(
                                closure,
                                true,
                                is_custom_nsdialogs,
                                known_fns,
                                fn_takes_ctx,
                            )?;
                            synth_fns.extend(nested_fns);
                            page_json.insert(
                                "onLeave".to_string(),
                                serde_json::to_value(stmts).map_err(|e| {
                                    TsError::eval(TsSpan::file_start(entry_file), e.to_string())
                                })?,
                            );
                        }
                        EvalValue::String(fn_name) => {
                            page_json.insert(
                                "leaveFunc".to_string(),
                                serde_json::Value::String(fn_name.clone()),
                            );
                        }
                        other => {
                            page_json.insert(
                                "onLeave".to_string(),
                                self.eval_to_json(other, entry_file)?,
                            );
                        }
                    },
                    "onShow" | "on_show" | "show" => match v {
                        EvalValue::Undefined | EvalValue::Null => {}
                        EvalValue::Function(closure) => {
                            let synth_name = format!("__ts_page_show_{}", self.next_synth_id());
                            let (params, body, nested_fns) =
                                self.lower_closure_to_stmts_with_synth(
                                    closure,
                                    true,
                                    is_custom_nsdialogs,
                                    known_fns,
                                    fn_takes_ctx,
                                )?;
                            synth_fns.extend(nested_fns);
                            synth_fns.push(SpecFunction {
                                name: synth_name.clone(),
                                params,
                                body,
                            });
                            page_json.insert(
                                "showFunc".to_string(),
                                serde_json::Value::String(synth_name),
                            );
                        }
                        EvalValue::String(fn_name) => {
                            page_json.insert(
                                "showFunc".to_string(),
                                serde_json::Value::String(fn_name.clone()),
                            );
                        }
                        other => {
                            return Err(TsError::eval(
                                TsSpan::file_start(entry_file),
                                format!(
                                    "page `{k}` must be a function or function name string, got `{}`",
                                    other.type_of()
                                ),
                            ));
                        }
                    },
                    "controls" => {
                        let ctrls_json = self.lower_controls_field(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            synth_fns,
                            entry_file,
                        )?;
                        page_json.insert("controls".to_string(), ctrls_json);
                    }
                    "layout" => {
                        let layout_json = self.lower_layout_node(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            synth_fns,
                            entry_file,
                        )?;
                        page_json.insert("layout".to_string(), layout_json);
                    }
                    _ => {
                        if !matches!(v, EvalValue::Undefined) {
                            page_json.insert(k.clone(), self.eval_to_json(v, entry_file)?);
                        }
                    }
                }
            }
            out.push(serde_json::Value::Object(page_json));
        }
        Ok(serde_json::Value::Array(out))
    }

    fn lower_control_object(
        &mut self,
        map: &IndexMap<String, EvalValue<'a>>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        entry_file: &str,
    ) -> Result<serde_json::Value, TsError> {
        let mut cjson = serde_json::Map::new();
        for (k, v) in map {
            match (k.as_str(), v) {
                ("onChange" | "on_change", EvalValue::Function(closure)) => {
                    let synth_name = format!("__ts_ctrl_change_{}", self.next_synth_id());
                    let (params, body, nested) = self.lower_closure_to_stmts_with_synth(
                        closure,
                        true,
                        false,
                        known_fns,
                        fn_takes_ctx,
                    )?;
                    synth_fns.extend(nested);
                    synth_fns.push(SpecFunction {
                        name: synth_name.clone(),
                        params,
                        body,
                    });
                    cjson.insert(
                        "onChange".to_string(),
                        serde_json::Value::String(synth_name),
                    );
                }
                ("onClick" | "on_click", EvalValue::Function(closure)) => {
                    let synth_name = format!("__ts_ctrl_click_{}", self.next_synth_id());
                    let (params, body, nested) = self.lower_closure_to_stmts_with_synth(
                        closure,
                        true,
                        false,
                        known_fns,
                        fn_takes_ctx,
                    )?;
                    synth_fns.extend(nested);
                    synth_fns.push(SpecFunction {
                        name: synth_name.clone(),
                        params,
                        body,
                    });
                    cjson.insert(
                        "onClick".to_string(),
                        serde_json::Value::String(synth_name),
                    );
                }
                ("children", EvalValue::Array(children)) => {
                    let mut out_children = Vec::with_capacity(children.len());
                    for ch in children {
                        out_children.push(self.lower_layout_node(
                            ch,
                            known_fns,
                            fn_takes_ctx,
                            synth_fns,
                            entry_file,
                        )?);
                    }
                    cjson.insert(
                        "children".to_string(),
                        serde_json::Value::Array(out_children),
                    );
                }
                (_, EvalValue::Undefined) => {}
                (_, other) => {
                    cjson.insert(k.clone(), self.eval_to_json(other, entry_file)?);
                }
            }
        }
        Ok(serde_json::Value::Object(cjson))
    }

    fn lower_layout_node(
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
        self.lower_control_object(map, known_fns, fn_takes_ctx, synth_fns, entry_file)
    }

    fn lower_controls_field(
        &mut self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        entry_file: &str,
    ) -> Result<serde_json::Value, TsError> {
        let EvalValue::Array(ctrls) = val else {
            return self.eval_to_json(val, entry_file);
        };
        let mut out = Vec::with_capacity(ctrls.len());
        for ctrl in ctrls {
            let EvalValue::Object(map) = ctrl else {
                out.push(self.eval_to_json(ctrl, entry_file)?);
                continue;
            };
            out.push(self.lower_control_object(
                map,
                known_fns,
                fn_takes_ctx,
                synth_fns,
                entry_file,
            )?);
        }
        Ok(serde_json::Value::Array(out))
    }
}
