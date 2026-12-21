//! Section trees and TypeScript file payload shorthands.

use std::collections::{HashMap, HashSet};

use super::super::{EvalEngine, EvalValue};
use crate::spec::{SpecFunction, Stmt};
use crate::ts::error::{TsError, TsSpan};

impl<'a> EvalEngine<'a, '_> {
    pub(super) fn lower_sections_field(
        &self,
        val: &EvalValue<'a>,
        known_fns: &HashMap<String, String>,
        fn_takes_ctx: &HashSet<String>,
        synth_fns: &mut Vec<SpecFunction>,
        entry_file: &str,
    ) -> Result<serde_json::Value, TsError> {
        let EvalValue::Array(items) = val else {
            return self.eval_to_json(val, entry_file);
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(self.lower_single_section(
                item,
                known_fns,
                fn_takes_ctx,
                synth_fns,
                entry_file,
            )?);
        }
        Ok(serde_json::Value::Array(out))
    }

    fn lower_single_section(
        &self,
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
                "children" => {
                    out.insert(
                        "children".to_string(),
                        self.lower_sections_field(
                            v,
                            known_fns,
                            fn_takes_ctx,
                            synth_fns,
                            entry_file,
                        )?,
                    );
                }
                "files" => {
                    out.insert("files".to_string(), self.convert_files_field(v, entry_file)?);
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
                            "section `run` property must be a function `(ctx) => { ... }`",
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

    pub(super) fn convert_files_field(
        &self,
        val: &EvalValue<'a>,
        entry_file: &str,
    ) -> Result<serde_json::Value, TsError> {
        let EvalValue::Array(files) = val else {
            return self.eval_to_json(val, entry_file);
        };
        let mut out = Vec::with_capacity(files.len());
        for f in files {
            let EvalValue::Object(map) = f else {
                out.push(self.eval_to_json(f, entry_file)?);
                continue;
            };
            let has_inline_text = map
                .get("inlineText")
                .or_else(|| map.get("inline_text"))
                .is_some_and(|v| !matches!(v, EvalValue::Undefined | EvalValue::Null));
            let has_inline_bytes = map
                .get("inlineBytes")
                .or_else(|| map.get("inline_bytes"))
                .is_some_and(|v| !matches!(v, EvalValue::Undefined | EvalValue::Null));
            if has_inline_text && has_inline_bytes {
                return Err(TsError::eval(
                    TsSpan::file_start(entry_file),
                    "file entry cannot specify both `inlineText` and `inlineBytes`",
                ));
            }
            let mut obj = serde_json::Map::new();
            for (k, v) in map {
                if k == "inlineText" || k == "inline_text" {
                    match v {
                        EvalValue::Undefined | EvalValue::Null => {}
                        EvalValue::String(text) => {
                            let bytes: Vec<serde_json::Value> = text
                                .as_bytes()
                                .iter()
                                .map(|&b| serde_json::Value::Number(serde_json::Number::from(b)))
                                .collect();
                            obj.insert("inlineBytes".to_string(), serde_json::Value::Array(bytes));
                        }
                        other => {
                            return Err(TsError::eval(
                                TsSpan::file_start(entry_file),
                                format!(
                                    "file `{k}` must be a string, got `{}`",
                                    other.type_of()
                                ),
                            ));
                        }
                    }
                } else if !matches!(v, EvalValue::Undefined) {
                    obj.insert(k.clone(), self.eval_to_json(v, entry_file)?);
                }
            }
            out.push(serde_json::Value::Object(obj));
        }
        Ok(serde_json::Value::Array(out))
    }
}
