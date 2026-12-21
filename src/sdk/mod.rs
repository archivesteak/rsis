//! Shared multi-language SDK protocol (`rsis-sdk/v1`) and portable `$script` preprocessor.
//!
//! Converges every external language SDK (TypeScript/JS, C#/.NET, Go, Python, CMake, Kotlin/Gradle)
//! and raw Rust CLI builds onto a single validated [`InstallerSpec`] IR and shared VM script engine.

#[cfg(feature = "ts")]
pub mod script;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::spec::{InstallerSpec, SpecError, SpecFunction, Stmt};

#[cfg(feature = "ts")]
pub use script::compile_script_snippet;

/// Canonical wire protocol identifier for `rsis sdk` requests and responses.
pub const SDK_PROTOCOL_V1: &str = "rsis-sdk/v1";

/// Errors produced while validating or normalizing an `rsis-sdk/v1` request.
#[derive(Debug, Error)]
pub enum SdkError {
    /// Envelope `protocol` field is missing or does not equal [`SDK_PROTOCOL_V1`].
    #[error("unsupported SDK protocol '{found}' (expected '{SDK_PROTOCOL_V1}')")]
    UnsupportedProtocol { found: String },

    /// A `$script` block was supplied, but `rsis` was built without `feature = "ts"`.
    #[error("compiling `$script` blocks requires `rsis` to be built with feature \"ts\"")]
    ScriptFeatureDisabled,

    /// Syntax, semantic, or VM lowering failure inside a `$script` block.
    #[error("script compile error at {label}: {message}")]
    ScriptCompile { label: String, message: String },

    /// Structural or JSON deserialization error while normalizing the SDK spec payload.
    #[error("invalid SDK installer specification at {path}: {message}")]
    InvalidSpec { path: String, message: String },

    /// Semantic validation error from [`InstallerSpec::validate`].
    #[error("{0}")]
    Spec(#[from] SpecError),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Optional metadata identifying the calling SDK language and version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SdkMetadata {
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Compiler invocation options carried inside [`SdkRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SdkBuildOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "base_dir")]
    pub base_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "stub_dir")]
    pub stub_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "dict_size",
        alias = "dictSizeMb",
        alias = "dict_size_mb"
    )]
    pub dict_size: Option<u32>,
    #[serde(default)]
    pub reproducible: bool,
    #[serde(default, alias = "warnings_as_errors")]
    pub warnings_as_errors: bool,
}

/// Top-level `rsis-sdk/v1` wire request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SdkRequest {
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk: Option<SdkMetadata>,
    #[serde(default)]
    pub options: SdkBuildOptions,
    pub spec: Value,
}

impl SdkRequest {
    /// Wrap a raw JSON spec payload inside a fresh [`SDK_PROTOCOL_V1`] request envelope.
    pub fn new(spec: Value) -> Self {
        Self {
            protocol: SDK_PROTOCOL_V1.to_string(),
            sdk: None,
            options: SdkBuildOptions::default(),
            spec,
        }
    }

    /// Validate that `protocol` matches [`SDK_PROTOCOL_V1`].
    pub fn validate_protocol(&self) -> Result<(), SdkError> {
        if self.protocol != SDK_PROTOCOL_V1 {
            return Err(SdkError::UnsupportedProtocol {
                found: self.protocol.clone(),
            });
        }
        Ok(())
    }

    /// Validate protocol and preprocess `spec` into a validated [`InstallerSpec`].
    pub fn into_spec(self) -> Result<(SdkBuildOptions, Option<SdkMetadata>, InstallerSpec), SdkError> {
        self.validate_protocol()?;
        let spec = preprocess_sdk_spec(self.spec)?;
        Ok((self.options, self.sdk, spec))
    }
}

/// Return type of [`compile_script_snippet`]: `(runtime_params, body_stmts, synthesized_functions)`.
pub type CompiledScript = (Vec<String>, Vec<Stmt>, Vec<SpecFunction>);

/// Fallback stub when `feature = "ts"` is disabled.
#[cfg(not(feature = "ts"))]
pub fn compile_script_snippet(
    _code: &str,
    _params: &[String],
    _bindings: &HashMap<String, Value>,
    _declared_globals: &HashSet<String>,
    _allow_direct_nsdialogs: bool,
) -> Result<CompiledScript, SdkError> {
    Err(SdkError::ScriptFeatureDisabled)
}

/// Normalize an SDK-authored JSON [`InstallerSpec`] payload into a validated [`InstallerSpec`].
///
/// Shared ergonomics applied uniformly across all SDK languages:
/// 1. `files[].inlineText` (top-level and recursively in `sections[].files`) -> `inlineBytes`.
/// 2. Portable `{ "$script": "...", "params"?: [...], "bindings"?: {...} }` blocks compiled via
///    the shared `oxc` + `ts::lower_vm` engine anywhere statements or callbacks are accepted.
/// 3. `functions` / `uninstallFunctions` accepted as either an array or an object map.
/// 4. `page.onShow` / `control.onClick` / `control.onChange` (including nested `layout` controls)
///    accepted as a function name string, a `Stmt[]` array, or a `$script` object.
/// 5. `page.kind` inferred as `"nativeCustom"` when `controls`/`layout` is present, or `"custom"`
///    when `onCreate` is present and `kind` is omitted.
pub fn preprocess_sdk_spec(raw: Value) -> Result<InstallerSpec, SdkError> {
    let mut root = match raw {
        Value::Object(map) => map,
        _ => {
            return Err(SdkError::InvalidSpec {
                path: "<root>".to_string(),
                message: "expected spec to be a JSON object".to_string(),
            });
        }
    };

    let declared_globals = collect_declared_globals_json(&root);
    let mut inst_ctx = ModuleCtx::from_functions_value(root.get("functions"), &declared_globals);
    let mut uninst_ctx =
        ModuleCtx::from_functions_value(get_alt(&root, "uninstallFunctions", "uninstall_functions"), &declared_globals);

    let mut inst_fns: Vec<SpecFunction> = Vec::new();
    let mut uninst_fns: Vec<SpecFunction> = Vec::new();
    let mut synth_counter: usize = 0;

    // 1. Lower `functions` / `uninstallFunctions` first (preserving declaration order).
    if let Some(fns_val) = root.remove("functions") {
        let lowered = normalize_functions_field(fns_val, &inst_ctx, &mut synth_counter, "functions")?;
        inst_fns.extend(lowered);
    }
    if let Some(fns_val) = remove_alt(&mut root, "uninstallFunctions", "uninstall_functions") {
        let lowered = normalize_functions_field(
            fns_val,
            &uninst_ctx,
            &mut synth_counter,
            "uninstallFunctions",
        )?;
        uninst_fns.extend(lowered);
    }

    // 2. Top-level `files` (`inlineText` -> `inlineBytes`).
    if let Some(files_val) = root.remove("files") {
        root.insert("files".to_string(), normalize_files_array(files_val, "files")?);
    }

    // 3. Top-level `steps` and `run` (merged into `steps`).
    let mut top_steps: Vec<Value> = Vec::new();
    if let Some(steps_val) = root.remove("steps") {
        let stmts = normalize_stmt_block(
            steps_val,
            &inst_ctx,
            false,
            &mut inst_fns,
            &mut synth_counter,
            "steps",
        )?;
        top_steps.extend(stmts);
    }
    if let Some(run_val) = root.remove("run") {
        let stmts = normalize_stmt_block(
            run_val,
            &inst_ctx,
            false,
            &mut inst_fns,
            &mut synth_counter,
            "run",
        )?;
        top_steps.extend(stmts);
    }
    if !top_steps.is_empty() {
        root.insert("steps".to_string(), Value::Array(top_steps));
    }

    // 4. `callbacks` & `uninstallCallbacks`.
    if let Some(cb_val) = root.remove("callbacks") {
        root.insert(
            "callbacks".to_string(),
            normalize_callbacks_obj(
                cb_val,
                &inst_ctx,
                &mut inst_fns,
                &mut synth_counter,
                "callbacks",
            )?,
        );
    }
    if let Some(cb_val) = remove_alt(&mut root, "uninstallCallbacks", "uninstall_callbacks") {
        root.insert(
            "uninstallCallbacks".to_string(),
            normalize_callbacks_obj(
                cb_val,
                &uninst_ctx,
                &mut uninst_fns,
                &mut synth_counter,
                "uninstallCallbacks",
            )?,
        );
    }

    // 5. `sections` (recursively handles `children`, `files`, `run`, `steps`).
    if let Some(secs_val) = root.remove("sections") {
        root.insert(
            "sections".to_string(),
            normalize_sections_array(
                secs_val,
                &inst_ctx,
                &mut inst_fns,
                &mut synth_counter,
                "sections",
            )?,
        );
    }

    // 6. `ui.pages` (handles screen kind inference, `onCreate`, `onLeave`, `onShow`, `controls`, recursive `layout`).
    if let Some(ui_val) = root.remove("ui") {
        root.insert(
            "ui".to_string(),
            normalize_ui_obj(ui_val, &inst_ctx, &mut inst_fns, &mut synth_counter, "ui")?,
        );
    }

    // 7. `uninstall` (`steps`, `run`, `sections`, `pages`).
    if let Some(un_val) = root.remove("uninstall") {
        root.insert(
            "uninstall".to_string(),
            normalize_uninstall_obj(
                un_val,
                &uninst_ctx,
                &mut uninst_fns,
                &mut synth_counter,
                "uninstall",
            )?,
        );
    }

    // Attach normalized + synthesized functions.
    if !inst_fns.is_empty() {
        let _ = &mut inst_ctx;
        root.insert("functions".to_string(), serde_json::to_value(inst_fns)?);
    }
    if !uninst_fns.is_empty() {
        let _ = &mut uninst_ctx;
        root.insert(
            "uninstallFunctions".to_string(),
            serde_json::to_value(uninst_fns)?,
        );
    }

    let spec: InstallerSpec =
        serde_json::from_value(Value::Object(root)).map_err(|err| SdkError::InvalidSpec {
            path: "spec".to_string(),
            message: err.to_string(),
        })?;
    spec.validate()?;
    Ok(spec)
}

#[cfg_attr(not(feature = "ts"), allow(dead_code))]
struct ModuleCtx<'a> {
    known_vm_functions: HashMap<String, String>,
    vm_fn_takes_ctx: HashSet<String>,
    declared_globals: &'a HashSet<String>,
}

impl<'a> ModuleCtx<'a> {
    fn from_functions_value(val: Option<&Value>, declared_globals: &'a HashSet<String>) -> Self {
        let mut known_vm_functions = HashMap::new();
        let mut vm_fn_takes_ctx = HashSet::new();
        if let Some(v) = val {
            match v {
                Value::Object(map) => {
                    for (name, fval) in map {
                        let lc = name.to_ascii_lowercase();
                        known_vm_functions.insert(lc.clone(), name.clone());
                        if script_or_fn_takes_ctx(fval) {
                            vm_fn_takes_ctx.insert(lc);
                        }
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        if let Value::Object(map) = item {
                            if let Some(Value::String(name)) = map.get("name") {
                                let lc = name.to_ascii_lowercase();
                                known_vm_functions.insert(lc.clone(), name.clone());
                                if script_or_fn_takes_ctx(item) {
                                    vm_fn_takes_ctx.insert(lc);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Self {
            known_vm_functions,
            vm_fn_takes_ctx,
            declared_globals,
        }
    }
}

fn script_or_fn_takes_ctx(val: &Value) -> bool {
    let Some(map) = val.as_object() else {
        return false;
    };
    if let Some(Value::Array(params)) = map.get("params") {
        if let Some(Value::String(first)) = params.first() {
            if matches!(first.as_str(), "ctx" | "context") {
                return true;
            }
        }
    }
    if let Some(Value::String(code)) = map.get("$script") {
        return code_declares_leading_ctx(code);
    }
    if let Some(Value::Object(body_obj)) = map.get("body") {
        if let Some(Value::String(code)) = body_obj.get("$script") {
            return code_declares_leading_ctx(code);
        }
    }
    false
}

fn code_declares_leading_ctx(code: &str) -> bool {
    let trimmed = code.trim();
    if let Some(open) = trimmed.find('(') {
        let before = trimmed[..open].trim();
        let ok_prefix = before.is_empty()
            || before == "function"
            || before.starts_with("function ")
            || before
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
        if ok_prefix {
            if let Some(close) = trimmed[open + 1..].find(')') {
                let first = trimmed[open + 1..open + 1 + close]
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim();
                return matches!(first, "ctx" | "context");
            }
        }
    } else if let Some((param, _)) = trimmed.split_once("=>") {
        let first = param.trim();
        return matches!(first, "ctx" | "context");
    }
    false
}

#[cfg_attr(not(feature = "ts"), allow(dead_code))]
struct ParsedScriptObj {
    code: String,
    params: Vec<String>,
    bindings: HashMap<String, Value>,
}

fn parse_script_obj(map: &Map<String, Value>, path: &str) -> Result<Option<ParsedScriptObj>, SdkError> {
    let Some(script_val) = map.get("$script") else {
        return Ok(None);
    };
    let Some(code) = script_val.as_str() else {
        return Err(SdkError::InvalidSpec {
            path: format!("{path}.$script"),
            message: "`$script` must be a string".to_string(),
        });
    };
    let params = match map.get("params") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| SdkError::InvalidSpec {
                    path: format!("{path}.params[{i}]"),
                    message: "script parameter name must be a string".to_string(),
                })?;
                out.push(s.to_string());
            }
            out
        }
        Some(_) => {
            return Err(SdkError::InvalidSpec {
                path: format!("{path}.params"),
                message: "`params` must be an array of strings".to_string(),
            });
        }
    };
    let bindings = match map.get("bindings") {
        None | Some(Value::Null) => HashMap::new(),
        Some(Value::Object(bmap)) => bmap
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        Some(_) => {
            return Err(SdkError::InvalidSpec {
                path: format!("{path}.bindings"),
                message: "`bindings` must be an object map".to_string(),
            });
        }
    };
    Ok(Some(ParsedScriptObj {
        code: code.to_string(),
        params,
        bindings,
    }))
}

fn compile_script_obj(
    script: &ParsedScriptObj,
    mctx: &ModuleCtx<'_>,
    allow_direct_nsdialogs: bool,
    strip_leading_ctx: bool,
    synth_counter: &mut usize,
    path: &str,
) -> Result<CompiledScript, SdkError> {
    #[cfg(feature = "ts")]
    {
        let (params, mut stmts, mut synth) = script::compile_script_snippet_with_fns(
            &script.code,
            &script.params,
            &script.bindings,
            &mctx.known_vm_functions,
            &mctx.vm_fn_takes_ctx,
            mctx.declared_globals,
            allow_direct_nsdialogs,
            strip_leading_ctx,
            path,
        )?;
        script::uniquify_synth_fns(&mut stmts, &mut synth, synth_counter);
        Ok((params, stmts, synth))
    }
    #[cfg(not(feature = "ts"))]
    {
        let _ = (script, mctx, allow_direct_nsdialogs, strip_leading_ctx, synth_counter, path);
        Err(SdkError::ScriptFeatureDisabled)
    }
}

fn normalize_stmt_block(
    val: Value,
    mctx: &ModuleCtx<'_>,
    allow_direct_nsdialogs: bool,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Vec<Value>, SdkError> {
    match val {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => Ok(items),
        Value::Object(map) => {
            if let Some(script) = parse_script_obj(&map, path)? {
                let (_, stmts, synth) = compile_script_obj(
                    &script,
                    mctx,
                    allow_direct_nsdialogs,
                    true,
                    synth_counter,
                    path,
                )?;
                out_fns.extend(synth);
                let mut arr = Vec::with_capacity(stmts.len());
                for s in stmts {
                    arr.push(serde_json::to_value(s)?);
                }
                Ok(arr)
            } else {
                Err(SdkError::InvalidSpec {
                    path: path.to_string(),
                    message: "expected a statement array `Stmt[]` or a `{ \"$script\": \"...\" }` object".to_string(),
                })
            }
        }
        _ => Err(SdkError::InvalidSpec {
            path: path.to_string(),
            message: "expected a statement array `Stmt[]` or a `{ \"$script\": \"...\" }` object".to_string(),
        }),
    }
}

fn normalize_functions_field(
    val: Value,
    mctx: &ModuleCtx<'_>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Vec<SpecFunction>, SdkError> {
    let mut out = Vec::new();
    match val {
        Value::Null => {}
        Value::Object(map) => {
            for (name, fval) in map {
                let fpath = format!("{path}.{name}");
                match fval {
                    Value::Array(stmts_json) => {
                        let body: Vec<Stmt> = serde_json::from_value(Value::Array(stmts_json))
                            .map_err(|err| SdkError::InvalidSpec {
                                path: fpath.clone(),
                                message: err.to_string(),
                            })?;
                        out.push(SpecFunction {
                            name,
                            params: Vec::new(),
                            body,
                        });
                    }
                    Value::Object(fobj) => {
                        if let Some(script) = parse_script_obj(&fobj, &fpath)? {
                            let (params, body, synth) = compile_script_obj(
                                &script,
                                mctx,
                                false,
                                false,
                                synth_counter,
                                &fpath,
                            )?;
                            let final_params = if params.is_empty() && !script.params.is_empty() {
                                script.params
                            } else {
                                params
                            };
                            out.extend(synth);
                            out.push(SpecFunction {
                                name,
                                params: final_params,
                                body,
                            });
                        } else {
                            let sf = normalize_function_entry_obj(
                                Some(name),
                                fobj,
                                mctx,
                                synth_counter,
                                &mut out,
                                &fpath,
                            )?;
                            out.push(sf);
                        }
                    }
                    _ => {
                        return Err(SdkError::InvalidSpec {
                            path: fpath,
                            message: "expected a `{ \"$script\": ... }`, `{ params, body }`, or `Stmt[]` entry".to_string(),
                        });
                    }
                }
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.into_iter().enumerate() {
                let fpath = format!("{path}[{idx}]");
                let Value::Object(fobj) = item else {
                    return Err(SdkError::InvalidSpec {
                        path: fpath,
                        message: "expected a function object in `functions` array".to_string(),
                    });
                };
                let sf = normalize_function_entry_obj(
                    None,
                    fobj,
                    mctx,
                    synth_counter,
                    &mut out,
                    &fpath,
                )?;
                out.push(sf);
            }
        }
        _ => {
            return Err(SdkError::InvalidSpec {
                path: path.to_string(),
                message: "`functions` must be an array or an object map".to_string(),
            });
        }
    }
    Ok(out)
}

fn normalize_function_entry_obj(
    fallback_name: Option<String>,
    mut fobj: Map<String, Value>,
    mctx: &ModuleCtx<'_>,
    synth_counter: &mut usize,
    out_fns: &mut Vec<SpecFunction>,
    path: &str,
) -> Result<SpecFunction, SdkError> {
    let name = match fobj.remove("name") {
        Some(Value::String(s)) => s,
        Some(_) => {
            return Err(SdkError::InvalidSpec {
                path: format!("{path}.name"),
                message: "function `name` must be a string".to_string(),
            });
        }
        None => fallback_name.ok_or_else(|| SdkError::InvalidSpec {
            path: format!("{path}.name"),
            message: "function entry is missing required `name`".to_string(),
        })?,
    };

    let explicit_params: Vec<String> = match fobj.get("params") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, v)| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| SdkError::InvalidSpec {
                        path: format!("{path}.params[{i}]"),
                        message: "parameter name must be a string".to_string(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => {
            return Err(SdkError::InvalidSpec {
                path: format!("{path}.params"),
                message: "`params` must be an array of strings".to_string(),
            });
        }
    };

    if fobj.contains_key("$script") {
        let script = parse_script_obj(&fobj, path)?.expect("checked contains_key");
        let (params, body, synth) =
            compile_script_obj(&script, mctx, false, false, synth_counter, path)?;
        let final_params = if params.is_empty() && !explicit_params.is_empty() {
            explicit_params
        } else {
            params
        };
        out_fns.extend(synth);
        return Ok(SpecFunction {
            name,
            params: final_params,
            body,
        });
    }

    let (params, body) = match fobj.remove("body") {
        None | Some(Value::Null) => (explicit_params, Vec::new()),
        Some(Value::Array(stmts_json)) => {
            let stmts: Vec<Stmt> = serde_json::from_value(Value::Array(stmts_json)).map_err(
                |err| SdkError::InvalidSpec {
                    path: format!("{path}.body"),
                    message: err.to_string(),
                },
            )?;
            (explicit_params, stmts)
        }
        Some(Value::Object(bobj)) => {
            let Some(mut script) = parse_script_obj(&bobj, &format!("{path}.body"))? else {
                return Err(SdkError::InvalidSpec {
                    path: format!("{path}.body"),
                    message: "expected `body` to be `Stmt[]` or `{ \"$script\": \"...\" }`".to_string(),
                });
            };
            if script.params.is_empty() && !explicit_params.is_empty() {
                script.params = explicit_params.clone();
            }
            let (params, stmts, synth) = compile_script_obj(
                &script,
                mctx,
                false,
                false,
                synth_counter,
                &format!("{path}.body"),
            )?;
            let final_params = if params.is_empty() && !explicit_params.is_empty() {
                explicit_params
            } else {
                params
            };
            out_fns.extend(synth);
            (final_params, stmts)
        }
        Some(_) => {
            return Err(SdkError::InvalidSpec {
                path: format!("{path}.body"),
                message: "expected `body` to be `Stmt[]` or `{ \"$script\": \"...\" }`".to_string(),
            });
        }
    };

    Ok(SpecFunction { name, params, body })
}

fn normalize_callbacks_obj(
    val: Value,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Value, SdkError> {
    let Value::Object(map) = val else {
        return Ok(val);
    };
    let mut out = Map::with_capacity(map.len());
    for (k, v) in map {
        let cpath = format!("{path}.{k}");
        match v {
            Value::Null => {}
            Value::String(_) | Value::Array(_) => {
                out.insert(k, v);
            }
            Value::Object(obj) if obj.contains_key("$script") => {
                let script = parse_script_obj(&obj, &cpath)?.expect("checked");
                let (params, stmts, synth) =
                    compile_script_obj(&script, mctx, false, true, synth_counter, &cpath)?;
                if !params.is_empty() {
                    return Err(SdkError::InvalidSpec {
                        path: cpath,
                        message: format!(
                            "callback $script must not declare extra parameters beyond `ctx` (got {params:?})"
                        ),
                    });
                }
                out_fns.extend(synth);
                out.insert(k, serde_json::to_value(stmts)?);
            }
            other => {
                out.insert(k, other);
            }
        }
    }
    Ok(Value::Object(out))
}

fn normalize_files_array(val: Value, path: &str) -> Result<Value, SdkError> {
    let Value::Array(items) = val else {
        return Ok(val);
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let fpath = format!("{path}[{idx}]");
        let Value::Object(mut obj) = item else {
            out.push(item);
            continue;
        };
        if let Some(inline_text) = remove_alt(&mut obj, "inlineText", "inline_text") {
            match inline_text {
                Value::Null => {}
                Value::String(s) => {
                    if !obj.contains_key("inlineBytes") && !obj.contains_key("inline_bytes") {
                        let bytes = s
                            .as_bytes()
                            .iter()
                            .map(|&b| Value::Number(b.into()))
                            .collect();
                        obj.insert("inlineBytes".to_string(), Value::Array(bytes));
                    }
                }
                _ => {
                    return Err(SdkError::InvalidSpec {
                        path: format!("{fpath}.inlineText"),
                        message: "`inlineText` must be a string".to_string(),
                    });
                }
            }
        }
        out.push(Value::Object(obj));
    }
    Ok(Value::Array(out))
}

fn normalize_sections_array(
    val: Value,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Value, SdkError> {
    let Value::Array(items) = val else {
        return Ok(val);
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let spath = format!("{path}[{idx}]");
        let Value::Object(mut obj) = item else {
            out.push(item);
            continue;
        };
        if let Some(children) = obj.remove("children") {
            obj.insert(
                "children".to_string(),
                normalize_sections_array(
                    children,
                    mctx,
                    out_fns,
                    synth_counter,
                    &format!("{spath}.children"),
                )?,
            );
        }
        if let Some(files) = obj.remove("files") {
            obj.insert(
                "files".to_string(),
                normalize_files_array(files, &format!("{spath}.files"))?,
            );
        }
        let mut merged_steps: Vec<Value> = Vec::new();
        if let Some(steps_val) = obj.remove("steps") {
            merged_steps.extend(normalize_stmt_block(
                steps_val,
                mctx,
                false,
                out_fns,
                synth_counter,
                &format!("{spath}.steps"),
            )?);
        }
        if let Some(run_val) = obj.remove("run") {
            merged_steps.extend(normalize_stmt_block(
                run_val,
                mctx,
                false,
                out_fns,
                synth_counter,
                &format!("{spath}.run"),
            )?);
        }
        if !merged_steps.is_empty() {
            obj.insert("steps".to_string(), Value::Array(merged_steps));
        }
        out.push(Value::Object(obj));
    }
    Ok(Value::Array(out))
}

fn normalize_ui_obj(
    val: Value,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Value, SdkError> {
    let Value::Object(mut obj) = val else {
        return Ok(val);
    };
    if let Some(pages) = obj.remove("pages") {
        obj.insert(
            "pages".to_string(),
            normalize_pages_array(
                pages,
                mctx,
                out_fns,
                synth_counter,
                &format!("{path}.pages"),
            )?,
        );
    }
    Ok(Value::Object(obj))
}

fn normalize_uninstall_obj(
    val: Value,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Value, SdkError> {
    let Value::Object(mut obj) = val else {
        return Ok(val);
    };
    let mut merged_steps: Vec<Value> = Vec::new();
    if let Some(steps_val) = obj.remove("steps") {
        merged_steps.extend(normalize_stmt_block(
            steps_val,
            mctx,
            false,
            out_fns,
            synth_counter,
            &format!("{path}.steps"),
        )?);
    }
    if let Some(run_val) = obj.remove("run") {
        merged_steps.extend(normalize_stmt_block(
            run_val,
            mctx,
            false,
            out_fns,
            synth_counter,
            &format!("{path}.run"),
        )?);
    }
    if !merged_steps.is_empty() {
        obj.insert("steps".to_string(), Value::Array(merged_steps));
    }
    if let Some(secs) = obj.remove("sections") {
        obj.insert(
            "sections".to_string(),
            normalize_sections_array(
                secs,
                mctx,
                out_fns,
                synth_counter,
                &format!("{path}.sections"),
            )?,
        );
    }
    if let Some(pages) = obj.remove("pages") {
        obj.insert(
            "pages".to_string(),
            normalize_pages_array(
                pages,
                mctx,
                out_fns,
                synth_counter,
                &format!("{path}.pages"),
            )?,
        );
    }
    Ok(Value::Object(obj))
}

fn normalize_pages_array(
    val: Value,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Value, SdkError> {
    let Value::Array(pages) = val else {
        return Ok(val);
    };
    let mut out = Vec::with_capacity(pages.len());
    for (idx, page) in pages.into_iter().enumerate() {
        let ppath = format!("{path}[{idx}]");
        let Value::Object(mut obj) = page else {
            out.push(page);
            continue;
        };

        // Screen shorthand: infer `kind` when omitted.
        if !obj.contains_key("kind") {
            if obj.contains_key("controls") || obj.contains_key("layout") {
                obj.insert("kind".to_string(), Value::String("nativeCustom".to_string()));
            } else if obj.contains_key("onCreate") || obj.contains_key("on_create") {
                obj.insert("kind".to_string(), Value::String("custom".to_string()));
            }
        }
        let is_custom_nsdialogs = obj
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("custom"));

        if let Some(on_create) = remove_alt(&mut obj, "onCreate", "on_create") {
            match on_create {
                Value::Null => {}
                Value::String(fn_name) => {
                    obj.insert("preFunc".to_string(), Value::String(fn_name));
                }
                other => {
                    let stmts = normalize_stmt_block(
                        other,
                        mctx,
                        is_custom_nsdialogs,
                        out_fns,
                        synth_counter,
                        &format!("{ppath}.onCreate"),
                    )?;
                    obj.insert("onCreate".to_string(), Value::Array(stmts));
                }
            }
        }
        if let Some(on_leave) = remove_alt(&mut obj, "onLeave", "on_leave") {
            match on_leave {
                Value::Null => {}
                Value::String(fn_name) => {
                    obj.insert("leaveFunc".to_string(), Value::String(fn_name));
                }
                other => {
                    let stmts = normalize_stmt_block(
                        other,
                        mctx,
                        is_custom_nsdialogs,
                        out_fns,
                        synth_counter,
                        &format!("{ppath}.onLeave"),
                    )?;
                    obj.insert("onLeave".to_string(), Value::Array(stmts));
                }
            }
        }
        if let Some(on_show) = remove_alt(&mut obj, "onShow", "on_show") {
            if let Some(fn_name) = normalize_inline_handler(
                on_show,
                "__sdk_page_show",
                mctx,
                is_custom_nsdialogs,
                out_fns,
                synth_counter,
                &format!("{ppath}.onShow"),
            )? {
                obj.insert("showFunc".to_string(), Value::String(fn_name));
            }
        }
        if let Some(ctrls) = obj.remove("controls") {
            obj.insert(
                "controls".to_string(),
                normalize_controls_array(
                    ctrls,
                    mctx,
                    out_fns,
                    synth_counter,
                    &format!("{ppath}.controls"),
                )?,
            );
        }
        if let Some(layout) = obj.remove("layout") {
            obj.insert(
                "layout".to_string(),
                normalize_layout_node(
                    layout,
                    mctx,
                    out_fns,
                    synth_counter,
                    &format!("{ppath}.layout"),
                )?,
            );
        }
        out.push(Value::Object(obj));
    }
    Ok(Value::Array(out))
}

fn normalize_controls_array(
    val: Value,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Value, SdkError> {
    let Value::Array(ctrls) = val else {
        return Ok(val);
    };
    let mut out = Vec::with_capacity(ctrls.len());
    for (idx, ctrl) in ctrls.into_iter().enumerate() {
        let cpath = format!("{path}[{idx}]");
        out.push(normalize_control_obj(
            ctrl,
            mctx,
            out_fns,
            synth_counter,
            &cpath,
        )?);
    }
    Ok(Value::Array(out))
}

fn normalize_layout_node(
    val: Value,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Value, SdkError> {
    let Value::Object(mut obj) = val else {
        return Ok(val);
    };
    if let Some(children) = obj.remove("children") {
        let Value::Array(items) = children else {
            obj.insert("children".to_string(), children);
            return Ok(Value::Object(obj));
        };
        let mut out_children = Vec::with_capacity(items.len());
        for (idx, child) in items.into_iter().enumerate() {
            out_children.push(normalize_layout_node(
                child,
                mctx,
                out_fns,
                synth_counter,
                &format!("{path}.children[{idx}]"),
            )?);
        }
        obj.insert("children".to_string(), Value::Array(out_children));
        Ok(Value::Object(obj))
    } else {
        normalize_control_obj(Value::Object(obj), mctx, out_fns, synth_counter, path)
    }
}

fn normalize_control_obj(
    val: Value,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Value, SdkError> {
    let Value::Object(mut obj) = val else {
        return Ok(val);
    };
    if let Some(on_click) = remove_alt(&mut obj, "onClick", "on_click") {
        if let Some(fn_name) = normalize_inline_handler(
            on_click,
            "__sdk_ctrl_click",
            mctx,
            false,
            out_fns,
            synth_counter,
            &format!("{path}.onClick"),
        )? {
            obj.insert("onClick".to_string(), Value::String(fn_name));
        }
    }
    if let Some(on_change) = remove_alt(&mut obj, "onChange", "on_change") {
        if let Some(fn_name) = normalize_inline_handler(
            on_change,
            "__sdk_ctrl_change",
            mctx,
            false,
            out_fns,
            synth_counter,
            &format!("{path}.onChange"),
        )? {
            obj.insert("onChange".to_string(), Value::String(fn_name));
        }
    }
    Ok(Value::Object(obj))
}

#[allow(clippy::too_many_arguments)]
fn normalize_inline_handler(
    val: Value,
    prefix: &str,
    mctx: &ModuleCtx<'_>,
    allow_direct_nsdialogs: bool,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    path: &str,
) -> Result<Option<String>, SdkError> {
    match val {
        Value::Null => Ok(None),
        Value::String(fn_name) => Ok(Some(fn_name)),
        Value::Array(items) => {
            let body: Vec<Stmt> = serde_json::from_value(Value::Array(items)).map_err(|err| {
                SdkError::InvalidSpec {
                    path: path.to_string(),
                    message: err.to_string(),
                }
            })?;
            let synth_name = format!("{prefix}_{}", *synth_counter);
            *synth_counter += 1;
            out_fns.push(SpecFunction {
                name: synth_name.clone(),
                params: Vec::new(),
                body,
            });
            Ok(Some(synth_name))
        }
        Value::Object(obj) if obj.contains_key("$script") => {
            let script = parse_script_obj(&obj, path)?.expect("checked");
            let (params, body, synth) = compile_script_obj(
                &script,
                mctx,
                allow_direct_nsdialogs,
                true,
                synth_counter,
                path,
            )?;
            out_fns.extend(synth);
            let synth_name = format!("{prefix}_{}", *synth_counter);
            *synth_counter += 1;
            out_fns.push(SpecFunction {
                name: synth_name.clone(),
                params,
                body,
            });
            Ok(Some(synth_name))
        }
        _ => Err(SdkError::InvalidSpec {
            path: path.to_string(),
            message: "expected a function name string, `Stmt[]`, or `{ \"$script\": \"...\" }` object".to_string(),
        }),
    }
}

fn collect_declared_globals_json(root: &Map<String, Value>) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut add = |raw: &str| {
        let clean = raw.strip_prefix('$').unwrap_or(raw);
        if !clean.is_empty() {
            out.insert(clean.to_ascii_lowercase());
        }
    };

    if let Some(Value::Object(vars)) = root.get("variables") {
        for name in vars.keys() {
            add(name);
        }
    }
    if let Some(Value::Object(ui)) = root.get("ui") {
        if let Some(Value::Object(sm)) = get_alt(ui, "startMenu", "start_menu") {
            let var_name = get_alt(sm, "varName", "var_name")
                .and_then(Value::as_str)
                .unwrap_or("STARTMENU_FOLDER");
            add(var_name);
        }
        if let Some(pages) = ui.get("pages") {
            collect_page_globals_json(pages, &mut add);
        }
    }
    if let Some(Value::Object(uninstall)) = root.get("uninstall") {
        if let Some(pages) = uninstall.get("pages") {
            collect_page_globals_json(pages, &mut add);
        }
    }
    out
}

fn collect_page_globals_json(val: &Value, add: &mut impl FnMut(&str)) {
    let Some(pages) = val.as_array() else { return };
    for page in pages {
        let Some(pobj) = page.as_object() else {
            continue;
        };
        if let Some(Value::String(dv)) = get_alt(pobj, "dirVar", "dir_var") {
            add(dv);
        }
        if let Some(Value::Array(ctrls)) = pobj.get("controls") {
            for ctrl in ctrls {
                if let Some(cobj) = ctrl.as_object() {
                    if let Some(Value::String(bv)) = get_alt(cobj, "bindVar", "bind_var") {
                        add(bv);
                    }
                }
            }
        }
        if let Some(layout) = pobj.get("layout") {
            collect_layout_globals_json(layout, add);
        }
    }
}

fn collect_layout_globals_json(val: &Value, add: &mut impl FnMut(&str)) {
    let Some(obj) = val.as_object() else { return };
    if let Some(Value::String(bv)) = get_alt(obj, "bindVar", "bind_var") {
        add(bv);
    }
    if let Some(Value::Array(children)) = obj.get("children") {
        for child in children {
            collect_layout_globals_json(child, add);
        }
    }
}

fn get_alt<'a>(map: &'a Map<String, Value>, camel: &str, snake: &str) -> Option<&'a Value> {
    map.get(camel).or_else(|| map.get(snake))
}

fn remove_alt(map: &mut Map<String, Value>, camel: &str, snake: &str) -> Option<Value> {
    map.remove(camel).or_else(|| map.remove(snake))
}
