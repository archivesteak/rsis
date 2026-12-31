//! Shared multi-language SDK protocol (`rsis-sdk/v1`) and portable `$script` preprocessor.
//!
//! Converges every external language SDK (TypeScript/JS, C#/.NET, Go, Python, CMake, Kotlin/Gradle)
//! and raw Rust CLI builds onto a single validated [`InstallerSpec`] IR and shared VM script engine.

#[cfg(feature = "ts")]
pub mod script;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;

use indexmap::IndexMap;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
#[cfg(feature = "schema")]
use serde_json::json;
use serde_json::Value;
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

impl SdkError {
    /// Return the structured field/script path if this error is localized to a specific path.
    pub fn diagnostic_path(&self) -> Option<&str> {
        match self {
            Self::UnsupportedProtocol { .. } => Some("protocol"),
            Self::InvalidSpec { path, .. } => Some(path.as_str()),
            Self::ScriptCompile { label, .. } => Some(label.as_str()),
            _ => None,
        }
    }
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

/// Insertion-order-preserving wire request parsed directly from a JSON string.
///
/// Preserves declaration order of object maps (`functions`, `uninstallFunctions`, `variables`,
/// `langStrings`, `licenseLangStrings`, etc.) without requiring `serde_json/preserve_order`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedSdkRequest {
    pub protocol: String,
    #[serde(default)]
    pub sdk: Option<SdkMetadata>,
    #[serde(default)]
    pub options: SdkBuildOptions,
    #[serde(rename = "spec")]
    raw_spec: OrderedValue,
}

impl ParsedSdkRequest {
    /// Validate that `protocol` matches [`SDK_PROTOCOL_V1`].
    pub fn validate_protocol(&self) -> Result<(), SdkError> {
        if self.protocol != SDK_PROTOCOL_V1 {
            return Err(SdkError::UnsupportedProtocol {
                found: self.protocol.clone(),
            });
        }
        Ok(())
    }

    /// Normalize the SDK spec payload into an [`InstallerSpec`] WITHOUT running
    /// `spec.validate()` yet, allowing callers to apply envelope/CLI overrides first.
    pub fn preprocess_unvalidated(self) -> Result<InstallerSpec, SdkError> {
        preprocess_ordered_spec_unvalidated(self.raw_spec)
    }

    /// Split into `(options, sdk, raw_spec_processor)` for callers that inspect `options`
    /// before/alongside preprocessing.
    pub fn into_parts(self) -> (SdkBuildOptions, Option<SdkMetadata>, RawSdkSpec) {
        (self.options, self.sdk, RawSdkSpec(self.raw_spec))
    }
}

/// Opaque insertion-order-preserving raw `spec` payload from [`ParsedSdkRequest`].
#[derive(Debug, Clone)]
pub struct RawSdkSpec(OrderedValue);

impl RawSdkSpec {
    /// Normalize into an [`InstallerSpec`] without running post-override semantic validation yet.
    pub fn preprocess_unvalidated(self) -> Result<InstallerSpec, SdkError> {
        preprocess_ordered_spec_unvalidated(self.0)
    }
}

/// Parse an `rsis-sdk/v1` request directly from a JSON string while preserving object-key order.
pub fn parse_sdk_request_str(raw_json: &str) -> Result<ParsedSdkRequest, SdkError> {
    let stripped = raw_json.strip_prefix('\u{FEFF}').unwrap_or(raw_json);
    let req: ParsedSdkRequest = serde_json::from_str(stripped)?;
    req.validate_protocol()?;
    Ok(req)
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

// ============================================================================
// Insertion-Order-Preserving JSON Value (`IndexMap`-backed)
// ============================================================================

type OrderedMap = IndexMap<String, OrderedValue>;

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
enum OrderedValue {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<OrderedValue>),
    Object(OrderedMap),
}

impl OrderedValue {
    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[OrderedValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&OrderedMap> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    fn to_json_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Number(n) => Value::Number(n.clone()),
            Self::String(s) => Value::String(s.clone()),
            Self::Array(a) => Value::Array(a.iter().map(Self::to_json_value).collect()),
            Self::Object(m) => Value::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), v.to_json_value()))
                    .collect(),
            ),
        }
    }

    fn from_serializable<T: Serialize>(value: &T) -> Result<Self, SdkError> {
        let bytes = serde_json::to_vec(value)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

impl From<Value> for OrderedValue {
    fn from(v: Value) -> Self {
        match v {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(b),
            Value::Number(n) => Self::Number(n),
            Value::String(s) => Self::String(s),
            Value::Array(a) => Self::Array(a.into_iter().map(Self::from).collect()),
            Value::Object(m) => Self::Object(
                m.into_iter()
                    .map(|(k, val)| (k, Self::from(val)))
                    .collect(),
            ),
        }
    }
}

impl<'de> Deserialize<'de> for OrderedValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OrderedValueVisitor;

        impl<'de> Visitor<'de> for OrderedValueVisitor {
            type Value = OrderedValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(OrderedValue::Bool(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(OrderedValue::Number(serde_json::Number::from(v)))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(OrderedValue::Number(serde_json::Number::from(v)))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(OrderedValue::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OrderedValue::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(OrderedValue::String(v))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OrderedValue::Null)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OrderedValue::Null)
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                Deserialize::deserialize(deserializer)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut vec = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(elem) = seq.next_element()? {
                    vec.push(elem);
                }
                Ok(OrderedValue::Array(vec))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut obj = IndexMap::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((k, v)) = map.next_entry()? {
                    obj.insert(k, v);
                }
                Ok(OrderedValue::Object(obj))
            }
        }

        deserializer.deserialize_any(OrderedValueVisitor)
    }
}

// ============================================================================
// Pure-Rust RFC 4648 Base64 Decoder (`inlineBase64`)
// ============================================================================

fn decode_base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode standard RFC 4648 Base64 (ignoring ASCII whitespace) into raw bytes.
pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 != 0 {
        return Err(format!(
            "invalid base64 length {} (must be a multiple of 4)",
            cleaned.len()
        ));
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let last_chunk_start = cleaned.len() - 4;
    for (chunk_idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = chunk_idx * 4 == last_chunk_start;
        let b0 = decode_base64_value(chunk[0]).ok_or_else(|| {
            format!("invalid base64 character {:?}", chunk[0] as char)
        })?;
        let b1 = decode_base64_value(chunk[1]).ok_or_else(|| {
            format!("invalid base64 character {:?}", chunk[1] as char)
        })?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("misplaced '=' padding in base64 string".to_string());
            }
            if (b1 & 0x0F) != 0 {
                return Err("non-zero trailing padding bits in base64 string".to_string());
            }
            out.push((b0 << 2) | (b1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err("misplaced '=' padding in base64 string".to_string());
            }
            let b2 = decode_base64_value(chunk[2]).ok_or_else(|| {
                format!("invalid base64 character {:?}", chunk[2] as char)
            })?;
            if (b2 & 0x03) != 0 {
                return Err("non-zero trailing padding bits in base64 string".to_string());
            }
            out.push((b0 << 2) | (b1 >> 4));
            out.push((b1 << 4) | (b2 >> 2));
        } else {
            let b2 = decode_base64_value(chunk[2]).ok_or_else(|| {
                format!("invalid base64 character {:?}", chunk[2] as char)
            })?;
            let b3 = decode_base64_value(chunk[3]).ok_or_else(|| {
                format!("invalid base64 character {:?}", chunk[3] as char)
            })?;
            out.push((b0 << 2) | (b1 >> 4));
            out.push((b1 << 4) | (b2 >> 2));
            out.push((b2 << 6) | b3);
        }
    }

    Ok(out)
}

// ============================================================================
// Side-Channel Patch for `inlineBase64` Bytes
// ============================================================================

/// Side-channel storage for decoded `inlineBase64` binary payloads so we never blow up raw
/// bytes into ~32-byte JSON number nodes during preprocessing.
struct SdkInlineBytesPatch {
    is_uninstall: bool,
    section_path: Vec<usize>,
    file_idx: usize,
    bytes: Vec<u8>,
}

fn apply_sdk_inline_bytes_patches(spec: &mut InstallerSpec, patches: Vec<SdkInlineBytesPatch>) {
    for patch in patches {
        if patch.section_path.is_empty() && !patch.is_uninstall {
            if let Some(entry) = spec.files.get_mut(patch.file_idx) {
                entry.inline_bytes = Some(patch.bytes);
            }
            continue;
        }
        let mut slice = if patch.is_uninstall {
            match spec.uninstall.as_mut() {
                Some(u) => u.sections.as_mut_slice(),
                None => continue,
            }
        } else {
            spec.sections.as_mut_slice()
        };
        let last_depth = patch.section_path.len() - 1;
        for (depth, &idx) in patch.section_path.iter().enumerate() {
            let Some(sec) = slice.get_mut(idx) else {
                break;
            };
            if depth == last_depth {
                if let Some(entry) = sec.files.get_mut(patch.file_idx) {
                    entry.inline_bytes = Some(patch.bytes);
                }
                break;
            }
            slice = sec.children.as_mut_slice();
        }
    }
}

fn alloc_unique_synth_name(
    prefix: &str,
    counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
) -> String {
    loop {
        let cand = format!("{prefix}_{}", *counter);
        *counter += 1;
        if used_names_lc.insert(cand.to_ascii_lowercase()) {
            return cand;
        }
    }
}

/// Normalize an SDK-authored JSON [`InstallerSpec`] payload into a validated [`InstallerSpec`].
///
/// Shared ergonomics applied uniformly across all SDK languages:
/// 1. `files[].inlineText` (native on [`crate::spec::FileEntrySpec`]) passed straight through
///    and `files[].inlineBase64` decoded directly into `inlineBytes` without JSON array blowup.
/// 2. Portable `{ "$script": "...", "params"?: [...], "bindings"?: {...} }` blocks compiled via
///    the shared `oxc` + `ts::lower_vm` engine anywhere statements or callbacks are accepted.
/// 3. `functions` / `uninstallFunctions` accepted as either an array or an object map (preserving
///    declaration order when parsed via [`parse_sdk_request_str`]).
/// 4. `page.onShow` / `control.onClick` / `control.onChange` (including nested `layout` controls)
///    accepted as a function name string, a `Stmt[]` array, or a `$script` object.
/// 5. `page.kind` inferred as `"nativeCustom"` when `controls`/`layout` is present, or `"custom"`
///    when `onCreate` is present and `kind` is omitted.
pub fn preprocess_sdk_spec(raw: Value) -> Result<InstallerSpec, SdkError> {
    let spec = preprocess_sdk_spec_unvalidated(raw)?;
    spec.validate()?;
    Ok(spec)
}

/// Normalize an SDK-authored JSON [`InstallerSpec`] payload WITHOUT calling `spec.validate()`.
///
/// Callers that apply CLI or envelope overrides (`arch`, `compressor`, `level`, `dictSize`,
/// `solid`, `baseDir`, `out`) MUST call this first, apply overrides, and then call
/// `spec.validate()` / `spec.validate_all()`.
pub fn preprocess_sdk_spec_unvalidated(raw: Value) -> Result<InstallerSpec, SdkError> {
    preprocess_ordered_spec_unvalidated(OrderedValue::from(raw))
}

fn preprocess_ordered_spec_unvalidated(raw: OrderedValue) -> Result<InstallerSpec, SdkError> {
    let mut root = match raw {
        OrderedValue::Object(map) => map,
        _ => {
            return Err(SdkError::InvalidSpec {
                path: "<root>".to_string(),
                message: "expected spec to be a JSON object".to_string(),
            });
        }
    };

    let declared_globals = collect_declared_globals_json(&root);
    let inst_ctx = ModuleCtx::from_functions_value(root.get("functions"), &declared_globals);
    let uninst_ctx = ModuleCtx::from_functions_value(
        get_alt(&root, "uninstallFunctions", "uninstall_functions"),
        &declared_globals,
    );

    let mut inst_used_names: HashSet<String> = inst_ctx.known_vm_functions.keys().cloned().collect();
    let mut uninst_used_names: HashSet<String> =
        uninst_ctx.known_vm_functions.keys().cloned().collect();

    let mut inst_fns: Vec<SpecFunction> = Vec::new();
    let mut uninst_fns: Vec<SpecFunction> = Vec::new();
    let mut synth_counter: usize = 0;
    let mut inline_bytes_patches: Vec<SdkInlineBytesPatch> = Vec::new();

    // 1. Lower `functions` / `uninstallFunctions` first (preserving declaration order).
    if let Some(fns_val) = root.shift_remove("functions") {
        let lowered = normalize_functions_field(
            fns_val,
            &inst_ctx,
            &mut synth_counter,
            &mut inst_used_names,
            "functions",
        )?;
        inst_fns.extend(lowered);
    }
    if let Some(fns_val) = remove_alt(&mut root, "uninstallFunctions", "uninstall_functions") {
        let lowered = normalize_functions_field(
            fns_val,
            &uninst_ctx,
            &mut synth_counter,
            &mut uninst_used_names,
            "uninstallFunctions",
        )?;
        uninst_fns.extend(lowered);
    }

    // 2. Top-level `files` (`inlineText` passed natively, `inlineBase64` decoded in side-channel).
    if let Some(files_val) = root.shift_remove("files") {
        root.insert(
            "files".to_string(),
            normalize_files_array(
                files_val,
                "files",
                false,
                &[],
                &mut inline_bytes_patches,
            )?,
        );
    }

    // 3. Top-level `steps` and `run` (merged into `steps`).
    let mut top_steps: Vec<OrderedValue> = Vec::new();
    if let Some(steps_val) = root.shift_remove("steps") {
        let stmts = normalize_stmt_block(
            steps_val,
            &inst_ctx,
            false,
            &mut inst_fns,
            &mut synth_counter,
            &mut inst_used_names,
            "steps",
        )?;
        top_steps.extend(stmts);
    }
    if let Some(run_val) = root.shift_remove("run") {
        let stmts = normalize_stmt_block(
            run_val,
            &inst_ctx,
            false,
            &mut inst_fns,
            &mut synth_counter,
            &mut inst_used_names,
            "run",
        )?;
        top_steps.extend(stmts);
    }
    if !top_steps.is_empty() {
        root.insert("steps".to_string(), OrderedValue::Array(top_steps));
    }

    // 4. `callbacks` & `uninstallCallbacks`.
    if let Some(cb_val) = root.shift_remove("callbacks") {
        root.insert(
            "callbacks".to_string(),
            normalize_callbacks_obj(
                cb_val,
                &inst_ctx,
                &mut inst_fns,
                &mut synth_counter,
                &mut inst_used_names,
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
                &mut uninst_used_names,
                "uninstallCallbacks",
            )?,
        );
    }

    // 5. `sections` (recursively handles `children`, `files`, `run`, `steps`).
    if let Some(secs_val) = root.shift_remove("sections") {
        root.insert(
            "sections".to_string(),
            normalize_sections_array(
                secs_val,
                &inst_ctx,
                &mut inst_fns,
                &mut synth_counter,
                &mut inst_used_names,
                "sections",
                false,
                &[],
                &mut inline_bytes_patches,
            )?,
        );
    }

    // 6. `ui.pages` (handles screen kind inference, `onCreate`, `onLeave`, `onShow`, `controls`, recursive `layout`).
    if let Some(ui_val) = root.shift_remove("ui") {
        root.insert(
            "ui".to_string(),
            normalize_ui_obj(
                ui_val,
                &inst_ctx,
                &mut inst_fns,
                &mut synth_counter,
                &mut inst_used_names,
                "ui",
            )?,
        );
    }

    // 7. `uninstall` (`steps`, `run`, `sections`, `pages`).
    if let Some(un_val) = root.shift_remove("uninstall") {
        root.insert(
            "uninstall".to_string(),
            normalize_uninstall_obj(
                un_val,
                &uninst_ctx,
                &mut uninst_fns,
                &mut synth_counter,
                &mut uninst_used_names,
                "uninstall",
                &mut inline_bytes_patches,
            )?,
        );
    }

    // Attach normalized + synthesized functions.
    if !inst_fns.is_empty() {
        root.insert(
            "functions".to_string(),
            OrderedValue::from_serializable(&inst_fns)?,
        );
    }
    if !uninst_fns.is_empty() {
        root.insert(
            "uninstallFunctions".to_string(),
            OrderedValue::from_serializable(&uninst_fns)?,
        );
    }

    let json_bytes = serde_json::to_vec(&OrderedValue::Object(root))?;
    let mut de = serde_json::Deserializer::from_slice(&json_bytes);
    let outcome = crate::spec::unknown_fields::deserialize_tracked::<_, InstallerSpec>(&mut de)
        .map_err(|err| SdkError::InvalidSpec {
            path: if err.path.is_empty() {
                "spec".to_string()
            } else {
                err.path
            },
            message: err.error.to_string(),
        })?;
    if !outcome.unknown_fields.is_empty() {
        return Err(SdkError::Spec(SpecError::Validation(outcome.unknown_fields)));
    }
    let mut spec = outcome.value;
    apply_sdk_inline_bytes_patches(&mut spec, inline_bytes_patches);
    Ok(spec)
}

#[cfg_attr(not(feature = "ts"), allow(dead_code))]
struct ModuleCtx<'a> {
    known_vm_functions: HashMap<String, String>,
    vm_fn_takes_ctx: HashSet<String>,
    declared_globals: &'a HashSet<String>,
}

impl<'a> ModuleCtx<'a> {
    fn from_functions_value(
        val: Option<&OrderedValue>,
        declared_globals: &'a HashSet<String>,
    ) -> Self {
        let mut known_vm_functions = HashMap::new();
        let mut vm_fn_takes_ctx = HashSet::new();
        if let Some(v) = val {
            match v {
                OrderedValue::Object(map) => {
                    for (name, fval) in map {
                        let lc = name.to_ascii_lowercase();
                        known_vm_functions.insert(lc.clone(), name.clone());
                        if script_or_fn_takes_ctx(fval) {
                            vm_fn_takes_ctx.insert(lc);
                        }
                    }
                }
                OrderedValue::Array(items) => {
                    for item in items {
                        if let OrderedValue::Object(map) = item {
                            if let Some(OrderedValue::String(name)) = map.get("name") {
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

fn script_or_fn_takes_ctx(val: &OrderedValue) -> bool {
    let Some(map) = val.as_object() else {
        return false;
    };
    if let Some(OrderedValue::Array(params)) = map.get("params") {
        if let Some(OrderedValue::String(first)) = params.first() {
            if matches!(first.as_str(), "ctx" | "context") {
                return true;
            }
        }
    }
    if let Some(OrderedValue::String(code)) = map.get("$script") {
        return code_declares_leading_ctx(code);
    }
    if let Some(OrderedValue::Object(body_obj)) = map.get("body") {
        if let Some(OrderedValue::String(code)) = body_obj.get("$script") {
            return code_declares_leading_ctx(code);
        }
    }
    false
}

#[cfg(feature = "ts")]
fn code_declares_leading_ctx(code: &str) -> bool {
    script::script_code_declares_leading_ctx(code)
}

#[cfg(not(feature = "ts"))]
fn code_declares_leading_ctx(code: &str) -> bool {
    let trimmed = code.trim();
    if let Some(open) = trimmed.find('(') {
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
    false
}

#[cfg_attr(not(feature = "ts"), allow(dead_code))]
struct ParsedScriptObj {
    code: String,
    params: Vec<String>,
    bindings: HashMap<String, Value>,
}

fn parse_script_obj(
    map: &OrderedMap,
    path: &str,
) -> Result<Option<ParsedScriptObj>, SdkError> {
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
        None | Some(OrderedValue::Null) => Vec::new(),
        Some(OrderedValue::Array(items)) => {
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
        None | Some(OrderedValue::Null) => HashMap::new(),
        Some(OrderedValue::Object(bmap)) => bmap
            .iter()
            .map(|(k, v)| (k.clone(), v.to_json_value()))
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
    used_names_lc: &mut HashSet<String>,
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
        script::uniquify_synth_fns(&mut stmts, &mut synth, synth_counter, used_names_lc);
        Ok((params, stmts, synth))
    }
    #[cfg(not(feature = "ts"))]
    {
        let _ = (
            script,
            mctx,
            allow_direct_nsdialogs,
            strip_leading_ctx,
            synth_counter,
            used_names_lc,
            path,
        );
        Err(SdkError::ScriptFeatureDisabled)
    }
}

fn deserialize_stmts(items: Vec<OrderedValue>, path: &str) -> Result<Vec<Stmt>, SdkError> {
    let bytes = serde_json::to_vec(&OrderedValue::Array(items))?;
    let mut de = serde_json::Deserializer::from_slice(&bytes);
    let outcome = crate::spec::unknown_fields::deserialize_tracked::<_, Vec<Stmt>>(&mut de)
        .map_err(|err| SdkError::InvalidSpec {
            path: if err.path.is_empty() {
                path.to_string()
            } else {
                format!("{path}{}", format_subpath(&err.path))
            },
            message: err.error.to_string(),
        })?;
    if !outcome.unknown_fields.is_empty() {
        return Err(SdkError::Spec(SpecError::Validation(outcome.unknown_fields)));
    }
    Ok(outcome.value)
}

fn format_subpath(sub: &str) -> String {
    if sub.starts_with('[') || sub.starts_with('.') {
        sub.to_string()
    } else {
        format!(".{sub}")
    }
}

#[allow(clippy::too_many_arguments)]
fn normalize_stmt_block(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    allow_direct_nsdialogs: bool,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<Vec<OrderedValue>, SdkError> {
    match val {
        OrderedValue::Null => Ok(Vec::new()),
        OrderedValue::Array(items) => Ok(items),
        OrderedValue::Object(map) => {
            if let Some(script) = parse_script_obj(&map, path)? {
                let (params, stmts, synth) = compile_script_obj(
                    &script,
                    mctx,
                    allow_direct_nsdialogs,
                    true,
                    synth_counter,
                    used_names_lc,
                    path,
                )?;
                if !params.is_empty() {
                    return Err(SdkError::InvalidSpec {
                        path: path.to_string(),
                        message: format!(
                            "statement block $script must not declare extra parameters beyond `ctx` (got {params:?})"
                        ),
                    });
                }
                out_fns.extend(synth);
                let mut arr = Vec::with_capacity(stmts.len());
                for s in stmts {
                    arr.push(OrderedValue::from_serializable(&s)?);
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
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<Vec<SpecFunction>, SdkError> {
    let mut out = Vec::new();
    match val {
        OrderedValue::Null => {}
        OrderedValue::Object(map) => {
            for (name, fval) in map {
                let fpath = format!("{path}.{name}");
                match fval {
                    OrderedValue::Array(stmts_json) => {
                        let body = deserialize_stmts(stmts_json, &fpath)?;
                        out.push(SpecFunction {
                            name,
                            params: Vec::new(),
                            body,
                        });
                    }
                    OrderedValue::Object(fobj) => {
                        if let Some(script) = parse_script_obj(&fobj, &fpath)? {
                            let (params, body, synth) = compile_script_obj(
                                &script,
                                mctx,
                                false,
                                false,
                                synth_counter,
                                used_names_lc,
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
                                used_names_lc,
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
        OrderedValue::Array(items) => {
            for (idx, item) in items.into_iter().enumerate() {
                let fpath = format!("{path}[{idx}]");
                let OrderedValue::Object(fobj) = item else {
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
                    used_names_lc,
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

#[allow(clippy::too_many_arguments)]
fn normalize_function_entry_obj(
    fallback_name: Option<String>,
    mut fobj: OrderedMap,
    mctx: &ModuleCtx<'_>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    out_fns: &mut Vec<SpecFunction>,
    path: &str,
) -> Result<SpecFunction, SdkError> {
    let name = match fobj.shift_remove("name") {
        Some(OrderedValue::String(s)) => s,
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
        None | Some(OrderedValue::Null) => Vec::new(),
        Some(OrderedValue::Array(items)) => items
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
        let (params, body, synth) = compile_script_obj(
            &script,
            mctx,
            false,
            false,
            synth_counter,
            used_names_lc,
            path,
        )?;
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

    let (params, body) = match fobj.shift_remove("body") {
        None | Some(OrderedValue::Null) => (explicit_params, Vec::new()),
        Some(OrderedValue::Array(stmts_json)) => {
            let stmts = deserialize_stmts(stmts_json, &format!("{path}.body"))?;
            (explicit_params, stmts)
        }
        Some(OrderedValue::Object(bobj)) => {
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
                used_names_lc,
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

#[allow(clippy::too_many_arguments)]
fn normalize_callbacks_obj(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Object(map) = val else {
        return Ok(val);
    };
    let mut out = OrderedMap::with_capacity(map.len());
    for (k, v) in map {
        let cpath = format!("{path}.{k}");
        match v {
            OrderedValue::Null => {}
            OrderedValue::String(_) | OrderedValue::Array(_) => {
                out.insert(k, v);
            }
            OrderedValue::Object(obj) if obj.contains_key("$script") => {
                let script = parse_script_obj(&obj, &cpath)?.expect("checked");
                let (params, stmts, synth) = compile_script_obj(
                    &script,
                    mctx,
                    false,
                    true,
                    synth_counter,
                    used_names_lc,
                    &cpath,
                )?;
                if !params.is_empty() {
                    return Err(SdkError::InvalidSpec {
                        path: cpath,
                        message: format!(
                            "callback $script must not declare extra parameters beyond `ctx` (got {params:?})"
                        ),
                    });
                }
                out_fns.extend(synth);
                out.insert(k, OrderedValue::from_serializable(&stmts)?);
            }
            other => {
                out.insert(k, other);
            }
        }
    }
    Ok(OrderedValue::Object(out))
}

fn has_non_null_key(obj: &OrderedMap, camel: &str, snake: &str) -> bool {
    get_alt(obj, camel, snake).is_some_and(|v| !v.is_null())
}

fn normalize_files_array(
    val: OrderedValue,
    path: &str,
    is_uninstall: bool,
    section_path: &[usize],
    inline_bytes_patches: &mut Vec<SdkInlineBytesPatch>,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Array(items) = val else {
        return Ok(val);
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let fpath = format!("{path}[{idx}]");
        let OrderedValue::Object(mut obj) = item else {
            out.push(item);
            continue;
        };

        // Pass `inlineText` straight through to `FileEntrySpec.inline_text`, validating type
        // and conflicts eagerly so errors report exact paths.
        if let Some(inline_text) = remove_alt(&mut obj, "inlineText", "inline_text") {
            match inline_text {
                OrderedValue::Null => {}
                OrderedValue::String(s) => {
                    if has_non_null_key(&obj, "inlineBytes", "inline_bytes") {
                        return Err(SdkError::InvalidSpec {
                            path: format!("{fpath}.inlineText"),
                            message: "file entry cannot specify both `inlineText` and `inlineBytes`"
                                .to_string(),
                        });
                    }
                    if has_non_null_key(&obj, "inlineBase64", "inline_base64") {
                        return Err(SdkError::InvalidSpec {
                            path: format!("{fpath}.inlineText"),
                            message: "file entry cannot specify both `inlineText` and `inlineBase64`"
                                .to_string(),
                        });
                    }
                    obj.insert("inlineText".to_string(), OrderedValue::String(s));
                }
                _ => {
                    return Err(SdkError::InvalidSpec {
                        path: format!("{fpath}.inlineText"),
                        message: "`inlineText` must be a string".to_string(),
                    });
                }
            }
        }

        // Decode `inlineBase64` directly into the side-channel patch table so binary payloads
        // avoid 4x JSON expansion and 32x JSON number heap overhead.
        if let Some(inline_b64) = remove_alt(&mut obj, "inlineBase64", "inline_base64") {
            match inline_b64 {
                OrderedValue::Null => {}
                OrderedValue::String(b64) => {
                    if has_non_null_key(&obj, "inlineBytes", "inline_bytes") {
                        return Err(SdkError::InvalidSpec {
                            path: format!("{fpath}.inlineBase64"),
                            message: "file entry cannot specify both `inlineBase64` and `inlineBytes`"
                                .to_string(),
                        });
                    }
                    if has_non_null_key(&obj, "inlineText", "inline_text") {
                        return Err(SdkError::InvalidSpec {
                            path: format!("{fpath}.inlineBase64"),
                            message: "file entry cannot specify both `inlineBase64` and `inlineText`"
                                .to_string(),
                        });
                    }
                    if obj.get("source").is_some_and(|v| !v.is_null()) {
                        return Err(SdkError::InvalidSpec {
                            path: format!("{fpath}.inlineBase64"),
                            message: "file entry cannot specify both `inlineBase64` and `source`"
                                .to_string(),
                        });
                    }
                    let decoded = decode_base64(&b64).map_err(|msg| SdkError::InvalidSpec {
                        path: format!("{fpath}.inlineBase64"),
                        message: msg,
                    })?;
                    inline_bytes_patches.push(SdkInlineBytesPatch {
                        is_uninstall,
                        section_path: section_path.to_vec(),
                        file_idx: idx,
                        bytes: decoded,
                    });
                }
                _ => {
                    return Err(SdkError::InvalidSpec {
                        path: format!("{fpath}.inlineBase64"),
                        message: "`inlineBase64` must be a base64-encoded string".to_string(),
                    });
                }
            }
        }

        out.push(OrderedValue::Object(obj));
    }
    Ok(OrderedValue::Array(out))
}

#[allow(clippy::too_many_arguments)]
fn normalize_sections_array(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
    is_uninstall: bool,
    parent_section_path: &[usize],
    inline_bytes_patches: &mut Vec<SdkInlineBytesPatch>,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Array(items) = val else {
        return Ok(val);
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let spath = format!("{path}[{idx}]");
        let OrderedValue::Object(mut obj) = item else {
            out.push(item);
            continue;
        };
        let mut cur_path = parent_section_path.to_vec();
        cur_path.push(idx);

        if let Some(children) = obj.shift_remove("children") {
            obj.insert(
                "children".to_string(),
                normalize_sections_array(
                    children,
                    mctx,
                    out_fns,
                    synth_counter,
                    used_names_lc,
                    &format!("{spath}.children"),
                    is_uninstall,
                    &cur_path,
                    inline_bytes_patches,
                )?,
            );
        }
        if let Some(files) = obj.shift_remove("files") {
            obj.insert(
                "files".to_string(),
                normalize_files_array(
                    files,
                    &format!("{spath}.files"),
                    is_uninstall,
                    &cur_path,
                    inline_bytes_patches,
                )?,
            );
        }
        let mut merged_steps: Vec<OrderedValue> = Vec::new();
        if let Some(steps_val) = obj.shift_remove("steps") {
            merged_steps.extend(normalize_stmt_block(
                steps_val,
                mctx,
                false,
                out_fns,
                synth_counter,
                used_names_lc,
                &format!("{spath}.steps"),
            )?);
        }
        if let Some(run_val) = obj.shift_remove("run") {
            merged_steps.extend(normalize_stmt_block(
                run_val,
                mctx,
                false,
                out_fns,
                synth_counter,
                used_names_lc,
                &format!("{spath}.run"),
            )?);
        }
        if !merged_steps.is_empty() {
            obj.insert("steps".to_string(), OrderedValue::Array(merged_steps));
        }
        out.push(OrderedValue::Object(obj));
    }
    Ok(OrderedValue::Array(out))
}

#[allow(clippy::too_many_arguments)]
fn normalize_ui_obj(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Object(mut obj) = val else {
        return Ok(val);
    };
    if let Some(pages) = obj.shift_remove("pages") {
        obj.insert(
            "pages".to_string(),
            normalize_pages_array(
                pages,
                mctx,
                out_fns,
                synth_counter,
                used_names_lc,
                &format!("{path}.pages"),
            )?,
        );
    }
    Ok(OrderedValue::Object(obj))
}

#[allow(clippy::too_many_arguments)]
fn normalize_uninstall_obj(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
    inline_bytes_patches: &mut Vec<SdkInlineBytesPatch>,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Object(mut obj) = val else {
        return Ok(val);
    };
    let mut merged_steps: Vec<OrderedValue> = Vec::new();
    if let Some(steps_val) = obj.shift_remove("steps") {
        merged_steps.extend(normalize_stmt_block(
            steps_val,
            mctx,
            false,
            out_fns,
            synth_counter,
            used_names_lc,
            &format!("{path}.steps"),
        )?);
    }
    if let Some(run_val) = obj.shift_remove("run") {
        merged_steps.extend(normalize_stmt_block(
            run_val,
            mctx,
            false,
            out_fns,
            synth_counter,
            used_names_lc,
            &format!("{path}.run"),
        )?);
    }
    if !merged_steps.is_empty() {
        obj.insert("steps".to_string(), OrderedValue::Array(merged_steps));
    }
    if let Some(secs) = obj.shift_remove("sections") {
        obj.insert(
            "sections".to_string(),
            normalize_sections_array(
                secs,
                mctx,
                out_fns,
                synth_counter,
                used_names_lc,
                &format!("{path}.sections"),
                true,
                &[],
                inline_bytes_patches,
            )?,
        );
    }
    if let Some(pages) = obj.shift_remove("pages") {
        obj.insert(
            "pages".to_string(),
            normalize_pages_array(
                pages,
                mctx,
                out_fns,
                synth_counter,
                used_names_lc,
                &format!("{path}.pages"),
            )?,
        );
    }
    Ok(OrderedValue::Object(obj))
}

#[allow(clippy::too_many_arguments)]
fn normalize_pages_array(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Array(pages) = val else {
        return Ok(val);
    };
    let mut out = Vec::with_capacity(pages.len());
    for (idx, page) in pages.into_iter().enumerate() {
        let ppath = format!("{path}[{idx}]");
        let OrderedValue::Object(mut obj) = page else {
            out.push(page);
            continue;
        };

        // Screen shorthand: infer `kind` when omitted.
        if !obj.contains_key("kind") {
            if obj.contains_key("controls") || obj.contains_key("layout") {
                obj.insert(
                    "kind".to_string(),
                    OrderedValue::String("nativeCustom".to_string()),
                );
            } else if obj.contains_key("onCreate") || obj.contains_key("on_create") {
                obj.insert("kind".to_string(), OrderedValue::String("custom".to_string()));
            }
        }
        let is_custom_nsdialogs = obj
            .get("kind")
            .and_then(OrderedValue::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("custom"));

        if let Some(on_create) = remove_alt(&mut obj, "onCreate", "on_create") {
            match on_create {
                OrderedValue::Null => {}
                OrderedValue::String(fn_name) => {
                    if obj.contains_key("preFunc") || obj.contains_key("pre_func") {
                        return Err(SdkError::InvalidSpec {
                            path: format!("{ppath}.onCreate"),
                            message: "cannot specify both string `onCreate` and `preFunc`"
                                .to_string(),
                        });
                    }
                    obj.insert("preFunc".to_string(), OrderedValue::String(fn_name));
                }
                other => {
                    let stmts = normalize_stmt_block(
                        other,
                        mctx,
                        is_custom_nsdialogs,
                        out_fns,
                        synth_counter,
                        used_names_lc,
                        &format!("{ppath}.onCreate"),
                    )?;
                    obj.insert("onCreate".to_string(), OrderedValue::Array(stmts));
                }
            }
        }
        if let Some(on_leave) = remove_alt(&mut obj, "onLeave", "on_leave") {
            match on_leave {
                OrderedValue::Null => {}
                OrderedValue::String(fn_name) => {
                    if obj.contains_key("leaveFunc") || obj.contains_key("leave_func") {
                        return Err(SdkError::InvalidSpec {
                            path: format!("{ppath}.onLeave"),
                            message: "cannot specify both string `onLeave` and `leaveFunc`"
                                .to_string(),
                        });
                    }
                    obj.insert("leaveFunc".to_string(), OrderedValue::String(fn_name));
                }
                other => {
                    let stmts = normalize_stmt_block(
                        other,
                        mctx,
                        is_custom_nsdialogs,
                        out_fns,
                        synth_counter,
                        used_names_lc,
                        &format!("{ppath}.onLeave"),
                    )?;
                    obj.insert("onLeave".to_string(), OrderedValue::Array(stmts));
                }
            }
        }
        if let Some(on_show) = remove_alt(&mut obj, "onShow", "on_show") {
            if !on_show.is_null() && (obj.contains_key("showFunc") || obj.contains_key("show_func"))
            {
                return Err(SdkError::InvalidSpec {
                    path: format!("{ppath}.onShow"),
                    message: "cannot specify both `onShow` and `showFunc`".to_string(),
                });
            }
            if let Some(fn_name) = normalize_inline_handler(
                on_show,
                "__sdk_page_show",
                mctx,
                is_custom_nsdialogs,
                out_fns,
                synth_counter,
                used_names_lc,
                &format!("{ppath}.onShow"),
            )? {
                obj.insert("showFunc".to_string(), OrderedValue::String(fn_name));
            }
        }
        if let Some(ctrls) = obj.shift_remove("controls") {
            obj.insert(
                "controls".to_string(),
                normalize_controls_array(
                    ctrls,
                    mctx,
                    out_fns,
                    synth_counter,
                    used_names_lc,
                    &format!("{ppath}.controls"),
                )?,
            );
        }
        if let Some(layout) = obj.shift_remove("layout") {
            obj.insert(
                "layout".to_string(),
                normalize_layout_node(
                    layout,
                    mctx,
                    out_fns,
                    synth_counter,
                    used_names_lc,
                    &format!("{ppath}.layout"),
                )?,
            );
        }
        out.push(OrderedValue::Object(obj));
    }
    Ok(OrderedValue::Array(out))
}

#[allow(clippy::too_many_arguments)]
fn normalize_controls_array(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Array(ctrls) = val else {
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
            used_names_lc,
            &cpath,
        )?);
    }
    Ok(OrderedValue::Array(out))
}

#[allow(clippy::too_many_arguments)]
fn normalize_layout_node(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Object(mut obj) = val else {
        return Ok(val);
    };
    // Discriminate `SpecLayoutContainer` (`"type": "column"|"row"|...`) from
    // `SpecCustomControl` (`"kind": "label"|"button"|...`) so empty containers such as
    // `spacer`/`card`/`column` (which omit `"children"`) are never misrouted as controls.
    let is_container = obj.contains_key("type") && !obj.contains_key("kind");
    if is_container {
        if let Some(children) = obj.shift_remove("children") {
            let OrderedValue::Array(items) = children else {
                obj.insert("children".to_string(), children);
                return Ok(OrderedValue::Object(obj));
            };
            let mut out_children = Vec::with_capacity(items.len());
            for (idx, child) in items.into_iter().enumerate() {
                out_children.push(normalize_layout_node(
                    child,
                    mctx,
                    out_fns,
                    synth_counter,
                    used_names_lc,
                    &format!("{path}.children[{idx}]"),
                )?);
            }
            obj.insert("children".to_string(), OrderedValue::Array(out_children));
        }
        Ok(OrderedValue::Object(obj))
    } else {
        normalize_control_obj(
            OrderedValue::Object(obj),
            mctx,
            out_fns,
            synth_counter,
            used_names_lc,
            path,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn normalize_control_obj(
    val: OrderedValue,
    mctx: &ModuleCtx<'_>,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<OrderedValue, SdkError> {
    let OrderedValue::Object(mut obj) = val else {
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
            used_names_lc,
            &format!("{path}.onClick"),
        )? {
            obj.insert("onClick".to_string(), OrderedValue::String(fn_name));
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
            used_names_lc,
            &format!("{path}.onChange"),
        )? {
            obj.insert("onChange".to_string(), OrderedValue::String(fn_name));
        }
    }
    Ok(OrderedValue::Object(obj))
}

#[allow(clippy::too_many_arguments)]
fn normalize_inline_handler(
    val: OrderedValue,
    prefix: &str,
    mctx: &ModuleCtx<'_>,
    allow_direct_nsdialogs: bool,
    out_fns: &mut Vec<SpecFunction>,
    synth_counter: &mut usize,
    used_names_lc: &mut HashSet<String>,
    path: &str,
) -> Result<Option<String>, SdkError> {
    match val {
        OrderedValue::Null => Ok(None),
        OrderedValue::String(fn_name) => Ok(Some(fn_name)),
        OrderedValue::Array(items) => {
            let body = deserialize_stmts(items, path)?;
            let synth_name = alloc_unique_synth_name(prefix, synth_counter, used_names_lc);
            out_fns.push(SpecFunction {
                name: synth_name.clone(),
                params: Vec::new(),
                body,
            });
            Ok(Some(synth_name))
        }
        OrderedValue::Object(obj) if obj.contains_key("$script") => {
            let script = parse_script_obj(&obj, path)?.expect("checked");
            let (params, body, synth) = compile_script_obj(
                &script,
                mctx,
                allow_direct_nsdialogs,
                true,
                synth_counter,
                used_names_lc,
                path,
            )?;
            if !params.is_empty() {
                return Err(SdkError::InvalidSpec {
                    path: path.to_string(),
                    message: format!(
                        "inline handler $script must not declare extra parameters beyond `ctx` (got {params:?})"
                    ),
                });
            }
            out_fns.extend(synth);
            let synth_name = alloc_unique_synth_name(prefix, synth_counter, used_names_lc);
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

fn collect_declared_globals_json(root: &OrderedMap) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut add = |raw: &str| {
        let clean = raw.strip_prefix('$').unwrap_or(raw);
        if !clean.is_empty() {
            out.insert(clean.to_ascii_lowercase());
        }
    };

    if let Some(OrderedValue::Object(vars)) = root.get("variables") {
        for name in vars.keys() {
            add(name);
        }
    }
    if let Some(OrderedValue::Object(ui)) = root.get("ui") {
        if let Some(OrderedValue::Object(sm)) = get_alt(ui, "startMenu", "start_menu") {
            let var_name = get_alt(sm, "varName", "var_name")
                .and_then(OrderedValue::as_str)
                .unwrap_or("STARTMENU_FOLDER");
            add(var_name);
        }
        if let Some(pages) = ui.get("pages") {
            collect_page_globals_json(pages, &mut add);
        }
    }
    if let Some(OrderedValue::Object(uninstall)) = root.get("uninstall") {
        if let Some(pages) = uninstall.get("pages") {
            collect_page_globals_json(pages, &mut add);
        }
    }
    out
}

fn collect_page_globals_json(val: &OrderedValue, add: &mut impl FnMut(&str)) {
    let Some(pages) = val.as_array() else { return };
    for page in pages {
        let Some(pobj) = page.as_object() else {
            continue;
        };
        if let Some(OrderedValue::String(dv)) = get_alt(pobj, "dirVar", "dir_var") {
            add(dv);
        }
        if let Some(OrderedValue::Array(ctrls)) = pobj.get("controls") {
            for ctrl in ctrls {
                if let Some(cobj) = ctrl.as_object() {
                    if let Some(OrderedValue::String(bv)) = get_alt(cobj, "bindVar", "bind_var") {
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

fn collect_layout_globals_json(val: &OrderedValue, add: &mut impl FnMut(&str)) {
    let Some(obj) = val.as_object() else { return };
    if let Some(OrderedValue::String(bv)) = get_alt(obj, "bindVar", "bind_var") {
        add(bv);
    }
    if let Some(OrderedValue::Array(children)) = obj.get("children") {
        for child in children {
            collect_layout_globals_json(child, add);
        }
    }
}

fn get_alt<'a>(map: &'a OrderedMap, camel: &str, snake: &str) -> Option<&'a OrderedValue> {
    map.get(camel).or_else(|| map.get(snake))
}

fn remove_alt(map: &mut OrderedMap, camel: &str, snake: &str) -> Option<OrderedValue> {
    map.shift_remove(camel).or_else(|| map.shift_remove(snake))
}

// ============================================================================
// Truthful `rsis-sdk/v1` Draft 2020-12 JSON Schema (`PROTO-02`)
// ============================================================================

/// Build the complete Draft 2020-12 JSON Schema for `rsis-sdk/v1` wire requests,
/// accurately modeling all SDK wire sugar (`$script` blocks, `run`, `inlineText`, `inlineBase64`,
/// object-map `functions`/`uninstallFunctions`, inline `onCreate`/`onShow`/`onLeave`/`onClick`/
/// `onChange`, and inferred `page.kind`) so external JSON Schema validators validate real SDK
/// envelopes without workarounds.
#[cfg(feature = "schema")]
pub fn sdk_request_json_schema() -> Result<Value, SdkError> {
    let mut req_val = serde_json::to_value(schemars::schema_for!(SdkRequest))?;
    let mut spec_val = serde_json::to_value(crate::spec::spec_json_schema())?;

    if let Some(Value::Object(spec_defs)) = spec_val.as_object_mut().and_then(|m| m.remove("$defs"))
    {
        if let Some(req_obj) = req_val.as_object_mut() {
            let defs_entry = req_obj
                .entry("$defs")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Value::Object(req_defs) = defs_entry {
                for (k, v) in spec_defs {
                    if let Some(existing) = req_defs.get(&k) {
                        if existing != &v {
                            return Err(SdkError::InvalidSpec {
                                path: format!("$defs.{k}"),
                                message: format!(
                                    "JSON schema $defs collision on key '{k}' between SdkRequest and InstallerSpec"
                                ),
                            });
                        }
                    } else {
                        req_defs.insert(k, v);
                    }
                }
            }
        }
    }

    if let Some(spec_obj) = spec_val.as_object_mut() {
        spec_obj.remove("$schema");
    }

    // Inject reusable `rsis-sdk/v1` sugar `$defs`.
    if let Some(defs) = req_val
        .as_object_mut()
        .and_then(|m| m.get_mut("$defs"))
        .and_then(Value::as_object_mut)
    {
        defs.insert(
            "SdkScriptBlock".to_string(),
            json!({
                "description": "Portable `$script` snippet compiled by the shared JS/TS VM engine.",
                "type": "object",
                "required": ["$script"],
                "properties": {
                    "$script": { "type": "string" },
                    "params": {
                        "type": ["array", "null"],
                        "items": { "type": "string" }
                    },
                    "bindings": {
                        "type": ["object", "null"],
                        "additionalProperties": true
                    }
                },
                "additionalProperties": false
            }),
        );

        defs.insert(
            "SdkStmtBlock".to_string(),
            json!({
                "description": "Statement list (`Stmt[]`), portable `$script` block, or null.",
                "anyOf": [
                    {
                        "type": "array",
                        "items": { "$ref": "#/$defs/Stmt" }
                    },
                    { "$ref": "#/$defs/SdkScriptBlock" },
                    { "type": "null" }
                ]
            }),
        );

        defs.insert(
            "SdkCallbackSlot".to_string(),
            json!({
                "description": "Callback handler: function name string, `Stmt[]`, `$script` block, or null.",
                "anyOf": [
                    { "type": "string" },
                    {
                        "type": "array",
                        "items": { "$ref": "#/$defs/Stmt" }
                    },
                    { "$ref": "#/$defs/SdkScriptBlock" },
                    { "type": "null" }
                ]
            }),
        );

        defs.insert(
            "SdkFunctionArrayEntry".to_string(),
            json!({
                "description": "Function definition item in a `functions` / `uninstallFunctions` array.",
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" },
                    "params": {
                        "type": ["array", "null"],
                        "items": { "type": "string" }
                    },
                    "body": { "$ref": "#/$defs/SdkStmtBlock" },
                    "$script": { "type": "string" },
                    "bindings": {
                        "type": ["object", "null"],
                        "additionalProperties": true
                    }
                },
                "additionalProperties": false
            }),
        );

        defs.insert(
            "SdkFunctionMapEntry".to_string(),
            json!({
                "description": "Function definition value in a `functions` / `uninstallFunctions` object map.",
                "anyOf": [
                    {
                        "type": "array",
                        "items": { "$ref": "#/$defs/Stmt" }
                    },
                    { "$ref": "#/$defs/SdkScriptBlock" },
                    {
                        "type": "object",
                        "properties": {
                            "params": {
                                "type": ["array", "null"],
                                "items": { "type": "string" }
                            },
                            "body": { "$ref": "#/$defs/SdkStmtBlock" }
                        },
                        "additionalProperties": false
                    }
                ]
            }),
        );

        defs.insert(
            "SdkFunctionsField".to_string(),
            json!({
                "description": "User-defined VM functions as either an array or a declaration-ordered object map.",
                "anyOf": [
                    {
                        "type": "array",
                        "items": { "$ref": "#/$defs/SdkFunctionArrayEntry" }
                    },
                    {
                        "type": "object",
                        "additionalProperties": { "$ref": "#/$defs/SdkFunctionMapEntry" }
                    },
                    { "type": "null" }
                ]
            }),
        );

        // 1. `CallbackAction`: accept `$script` blocks alongside function name and `Stmt[]`.
        if let Some(cb_any) = defs
            .get_mut("CallbackAction")
            .and_then(Value::as_object_mut)
            .and_then(|o| o.get_mut("anyOf"))
            .and_then(Value::as_array_mut)
        {
            cb_any.push(json!({
                "description": "Portable `$script` block compiled directly into the callback slot.",
                "$ref": "#/$defs/SdkScriptBlock"
            }));
        }

        // 2. `FileEntrySpec`: add `inlineBase64` (`inlineText` is already native on `FileEntrySpec`).
        if let Some(file_props) = defs
            .get_mut("FileEntrySpec")
            .and_then(Value::as_object_mut)
            .and_then(|o| o.get_mut("properties"))
            .and_then(Value::as_object_mut)
        {
            file_props.insert(
                "inlineBase64".to_string(),
                json!({
                    "description": "Optional standard RFC 4648 base64-encoded inline binary payload (alternative to `source`, `inlineBytes`, and `inlineText`).",
                    "type": ["string", "null"],
                    "contentEncoding": "base64"
                }),
            );
        }

        // 3. `SpecSection`: accept `$script` in `steps` and add `run` shorthand.
        if let Some(sec_props) = defs
            .get_mut("SpecSection")
            .and_then(Value::as_object_mut)
            .and_then(|o| o.get_mut("properties"))
            .and_then(Value::as_object_mut)
        {
            sec_props.insert("steps".to_string(), json!({ "$ref": "#/$defs/SdkStmtBlock" }));
            sec_props.insert(
                "run".to_string(),
                json!({
                    "description": "SDK shorthand merged into `steps` (`Stmt[]` or `$script` block).",
                    "$ref": "#/$defs/SdkStmtBlock"
                }),
            );
        }

        // 4. `UninstallSpec`: accept `$script` in `steps` and add `run` shorthand.
        if let Some(un_props) = defs
            .get_mut("UninstallSpec")
            .and_then(Value::as_object_mut)
            .and_then(|o| o.get_mut("properties"))
            .and_then(Value::as_object_mut)
        {
            un_props.insert("steps".to_string(), json!({ "$ref": "#/$defs/SdkStmtBlock" }));
            un_props.insert(
                "run".to_string(),
                json!({
                    "description": "SDK shorthand merged into `uninstall.steps` (`Stmt[]` or `$script` block).",
                    "$ref": "#/$defs/SdkStmtBlock"
                }),
            );
        }

        // 5. `SpecPage`: `kind` is optional (inferred from `controls`/`layout`/`onCreate`), and
        //    `onCreate` / `onShow` / `onLeave` accept function name, `Stmt[]`, or `$script`.
        if let Some(page_obj) = defs.get_mut("SpecPage").and_then(Value::as_object_mut) {
            if let Some(req_arr) = page_obj.get_mut("required").and_then(Value::as_array_mut) {
                req_arr.retain(|v| v.as_str() != Some("kind"));
                if req_arr.is_empty() {
                    page_obj.remove("required");
                }
            }
            if let Some(page_props) = page_obj
                .get_mut("properties")
                .and_then(Value::as_object_mut)
            {
                page_props.insert(
                    "onCreate".to_string(),
                    json!({ "$ref": "#/$defs/SdkCallbackSlot" }),
                );
                page_props.insert(
                    "onShow".to_string(),
                    json!({ "$ref": "#/$defs/SdkCallbackSlot" }),
                );
                page_props.insert(
                    "onLeave".to_string(),
                    json!({ "$ref": "#/$defs/SdkCallbackSlot" }),
                );
            }
        }

        // 6. `SpecCustomControl`: `onClick` / `onChange` accept function name, `Stmt[]`, or `$script`.
        if let Some(ctrl_props) = defs
            .get_mut("SpecCustomControl")
            .and_then(Value::as_object_mut)
            .and_then(|o| o.get_mut("properties"))
            .and_then(Value::as_object_mut)
        {
            ctrl_props.insert(
                "onClick".to_string(),
                json!({ "$ref": "#/$defs/SdkCallbackSlot" }),
            );
            ctrl_props.insert(
                "onChange".to_string(),
                json!({ "$ref": "#/$defs/SdkCallbackSlot" }),
            );
        }
    }

    // 7. Root `InstallerSpec` properties: `steps`, `run`, `functions`, `uninstallFunctions`.
    if let Some(spec_props) = spec_val
        .as_object_mut()
        .and_then(|o| o.get_mut("properties"))
        .and_then(Value::as_object_mut)
    {
        spec_props.insert("steps".to_string(), json!({ "$ref": "#/$defs/SdkStmtBlock" }));
        spec_props.insert(
            "run".to_string(),
            json!({
                "description": "SDK shorthand merged into top-level `steps` (`Stmt[]` or `$script` block).",
                "$ref": "#/$defs/SdkStmtBlock"
            }),
        );
        spec_props.insert(
            "functions".to_string(),
            json!({ "$ref": "#/$defs/SdkFunctionsField" }),
        );
        spec_props.insert(
            "uninstallFunctions".to_string(),
            json!({ "$ref": "#/$defs/SdkFunctionsField" }),
        );
    }

    if let Some(props) = req_val
        .as_object_mut()
        .and_then(|m| m.get_mut("properties"))
        .and_then(Value::as_object_mut)
    {
        if let Some(proto) = props.get_mut("protocol").and_then(Value::as_object_mut) {
            proto.insert("const".to_string(), Value::String(SDK_PROTOCOL_V1.to_string()));
        }
        props.insert("spec".to_string(), spec_val);
    }

    Ok(req_val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_base64_valid_and_invalid_cases() {
        assert_eq!(decode_base64("").unwrap(), b"");
        assert_eq!(decode_base64("UlNJUwABAgM=").unwrap(), b"RSIS\x00\x01\x02\x03");
        assert_eq!(decode_base64("  SGVs bG8= \n").unwrap(), b"Hello");
        assert_eq!(decode_base64("YQ==").unwrap(), b"a");
        assert_eq!(decode_base64("YWI=").unwrap(), b"ab");
        assert_eq!(decode_base64("YWJj").unwrap(), b"abc");

        assert!(decode_base64("abc").is_err(), "length not multiple of 4");
        assert!(decode_base64("SG=s").is_err(), "misplaced padding");
        assert!(decode_base64("@@@@").is_err(), "invalid char");
        assert!(decode_base64("YR==").is_err(), "non-zero padding bits");
    }

    #[test]
    fn parse_sdk_request_str_preserves_function_and_variable_order() {
        let json = r#"{
            "protocol": "rsis-sdk/v1",
            "spec": {
                "name": "OrderApp",
                "variables": { "ZETA": "1", "ALPHA": "2", "MIDDLE": "3" },
                "functions": {
                    "zebra": [],
                    "alpha": [],
                    "middle": []
                }
            }
        }"#;
        let parsed = parse_sdk_request_str(json).expect("parse request");
        let spec = parsed.preprocess_unvalidated().expect("preprocess");
        let var_keys: Vec<&str> = spec.variables.keys().map(String::as_str).collect();
        assert_eq!(var_keys, vec!["ZETA", "ALPHA", "MIDDLE"]);
        let fn_names: Vec<&str> = spec.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(fn_names, vec!["zebra", "alpha", "middle"]);
    }

    #[test]
    fn inline_base64_and_native_inline_text_preprocess_cleanly() {
        let raw = json!({
            "name": "InlineApp",
            "files": [
                { "inlineText": "hello native\n", "dest": "$INSTDIR\\hello.txt" },
                { "inlineBase64": "UlNJUwABAgM=", "dest": "$INSTDIR\\stamp.bin" }
            ],
            "sections": [
                {
                    "name": "Core",
                    "files": [
                        { "inlineBase64": "YWJj", "dest": "$INSTDIR\\core.bin" }
                    ]
                }
            ]
        });
        let spec = preprocess_sdk_spec(raw).expect("valid inline payloads");
        assert_eq!(spec.files[0].inline_text.as_deref(), Some("hello native\n"));
        assert!(spec.files[0].inline_bytes.is_none());
        assert_eq!(
            spec.files[0].effective_inline_bytes(),
            Some(b"hello native\n".as_slice())
        );
        assert_eq!(
            spec.files[1].inline_bytes.as_deref(),
            Some(b"RSIS\x00\x01\x02\x03".as_slice())
        );
        assert_eq!(
            spec.sections[0].files[0].inline_bytes.as_deref(),
            Some(b"abc".as_slice())
        );
    }

    #[test]
    fn normalize_layout_node_handles_empty_spacer_and_card_containers() {
        let raw = json!({
            "name": "LayoutEmptyContainer",
            "ui": {
                "pages": [
                    {
                        "caption": "Custom",
                        "layout": {
                            "type": "column",
                            "children": [
                                { "type": "spacer", "height": 12 },
                                { "type": "card", "height": 24 },
                                {
                                    "id": "btn_ok",
                                    "kind": "button",
                                    "text": "Go",
                                    "onClick": [
                                        { "type": "detailPrint", "text": { "type": "str", "value": "clicked" } }
                                    ]
                                }
                            ]
                        }
                    },
                    { "kind": "instFiles" }
                ]
            }
        });
        let spec = preprocess_sdk_spec(raw).expect("empty layout containers must validate");
        assert_eq!(spec.ui.pages[0].kind, crate::spec::PageKindSpec::NativeCustom);
        assert_eq!(spec.functions.len(), 1);
    }

    #[cfg(feature = "ts")]
    #[test]
    fn code_declares_leading_ctx_handles_comments_ts_types_and_defaults() {
        assert!(code_declares_leading_ctx("(ctx) => {}"));
        assert!(code_declares_leading_ctx("/* (a) */ (ctx: InstallContext, x: string) => {}"));
        assert!(code_declares_leading_ctx("// lead\nasync (context = foo(), x) => {}"));
        assert!(code_declares_leading_ctx("function greet(ctx: any, name: string) {}"));
        assert!(code_declares_leading_ctx("run(ctx: InstallContext) { ctx.ui.detailPrint('hi'); }"));
        assert!(code_declares_leading_ctx("ctx => ctx.ui.detailPrint('hi')"));
        assert!(!code_declares_leading_ctx("(x, ctx) => {}"));
        assert!(!code_declares_leading_ctx("/* (ctx) */ (x) => {}"));
        assert!(!code_declares_leading_ctx("ctx.ui.detailPrint('bare body');"));
    }

    #[cfg(feature = "ts")]
    #[test]
    fn ns_dialog_fn_rename_only_touches_callback_arg_slots() {
        let mut stmts = vec![
            Stmt::NsDialog {
                dialog_op: crate::spec::NsDialogOpSpec::CreateControl,
                args: vec![
                    crate::spec::Expr::str("BUTTON"),
                    crate::spec::Expr::str("__synth_0"),
                ],
                result_var: None,
            },
            Stmt::NsDialog {
                dialog_op: crate::spec::NsDialogOpSpec::OnClick,
                args: vec![
                    crate::spec::Expr::str("__synth_0"),
                    crate::spec::Expr::str("__synth_0"),
                ],
                result_var: None,
            },
            Stmt::NsDialog {
                dialog_op: crate::spec::NsDialogOpSpec::OnBack,
                args: vec![crate::spec::Expr::str("__synth_0")],
                result_var: None,
            },
        ];
        let mut synth = vec![SpecFunction {
            name: "__synth_0".to_string(),
            params: Vec::new(),
            body: Vec::new(),
        }];
        let mut counter = 0usize;
        let mut used = HashSet::new();
        script::uniquify_synth_fns(&mut stmts, &mut synth, &mut counter, &mut used);
        assert_eq!(synth[0].name, "__sdk_synth_0");

        // CreateControl text arg must NOT be rewritten
        if let Stmt::NsDialog { args, .. } = &stmts[0] {
            assert_eq!(args[1], crate::spec::Expr::str("__synth_0"));
        }
        // OnClick: arg[0] (HWND) must NOT be rewritten; arg[1] (callback) MUST be rewritten
        if let Stmt::NsDialog { args, .. } = &stmts[1] {
            assert_eq!(args[0], crate::spec::Expr::str("__synth_0"));
            assert_eq!(args[1], crate::spec::Expr::str("__sdk_synth_0"));
        }
        // OnBack: arg[0] (callback) MUST be rewritten
        if let Stmt::NsDialog { args, .. } = &stmts[2] {
            assert_eq!(args[0], crate::spec::Expr::str("__sdk_synth_0"));
        }
    }
}
