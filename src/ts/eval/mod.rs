//! Compile-time TypeScript/JavaScript declarative config evaluator -> [`crate::spec::InstallerSpec`].
//!
//! Uses `oxc_allocator` + `oxc_parser` + `oxc_semantic` to parse `.ts`, `.mts`, `.js`, and `.mjs`
//! entry files and local relative imports (`.ts`/`.js`/`.json`), evaluate pure compile-time
//! expressions and helper functions using an arena `ScopeId` binding store (avoiding exponential
//! closure cloning and supporting mutable captures and forward references), and lower runtime
//! callbacks/sections/pages/`nsDialogs` bodies via [`crate::ts::lower_vm`].
//!
//! # Trust model
//!
//! Compile-time evaluation runs pure declarative JavaScript/TypeScript inside this Rust process
//! without Node.js or filesystem/network APIs. By default:
//! - Relative imports (`./...`, `../...`) are confined to the entry project's canonical root
//!   directory (`allow_parent_imports: false`).
//! - Imported and entry module files are capped at `max_module_bytes` (16 MiB) before reading.
//! - Ambient host environment variables (`std::env::vars()`) are **not** copied into
//!   `process.env` (`allow_host_env: false`) so host secrets are not accidentally baked into
//!   installer binaries or captured constants; explicit [`TsEvalOptions::defines`] are always
//!   exposed via both `RSIS_DEFINES` and `process.env`.

mod bindings;
mod builtins;
mod calls;
mod expressions;
mod loader;
mod materialize;
mod modules;
mod statements;
mod value;

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use indexmap::IndexMap;
use oxc_allocator::Allocator;
use oxc_ast::ast::{ArrowFunctionExpression, Function};
use oxc_semantic::Scoping;
use oxc_span::Span;

use crate::spec::InstallerSpec;
use crate::ts::error::{TsError, TsSpan};
use bindings::{Bindings, ScopeId};
use loader::{read_file_limited, source_type_for_path};

/// Maximum nesting depth for recursive AST expression evaluation.
pub(super) const MAX_EXPR_DEPTH: usize = 64;
/// Maximum bracket/paren/brace nesting depth allowed before invoking `oxc_parser`
/// (prevents native stack overflow on pathologically nested inputs).
pub(super) const MAX_SOURCE_NESTING_DEPTH: usize = 192;
/// Maximum nesting depth for JSON conversion / capture traversal.
pub(super) const MAX_JSON_DEPTH: usize = 64;
/// Maximum byte size allowed for a single compile-time string value (16 MiB).
pub(super) const MAX_EVAL_STRING_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of elements allowed in a single compile-time array or object.
pub(super) const MAX_COLLECTION_ITEMS: usize = 65_536;
/// Default cumulative memory allocation budget during compile-time evaluation (64 MiB).
pub const DEFAULT_MAX_EVAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum module file size in bytes by default (16 MiB).
pub const DEFAULT_MAX_MODULE_BYTES: usize = 16 * 1024 * 1024;

/// Options controlling TypeScript/JavaScript config evaluation.
#[derive(Debug, Clone)]
pub struct TsEvalOptions {
    /// Explicit base directory override for `spec.base_dir` (defaults to script parent directory).
    pub base_dir: Option<PathBuf>,
    /// Compile-time defines exposed via `process.env` and `RSIS_DEFINES`.
    pub defines: IndexMap<String, String>,
    /// Step budget for compile-time pure helper evaluation to prevent runaway loops.
    pub max_eval_steps: usize,
    /// Cumulative allocation byte budget for compile-time string/collection creation.
    pub max_eval_bytes: usize,
    /// Maximum local relative import nesting depth.
    pub max_import_depth: usize,
    /// Maximum byte size allowed for any single entry or imported module file.
    pub max_module_bytes: usize,
    /// Allow relative imports (`../...`) that resolve outside the entry project's root directory.
    /// Defaults to `false` to prevent unintended path traversal.
    pub allow_parent_imports: bool,
    /// Expose ambient host environment variables (`std::env::vars()`) in `process.env`.
    /// Defaults to `false` so host secrets are not captured into build outputs; explicit
    /// `defines` are always exposed in both `RSIS_DEFINES` and `process.env`.
    pub allow_host_env: bool,
    /// When `true`, confine subsequent `lower_spec` host asset/resource/glob reads to the entry
    /// project's canonical root directory (or `allowed_read_roots` if specified).
    pub confine_host_reads: bool,
    /// Optional explicit allowlist of canonical root directories permitted for host file reads
    /// when lowering the evaluated [`InstallerSpec`].
    pub allowed_read_roots: Vec<PathBuf>,
}

impl Default for TsEvalOptions {
    fn default() -> Self {
        Self {
            base_dir: None,
            defines: IndexMap::new(),
            max_eval_steps: 200_000,
            max_eval_bytes: DEFAULT_MAX_EVAL_BYTES,
            max_import_depth: 32,
            max_module_bytes: DEFAULT_MAX_MODULE_BYTES,
            allow_parent_imports: false,
            allow_host_env: false,
            confine_host_reads: false,
            allowed_read_roots: Vec::new(),
        }
    }
}

/// Entry point: parse and evaluate a `.ts`/`.mts`/`.js`/`.mjs` file on disk into an [`InstallerSpec`].
pub fn eval_ts_file(path: &Path, opts: &TsEvalOptions) -> Result<InstallerSpec, TsError> {
    let text = read_file_limited(path, opts.max_module_bytes, "reading TypeScript installer config")?;
    let canonical = fs::canonicalize(path)
        .map_err(|err| TsError::io(path, "canonicalizing TypeScript installer config", err))?;
    let script_dir = canonical
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);

    let import_root = match opts.base_dir.as_ref() {
        Some(bd) => fs::canonicalize(bd).unwrap_or_else(|_| bd.clone()),
        None => script_dir.clone().unwrap_or_default(),
    };
    let import_root_opt = if import_root.as_os_str().is_empty() {
        None
    } else {
        Some(import_root)
    };

    let allocator = Allocator::default();
    let mut engine = EvalEngine::new(&allocator, opts, import_root_opt);
    let display_name = path.display().to_string();
    let mod_exports = engine.eval_source_module(
        Some(&canonical),
        &display_name,
        &text,
        source_type_for_path(path),
        0,
    )?;

    let config_val = extract_root_config(&mod_exports, &display_name)?;
    let mut spec = engine.build_installer_spec(&config_val, &display_name)?;

    if spec.base_dir.is_none() {
        spec.base_dir = opts.base_dir.clone().or(script_dir);
    }
    if !opts.allowed_read_roots.is_empty() {
        spec.allowed_read_roots = opts.allowed_read_roots.clone();
    } else if opts.confine_host_reads {
        if let Some(root) = engine.import_root.clone() {
            spec.allowed_read_roots = vec![root];
        }
    }
    Ok(spec)
}

/// Entry point: parse and evaluate an in-memory TypeScript/JavaScript source string into an [`InstallerSpec`].
pub fn eval_ts_str(
    source: &str,
    virtual_name: &str,
    opts: &TsEvalOptions,
) -> Result<InstallerSpec, TsError> {
    if source.len() > opts.max_module_bytes {
        return Err(TsError::eval(
            TsSpan::file_start(virtual_name),
            format!(
                "module source exceeds maximum size of {} bytes",
                opts.max_module_bytes
            ),
        ));
    }

    let import_root = opts
        .base_dir
        .as_ref()
        .map(|bd| fs::canonicalize(bd).unwrap_or_else(|_| bd.clone()));
    let virtual_path = import_root.as_ref().map(|base| base.join(virtual_name));
    let source_type = source_type_for_path(Path::new(virtual_name));

    let allocator = Allocator::default();
    let mut engine = EvalEngine::new(&allocator, opts, import_root);
    let mod_exports = engine.eval_source_module(
        virtual_path.as_deref(),
        virtual_name,
        source,
        source_type,
        0,
    )?;

    let config_val = extract_root_config(&mod_exports, virtual_name)?;
    let mut spec = engine.build_installer_spec(&config_val, virtual_name)?;

    if spec.base_dir.is_none() {
        spec.base_dir = opts.base_dir.clone();
    }
    if !opts.allowed_read_roots.is_empty() {
        spec.allowed_read_roots = opts.allowed_read_roots.clone();
    } else if opts.confine_host_reads {
        if let Some(root) = engine.import_root.clone() {
            spec.allowed_read_roots = vec![root];
        }
    }
    Ok(spec)
}

fn extract_root_config<'a>(
    exports: &ModuleExports<'a>,
    file: &str,
) -> Result<EvalValue<'a>, TsError> {
    if let Some(def) = exports.default.as_ref() {
        return Ok(def.clone());
    }
    for key in ["installer", "config", "default"] {
        if let Some(val) = exports.named.get(key) {
            return Ok(val.clone());
        }
    }
    Err(TsError::eval(
        TsSpan::file_start(file),
        "module must export a default installer config (`export default defineInstaller({ ... })` or `export default { ... }`)",
    ))
}

// ============================================================================
// Compile-Time Value Model & Arena Module Store
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ModuleId(pub(super) usize);

pub(super) struct LoadedModule<'a> {
    pub(super) file_display: String,
    pub(super) source: &'a str,
    pub(super) dir: Option<PathBuf>,
    pub(super) scoping: Scoping,
}

#[derive(Debug, Clone)]
pub(super) enum FnAst<'a> {
    Function(&'a Function<'a>),
    Arrow(&'a ArrowFunctionExpression<'a>),
}

#[derive(Debug, Clone)]
pub(super) struct ClosureFn<'a> {
    pub(super) module_id: ModuleId,
    pub(super) ast: FnAst<'a>,
    pub(in crate::ts::eval) env: ScopeId,
    pub(super) span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BuiltinHelper {
    Identity, // defineInstaller / defineSection / definePage / defineScreen / defineLanguage
    StringCtor,
    NumberCtor,
    BooleanCtor,
    ParseInt,
    ErrorCtor,
    ConsoleNoop,
}

/// Mutable reference-counted array payload with per-element source spans for diagnostics.
#[derive(Debug, Clone)]
pub(super) struct EvalArrayData<'a> {
    pub(super) items: Vec<EvalValue<'a>>,
    pub(super) item_spans: Vec<Option<(ModuleId, Span)>>,
    pub(super) span: Option<(ModuleId, Span)>,
}

impl<'a> EvalArrayData<'a> {
    pub(super) fn new(
        items: Vec<EvalValue<'a>>,
        item_spans: Vec<Option<(ModuleId, Span)>>,
        span: Option<(ModuleId, Span)>,
    ) -> Self {
        Self {
            items,
            item_spans,
            span,
        }
    }

    pub(super) fn from_items(items: Vec<EvalValue<'a>>) -> Self {
        let len = items.len();
        Self {
            items,
            item_spans: vec![None; len],
            span: None,
        }
    }

    pub(super) fn push(&mut self, val: EvalValue<'a>, span: Option<(ModuleId, Span)>) {
        self.items.push(val);
        self.item_spans.push(span);
    }

    pub(super) fn pop(&mut self) -> Option<EvalValue<'a>> {
        self.item_spans.pop();
        self.items.pop()
    }

    pub(super) fn reverse(&mut self) {
        self.items.reverse();
        self.item_spans.reverse();
    }
}

/// Mutable reference-counted object payload with per-property key & value spans for diagnostics.
#[derive(Debug, Clone)]
pub(super) struct EvalObjectData<'a> {
    pub(super) entries: IndexMap<String, EvalValue<'a>>,
    pub(super) key_spans: HashMap<String, (ModuleId, Span)>,
    pub(super) val_spans: HashMap<String, (ModuleId, Span)>,
    pub(super) span: Option<(ModuleId, Span)>,
}

impl<'a> EvalObjectData<'a> {
    pub(super) fn new(
        entries: IndexMap<String, EvalValue<'a>>,
        key_spans: HashMap<String, (ModuleId, Span)>,
        val_spans: HashMap<String, (ModuleId, Span)>,
        span: Option<(ModuleId, Span)>,
    ) -> Self {
        Self {
            entries,
            key_spans,
            val_spans,
            span,
        }
    }

    pub(super) fn from_entries(entries: IndexMap<String, EvalValue<'a>>) -> Self {
        Self {
            entries,
            key_spans: HashMap::new(),
            val_spans: HashMap::new(),
            span: None,
        }
    }

    pub(super) fn insert_spanned(
        &mut self,
        key: String,
        val: EvalValue<'a>,
        key_span: Option<(ModuleId, Span)>,
        val_span: Option<(ModuleId, Span)>,
    ) {
        if let Some(ks) = key_span {
            self.key_spans.insert(key.clone(), ks);
        }
        if let Some(vs) = val_span {
            self.val_spans.insert(key.clone(), vs);
        }
        self.entries.insert(key, val);
    }
}

#[derive(Debug, Clone)]
pub(super) enum EvalValue<'a> {
    Undefined,
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Rc<RefCell<EvalArrayData<'a>>>),
    Object(Rc<RefCell<EvalObjectData<'a>>>),
    Function(Box<ClosureFn<'a>>),
    Builtin(BuiltinHelper),
}

impl<'a> EvalValue<'a> {
    pub(super) fn array(items: Vec<EvalValue<'a>>) -> Self {
        Self::Array(Rc::new(RefCell::new(EvalArrayData::from_items(items))))
    }

    pub(super) fn array_spanned(
        items: Vec<EvalValue<'a>>,
        item_spans: Vec<Option<(ModuleId, Span)>>,
        span: Option<(ModuleId, Span)>,
    ) -> Self {
        Self::Array(Rc::new(RefCell::new(EvalArrayData::new(
            items, item_spans, span,
        ))))
    }

    pub(super) fn object(entries: IndexMap<String, EvalValue<'a>>) -> Self {
        Self::Object(Rc::new(RefCell::new(EvalObjectData::from_entries(entries))))
    }

    pub(super) fn object_spanned(
        entries: IndexMap<String, EvalValue<'a>>,
        key_spans: HashMap<String, (ModuleId, Span)>,
        val_spans: HashMap<String, (ModuleId, Span)>,
        span: Option<(ModuleId, Span)>,
    ) -> Self {
        Self::Object(Rc::new(RefCell::new(EvalObjectData::new(
            entries, key_spans, val_spans, span,
        ))))
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct ModuleExports<'a> {
    pub(super) default: Option<EvalValue<'a>>,
    pub(super) named: IndexMap<String, EvalValue<'a>>,
}

pub(super) enum ControlFlow<'a> {
    None,
    Return(EvalValue<'a>),
    Break,
    Continue,
}

/// Internal evaluator error distinguishing catchable JS throws (`try/catch`) from fatal
/// toolchain limits, I/O errors, cyclic imports, and unsupported syntax.
pub(super) enum EvalErr<'a> {
    Throw { value: EvalValue<'a>, span: TsSpan },
    Fatal(TsError),
}

impl<'a> EvalErr<'a> {
    pub(super) fn thrown(span: TsSpan, value: EvalValue<'a>) -> Self {
        Self::Throw { value, span }
    }

    pub(super) fn into_ts_error(self) -> TsError {
        match self {
            Self::Throw { value, span } => TsError::eval(
                span,
                format!("uncaught compile-time throw: {}", value.to_js_string()),
            ),
            Self::Fatal(err) => err,
        }
    }
}

impl<'a> From<TsError> for EvalErr<'a> {
    fn from(err: TsError) -> Self {
        Self::Fatal(err)
    }
}

// ============================================================================
// Evaluator Engine
// ============================================================================

pub(super) struct EvalEngine<'a, 'o> {
    pub(super) allocator: &'a Allocator,
    pub(super) opts: &'o TsEvalOptions,
    pub(super) import_root: Option<PathBuf>,
    pub(super) modules: Vec<LoadedModule<'a>>,
    pub(super) module_cache: HashMap<PathBuf, ModuleExports<'a>>,
    pub(super) visiting_stack: Vec<PathBuf>,
    pub(in crate::ts::eval) bindings: Bindings<'a>,
    pub(super) declared_globals: HashSet<String>,
    pub(super) steps: usize,
    pub(super) alloc_bytes: usize,
    pub(super) call_depth: usize,
    pub(super) expr_depth: usize,
    pub(super) synth_fn_counter: Cell<usize>,
}

impl<'a, 'o> EvalEngine<'a, 'o> {
    pub(super) fn new(
        allocator: &'a Allocator,
        opts: &'o TsEvalOptions,
        import_root: Option<PathBuf>,
    ) -> Self {
        Self {
            allocator,
            opts,
            import_root,
            modules: Vec::new(),
            module_cache: HashMap::new(),
            visiting_stack: Vec::new(),
            bindings: Bindings::default(),
            declared_globals: HashSet::new(),
            steps: 0,
            alloc_bytes: 0,
            call_depth: 0,
            expr_depth: 0,
            synth_fn_counter: Cell::new(0),
        }
    }

    pub(super) fn next_synth_id(&self) -> usize {
        let id = self.synth_fn_counter.get();
        self.synth_fn_counter.set(id + 1);
        id
    }

    pub(super) fn bump_step(&mut self, mid: ModuleId, span: Span) -> Result<(), TsError> {
        self.steps += 1;
        if self.steps > self.opts.max_eval_steps {
            return Err(TsError::eval(
                self.span(mid, span),
                format!(
                    "compile-time evaluation exceeded {} steps (possible infinite loop in helper function)",
                    self.opts.max_eval_steps
                ),
            ));
        }
        Ok(())
    }

    /// Charge `bytes` against the cumulative uncatchable evaluation memory budget.
    pub(super) fn charge_bytes(
        &mut self,
        mid: ModuleId,
        span: Span,
        bytes: usize,
    ) -> Result<(), TsError> {
        self.alloc_bytes = self.alloc_bytes.saturating_add(bytes);
        if self.alloc_bytes > self.opts.max_eval_bytes {
            return Err(TsError::eval(
                self.span(mid, span),
                format!(
                    "compile-time evaluation exceeded memory budget ({} bytes)",
                    self.opts.max_eval_bytes
                ),
            ));
        }
        Ok(())
    }

    /// Enforce per-string byte cap and cumulative allocation budget before allocating a string.
    pub(super) fn check_string_alloc(
        &mut self,
        mid: ModuleId,
        span: Span,
        len: usize,
    ) -> Result<(), TsError> {
        if len > MAX_EVAL_STRING_BYTES {
            return Err(TsError::eval(
                self.span(mid, span),
                format!(
                    "compile-time string size ({len} bytes) exceeds maximum ({MAX_EVAL_STRING_BYTES} bytes)"
                ),
            ));
        }
        self.charge_bytes(mid, span, len)
    }

    /// Enforce per-collection item cap and cumulative allocation budget before extending a collection.
    pub(super) fn check_collection_alloc(
        &mut self,
        mid: ModuleId,
        span: Span,
        len: usize,
    ) -> Result<(), TsError> {
        if len > MAX_COLLECTION_ITEMS {
            return Err(TsError::eval(
                self.span(mid, span),
                format!(
                    "compile-time collection size ({len} items) exceeds maximum ({MAX_COLLECTION_ITEMS} items)"
                ),
            ));
        }
        self.charge_bytes(mid, span, len.saturating_mul(16))
    }

    pub(super) fn span(&self, mid: ModuleId, span: Span) -> TsSpan {
        let m = &self.modules[mid.0];
        TsSpan::from_span(&m.file_display, m.source, span)
    }
}
