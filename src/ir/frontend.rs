//! Frontend-agnostic abstractions ([`FrontendKind`], [`FrontendInput`], [`FrontendOptions`],
//! [`InstallerFrontend`]) and the built-in JSON IR frontend ([`IrJsonFrontend`]).

use std::fs;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::ir::error::IrError;
use crate::ir::program::InstallerIr;

fn default_true() -> bool {
    true
}

/// Identifies the input frontend producing an [`InstallerIr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FrontendKind {
    /// Traditional NSIS script (`.nsi` / `.nsh`).
    Nsi,
    /// Native JSON IR representation (`.ir.json` / `.json`) — zero `.nsi` required.
    IrJson,
    /// Pure Rust programmatic construction via [`crate::ir::InstallerIrBuilder`] — zero `.nsi`, zero `.nlf`.
    Programmatic,
}

impl FrontendKind {
    /// Infer the frontend kind from a file's extension (`.nsi` -> `Nsi`, `.json` -> `IrJson`).
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("nsi") {
            Some(Self::Nsi)
        } else if ext.eq_ignore_ascii_case("json") {
            Some(Self::IrJson)
        } else {
            None
        }
    }
}

/// Options passed to an [`InstallerFrontend`] when loading an installer definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontendOptions {
    /// Preprocessor or template definitions (`-DNAME=VALUE`).
    #[serde(default)]
    pub defines: IndexMap<String, String>,
    /// Additional script/resource include search paths.
    #[serde(default)]
    pub include_dirs: Vec<PathBuf>,
    /// Additional plugin search paths.
    #[serde(default)]
    pub plugin_dirs: Vec<PathBuf>,
    /// Optional base directory for resolving relative paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<PathBuf>,
    /// Optional override applied to `InstallerConfig::out_file` after loading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_file_override: Option<PathBuf>,
    /// Whether to run [`InstallerIr::validate`] immediately after loading (defaults to `true`).
    #[serde(default = "default_true")]
    pub validate: bool,
}

impl Default for FrontendOptions {
    fn default() -> Self {
        Self {
            defines: IndexMap::new(),
            include_dirs: Vec::new(),
            plugin_dirs: Vec::new(),
            base_dir: None,
            out_file_override: None,
            validate: true,
        }
    }
}

/// Unified input passed to a frontend pipeline (file path, in-memory source, or pre-built IR).
#[derive(Debug, Clone)]
pub enum FrontendInput {
    /// Load from a file on disk (frontend kind inferred or explicitly selected).
    File {
        path: PathBuf,
        kind: Option<FrontendKind>,
    },
    /// Load from in-memory source text (e.g., JSON string or NSI script buffer).
    Memory {
        kind: FrontendKind,
        name: String,
        content: String,
    },
    /// Already-constructed [`InstallerIr`] (pure programmatic Rust frontend).
    Ir(Box<InstallerIr>),
}

impl FrontendInput {
    /// Construct a file-backed input with frontend kind inferred from extension.
    pub fn file(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let kind = FrontendKind::from_path(&path);
        Self::File { path, kind }
    }

    /// Construct a file-backed input with an explicit [`FrontendKind`].
    pub fn file_with_kind(path: impl Into<PathBuf>, kind: FrontendKind) -> Self {
        Self::File {
            path: path.into(),
            kind: Some(kind),
        }
    }

    /// Construct an in-memory `.ir.json` input.
    pub fn ir_json(name: impl Into<String>, json: impl Into<String>) -> Self {
        Self::Memory {
            kind: FrontendKind::IrJson,
            name: name.into(),
            content: json.into(),
        }
    }

    /// Construct a programmatic input directly from an [`InstallerIr`].
    pub fn programmatic(ir: InstallerIr) -> Self {
        Self::Ir(Box::new(ir))
    }

    /// Returns the known or inferred [`FrontendKind`] for this input, if determinable.
    pub fn kind(&self) -> Option<FrontendKind> {
        match self {
            Self::File { path, kind } => (*kind).or_else(|| FrontendKind::from_path(path)),
            Self::Memory { kind, .. } => Some(*kind),
            Self::Ir(_) => Some(FrontendKind::Programmatic),
        }
    }
}

/// Trait implemented by any frontend that lowers an external source into [`InstallerIr`].
pub trait InstallerFrontend {
    /// Which frontend kind this implementation serves.
    fn kind(&self) -> FrontendKind;

    /// Load an [`InstallerIr`] from `source` on disk using `options`.
    fn load(&self, source: &Path, options: &FrontendOptions) -> Result<InstallerIr, IrError>;

    /// Load an [`InstallerIr`] from an in-memory text buffer (optional).
    fn load_str(
        &self,
        _content: &str,
        _virtual_name: &str,
        _options: &FrontendOptions,
    ) -> Result<InstallerIr, IrError> {
        Err(IrError::Frontend(format!(
            "{:?} frontend does not support loading from in-memory text",
            self.kind()
        )))
    }
}

/// Native `.ir.json` frontend that loads and saves [`InstallerIr`] directly via `serde_json`,
/// requiring zero `.nsi` scripts and zero `.nlf` language files.
#[derive(Debug, Clone, Copy, Default)]
pub struct IrJsonFrontend;

impl IrJsonFrontend {
    /// Create a new `IrJsonFrontend`.
    pub const fn new() -> Self {
        Self
    }

    /// Serialize `ir` to pretty-printed JSON.
    pub fn to_json_pretty(ir: &InstallerIr) -> Result<String, IrError> {
        Ok(serde_json::to_string_pretty(ir)?)
    }

    /// Serialize `ir` to compact JSON.
    pub fn to_json_compact(ir: &InstallerIr) -> Result<String, IrError> {
        Ok(serde_json::to_string(ir)?)
    }

    /// Deserialize an [`InstallerIr`] from a JSON string (stripping any leading UTF-8 BOM).
    pub fn from_json(json: &str) -> Result<InstallerIr, IrError> {
        let stripped = json.strip_prefix('\u{FEFF}').unwrap_or(json);
        Ok(serde_json::from_str(stripped)?)
    }

    /// Save `ir` to `dest` as pretty-printed JSON.
    pub fn save(&self, ir: &InstallerIr, dest: &Path) -> Result<(), IrError> {
        let json = Self::to_json_pretty(ir)?;
        fs::write(dest, json).map_err(|source| IrError::Io {
            path: dest.to_path_buf(),
            source,
        })
    }

    /// Load and optionally validate an [`InstallerIr`] directly from a JSON file path with default options.
    pub fn load_default(&self, source: &Path) -> Result<InstallerIr, IrError> {
        self.load(source, &FrontendOptions::default())
    }
}

impl InstallerFrontend for IrJsonFrontend {
    fn kind(&self) -> FrontendKind {
        FrontendKind::IrJson
    }

    fn load(&self, source: &Path, options: &FrontendOptions) -> Result<InstallerIr, IrError> {
        let raw = fs::read_to_string(source).map_err(|err| IrError::Io {
            path: source.to_path_buf(),
            source: err,
        })?;
        self.load_str(&raw, &source.display().to_string(), options)
    }

    fn load_str(
        &self,
        content: &str,
        _virtual_name: &str,
        options: &FrontendOptions,
    ) -> Result<InstallerIr, IrError> {
        let mut ir = Self::from_json(content)?;
        if let Some(ref out_override) = options.out_file_override {
            ir.config.out_file = out_override.clone();
        }
        if options.validate {
            ir.validate()?;
        }
        Ok(ir)
    }
}
