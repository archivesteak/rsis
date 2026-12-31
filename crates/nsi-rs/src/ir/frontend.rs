//! Frontend-agnostic abstractions ([`FrontendKind`], [`FrontendInput`], [`FrontendOptions`],
//! [`InstallerFrontend`]).

use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::ir::config::TargetArch;
use crate::ir::error::IrError;
use crate::ir::program::InstallerIr;

fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Identifies the input frontend producing an [`InstallerIr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FrontendKind {
    /// Traditional NSIS script (`.nsi` / `.nsh`).
    Nsi,
    /// Programmatic Rust construction — zero `.nsi`, zero `.nlf`.
    Programmatic,
}

impl FrontendKind {
    /// Infer the frontend kind from a file's extension (`.nsi` -> `Nsi`).
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("nsi") {
            Some(Self::Nsi)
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
    /// Legacy plugin search paths (retained for option compatibility; RSIS uses native built-in plugins).
    #[serde(default)]
    pub plugin_dirs: Vec<PathBuf>,
    /// Optional base directory for resolving relative paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<PathBuf>,
    /// Optional override applied to `InstallerConfig::out_file` after loading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_file_override: Option<PathBuf>,
    /// Optional target architecture override applied before frontend preprocessing/loading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_arch_override: Option<TargetArch>,
    /// Whether to run [`InstallerIr::validate`] immediately after loading (defaults to `true`).
    #[serde(default = "default_true")]
    pub validate: bool,
    /// When `true`, disable host execution and filesystem-mutating preprocessor directives
    /// (`!system`, `!execute`, `!makensis`, `!appendfile`, `!delfile`, `!tempfile`, `!packhdr`,
    /// `!finalize`, `!uninstfinalize`) and enforce read-root and file-size caps during compilation.
    /// Defaults to `false` for trusted local builds.
    #[serde(default, skip_serializing_if = "is_false")]
    pub safe_mode: bool,
    /// Optional allowlist of root directories that compilation may read files from when non-empty.
    /// When `safe_mode` is `true` and this list is empty, reads are restricted to the script's
    /// working directory, configured `include_dirs`, and `NSISDIR` (when set).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_read_roots: Vec<PathBuf>,
    /// Optional maximum file size in bytes permitted for compile-time file reads (e.g., `!include`,
    /// `!define /file`, `!searchparse /file`, `!getdllversion`, `!gettlbversion`).
    /// When `safe_mode` is `true` and this is `None`, a default limit of 16 MiB is enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_read_file_bytes: Option<u64>,
    /// Whether `$%ENVVAR%` preprocessing may read host environment variables.
    /// When `None` (default), host environment expansion is disabled whenever `safe_mode` is `true`
    /// and enabled otherwise for upstream NSIS parity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_host_env: Option<bool>,
    /// Extra script commands executed before the main script (e.g. `makensis /X`), processed with a
    /// `<commandline>` span so user script line numbers are preserved verbatim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preamble_commands: Vec<String>,
}

impl FrontendOptions {
    /// Enable or disable `safe_mode` (blocks host execution and filesystem-mutating directives,
    /// and enforces read-root and file-size limits).
    pub fn with_safe_mode(mut self, safe_mode: bool) -> Self {
        self.safe_mode = safe_mode;
        self
    }

    /// Restrict compile-time file reads to the specified root directories.
    pub fn with_allowed_read_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.allowed_read_roots = roots;
        self
    }

    /// Cap compile-time file reads to `max_bytes` bytes (`None` uses the default limit in `safe_mode`).
    pub fn with_max_read_file_bytes(mut self, max_bytes: Option<u64>) -> Self {
        self.max_read_file_bytes = max_bytes;
        self
    }

    /// Explicitly allow or disallow `$%ENVVAR%` host environment reads during preprocessing.
    pub fn with_allow_host_env(mut self, allow: Option<bool>) -> Self {
        self.allow_host_env = allow;
        self
    }
}

impl Default for FrontendOptions {
    fn default() -> Self {
        Self {
            defines: IndexMap::new(),
            include_dirs: Vec::new(),
            plugin_dirs: Vec::new(),
            base_dir: None,
            out_file_override: None,
            target_arch_override: None,
            validate: true,
            safe_mode: false,
            allowed_read_roots: Vec::new(),
            max_read_file_bytes: None,
            allow_host_env: None,
            preamble_commands: Vec::new(),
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
    /// Load from in-memory source text (e.g., NSI script buffer).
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
