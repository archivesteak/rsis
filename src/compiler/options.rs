//! Compilation options (`CompileOptions`), output report (`CompileReport`),
//! and stub/asset discovery helpers.

use std::path::{Path, PathBuf};

use crate::compress::CompressionMethod;
use crate::ir::InstallerConfig;
use crate::lang::LangWarning;
use serde::{Deserialize, Serialize};

use crate::compiler::error::CompileError;

/// Options controlling how `rsis::compiler` locates stubs/resources and emits output binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileOptions {
    /// Directory containing compiled stubs (e.g., `D:\NSIS\Stubs` or custom `stub` dir).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_dir: Option<PathBuf>,

    /// Explicit in-memory PE stub bytes override (bypasses filesystem stub discovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_bytes: Option<Vec<u8>>,

    /// Optional NSIS installation root directory (used for `Stubs/`, `Contrib/UIs/default.exe`,
    /// or default `Stubs/uninst` / `uninst.ico` fallback when needed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsis_dir: Option<PathBuf>,

    /// Optional override for the output `.exe` file path (overrides `ir.config.out_file`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_path_override: Option<PathBuf>,

    /// Whether `compile_ir` should write the compiled executable to disk (default `true`).
    #[serde(default = "default_true")]
    pub write_output: bool,
}

fn default_true() -> bool {
    true
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            stub_dir: None,
            stub_bytes: None,
            nsis_dir: None,
            out_path_override: None,
            write_output: true,
        }
    }
}

impl CompileOptions {
    /// Create default `CompileOptions` (`write_output = true`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Provide explicit in-memory stub PE bytes.
    pub fn with_stub_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.stub_bytes = Some(bytes);
        self
    }

    /// Set the stub directory to search.
    pub fn with_stub_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.stub_dir = Some(dir.into());
        self
    }

    /// Set the NSIS installation root directory (for `Stubs/`, `Contrib/UIs/`, etc.).
    pub fn with_nsis_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.nsis_dir = Some(dir.into());
        self
    }

    /// Override the output executable path.
    pub fn with_out_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.out_path_override = Some(path.into());
        self
    }

    /// Control whether `compile_ir` writes the output file to disk.
    pub fn write_output(mut self, write: bool) -> Self {
        self.write_output = write;
        self
    }
}

/// Statistics for one compiled program unit (installer or uninstaller).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramReport {
    /// Number of wizard pages (`NB_PAGES`).
    pub page_count: usize,
    /// Number of sections (`NB_SECTIONS`).
    pub section_count: usize,
    /// Number of VM instruction entries (`NB_ENTRIES`).
    pub entry_count: usize,
    /// Uncompressed size of `NB_STRINGS` in bytes.
    pub string_table_bytes: usize,
    /// Number of language tables (`NB_LANGTABLES`).
    pub lang_table_count: usize,
    /// Size of each language table entry in bytes (`CommonHeader::langtable_size`).
    pub lang_table_size: u32,
    /// Number of `CtlColors` records (`NB_CTLCOLORS`).
    pub ctl_colors_count: usize,
    /// Uncompressed size of the full header block (`FirstHeader::length_of_header`).
    pub uncompressed_header_bytes: usize,
}

/// Summary report returned by [`crate::compiler::compile_ir`] and [`crate::compiler::compile_ir_to_bytes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileReport {
    /// Final output path (from `opts.out_path_override` or `ir.config.out_file`).
    pub out_path: PathBuf,
    /// Whether the executable was written to `out_path`.
    pub wrote_file: bool,
    /// Stub source description (`"<in-memory>"` or resolved filesystem path).
    pub stub_source: String,
    /// Total output executable size in bytes.
    pub total_size: usize,
    /// Byte offset where the 512-byte-aligned NSIS overlay (`FirstHeader`) begins.
    pub overlay_offset: usize,
    /// Compressed payload size (excluding `FirstHeader` and optional 4-byte CRC32).
    pub payload_size: usize,
    /// Verified/emitted trailing CRC32 checksum, or `None` when `CRCCheck off`.
    pub crc32: Option<u32>,
    /// Whether `.ndata` virtual size was updated on the stub PE.
    pub resized_ndata: bool,
    /// Number of unique datablock chunks written in the installer datablock.
    pub datablock_unique_chunks: usize,
    /// Number of asset references deduplicated by `datablock_optimize`.
    pub datablock_deduplicated_assets: usize,
    /// Installer program statistics.
    pub install: ProgramReport,
    /// Uninstaller program statistics, if an uninstaller was generated.
    pub uninstall: Option<ProgramReport>,
    /// Non-fatal localization warnings collected during language table resolution.
    pub lang_warnings: Vec<LangWarning>,
    /// Non-fatal compiler warnings (e.g., `SetCompress off` in solid mode, unused uninstaller code).
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Resolved stub executable bytes plus its human-readable origin.
pub(crate) struct ResolvedStub {
    pub bytes: Vec<u8>,
    pub source: String,
}

/// Effective stub codec prefix (`zlib`, `bzip2`, `lzma`; `CompressionMethod::None` uses `zlib` stub).
pub(crate) fn stub_codec_name(method: CompressionMethod) -> &'static str {
    match method {
        CompressionMethod::None | CompressionMethod::Zlib => "zlib",
        CompressionMethod::Bzip2 => "bzip2",
        CompressionMethod::Lzma => "lzma",
    }
}

/// Candidate stub filenames in priority order:
/// 1. `<codec>[_solid]-<target>.exe`
/// 2. `<codec>[_solid]-<target>` (standard extensionless NSIS stub filename)
/// 3. `stub-<target>.exe` / `stub-<target>`
/// 4. `stub.exe` / `stub` (universal Rust stub fallback)
/// 5. Legacy `rsis-stub-*` / `rsis-stub` fallback names
pub(crate) fn stub_candidate_filenames(config: &InstallerConfig) -> Vec<String> {
    let codec = stub_codec_name(config.compression);
    let solid_suffix = if config.solid { "_solid" } else { "" };
    let target = config.target_arch.nsis_target_name(config.unicode);
    let base = format!("{codec}{solid_suffix}-{target}");

    vec![
        format!("{base}.exe"),
        base,
        format!("stub-{target}.exe"),
        format!("stub-{target}"),
        "stub.exe".to_string(),
        "stub".to_string(),
        format!("rsis-stub-{target}.exe"),
        format!("rsis-stub-{target}"),
        "rsis-stub.exe".to_string(),
        "rsis-stub".to_string(),
    ]
}

/// Resolve the PE stub bytes according to `opts` and `config`.
pub(crate) fn resolve_stub_bytes(
    config: &InstallerConfig,
    opts: &CompileOptions,
) -> Result<ResolvedStub, CompileError> {
    if let Some(ref bytes) = opts.stub_bytes {
        return Ok(ResolvedStub {
            bytes: bytes.clone(),
            source: "<in-memory>".to_string(),
        });
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(ref dir) = opts.stub_dir {
        search_dirs.push(dir.clone());
    }
    if let Some(ref nsis_dir) = opts.nsis_dir {
        let stubs_sub = nsis_dir.join("Stubs");
        if !search_dirs.contains(&stubs_sub) {
            search_dirs.push(stubs_sub);
        }
        if !search_dirs.contains(nsis_dir) {
            search_dirs.push(nsis_dir.clone());
        }
    }

    let candidates = stub_candidate_filenames(config);
    let mut searched = Vec::new();

    for dir in &search_dirs {
        for name in &candidates {
            let path = dir.join(name);
            if path.is_file() {
                let bytes = CompileError::read_file_bytes("stub PE", &path)?;
                return Ok(ResolvedStub {
                    bytes,
                    source: path.display().to_string(),
                });
            }
            searched.push(path);
        }
    }

    Err(CompileError::StubNotFound {
        target: config
            .target_arch
            .nsis_target_name(config.unicode)
            .to_string(),
        codec: stub_codec_name(config.compression).to_string(),
        solid: config.solid,
        searched,
    })
}

/// Locate an optional default uninstall `.ico` (`Stubs/uninst`, `uninst.ico`, or
/// `Contrib/Graphics/Icons/classic-uninstall.ico`) when `ir.resources.uninstall_icon` is unset.
pub(crate) fn resolve_default_uninst_icon(opts: &CompileOptions) -> Option<Vec<u8>> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(ref stub_dir) = opts.stub_dir {
        candidates.push(stub_dir.join("uninst"));
        candidates.push(stub_dir.join("uninst.ico"));
    }
    if let Some(ref nsis_dir) = opts.nsis_dir {
        candidates.push(nsis_dir.join("Stubs").join("uninst"));
        candidates.push(nsis_dir.join("Stubs").join("uninst.ico"));
        candidates.push(
            nsis_dir
                .join("Contrib")
                .join("Graphics")
                .join("Icons")
                .join("classic-uninstall.ico"),
        );
    }

    for path in candidates {
        if path.is_file() {
            if let Ok(bytes) = std::fs::read(&path) {
                if crate::pe::is_ico_file(&bytes) {
                    return Some(bytes);
                }
            }
        }
    }
    None
}

/// Resolve a UI file path, also falling back to `<nsis_dir>/Contrib/UIs/<filename>` if the
/// specified path is relative and not directly present on disk.
pub(crate) fn resolve_ui_path(path: &Path, opts: &CompileOptions) -> PathBuf {
    if path.is_file() {
        return path.to_path_buf();
    }
    if let Some(ref nsis_dir) = opts.nsis_dir {
        let under_uis = nsis_dir.join("Contrib").join("UIs").join(path);
        if under_uis.is_file() {
            return under_uis;
        }
        let under_root = nsis_dir.join(path);
        if under_root.is_file() {
            return under_root;
        }
    }
    path.to_path_buf()
}
