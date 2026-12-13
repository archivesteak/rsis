//! Compilation options (`CompileOptions`), output report (`CompileReport`),
//! and stub/asset discovery helpers.

use std::path::{Path, PathBuf};

use crate::compress::CompressionMethod;
use crate::ir::InstallerConfig;
use crate::lang::LangWarning;
use serde::{Deserialize, Serialize};

use crate::compiler::error::CompileError;

/// Exit-code comparison operator for `!finalize` and `!uninstfinalize` hooks.
///
/// Mirrors NSIS `check_external_exitcode` (`ref/nsis/Source/build.cpp:4232-4243`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HookExitCmp {
    /// Succeed when `exit_code < expected` (`<`).
    Less,
    /// Succeed when `exit_code > expected` (`>`).
    Greater,
    /// Succeed when `exit_code != expected` (`<>`).
    NotEqual,
    /// Succeed when `exit_code == expected` (`=`).
    Equal,
    /// Always succeed regardless of exit code (`ignore`, default for 1-argument `!finalize`).
    #[default]
    Ignore,
}

impl HookExitCmp {
    /// Parse an NSIS exit-code comparison token (`<`, `>`, `<>`, `=`, `ignore`).
    pub fn parse(s: &str) -> Option<Self> {
        if s == "<" {
            Some(Self::Less)
        } else if s == ">" {
            Some(Self::Greater)
        } else if s == "<>" {
            Some(Self::NotEqual)
        } else if s == "=" {
            Some(Self::Equal)
        } else if s.eq_ignore_ascii_case("ignore") {
            Some(Self::Ignore)
        } else {
            None
        }
    }

    /// Canonical NSIS operator symbol (`"<"`, `">"`, `"<>"`, `"="`, or `"ignore"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Less => "<",
            Self::Greater => ">",
            Self::NotEqual => "<>",
            Self::Equal => "=",
            Self::Ignore => "ignore",
        }
    }

    /// Evaluate whether `exit_code` satisfies this comparison against `expected`.
    #[inline]
    pub const fn check(self, exit_code: i32, expected: i32) -> bool {
        match self {
            Self::Less => exit_code < expected,
            Self::Greater => exit_code > expected,
            Self::NotEqual => exit_code != expected,
            Self::Equal => exit_code == expected,
            Self::Ignore => true,
        }
    }
}

/// External stub PE header packer hook (`!packhdr temp_file cmd`).
///
/// Matches `CEXEBuild::pack_exe_header` (`ref/nsis/Source/build.cpp:2557-2591`).
/// When `temp_file` is non-empty, the patched stub PE is written to `temp_file` (resolved
/// relative to [`CompileOptions::hook_cwd`] if relative), `command` is executed (with any `%1`
/// placeholders replaced by the resolved path), the packed PE bytes are re-read and padded to
/// `OVERLAY_ALIGNMENT` (512 bytes), and the temporary file is removed. When `temp_file` is empty,
/// a unique temporary file path is generated automatically; if `command` does not contain `%1`,
/// the quoted temporary file path is appended to `command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackHdrHook {
    /// Path for the temporary stub PE header file (`""` to auto-generate in temp dir).
    #[serde(default)]
    pub temp_file: String,
    /// Shell command to invoke on the stub PE header file.
    pub command: String,
}

impl PackHdrHook {
    /// Create a `!packhdr` hook matching NSIS's `!packhdr temp_file command` syntax.
    pub fn new(temp_file: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            temp_file: temp_file.into(),
            command: command.into(),
        }
    }

    /// Create a `!packhdr` hook using an auto-generated temporary file (replacing `%1` in
    /// `command`, or appending the quoted temp path if `%1` is absent).
    pub fn from_command(command: impl Into<String>) -> Self {
        Self {
            temp_file: String::new(),
            command: command.into(),
        }
    }
}

/// Post-build hook command (`!finalize` or `!uninstfinalize`).
///
/// Mirrors `CEXEBuild::postbuild_cmd` and `run_postbuild_cmds`
/// (`ref/nsis/Source/build.cpp:4196-4243`). Every occurrence of `%1` in `command` is replaced
/// with the target executable path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizeHook {
    /// Shell command template (`%1` is substituted with the target `.exe` path).
    pub command: String,
    /// Exit-code comparison operator (defaults to [`HookExitCmp::Ignore`]).
    #[serde(default)]
    pub cmp_op: HookExitCmp,
    /// Comparison operand for `cmp_op` (defaults to `0`).
    #[serde(default)]
    pub cmp_val: i32,
}

impl FinalizeHook {
    /// Create a hook with an explicit exit-code check (`!finalize cmd op val`).
    pub fn new(command: impl Into<String>, cmp_op: HookExitCmp, cmp_val: i32) -> Self {
        Self {
            command: command.into(),
            cmp_op,
            cmp_val,
        }
    }

    /// Create a hook that ignores the exit code (matching 1-argument `!finalize cmd`).
    pub fn ignore_exit(command: impl Into<String>) -> Self {
        Self::new(command, HookExitCmp::Ignore, 0)
    }

    /// Create a hook requiring exit code `== 0` (`!finalize cmd = 0`).
    pub fn require_zero(command: impl Into<String>) -> Self {
        Self::new(command, HookExitCmp::Equal, 0)
    }
}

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

    /// Optional `!packhdr` hook executed on the patched stub PE before uninstaller generation
    /// and overlay attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_hdr: Option<PackHdrHook>,

    /// Optional `!uninstfinalize` hooks executed in order on the standalone uninstaller `.exe`
    /// before embedding it into the installer datablock.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uninst_finalize: Vec<FinalizeHook>,

    /// Optional `!finalize` hooks executed in order on the final written installer `.exe`
    /// (executed by [`crate::compiler::compile_ir`] after closing the output file handle).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finalize: Vec<FinalizeHook>,

    /// Optional working directory for executing `!packhdr`, `!uninstfinalize`, and `!finalize`
    /// hook commands (defaults to the current process working directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_cwd: Option<PathBuf>,

    /// Optional cap on worker threads used for parallel datablock hashing and non-solid chunk
    /// compression (`None` uses `std::thread::available_parallelism()`, `Some(1)` runs
    /// sequentially).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_threads: Option<usize>,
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
            pack_hdr: None,
            uninst_finalize: Vec::new(),
            finalize: Vec::new(),
            hook_cwd: None,
            max_threads: None,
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

    /// Configure a `!packhdr` stub PE packer hook.
    pub fn with_pack_hdr(mut self, hook: PackHdrHook) -> Self {
        self.pack_hdr = Some(hook);
        self
    }

    /// Configure `!uninstfinalize` hooks run on the standalone uninstaller `.exe`.
    pub fn with_uninst_finalize(mut self, hooks: impl IntoIterator<Item = FinalizeHook>) -> Self {
        self.uninst_finalize = hooks.into_iter().collect();
        self
    }

    /// Configure `!finalize` hooks run on the final written installer `.exe` in `compile_ir`.
    pub fn with_finalize(mut self, hooks: impl IntoIterator<Item = FinalizeHook>) -> Self {
        self.finalize = hooks.into_iter().collect();
        self
    }

    /// Set the working directory used when running external build hooks.
    pub fn with_hook_cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.hook_cwd = Some(dir.into());
        self
    }

    /// Cap the number of worker threads used for parallel datablock packing (`1` = sequential).
    pub fn with_max_threads(mut self, threads: usize) -> Self {
        self.max_threads = Some(threads.max(1));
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
