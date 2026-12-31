//! Compilation options (`CompileOptions`), output report (`CompileReport`),
//! and lean PE stub/asset discovery helpers.

use std::path::{Path, PathBuf};

use rsis_core::compress::CompressionMethod;
use rsis_core::vm::RsisManifest;
use serde::{Deserialize, Serialize};

use crate::compiler::build_unit::{BuildConfig, TargetArch};
use crate::compiler::error::CompileError;
use crate::compiler::paths::discover_stub_dir;

/// Exit-code comparison operator for `!finalize` and `!uninstfinalize` hooks.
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
    /// Parse an exit-code comparison token (`<`, `>`, `<>`, `=`, `ignore`).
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

    /// Canonical operator symbol (`"<"`, `">"`, `"<>"`, `"="`, or `"ignore"`).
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackHdrHook {
    /// Path for the temporary stub PE header file (`""` to auto-generate in temp dir).
    #[serde(default)]
    pub temp_file: String,
    /// Shell command to invoke on the stub PE header file.
    pub command: String,
}

impl PackHdrHook {
    /// Create a `!packhdr` hook matching `!packhdr temp_file command` syntax.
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
    /// Directory containing compiled RSIS stubs (`zstd-<arch>.exe`, `lzma-<arch>.exe`, `stub-<arch>.exe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_dir: Option<PathBuf>,

    /// Explicit path to a specific PE stub executable (overrides directory lookup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_path: Option<PathBuf>,

    /// Explicit in-memory PE stub bytes override (highest priority; bypasses filesystem stub discovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_bytes: Option<Vec<u8>>,

    /// Optional base directory for resolving relative host file paths in declarative specs (`--base-dir`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<PathBuf>,

    /// Optional NSIS-compatible resource root directory (for legacy `Contrib/UIs/` or `uninst.ico` lookup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsis_dir: Option<PathBuf>,

    /// Optional override for the output `.exe` file path (overrides `config.out_file`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_path_override: Option<PathBuf>,

    /// Whether `compile_*` should write the compiled executable to disk (default `true`).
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
    /// after closing the output file handle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finalize: Vec<FinalizeHook>,

    /// Optional working directory for executing `!packhdr`, `!uninstfinalize`, and `!finalize`
    /// hook commands (defaults to the current process working directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_cwd: Option<PathBuf>,

    /// Optional cap on worker threads used for parallel datablock hashing and non-solid chunk
    /// compression (`None` uses `std::thread::available_parallelism()`, `Some(1)` runs sequentially).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_threads: Option<usize>,

    /// Treat compiler and PE patching warnings as fatal errors, aborting BEFORE `!packhdr` or
    /// `!uninstfinalize` hooks execute (`--warnings-as-errors`).
    #[serde(default)]
    pub warnings_as_errors: bool,
}

fn default_true() -> bool {
    true
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            stub_dir: None,
            stub_path: None,
            stub_bytes: None,
            base_dir: None,
            nsis_dir: None,
            out_path_override: None,
            write_output: true,
            pack_hdr: None,
            uninst_finalize: Vec::new(),
            finalize: Vec::new(),
            hook_cwd: None,
            max_threads: None,
            warnings_as_errors: false,
        }
    }
}

impl CompileOptions {
    /// Create default `CompileOptions` (`write_output = true`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Create `CompileOptions` with automatic stub directory discovery (`RSIS_STUBS_DIR`,
    /// `<exe_dir>/stubs`, ancestor `target/stubs`, etc.) so Rust library callers don't need
    /// to wire stub paths manually.
    pub fn discover() -> Self {
        let mut opts = Self::default();
        opts.stub_dir = discover_stub_dir(None, None);
        opts
    }

    /// Provide explicit in-memory stub PE bytes.
    pub fn with_stub_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.stub_bytes = Some(bytes);
        self
    }

    /// Provide an explicit stub PE executable path.
    pub fn with_stub_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.stub_path = Some(path.into());
        self
    }

    /// Set the stub directory to search.
    pub fn with_stub_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.stub_dir = Some(dir.into());
        self
    }

    /// Set the base directory for resolving relative host paths in declarative specs.
    pub fn with_base_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(dir.into());
        self
    }

    /// Set an optional resource root directory (for legacy `Contrib/UIs/`, `uninst.ico`, etc.).
    pub fn with_nsis_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.nsis_dir = Some(dir.into());
        self
    }

    /// Override the output executable path.
    pub fn with_out_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.out_path_override = Some(path.into());
        self
    }

    /// Control whether `compile_*` writes the output file to disk.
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

    /// Configure `!finalize` hooks run on the final written installer `.exe`.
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

    /// Fail compilation before build hooks execute whenever any compiler or PE warning is emitted.
    pub fn with_warnings_as_errors(mut self, enabled: bool) -> Self {
        self.warnings_as_errors = enabled;
        self
    }

    /// Forward recorded `!packhdr`, `!uninstfinalize`, and `!finalize` hooks from an
    /// [`nsi_rs::CompileResult`] into `self` without clobbering any hooks already explicitly set.
    #[cfg(feature = "nsi")]
    pub fn apply_nsi_hooks(&mut self, res: &nsi_rs::CompileResult) {
        if self.pack_hdr.is_none() {
            if let Some(ref pack) = res.pack_hdr {
                self.pack_hdr = Some(pack.into());
            }
        }
        if self.uninst_finalize.is_empty() && !res.uninst_finalize_cmds.is_empty() {
            self.uninst_finalize = res.uninst_finalize_cmds.iter().map(Into::into).collect();
        }
        if self.finalize.is_empty() && !res.finalize_cmds.is_empty() {
            self.finalize = res.finalize_cmds.iter().map(Into::into).collect();
        }
    }
}

#[cfg(feature = "nsi")]
impl From<nsi_rs::ExitCodeCmp> for HookExitCmp {
    #[inline]
    fn from(cmp: nsi_rs::ExitCodeCmp) -> Self {
        match cmp {
            nsi_rs::ExitCodeCmp::Less => Self::Less,
            nsi_rs::ExitCodeCmp::Greater => Self::Greater,
            nsi_rs::ExitCodeCmp::NotEqual => Self::NotEqual,
            nsi_rs::ExitCodeCmp::Equal => Self::Equal,
            nsi_rs::ExitCodeCmp::Ignore => Self::Ignore,
        }
    }
}

#[cfg(feature = "nsi")]
impl From<&nsi_rs::PackHdrSpec> for PackHdrHook {
    fn from(spec: &nsi_rs::PackHdrSpec) -> Self {
        Self::new(spec.temp_file.clone(), spec.command.clone())
    }
}

#[cfg(feature = "nsi")]
impl From<nsi_rs::PackHdrSpec> for PackHdrHook {
    fn from(spec: nsi_rs::PackHdrSpec) -> Self {
        Self::new(spec.temp_file, spec.command)
    }
}

#[cfg(feature = "nsi")]
impl From<&nsi_rs::PostBuildCmd> for FinalizeHook {
    fn from(cmd: &nsi_rs::PostBuildCmd) -> Self {
        Self::new(cmd.command.clone(), cmd.cmp_op.into(), cmd.cmp_val)
    }
}

#[cfg(feature = "nsi")]
impl From<nsi_rs::PostBuildCmd> for FinalizeHook {
    fn from(cmd: nsi_rs::PostBuildCmd) -> Self {
        Self::new(cmd.command, cmd.cmp_op.into(), cmd.cmp_val)
    }
}

/// Extension trait forwarding `.nsi` post-build hooks from [`nsi_rs::CompileResult`] into
/// [`CompileOptions`].
#[cfg(feature = "nsi")]
pub trait NsiCompileResultHooksExt {
    /// Forward recorded `!packhdr`, `!uninstfinalize`, and `!finalize` hooks into `opts`
    /// without clobbering any hooks already explicitly set on `opts`.
    fn apply_hooks_to(&self, opts: &mut CompileOptions);
}

#[cfg(feature = "nsi")]
impl NsiCompileResultHooksExt for nsi_rs::CompileResult {
    fn apply_hooks_to(&self, opts: &mut CompileOptions) {
        opts.apply_nsi_hooks(self);
    }
}

/// Statistics for one compiled RSIS program unit (installer or uninstaller).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramReport {
    /// Number of wizard pages.
    pub page_count: usize,
    /// Number of sections (including group markers).
    pub section_count: usize,
    /// Number of compiled VM functions.
    pub function_count: usize,
    /// Total number of VM instructions across all functions.
    pub instruction_count: usize,
    /// Number of constant-pool entries in `VmModule`.
    pub const_count: usize,
    /// Number of 1-based dynamic code targets (`CodeTarget`) in `VmModule`.
    pub code_target_count: usize,
    /// Number of localized language tables.
    pub lang_count: usize,
    /// Number of `CtlColors` records.
    pub ctl_colors_count: usize,
    /// Uncompressed binary size of the encoded `RsisManifest` in bytes.
    pub manifest_uncompressed_bytes: usize,
}

impl ProgramReport {
    /// Compute statistics from a finalized [`RsisManifest`] and its encoded byte length.
    pub fn from_manifest(manifest: &RsisManifest, manifest_uncompressed_bytes: usize) -> Self {
        let instruction_count: usize = manifest.vm.functions.iter().map(|f| f.code.len()).sum();
        Self {
            page_count: manifest.pages.len(),
            section_count: manifest.sections.len(),
            function_count: manifest.vm.functions.len(),
            instruction_count,
            const_count: manifest.vm.const_pool.len(),
            code_target_count: manifest.vm.code_targets.len(),
            lang_count: manifest.languages.len(),
            ctl_colors_count: manifest.ctl_colors.len(),
            manifest_uncompressed_bytes,
        }
    }
}

/// Summary report returned by `compile_build_unit`, `compile_spec`, and `compile_ir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileReport {
    /// Final output path (from `opts.out_path_override` or `config.out_file`).
    pub out_path: PathBuf,
    /// Whether the executable was written to `out_path`.
    pub wrote_file: bool,
    /// Stub source description (`"<in-memory>"` or resolved filesystem path).
    pub stub_source: String,
    /// Total output executable size in bytes.
    pub total_size: u64,
    /// 512-byte-aligned byte offset where the `RSISPAK` v1 overlay begins.
    pub overlay_offset: u64,
    /// Total `RSISPAK` v1 overlay byte size (128-byte header + body + asset table).
    pub overlay_size: u64,
    /// Overlay body byte size (`overlay_size - 128`, including asset table).
    pub payload_size: u64,
    /// Total uncompressed bytes across manifest and unique datablock assets.
    pub uncompressed_total_size: u64,
    /// Authenticated SHA-256 digest of the overlay body (`RsisPakHeader::body_sha256`).
    pub body_sha256: [u8; 32],
    /// Authenticated SHA-256 digest of the 96-byte header prefix (`RsisPakHeader::header_sha256`).
    pub header_sha256: [u8; 32],
    /// Number of unique assets stored in the installer datablock.
    pub datablock_unique_assets: usize,
    /// Number of asset references deduplicated by SHA-256.
    pub datablock_deduplicated_assets: usize,
    /// Installer program statistics.
    pub install: ProgramReport,
    /// Uninstaller program statistics, if an uninstaller was embedded.
    pub uninstall: Option<ProgramReport>,
    /// Non-fatal localization warnings collected during language planning.
    pub lang_warnings: Vec<String>,
    /// Non-fatal compiler warnings.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Resolved stub executable bytes plus its human-readable origin.
pub(crate) struct ResolvedStub {
    pub bytes: Vec<u8>,
    pub source: String,
}

/// Canonical lean architecture token (`x86`, `x64`, `arm64`).
pub(crate) const fn stub_arch_name(arch: TargetArch) -> &'static str {
    match arch {
        TargetArch::X86 => "x86",
        TargetArch::X64 => "x64",
        TargetArch::Arm64 => "arm64",
    }
}

/// Effective stub codec prefix (`zstd` or `lzma`; `CompressionMethod::None` uses `zstd` stub).
pub(crate) const fn stub_codec_name(method: CompressionMethod) -> &'static str {
    match method {
        CompressionMethod::None | CompressionMethod::Zstd => "zstd",
        CompressionMethod::Lzma => "lzma",
    }
}

/// Lean stub candidate filenames in priority order (no `_solid` matrix, no ANSI):
/// 1. `<codec>-<arch>.exe` (e.g., `zstd-x64.exe`, `lzma-x64.exe`, `zstd-x86.exe`, `zstd-arm64.exe`)
/// 2. `<codec>-<arch>` (extensionless variant)
/// 3. `stub-<arch>.exe` / `stub-<arch>`
/// 4. `stub.exe` / `stub`
pub(crate) fn stub_candidate_filenames(config: &BuildConfig) -> Vec<String> {
    let codec = stub_codec_name(config.compression);
    let arch = stub_arch_name(config.target_arch);

    let mut out = vec![
        format!("{codec}-{arch}.exe"),
        format!("{codec}-{arch}"),
        format!("stub-{arch}.exe"),
        format!("stub-{arch}"),
    ];
    if config.target_arch == TargetArch::X64 {
        out.push(format!("{codec}-amd64.exe"));
        out.push("stub-amd64.exe".to_string());
    }
    out.push("stub.exe".to_string());
    out.push("stub".to_string());
    out
}

/// Resolve the PE stub bytes according to `opts` and `config`.
pub(crate) fn resolve_stub_bytes(
    config: &BuildConfig,
    opts: &CompileOptions,
) -> Result<ResolvedStub, CompileError> {
    if let Some(ref bytes) = opts.stub_bytes {
        return Ok(ResolvedStub {
            bytes: bytes.clone(),
            source: "<in-memory>".to_string(),
        });
    }

    if let Some(ref explicit_path) = opts.stub_path {
        let bytes = CompileError::read_file_bytes("stub PE", explicit_path)?;
        return Ok(ResolvedStub {
            bytes,
            source: explicit_path.display().to_string(),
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
        target: stub_arch_name(config.target_arch).to_string(),
        codec: stub_codec_name(config.compression).to_string(),
        searched,
    })
}

/// Locate an optional default uninstall `.ico` (`uninst.ico` or `uninst` in `stub_dir`/`nsis_dir`)
/// when `resources.uninstall_icon` is unset.
pub(crate) fn resolve_default_uninst_icon(opts: &CompileOptions) -> Option<Vec<u8>> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(ref stub_dir) = opts.stub_dir {
        candidates.push(stub_dir.join("uninst.ico"));
        candidates.push(stub_dir.join("uninst"));
    }
    if let Some(ref nsis_dir) = opts.nsis_dir {
        candidates.push(nsis_dir.join("Stubs").join("uninst.ico"));
        candidates.push(nsis_dir.join("Stubs").join("uninst"));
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
                if pe_rs::is_ico_file(&bytes) {
                    return Some(bytes);
                }
            }
        }
    }
    None
}

/// Resolve a UI file path, falling back to `base_dir` or `<nsis_dir>/Contrib/UIs/<filename>`
/// when the path is relative and not directly present on disk.
pub(crate) fn resolve_ui_path(path: &Path, opts: &CompileOptions) -> PathBuf {
    if path.is_file() {
        return path.to_path_buf();
    }
    if path.is_relative() {
        if let Some(ref base) = opts.base_dir {
            let under_base = base.join(path);
            if under_base.is_file() {
                return under_base;
            }
        }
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
