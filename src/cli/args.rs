//! Modern `clap` CLI definition for `rsis` subcommands:
//! `build`, `cpack`, `dump-ir`, `inspect`, `diff`, `build-stubs`, `init`, `types`, `schema`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::compress::CompressionMethod;
use crate::ir::TargetArch;
use crate::spec::{CompressionCodecSpec, TargetArchSpec};

/// RSIS: Safe Rust Windows Installer Toolchain (`RSISPAK` v1, TOML, TypeScript, CMake/CPack, NSIS).
#[derive(Debug, Parser)]
#[command(
    name = "rsis",
    version = env!("CARGO_PKG_VERSION"),
    about = "Safe Rust Windows installer compiler, VM toolchain, and RSISPAK v1 binary inspector",
    long_about = "Safe Rust Windows installer compiler, VM toolchain, and RSISPAK v1 binary inspector.\n\n\
                  Supports declarative TOML specs (.toml), zero-Node TypeScript/JavaScript (.ts/.mts/.js/.mjs),\n\
                  CMake/CPack External 1.0 integration, Pure Rust builders, multi-language SDKs (rsis sdk),\n\
                  TUF-signed update metadata (rsis update), and legacy NSIS scripts (.nsi).\n\n\
                  Exit codes: 0 = success, 1 = build/validation/verification/diff failure, 2 = CLI usage error."
)]
pub struct Cli {
    /// Suppress non-essential human-readable progress output (does not affect `--json` stdout).
    #[arg(short = 'q', long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    /// Emit additional diagnostic details where supported.
    #[arg(short = 'v', long, global = true, conflicts_with = "quiet")]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

/// Top-level modern subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Compile a `.toml`, `.ts`/`.mts`/`.js`/`.mjs`, or `.nsi` input into a Windows RSIS installer executable.
    Build(BuildArgs),

    /// Package a CPack External Generator 1.0 JSON manifest and staging tree into an RSIS installer (or emit TOML spec).
    Cpack(CpackArgs),

    /// Dump compiled `RsisManifest` + `VmModule` IR (JSON or VM bytecode disassembly) from `.toml`, `.ts`, or `.nsi`.
    DumpIr(DumpIrArgs),

    /// Inspect a compiled PE + `RSISPAK` v1 installer executable (SHA-256 verification, assets, manifest, VM disassembly, breakdown).
    Inspect(InspectArgs),

    /// Structurally compare two compiled `RSISPAK` v1 installer executables.
    Diff(DiffArgs),

    /// Build lean `stub` PE variants (`zstd`, `lzma`, optional `all-codecs`) for requested Windows architectures.
    BuildStubs(BuildStubsArgs),

    /// Scaffold a new RSIS installer project (`toml`, `ts`, `rust`, `nsi`, `cmake`, `csharp`, `go`, `python`, `kotlin`, or `gradle`).
    Init(InitArgs),

    /// Emit standalone `"noLib": true` TypeScript definitions (`rsis.d.ts`) to stdout or `--out`.
    Types(TypesArgs),

    /// Emit Draft 2020-12 JSON Schema (`rsis.schema.json`) for TOML IDE/Taplo autocomplete to stdout or `--out`.
    Schema(SchemaArgs),

    /// Machine-to-machine multi-language SDK protocol (`rsis-sdk/v1`: `build`, `validate`, `dump-ir`, `doctor`, `schema`).
    Sdk(SdkArgs),

    /// Manage TUF-style signed update metadata (`keygen`, `init-root`, `rotate-root`, `sign-release`, `verify`).
    Update(UpdateArgs),
}

/// Input specification / script format for `rsis build` and `rsis dump-ir` (TOML, TS/JS, or NSI — no JSON).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum InputFormatArg {
    /// Detect automatically from file extension (`.toml`, `.ts`/`.mts`/`.js`/`.mjs`, `.nsi`/`.nsh`).
    #[default]
    Auto,
    /// Declarative TOML installer spec (`.toml`).
    Toml,
    /// TypeScript / JavaScript installer definition (`.ts`, `.mts`, `.js`, `.mjs`).
    Ts,
    /// Legacy NSIS script (`.nsi`, `.nsh`).
    Nsi,
}

/// External language translation file format for `--lang-file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum LangSourceArg {
    /// Detect automatically from extension (`.json` -> json, `.nlf` -> nlf).
    #[default]
    Auto,
    /// Load NSIS `.nlf` v6 language files.
    Nlf,
    /// Load JSON language translation files.
    Json,
}

/// Target Windows CPU architecture override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ArchArg {
    /// 32-bit x86 (`i686`).
    #[value(alias = "i686")]
    X86,
    /// 64-bit x86-64 / AMD64 (`x86_64`).
    #[value(alias = "amd64", alias = "x86_64")]
    X64,
    /// 64-bit ARM64 / AArch64 (`aarch64`).
    #[value(alias = "aarch64")]
    Arm64,
}

impl ArchArg {
    /// Canonical lowercase architecture string (`"x86"`, `"x64"`, `"arm64"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }
}

impl From<ArchArg> for TargetArch {
    fn from(value: ArchArg) -> Self {
        match value {
            ArchArg::X86 => TargetArch::X86,
            ArchArg::X64 => TargetArch::X64,
            ArchArg::Arm64 => TargetArch::Arm64,
        }
    }
}

impl From<ArchArg> for TargetArchSpec {
    fn from(value: ArchArg) -> Self {
        match value {
            ArchArg::X86 => TargetArchSpec::X86,
            ArchArg::X64 => TargetArchSpec::X64,
            ArchArg::Arm64 => TargetArchSpec::Arm64,
        }
    }
}

/// Compression codec override (`zstd`, `lzma`, `none`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompressorArg {
    /// Zstandard compression (RSIS default).
    Zstd,
    /// Raw LZMA1 compression.
    Lzma,
    /// Store uncompressed.
    None,
}

impl From<CompressorArg> for CompressionMethod {
    fn from(value: CompressorArg) -> Self {
        match value {
            CompressorArg::Zstd => CompressionMethod::Zstd,
            CompressorArg::Lzma => CompressionMethod::Lzma,
            CompressorArg::None => CompressionMethod::None,
        }
    }
}

impl From<CompressorArg> for CompressionCodecSpec {
    fn from(value: CompressorArg) -> Self {
        match value {
            CompressorArg::Zstd => CompressionCodecSpec::Zstd,
            CompressorArg::Lzma => CompressionCodecSpec::Lzma,
            CompressorArg::None => CompressionCodecSpec::None,
        }
    }
}

/// Project scaffolding template for `rsis init` (NO `json` template).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum InitTemplateArg {
    /// TypeScript installer (`installer.ts`, `rsis.d.ts`, `"noLib": true` `tsconfig.json`).
    Ts,
    /// Declarative TOML installer (`installer.toml` with `#:schema ./rsis.schema.json` + `rsis.schema.json`).
    #[default]
    Toml,
    /// NSIS script starter (`installer.nsi`).
    Nsi,
    /// Pure Rust fluent builder (`installer.rs`).
    Rust,
    /// CMake integration starter (`CMakeLists.txt` + `installer.toml` + `rsis.schema.json`).
    Cmake,
    /// C# / .NET SDK starter (`Program.cs` + `Installer.csproj`).
    #[value(alias = "dotnet")]
    Csharp,
    /// Go SDK starter (`main.go` + `go.mod`).
    Go,
    /// Python SDK starter (`build_installer.py`).
    Python,
    /// Kotlin SDK starter (`Installer.kt`).
    Kotlin,
    /// Gradle Kotlin DSL plugin starter (`build.gradle.kts` + `settings.gradle.kts`).
    Gradle,
    /// Blood SDK starter (`package.blood` + `main.blood`).
    Blood,
}

impl InitTemplateArg {
    /// Canonical CLI flag value (`"toml"`, `"ts"`, `"csharp"`, etc.).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ts => "ts",
            Self::Toml => "toml",
            Self::Nsi => "nsi",
            Self::Rust => "rust",
            Self::Cmake => "cmake",
            Self::Csharp => "csharp",
            Self::Go => "go",
            Self::Python => "python",
            Self::Kotlin => "kotlin",
            Self::Gradle => "gradle",
            Self::Blood => "blood",
        }
    }

    /// Human-readable template name for terminal messages (never Rust `Debug`).
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Ts => "TypeScript",
            Self::Toml => "TOML",
            Self::Nsi => "NSIS (.nsi)",
            Self::Rust => "Rust",
            Self::Cmake => "CMake",
            Self::Csharp => "C#",
            Self::Go => "Go",
            Self::Python => "Python",
            Self::Kotlin => "Kotlin",
            Self::Gradle => "Gradle",
            Self::Blood => "Blood",
        }
    }
}

/// Arguments for `rsis build`.
#[derive(Debug, Args)]
pub struct BuildArgs {
    /// Path to the input `.toml`, `.ts`/`.mts`/`.js`/`.mjs`, or `.nsi` file (omit when using `--stdin`).
    pub input: Option<PathBuf>,

    /// Read installer specification/script from standard input (use with `--format toml|ts|nsi`).
    #[arg(long)]
    pub stdin: bool,

    /// Input format (`auto`, `toml`, `ts`, or `nsi`). JSON specs are not supported.
    #[arg(long, value_enum, default_value_t = InputFormatArg::Auto)]
    pub format: InputFormatArg,

    /// Base directory for resolving relative file, glob, and resource paths.
    #[arg(long = "base-dir", value_name = "DIR")]
    pub base_dir: Option<PathBuf>,

    /// Output installer executable path (overrides `outFile` / `OutFile`).
    #[arg(short = 'o', long = "out", value_name = "OUT.EXE")]
    pub out: Option<PathBuf>,

    /// Target Windows CPU architecture (`x86`, `x64`, or `arm64`).
    #[arg(long, value_enum)]
    pub arch: Option<ArchArg>,

    /// Override compression codec (`zstd`, `lzma`, or `none`).
    #[arg(long = "compressor", alias = "compression", value_enum)]
    pub compressor: Option<CompressorArg>,

    /// Enable solid stream compression (overrides spec/script setting).
    #[arg(long, conflicts_with = "no_solid")]
    pub solid: bool,

    /// Disable solid stream compression (overrides spec/script setting).
    #[arg(long = "no-solid", conflicts_with = "solid")]
    pub no_solid: bool,

    /// Override compression level (`1..=22` for zstd, `0..=9` for lzma).
    #[arg(long, value_name = "LEVEL")]
    pub level: Option<u32>,

    /// Override LZMA dictionary size in MiB (`1..=256`).
    #[arg(long = "dict-size", alias = "dict-size-mb", value_name = "MB")]
    pub dict_size: Option<u32>,

    /// Explicit path to a compiled Win32 stub executable (overrides `--stub-dir`).
    #[arg(long = "stub", value_name = "STUB.EXE")]
    pub stub: Option<PathBuf>,

    /// Directory containing compiled RSIS installer stubs (e.g., `target/stubs`).
    #[arg(long = "stub-dir", value_name = "DIR")]
    pub stub_dir: Option<PathBuf>,

    /// Optional NSIS-compatible root directory for legacy `.nsi` includes/resources.
    #[arg(long = "nsis-dir", value_name = "DIR")]
    pub nsis_dir: Option<PathBuf>,

    /// Define compile-time symbol(s) (`-D SYM=VAL` or `-D SYM`) for `.nsi` and `.ts` inputs.
    #[arg(short = 'D', long = "define", value_name = "SYM[=VAL]", action = clap::ArgAction::Append)]
    pub defines: Vec<String>,

    /// Additional include search directory(ies) for `.nsi` inputs (`-I DIR`).
    #[arg(short = 'I', long = "include", value_name = "DIR", action = clap::ArgAction::Append)]
    pub include_dirs: Vec<PathBuf>,

    /// External language translation file(s) (`.json` or `.nlf`) to merge into `.nsi` IR.
    #[arg(long = "lang-file", value_name = "PATH", action = clap::ArgAction::Append)]
    pub lang_files: Vec<PathBuf>,

    /// Format of `--lang-file` inputs (`auto`, `nlf`, or `json`).
    #[arg(long = "lang-source", value_enum, default_value_t = LangSourceArg::Auto)]
    pub lang_source: LangSourceArg,

    /// Disable automatic loading of `nsisconf.nsh` (for `.nsi` inputs).
    #[arg(long = "no-config")]
    pub no_config: bool,

    /// Do not change compilation base directory to the script's parent directory.
    #[arg(long = "no-cd")]
    pub no_cd: bool,

    /// Produce deterministic, reproducible installer output (`SOURCE_DATE_EPOCH`, or `0` if unset).
    #[arg(long)]
    pub reproducible: bool,

    /// Emit structured JSON build report and diagnostics.
    #[arg(long)]
    pub json: bool,

    /// Treat frontend and compiler warnings as fatal errors (also accepts `-W` / `-Werror`).
    #[arg(short = 'W', long = "warnings-as-errors", alias = "Werror")]
    pub warnings_as_errors: bool,

    /// Print a concise size and compression breakdown after compilation.
    #[arg(long)]
    pub stats: bool,

    /// Allow TypeScript/JS configs to read host environment variables via `process.env` (default: off; `-D` defines remain available via `RSIS_DEFINES`).
    #[arg(long = "allow-host-env")]
    pub allow_host_env: bool,
}

/// Arguments for `rsis cpack`.
#[derive(Debug, Args)]
pub struct CpackArgs {
    /// Path to CPack External Generator `1.0` JSON metadata file.
    pub input: PathBuf,

    /// Root staging directory populated by CPack (`CPACK_TEMPORARY_DIRECTORY`).
    #[arg(long = "staging-dir", value_name = "DIR")]
    pub staging_dir: Option<PathBuf>,

    /// Optional TOML spec overlay merged onto the CPack-generated spec (`--merge overlay.toml`).
    #[arg(long = "merge", value_name = "SPEC.TOML")]
    pub merge: Option<PathBuf>,

    /// Output installer executable path (overrides CPack `packageFileName`).
    #[arg(short = 'o', long = "out", value_name = "OUT.EXE")]
    pub out: Option<PathBuf>,

    /// Emit the generated TOML [`InstallerSpec`] to `PATH` (or stdout when `-` / omitted) instead of compiling an `.exe`.
    #[arg(
        long = "emit-spec",
        value_name = "OUT.TOML",
        num_args = 0..=1,
        default_missing_value = "-"
    )]
    pub emit_spec: Option<PathBuf>,

    /// Target Windows CPU architecture (`x86`, `x64`, or `arm64`).
    #[arg(long, value_enum)]
    pub arch: Option<ArchArg>,

    /// Override compression codec (`zstd`, `lzma`, or `none`).
    #[arg(long = "compressor", alias = "compression", value_enum)]
    pub compressor: Option<CompressorArg>,

    /// Enable solid stream compression.
    #[arg(long, conflicts_with = "no_solid")]
    pub solid: bool,

    /// Disable solid stream compression.
    #[arg(long = "no-solid", conflicts_with = "solid")]
    pub no_solid: bool,

    /// Override compression level (`1..=22` for zstd, `0..=9` for lzma).
    #[arg(long, value_name = "LEVEL")]
    pub level: Option<u32>,

    /// Override LZMA dictionary size in MiB (`1..=256`).
    #[arg(long = "dict-size", alias = "dict-size-mb", value_name = "MB")]
    pub dict_size: Option<u32>,

    /// Explicit path to a compiled Win32 stub executable.
    #[arg(long = "stub", value_name = "STUB.EXE")]
    pub stub: Option<PathBuf>,

    /// Directory containing compiled RSIS installer stubs.
    #[arg(long = "stub-dir", value_name = "DIR")]
    pub stub_dir: Option<PathBuf>,

    /// Produce deterministic, reproducible installer output (`SOURCE_DATE_EPOCH`, or `0` if unset).
    #[arg(long)]
    pub reproducible: bool,

    /// Emit structured JSON build report and diagnostics.
    #[arg(long)]
    pub json: bool,

    /// Treat compiler warnings as fatal errors (also accepts `-W` / `-Werror`).
    #[arg(short = 'W', long = "warnings-as-errors", alias = "Werror")]
    pub warnings_as_errors: bool,
}

/// Arguments for `rsis dump-ir`.
#[derive(Debug, Args)]
pub struct DumpIrArgs {
    /// Path to the input `.toml`, `.ts`/`.mts`/`.js`/`.mjs`, or `.nsi` file (omit when using `--stdin`).
    pub input: Option<PathBuf>,

    /// Read specification/script from standard input (use with `--format toml|ts|nsi`).
    #[arg(long)]
    pub stdin: bool,

    /// Input format (`auto`, `toml`, `ts`, or `nsi`).
    #[arg(long, value_enum, default_value_t = InputFormatArg::Auto)]
    pub format: InputFormatArg,

    /// Base directory for resolving relative file/glob/resource paths.
    #[arg(long = "base-dir", value_name = "DIR")]
    pub base_dir: Option<PathBuf>,

    /// Output path (prints to stdout when omitted).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Emit human-readable `VmModule` disassembly and manifest summary instead of JSON.
    #[arg(long)]
    pub disasm: bool,

    /// Override target CPU architecture (`x86`, `x64`, or `arm64`).
    #[arg(long, value_enum)]
    pub arch: Option<ArchArg>,

    /// Define compile-time symbol(s) (`-D SYM=VAL` or `-D SYM`).
    #[arg(short = 'D', long = "define", value_name = "SYM[=VAL]", action = clap::ArgAction::Append)]
    pub defines: Vec<String>,

    /// Additional include search directory(ies) for `.nsi` inputs (`-I DIR`).
    #[arg(short = 'I', long = "include", value_name = "DIR", action = clap::ArgAction::Append)]
    pub include_dirs: Vec<PathBuf>,

    /// Optional NSIS-compatible root directory for legacy `.nsi` inputs.
    #[arg(long = "nsis-dir", value_name = "DIR")]
    pub nsis_dir: Option<PathBuf>,

    /// Disable automatic loading of `nsisconf.nsh`.
    #[arg(long = "no-config")]
    pub no_config: bool,

    /// Do not change compilation base directory to the script's parent directory.
    #[arg(long = "no-cd")]
    pub no_cd: bool,

    /// Use deterministic `SOURCE_DATE_EPOCH` timestamps.
    #[arg(long)]
    pub reproducible: bool,

    /// Treat frontend warnings as fatal errors (also accepts `-W` / `-Werror`).
    #[arg(short = 'W', long = "warnings-as-errors", alias = "Werror")]
    pub warnings_as_errors: bool,

    /// Allow TypeScript/JS configs to read host environment variables via `process.env` (default: off).
    #[arg(long = "allow-host-env")]
    pub allow_host_env: bool,
}

/// Arguments for `rsis inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Path to the compiled PE + `RSISPAK` v1 installer executable (`.exe`).
    pub installer: PathBuf,

    /// Output structured inspection report as pretty-printed JSON.
    #[arg(long)]
    pub json: bool,

    /// Disassemble embedded `VmModule` bytecode instructions.
    #[arg(long)]
    pub disasm: bool,

    /// Print detailed byte-level size and deduplication breakdown.
    #[arg(long)]
    pub breakdown: bool,

    /// Continue inspecting even if `body_sha256` verification fails (reports mismatch instead of aborting).
    #[arg(long = "ignore-integrity", alias = "ignore-crc")]
    pub ignore_integrity: bool,
}

/// Arguments for `rsis diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// First compiled `RSISPAK` v1 installer executable (`.exe`).
    pub left: PathBuf,

    /// Second compiled `RSISPAK` v1 installer executable (`.exe`).
    pub right: PathBuf,

    /// Output structured diff report as pretty-printed JSON.
    #[arg(long)]
    pub json: bool,

    /// Continue diffing even if `body_sha256` verification fails.
    #[arg(long = "ignore-integrity", alias = "ignore-crc")]
    pub ignore_integrity: bool,

    /// Exit with status code 1 when structural differences are detected (default behavior; explicit CI flag).
    #[arg(long = "fail-on-diff", alias = "exit-code")]
    pub fail_on_diff: bool,
}

/// Arguments for `rsis build-stubs`.
#[derive(Debug, Args)]
pub struct BuildStubsArgs {
    /// Destination directory where compiled stubs are copied (defaults to `<workspace>/target/stubs`).
    #[arg(short = 'o', long = "out-dir", value_name = "DIR")]
    pub out_dir: Option<PathBuf>,

    /// Comma-separated Windows architectures to build (`x64`, `x86`, `arm64`; default `x64,x86`).
    #[arg(long, default_value = "x64,x86", value_delimiter = ',')]
    pub arches: Vec<String>,

    /// Comma-separated single-codec stubs to build (`zstd`, `lzma`; default `zstd,lzma`).
    #[arg(long, default_value = "zstd,lzma", value_delimiter = ',')]
    pub codecs: Vec<String>,

    /// Also build universal `stub-<arch>.exe` stubs with `--features all-codecs`.
    #[arg(long)]
    pub universal: bool,

    /// Cargo build profile (`release-stub` or `release`; defaults to `release-stub`).
    #[arg(long, default_value = "release-stub")]
    pub profile: String,
}

/// Arguments for `rsis init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Optional target output directory (positional shorthand for `--dir`; defaults to current working directory).
    #[arg(value_name = "DIR", conflicts_with = "dir")]
    pub dir_pos: Option<PathBuf>,

    /// Project template (`toml`, `ts`, `rust`, `nsi`, `cmake`, `csharp`, `go`, `python`, `kotlin`, or `gradle`).
    #[arg(short = 't', long = "template", value_enum, default_value_t = InitTemplateArg::Toml)]
    pub template: InitTemplateArg,

    /// Target output directory (defaults to current working directory).
    #[arg(short = 'd', long = "dir", value_name = "DIR")]
    pub dir: Option<PathBuf>,

    /// Application display name used in generated template files.
    #[arg(long = "name", default_value = "MyApp")]
    pub name: String,

    /// Overwrite existing files if they already exist.
    #[arg(short = 'f', long = "force")]
    pub force: bool,
}

impl InitArgs {
    /// Resolve the explicit target directory from either positional `[DIR]` or `--dir`.
    pub fn resolved_dir(&self) -> Option<&std::path::Path> {
        self.dir.as_deref().or(self.dir_pos.as_deref())
    }
}

/// Arguments for `rsis types`.
#[derive(Debug, Args)]
pub struct TypesArgs {
    /// Output file path (writes `rsis.d.ts` to stdout when omitted).
    #[arg(short = 'o', long = "out", value_name = "RSIS.D.TS")]
    pub out: Option<PathBuf>,
}

/// Arguments for `rsis schema`.
#[derive(Debug, Args)]
pub struct SchemaArgs {
    /// Output file path (writes Draft 2020-12 JSON Schema to stdout when omitted).
    #[arg(short = 'o', long = "out", value_name = "RSIS.SCHEMA.JSON")]
    pub out: Option<PathBuf>,
}

/// Arguments for `rsis sdk <subcommand>`.
#[derive(Debug, Args)]
pub struct SdkArgs {
    #[command(subcommand)]
    pub action: SdkCommand,
}

/// Subcommands under `rsis sdk` (`rsis-sdk/v1`).
#[derive(Debug, Subcommand)]
pub enum SdkCommand {
    /// Compile an `rsis-sdk/v1` request envelope into a Windows installer executable.
    Build(SdkBuildArgs),

    /// Preprocess and validate an `rsis-sdk/v1` request envelope without compiling.
    Validate(SdkValidateArgs),

    /// Lower an `rsis-sdk/v1` request envelope and emit `RsisManifest` JSON or VM disassembly.
    DumpIr(SdkDumpIrArgs),

    /// Inspect resolved `rsis` executable, protocol version, and available stub binaries.
    Doctor(SdkDoctorArgs),

    /// Emit combined Draft 2020-12 JSON Schema covering `SdkRequest` and `InstallerSpec`.
    Schema(SchemaArgs),
}

/// Arguments for `rsis sdk build`.
#[derive(Debug, Args)]
pub struct SdkBuildArgs {
    /// Optional positional path to the `rsis-sdk/v1` JSON request file (shorthand for `--request`).
    #[arg(value_name = "REQUEST.JSON", conflicts_with = "request")]
    pub request_pos: Option<PathBuf>,

    /// Path to the `rsis-sdk/v1` JSON request file (defaults to stdin when omitted).
    #[arg(long = "request", value_name = "PATH")]
    pub request: Option<PathBuf>,

    /// Read the `rsis-sdk/v1` JSON request envelope from standard input.
    #[arg(long)]
    pub stdin: bool,

    /// Output installer executable path (overrides `options.out` and `spec.outFile`).
    #[arg(short = 'o', long = "out", value_name = "OUT.EXE")]
    pub out: Option<PathBuf>,

    /// Base directory for resolving relative file, glob, and resource paths.
    #[arg(long = "base-dir", value_name = "DIR")]
    pub base_dir: Option<PathBuf>,

    /// Directory containing compiled RSIS installer stubs.
    #[arg(long = "stub-dir", value_name = "DIR")]
    pub stub_dir: Option<PathBuf>,

    /// Explicit path to a compiled Win32 stub executable.
    #[arg(long = "stub", value_name = "STUB.EXE")]
    pub stub: Option<PathBuf>,

    /// Target Windows CPU architecture (`x86`, `x64`, or `arm64`).
    #[arg(long, value_enum)]
    pub arch: Option<ArchArg>,

    /// Override compression codec (`zstd`, `lzma`, or `none`).
    #[arg(long = "compressor", alias = "compression", value_enum)]
    pub compressor: Option<CompressorArg>,

    /// Enable solid stream compression (overrides request options and spec).
    #[arg(long, conflicts_with = "no_solid")]
    pub solid: bool,

    /// Disable solid stream compression (overrides request options and spec).
    #[arg(long = "no-solid", conflicts_with = "solid")]
    pub no_solid: bool,

    /// Override compression level (`1..=22` for zstd, `0..=9` for lzma).
    #[arg(long, value_name = "LEVEL")]
    pub level: Option<u32>,

    /// Override LZMA dictionary size in MiB (`1..=256`).
    #[arg(long = "dict-size", alias = "dict-size-mb", value_name = "MB")]
    pub dict_size: Option<u32>,

    /// Produce deterministic, reproducible installer output (`SOURCE_DATE_EPOCH`, or `0` if unset).
    #[arg(long)]
    pub reproducible: bool,

    /// Treat compiler warnings as fatal errors.
    #[arg(short = 'W', long = "warnings-as-errors", alias = "Werror")]
    pub warnings_as_errors: bool,
}

impl SdkBuildArgs {
    pub fn resolved_request(&self) -> Option<&std::path::Path> {
        self.request.as_deref().or(self.request_pos.as_deref())
    }
}

/// Arguments for `rsis sdk validate`.
#[derive(Debug, Args)]
pub struct SdkValidateArgs {
    /// Optional positional path to the `rsis-sdk/v1` JSON request file (shorthand for `--request`).
    #[arg(value_name = "REQUEST.JSON", conflicts_with = "request")]
    pub request_pos: Option<PathBuf>,

    /// Path to the `rsis-sdk/v1` JSON request file (defaults to stdin when omitted).
    #[arg(long = "request", value_name = "PATH")]
    pub request: Option<PathBuf>,

    /// Read the `rsis-sdk/v1` JSON request envelope from standard input.
    #[arg(long)]
    pub stdin: bool,

    /// Base directory override for validation context.
    #[arg(long = "base-dir", value_name = "DIR")]
    pub base_dir: Option<PathBuf>,
}

impl SdkValidateArgs {
    pub fn resolved_request(&self) -> Option<&std::path::Path> {
        self.request.as_deref().or(self.request_pos.as_deref())
    }
}

/// Arguments for `rsis sdk dump-ir`.
#[derive(Debug, Args)]
pub struct SdkDumpIrArgs {
    /// Optional positional path to the `rsis-sdk/v1` JSON request file (shorthand for `--request`).
    #[arg(value_name = "REQUEST.JSON", conflicts_with = "request")]
    pub request_pos: Option<PathBuf>,

    /// Path to the `rsis-sdk/v1` JSON request file (defaults to stdin when omitted).
    #[arg(long = "request", value_name = "PATH")]
    pub request: Option<PathBuf>,

    /// Read the `rsis-sdk/v1` JSON request envelope from standard input.
    #[arg(long)]
    pub stdin: bool,

    /// Base directory for resolving relative file/glob/resource paths.
    #[arg(long = "base-dir", value_name = "DIR")]
    pub base_dir: Option<PathBuf>,

    /// Emit human-readable `VmModule` disassembly instead of JSON IR.
    #[arg(long)]
    pub disasm: bool,

    /// Output file path (writes to stdout when omitted).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
}

impl SdkDumpIrArgs {
    pub fn resolved_request(&self) -> Option<&std::path::Path> {
        self.request.as_deref().or(self.request_pos.as_deref())
    }
}

/// Arguments for `rsis sdk doctor`.
#[derive(Debug, Args)]
pub struct SdkDoctorArgs {
    /// Explicit stub directory override to inspect.
    #[arg(long = "stub-dir", value_name = "DIR")]
    pub stub_dir: Option<PathBuf>,
}

/// Arguments for `rsis update <subcommand>`.
#[derive(Debug, Args)]
pub struct UpdateArgs {
    #[command(subcommand)]
    pub action: UpdateCommand,
}

/// Subcommands under `rsis update`.
#[derive(Debug, Subcommand)]
pub enum UpdateCommand {
    /// Generate a fresh Ed25519 signing keypair (`seed`, `publicKey`, `keyId`).
    Keygen(UpdateKeygenArgs),

    /// Create (and optionally sign for rotation) a TUF `RootMetadata` trust root (`root.json`).
    InitRoot(UpdateInitRootArgs),

    /// Rotate an existing TUF root (`version = prev.version + 1`), preserving `app_id` and verifying the full TUF root chain before writing.
    RotateRoot(UpdateRotateRootArgs),

    /// Hash built installer artifact(s), validate their `RsisAppIdentity`, and sign `release.json`.
    SignRelease(UpdateSignReleaseArgs),

    /// Verify a TUF root chain, signed `release.json`, and optional downloaded installer `.exe`.
    Verify(UpdateVerifyArgs),
}

/// Arguments for `rsis update keygen`.
#[derive(Debug, Args)]
pub struct UpdateKeygenArgs {
    /// Write generated key JSON to a file instead of stdout (created with restricted permissions).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Overwrite an existing keypair file at `--out`.
    #[arg(short = 'f', long = "force")]
    pub force: bool,

    /// Explicitly permit printing the unencrypted secret Ed25519 seed to stdout when `--out` is omitted.
    #[arg(long = "print-secret")]
    pub print_secret: bool,

    /// Optional human-readable label stored alongside the keypair.
    #[arg(long)]
    pub label: Option<String>,
}

/// Arguments for `rsis update init-root`.
#[derive(Debug, Args)]
pub struct UpdateInitRootArgs {
    /// Permanent canonical application ID (e.g. `org.prismlauncher.PrismLauncher`).
    #[arg(long = "id")]
    pub app_id: String,

    /// Root version number (`1` for initial root, `N+1` for rotation).
    #[arg(long, default_value_t = 1)]
    pub version: u64,

    /// Minimum root signatures required to rotate the root.
    #[arg(long = "root-threshold", default_value_t = 1)]
    pub root_threshold: u32,

    /// Authorized Ed25519 root public key (64-hex or path to keypair JSON; repeatable).
    #[arg(long = "root-key", required = true, action = clap::ArgAction::Append)]
    pub root_keys: Vec<String>,

    /// Minimum release signatures required to sign a release feed.
    #[arg(long = "release-threshold", default_value_t = 1)]
    pub release_threshold: u32,

    /// Authorized Ed25519 release public key (64-hex or path to keypair JSON; repeatable).
    #[arg(long = "release-key", required = true, action = clap::ArgAction::Append)]
    pub release_keys: Vec<String>,

    /// Authorized Authenticode publisher SPKI SHA-256 (64-hex, path to `.cer`/`.der`, or path to a signed `.exe`; repeatable).
    #[arg(long = "spki", action = clap::ArgAction::Append)]
    pub spki: Vec<String>,

    /// Permit creating a root without `--spki` publisher pinning (for dev/testing only).
    #[arg(long = "allow-unpinned-spki")]
    pub allow_unpinned_spki: bool,

    /// Validity period in days from now (default `1825` = 5 years).
    #[arg(long = "expires-days", default_value_t = 1825)]
    pub expires_days: i64,

    /// Optional signing keypair JSON file(s) to wrap `RootMetadata` in a `SignedEnvelope` (for root rotation).
    #[arg(long = "sign-key", action = clap::ArgAction::Append)]
    pub sign_keys: Vec<PathBuf>,

    /// Output file path (prints JSON to stdout when omitted).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
}

/// Arguments for `rsis update rotate-root`.
#[derive(Debug, Args)]
pub struct UpdateRotateRootArgs {
    /// Path to the previous active root (`RootMetadata` or `SignedEnvelope<RootMetadata>`).
    #[arg(long = "prev-root", value_name = "PATH")]
    pub prev_root: PathBuf,

    /// New root signing threshold (defaults to previous root's threshold when omitted).
    #[arg(long = "root-threshold")]
    pub root_threshold: Option<u32>,

    /// Replacement authorized Ed25519 root public key(s) (inherits previous root keys when omitted).
    #[arg(long = "root-key", action = clap::ArgAction::Append)]
    pub root_keys: Vec<String>,

    /// New release signing threshold (defaults to previous root's threshold when omitted).
    #[arg(long = "release-threshold")]
    pub release_threshold: Option<u32>,

    /// Replacement authorized Ed25519 release public key(s) (inherits previous release keys when omitted).
    #[arg(long = "release-key", action = clap::ArgAction::Append)]
    pub release_keys: Vec<String>,

    /// Replacement authorized Authenticode publisher SPKI SHA-256 pin(s) (inherits previous pins when omitted).
    #[arg(long = "spki", action = clap::ArgAction::Append)]
    pub spki: Vec<String>,

    /// Permit producing a rotated root with empty SPKI pins (dev/testing only).
    #[arg(long = "allow-unpinned-spki")]
    pub allow_unpinned_spki: bool,

    /// Validity period in days from now (default `1825` = 5 years).
    #[arg(long = "expires-days", default_value_t = 1825)]
    pub expires_days: i64,

    /// Signing keypair JSON file(s) — must satisfy BOTH previous AND new root thresholds.
    #[arg(long = "sign-key", required = true, action = clap::ArgAction::Append)]
    pub sign_keys: Vec<PathBuf>,

    /// Output file path (prints signed JSON envelope to stdout when omitted).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
}

/// Arguments for `rsis update sign-release`.
#[derive(Debug, Args)]
pub struct UpdateSignReleaseArgs {
    /// Permanent canonical application ID (must match the installer manifest `id`).
    #[arg(long = "id")]
    pub app_id: String,

    /// Release version string (e.g. `10.1.0`).
    #[arg(long)]
    pub version: String,

    /// Strictly monotonic release metadata version (`>= 1`).
    #[arg(long = "metadata-version", default_value_t = 1)]
    pub metadata_version: u64,

    /// Release channel (default `"stable"`).
    #[arg(long, default_value = "stable")]
    pub channel: String,

    /// Optional minimum currently installed version eligible for this update.
    #[arg(long = "min-from-version")]
    pub min_from_version: Option<String>,

    /// Allow downgrades to this release (default `false`; clients must also opt in locally).
    #[arg(long = "allow-downgrade")]
    pub allow_downgrade: bool,

    /// Optional release notes summary.
    #[arg(long)]
    pub notes: Option<String>,

    /// Validity period in days from now (default `30`).
    #[arg(long = "expires-days", default_value_t = 30)]
    pub expires_days: i64,

    /// Artifact descriptor in the form `<arch>=<local_exe_path>=<download_url>` (repeatable).
    #[arg(long = "artifact", required = true, action = clap::ArgAction::Append)]
    pub artifacts: Vec<String>,

    /// Mark artifacts as not requiring Authenticode signatures (for unsigned dev/CI feeds).
    #[arg(long = "allow-unsigned")]
    pub allow_unsigned: bool,

    /// Permit non-HTTPS local `file:///` or local path artifact URLs (for offline/testing feeds).
    #[arg(long = "allow-local-url")]
    pub allow_local_url: bool,

    /// Permit signing an installer missing an embedded `RsisAppIdentity` block (for dev/testing only).
    #[arg(long = "allow-missing-identity")]
    pub allow_missing_identity: bool,

    /// Release Ed25519 signing keypair JSON path(s) (repeatable for threshold signing).
    #[arg(long = "sign-key", required = true, action = clap::ArgAction::Append)]
    pub sign_keys: Vec<PathBuf>,

    /// Output file path (prints JSON to stdout when omitted).
    #[arg(short = 'o', long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
}

/// Arguments for `rsis update verify`.
#[derive(Debug, Args)]
pub struct UpdateVerifyArgs {
    /// Path to the application's pinned `root.json` (`RootMetadata`).
    #[arg(long)]
    pub root: PathBuf,

    /// Optional sequential signed root rotation envelope JSON files (`root.v2.json`, ...).
    #[arg(long = "root-update", action = clap::ArgAction::Append)]
    pub root_updates: Vec<PathBuf>,

    /// Path to signed `release.json` (`SignedEnvelope<ReleaseMetadata>`).
    #[arg(long)]
    pub release: PathBuf,

    /// Optional downloaded installer `.exe` to run full verification against.
    #[arg(long)]
    pub installer: Option<PathBuf>,

    /// Currently installed version for rollback protection checks (e.g. `"10.0.0"`).
    #[arg(long = "current-version", default_value = "")]
    pub current_version: String,

    /// Explicitly allow omitting `--current-version` (skips installed-version rollback protection).
    #[arg(long = "allow-empty-current-version")]
    pub allow_empty_current_version: bool,

    /// Expected release channel (default `"stable"`).
    #[arg(long, default_value = "stable")]
    pub channel: String,

    /// Target architecture (`x86`, `x64`, `arm64`; default `x64`).
    #[arg(long, value_enum, default_value_t = ArchArg::X64)]
    pub arch: ArchArg,

    /// Last-seen minimum release metadata version (default `1`).
    #[arg(long = "min-metadata-version", default_value_t = 1)]
    pub min_metadata_version: u64,

    /// Require Authenticode signatures to carry a verified RFC 3161 / countersignature timestamp.
    #[arg(long = "require-timestamp")]
    pub require_timestamp: bool,

    /// Local consent allowing downgrade when the signed release also sets `allowDowngrade: true`.
    #[arg(long = "allow-downgrade")]
    pub allow_downgrade: bool,

    /// Allow unsigned artifacts when the active root has no pinned SPKI keys (dev/testing only).
    #[arg(long = "allow-unsigned")]
    pub allow_unsigned: bool,

    /// Emit JSON report instead of human-readable summary.
    #[arg(long)]
    pub json: bool,
}
