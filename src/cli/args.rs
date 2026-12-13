//! Modern `clap` CLI definition for `rsis` subcommands (`build`, `dump-ir`, `inspect`, `diff`, `build-stubs`).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use crate::ir::TargetArch;

/// RSIS: Safe Rust NSIS v3.12-compatible installer compiler and toolchain.
#[derive(Debug, Parser)]
#[command(
    name = "rsis",
    version = env!("CARGO_PKG_VERSION"),
    about = "Safe Rust NSIS v3.12-compatible installer compiler, IR toolchain, and binary inspector",
    long_about = "Safe Rust NSIS v3.12-compatible installer compiler, IR toolchain, and binary inspector.\n\n\
                  Also supports direct makensis-compatible invocation when passed a .nsi script, '-', or /switches \
                  (e.g., `rsis /VERSION`, `rsis /HDRINFO`, `rsis /DFOO=1 script.nsi`)."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Top-level modern subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Compile an `.nsi` script or `.ir.json` IR file into a Windows NSIS installer executable.
    Build(BuildArgs),

    /// Compile an `.nsi` script into frontend-agnostic JSON IR (`InstallerIr`).
    DumpIr(DumpIrArgs),

    /// Inspect an existing NSIS installer executable (PE metadata, overlay, CRC32, headers, and blocks).
    Inspect(InspectArgs),

    /// Structurally compare two NSIS/RSIS installer executables.
    Diff(DiffArgs),

    /// Build `stub` release variants and copy them into the stub output directory.
    BuildStubs(BuildStubsArgs),
}

/// Input frontend selection for `rsis build`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum FrontendArg {
    /// Detect automatically from file extension (`.nsi`/`.nsh` -> nsi, `.ir.json`/`.json` -> ir-json).
    #[default]
    Auto,
    /// Parse an NSIS `.nsi` script using `rsis::nsi`.
    Nsi,
    /// Load `InstallerIr` directly from JSON via `rsis::ir::IrJsonFrontend` (zero `.nsi` parsing).
    #[value(name = "ir-json")]
    IrJson,
}

/// External language file source format for `rsis build --lang-file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum LangSourceArg {
    /// Detect automatically from extension (`.json` -> json, `.nlf` -> nlf).
    #[default]
    Auto,
    /// Load NSIS `.nlf` v6 language files via `rsis::lang::NlfFileSource`.
    Nlf,
    /// Load clean JSON language files via `rsis::lang::JsonLanguageSource` (zero `.nlf` loading).
    Json,
}

/// Target CPU architecture override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ArchArg {
    /// 32-bit x86 (`x86-unicode` or `x86-ansi`).
    X86,
    /// 64-bit x86-64 / AMD64 (`amd64-unicode`).
    #[value(alias = "amd64")]
    X64,
    /// 64-bit ARM64 / AArch64 (`arm64-unicode`).
    #[value(alias = "aarch64")]
    Arm64,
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

/// Arguments for `rsis build`.
#[derive(Debug, Args)]
pub struct BuildArgs {
    /// Path to the input `.nsi` script or `.ir.json` IR file.
    pub input: PathBuf,

    /// Input frontend (`auto`, `nsi`, or `ir-json`).
    #[arg(long, value_enum, default_value_t = FrontendArg::Auto)]
    pub frontend: FrontendArg,

    /// Format of `--lang-file` inputs (`auto`, `nlf`, or `json`).
    #[arg(long = "lang-source", value_enum, default_value_t = LangSourceArg::Auto)]
    pub lang_source: LangSourceArg,

    /// External language definition file(s) (`.json` or `.nlf`) to load into `ir.languages`.
    #[arg(long = "lang-file", value_name = "PATH", action = clap::ArgAction::Append)]
    pub lang_files: Vec<PathBuf>,

    /// Directory containing compiled installer stubs (e.g., `target/stubs` or `D:\NSIS\Stubs`).
    #[arg(long = "stub-dir", value_name = "DIR")]
    pub stub_dir: Option<PathBuf>,

    /// NSIS installation root directory (for `Include/`, `Plugins/`, `Contrib/`, `Stubs/`).
    #[arg(long = "nsis-dir", value_name = "DIR")]
    pub nsis_dir: Option<PathBuf>,

    /// Override target CPU architecture (`x86`, `x64`, or `arm64`).
    #[arg(long, value_enum)]
    pub arch: Option<ArchArg>,

    /// Define preprocessor symbol(s) (`-D SYM=VAL` or `-D SYM`).
    #[arg(short = 'D', long = "define", value_name = "SYM[=VAL]", action = clap::ArgAction::Append)]
    pub defines: Vec<String>,

    /// Output installer executable path (overrides `OutFile` / `config.out_file`).
    #[arg(short = 'o', long = "out", value_name = "OUT.EXE")]
    pub out: Option<PathBuf>,

    /// Disable automatic loading of `nsisconf.nsh`.
    #[arg(long = "no-config")]
    pub no_config: bool,

    /// Do not change compilation base directory to the script's directory.
    #[arg(long = "no-cd")]
    pub no_cd: bool,

    /// Produce deterministic, reproducible installer output (uses `SOURCE_DATE_EPOCH` if set, otherwise epoch `0`).
    #[arg(long)]
    pub reproducible: bool,

    /// Treat compiler and frontend warnings as fatal errors (also accepts `-W` / `-Werror`).
    #[arg(short = 'W', long = "warnings-as-errors", alias = "Werror")]
    pub warnings_as_errors: bool,

    /// Print a concise size and compression breakdown (PE stub, `.rsrc`, padding, header, datablock, uninstaller, ratio).
    #[arg(long)]
    pub stats: bool,
}

/// Arguments for `rsis dump-ir`.
#[derive(Debug, Args)]
pub struct DumpIrArgs {
    /// Path to the input `.nsi` script.
    pub script: PathBuf,

    /// Output `.ir.json` file path (prints pretty JSON to stdout when omitted).
    #[arg(short = 'o', long = "out", value_name = "OUT.IR.JSON")]
    pub out: Option<PathBuf>,

    /// NSIS installation root directory (for `Include/`, `Plugins/`, `Contrib/`).
    #[arg(long = "nsis-dir", value_name = "DIR")]
    pub nsis_dir: Option<PathBuf>,

    /// Define preprocessor symbol(s) (`-D SYM=VAL` or `-D SYM`).
    #[arg(short = 'D', long = "define", value_name = "SYM[=VAL]", action = clap::ArgAction::Append)]
    pub defines: Vec<String>,

    /// Disable automatic loading of `nsisconf.nsh`.
    #[arg(long = "no-config")]
    pub no_config: bool,

    /// Do not change compilation base directory to the script's directory.
    #[arg(long = "no-cd")]
    pub no_cd: bool,

    /// Produce deterministic, reproducible installer output (uses `SOURCE_DATE_EPOCH` if set, otherwise epoch `0`).
    #[arg(long)]
    pub reproducible: bool,

    /// Treat compiler and frontend warnings as fatal errors (also accepts `-W` / `-Werror`).
    #[arg(short = 'W', long = "warnings-as-errors", alias = "Werror")]
    pub warnings_as_errors: bool,

    /// Print a concise size and compression breakdown (PE stub, `.rsrc`, padding, header, datablock, uninstaller, ratio).
    #[arg(long)]
    pub stats: bool,
}

/// Arguments for `rsis inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Path to the NSIS installer executable (`.exe`) to inspect.
    pub installer: PathBuf,

    /// Output structured inspection report as pretty-printed JSON.
    #[arg(long)]
    pub json: bool,

    /// Skip CRC32 verification failure and inspect corrupted or modified installers anyway.
    #[arg(long = "ignore-crc")]
    pub ignore_crc: bool,

    /// Disassemble NSIS VM bytecode instructions (`NB_ENTRIES`) with labels and resolved operands.
    #[arg(long)]
    pub disasm: bool,

    /// Print detailed size breakdown (PE stub, `.rsrc`, padding, header blocks, uninstaller, files, dedup savings).
    #[arg(long)]
    pub breakdown: bool,
}

/// Arguments for `rsis diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// First NSIS/RSIS installer executable (`.exe`).
    pub left: PathBuf,

    /// Second NSIS/RSIS installer executable (`.exe`).
    pub right: PathBuf,

    /// Output structured diff report as pretty-printed JSON.
    #[arg(long)]
    pub json: bool,

    /// Skip CRC32 verification failure when inspecting corrupted or modified installers.
    #[arg(long = "ignore-crc")]
    pub ignore_crc: bool,
}

/// Arguments for `rsis build-stubs`.
#[derive(Debug, Args)]
pub struct BuildStubsArgs {
    /// Destination directory where compiled stub variants will be copied (defaults to `<workspace>/target/stubs`).
    #[arg(long = "out-dir", value_name = "DIR")]
    pub out_dir: Option<PathBuf>,

    /// Comma-separated target architectures to build (e.g., `x86,x64`, `x86`, `x64`, `arm64`).
    #[arg(long, default_value = "x86,x64", value_delimiter = ',')]
    pub arches: Vec<String>,
}
