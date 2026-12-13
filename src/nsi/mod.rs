//! Safe, idiomatic Rust NSIS (`.nsi` / `.nsh`) frontend compiling into [`crate::ir::InstallerIr`].
//!
//! Faithfully implements NSIS v3.12 lexing (`LineParser`), full preprocessing (`!define`,
//! `!if`/`!ifdef`/`!else`/`!endif`, `!macro`/`!insertmacro`, `!include`, `!searchparse`,
//! `!searchreplace`, `!appendmemfile`, built-in predefines, `nsisconf.nsh`), PE plugin export
//! scanning (`crate::pe::DllExportReader`), localization (`crate::lang::NlfFileSource`), and all
//! NSIS attributes, pages, sections, functions, and script instructions.

mod ascii_ci;
pub mod compiler;
pub mod error;
pub mod lexer;
pub mod plugins;
pub mod preproc;
pub mod tokens;

use std::path::{Path, PathBuf};

use crate::ir::{FrontendKind, FrontendOptions, InstallerFrontend, InstallerIr, IrError};

pub use crate::nsi::compiler::{CompileResult, NsiCompiler};
pub use crate::nsi::error::{CallFrame, NsiError, NsiWarning, Result, SourceSpan};
pub use crate::nsi::lexer::{CharsetSpec, LineParseError, LineParser};
pub use crate::nsi::plugins::{PluginCommandInfo, PluginRegistry, PluginTarget};
pub use crate::nsi::preproc::{
    resolve_path_ci_fallback, DefineMap, ExitCodeCmp, MacroDef, PackHdrSpec, PostBuildCmd,
    PreprocState,
};
pub use crate::nsi::tokens::{lookup_token, Placement, TokenId, TokenSpec};

/// NSIS `.nsi` / `.nsh` frontend implementing [`crate::ir::InstallerFrontend`].
///
/// Contains zero global mutable state; every compilation runs in an isolated [`NsiCompiler`] instance.
#[derive(Debug, Clone, Default)]
pub struct NsiFrontend {
    nsis_dir: Option<PathBuf>,
    no_config: bool,
    source_date_epoch: Option<i64>,
}

impl NsiFrontend {
    /// Create a new `NsiFrontend` (resolving `NSISDIR` from `FrontendOptions::defines` or `NSISDIR` env var).
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a new `NsiFrontend` pinned to an explicit `${NSISDIR}` installation root
    /// (used for `Include/`, `Plugins/<target>/`, `Contrib/`, and `nsisconf.nsh`).
    pub fn with_nsis_dir(nsis_dir: impl Into<PathBuf>) -> Self {
        Self {
            nsis_dir: Some(nsis_dir.into()),
            no_config: false,
            source_date_epoch: None,
        }
    }

    /// Disable automatic loading of `${NSISDIR}/nsisconf.nsh` (equivalent to `makensis /NOCONFIG`).
    pub fn no_config(mut self, disable: bool) -> Self {
        self.no_config = disable;
        self
    }

    /// Pin an explicit `SOURCE_DATE_EPOCH` Unix timestamp override for reproducible builds
    /// (takes precedence over `FrontendOptions::defines` and the `SOURCE_DATE_EPOCH` env var).
    pub fn source_date_epoch(mut self, epoch: Option<i64>) -> Self {
        self.source_date_epoch = epoch;
        self
    }

    /// Return the explicitly configured `${NSISDIR}`, if any.
    pub fn nsis_dir(&self) -> Option<&Path> {
        self.nsis_dir.as_deref()
    }

    fn effective_nsis_dir(&self, options: &FrontendOptions) -> Option<PathBuf> {
        if let Some(ref d) = self.nsis_dir {
            return Some(d.clone());
        }
        if let Some((_, val)) = options
            .defines
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("NSISDIR"))
        {
            if !val.is_empty() {
                return Some(PathBuf::from(val));
            }
        }
        std::env::var_os("NSISDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    /// Compile an `.nsi` file on disk and return full diagnostics (`warnings`, `echo_messages`, etc.).
    pub fn compile_file_detailed(
        &self,
        source: &Path,
        options: &FrontendOptions,
    ) -> Result<CompileResult> {
        let nsis_dir = self.effective_nsis_dir(options);
        NsiCompiler::compile_file_with_epoch(
            source,
            nsis_dir,
            self.no_config,
            options,
            self.source_date_epoch,
        )
    }

    /// Compile an in-memory `.nsi` script and return full diagnostics.
    pub fn compile_str_detailed(
        &self,
        content: &str,
        virtual_name: &str,
        options: &FrontendOptions,
    ) -> Result<CompileResult> {
        let nsis_dir = self.effective_nsis_dir(options);
        NsiCompiler::compile_str_with_epoch(
            content,
            virtual_name,
            nsis_dir,
            self.no_config,
            options,
            self.source_date_epoch,
        )
    }

    /// Preprocess an `.nsi` file on disk (`/PPO` when `safe_mode == false`, `/SAFEPPO` when `true`),
    /// returning the preprocessed script text.
    ///
    /// When `safe_mode` is `true`, unsafe directives (`!system`, `!execute`, `!makensis`,
    /// `!packhdr`, `!finalize`, `!uninstfinalize`, `!tempfile`, `!delfile`, `!appendfile`)
    /// are emitted verbatim without executing.
    pub fn preprocess_file(
        &self,
        path: &Path,
        options: &FrontendOptions,
        safe_mode: bool,
    ) -> Result<String> {
        let nsis_dir = self.effective_nsis_dir(options);
        NsiCompiler::preprocess_file_with_epoch(
            path,
            nsis_dir,
            self.no_config,
            options,
            safe_mode,
            self.source_date_epoch,
        )
    }

    /// Preprocess an in-memory `.nsi` script (`/PPO` when `safe_mode == false`, `/SAFEPPO` when `true`),
    /// returning the preprocessed script text.
    pub fn preprocess_str(
        &self,
        content: &str,
        virtual_name: &str,
        options: &FrontendOptions,
        safe_mode: bool,
    ) -> Result<String> {
        let nsis_dir = self.effective_nsis_dir(options);
        NsiCompiler::preprocess_str_with_epoch(
            content,
            virtual_name,
            nsis_dir,
            self.no_config,
            options,
            safe_mode,
            self.source_date_epoch,
        )
    }
}

impl InstallerFrontend for NsiFrontend {
    fn kind(&self) -> FrontendKind {
        FrontendKind::Nsi
    }

    fn load(
        &self,
        source: &Path,
        options: &FrontendOptions,
    ) -> std::result::Result<InstallerIr, IrError> {
        let res = self.compile_file_detailed(source, options)?;
        Ok(res.ir)
    }

    fn load_str(
        &self,
        content: &str,
        virtual_name: &str,
        options: &FrontendOptions,
    ) -> std::result::Result<InstallerIr, IrError> {
        let res = self.compile_str_detailed(content, virtual_name, options)?;
        Ok(res.ir)
    }
}
