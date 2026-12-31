//! Safe, idiomatic Rust NSIS (`.nsi` / `.nsh`) frontend compiling into [`crate::ir::InstallerIr`].
//!
//! Faithfully implements NSIS v3.12 lexing (`LineParser`), full preprocessing (`!define`,
//! `!if`/`!ifdef`/`!else`/`!endif`, `!macro`/`!insertmacro`, `!include`, `!searchparse`,
//! `!searchreplace`, `!appendmemfile`, built-in predefines, `nsisconf.nsh`), built-in native
//! plugin resolution (`nsDialogs`, `StartMenu`, `LangDLL`, `UserInfo`, safe `System` intrinsics),
//! localization ([`crate::lang::NlfFileSource`]), and all NSIS attributes, pages, sections,
//! functions, and script instructions.

#![forbid(unsafe_code)]

mod ascii_ci;
pub mod compiler;
pub mod error;
pub mod ir;
pub mod lang;
pub mod lexer;
pub mod plugins;
pub mod preproc;
pub mod tokens;

use std::path::{Path, PathBuf};

use crate::ir::{FrontendKind, IrError};

pub use crate::ir::{FrontendOptions, InstallerFrontend, InstallerIr};

pub use crate::compiler::{CompileResult, NsiCompiler};
pub use crate::error::{CallFrame, NsiError, NsiWarning, Result, SourceSpan};
pub use crate::lexer::{CharsetSpec, LineParseError, LineParser};
pub use crate::plugins::{
    resolve_builtin_plugin_call, resolve_system_call_spec, PluginCommandInfo, PluginRegistry,
    PluginTarget,
};
pub use crate::preproc::{
    resolve_path_ci_fallback, DefineMap, ExitCodeCmp, MacroDef, PackHdrSpec, PostBuildCmd,
    PreprocState,
};
pub use crate::tokens::{lookup_token, Placement, TokenId, TokenSpec};

/// NSIS `.nsi` / `.nsh` frontend implementing [`crate::ir::InstallerFrontend`].
///
/// Contains zero global mutable state; every compilation runs in an isolated [`NsiCompiler`] instance.
#[derive(Debug, Clone, Default)]
pub struct NsiFrontend {
    nsis_dir: Option<PathBuf>,
    no_config: bool,
    source_date_epoch: Option<i64>,
    safe_mode: bool,
    allowed_read_roots: Vec<PathBuf>,
    max_read_file_bytes: Option<u64>,
    allow_host_env: Option<bool>,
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
            ..Self::default()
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

    /// Enable or disable `safe_mode` for compilations run through this frontend (combined with
    /// `FrontendOptions::safe_mode`).
    pub fn safe_mode(mut self, enabled: bool) -> Self {
        self.safe_mode = enabled;
        self
    }

    /// Restrict compile-time file reads to the specified root directories (merged with
    /// `FrontendOptions::allowed_read_roots` when provided).
    pub fn allowed_read_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.allowed_read_roots = roots;
        self
    }

    /// Cap compile-time file reads to `max_bytes` bytes (overrides `FrontendOptions::max_read_file_bytes`
    /// with the tighter limit when both are specified).
    pub fn max_read_file_bytes(mut self, max_bytes: Option<u64>) -> Self {
        self.max_read_file_bytes = max_bytes;
        self
    }

    /// Explicitly allow or disallow `$%ENVVAR%` host environment reads during preprocessing.
    pub fn allow_host_env(mut self, allow: bool) -> Self {
        self.allow_host_env = Some(allow);
        self
    }

    fn effective_options<'a>(
        &self,
        options: &'a FrontendOptions,
    ) -> std::borrow::Cow<'a, FrontendOptions> {
        let need_safe = self.safe_mode && !options.safe_mode;
        let need_roots = !self.allowed_read_roots.is_empty();
        let merged_max = match (self.max_read_file_bytes, options.max_read_file_bytes) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
        let need_max = merged_max != options.max_read_file_bytes;
        let merged_env = self.allow_host_env.or(options.allow_host_env);
        let need_env = merged_env != options.allow_host_env;
        if !need_safe && !need_roots && !need_max && !need_env {
            return std::borrow::Cow::Borrowed(options);
        }
        let mut eff = options.clone();
        eff.safe_mode |= self.safe_mode;
        if need_roots {
            if eff.allowed_read_roots.is_empty() {
                eff.allowed_read_roots = self.allowed_read_roots.clone();
            } else {
                for root in &self.allowed_read_roots {
                    if !eff.allowed_read_roots.contains(root) {
                        eff.allowed_read_roots.push(root.clone());
                    }
                }
            }
        }
        eff.max_read_file_bytes = merged_max;
        eff.allow_host_env = merged_env;
        std::borrow::Cow::Owned(eff)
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
        std::env::var_os("RSISDIR")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("RSIS_DIR").filter(|v| !v.is_empty()))
            .or_else(|| std::env::var_os("NSISDIR").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
    }

    /// Compile an `.nsi` file on disk and return full diagnostics (`warnings`, `echo_messages`, etc.).
    pub fn compile_file_detailed(
        &self,
        source: &Path,
        options: &FrontendOptions,
    ) -> Result<CompileResult> {
        let eff = self.effective_options(options);
        let nsis_dir = self.effective_nsis_dir(&eff);
        NsiCompiler::compile_file_with_epoch(
            source,
            nsis_dir,
            self.no_config,
            &eff,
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
        let eff = self.effective_options(options);
        let nsis_dir = self.effective_nsis_dir(&eff);
        NsiCompiler::compile_str_with_epoch(
            content,
            virtual_name,
            nsis_dir,
            self.no_config,
            &eff,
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
        let eff = self.effective_options(options);
        let nsis_dir = self.effective_nsis_dir(&eff);
        NsiCompiler::preprocess_file_with_epoch(
            path,
            nsis_dir,
            self.no_config,
            &eff,
            safe_mode || eff.safe_mode,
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
        let eff = self.effective_options(options);
        let nsis_dir = self.effective_nsis_dir(&eff);
        NsiCompiler::preprocess_str_with_epoch(
            content,
            virtual_name,
            nsis_dir,
            self.no_config,
            &eff,
            safe_mode || eff.safe_mode,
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

/// Parse and compile an in-memory `.nsi` script into a [`CompileResult`] using hermetic
/// defaults (`no_config = true`, ignoring host `nsisconf.nsh`).
pub fn parse_str(script: &str) -> Result<CompileResult> {
    NsiFrontend::new()
        .no_config(true)
        .compile_str_detailed(script, "<memory>", &FrontendOptions::default())
}

/// Parse and compile an `.nsi` file on disk into a [`CompileResult`] using default
/// [`FrontendOptions`].
pub fn parse_file(path: &Path) -> Result<CompileResult> {
    NsiFrontend::new().compile_file_detailed(path, &FrontendOptions::default())
}

/// Preprocess an in-memory `.nsi` script (`/PPO` when `safe_mode == false`, `/SAFEPPO` when `true`)
/// using hermetic defaults (`no_config = true`, ignoring host `nsisconf.nsh`).
pub fn preprocess_str(script: &str, safe_mode: bool) -> Result<String> {
    NsiFrontend::new().no_config(true).preprocess_str(
        script,
        "<memory>",
        &FrontendOptions::default(),
        safe_mode,
    )
}

/// Preprocess an `.nsi` file on disk (`/PPO` when `safe_mode == false`, `/SAFEPPO` when `true`)
/// using default [`FrontendOptions`].
pub fn preprocess_file(path: &Path, safe_mode: bool) -> Result<String> {
    NsiFrontend::new().preprocess_file(path, &FrontendOptions::default(), safe_mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::PageKind;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "nsi_rs_{prefix}_{}_{}",
                std::process::id(),
                seq
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parse_str_extracts_attributes_pages_sections_warnings_and_hooks() {
        let script = r#"
!define APP_NAME "StandaloneApp"
!define APP_VER "2.3.4"
!macro GREET MSG
  DetailPrint "${MSG}"
!macroend
!warning "custom standalone warning"
!echo "hello from standalone nsi-rs"
!packhdr "hdr.tmp" "upx.exe hdr.tmp"
!finalize 'sign.exe "%1"' = 0

Name "${APP_NAME} ${APP_VER}"
OutFile "StandaloneSetup.exe"
InstallDir "$PROGRAMFILES64\${APP_NAME}"
RequestExecutionLevel user

Page directory
Page instfiles

Section "Core" SEC_CORE
  SetOutPath "$INSTDIR"
  !insertmacro GREET "Installing ${APP_NAME}"
SectionEnd

Section "Docs" SEC_DOCS
  DetailPrint "Docs section"
SectionEnd
"#;

        let res = parse_str(script).expect("standalone parse_str should succeed");
        assert_eq!(res.ir.config.name, "StandaloneApp 2.3.4");
        assert_eq!(res.ir.config.out_file, PathBuf::from("StandaloneSetup.exe"));
        assert_eq!(
            res.ir.config.install_dir.as_deref(),
            Some("$PROGRAMFILES64\\StandaloneApp")
        );
        assert_eq!(res.ir.install.pages.len(), 3);
        assert_eq!(res.ir.install.pages[0].kind, PageKind::Directory);
        assert_eq!(res.ir.install.pages[1].kind, PageKind::InstFiles);
        assert_eq!(res.ir.install.pages[2].kind, PageKind::Completed);
        assert_eq!(res.ir.install.sections.len(), 2);
        assert_eq!(res.ir.install.sections[0].name, "Core");
        assert_eq!(res.ir.install.sections[1].name, "Docs");
        assert!(
            res.warnings
                .iter()
                .any(|w| w.message.contains("custom standalone warning")),
            "expected !warning to be recorded, got: {:?}",
            res.warnings
        );
        assert_eq!(res.echo_messages, vec!["hello from standalone nsi-rs"]);
        assert!(res.has_post_build_hooks());
        assert_eq!(res.pack_hdr.as_ref().unwrap().temp_file, "hdr.tmp");
        assert_eq!(res.finalize_cmds.len(), 1);
        assert!(res.finalize_cmds[0].check_exit_code(0));
    }

    #[test]
    fn preprocess_str_expands_macros_and_respects_safe_mode() {
        let script = r#"
!define TARGET "Demo"
!macro EMIT_NAME N
Name "${N}"
!macroend
!if "${TARGET}" == "Demo"
  !insertmacro EMIT_NAME "${TARGET}"
!endif
!finalize 'sign.exe "%1"' = 0
Section "Main"
  DetailPrint "ok"
SectionEnd
"#;

        let safe_out = preprocess_str(script, true).expect("safe preprocess_str");
        assert!(safe_out.contains("Name \"Demo\""), "got:\n{safe_out}");
        assert!(
            safe_out.contains("!finalize"),
            "safe_mode=true should preserve !finalize verbatim, got:\n{safe_out}"
        );
        assert!(safe_out.contains("Section \"Main\""));

        let full_out = preprocess_str(script, false).expect("full preprocess_str");
        assert!(full_out.contains("Name \"Demo\""), "got:\n{full_out}");
        assert!(full_out.contains("DetailPrint \"ok\""));
    }

    #[test]
    fn parse_file_and_preprocess_file_resolve_relative_includes() {
        let tmp = TempTestDir::new("include");
        let inc_path = tmp.path().join("defs.nsh");
        let main_path = tmp.path().join("installer.nsi");

        std::fs::write(&inc_path, "!define INC_TITLE \"IncludedTitle\"\n").expect("write nsh");
        std::fs::write(
            &main_path,
            r#"
!include "defs.nsh"
Name "${INC_TITLE}"
OutFile "IncSetup.exe"
Section "Main"
  DetailPrint "${INC_TITLE}"
SectionEnd
"#,
        )
        .expect("write nsi");

        let parsed = parse_file(&main_path).expect("parse_file");
        assert_eq!(parsed.ir.config.name, "IncludedTitle");
        assert_eq!(parsed.ir.install.sections.len(), 1);

        let preprocessed = preprocess_file(&main_path, true).expect("preprocess_file");
        assert!(
            preprocessed.contains("Name \"IncludedTitle\""),
            "got:\n{preprocessed}"
        );
    }
}
