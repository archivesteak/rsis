//! Unified RSIS installer toolchain library (`rsis`).
//!
//! Re-exports the standalone workspace libraries (`rsis-core`, `pe-rs`, `nsi-rs`) alongside
//! the declarative TOML spec (`spec`), TypeScript/JavaScript frontend (`ts`), CPack converter
//! (`cpack`), unified `RSISPAK` v1 + PE compiler backend (`compiler`), and CLI (`cli`).

#![forbid(unsafe_code)]

pub use rsis_core::{common, compress, identity, pak, vm};

#[cfg(feature = "sha2")]
pub use rsis_core::ed25519;

#[cfg(feature = "pe")]
pub use pe_rs as pe;

#[cfg(feature = "lang")]
pub use nsi_rs::lang;

#[cfg(feature = "ir")]
pub use nsi_rs::ir;

#[cfg(feature = "nsi")]
pub use nsi_rs as nsi;

#[cfg(feature = "updater")]
pub use rsis_updater as updater;

#[cfg(feature = "spec")]
pub mod spec;

#[cfg(feature = "spec")]
pub mod sdk;

#[cfg(feature = "ts")]
pub mod ts;

#[cfg(feature = "cpack")]
pub mod cpack;

#[cfg(any(feature = "compiler", feature = "spec"))]
pub mod compiler;

#[cfg(feature = "cli")]
pub mod cli;

/// Ergonomic pure-Rust authoring prelude (`use rsis::prelude::*;`).
///
/// Re-exports the fluent installer builders, typed VM script DSL, common configuration
/// enums (with concise aliases such as [`Arch`], [`Codec`], [`ExecLevel`], [`RegRoot`],
/// [`PageKind`]), and compiler entrypoints (`CompileOptions`, `compile_spec`).
#[cfg(feature = "spec")]
pub mod prelude {
    pub use crate::spec::{
        expr, lower_spec_with_base_dir, ArpBuilder, BuiltControl, BuiltSection, BuiltUninstall,
        CallbacksBuilder, CanvasBuilder, CanvasNum, CanvasText, CompressionCodecSpec as Codec, ControlBuilder, CustomControlKindSpec as ControlKind,
        EnvScopeSpec as EnvScope, ExecutionLevelSpec as ExecLevel, Expr, FileGlobBuilder,
        FinishPageBuilder, Installer, InstallerSpec, IntoPathExpr, LayoutAlignSpec as LayoutAlign,
        LayoutBuilder, LayoutJustifySpec as LayoutJustify, LayoutNodeKindSpec as LayoutKind,
        LegacyMigrationPolicySpec as LegacyMigration, OverwriteModeSpec as OverwriteMode,
        PageKindSpec as PageKind, PeBuilder, Rect, RegRootSpec as RegRoot, ScreenBuilder,
        ScriptBuilder, SectionBuilder, ShortcutBuilder, SpecPage, Stmt, TargetArchSpec as Arch,
        UiBackdropSpec as Backdrop, UiBuilder, UiColorSchemeSpec as ColorScheme,
        UiCornerPreferenceSpec as Corners, UiTheme, UninstallBuilder,
        UninstallerPayloadMode as UninstallerPayload, UpgradeBuilder,
        UpgradeFailurePolicySpec as UpgradeFailure, UpgradeModeSpec as UpgradeMode,
    };

    #[cfg(feature = "compiler")]
    pub use crate::compiler::{compile_spec, compile_spec_to_bytes, CompileOptions, CompileReport};
}
