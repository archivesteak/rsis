//! Frontend-agnostic installer intermediate representation (`InstallerIr`) for RSIS.
//!
//! Decouples frontends (`.nsi` parser, `.ir.json` loader via [`IrJsonFrontend`], or pure-Rust
//! programmatic construction via [`InstallerIrBuilder`]) from the backend compiler/packer
//! (`rsis::compiler`).
//!
//! Every type in the IR is 100% NSI-agnostic, NLF-agnostic, safe (`#![forbid(unsafe_code)]`),
//! and fully serializable/deserializable via `serde` / `serde_json`.

pub mod builder;
pub mod config;
pub mod error;
pub mod frontend;
pub mod instruction;
pub mod program;
pub mod resource;
pub mod validate;
pub mod variable;

pub use crate::ir::builder::{
    CodeBuilder, InstallerIrBuilder, PageBuilder, ProgramBuilder, SectionBuilder,
};
pub use crate::ir::config::{
    colorref_from_nsis_rgb, colorref_rgb, BgGradientSpec, BrandingTrimMode, ComponentTextSpec,
    CompressMode, CrcCheckMode, DirTextSpec, FileErrorText, FontSpec, InstProgressFlags,
    InstallColorsSpec, InstallDirRegKey, InstallerConfig, LicenseBgColor, LicenseTextSpec,
    MiscButtonText, ShowDetailsMode, SilentInstallMode, SilentUninstallMode, SpaceTexts,
    TargetArch, UninstallTextSpec,
};
pub use crate::ir::error::IrError;
pub use crate::ir::frontend::{
    FrontendInput, FrontendKind, FrontendOptions, InstallerFrontend, IrJsonFrontend,
};
pub use crate::ir::instruction::{
    CallTarget, DatablockRef, DelRegAction, DetailsPrintMode, DllCallMode, FileAttributes,
    FileOpenMode, FileSeekOrigin, FileTimestamp, FlagValue, FunctionRef, GetOsInfoOp,
    ImageControlTarget, ImageId, ImageType, IniWriteAction, InstTypeSetMode, IntCmpWidth,
    IntFmtMode, IntOpKind, IrInstruction, IrStmt, JumpTarget, MessageBoxFlags, MessageBoxReturn,
    OverwriteMode, PushPopOp, RegBinaryData, RegRoot, RegView, RegWriteValue, SectionRef,
    SectionSetMode, SendMessageParam, ShellVarContext, ShowWindowCmd, ShowWindowState, StringExpr,
    WinVerField,
};
pub use crate::ir::program::{
    callback_name, detect_callback_kind, CtlColorsIr, DatablockAsset, DatablockSource,
    DirVerifyMode, FunctionIr, InstallerIr, LicenseForceSelection, PageIr, PageKind, PluginSpec,
    ProgramIr, SectionIr,
};
pub use crate::ir::resource::{
    AddResourceMode, BrandingImageSpec, ExtraIconSpec, LayoutUnit, LicenseData,
    ManifestCustomAppend, ManifestSpec, ResourceConfig, ResourcePatch, ResourcePatchData,
    ResourcePatchId, SupportedOsSpec, UiDialogOverride, UiDialogTarget, VersionInfoSpec,
    VersionKeyEntry,
};
pub use crate::ir::variable::{
    is_shell_constant, BuiltinVar, UserVarDecl, VarRef, VarScope, VariableTable, MAX_USER_VARS,
    SHELL_CONSTANT_NAMES,
};
