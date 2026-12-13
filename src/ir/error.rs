//! Structured error types for `rsis::ir` validation, serialization, and frontends.

use std::path::PathBuf;

use thiserror::Error;

/// Errors produced when constructing, loading, saving, or validating an [`crate::ir::InstallerIr`].
#[derive(Debug, Error)]
pub enum IrError {
    /// `config.out_file` is empty.
    #[error("installer output file path (`config.out_file`) must not be empty")]
    EmptyOutFile,

    /// 64-bit targets (`TargetArch::X64`) require Unicode mode (`config.unicode = true`).
    #[error("ANSI mode (`unicode = false`) is not supported for 64-bit target architecture")]
    AnsiNotSupportedOnArch,

    /// Compression level must be in `0..=9`.
    #[error("invalid compression level {0} (expected 0..=9)")]
    InvalidCompressionLevel(u32),

    /// LZMA dictionary size must be at least 1 MiB.
    #[error("invalid compressor dictionary size {0} MiB (expected >= 1)")]
    InvalidDictSize(u32),

    /// Language catalog validation failed (for example, Unicode-only language in ANSI mode).
    #[error("invalid language catalog: {0}")]
    InvalidLanguageCatalog(#[from] crate::lang::LangError),

    /// Version information or manifest configuration failed `rsis::pe` validation.
    #[error("invalid PE resource specification: {0}")]
    InvalidPeSpec(#[from] crate::pe::PeError),

    /// A `LicenseData::LangString` reference was not defined in `languages`.
    #[error("undefined license LangString '{name}'")]
    InvalidLicenseLangString { name: String },

    /// Variable declaration error (empty, collides with built-in, duplicate, or overflow).
    #[error("invalid variable declaration '{name}': {reason}")]
    InvalidVariableDecl { name: String, reason: String },

    /// Reference to an undeclared user variable.
    #[error("undeclared variable '{name}' referenced in {context}")]
    InvalidVariable { name: String, context: String },

    /// Reference to a label that does not exist in the current scope (or global labels).
    #[error("undefined label '{label}' referenced in {context}")]
    InvalidLabel { label: String, context: String },

    /// Duplicate label definition in the same scope (or duplicate global `.label`).
    #[error("duplicate label '{label}' in {context}")]
    DuplicateLabel { label: String, context: String },

    /// Reference to an undefined function in the current program.
    #[error("undefined function '{function}' referenced in {context}")]
    InvalidFunction { function: String, context: String },

    /// Reference to a section index or symbolic section ID that does not exist.
    #[error("invalid section reference '{section}' in {context}")]
    InvalidSection { section: String, context: String },

    /// Duplicate symbolic section ID within a program.
    #[error("duplicate section id '{id}' in {program}")]
    DuplicateSectionId { id: String, program: String },

    /// Section flags contain an invalid combination (e.g., both `SF_SECGRP` and `SF_SECGRPEND`).
    #[error("invalid section configuration for section #{index} ('{name}') in {program}: {reason}")]
    InvalidSectionConfig {
        program: String,
        index: usize,
        name: String,
        reason: String,
    },

    /// `SF_SECGRP` / `SF_SECGRPEND` nesting is unbalanced.
    #[error("unbalanced section group nesting in {program}: {reason}")]
    UnbalancedSectionGroup { program: String, reason: String },

    /// More than `NSIS_MAX_INST_TYPES` (32) install types were defined.
    #[error("too many install types in {program}: {count} (maximum is {max})")]
    TooManyInstTypes {
        program: String,
        count: usize,
        max: usize,
    },

    /// Out-of-bounds `DatablockRef` index.
    #[error("invalid datablock asset reference #{index} in {context} (datablock has {len} assets)")]
    InvalidDatablockAsset {
        index: usize,
        len: usize,
        context: String,
    },

    /// Out-of-bounds `ctl_colors` index referenced by `SetCtlColors`.
    #[error("invalid CtlColors reference #{index} in {context} (program has {len} CtlColors entries)")]
    InvalidCtlColors {
        index: usize,
        len: usize,
        context: String,
    },

    /// Unicode-only opcode (`EW_FPUTWS` / `EW_FGETWS`) used in an ANSI installer.
    #[error("opcode {opcode} in {context} requires Unicode mode (`config.unicode = true`)")]
    UnicodeOnlyOpcodeInAnsi {
        opcode: &'static str,
        context: String,
    },

    /// 64-bit-only operation (`Int64Cmp` / `Int64Fmt`) used on a 32-bit target.
    #[error("64-bit instruction in {context} requires a 64-bit target (`TargetArch::X64`)")]
    Require64BitTarget { context: String },

    /// `WriteUninstaller` cannot be emitted inside the uninstaller program itself.
    #[error("WriteUninstaller is only valid in the installer program, not in {context}")]
    WriteUninstallerInUninstaller { context: String },

    /// `WriteUninstaller` was used in the installer, but `InstallerIr::uninstall` is `None`.
    #[error("WriteUninstaller is used in {context}, but no uninstaller program (`uninstall`) is defined")]
    MissingUninstallerProgram { context: String },

    /// Shortcut icon index exceeds `CS_II_MAX` (`0xFFF` = 4095).
    #[error("shortcut icon index {index} in {context} exceeds NSIS maximum ({max})")]
    InvalidShortcutIconIndex {
        index: u16,
        max: u32,
        context: String,
    },

    /// Invalid page configuration.
    #[error("invalid page #{index} in {program}: {reason}")]
    InvalidPageConfig {
        program: String,
        index: usize,
        reason: String,
    },

    /// Filesystem I/O error.
    #[error("I/O error for '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization or deserialization error.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Frontend-specific or unsupported operation error.
    #[error("frontend error: {0}")]
    Frontend(String),
}
