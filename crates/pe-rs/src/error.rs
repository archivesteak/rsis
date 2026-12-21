use thiserror::Error;

/// Error type for PE parsing, resource editing, and binary asset manipulation.
#[derive(Debug, Error)]
pub enum PeError {
    #[error("PE file contains invalid DOS signature (expected 'MZ')")]
    InvalidDosSignature,

    #[error("PE file missing valid NT signature (expected 'PE\\0\\0')")]
    InvalidNtSignature,

    #[error("unsupported PE optional header magic: 0x{0:04X}")]
    UnsupportedPeMagic(u16),

    #[error("truncated data while reading {context} at offset 0x{offset:X} (needed {needed} bytes, available {available})")]
    TruncatedData {
        context: &'static str,
        offset: usize,
        needed: usize,
        available: usize,
    },

    #[error("invalid offset while reading {context}: 0x{offset:X}")]
    InvalidOffset {
        context: &'static str,
        offset: usize,
    },

    #[error("invalid PE alignment value for {field}: {value}")]
    InvalidAlignment { field: &'static str, value: u32 },

    #[error("PE file does not contain a valid resource section")]
    NoResourceSection,

    #[error("invalid resource section structure: {0}")]
    InvalidResourceSection(String),

    #[error("resource not found: type={res_type}, name={name}, lang={lang}")]
    ResourceNotFound {
        res_type: String,
        name: String,
        lang: u16,
    },

    #[error("PE section not found: {0}")]
    SectionNotFound(String),

    #[error("invalid dialog template: {0}")]
    InvalidDialogTemplate(String),

    #[error("required control {item_id} not found in dialog {dialog_id}")]
    MissingDialogItem { dialog_id: u16, item_id: u16 },

    #[error("invalid icon data: {0}")]
    InvalidIcon(String),

    #[error("invalid bitmap data: {0}")]
    InvalidBitmap(String),

    #[error("invalid version format '{0}' (expected X.X.X.X)")]
    InvalidVersionFormat(String),

    #[error("version info key '{key}' is already defined for language {lang_id}")]
    DuplicateVersionKey { lang_id: u16, key: String },

    #[error("invalid manifest parameter: {0}")]
    InvalidManifestParameter(String),

    #[error("PE file does not contain an export directory")]
    NoExportDirectory,

    #[error("invalid export directory: {0}")]
    InvalidExportDirectory(String),

    #[error("string encoding error: {0}")]
    EncodingError(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, PeError>;
