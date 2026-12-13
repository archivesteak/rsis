//! Error types for NSIS compression and decompression.

use thiserror::Error;

/// Errors that can occur during NSIS compression, decompression, or stream framing.
#[derive(Debug, Error)]
pub enum CompressError {
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Corrupted or invalid compressed stream data.
    #[error("invalid compressed data: {0}")]
    InvalidData(String),

    /// Invalid codec or container header.
    #[error("invalid header: {0}")]
    InvalidHeader(String),

    /// Input stream ended unexpectedly before completion.
    #[error("unexpected end of compressed stream")]
    UnexpectedEof,

    /// Invalid compression parameter (e.g., dictionary size).
    #[error("invalid compression parameter: {0}")]
    InvalidParameter(String),

    /// Chunk or entry size exceeds the 31-bit NSIS framing limit (`0x7FFF_FFFF`).
    #[error("size overflow: {0}")]
    SizeOverflow(String),
}

/// Result alias for `rsis-compress` operations.
pub type Result<T> = std::result::Result<T, CompressError>;
