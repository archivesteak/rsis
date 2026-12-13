//! Error types for NSIS compression and decompression.

use std::fmt;

use super::CompressionMethod;

/// Errors that can occur during NSIS compression, decompression, or stream framing.
#[derive(Debug)]
pub enum CompressError {
    /// Underlying I/O error.
    Io(std::io::Error),

    /// Corrupted or invalid compressed stream data.
    InvalidData(String),

    /// Invalid codec or container header.
    InvalidHeader(String),

    /// Input stream ended unexpectedly before completion.
    UnexpectedEof,

    /// Invalid compression parameter (e.g., dictionary size).
    InvalidParameter(String),

    /// Chunk or entry size exceeds the 31-bit NSIS framing limit (`0x7FFF_FFFF`).
    SizeOverflow(String),

    /// Requested compression codec is not compiled into this build.
    UnsupportedMethod(CompressionMethod),
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidData(msg) => write!(f, "invalid compressed data: {msg}"),
            Self::InvalidHeader(msg) => write!(f, "invalid header: {msg}"),
            Self::UnexpectedEof => f.write_str("unexpected end of compressed stream"),
            Self::InvalidParameter(msg) => write!(f, "invalid compression parameter: {msg}"),
            Self::SizeOverflow(msg) => write!(f, "size overflow: {msg}"),
            Self::UnsupportedMethod(m) => {
                write!(f, "compression method '{}' is not enabled in this build", m.as_str())
            }
        }
    }
}

impl std::error::Error for CompressError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CompressError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Maps an [`std::io::Error`] returned while reading from a compressed stream into a
/// structured [`CompressError`].
pub(crate) fn map_read_error(err: std::io::Error) -> CompressError {
    match err.kind() {
        std::io::ErrorKind::UnexpectedEof => CompressError::UnexpectedEof,
        std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput => {
            CompressError::InvalidData(err.to_string())
        }
        _ => CompressError::Io(err),
    }
}

/// Result alias for compression operations.
pub type Result<T> = std::result::Result<T, CompressError>;
