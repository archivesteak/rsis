//! Error types for RSIS compression, decompression, and 64-bit stream framing.

use std::fmt;

use super::CompressionMethod;

/// Detail payload carried by diagnostic [`CompressError`] variants.
///
/// Encoder builds carry dynamically-formatted [`String`] messages, while lean `stub-core`
/// builds (without `encode`) carry static `&'static str` literals to keep `core::fmt` formatting
/// machinery and `String` drop glue out of Win32 stubs.
#[cfg(feature = "encode")]
pub type CompressErrorDetail = String;
#[cfg(not(feature = "encode"))]
pub type CompressErrorDetail = &'static str;

/// Errors that can occur during compression, decompression, or stream framing.
#[derive(Debug)]
pub enum CompressError {
    /// Underlying I/O error.
    Io(std::io::Error),

    /// Corrupted or invalid compressed stream data.
    InvalidData(CompressErrorDetail),

    /// Invalid codec or container header.
    InvalidHeader(CompressErrorDetail),

    /// Input stream ended unexpectedly before completion.
    UnexpectedEof,

    /// Invalid compression parameter (e.g., dictionary size).
    InvalidParameter(CompressErrorDetail),

    /// Chunk or entry size exceeds the configured framing limit.
    SizeOverflow(CompressErrorDetail),

    /// Requested compression codec is not compiled into this build.
    UnsupportedMethod(CompressionMethod),
}

impl CompressError {
    #[inline]
    pub(crate) fn invalid_data(msg: &'static str) -> Self {
        #[cfg(feature = "encode")]
        {
            Self::InvalidData(msg.to_owned())
        }
        #[cfg(not(feature = "encode"))]
        {
            Self::InvalidData(msg)
        }
    }

    #[inline]
    pub(crate) fn invalid_header(msg: &'static str) -> Self {
        #[cfg(feature = "encode")]
        {
            Self::InvalidHeader(msg.to_owned())
        }
        #[cfg(not(feature = "encode"))]
        {
            Self::InvalidHeader(msg)
        }
    }

    #[inline]
    pub(crate) fn size_overflow(msg: &'static str) -> Self {
        #[cfg(feature = "encode")]
        {
            Self::SizeOverflow(msg.to_owned())
        }
        #[cfg(not(feature = "encode"))]
        {
            Self::SizeOverflow(msg)
        }
    }
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(feature = "encode")]
        {
            match self {
                Self::Io(e) => write!(f, "I/O error: {e}"),
                Self::InvalidData(msg) => write!(f, "invalid compressed data: {msg}"),
                Self::InvalidHeader(msg) => write!(f, "invalid header: {msg}"),
                Self::UnexpectedEof => f.write_str("unexpected end of compressed stream"),
                Self::InvalidParameter(msg) => write!(f, "invalid compression parameter: {msg}"),
                Self::SizeOverflow(msg) => write!(f, "size overflow: {msg}"),
                Self::UnsupportedMethod(m) => {
                    write!(
                        f,
                        "compression method '{}' is not enabled in this build",
                        m.as_str()
                    )
                }
            }
        }
        #[cfg(not(feature = "encode"))]
        {
            match self {
                Self::Io(_) => f.write_str("I/O error"),
                Self::InvalidData(msg) => f.write_str(msg),
                Self::InvalidHeader(msg) => f.write_str(msg),
                Self::UnexpectedEof => f.write_str("unexpected end of compressed stream"),
                Self::InvalidParameter(msg) => f.write_str(msg),
                Self::SizeOverflow(msg) => f.write_str(msg),
                Self::UnsupportedMethod(_) => f.write_str("unsupported compression method"),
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
            #[cfg(feature = "encode")]
            {
                CompressError::InvalidData(err.to_string())
            }
            #[cfg(not(feature = "encode"))]
            {
                CompressError::InvalidData("invalid compressed data")
            }
        }
        _ => CompressError::Io(err),
    }
}

/// Result alias for compression operations.
pub type Result<T> = std::result::Result<T, CompressError>;
