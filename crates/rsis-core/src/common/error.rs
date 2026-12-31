//! Shared zero-`thiserror` error type for RSIS containers, manifests, and VM bytecode.

use std::fmt;

/// Errors returned when decoding or validating RSIS containers (`RSISPAK`), manifests, or VM modules.
///
/// Implements [`fmt::Display`] and [`std::error::Error`] manually without `thiserror` or heap
/// formatting allocations so `default-features = false` stub builds stay minimal.
#[derive(Debug)]
pub enum ContainerError {
    /// Input slice or stream ended before the required number of bytes were available.
    BufferTooShort { expected: usize, actual: usize },
    /// Container or section magic bytes did not match.
    InvalidMagic,
    /// Unsupported binary format version.
    UnsupportedVersion(u16),
    /// Unknown or unsupported compression codec identifier.
    UnsupportedCodec(u8),
    /// Header or payload flags contain unknown bits or conflicting combinations.
    InvalidFlags(u32),
    /// Cryptographic integrity check (header or body SHA-256) failed.
    IntegrityFailed(&'static str),
    /// Underlying cryptographic provider (e.g. Win32 CNG SHA-256) failed.
    CryptoFailed(&'static str),
    /// Byte sequence is not valid UTF-8.
    InvalidUtf8,
    /// Discriminant does not correspond to any valid enum variant.
    InvalidEnum { kind: &'static str, value: u32 },
    /// A decoded length or element count exceeded the hard safety cap.
    LimitExceeded { kind: &'static str, limit: usize },
    /// Structural layout invariant violated (e.g. offset/size mismatch).
    InvalidLayout(&'static str),
    /// Underlying I/O error.
    Io(std::io::Error),
}

/// Compatibility alias for [`ContainerError`].
pub type FormatError = ContainerError;

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort { expected, actual } => {
                write!(f, "buffer too short: expected {expected} bytes, got {actual}")
            }
            Self::InvalidMagic => f.write_str("invalid RSIS container magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported RSIS format version {v}"),
            Self::UnsupportedCodec(c) => write!(f, "unsupported compression codec {c}"),
            Self::InvalidFlags(flags) => write!(f, "invalid RSIS flags 0x{flags:08X}"),
            Self::IntegrityFailed(what) => write!(f, "integrity check failed: {what}"),
            Self::CryptoFailed(what) => write!(f, "cryptographic provider failed: {what}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 string"),
            Self::InvalidEnum { kind, value } => {
                write!(f, "invalid {kind} discriminant: {value}")
            }
            Self::LimitExceeded { kind, limit } => {
                write!(f, "{kind} exceeds maximum limit ({limit})")
            }
            Self::InvalidLayout(reason) => write!(f, "invalid container layout: {reason}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for ContainerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ContainerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
