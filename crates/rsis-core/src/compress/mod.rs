//! RSIS compression codecs (`none`, `zstd`, `lzma`) and 64-bit stream framing.
//!
//! Supported codecs:
//! - [`CompressionMethod::None`] (`0`): uncompressed pass-through
//! - [`CompressionMethod::Zstd`] (`1`, default): pure-Rust Zstandard (`mzstd`)
//! - [`CompressionMethod::Lzma`] (`2`): raw LZMA1 with 5-byte `[props, dict_size_le32]` header and end marker
//!
//! Implements both 64-bit non-solid (`NonSolidWriter` / `NonSolidReader`) and 64-bit solid
//! (`SolidStreamWriter` / `SolidStreamReader`) framing with strict decompression caps.

pub mod error;
pub mod framing;
#[cfg(feature = "codec-lzma")]
pub mod lzma;
#[cfg(feature = "codec-zstd")]
pub mod zstd;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

pub use error::{CompressError, CompressErrorDetail, Result};
#[cfg(feature = "encode")]
pub use framing::{
    compress_chunk, compress_chunk_with_policy, compress_raw, NonSolidWriter, SolidStreamWriter,
    StreamEncoder,
};
pub use framing::{
    decompress_chunk, decompress_chunk_to_writer, decompress_chunk_with_consumed, decompress_raw,
    parse_chunk_header, ChunkCompressPolicy, ChunkHeader, NonSolidReader, SolidStreamReader,
    StreamDecoder, CHUNK_HEADER_SIZE, CHUNK_LEN_MASK_64, COMPRESSED_FLAG_64, MAX_CHUNK_LEN,
    MAX_STREAM_CHUNK_LEN,
};

/// Default Zstandard compression level (`3`).
pub const DEFAULT_ZSTD_LEVEL: u32 = 3;

/// Default LZMA compression level (`9`).
pub const DEFAULT_LZMA_LEVEL: u32 = 9;

/// Default compression level used by [`CompressOptions::default`] (`Zstd` level `3`).
pub const DEFAULT_COMPRESSION_LEVEL: u32 = DEFAULT_ZSTD_LEVEL;

/// Default LZMA dictionary size (`8 MiB` = `1 << 23`).
pub const DEFAULT_DICT_SIZE: u32 = 1 << 23;

/// RSIS compression algorithm selection.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CompressionMethod {
    /// No compression (raw uncompressed data).
    None = 0,
    /// Zstandard compression (RSIS default).
    #[default]
    Zstd = 1,
    /// Raw LZMA1 with 5-byte properties header (`[props, dict_size_le32]`) and end marker.
    Lzma = 2,
}

impl CompressionMethod {
    /// Canonical lowercase name (`"none"`, `"zstd"`, `"lzma"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zstd => "zstd",
            Self::Lzma => "lzma",
        }
    }

    /// Numeric codec identifier stored in `RsisPakHeader::codec`.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decode a numeric codec identifier from `RsisPakHeader::codec`.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Zstd),
            2 => Some(Self::Lzma),
            _ => None,
        }
    }
}

/// Configuration for RSIS compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CompressOptions {
    /// Compression algorithm.
    pub method: CompressionMethod,
    /// Compression level (`1..=22` for Zstd, `0..=9` for LZMA).
    pub level: u32,
    /// LZMA dictionary size in bytes (default `8 MiB` = `1 << 23`).
    pub dict_size: u32,
}

impl Default for CompressOptions {
    fn default() -> Self {
        Self {
            method: CompressionMethod::Zstd,
            level: DEFAULT_ZSTD_LEVEL,
            dict_size: DEFAULT_DICT_SIZE,
        }
    }
}

impl CompressOptions {
    /// Create options for `method` with sensible defaults.
    pub const fn new(method: CompressionMethod) -> Self {
        let level = match method {
            CompressionMethod::None => 0,
            CompressionMethod::Zstd => DEFAULT_ZSTD_LEVEL,
            CompressionMethod::Lzma => DEFAULT_LZMA_LEVEL,
        };
        Self {
            method,
            level,
            dict_size: DEFAULT_DICT_SIZE,
        }
    }

    /// Create options for uncompressed output.
    pub const fn none() -> Self {
        Self::new(CompressionMethod::None)
    }

    /// Create options for Zstandard with the given level (`1..=22`).
    pub const fn zstd(level: u32) -> Self {
        Self {
            method: CompressionMethod::Zstd,
            level,
            dict_size: DEFAULT_DICT_SIZE,
        }
    }

    /// Create options for raw LZMA1 with the given level (`0..=9`) and dictionary size in bytes.
    pub const fn lzma(level: u32, dict_size: u32) -> Self {
        Self {
            method: CompressionMethod::Lzma,
            level,
            dict_size,
        }
    }

    /// Return a copy with an updated compression level.
    pub const fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    /// Return a copy with an updated LZMA dictionary size in bytes.
    pub const fn with_dict_size(mut self, dict_size: u32) -> Self {
        self.dict_size = dict_size;
        self
    }
}
