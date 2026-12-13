//! Exact NSIS v3.12 compression codecs and stream framing.
//!
//! Supports all four NSIS compression methods with exact wire compatibility:
//! - [`CompressionMethod::None`]: uncompressed pass-through
//! - [`CompressionMethod::Zlib`]: raw DEFLATE (`-MAX_WBITS`, no zlib header, no Adler32 trailer)
//! - [`CompressionMethod::Bzip2`]: NSIS custom BZip2 (no `"BZh"` header, 1-byte `0x31`/`0x17` markers, no CRCs)
//! - [`CompressionMethod::Lzma`]: raw LZMA1 with 5-byte `[props, dict_size_le32]` header and end-of-stream marker
//!
//! Also implements both non-solid (`NonSolidWriter` / `NonSolidReader`) and solid
//! (`SolidStreamWriter` / `SolidStreamReader`) NSIS header & datablock stream framing.

#[cfg(feature = "codec-bzip2")]
pub mod bzip2;
pub mod error;
pub mod framing;
#[cfg(feature = "codec-lzma")]
pub mod lzma;
#[cfg(feature = "codec-zlib")]
pub mod zlib;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

pub use error::{CompressError, Result};
#[cfg(feature = "encode")]
pub use framing::{
    compress_chunk, compress_chunk_with_policy, compress_nsis_payload, compress_raw,
    NonSolidWriter, NsisEncoder, SolidStreamWriter,
};
pub use framing::{
    decompress_chunk, decompress_chunk_with_consumed, decompress_nsis_payload, decompress_raw,
    parse_chunk_header, ChunkCompressPolicy, ChunkHeader, DatablockEntry, NonSolidReader,
    NsisDecoder, NsisPayload, SolidStreamReader, CHUNK_SIZE_MASK, COMPRESSED_FLAG,
};

/// NSIS default compression level (`SetCompressionLevel 9`).
pub const DEFAULT_COMPRESSION_LEVEL: u32 = 9;

/// NSIS default LZMA dictionary size (`SetCompressorDictSize 8` -> 8 MiB).
pub const DEFAULT_DICT_SIZE: u32 = 1 << 23;

/// NSIS compression algorithm selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CompressionMethod {
    /// No compression (raw uncompressed data).
    None,
    /// Raw DEFLATE (`-MAX_WBITS`, NSIS default).
    #[default]
    Zlib,
    /// NSIS custom BZip2 (no `"BZh"` header, single-byte `0x31`/`0x17` markers, no CRCs).
    Bzip2,
    /// Raw LZMA1 with 5-byte NSIS properties header (`[props, dict_size_le32]`) and end marker.
    Lzma,
}

impl CompressionMethod {
    /// Canonical NSIS name for this compression method (`"none"`, `"zlib"`, `"bzip2"`, `"lzma"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zlib => "zlib",
            Self::Bzip2 => "bzip2",
            Self::Lzma => "lzma",
        }
    }
}

/// Configuration for NSIS compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CompressOptions {
    /// Compression algorithm.
    pub method: CompressionMethod,
    /// Compression level `0..=9` (NSIS default: `9`).
    pub level: u32,
    /// LZMA dictionary size in bytes (NSIS default: `8 MiB` = `1 << 23`).
    pub dict_size: u32,
}

impl Default for CompressOptions {
    fn default() -> Self {
        Self {
            method: CompressionMethod::Zlib,
            level: DEFAULT_COMPRESSION_LEVEL,
            dict_size: DEFAULT_DICT_SIZE,
        }
    }
}

impl CompressOptions {
    /// Create options for `method` with NSIS defaults (`level = 9`, `dict_size = 8 MiB`).
    pub const fn new(method: CompressionMethod) -> Self {
        Self {
            method,
            level: DEFAULT_COMPRESSION_LEVEL,
            dict_size: DEFAULT_DICT_SIZE,
        }
    }

    /// Create options for uncompressed output.
    pub const fn none() -> Self {
        Self::new(CompressionMethod::None)
    }

    /// Create options for NSIS raw DEFLATE (`zlib`) with the given level (`0..=9`).
    pub const fn zlib(level: u32) -> Self {
        Self {
            method: CompressionMethod::Zlib,
            level,
            dict_size: DEFAULT_DICT_SIZE,
        }
    }

    /// Create options for NSIS custom BZip2 with the given level (`1..=9`).
    pub const fn bzip2(level: u32) -> Self {
        Self {
            method: CompressionMethod::Bzip2,
            level,
            dict_size: DEFAULT_DICT_SIZE,
        }
    }

    /// Create options for NSIS raw LZMA1 with the given level (`0..=9`) and dictionary size in bytes.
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
