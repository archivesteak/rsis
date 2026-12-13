//! Exact NSIS custom BZip2 codec.
//!
//! Mirrors `Source/cbzip2.h` and `Source/bzip2/{bzlib.h, bzlib.c, blocksort.c, compress.c, decompress.c, huffman.c}`.
//!
//! Key wire-format differences from standard `BZh` bzip2:
//! - No `"BZh<level>"` stream header.
//! - Block header is a single byte `0x31` (instead of 6-byte `0x314159265359`).
//! - End-of-stream marker is a single byte `0x17` (instead of 6-byte `0x177245385090`).
//! - No per-block 32-bit CRC, no combined 32-bit stream CRC, and no 1-bit `blockRandomised` flag.
//! - Multi-block streams maintain bit-level continuity across block boundaries (no inter-block byte alignment).

#[cfg(feature = "encode")]
mod blocksort;
#[cfg(feature = "encode")]
mod compress;
mod decompress;
mod huffman;

#[cfg(feature = "encode")]
pub use compress::{compress, Bzip2Writer};
pub use decompress::{decompress, Bzip2Reader};

/// Single-byte NSIS BZip2 block header marker (`0x31`).
pub const BLOCK_MARKER: u8 = 0x31;

/// Single-byte NSIS BZip2 end-of-stream marker (`0x17`).
pub const EOS_MARKER: u8 = 0x17;

/// Maximum Huffman alphabet size (`256 + RUNA/RUNB/EOB - 1 = 258`).
pub(crate) const MAX_ALPHA_SIZE: usize = 258;

/// Maximum decode table length array bound (bzip2 `BZ_MAX_CODE_LEN`).
pub(crate) const MAX_CODE_LEN: usize = 23;

/// Maximum Huffman code bit length allowed by bzip2.
pub(crate) const MAX_HUFFMAN_LEN: usize = 20;

/// RLE2 zero-run symbol A.
pub(crate) const RUNA: u16 = 0;

/// RLE2 zero-run symbol B.
pub(crate) const RUNB: u16 = 1;

/// Maximum number of Huffman coding table groups per block.
pub(crate) const N_GROUPS: usize = 6;

/// Number of MTF symbols per selector group.
pub(crate) const G_SIZE: usize = 50;

/// Number of table-refinement iterations in `sendMTFValues`.
#[cfg(feature = "encode")]
pub(crate) const N_ITERS: usize = 4;

/// Maximum block size supported by NSIS (`NSIS_COMPRESS_BZIP2_LEVEL * 100_000 = 900_000`).
pub(crate) const MAX_BLOCK_SIZE: usize = 900_000;

/// Maximum number of selectors per block (`BZ_MAX_SELECTORS = 2 + 900_000 / 50 = 18_002`).
pub(crate) const MAX_SELECTORS: usize = 2 + (MAX_BLOCK_SIZE / G_SIZE);
