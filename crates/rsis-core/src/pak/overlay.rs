//! `RSISPAK` v1 container header, asset table, uncompressed TLV header metadata, overlay scanner,
//! and streaming SHA-256 verification.
//!
//! Zero `serde` / `sha2` / `thiserror` dependency with `default-features = false`: callers supply
//! any fallible [`Sha256Sink`] implementation (e.g. Win32 CNG `BCryptCreateHash` in `rsis-stub`,
//! or [`RustSha256`] when the `sha2` feature is enabled).

use std::hint::black_box;
use std::io::{self, Read, Seek, SeekFrom};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::common::{ContainerError, CursorReader, CursorWriter, TLV_FLAG_CRITICAL};
use crate::compress::CompressionMethod;
use crate::identity::RsisAppIdentity;

/// Exact serialized byte size of [`RsisPakHeader`] (`128` bytes).
pub const RSISPAK_HEADER_SIZE: usize = 128;

/// Byte length of the signed header prefix hashed into `header_sha256` (`0x00..0x60` = `96` bytes).
pub const RSISPAK_HEADER_HASHED_LEN: usize = 0x60;

/// Current `RSISPAK` binary container format version (`1`).
pub const RSISPAK_VERSION: u16 = 1;

/// Required alignment (in bytes) of the `RSISPAK` overlay within an installer executable (`512`).
pub const OVERLAY_ALIGNMENT: u64 = 512;

/// Maximum permitted uncompressed manifest byte size (`64 MiB`).
pub const MAX_MANIFEST_LEN: u32 = 64 * 1024 * 1024;

/// Maximum permitted uncompressed pre-manifest TLV metadata section size (`1 MiB`).
pub const MAX_METADATA_LEN: u32 = 1024 * 1024;

/// TLV tag carrying a build-time signed [`RsisAppIdentity`] in the uncompressed header metadata block.
pub const PAK_META_TAG_IDENTITY: [u8; 4] = *b"RSID";

/// Maximum permitted asset table entries (`4_000_000`).
pub const MAX_ASSET_COUNT: u32 = 4_000_000;

/// Exact serialized byte size of a single [`AssetLocation`] entry (`16` bytes).
pub const ASSET_LOCATION_SIZE: usize = 16;

// `RsisPakHeader::flags` bitmask constants.
pub const FLAG_UNINSTALLER: u32 = 1 << 0;
pub const FLAG_SILENT: u32 = 1 << 1;
pub const FLAG_SOLID: u32 = 1 << 2;
pub const FLAG_FORCE_INTEGRITY: u32 = 1 << 3;
pub const FLAG_NO_INTEGRITY: u32 = 1 << 4;
pub const FLAG_MANIFEST_COMPRESSED: u32 = 1 << 5;
/// Signals an uncompressed TLV header metadata section of `metadata_len` bytes immediately
/// following the 128-byte header (covered by `body_sha256`, before the compressed manifest or
/// solid stream), enabling O(1), codec-agnostic, VM-agnostic identity inspection.
pub const FLAG_HAS_METADATA_TLV: u32 = 1 << 6;

/// Bitmask of all valid `RSISPAK` v1 flags (`0x007F`).
pub const KNOWN_FLAGS_MASK: u32 = FLAG_UNINSTALLER
    | FLAG_SILENT
    | FLAG_SOLID
    | FLAG_FORCE_INTEGRITY
    | FLAG_NO_INTEGRITY
    | FLAG_MANIFEST_COMPRESSED
    | FLAG_HAS_METADATA_TLV;

/// XOR key used to obfuscate `"RSISPAK\0"` in binary `.rdata` so the stub executable never
/// contains a literal magic signature that could false-match during overlay scanning.
const MAGIC_XOR_KEY: u8 = 0x5A;
#[allow(clippy::identity_op)]
const MAGIC_OBFUSCATED: [u8; 8] = [
    b'R' ^ MAGIC_XOR_KEY,
    b'S' ^ MAGIC_XOR_KEY,
    b'I' ^ MAGIC_XOR_KEY,
    b'S' ^ MAGIC_XOR_KEY,
    b'P' ^ MAGIC_XOR_KEY,
    b'A' ^ MAGIC_XOR_KEY,
    b'K' ^ MAGIC_XOR_KEY,
    0x00 ^ MAGIC_XOR_KEY,
];

/// Reconstruct the 8-byte `"RSISPAK\0"` magic at runtime without embedding literal magic bytes
/// in `.rdata`.
#[inline]
pub fn container_magic() -> [u8; 8] {
    let key = black_box(MAGIC_XOR_KEY);
    let mut out = [0u8; 8];
    for (dst, &src) in out.iter_mut().zip(MAGIC_OBFUSCATED.iter()) {
        *dst = src ^ key;
    }
    out
}

/// Returns `true` if `candidate` matches the 8-byte `RSISPAK\0` magic (without embedding the
/// literal magic in `.rdata`).
#[inline]
pub fn is_valid_magic(candidate: &[u8; 8]) -> bool {
    let key = black_box(MAGIC_XOR_KEY);
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= (candidate[i] ^ key) ^ MAGIC_OBFUSCATED[i];
    }
    diff == 0
}

/// Align `value` up to the next multiple of [`OVERLAY_ALIGNMENT`] (`512`).
#[inline]
pub const fn align_up_512(value: u64) -> Option<u64> {
    let mask = OVERLAY_ALIGNMENT - 1;
    match value.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Pluggable fallible streaming SHA-256 sink.
///
/// Host builds may use [`RustSha256`] (`feature = "sha2"`), while Win32 stubs implement this
/// trait over `bcrypt.dll` (`BCryptCreateHash` / `BCryptHashData` / `BCryptFinishHash`) and
/// propagate OS crypto failures directly via [`ContainerError::CryptoFailed`].
pub trait Sha256Sink: Sized {
    /// Feed `data` into the running SHA-256 digest.
    fn update(&mut self, data: &[u8]) -> Result<(), ContainerError>;
    /// Finalize and return the 32-byte SHA-256 digest.
    fn finalize(self) -> Result<[u8; 32], ContainerError>;
}

/// `sha2::Sha256`-backed [`Sha256Sink`] implementation for host compiler and test builds.
#[cfg(feature = "sha2")]
#[derive(Debug, Clone, Default)]
pub struct RustSha256(sha2::Sha256);

#[cfg(feature = "sha2")]
impl RustSha256 {
    /// Create a fresh SHA-256 hasher.
    #[inline]
    pub fn new() -> Self {
        use sha2::Digest;
        Self(sha2::Sha256::new())
    }
}

#[cfg(feature = "sha2")]
impl Sha256Sink for RustSha256 {
    #[inline]
    fn update(&mut self, data: &[u8]) -> Result<(), ContainerError> {
        use sha2::Digest;
        self.0.update(data);
        Ok(())
    }

    #[inline]
    fn finalize(self) -> Result<[u8; 32], ContainerError> {
        use sha2::Digest;
        Ok(self.0.finalize().into())
    }
}

/// Fixed 128-byte little-endian `RSISPAK` v1 container header.
///
/// Layout:
/// - `0x00..0x08`: `magic` (`"RSISPAK\0"`)
/// - `0x08..0x0A`: `version` (`1`)
/// - `0x0A..0x0C`: `header_size` (`128`)
/// - `0x0C..0x10`: `flags` (`FLAG_*`, masked by `0x003F`)
/// - `0x10..0x11`: `codec` (`0`=none, `1`=zstd, `2`=lzma)
/// - `0x11..0x12`: `reserved_u8` (`0`)
/// - `0x12..0x14`: `reserved_u16` (`0`)
/// - `0x14..0x18`: `manifest_uncompressed_len` (`1..=64 MiB`)
/// - `0x18..0x20`: `overlay_size` (`>= 128`)
/// - `0x20..0x28`: `manifest_stored_len` (`0` when `FLAG_SOLID` is set)
/// - `0x28..0x30`: `asset_table_offset` (relative to overlay start; `asset_table_offset + asset_count * 16 == overlay_size`)
/// - `0x30..0x34`: `asset_count`
/// - `0x34..0x38`: `metadata_len` (`0` unless `FLAG_HAS_METADATA_TLV` is set; byte length of uncompressed pre-manifest TLV block)
/// - `0x38..0x40`: `uncompressed_total_size`
/// - `0x40..0x60`: `body_sha256` (`SHA-256(exe[overlay_offset + 128 .. overlay_offset + overlay_size])`)
/// - `0x60..0x80`: `header_sha256` (`SHA-256(header[0x00..0x60])`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct RsisPakHeader {
    pub version: u16,
    pub header_size: u16,
    pub flags: u32,
    pub codec: CompressionMethod,
    pub manifest_uncompressed_len: u32,
    pub overlay_size: u64,
    pub manifest_stored_len: u64,
    pub asset_table_offset: u64,
    pub asset_count: u32,
    #[cfg_attr(feature = "serde", serde(default))]
    pub metadata_len: u32,
    pub uncompressed_total_size: u64,
    pub body_sha256: [u8; 32],
    pub header_sha256: [u8; 32],
}

impl RsisPakHeader {
    /// Returns `true` if `FLAG_UNINSTALLER` is set.
    #[inline]
    pub const fn is_uninstaller(&self) -> bool {
        (self.flags & FLAG_UNINSTALLER) != 0
    }

    /// Returns `true` if `FLAG_SILENT` is set.
    #[inline]
    pub const fn is_silent(&self) -> bool {
        (self.flags & FLAG_SILENT) != 0
    }

    /// Returns `true` if `FLAG_SOLID` is set.
    #[inline]
    pub const fn is_solid(&self) -> bool {
        (self.flags & FLAG_SOLID) != 0
    }

    /// Returns `true` if `FLAG_FORCE_INTEGRITY` is set.
    #[inline]
    pub const fn force_integrity(&self) -> bool {
        (self.flags & FLAG_FORCE_INTEGRITY) != 0
    }

    /// Returns `true` if `FLAG_NO_INTEGRITY` is set.
    #[inline]
    pub const fn no_integrity(&self) -> bool {
        (self.flags & FLAG_NO_INTEGRITY) != 0
    }

    /// Returns `true` if `FLAG_MANIFEST_COMPRESSED` is set.
    #[inline]
    pub const fn is_manifest_compressed(&self) -> bool {
        (self.flags & FLAG_MANIFEST_COMPRESSED) != 0
    }

    /// Returns `true` if `FLAG_HAS_METADATA_TLV` is set.
    #[inline]
    pub const fn has_metadata_tlv(&self) -> bool {
        (self.flags & FLAG_HAS_METADATA_TLV) != 0
    }

    /// Returns `true` if body SHA-256 verification should run by default (when `/NCRC` is not passed).
    #[inline]
    pub const fn should_verify_body(&self, skip_requested: bool) -> bool {
        if self.force_integrity() {
            true
        } else if self.no_integrity() {
            false
        } else {
            !skip_requested
        }
    }

    /// Validate all structural invariants of this header.
    pub fn validate(&self) -> Result<(), ContainerError> {
        if self.version != RSISPAK_VERSION {
            return Err(ContainerError::UnsupportedVersion(self.version));
        }
        if self.header_size as usize != RSISPAK_HEADER_SIZE {
            return Err(ContainerError::InvalidLayout(
                "header_size must equal 128 bytes",
            ));
        }
        if (self.flags & !KNOWN_FLAGS_MASK) != 0 {
            return Err(ContainerError::InvalidFlags(self.flags));
        }
        if self.force_integrity() && self.no_integrity() {
            return Err(ContainerError::InvalidFlags(self.flags));
        }
        if self.is_manifest_compressed()
            && (self.is_solid() || self.codec == CompressionMethod::None)
        {
            return Err(ContainerError::InvalidFlags(self.flags));
        }
        if self.manifest_uncompressed_len == 0 || self.manifest_uncompressed_len > MAX_MANIFEST_LEN
        {
            return Err(ContainerError::LimitExceeded {
                kind: "manifest_uncompressed_len",
                limit: MAX_MANIFEST_LEN as usize,
            });
        }
        if self.asset_count > MAX_ASSET_COUNT {
            return Err(ContainerError::LimitExceeded {
                kind: "asset_count",
                limit: MAX_ASSET_COUNT as usize,
            });
        }
        if self.overlay_size < RSISPAK_HEADER_SIZE as u64 {
            return Err(ContainerError::InvalidLayout(
                "overlay_size smaller than 128-byte header",
            ));
        }
        if self.asset_table_offset < RSISPAK_HEADER_SIZE as u64 {
            return Err(ContainerError::InvalidLayout(
                "asset_table_offset overlaps header",
            ));
        }
        let table_bytes = (self.asset_count as u64)
            .checked_mul(ASSET_LOCATION_SIZE as u64)
            .ok_or(ContainerError::InvalidLayout("asset table size overflow"))?;
        let expected_end = self
            .asset_table_offset
            .checked_add(table_bytes)
            .ok_or(ContainerError::InvalidLayout("asset table end overflow"))?;
        if expected_end != self.overlay_size {
            return Err(ContainerError::InvalidLayout(
                "asset_table_offset + asset_count * 16 != overlay_size",
            ));
        }

        if self.has_metadata_tlv() {
            if self.metadata_len == 0 || self.metadata_len > MAX_METADATA_LEN {
                return Err(ContainerError::LimitExceeded {
                    kind: "metadata_len",
                    limit: MAX_METADATA_LEN as usize,
                });
            }
        } else if self.metadata_len != 0 {
            return Err(ContainerError::InvalidLayout(
                "metadata_len must be 0 when FLAG_HAS_METADATA_TLV is unset",
            ));
        }

        let payload_start = (RSISPAK_HEADER_SIZE as u64)
            .checked_add(self.metadata_len as u64)
            .ok_or(ContainerError::InvalidLayout("metadata end overflow"))?;
        if payload_start > self.asset_table_offset {
            return Err(ContainerError::InvalidLayout(
                "metadata TLV block extends past asset_table_offset",
            ));
        }

        if self.is_solid() {
            if self.manifest_stored_len != 0 {
                return Err(ContainerError::InvalidLayout(
                    "manifest_stored_len must be 0 when FLAG_SOLID is set",
                ));
            }
            if self.asset_table_offset <= payload_start {
                return Err(ContainerError::InvalidLayout(
                    "solid stream body must be non-empty",
                ));
            }
        } else {
            let manifest_end = payload_start
                .checked_add(self.manifest_stored_len)
                .ok_or(ContainerError::InvalidLayout("manifest end overflow"))?;
            if manifest_end > self.asset_table_offset {
                return Err(ContainerError::InvalidLayout(
                    "manifest extends past asset_table_offset",
                ));
            }
            if !self.is_manifest_compressed()
                && self.manifest_stored_len != self.manifest_uncompressed_len as u64
            {
                return Err(ContainerError::InvalidLayout(
                    "uncompressed manifest_stored_len != manifest_uncompressed_len",
                ));
            }
        }

        Ok(())
    }

    /// Serialize the 96-byte signed prefix (`0x00..0x60`) into `buf`.
    fn write_prefix(&self, buf: &mut [u8; RSISPAK_HEADER_SIZE]) {
        buf[0x00..0x08].copy_from_slice(&container_magic());
        buf[0x08..0x0A].copy_from_slice(&self.version.to_le_bytes());
        buf[0x0A..0x0C].copy_from_slice(&self.header_size.to_le_bytes());
        buf[0x0C..0x10].copy_from_slice(&self.flags.to_le_bytes());
        buf[0x10] = self.codec.to_u8();
        buf[0x11] = 0; // reserved_u8
        buf[0x12..0x14].copy_from_slice(&0u16.to_le_bytes()); // reserved_u16
        buf[0x14..0x18].copy_from_slice(&self.manifest_uncompressed_len.to_le_bytes());
        buf[0x18..0x20].copy_from_slice(&self.overlay_size.to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&self.manifest_stored_len.to_le_bytes());
        buf[0x28..0x30].copy_from_slice(&self.asset_table_offset.to_le_bytes());
        buf[0x30..0x34].copy_from_slice(&self.asset_count.to_le_bytes());
        buf[0x34..0x38].copy_from_slice(&self.metadata_len.to_le_bytes());
        buf[0x38..0x40].copy_from_slice(&self.uncompressed_total_size.to_le_bytes());
        buf[0x40..0x60].copy_from_slice(&self.body_sha256);
    }

    /// Validate, compute `header_sha256` using `hasher`, and serialize this header to 128 LE bytes.
    pub fn to_le_bytes_with_hasher<H: Sha256Sink>(
        &self,
        mut hasher: H,
    ) -> Result<[u8; RSISPAK_HEADER_SIZE], ContainerError> {
        self.validate()?;
        let mut out = [0u8; RSISPAK_HEADER_SIZE];
        self.write_prefix(&mut out);
        hasher.update(&out[..RSISPAK_HEADER_HASHED_LEN])?;
        let digest = hasher.finalize()?;
        out[RSISPAK_HEADER_HASHED_LEN..RSISPAK_HEADER_SIZE].copy_from_slice(&digest);
        Ok(out)
    }

    /// Convenience encoder using [`RustSha256`] when the `sha2` feature is enabled.
    #[cfg(feature = "sha2")]
    pub fn to_le_bytes(&self) -> Result<[u8; RSISPAK_HEADER_SIZE], ContainerError> {
        self.to_le_bytes_with_hasher(RustSha256::new())
    }

    /// Parse and validate a 128-byte LE `RsisPakHeader`, unconditionally verifying `header_sha256`.
    pub fn from_le_bytes<H: Sha256Sink>(
        bytes: &[u8],
        mut hasher: H,
    ) -> Result<Self, ContainerError> {
        if bytes.len() < RSISPAK_HEADER_SIZE {
            return Err(ContainerError::BufferTooShort {
                expected: RSISPAK_HEADER_SIZE,
                actual: bytes.len(),
            });
        }
        let mut r = CursorReader::new(&bytes[..RSISPAK_HEADER_SIZE]);
        let magic = r.read_array::<8>()?;
        if !is_valid_magic(&magic) {
            return Err(ContainerError::InvalidMagic);
        }
        let version = r.read_u16()?;
        let header_size = r.read_u16()?;
        let flags = r.read_u32()?;
        let codec_raw = r.read_u8()?;
        let reserved_u8 = r.read_u8()?;
        let reserved_u16 = r.read_u16()?;
        let manifest_uncompressed_len = r.read_u32()?;
        let overlay_size = r.read_u64()?;
        let manifest_stored_len = r.read_u64()?;
        let asset_table_offset = r.read_u64()?;
        let asset_count = r.read_u32()?;
        let metadata_len = r.read_u32()?;
        let uncompressed_total_size = r.read_u64()?;
        let body_sha256 = r.read_array::<32>()?;
        let header_sha256 = r.read_array::<32>()?;
        debug_assert_eq!(r.position(), RSISPAK_HEADER_SIZE);

        if reserved_u8 != 0 || reserved_u16 != 0 {
            return Err(ContainerError::InvalidLayout(
                "reserved header fields must be zero",
            ));
        }

        let codec = CompressionMethod::from_u8(codec_raw)
            .ok_or(ContainerError::UnsupportedCodec(codec_raw))?;

        let header = Self {
            version,
            header_size,
            flags,
            codec,
            manifest_uncompressed_len,
            overlay_size,
            manifest_stored_len,
            asset_table_offset,
            asset_count,
            metadata_len,
            uncompressed_total_size,
            body_sha256,
            header_sha256,
        };
        header.validate()?;

        // Always verify header_sha256 over bytes 0x00..0x60.
        hasher.update(&bytes[..RSISPAK_HEADER_HASHED_LEN])?;
        let computed = hasher.finalize()?;
        if !crate::identity::constant_time_eq_bytes(&computed, &header_sha256) {
            return Err(ContainerError::IntegrityFailed(
                "RSISPAK header SHA-256 mismatch",
            ));
        }

        Ok(header)
    }
}

/// 16-byte asset table entry stored at `overlay_offset + header.asset_table_offset`.
///
/// - In non-solid mode: `offset` is the byte offset of the 16-byte [`crate::compress::ChunkHeader`]
///   relative to the start of the datablock (`overlay_offset + 128 + manifest_stored_len`).
/// - In solid mode: `offset` is the uncompressed byte offset of the asset entry inside the
///   unified solid stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct AssetLocation {
    pub offset: u64,
    pub uncompressed_len: u64,
}

impl AssetLocation {
    /// Encode into 16 little-endian bytes.
    #[inline]
    pub fn to_le_bytes(self) -> [u8; ASSET_LOCATION_SIZE] {
        let mut out = [0u8; ASSET_LOCATION_SIZE];
        out[0..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..16].copy_from_slice(&self.uncompressed_len.to_le_bytes());
        out
    }

    /// Decode from 16 little-endian bytes.
    #[inline]
    pub fn from_le_bytes(bytes: [u8; ASSET_LOCATION_SIZE]) -> Self {
        let offset = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let uncompressed_len = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Self {
            offset,
            uncompressed_len,
        }
    }
}

/// Serialize a slice of [`AssetLocation`] records into contiguous little-endian bytes.
pub fn encode_asset_table(assets: &[AssetLocation]) -> Vec<u8> {
    let mut out = Vec::with_capacity(assets.len() * ASSET_LOCATION_SIZE);
    for a in assets {
        out.extend_from_slice(&a.to_le_bytes());
    }
    out
}

/// Decode `asset_count` [`AssetLocation`] entries from `bytes`.
pub fn decode_asset_table(
    bytes: &[u8],
    asset_count: u32,
) -> Result<Vec<AssetLocation>, ContainerError> {
    if asset_count > MAX_ASSET_COUNT {
        return Err(ContainerError::LimitExceeded {
            kind: "asset_count",
            limit: MAX_ASSET_COUNT as usize,
        });
    }
    let expected = (asset_count as usize)
        .checked_mul(ASSET_LOCATION_SIZE)
        .ok_or(ContainerError::InvalidLayout("asset table size overflow"))?;
    if bytes.len() < expected {
        return Err(ContainerError::BufferTooShort {
            expected,
            actual: bytes.len(),
        });
    }
    let mut r = CursorReader::new(&bytes[..expected]);
    let mut assets = Vec::with_capacity(asset_count as usize);
    for _ in 0..asset_count {
        let raw = r.read_array::<ASSET_LOCATION_SIZE>()?;
        assets.push(AssetLocation::from_le_bytes(raw));
    }
    Ok(assets)
}

/// Located `RSISPAK` v1 overlay inside an executable image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct OverlayLocation {
    /// 512-byte-aligned byte offset of the `RSISPAK` header from the start of the file.
    pub offset: u64,
    /// Validated and header-SHA-256-verified `RsisPakHeader`.
    pub header: RsisPakHeader,
    /// `true` if trailing data (such as an Authenticode certificate table) follows the overlay.
    pub has_trailing_data: bool,
}

impl OverlayLocation {
    /// Byte offset of the overlay body (immediately following the 128-byte header; hashed by `body_sha256`).
    #[inline]
    pub const fn body_offset(&self) -> u64 {
        self.offset + RSISPAK_HEADER_SIZE as u64
    }

    /// Byte length of the overlay body (`overlay_size - 128`).
    #[inline]
    pub const fn body_len(&self) -> u64 {
        self.header.overlay_size - RSISPAK_HEADER_SIZE as u64
    }

    /// Byte offset of the optional uncompressed TLV metadata section (same as `body_offset`).
    #[inline]
    pub const fn metadata_offset(&self) -> u64 {
        self.body_offset()
    }

    /// Byte length of the optional uncompressed TLV metadata section (`0` if absent).
    #[inline]
    pub const fn metadata_len(&self) -> u64 {
        self.header.metadata_len as u64
    }

    /// Byte offset of the compressed manifest (non-solid) or solid stream (immediately after the
    /// optional uncompressed TLV metadata section).
    #[inline]
    pub const fn payload_offset(&self) -> u64 {
        self.body_offset() + self.header.metadata_len as u64
    }

    /// Byte offset of the datablock (only meaningful when `!header.is_solid()`).
    #[inline]
    pub const fn datablock_offset(&self) -> u64 {
        self.payload_offset() + self.header.manifest_stored_len
    }

    /// Byte offset of the 16-byte-per-entry asset table from the start of the file.
    #[inline]
    pub const fn asset_table_file_offset(&self) -> u64 {
        self.offset + self.header.asset_table_offset
    }
}

/// Encode a build-time signed [`RsisAppIdentity`] into an uncompressed `RSISPAK` TLV metadata
/// block suitable for placing immediately after the 128-byte header (`FLAG_HAS_METADATA_TLV`).
pub fn encode_pak_metadata_identity(
    identity: &RsisAppIdentity,
) -> Result<Vec<u8>, ContainerError> {
    let mut id_buf = CursorWriter::with_capacity(128);
    identity.write_to(&mut id_buf)?;
    let mut out = CursorWriter::with_capacity(id_buf.len() + 16);
    out.try_write_tlv(PAK_META_TAG_IDENTITY, 0, id_buf.as_slice())?;
    if out.len() > MAX_METADATA_LEN as usize {
        return Err(ContainerError::LimitExceeded {
            kind: "pak.metadata_tlv",
            limit: MAX_METADATA_LEN as usize,
        });
    }
    Ok(out.into_vec())
}

/// Decode an uncompressed `RSISPAK` TLV metadata block and extract its [`RsisAppIdentity`] if
/// present. Skips unknown non-critical TLV entries cleanly and rejects unknown critical entries.
pub fn decode_pak_metadata_identity(
    bytes: &[u8],
) -> Result<Option<RsisAppIdentity>, ContainerError> {
    if bytes.len() > MAX_METADATA_LEN as usize {
        return Err(ContainerError::LimitExceeded {
            kind: "pak.metadata_tlv",
            limit: MAX_METADATA_LEN as usize,
        });
    }
    let mut r = CursorReader::new(bytes);
    let mut identity = None;
    while r.remaining() > 0 {
        let (tag, flags, payload) = r.read_tlv(MAX_METADATA_LEN as usize)?;
        if tag == PAK_META_TAG_IDENTITY {
            if identity.is_some() {
                return Err(ContainerError::InvalidLayout(
                    "duplicate RSID identity TLV in RSISPAK metadata block",
                ));
            }
            let mut pr = CursorReader::new(payload);
            let id = RsisAppIdentity::read_from(&mut pr)?;
            if pr.remaining() != 0 {
                return Err(ContainerError::InvalidLayout(
                    "trailing bytes inside RSID identity TLV payload",
                ));
            }
            identity = Some(id);
        } else if (flags & TLV_FLAG_CRITICAL) != 0 {
            return Err(ContainerError::InvalidLayout(
                "unknown critical TLV entry in RSISPAK metadata block",
            ));
        }
    }
    Ok(identity)
}

/// Read and decode [`RsisAppIdentity`] directly from an overlay's uncompressed pre-manifest TLV
/// metadata block in O(1) without decompressing `RsisManifest` or parsing `VmModule`.
///
/// Returns `Ok(None)` if `FLAG_HAS_METADATA_TLV` is unset or no `RSID` entry is present.
/// Callers MUST verify `header_sha256` and `body_sha256` before trusting the returned identity.
pub fn read_overlay_identity<R: Read + Seek>(
    reader: &mut R,
    loc: &OverlayLocation,
) -> Result<Option<RsisAppIdentity>, ContainerError> {
    if !loc.header.has_metadata_tlv() || loc.header.metadata_len == 0 {
        return Ok(None);
    }
    let len = loc.header.metadata_len as usize;
    if len > MAX_METADATA_LEN as usize {
        return Err(ContainerError::LimitExceeded {
            kind: "pak.metadata_tlv",
            limit: MAX_METADATA_LEN as usize,
        });
    }
    reader.seek(SeekFrom::Start(loc.metadata_offset()))?;
    let mut buf = Vec::with_capacity(len.min(64 * 1024));
    reader.take(len as u64).read_to_end(&mut buf)?;
    if buf.len() != len {
        return Err(ContainerError::BufferTooShort {
            expected: len,
            actual: buf.len(),
        });
    }
    decode_pak_metadata_identity(&buf)
}

/// Probe a single 512-byte-aligned candidate offset for a valid, SHA-256-verified `RSISPAK` header.
fn probe_candidate<R: Read + Seek, H: Sha256Sink, F: FnMut() -> H>(
    reader: &mut R,
    offset: u64,
    file_len: u64,
    new_hasher: &mut F,
) -> Result<Option<OverlayLocation>, ContainerError> {
    if offset
        .checked_add(RSISPAK_HEADER_SIZE as u64)
        .is_none_or(|end| end > file_len)
    {
        return Ok(None);
    }
    reader.seek(SeekFrom::Start(offset))?;
    let mut raw = [0u8; RSISPAK_HEADER_SIZE];
    reader.read_exact(&mut raw)?;

    let mut magic = [0u8; 8];
    magic.copy_from_slice(&raw[..8]);
    if !is_valid_magic(&magic) {
        return Ok(None);
    }

    let header = match RsisPakHeader::from_le_bytes(&raw, new_hasher()) {
        Ok(h) => h,
        Err(e @ ContainerError::CryptoFailed(_)) => return Err(e),
        Err(_) => return Ok(None),
    };
    let Some(overlay_end) = offset.checked_add(header.overlay_size) else {
        return Ok(None);
    };
    if overlay_end > file_len {
        return Ok(None);
    }

    Ok(Some(OverlayLocation {
        offset,
        header,
        has_trailing_data: overlay_end < file_len,
    }))
}

/// Locate and validate the `RSISPAK` v1 overlay inside `reader` (total byte length `file_len`).
///
/// If `pe_end_hint` is supplied, probes `align_up_512(pe_end_hint)` first in O(1); otherwise
/// (or on miss) scans 512-byte boundaries across the file. Every candidate match is verified
/// against `header_sha256` unconditionally and bounds-checked against `file_len`.
pub fn find_overlay<R: Read + Seek, H: Sha256Sink, F: FnMut() -> H>(
    reader: &mut R,
    file_len: u64,
    pe_end_hint: Option<u64>,
    mut new_hasher: F,
) -> Result<OverlayLocation, ContainerError> {
    if file_len < RSISPAK_HEADER_SIZE as u64 {
        return Err(ContainerError::BufferTooShort {
            expected: RSISPAK_HEADER_SIZE,
            actual: file_len as usize,
        });
    }

    let mut probed_hint: Option<u64> = None;
    if let Some(hint) = pe_end_hint {
        if let Some(aligned) = align_up_512(hint) {
            probed_hint = Some(aligned);
            if let Some(loc) = probe_candidate(reader, aligned, file_len, &mut new_hasher)? {
                return Ok(loc);
            }
        }
    }

    let max_start = file_len - RSISPAK_HEADER_SIZE as u64;
    const SCAN_CHUNK: usize = 64 * 1024; // multiple of OVERLAY_ALIGNMENT (512)
    let mut chunk = vec![0u8; SCAN_CHUNK];
    let mut chunk_start = 0u64;
    while chunk_start <= max_start {
        let to_read = (file_len - chunk_start).min(SCAN_CHUNK as u64) as usize;
        reader.seek(SeekFrom::Start(chunk_start))?;
        reader.read_exact(&mut chunk[..to_read])?;

        let mut rel = 0usize;
        while rel + RSISPAK_HEADER_SIZE <= to_read {
            let offset = chunk_start + rel as u64;
            if probed_hint != Some(offset) {
                let mut magic = [0u8; 8];
                magic.copy_from_slice(&chunk[rel..rel + 8]);
                if is_valid_magic(&magic) {
                    match RsisPakHeader::from_le_bytes(
                        &chunk[rel..rel + RSISPAK_HEADER_SIZE],
                        new_hasher(),
                    ) {
                        Ok(header) => {
                            if let Some(overlay_end) = offset.checked_add(header.overlay_size) {
                                if overlay_end <= file_len {
                                    return Ok(OverlayLocation {
                                        offset,
                                        header,
                                        has_trailing_data: overlay_end < file_len,
                                    });
                                }
                            }
                        }
                        Err(e @ ContainerError::CryptoFailed(_)) => return Err(e),
                        Err(_) => {}
                    }
                }
            }
            rel += OVERLAY_ALIGNMENT as usize;
        }

        match chunk_start.checked_add(SCAN_CHUNK as u64) {
            Some(next) => chunk_start = next,
            None => break,
        }
    }

    Err(ContainerError::InvalidMagic)
}

/// Stream-verify `loc.header.body_sha256` over `exe[loc.offset + 128 .. loc.offset + overlay_size]`,
/// reporting progress via `on_progress(bytes_hashed, total_body_bytes)`.
pub fn verify_overlay_body<R: Read + Seek, H: Sha256Sink, F: FnMut(u64, u64)>(
    reader: &mut R,
    loc: &OverlayLocation,
    mut hasher: H,
    mut on_progress: F,
) -> Result<(), ContainerError> {
    let body_offset = loc.body_offset();
    let body_len = loc.body_len();

    reader.seek(SeekFrom::Start(body_offset))?;
    let mut remaining = body_len;
    let mut hashed = 0u64;
    let mut buf = vec![0u8; 64 * 1024];

    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = match reader.read(&mut buf[..want]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ContainerError::Io(e)),
        };
        if n == 0 {
            return Err(ContainerError::BufferTooShort {
                expected: want,
                actual: 0,
            });
        }
        hasher.update(&buf[..n])?;
        hashed += n as u64;
        remaining -= n as u64;
        on_progress(hashed, body_len);
    }

    let digest = hasher.finalize()?;
    if !crate::identity::constant_time_eq_bytes(&digest, &loc.header.body_sha256) {
        return Err(ContainerError::IntegrityFailed(
            "RSISPAK overlay body SHA-256 mismatch",
        ));
    }
    Ok(())
}

/// Parse the PE32/PE32+ COFF `FileHeader.Machine` value from the start of an executable header
/// slice (returns `None` if `hdr` does not begin with a valid DOS + NT PE header).
pub fn pe_machine_from_slice(hdr: &[u8]) -> Option<u16> {
    if hdr.len() < 64 || &hdr[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([hdr[60], hdr[61], hdr[62], hdr[63]]) as usize;
    if e_lfanew.checked_add(24).is_none_or(|end| end > hdr.len())
        || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0"
    {
        return None;
    }
    Some(u16::from_le_bytes([hdr[e_lfanew + 4], hdr[e_lfanew + 5]]))
}

/// Compute the PE section-table end offset hint from a PE header prefix slice `hdr` and total
/// `file_len` to locate an appended `RSISPAK` v1 overlay in O(1). Returns `None` if `hdr` is not
/// a valid PE32/PE32+ image or its section table extends beyond `hdr`/`file_len`.
pub fn pe_end_hint_from_slice(hdr: &[u8], file_len: u64) -> Option<u64> {
    if hdr.len() < 64 || &hdr[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes([hdr[60], hdr[61], hdr[62], hdr[63]]) as usize;
    if e_lfanew.checked_add(24).is_none_or(|end| end > hdr.len())
        || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0"
    {
        return None;
    }
    let num_sec = u16::from_le_bytes([hdr[e_lfanew + 6], hdr[e_lfanew + 7]]) as usize;
    let size_opt = u16::from_le_bytes([hdr[e_lfanew + 20], hdr[e_lfanew + 21]]) as usize;
    let sec_start = e_lfanew.checked_add(24)?.checked_add(size_opt)?;
    let sec_end = sec_start.checked_add(num_sec.checked_mul(40)?)?;
    if sec_end > hdr.len() {
        return None;
    }
    let mut max_end: u64 = 0;
    for i in 0..num_sec {
        let off = sec_start + i * 40;
        let raw_size = u32::from_le_bytes([
            hdr[off + 16],
            hdr[off + 17],
            hdr[off + 18],
            hdr[off + 19],
        ]) as u64;
        let raw_ptr = u32::from_le_bytes([
            hdr[off + 20],
            hdr[off + 21],
            hdr[off + 22],
            hdr[off + 23],
        ]) as u64;
        if raw_size > 0 {
            if let Some(end) = raw_ptr.checked_add(raw_size) {
                max_end = max_end.max(end);
            }
        }
    }
    if max_end > 0 && max_end <= file_len {
        Some(max_end)
    } else {
        None
    }
}
