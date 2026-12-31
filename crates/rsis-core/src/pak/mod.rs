//! `RSISPAK` v1 installer container format (64-bit offsets, SHA-256 integrity, `zstd`/`lzma`/`none`).

pub mod checksum;
pub mod overlay;

pub use checksum::StreamingPeChecksum;
#[cfg(feature = "sha2")]
pub use overlay::RustSha256;
pub use overlay::{
    align_up_512, container_magic, decode_asset_table, decode_pak_metadata_identity,
    encode_asset_table, encode_pak_metadata_identity, find_overlay, is_valid_magic,
    pe_end_hint_from_slice, pe_machine_from_slice, read_overlay_identity, verify_overlay_body,
    AssetLocation, OverlayLocation, RsisPakHeader, Sha256Sink, ASSET_LOCATION_SIZE,
    FLAG_FORCE_INTEGRITY, FLAG_HAS_METADATA_TLV, FLAG_MANIFEST_COMPRESSED, FLAG_NO_INTEGRITY,
    FLAG_SILENT, FLAG_SOLID, FLAG_UNINSTALLER, KNOWN_FLAGS_MASK, MAX_ASSET_COUNT,
    MAX_MANIFEST_LEN, MAX_METADATA_LEN, OVERLAY_ALIGNMENT, PAK_META_TAG_IDENTITY,
    RSISPAK_HEADER_HASHED_LEN, RSISPAK_HEADER_SIZE, RSISPAK_VERSION,
};
