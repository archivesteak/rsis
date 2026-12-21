//! `RSISPAK` v1 installer container format (64-bit offsets, SHA-256 integrity, `zstd`/`lzma`/`none`).

pub mod overlay;

#[cfg(feature = "sha2")]
pub use overlay::RustSha256;
pub use overlay::{
    align_up_512, container_magic, decode_asset_table, encode_asset_table, find_overlay,
    is_valid_magic, verify_overlay_body, AssetLocation, OverlayLocation, RsisPakHeader,
    Sha256Sink, ASSET_LOCATION_SIZE, FLAG_FORCE_INTEGRITY, FLAG_MANIFEST_COMPRESSED,
    FLAG_NO_INTEGRITY, FLAG_SILENT, FLAG_SOLID, FLAG_UNINSTALLER, KNOWN_FLAGS_MASK,
    MAX_ASSET_COUNT, MAX_MANIFEST_LEN, OVERLAY_ALIGNMENT, RSISPAK_HEADER_HASHED_LEN,
    RSISPAK_HEADER_SIZE, RSISPAK_VERSION,
};
