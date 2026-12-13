//! NSIS CRC32 calculation matching `Source/crc32.c`.

use crate::error::FormatError;

/// First 512 bytes of a standard NSIS installer are excluded from CRC32
/// (`NSIS_CONFIG_CRC_ANAL` disabled by default) so Authenticode signing and PE
/// header updates do not invalidate the integrity check.
pub const CRC_SKIP_PREFIX_BYTES: usize = 512;

/// Computes the standard NSIS CRC32 (IEEE 802.3 / zlib polynomial `0xEDB88320`)
/// matching `CRC32(crc32_t crc, const unsigned char *buf, size_t len)` in
/// `Source/crc32.c`.
///
/// Pass `seed = 0` for the initial call, and pass the previous return value as
/// `seed` when streaming data across multiple chunks.
#[inline]
pub fn nsis_crc32(seed: u32, data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(seed);
    hasher.update(data);
    hasher.finalize()
}

/// Computes the CRC32 trailer for a standard NSIS installer image (all bytes
/// from byte 512 up to the start of the 4-byte CRC trailer).
///
/// Matches `CEXEBuild::write_output` (`Source/build.cpp`) and `loadHeaders`
/// (`Source/exehead/fileform.c`) with standard NSIS v3.12 configuration
/// (`NSIS_CONFIG_CRC_ANAL` disabled).
pub fn compute_installer_crc32(exe_bytes_without_crc: &[u8]) -> Result<u32, FormatError> {
    if exe_bytes_without_crc.len() < CRC_SKIP_PREFIX_BYTES {
        return Err(FormatError::BufferTooShort {
            expected: CRC_SKIP_PREFIX_BYTES,
            actual: exe_bytes_without_crc.len(),
        });
    }
    Ok(nsis_crc32(
        0,
        &exe_bytes_without_crc[CRC_SKIP_PREFIX_BYTES..],
    ))
}
