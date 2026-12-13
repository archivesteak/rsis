//! NSIS CRC32 calculation matching `Source/crc32.c`.

use super::error::FormatError;

/// First 512 bytes of a standard NSIS installer are excluded from CRC32
/// (`NSIS_CONFIG_CRC_ANAL` disabled by default) so Authenticode signing and PE
/// header updates do not invalidate the integrity check.
pub const CRC_SKIP_PREFIX_BYTES: usize = 512;

/// Pure-Rust 16-entry nibble lookup table for IEEE 802.3 CRC32 (`0xEDB88320`) used when
/// `fast-crc` (`crc32fast`) is disabled (e.g. lean `stub` builds).
#[cfg(not(feature = "fast-crc"))]
const CRC32_NIBBLE_TABLE: [u32; 16] = {
    let mut table = [0u32; 16];
    let mut n = 0usize;
    while n < 16 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 4 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
};

/// Computes the standard NSIS CRC32 (IEEE 802.3 / zlib polynomial `0xEDB88320`)
/// matching `CRC32(crc32_t crc, const unsigned char *buf, size_t len)` in
/// `Source/crc32.c`.
///
/// Pass `seed = 0` for the initial call, and pass the previous return value as
/// `seed` when streaming data across multiple chunks.
#[cfg(feature = "fast-crc")]
#[inline]
pub fn nsis_crc32(seed: u32, data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(seed);
    hasher.update(data);
    hasher.finalize()
}

/// Computes the standard NSIS CRC32 (IEEE 802.3 / zlib polynomial `0xEDB88320`)
/// matching `CRC32(crc32_t crc, const unsigned char *buf, size_t len)` in
/// `Source/crc32.c`.
///
/// Pass `seed = 0` for the initial call, and pass the previous return value as
/// `seed` when streaming data across multiple chunks.
#[cfg(not(feature = "fast-crc"))]
#[inline]
pub fn nsis_crc32(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc ^= b as u32;
        crc = (crc >> 4) ^ CRC32_NIBBLE_TABLE[(crc & 0x0F) as usize];
        crc = (crc >> 4) ^ CRC32_NIBBLE_TABLE[(crc & 0x0F) as usize];
    }
    !crc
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
