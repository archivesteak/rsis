//! NSIS CRC32 calculation matching `Source/crc32.c`.

#[cfg(any(not(feature = "fast-crc"), test))]
use std::sync::OnceLock;

use super::error::FormatError;

/// First 512 bytes of a standard NSIS installer are excluded from CRC32
/// (`NSIS_CONFIG_CRC_ANAL` disabled by default) so Authenticode signing and PE
/// header updates do not invalidate the integrity check.
pub const CRC_SKIP_PREFIX_BYTES: usize = 512;

/// Runtime-generated slice-by-8 IEEE 802.3 CRC32 (`0xEDB88320`) lookup tables
/// (0 bytes in `.rdata`, safe Rust) used when `fast-crc` (`crc32fast`) is disabled
/// (e.g. lean `stub` builds).
#[cfg(any(not(feature = "fast-crc"), test))]
static CRC32_SLICE8_TABLES: OnceLock<Box<[[u32; 256]; 8]>> = OnceLock::new();

#[cfg(any(not(feature = "fast-crc"), test))]
fn crc32_slice8_tables() -> &'static [[u32; 256]; 8] {
    CRC32_SLICE8_TABLES.get_or_init(|| {
        let mut tables = Box::new([[0u32; 256]; 8]);
        for (i, slot) in tables[0].iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if (c & 1) != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        for k in 1..8usize {
            for i in 0..256usize {
                let prev = tables[k - 1][i];
                tables[k][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            }
        }
        tables
    })
}

/// Pure-Rust slice-by-8 IEEE 802.3 CRC32 (`0xEDB88320`) implementation.
#[cfg(any(not(feature = "fast-crc"), test))]
#[inline]
fn nsis_crc32_slice8(seed: u32, data: &[u8]) -> u32 {
    let t = crc32_slice8_tables();
    let mut crc = !seed;
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = t[7][(lo & 0xFF) as usize]
            ^ t[6][((lo >> 8) & 0xFF) as usize]
            ^ t[5][((lo >> 16) & 0xFF) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][(hi & 0xFF) as usize]
            ^ t[2][((hi >> 8) & 0xFF) as usize]
            ^ t[1][((hi >> 16) & 0xFF) as usize]
            ^ t[0][(hi >> 24) as usize];
    }
    for &b in remainder {
        crc = (crc >> 8) ^ t[0][((crc ^ b as u32) & 0xFF) as usize];
    }
    !crc
}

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
    nsis_crc32_slice8(seed, data)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_bit_by_bit_crc32(seed: u32, data: &[u8]) -> u32 {
        let mut crc = !seed;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    #[test]
    fn slice8_crc32_matches_reference_and_crc32fast() {
        assert_eq!(nsis_crc32_slice8(0, b""), 0);
        assert_eq!(nsis_crc32_slice8(0, b"123456789"), 0xCBF4_3926);

        // Exhaustively test lengths 0..=96 (covering every mod-8 remainder and alignment)
        // plus a larger 64 KiB pseudo-random buffer and non-zero seeds.
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut buf = Vec::with_capacity(65_536);
        for _ in 0..65_536 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            buf.push((state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
        }

        for len in 0..=96 {
            let slice = &buf[..len];
            let got = nsis_crc32_slice8(0, slice);
            assert_eq!(got, reference_bit_by_bit_crc32(0, slice), "len={len}");
            assert_eq!(got, nsis_crc32(0, slice), "len={len}");
            #[cfg(feature = "fast-crc")]
            assert_eq!(got, crc32fast::hash(slice), "len={len}");
        }

        // Unaligned sub-slices and non-zero seeds.
        for offset in 0..16 {
            let sub = &buf[offset..offset + 4097];
            let seed = 0xA55A_3C0F ^ (offset as u32 * 0x0101_0101);
            let got = nsis_crc32_slice8(seed, sub);
            assert_eq!(got, nsis_crc32(seed, sub));
            assert_eq!(got, reference_bit_by_bit_crc32(seed, sub));
        }

        // Full 64 KiB one-shot vs chunked streaming parity.
        let full = nsis_crc32_slice8(0, &buf);
        #[cfg(feature = "fast-crc")]
        assert_eq!(full, crc32fast::hash(&buf));
        let mut streamed = 0u32;
        let mut pos = 0usize;
        for step in [1, 3, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1024, 4099] {
            let end = (pos + step).min(buf.len());
            streamed = nsis_crc32_slice8(streamed, &buf[pos..end]);
            pos = end;
        }
        streamed = nsis_crc32_slice8(streamed, &buf[pos..]);
        assert_eq!(streamed, full);
    }
}
