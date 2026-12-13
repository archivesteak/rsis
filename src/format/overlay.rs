//! NSIS installer executable overlay locator and CRC32 validator.
//!
//! Matches `loadHeaders` in `Source/exehead/fileform.c` and `CEXEBuild::write_output`
//! in `Source/build.cpp` for standard NSIS v3.12 builds (`NSIS_CONFIG_CRC_ANAL` disabled).

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::crc32::{nsis_crc32, CRC_SKIP_PREFIX_BYTES};
use super::error::FormatError;
use super::header::{FirstHeader, FIRST_HEADER_SIZE};

/// Required byte alignment of `FirstHeader` inside an NSIS installer executable (512 bytes).
pub const OVERLAY_ALIGNMENT: usize = 512;

/// Size of the trailing CRC32 field in bytes.
pub const CRC32_TRAILER_SIZE: usize = 4;

/// Result of locating and validating an NSIS installer overlay inside an executable image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ParsedOverlay {
    /// Byte offset of `FirstHeader` within `exe_bytes` (a non-zero multiple of 512).
    pub overlay_offset: usize,
    /// Byte offset where the compressed header + datablock payload starts
    /// (`overlay_offset + FIRST_HEADER_SIZE`).
    pub data_offset: usize,
    /// Exclusive end byte offset of the installer payload (immediately before the
    /// 4-byte CRC32 trailer if CRC is enabled, or equal to `overlay_end` if disabled).
    pub payload_end: usize,
    /// Exclusive end byte offset of the NSIS overlay (`overlay_offset + length_of_all_following_data`).
    ///
    /// Signed installers may contain additional Authenticode signature data after `overlay_end`.
    pub overlay_end: usize,
    /// Byte offset of the 4-byte little-endian CRC32 trailer if CRC is enabled (`Some(overlay_end - 4)`).
    pub crc_offset: Option<usize>,
    /// Verified CRC32 value if CRC verification is enabled, or `None` if `FH_FLAGS_NO_CRC` is set.
    pub crc32: Option<u32>,
    /// Parsed and validated `FirstHeader`.
    pub first_header: FirstHeader,
}

impl ParsedOverlay {
    /// Returns the raw slice containing the compressed headers and datablock
    /// (between `FirstHeader` and the trailing CRC32, if any).
    pub fn payload<'a>(&self, exe_bytes: &'a [u8]) -> &'a [u8] {
        &exe_bytes[self.data_offset..self.payload_end]
    }

    /// Returns `true` if `exe_bytes` contains trailing data after the NSIS overlay
    /// (such as an Authenticode certificate table).
    pub fn has_trailing_data(&self, exe_bytes: &[u8]) -> bool {
        exe_bytes.len() > self.overlay_end
    }
}

/// Locates `FirstHeader` on a 512-byte boundary in `exe_bytes`, validates its length bounds
/// and CRC32 (when enabled), and returns the parsed overlay metadata.
///
/// Matches `loadHeaders` (`Source/exehead/fileform.c`) in standard NSIS v3.12:
/// - Scans offsets `512, 1024, 1536, ...` (offset 0 is never valid in NSIS).
/// - Accepts the first offset whose `FirstHeader` matches `FIRST_HEADER_SIGNATURE`
///   and `(flags & !FH_FLAGS_MASK) == 0`.
/// - Validates `length_of_all_following_data` fits within `exe_bytes[overlay_offset..]`.
/// - When CRC is enabled (`first_header.has_crc()`), verifies the trailing 4-byte little-endian
///   CRC32 at `overlay_end - 4` against `nsis_crc32(0, &exe_bytes[512..overlay_end - 4])`,
///   allowing appended data after `overlay_end` (e.g. Authenticode signatures).
pub fn parse_installer_overlay(exe_bytes: &[u8]) -> Result<ParsedOverlay, FormatError> {
    if exe_bytes.len() < OVERLAY_ALIGNMENT + FIRST_HEADER_SIZE {
        return Err(FormatError::HeaderNotFound);
    }

    let mut found: Option<(usize, FirstHeader)> = None;
    let mut offset = OVERLAY_ALIGNMENT;
    while offset + FIRST_HEADER_SIZE <= exe_bytes.len() {
        let fh = FirstHeader::from_le_bytes(&exe_bytes[offset..offset + FIRST_HEADER_SIZE])?;
        if fh.is_valid() {
            found = Some((offset, fh));
            break;
        }
        offset += OVERLAY_ALIGNMENT;
    }

    let (overlay_offset, first_header) = found.ok_or(FormatError::HeaderNotFound)?;

    let has_crc = first_header.has_crc();
    let min_overlay_len = FIRST_HEADER_SIZE + if has_crc { CRC32_TRAILER_SIZE } else { 0 };
    let total_len = first_header.length_of_all_following_data as usize;

    let overlay_end = match overlay_offset.checked_add(total_len) {
        Some(end) if total_len >= min_overlay_len && end <= exe_bytes.len() => end,
        _ => {
            return Err(FormatError::InvalidOverlayLength {
                overlay_offset,
                length: first_header.length_of_all_following_data,
                file_len: exe_bytes.len(),
            });
        }
    };

    let data_offset = overlay_offset + FIRST_HEADER_SIZE;

    let (payload_end, crc_offset, crc32) = if has_crc {
        let crc_off = overlay_end - CRC32_TRAILER_SIZE;
        let expected = u32::from_le_bytes([
            exe_bytes[crc_off],
            exe_bytes[crc_off + 1],
            exe_bytes[crc_off + 2],
            exe_bytes[crc_off + 3],
        ]);
        let actual = nsis_crc32(0, &exe_bytes[CRC_SKIP_PREFIX_BYTES..crc_off]);
        if actual != expected {
            return Err(FormatError::CrcMismatch { expected, actual });
        }
        (crc_off, Some(crc_off), Some(expected))
    } else {
        (overlay_end, None, None)
    };

    Ok(ParsedOverlay {
        overlay_offset,
        data_offset,
        payload_end,
        overlay_end,
        crc_offset,
        crc32,
        first_header,
    })
}
