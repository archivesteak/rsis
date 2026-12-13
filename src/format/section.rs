//! NSIS section structure (`struct section`) and `SF_*` flags.
//!
//! On disk in NSIS v3.12 (`Source/exehead/fileform.h` and `Source/fileform.cpp`),
//! each `section` consists of 6 32-bit fields (24 bytes) followed by an inline
//! `TCHAR name[NSIS_MAX_STRLEN]` buffer (`NSIS_MAX_STRLEN = 1024`), which is
//! zero-filled by `makensis` and populated at runtime from `name_ptr`:
//! - Unicode installers: `24 + 1024 * 2 = 2072` bytes
//! - ANSI installers: `24 + 1024 * 1 = 1048` bytes

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::FormatError;
use super::header::NSIS_MAX_STRLEN;

/// Size of the 6 fixed 32-bit fields at the start of `struct section` (24 bytes).
pub const SECTION_HEADER_SIZE: usize = 24;

/// On-disk byte size of `struct section` in Unicode installers (`24 + 1024 * 2 = 2072`).
pub const SECTION_SIZE_UNICODE: usize = SECTION_HEADER_SIZE + NSIS_MAX_STRLEN * 2;

/// On-disk byte size of `struct section` in ANSI installers (`24 + 1024 * 1 = 1048`).
pub const SECTION_SIZE_ANSI: usize = SECTION_HEADER_SIZE + NSIS_MAX_STRLEN;

// Section flags (`SF_*` in `Source/exehead/fileform.h`).
pub const SF_SELECTED: u32 = 1;
pub const SF_SECGRP: u32 = 2;
pub const SF_SECGRPEND: u32 = 4;
pub const SF_BOLD: u32 = 8;
pub const SF_RO: u32 = 16;
pub const SF_EXPAND: u32 = 32;
pub const SF_PSELECTED: u32 = 64;
pub const SF_TOGGLED: u32 = 128;
pub const SF_NAMECHG: u32 = 256;

/// Exact metadata match to `struct section` in `Source/exehead/fileform.h`.
///
/// The trailing `TCHAR name[NSIS_MAX_STRLEN]` runtime buffer (2048 bytes in Unicode,
/// 1024 bytes in ANSI) is emitted as zeroes by `to_le_bytes_*` (or populated via
/// `to_le_bytes_*_with_name`) and validated for size by `from_le_bytes_*`.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Section {
    /// Initial name string offset / negative langstring index (`0` for invisible sections).
    pub name_ptr: i32,
    /// Bitmask of install types (`SectionIn`) that include this section.
    pub install_types: u32,
    /// Section flags (`SF_*`).
    pub flags: u32,
    /// Start entry index (count of `struct entry`) for this section's code.
    pub code: i32,
    /// Number of entries in this section's code.
    pub code_size: i32,
    /// Total uncompressed size of files in this section, in KiB.
    pub size_kb: i32,
}

impl Section {
    /// Returns the on-disk serialized size of a `Section` for the given target mode.
    pub const fn serialized_size(unicode: bool) -> usize {
        if unicode {
            SECTION_SIZE_UNICODE
        } else {
            SECTION_SIZE_ANSI
        }
    }

    fn write_header_fields(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.name_ptr.to_le_bytes());
        out[4..8].copy_from_slice(&self.install_types.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.code.to_le_bytes());
        out[16..20].copy_from_slice(&self.code_size.to_le_bytes());
        out[20..24].copy_from_slice(&self.size_kb.to_le_bytes());
    }

    fn read_header_fields(bytes: &[u8]) -> Self {
        Self {
            name_ptr: i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            install_types: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            flags: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            code: i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            code_size: i32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            size_kb: i32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        }
    }

    /// Serializes `Section` in Unicode on-disk layout (2072 bytes, zero-filled inline `name`).
    pub fn to_le_bytes_unicode(&self) -> [u8; SECTION_SIZE_UNICODE] {
        let mut out = [0u8; SECTION_SIZE_UNICODE];
        self.write_header_fields(&mut out);
        out
    }

    /// Serializes `Section` in Unicode on-disk layout (2072 bytes) with an inline UTF-16LE `name`.
    pub fn to_le_bytes_unicode_with_name(&self, name: &str) -> [u8; SECTION_SIZE_UNICODE] {
        let mut out = self.to_le_bytes_unicode();
        for (i, cu) in name.encode_utf16().take(NSIS_MAX_STRLEN - 1).enumerate() {
            let off = SECTION_HEADER_SIZE + i * 2;
            out[off..off + 2].copy_from_slice(&cu.to_le_bytes());
        }
        out
    }

    /// Serializes `Section` in ANSI on-disk layout (1048 bytes, zero-filled inline `name`).
    pub fn to_le_bytes_ansi(&self) -> [u8; SECTION_SIZE_ANSI] {
        let mut out = [0u8; SECTION_SIZE_ANSI];
        self.write_header_fields(&mut out);
        out
    }

    /// Serializes `Section` in ANSI on-disk layout (1048 bytes) with raw inline ANSI `name` bytes.
    pub fn to_le_bytes_ansi_with_name(&self, name: &[u8]) -> [u8; SECTION_SIZE_ANSI] {
        let mut out = self.to_le_bytes_ansi();
        let copy_len = name.len().min(NSIS_MAX_STRLEN - 1);
        out[SECTION_HEADER_SIZE..SECTION_HEADER_SIZE + copy_len]
            .copy_from_slice(&name[..copy_len]);
        out
    }

    /// Serializes `Section` to a `Vec<u8>` using either Unicode (2072 B) or ANSI (1048 B) layout.
    pub fn to_le_bytes(&self, unicode: bool) -> Vec<u8> {
        if unicode {
            self.to_le_bytes_unicode().to_vec()
        } else {
            self.to_le_bytes_ansi().to_vec()
        }
    }

    /// Deserializes `Section` from at least 2072 bytes (Unicode on-disk layout).
    pub fn from_le_bytes_unicode(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < SECTION_SIZE_UNICODE {
            return Err(FormatError::BufferTooShort {
                expected: SECTION_SIZE_UNICODE,
                actual: bytes.len(),
            });
        }
        Ok(Self::read_header_fields(bytes))
    }

    /// Deserializes `Section` from at least 1048 bytes (ANSI on-disk layout).
    pub fn from_le_bytes_ansi(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < SECTION_SIZE_ANSI {
            return Err(FormatError::BufferTooShort {
                expected: SECTION_SIZE_ANSI,
                actual: bytes.len(),
            });
        }
        Ok(Self::read_header_fields(bytes))
    }

    /// Deserializes `Section` using either Unicode (2072 B) or ANSI (1048 B) layout.
    pub fn from_le_bytes(bytes: &[u8], unicode: bool) -> Result<Self, FormatError> {
        if unicode {
            Self::from_le_bytes_unicode(bytes)
        } else {
            Self::from_le_bytes_ansi(bytes)
        }
    }
}
