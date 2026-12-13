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

use super::cursor::{CursorReader, CursorWriter};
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

    fn write_header_fields(&self, w: &mut CursorWriter<'_>) {
        w.write_i32(self.name_ptr);
        w.write_u32(self.install_types);
        w.write_u32(self.flags);
        w.write_i32(self.code);
        w.write_i32(self.code_size);
        w.write_i32(self.size_kb);
        debug_assert_eq!(w.position(), SECTION_HEADER_SIZE);
    }

    fn read_header_fields(r: &mut CursorReader<'_>) -> Self {
        Self {
            name_ptr: r.read_i32(),
            install_types: r.read_u32(),
            flags: r.read_u32(),
            code: r.read_i32(),
            code_size: r.read_i32(),
            size_kb: r.read_i32(),
        }
    }

    /// Serializes `Section` in Unicode on-disk layout (2072 bytes, zero-filled inline `name`).
    pub fn to_le_bytes_unicode(&self) -> [u8; SECTION_SIZE_UNICODE] {
        let mut out = [0u8; SECTION_SIZE_UNICODE];
        let mut w = CursorWriter::new(&mut out);
        self.write_header_fields(&mut w);
        out
    }

    /// Serializes `Section` in Unicode on-disk layout (2072 bytes) with an inline UTF-16LE `name`.
    pub fn to_le_bytes_unicode_with_name(&self, name: &str) -> [u8; SECTION_SIZE_UNICODE] {
        let mut out = [0u8; SECTION_SIZE_UNICODE];
        let mut w = CursorWriter::new(&mut out);
        self.write_header_fields(&mut w);
        for cu in name.encode_utf16().take(NSIS_MAX_STRLEN - 1) {
            w.write_u16(cu);
        }
        out
    }

    /// Serializes `Section` in ANSI on-disk layout (1048 bytes, zero-filled inline `name`).
    pub fn to_le_bytes_ansi(&self) -> [u8; SECTION_SIZE_ANSI] {
        let mut out = [0u8; SECTION_SIZE_ANSI];
        let mut w = CursorWriter::new(&mut out);
        self.write_header_fields(&mut w);
        out
    }

    /// Serializes `Section` in ANSI on-disk layout (1048 bytes) with raw inline ANSI `name` bytes.
    pub fn to_le_bytes_ansi_with_name(&self, name: &[u8]) -> [u8; SECTION_SIZE_ANSI] {
        let mut out = [0u8; SECTION_SIZE_ANSI];
        let mut w = CursorWriter::new(&mut out);
        self.write_header_fields(&mut w);
        let copy_len = name.len().min(NSIS_MAX_STRLEN - 1);
        w.write_bytes(&name[..copy_len]);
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
        let mut r = CursorReader::new(bytes, SECTION_SIZE_UNICODE)?;
        Ok(Self::read_header_fields(&mut r))
    }

    /// Deserializes `Section` from at least 1048 bytes (ANSI on-disk layout).
    pub fn from_le_bytes_ansi(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = CursorReader::new(bytes, SECTION_SIZE_ANSI)?;
        Ok(Self::read_header_fields(&mut r))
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
