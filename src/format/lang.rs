//! NSIS built-in language string indices (`Source/exehead/lang.h`) and `LangTable` binary layout.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::FormatError;

/// Fixed prefix size of a serialized language table (`LANGID(2) + dlg_offset(4) + rtl(4) = 10` bytes).
pub const LANG_TABLE_HEADER_SIZE: usize = 10;

// Built-in negative language string table indices (`Source/exehead/lang.h`).
// Negative index `x` maps to `cur_langtable[-(x + 1)]`.
pub const LANG_BRANDING: i32 = -1;
pub const LANG_CAPTION: i32 = -2;
pub const LANG_NAME: i32 = -3;
pub const LANG_SPACE_AVAIL: i32 = -4;
pub const LANG_SPACE_REQ: i32 = -5;
pub const LANG_CANTWRITE: i32 = -6;
pub const LANG_COPYFAILED: i32 = -7;
pub const LANG_COPYTO: i32 = -8;
pub const LANG_CANNOTFINDSYMBOL: i32 = -9;
pub const LANG_COULDNOTLOAD: i32 = -10;
pub const LANG_CREATEDIR: i32 = -11;
pub const LANG_CREATESHORTCUT: i32 = -12;
pub const LANG_CREATEDUNINST: i32 = -13;
pub const LANG_DELETEFILE: i32 = -14;
pub const LANG_DELETEONREBOOT: i32 = -15;
pub const LANG_ERRORCREATINGSHORTCUT: i32 = -16;
pub const LANG_ERRORCREATING: i32 = -17;
pub const LANG_ERRORDECOMPRESSING: i32 = -18;
pub const LANG_DLLREGERROR: i32 = -19;
pub const LANG_EXECSHELL: i32 = -20;
pub const LANG_EXECUTE: i32 = -21;
pub const LANG_EXTRACT: i32 = -22;
pub const LANG_ERRORWRITING: i32 = -23;
pub const LANG_INSTCORRUPTED: i32 = -24;
pub const LANG_NOOLE: i32 = -25;
pub const LANG_OUTPUTDIR: i32 = -26;
pub const LANG_REMOVEDIR: i32 = -27;
pub const LANG_RENAMEONREBOOT: i32 = -28;
pub const LANG_RENAME: i32 = -29;
pub const LANG_SKIPPED: i32 = -30;
pub const LANG_COPYDETAILS: i32 = -31;
pub const LANG_LOG_INSTALL_PROCESS: i32 = -32;
pub const LANG_BYTE: i32 = -33;
pub const LANG_KILO: i32 = -34;
pub const LANG_MEGA: i32 = -35;
pub const LANG_GIGA: i32 = -36;

/// Converts a negative NSIS language string reference (`-1`, `-2`, ...) to a 0-based
/// index into `LangTable::strings` (`-(x + 1)`), matching `LANG_STR_TAB(x)` in `lang.h`.
pub const fn lang_str_tab_index(neg_id: i32) -> Option<usize> {
    if neg_id < 0 {
        Some((-(neg_id + 1)) as usize)
    } else {
        None
    }
}

/// Binary layout of one language table in `NB_LANGTABLES` (`lang_table_writer` in `Source/fileform.cpp`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct LangTable {
    /// Win32 `LANGID` (e.g. `1033` for English US).
    pub lang_id: u16,
    /// Dialog resource offset for this language.
    pub dlg_offset: i32,
    /// Non-zero (`1`) if this language is right-to-left (RTL).
    pub rtl: i32,
    /// String table offsets for each language string entry (`strings[0]` corresponds to `LANG_BRANDING = -1`).
    pub strings: Vec<i32>,
}

impl LangTable {
    /// Returns the exact serialized byte size (`10 + 4 * strings.len()`), matching `CommonHeader::langtable_size`.
    pub fn byte_size(&self) -> usize {
        LANG_TABLE_HEADER_SIZE + self.strings.len() * 4
    }

    /// Serializes this `LangTable` into little-endian bytes matching `lang_table_writer::write`.
    pub fn to_le_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_size());
        out.extend_from_slice(&self.lang_id.to_le_bytes());
        out.extend_from_slice(&self.dlg_offset.to_le_bytes());
        out.extend_from_slice(&self.rtl.to_le_bytes());
        for &s in &self.strings {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    /// Deserializes a single `LangTable` of exact byte size `table_size` (`CommonHeader::langtable_size`).
    pub fn from_le_bytes(bytes: &[u8], table_size: usize) -> Result<Self, FormatError> {
        if table_size < LANG_TABLE_HEADER_SIZE
            || !(table_size - LANG_TABLE_HEADER_SIZE).is_multiple_of(4)
        {
            return Err(FormatError::InvalidLangTableSize(table_size));
        }
        if bytes.len() < table_size {
            return Err(FormatError::BufferTooShort {
                expected: table_size,
                actual: bytes.len(),
            });
        }
        let lang_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        let dlg_offset = i32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let rtl = i32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        let count = (table_size - LANG_TABLE_HEADER_SIZE) / 4;
        let mut strings = Vec::with_capacity(count);
        for i in 0..count {
            let off = LANG_TABLE_HEADER_SIZE + i * 4;
            strings.push(i32::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
            ]));
        }
        Ok(Self {
            lang_id,
            dlg_offset,
            rtl,
            strings,
        })
    }
}
