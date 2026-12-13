//! NSIS `FirstHeader`, `BlockKind`, `BlockHeader`, `CommonHeader`, and header flags.
//!
//! Matches `Source/exehead/fileform.h`, `Source/fileform.cpp`, and `SCons/config.py`
//! defaults for standard NSIS v3.12.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::FormatError;

/// Maximum NSIS runtime string length in characters (`NSIS_MAX_STRLEN`, default 1024).
pub const NSIS_MAX_STRLEN: usize = 1024;

/// Maximum number of install types (`NSIS_MAX_INST_TYPES`, default 32).
pub const NSIS_MAX_INST_TYPES: usize = 32;

/// Number of entries in `CommonHeader::install_types` (`NSIS_MAX_INST_TYPES + 1` = 33).
pub const INSTALL_TYPES_LEN: usize = NSIS_MAX_INST_TYPES + 1;

/// Default NSIS language ID (`NSIS_DEFAULT_LANG`, English = 1033).
pub const NSIS_DEFAULT_LANG: u16 = 1033;

/// Number of header blocks in standard NSIS v3.12 (`BLOCKS_NUM` = 8).
pub const BLOCKS_NUM: usize = 8;

/// Exact serialized byte size of `FirstHeader` (7 `u32`s = 28 bytes).
pub const FIRST_HEADER_SIZE: usize = 28;

/// Exact serialized byte size of `BlockHeader` for 32-bit targets (8 bytes).
pub const BLOCK_HEADER_SIZE: usize = 8;

/// Exact serialized byte size of `BlockHeader` for 64-bit targets (12 bytes).
pub const BLOCK_HEADER_SIZE_64: usize = 12;

/// Exact serialized byte size of `CommonHeader` for 32-bit targets (300 bytes).
pub const COMMON_HEADER_SIZE: usize = 300;

/// Exact serialized byte size of `CommonHeader` for 64-bit targets (`300 + 8 * 4 = 332` bytes).
pub const COMMON_HEADER_SIZE_64: usize = COMMON_HEADER_SIZE + BLOCKS_NUM * 4;

// `FirstHeader` flags (`FH_FLAGS_*` in `Source/exehead/fileform.h`).
pub const FH_FLAGS_MASK: u32 = 15;
pub const FH_FLAGS_UNINSTALL: u32 = 1;
pub const FH_FLAGS_SILENT: u32 = 2;
pub const FH_FLAGS_NO_CRC: u32 = 4;
pub const FH_FLAGS_FORCE_CRC: u32 = 8;

// `FirstHeader` signature magic words (`0xDEADBEEF` + `"NullsoftInst"` in LE).
pub const FH_SIG: u32 = 0xDEAD_BEEF;
pub const FH_INT1: u32 = 0x6C6C_754E; // "Null"
pub const FH_INT2: u32 = 0x7466_6F73; // "soft"
pub const FH_INT3: u32 = 0x7473_6E49; // "Inst"

/// Full 16-byte `FirstHeader` signature (`[FH_SIG, FH_INT1, FH_INT2, FH_INT3]`).
pub const FIRST_HEADER_SIGNATURE: [u32; 4] = [FH_SIG, FH_INT1, FH_INT2, FH_INT3];

/// Exact binary match to `firstheader` in `Source/exehead/fileform.h` (28 bytes).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct FirstHeader {
    /// `FH_FLAGS_*` flags.
    pub flags: u32,
    /// Signature magic `[FH_SIG, FH_INT1, FH_INT2, FH_INT3]` (`0xDEADBEEF` + `"NullsoftInst"`).
    pub siginfo: [u32; 4],
    /// Uncompressed size of `CommonHeader` + all blocks (`header+pages+sections+entries+strings+...`).
    pub length_of_header: u32,
    /// Length of all overlay data including this `FirstHeader` (28 bytes), compressed headers,
    /// datablock, and trailing 4-byte CRC (if CRC is enabled).
    pub length_of_all_following_data: u32,
}

impl FirstHeader {
    /// Creates a new `FirstHeader` initialized with `FIRST_HEADER_SIGNATURE`.
    pub const fn new(
        flags: u32,
        length_of_header: u32,
        length_of_all_following_data: u32,
    ) -> Self {
        Self {
            flags,
            siginfo: FIRST_HEADER_SIGNATURE,
            length_of_header,
            length_of_all_following_data,
        }
    }

    /// Returns `true` if `siginfo == FIRST_HEADER_SIGNATURE`.
    pub const fn is_valid_signature(&self) -> bool {
        self.siginfo[0] == FIRST_HEADER_SIGNATURE[0]
            && self.siginfo[1] == FIRST_HEADER_SIGNATURE[1]
            && self.siginfo[2] == FIRST_HEADER_SIGNATURE[2]
            && self.siginfo[3] == FIRST_HEADER_SIGNATURE[3]
    }

    /// Returns `true` if the signature matches AND no reserved flag bits outside
    /// `FH_FLAGS_MASK` are set (matching `loadHeaders` in `Source/exehead/fileform.c`).
    pub const fn is_valid(&self) -> bool {
        (self.flags & !FH_FLAGS_MASK) == 0 && self.is_valid_signature()
    }

    /// Validates both signature and flags, returning a structured `FormatError` on failure.
    pub const fn validate(&self) -> Result<(), FormatError> {
        if !self.is_valid_signature() {
            return Err(FormatError::InvalidSignature(self.siginfo));
        }
        if (self.flags & !FH_FLAGS_MASK) != 0 {
            return Err(FormatError::InvalidFirstHeaderFlags(self.flags));
        }
        Ok(())
    }

    /// Returns `true` if `FH_FLAGS_UNINSTALL` is set.
    pub const fn is_uninstall(&self) -> bool {
        (self.flags & FH_FLAGS_UNINSTALL) != 0
    }

    /// Returns `true` if `FH_FLAGS_SILENT` is set.
    pub const fn is_silent(&self) -> bool {
        (self.flags & FH_FLAGS_SILENT) != 0
    }

    /// Returns `true` if CRC32 verification is enabled for this installer
    /// (`FH_FLAGS_FORCE_CRC` overrides `FH_FLAGS_NO_CRC`, matching `fileform.c`).
    pub const fn has_crc(&self) -> bool {
        (self.flags & FH_FLAGS_FORCE_CRC) != 0 || (self.flags & FH_FLAGS_NO_CRC) == 0
    }

    /// Serializes `FirstHeader` into 28 little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; FIRST_HEADER_SIZE] {
        let mut out = [0u8; FIRST_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.siginfo[0].to_le_bytes());
        out[8..12].copy_from_slice(&self.siginfo[1].to_le_bytes());
        out[12..16].copy_from_slice(&self.siginfo[2].to_le_bytes());
        out[16..20].copy_from_slice(&self.siginfo[3].to_le_bytes());
        out[20..24].copy_from_slice(&self.length_of_header.to_le_bytes());
        out[24..28].copy_from_slice(&self.length_of_all_following_data.to_le_bytes());
        out
    }

    /// Deserializes `FirstHeader` from at least 28 little-endian bytes.
    ///
    /// Note: this performs raw deserialization; call [`FirstHeader::validate`] or
    /// [`FirstHeader::is_valid`] to verify the signature and flags.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < FIRST_HEADER_SIZE {
            return Err(FormatError::BufferTooShort {
                expected: FIRST_HEADER_SIZE,
                actual: bytes.len(),
            });
        }
        let read_u32 = |off: usize| -> u32 {
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
        };
        Ok(Self {
            flags: read_u32(0),
            siginfo: [read_u32(4), read_u32(8), read_u32(12), read_u32(16)],
            length_of_header: read_u32(20),
            length_of_all_following_data: read_u32(24),
        })
    }
}

/// Indices into `CommonHeader::blocks` (`NB_*` in `Source/exehead/fileform.h`).
#[repr(usize)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum BlockKind {
    /// `NB_PAGES` = 0 (`struct page` array)
    Pages = 0,
    /// `NB_SECTIONS` = 1 (`struct section` array)
    Sections = 1,
    /// `NB_ENTRIES` = 2 (`struct entry` array)
    Entries = 2,
    /// `NB_STRINGS` = 3 (NUL-separated string table)
    Strings = 3,
    /// `NB_LANGTABLES` = 4 (language tables)
    LangTables = 4,
    /// `NB_CTLCOLORS` = 5 (`struct ctlcolors` array)
    CtlColors = 5,
    /// `NB_BGFONT` = 6 (`LOGFONT` for background gradient text)
    BgFont = 6,
    /// `NB_DATA` = 7 (datablock offset, filled at runtime by exehead)
    Data = 7,
}

impl BlockKind {
    /// All 8 block kinds in header order.
    pub const ALL: [BlockKind; BLOCKS_NUM] = [
        Self::Pages,
        Self::Sections,
        Self::Entries,
        Self::Strings,
        Self::LangTables,
        Self::CtlColors,
        Self::BgFont,
        Self::Data,
    ];

    /// Converts an index `0..8` to `BlockKind`.
    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Pages),
            1 => Some(Self::Sections),
            2 => Some(Self::Entries),
            3 => Some(Self::Strings),
            4 => Some(Self::LangTables),
            5 => Some(Self::CtlColors),
            6 => Some(Self::BgFont),
            7 => Some(Self::Data),
            _ => None,
        }
    }

    /// Returns the index (`0..8`) into `CommonHeader::blocks`.
    pub const fn as_index(self) -> usize {
        self as usize
    }
}

/// Exact match to `struct block_header` in `Source/exehead/fileform.h`.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct BlockHeader {
    /// Byte offset from the start of the decompressed header buffer.
    pub offset: u32,
    /// Number of items in this block (`0` for `Strings`, `BgFont`, `Data`).
    pub num: u32,
}

impl BlockHeader {
    /// Serializes `BlockHeader` for 32-bit targets (8 bytes: `u32` offset + `u32` num).
    pub fn to_le_bytes(&self) -> [u8; BLOCK_HEADER_SIZE] {
        let mut out = [0u8; BLOCK_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.offset.to_le_bytes());
        out[4..8].copy_from_slice(&self.num.to_le_bytes());
        out
    }

    /// Deserializes `BlockHeader` for 32-bit targets (8 bytes).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < BLOCK_HEADER_SIZE {
            return Err(FormatError::BufferTooShort {
                expected: BLOCK_HEADER_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            offset: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            num: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }

    /// Serializes `BlockHeader` for 64-bit targets (12 bytes: `u64` offset + `u32` num),
    /// matching `block_header_writer::write` in `Source/fileform.cpp`.
    pub fn to_le_bytes_64(&self) -> [u8; BLOCK_HEADER_SIZE_64] {
        let mut out = [0u8; BLOCK_HEADER_SIZE_64];
        out[0..8].copy_from_slice(&(self.offset as u64).to_le_bytes());
        out[8..12].copy_from_slice(&self.num.to_le_bytes());
        out
    }

    /// Deserializes `BlockHeader` for 64-bit targets (12 bytes).
    pub fn from_le_bytes_64(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < BLOCK_HEADER_SIZE_64 {
            return Err(FormatError::BufferTooShort {
                expected: BLOCK_HEADER_SIZE_64,
                actual: bytes.len(),
            });
        }
        let offset64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let offset = u32::try_from(offset64).map_err(|_| FormatError::OffsetOverflow(offset64))?;
        let num = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        Ok(Self { offset, num })
    }
}

// `CommonHeader` flags (`CH_FLAGS_*` in `Source/exehead/fileform.h`).
pub const CH_FLAGS_DETAILS_SHOWDETAILS: u32 = 1;
pub const CH_FLAGS_DETAILS_NEVERSHOW: u32 = 2;
pub const CH_FLAGS_PROGRESS_COLORED: u32 = 4;
pub const CH_FLAGS_SILENT: u32 = 8;
pub const CH_FLAGS_SILENT_LOG: u32 = 16;
pub const CH_FLAGS_AUTO_CLOSE: u32 = 32;
pub const CH_FLAGS_DIR_NO_SHOW: u32 = 64;
pub const CH_FLAGS_NO_ROOT_DIR: u32 = 128;
pub const CH_FLAGS_COMP_ONLY_ON_CUSTOM: u32 = 256;
pub const CH_FLAGS_NO_CUSTOM: u32 = 512;

/// Callback indices (`CB_*` in `Source/exehead/fileform.h`).
#[repr(usize)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CallbackKind {
    OnInit = 0,
    OnInstSuccess = 1,
    OnInstFailed = 2,
    OnUserAbort = 3,
    OnGuiInit = 4,
    OnGuiEnd = 5,
    OnMouseOverSection = 6,
    OnVerifyInstDir = 7,
    OnSelChange = 8,
    OnRebootFailed = 9,
}

#[cfg(feature = "serde")]
mod serde_install_types {
    use super::INSTALL_TYPES_LEN;
    use serde::de::{self, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(arr: &[i32; INSTALL_TYPES_LEN], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tup = serializer.serialize_tuple(INSTALL_TYPES_LEN)?;
        for &elem in arr {
            tup.serialize_element(&elem)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[i32; INSTALL_TYPES_LEN], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ArrayVisitor;

        impl<'de> Visitor<'de> for ArrayVisitor {
            type Value = [i32; INSTALL_TYPES_LEN];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "an array of {} i32 values", INSTALL_TYPES_LEN)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut arr = [0i32; INSTALL_TYPES_LEN];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(arr)
            }
        }

        deserializer.deserialize_tuple(INSTALL_TYPES_LEN, ArrayVisitor)
    }
}

/// Exact match to `struct header` in `Source/exehead/fileform.h` for standard NSIS v3.12.
///
/// Serialized size:
/// - 32-bit targets (`x86-unicode`, `x86-ansi`): **300 bytes** (`COMMON_HEADER_SIZE`)
/// - 64-bit targets (`amd64-unicode`, `arm64-unicode`): **332 bytes** (`COMMON_HEADER_SIZE_64`)
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CommonHeader {
    /// `CH_FLAGS_*` bitmask (offset 0).
    pub flags: u32,
    /// Block directory for all 8 NSIS blocks (offset 4, 64 B on 32-bit / 96 B on 64-bit).
    pub blocks: [BlockHeader; BLOCKS_NUM],

    /// `InstallDirRegKey` root key (`HKEY_*`, `0` if unset; offset 68 on 32-bit).
    pub install_reg_rootkey: u32,
    /// `InstallDirRegKey` subkey string offset (unprocessed; offset 72).
    pub install_reg_key_ptr: i32,
    /// `InstallDirRegKey` value name string offset (unprocessed; offset 76).
    pub install_reg_value_ptr: i32,

    /// Background gradient top RGB color, `-1` if disabled (offset 80).
    pub bg_color1: i32,
    /// Background gradient bottom RGB color, `-1` if disabled (offset 84).
    pub bg_color2: i32,
    /// Background gradient text RGB color, `-1` if disabled (offset 88).
    pub bg_textcolor: i32,

    /// Installation log listbox background `COLORREF` (offset 92).
    pub lb_bg: u32,
    /// Installation log listbox foreground `COLORREF` (offset 96).
    pub lb_fg: u32,

    /// Byte size of each language table entry in `NB_LANGTABLES` (offset 100).
    pub langtable_size: u32,

    /// License RichEdit background color (`-COLOR_BTNFACE` = `-15` default; offset 104).
    pub license_bg: i32,

    /// `.onInit` entry index, `-1` if unset (offset 108).
    pub code_on_init: i32,
    /// `.onInstSuccess` entry index, `-1` if unset (offset 112).
    pub code_on_inst_success: i32,
    /// `.onInstFailed` entry index, `-1` if unset (offset 116).
    pub code_on_inst_failed: i32,
    /// `.onUserAbort` entry index, `-1` if unset (offset 120).
    pub code_on_user_abort: i32,
    /// `.onGUIInit` entry index, `-1` if unset (offset 124).
    pub code_on_gui_init: i32,
    /// `.onGUIEnd` entry index, `-1` if unset (offset 128).
    pub code_on_gui_end: i32,
    /// `.onMouseOverSection` entry index, `-1` if unset (offset 132).
    pub code_on_mouse_over_section: i32,
    /// `.onVerifyInstDir` entry index, `-1` if unset (offset 136).
    pub code_on_verify_inst_dir: i32,
    /// `.onSelChange` entry index, `-1` if unset (offset 140).
    pub code_on_sel_change: i32,
    /// `.onRebootFailed` entry index, `-1` if unset (offset 144).
    pub code_on_reboot_failed: i32,

    /// Install type names (`NSIS_MAX_INST_TYPES + 1 = 33`; index 32 is "Custom"; offset 148).
    #[cfg_attr(feature = "serde", serde(with = "serde_install_types"))]
    pub install_types: [i32; INSTALL_TYPES_LEN],

    /// Default `$INSTDIR` string offset (offset 280).
    pub install_directory_ptr: i32,
    /// Auto-append suffix string offset for directory selection (offset 284).
    pub install_directory_auto_append: i32,

    /// Uninstaller child temp executable path string offset (`$TEMP\Un.exe`; offset 288).
    pub str_uninstchild: i32,
    /// Uninstaller child command line string offset (offset 292).
    pub str_uninstcmd: i32,

    /// `$WINDIR\wininit.ini` path string offset for Win9x reboot delete/rename (offset 296).
    pub str_wininit: i32,
}

impl Default for CommonHeader {
    /// Returns the default installer `CommonHeader` matching `CEXEBuild::CEXEBuild`.
    fn default() -> Self {
        Self::installer_default()
    }
}

impl CommonHeader {
    /// Default installer header matching `build_header` initialization in `Source/build.cpp`.
    pub fn installer_default() -> Self {
        Self {
            flags: CH_FLAGS_NO_ROOT_DIR,
            blocks: [BlockHeader::default(); BLOCKS_NUM],
            install_reg_rootkey: 0,
            install_reg_key_ptr: 0,
            install_reg_value_ptr: 0,
            bg_color1: -1,
            bg_color2: -1,
            bg_textcolor: -1,
            lb_bg: 0x0000_0000,
            lb_fg: 0x0000_FF00, // RGB(0, 255, 0)
            langtable_size: 0,
            license_bg: -15, // -COLOR_BTNFACE
            code_on_init: -1,
            code_on_inst_success: -1,
            code_on_inst_failed: -1,
            code_on_user_abort: -1,
            code_on_gui_init: -1,
            code_on_gui_end: -1,
            code_on_mouse_over_section: -1,
            code_on_verify_inst_dir: -1,
            code_on_sel_change: -1,
            code_on_reboot_failed: -1,
            install_types: [0; INSTALL_TYPES_LEN],
            install_directory_ptr: 0,
            install_directory_auto_append: 0,
            str_uninstchild: -1,
            str_uninstcmd: -1,
            str_wininit: -1,
        }
    }

    /// Default uninstaller header matching `build_uninst` initialization in `Source/build.cpp`.
    pub fn uninstaller_default() -> Self {
        let mut h = Self::installer_default();
        h.flags = 0;
        h
    }

    /// Returns a reference to the requested block header.
    pub const fn block(&self, kind: BlockKind) -> &BlockHeader {
        &self.blocks[kind.as_index()]
    }

    /// Returns a mutable reference to the requested block header.
    pub fn block_mut(&mut self, kind: BlockKind) -> &mut BlockHeader {
        &mut self.blocks[kind.as_index()]
    }

    /// Returns `true` if a background gradient window (`BGGradient`) is enabled (`bg_color1 != -1`).
    pub const fn has_bg_gradient(&self) -> bool {
        self.bg_color1 != -1
    }

    /// Reads the callback entry index for `kind` (`-1` if unset).
    pub const fn callback(&self, kind: CallbackKind) -> i32 {
        match kind {
            CallbackKind::OnInit => self.code_on_init,
            CallbackKind::OnInstSuccess => self.code_on_inst_success,
            CallbackKind::OnInstFailed => self.code_on_inst_failed,
            CallbackKind::OnUserAbort => self.code_on_user_abort,
            CallbackKind::OnGuiInit => self.code_on_gui_init,
            CallbackKind::OnGuiEnd => self.code_on_gui_end,
            CallbackKind::OnMouseOverSection => self.code_on_mouse_over_section,
            CallbackKind::OnVerifyInstDir => self.code_on_verify_inst_dir,
            CallbackKind::OnSelChange => self.code_on_sel_change,
            CallbackKind::OnRebootFailed => self.code_on_reboot_failed,
        }
    }

    /// Sets the callback entry index for `kind`.
    pub fn set_callback(&mut self, kind: CallbackKind, addr: i32) {
        match kind {
            CallbackKind::OnInit => self.code_on_init = addr,
            CallbackKind::OnInstSuccess => self.code_on_inst_success = addr,
            CallbackKind::OnInstFailed => self.code_on_inst_failed = addr,
            CallbackKind::OnUserAbort => self.code_on_user_abort = addr,
            CallbackKind::OnGuiInit => self.code_on_gui_init = addr,
            CallbackKind::OnGuiEnd => self.code_on_gui_end = addr,
            CallbackKind::OnMouseOverSection => self.code_on_mouse_over_section = addr,
            CallbackKind::OnVerifyInstDir => self.code_on_verify_inst_dir = addr,
            CallbackKind::OnSelChange => self.code_on_sel_change = addr,
            CallbackKind::OnRebootFailed => self.code_on_reboot_failed = addr,
        }
    }

    fn write_tail(&self, out: &mut [u8]) {
        let mut off = 0usize;
        let mut put4 = |bytes: [u8; 4]| {
            out[off..off + 4].copy_from_slice(&bytes);
            off += 4;
        };

        put4(self.install_reg_rootkey.to_le_bytes());
        put4(self.install_reg_key_ptr.to_le_bytes());
        put4(self.install_reg_value_ptr.to_le_bytes());

        put4(self.bg_color1.to_le_bytes());
        put4(self.bg_color2.to_le_bytes());
        put4(self.bg_textcolor.to_le_bytes());

        put4(self.lb_bg.to_le_bytes());
        put4(self.lb_fg.to_le_bytes());

        put4(self.langtable_size.to_le_bytes());
        put4(self.license_bg.to_le_bytes());

        put4(self.code_on_init.to_le_bytes());
        put4(self.code_on_inst_success.to_le_bytes());
        put4(self.code_on_inst_failed.to_le_bytes());
        put4(self.code_on_user_abort.to_le_bytes());
        put4(self.code_on_gui_init.to_le_bytes());
        put4(self.code_on_gui_end.to_le_bytes());
        put4(self.code_on_mouse_over_section.to_le_bytes());
        put4(self.code_on_verify_inst_dir.to_le_bytes());
        put4(self.code_on_sel_change.to_le_bytes());
        put4(self.code_on_reboot_failed.to_le_bytes());

        for t in self.install_types {
            put4(t.to_le_bytes());
        }

        put4(self.install_directory_ptr.to_le_bytes());
        put4(self.install_directory_auto_append.to_le_bytes());

        put4(self.str_uninstchild.to_le_bytes());
        put4(self.str_uninstcmd.to_le_bytes());
        put4(self.str_wininit.to_le_bytes());

        debug_assert_eq!(off, 232);
    }

    fn read_tail(flags: u32, blocks: [BlockHeader; BLOCKS_NUM], tail: &[u8]) -> Self {
        let read_u32 = |idx: usize| -> u32 {
            let off = idx * 4;
            u32::from_le_bytes([tail[off], tail[off + 1], tail[off + 2], tail[off + 3]])
        };
        let read_i32 = |idx: usize| -> i32 {
            let off = idx * 4;
            i32::from_le_bytes([tail[off], tail[off + 1], tail[off + 2], tail[off + 3]])
        };

        let mut install_types = [0i32; INSTALL_TYPES_LEN];
        for (i, slot) in install_types.iter_mut().enumerate() {
            *slot = read_i32(20 + i);
        }

        Self {
            flags,
            blocks,
            install_reg_rootkey: read_u32(0),
            install_reg_key_ptr: read_i32(1),
            install_reg_value_ptr: read_i32(2),
            bg_color1: read_i32(3),
            bg_color2: read_i32(4),
            bg_textcolor: read_i32(5),
            lb_bg: read_u32(6),
            lb_fg: read_u32(7),
            langtable_size: read_u32(8),
            license_bg: read_i32(9),
            code_on_init: read_i32(10),
            code_on_inst_success: read_i32(11),
            code_on_inst_failed: read_i32(12),
            code_on_user_abort: read_i32(13),
            code_on_gui_init: read_i32(14),
            code_on_gui_end: read_i32(15),
            code_on_mouse_over_section: read_i32(16),
            code_on_verify_inst_dir: read_i32(17),
            code_on_sel_change: read_i32(18),
            code_on_reboot_failed: read_i32(19),
            install_types,
            install_directory_ptr: read_i32(53),
            install_directory_auto_append: read_i32(54),
            str_uninstchild: read_i32(55),
            str_uninstcmd: read_i32(56),
            str_wininit: read_i32(57),
        }
    }

    /// Serializes `CommonHeader` for 32-bit targets (exact 300 bytes) matching `header_writer::write`.
    pub fn to_le_bytes(&self) -> [u8; COMMON_HEADER_SIZE] {
        let mut out = [0u8; COMMON_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.flags.to_le_bytes());
        for (i, blk) in self.blocks.iter().enumerate() {
            let off = 4 + i * BLOCK_HEADER_SIZE;
            out[off..off + BLOCK_HEADER_SIZE].copy_from_slice(&blk.to_le_bytes());
        }
        self.write_tail(&mut out[68..]);
        out
    }

    /// Deserializes `CommonHeader` from at least 300 little-endian bytes (32-bit target).
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < COMMON_HEADER_SIZE {
            return Err(FormatError::BufferTooShort {
                expected: COMMON_HEADER_SIZE,
                actual: bytes.len(),
            });
        }
        let flags = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut blocks = [BlockHeader::default(); BLOCKS_NUM];
        for (i, slot) in blocks.iter_mut().enumerate() {
            let off = 4 + i * BLOCK_HEADER_SIZE;
            *slot = BlockHeader::from_le_bytes(&bytes[off..off + BLOCK_HEADER_SIZE])?;
        }
        Ok(Self::read_tail(flags, blocks, &bytes[68..COMMON_HEADER_SIZE]))
    }

    /// Serializes `CommonHeader` for 64-bit targets (exact 332 bytes).
    pub fn to_le_bytes_64(&self) -> [u8; COMMON_HEADER_SIZE_64] {
        let mut out = [0u8; COMMON_HEADER_SIZE_64];
        out[0..4].copy_from_slice(&self.flags.to_le_bytes());
        for (i, blk) in self.blocks.iter().enumerate() {
            let off = 4 + i * BLOCK_HEADER_SIZE_64;
            out[off..off + BLOCK_HEADER_SIZE_64].copy_from_slice(&blk.to_le_bytes_64());
        }
        self.write_tail(&mut out[100..]);
        out
    }

    /// Deserializes `CommonHeader` from at least 332 little-endian bytes (64-bit target).
    pub fn from_le_bytes_64(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < COMMON_HEADER_SIZE_64 {
            return Err(FormatError::BufferTooShort {
                expected: COMMON_HEADER_SIZE_64,
                actual: bytes.len(),
            });
        }
        let flags = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let mut blocks = [BlockHeader::default(); BLOCKS_NUM];
        for (i, slot) in blocks.iter_mut().enumerate() {
            let off = 4 + i * BLOCK_HEADER_SIZE_64;
            *slot = BlockHeader::from_le_bytes_64(&bytes[off..off + BLOCK_HEADER_SIZE_64])?;
        }
        Ok(Self::read_tail(
            flags,
            blocks,
            &bytes[100..COMMON_HEADER_SIZE_64],
        ))
    }
}
