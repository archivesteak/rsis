//! Error types for NSIS binary format serialization and parsing.

use std::fmt;

use super::header::BlockKind;

/// Errors returned when parsing, validating, or encoding NSIS v3.12 binary structures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    /// The input byte slice was shorter than required for the structure.
    BufferTooShort { expected: usize, actual: usize },

    /// The `FirstHeader` signature (`0xDEADBEEF` + `"NullsoftInst"`) did not match.
    InvalidSignature([u32; 4]),

    /// The `FirstHeader` flags contained unsupported bits outside `FH_FLAGS_MASK`.
    InvalidFirstHeaderFlags(u32),

    /// No valid `FirstHeader` was found on any 512-byte boundary in the executable.
    HeaderNotFound,

    /// The `FirstHeader.length_of_all_following_data` was invalid for the executable size.
    InvalidOverlayLength {
        overlay_offset: usize,
        length: u32,
        file_len: usize,
    },

    /// CRC32 verification failed for the installer image.
    CrcMismatch { expected: u32, actual: u32 },

    /// An instruction opcode discriminant was not recognized for NSIS v3.12.
    UnknownOpcode(u32),

    /// A 64-bit block offset exceeded `u32::MAX`.
    OffsetOverflow(u64),

    /// A 64-bit `CtlColors` brush field exceeded 32-bit signed range.
    BrushValueOverflow(i64),

    /// A coded NSIS string index (variable or langstring) exceeded `MAX_CODED` (`0x3FFF`).
    CodedValueOutOfRange(u16),

    /// A string literal contained an embedded NUL character, which terminates NSIS strings.
    EmbeddedNull,

    /// A shell folder token had an invalid zero CSIDL byte that would embed a NUL terminator.
    InvalidShellCode { current_user: u8, all_users: u8 },

    /// A UTF-16LE string slice had an odd number of bytes.
    OddUnicodeByteLength(usize),

    /// An escape code (`NS_LANG_CODE`, `NS_SHELL_CODE`, `NS_VAR_CODE`, `NS_SKIP_CODE`) was
    /// truncated before its operand.
    TruncatedEscapeSequence { code: u8 },

    /// Decoding UTF-16 code units into a Rust `String` failed (unpaired surrogate).
    InvalidUtf16,

    /// Encoding a Rust `str` into the target ANSI codepage failed with unmappable characters.
    AnsiEncodingFailed { encoding: &'static str },

    /// A language table size was smaller than the fixed header or not aligned to 4-byte entries.
    InvalidLangTableSize(usize),

    /// A string table offset was out of bounds.
    StringOffsetOutOfBounds { offset: usize, len: usize },

    /// A header block offset, item count, or byte span was invalid, overflowed,
    /// or extended outside the decompressed header buffer.
    InvalidBlockBounds {
        block: BlockKind,
        offset: usize,
        count: u32,
        header_len: usize,
    },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort { expected, actual } => {
                write!(
                    f,
                    "buffer too short: expected at least {expected} bytes, got {actual}"
                )
            }
            Self::InvalidSignature(sig) => {
                write!(f, "invalid NSIS first header signature: {sig:#010x?}")
            }
            Self::InvalidFirstHeaderFlags(flags) => {
                write!(f, "invalid NSIS first header flags: {flags:#010x}")
            }
            Self::HeaderNotFound => {
                f.write_str("NSIS first header not found on any 512-byte boundary")
            }
            Self::InvalidOverlayLength {
                overlay_offset,
                length,
                file_len,
            } => write!(
                f,
                "invalid overlay length {length} at offset {overlay_offset} for file of size {file_len}"
            ),
            Self::CrcMismatch { expected, actual } => write!(
                f,
                "CRC32 mismatch: expected {expected:#010x}, computed {actual:#010x}"
            ),
            Self::UnknownOpcode(op) => {
                write!(f, "unknown NSIS opcode discriminant: {op}")
            }
            Self::OffsetOverflow(off) => {
                write!(f, "block offset {off} exceeds 32-bit range")
            }
            Self::BrushValueOverflow(val) => {
                write!(f, "CtlColors brush value {val} exceeds 32-bit range")
            }
            Self::CodedValueOutOfRange(val) => {
                write!(f, "coded index {val} exceeds NSIS MAX_CODED (0x3FFF)")
            }
            Self::EmbeddedNull => {
                f.write_str("NSIS string literal cannot contain an embedded NUL character")
            }
            Self::InvalidShellCode {
                current_user,
                all_users,
            } => write!(
                f,
                "invalid NSIS shell folder code ({current_user:#04x}, {all_users:#04x})"
            ),
            Self::OddUnicodeByteLength(len) => {
                write!(f, "UTF-16LE NSIS string has odd byte length: {len}")
            }
            Self::TruncatedEscapeSequence { code } => {
                write!(f, "truncated NSIS string escape sequence for code {code:#04x}")
            }
            Self::InvalidUtf16 => f.write_str("invalid UTF-16 sequence in NSIS Unicode string"),
            Self::AnsiEncodingFailed { encoding } => {
                write!(f, "failed to encode string into ANSI codepage {encoding}")
            }
            Self::InvalidLangTableSize(sz) => {
                write!(f, "invalid language table size: {sz} bytes")
            }
            Self::StringOffsetOutOfBounds { offset, len } => write!(
                f,
                "string table offset {offset} out of bounds (table length {len})"
            ),
            Self::InvalidBlockBounds {
                block,
                offset,
                count,
                header_len,
            } => write!(
                f,
                "invalid header block {block:?} bounds (offset {offset}, count {count}, header length {header_len})"
            ),
        }
    }
}

impl std::error::Error for FormatError {}
