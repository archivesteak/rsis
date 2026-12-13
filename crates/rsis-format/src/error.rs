//! Error types for NSIS binary format serialization and parsing.

use thiserror::Error;

/// Errors returned when parsing, validating, or encoding NSIS v3.12 binary structures.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FormatError {
    /// The input byte slice was shorter than required for the structure.
    #[error("buffer too short: expected at least {expected} bytes, got {actual}")]
    BufferTooShort { expected: usize, actual: usize },

    /// The `FirstHeader` signature (`0xDEADBEEF` + `"NullsoftInst"`) did not match.
    #[error("invalid NSIS first header signature: {0:#010x?}")]
    InvalidSignature([u32; 4]),

    /// The `FirstHeader` flags contained unsupported bits outside `FH_FLAGS_MASK`.
    #[error("invalid NSIS first header flags: {0:#010x}")]
    InvalidFirstHeaderFlags(u32),

    /// No valid `FirstHeader` was found on any 512-byte boundary in the executable.
    #[error("NSIS first header not found on any 512-byte boundary")]
    HeaderNotFound,

    /// The `FirstHeader.length_of_all_following_data` was invalid for the executable size.
    #[error(
        "invalid overlay length {length} at offset {overlay_offset} for file of size {file_len}"
    )]
    InvalidOverlayLength {
        overlay_offset: usize,
        length: u32,
        file_len: usize,
    },

    /// CRC32 verification failed for the installer image.
    #[error("CRC32 mismatch: expected {expected:#010x}, computed {actual:#010x}")]
    CrcMismatch { expected: u32, actual: u32 },

    /// An instruction opcode discriminant was not recognized for NSIS v3.12.
    #[error("unknown NSIS opcode discriminant: {0}")]
    UnknownOpcode(u32),

    /// A 64-bit block offset exceeded `u32::MAX`.
    #[error("block offset {0} exceeds 32-bit range")]
    OffsetOverflow(u64),

    /// A 64-bit `CtlColors` brush field exceeded 32-bit signed range.
    #[error("CtlColors brush value {0} exceeds 32-bit range")]
    BrushValueOverflow(i64),

    /// A coded NSIS string index (variable or langstring) exceeded `MAX_CODED` (`0x3FFF`).
    #[error("coded index {0} exceeds NSIS MAX_CODED (0x3FFF)")]
    CodedValueOutOfRange(u16),

    /// A string literal contained an embedded NUL character, which terminates NSIS strings.
    #[error("NSIS string literal cannot contain an embedded NUL character")]
    EmbeddedNull,

    /// A shell folder token had an invalid zero CSIDL byte that would embed a NUL terminator.
    #[error("invalid NSIS shell folder code ({current_user:#04x}, {all_users:#04x})")]
    InvalidShellCode { current_user: u8, all_users: u8 },

    /// A UTF-16LE string slice had an odd number of bytes.
    #[error("UTF-16LE NSIS string has odd byte length: {0}")]
    OddUnicodeByteLength(usize),

    /// An escape code (`NS_LANG_CODE`, `NS_SHELL_CODE`, `NS_VAR_CODE`, `NS_SKIP_CODE`) was
    /// truncated before its operand.
    #[error("truncated NSIS string escape sequence for code {code:#04x}")]
    TruncatedEscapeSequence { code: u8 },

    /// Decoding UTF-16 code units into a Rust `String` failed (unpaired surrogate).
    #[error("invalid UTF-16 sequence in NSIS Unicode string")]
    InvalidUtf16,

    /// Encoding a Rust `str` into the target ANSI codepage failed with unmappable characters.
    #[error("failed to encode string into ANSI codepage {encoding}")]
    AnsiEncodingFailed { encoding: &'static str },

    /// A language table size was smaller than the fixed header or not aligned to 4-byte entries.
    #[error("invalid language table size: {0} bytes")]
    InvalidLangTableSize(usize),

    /// A string table offset was out of bounds.
    #[error("string table offset {offset} out of bounds (table length {len})")]
    StringOffsetOutOfBounds { offset: usize, len: usize },
}
