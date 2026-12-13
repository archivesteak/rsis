//! NSIS v3.12 string encoding, decoding, built-in variable indices, and `StringTable`.
//!
//! Matches `Source/exehead/fileform.h`, `Source/exehead/util.c` (`GetNSISString`),
//! `Source/exehead/state.h`, `Source/build.cpp`, `Source/strlist.cpp`, and
//! `Contrib/ExDLL/pluginapi.h`.
//!
//! In NSIS v3.x (including v3.12), both Unicode (UTF-16LE) and ANSI (`u8`) installers
//! use the same unified control escape codes `0x01..=0x04`:
//! - `NS_LANG_CODE  (0x01)` + 2-byte `CODE_SHORT(lang_idx)`
//! - `NS_SHELL_CODE (0x02)` + 2 bytes `[current_user_csidl, all_users_csidl]`
//! - `NS_VAR_CODE   (0x03)` + 2-byte `CODE_SHORT(var_idx)`
//! - `NS_SKIP_CODE  (0x04)` + 1 escaped literal unit (`u16` in Unicode, `u8` in ANSI)

use std::collections::HashMap;

#[cfg(feature = "encoding")]
use encoding_rs::{Encoding, WINDOWS_1252};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::FormatError;
#[cfg(not(feature = "encoding"))]
use super::ui::{cp1252_decode, cp1252_encode_char};

/// Lowest NSIS v3.12 string escape code (`0x01`; both Unicode and ANSI use `0x01..=0x04`).
pub const NS_CODES_START: u8 = 0x01;

/// Escape code for a language string reference (`\x01`).
pub const NS_LANG_CODE: u8 = 0x01;

/// Escape code for a shell folder constant (`\x02`).
pub const NS_SHELL_CODE: u8 = 0x02;

/// Escape code for a variable reference (`\x03`).
pub const NS_VAR_CODE: u8 = 0x03;

/// Escape code indicating the following character/byte is literal (`\x04`).
pub const NS_SKIP_CODE: u8 = 0x04;

/// Maximum integer encodable by `code_short` (`MAX_CODED = 0x3FFF = 16383`).
pub const MAX_CODED: u16 = 0x3FFF;

/// Returns `true` if `ch` is a control/escape code (`<= NS_SKIP_CODE`, including NUL `0x00`),
/// matching `NS_IS_CODE(x)` in `Source/exehead/fileform.h`.
#[inline]
pub const fn is_ns_code(ch: u16) -> bool {
    ch <= NS_SKIP_CODE as u16
}

/// Encodes a 14-bit integer (`0..=MAX_CODED`) into a non-NUL 16-bit word where both
/// bytes have bit 7 (`0x80`) set, matching `CODE_SHORT(x)` in `Source/exehead/fileform.h`.
#[inline]
pub const fn code_short(value: u16) -> Result<u16, FormatError> {
    if value > MAX_CODED {
        return Err(FormatError::CodedValueOutOfRange(value));
    }
    Ok((value & 0x007F) | ((value & 0x3F80) << 1) | 0x8080)
}

/// Decodes a 2-byte `CODE_SHORT` operand `[lo, hi]` back to a `0..=MAX_CODED` integer,
/// matching `DECODE_SHORT(c)` in `Source/exehead/fileform.h`.
#[inline]
pub const fn decode_short(lo: u8, hi: u8) -> u16 {
    (((hi & 0x7F) as u16) << 7) | ((lo & 0x7F) as u16)
}

/// Decodes a UTF-16LE `u16` `CODE_SHORT` operand back to a `0..=MAX_CODED` integer.
#[inline]
pub const fn decode_short_u16(word: u16) -> u16 {
    let [lo, hi] = word.to_le_bytes();
    decode_short(lo, hi)
}

// Built-in NSIS variable indices (`Contrib/ExDLL/pluginapi.h`, `Source/build.cpp`, `Source/exehead/state.h`).
pub const INST_0: u16 = 0;
pub const INST_1: u16 = 1;
pub const INST_2: u16 = 2;
pub const INST_3: u16 = 3;
pub const INST_4: u16 = 4;
pub const INST_5: u16 = 5;
pub const INST_6: u16 = 6;
pub const INST_7: u16 = 7;
pub const INST_8: u16 = 8;
pub const INST_9: u16 = 9;
pub const INST_R0: u16 = 10;
pub const INST_R1: u16 = 11;
pub const INST_R2: u16 = 12;
pub const INST_R3: u16 = 13;
pub const INST_R4: u16 = 14;
pub const INST_R5: u16 = 15;
pub const INST_R6: u16 = 16;
pub const INST_R7: u16 = 17;
pub const INST_R8: u16 = 18;
pub const INST_R9: u16 = 19;
pub const INST_CMDLINE: u16 = 20;
pub const INST_INSTDIR: u16 = 21;
pub const INST_OUTDIR: u16 = 22;
pub const INST_EXEDIR: u16 = 23;
pub const INST_LANG: u16 = 24;
/// Matches `__INST_LAST` (25) in `Contrib/ExDLL/pluginapi.h` (count of plugin-public `INST_*` registers).
pub const INST_LAST: u16 = 25;
pub const INST_TEMP: u16 = 25;
pub const INST_PLUGINSDIR: u16 = 26;
pub const INST_EXEPATH: u16 = 27;
pub const INST_EXEFILE: u16 = 28;
pub const INST_HWNDPARENT: u16 = 29;
pub const INST_CLICK: u16 = 30;
pub const INST_OUTDIR_ORIG: u16 = 31;
/// Number of built-in pre-registered variables (`m_iBaseVarsNum` in `Source/build.cpp` = 32).
/// User-declared `Var` indices start at `32`.
pub const INST_BASE_VARS_NUM: u16 = 32;

/// Canonical names of the 32 built-in variables (`0..32`) matching `Source/build.cpp`.
const BUILTIN_VAR_NAMES: [&str; INST_BASE_VARS_NUM as usize] = [
    "0",
    "1",
    "2",
    "3",
    "4",
    "5",
    "6",
    "7",
    "8",
    "9",
    "R0",
    "R1",
    "R2",
    "R3",
    "R4",
    "R5",
    "R6",
    "R7",
    "R8",
    "R9",
    "CMDLINE",
    "INSTDIR",
    "OUTDIR",
    "EXEDIR",
    "LANGUAGE",
    "TEMP",
    "PLUGINSDIR",
    "EXEPATH",
    "EXEFILE",
    "HWNDPARENT",
    "_CLICK",
    "_OUTDIR",
];

/// Looks up the index (`0..32`) of a built-in NSIS variable name (without leading `$`, case-insensitive).
pub fn builtin_var_index(name: &str) -> Option<u16> {
    BUILTIN_VAR_NAMES
        .iter()
        .position(|&n| n.eq_ignore_ascii_case(name))
        .map(|i| i as u16)
}

/// Returns the canonical name (without leading `$`) of a built-in NSIS variable index (`0..32`).
pub fn builtin_var_name(index: u16) -> Option<&'static str> {
    BUILTIN_VAR_NAMES.get(index as usize).copied()
}

/// A parsed or constructible segment of a processed NSIS string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum NsisToken {
    /// Literal text. Characters in `0x01..=0x04` are escaped with `NS_SKIP_CODE` during encoding.
    Literal(String),
    /// Runtime variable expansion (`NS_VAR_CODE`, index `0..=MAX_CODED`).
    Var(u16),
    /// Shell folder constant (`NS_SHELL_CODE`, `[current_user, all_users]` CSIDL / registry code pair).
    Shell { current_user: u8, all_users: u8 },
    /// Language string expansion (`NS_LANG_CODE`, 0-based lang table index `0..=MAX_CODED`).
    LangString(u16),
}

/// Encodes a sequence of `NsisToken`s into NSIS v3.12 Unicode (`Vec<u16>`, no trailing NUL).
pub fn encode_nsis_string_unicode_u16(tokens: &[NsisToken]) -> Result<Vec<u16>, FormatError> {
    let mut out = Vec::new();
    for token in tokens {
        match token {
            NsisToken::Literal(s) => {
                for cu in s.encode_utf16() {
                    if cu == 0 {
                        return Err(FormatError::EmbeddedNull);
                    }
                    if is_ns_code(cu) {
                        out.push(NS_SKIP_CODE as u16);
                    }
                    out.push(cu);
                }
            }
            NsisToken::Var(idx) => {
                out.push(NS_VAR_CODE as u16);
                out.push(code_short(*idx)?);
            }
            NsisToken::Shell {
                current_user,
                all_users,
            } => {
                if (*current_user | *all_users) == 0 {
                    return Err(FormatError::InvalidShellCode {
                        current_user: *current_user,
                        all_users: *all_users,
                    });
                }
                out.push(NS_SHELL_CODE as u16);
                out.push(u16::from_le_bytes([*current_user, *all_users]));
            }
            NsisToken::LangString(idx) => {
                out.push(NS_LANG_CODE as u16);
                out.push(code_short(*idx)?);
            }
        }
    }
    Ok(out)
}

/// Encodes a sequence of `NsisToken`s into NSIS v3.12 Unicode UTF-16LE bytes (no trailing NUL).
pub fn encode_nsis_string_unicode(tokens: &[NsisToken]) -> Result<Vec<u8>, FormatError> {
    let units = encode_nsis_string_unicode_u16(tokens)?;
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for cu in units {
        bytes.extend_from_slice(&cu.to_le_bytes());
    }
    Ok(bytes)
}

/// Decodes a slice of UTF-16 code units (stopping at the first `0x0000` NUL or end of slice)
/// into a sequence of `NsisToken`s.
pub fn decode_nsis_string_unicode_u16(units: &[u16]) -> Result<Vec<NsisToken>, FormatError> {
    let mut tokens = Vec::new();
    let mut lit_buf: Vec<u16> = Vec::new();

    let flush_lit = |buf: &mut Vec<u16>, out: &mut Vec<NsisToken>| -> Result<(), FormatError> {
        if !buf.is_empty() {
            let s = String::from_utf16(buf).map_err(|_| FormatError::InvalidUtf16)?;
            buf.clear();
            out.push(NsisToken::Literal(s));
        }
        Ok(())
    };

    let mut i = 0;
    while i < units.len() {
        let cu = units[i];
        i += 1;
        if cu == 0 {
            break;
        }
        if cu == NS_LANG_CODE as u16 {
            flush_lit(&mut lit_buf, &mut tokens)?;
            let word = *units.get(i).filter(|&&w| w != 0).ok_or(
                FormatError::TruncatedEscapeSequence {
                    code: NS_LANG_CODE,
                },
            )?;
            i += 1;
            tokens.push(NsisToken::LangString(decode_short_u16(word)));
        } else if cu == NS_SHELL_CODE as u16 {
            flush_lit(&mut lit_buf, &mut tokens)?;
            let word = *units.get(i).filter(|&&w| w != 0).ok_or(
                FormatError::TruncatedEscapeSequence {
                    code: NS_SHELL_CODE,
                },
            )?;
            i += 1;
            let [current_user, all_users] = word.to_le_bytes();
            tokens.push(NsisToken::Shell {
                current_user,
                all_users,
            });
        } else if cu == NS_VAR_CODE as u16 {
            flush_lit(&mut lit_buf, &mut tokens)?;
            let word = *units.get(i).filter(|&&w| w != 0).ok_or(
                FormatError::TruncatedEscapeSequence { code: NS_VAR_CODE },
            )?;
            i += 1;
            tokens.push(NsisToken::Var(decode_short_u16(word)));
        } else if cu == NS_SKIP_CODE as u16 {
            let next = *units.get(i).filter(|&&w| w != 0).ok_or(
                FormatError::TruncatedEscapeSequence {
                    code: NS_SKIP_CODE,
                },
            )?;
            i += 1;
            lit_buf.push(next);
        } else {
            lit_buf.push(cu);
        }
    }

    flush_lit(&mut lit_buf, &mut tokens)?;
    Ok(tokens)
}

/// Decodes a UTF-16LE byte slice (stopping at the first `0x0000` NUL or end of slice)
/// into a sequence of `NsisToken`s.
pub fn decode_nsis_string_unicode(bytes: &[u8]) -> Result<Vec<NsisToken>, FormatError> {
    if !bytes.len().is_multiple_of(2) {
        return Err(FormatError::OddUnicodeByteLength(bytes.len()));
    }
    let mut units = Vec::new();
    for &[lo, hi] in bytes.as_chunks::<2>().0 {
        let cu = u16::from_le_bytes([lo, hi]);
        if cu == 0 {
            break;
        }
        units.push(cu);
    }
    decode_nsis_string_unicode_u16(&units)
}

/// Encodes a sequence of `NsisToken`s into NSIS v3.12 ANSI bytes using `encoding` (no trailing NUL).
#[cfg(feature = "encoding")]
pub fn encode_nsis_string_ansi_with_encoding(
    tokens: &[NsisToken],
    encoding: &'static Encoding,
) -> Result<Vec<u8>, FormatError> {
    let mut out = Vec::new();
    for token in tokens {
        match token {
            NsisToken::Literal(s) => {
                if s.contains('\0') {
                    return Err(FormatError::EmbeddedNull);
                }
                let (encoded, _, had_errors) = encoding.encode(s);
                if had_errors {
                    return Err(FormatError::AnsiEncodingFailed {
                        encoding: encoding.name(),
                    });
                }
                for &b in encoded.as_ref() {
                    if b == 0 {
                        return Err(FormatError::EmbeddedNull);
                    }
                    if b <= NS_SKIP_CODE {
                        out.push(NS_SKIP_CODE);
                    }
                    out.push(b);
                }
            }
            NsisToken::Var(idx) => {
                let [lo, hi] = code_short(*idx)?.to_le_bytes();
                out.push(NS_VAR_CODE);
                out.push(lo);
                out.push(hi);
            }
            NsisToken::Shell {
                current_user,
                all_users,
            } => {
                if *current_user == 0 || *all_users == 0 {
                    return Err(FormatError::InvalidShellCode {
                        current_user: *current_user,
                        all_users: *all_users,
                    });
                }
                out.push(NS_SHELL_CODE);
                out.push(*current_user);
                out.push(*all_users);
            }
            NsisToken::LangString(idx) => {
                let [lo, hi] = code_short(*idx)?.to_le_bytes();
                out.push(NS_LANG_CODE);
                out.push(lo);
                out.push(hi);
            }
        }
    }
    Ok(out)
}

/// Encodes a sequence of `NsisToken`s into NSIS v3.12 ANSI (Windows-1252) bytes (no trailing NUL).
pub fn encode_nsis_string_ansi(tokens: &[NsisToken]) -> Result<Vec<u8>, FormatError> {
    #[cfg(feature = "encoding")]
    {
        encode_nsis_string_ansi_with_encoding(tokens, WINDOWS_1252)
    }
    #[cfg(not(feature = "encoding"))]
    {
        let mut out = Vec::new();
        for token in tokens {
            match token {
                NsisToken::Literal(s) => {
                    for ch in s.chars() {
                        if ch == '\0' {
                            return Err(FormatError::EmbeddedNull);
                        }
                        let b = cp1252_encode_char(ch).ok_or(FormatError::AnsiEncodingFailed {
                            encoding: "windows-1252",
                        })?;
                        if b <= NS_SKIP_CODE {
                            out.push(NS_SKIP_CODE);
                        }
                        out.push(b);
                    }
                }
                NsisToken::Var(idx) => {
                    let [lo, hi] = code_short(*idx)?.to_le_bytes();
                    out.push(NS_VAR_CODE);
                    out.push(lo);
                    out.push(hi);
                }
                NsisToken::Shell {
                    current_user,
                    all_users,
                } => {
                    if *current_user == 0 || *all_users == 0 {
                        return Err(FormatError::InvalidShellCode {
                            current_user: *current_user,
                            all_users: *all_users,
                        });
                    }
                    out.push(NS_SHELL_CODE);
                    out.push(*current_user);
                    out.push(*all_users);
                }
                NsisToken::LangString(idx) => {
                    let [lo, hi] = code_short(*idx)?.to_le_bytes();
                    out.push(NS_LANG_CODE);
                    out.push(lo);
                    out.push(hi);
                }
            }
        }
        Ok(out)
    }
}

/// Decodes an ANSI byte slice (stopping at the first `0x00` NUL or end of slice)
/// into `NsisToken`s using `encoding`.
#[cfg(feature = "encoding")]
pub fn decode_nsis_string_ansi_with_encoding(
    bytes: &[u8],
    encoding: &'static Encoding,
) -> Result<Vec<NsisToken>, FormatError> {
    decode_nsis_string_ansi_with(bytes, |buf| {
        encoding.decode_without_bom_handling(buf).0.into_owned()
    })
}

fn decode_nsis_string_ansi_with<F>(bytes: &[u8], decode_lit: F) -> Result<Vec<NsisToken>, FormatError>
where
    F: Fn(&[u8]) -> String,
{
    let mut tokens = Vec::new();
    let mut lit_buf: Vec<u8> = Vec::new();

    let flush_lit = |buf: &mut Vec<u8>, out: &mut Vec<NsisToken>| {
        if !buf.is_empty() {
            let s = decode_lit(buf);
            buf.clear();
            out.push(NsisToken::Literal(s));
        }
    };

    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if b == 0 {
            break;
        }
        if b == NS_LANG_CODE || b == NS_SHELL_CODE || b == NS_VAR_CODE {
            flush_lit(&mut lit_buf, &mut tokens);
            if i + 2 > bytes.len() || bytes[i] == 0 || bytes[i + 1] == 0 {
                return Err(FormatError::TruncatedEscapeSequence { code: b });
            }
            let lo = bytes[i];
            let hi = bytes[i + 1];
            i += 2;
            match b {
                NS_LANG_CODE => tokens.push(NsisToken::LangString(decode_short(lo, hi))),
                NS_SHELL_CODE => tokens.push(NsisToken::Shell {
                    current_user: lo,
                    all_users: hi,
                }),
                NS_VAR_CODE => tokens.push(NsisToken::Var(decode_short(lo, hi))),
                _ => unreachable!(),
            }
        } else if b == NS_SKIP_CODE {
            if i >= bytes.len() || bytes[i] == 0 {
                return Err(FormatError::TruncatedEscapeSequence {
                    code: NS_SKIP_CODE,
                });
            }
            lit_buf.push(bytes[i]);
            i += 1;
        } else {
            lit_buf.push(b);
        }
    }

    flush_lit(&mut lit_buf, &mut tokens);
    Ok(tokens)
}

/// Decodes an ANSI (Windows-1252) byte slice (stopping at the first `0x00` NUL or end of slice)
/// into `NsisToken`s.
pub fn decode_nsis_string_ansi(bytes: &[u8]) -> Result<Vec<NsisToken>, FormatError> {
    #[cfg(feature = "encoding")]
    {
        decode_nsis_string_ansi_with_encoding(bytes, WINDOWS_1252)
    }
    #[cfg(not(feature = "encoding"))]
    {
        decode_nsis_string_ansi_with(bytes, cp1252_decode)
    }
}

/// Lazily-maintained exact + tail-code-unit bucket index for [`StringTable::add_raw`].
///
/// Scans candidate entries in strictly ascending byte-offset order so deduplicated offsets
/// are 100% byte-identical to `ExeHeadStringList::add` in `Source/strlist.cpp`.
#[derive(Debug, Clone, Default)]
struct StringTableIndex {
    /// Exact encoded string bytes (without trailing NUL, NUL-free) -> earliest NSIS offset.
    exact: HashMap<Vec<u8>, u32>,
    /// Last single code unit -> earliest NSIS offset for a 1-code-unit suffix match.
    tail1_first: HashMap<u16, u32>,
    /// Last two code units -> `(start_byte, end_byte)` of NUL-terminated entries in ascending order.
    tail2_buckets: HashMap<u32, Vec<(u32, u32)>>,
}

#[inline]
fn last_code_unit(bytes: &[u8], unicode: bool) -> u16 {
    let len = bytes.len();
    if unicode {
        u16::from_le_bytes([bytes[len - 2], bytes[len - 1]])
    } else {
        bytes[len - 1] as u16
    }
}

#[inline]
fn last_two_code_units(bytes: &[u8], unicode: bool) -> u32 {
    let len = bytes.len();
    if unicode {
        let u0 = u16::from_le_bytes([bytes[len - 4], bytes[len - 3]]) as u32;
        let u1 = u16::from_le_bytes([bytes[len - 2], bytes[len - 1]]) as u32;
        (u0 << 16) | u1
    } else {
        ((bytes[len - 2] as u32) << 8) | (bytes[len - 1] as u32)
    }
}

#[inline]
fn contains_nul_unit(bytes: &[u8], unicode: bool) -> bool {
    if unicode {
        bytes.as_chunks::<2>().0.iter().any(|&[lo, hi]| lo == 0 && hi == 0)
    } else {
        bytes.contains(&0)
    }
}

#[inline]
fn ends_with_nul_unit(data: &[u8], unicode: bool) -> bool {
    if unicode {
        data.len() >= 2 && data[data.len() - 2] == 0 && data[data.len() - 1] == 0
    } else {
        data.last() == Some(&0)
    }
}

impl StringTableIndex {
    fn find_suffix_in_bucket(
        &self,
        data: &[u8],
        needle: &[u8],
        key2: u32,
        char_size: usize,
    ) -> Option<u32> {
        let bucket = self.tail2_buckets.get(&key2)?;
        for &(start_u32, end_u32) in bucket {
            let start = start_u32 as usize;
            let str_end = end_u32 as usize;
            let str_bytes = str_end - start;
            if str_bytes >= needle.len() {
                let cand = str_end - needle.len();
                if &data[cand..str_end] == needle {
                    return Some((cand / char_size) as u32);
                }
            }
        }
        None
    }

    fn index_range(
        &mut self,
        data: &[u8],
        mut pos: usize,
        unicode: bool,
        check_earlier_suffix: bool,
    ) {
        let char_size = if unicode { 2usize } else { 1usize };
        while pos < data.len() {
            let start = pos;
            if unicode {
                while pos + 1 < data.len() && !(data[pos] == 0 && data[pos + 1] == 0) {
                    pos += 2;
                }
            } else {
                while pos < data.len() && data[pos] != 0 {
                    pos += 1;
                }
            }
            let str_end = pos;
            let str_bytes = str_end - start;
            if str_bytes > 0 {
                let slice = &data[start..str_end];
                let last1 = last_code_unit(slice, unicode);
                self.tail1_first
                    .entry(last1)
                    .or_insert(((str_end - char_size) / char_size) as u32);

                if str_bytes >= 2 * char_size {
                    let key2 = last_two_code_units(slice, unicode);
                    let earliest_off = if check_earlier_suffix {
                        self.find_suffix_in_bucket(data, slice, key2, char_size)
                            .unwrap_or((start / char_size) as u32)
                    } else {
                        (start / char_size) as u32
                    };
                    self.exact.entry(slice.to_vec()).or_insert(earliest_off);
                    self.tail2_buckets
                        .entry(key2)
                        .or_default()
                        .push((start as u32, str_end as u32));
                }
            }
            pos = (str_end + char_size).min(data.len());
        }
    }
}

/// NSIS string block (`NB_STRINGS`) builder and reader matching `ExeHeadStringList`
/// in `Source/strlist.cpp`.
///
/// - Offset `0` is always the empty string (`\0\0` in Unicode, `\0` in ANSI).
/// - In Unicode mode, offsets are in **UTF-16 code units** (`byte_offset / 2`).
/// - In ANSI mode, offsets are in **bytes**.
/// - Identical strings and exact suffixes are deduplicated on insertion.
#[derive(Debug, Clone)]
pub struct StringTable {
    data: Vec<u8>,
    unicode: bool,
    index: Option<StringTableIndex>,
}

impl PartialEq for StringTable {
    fn eq(&self, other: &Self) -> bool {
        self.unicode == other.unicode && self.data == other.data
    }
}

impl Eq for StringTable {}

impl StringTable {
    /// Creates a new `StringTable` initialized with the mandatory empty string at offset 0.
    pub fn new(unicode: bool) -> Self {
        let data = if unicode { vec![0, 0] } else { vec![0] };
        Self {
            data,
            unicode,
            index: Some(StringTableIndex::default()),
        }
    }

    /// Wraps an existing raw `NB_STRINGS` byte block for reading (or appending).
    pub fn from_bytes(data: Vec<u8>, unicode: bool) -> Result<Self, FormatError> {
        if unicode && !data.len().is_multiple_of(2) {
            return Err(FormatError::OddUnicodeByteLength(data.len()));
        }
        Ok(Self {
            data,
            unicode,
            index: None,
        })
    }

    /// Returns `true` if this string table stores UTF-16LE strings.
    pub const fn is_unicode(&self) -> bool {
        self.unicode
    }

    /// Returns the raw backing byte slice (`NB_STRINGS`).
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Consumes the table and returns the raw backing byte vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    fn ensure_index(&mut self) -> &mut StringTableIndex {
        let unicode = self.unicode;
        let data = &self.data;
        self.index.get_or_insert_with(|| {
            let mut idx = StringTableIndex::default();
            let char_size = if unicode { 2usize } else { 1usize };
            idx.index_range(data, char_size, unicode, true);
            idx
        })
    }

    /// Inserts already-encoded bytes (without trailing NUL), deduplicating suffixes
    /// identically to `ExeHeadStringList::add` in `Source/strlist.cpp`, and returns
    /// the NSIS string offset (UTF-16 code units if Unicode, bytes if ANSI).
    pub fn add_raw(&mut self, encoded_no_nul: &[u8]) -> Result<u32, FormatError> {
        if encoded_no_nul.is_empty() {
            return Ok(0);
        }
        if self.unicode && !encoded_no_nul.len().is_multiple_of(2) {
            return Err(FormatError::OddUnicodeByteLength(encoded_no_nul.len()));
        }

        let unicode = self.unicode;
        let char_size = if unicode { 2usize } else { 1usize };
        let has_embedded_nul = contains_nul_unit(encoded_no_nul, unicode);

        if !has_embedded_nul {
            let idx = self.ensure_index();
            if encoded_no_nul.len() == char_size {
                let last1 = last_code_unit(encoded_no_nul, unicode);
                if let Some(&off) = idx.tail1_first.get(&last1) {
                    return Ok(off);
                }
            } else {
                if let Some(&off) = idx.exact.get(encoded_no_nul) {
                    return Ok(off);
                }
                let key2 = last_two_code_units(encoded_no_nul, unicode);
                let data = &self.data;
                if let Some(off) =
                    self.index
                        .as_ref()
                        .unwrap()
                        .find_suffix_in_bucket(data, encoded_no_nul, key2, char_size)
                {
                    self.index
                        .as_mut()
                        .unwrap()
                        .exact
                        .insert(encoded_no_nul.to_vec(), off);
                    return Ok(off);
                }
            }
        }

        let was_nul_terminated = ends_with_nul_unit(&self.data, unicode);
        let old_len = self.data.len();
        let offset = (old_len / char_size) as u32;
        self.data.extend_from_slice(encoded_no_nul);
        if unicode {
            self.data.extend_from_slice(&[0, 0]);
        } else {
            self.data.push(0);
        }

        if !was_nul_terminated {
            // Raw `from_bytes` input lacked a trailing NUL so appending mutated the last entry;
            // drop the index so the next lookup lazily rebuilds with exact offsets.
            self.index = None;
        } else if let Some(idx) = self.index.as_mut() {
            if has_embedded_nul {
                idx.index_range(&self.data, old_len, unicode, true);
            } else {
                let str_end = old_len + encoded_no_nul.len();
                let last1 = last_code_unit(encoded_no_nul, unicode);
                idx.tail1_first
                    .entry(last1)
                    .or_insert(((str_end - char_size) / char_size) as u32);
                if encoded_no_nul.len() >= 2 * char_size {
                    let key2 = last_two_code_units(encoded_no_nul, unicode);
                    idx.exact.insert(encoded_no_nul.to_vec(), offset);
                    idx.tail2_buckets
                        .entry(key2)
                        .or_default()
                        .push((old_len as u32, str_end as u32));
                }
            }
        }

        Ok(offset)
    }

    /// Encodes and inserts `tokens` (using Windows-1252 for ANSI mode) and returns the offset.
    pub fn add_tokens(&mut self, tokens: &[NsisToken]) -> Result<u32, FormatError> {
        let encoded = if self.unicode {
            encode_nsis_string_unicode(tokens)?
        } else {
            encode_nsis_string_ansi(tokens)?
        };
        self.add_raw(&encoded)
    }

    /// Decodes the NUL-terminated string starting at `offset` (UTF-16 code units if Unicode,
    /// bytes if ANSI).
    pub fn get_tokens(&self, offset: u32) -> Result<Vec<NsisToken>, FormatError> {
        let byte_offset = if self.unicode {
            (offset as usize).saturating_mul(2)
        } else {
            offset as usize
        };
        if byte_offset >= self.data.len() {
            return Err(FormatError::StringOffsetOutOfBounds {
                offset: offset as usize,
                len: self.data.len(),
            });
        }
        if self.unicode {
            decode_nsis_string_unicode(&self.data[byte_offset..])
        } else {
            decode_nsis_string_ansi(&self.data[byte_offset..])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim reference `O(S^2)` linear-scan `add_raw` matching original `ExeHeadStringList::add`.
    fn reference_add_raw(data: &mut Vec<u8>, unicode: bool, encoded_no_nul: &[u8]) -> u32 {
        if encoded_no_nul.is_empty() {
            return 0;
        }
        let char_size = if unicode { 2 } else { 1 };
        let mut pos = char_size;
        while pos < data.len() {
            let start = pos;
            if unicode {
                while pos + 1 < data.len() && !(data[pos] == 0 && data[pos + 1] == 0) {
                    pos += 2;
                }
            } else {
                while pos < data.len() && data[pos] != 0 {
                    pos += 1;
                }
            }
            let str_end = pos;
            let str_bytes = str_end - start;
            if str_bytes >= encoded_no_nul.len() {
                let cand = str_end - encoded_no_nul.len();
                if &data[cand..str_end] == encoded_no_nul {
                    return (cand / char_size) as u32;
                }
            }
            pos = (str_end + char_size).min(data.len());
        }

        let offset = (data.len() / char_size) as u32;
        data.extend_from_slice(encoded_no_nul);
        if unicode {
            data.extend_from_slice(&[0, 0]);
        } else {
            data.push(0);
        }
        offset
    }

    fn encode_test_str(s: &str, unicode: bool) -> Vec<u8> {
        if unicode {
            s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
        } else {
            s.as_bytes().to_vec()
        }
    }

    #[test]
    fn add_raw_indexed_is_byte_identical_to_linear_scan() {
        for unicode in [true, false] {
            let mut st = StringTable::new(unicode);
            let mut ref_data = if unicode { vec![0, 0] } else { vec![0] };

            let curated = [
                "",
                "a",
                "ab",
                "C:\\Program Files\\MyApp\\bin\\plugin.dll",
                "plugin.dll",
                ".dll",
                "ll",
                "l",
                "C:\\Program Files\\MyApp\\lib\\plugin.dll",
                "bin\\plugin.dll",
                "plugin.dll",
                "MyApp",
                "App",
                "p",
                "x",
                "xy",
                "xyz",
                "yz",
                "z",
                "abc",
                "xbc",
                "bc",
                "c",
            ];

            for s in curated {
                let raw = encode_test_str(s, unicode);
                let got = st.add_raw(&raw).unwrap();
                let exp = reference_add_raw(&mut ref_data, unicode, &raw);
                assert_eq!(got, exp, "offset mismatch for unicode={unicode} str={s:?}");
                assert_eq!(st.as_bytes(), ref_data.as_slice());
            }

            // Stress with 600 pseudo-random strings sharing suffixes over a small alphabet.
            let mut state = 0xCAFE_BABE_1234_5678u64 ^ u64::from(unicode);
            let mut next_u64 = || {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                state.wrapping_mul(0x2545_F491_4F6C_DD1D)
            };
            let suffixes = ["", ".dll", ".exe", "\\bin", "App", "01", "a", "ab", "z"];
            let mut raw = Vec::new();
            for i in 0..600usize {
                raw.clear();
                let prefix_len = (next_u64() % 10) as usize;
                let suffix = suffixes[(next_u64() as usize) % suffixes.len()];
                let mut s = String::new();
                for _ in 0..prefix_len {
                    let ch = (b'a' + (next_u64() % 6) as u8) as char;
                    s.push(ch);
                }
                s.push_str(suffix);
                if unicode && i % 11 == 0 {
                    s.push('é');
                    s.push('中');
                }
                raw = encode_test_str(&s, unicode);
                let got = st.add_raw(&raw).unwrap();
                let exp = reference_add_raw(&mut ref_data, unicode, &raw);
                assert_eq!(got, exp, "stress mismatch iter={i} unicode={unicode} s={s:?}");
            }
            assert_eq!(st.as_bytes(), ref_data.as_slice());

            // Equality ignores lazy index state (`from_bytes` vs incrementally built table).
            let parsed = StringTable::from_bytes(ref_data.clone(), unicode).unwrap();
            assert_eq!(st, parsed);
        }
    }

    #[test]
    fn add_raw_after_from_bytes_preserves_earliest_suffix_offset() {
        for unicode in [true, false] {
            // Raw table containing BOTH "foo_bar" (earlier) AND duplicate "bar" (later).
            let mut raw_table = if unicode { vec![0, 0] } else { vec![0] };
            for s in ["foo_bar", "bar", "zzz"] {
                raw_table.extend_from_slice(&encode_test_str(s, unicode));
                if unicode {
                    raw_table.extend_from_slice(&[0, 0]);
                } else {
                    raw_table.push(0);
                }
            }
            let mut ref_data = raw_table.clone();
            let mut st = StringTable::from_bytes(raw_table, unicode).unwrap();

            for query in ["bar", "ar", "r", "foo_bar", "new_bar", "bar", "zz", "z"] {
                let raw = encode_test_str(query, unicode);
                let got = st.add_raw(&raw).unwrap();
                let exp = reference_add_raw(&mut ref_data, unicode, &raw);
                assert_eq!(got, exp, "from_bytes parity mismatch unicode={unicode} query={query:?}");
            }
            assert_eq!(st.as_bytes(), ref_data.as_slice());
        }
    }

    #[test]
    fn add_raw_handles_embedded_nul_and_unterminated_from_bytes() {
        for unicode in [true, false] {
            // 1. Embedded NUL in raw bytes matches linear scan semantics.
            let mut st = StringTable::new(unicode);
            let mut ref_data = if unicode { vec![0, 0] } else { vec![0] };
            let embedded = if unicode {
                vec![b'a', 0, 0, 0, b'b', 0, b'c', 0]
            } else {
                b"a\0bc".to_vec()
            };
            let seq: Vec<Vec<u8>> = vec![
                encode_test_str("a", unicode),
                embedded.clone(),
                encode_test_str("bc", unicode),
                encode_test_str("c", unicode),
                encode_test_str("a", unicode),
                embedded,
            ];
            for item in &seq {
                let got = st.add_raw(item).unwrap();
                let exp = reference_add_raw(&mut ref_data, unicode, item);
                assert_eq!(got, exp);
            }
            assert_eq!(st.as_bytes(), ref_data.as_slice());

            // 2. Unterminated `from_bytes` input matches linear scan semantics.
            let mut unterminated = if unicode { vec![0, 0] } else { vec![0] };
            unterminated.extend_from_slice(&encode_test_str("ab", unicode));
            let mut ref2 = unterminated.clone();
            let mut st2 = StringTable::from_bytes(unterminated, unicode).unwrap();
            for q in ["xy", "bxy", "y", "abxy"] {
                let raw = encode_test_str(q, unicode);
                let got = st2.add_raw(&raw).unwrap();
                let exp = reference_add_raw(&mut ref2, unicode, &raw);
                assert_eq!(got, exp, "unterminated mismatch unicode={unicode} q={q:?}");
            }
            assert_eq!(st2.as_bytes(), ref2.as_slice());
        }
    }
}
