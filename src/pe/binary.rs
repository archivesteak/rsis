use encoding_rs::Encoding;

use crate::pe::error::{PeError, Result};

/// Align `value` upward to the next multiple of `alignment`.
/// Returns `value` unchanged if `alignment <= 1`.
#[inline]
pub fn align_up_u32(value: u32, alignment: u32) -> u32 {
    if alignment <= 1 {
        return value;
    }
    let rem = value % alignment;
    if rem == 0 {
        value
    } else {
        value.saturating_add(alignment - rem)
    }
}

/// Align `value` upward to the next multiple of `alignment`.
/// Returns `value` unchanged if `alignment <= 1`.
#[inline]
pub fn align_up_usize(value: usize, alignment: usize) -> usize {
    if alignment <= 1 {
        return value;
    }
    let rem = value % alignment;
    if rem == 0 {
        value
    } else {
        value.saturating_add(alignment - rem)
    }
}

/// Safe little-endian reader over a byte slice.
#[derive(Debug, Clone)]
pub struct BinaryReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinaryReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[inline]
    pub fn with_offset(data: &'a [u8], pos: usize) -> Result<Self> {
        if pos > data.len() {
            return Err(PeError::InvalidOffset {
                context: "BinaryReader::with_offset",
                offset: pos,
            });
        }
        Ok(Self { data, pos })
    }

    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    #[inline]
    pub fn as_slice(&self) -> &'a [u8] {
        self.data
    }

    #[inline]
    pub fn set_position(&mut self, pos: usize, context: &'static str) -> Result<()> {
        if pos > self.data.len() {
            return Err(PeError::InvalidOffset {
                context,
                offset: pos,
            });
        }
        self.pos = pos;
        Ok(())
    }

    #[inline]
    pub fn skip(&mut self, count: usize, context: &'static str) -> Result<()> {
        let next = self
            .pos
            .checked_add(count)
            .ok_or(PeError::InvalidOffset {
                context,
                offset: usize::MAX,
            })?;
        if next > self.data.len() {
            return Err(PeError::TruncatedData {
                context,
                offset: self.pos,
                needed: count,
                available: self.remaining(),
            });
        }
        self.pos = next;
        Ok(())
    }

    #[inline]
    pub fn align(&mut self, alignment: usize, context: &'static str) -> Result<()> {
        let aligned = align_up_usize(self.pos, alignment);
        if aligned > self.data.len() {
            return Err(PeError::TruncatedData {
                context,
                offset: self.pos,
                needed: aligned - self.pos,
                available: self.remaining(),
            });
        }
        self.pos = aligned;
        Ok(())
    }

    #[inline]
    pub fn read_bytes(&mut self, len: usize, context: &'static str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(PeError::InvalidOffset {
                context,
                offset: usize::MAX,
            })?;
        if end > self.data.len() {
            return Err(PeError::TruncatedData {
                context,
                offset: self.pos,
                needed: len,
                available: self.remaining(),
            });
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    pub fn read_u8(&mut self, context: &'static str) -> Result<u8> {
        let b = self.read_bytes(1, context)?;
        Ok(b[0])
    }

    #[inline]
    pub fn read_u16(&mut self, context: &'static str) -> Result<u16> {
        let b = self.read_bytes(2, context)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    pub fn read_i16(&mut self, context: &'static str) -> Result<i16> {
        let b = self.read_bytes(2, context)?;
        Ok(i16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    pub fn read_u32(&mut self, context: &'static str) -> Result<u32> {
        let b = self.read_bytes(4, context)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn read_i32(&mut self, context: &'static str) -> Result<i32> {
        let b = self.read_bytes(4, context)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    pub fn read_u64(&mut self, context: &'static str) -> Result<u64> {
        let b = self.read_bytes(8, context)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a NUL-terminated UTF-16LE string and returns the decoded `String` (without the NUL).
    pub fn read_utf16le_nul(&mut self, context: &'static str) -> Result<String> {
        let mut units = Vec::new();
        loop {
            let unit = self.read_u16(context)?;
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        Ok(String::from_utf16_lossy(&units))
    }

    /// Reads `char_count` UTF-16LE code units (not NUL-terminated) and returns the decoded `String`.
    pub fn read_utf16le_len(&mut self, char_count: usize, context: &'static str) -> Result<String> {
        let byte_len = char_count.checked_mul(2).ok_or(PeError::InvalidOffset {
            context,
            offset: self.pos,
        })?;
        let raw = self.read_bytes(byte_len, context)?;
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }
}

/// Safe little-endian writer backed by a `Vec<u8>`.
#[derive(Debug, Clone, Default)]
pub struct BinaryWriter {
    buf: Vec<u8>,
}

impl BinaryWriter {
    #[inline]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    #[inline]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    #[inline]
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    #[inline]
    pub fn write_zeros(&mut self, count: usize) {
        self.buf.resize(self.buf.len() + count, 0);
    }

    #[inline]
    pub fn align_to(&mut self, alignment: usize) {
        let aligned = align_up_usize(self.buf.len(), alignment);
        if aligned > self.buf.len() {
            self.buf.resize(aligned, 0);
        }
    }

    #[inline]
    pub fn patch_u16(&mut self, offset: usize, v: u16) {
        self.buf[offset..offset + 2].copy_from_slice(&v.to_le_bytes());
    }

    #[inline]
    pub fn patch_u32(&mut self, offset: usize, v: u32) {
        self.buf[offset..offset + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Writes a UTF-16LE string WITHOUT a NUL terminator.
    pub fn write_utf16le(&mut self, s: &str) {
        for unit in s.encode_utf16() {
            self.write_u16(unit);
        }
    }

    /// Writes a UTF-16LE string WITH a trailing NUL (`0x0000`) terminator.
    pub fn write_utf16le_nul(&mut self, s: &str) {
        self.write_utf16le(s);
        self.write_u16(0);
    }
}

/// Reads a `u16` at `offset` in `buf`.
#[inline]
pub fn read_u16_at(buf: &[u8], offset: usize, context: &'static str) -> Result<u16> {
    if offset + 2 > buf.len() {
        return Err(PeError::TruncatedData {
            context,
            offset,
            needed: 2,
            available: buf.len().saturating_sub(offset),
        });
    }
    Ok(u16::from_le_bytes([buf[offset], buf[offset + 1]]))
}

/// Reads a `u32` at `offset` in `buf`.
#[inline]
pub fn read_u32_at(buf: &[u8], offset: usize, context: &'static str) -> Result<u32> {
    if offset + 4 > buf.len() {
        return Err(PeError::TruncatedData {
            context,
            offset,
            needed: 4,
            available: buf.len().saturating_sub(offset),
        });
    }
    Ok(u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]))
}

/// Writes a `u16` at `offset` in `buf`.
#[inline]
pub fn write_u16_at(buf: &mut [u8], offset: usize, value: u16, context: &'static str) -> Result<()> {
    if offset + 2 > buf.len() {
        return Err(PeError::TruncatedData {
            context,
            offset,
            needed: 2,
            available: buf.len().saturating_sub(offset),
        });
    }
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Writes a `u32` at `offset` in `buf`.
#[inline]
pub fn write_u32_at(buf: &mut [u8], offset: usize, value: u32, context: &'static str) -> Result<()> {
    if offset + 4 > buf.len() {
        return Err(PeError::TruncatedData {
            context,
            offset,
            needed: 4,
            available: buf.len().saturating_sub(offset),
        });
    }
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Reads a NUL-terminated ASCII/UTF-8 string starting at `offset` inside `buf`.
pub fn read_cstr_at(buf: &[u8], offset: usize, context: &'static str) -> Result<String> {
    if offset >= buf.len() {
        return Err(PeError::InvalidOffset { context, offset });
    }
    let slice = &buf[offset..];
    let nul_pos = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or(PeError::TruncatedData {
            context,
            offset,
            needed: 1,
            available: slice.len(),
        })?;
    Ok(String::from_utf8_lossy(&slice[..nul_pos]).into_owned())
}

/// Encodes a string as UTF-16LE bytes without NUL terminator.
pub fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Encodes a string as UTF-16LE bytes WITH trailing NUL terminator.
pub fn encode_utf16le_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Maps a Windows ANSI/OEM/UTF codepage number to an `encoding_rs::Encoding`.
pub fn encoding_for_windows_codepage(codepage: u32) -> &'static Encoding {
    match codepage {
        65001 => encoding_rs::UTF_8,
        1250 => encoding_rs::WINDOWS_1250,
        1251 => encoding_rs::WINDOWS_1251,
        1252 | 0 => encoding_rs::WINDOWS_1252,
        1253 => encoding_rs::WINDOWS_1253,
        1254 => encoding_rs::WINDOWS_1254,
        1255 => encoding_rs::WINDOWS_1255,
        1256 => encoding_rs::WINDOWS_1256,
        1257 => encoding_rs::WINDOWS_1257,
        1258 => encoding_rs::WINDOWS_1258,
        874 => encoding_rs::WINDOWS_874,
        932 => encoding_rs::SHIFT_JIS,
        936 => encoding_rs::GBK,
        949 => encoding_rs::EUC_KR,
        950 => encoding_rs::BIG5,
        866 => encoding_rs::IBM866,
        _ => encoding_rs::WINDOWS_1252,
    }
}

/// Decodes a byte slice encoded in the given Windows codepage (e.g. `1252`, `932`, `65001`).
pub fn decode_windows_codepage(bytes: &[u8], codepage: u32) -> String {
    let enc = encoding_for_windows_codepage(codepage);
    let (decoded, _, _) = enc.decode(bytes);
    decoded.into_owned()
}

/// Encodes a string into bytes using the given Windows codepage (e.g. `1252`, `932`, `65001`).
pub fn encode_windows_codepage(text: &str, codepage: u32) -> Vec<u8> {
    let enc = encoding_for_windows_codepage(codepage);
    let (encoded, _, _) = enc.encode(text);
    encoded.into_owned()
}
