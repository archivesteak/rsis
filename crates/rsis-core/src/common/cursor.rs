//! Panic-free, bounds-checked little-endian binary reader and `Vec<u8>`-backed writer.

use super::error::ContainerError;

/// TLV section flag bit 0: unknown sections with this flag MUST be rejected by older decoders;
/// unknown sections without this flag are skipped cleanly in O(1).
pub const TLV_FLAG_CRITICAL: u16 = 1 << 0;

/// Exact header byte size of a TLV section (`tag: [u8; 4]`, `flags: u16`, `len: u32`).
pub const TLV_HEADER_SIZE: usize = 10;

/// Bounds-checked little-endian cursor over an immutable byte slice.
///
/// Every read method checks remaining capacity and returns [`ContainerError`] rather than panicking.
#[derive(Debug, Clone)]
pub struct CursorReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CursorReader<'a> {
    /// Create a cursor positioned at byte `0` of `buf`.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Current byte offset from the start of the underlying slice.
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Number of unread bytes remaining.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Returns `true` if all bytes have been consumed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Read an exact slice of `len` bytes.
    #[inline]
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], ContainerError> {
        let end = self.pos.checked_add(len).ok_or(ContainerError::BufferTooShort {
            expected: usize::MAX,
            actual: self.buf.len(),
        })?;
        if end > self.buf.len() {
            return Err(ContainerError::BufferTooShort {
                expected: len,
                actual: self.remaining(),
            });
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Read a fixed-size byte array `[u8; N]`.
    #[inline]
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ContainerError> {
        let slice = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Read an unsigned 8-bit integer.
    #[inline]
    pub fn read_u8(&mut self) -> Result<u8, ContainerError> {
        Ok(self.read_array::<1>()?[0])
    }

    /// Read a signed 8-bit integer.
    #[inline]
    pub fn read_i8(&mut self) -> Result<i8, ContainerError> {
        Ok(self.read_u8()? as i8)
    }

    /// Read a little-endian `u16`.
    #[inline]
    pub fn read_u16(&mut self) -> Result<u16, ContainerError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    /// Read a little-endian `i16`.
    #[inline]
    pub fn read_i16(&mut self) -> Result<i16, ContainerError> {
        Ok(i16::from_le_bytes(self.read_array::<2>()?))
    }

    /// Read a little-endian `u32`.
    #[inline]
    pub fn read_u32(&mut self) -> Result<u32, ContainerError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    /// Read a little-endian `i32`.
    #[inline]
    pub fn read_i32(&mut self) -> Result<i32, ContainerError> {
        Ok(i32::from_le_bytes(self.read_array::<4>()?))
    }

    /// Read a little-endian `u64`.
    #[inline]
    pub fn read_u64(&mut self) -> Result<u64, ContainerError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    /// Read a little-endian `i64`.
    #[inline]
    pub fn read_i64(&mut self) -> Result<i64, ContainerError> {
        Ok(i64::from_le_bytes(self.read_array::<8>()?))
    }

    /// Read a strict 1-byte boolean (`0` = `false`, `1` = `true`).
    #[inline]
    pub fn read_bool(&mut self) -> Result<bool, ContainerError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(ContainerError::InvalidEnum {
                kind: "bool",
                value: v as u32,
            }),
        }
    }

    /// Read a `u32`-length-prefixed byte slice capped at `max_len` bytes.
    pub fn read_len_bytes(&mut self, max_len: usize) -> Result<&'a [u8], ContainerError> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(ContainerError::LimitExceeded {
                kind: "byte slice length",
                limit: max_len,
            });
        }
        self.read_bytes(len)
    }

    /// Read a `u32`-length-prefixed UTF-8 string capped at `max_len` bytes.
    pub fn read_str(&mut self, max_len: usize) -> Result<String, ContainerError> {
        let bytes = self.read_len_bytes(max_len)?;
        let s = std::str::from_utf8(bytes).map_err(|_| ContainerError::InvalidUtf8)?;
        Ok(s.to_string())
    }

    /// Read an optional UTF-8 string prefixed by a 1-byte presence flag (`0` = `None`, `1` = `Some`).
    pub fn read_opt_str(&mut self, max_len: usize) -> Result<Option<String>, ContainerError> {
        if self.read_bool()? {
            Ok(Some(self.read_str(max_len)?))
        } else {
            Ok(None)
        }
    }

    /// Read a `u32` element count and verify it does not exceed `max_count`.
    #[inline]
    pub fn read_count(
        &mut self,
        max_count: usize,
        kind: &'static str,
    ) -> Result<usize, ContainerError> {
        let count = self.read_u32()? as usize;
        if count > max_count {
            return Err(ContainerError::LimitExceeded {
                kind,
                limit: max_count,
            });
        }
        Ok(count)
    }

    /// Read a length-framed TLV section `[tag: [u8; 4]][flags: u16][len: u32][payload]`.
    pub fn read_tlv(&mut self, max_len: usize) -> Result<([u8; 4], u16, &'a [u8]), ContainerError> {
        let tag = self.read_array::<4>()?;
        let flags = self.read_u16()?;
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(ContainerError::LimitExceeded {
                kind: "tlv.payload",
                limit: max_len,
            });
        }
        let payload = self.read_bytes(len)?;
        Ok((tag, flags, payload))
    }
}

/// Little-endian binary serializer backed by a growable `Vec<u8>`.
#[derive(Debug, Clone, Default)]
pub struct CursorWriter {
    buf: Vec<u8>,
}

impl CursorWriter {
    /// Create an empty `CursorWriter`.
    #[inline]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Create an empty `CursorWriter` with pre-allocated capacity.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Return the accumulated bytes as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Current number of written bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if no bytes have been written.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consume the writer and return the serialized byte vector.
    #[inline]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// Append raw bytes verbatim.
    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Write an unsigned 8-bit integer.
    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Write a signed 8-bit integer.
    #[inline]
    pub fn write_i8(&mut self, v: i8) {
        self.buf.push(v as u8);
    }

    /// Write a little-endian `u16`.
    #[inline]
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Write a little-endian `i16`.
    #[inline]
    pub fn write_i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Write a little-endian `u32`.
    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Write a little-endian `i32`.
    #[inline]
    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Write a little-endian `u64`.
    #[inline]
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Write a little-endian `i64`.
    #[inline]
    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Write a 1-byte boolean (`0` or `1`).
    #[inline]
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    /// Checked write of a `u32` collection length, returning `LimitExceeded` if it overflows `u32`.
    #[inline]
    pub fn try_write_count(
        &mut self,
        count: usize,
        kind: &'static str,
    ) -> Result<(), ContainerError> {
        let len = u32::try_from(count).map_err(|_| ContainerError::LimitExceeded {
            kind,
            limit: u32::MAX as usize,
        })?;
        self.write_u32(len);
        Ok(())
    }

    /// Checked write of a `u32`-length-prefixed byte slice.
    #[inline]
    pub fn try_write_len_bytes(&mut self, bytes: &[u8]) -> Result<(), ContainerError> {
        let len = u32::try_from(bytes.len()).map_err(|_| ContainerError::LimitExceeded {
            kind: "byte slice length",
            limit: u32::MAX as usize,
        })?;
        self.write_u32(len);
        self.write_bytes(bytes);
        Ok(())
    }

    /// Checked write of a `u32`-length-prefixed UTF-8 string.
    #[inline]
    pub fn try_write_str(&mut self, s: &str) -> Result<(), ContainerError> {
        self.try_write_len_bytes(s.as_bytes())
    }

    /// Checked write of an optional UTF-8 string prefixed by a 1-byte presence flag.
    #[inline]
    pub fn try_write_opt_str(&mut self, opt: Option<&str>) -> Result<(), ContainerError> {
        match opt {
            Some(s) => {
                self.write_bool(true);
                self.try_write_str(s)?;
            }
            None => self.write_bool(false),
        }
        Ok(())
    }

    /// Write a length-framed TLV section `[tag: [u8; 4]][flags: u16][len: u32][payload]`.
    pub fn try_write_tlv(
        &mut self,
        tag: [u8; 4],
        flags: u16,
        payload: &[u8],
    ) -> Result<(), ContainerError> {
        let len = u32::try_from(payload.len()).map_err(|_| ContainerError::LimitExceeded {
            kind: "tlv.payload",
            limit: u32::MAX as usize,
        })?;
        self.write_bytes(&tag);
        self.write_u16(flags);
        self.write_u32(len);
        self.write_bytes(payload);
        Ok(())
    }

    /// Write a `u32`-length-prefixed byte slice.
    #[inline]
    pub fn write_len_bytes(&mut self, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).expect("byte slice exceeds u32::MAX");
        self.write_u32(len);
        self.write_bytes(bytes);
    }

    /// Write a `u32`-length-prefixed UTF-8 string.
    #[inline]
    pub fn write_str(&mut self, s: &str) {
        self.write_len_bytes(s.as_bytes());
    }

    /// Write an optional UTF-8 string prefixed by a 1-byte presence flag.
    #[inline]
    pub fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(s) => {
                self.write_bool(true);
                self.write_str(s);
            }
            None => self.write_bool(false),
        }
    }
}
