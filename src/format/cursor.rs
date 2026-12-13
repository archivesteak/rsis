//! Tiny internal little-endian cursor helpers for fixed-layout NSIS binary structures.

use super::error::FormatError;

/// Bounds-checked sequential little-endian reader over a fixed-length byte slice.
pub(super) struct CursorReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CursorReader<'a> {
    /// Verifies `bytes.len() >= expected` and returns a cursor over `&bytes[..expected]`.
    #[inline]
    pub fn new(bytes: &'a [u8], expected: usize) -> Result<Self, FormatError> {
        if bytes.len() < expected {
            return Err(FormatError::BufferTooShort {
                expected,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            buf: &bytes[..expected],
            pos: 0,
        })
    }

    #[inline]
    pub fn read_array<const N: usize>(&mut self) -> [u8; N] {
        let start = self.pos;
        let end = start + N;
        let mut out = [0u8; N];
        out.copy_from_slice(&self.buf[start..end]);
        self.pos = end;
        out
    }

    #[inline]
    pub fn read_u16(&mut self) -> u16 {
        u16::from_le_bytes(self.read_array::<2>())
    }

    #[inline]
    pub fn read_u32(&mut self) -> u32 {
        u32::from_le_bytes(self.read_array::<4>())
    }

    #[inline]
    pub fn read_i32(&mut self) -> i32 {
        i32::from_le_bytes(self.read_array::<4>())
    }

    #[inline]
    pub fn read_u64(&mut self) -> u64 {
        u64::from_le_bytes(self.read_array::<8>())
    }

    #[inline]
    pub fn read_i64(&mut self) -> i64 {
        i64::from_le_bytes(self.read_array::<8>())
    }

    #[inline]
    pub fn read_u32_array<const N: usize>(&mut self) -> [u32; N] {
        let mut out = [0u32; N];
        for slot in &mut out {
            *slot = self.read_u32();
        }
        out
    }

    #[inline]
    pub fn read_i32_array<const N: usize>(&mut self) -> [i32; N] {
        let mut out = [0i32; N];
        for slot in &mut out {
            *slot = self.read_i32();
        }
        out
    }

    #[inline]
    pub fn read_slice(&mut self, len: usize) -> &'a [u8] {
        let start = self.pos;
        let end = start + len;
        self.pos = end;
        &self.buf[start..end]
    }
}

/// Sequential little-endian writer over a fixed-length mutable byte slice.
pub(super) struct CursorWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> CursorWriter<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub fn write_bytes(&mut self, src: &[u8]) {
        let end = self.pos + src.len();
        self.buf[self.pos..end].copy_from_slice(src);
        self.pos = end;
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) {
        self.buf[self.pos] = v;
        self.pos += 1;
    }

    #[inline]
    pub fn write_u16(&mut self, v: u16) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_i32(&mut self, v: i32) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_i64(&mut self, v: i64) {
        self.write_bytes(&v.to_le_bytes());
    }

    #[inline]
    pub fn write_u32_slice(&mut self, vals: &[u32]) {
        for &v in vals {
            self.write_u32(v);
        }
    }

    #[inline]
    pub fn write_i32_slice(&mut self, vals: &[i32]) {
        for &v in vals {
            self.write_i32(v);
        }
    }

    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }
}
