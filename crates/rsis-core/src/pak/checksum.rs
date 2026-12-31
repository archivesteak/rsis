//! Single-source streaming Windows PE32/PE32+ CheckSum accumulator
//! (`CheckSumMappedFile` / `MapFileAndCheckSum` compatible).
//!
//! Shared across `rsis-stub` and `rsis::compiler` with `#![forbid(unsafe_code)]` and zero
//! dependencies.

/// Streaming Windows PE CheckSum accumulator supporting single-pass checksum computation
/// without buffering the entire output executable in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamingPeChecksum {
    sum: u32,
    pos: u64,
    checksum_offset: u64,
    odd_byte: Option<u8>,
}

impl StreamingPeChecksum {
    /// Create a streaming checksum accumulator skipping the 4-byte `OptionalHeader.CheckSum`
    /// field at `checksum_offset` (pass `u64::MAX` when checksumming a standalone suffix such as
    /// an `RSISPAK` overlay that does not contain the PE checksum field).
    #[inline]
    pub const fn new(checksum_offset: u64) -> Self {
        Self {
            sum: 0,
            pos: 0,
            checksum_offset,
            odd_byte: None,
        }
    }

    /// Create an accumulator for a buffer whose PE `CheckSum` field has already been zeroed.
    #[inline]
    pub const fn new_prezeroed() -> Self {
        Self::new(u64::MAX)
    }

    #[inline]
    fn fold_word(&mut self, word: u16) {
        self.sum += word as u32;
        self.sum = (self.sum & 0xFFFF) + (self.sum >> 16);
    }

    /// Feed an arbitrary chunk of bytes into the streaming PE checksum.
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let chunk_start = self.pos;
        let chunk_end = chunk_start.saturating_add(data.len() as u64);
        let csum_end = self.checksum_offset.saturating_add(4);

        // Fast path: chunk does not overlap the 4-byte CheckSum field.
        if chunk_end <= self.checksum_offset || chunk_start >= csum_end {
            self.update_unmasked(data);
            return;
        }

        // Slow path (only fires once for the PE header chunk): process byte-by-byte masking the
        // 4 bytes at `checksum_offset..checksum_offset + 4` to zero.
        for &raw in data {
            let b = if self.pos >= self.checksum_offset && self.pos < csum_end {
                0u8
            } else {
                raw
            };
            self.pos += 1;
            if let Some(lo) = self.odd_byte.take() {
                self.fold_word(u16::from_le_bytes([lo, b]));
            } else {
                self.odd_byte = Some(b);
            }
        }
    }

    #[inline]
    fn update_unmasked(&mut self, mut data: &[u8]) {
        self.pos += data.len() as u64;
        if let Some(lo) = self.odd_byte.take() {
            let (&hi, rest) = data.split_first().unwrap();
            self.fold_word(u16::from_le_bytes([lo, hi]));
            data = rest;
        }
        let (pairs, rem) = data.as_chunks::<2>();
        for &[lo, hi] in pairs {
            self.fold_word(u16::from_le_bytes([lo, hi]));
        }
        if let Some(&last) = rem.first() {
            self.odd_byte = Some(last);
        }
    }

    /// Combine a suffix accumulator whose bytes began at an even offset (`self.pos % 2 == 0`).
    #[inline]
    pub fn append_aligned(&mut self, other: Self) {
        debug_assert!(
            self.odd_byte.is_none(),
            "StreamingPeChecksum::append_aligned requires even-aligned prefix"
        );
        self.sum += other.sum;
        self.sum = (self.sum & 0xFFFF) + (self.sum >> 16);
        self.pos = self.pos.wrapping_add(other.pos);
        self.odd_byte = other.odd_byte;
    }

    /// Finalize and return the 32-bit Windows PE CheckSum.
    #[inline]
    pub fn finalize(mut self) -> u32 {
        if let Some(lo) = self.odd_byte.take() {
            self.fold_word(u16::from_le_bytes([lo, 0]));
        }
        let folded = (self.sum & 0xFFFF) + (self.sum >> 16);
        let folded = (folded & 0xFFFF) + (folded >> 16);
        folded.wrapping_add(self.pos as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_checksum_matches_chunked_and_append_aligned() {
        let mut data = vec![0u8; 512];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        data[64..68].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let mut whole = StreamingPeChecksum::new(64);
        whole.update(&data);
        let expected = whole.finalize();

        // Feed in odd-sized chunks
        let mut chunked = StreamingPeChecksum::new(64);
        for c in data.chunks(13) {
            chunked.update(c);
        }
        assert_eq!(chunked.finalize(), expected);

        // Split on even boundary with append_aligned
        let mut head = StreamingPeChecksum::new(64);
        head.update(&data[..256]);
        let mut tail = StreamingPeChecksum::new(u64::MAX);
        tail.update(&data[256..]);
        head.append_aligned(tail);
        assert_eq!(head.finalize(), expected);
    }
}
