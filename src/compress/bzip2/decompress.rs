//! NSIS custom BZip2 decoder.
//!
//! Direct safe-Rust port of `Source/bzip2/bzlib.c` (decoder side) and `Source/bzip2/decompress.c`.

use std::io::{self, Read};

use super::huffman::create_decode_tables;
use super::{
    BLOCK_MARKER, EOS_MARKER, G_SIZE, MAX_ALPHA_SIZE, MAX_BLOCK_SIZE, MAX_CODE_LEN,
    MAX_HUFFMAN_LEN, MAX_SELECTORS, N_GROUPS, RUNA, RUNB,
};
use crate::compress::error::{map_read_error, CompressError, Result};

/// Fast Huffman prefix lookup width in bits (256-entry table per group).
const FAST_HUFF_BITS: u32 = 8;
const FAST_HUFF_SIZE: usize = 1 << FAST_HUFF_BITS;

/// Decompress NSIS custom BZip2 bytes into a `Vec<u8>`.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = Bzip2Reader::new(data);
    let mut out = Vec::new();
    reader.read_to_end(&mut out).map_err(map_read_error)?;
    Ok(out)
}

/// MSB-first bit reader with an internal read buffer (persists bit state across blocks).
struct BitReader<R: Read> {
    reader: R,
    buf: [u8; 4096],
    pos: usize,
    len: usize,
    bs_buff: u64,
    bs_live: u32,
}

impl<R: Read> BitReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            buf: [0u8; 4096],
            pos: 0,
            len: 0,
            bs_buff: 0,
            bs_live: 0,
        }
    }

    fn reset(&mut self, reader: R) {
        self.reader = reader;
        self.pos = 0;
        self.len = 0;
        self.bs_buff = 0;
        self.bs_live = 0;
    }

    fn into_inner(self) -> R {
        self.reader
    }

    #[inline]
    fn next_byte(&mut self) -> Result<u8> {
        if self.pos == self.len {
            self.pos = 0;
            loop {
                match self.reader.read(&mut self.buf) {
                    Ok(0) => return Err(CompressError::UnexpectedEof),
                    Ok(n) => {
                        self.len = n;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(CompressError::Io(e)),
                }
            }
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Opportunistically refill `bs_buff` up to 56..64 bits from buffered input without failing on EOF,
    /// reading from the underlying reader only when fewer than `FAST_HUFF_BITS` bits are live.
    #[inline]
    fn refill_fast(&mut self) -> Result<u32> {
        while self.bs_live <= 56 {
            if self.pos == self.len {
                if self.bs_live >= FAST_HUFF_BITS {
                    break;
                }
                self.pos = 0;
                loop {
                    match self.reader.read(&mut self.buf) {
                        Ok(0) => return Ok(self.bs_live),
                        Ok(n) => {
                            self.len = n;
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(CompressError::Io(e)),
                    }
                }
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            self.bs_buff = (self.bs_buff << 8) | (b as u64);
            self.bs_live += 8;
        }
        Ok(self.bs_live)
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32> {
        debug_assert!(n > 0 && n <= 24);
        while self.bs_live < n {
            let b = self.next_byte()?;
            self.bs_buff = (self.bs_buff << 8) | (b as u64);
            self.bs_live += 8;
        }
        self.bs_live -= n;
        let mask = (1u64 << n) - 1;
        Ok(((self.bs_buff >> self.bs_live) & mask) as u32)
    }

    #[inline]
    fn read_bit(&mut self) -> Result<u32> {
        self.read_bits(1)
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bits(8)? as u8)
    }
}

/// Active inverse-BWT + RLE1 cursor state (references reusable `Bzip2Reader::tt`).
struct ActiveBlock {
    nblock: usize,
    t_pos: usize,
    consumed: usize,
    next_byte: Option<u8>,
    pending_ch: u8,
    pending_len: usize,
}

impl ActiveBlock {
    fn new(tt: &[u32], orig_ptr: usize) -> Self {
        let nblock = tt.len();
        let mut block = Self {
            t_pos: (tt[orig_ptr] >> 8) as usize,
            nblock,
            consumed: 0,
            next_byte: None,
            pending_ch: 0,
            pending_len: 0,
        };
        block.next_byte = block.pull_bwt_byte(tt);
        block
    }

    #[inline]
    fn pull_bwt_byte(&mut self, tt: &[u32]) -> Option<u8> {
        if self.consumed >= self.nblock {
            return None;
        }
        let entry = tt[self.t_pos];
        self.t_pos = (entry >> 8) as usize;
        self.consumed += 1;
        Some((entry & 0xFF) as u8)
    }

    /// Decode the next RLE1 run from the BWT chain into `(pending_ch, pending_len)`.
    /// Returns `Ok(false)` when this block is fully drained.
    fn advance_rle_run(&mut self, tt: &[u32]) -> Result<bool> {
        let ch = match self.next_byte {
            Some(c) => c,
            None => return Ok(false),
        };

        self.pending_ch = ch;

        let b1 = self.pull_bwt_byte(tt);
        if b1 != Some(ch) {
            self.pending_len = 1;
            self.next_byte = b1;
            return Ok(true);
        }

        let b2 = self.pull_bwt_byte(tt);
        if b2 != Some(ch) {
            self.pending_len = 2;
            self.next_byte = b2;
            return Ok(true);
        }

        let b3 = self.pull_bwt_byte(tt);
        if b3 != Some(ch) {
            self.pending_len = 3;
            self.next_byte = b3;
            return Ok(true);
        }

        // Four consecutive identical bytes MUST be followed by the extra repeat count byte.
        let extra = self.pull_bwt_byte(tt).ok_or_else(|| {
            CompressError::invalid_data("truncated BZip2 RLE1 repeat count at end of block")
        })?;
        self.pending_len = 4 + extra as usize;
        self.next_byte = self.pull_bwt_byte(tt);
        Ok(true)
    }
}

/// Streaming NSIS custom BZip2 decoder matching `BZ2_bzDecompress` / `decompress.c`.
pub struct Bzip2Reader<R: Read> {
    bs: BitReader<R>,
    /// Reusable inverse-BWT table across blocks and `reset` calls.
    tt: Vec<u32>,
    /// Reusable selector scratch vectors across blocks and `reset` calls.
    selector_mtf: Vec<u8>,
    selector: Vec<u8>,
    active: Option<ActiveBlock>,
    eof: bool,
    failed: bool,
}

impl<R: Read> Bzip2Reader<R> {
    /// Create a new NSIS custom BZip2 reader.
    pub fn new(reader: R) -> Self {
        Self {
            bs: BitReader::new(reader),
            tt: Vec::new(),
            selector_mtf: Vec::new(),
            selector: Vec::new(),
            active: None,
            eof: false,
            failed: false,
        }
    }

    /// Reset this reader to decompress a new NSIS custom BZip2 stream from `inner`,
    /// reusing the internal `tt` and selector buffers across non-solid chunks.
    pub fn reset(&mut self, inner: R) {
        self.bs.reset(inner);
        self.tt.clear();
        self.selector_mtf.clear();
        self.selector.clear();
        self.active = None;
        self.eof = false;
        self.failed = false;
    }

    /// Unwrap and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.bs.into_inner()
    }

    fn decode_next_block(&mut self) -> Result<bool> {
        let marker = self.bs.read_u8()?;
        if marker == EOS_MARKER {
            self.eof = true;
            return Ok(false);
        }
        if marker != BLOCK_MARKER {
            #[cfg(feature = "encode")]
            return Err(CompressError::InvalidData(format!(
                "invalid NSIS BZip2 block marker: 0x{marker:02X} (expected 0x31 or 0x17)"
            )));
            #[cfg(not(feature = "encode"))]
            return Err(CompressError::InvalidData("invalid NSIS BZip2 block marker"));
        }

        let orig_ptr = self.bs.read_bits(24)? as usize;
        if orig_ptr > MAX_BLOCK_SIZE + 10 {
            #[cfg(feature = "encode")]
            return Err(CompressError::InvalidData(format!(
                "BZip2 origPtr out of range: {orig_ptr}"
            )));
            #[cfg(not(feature = "encode"))]
            return Err(CompressError::InvalidData("BZip2 origPtr out of range"));
        }

        // Receive symbol mapping table.
        let mut in_use16 = [false; 16];
        for slot in &mut in_use16 {
            *slot = self.bs.read_bit()? == 1;
        }

        let mut seq_to_unseq = [0u8; 256];
        let mut n_in_use = 0usize;
        for (i, &used16) in in_use16.iter().enumerate() {
            if used16 {
                for j in 0..16 {
                    if self.bs.read_bit()? == 1 {
                        seq_to_unseq[n_in_use] = (i * 16 + j) as u8;
                        n_in_use += 1;
                    }
                }
            }
        }

        if n_in_use == 0 {
            return Err(CompressError::invalid_data(
                "BZip2 block has empty symbol map",
            ));
        }

        let alpha_size = n_in_use + 2;
        let eob = (n_in_use + 1) as u16;

        // Receive selectors.
        let n_groups = self.bs.read_bits(3)? as usize;
        if !(2..=N_GROUPS).contains(&n_groups) {
            #[cfg(feature = "encode")]
            return Err(CompressError::InvalidData(format!(
                "invalid BZip2 nGroups: {n_groups}"
            )));
            #[cfg(not(feature = "encode"))]
            return Err(CompressError::InvalidData("invalid BZip2 nGroups"));
        }
        let n_selectors = self.bs.read_bits(15)? as usize;
        if n_selectors == 0 || n_selectors > MAX_SELECTORS {
            #[cfg(feature = "encode")]
            return Err(CompressError::InvalidData(format!(
                "invalid BZip2 nSelectors: {n_selectors}"
            )));
            #[cfg(not(feature = "encode"))]
            return Err(CompressError::InvalidData("invalid BZip2 nSelectors"));
        }

        self.selector_mtf.clear();
        self.selector_mtf.resize(n_selectors, 0);
        for slot in &mut self.selector_mtf {
            let mut j = 0usize;
            while self.bs.read_bit()? == 1 {
                j += 1;
                if j >= n_groups {
                    return Err(CompressError::invalid_data(
                        "BZip2 selector MTF index out of range",
                    ));
                }
            }
            *slot = j as u8;
        }

        // Undo MTF on selectors.
        self.selector.clear();
        self.selector.resize(n_selectors, 0);
        {
            let mut pos = [0u8; N_GROUPS];
            for (i, slot) in pos.iter_mut().enumerate().take(n_groups) {
                *slot = i as u8;
            }
            for i in 0..n_selectors {
                let mut v = self.selector_mtf[i] as usize;
                let tmp = pos[v];
                while v > 0 {
                    pos[v] = pos[v - 1];
                    v -= 1;
                }
                pos[0] = tmp;
                self.selector[i] = tmp;
            }
        }

        // Receive coding tables and build canonical + 8-bit fast-prefix Huffman decode tables.
        let mut limit = [[0i32; MAX_CODE_LEN]; N_GROUPS];
        let mut base = [[0i32; MAX_CODE_LEN]; N_GROUPS];
        let mut perm = [[0u16; MAX_ALPHA_SIZE]; N_GROUPS];
        let mut min_lens = [0usize; N_GROUPS];
        // Packed entry: `(bit_len << 9) | sym`; `0` triggers fallback to canonical decode.
        let mut fast_table = [[0u16; FAST_HUFF_SIZE]; N_GROUPS];

        for t in 0..n_groups {
            let mut curr = self.bs.read_bits(5)? as i32;
            let mut len = [0u8; MAX_ALPHA_SIZE];
            let mut min_len = 32usize;
            let mut max_len = 0usize;

            for slot in &mut len[..alpha_size] {
                loop {
                    if !(1..=MAX_HUFFMAN_LEN as i32).contains(&curr) {
                        #[cfg(feature = "encode")]
                        return Err(CompressError::InvalidData(format!(
                            "BZip2 Huffman code length out of range: {curr}"
                        )));
                        #[cfg(not(feature = "encode"))]
                        return Err(CompressError::InvalidData(
                            "BZip2 Huffman code length out of range",
                        ));
                    }
                    if self.bs.read_bit()? == 0 {
                        break;
                    }
                    if self.bs.read_bit()? == 0 {
                        curr += 1;
                    } else {
                        curr -= 1;
                    }
                }
                let cu = curr as usize;
                *slot = curr as u8;
                if cu < min_len {
                    min_len = cu;
                }
                if cu > max_len {
                    max_len = cu;
                }
            }

            create_decode_tables(
                &mut limit[t],
                &mut base[t],
                &mut perm[t],
                &len,
                min_len,
                max_len,
                alpha_size,
            );
            min_lens[t] = min_len;

            // Populate 8-bit prefix lookup table for codes of length 1..=8.
            let mut code = 0u32;
            for bit_len in min_len..=max_len.min(FAST_HUFF_BITS as usize) {
                let shift = FAST_HUFF_BITS as usize - bit_len;
                let fill_count = 1usize << shift;
                for (sym, &l) in len.iter().enumerate().take(alpha_size) {
                    if l as usize == bit_len {
                        let start = (code as usize) << shift;
                        if start + fill_count <= FAST_HUFF_SIZE {
                            let entry = ((bit_len as u16) << 9) | (sym as u16);
                            fast_table[t][start..start + fill_count].fill(entry);
                        }
                        code += 1;
                    }
                }
                code <<= 1;
            }
        }

        // Decode Huffman + MTF + RLE2 values into reusable BWT `self.tt` array.
        let selector = &self.selector[..n_selectors];
        let bs = &mut self.bs;
        let tt = &mut self.tt;
        tt.clear();

        let mut group_no: isize = -1;
        let mut group_pos: usize = 0;
        let mut g_sel: usize = 0;

        let decode_sym = |bs: &mut BitReader<R>,
                          group_no: &mut isize,
                          group_pos: &mut usize,
                          g_sel: &mut usize|
         -> Result<u16> {
            if *group_pos == 0 {
                *group_no += 1;
                if (*group_no as usize) >= n_selectors {
                    return Err(CompressError::invalid_data("BZip2 ran out of selectors"));
                }
                *group_pos = G_SIZE;
                *g_sel = selector[*group_no as usize] as usize;
            }
            *group_pos -= 1;
            let sel = *g_sel;

            // Fast 8-bit prefix lookup path.
            if bs.bs_live >= FAST_HUFF_BITS || bs.refill_fast()? >= FAST_HUFF_BITS {
                let peek = ((bs.bs_buff >> (bs.bs_live - FAST_HUFF_BITS)) & 0xFF) as usize;
                let entry = fast_table[sel][peek];
                if entry != 0 {
                    bs.bs_live -= (entry >> 9) as u32;
                    return Ok(entry & 0x1FF);
                }
            }

            // Canonical fallback for >8-bit codes, invalid prefixes, or <8 bits left before EOF.
            let mut zn = min_lens[sel];
            let mut zvec = bs.read_bits(zn as u32)? as i32;
            loop {
                if zn > MAX_HUFFMAN_LEN {
                    return Err(CompressError::invalid_data(
                        "BZip2 Huffman code exceeds max length 20",
                    ));
                }
                if zvec <= limit[sel][zn] {
                    break;
                }
                zn += 1;
                let zj = bs.read_bit()? as i32;
                zvec = (zvec << 1) | zj;
            }
            let idx = zvec - base[sel][zn];
            if idx < 0 || (idx as usize) >= alpha_size {
                return Err(CompressError::invalid_data(
                    "BZip2 Huffman symbol index out of range",
                ));
            }
            Ok(perm[sel][idx as usize])
        };

        let mut unzftab = [0usize; 256];
        let mut mtf = [0u8; 256];
        for (i, slot) in mtf.iter_mut().enumerate() {
            *slot = i as u8;
        }

        let mut next_sym = decode_sym(bs, &mut group_no, &mut group_pos, &mut g_sel)?;

        while next_sym != eob {
            if next_sym == RUNA || next_sym == RUNB {
                let mut run_len = 0usize;
                let mut weight = 1usize;
                while next_sym == RUNA || next_sym == RUNB {
                    let add = if next_sym == RUNA {
                        weight
                    } else {
                        weight.checked_mul(2).ok_or_else(|| {
                            CompressError::invalid_data("BZip2 RLE2 run length overflow")
                        })?
                    };
                    run_len = run_len.checked_add(add).ok_or_else(|| {
                        CompressError::invalid_data("BZip2 RLE2 run length overflow")
                    })?;
                    if run_len > MAX_BLOCK_SIZE - tt.len() {
                        return Err(CompressError::invalid_data(
                            "BZip2 block exceeds maximum size",
                        ));
                    }
                    weight <<= 1;
                    next_sym = decode_sym(bs, &mut group_no, &mut group_pos, &mut g_sel)?;
                }

                let uc = seq_to_unseq[mtf[0] as usize];
                unzftab[uc as usize] += run_len;
                tt.resize(tt.len() + run_len, uc as u32);
            } else {
                if tt.len() >= MAX_BLOCK_SIZE {
                    return Err(CompressError::invalid_data(
                        "BZip2 block exceeds maximum size",
                    ));
                }
                let nn = (next_sym - 1) as usize;
                if nn >= n_in_use {
                    return Err(CompressError::invalid_data(
                        "BZip2 MTF index exceeds alphabet",
                    ));
                }
                let uc_seq = mtf[nn];
                mtf.copy_within(0..nn, 1);
                mtf[0] = uc_seq;

                let uc = seq_to_unseq[uc_seq as usize];
                unzftab[uc as usize] += 1;
                tt.push(uc as u32);

                next_sym = decode_sym(bs, &mut group_no, &mut group_pos, &mut g_sel)?;
            }
        }

        let nblock = tt.len();
        if nblock == 0 || orig_ptr >= nblock {
            #[cfg(feature = "encode")]
            return Err(CompressError::InvalidData(format!(
                "invalid BZip2 origPtr {orig_ptr} for nblock {nblock}"
            )));
            #[cfg(not(feature = "encode"))]
            return Err(CompressError::InvalidData("invalid BZip2 origPtr"));
        }

        // Build inverse BWT transformation table T^(-1) in place.
        let mut cftab = [0usize; 257];
        for i in 1..=256 {
            cftab[i] = cftab[i - 1] + unzftab[i - 1];
        }
        for i in 0..nblock {
            let uc = (tt[i] & 0xFF) as usize;
            let dst = cftab[uc];
            tt[dst] |= (i as u32) << 8;
            cftab[uc] = dst + 1;
        }

        self.active = Some(ActiveBlock::new(&self.tt, orig_ptr));
        Ok(true)
    }
}

impl<R: Read> Read for Bzip2Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.eof {
            return Ok(0);
        }
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Bzip2Reader previously encountered an error",
            ));
        }

        let mut written = 0usize;
        while written < buf.len() {
            if let Some(active) = self.active.as_mut() {
                if active.pending_len > 0 {
                    let take = active.pending_len.min(buf.len() - written);
                    buf[written..written + take].fill(active.pending_ch);
                    written += take;
                    active.pending_len -= take;
                    continue;
                }

                match active.advance_rle_run(&self.tt) {
                    Ok(true) => continue,
                    Ok(false) => {
                        self.active = None;
                    }
                    Err(err) => {
                        self.failed = true;
                        return Err(compress_error_to_io(err));
                    }
                }
            }

            if self.eof {
                break;
            }

            match self.decode_next_block() {
                Ok(true) => {}
                Ok(false) => break,
                Err(err) => {
                    self.failed = true;
                    return Err(compress_error_to_io(err));
                }
            }
        }

        Ok(written)
    }
}

fn compress_error_to_io(err: CompressError) -> io::Error {
    match err {
        CompressError::Io(e) => e,
        CompressError::UnexpectedEof => {
            io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected end of BZip2 stream")
        }
        #[cfg(feature = "encode")]
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
        #[cfg(not(feature = "encode"))]
        _ => io::Error::new(io::ErrorKind::InvalidData, "invalid BZip2 stream"),
    }
}
