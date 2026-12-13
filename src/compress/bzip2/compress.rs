//! NSIS custom BZip2 encoder.
//!
//! Direct safe-Rust port of `Source/bzip2/bzlib.c` (encoder side) and `Source/bzip2/compress.c`.

use std::io::{self, Write};

use super::blocksort::{block_sort, BlockSortScratch};
use super::huffman::{assign_codes, make_code_lengths};
use super::{
    BLOCK_MARKER, EOS_MARKER, G_SIZE, MAX_ALPHA_SIZE, MAX_HUFFMAN_LEN, MAX_SELECTORS, N_GROUPS,
    N_ITERS, RUNA, RUNB,
};
use crate::compress::error::Result;

const LESSER_ICOST: u8 = 0;
const GREATER_ICOST: u8 = 15;
const DEFAULT_WORK_FACTOR: usize = 30;

/// Compress `data` using exact NSIS custom BZip2 wire framing.
///
/// `level` selects the block size (`level.clamp(1, 9) * 100_000` bytes; NSIS default is `9`).
pub fn compress(data: &[u8], level: u32) -> Result<Vec<u8>> {
    let mut writer = Bzip2Writer::new(Vec::new(), level);
    writer.write_all(data)?;
    writer.finish()
}

/// MSB-first bit writer with a 64-bit accumulator draining 4 bytes whenever `live >= 32`.
///
/// Maintains exact bit-level continuity across block boundaries (matching `compress.c` `bsBuff`/`bsLive`).
struct BitWriter<W: Write> {
    writer: W,
    buff: u64,
    live: u32,
    out_buf: Vec<u8>,
}

impl<W: Write> BitWriter<W> {
    fn new(writer: W) -> Self {
        Self {
            writer,
            buff: 0,
            live: 0,
            out_buf: Vec::with_capacity(4096),
        }
    }

    #[inline]
    fn write_bits(&mut self, n: u32, v: u32) -> io::Result<()> {
        debug_assert!(n > 0 && n <= 24);
        if self.live >= 32 {
            let word = (self.buff >> 32) as u32;
            self.out_buf.extend_from_slice(&word.to_be_bytes());
            self.buff <<= 32;
            self.live -= 32;
            if self.out_buf.len() >= 4096 {
                self.drain_out_buf()?;
            }
        }
        self.buff |= (v as u64) << (64 - self.live - n);
        self.live += n;
        Ok(())
    }

    #[inline]
    fn write_u8(&mut self, c: u8) -> io::Result<()> {
        self.write_bits(8, c as u32)
    }

    fn drain_out_buf(&mut self) -> io::Result<()> {
        if !self.out_buf.is_empty() {
            self.writer.write_all(&self.out_buf)?;
            self.out_buf.clear();
        }
        Ok(())
    }

    /// Flush remaining partial bytes (zero-padded on the right) and return the inner writer.
    fn finish(mut self) -> io::Result<W> {
        while self.live > 0 {
            self.out_buf.push((self.buff >> 56) as u8);
            self.buff <<= 8;
            self.live = self.live.saturating_sub(8);
        }
        self.drain_out_buf()?;
        self.writer.flush()?;
        Ok(self.writer)
    }
}

/// Reusable per-block encoder working buffers (eliminates ~7.5 MiB per 900 KB block churn).
#[derive(Default)]
struct EncoderScratch {
    ptr: Vec<u32>,
    blocksort: BlockSortScratch,
    mtfv: Vec<u16>,
    selector: Vec<u8>,
    selector_mtf: Vec<u8>,
}

/// Streaming NSIS custom BZip2 encoder matching `CBzip2` / `BZ2_bzCompress`.
pub struct Bzip2Writer<W: Write> {
    bs: BitWriter<W>,
    block_max: usize,
    work_factor: usize,
    /// RLE1 accumulator state (persists across block boundaries until finish).
    state_in_ch: Option<u8>,
    state_in_len: u32,
    /// Current RLE1-encoded block buffer.
    block: Vec<u8>,
    in_use: [bool; 256],
    /// Reusable working buffers across blocks.
    scratch: EncoderScratch,
    finished: bool,
}

impl<W: Write> Bzip2Writer<W> {
    /// Create a new NSIS custom BZip2 writer with compression level `1..=9` (clamped).
    pub fn new(writer: W, level: u32) -> Self {
        let block_size_100k = level.clamp(1, 9) as usize;
        // Exact NSIS formula: `100000 * blockSize100k - 19` (`bzlib.c:172`).
        let block_max = 100_000 * block_size_100k - 19;
        Self {
            bs: BitWriter::new(writer),
            block_max,
            work_factor: DEFAULT_WORK_FACTOR,
            state_in_ch: None,
            state_in_len: 0,
            block: Vec::new(),
            in_use: [false; 256],
            scratch: EncoderScratch::default(),
            finished: false,
        }
    }

    #[inline]
    fn add_pair_to_block(&mut self) {
        let ch = match self.state_in_ch {
            Some(c) => c,
            None => return,
        };
        self.in_use[ch as usize] = true;
        match self.state_in_len {
            0 => {}
            1 => self.block.push(ch),
            2 => {
                self.block.push(ch);
                self.block.push(ch);
            }
            3 => {
                self.block.push(ch);
                self.block.push(ch);
                self.block.push(ch);
            }
            len => {
                let extra = (len - 4) as u8;
                self.in_use[extra as usize] = true;
                self.block.push(ch);
                self.block.push(ch);
                self.block.push(ch);
                self.block.push(ch);
                self.block.push(extra);
            }
        }
    }

    #[inline]
    fn flush_rl(&mut self) {
        if self.state_in_ch.is_some() {
            self.add_pair_to_block();
        }
        self.state_in_ch = None;
        self.state_in_len = 0;
    }

    #[inline]
    fn add_char_to_block(&mut self, b: u8) {
        match self.state_in_ch {
            Some(ch) if ch == b && self.state_in_len < 255 => {
                self.state_in_len += 1;
            }
            Some(_) => {
                self.add_pair_to_block();
                self.state_in_ch = Some(b);
                self.state_in_len = 1;
            }
            None => {
                self.state_in_ch = Some(b);
                self.state_in_len = 1;
            }
        }
    }

    fn compress_current_block(&mut self, is_last_block: bool) -> io::Result<()> {
        if !self.block.is_empty() {
            let nblock = self.block.len();
            self.scratch.ptr.resize(nblock, 0);
            let orig_ptr = block_sort(
                &mut self.block,
                &mut self.scratch.ptr[..nblock],
                self.work_factor,
                &mut self.scratch.blocksort,
            );

            // NSIS block header: single byte 0x31 + 24-bit origPtr (no CRC, no randbit).
            self.bs.write_u8(BLOCK_MARKER)?;
            self.bs.write_bits(24, orig_ptr as u32)?;

            let (n_in_use, mtf_freq) = generate_mtf_values(
                &self.block,
                &self.scratch.ptr[..nblock],
                &self.in_use,
                &mut self.scratch.mtfv,
            );
            send_mtf_values(
                &mut self.bs,
                &self.in_use,
                n_in_use,
                &self.scratch.mtfv,
                &mtf_freq,
                &mut self.scratch.selector,
                &mut self.scratch.selector_mtf,
            )?;

            self.block.clear();
            self.in_use = [false; 256];
        }

        if is_last_block {
            // NSIS stream trailer: single byte 0x17 + zero-pad final byte (no combined CRC).
            self.bs.write_u8(EOS_MARKER)?;
        }

        self.bs.drain_out_buf()?;
        Ok(())
    }

    /// Finish the NSIS BZip2 stream (flushing final block and `0x17` trailer) and return `W`.
    pub fn finish(mut self) -> Result<W> {
        if !self.finished {
            if self.block.len() >= self.block_max {
                self.compress_current_block(false)?;
            }
            self.flush_rl();
            self.compress_current_block(true)?;
            self.finished = true;
        }
        Ok(self.bs.finish()?)
    }
}

impl<W: Write> Write for Bzip2Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Bzip2Writer already finished",
            ));
        }

        for &b in buf {
            if self.block.len() >= self.block_max {
                self.compress_current_block(false)?;
            }
            self.add_char_to_block(b);
        }

        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.bs.drain_out_buf()?;
        self.bs.writer.flush()
    }
}

/// Generate MTF + RLE2 symbol sequence into `mtfv` and return `(n_in_use, mtf_freq)` (`generateMTFValues`).
fn generate_mtf_values(
    block: &[u8],
    ptr: &[u32],
    in_use: &[bool; 256],
    mtfv: &mut Vec<u16>,
) -> (usize, [u32; MAX_ALPHA_SIZE]) {
    let nblock = block.len();
    let mut unseq_to_seq = [0u8; 256];
    let mut n_in_use = 0usize;
    for i in 0..256 {
        if in_use[i] {
            unseq_to_seq[i] = n_in_use as u8;
            n_in_use += 1;
        }
    }

    let eob = (n_in_use + 1) as u16;
    let mut mtf_freq = [0u32; MAX_ALPHA_SIZE];
    mtfv.clear();
    if mtfv.capacity() < nblock + 1 {
        mtfv.reserve(nblock + 1);
    }

    let mut yy = [0u8; 256];
    for (i, slot) in yy.iter_mut().enumerate().take(n_in_use) {
        *slot = i as u8;
    }

    let mut z_pend = 0usize;
    let emit_zeros = |z_pend: &mut usize, mtfv: &mut Vec<u16>, mtf_freq: &mut [u32; MAX_ALPHA_SIZE]| {
        if *z_pend > 0 {
            let mut z = *z_pend - 1;
            loop {
                if (z & 1) != 0 {
                    mtfv.push(RUNB);
                    mtf_freq[RUNB as usize] += 1;
                } else {
                    mtfv.push(RUNA);
                    mtf_freq[RUNA as usize] += 1;
                }
                if z < 2 {
                    break;
                }
                z = (z - 2) / 2;
            }
            *z_pend = 0;
        }
    };

    for &p in ptr {
        let j = if p == 0 { nblock - 1 } else { p as usize - 1 };
        let ll_i = unseq_to_seq[block[j] as usize];

        if yy[0] == ll_i {
            z_pend += 1;
        } else {
            emit_zeros(&mut z_pend, mtfv, &mut mtf_freq);

            let mut idx = 1usize;
            let mut rtmp = yy[1];
            yy[1] = yy[0];
            while ll_i != rtmp {
                idx += 1;
                std::mem::swap(&mut rtmp, &mut yy[idx]);
            }
            yy[0] = rtmp;

            let sym = (idx + 1) as u16;
            mtfv.push(sym);
            mtf_freq[sym as usize] += 1;
        }
    }

    emit_zeros(&mut z_pend, mtfv, &mut mtf_freq);

    mtfv.push(eob);
    mtf_freq[eob as usize] += 1;

    (n_in_use, mtf_freq)
}

/// Optimize Huffman tables and emit mapping table, selectors, code tables, and MTF symbols (`sendMTFValues`).
fn send_mtf_values<W: Write>(
    bs: &mut BitWriter<W>,
    in_use: &[bool; 256],
    n_in_use: usize,
    mtfv: &[u16],
    mtf_freq: &[u32; MAX_ALPHA_SIZE],
    selector: &mut Vec<u8>,
    selector_mtf: &mut Vec<u8>,
) -> io::Result<()> {
    let n_mtf = mtfv.len();
    let alpha_size = n_in_use + 2;

    let mut len = [[GREATER_ICOST; MAX_ALPHA_SIZE]; N_GROUPS];

    let n_groups = if n_mtf < 200 {
        2
    } else if n_mtf < 600 {
        3
    } else if n_mtf < 1200 {
        4
    } else if n_mtf < 2400 {
        5
    } else {
        6
    };

    // Generate initial set of coding tables.
    {
        let mut n_part = n_groups;
        let mut rem_f = n_mtf as i32;
        let mut gs = 0usize;
        while n_part > 0 {
            let t_freq = rem_f / n_part as i32;
            let mut ge = gs as isize - 1;
            let mut a_freq = 0i32;
            while a_freq < t_freq && ge < alpha_size as isize - 1 {
                ge += 1;
                a_freq += mtf_freq[ge as usize] as i32;
            }

            if ge > gs as isize
                && n_part != n_groups
                && n_part != 1
                && ((n_groups - n_part) % 2 == 1)
            {
                a_freq -= mtf_freq[ge as usize] as i32;
                ge -= 1;
            }

            for (v, slot) in len[n_part - 1].iter_mut().enumerate().take(alpha_size) {
                *slot = if v >= gs && (v as isize) <= ge {
                    LESSER_ICOST
                } else {
                    GREATER_ICOST
                };
            }

            n_part -= 1;
            gs = (ge + 1) as usize;
            rem_f -= a_freq;
        }
    }

    let max_selectors_needed = n_mtf.div_ceil(G_SIZE);
    debug_assert!(max_selectors_needed <= MAX_SELECTORS);
    selector.clear();
    selector.resize(max_selectors_needed, 0);
    let mut n_selectors = 0usize;

    // Iteratively refine coding tables using packed u64 SWAR group costing:
    // 6 groups * 10 bits/group = 60 bits. Max per-group cost is G_SIZE (50) * MAX_HUFFMAN_LEN (20)
    // = 1000 <= 1023 (0x3FF), so lanes never carry into one another.
    let mut rfreq = [[0u32; MAX_ALPHA_SIZE]; N_GROUPS];
    let mut len_packed = [0u64; MAX_ALPHA_SIZE];
    for _iter in 0..N_ITERS {
        for group_freq in rfreq.iter_mut().take(n_groups) {
            group_freq[..alpha_size].fill(0);
        }

        for (sym, packed_slot) in len_packed.iter_mut().enumerate().take(alpha_size) {
            let mut packed = 0u64;
            for (t, group_len) in len.iter().enumerate().take(n_groups) {
                packed |= (group_len[sym] as u64) << (t * 10);
            }
            *packed_slot = packed;
        }

        n_selectors = 0;
        let mut gs = 0usize;
        while gs < n_mtf {
            let ge = (gs + G_SIZE - 1).min(n_mtf - 1);

            let mut packed_cost = 0u64;
            for &icv in &mtfv[gs..=ge] {
                packed_cost += len_packed[icv as usize];
            }

            let mut bc = u32::MAX;
            let mut bt = 0usize;
            for t in 0..n_groups {
                let c = ((packed_cost >> (t * 10)) & 0x3FF) as u32;
                if c < bc {
                    bc = c;
                    bt = t;
                }
            }

            selector[n_selectors] = bt as u8;
            n_selectors += 1;

            for &icv in &mtfv[gs..=ge] {
                rfreq[bt][icv as usize] += 1;
            }

            gs = ge + 1;
        }

        for t in 0..n_groups {
            make_code_lengths(&mut len[t], &rfreq[t], alpha_size, MAX_HUFFMAN_LEN);
        }
    }

    // MTF-encode selectors.
    selector_mtf.clear();
    selector_mtf.resize(n_selectors, 0);
    {
        let mut pos = [0u8; N_GROUPS];
        for (i, slot) in pos.iter_mut().enumerate().take(n_groups) {
            *slot = i as u8;
        }
        for i in 0..n_selectors {
            let ll_i = selector[i];
            let mut j = 0usize;
            let mut tmp = pos[0];
            while ll_i != tmp {
                j += 1;
                std::mem::swap(&mut tmp, &mut pos[j]);
            }
            pos[0] = tmp;
            selector_mtf[i] = j as u8;
        }
    }

    // Assign canonical codes.
    let mut code = [[0u32; MAX_ALPHA_SIZE]; N_GROUPS];
    for t in 0..n_groups {
        let mut min_len = 32usize;
        let mut max_len = 0usize;
        for &l in &len[t][..alpha_size] {
            let lu = l as usize;
            if lu > max_len {
                max_len = lu;
            }
            if lu < min_len {
                min_len = lu;
            }
        }
        assign_codes(&mut code[t], &len[t], min_len, max_len, alpha_size);
    }

    // Transmit symbol mapping table.
    {
        let mut in_use16 = [false; 16];
        for i in 0..16 {
            for j in 0..16 {
                if in_use[i * 16 + j] {
                    in_use16[i] = true;
                    break;
                }
            }
        }
        for &used in &in_use16 {
            bs.write_bits(1, u32::from(used))?;
        }
        for (i, &used) in in_use16.iter().enumerate() {
            if used {
                for j in 0..16 {
                    bs.write_bits(1, u32::from(in_use[i * 16 + j]))?;
                }
            }
        }
    }

    // Transmit selectors.
    bs.write_bits(3, n_groups as u32)?;
    bs.write_bits(15, n_selectors as u32)?;
    for &smtf in &selector_mtf[..n_selectors] {
        for _ in 0..smtf {
            bs.write_bits(1, 1)?;
        }
        bs.write_bits(1, 0)?;
    }

    // Transmit delta-encoded coding tables.
    for group_len in len.iter().take(n_groups) {
        let mut curr = group_len[0] as i32;
        bs.write_bits(5, curr as u32)?;
        for &target_u8 in group_len.iter().take(alpha_size) {
            let target = target_u8 as i32;
            while curr < target {
                bs.write_bits(2, 2)?; // 10 -> increment
                curr += 1;
            }
            while curr > target {
                bs.write_bits(2, 3)?; // 11 -> decrement
                curr -= 1;
            }
            bs.write_bits(1, 0)?;
        }
    }

    // Transmit Huffman-encoded MTF block data.
    let mut sel_ctr = 0usize;
    let mut gs = 0usize;
    while gs < n_mtf {
        let ge = (gs + G_SIZE - 1).min(n_mtf - 1);
        let group = selector[sel_ctr] as usize;
        let grp_len = &len[group];
        let grp_code = &code[group];
        for &sym in &mtfv[gs..=ge] {
            let s = sym as usize;
            bs.write_bits(grp_len[s] as u32, grp_code[s])?;
        }
        gs = ge + 1;
        sel_ctr += 1;
    }

    Ok(())
}
