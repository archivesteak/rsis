//! Burrows-Wheeler block sorting for NSIS BZip2.
//!
//! Direct safe-Rust port of `Source/bzip2/blocksort.c` (both `mainSort` and `fallbackSort`),
//! producing the exact deterministic BWT permutation and `origPtr` of NSIS `makensis`.

const BZ_N_RADIX: usize = 2;
const BZ_N_QSORT: usize = 12;
const BZ_N_SHELL: usize = 18;
const BZ_N_OVERSHOOT: usize = BZ_N_RADIX + BZ_N_QSORT + BZ_N_SHELL + 2;

const FALLBACK_QSORT_SMALL_THRESH: isize = 10;
const FALLBACK_QSORT_STACK_SIZE: usize = 100;

const MAIN_QSORT_SMALL_THRESH: isize = 20;
const MAIN_QSORT_DEPTH_THRESH: usize = BZ_N_RADIX + BZ_N_QSORT;
const MAIN_QSORT_STACK_SIZE: usize = 100;

const SET_MASK: u32 = 1 << 21;
const CLEAR_MASK: u32 = !SET_MASK;

const INCS: [usize; 14] = [
    1, 4, 13, 40, 121, 364, 1093, 3280, 9841, 29524, 88573, 265720, 797161, 2391484,
];

/// Reusable scratch buffers for [`block_sort`] across blocks in a multi-block stream.
#[derive(Default)]
pub(crate) struct BlockSortScratch {
    quadrant: Vec<u16>,
    ftab: Vec<u32>,
    bhtab: Vec<u32>,
    eclass: Vec<u32>,
}

/// Perform the Burrows-Wheeler block sort (`BZ2_blockSort`).
///
/// On return:
/// - `block` retains its original `nblock` bytes unchanged.
/// - `ptr[0..nblock]` holds the sorted rotation start indices.
/// - Returns `orig_ptr` (the index `i` where `ptr[i] == 0`).
pub(crate) fn block_sort(
    block: &mut Vec<u8>,
    ptr: &mut [u32],
    work_factor: usize,
    scratch: &mut BlockSortScratch,
) -> usize {
    let nblock = block.len();
    debug_assert!(nblock > 0);
    debug_assert_eq!(ptr.len(), nblock);

    if nblock < 10_000 {
        fallback_sort(block, ptr, scratch);
    } else {
        let wfact = work_factor.clamp(1, 100);
        let mut budget = (nblock as i64) * (((wfact - 1) / 3) as i64);

        // Append overshoot bytes for unrolled comparisons in main_gt_u.
        block.reserve(BZ_N_OVERSHOOT);
        for i in 0..BZ_N_OVERSHOOT {
            let b = block[i];
            block.push(b);
        }

        main_sort(ptr, block, nblock, &mut budget, scratch);

        // Restore exact block length.
        block.truncate(nblock);

        if budget < 0 {
            fallback_sort(block, ptr, scratch);
        }
    }

    ptr.iter()
        .position(|&p| p == 0)
        .expect("origPtr must exist in sorted BWT permutation")
}

// ---------------------------------------------------------------------------
// Fallback O(N (log N)^2) sorting algorithm (small or highly repetitive blocks)
// ---------------------------------------------------------------------------

#[inline]
fn set_bh(bhtab: &mut [u32], idx: usize) {
    bhtab[idx >> 5] |= 1u32 << (idx & 31);
}

#[inline]
fn clear_bh(bhtab: &mut [u32], idx: usize) {
    bhtab[idx >> 5] &= !(1u32 << (idx & 31));
}

#[inline]
fn is_set_bh(bhtab: &[u32], idx: usize) -> bool {
    (bhtab[idx >> 5] & (1u32 << (idx & 31))) != 0
}

fn fallback_simple_sort(fmap: &mut [u32], eclass: &[u32], lo: isize, hi: isize) {
    if lo == hi {
        return;
    }

    if hi - lo > 3 {
        let mut i = hi - 4;
        while i >= lo {
            let tmp = fmap[i as usize];
            let ec_tmp = eclass[tmp as usize];
            let mut j = i + 4;
            while j <= hi && ec_tmp > eclass[fmap[j as usize] as usize] {
                fmap[(j - 4) as usize] = fmap[j as usize];
                j += 4;
            }
            fmap[(j - 4) as usize] = tmp;
            i -= 1;
        }
    }

    let mut i = hi - 1;
    while i >= lo {
        let tmp = fmap[i as usize];
        let ec_tmp = eclass[tmp as usize];
        let mut j = i + 1;
        while j <= hi && ec_tmp > eclass[fmap[j as usize] as usize] {
            fmap[(j - 1) as usize] = fmap[j as usize];
            j += 1;
        }
        fmap[(j - 1) as usize] = tmp;
        i -= 1;
    }
}

#[inline]
fn vswap(arr: &mut [u32], mut p1: usize, mut p2: usize, mut n: usize) {
    while n > 0 {
        arr.swap(p1, p2);
        p1 += 1;
        p2 += 1;
        n -= 1;
    }
}

fn fallback_qsort3(fmap: &mut [u32], eclass: &[u32], lo_st: isize, hi_st: isize) {
    let mut stack_lo = [0isize; FALLBACK_QSORT_STACK_SIZE];
    let mut stack_hi = [0isize; FALLBACK_QSORT_STACK_SIZE];
    let mut sp = 0usize;
    let mut r: u32 = 0;

    stack_lo[sp] = lo_st;
    stack_hi[sp] = hi_st;
    sp += 1;

    while sp > 0 {
        sp -= 1;
        let lo = stack_lo[sp];
        let hi = stack_hi[sp];

        if hi - lo < FALLBACK_QSORT_SMALL_THRESH {
            fallback_simple_sort(fmap, eclass, lo, hi);
            continue;
        }

        r = ((r * 7621) + 1) % 32768;
        let med = match r % 3 {
            0 => eclass[fmap[lo as usize] as usize],
            1 => eclass[fmap[((lo + hi) >> 1) as usize] as usize],
            _ => eclass[fmap[hi as usize] as usize],
        };

        let mut un_lo = lo;
        let mut lt_lo = lo;
        let mut un_hi = hi;
        let mut gt_hi = hi;

        loop {
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = eclass[fmap[un_lo as usize] as usize] as i64 - med as i64;
                if n == 0 {
                    fmap.swap(un_lo as usize, lt_lo as usize);
                    lt_lo += 1;
                    un_lo += 1;
                    continue;
                }
                if n > 0 {
                    break;
                }
                un_lo += 1;
            }
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = eclass[fmap[un_hi as usize] as usize] as i64 - med as i64;
                if n == 0 {
                    fmap.swap(un_hi as usize, gt_hi as usize);
                    gt_hi -= 1;
                    un_hi -= 1;
                    continue;
                }
                if n < 0 {
                    break;
                }
                un_hi -= 1;
            }
            if un_lo > un_hi {
                break;
            }
            fmap.swap(un_lo as usize, un_hi as usize);
            un_lo += 1;
            un_hi -= 1;
        }

        if gt_hi < lt_lo {
            continue;
        }

        let n = (lt_lo - lo).min(un_lo - lt_lo) as usize;
        vswap(fmap, lo as usize, (un_lo - n as isize) as usize, n);
        let m = (hi - gt_hi).min(gt_hi - un_hi) as usize;
        vswap(fmap, un_lo as usize, (hi - m as isize + 1) as usize, m);

        let n_hi = lo + un_lo - lt_lo - 1;
        let m_lo = hi - (gt_hi - un_hi) + 1;

        if n_hi - lo > hi - m_lo {
            stack_lo[sp] = lo;
            stack_hi[sp] = n_hi;
            sp += 1;
            stack_lo[sp] = m_lo;
            stack_hi[sp] = hi;
            sp += 1;
        } else {
            stack_lo[sp] = m_lo;
            stack_hi[sp] = hi;
            sp += 1;
            stack_lo[sp] = lo;
            stack_hi[sp] = n_hi;
            sp += 1;
        }
    }
}

fn fallback_sort(block: &[u8], fmap: &mut [u32], scratch: &mut BlockSortScratch) {
    let nblock = block.len();
    let mut ftab = [0usize; 257];
    for &b in block {
        ftab[b as usize] += 1;
    }
    for i in 1..257 {
        ftab[i] += ftab[i - 1];
    }

    for (i, &b) in block.iter().enumerate() {
        let j = b as usize;
        let k = ftab[j] - 1;
        ftab[j] = k;
        fmap[k] = i as u32;
    }

    // Extra word beyond `2 + nblock/32` guarantees all sentinel bits at `nblock + 63` are in bounds.
    let n_bhtab = 3 + (nblock / 32);
    scratch.bhtab.clear();
    scratch.bhtab.resize(n_bhtab, 0);
    let bhtab = &mut scratch.bhtab;
    for &start in &ftab[..256] {
        set_bh(bhtab, start);
    }

    // Sentinel bits for block-end detection.
    for i in 0..32 {
        set_bh(bhtab, nblock + 2 * i);
        clear_bh(bhtab, nblock + 2 * i + 1);
    }

    scratch.eclass.resize(nblock, 0);
    let eclass = &mut scratch.eclass;
    let mut h = 1usize;
    loop {
        let mut j = 0u32;
        for (i, &fi_u32) in fmap.iter().enumerate().take(nblock) {
            if is_set_bh(bhtab, i) {
                j = i as u32;
            }
            let fi = fi_u32 as usize;
            let k = if fi >= h { fi - h } else { fi + nblock - h };
            eclass[k] = j;
        }

        let mut n_not_done = 0usize;
        let mut r: isize = -1;
        loop {
            let mut k = (r + 1) as usize;
            while is_set_bh(bhtab, k) && (k & 31) != 0 {
                k += 1;
            }
            if is_set_bh(bhtab, k) {
                while bhtab[k >> 5] == 0xFFFF_FFFF {
                    k += 32;
                }
                while is_set_bh(bhtab, k) {
                    k += 1;
                }
            }
            let l = k - 1;
            if l >= nblock {
                break;
            }
            while !is_set_bh(bhtab, k) && (k & 31) != 0 {
                k += 1;
            }
            if !is_set_bh(bhtab, k) {
                while bhtab[k >> 5] == 0 {
                    k += 32;
                }
                while !is_set_bh(bhtab, k) {
                    k += 1;
                }
            }
            r = (k - 1) as isize;
            if (r as usize) >= nblock {
                break;
            }

            let ru = r as usize;
            if ru > l {
                n_not_done += ru - l + 1;
                fallback_qsort3(fmap, eclass, l as isize, r);

                let mut cc = -1i64;
                for i in l..=ru {
                    let cc1 = eclass[fmap[i] as usize] as i64;
                    if cc != cc1 {
                        set_bh(bhtab, i);
                        cc = cc1;
                    }
                }
            }
        }

        h *= 2;
        if h > nblock || n_not_done == 0 {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Main sorting algorithm (fast path for normal blocks >= 10_000 bytes)
// ---------------------------------------------------------------------------

#[inline]
fn main_gt_u(
    mut i1: usize,
    mut i2: usize,
    block: &[u8],
    quadrant: &[u16],
    nblock: usize,
    budget: &mut i64,
) -> bool {
    for _ in 0..12 {
        let c1 = block[i1];
        let c2 = block[i2];
        if c1 != c2 {
            return c1 > c2;
        }
        i1 += 1;
        i2 += 1;
    }

    let mut k = (nblock + 8) as isize;
    loop {
        for _ in 0..8 {
            let c1 = block[i1];
            let c2 = block[i2];
            if c1 != c2 {
                return c1 > c2;
            }
            let s1 = quadrant[i1];
            let s2 = quadrant[i2];
            if s1 != s2 {
                return s1 > s2;
            }
            i1 += 1;
            i2 += 1;
        }

        if i1 >= nblock {
            i1 -= nblock;
        }
        if i2 >= nblock {
            i2 -= nblock;
        }

        k -= 8;
        *budget -= 1;
        if k < 0 {
            break;
        }
    }

    false
}

#[allow(clippy::too_many_arguments)]
fn main_simple_sort(
    ptr: &mut [u32],
    block: &[u8],
    quadrant: &[u16],
    nblock: usize,
    lo: usize,
    hi: usize,
    d: usize,
    budget: &mut i64,
) {
    let big_n = hi - lo + 1;
    if big_n < 2 {
        return;
    }

    let mut hp = 0usize;
    while INCS[hp] < big_n {
        hp += 1;
    }

    while hp > 0 {
        hp -= 1;
        let h = INCS[hp];
        let mut i = lo + h;

        while i <= hi {
            // Unrolled by 3 like blocksort.c so budget checks occur at the same cadence.
            for _ in 0..3 {
                if i > hi {
                    break;
                }
                let v = ptr[i];
                let mut j = i;
                while main_gt_u(
                    ptr[j - h] as usize + d,
                    v as usize + d,
                    block,
                    quadrant,
                    nblock,
                    budget,
                ) {
                    ptr[j] = ptr[j - h];
                    j -= h;
                    if j < lo + h {
                        break;
                    }
                }
                ptr[j] = v;
                i += 1;
            }

            if *budget < 0 {
                return;
            }
        }
    }
}

#[inline]
fn mmed3(mut a: u8, mut b: u8, c: u8) -> u8 {
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    if b > c {
        b = c;
        if a > b {
            b = a;
        }
    }
    b
}

#[allow(clippy::too_many_arguments)]
fn main_qsort3(
    ptr: &mut [u32],
    block: &[u8],
    quadrant: &[u16],
    nblock: usize,
    lo_st: isize,
    hi_st: isize,
    d_st: usize,
    budget: &mut i64,
) {
    let mut stack_lo = [0isize; MAIN_QSORT_STACK_SIZE];
    let mut stack_hi = [0isize; MAIN_QSORT_STACK_SIZE];
    let mut stack_d = [0usize; MAIN_QSORT_STACK_SIZE];
    let mut sp = 0usize;

    stack_lo[sp] = lo_st;
    stack_hi[sp] = hi_st;
    stack_d[sp] = d_st;
    sp += 1;

    while sp > 0 {
        sp -= 1;
        let lo = stack_lo[sp];
        let hi = stack_hi[sp];
        let d = stack_d[sp];

        if hi - lo < MAIN_QSORT_SMALL_THRESH || d > MAIN_QSORT_DEPTH_THRESH {
            if hi > lo {
                main_simple_sort(ptr, block, quadrant, nblock, lo as usize, hi as usize, d, budget);
                if *budget < 0 {
                    return;
                }
            }
            continue;
        }

        let med = mmed3(
            block[ptr[lo as usize] as usize + d],
            block[ptr[hi as usize] as usize + d],
            block[ptr[((lo + hi) >> 1) as usize] as usize + d],
        ) as i32;

        let mut un_lo = lo;
        let mut lt_lo = lo;
        let mut un_hi = hi;
        let mut gt_hi = hi;

        loop {
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = block[ptr[un_lo as usize] as usize + d] as i32 - med;
                if n == 0 {
                    ptr.swap(un_lo as usize, lt_lo as usize);
                    lt_lo += 1;
                    un_lo += 1;
                    continue;
                }
                if n > 0 {
                    break;
                }
                un_lo += 1;
            }
            loop {
                if un_lo > un_hi {
                    break;
                }
                let n = block[ptr[un_hi as usize] as usize + d] as i32 - med;
                if n == 0 {
                    ptr.swap(un_hi as usize, gt_hi as usize);
                    gt_hi -= 1;
                    un_hi -= 1;
                    continue;
                }
                if n < 0 {
                    break;
                }
                un_hi -= 1;
            }
            if un_lo > un_hi {
                break;
            }
            ptr.swap(un_lo as usize, un_hi as usize);
            un_lo += 1;
            un_hi -= 1;
        }

        if gt_hi < lt_lo {
            stack_lo[sp] = lo;
            stack_hi[sp] = hi;
            stack_d[sp] = d + 1;
            sp += 1;
            continue;
        }

        let n = (lt_lo - lo).min(un_lo - lt_lo) as usize;
        vswap(ptr, lo as usize, (un_lo - n as isize) as usize, n);
        let m = (hi - gt_hi).min(gt_hi - un_hi) as usize;
        vswap(ptr, un_lo as usize, (hi - m as isize + 1) as usize, m);

        let n_hi = lo + un_lo - lt_lo - 1;
        let m_lo = hi - (gt_hi - un_hi) + 1;

        let mut next = [(lo, n_hi, d), (m_lo, hi, d), (n_hi + 1, m_lo - 1, d + 1)];
        if (next[0].1 - next[0].0) < (next[1].1 - next[1].0) {
            next.swap(0, 1);
        }
        if (next[1].1 - next[1].0) < (next[2].1 - next[2].0) {
            next.swap(1, 2);
        }
        if (next[0].1 - next[0].0) < (next[1].1 - next[1].0) {
            next.swap(0, 1);
        }

        for &(nlo, nhi, nd) in &next {
            stack_lo[sp] = nlo;
            stack_hi[sp] = nhi;
            stack_d[sp] = nd;
            sp += 1;
        }
    }
}

#[inline]
fn big_freq(ftab: &[u32], b: usize) -> u32 {
    ftab[(b + 1) << 8] - ftab[b << 8]
}

fn main_sort(
    ptr: &mut [u32],
    block: &[u8],
    nblock: usize,
    budget: &mut i64,
    scratch: &mut BlockSortScratch,
) {
    scratch.quadrant.clear();
    scratch.quadrant.resize(nblock + BZ_N_OVERSHOOT, 0);
    scratch.ftab.clear();
    scratch.ftab.resize(65537, 0);
    let quadrant = &mut scratch.quadrant;
    let ftab = &mut scratch.ftab;

    // 2-byte initial radix sort.
    let mut j = (block[0] as usize) << 8;
    for i in (0..nblock).rev() {
        j = (j >> 8) | ((block[i] as usize) << 8);
        ftab[j] += 1;
    }

    for i in 1..=65536 {
        ftab[i] += ftab[i - 1];
    }

    let mut s = (block[0] as usize) << 8;
    for i in (0..nblock).rev() {
        s = (s >> 8) | ((block[i] as usize) << 8);
        let pos = ftab[s] - 1;
        ftab[s] = pos;
        ptr[pos as usize] = i as u32;
    }

    let mut big_done = [false; 256];
    let mut running_order = [0usize; 256];
    for (i, slot) in running_order.iter_mut().enumerate() {
        *slot = i;
    }

    // Shell-sort big buckets by ascending frequency.
    {
        let mut h = 1usize;
        while h <= 256 {
            h = 3 * h + 1;
        }
        while h != 1 {
            h /= 3;
            for i in h..256 {
                let vv = running_order[i];
                let mut jj = i;
                while big_freq(ftab, running_order[jj - h]) > big_freq(ftab, vv) {
                    running_order[jj] = running_order[jj - h];
                    jj -= h;
                    if jj < h {
                        break;
                    }
                }
                running_order[jj] = vv;
            }
        }
    }

    let mut copy_start = [0i32; 256];
    let mut copy_end = [0i32; 256];

    for (i, &ss) in running_order.iter().enumerate() {
        // Step 1: sort all small buckets [ss, jj] for jj != ss.
        for jj in 0..256 {
            if jj != ss {
                let sb = (ss << 8) + jj;
                if (ftab[sb] & SET_MASK) == 0 {
                    let lo = (ftab[sb] & CLEAR_MASK) as isize;
                    let hi = (ftab[sb + 1] & CLEAR_MASK) as isize - 1;
                    if hi > lo {
                        main_qsort3(ptr, block, quadrant, nblock, lo, hi, BZ_N_RADIX, budget);
                        if *budget < 0 {
                            return;
                        }
                    }
                }
                ftab[sb] |= SET_MASK;
            }
        }

        // Step 2: scan [ss] to synthesize sorted order for [t, ss] including [ss, ss].
        for jj in 0..256 {
            copy_start[jj] = (ftab[(jj << 8) + ss] & CLEAR_MASK) as i32;
            copy_end[jj] = (ftab[(jj << 8) + ss + 1] & CLEAR_MASK) as i32 - 1;
        }

        let mut jj = (ftab[ss << 8] & CLEAR_MASK) as i32;
        while jj < copy_start[ss] {
            let mut k = ptr[jj as usize] as isize - 1;
            if k < 0 {
                k += nblock as isize;
            }
            let c1 = block[k as usize] as usize;
            if !big_done[c1] {
                ptr[copy_start[c1] as usize] = k as u32;
                copy_start[c1] += 1;
            }
            jj += 1;
        }

        let mut jj = (ftab[(ss + 1) << 8] & CLEAR_MASK) as i32 - 1;
        while jj > copy_end[ss] {
            let mut k = ptr[jj as usize] as isize - 1;
            if k < 0 {
                k += nblock as isize;
            }
            let c1 = block[k as usize] as usize;
            if !big_done[c1] {
                ptr[copy_end[c1] as usize] = k as u32;
                copy_end[c1] -= 1;
            }
            jj -= 1;
        }

        for jj in 0..256 {
            ftab[(jj << 8) + ss] |= SET_MASK;
        }

        // Step 3: mark [ss] complete and cache quadrant descriptors.
        big_done[ss] = true;
        if i < 255 {
            let bb_start = (ftab[ss << 8] & CLEAR_MASK) as usize;
            let bb_size = (ftab[(ss + 1) << 8] & CLEAR_MASK) as usize - bb_start;
            let mut shifts = 0u32;
            while (bb_size >> shifts) > 65534 {
                shifts += 1;
            }
            for jj in (0..bb_size).rev() {
                let a2update = ptr[bb_start + jj] as usize;
                let q_val = (jj >> shifts) as u16;
                quadrant[a2update] = q_val;
                if a2update < BZ_N_OVERSHOOT {
                    quadrant[a2update + nblock] = q_val;
                }
            }
        }
    }
}
