//! Canonical Huffman coding tables for NSIS BZip2.
//!
//! Direct safe-Rust port of `Source/bzip2/huffman.c`.

use super::{MAX_ALPHA_SIZE, MAX_CODE_LEN};

#[cfg(feature = "encode")]
#[inline]
fn weight_of(zz: u32) -> u32 {
    zz & 0xFFFF_FF00
}

#[cfg(feature = "encode")]
#[inline]
fn depth_of(zz: u32) -> u32 {
    zz & 0x0000_00FF
}

#[cfg(feature = "encode")]
#[inline]
fn add_weights(zw1: u32, zw2: u32) -> u32 {
    (weight_of(zw1) + weight_of(zw2)) | (1 + depth_of(zw1).max(depth_of(zw2)))
}

#[cfg(feature = "encode")]
#[inline]
fn up_heap(heap: &mut [usize], weight: &[u32], mut zz: usize) {
    let tmp = heap[zz];
    while weight[tmp] < weight[heap[zz >> 1]] {
        heap[zz] = heap[zz >> 1];
        zz >>= 1;
    }
    heap[zz] = tmp;
}

#[cfg(feature = "encode")]
#[inline]
fn down_heap(heap: &mut [usize], weight: &[u32], n_heap: usize, mut zz: usize) {
    let tmp = heap[zz];
    loop {
        let mut yy = zz << 1;
        if yy > n_heap {
            break;
        }
        if yy < n_heap && weight[heap[yy + 1]] < weight[heap[yy]] {
            yy += 1;
        }
        if weight[tmp] < weight[heap[yy]] {
            break;
        }
        heap[zz] = heap[yy];
        zz = yy;
    }
    heap[zz] = tmp;
}

/// Compute length-limited Huffman code lengths (`BZ2_hbMakeCodeLengths`).
#[cfg(feature = "encode")]
pub(crate) fn make_code_lengths(
    len: &mut [u8],
    freq: &[u32],
    alpha_size: usize,
    max_len: usize,
) {
    debug_assert!(alpha_size <= MAX_ALPHA_SIZE);

    let mut heap = [0usize; MAX_ALPHA_SIZE + 2];
    let mut weight = [0u32; MAX_ALPHA_SIZE * 2];
    let mut parent = [0i32; MAX_ALPHA_SIZE * 2];

    for i in 0..alpha_size {
        weight[i + 1] = freq[i].max(1) << 8;
    }

    loop {
        let mut n_nodes = alpha_size;
        let mut n_heap = 0usize;

        heap[0] = 0;
        weight[0] = 0;
        parent[0] = -2;

        for (i, slot) in parent.iter_mut().enumerate().take(alpha_size + 1).skip(1) {
            *slot = -1;
            n_heap += 1;
            heap[n_heap] = i;
            up_heap(&mut heap, &weight, n_heap);
        }

        while n_heap > 1 {
            let n1 = heap[1];
            heap[1] = heap[n_heap];
            n_heap -= 1;
            down_heap(&mut heap, &weight, n_heap, 1);

            let n2 = heap[1];
            heap[1] = heap[n_heap];
            n_heap -= 1;
            down_heap(&mut heap, &weight, n_heap, 1);

            n_nodes += 1;
            parent[n1] = n_nodes as i32;
            parent[n2] = n_nodes as i32;
            weight[n_nodes] = add_weights(weight[n1], weight[n2]);
            parent[n_nodes] = -1;
            n_heap += 1;
            heap[n_heap] = n_nodes;
            up_heap(&mut heap, &weight, n_heap);
        }

        let mut too_long = false;
        for i in 1..=alpha_size {
            let mut j = 0usize;
            let mut k = i;
            while parent[k] >= 0 {
                k = parent[k] as usize;
                j += 1;
            }
            len[i - 1] = j as u8;
            if j > max_len {
                too_long = true;
            }
        }

        if !too_long {
            break;
        }

        // Reweight all symbols (including alpha_size) to guarantee convergence within max_len.
        for w in &mut weight[1..=alpha_size] {
            let j = 1 + ((*w >> 8) / 2);
            *w = j << 8;
        }
    }
}

/// Assign canonical Huffman bit codes from code lengths (`BZ2_hbAssignCodes`).
#[cfg(feature = "encode")]
pub(crate) fn assign_codes(
    code: &mut [u32],
    length: &[u8],
    min_len: usize,
    max_len: usize,
    alpha_size: usize,
) {
    let mut vec = 0u32;
    for n in min_len..=max_len {
        for i in 0..alpha_size {
            if length[i] as usize == n {
                code[i] = vec;
                vec += 1;
            }
        }
        vec <<= 1;
    }
}

/// Build canonical Huffman decode lookup tables (`BZ2_hbCreateDecodeTables`).
pub(crate) fn create_decode_tables(
    limit: &mut [i32; MAX_CODE_LEN],
    base: &mut [i32; MAX_CODE_LEN],
    perm: &mut [u16; MAX_ALPHA_SIZE],
    length: &[u8],
    min_len: usize,
    max_len: usize,
    alpha_size: usize,
) {
    let mut pp = 0usize;
    for i in min_len..=max_len {
        for (j, &l) in length.iter().enumerate().take(alpha_size) {
            if l as usize == i {
                perm[pp] = j as u16;
                pp += 1;
            }
        }
    }

    base.fill(0);
    for &l in &length[..alpha_size] {
        base[l as usize + 1] += 1;
    }

    for i in 1..MAX_CODE_LEN {
        base[i] += base[i - 1];
    }

    limit.fill(0);
    let mut vec = 0i32;
    for i in min_len..=max_len {
        vec += base[i + 1] - base[i];
        limit[i] = vec - 1;
        vec <<= 1;
    }

    for i in (min_len + 1)..=max_len {
        base[i] = ((limit[i - 1] + 1) << 1) - base[i];
    }
}
