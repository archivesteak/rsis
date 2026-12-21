//! Pure-Rust RFC 8032 Ed25519 digital signatures (`#![forbid(unsafe_code)]`, zero external
//! crypto dependencies beyond `sha2`).
//!
//! Used by RSIS's TUF-style signed update metadata (`RootMetadata` & `ReleaseMetadata`) so
//! developers can generate keys and sign/verify release feeds cross-platform (Windows, Linux,
//! macOS CI) with deterministic signatures and strict canonicality checks.

use sha2::{Digest, Sha256, Sha512};

use crate::identity::{constant_time_eq_bytes, hex_decode_exact, hex_encode_32};

/// Ed25519 secret seed length in bytes (`32`).
pub const ED25519_SEED_LEN: usize = 32;
/// Ed25519 public key length in bytes (`32`).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Ed25519 signature length in bytes (`64`).
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// 32-byte Ed25519 signing key seed.
#[derive(Clone, PartialEq, Eq)]
pub struct Ed25519SigningKey {
    seed: [u8; ED25519_SEED_LEN],
    public: Ed25519PublicKey,
}

impl Drop for Ed25519SigningKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

#[inline]
fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(bytes);
}

impl std::fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519SigningKey")
            .field("key_id", &self.public.key_id())
            .finish_non_exhaustive()
    }
}

/// 32-byte compressed Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519PublicKey([u8; ED25519_PUBLIC_KEY_LEN]);

/// 64-byte RFC 8032 Ed25519 signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed25519Signature([u8; ED25519_SIGNATURE_LEN]);

impl Ed25519SigningKey {
    /// Construct a signing key from a 32-byte CSPRNG seed.
    pub fn from_seed(seed: [u8; ED25519_SEED_LEN]) -> Self {
        let (mut scalar, mut prefix) = expand_seed(&seed);
        let pub_pt = ExtendedPoint::basepoint().scalar_mul(&scalar);
        zeroize_bytes(&mut scalar);
        zeroize_bytes(&mut prefix);
        let public = Ed25519PublicKey(pub_pt.to_bytes());
        Self { seed, public }
    }

    /// Parse from a 64-character hex-encoded 32-byte seed.
    pub fn from_hex(hex: &str) -> Option<Self> {
        let seed = hex_decode_exact::<32>(hex.trim())?;
        Some(Self::from_seed(seed))
    }

    /// Raw 32-byte seed.
    #[inline]
    pub fn to_seed_bytes(&self) -> [u8; 32] {
        self.seed
    }

    /// Lowercase 64-char hex seed representation.
    pub fn to_seed_hex(&self) -> String {
        hex_encode_32(&self.seed)
    }

    /// Corresponding public key.
    #[inline]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.public
    }

    /// Deterministic RFC 8032 Ed25519 signature over `message`.
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let (mut a_scalar, mut prefix) = expand_seed(&self.seed);

        // r = SHA512(prefix || M) mod L
        let mut h_r = Sha512::new();
        h_r.update(prefix);
        h_r.update(message);
        let mut r_hash: [u8; 64] = h_r.finalize().into();
        let mut r_scalar = scalar_reduce_64(&r_hash);
        zeroize_bytes(&mut r_hash);

        // R = [r]B
        let r_bytes = ExtendedPoint::basepoint().scalar_mul(&r_scalar).to_bytes();

        // k = SHA512(R || A || M) mod L
        let mut h_k = Sha512::new();
        h_k.update(r_bytes);
        h_k.update(self.public.0);
        h_k.update(message);
        let k_hash: [u8; 64] = h_k.finalize().into();
        let k_scalar = scalar_reduce_64(&k_hash);

        // S = (r + k * a) mod L
        let s_bytes = scalar_mul_add_mod_l(&k_scalar, &a_scalar, &r_scalar);
        zeroize_bytes(&mut a_scalar);
        zeroize_bytes(&mut prefix);
        zeroize_bytes(&mut r_scalar);

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice(&s_bytes);
        Ed25519Signature(sig)
    }
}

impl Ed25519PublicKey {
    /// Construct from 32 compressed public-key bytes, validating canonical curve decoding and
    /// rejecting small-order keys.
    pub fn from_bytes(bytes: [u8; 32]) -> Option<Self> {
        let pt = ExtendedPoint::from_bytes(&bytes)?;
        // Reject small-order points ([8]A == O) to harden against weak-key attacks.
        if pt.mul_by_cofactor().is_identity() {
            return None;
        }
        Some(Self(bytes))
    }

    /// Parse from a 64-character hex string.
    pub fn from_hex(hex: &str) -> Option<Self> {
        let bytes = hex_decode_exact::<32>(hex.trim())?;
        Self::from_bytes(bytes)
    }

    /// Raw 32 compressed bytes.
    #[inline]
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Lowercase 64-character hex representation.
    pub fn to_hex(self) -> String {
        hex_encode_32(&self.0)
    }

    /// Canonical TUF key identifier: lowercase SHA-256 hex digest of the 32-byte public key.
    pub fn key_id(self) -> String {
        let digest: [u8; 32] = Sha256::digest(self.0).into();
        hex_encode_32(&digest)
    }

    /// Strictly verify an RFC 8032 Ed25519 signature over `message`.
    ///
    /// Enforces canonical $S < L$, canonical point decoding of $A$ and $R$, non-small-order $A$,
    /// and strict equation $[S]B = R + [k]A$.
    pub fn verify(self, message: &[u8], signature: &Ed25519Signature) -> bool {
        let mut r_bytes = [0u8; 32];
        let mut s_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&signature.0[..32]);
        s_bytes.copy_from_slice(&signature.0[32..]);

        // 1. Strict canonical scalar S < L (prevents signature malleability).
        if !is_canonical_scalar(&s_bytes) {
            return false;
        }

        // 2. Strict canonical decoding of A and R.
        let Some(a_pt) = ExtendedPoint::from_bytes(&self.0) else {
            return false;
        };
        if a_pt.mul_by_cofactor().is_identity() {
            return false;
        }
        let Some(r_pt) = ExtendedPoint::from_bytes(&r_bytes) else {
            return false;
        };

        // 3. k = SHA512(R || A || M) mod L
        let mut h_k = Sha512::new();
        h_k.update(r_bytes);
        h_k.update(self.0);
        h_k.update(message);
        let k_hash: [u8; 64] = h_k.finalize().into();
        let k_scalar = scalar_reduce_64(&k_hash);

        // 4. Verify [S]B == R + [k]A
        let lhs = ExtendedPoint::basepoint().scalar_mul(&s_bytes);
        let rhs = r_pt.add(&a_pt.scalar_mul(&k_scalar));
        constant_time_eq_bytes(&lhs.to_bytes(), &rhs.to_bytes())
    }
}

impl Ed25519Signature {
    /// Construct from 64 raw signature bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Parse from a 128-character hex string.
    pub fn from_hex(hex: &str) -> Option<Self> {
        let bytes = hex_decode_exact::<64>(hex.trim())?;
        Some(Self(bytes))
    }

    /// Raw 64 bytes.
    #[inline]
    pub const fn to_bytes(self) -> [u8; 64] {
        self.0
    }

    /// Lowercase 128-character hex representation.
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(128);
        let mut lo = [0u8; 32];
        let mut hi = [0u8; 32];
        lo.copy_from_slice(&self.0[..32]);
        hi.copy_from_slice(&self.0[32..]);
        out.push_str(&hex_encode_32(&lo));
        out.push_str(&hex_encode_32(&hi));
        out
    }
}

fn expand_seed(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let h: [u8; 64] = Sha512::digest(seed).into();
    let mut scalar = [0u8; 32];
    let mut prefix = [0u8; 32];
    scalar.copy_from_slice(&h[..32]);
    prefix.copy_from_slice(&h[32..]);
    // RFC 8032 §5.1.5 clamping
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    (scalar, prefix)
}

// ============================================================================
// Field Arithmetic mod p = 2^255 - 19 (5 limbs, radix 2^51)
// ============================================================================

const MASK51: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Curve constant `d = -121665 / 121666 mod p`.
    fn d() -> Self {
        Self::from_bytes_unchecked(&[
            0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a,
            0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b,
            0xee, 0x6c, 0x03, 0x52,
        ])
    }

    /// `2 * d mod p`.
    fn d2() -> Self {
        let d = Self::d();
        d.add(&d)
    }

    /// `sqrt(-1) = 2^((p-1)/4) mod p`.
    fn sqrt_m1() -> Self {
        Self::from_bytes_unchecked(&[
            0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18,
            0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f,
            0x80, 0x24, 0x83, 0x2b,
        ])
    }

    fn from_bytes_unchecked(b: &[u8; 32]) -> Self {
        let load64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                b[off],
                b[off + 1],
                b[off + 2],
                b[off + 3],
                b[off + 4],
                b[off + 5],
                b[off + 6],
                b[off + 7],
            ])
        };
        let l0 = load64(0) & MASK51;
        let l1 = (load64(6) >> 3) & MASK51;
        let l2 = (load64(12) >> 6) & MASK51;
        let l3 = (load64(19) >> 1) & MASK51;
        let l4 = (load64(24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    /// Strictly decode canonical `y < p` from 32 bytes (with sign bit already cleared).
    fn from_canonical_bytes(b: &[u8; 32]) -> Option<Self> {
        // Canonical p in LE bytes: [0xed, 0xff, ..., 0xff, 0x7f]
        // Reject if top bit was set or value >= p.
        if (b[31] & 0x80) != 0 {
            return None;
        }
        const P_LE: [u8; 32] = [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ];
        // Check strictly less than P_LE from MSB to LSB.
        let mut lt = false;
        for i in (0..32).rev() {
            if b[i] < P_LE[i] {
                lt = true;
                break;
            } else if b[i] > P_LE[i] {
                return None;
            }
        }
        if !lt {
            return None;
        }
        Some(Self::from_bytes_unchecked(b))
    }

    fn reduce(&self) -> Self {
        let mut h = self.0;
        for _ in 0..2 {
            let c0 = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c3;
            let c4 = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c4 * 19;
        }
        Self(h)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.reduce().0;
        // Constant-time conditional subtraction of p if h >= p.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c3;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let write_bits = |buf: &mut [u8; 32], bit_off: usize, val: u64, nbits: usize| {
            for k in 0..nbits {
                let bit = ((val >> k) & 1) as u8;
                let pos = bit_off + k;
                buf[pos >> 3] |= bit << (pos & 7);
            }
        };
        write_bits(&mut out, 0, h[0], 51);
        write_bits(&mut out, 51, h[1], 51);
        write_bits(&mut out, 102, h[2], 51);
        write_bits(&mut out, 153, h[3], 51);
        write_bits(&mut out, 204, h[4], 51);
        out
    }

    fn add(&self, rhs: &Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    fn sub(&self, rhs: &Self) -> Self {
        // Add 2*p to prevent underflow (all limbs of reduced inputs are < 2^51).
        const TWO_P: [u64; 5] = [
            0x000F_FFFF_FFFF_FFDA,
            0x000F_FFFF_FFFF_FFFE,
            0x000F_FFFF_FFFF_FFFE,
            0x000F_FFFF_FFFF_FFFE,
            0x000F_FFFF_FFFF_FFFE,
        ];
        let a = self.reduce().0;
        let b = rhs.reduce().0;
        Self([
            (a[0] + TWO_P[0]) - b[0],
            (a[1] + TWO_P[1]) - b[1],
            (a[2] + TWO_P[2]) - b[2],
            (a[3] + TWO_P[3]) - b[3],
            (a[4] + TWO_P[4]) - b[4],
        ])
        .reduce()
    }

    fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(&self, rhs: &Self) -> Self {
        let a = self.reduce().0;
        let b = rhs.reduce().0;

        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;

        let b0 = b[0] as u128;
        let b1 = b[1] as u128;
        let b2 = b[2] as u128;
        let b3 = b[3] as u128;
        let b4 = b[4] as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = MASK51 as u128;
        let c0 = t0 >> 51;
        t0 &= mask;
        t1 += c0;
        let c1 = t1 >> 51;
        t1 &= mask;
        t2 += c1;
        let c2 = t2 >> 51;
        t2 &= mask;
        t3 += c2;
        let c3 = t3 >> 51;
        t3 &= mask;
        t4 += c3;
        let c4 = t4 >> 51;
        t4 &= mask;
        t0 += c4 * 19;

        let c0b = t0 >> 51;
        t0 &= mask;
        t1 += c0b;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64]).reduce()
    }

    fn sq(&self) -> Self {
        self.mul(self)
    }

    fn pow_bytes(&self, exp_le: &[u8; 32]) -> Self {
        let mut acc = Self::ONE;
        let mut base = *self;
        for &byte in exp_le {
            for bit in 0..8 {
                if ((byte >> bit) & 1) != 0 {
                    acc = acc.mul(&base);
                }
                base = base.sq();
            }
        }
        acc
    }

    /// Multiplicative inverse `self^(p - 2) mod p`.
    fn invert(&self) -> Self {
        // p - 2 = 2^255 - 21
        const P_MINUS_2: [u8; 32] = [
            0xeb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ];
        self.pow_bytes(&P_MINUS_2)
    }

    /// `self^((p - 5) / 8) = self^(2^252 - 3) mod p`.
    fn pow_p58(&self) -> Self {
        const P_MINUS_5_DIV_8: [u8; 32] = [
            0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x0f,
        ];
        self.pow_bytes(&P_MINUS_5_DIV_8)
    }

    fn ct_eq(&self, other: &Self) -> bool {
        constant_time_eq_bytes(&self.to_bytes(), &other.to_bytes())
    }

    fn is_zero(&self) -> bool {
        self.ct_eq(&Self::ZERO)
    }

    fn is_negative(&self) -> bool {
        (self.to_bytes()[0] & 1) != 0
    }

    fn ct_select(a: &Self, b: &Self, choice: u8) -> Self {
        let mask = 0u64.wrapping_sub((choice & 1) as u64);
        Self([
            a.0[0] ^ (mask & (a.0[0] ^ b.0[0])),
            a.0[1] ^ (mask & (a.0[1] ^ b.0[1])),
            a.0[2] ^ (mask & (a.0[2] ^ b.0[2])),
            a.0[3] ^ (mask & (a.0[3] ^ b.0[3])),
            a.0[4] ^ (mask & (a.0[4] ^ b.0[4])),
        ])
    }
}

// ============================================================================
// Extended Twisted Edwards Curve Points (a = -1, d = -121665/121666)
// ============================================================================

#[derive(Clone, Copy)]
struct ExtendedPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtendedPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn basepoint() -> Self {
        let x = Fe::from_bytes_unchecked(&[
            0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7,
            0x2c, 0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd,
            0xd3, 0x36, 0x69, 0x21,
        ]);
        let y = Fe::from_bytes_unchecked(&[
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ]);
        Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        }
    }

    fn is_identity(&self) -> bool {
        self.x.is_zero() && self.y.ct_eq(&self.z)
    }

    /// Complete unified point addition (RFC 8032 §5.1.4).
    fn add(&self, q: &Self) -> Self {
        let a = self.y.sub(&self.x).mul(&q.y.sub(&q.x));
        let b = self.y.add(&self.x).mul(&q.y.add(&q.x));
        let c = self.t.mul(&Fe::d2()).mul(&q.t);
        let z1z2 = self.z.mul(&q.z);
        let d = z1z2.add(&z1z2);
        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);
        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    fn double(&self) -> Self {
        self.add(self)
    }

    fn mul_by_cofactor(&self) -> Self {
        self.double().double().double()
    }

    fn ct_select(a: &Self, b: &Self, choice: u8) -> Self {
        Self {
            x: Fe::ct_select(&a.x, &b.x, choice),
            y: Fe::ct_select(&a.y, &b.y, choice),
            z: Fe::ct_select(&a.z, &b.z, choice),
            t: Fe::ct_select(&a.t, &b.t, choice),
        }
    }

    /// Constant-time scalar multiplication `[scalar]self` over a 256-bit little-endian scalar.
    fn scalar_mul(&self, scalar: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        let mut cur = *self;
        for &byte in scalar {
            for bit in 0..8 {
                let b = (byte >> bit) & 1;
                let added = acc.add(&cur);
                acc = Self::ct_select(&acc, &added, b);
                cur = cur.double();
            }
        }
        acc
    }

    /// Encode point into 32 compressed RFC 8032 bytes.
    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(&z_inv);
        let y = self.y.mul(&z_inv);
        let mut out = y.to_bytes();
        if x.is_negative() {
            out[31] |= 0x80;
        }
        out
    }

    /// Strictly decode 32 compressed RFC 8032 bytes into an [`ExtendedPoint`].
    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let sign = (bytes[31] >> 7) & 1;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7F;
        let y = Fe::from_canonical_bytes(&y_bytes)?;

        let y2 = y.sq();
        let u = y2.sub(&Fe::ONE);
        let v = Fe::d().mul(&y2).add(&Fe::ONE);

        // x = u * v^3 * (u * v^7)^((p - 5) / 8) mod p
        let v3 = v.sq().mul(&v);
        let v7 = v3.sq().mul(&v);
        let uv7 = u.mul(&v7);
        let mut x = u.mul(&v3).mul(&uv7.pow_p58());

        let vx2 = v.mul(&x.sq());
        if !vx2.ct_eq(&u) {
            if vx2.ct_eq(&u.neg()) {
                x = x.mul(&Fe::sqrt_m1());
            } else {
                return None;
            }
        }

        // RFC 8032 §5.1.3: if x == 0 and sign == 1, decoding MUST fail.
        if x.is_zero() {
            if sign == 1 {
                return None;
            }
        } else if (x.is_negative() as u8) != sign {
            x = x.neg();
        }

        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(&y),
        })
    }
}

// ============================================================================
// Scalar Arithmetic mod L = 2^252 + 27742317777372353535851937790883648493
// ============================================================================

/// Group order `L` in 4 little-endian `u64` limbs.
const L_LIMBS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

fn limbs_from_32(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

fn limbs_to_32(l: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&l[i].to_le_bytes());
    }
    out
}

/// Returns `true` iff the 32-byte little-endian integer is strictly less than `L`.
fn is_canonical_scalar(b: &[u8; 32]) -> bool {
    let s = limbs_from_32(b);
    for i in (0..4).rev() {
        if s[i] < L_LIMBS[i] {
            return true;
        }
        if s[i] > L_LIMBS[i] {
            return false;
        }
    }
    false
}

/// Branchless constant-time conditional subtraction of `L` from a 5-limb integer (`r < 2*L`).
fn sub_l_if_ge(r: &mut [u64; 5]) {
    let mut tmp = [0u64; 5];
    let mut borrow: u128 = 0;
    for i in 0..4 {
        let diff = (r[i] as u128)
            .wrapping_sub(L_LIMBS[i] as u128)
            .wrapping_sub(borrow);
        tmp[i] = diff as u64;
        borrow = (diff >> 127) & 1;
    }
    let top = (r[4] as u128).wrapping_sub(borrow);
    tmp[4] = top as u64;
    let underflow = (top >> 127) & 1; // 1 if r < L, 0 if r >= L
    let mask = (underflow as u64).wrapping_sub(1); // 0 if r < L, u64::MAX if r >= L
    for i in 0..5 {
        r[i] = (r[i] & !mask) | (tmp[i] & mask);
    }
}

/// Reduce an arbitrary little-endian byte slice modulo `L` into 32 canonical LE bytes.
fn scalar_reduce_bytes(le_bytes: &[u8]) -> [u8; 32] {
    let mut r = [0u64; 5];
    for &byte in le_bytes.iter().rev() {
        for bit in (0..8).rev() {
            // r = (r << 1) | bit
            let mut carry = ((byte >> bit) & 1) as u64;
            for limb in &mut r {
                let next_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next_carry;
            }
            sub_l_if_ge(&mut r);
        }
    }
    limbs_to_32(&[r[0], r[1], r[2], r[3]])
}

fn scalar_reduce_64(hash: &[u8; 64]) -> [u8; 32] {
    scalar_reduce_bytes(hash)
}

/// Compute `(a * b + c) mod L` for 32-byte scalars.
fn scalar_mul_add_mod_l(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let al = limbs_from_32(a);
    let bl = limbs_from_32(b);
    let cl = limbs_from_32(c);

    // Full 512-bit product + 256-bit addend in 9 u64 limbs.
    let mut acc = [0u64; 9];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let prod = (al[i] as u128) * (bl[j] as u128) + (acc[i + j] as u128) + carry;
            acc[i + j] = prod as u64;
            carry = prod >> 64;
        }
        acc[i + 4] = (acc[i + 4] as u128 + carry) as u64;
    }

    let mut carry: u128 = 0;
    for i in 0..4 {
        let sum = (acc[i] as u128) + (cl[i] as u128) + carry;
        acc[i] = sum as u64;
        carry = sum >> 64;
    }
    for limb in &mut acc[4..] {
        let sum = (*limb as u128) + carry;
        *limb = sum as u64;
        carry = sum >> 64;
    }

    let mut wide = [0u8; 72];
    for i in 0..9 {
        wide[i * 8..(i + 1) * 8].copy_from_slice(&acc[i].to_le_bytes());
    }
    scalar_reduce_bytes(&wide)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex_vec(hex: &str) -> Vec<u8> {
        let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        let mut out = Vec::with_capacity(clean.len() / 2);
        let b = clean.as_bytes();
        for i in (0..b.len()).step_by(2) {
            let s = std::str::from_utf8(&b[i..i + 2]).unwrap();
            out.push(u8::from_str_radix(s, 16).unwrap());
        }
        out
    }

    #[test]
    fn rfc8032_section_7_1_official_test_vectors() {
        // Test 1: empty message
        let sk1 = Ed25519SigningKey::from_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap();
        assert_eq!(
            sk1.public_key().to_hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig1 = sk1.sign(b"");
        assert_eq!(
            sig1.to_hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(sk1.public_key().verify(b"", &sig1));
        assert!(!sk1.public_key().verify(b"x", &sig1));

        // Test 2: 1-byte message 0x72
        let sk2 = Ed25519SigningKey::from_hex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        )
        .unwrap();
        assert_eq!(
            sk2.public_key().to_hex(),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig2 = sk2.sign(&[0x72]);
        assert_eq!(
            sig2.to_hex(),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        assert!(sk2.public_key().verify(&[0x72], &sig2));

        // Test 3: 2-byte message 0xaf82
        let sk3 = Ed25519SigningKey::from_hex(
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        )
        .unwrap();
        assert_eq!(
            sk3.public_key().to_hex(),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let sig3 = sk3.sign(&[0xaf, 0x82]);
        assert_eq!(
            sig3.to_hex(),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        assert!(sk3.public_key().verify(&[0xaf, 0x82], &sig3));

        // Wrong key rejects valid signature.
        assert!(!sk1.public_key().verify(&[0xaf, 0x82], &sig3));

        // Malleated S (S + L) is rejected.
        let mut bad_sig_bytes = sig3.to_bytes();
        let s_plus_l = decode_hex_vec("0000000000000000000000000000000000000000000000000000000000000010");
        bad_sig_bytes[32..].copy_from_slice(&s_plus_l);
        assert!(!sk3.public_key().verify(&[0xaf, 0x82], &Ed25519Signature::from_bytes(bad_sig_bytes)));
    }
}
