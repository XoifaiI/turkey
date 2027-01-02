#![deny(unsafe_code)]

use turkey::keccak::{Shake128, Shake256};
use turkey::{cpu, set_cap_mask};

pub struct CapResetGuard;

impl Drop for CapResetGuard {
    fn drop(&mut self) {
        let _ = set_cap_mask(u64::MAX);
    }
}

#[must_use]
pub fn active_tiers() -> Vec<u64> {
    let mut seen = Vec::new();
    let mut masks = Vec::new();
    for &m in cpu::TEST_TIER_MASKS.iter().rev() {
        let eff = cpu::set_cap_mask_raw(m);
        if !seen.contains(&eff) {
            seen.push(eff);
            masks.push(m);
        }
    }
    let _ = set_cap_mask(u64::MAX);
    masks
}

/// Overwrites little-endian bit-packed integer `i` of width `bits`.
pub fn set_packed(buf: &mut [u8], bits: u32, i: usize, v: u32) {
    let w = bits as usize;
    for b in 0..w {
        let pos = i * w + b;
        let bit = ((v >> b) & 1) as u8;
        buf[pos / 8] = (buf[pos / 8] & !(1 << (pos % 8))) | (bit << (pos % 8));
    }
}

/// Reads little-endian bit-packed integer `i` of width `bits`.
#[must_use]
pub fn get_packed(buf: &[u8], bits: u32, i: usize) -> u32 {
    let w = bits as usize;
    let mut v = 0u32;
    for b in 0..w {
        let pos = i * w + b;
        v |= u32::from((buf[pos / 8] >> (pos % 8)) & 1) << b;
    }
    v
}

/// Seven RFC 7748 low-order X25519 u-coordinates (little-endian).
pub const X25519_LOW_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Eight canonical RFC 8032 small-order Ed25519 point encodings.
pub const ED25519_SMALL_ORDER_CANONICAL: [[u8; 32]; 8] = [
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [0; 32],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x80,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
];

/// Six non-canonical Ed25519 small-order / `y >= p` / `x = 0, sign = 1` encodings.
pub const ED25519_SMALL_ORDER_NONCANONICAL: [[u8; 32]; 6] = [
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0x80,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
];

/// Ed25519 subgroup order `L` (little-endian).
pub const ED25519_L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Adds `j * L` to a 256-bit little-endian scalar `s` (wrapping at `2^256`).
#[must_use]
pub fn add_ed25519_jl(s: &[u8; 32], j: u8) -> [u8; 32] {
    let mut out = *s;
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(out[i]) + u16::from(ED25519_L_BYTES[i]) * u16::from(j) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

/// Independent FIPS 204 zero-`t1` forgery builder for ML-DSA targets D2 (z norm) and D3 (UseHint).
///
/// With `pk = rho || 0...0`, the `c * t1 * 2^d` term vanishes identically, so any `(z, hints)` pair
/// produces a signature whose `c_tilde` matches verification. Only the norm check or `UseHint`
/// implementation can reject or disagree.
pub mod mldsa_zero_t1 {
    use super::{Shake128, Shake256, set_packed};

    pub const Q: i64 = 8_380_417;
    const ROOT: i64 = 1753;

    #[derive(Clone, Copy)]
    pub struct ForgeSpec {
        pub k: usize,
        pub l: usize,
        pub gamma1: i32,
        pub gamma2: i32,
        pub beta: i32,
        pub omega: usize,
        pub c_tilde_bytes: usize,
        pub z_bits: u32,
        pub pk_bytes: usize,
        pub sig_bytes: usize,
    }

    pub const SPEC_44: ForgeSpec = ForgeSpec {
        k: 4,
        l: 4,
        gamma1: 1 << 17,
        gamma2: (Q as i32 - 1) / 88,
        beta: 78,
        omega: 80,
        c_tilde_bytes: 32,
        z_bits: 18,
        pk_bytes: 1312,
        sig_bytes: 2420,
    };

    pub const SPEC_65: ForgeSpec = ForgeSpec {
        k: 6,
        l: 5,
        gamma1: 1 << 19,
        gamma2: (Q as i32 - 1) / 32,
        beta: 196,
        omega: 55,
        c_tilde_bytes: 48,
        z_bits: 20,
        pk_bytes: 1952,
        sig_bytes: 3309,
    };

    pub const SPEC_87: ForgeSpec = ForgeSpec {
        k: 8,
        l: 7,
        gamma1: 1 << 19,
        gamma2: (Q as i32 - 1) / 32,
        beta: 120,
        omega: 75,
        c_tilde_bytes: 64,
        z_bits: 20,
        pk_bytes: 2592,
        sig_bytes: 4627,
    };

    fn mod_pow(mut base: i64, mut exp: u32) -> i64 {
        let mut acc = 1i64;
        base = base.rem_euclid(Q);
        while exp > 0 {
            if (exp & 1) != 0 {
                acc = (acc * base) % Q;
            }
            base = (base * base) % Q;
            exp >>= 1;
        }
        acc
    }

    fn bitrev8(x: usize) -> usize {
        (x as u8).reverse_bits() as usize
    }

    fn ntt_zetas() -> [i64; 256] {
        let mut z = [0i64; 256];
        for (i, slot) in z.iter_mut().enumerate() {
            *slot = mod_pow(ROOT, bitrev8(i) as u32);
        }
        z
    }

    fn ntt(a: &mut [i64; 256], zetas: &[i64; 256]) {
        let mut k = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < 256 {
                k += 1;
                let zeta = zetas[k];
                for j in start..start + len {
                    let t = (zeta * a[j + len]) % Q;
                    a[j + len] = (a[j] - t).rem_euclid(Q);
                    a[j] = (a[j] + t).rem_euclid(Q);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    fn inv_ntt(a: &mut [i64; 256], zetas: &[i64; 256]) {
        let mut k = 256usize;
        let mut len = 1usize;
        while len < 256 {
            let mut start = 0usize;
            while start < 256 {
                k -= 1;
                let zeta = (Q - zetas[k]) % Q;
                for j in start..start + len {
                    let t = a[j];
                    a[j] = (t + a[j + len]) % Q;
                    a[j + len] = ((t - a[j + len]).rem_euclid(Q) * zeta) % Q;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        let inv256 = mod_pow(256, (Q - 2) as u32);
        for c in a.iter_mut() {
            *c = (*c * inv256) % Q;
        }
    }

    fn rej_ntt_poly(rho: &[u8; 32], row: u8, col: u8) -> [i64; 256] {
        let mut seed = [0u8; 34];
        seed[..32].copy_from_slice(rho);
        seed[32] = col;
        seed[33] = row;
        let mut sh = Shake128::new().expect("shake128");
        sh.update(&seed);
        let mut rdr = sh.finalize_xof();
        let mut out = [0i64; 256];
        let mut n = 0usize;
        let mut buf = [0u8; 168];
        while n < 256 {
            rdr.read(&mut buf);
            for tri in buf.as_chunks::<3>().0 {
                let v =
                    i64::from(tri[0]) | (i64::from(tri[1]) << 8) | (i64::from(tri[2] & 0x7f) << 16);
                if v < Q {
                    out[n] = v;
                    n += 1;
                    if n == 256 {
                        break;
                    }
                }
            }
        }
        out
    }

    /// FIPS 204 Algorithm 36 `Decompose(r)`.
    #[must_use]
    pub fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
        let r_plus = r.rem_euclid(Q as i32);
        let two_g2 = 2 * gamma2;
        let mut r0 = r_plus % two_g2;
        if r0 > gamma2 {
            r0 -= two_g2;
        }
        if r_plus - r0 == (Q as i32) - 1 {
            (0, r0 - 1)
        } else {
            ((r_plus - r0) / two_g2, r0)
        }
    }

    /// FIPS 204 Algorithm 40 `UseHint(h, r)`.
    #[must_use]
    pub fn use_hint(h: u8, r: i32, gamma2: i32) -> i32 {
        let m = ((Q as i32) - 1) / (2 * gamma2);
        let (r1, r0) = decompose(r, gamma2);
        if h == 1 {
            if r0 > 0 {
                (r1 + 1).rem_euclid(m)
            } else {
                (r1 - 1).rem_euclid(m)
            }
        } else {
            r1
        }
    }

    /// Builds `(pk, sig)` with `t1 = 0`, chosen `z_polys` (each in `[-gamma1+1, gamma1]`),
    /// and chosen `hints` (`k` rows of strictly increasing indices, total <= `omega`).
    pub fn build_zero_t1_sig(
        spec: ForgeSpec,
        rho: &[u8; 32],
        msg: &[u8],
        ctx: &[u8],
        z_polys: &[[i32; 256]],
        hint_rows: &[Vec<u8>],
    ) -> (Vec<u8>, Vec<u8>) {
        let mut pk = vec![0u8; spec.pk_bytes];
        pk[..32].copy_from_slice(rho);

        let mut tr = [0u8; 64];
        Shake256::squeeze(&pk, &mut tr).expect("tr");
        let mut mu = [0u8; 64];
        let mut sh = Shake256::new().expect("mu");
        sh.update_slices(&[&tr, &[0u8, ctx.len() as u8], ctx, msg]);
        sh.finalize_xof().read(&mut mu);

        let zetas = ntt_zetas();
        let mut z_hat = vec![[0i64; 256]; spec.l];
        for j in 0..spec.l {
            for n in 0..256 {
                z_hat[j][n] = i64::from(z_polys[j][n]).rem_euclid(Q);
            }
            ntt(&mut z_hat[j], &zetas);
        }

        let w1_bits: u32 = if spec.gamma2 == (Q as i32 - 1) / 88 {
            6
        } else {
            4
        };
        let w1_row_bytes = (256 * w1_bits as usize) / 8;
        let mut w1_encoded = vec![0u8; spec.k * w1_row_bytes];

        for i in 0..spec.k {
            let mut acc = [0i64; 256];
            for (j, zj) in z_hat.iter().enumerate() {
                let a_ij = rej_ntt_poly(rho, i as u8, j as u8);
                for n in 0..256 {
                    acc[n] = (acc[n] + a_ij[n] * zj[n]) % Q;
                }
            }
            inv_ntt(&mut acc, &zetas);

            let mut hint_flags = [0u8; 256];
            for &pos in &hint_rows[i] {
                hint_flags[usize::from(pos)] = 1;
            }

            let row_out = &mut w1_encoded[i * w1_row_bytes..(i + 1) * w1_row_bytes];
            for n in 0..256 {
                let w1 = use_hint(hint_flags[n], acc[n] as i32, spec.gamma2) as u32;
                set_packed(row_out, w1_bits, n, w1);
            }
        }

        let mut c_tilde = vec![0u8; spec.c_tilde_bytes];
        let mut ch = Shake256::new().expect("c_tilde");
        ch.update_slices(&[&mu, &w1_encoded]);
        ch.finalize_xof().read(&mut c_tilde);

        let mut sig = vec![0u8; spec.sig_bytes];
        sig[..spec.c_tilde_bytes].copy_from_slice(&c_tilde);
        let poly_z_bytes = (256 * spec.z_bits as usize) / 8;
        let mut off = spec.c_tilde_bytes;
        for poly in &z_polys[..spec.l] {
            let dst = &mut sig[off..off + poly_z_bytes];
            for (n, &c) in poly.iter().enumerate() {
                let raw = (spec.gamma1 - c) as u32;
                set_packed(dst, spec.z_bits, n, raw);
            }
            off += poly_z_bytes;
        }

        let h_block = &mut sig[off..off + spec.omega + spec.k];
        let mut cursor = 0usize;
        for (i, row) in hint_rows.iter().enumerate().take(spec.k) {
            for &idx in row {
                h_block[cursor] = idx;
                cursor += 1;
            }
            h_block[spec.omega + i] = cursor as u8;
        }

        (pk, sig)
    }
}
