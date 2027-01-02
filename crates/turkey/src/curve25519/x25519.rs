use core::fmt;

use crate::arch::{self, Curve25519Ops, DitGuard, Ed25519Comb4x4};
use crate::ct::{declassify_bool, nonzero_mask_u64, zeroize, zeroize_words};
use crate::curve25519::comb::{
    comb4x4_build, is_canonical_p, load_clamped, pack_affine, proj_is_identity, pt_x, pt_y, pt_z,
    store_le64, unpack_u255_words,
};
use crate::error::Error;
use crate::load_le64;

pub const X25519_SK_BYTES: usize = 32;
pub const X25519_PK_BYTES: usize = 32;
pub const X25519_SS_BYTES: usize = 32;

pub struct X25519;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LowOrderPolicy {
    Reject,
    AllowRaw,
}

// `#![no_std]` forbids heap boxing; storing `Comb` inline keeps `X25519Peer`
// allocation-free and strictly smaller than holding both `Option<Comb>` and `u`.
#[allow(clippy::large_enum_variant)]
enum PeerRepr {
    Comb(Ed25519Comb4x4),
    Ladder([u8; 32]),
}

pub struct X25519Peer {
    repr: PeerRepr,
}

impl fmt::Debug for X25519Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519Peer")
            .field("has_comb", &matches!(self.repr, PeerRepr::Comb(_)))
            .finish()
    }
}

#[inline]
#[must_use]
fn is_zero_32(x: &[u8; 32]) -> bool {
    let acc = load_le64(&x[0..]) | load_le64(&x[8..]) | load_le64(&x[16..]) | load_le64(&x[24..]);
    (nonzero_mask_u64(acc) & 1) == 0
}

#[must_use]
fn reduce_u_mod_p(u_bytes: &[u8; 32]) -> [u64; 4] {
    let mut u = unpack_u255_words(u_bytes);
    if !is_canonical_p(&u) {
        u[0] = u[0].wrapping_sub(0xffff_ffff_ffff_ffed);
        u[1] = 0;
        u[2] = 0;
        u[3] = 0;
    }
    u
}

// Birational map from projective Edwards25519 `(X, Y, Z)` to Montgomery `u = (Z + Y) / (Z - Y)`.
fn u_from_proj_into(out: &mut [u8; 32], proj: &[u64; 12], ops: &Curve25519Ops) {
    let mut py = pt_y(proj);
    let mut pz = pt_z(proj);
    let mut num = [0u64; 4];
    let mut den = [0u64; 4];
    let mut inv = [0u64; 4];
    let mut u = [0u64; 4];

    ops.add_p(&mut num, &pz, &py);
    ops.sub_p(&mut den, &pz, &py);
    ops.inv_p(&mut inv, &den);
    ops.mul_p(&mut u, &num, &inv);

    for i in 0..4 {
        store_le64(&mut out[8 * i..], u[i]);
    }
    zeroize_words(&mut py);
    zeroize_words(&mut pz);
    zeroize_words(&mut num);
    zeroize_words(&mut den);
    zeroize_words(&mut inv);
    zeroize_words(&mut u);
}

impl X25519 {
    pub fn public_from_secret(sk: &[u8; X25519_SK_BYTES]) -> Result<[u8; X25519_PK_BYTES], Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut scalar = [0u64; 4];
        load_clamped(&mut scalar, sk);
        let mut proj = [0u64; 12];
        ops.scalarmulbase_proj(&mut proj, &scalar);
        zeroize_words(&mut scalar);
        let mut pk = [0u8; 32];
        u_from_proj_into(&mut pk, &proj, ops);
        zeroize_words(&mut proj);
        Ok(pk)
    }

    fn exchange_core(
        sk: &[u8; X25519_SK_BYTES],
        peer_pk: &[u8; X25519_PK_BYTES],
        policy: LowOrderPolicy,
    ) -> Result<[u8; X25519_SS_BYTES], Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut ss = [0u8; 32];
        ops.x25519_scalarmul(&mut ss, sk, peer_pk);
        if policy == LowOrderPolicy::Reject && declassify_bool(is_zero_32(&ss)) {
            zeroize(&mut ss);
            return Err(Error::LowOrderPoint);
        }
        Ok(ss)
    }

    /// Raw RFC 7748 scalar multiplication; does NOT reject low-order points or all-zero outputs.
    pub fn exchange_raw(
        sk: &[u8; X25519_SK_BYTES],
        peer_pk: &[u8; X25519_PK_BYTES],
    ) -> Result<[u8; X25519_SS_BYTES], Error> {
        Self::exchange_core(sk, peer_pk, LowOrderPolicy::AllowRaw)
    }

    pub fn exchange(
        sk: &[u8; X25519_SK_BYTES],
        peer_pk: &[u8; X25519_PK_BYTES],
    ) -> Result<[u8; X25519_SS_BYTES], Error> {
        Self::exchange_core(sk, peer_pk, LowOrderPolicy::Reject)
    }

    pub fn exchange_batch(
        ss_out: &mut [[u8; X25519_SS_BYTES]],
        sks: &[[u8; X25519_SK_BYTES]],
        peer_pks: &[[u8; X25519_PK_BYTES]],
    ) -> Result<(), Error> {
        let count = ss_out.len();
        if sks.len() != count || peer_pks.len() != count {
            zeroize_words(ss_out);
            return Err(Error::InvalidInput);
        }
        let Some(ops) = arch::curve25519_ops() else {
            zeroize_words(ss_out);
            return Err(Error::UnsupportedCpu);
        };
        if count == 0 {
            return Ok(());
        }

        let _dit = DitGuard::enter();
        let mut i = 0usize;
        if let Some(x8) = ops.x25519_scalarmul_x8_fn {
            let mut out8 = [[0u8; 32]; 8];
            while count - i >= 3 {
                let batch = (count - i).min(8);
                let sk_ptrs: [&[u8; 32]; 8] = core::array::from_fn(|lane| {
                    if lane < batch {
                        &sks[i + lane]
                    } else {
                        &sks[i]
                    }
                });
                let pk_ptrs: [&[u8; 32]; 8] = core::array::from_fn(|lane| {
                    if lane < batch {
                        &peer_pks[i + lane]
                    } else {
                        &peer_pks[i]
                    }
                });
                x8(&mut out8, &sk_ptrs, &pk_ptrs, batch);
                ss_out[i..i + batch].copy_from_slice(&out8[..batch]);
                i += batch;
            }
            zeroize_words(&mut out8);
        }

        while i < count {
            ops.x25519_scalarmul(&mut ss_out[i], &sks[i], &peer_pks[i]);
            i += 1;
        }

        let mut any_zero = false;
        for ss in ss_out.iter() {
            any_zero |= is_zero_32(ss);
        }
        if declassify_bool(any_zero) {
            zeroize_words(ss_out);
            return Err(Error::LowOrderPoint);
        }
        Ok(())
    }
}

impl X25519Peer {
    pub fn new(peer_pk: &[u8; X25519_PK_BYTES]) -> Result<Self, Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        let mut u_bytes = *peer_pk;
        u_bytes[31] &= 0x7f;

        let u = reduce_u_mod_p(&u_bytes);
        let one = [1u64, 0, 0, 0];
        let mut num = [0u64; 4];
        let mut den = [0u64; 4];
        ops.sub_p(&mut num, &u, &one);
        ops.add_p(&mut den, &u, &one);

        if (u[0] | u[1] | u[2] | u[3]) == 0 || (den[0] | den[1] | den[2] | den[3]) == 0 {
            return Ok(Self {
                repr: PeerRepr::Ladder(u_bytes),
            });
        }

        let mut inv = [0u64; 4];
        let mut y = [0u64; 4];
        ops.inv_p(&mut inv, &den);
        ops.mul_p(&mut y, &num, &inv);

        let mut y_enc = [0u8; 32];
        for i in 0..4 {
            store_le64(&mut y_enc[8 * i..], y[i]);
        }
        y_enc[31] &= 0x7f;

        let mut p_xy = [0u64; 8];
        if !ops.decode(&mut p_xy, &y_enc) {
            // Quadratic twist point: ladder fallback.
            return Ok(Self {
                repr: PeerRepr::Ladder(u_bytes),
            });
        }

        // Clear cofactor: P8 = [8]P.
        let mut p8 = [0u64; 12];
        p8[0..8].copy_from_slice(&p_xy);
        p8[8] = 1;
        for _ in 0..3 {
            ops.pdouble_in_place(&mut p8);
        }

        if (p8[8] | p8[9] | p8[10] | p8[11]) == 0 || proj_is_identity(&p8) {
            // Small-order point: ladder fallback returns LowOrderPoint on exchange.
            return Ok(Self {
                repr: PeerRepr::Ladder(u_bytes),
            });
        }

        let mut zinv = [0u64; 4];
        let mut ax = [0u64; 4];
        let mut ay = [0u64; 4];
        ops.inv_p(&mut zinv, &pt_z(&p8));
        ops.mul_p(&mut ax, &pt_x(&p8), &zinv);
        ops.mul_p(&mut ay, &pt_y(&p8), &zinv);
        let p8_xy = pack_affine(&ax, &ay);

        let mut comb = Ed25519Comb4x4::zeroed();
        comb4x4_build(&mut comb, &p8_xy, ops);
        Ok(Self {
            repr: PeerRepr::Comb(comb),
        })
    }

    fn exchange_core(
        &self,
        sk: &[u8; X25519_SK_BYTES],
        policy: LowOrderPolicy,
    ) -> Result<[u8; X25519_SS_BYTES], Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut ss = [0u8; 32];
        match &self.repr {
            PeerRepr::Comb(comb) => {
                // k' = clamp(sk) / 8 so [k']P8 == [clamp(sk)]P.
                let mut scalar = [0u64; 4];
                load_clamped(&mut scalar, sk);
                let mut k4 = [0u64; 4];
                k4[0] = (scalar[0] >> 3) | (scalar[1] << 61);
                k4[1] = (scalar[1] >> 3) | (scalar[2] << 61);
                k4[2] = (scalar[2] >> 3) | (scalar[3] << 61);
                k4[3] = scalar[3] >> 3;
                zeroize_words(&mut scalar);
                let mut proj = [0u64; 12];
                ops.comb4x4_mul_ct(&mut proj, comb, &k4);
                zeroize_words(&mut k4);
                u_from_proj_into(&mut ss, &proj, ops);
                zeroize_words(&mut proj);
            }
            PeerRepr::Ladder(u_bytes) => {
                ops.x25519_scalarmul(&mut ss, sk, u_bytes);
            }
        }

        let low_order = policy == LowOrderPolicy::Reject && is_zero_32(&ss);
        if declassify_bool(low_order) {
            zeroize(&mut ss);
            return Err(Error::LowOrderPoint);
        }
        Ok(ss)
    }

    pub fn exchange(&self, sk: &[u8; X25519_SK_BYTES]) -> Result<[u8; X25519_SS_BYTES], Error> {
        self.exchange_core(sk, LowOrderPolicy::Reject)
    }

    pub(crate) fn exchange_raw(
        &self,
        sk: &[u8; X25519_SK_BYTES],
    ) -> Result<[u8; X25519_SS_BYTES], Error> {
        self.exchange_core(sk, LowOrderPolicy::AllowRaw)
    }
}
