use core::fmt;

use crate::arch::{self, Curve25519Ops, DitGuard, Ed25519Comb4x4, Ed25519Niels, NielsSign};
use crate::ct::{SecretBuf, zeroize, zeroize_words};
use crate::curve25519::comb::{
    affine_neg, comb4x4_build, decode_canonical_non_small_order_y, load_clamped, load_le64,
    niels_from_affine, proj_is_identity, proj_to_ext, pt_x, pt_y, pt_z, store_le64,
};
use crate::curve25519::tables::ED25519_L;
use crate::curve25519::verify::{verify_comb_double_mul, verify_halfsize};
use crate::error::Error;
use crate::sha2::Sha512;

pub const ED25519_SEED_BYTES: usize = 32;
pub const ED25519_PK_BYTES: usize = 32;
pub const ED25519_SIG_BYTES: usize = 64;
pub const ED25519_RAND_BYTES: usize = 32;

const ED25519_HEDGED_DOMAIN: &[u8; 32] = b"turkey-ed25519-hedged-nonce-v1\0\0";

#[derive(Clone, Copy)]
enum SignNonce<'a> {
    Deterministic,
    Hedged(&'a [u8; ED25519_RAND_BYTES]),
}

pub struct Ed25519Signer {
    a: [u64; 4],
    prefix: [u8; 32],
    pk: [u8; 32],
}

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer")
            .field("a", &"[REDACTED]")
            .field("prefix", &"[REDACTED]")
            .field("pk", &self.pk)
            .finish()
    }
}

impl Drop for Ed25519Signer {
    fn drop(&mut self) {
        // Only `a` and `prefix` are secret; `pk` is public.
        zeroize_words(&mut self.a);
        zeroize(&mut self.prefix);
    }
}

pub struct Ed25519Verifier {
    comb_neg_a: Ed25519Comb4x4,
    pk: [u8; ED25519_PK_BYTES],
}

impl fmt::Debug for Ed25519Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Verifier")
            .field("pk", &self.pk)
            .finish()
    }
}

pub struct Ed25519;

#[inline]
#[must_use]
pub(crate) fn scalar_is_canonical(s: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if s[i] < ED25519_L[i] {
            return true;
        }
        if s[i] > ED25519_L[i] {
            return false;
        }
    }
    false
}

fn decode_strict(xy: &mut [u64; 8], enc: &[u8; 32], ops: &Curve25519Ops) -> bool {
    if decode_canonical_non_small_order_y(enc).is_none() {
        return false;
    }
    ops.decode(xy, enc)
}

pub(crate) fn hash_k(
    r_bytes: &[u8; 32],
    pk: &[u8; 32],
    msg: &[u8],
    ops: &Curve25519Ops,
) -> Result<[u64; 4], Error> {
    let mut h = Sha512::new()?;
    h.update(r_bytes)?;
    h.update(pk)?;
    if !msg.is_empty() {
        h.update(msg)?;
    }
    let mut digest = [0u8; 64];
    h.finalize_in_place(&mut digest);
    let mut dwords = [0u64; 8];
    for (i, w) in dwords.iter_mut().enumerate() {
        *w = load_le64(&digest[8 * i..]);
    }
    let mut k = [0u64; 4];
    ops.mod_n(&mut k, &dwords);
    Ok(k)
}

// Verifies cofactored `[8](r_proj - R) == O`; fast path checks exact `R' == R` without decoding `R`.
fn verify_check_r_proj(
    r_proj: &[u64; 12],
    sig: &[u8; ED25519_SIG_BYTES],
    r_y: &[u64; 4],
    ops: &Curve25519Ops,
) -> Result<(), Error> {
    let z_nz = r_proj[8] | r_proj[9] | r_proj[10] | r_proj[11];
    if z_nz == 0 {
        return Err(Error::InvalidSignature);
    }

    let r_bytes: &[u8; 32] = sig[..32].try_into().expect("invariant: 64 >= 32");
    let pz = pt_z(r_proj);
    let mut ry_z = [0u64; 4];
    ops.mul_p(&mut ry_z, r_y, &pz);
    let y_diff = (ry_z[0] ^ r_proj[4])
        | (ry_z[1] ^ r_proj[5])
        | (ry_z[2] ^ r_proj[6])
        | (ry_z[3] ^ r_proj[7]);
    if y_diff == 0 {
        let mut zinv = [0u64; 4];
        let mut r_prime = [0u64; 8];
        ops.inv_p(&mut zinv, &pz);
        let (chunks, _) = r_prime.as_chunks_mut::<4>();
        ops.mul_p(&mut chunks[0], &pt_x(r_proj), &zinv);
        ops.mul_p(&mut chunks[1], &pt_y(r_proj), &zinv);
        let mut r_expected = [0u8; 32];
        ops.encode(&mut r_expected, &r_prime);
        if r_bytes == &r_expected {
            return Ok(());
        }
    }

    let mut r_xy = [0u64; 8];
    if !ops.decode(&mut r_xy, r_bytes) {
        return Err(Error::InvalidSignature);
    }

    let r_ext = proj_to_ext(r_proj, ops);
    let mut r_niels = Ed25519Niels::default();
    niels_from_affine(&mut r_niels, &r_xy, ops);
    let mut diff_proj = [0u64; 12];
    ops.pepadd_niels(&mut diff_proj, &r_ext, &r_niels, NielsSign::Sub);
    ops.pdouble_in_place(&mut diff_proj);
    ops.pdouble_in_place(&mut diff_proj);
    ops.pdouble_in_place(&mut diff_proj);
    if proj_is_identity(&diff_proj) {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

#[must_use]
fn decode_sig(sig: &[u8; ED25519_SIG_BYTES]) -> Option<([u64; 4], [u64; 4])> {
    let s = [
        load_le64(&sig[32..40]),
        load_le64(&sig[40..48]),
        load_le64(&sig[48..56]),
        load_le64(&sig[56..64]),
    ];
    if !scalar_is_canonical(&s) {
        return None;
    }
    let r_bytes: &[u8; 32] = sig[..32].try_into().ok()?;
    let r_y = decode_canonical_non_small_order_y(r_bytes)?;
    Some((s, r_y))
}

impl Ed25519Signer {
    pub fn new(seed: &[u8; ED25519_SEED_BYTES]) -> Result<Self, Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();

        let mut h = Sha512::new()?;
        h.update(seed)?;
        let mut az = SecretBuf::<64>::zeroed();
        h.finalize_in_place(az.as_array_mut());

        let mut signer = Self {
            a: [0u64; 4],
            prefix: [0u8; 32],
            pk: [0u8; 32],
        };
        let a_seed: &[u8; 32] = az[..32].try_into().expect("invariant: 64 >= 32");
        load_clamped(&mut signer.a, a_seed);
        signer.prefix.copy_from_slice(&az[32..64]);

        let mut pt = [0u64; 8];
        ops.scalarmulbase(&mut pt, &signer.a);
        ops.encode(&mut signer.pk, &pt);
        crate::ct::ctgrind_declassify(&signer.pk);

        Ok(signer)
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; ED25519_PK_BYTES] {
        self.pk
    }

    fn sign_core(
        &self,
        msg: &[u8],
        nonce: SignNonce<'_>,
    ) -> Result<[u8; ED25519_SIG_BYTES], Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();

        let mut h = Sha512::new()?;
        match nonce {
            SignNonce::Deterministic => {
                h.update(&self.prefix)?;
            }
            SignNonce::Hedged(rnd) => {
                h.update(ED25519_HEDGED_DOMAIN)?;
                h.update(&self.prefix)?;
                h.update(rnd)?;
            }
        }
        if !msg.is_empty() {
            h.update(msg)?;
        }
        let mut digest = SecretBuf::<64>::zeroed();
        h.finalize_in_place(digest.as_array_mut());

        let mut dwords = [0u64; 8];
        for (i, w) in dwords.iter_mut().enumerate() {
            *w = load_le64(&digest[8 * i..]);
        }
        digest.wipe();
        let mut r = [0u64; 4];
        ops.mod_n(&mut r, &dwords);
        zeroize_words(&mut dwords);

        let mut r_pt = [0u64; 8];
        ops.scalarmulbase(&mut r_pt, &r);
        let mut r_enc = [0u8; 32];
        ops.encode(&mut r_enc, &r_pt);

        let mut k = match hash_k(&r_enc, &self.pk, msg, ops) {
            Ok(k) => k,
            Err(e) => {
                zeroize_words(&mut r);
                return Err(e);
            }
        };
        let mut sval = [0u64; 4];
        ops.madd_n(&mut sval, &k, &self.a, &r);
        zeroize_words(&mut r);
        zeroize_words(&mut k);

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_enc);
        for i in 0..4 {
            store_le64(&mut sig[32 + 8 * i..], sval[i]);
        }
        zeroize_words(&mut sval);
        Ok(sig)
    }

    fn sign_checked_core(
        &self,
        msg: &[u8],
        nonce: SignNonce<'_>,
    ) -> Result<[u8; ED25519_SIG_BYTES], Error> {
        let mut sig = self.sign_core(msg, nonce)?;
        crate::ct::ctgrind_declassify(&sig);
        if Ed25519::verify(&self.pk, &sig, msg).is_err() {
            zeroize(&mut sig);
            return Err(Error::Internal);
        }
        Ok(sig)
    }

    /// Hedged signing; domain-separated from RFC 8032 deterministic signing even when `rnd32` is all-zero.
    pub fn sign(
        &self,
        msg: &[u8],
        rnd32: &[u8; ED25519_RAND_BYTES],
    ) -> Result<[u8; ED25519_SIG_BYTES], Error> {
        self.sign_core(msg, SignNonce::Hedged(rnd32))
    }

    pub fn sign_deterministic(&self, msg: &[u8]) -> Result<[u8; ED25519_SIG_BYTES], Error> {
        self.sign_core(msg, SignNonce::Deterministic)
    }

    /// Hedged signing with immediate self-verification; returns [`Error::Internal`] on fault.
    pub fn sign_checked(
        &self,
        msg: &[u8],
        rnd32: &[u8; ED25519_RAND_BYTES],
    ) -> Result<[u8; ED25519_SIG_BYTES], Error> {
        self.sign_checked_core(msg, SignNonce::Hedged(rnd32))
    }

    /// Deterministic signing with immediate self-verification; returns [`Error::Internal`] on fault.
    pub fn sign_deterministic_checked(&self, msg: &[u8]) -> Result<[u8; ED25519_SIG_BYTES], Error> {
        self.sign_checked_core(msg, SignNonce::Deterministic)
    }
}

impl Ed25519Verifier {
    pub fn new(pk: &[u8; ED25519_PK_BYTES]) -> Result<Self, Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        let mut a_xy = [0u64; 8];
        if !decode_strict(&mut a_xy, pk, ops) {
            return Err(Error::InvalidKey);
        }
        let neg_a = affine_neg(&a_xy, ops);
        let mut comb_neg_a = Ed25519Comb4x4::zeroed();
        comb4x4_build(&mut comb_neg_a, &neg_a, ops);
        Ok(Self {
            comb_neg_a,
            pk: *pk,
        })
    }

    pub fn verify(&self, sig: &[u8; ED25519_SIG_BYTES], msg: &[u8]) -> Result<(), Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        let Some((sval, r_y)) = decode_sig(sig) else {
            return Err(Error::InvalidSignature);
        };
        let r_bytes: &[u8; 32] = sig[..32].try_into().expect("invariant: 64 >= 32");
        let k = hash_k(r_bytes, &self.pk, msg, ops)?;
        let mut r_proj = [0u64; 12];
        verify_comb_double_mul(&mut r_proj, &self.comb_neg_a, &k, &sval, ops);
        verify_check_r_proj(&r_proj, sig, &r_y, ops)
    }
}

impl Ed25519 {
    pub fn keygen_from_seed(
        seed: &[u8; ED25519_SEED_BYTES],
    ) -> Result<[u8; ED25519_PK_BYTES], Error> {
        let signer = Ed25519Signer::new(seed)?;
        Ok(signer.public_key())
    }

    /// Cofactored (`[8]E == O`) verification; rejects non-canonical encodings and small-order `pk`/`R`.
    pub fn verify(
        pk: &[u8; ED25519_PK_BYTES],
        sig: &[u8; ED25519_SIG_BYTES],
        msg: &[u8],
    ) -> Result<(), Error> {
        let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
        if decode_canonical_non_small_order_y(pk).is_none() {
            return Err(Error::InvalidKey);
        }
        let Some((sval, r_y)) = decode_sig(sig) else {
            return Err(Error::InvalidSignature);
        };
        let r_bytes: &[u8; 32] = sig[..32].try_into().expect("invariant: 64 >= 32");

        if let Some(double_mul) = ops.ed25519_double_mul_fn {
            let mut a_xy = [0u64; 8];
            if !ops.decode(&mut a_xy, pk) {
                return Err(Error::InvalidKey);
            }
            let k = hash_k(r_bytes, pk, msg, ops)?;
            let neg_a = affine_neg(&a_xy, ops);
            let mut r_proj = [0u64; 12];
            double_mul(&mut r_proj, &k, &neg_a, &sval);
            return verify_check_r_proj(&r_proj, sig, &r_y, ops);
        }

        let mut a_xy = [0u64; 8];
        let mut r_xy = [0u64; 8];
        if let Some(dec_x8) = ops.ed25519_decode_x8_fn {
            let enc8 = [pk, r_bytes, pk, pk, pk, pk, pk, pk];
            let mut xy8 = [[0u64; 8]; 8];
            let mut ok8 = [0u8; 8];
            dec_x8(&mut xy8, &mut ok8, &enc8, 2);
            if ok8[0] == 0 {
                return Err(Error::InvalidKey);
            }
            if ok8[1] == 0 {
                return Err(Error::InvalidSignature);
            }
            a_xy = xy8[0];
            r_xy = xy8[1];
        } else {
            if !ops.decode(&mut a_xy, pk) {
                return Err(Error::InvalidKey);
            }
            if !ops.decode(&mut r_xy, r_bytes) {
                return Err(Error::InvalidSignature);
            }
        }

        let k = hash_k(r_bytes, pk, msg, ops)?;
        let mut acc_proj = [0u64; 12];
        verify_halfsize(&mut acc_proj, &a_xy, &r_xy, &k, &sval, ops);
        if proj_is_identity(&acc_proj) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}
