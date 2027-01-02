use core::fmt;

use crate::arch::{self, DitGuard, MlKemOps, MlKemPoly};
use crate::ct::{SecretBuf, ct_eq, declassify_bool, zeroize, zeroize_words};
use crate::error::Error;
use crate::ws::{SecretArena, Workspace};

use super::params::{
    MLKEM_MAX_K, MLKEM_POLYBYTES, MLKEM_RAND_BYTES, MLKEM_SEED_BYTES, MLKEM_SS_BYTES, MlKemParams,
};
use super::pke::{DkView, EkView};
use super::sample::{
    EkHashTarget, MatrixOrder, MatrixRowsSpec, NoiseTargets, sample_a_rows, sample_a_with_ek_hash,
    sample_noise_with_j,
};
use super::{
    DkInput, EkInput, decaps_checked_entry, decaps_entry, decaps_inner, encaps_entry, encaps_inner,
    sha3_256_inner, sha3_512_inner,
};

pub(super) struct DkParts<'a> {
    pub(super) s_bytes: &'a [u8],
    pub(super) ek_bytes: &'a [u8],
    pub(super) rho: &'a [u8; 32],
    pub(super) ek_hash: &'a [u8; 32],
    pub(super) z: &'a [u8; 32],
}

pub(super) enum KeygenTarget<'a, P: MlKemParams> {
    Encoded {
        ek_out: &'a mut [u8],
        dk_out: Option<&'a mut [u8]>,
    },
    PreparedDk(&'a mut MlKemDk<P>),
}

pub struct MlKemEk<P: MlKemParams> {
    t_hat: P::VecPoly,
    a_hat_t: P::MatPoly,
    rho: [u8; 32],
    ek_hash: [u8; 32],
}

impl<P: MlKemParams> fmt::Debug for MlKemEk<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKemEk")
            .field("k", &P::K)
            .field("ek_hash", &self.ek_hash)
            .finish()
    }
}

pub struct MlKemDk<P: MlKemParams> {
    s_hat: P::VecPoly,
    t_hat: P::VecPoly,
    a_hat_t: P::MatPoly,
    rho: [u8; 32],
    ek_hash: [u8; 32],
    z: [u8; 32],
}

impl<P: MlKemParams> fmt::Debug for MlKemDk<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlKemDk")
            .field("k", &P::K)
            .field("s_hat", &"[REDACTED]")
            .field("z", &"[REDACTED]")
            .finish()
    }
}

impl<P: MlKemParams> Drop for MlKemDk<P> {
    fn drop(&mut self) {
        // Only `s_hat` and `z` are secret; `t_hat`, `a_hat_t`, `rho`, and `ek_hash` are public.
        zeroize_polys(self.s_hat.as_mut());
        zeroize(&mut self.z);
    }
}

#[inline]
fn zeroize_polys(polys: &mut [MlKemPoly]) {
    for p in polys.iter_mut() {
        zeroize_words(&mut p.coeffs);
    }
}

#[must_use]
pub(super) fn split_dk<P: MlKemParams>(dk_bytes: &[u8]) -> DkParts<'_> {
    let s_len = P::K * MLKEM_POLYBYTES;
    let s_bytes = &dk_bytes[..s_len];
    let ek_bytes = &dk_bytes[s_len..s_len + P::EK_BYTES];
    let rho: &[u8; 32] = ek_bytes[s_len..s_len + 32]
        .try_into()
        .expect("invariant: ek_bytes ends with 32-byte rho");
    let h_off = s_len + P::EK_BYTES;
    let ek_hash: &[u8; 32] = dk_bytes[h_off..h_off + 32]
        .try_into()
        .expect("invariant: dk_bytes holds 32-byte H(ek)");
    let z: &[u8; 32] = dk_bytes[h_off + 32..h_off + 64]
        .try_into()
        .expect("invariant: dk_bytes ends with 32-byte z");
    DkParts {
        s_bytes,
        ek_bytes,
        rho,
        ek_hash,
        z,
    }
}

pub(super) fn decode_t_hat<P: MlKemParams>(
    t_hat: &mut [MlKemPoly],
    ek_bytes: &[u8],
    ops: &MlKemOps,
) -> Result<(), Error> {
    for (i, poly) in t_hat[..P::K].iter_mut().enumerate() {
        if ops.poly_frombytes_checked(poly, &ek_bytes[i * MLKEM_POLYBYTES..]) != 0 {
            return Err(Error::InvalidKey);
        }
    }
    Ok(())
}

/// Validates `H(ek)` per FIPS 203 Section 7.3, plus strict canonical checks on `t_hat` and `s_hat`
/// (deliberately stricter than FIPS 203 §7.3, which reduces non-canonical `s_hat`/`t_hat` mod `q`).
pub(super) fn decode_dk_checked<P: MlKemParams>(
    s_hat: &mut [MlKemPoly],
    t_hat: &mut [MlKemPoly],
    parts: &DkParts<'_>,
    computed_h: &[u8; 32],
    ops: &MlKemOps,
) -> Result<(), Error> {
    if !declassify_bool(ct_eq(computed_h, parts.ek_hash)) {
        return Err(Error::InvalidKey);
    }
    decode_t_hat::<P>(t_hat, parts.ek_bytes, ops)?;

    // Check every polynomial of secret `s_hat` before branching on validity.
    let mut bad_s = 0i32;
    for (i, poly) in s_hat[..P::K].iter_mut().enumerate() {
        bad_s |= ops.poly_frombytes_checked(poly, &parts.s_bytes[i * MLKEM_POLYBYTES..]);
    }
    if declassify_bool(bad_s == 0) {
        Ok(())
    } else {
        Err(Error::InvalidKey)
    }
}

fn keygen_matvec<P: MlKemParams>(
    t_hat: &mut [MlKemPoly],
    mut a_hat_t_out: Option<&mut [MlKemPoly]>,
    rho: &[u8; 32],
    s_hat: &[MlKemPoly],
    ops: &MlKemOps,
    arena: &mut SecretArena<'_>,
) -> Result<(), Error> {
    let k = P::K;
    let rows = if k <= 3 { k } else { 2 };
    arena.sub_arena(|sub| {
        let a_rows = sub.alloc_slice_scratch::<MlKemPoly>(rows * k, 64)?;
        let mut row = 0usize;
        while row < k {
            sample_a_rows(
                a_rows,
                MatrixRowsSpec {
                    k,
                    row_start: row,
                    nrows: rows,
                    order: MatrixOrder::Normal,
                },
                rho,
                ops,
                Some(sub.as_public()),
            )?;
            if rows == k {
                ops.matvec_dot(t_hat, None, a_rows, None, s_hat, k);
            } else {
                ops.dot(&mut t_hat[row], &a_rows[..k], s_hat, k);
                ops.dot(&mut t_hat[row + 1], &a_rows[k..2 * k], s_hat, k);
            }
            if let Some(a_t) = a_hat_t_out.as_deref_mut() {
                for i in 0..rows {
                    for j in 0..k {
                        a_t[j * k + row + i] = a_rows[i * k + j];
                    }
                }
            }
            row += rows;
        }
        Ok(())
    })
}

/// Caller must hold `DitGuard` and have validated output slice lengths (and `WipeOnErr`).
pub(super) fn keygen_inner<P: MlKemParams>(
    mut target: KeygenTarget<'_, P>,
    seed64: &[u8; MLKEM_SEED_BYTES],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let ops = arch::mlkem_ops().ok_or(Error::UnsupportedCpu)?;
    let k = P::K;

    ws.secret_scope(|arena| -> Result<(), Error> {
        let s_hat = arena.alloc_slice_scratch::<MlKemPoly>(k, 64)?;
        // +64B stagger breaks 4K aliasing across polynomial vectors.
        arena.alloc_aligned(64, 64)?;
        let e_hat = arena.alloc_slice_scratch::<MlKemPoly>(k, 64)?;
        arena.alloc_aligned(64, 64)?;
        let t_hat = arena.alloc_slice_scratch::<MlKemPoly>(k, 64)?;

        let mut rho = [0u8; 32];
        let mut sigma = SecretBuf::<32>::zeroed();
        {
            let mut g_in = SecretBuf::<33>::zeroed();
            g_in[..32].copy_from_slice(&seed64[..32]);
            g_in[32] = P::K_U8;
            let mut g_out = SecretBuf::<64>::zeroed();
            sha3_512_inner(g_in.as_ref(), g_out.as_array_mut())?;
            rho.copy_from_slice(&g_out[..32]);
            sigma.copy_from_slice(&g_out[32..64]);
        }

        let mut nonces = [0u8; 2 * MLKEM_MAX_K];
        let etas = [P::ETA1; 2 * MLKEM_MAX_K];
        for i in 0..k {
            let i_u8 = u8::try_from(i).expect("invariant: i < MLKEM_MAX_K");
            nonces[i] = i_u8;
            nonces[k + i] = P::K_U8 + i_u8;
        }
        let count = 2 * k;
        sample_noise_with_j(
            NoiseTargets {
                primary: s_hat,
                secondary: e_hat,
                scalar: None,
            },
            &nonces[..count],
            &etas[..count],
            sigma.as_array(),
            None,
            ops,
            Some(arena),
        )?;

        for i in 0..k {
            ops.ntt(&mut s_hat[i]);
            ops.poly_reduce(&mut s_hat[i]);
            ops.ntt(&mut e_hat[i]);
        }

        // `rho` is the public matrix seed embedded in `ek`; rejection sampling of `A_hat`
        // necessarily branches on XOF(rho || i || j).
        crate::ct::ctgrind_declassify(&rho);
        let a_hat_t_out = match &mut target {
            KeygenTarget::Encoded { .. } => None,
            KeygenTarget::PreparedDk(h) => Some(h.a_hat_t.as_mut()),
        };
        keygen_matvec::<P>(t_hat, a_hat_t_out, &rho, s_hat, ops, arena)?;

        for i in 0..k {
            ops.poly_tomont(&mut t_hat[i]);
            ops.poly_add_in_place(&mut t_hat[i], &e_hat[i]);
        }

        let ek_tmp = arena.alloc_aligned(P::EK_BYTES, 64)?;
        for i in 0..k {
            ops.poly_tobytes(&mut ek_tmp[i * MLKEM_POLYBYTES..], &t_hat[i]);
        }
        ek_tmp[k * MLKEM_POLYBYTES..k * MLKEM_POLYBYTES + 32].copy_from_slice(&rho);
        crate::ct::ctgrind_declassify(ek_tmp);

        let mut ek_hash = [0u8; 32];
        sha3_256_inner(ek_tmp, &mut ek_hash)?;

        let z: &[u8; 32] = seed64[32..64].try_into().expect("invariant: 64 >= 32");
        match target {
            KeygenTarget::Encoded { ek_out, dk_out } => {
                ek_out.copy_from_slice(ek_tmp);
                if let Some(dst) = dk_out {
                    let mut off = 0usize;
                    for poly in &s_hat[..k] {
                        ops.poly_tobytes(&mut dst[off..], poly);
                        off += MLKEM_POLYBYTES;
                    }
                    dst[off..off + P::EK_BYTES].copy_from_slice(ek_tmp);
                    off += P::EK_BYTES;
                    dst[off..off + 32].copy_from_slice(&ek_hash);
                    dst[off + 32..off + 64].copy_from_slice(z);
                }
            }
            KeygenTarget::PreparedDk(h) => {
                let mut s_bytes = SecretBuf::<MLKEM_POLYBYTES>::zeroed();
                let s_dst = h.s_hat.as_mut();
                let t_dst = h.t_hat.as_mut();
                for i in 0..k {
                    ops.poly_tobytes(s_bytes.as_mut(), &s_hat[i]);
                    ops.poly_frombytes_unchecked(&mut s_dst[i], s_bytes.as_ref());
                    ops.poly_frombytes_unchecked(&mut t_dst[i], &ek_tmp[i * MLKEM_POLYBYTES..]);
                }
                h.rho = rho;
                h.ek_hash = ek_hash;
                h.z = *z;
            }
        }
        Ok(())
    })
}

impl<P: MlKemParams> MlKemEk<P> {
    fn new_into(ek: &mut Self, ek_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<(), Error> {
        if ek_bytes.len() != P::EK_BYTES {
            return Err(Error::InvalidInput);
        }
        let ops = arch::mlkem_ops().ok_or(Error::UnsupportedCpu)?;
        decode_t_hat::<P>(ek.t_hat.as_mut(), ek_bytes, ops)?;
        ek.rho
            .copy_from_slice(&ek_bytes[P::K * MLKEM_POLYBYTES..P::K * MLKEM_POLYBYTES + 32]);
        ws.public_scope(|arena| {
            sample_a_with_ek_hash(
                ek.a_hat_t.as_mut(),
                P::K,
                &ek.rho,
                EkHashTarget {
                    ek_hash_out: &mut ek.ek_hash,
                    ek_bytes,
                },
                ops,
                Some(arena),
            )
        })
    }

    pub fn new(ek_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<Self, Error> {
        // Single return local so NRVO writes directly into the caller's `sret` slot.
        let mut out: Result<Self, Error> = Ok(Self {
            t_hat: P::VecPoly::default(),
            a_hat_t: P::MatPoly::default(),
            rho: [0u8; 32],
            ek_hash: [0u8; 32],
        });
        if let Ok(ek) = &mut out
            && let Err(e) = Self::new_into(ek, ek_bytes, ws)
        {
            out = Err(e);
        }
        out
    }

    #[must_use]
    pub(super) fn as_view(&self) -> EkView<'_> {
        EkView {
            rho: &self.rho,
            ek_hash: &self.ek_hash,
            t_hat: self.t_hat.as_ref(),
            a_hat_t: Some(self.a_hat_t.as_ref()),
        }
    }

    pub(crate) fn encaps_inner(
        &self,
        ct_out: &mut [u8],
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        rand32: &[u8; MLKEM_RAND_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        encaps_inner::<P>(EkInput::Prepared(self), ct_out, ss_out, rand32, ws)
    }

    pub fn encaps(
        &self,
        ct_out: &mut [u8],
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        rand32: &[u8; MLKEM_RAND_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        encaps_entry::<P>(EkInput::Prepared(self), ct_out, ss_out, rand32, ws)
    }
}

impl<P: MlKemParams> MlKemDk<P> {
    #[inline]
    pub(crate) fn zeroed() -> Self {
        Self {
            s_hat: P::VecPoly::default(),
            t_hat: P::VecPoly::default(),
            a_hat_t: P::MatPoly::default(),
            rho: [0u8; 32],
            ek_hash: [0u8; 32],
            z: [0u8; 32],
        }
    }

    /// Caller must hold `DitGuard`.
    pub(crate) fn from_seed_into(
        dk: &mut Self,
        seed64: &[u8; MLKEM_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        keygen_inner::<P>(KeygenTarget::PreparedDk(dk), seed64, ws)
    }

    /// Caller must hold `DitGuard` and have verified `dk_bytes.len() == P::DK_BYTES`.
    pub(crate) fn from_expanded_into(
        dk: &mut Self,
        dk_bytes: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        debug_assert_eq!(dk_bytes.len(), P::DK_BYTES);
        let ops = arch::mlkem_ops().ok_or(Error::UnsupportedCpu)?;
        let parts = split_dk::<P>(dk_bytes);
        dk.rho = *parts.rho;
        dk.z = *parts.z;
        ws.public_scope(|arena| {
            sample_a_with_ek_hash(
                dk.a_hat_t.as_mut(),
                P::K,
                parts.rho,
                EkHashTarget {
                    ek_hash_out: &mut dk.ek_hash,
                    ek_bytes: parts.ek_bytes,
                },
                ops,
                Some(arena),
            )
        })?;
        decode_dk_checked::<P>(
            dk.s_hat.as_mut(),
            dk.t_hat.as_mut(),
            &parts,
            &dk.ek_hash,
            ops,
        )
    }

    pub fn from_seed(
        seed64: &[u8; MLKEM_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<Self, Error> {
        // Single return local so NRVO populates the caller's `sret` slot without a secret stack copy.
        let mut out: Result<Self, Error> = Ok(Self::zeroed());
        if let Ok(dk) = &mut out {
            let _dit = DitGuard::enter();
            if let Err(e) = Self::from_seed_into(dk, seed64, ws) {
                out = Err(e);
            }
        }
        out
    }

    pub fn from_expanded(dk_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<Self, Error> {
        if dk_bytes.len() != P::DK_BYTES {
            return Err(Error::InvalidInput);
        }
        // Single return local so NRVO populates the caller's `sret` slot without a secret stack copy.
        let mut out: Result<Self, Error> = Ok(Self::zeroed());
        if let Ok(dk) = &mut out {
            let _dit = DitGuard::enter();
            if let Err(e) = Self::from_expanded_into(dk, dk_bytes, ws) {
                out = Err(e);
            }
        }
        out
    }

    #[must_use]
    pub(super) fn as_view(&self) -> DkView<'_> {
        DkView {
            rho: &self.rho,
            ek_hash: &self.ek_hash,
            z: &self.z,
            s_hat: self.s_hat.as_ref(),
            t_hat: self.t_hat.as_ref(),
            a_hat_t: Some(self.a_hat_t.as_ref()),
        }
    }

    pub(crate) fn decaps_inner(
        &self,
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_inner::<P>(DkInput::Prepared(self), ss_out, ct, ws)
    }

    pub fn decaps(
        &self,
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_entry::<P>(DkInput::Prepared(self), ss_out, ct, ws)
    }

    /// Decapsulates twice and compares both outputs in constant time, returning [`Error::Internal`] on mismatch.
    pub fn decaps_checked(
        &self,
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_checked_entry::<P>(DkInput::Prepared(self), ss_out, ct, ws)
    }
}
