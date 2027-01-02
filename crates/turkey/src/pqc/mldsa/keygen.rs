use core::fmt;

use crate::arch::{self, DitGuard, MlDsaOps, MlDsaPoly, MlDsaSDbl};
use crate::ct::{SecretBuf, ct_eq, nonzero_mask_u64, value_barrier_u64, zeroize, zeroize_words};
use crate::error::Error;
use crate::keccak::{SHAKE_DOMAIN_SEP, SHAKE256_RATE, oneshot_with_ops};
use crate::ws::Workspace;

use super::params::{
    Eta, MLDSA_N, MLDSA_POLYT0_PACKEDBYTES, MLDSA_POLYT1_PACKEDBYTES, MLDSA_SEED_BYTES, MlDsaParams,
};
use super::sample::{
    MATRIX_SAMPLE_HEADROOM, poly_shiftl, sample_a_matrix, sample_a_row, sample_eta_vecs,
};
use super::verify::MlDsaMu;

pub(super) enum KeygenTarget<'a, P: MlDsaParams> {
    Bytes {
        pk: &'a mut [u8],
        sk: Option<&'a mut [u8]>,
    },
    Signer(&'a mut MlDsaSigner<P>),
}

struct KeypairView<'a> {
    rho: &'a [u8; 32],
    key: &'a [u8; 32],
    tr: &'a [u8; 64],
    s1: &'a [MlDsaPoly],
    s2: &'a [MlDsaPoly],
    t0: &'a [MlDsaPoly],
    t1: &'a [MlDsaPoly],
}

pub struct MlDsaSigner<P: MlDsaParams> {
    pub(super) s1_dbl: P::LSdbl,
    pub(super) s2_dbl: P::KSdbl,
    pub(super) t0_hat: P::KPoly,
    pub(super) t1_hat: P::KPoly,
    pub(super) a_hat: P::MatPoly,
    pub(super) rho: [u8; 32],
    pub(super) key: [u8; 32],
    pub(super) tr: [u8; 64],
}

impl<P: MlDsaParams> fmt::Debug for MlDsaSigner<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("k", &P::K)
            .field("l", &P::L)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl<P: MlDsaParams> Drop for MlDsaSigner<P> {
    fn drop(&mut self) {
        // Only `s1_dbl`, `s2_dbl`, `t0_hat`, and `key` are secret;
        // `t1_hat`, `a_hat`, `rho`, and `tr` are public key material.
        zeroize_sdbls(self.s1_dbl.as_mut());
        zeroize_sdbls(self.s2_dbl.as_mut());
        zeroize_polys(self.t0_hat.as_mut());
        zeroize(&mut self.key);
    }
}

#[inline]
fn zeroize_polys(polys: &mut [MlDsaPoly]) {
    for p in polys.iter_mut() {
        zeroize_words(&mut p.coeffs);
    }
}

#[inline]
fn zeroize_sdbls(sdbls: &mut [MlDsaSDbl]) {
    for s in sdbls.iter_mut() {
        zeroize_words(&mut s.d);
    }
}

#[inline]
fn pack_s_dbl(dst: &mut MlDsaSDbl, s: &MlDsaPoly) {
    // Both `rej_eta*` and `polyeta*_unpack` yield values in `[-11, 4]`, so `as i8` and `-coeff`
    // never truncate or overflow even on malformed expanded secret keys.
    for idx in 0..MLDSA_N {
        let coeff = s.coeffs[idx] as i8;
        dst.d[idx] = -coeff;
        dst.d[MLDSA_N + idx] = coeff;
    }
}

fn compute_t_row<P: MlDsaParams>(
    t1: &mut MlDsaPoly,
    t0: &mut MlDsaPoly,
    a_row: &[MlDsaPoly],
    s1_hat: &[MlDsaPoly],
    s2: &MlDsaPoly,
    ops: &MlDsaOps,
) {
    ops.dot(t0, a_row, s1_hat, P::L);
    ops.invntt(t0);
    ops.poly_add_in_place(t0, s2);
    ops.poly_power2round(t1, t0);
}

#[inline]
fn pack_pk<P: MlDsaParams>(pk_out: &mut [u8], rho: &[u8; 32], t1: &[MlDsaPoly], ops: &MlDsaOps) {
    pk_out[..32].copy_from_slice(rho);
    for (i, poly) in t1[..P::K].iter().enumerate() {
        ops.polyt1_pack(&mut pk_out[32 + i * MLDSA_POLYT1_PACKEDBYTES..], poly);
    }
}

#[inline]
fn unpack_eta_poly<P: MlDsaParams>(dst: &mut MlDsaPoly, src: &[u8], ops: &MlDsaOps) {
    match P::ETA {
        Eta::Two => ops.polyeta2_unpack(dst, src),
        Eta::Four => ops.polyeta4_unpack(dst, src),
    }
}

#[inline]
fn pack_eta_poly<P: MlDsaParams>(dst: &mut [u8], poly: &MlDsaPoly, ops: &MlDsaOps) {
    match P::ETA {
        Eta::Two => ops.polyeta2_pack(dst, poly),
        Eta::Four => ops.polyeta4_pack(dst, poly),
    }
}

fn pack_sk<P: MlDsaParams>(sk_out: &mut [u8], kp: &KeypairView<'_>, ops: &MlDsaOps) {
    let polyeta_bytes = P::ETA.packed_bytes();
    sk_out[0..32].copy_from_slice(kp.rho);
    sk_out[32..64].copy_from_slice(kp.key);
    sk_out[64..128].copy_from_slice(kp.tr);
    let mut off = 128usize;
    for poly in &kp.s1[..P::L] {
        pack_eta_poly::<P>(&mut sk_out[off..], poly, ops);
        off += polyeta_bytes;
    }
    for poly in &kp.s2[..P::K] {
        pack_eta_poly::<P>(&mut sk_out[off..], poly, ops);
        off += polyeta_bytes;
    }
    for poly in &kp.t0[..P::K] {
        ops.polyt0_pack(&mut sk_out[off..], poly);
        off += MLDSA_POLYT0_PACKEDBYTES;
    }
}

fn fill_signer<P: MlDsaParams>(signer: &mut MlDsaSigner<P>, kp: &KeypairView<'_>, ops: &MlDsaOps) {
    signer.rho = *kp.rho;
    signer.key = *kp.key;
    signer.tr = *kp.tr;
    let s1_dst = signer.s1_dbl.as_mut();
    for j in 0..P::L {
        pack_s_dbl(&mut s1_dst[j], &kp.s1[j]);
    }
    let s2_dst = signer.s2_dbl.as_mut();
    let t0_dst = signer.t0_hat.as_mut();
    let t1_dst = signer.t1_hat.as_mut();
    for i in 0..P::K {
        pack_s_dbl(&mut s2_dst[i], &kp.s2[i]);
        t0_dst[i] = kp.t0[i];
        ops.ntt(&mut t0_dst[i]);
        t1_dst[i] = kp.t1[i];
        poly_shiftl(&mut t1_dst[i]);
        ops.ntt(&mut t1_dst[i]);
    }
    crate::ct::declassify_slice(signer.t1_hat.as_ref());
}

pub(super) fn keygen_core<P: MlDsaParams>(
    mut target: KeygenTarget<'_, P>,
    seed32: &[u8; MLDSA_SEED_BYTES],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let ops = arch::mldsa_ops().ok_or(Error::UnsupportedCpu)?;
    let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
    let _dit = DitGuard::enter();
    let k = P::K;
    let l = P::L;

    ws.secret_scope(|arena| -> Result<(), Error> {
        let s1 = arena.alloc_slice_scratch::<MlDsaPoly>(l, 64)?;
        let s1_hat = arena.alloc_slice_scratch::<MlDsaPoly>(l, 64)?;
        let s2 = arena.alloc_slice_scratch::<MlDsaPoly>(k, 64)?;
        let t1 = arena.alloc_slice_scratch::<MlDsaPoly>(k, 64)?;
        let t0 = arena.alloc_slice_scratch::<MlDsaPoly>(k, 64)?;

        let mut h_out = SecretBuf::<128>::zeroed();
        {
            let mut h_in = SecretBuf::<34>::zeroed();
            h_in[..32].copy_from_slice(seed32);
            h_in[32] = u8::try_from(k).expect("invariant: K <= MLDSA_MAX_K");
            h_in[33] = u8::try_from(l).expect("invariant: L <= MLDSA_MAX_L");
            oneshot_with_ops(
                kops,
                SHAKE256_RATE,
                SHAKE_DOMAIN_SEP,
                h_in.as_ref(),
                h_out.as_mut(),
            );
        }

        let rho: [u8; 32] = h_out[..32].try_into().expect("invariant: 128 >= 32");
        // `rho` is the public matrix seed embedded in `pk`; sampling `A_hat` branches on it.
        crate::ct::ctgrind_declassify(&rho);
        let rho_prime: &[u8; 64] = h_out[32..96].try_into().expect("invariant: 128 >= 96");
        let key: &[u8; 32] = h_out[96..128].try_into().expect("invariant: 128 >= 128");

        sample_eta_vecs::<P>(s1, s2, rho_prime, ops, Some(arena))?;

        for j in 0..l {
            s1_hat[j] = s1[j];
            ops.ntt(&mut s1_hat[j]);
        }

        match &mut target {
            KeygenTarget::Signer(s) => {
                let a_mat = s.a_hat.as_mut();
                sample_a_matrix::<P>(a_mat, &rho, ops, Some(arena.as_public()))?;
                for i in 0..k {
                    compute_t_row::<P>(
                        &mut t1[i],
                        &mut t0[i],
                        &a_mat[i * l..(i + 1) * l],
                        s1_hat,
                        &s2[i],
                        ops,
                    );
                }
            }
            KeygenTarget::Bytes { .. } => {
                arena.sub_arena(|sub| -> Result<(), Error> {
                    let a_bytes = k * l * core::mem::size_of::<MlDsaPoly>();
                    if sub.remaining() >= a_bytes + MATRIX_SAMPLE_HEADROOM
                        && let Ok(a_mat) = sub.alloc_slice_scratch::<MlDsaPoly>(k * l, 64)
                    {
                        sample_a_matrix::<P>(a_mat, &rho, ops, Some(sub.as_public()))?;
                        for i in 0..k {
                            compute_t_row::<P>(
                                &mut t1[i],
                                &mut t0[i],
                                &a_mat[i * l..(i + 1) * l],
                                s1_hat,
                                &s2[i],
                                ops,
                            );
                        }
                    } else {
                        let a_row = sub.alloc_slice_scratch::<MlDsaPoly>(l, 64)?;
                        for i in 0..k {
                            sample_a_row::<P>(a_row, &rho, i, ops, Some(sub.as_public()))?;
                            compute_t_row::<P>(&mut t1[i], &mut t0[i], a_row, s1_hat, &s2[i], ops);
                        }
                    }
                    Ok(())
                })?;
            }
        }

        match target {
            KeygenTarget::Bytes { pk, sk } => {
                pack_pk::<P>(pk, &rho, t1, ops);
                crate::ct::ctgrind_declassify(pk);
                if let Some(sk_dst) = sk {
                    let mut tr = [0u8; 64];
                    oneshot_with_ops(kops, SHAKE256_RATE, SHAKE_DOMAIN_SEP, pk, &mut tr);
                    crate::ct::ctgrind_declassify(&tr);
                    let kp = KeypairView {
                        rho: &rho,
                        key,
                        tr: &tr,
                        s1,
                        s2,
                        t0,
                        t1,
                    };
                    pack_sk::<P>(sk_dst, &kp, ops);
                }
            }
            KeygenTarget::Signer(s) => {
                let pk_tmp = arena.alloc_aligned(P::PK_BYTES, 64)?;
                pack_pk::<P>(pk_tmp, &rho, t1, ops);
                crate::ct::ctgrind_declassify(pk_tmp);
                let mut tr = [0u8; 64];
                oneshot_with_ops(kops, SHAKE256_RATE, SHAKE_DOMAIN_SEP, pk_tmp, &mut tr);
                crate::ct::ctgrind_declassify(&tr);
                let kp = KeypairView {
                    rho: &rho,
                    key,
                    tr: &tr,
                    s1,
                    s2,
                    t0,
                    t1,
                };
                fill_signer::<P>(s, &kp, ops);
            }
        }
        Ok(())
    })
}

impl<P: MlDsaParams> MlDsaSigner<P> {
    #[inline]
    fn zeroed() -> Self {
        Self {
            s1_dbl: P::LSdbl::default(),
            s2_dbl: P::KSdbl::default(),
            t0_hat: P::KPoly::default(),
            t1_hat: P::KPoly::default(),
            a_hat: P::MatPoly::default(),
            rho: [0u8; 32],
            key: [0u8; 32],
            tr: [0u8; 64],
        }
    }

    pub fn from_seed(
        seed32: &[u8; MLDSA_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<Self, Error> {
        // Single return local so NRVO populates the caller's `sret` slot without a secret stack copy.
        let mut out: Result<Self, Error> = Ok(Self::zeroed());
        if let Ok(signer) = &mut out
            && let Err(e) = keygen_core::<P>(KeygenTarget::Signer(signer), seed32, ws)
        {
            out = Err(e);
        }
        out
    }

    fn from_expanded_into(
        signer: &mut Self,
        sk_bytes: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        if sk_bytes.len() != P::SK_BYTES {
            return Err(Error::InvalidInput);
        }
        let ops = arch::mldsa_ops().ok_or(Error::UnsupportedCpu)?;
        let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let k = P::K;
        let l = P::L;
        let polyeta_bytes = P::ETA.packed_bytes();
        let eta_bound = P::ETA.norm_bound();

        signer.rho.copy_from_slice(&sk_bytes[0..32]);
        signer.key.copy_from_slice(&sk_bytes[32..64]);
        signer.tr.copy_from_slice(&sk_bytes[64..128]);

        ws.secret_scope(|arena| -> Result<(), Error> {
            let s1_hat = arena.alloc_slice_scratch::<MlDsaPoly>(l, 64)?;
            let s_tmp = arena.alloc_scratch::<MlDsaPoly>(64)?;
            let t1_i = arena.alloc_scratch::<MlDsaPoly>(64)?;
            let t0_chk = arena.alloc_scratch::<MlDsaPoly>(64)?;
            let pk_tmp = arena.alloc_aligned(P::PK_BYTES, 64)?;

            let mut off = 128usize;
            let mut bad_eta = 0i32;
            {
                let s1_dbl = signer.s1_dbl.as_mut();
                for j in 0..l {
                    unpack_eta_poly::<P>(s_tmp, &sk_bytes[off..], ops);
                    bad_eta |= ops.chknorm(s_tmp, eta_bound);
                    pack_s_dbl(&mut s1_dbl[j], s_tmp);
                    s1_hat[j] = *s_tmp;
                    ops.ntt(&mut s1_hat[j]);
                    off += polyeta_bytes;
                }
            }

            sample_a_matrix::<P>(
                signer.a_hat.as_mut(),
                &signer.rho,
                ops,
                Some(arena.as_public()),
            )?;

            let s2_off = off;
            let t0_off = off + k * polyeta_bytes;
            pk_tmp[..32].copy_from_slice(&signer.rho);

            let mut bad_t0_diff = 0u32;
            {
                let a_hat = signer.a_hat.as_ref();
                let s2_dbl = signer.s2_dbl.as_mut();
                let t0_hat = signer.t0_hat.as_mut();
                let t1_hat = signer.t1_hat.as_mut();
                for i in 0..k {
                    unpack_eta_poly::<P>(s_tmp, &sk_bytes[s2_off + i * polyeta_bytes..], ops);
                    bad_eta |= ops.chknorm(s_tmp, eta_bound);
                    pack_s_dbl(&mut s2_dbl[i], s_tmp);

                    compute_t_row::<P>(
                        t1_i,
                        t0_chk,
                        &a_hat[i * l..(i + 1) * l],
                        s1_hat,
                        s_tmp,
                        ops,
                    );
                    ops.polyt1_pack(&mut pk_tmp[32 + i * MLDSA_POLYT1_PACKEDBYTES..], t1_i);

                    ops.polyt0_unpack(
                        &mut t0_hat[i],
                        &sk_bytes[t0_off + i * MLDSA_POLYT0_PACKEDBYTES..],
                    );
                    for idx in 0..MLDSA_N {
                        bad_t0_diff |= (t0_hat[i].coeffs[idx] ^ t0_chk.coeffs[idx]).cast_unsigned();
                    }
                    ops.ntt(&mut t0_hat[i]);

                    poly_shiftl(t1_i);
                    ops.ntt(t1_i);
                    t1_hat[i] = *t1_i;
                }
            }

            let mut tr_chk = [0u8; 64];
            oneshot_with_ops(kops, SHAKE256_RATE, SHAKE_DOMAIN_SEP, pk_tmp, &mut tr_chk);
            let tr_ok = ct_eq(&tr_chk, &signer.tr);

            let bad_mask = nonzero_mask_u64(u64::from(bad_eta.cast_unsigned()))
                | nonzero_mask_u64(u64::from(!tr_ok))
                | nonzero_mask_u64(u64::from(bad_t0_diff));
            if crate::ct::declassify_bool((value_barrier_u64(bad_mask) & 1) != 0) {
                return Err(Error::InvalidKey);
            }
            // `H(rho || t1) == tr` verified, so `t1_hat` matches the public key.
            crate::ct::declassify_slice(signer.t1_hat.as_ref());
            Ok(())
        })
    }

    pub fn from_expanded(sk_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<Self, Error> {
        // Single return local so NRVO populates the caller's `sret` slot without a secret stack copy.
        let mut out: Result<Self, Error> = Ok(Self::zeroed());
        if let Ok(signer) = &mut out
            && let Err(e) = Self::from_expanded_into(signer, sk_bytes, ws)
        {
            out = Err(e);
        }
        out
    }

    #[must_use]
    pub fn tr(&self) -> &[u8; 64] {
        &self.tr
    }

    pub fn mu_builder(&self, ctx: &[u8]) -> Result<MlDsaMu, Error> {
        MlDsaMu::from_tr(&self.tr, ctx)
    }
}
