use core::fmt;

use crate::arch::{self, KeccakOps, MlDsaOps, MlDsaPoly};
use crate::ct::ct_cmp;
use crate::error::Error;
use crate::keccak::{SHAKE_DOMAIN_SEP, SHAKE256_RATE, Shake256, oneshot_with_ops};
use crate::ws::{PublicArena, Workspace};

use super::params::{
    Gamma1, Gamma2, MLDSA_MAX_CONTEXT_BYTES, MLDSA_MAX_K, MLDSA_MU_BYTES, MLDSA_POLYT1_PACKEDBYTES,
    MLDSA44_PK_BYTES, MLDSA65_PK_BYTES, MLDSA87_PK_BYTES, MlDsaParams,
};
use super::sample::{
    ChallengeSponge, MATRIX_SAMPLE_HEADROOM, compute_mu_oneshot, hash_challenge, poly_shiftl,
    sample_a_matrix, sample_a_matrix_with_tr, sample_a_row, sample_in_ball,
};

// Workspace headroom reserved for `verify_mu_core` + batched SHAKE buffers alongside cached `A_hat`.
const VERIFY_MATRIX_HEADROOM: usize = 24_576;

pub struct MlDsaMu {
    shake: Shake256,
}

impl fmt::Debug for MlDsaMu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsaMu([REDACTED])")
    }
}

pub struct MlDsaVerifier<P: MlDsaParams> {
    t1_hat: P::KPoly,
    a_hat: P::MatPoly,
    rho: [u8; 32],
    tr: [u8; 64],
}

impl<P: MlDsaParams> fmt::Debug for MlDsaVerifier<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaVerifier")
            .field("k", &P::K)
            .field("l", &P::L)
            .finish()
    }
}

pub(super) struct VerifierView<'a> {
    pub(super) rho: &'a [u8; 32],
    pub(super) t1_hat: &'a [MlDsaPoly],
    pub(super) a_hat: Option<&'a [MlDsaPoly]>,
}

pub(super) enum VerifyKey<'a, P: MlDsaParams> {
    Raw(&'a [u8]),
    Prepared(&'a MlDsaVerifier<P>),
}

pub(super) enum VerifyTarget<'a> {
    Msg { msg: &'a [u8], ctx: &'a [u8] },
    Mu(&'a [u8; MLDSA_MU_BYTES]),
}

enum MatrixSource<'a> {
    Cached(&'a [MlDsaPoly]),
    FullScratch(&'a [MlDsaPoly]),
    RowScratch(&'a mut [MlDsaPoly]),
}

pub(super) fn verify_entry<P: MlDsaParams>(
    key: VerifyKey<'_, P>,
    sig: &[u8],
    target: VerifyTarget<'_>,
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    if sig.len() != P::SIG_BYTES {
        return Err(Error::InvalidInput);
    }
    if let VerifyTarget::Msg { ctx, .. } = target
        && ctx.len() > MLDSA_MAX_CONTEXT_BYTES
    {
        return Err(Error::InvalidInput);
    }
    if let VerifyKey::Raw(pk_bytes) = key
        && pk_bytes.len() != P::PK_BYTES
    {
        return Err(Error::InvalidInput);
    }
    let ops = arch::mldsa_ops().ok_or(Error::UnsupportedCpu)?;
    let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;

    match key {
        VerifyKey::Prepared(verifier) => {
            let mut mu_buf = [0u8; MLDSA_MU_BYTES];
            let mu = match target {
                VerifyTarget::Mu(mu) => mu,
                VerifyTarget::Msg { msg, ctx } => {
                    compute_mu_oneshot(&mut mu_buf, &verifier.tr, msg, ctx)?;
                    &mu_buf
                }
            };
            let view = VerifierView {
                rho: &verifier.rho,
                t1_hat: verifier.t1_hat.as_ref(),
                a_hat: Some(verifier.a_hat.as_ref()),
            };
            ws.public_scope(|arena| verify_mu_core::<P>(&view, sig, mu, ops, kops, arena))
        }
        VerifyKey::Raw(pk_bytes) => {
            let rho: &[u8; 32] = pk_bytes[..32].try_into().expect("invariant: pk >= 32");
            ws.public_scope(|arena| {
                let t1_hat = arena.alloc_slice_scratch::<MlDsaPoly>(P::K, 64)?;
                for (i, poly) in t1_hat.iter_mut().enumerate() {
                    ops.polyt1_unpack(poly, &pk_bytes[32 + i * MLDSA_POLYT1_PACKEDBYTES..]);
                    poly_shiftl(poly);
                    ops.ntt(poly);
                }

                let mut mu_buf = [0u8; MLDSA_MU_BYTES];
                let (mu, a_ref) = match target {
                    VerifyTarget::Mu(mu) => (mu, None),
                    VerifyTarget::Msg { msg, ctx } => {
                        let mut tr = [0u8; 64];
                        let a_bytes = P::K * P::L * core::mem::size_of::<MlDsaPoly>();
                        let a_hat = if arena.remaining() >= a_bytes + VERIFY_MATRIX_HEADROOM {
                            arena.alloc_slice_scratch::<MlDsaPoly>(P::K * P::L, 64).ok()
                        } else {
                            None
                        };
                        let a_ref = if let Some(a_mat) = a_hat {
                            sample_a_matrix_with_tr::<P>(
                                a_mat,
                                rho,
                                &mut tr,
                                pk_bytes,
                                ops,
                                Some(arena),
                            )?;
                            Some(&*a_mat)
                        } else {
                            oneshot_with_ops(
                                kops,
                                SHAKE256_RATE,
                                SHAKE_DOMAIN_SEP,
                                pk_bytes,
                                &mut tr,
                            );
                            None
                        };
                        compute_mu_oneshot(&mut mu_buf, &tr, msg, ctx)?;
                        (&mu_buf, a_ref)
                    }
                };
                let view = VerifierView {
                    rho,
                    t1_hat,
                    a_hat: a_ref,
                };
                verify_mu_core::<P>(&view, sig, mu, ops, kops, arena)
            })
        }
    }
}

pub(super) fn verify_mu_core<P: MlDsaParams>(
    view: &VerifierView<'_>,
    sig: &[u8],
    mu: &[u8; MLDSA_MU_BYTES],
    ops: &MlDsaOps,
    kops: &'static KeccakOps,
    arena: &mut PublicArena<'_>,
) -> Result<(), Error> {
    let k = P::K;
    let l = P::L;
    let polyz_bytes = P::GAMMA1.polyz_bytes();
    let polyw1_bytes = P::GAMMA2.polyw1_bytes();

    arena.sub_arena(|sub| {
        let z = sub.alloc_slice_scratch::<MlDsaPoly>(l, 64)?;
        let cp = sub.alloc_zeroed::<MlDsaPoly>(64)?;
        let w_row = sub.alloc_scratch::<MlDsaPoly>(64)?;
        let w1_buf = sub.alloc_aligned(k * polyw1_bytes, 64)?;

        let c_tilde = &sig[..P::C_TILDE_BYTES];
        let z_bytes = &sig[P::C_TILDE_BYTES..P::C_TILDE_BYTES + l * polyz_bytes];
        let hint_bytes = &sig[P::C_TILDE_BYTES + l * polyz_bytes..];

        // FIPS 204 Alg. 21 strict HintBitUnpack: monotonic indices + zero-padded tail.
        let mut hint_starts = [0usize; MLDSA_MAX_K];
        let mut hint_counts = [0usize; MLDSA_MAX_K];
        let mut idx = 0usize;
        for i in 0..k {
            let end = usize::from(hint_bytes[P::OMEGA + i]);
            if end < idx || end > P::OMEGA {
                return Err(Error::InvalidSignature);
            }
            for pos in idx..end {
                if pos > idx && hint_bytes[pos] <= hint_bytes[pos - 1] {
                    return Err(Error::InvalidSignature);
                }
            }
            hint_starts[i] = idx;
            hint_counts[i] = end - idx;
            idx = end;
        }
        if hint_bytes[idx..P::OMEGA].iter().any(|&b| b != 0) {
            return Err(Error::InvalidSignature);
        }

        let z_bound = P::GAMMA1.value() - P::BETA;
        for j in 0..l {
            let src = &z_bytes[j * polyz_bytes..];
            match P::GAMMA1 {
                Gamma1::Bits17 => ops.polyz17_unpack(&mut z[j], src),
                Gamma1::Bits19 => ops.polyz19_unpack(&mut z[j], src),
            }
            if ops.chknorm(&z[j], z_bound) != 0 {
                return Err(Error::InvalidSignature);
            }
            ops.ntt(&mut z[j]);
        }

        sample_in_ball(cp, c_tilde, P::TAU, kops);
        ops.ntt(cp);

        let mut matrix_source = if let Some(a_hat) = view.a_hat {
            MatrixSource::Cached(a_hat)
        } else {
            let a_bytes = k * l * core::mem::size_of::<MlDsaPoly>();
            if sub.remaining() >= a_bytes + MATRIX_SAMPLE_HEADROOM
                && let Ok(mat) = sub.alloc_slice_scratch::<MlDsaPoly>(k * l, 64)
            {
                sample_a_matrix::<P>(mat, view.rho, ops, Some(sub))?;
                MatrixSource::FullScratch(mat)
            } else {
                let row = sub.alloc_slice_scratch::<MlDsaPoly>(l, 64)?;
                MatrixSource::RowScratch(row)
            }
        };

        let mut sp = ops
            .invntt_keccak_fn
            .is_some()
            .then(|| ChallengeSponge::new(mu, kops));

        for i in 0..k {
            let row_slice: &[MlDsaPoly] = match &mut matrix_source {
                MatrixSource::Cached(a_hat) | MatrixSource::FullScratch(a_hat) => {
                    &a_hat[i * l..(i + 1) * l]
                }
                MatrixSource::RowScratch(row) => {
                    sample_a_row::<P>(row, view.rho, i, ops, Some(sub))?;
                    &row[..l]
                }
            };

            ops.dot_sub(w_row, row_slice, z, l, cp, &view.t1_hat[i]);
            if let Some(sponge) = sp.as_mut()
                && sponge.pending_perm
                && ops.invntt_keccak(w_row, &mut sponge.state)
            {
                sponge.pending_perm = false;
            } else {
                ops.invntt(w_row);
            }

            let w1_row = &mut w1_buf[i * polyw1_bytes..(i + 1) * polyw1_bytes];
            let h_slice = &hint_bytes[hint_starts[i]..hint_starts[i] + hint_counts[i]];
            match P::GAMMA2 {
                Gamma2::Div88 => ops.verify_w1_g95232(w1_row, w_row, h_slice),
                Gamma2::Div32 => ops.verify_w1_g261888(w1_row, w_row, h_slice),
            }
            if let Some(sponge) = sp.as_mut() {
                sponge.feed(w1_row);
            }
        }

        let mut c_tilde_prime = [0u8; 64];
        if let Some(sponge) = sp {
            sponge.finish(&mut c_tilde_prime[..P::C_TILDE_BYTES]);
        } else {
            hash_challenge(&mut c_tilde_prime[..P::C_TILDE_BYTES], mu, w1_buf, kops);
        }

        if ct_cmp(c_tilde, &c_tilde_prime[..P::C_TILDE_BYTES]) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    })
}

impl MlDsaMu {
    pub fn from_tr(tr: &[u8; 64], ctx: &[u8]) -> Result<Self, Error> {
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::InvalidInput)?;
        let prefix = [0x00u8, ctx_len];
        let mut shake = Shake256::new()?;
        shake.update_slices(&[tr, &prefix, ctx]);
        Ok(Self { shake })
    }

    pub fn from_public_key(pk_bytes: &[u8], ctx: &[u8]) -> Result<Self, Error> {
        if !matches!(
            pk_bytes.len(),
            MLDSA44_PK_BYTES | MLDSA65_PK_BYTES | MLDSA87_PK_BYTES
        ) || ctx.len() > MLDSA_MAX_CONTEXT_BYTES
        {
            return Err(Error::InvalidInput);
        }
        let mut tr = [0u8; 64];
        Shake256::squeeze(pk_bytes, &mut tr)?;
        Self::from_tr(&tr, ctx)
    }

    pub fn update(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.shake.update(data);
        }
    }

    pub fn update_slices(&mut self, slices: &[&[u8]]) {
        self.shake.update_slices(slices);
    }

    #[must_use]
    pub fn finalize(self) -> [u8; MLDSA_MU_BYTES] {
        let mut mu = [0u8; MLDSA_MU_BYTES];
        self.shake.finalize_xof().read(&mut mu);
        mu
    }
}

impl<P: MlDsaParams> MlDsaVerifier<P> {
    fn new_into(verifier: &mut Self, pk_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<(), Error> {
        if pk_bytes.len() != P::PK_BYTES {
            return Err(Error::InvalidInput);
        }
        let ops = arch::mldsa_ops().ok_or(Error::UnsupportedCpu)?;
        verifier.rho.copy_from_slice(&pk_bytes[..32]);
        let t1_dst = verifier.t1_hat.as_mut();
        for (i, poly) in t1_dst[..P::K].iter_mut().enumerate() {
            ops.polyt1_unpack(poly, &pk_bytes[32 + i * MLDSA_POLYT1_PACKEDBYTES..]);
            poly_shiftl(poly);
            ops.ntt(poly);
        }
        ws.public_scope(|arena| {
            sample_a_matrix_with_tr::<P>(
                verifier.a_hat.as_mut(),
                &verifier.rho,
                &mut verifier.tr,
                pk_bytes,
                ops,
                Some(arena),
            )
        })
    }

    pub fn new(pk_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<Self, Error> {
        // Single return local so NRVO populates the caller's `sret` slot without a 37 KiB copy.
        let mut out: Result<Self, Error> = Ok(Self {
            t1_hat: P::KPoly::default(),
            a_hat: P::MatPoly::default(),
            rho: [0u8; 32],
            tr: [0u8; 64],
        });
        if let Ok(verifier) = &mut out
            && let Err(e) = Self::new_into(verifier, pk_bytes, ws)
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

    pub fn verify(
        &self,
        sig: &[u8],
        msg: &[u8],
        ctx: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        verify_entry::<P>(
            VerifyKey::Prepared(self),
            sig,
            VerifyTarget::Msg { msg, ctx },
            ws,
        )
    }

    pub fn verify_mu(
        &self,
        sig: &[u8],
        mu: &[u8; MLDSA_MU_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        verify_entry::<P>(VerifyKey::Prepared(self), sig, VerifyTarget::Mu(mu), ws)
    }
}
