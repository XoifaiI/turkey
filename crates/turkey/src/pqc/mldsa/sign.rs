use core::fmt;

use crate::arch::{self, DitGuard, MlDsaOps, MlDsaPoly};
use crate::ct::{SecretBuf, WipeOnErr, lt_mask_u64, nonzero_mask_u64, value_barrier_u64};
use crate::error::Error;
use crate::keccak::{SHAKE_DOMAIN_SEP, SHAKE256_RATE, oneshot_with_ops};
use crate::ws::{SecretArena, Workspace};

use super::keygen::MlDsaSigner;
use super::params::{
    Gamma1, Gamma2, MLDSA_MAX_TAU, MLDSA_MU_BYTES, MLDSA_N, MLDSA_RAND_BYTES, MlDsaParams,
};
use super::sample::{
    ChallengeInputs, ChallengeSponge, compute_mu_oneshot, expand_mask_vec,
    expand_mask_vec_with_challenge, hash_challenge, sample_in_ball,
};
use super::verify::{VerifierView, verify_mu_core};

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignFaultCheck {
    None,
    SelfVerify,
}

#[derive(Clone, Copy)]
enum MlDsaSignMode<'a> {
    Hedged(&'a [u8; MLDSA_RAND_BYTES]),
    Deterministic,
}

#[derive(Clone, Copy)]
pub struct MlDsaSignOpts<'a> {
    mode: MlDsaSignMode<'a>,
    fault_check: SignFaultCheck,
}

impl fmt::Debug for MlDsaSignOpts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSignOpts")
            .field(
                "mode",
                &match self.mode {
                    MlDsaSignMode::Hedged(_) => "Hedged([REDACTED])",
                    MlDsaSignMode::Deterministic => "Deterministic",
                },
            )
            .field("checked", &(self.fault_check == SignFaultCheck::SelfVerify))
            .finish()
    }
}

struct ChallengePos {
    plus: [u8; MLDSA_MAX_TAU],
    minus: [u8; MLDSA_MAX_TAU],
    n_plus: usize,
    n_minus: usize,
}

struct ResponseScratch<'a> {
    z: &'a mut [MlDsaPoly],
    w0: &'a mut [MlDsaPoly],
    w1: &'a [MlDsaPoly],
    cp: &'a mut MlDsaPoly,
    tmp: &'a mut MlDsaPoly,
    hints: &'a mut [u8],
}

#[must_use]
fn split_challenge(c: &MlDsaPoly) -> ChallengePos {
    let mut pos = ChallengePos {
        plus: [0u8; MLDSA_MAX_TAU],
        minus: [0u8; MLDSA_MAX_TAU],
        n_plus: 0,
        n_minus: 0,
    };
    for (idx, &coeff) in (0u8..=u8::MAX).zip(&c.coeffs) {
        if coeff > 0 {
            pos.plus[pos.n_plus] = idx;
            pos.n_plus += 1;
        } else if coeff < 0 {
            pos.minus[pos.n_minus] = idx;
            pos.n_minus += 1;
        }
    }
    pos
}

// 64-byte trailing gap breaks 4 KiB L1 cache set aliasing between polynomial vectors.
fn alloc_staggered_polys<'a>(
    arena: &mut SecretArena<'a>,
    count: usize,
) -> Result<&'a mut [MlDsaPoly], Error> {
    let polys = arena.alloc_slice_zeroed::<MlDsaPoly>(count, 64)?;
    arena.alloc_aligned(64, 64)?;
    Ok(polys)
}

fn pack_sig<P: MlDsaParams>(
    sig_out: &mut [u8],
    c_tilde: &[u8],
    z: &[MlDsaPoly],
    hints: &[u8],
    ops: &MlDsaOps,
) {
    let polyz_bytes = P::GAMMA1.polyz_bytes();
    sig_out[..P::C_TILDE_BYTES].copy_from_slice(c_tilde);
    let mut off = P::C_TILDE_BYTES;
    for poly in &z[..P::L] {
        match P::GAMMA1 {
            Gamma1::Bits17 => ops.polyz17_pack(&mut sig_out[off..], poly),
            Gamma1::Bits19 => ops.polyz19_pack(&mut sig_out[off..], poly),
        }
        off += polyz_bytes;
    }
    let h_out = &mut sig_out[off..off + P::OMEGA + P::K];
    h_out.fill(0);
    // `try_response` guarantees total hints <= `P::OMEGA` (<= 80), so `hint_pos` fits in `u8`.
    let mut hint_pos = 0u8;
    for i in 0..P::K {
        for (idx, &hint) in (0u8..=u8::MAX).zip(&hints[i * MLDSA_N..(i + 1) * MLDSA_N]) {
            if hint != 0 {
                h_out[usize::from(hint_pos)] = idx;
                hint_pos += 1;
            }
        }
        h_out[P::OMEGA + i] = hint_pos;
    }
}

impl<'a> MlDsaSignOpts<'a> {
    #[inline]
    #[must_use]
    pub const fn hedged(rnd32: &'a [u8; MLDSA_RAND_BYTES]) -> Self {
        Self {
            mode: MlDsaSignMode::Hedged(rnd32),
            fault_check: SignFaultCheck::None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn deterministic() -> Self {
        Self {
            mode: MlDsaSignMode::Deterministic,
            fault_check: SignFaultCheck::None,
        }
    }

    /// Self-verifies the generated signature before release, returning [`Error::Internal`] on fault.
    #[inline]
    #[must_use]
    pub const fn checked(mut self) -> Self {
        self.fault_check = SignFaultCheck::SelfVerify;
        self
    }

    #[inline]
    #[must_use]
    fn rnd_bytes(&self) -> &[u8; MLDSA_RAND_BYTES] {
        match self.mode {
            MlDsaSignMode::Hedged(rnd) => rnd,
            MlDsaSignMode::Deterministic => &[0u8; MLDSA_RAND_BYTES],
        }
    }
}

impl<P: MlDsaParams> MlDsaSigner<P> {
    fn try_response(
        &self,
        y_cur: &[MlDsaPoly],
        pos: &ChallengePos,
        scratch: &mut ResponseScratch<'_>,
        ops: &MlDsaOps,
    ) -> bool {
        let pos_plus = &pos.plus[..pos.n_plus];
        let pos_minus = &pos.minus[..pos.n_minus];
        let s1_dbl = self.s1_dbl.as_ref();
        let s2_dbl = self.s2_dbl.as_ref();
        let t0_hat = self.t0_hat.as_ref();
        let eta = P::ETA.value_u32();
        let gamma1 = P::GAMMA1.value();
        let gamma2 = P::GAMMA2.value();

        let mut reject = 0i32;
        for j in 0..P::L {
            reject |= ops.sparse_cs_add_check(
                &mut scratch.z[j],
                &y_cur[j],
                &s1_dbl[j],
                pos_plus,
                pos_minus,
                eta,
                gamma1 - P::BETA,
            );
        }
        if crate::ct::declassify_bool(reject != 0) {
            return false;
        }

        for i in 0..P::K {
            reject |= ops.sparse_cs_sub_check(
                &mut scratch.w0[i],
                &s2_dbl[i],
                pos_plus,
                pos_minus,
                eta,
                gamma2 - P::BETA,
            );
        }
        if crate::ct::declassify_bool(reject != 0) {
            return false;
        }

        ops.ntt(scratch.cp);
        let mut hint_count = 0u32;
        for i in 0..P::K {
            ops.pointwise(scratch.tmp, scratch.cp, &t0_hat[i]);
            ops.invntt(scratch.tmp);
            ops.poly_reduce(scratch.tmp);
            reject |= ops.chknorm(scratch.tmp, gamma2);
            hint_count += ops.make_hint_add(
                &mut scratch.hints[i * MLDSA_N..(i + 1) * MLDSA_N],
                &scratch.w0[i],
                scratch.tmp,
                &scratch.w1[i],
                gamma2,
            );
        }
        let omega_limit = u64::try_from(P::OMEGA + 1).expect("invariant: OMEGA < MLDSA_N");
        let over_omega = !lt_mask_u64(u64::from(hint_count), omega_limit);
        let bad_mask = nonzero_mask_u64(u64::from(reject.cast_unsigned())) | over_omega;
        crate::ct::declassify_bool((value_barrier_u64(bad_mask) & 1) == 0)
    }

    /// Caller must hold `DitGuard` and guard `sig_out` with `WipeOnErr`.
    fn sign_mu_inner(
        &self,
        sig_out: &mut [u8],
        mu: &[u8; MLDSA_MU_BYTES],
        rnd32: &[u8; MLDSA_RAND_BYTES],
        fault_check: SignFaultCheck,
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let ops = arch::mldsa_ops().ok_or(Error::UnsupportedCpu)?;
        let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
        let k = P::K;
        let l = P::L;
        let l_u16 = u16::try_from(l).expect("invariant: L <= MLDSA_MAX_L");
        let polyw1_bytes = P::GAMMA2.polyw1_bytes();

        ws.secret_scope(|arena| -> Result<(), Error> {
            arena.sub_arena(|sub| -> Result<(), Error> {
                let y_a = alloc_staggered_polys(sub, l)?;
                let y_b = alloc_staggered_polys(sub, l)?;
                let y_hat = alloc_staggered_polys(sub, l)?;
                let z = alloc_staggered_polys(sub, l)?;
                let w1 = alloc_staggered_polys(sub, k)?;
                let w0 = sub.alloc_slice_zeroed::<MlDsaPoly>(k, 64)?;
                let cp = sub.alloc_zeroed::<MlDsaPoly>(64)?;
                let tmp = sub.alloc_zeroed::<MlDsaPoly>(64)?;
                let w1_buf = sub.alloc_aligned(k * polyw1_bytes, 64)?;
                let hints = sub.alloc_aligned(k * MLDSA_N, 64)?;

                let mut rho_double_prime = SecretBuf::<64>::zeroed();
                {
                    let mut rho_seed_buf = SecretBuf::<128>::zeroed();
                    rho_seed_buf[0..32].copy_from_slice(&self.key);
                    rho_seed_buf[32..64].copy_from_slice(rnd32);
                    rho_seed_buf[64..128].copy_from_slice(mu);
                    oneshot_with_ops(
                        kops,
                        SHAKE256_RATE,
                        SHAKE_DOMAIN_SEP,
                        rho_seed_buf.as_ref(),
                        rho_double_prime.as_mut(),
                    );
                }

                let mut c_tilde = SecretBuf::<64>::zeroed();
                let mut y_cur: &mut [MlDsaPoly] = y_a;
                let mut y_nxt: &mut [MlDsaPoly] = y_b;
                let mut kappa = 0u16;
                let mut y_ready = false;

                let a_mat = self.a_hat.as_ref();

                loop {
                    if !y_ready {
                        if kappa > u16::MAX - l_u16 {
                            return Err(Error::Internal);
                        }
                        expand_mask_vec::<P>(
                            y_cur,
                            rho_double_prime.as_array(),
                            kappa,
                            ops,
                            Some(sub),
                        )?;
                    }
                    kappa = kappa.wrapping_add(l_u16);

                    for j in 0..l {
                        y_hat[j] = y_cur[j];
                        ops.ntt(&mut y_hat[j]);
                    }
                    let mut sp = ops
                        .invntt_keccak_fn
                        .is_some()
                        .then(|| ChallengeSponge::new(mu, kops));

                    for i in 0..k {
                        let w1_row = &mut w1_buf[i * polyw1_bytes..(i + 1) * polyw1_bytes];
                        ops.dot(tmp, &a_mat[i * l..(i + 1) * l], y_hat, l);
                        if let Some(sponge) = sp.as_mut()
                            && sponge.pending_perm
                            && ops.invntt_keccak(tmp, &mut sponge.state)
                        {
                            sponge.pending_perm = false;
                        } else {
                            ops.invntt(tmp);
                        }
                        match P::GAMMA2 {
                            Gamma2::Div88 => {
                                ops.decompose_pack_w1_g95232(&mut w0[i], &mut w1[i], w1_row, tmp);
                            }
                            Gamma2::Div32 => {
                                ops.decompose_pack_w1_g261888(&mut w0[i], &mut w1[i], w1_row, tmp);
                            }
                        }
                        if let Some(sponge) = sp.as_mut() {
                            sponge.feed(w1_row);
                        }
                    }

                    let mut next_ready = false;
                    if let Some(sponge) = sp {
                        sponge.finish(&mut c_tilde[..P::C_TILDE_BYTES]);
                    } else if l > 4 && kappa <= u16::MAX - l_u16 {
                        // `l = 5, 7` leave idle SIMD lanes for piggybacking `c_tilde`; `l = 4` fills x4.
                        expand_mask_vec_with_challenge::<P>(
                            y_nxt,
                            rho_double_prime.as_array(),
                            kappa,
                            ChallengeInputs {
                                c_tilde: &mut c_tilde[..P::C_TILDE_BYTES],
                                mu,
                                w1_buf,
                            },
                            ops,
                            Some(sub),
                        )?;
                        next_ready = true;
                    } else {
                        hash_challenge(&mut c_tilde[..P::C_TILDE_BYTES], mu, w1_buf, kops);
                    }

                    // `c_tilde` is emitted in the signature; FIPS 204 SampleInBall branches on it.
                    crate::ct::ctgrind_declassify(&c_tilde[..P::C_TILDE_BYTES]);
                    sample_in_ball(cp, &c_tilde[..P::C_TILDE_BYTES], P::TAU, kops);
                    let pos = split_challenge(cp);

                    let mut scratch = ResponseScratch {
                        z,
                        w0,
                        w1,
                        cp,
                        tmp,
                        hints,
                    };
                    if self.try_response(y_cur, &pos, &mut scratch, ops) {
                        break;
                    }
                    if next_ready {
                        core::mem::swap(&mut y_cur, &mut y_nxt);
                    }
                    y_ready = next_ready;
                }

                // The accepted hint vector is public output of the signature.
                crate::ct::ctgrind_declassify(hints);
                pack_sig::<P>(sig_out, &c_tilde[..P::C_TILDE_BYTES], z, hints, ops);
                Ok(())
            })?;

            if fault_check == SignFaultCheck::SelfVerify {
                crate::ct::ctgrind_declassify(sig_out);
                let verifier_view = VerifierView {
                    rho: &self.rho,
                    t1_hat: self.t1_hat.as_ref(),
                    a_hat: Some(self.a_hat.as_ref()),
                };
                verify_mu_core::<P>(&verifier_view, sig_out, mu, ops, kops, arena.as_public())
                    .map_err(|_| Error::Internal)?;
            }
            Ok(())
        })
    }

    pub fn sign(
        &self,
        sig_out: &mut [u8],
        msg: &[u8],
        ctx: &[u8],
        opts: MlDsaSignOpts<'_>,
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let mut sig_guard = WipeOnErr::new(sig_out);
        if sig_guard.len() != P::SIG_BYTES {
            return Err(Error::InvalidInput);
        }
        let _dit = DitGuard::enter();
        let mut mu = SecretBuf::<MLDSA_MU_BYTES>::zeroed();
        compute_mu_oneshot(mu.as_array_mut(), &self.tr, msg, ctx)?;
        self.sign_mu_inner(
            &mut sig_guard,
            mu.as_array(),
            opts.rnd_bytes(),
            opts.fault_check,
            ws,
        )?;
        sig_guard.commit();
        Ok(())
    }

    pub fn sign_mu(
        &self,
        sig_out: &mut [u8],
        mu: &[u8; MLDSA_MU_BYTES],
        opts: MlDsaSignOpts<'_>,
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let mut sig_guard = WipeOnErr::new(sig_out);
        if sig_guard.len() != P::SIG_BYTES {
            return Err(Error::InvalidInput);
        }
        let _dit = DitGuard::enter();
        self.sign_mu_inner(&mut sig_guard, mu, opts.rnd_bytes(), opts.fault_check, ws)?;
        sig_guard.commit();
        Ok(())
    }
}
