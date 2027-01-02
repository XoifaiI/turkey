use crate::arch::{MlKemOps, MlKemPoly};
use crate::ct::{SecretBuf, ct_diff_bytes, ct_select_bytes_inner, nonzero_mask_u64};
use crate::error::Error;
use crate::ws::SecretArena;

use super::params::{
    CiphertextShape, MLKEM_MAX_NOISE_POLYS, MLKEM_RAND_BYTES, MLKEM_SS_BYTES, MlKemParams,
};
use super::sample::{
    JSponge, JTarget, MatrixOrder, MatrixRowsSpec, NoiseTargets, sample_a_rows, sample_noise_with_j,
};

pub(super) struct EkView<'a> {
    pub(super) rho: &'a [u8; 32],
    pub(super) ek_hash: &'a [u8; 32],
    pub(super) t_hat: &'a [MlKemPoly],
    pub(super) a_hat_t: Option<&'a [MlKemPoly]>,
}

pub(super) struct DkView<'a> {
    pub(super) rho: &'a [u8; 32],
    pub(super) ek_hash: &'a [u8; 32],
    pub(super) z: &'a [u8; 32],
    pub(super) s_hat: &'a [MlKemPoly],
    pub(super) t_hat: &'a [MlKemPoly],
    pub(super) a_hat_t: Option<&'a [MlKemPoly]>,
}

enum JSchedule<'a, 'b> {
    None,
    Piggyback(JTarget<'a>),
    Interleaved(&'a mut JSponge<'b>),
}

fn encrypt_matvec<P: MlKemParams>(
    u: &mut [MlKemPoly],
    v: &mut MlKemPoly,
    ek: &EkView<'_>,
    y_hat: &[MlKemPoly],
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
                    order: MatrixOrder::Transposed,
                },
                ek.rho,
                ops,
                Some(sub.as_public()),
            )?;
            if rows == k {
                ops.matvec_dot(u, Some(v), a_rows, Some(ek.t_hat), y_hat, k);
            } else {
                ops.dot(&mut u[row], &a_rows[..k], y_hat, k);
                ops.dot(&mut u[row + 1], &a_rows[k..2 * k], y_hat, k);
            }
            row += rows;
        }
        if rows != k {
            ops.dot(v, ek.t_hat, y_hat, k);
        }
        Ok(())
    })
}

fn pke_encrypt<P: MlKemParams>(
    ct_out: &mut [u8],
    ek: &EkView<'_>,
    msg: &[u8; 32],
    coins: &[u8; 32],
    j_sched: JSchedule<'_, '_>,
    ops: &MlKemOps,
    arena: &mut SecretArena<'_>,
) -> Result<(), Error> {
    let k = P::K;
    let (j_target, mut jsp) = match j_sched {
        JSchedule::None => (None, None),
        JSchedule::Piggyback(t) => (Some(t), None),
        JSchedule::Interleaved(sp) => (None, Some(sp)),
    };
    arena.sub_arena(|sub| {
        let y_hat = sub.alloc_slice_scratch::<MlKemPoly>(k, 64)?;
        // +64B stagger breaks 4K aliasing across polynomial vectors.
        sub.alloc_aligned(64, 64)?;
        let e1 = sub.alloc_slice_scratch::<MlKemPoly>(k, 64)?;
        sub.alloc_aligned(64, 64)?;
        let e2 = sub.alloc_scratch::<MlKemPoly>(64)?;
        let u = sub.alloc_slice_scratch::<MlKemPoly>(k, 64)?;
        sub.alloc_aligned(64, 64)?;
        let v = sub.alloc_scratch::<MlKemPoly>(64)?;

        {
            let mut nonces = [0u8; MLKEM_MAX_NOISE_POLYS];
            let mut etas = [P::ETA2; MLKEM_MAX_NOISE_POLYS];
            for i in 0..k {
                let i_u8 = u8::try_from(i).expect("invariant: i < MLKEM_MAX_K");
                nonces[i] = i_u8;
                etas[i] = P::ETA1;
                nonces[k + i] = P::K_U8 + i_u8;
            }
            nonces[2 * k] = 2 * P::K_U8;

            let count = 2 * k + 1;
            sample_noise_with_j(
                NoiseTargets {
                    primary: y_hat,
                    secondary: e1,
                    scalar: Some(e2),
                },
                &nonces[..count],
                &etas[..count],
                coins,
                j_target,
                ops,
                Some(sub),
            )?;
        }

        for poly in y_hat.iter_mut() {
            if let Some(sp) = jsp.as_deref_mut()
                && sp.xor_next()
                && ops.ntt_reduce_keccak(poly, &mut sp.state)
            {
                continue;
            }
            ops.ntt(poly);
            ops.poly_reduce(poly);
        }

        if let Some(a_hat_t) = ek.a_hat_t {
            ops.matvec_dot(u, Some(v), a_hat_t, Some(ek.t_hat), y_hat, k);
        } else {
            encrypt_matvec::<P>(u, v, ek, y_hat, ops, sub)?;
        }

        match P::CT_SHAPE {
            CiphertextShape::D10D4 => {
                for i in 0..k {
                    ops.invntt_add_compress_d10(&mut ct_out[i * 320..], &mut u[i], &e1[i]);
                }
                ops.invntt_add_msg_compress_d4(&mut ct_out[P::C1_BYTES..], v, e2, msg);
            }
            CiphertextShape::D11D5 => {
                for i in 0..k {
                    ops.invntt_add_compress_d11(&mut ct_out[i * 352..], &mut u[i], &e1[i]);
                }
                ops.invntt_add_msg_compress_d5(&mut ct_out[P::C1_BYTES..], v, e2, msg);
            }
        }
        Ok(())
    })
}

pub(super) fn encaps_ops<P: MlKemParams>(
    ek: &EkView<'_>,
    ct_out: &mut [u8],
    ss_out: &mut [u8; MLKEM_SS_BYTES],
    rand32: &[u8; MLKEM_RAND_BYTES],
    ops: &MlKemOps,
    arena: &mut SecretArena<'_>,
) -> Result<(), Error> {
    let mut buf = SecretBuf::<64>::zeroed();
    buf[..32].copy_from_slice(rand32);
    buf[32..].copy_from_slice(ek.ek_hash);

    let mut kr = SecretBuf::<64>::zeroed();
    super::sha3_512_inner(buf.as_ref(), kr.as_array_mut())?;
    let coins: &[u8; 32] = kr[32..64].try_into().expect("invariant: 64 >= 32");
    pke_encrypt::<P>(ct_out, ek, rand32, coins, JSchedule::None, ops, arena)?;
    ss_out.copy_from_slice(&kr[..32]);
    Ok(())
}

pub(super) fn decaps_ops<P: MlKemParams>(
    dk: &DkView<'_>,
    ss_out: &mut [u8; MLKEM_SS_BYTES],
    ct: &[u8],
    k_bar_in: Option<&[u8; 32]>,
    ops: &MlKemOps,
    arena: &mut SecretArena<'_>,
) -> Result<(), Error> {
    let k = P::K;
    arena.sub_arena(|sub| {
        let ct_cmp = sub.alloc_aligned(P::CT_BYTES, 64)?;

        let mut jsp = if k_bar_in.is_none() && ops.ntt_reduce_keccak_fn.is_some() {
            Some(JSponge::new(dk.z, ct))
        } else {
            None
        };

        let mut buf = SecretBuf::<64>::zeroed();
        // Decrypt inside a sub-arena so its polynomials are reclaimed before re-encryption.
        sub.sub_arena(|dec| -> Result<(), Error> {
            let u = dec.alloc_slice_scratch::<MlKemPoly>(k, 64)?;
            let v = dec.alloc_scratch::<MlKemPoly>(64)?;
            let mp = dec.alloc_scratch::<MlKemPoly>(64)?;

            match P::CT_SHAPE {
                CiphertextShape::D10D4 => {
                    for (i, poly) in u.iter_mut().enumerate() {
                        ops.decompress_d10(poly, &ct[i * 320..]);
                    }
                    ops.decompress_d4(v, &ct[P::C1_BYTES..]);
                }
                CiphertextShape::D11D5 => {
                    for (i, poly) in u.iter_mut().enumerate() {
                        ops.decompress_d11(poly, &ct[i * 352..]);
                    }
                    ops.decompress_d5(v, &ct[P::C1_BYTES..]);
                }
            }

            for poly in u.iter_mut() {
                if let Some(sp) = jsp.as_mut()
                    && sp.xor_next()
                    && ops.ntt_reduce_keccak(poly, &mut sp.state)
                {
                    continue;
                }
                ops.ntt(poly);
                ops.poly_reduce(poly);
            }
            ops.dot(mp, dk.s_hat, u, k);
            let m_out: &mut [u8; 32] = (&mut buf[..32]).try_into().expect("invariant: 64 >= 32");
            ops.invntt_sub_tomsg(m_out, mp, v);
            Ok(())
        })?;

        buf[32..].copy_from_slice(dk.ek_hash);
        let mut kr = SecretBuf::<64>::zeroed();
        super::sha3_512_inner(buf.as_ref(), kr.as_array_mut())?;
        let m_prime: &[u8; 32] = buf[..32].try_into().expect("invariant: 64 >= 32");
        let coins: &[u8; 32] = kr[32..64].try_into().expect("invariant: 64 >= 32");

        let mut k_bar_local = SecretBuf::<32>::zeroed();
        let ek_view = EkView {
            rho: dk.rho,
            ek_hash: dk.ek_hash,
            t_hat: dk.t_hat,
            a_hat_t: dk.a_hat_t,
        };
        let j_sched = if let Some(sp) = jsp.as_mut() {
            JSchedule::Interleaved(sp)
        } else if k_bar_in.is_none() {
            JSchedule::Piggyback(JTarget {
                k_bar_out: k_bar_local.as_array_mut(),
                z_prefix: dk.z,
                ct_bytes: ct,
            })
        } else {
            JSchedule::None
        };
        pke_encrypt::<P>(ct_cmp, &ek_view, m_prime, coins, j_sched, ops, sub)?;

        let k_bar: &[u8; 32] = if let Some(sp) = jsp.as_mut() {
            sp.finish(k_bar_local.as_array_mut())?;
            k_bar_local.as_array()
        } else if let Some(kb) = k_bar_in {
            kb
        } else {
            k_bar_local.as_array()
        };

        let diff = ct_diff_bytes(&ct[..P::CT_BYTES], &ct_cmp[..P::CT_BYTES]);
        let match_mask = !nonzero_mask_u64(diff);
        ct_select_bytes_inner(ss_out, match_mask, &kr[..32], k_bar);
        Ok(())
    })
}
