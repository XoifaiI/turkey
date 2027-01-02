#![deny(unsafe_code)]

mod keygen;
mod params;
mod pke;
mod sample;

use core::marker::PhantomData;

use crate::arch::{self, DitGuard, MlKemPoly};
use crate::ct::{SecretBuf, WipeOnErr, verify_tag_eq};
use crate::error::Error;
use crate::keccak::sample::hash_pair_136;
use crate::keccak::{
    SHA3_256_RATE, SHA3_512_RATE, SHA3_DOMAIN_SEP, SHAKE_DOMAIN_SEP, oneshot_with_ops,
};
use crate::ws::Workspace;

use self::keygen::{KeygenTarget, decode_dk_checked, decode_t_hat, keygen_inner, split_dk};
use self::params::MLKEM_POLYBYTES;
use self::pke::{DkView, EkView, decaps_ops, encaps_ops};
use self::sample::{EkHashTarget, JTarget, sample_a_with_ek_hash, sample_a_with_ek_hash_and_j};

pub use self::keygen::{MlKemDk, MlKemEk};
pub use self::params::{
    MLKEM_RAND_BYTES, MLKEM_SEED_BYTES, MLKEM_SS_BYTES, MLKEM_WS_BYTES, MLKEM512_CT_BYTES,
    MLKEM512_DK_BYTES, MLKEM512_EK_BYTES, MLKEM768_CT_BYTES, MLKEM768_DK_BYTES, MLKEM768_EK_BYTES,
    MLKEM1024_CT_BYTES, MLKEM1024_DK_BYTES, MLKEM1024_EK_BYTES, MlKem512, MlKem512Dk, MlKem512Ek,
    MlKem512Params, MlKem768, MlKem768Dk, MlKem768Ek, MlKem768Params, MlKem1024, MlKem1024Dk,
    MlKem1024Ek, MlKem1024Params, MlKemParams,
};

// Workspace headroom reserved for CBD noise + Keccak batch buffers alongside cached `A_hat^T`.
const ENCAPS_MATRIX_HEADROOM: usize = 9984;
// Workspace headroom reserved for decaps FO re-encryption scratch alongside cached `A_hat^T`.
const DECAPS_MATRIX_HEADROOM: usize = 12_032;

pub struct MlKem<P: MlKemParams>(PhantomData<P>);

pub(super) enum EkInput<'a, P: MlKemParams> {
    Raw(&'a [u8]),
    Prepared(&'a MlKemEk<P>),
}

pub(super) enum DkInput<'a, P: MlKemParams> {
    Raw(&'a [u8]),
    Prepared(&'a MlKemDk<P>),
}

impl<P: MlKemParams> Clone for DkInput<'_, P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: MlKemParams> Copy for DkInput<'_, P> {}

/// Caller must already hold `DitGuard`.
#[inline]
pub(super) fn sha3_256_inner(data: &[u8], out: &mut [u8; 32]) -> Result<(), Error> {
    let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
    oneshot_with_ops(kops, SHA3_256_RATE, SHA3_DOMAIN_SEP, data, out);
    Ok(())
}

/// Caller must already hold `DitGuard`.
#[inline]
pub(super) fn sha3_512_inner(data: &[u8], out: &mut [u8; 64]) -> Result<(), Error> {
    let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
    oneshot_with_ops(kops, SHA3_512_RATE, SHA3_DOMAIN_SEP, data, out);
    Ok(())
}

/// Caller must hold `DitGuard`, have validated lengths, and guard outputs with `WipeOnErr`.
pub(super) fn encaps_inner<P: MlKemParams>(
    ek_input: EkInput<'_, P>,
    ct_out: &mut [u8],
    ss_out: &mut [u8; MLKEM_SS_BYTES],
    rand32: &[u8; MLKEM_RAND_BYTES],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    debug_assert_eq!(ct_out.len(), P::CT_BYTES);
    let ops = arch::mlkem_ops().ok_or(Error::UnsupportedCpu)?;

    ws.secret_scope(|arena| -> Result<(), Error> {
        match ek_input {
            EkInput::Prepared(ek) => {
                let view = ek.as_view();
                encaps_ops::<P>(&view, ct_out, ss_out, rand32, ops, arena)
            }
            EkInput::Raw(ek_bytes) => {
                debug_assert_eq!(ek_bytes.len(), P::EK_BYTES);
                let t_hat = arena.alloc_slice_scratch::<MlKemPoly>(P::K, 64)?;
                decode_t_hat::<P>(t_hat, ek_bytes, ops)?;

                let rho: &[u8; 32] = ek_bytes[P::K * MLKEM_POLYBYTES..P::K * MLKEM_POLYBYTES + 32]
                    .try_into()
                    .expect("invariant: ek_bytes ends with 32-byte rho");
                let a_bytes = P::K * P::K * core::mem::size_of::<MlKemPoly>();
                let a_hat_t = if arena.remaining() >= a_bytes + ENCAPS_MATRIX_HEADROOM {
                    arena.alloc_slice_scratch::<MlKemPoly>(P::K * P::K, 64).ok()
                } else {
                    None
                };
                let mut ek_hash = [0u8; 32];
                let a_ref = if let Some(a_mat) = a_hat_t {
                    sample_a_with_ek_hash(
                        a_mat,
                        P::K,
                        rho,
                        EkHashTarget {
                            ek_hash_out: &mut ek_hash,
                            ek_bytes,
                        },
                        ops,
                        Some(arena.as_public()),
                    )?;
                    Some(&*a_mat)
                } else {
                    sha3_256_inner(ek_bytes, &mut ek_hash)?;
                    None
                };
                let view = EkView {
                    rho,
                    ek_hash: &ek_hash,
                    t_hat,
                    a_hat_t: a_ref,
                };
                encaps_ops::<P>(&view, ct_out, ss_out, rand32, ops, arena)
            }
        }
    })
}

pub(super) fn encaps_entry<P: MlKemParams>(
    ek_input: EkInput<'_, P>,
    ct_out: &mut [u8],
    ss_out: &mut [u8; MLKEM_SS_BYTES],
    rand32: &[u8; MLKEM_RAND_BYTES],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let mut ct_guard = WipeOnErr::new(ct_out);
    let mut ss_guard = WipeOnErr::new(&mut ss_out[..]);
    if ct_guard.len() != P::CT_BYTES {
        return Err(Error::InvalidInput);
    }
    if let EkInput::Raw(bytes) = ek_input
        && bytes.len() != P::EK_BYTES
    {
        return Err(Error::InvalidInput);
    }
    let _dit = DitGuard::enter();
    let ss_arr: &mut [u8; MLKEM_SS_BYTES] = (&mut *ss_guard)
        .try_into()
        .expect("invariant: ss_out is 32 bytes");
    encaps_inner::<P>(ek_input, &mut ct_guard, ss_arr, rand32, ws)?;
    ct_guard.commit();
    ss_guard.commit();
    Ok(())
}

/// Caller must hold `DitGuard`, have validated lengths, and guard `ss_out` with `WipeOnErr`.
pub(super) fn decaps_inner<P: MlKemParams>(
    dk_input: DkInput<'_, P>,
    ss_out: &mut [u8; MLKEM_SS_BYTES],
    ct: &[u8],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    debug_assert_eq!(ct.len(), P::CT_BYTES);
    let ops = arch::mlkem_ops().ok_or(Error::UnsupportedCpu)?;

    ws.secret_scope(|arena| -> Result<(), Error> {
        match dk_input {
            DkInput::Prepared(dk) => {
                let view = dk.as_view();
                decaps_ops::<P>(&view, ss_out, ct, None, ops, arena)
            }
            DkInput::Raw(dk_bytes) => {
                debug_assert_eq!(dk_bytes.len(), P::DK_BYTES);
                let parts = split_dk::<P>(dk_bytes);
                let t_hat = arena.alloc_slice_scratch::<MlKemPoly>(P::K, 64)?;
                let s_hat = arena.alloc_slice_scratch::<MlKemPoly>(P::K, 64)?;

                let a_bytes = P::K * P::K * core::mem::size_of::<MlKemPoly>();
                let a_hat_t = if arena.remaining() >= a_bytes + DECAPS_MATRIX_HEADROOM {
                    arena.alloc_slice_scratch::<MlKemPoly>(P::K * P::K, 64).ok()
                } else {
                    None
                };

                let mut computed_h = [0u8; 32];
                let mut k_bar = SecretBuf::<32>::zeroed();
                let a_ref = if let Some(a_mat) = a_hat_t {
                    sample_a_with_ek_hash_and_j(
                        a_mat,
                        P::K,
                        parts.rho,
                        EkHashTarget {
                            ek_hash_out: &mut computed_h,
                            ek_bytes: parts.ek_bytes,
                        },
                        JTarget {
                            k_bar_out: k_bar.as_array_mut(),
                            z_prefix: parts.z,
                            ct_bytes: ct,
                        },
                        ops,
                        Some(arena),
                    )?;
                    Some(&*a_mat)
                } else {
                    hash_pair_136(
                        &mut computed_h,
                        SHA3_DOMAIN_SEP,
                        parts.ek_bytes,
                        k_bar.as_array_mut(),
                        SHAKE_DOMAIN_SEP,
                        parts.z,
                        ct,
                    )?;
                    None
                };
                decode_dk_checked::<P>(s_hat, t_hat, &parts, &computed_h, ops)?;
                let view = DkView {
                    rho: parts.rho,
                    ek_hash: &computed_h,
                    z: parts.z,
                    s_hat,
                    t_hat,
                    a_hat_t: a_ref,
                };
                decaps_ops::<P>(&view, ss_out, ct, Some(k_bar.as_array()), ops, arena)
            }
        }
    })
}

pub(super) fn decaps_entry<P: MlKemParams>(
    dk_input: DkInput<'_, P>,
    ss_out: &mut [u8; MLKEM_SS_BYTES],
    ct: &[u8],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let mut ss_guard = WipeOnErr::new(&mut ss_out[..]);
    if ct.len() != P::CT_BYTES {
        return Err(Error::InvalidInput);
    }
    if let DkInput::Raw(bytes) = dk_input
        && bytes.len() != P::DK_BYTES
    {
        return Err(Error::InvalidInput);
    }
    let _dit = DitGuard::enter();
    let ss_arr: &mut [u8; MLKEM_SS_BYTES] = (&mut *ss_guard)
        .try_into()
        .expect("invariant: ss_out is 32 bytes");
    decaps_inner::<P>(dk_input, ss_arr, ct, ws)?;
    ss_guard.commit();
    Ok(())
}

pub(super) fn decaps_checked_entry<P: MlKemParams>(
    dk_input: DkInput<'_, P>,
    ss_out: &mut [u8; MLKEM_SS_BYTES],
    ct: &[u8],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let mut ss_guard = WipeOnErr::new(&mut ss_out[..]);
    if ct.len() != P::CT_BYTES {
        return Err(Error::InvalidInput);
    }
    if let DkInput::Raw(bytes) = dk_input
        && bytes.len() != P::DK_BYTES
    {
        return Err(Error::InvalidInput);
    }
    let _dit = DitGuard::enter();
    let mut ss1 = SecretBuf::<MLKEM_SS_BYTES>::zeroed();
    let mut ss2 = SecretBuf::<MLKEM_SS_BYTES>::zeroed();
    decaps_inner::<P>(dk_input, ss1.as_array_mut(), ct, ws)?;
    decaps_inner::<P>(dk_input, ss2.as_array_mut(), ct, ws)?;
    if !verify_tag_eq(ss1.as_array(), ss2.as_array()) {
        return Err(Error::Internal);
    }
    ss_guard.copy_from_slice(ss1.as_array());
    ss_guard.commit();
    Ok(())
}

impl<P: MlKemParams> MlKem<P> {
    pub(crate) fn keygen_from_seed_inner(
        ek_out: &mut [u8],
        dk_out: Option<&mut [u8]>,
        seed64: &[u8; MLKEM_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        debug_assert_eq!(ek_out.len(), P::EK_BYTES);
        debug_assert!(dk_out.as_ref().is_none_or(|d| d.len() == P::DK_BYTES));
        keygen_inner::<P>(KeygenTarget::Encoded { ek_out, dk_out }, seed64, ws)
    }

    pub(crate) fn encaps_inner(
        ct_out: &mut [u8],
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        ek_bytes: &[u8],
        rand32: &[u8; MLKEM_RAND_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        encaps_inner::<P>(EkInput::Raw(ek_bytes), ct_out, ss_out, rand32, ws)
    }

    pub(crate) fn decaps_inner(
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        dk_bytes: &[u8],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_inner::<P>(DkInput::Raw(dk_bytes), ss_out, ct, ws)
    }

    pub fn keygen_from_seed(
        ek_out: &mut [u8],
        dk_out: Option<&mut [u8]>,
        seed64: &[u8; MLKEM_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let mut ek_guard = WipeOnErr::new(ek_out);
        let mut dk_guard = dk_out.map(WipeOnErr::new);
        if ek_guard.len() != P::EK_BYTES
            || dk_guard.as_ref().is_some_and(|d| d.len() != P::DK_BYTES)
        {
            return Err(Error::InvalidInput);
        }
        let _dit = DitGuard::enter();
        keygen_inner::<P>(
            KeygenTarget::Encoded {
                ek_out: &mut ek_guard,
                dk_out: dk_guard.as_deref_mut(),
            },
            seed64,
            ws,
        )?;
        ek_guard.commit();
        if let Some(d) = dk_guard {
            d.commit();
        }
        Ok(())
    }

    pub fn encaps(
        ct_out: &mut [u8],
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        ek_bytes: &[u8],
        rand32: &[u8; MLKEM_RAND_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        encaps_entry::<P>(EkInput::Raw(ek_bytes), ct_out, ss_out, rand32, ws)
    }

    pub fn decaps(
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        dk_bytes: &[u8],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_entry::<P>(DkInput::Raw(dk_bytes), ss_out, ct, ws)
    }

    /// Decapsulates twice and compares both outputs in constant time, returning [`Error::Internal`] on mismatch.
    pub fn decaps_checked(
        ss_out: &mut [u8; MLKEM_SS_BYTES],
        dk_bytes: &[u8],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_checked_entry::<P>(DkInput::Raw(dk_bytes), ss_out, ct, ws)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, set_cap_mask};
    use crate::keccak::Shake256;

    fn test_variant<P: MlKemParams>() {
        let _guard = CapMaskGuard::new();

        let mut seed = [0u8; MLKEM_SEED_BYTES];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap().wrapping_mul(11).wrapping_add(7);
        }
        let mut rand = [0u8; MLKEM_RAND_BYTES];
        for (i, b) in rand.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap().wrapping_mul(29).wrapping_add(3);
        }

        let mut seen = std::vec::Vec::new();
        let mut masks = std::vec::Vec::new();
        for &m in crate::cpu::TEST_TIER_MASKS {
            let eff = set_cap_mask(m);
            if !seen.contains(&eff) {
                seen.push(eff);
                masks.push(m);
            }
        }
        set_cap_mask(u64::MAX);

        let mut ref_ek = std::vec![0u8; P::EK_BYTES];
        let mut ref_dk = std::vec![0u8; P::DK_BYTES];
        let mut ref_ct = std::vec![0u8; P::CT_BYTES];
        let mut ref_ss = [0u8; MLKEM_SS_BYTES];

        let mut ws_buf = std::vec![0u8; MLKEM_WS_BYTES];

        for (t_idx, mask) in masks.iter().enumerate() {
            set_cap_mask(*mask);
            let mut ws = Workspace::new(&mut ws_buf);

            let mut ek = std::vec![0u8; P::EK_BYTES];
            let mut dk = std::vec![0u8; P::DK_BYTES];
            MlKem::<P>::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).unwrap();

            let mut ct = std::vec![0u8; P::CT_BYTES];
            let mut ss_enc = [0u8; MLKEM_SS_BYTES];
            MlKem::<P>::encaps(&mut ct, &mut ss_enc, &ek, &rand, &mut ws).unwrap();

            let mut ss_dec = [0u8; MLKEM_SS_BYTES];
            MlKem::<P>::decaps(&mut ss_dec, &dk, &ct, &mut ws).unwrap();
            assert_eq!(ss_enc, ss_dec);

            let ek_p = MlKemEk::<P>::new(&ek, &mut ws).unwrap();
            let dk_p = MlKemDk::<P>::from_seed(&seed, &mut ws).unwrap();
            let dk_e = MlKemDk::<P>::from_expanded(&dk, &mut ws).unwrap();
            let mut ct_p = std::vec![0u8; P::CT_BYTES];
            let mut ss_p = [0u8; MLKEM_SS_BYTES];
            ek_p.encaps(&mut ct_p, &mut ss_p, &rand, &mut ws).unwrap();
            assert_eq!(ct_p, ct);
            assert_eq!(ss_p, ss_enc);

            let mut ss_dp = [0u8; MLKEM_SS_BYTES];
            dk_p.decaps(&mut ss_dp, &ct, &mut ws).unwrap();
            assert_eq!(ss_dp, ss_enc);
            let mut ss_de = [0u8; MLKEM_SS_BYTES];
            dk_e.decaps(&mut ss_de, &ct, &mut ws).unwrap();
            assert_eq!(ss_de, ss_enc);

            let mut bad_ct = ct.clone();
            bad_ct[0] ^= 0x01;
            let mut ss_bad = [0u8; MLKEM_SS_BYTES];
            dk_p.decaps(&mut ss_bad, &bad_ct, &mut ws).unwrap();
            let mut sh = Shake256::new().unwrap();
            sh.update(&seed[32..64]);
            sh.update(&bad_ct);
            let mut expected_rej = [0u8; 32];
            sh.finalize_xof().read(&mut expected_rej);
            assert_eq!(ss_bad, expected_rej);

            if t_idx == 0 {
                ref_ek.copy_from_slice(&ek);
                ref_dk.copy_from_slice(&dk);
                ref_ct.copy_from_slice(&ct);
                ref_ss = ss_enc;
            } else {
                assert_eq!(ek, ref_ek);
                assert_eq!(dk, ref_dk);
                assert_eq!(ct, ref_ct);
                assert_eq!(ss_enc, ref_ss);
            }

            let mut bad_dk = dk.clone();
            bad_dk[P::DK_BYTES - 33] ^= 1;
            assert!(matches!(
                MlKemDk::<P>::from_expanded(&bad_dk, &mut ws),
                Err(Error::InvalidKey)
            ));
        }

        set_cap_mask(u64::MAX);
    }

    #[test]
    fn mlkem512_roundtrip_and_tiers() {
        test_variant::<MlKem512Params>();
    }

    #[test]
    fn mlkem768_roundtrip_and_tiers() {
        test_variant::<MlKem768Params>();
    }

    #[test]
    fn mlkem1024_roundtrip_and_tiers() {
        test_variant::<MlKem1024Params>();
    }
}
