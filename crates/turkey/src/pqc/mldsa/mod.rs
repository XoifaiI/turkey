#![deny(unsafe_code)]

mod keygen;
mod params;
mod sample;
mod sign;
mod verify;

use core::marker::PhantomData;

use crate::ct::WipeOnErr;
use crate::error::Error;
use crate::ws::Workspace;

use self::keygen::{KeygenTarget, keygen_core};
use self::verify::{VerifyKey, VerifyTarget, verify_entry};

pub use self::keygen::MlDsaSigner;
pub use self::params::{
    MLDSA_MAX_CONTEXT_BYTES, MLDSA_MU_BYTES, MLDSA_RAND_BYTES, MLDSA_SEED_BYTES, MLDSA_WS_BYTES,
    MLDSA44_PK_BYTES, MLDSA44_SIG_BYTES, MLDSA44_SK_BYTES, MLDSA65_PK_BYTES, MLDSA65_SIG_BYTES,
    MLDSA65_SK_BYTES, MLDSA87_PK_BYTES, MLDSA87_SIG_BYTES, MLDSA87_SK_BYTES, MlDsa44,
    MlDsa44Params, MlDsa44Signer, MlDsa44Verifier, MlDsa65, MlDsa65Params, MlDsa65Signer,
    MlDsa65Verifier, MlDsa87, MlDsa87Params, MlDsa87Signer, MlDsa87Verifier, MlDsaParams,
};
pub use self::sign::MlDsaSignOpts;
pub use self::verify::{MlDsaMu, MlDsaVerifier};

pub struct MlDsa<P: MlDsaParams>(PhantomData<P>);

impl<P: MlDsaParams> MlDsa<P> {
    pub fn keygen_from_seed(
        pk_out: &mut [u8],
        sk_out: Option<&mut [u8]>,
        seed32: &[u8; MLDSA_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let mut pk_guard = WipeOnErr::new(pk_out);
        let mut sk_guard = sk_out.map(WipeOnErr::new);
        if pk_guard.len() != P::PK_BYTES
            || sk_guard.as_ref().is_some_and(|s| s.len() != P::SK_BYTES)
        {
            return Err(Error::InvalidInput);
        }
        keygen_core::<P>(
            KeygenTarget::Bytes {
                pk: &mut pk_guard,
                sk: sk_guard.as_deref_mut(),
            },
            seed32,
            ws,
        )?;
        pk_guard.commit();
        if let Some(s) = sk_guard {
            s.commit();
        }
        Ok(())
    }

    pub fn mu_builder(pk_bytes: &[u8], ctx: &[u8]) -> Result<MlDsaMu, Error> {
        if pk_bytes.len() != P::PK_BYTES {
            return Err(Error::InvalidInput);
        }
        MlDsaMu::from_public_key(pk_bytes, ctx)
    }

    pub fn verify(
        pk_bytes: &[u8],
        sig: &[u8],
        msg: &[u8],
        ctx: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        verify_entry::<P>(
            VerifyKey::Raw(pk_bytes),
            sig,
            VerifyTarget::Msg { msg, ctx },
            ws,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_TIER_MASKS, set_cap_mask};

    fn test_variant<P: MlDsaParams>() {
        let _guard = CapMaskGuard::new();

        let seed = [0x5au8; MLDSA_SEED_BYTES];
        let rnd = [0x1bu8; MLDSA_RAND_BYTES];
        let msg = b"FIPS 204 ML-DSA verification message";
        let ctx = b"ctx-tag";

        let mut seen = std::vec::Vec::new();
        let mut masks = std::vec::Vec::new();
        for &m in TEST_TIER_MASKS {
            let eff = set_cap_mask(m);
            if !seen.contains(&eff) {
                seen.push(eff);
                masks.push(m);
            }
        }
        set_cap_mask(u64::MAX);

        let mut ref_pk = std::vec![0u8; P::PK_BYTES];
        let mut ref_sk = std::vec![0u8; P::SK_BYTES];
        let mut ref_sig_det = std::vec![0u8; P::SIG_BYTES];
        let mut ws_buf = std::vec![0u8; MLDSA_WS_BYTES];

        for (t_idx, mask) in masks.iter().enumerate() {
            set_cap_mask(*mask);
            let mut ws = Workspace::new(&mut ws_buf);

            let mut pk = std::vec![0u8; P::PK_BYTES];
            let mut sk = std::vec![0u8; P::SK_BYTES];
            MlDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws).unwrap();

            let signer_seed = MlDsaSigner::<P>::from_seed(&seed, &mut ws).unwrap();
            let signer_exp = MlDsaSigner::<P>::from_expanded(&sk, &mut ws).unwrap();
            let verifier = MlDsaVerifier::<P>::new(&pk, &mut ws).unwrap();

            let mut sig_det = std::vec![0u8; P::SIG_BYTES];
            let mut sig_exp = std::vec![0u8; P::SIG_BYTES];
            signer_seed
                .sign(
                    &mut sig_det,
                    msg,
                    ctx,
                    MlDsaSignOpts::deterministic(),
                    &mut ws,
                )
                .unwrap();
            signer_exp
                .sign(
                    &mut sig_exp,
                    msg,
                    ctx,
                    MlDsaSignOpts::deterministic(),
                    &mut ws,
                )
                .unwrap();
            assert_eq!(sig_det, sig_exp);

            MlDsa::<P>::verify(&pk, &sig_det, msg, ctx, &mut ws).unwrap();
            verifier.verify(&sig_det, msg, ctx, &mut ws).unwrap();

            let mut mu_b = signer_seed.mu_builder(ctx).unwrap();
            mu_b.update(&msg[..10]);
            mu_b.update(&msg[10..]);
            let mu = mu_b.finalize();
            let mut v_mu_b = verifier.mu_builder(ctx).unwrap();
            v_mu_b.update(msg);
            assert_eq!(v_mu_b.finalize(), mu);
            verifier.verify_mu(&sig_det, &mu, &mut ws).unwrap();

            let mut dirty_sig = std::vec![0x5au8; P::SIG_BYTES];
            assert_eq!(
                signer_seed.sign(
                    &mut dirty_sig,
                    msg,
                    &[0u8; 256],
                    MlDsaSignOpts::hedged(&rnd),
                    &mut ws
                ),
                Err(Error::InvalidInput)
            );
            assert!(dirty_sig.iter().all(|&b| b == 0));

            let mut sig_hedged = std::vec![0u8; P::SIG_BYTES];
            signer_seed
                .sign(
                    &mut sig_hedged,
                    msg,
                    ctx,
                    MlDsaSignOpts::hedged(&rnd).checked(),
                    &mut ws,
                )
                .unwrap();
            assert_ne!(sig_hedged, sig_det);
            verifier.verify(&sig_hedged, msg, ctx, &mut ws).unwrap();

            assert_eq!(
                verifier.verify(&sig_det, b"wrong", ctx, &mut ws),
                Err(Error::InvalidSignature)
            );
            assert_eq!(
                verifier.verify(&sig_det, msg, b"wrong-ctx", &mut ws),
                Err(Error::InvalidSignature)
            );
            let mut bad_sig = sig_det.clone();
            bad_sig[0] ^= 0x80;
            assert_eq!(
                verifier.verify(&bad_sig, msg, ctx, &mut ws),
                Err(Error::InvalidSignature)
            );

            let mut bad_sk = sk.clone();
            bad_sk[64] ^= 1;
            assert!(matches!(
                MlDsaSigner::<P>::from_expanded(&bad_sk, &mut ws),
                Err(Error::InvalidKey)
            ));

            if t_idx == 0 {
                ref_pk.copy_from_slice(&pk);
                ref_sk.copy_from_slice(&sk);
                ref_sig_det.copy_from_slice(&sig_det);
            } else {
                assert_eq!(pk, ref_pk);
                assert_eq!(sk, ref_sk);
                assert_eq!(sig_det, ref_sig_det);
            }
        }

        set_cap_mask(u64::MAX);
    }

    #[test]
    fn mldsa44_roundtrip_and_tiers() {
        test_variant::<MlDsa44Params>();
    }

    #[test]
    fn mldsa65_roundtrip_and_tiers() {
        test_variant::<MlDsa65Params>();
    }

    #[test]
    fn mldsa87_roundtrip_and_tiers() {
        test_variant::<MlDsa87Params>();
    }
}
