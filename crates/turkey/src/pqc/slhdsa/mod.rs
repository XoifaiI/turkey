#![deny(unsafe_code)]

mod hash;
mod keygen;
mod params;
mod sha2;
mod shake;
mod sign;
mod tree;
mod verify;

use core::marker::PhantomData;

use crate::error::Error;
use crate::par::ParallelExecutor;
use crate::ws::Workspace;

use self::keygen::keygen_from_seed_inner;
use self::verify::verify_raw;

pub use self::keygen::SlhDsaSigner;
pub use self::params::{
    SLHDSA_MAX_CTX_BYTES, SLHDSA_PAR_SLOT_BYTES, SLHDSA_WS_BYTES, SlhDsaParams, SlhDsaSha2_128f,
    SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s,
    SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
    SlhDsaShake256s,
};
pub use self::sign::SlhDsaSignOpts;
pub use self::verify::SlhDsaVerifier;

pub type SlhDsaSha2_128sSigner = SlhDsaSigner<SlhDsaSha2_128s>;
pub type SlhDsaSha2_128sVerifier = SlhDsaVerifier<SlhDsaSha2_128s>;
pub type SlhDsaSha2_128fSigner = SlhDsaSigner<SlhDsaSha2_128f>;
pub type SlhDsaSha2_128fVerifier = SlhDsaVerifier<SlhDsaSha2_128f>;
pub type SlhDsaSha2_192sSigner = SlhDsaSigner<SlhDsaSha2_192s>;
pub type SlhDsaSha2_192sVerifier = SlhDsaVerifier<SlhDsaSha2_192s>;
pub type SlhDsaSha2_192fSigner = SlhDsaSigner<SlhDsaSha2_192f>;
pub type SlhDsaSha2_192fVerifier = SlhDsaVerifier<SlhDsaSha2_192f>;
pub type SlhDsaSha2_256sSigner = SlhDsaSigner<SlhDsaSha2_256s>;
pub type SlhDsaSha2_256sVerifier = SlhDsaVerifier<SlhDsaSha2_256s>;
pub type SlhDsaSha2_256fSigner = SlhDsaSigner<SlhDsaSha2_256f>;
pub type SlhDsaSha2_256fVerifier = SlhDsaVerifier<SlhDsaSha2_256f>;
pub type SlhDsaShake128sSigner = SlhDsaSigner<SlhDsaShake128s>;
pub type SlhDsaShake128sVerifier = SlhDsaVerifier<SlhDsaShake128s>;
pub type SlhDsaShake128fSigner = SlhDsaSigner<SlhDsaShake128f>;
pub type SlhDsaShake128fVerifier = SlhDsaVerifier<SlhDsaShake128f>;
pub type SlhDsaShake192sSigner = SlhDsaSigner<SlhDsaShake192s>;
pub type SlhDsaShake192sVerifier = SlhDsaVerifier<SlhDsaShake192s>;
pub type SlhDsaShake192fSigner = SlhDsaSigner<SlhDsaShake192f>;
pub type SlhDsaShake192fVerifier = SlhDsaVerifier<SlhDsaShake192f>;
pub type SlhDsaShake256sSigner = SlhDsaSigner<SlhDsaShake256s>;
pub type SlhDsaShake256sVerifier = SlhDsaVerifier<SlhDsaShake256s>;
pub type SlhDsaShake256fSigner = SlhDsaSigner<SlhDsaShake256f>;
pub type SlhDsaShake256fVerifier = SlhDsaVerifier<SlhDsaShake256f>;

pub struct SlhDsa<P: SlhDsaParams>(PhantomData<P>);

impl<P: SlhDsaParams> SlhDsa<P> {
    pub fn keygen_from_seed(
        pk_out: &mut [u8],
        sk_out: Option<&mut [u8]>,
        seed: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        keygen_from_seed_inner::<P>(pk_out, sk_out, seed, ws, None)
    }

    pub fn keygen_from_seed_parallel(
        pk_out: &mut [u8],
        sk_out: Option<&mut [u8]>,
        seed: &[u8],
        ws: &mut Workspace<'_>,
        exec: &dyn ParallelExecutor,
    ) -> Result<(), Error> {
        keygen_from_seed_inner::<P>(pk_out, sk_out, seed, ws, Some(exec))
    }

    pub fn verify(
        pk_bytes: &[u8],
        sig: &[u8],
        msg: &[u8],
        ctx: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        verify_raw::<P>(pk_bytes, sig, msg, ctx, ws)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_TIER_MASKS, set_cap_mask};

    fn test_fast_variant<P: SlhDsaParams>() {
        let _guard = CapMaskGuard::new();

        let seed = std::vec![0x42u8; P::SEED_BYTES];
        let rnd = std::vec![0x99u8; P::RAND_BYTES];
        let msg = b"FIPS 205 SLH-DSA verification test";
        let ctx = b"slh-ctx";

        let mut ws_buf = std::vec![0u8; SLHDSA_WS_BYTES];
        let mut ref_pk = std::vec![0u8; P::PK_BYTES];
        let mut ref_sig_det = std::vec![0u8; P::SIG_BYTES];

        for (t_idx, mask) in TEST_TIER_MASKS.iter().enumerate() {
            set_cap_mask(*mask);
            let mut ws = Workspace::new(&mut ws_buf);

            let mut pk = std::vec![0u8; P::PK_BYTES];
            let mut sk = std::vec![0u8; P::SK_BYTES];
            SlhDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws).unwrap();

            let signer = SlhDsaSigner::<P>::from_expanded(&sk, &mut ws).unwrap();
            let mut pk2 = std::vec![0u8; P::PK_BYTES];
            signer.public_key(&mut pk2).unwrap();
            assert_eq!(pk, pk2);

            let mut bad_sk = sk.clone();
            bad_sk[P::SK_BYTES - 1] ^= 0x01;
            assert_eq!(
                SlhDsaSigner::<P>::from_expanded(&bad_sk, &mut ws).unwrap_err(),
                Error::InvalidKey
            );

            let mut sig_det = std::vec![0u8; P::SIG_BYTES];
            signer
                .sign(
                    &mut sig_det,
                    msg,
                    ctx,
                    SlhDsaSignOpts::deterministic(),
                    &mut ws,
                )
                .unwrap();

            let mut sig_hedged = std::vec![0u8; P::SIG_BYTES];
            signer
                .sign(
                    &mut sig_hedged,
                    msg,
                    ctx,
                    SlhDsaSignOpts::hedged(&rnd).checked(),
                    &mut ws,
                )
                .unwrap();

            let verifier = SlhDsaVerifier::<P>::new(&pk).unwrap();
            verifier.verify(&sig_det, msg, ctx, &mut ws).unwrap();
            verifier.verify(&sig_hedged, msg, ctx, &mut ws).unwrap();
            SlhDsa::<P>::verify(&pk, &sig_det, msg, ctx, &mut ws).unwrap();

            assert_eq!(
                verifier.verify(&sig_det, msg, b"wrong", &mut ws),
                Err(Error::InvalidSignature)
            );
            let mut bad_sig = sig_det.clone();
            bad_sig[P::SIG_BYTES / 2] ^= 0x80;
            assert_eq!(
                verifier.verify(&bad_sig, msg, ctx, &mut ws),
                Err(Error::InvalidSignature)
            );

            if t_idx == 0 {
                ref_pk = pk;
                ref_sig_det = sig_det;
            } else {
                assert_eq!(pk, ref_pk, "pk mismatch across CPU tiers");
                assert_eq!(sig_det, ref_sig_det, "det sig mismatch across CPU tiers");
            }
        }

        set_cap_mask(u64::MAX);
    }

    fn test_small_variant<P: SlhDsaParams>() {
        let _guard = CapMaskGuard::new();
        let seed = std::vec![0x33u8; P::SEED_BYTES];
        let msg = b"FIPS 205 small-sig test";
        let mut ws_buf = std::vec![0u8; SLHDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);

        let mut pk = std::vec![0u8; P::PK_BYTES];
        SlhDsa::<P>::keygen_from_seed(&mut pk, None, &seed, &mut ws).unwrap();
        let signer = SlhDsaSigner::<P>::from_seed(&seed, &mut ws).unwrap();
        let mut sig = std::vec![0u8; P::SIG_BYTES];
        signer
            .sign(&mut sig, msg, b"", SlhDsaSignOpts::deterministic(), &mut ws)
            .unwrap();
        SlhDsa::<P>::verify(&pk, &sig, msg, b"", &mut ws).unwrap();

        sig[0] ^= 0x01;
        assert_eq!(
            SlhDsa::<P>::verify(&pk, &sig, msg, b"", &mut ws),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn slhdsa_sha2_fast_sets_and_tiers() {
        test_fast_variant::<SlhDsaSha2_128f>();
        test_fast_variant::<SlhDsaSha2_192f>();
        test_fast_variant::<SlhDsaSha2_256f>();
    }

    #[test]
    fn slhdsa_shake_fast_sets_and_tiers() {
        test_fast_variant::<SlhDsaShake128f>();
        test_fast_variant::<SlhDsaShake192f>();
        test_fast_variant::<SlhDsaShake256f>();
    }

    #[test]
    fn slhdsa_small_sets_smoke() {
        test_small_variant::<SlhDsaSha2_128s>();
        test_small_variant::<SlhDsaShake128s>();
        test_small_variant::<SlhDsaSha2_192s>();
        test_small_variant::<SlhDsaShake192s>();
        test_small_variant::<SlhDsaSha2_256s>();
        test_small_variant::<SlhDsaShake256s>();
    }
}
