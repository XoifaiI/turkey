use core::hint::black_box;

use turkey::slhdsa::{
    SLHDSA_MAX_CTX_BYTES, SLHDSA_PAR_SLOT_BYTES, SLHDSA_WS_BYTES, SlhDsa, SlhDsaParams,
    SlhDsaSha2_128f, SlhDsaSha2_128fSigner, SlhDsaSha2_128fVerifier, SlhDsaSha2_128s,
    SlhDsaSha2_192f, SlhDsaSha2_256f, SlhDsaShake128f, SlhDsaShake128fSigner,
    SlhDsaShake128fVerifier, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake256f, SlhDsaSignOpts,
    SlhDsaSigner, SlhDsaVerifier,
};
use turkey::{Error, Workspace, set_cap_mask};

use crate::common::{
    BrokenExecutor, BrokenMode, CapReadGuard, CapWriteGuard, ScopePool, assert_redacted,
    assert_send_sync, discover_tiers, pattern_bytes,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

#[test]
fn slhdsa_contract_send_sync_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<SlhDsaSha2_128fSigner>();
    assert_send_sync::<SlhDsaSha2_128fVerifier>();
    assert_send_sync::<SlhDsaShake128fSigner>();
    assert_send_sync::<SlhDsaShake128fVerifier>();

    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0xdeu8; SlhDsaSha2_128f::SEED_BYTES];
    let rnd = [0xdeu8; SlhDsaSha2_128f::RAND_BYTES];
    let signer = SlhDsaSha2_128fSigner::from_seed(&seed, &mut ws).expect("signer");
    assert_redacted(&signer);

    let hedged_opts = SlhDsaSignOpts::hedged(&rnd).checked();
    assert_redacted(&hedged_opts);
    let det_dbg = format!("{:?}", SlhDsaSignOpts::deterministic());
    assert!(det_dbg.contains("Deterministic"));

    // Short workspace wipes both pk_out and sk_out on keygen and sig_out on sign.
    let mut tiny_buf = [0u8; 64];
    let mut tiny_ws = Workspace::new(&mut tiny_buf);
    let mut pk = vec![0x5au8; SlhDsaSha2_128f::PK_BYTES];
    let mut sk = vec![0x5au8; SlhDsaSha2_128f::SK_BYTES];
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut tiny_ws),
        Err(Error::BufferTooSmall)
    );
    assert!(pk.iter().all(|&b| b == 0));
    assert!(sk.iter().all(|&b| b == 0));
    assert_eq!(
        SlhDsaSha2_128fSigner::from_seed(&seed, &mut tiny_ws).unwrap_err(),
        Error::BufferTooSmall
    );

    let mut sig = vec![0x5au8; SlhDsaSha2_128f::SIG_BYTES];
    assert_eq!(
        signer.sign(
            &mut sig,
            b"msg",
            b"",
            SlhDsaSignOpts::deterministic(),
            &mut tiny_ws,
        ),
        Err(Error::BufferTooSmall)
    );
    assert!(sig.iter().all(|&b| b == 0));

    // Wrong pk_out length on signer.public_key zeroizes output.
    for bad_len in [SlhDsaSha2_128f::PK_BYTES - 1, SlhDsaSha2_128f::PK_BYTES + 1] {
        let mut bad_pk = vec![0x5au8; bad_len];
        assert_eq!(signer.public_key(&mut bad_pk), Err(Error::InvalidInput));
        assert!(bad_pk.iter().all(|&b| b == 0));
    }

    SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws)
        .expect("kg");
    let verifier = SlhDsaSha2_128fVerifier::new(&pk).expect("verifier");
    assert_eq!(
        verifier.verify(&sig, b"msg", b"", &mut tiny_ws),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::verify(&pk, &sig, b"msg", b"", &mut tiny_ws),
        Err(Error::BufferTooSmall)
    );

    sk[SlhDsaSha2_128f::SK_BYTES - 1] ^= 1;
    assert_eq!(
        SlhDsaSha2_128fSigner::from_expanded(&sk, &mut ws).unwrap_err(),
        Error::InvalidKey
    );
}

#[test]
fn slhdsa_invalid_lengths_and_context_boundaries() {
    let _g = CapReadGuard::enter();
    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    let seed = pattern_bytes(SlhDsaSha2_128f::SEED_BYTES, 1);
    let rnd = pattern_bytes(SlhDsaSha2_128f::RAND_BYTES, 2);
    let msg = pattern_bytes(197, 3);

    // Wrong seed / pk / sk lengths on keygen zeroize outputs.
    let mut pk = vec![0x5au8; SlhDsaSha2_128f::PK_BYTES];
    let mut sk = vec![0x5au8; SlhDsaSha2_128f::SK_BYTES];
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(
            &mut pk,
            Some(&mut sk),
            &seed[..SlhDsaSha2_128f::SEED_BYTES - 1],
            &mut ws,
        ),
        Err(Error::InvalidInput)
    );
    assert!(pk.iter().all(|&b| b == 0));
    assert!(sk.iter().all(|&b| b == 0));

    let mut short_pk = vec![0x5au8; SlhDsaSha2_128f::PK_BYTES - 1];
    sk.fill(0x5a);
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(&mut short_pk, Some(&mut sk), &seed, &mut ws),
        Err(Error::InvalidInput)
    );
    assert!(short_pk.iter().all(|&b| b == 0));
    assert!(sk.iter().all(|&b| b == 0));

    pk.fill(0x5a);
    let mut short_sk = vec![0x5au8; SlhDsaSha2_128f::SK_BYTES - 1];
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(&mut pk, Some(&mut short_sk), &seed, &mut ws),
        Err(Error::InvalidInput)
    );
    assert!(pk.iter().all(|&b| b == 0));
    assert!(short_sk.iter().all(|&b| b == 0));

    assert_eq!(
        SlhDsaSha2_128fSigner::from_seed(&seed[..SlhDsaSha2_128f::SEED_BYTES - 1], &mut ws)
            .unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        SlhDsaSha2_128fSigner::from_expanded(&short_sk, &mut ws).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        SlhDsaSha2_128fVerifier::new(&short_pk).unwrap_err(),
        Error::InvalidInput
    );

    SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws)
        .expect("kg");
    let signer = SlhDsaSha2_128fSigner::from_expanded(&sk, &mut ws).expect("signer");
    let verifier = SlhDsaSha2_128fVerifier::new(&pk).expect("verifier");

    // Wrong sig length and wrong rnd length on sign zeroize sig_out.
    for bad_sig_len in [
        SlhDsaSha2_128f::SIG_BYTES - 1,
        SlhDsaSha2_128f::SIG_BYTES + 1,
    ] {
        let mut bad_sig = vec![0x5au8; bad_sig_len];
        assert_eq!(
            signer.sign(
                &mut bad_sig,
                &msg,
                b"",
                SlhDsaSignOpts::deterministic(),
                &mut ws,
            ),
            Err(Error::InvalidInput)
        );
        assert!(bad_sig.iter().all(|&b| b == 0));
    }

    for bad_rnd_len in [
        0usize,
        SlhDsaSha2_128f::RAND_BYTES - 1,
        SlhDsaSha2_128f::RAND_BYTES + 1,
    ] {
        let bad_rnd = vec![0x33u8; bad_rnd_len];
        let mut sig = vec![0x5au8; SlhDsaSha2_128f::SIG_BYTES];
        assert_eq!(
            signer.sign(
                &mut sig,
                &msg,
                b"",
                SlhDsaSignOpts::hedged(&bad_rnd),
                &mut ws,
            ),
            Err(Error::InvalidInput)
        );
        assert!(sig.iter().all(|&b| b == 0));
    }

    // Wrong pk / sig lengths on verify.
    let mut sig = vec![0u8; SlhDsaSha2_128f::SIG_BYTES];
    assert_eq!(
        verifier.verify(&sig[..SlhDsaSha2_128f::SIG_BYTES - 1], &msg, b"", &mut ws),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::verify(
            &pk[..SlhDsaSha2_128f::PK_BYTES - 1],
            &sig,
            &msg,
            b"",
            &mut ws,
        ),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::verify(
            &pk,
            &sig[..SlhDsaSha2_128f::SIG_BYTES - 1],
            &msg,
            b"",
            &mut ws,
        ),
        Err(Error::InvalidInput)
    );

    // Context length boundaries: 0, 1, 255 accepted; 256 rejected + sig_out zeroized.
    for ctx_len in [0usize, 1, SLHDSA_MAX_CTX_BYTES] {
        let ctx = pattern_bytes(ctx_len, ctx_len as u8);
        signer
            .sign(&mut sig, &msg, &ctx, SlhDsaSignOpts::hedged(&rnd), &mut ws)
            .expect("sign valid ctx");
        verifier
            .verify(&sig, &msg, &ctx, &mut ws)
            .expect("prepared verify");
        SlhDsa::<SlhDsaSha2_128f>::verify(&pk, &sig, &msg, &ctx, &mut ws).expect("raw verify");
    }

    let over_ctx = [0u8; SLHDSA_MAX_CTX_BYTES + 1];
    sig.fill(0x5a);
    assert_eq!(
        signer.sign(
            &mut sig,
            &msg,
            &over_ctx,
            SlhDsaSignOpts::deterministic(),
            &mut ws,
        ),
        Err(Error::InvalidInput)
    );
    assert!(sig.iter().all(|&b| b == 0));
    assert_eq!(
        verifier.verify(&sig, &msg, &over_ctx, &mut ws),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::verify(&pk, &sig, &msg, &over_ctx, &mut ws),
        Err(Error::InvalidInput)
    );
}

#[test]
fn slhdsa_broken_executor_fails_internal_and_zeroizes() {
    let _g = CapReadGuard::enter();
    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES + 4 * SLHDSA_PAR_SLOT_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    // Keygen splits the top XMSS tree when hp >= 6 (128s has hp = 9).
    let seed_s = pattern_bytes(SlhDsaSha2_128s::SEED_BYTES, 0x11);
    for mode in [
        BrokenMode::SkipWorkers,
        BrokenMode::BadWorkerIndex,
        BrokenMode::DuplicateWorkerIndex,
    ] {
        let broken = BrokenExecutor(mode);
        let mut pk = vec![0x5au8; SlhDsaSha2_128s::PK_BYTES];
        let mut sk = vec![0x5au8; SlhDsaSha2_128s::SK_BYTES];
        assert_eq!(
            SlhDsa::<SlhDsaSha2_128s>::keygen_from_seed_parallel(
                &mut pk,
                Some(&mut sk),
                &seed_s,
                &mut ws,
                &broken,
            ),
            Err(Error::Internal)
        );
        assert!(pk.iter().all(|&b| b == 0));
        assert!(sk.iter().all(|&b| b == 0));
        assert_eq!(
            SlhDsaSigner::<SlhDsaSha2_128s>::from_seed_parallel(&seed_s, &mut ws, &broken)
                .unwrap_err(),
            Error::Internal
        );
    }

    // Signing runs Phase A across all k + d chunks even on 128f.
    let seed_f = pattern_bytes(SlhDsaSha2_128f::SEED_BYTES, 0x22);
    let signer_f = SlhDsaSha2_128fSigner::from_seed(&seed_f, &mut ws).expect("signer");
    for mode in [
        BrokenMode::SkipWorkers,
        BrokenMode::BadWorkerIndex,
        BrokenMode::DuplicateWorkerIndex,
    ] {
        let broken = BrokenExecutor(mode);
        let mut sig = vec![0x5au8; SlhDsaSha2_128f::SIG_BYTES];
        assert_eq!(
            signer_f.sign(
                &mut sig,
                b"broken exec msg",
                b"ctx",
                SlhDsaSignOpts::deterministic().parallel(&broken),
                &mut ws,
            ),
            Err(Error::Internal)
        );
        assert!(sig.iter().all(|&b| b == 0));
    }
}

#[test]
fn slhdsa_unsupported_cpu_fails_and_zeroizes() {
    let _cap = CapWriteGuard::enter();
    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    let seed = pattern_bytes(SlhDsaSha2_128f::SEED_BYTES, 0x41);
    let mut pk_sha2 = vec![0u8; SlhDsaSha2_128f::PK_BYTES];
    let mut pk_shake = vec![0u8; SlhDsaShake128f::PK_BYTES];
    SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(&mut pk_sha2, None, &seed, &mut ws)
        .expect("sha2 kg");
    SlhDsa::<SlhDsaShake128f>::keygen_from_seed(&mut pk_shake, None, &seed, &mut ws)
        .expect("shake kg");
    let signer_sha2 = SlhDsaSha2_128fSigner::from_seed(&seed, &mut ws).expect("sha2 signer");
    let signer_shake = SlhDsaShake128fSigner::from_seed(&seed, &mut ws).expect("shake signer");
    let verifier_sha2 = SlhDsaSha2_128fVerifier::new(&pk_sha2).expect("sha2 verifier");
    let verifier_shake = SlhDsaShake128fVerifier::new(&pk_shake).expect("shake verifier");

    set_cap_mask(0);

    let mut pk = vec![0x5au8; SlhDsaSha2_128f::PK_BYTES];
    let mut sk = vec![0x5au8; SlhDsaSha2_128f::SK_BYTES];
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(pk.iter().all(|&b| b == 0));
    assert!(sk.iter().all(|&b| b == 0));

    pk.fill(0x5a);
    sk.fill(0x5a);
    assert_eq!(
        SlhDsa::<SlhDsaShake128f>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(pk.iter().all(|&b| b == 0));
    assert!(sk.iter().all(|&b| b == 0));

    assert_eq!(
        SlhDsaSha2_128fSigner::from_seed(&seed, &mut ws).unwrap_err(),
        Error::UnsupportedCpu
    );
    assert_eq!(
        SlhDsaShake128fSigner::from_seed(&seed, &mut ws).unwrap_err(),
        Error::UnsupportedCpu
    );
    assert_eq!(
        SlhDsaSha2_128fVerifier::new(&pk_sha2).unwrap_err(),
        Error::UnsupportedCpu
    );
    assert_eq!(
        SlhDsaShake128fVerifier::new(&pk_shake).unwrap_err(),
        Error::UnsupportedCpu
    );

    let mut sig = vec![0x5au8; SlhDsaSha2_128f::SIG_BYTES];
    assert_eq!(
        signer_sha2.sign(
            &mut sig,
            b"msg",
            b"",
            SlhDsaSignOpts::deterministic(),
            &mut ws
        ),
        Err(Error::UnsupportedCpu)
    );
    assert!(sig.iter().all(|&b| b == 0));

    sig.fill(0x5a);
    assert_eq!(
        signer_shake.sign(
            &mut sig,
            b"msg",
            b"",
            SlhDsaSignOpts::deterministic(),
            &mut ws
        ),
        Err(Error::UnsupportedCpu)
    );
    assert!(sig.iter().all(|&b| b == 0));

    assert_eq!(
        verifier_sha2.verify(&sig, b"msg", b"", &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        verifier_shake.verify(&sig, b"msg", b"", &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        SlhDsa::<SlhDsaSha2_128f>::verify(&pk_sha2, &sig, b"msg", b"", &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        SlhDsa::<SlhDsaShake128f>::verify(&pk_shake, &sig, b"msg", b"", &mut ws),
        Err(Error::UnsupportedCpu)
    );
}

fn check_cross_tier<P: SlhDsaParams>(tiers: &[u64]) {
    let seed = pattern_bytes(P::SEED_BYTES, 0x51);
    let rnd = pattern_bytes(P::RAND_BYTES, 0x52);
    let msg = b"cross-tier SLH-DSA equivalence";
    let ctx = b"tier-ctx";
    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    let mut ref_pk = Vec::new();
    let mut ref_sk = Vec::new();
    let mut ref_sig_det = Vec::new();
    let mut ref_sig_hedged = Vec::new();

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut pk = vec![0u8; P::PK_BYTES];
        let mut sk = vec![0u8; P::SK_BYTES];
        SlhDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws).expect("kg");

        let signer = SlhDsaSigner::<P>::from_expanded(&sk, &mut ws).expect("signer");
        let verifier = SlhDsaVerifier::<P>::new(&pk).expect("verifier");

        let mut sig_det = vec![0u8; P::SIG_BYTES];
        let mut sig_hedged = vec![0u8; P::SIG_BYTES];
        signer
            .sign(
                &mut sig_det,
                msg,
                ctx,
                SlhDsaSignOpts::deterministic(),
                &mut ws,
            )
            .expect("det sign");
        signer
            .sign(
                &mut sig_hedged,
                msg,
                ctx,
                SlhDsaSignOpts::hedged(&rnd).checked(),
                &mut ws,
            )
            .expect("hedged sign");

        verifier.verify(&sig_det, msg, ctx, &mut ws).expect("v det");
        verifier
            .verify(&sig_hedged, msg, ctx, &mut ws)
            .expect("v hedged");
        SlhDsa::<P>::verify(&pk, &sig_det, msg, ctx, &mut ws).expect("raw v");

        if idx == 0 {
            ref_pk = pk;
            ref_sk = sk;
            ref_sig_det = sig_det;
            ref_sig_hedged = sig_hedged;
        } else {
            assert_eq!(pk, ref_pk);
            assert_eq!(sk, ref_sk);
            assert_eq!(sig_det, ref_sig_det);
            assert_eq!(sig_hedged, ref_sig_hedged);
        }
    }
}

#[test]
fn slhdsa_cross_tier_equivalence() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);
    check_cross_tier::<SlhDsaSha2_128f>(&tiers);
    check_cross_tier::<SlhDsaSha2_192f>(&tiers);
    check_cross_tier::<SlhDsaSha2_256f>(&tiers);
    check_cross_tier::<SlhDsaShake128f>(&tiers);
    check_cross_tier::<SlhDsaShake192f>(&tiers);
    check_cross_tier::<SlhDsaShake256f>(&tiers);
}

fn check_parallel_variant<P: SlhDsaParams>() {
    let pool = ScopePool {
        workers: 4,
        min_bytes: 0,
    };
    let seed = vec![0x42u8; P::SEED_BYTES];
    let rnd = vec![0x77u8; P::RAND_BYTES];
    let msg = b"parallel SLH-DSA test message";
    let ctx = b"par-ctx";

    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES + 4 * SLHDSA_PAR_SLOT_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    let mut pk_ser = vec![0u8; P::PK_BYTES];
    let mut sk_ser = vec![0u8; P::SK_BYTES];
    SlhDsa::<P>::keygen_from_seed(&mut pk_ser, Some(&mut sk_ser), &seed, &mut ws).expect("ser kg");

    let mut pk_par = vec![0u8; P::PK_BYTES];
    let mut sk_par = vec![0u8; P::SK_BYTES];
    SlhDsa::<P>::keygen_from_seed_parallel(&mut pk_par, Some(&mut sk_par), &seed, &mut ws, &pool)
        .expect("par kg");
    assert_eq!((&pk_ser, &sk_ser), (&pk_par, &sk_par));

    let signer_ser = SlhDsaSigner::<P>::from_expanded(&sk_ser, &mut ws).expect("ser signer");
    let signer_par =
        SlhDsaSigner::<P>::from_expanded_parallel(&sk_par, &mut ws, &pool).expect("par signer");

    let mut sig_ser = vec![0u8; P::SIG_BYTES];
    let mut sig_par = vec![0u8; P::SIG_BYTES];
    let mut sig_chk = vec![0u8; P::SIG_BYTES];
    signer_ser
        .sign(
            &mut sig_ser,
            msg,
            ctx,
            SlhDsaSignOpts::deterministic(),
            &mut ws,
        )
        .expect("ser sign");
    signer_par
        .sign(
            &mut sig_par,
            msg,
            ctx,
            SlhDsaSignOpts::deterministic().parallel(&pool),
            &mut ws,
        )
        .expect("par sign");
    signer_par
        .sign(
            &mut sig_chk,
            msg,
            ctx,
            SlhDsaSignOpts::deterministic().checked().parallel(&pool),
            &mut ws,
        )
        .expect("par chk sign");
    assert_eq!(sig_ser, sig_par);
    assert_eq!(sig_ser, sig_chk);

    let mut sig_hedged_ser = vec![0u8; P::SIG_BYTES];
    let mut sig_hedged_par = vec![0u8; P::SIG_BYTES];
    signer_ser
        .sign(
            &mut sig_hedged_ser,
            msg,
            ctx,
            SlhDsaSignOpts::hedged(&rnd),
            &mut ws,
        )
        .expect("ser hedged");
    signer_par
        .sign(
            &mut sig_hedged_par,
            msg,
            ctx,
            SlhDsaSignOpts::hedged(&rnd).parallel(&pool),
            &mut ws,
        )
        .expect("par hedged");
    assert_eq!(sig_hedged_ser, sig_hedged_par);
    SlhDsa::<P>::verify(&pk_par, &sig_hedged_par, msg, ctx, &mut ws).expect("verify");
}

#[test]
fn slhdsa_parallel_fast_and_split_xmss() {
    let _g = CapReadGuard::enter();
    check_parallel_variant::<SlhDsaSha2_128f>();
    check_parallel_variant::<SlhDsaShake128f>();
    check_parallel_variant::<SlhDsaSha2_128s>();
    check_parallel_variant::<SlhDsaShake128s>();
}

#[cfg(feature = "ctgrind")]
#[test]
fn slhdsa_ctgrind() {
    use turkey::ct::ctgrind_taint;
    use turkey::slhdsa::{SlhDsaSha2_192fSigner, SlhDsaSha2_256fSigner};
    let _g = crate::common::ValgrindCapGuard::enter();
    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    macro_rules! check_slh {
        ($p:ty, $signer:ty, $seed_tag:expr) => {{
            let mut seed = vec![0u8; <$p>::SEED_BYTES];
            let mut rnd = vec![0u8; <$p>::RAND_BYTES];
            crate::common::fill_pattern(&mut seed, $seed_tag);
            crate::common::fill_pattern(&mut rnd, $seed_tag + 1);
            ctgrind_taint(&seed[..2 * <$p>::N]);
            ctgrind_taint(&rnd);
            let signer = <$signer>::from_seed(&seed, &mut ws).expect("slh signer");
            let mut sig = vec![0u8; <$p>::SIG_BYTES];
            signer
                .sign(
                    &mut sig,
                    b"ctgrind slh",
                    b"",
                    SlhDsaSignOpts::hedged(&rnd),
                    &mut ws,
                )
                .expect("slh sign");
        }};
    }

    check_slh!(SlhDsaSha2_128f, SlhDsaSha2_128fSigner, 0xa1);
    check_slh!(SlhDsaSha2_192f, SlhDsaSha2_192fSigner, 0xa3);
    check_slh!(SlhDsaSha2_256f, SlhDsaSha2_256fSigner, 0xa5);
    check_slh!(SlhDsaShake128f, SlhDsaShake128fSigner, 0xa7);
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn slhdsa_dudect() {
    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
    sweep_tiers("slhdsa", |_| {
        let mut ws = Workspace::new(&mut ws_buf);
        let mut pk = [0u8; SlhDsaSha2_128f::PK_BYTES];
        let mut sk = [0u8; SlhDsaSha2_128f::SK_BYTES];

        // Keygen runs full-length WOTS+ chains and XMSS trees with zero public-digest variance.
        run_single_tier(
            "slhdsa_sha2_128f_keygen",
            DudectConfig::slow(),
            |cls, rng| {
                let mut seed = [0u8; SlhDsaSha2_128f::SEED_BYTES];
                if cls == 1 {
                    rng.fill(&mut seed);
                }
                seed
            },
            |seed, reps| {
                for _ in 0..reps {
                    let _ = black_box(SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(
                        &mut pk,
                        Some(&mut sk),
                        black_box(seed),
                        &mut ws,
                    ));
                }
            },
        );

        run_single_tier(
            "slhdsa_shake_128f_keygen",
            DudectConfig::very_slow(),
            |cls, rng| {
                let mut seed = [0u8; SlhDsaShake128f::SEED_BYTES];
                if cls == 1 {
                    rng.fill(&mut seed);
                }
                seed
            },
            |seed, reps| {
                for _ in 0..reps {
                    let _ = black_box(SlhDsa::<SlhDsaShake128f>::keygen_from_seed(
                        &mut pk,
                        Some(&mut sk),
                        black_box(seed),
                        &mut ws,
                    ));
                }
            },
        );
    });
}
