use core::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::mldsa::{
    MLDSA_MAX_CONTEXT_BYTES, MLDSA_MU_BYTES, MLDSA_RAND_BYTES, MLDSA_SEED_BYTES, MLDSA_WS_BYTES,
    MLDSA44_PK_BYTES, MLDSA44_SIG_BYTES, MLDSA44_SK_BYTES, MLDSA65_PK_BYTES, MLDSA65_SK_BYTES,
    MlDsa, MlDsa44, MlDsa44Params, MlDsa44Signer, MlDsa44Verifier, MlDsa65, MlDsa65Params,
    MlDsa65Signer, MlDsa65Verifier, MlDsa87Params, MlDsa87Signer, MlDsa87Verifier, MlDsaMu,
    MlDsaParams, MlDsaSignOpts, MlDsaSigner, MlDsaVerifier,
};
use turkey::{Error, Workspace, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, pattern_bytes,
    proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

struct VariantSpec {
    k: usize,
    l: usize,
    omega: usize,
    c_tilde_bytes: usize,
    polyeta_bytes: usize,
    polyz_bytes: usize,
    beta: u8,
    eta_oob_mask: u8,
    z_high_mask: u8,
}

const SPEC_44: VariantSpec = VariantSpec {
    k: 4,
    l: 4,
    omega: 80,
    c_tilde_bytes: 32,
    polyeta_bytes: 96,
    polyz_bytes: 576,
    beta: 78,
    eta_oob_mask: 0x07,
    z_high_mask: 0xfc,
};

const SPEC_65: VariantSpec = VariantSpec {
    k: 6,
    l: 5,
    omega: 55,
    c_tilde_bytes: 48,
    polyeta_bytes: 128,
    polyz_bytes: 640,
    beta: 196,
    eta_oob_mask: 0x0f,
    z_high_mask: 0xf0,
};

const SPEC_87: VariantSpec = VariantSpec {
    k: 8,
    l: 7,
    omega: 75,
    c_tilde_bytes: 64,
    polyeta_bytes: 96,
    polyz_bytes: 640,
    beta: 120,
    eta_oob_mask: 0x07,
    z_high_mask: 0xf0,
};

#[test]
fn mldsa_contract_send_sync_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<MlDsa44Signer>();
    assert_send_sync::<MlDsa44Verifier>();
    assert_send_sync::<MlDsa65Signer>();
    assert_send_sync::<MlDsa65Verifier>();
    assert_send_sync::<MlDsa87Signer>();
    assert_send_sync::<MlDsa87Verifier>();
    assert_send_sync::<MlDsaMu>();
    assert_send_sync::<MlDsaSignOpts<'static>>();

    let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0xdeu8; MLDSA_SEED_BYTES];
    let rnd = [0xdeu8; MLDSA_RAND_BYTES];
    let mut pk = vec![0u8; MLDSA44_PK_BYTES];
    let mut sk = vec![0u8; MLDSA44_SK_BYTES];
    MlDsa44::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws).expect("keygen");
    let signer = MlDsa44Signer::from_seed(&seed, &mut ws).expect("signer");
    let verifier = MlDsa44Verifier::new(&pk, &mut ws).expect("verifier");

    assert_redacted(&signer);
    assert_redacted(&MlDsaSignOpts::hedged(&rnd));
    assert_redacted(&MlDsaSignOpts::hedged(&rnd).checked());
    assert!(format!("{:?}", MlDsaSignOpts::deterministic()).contains("Deterministic"));

    let mut mu_b = signer.mu_builder(&[0xdeu8; 8]).expect("mu_builder");
    mu_b.update(&[0xdeu8; 16]);
    assert_redacted(&mu_b);
    let mu = mu_b.finalize();

    let mut sig = vec![0u8; MLDSA44_SIG_BYTES];
    signer
        .sign(
            &mut sig,
            b"msg",
            b"",
            MlDsaSignOpts::deterministic(),
            &mut ws,
        )
        .expect("sign");

    // Short workspace must fail with BufferTooSmall and zeroize outputs on keygen, sign, sign_mu.
    let mut tiny_buf = [0u8; 64];
    let mut tiny_ws = Workspace::new(&mut tiny_buf);

    let mut dirty_pk = vec![0x5au8; MLDSA44_PK_BYTES];
    let mut dirty_sk = vec![0x5au8; MLDSA44_SK_BYTES];
    assert_eq!(
        MlDsa44::keygen_from_seed(&mut dirty_pk, Some(&mut dirty_sk), &[3u8; 32], &mut tiny_ws),
        Err(Error::BufferTooSmall)
    );
    assert!(dirty_pk.iter().all(|&b| b == 0));
    assert!(dirty_sk.iter().all(|&b| b == 0));

    let mut dirty_sig = vec![0x5au8; MLDSA44_SIG_BYTES];
    assert_eq!(
        signer.sign(
            &mut dirty_sig,
            b"msg",
            b"",
            MlDsaSignOpts::deterministic(),
            &mut tiny_ws
        ),
        Err(Error::BufferTooSmall)
    );
    assert!(dirty_sig.iter().all(|&b| b == 0));

    let mut dirty_sig_mu = vec![0x5au8; MLDSA44_SIG_BYTES];
    assert_eq!(
        signer.sign_mu(
            &mut dirty_sig_mu,
            &mu,
            MlDsaSignOpts::hedged(&rnd),
            &mut tiny_ws
        ),
        Err(Error::BufferTooSmall)
    );
    assert!(dirty_sig_mu.iter().all(|&b| b == 0));

    assert_eq!(
        MlDsa44Signer::from_seed(&seed, &mut tiny_ws).expect_err("expected error"),
        Error::BufferTooSmall
    );
    assert_eq!(
        MlDsa44Signer::from_expanded(&sk, &mut tiny_ws).expect_err("expected error"),
        Error::BufferTooSmall
    );
    assert_eq!(
        MlDsa44::verify(&pk, &sig, b"msg", b"", &mut tiny_ws),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(
        verifier.verify(&sig, b"msg", b"", &mut tiny_ws),
        Err(Error::BufferTooSmall)
    );
    assert_eq!(
        verifier.verify_mu(&sig, &mu, &mut tiny_ws),
        Err(Error::BufferTooSmall)
    );

    // Medium workspace forces row-by-row A_hat fallback in keygen and raw verify.
    let mut row_kg_buf = vec![0u8; 36_864];
    let mut row_kg_ws = Workspace::new(&mut row_kg_buf);
    let mut row_pk = vec![0u8; MLDSA44_PK_BYTES];
    let mut row_sk = vec![0u8; MLDSA44_SK_BYTES];
    MlDsa44::keygen_from_seed(&mut row_pk, Some(&mut row_sk), &seed, &mut row_kg_ws)
        .expect("row-by-row keygen");
    assert_eq!(row_pk, pk);
    assert_eq!(row_sk, sk);

    let mut row_v_buf = vec![0u8; 24_576];
    let mut row_v_ws = Workspace::new(&mut row_v_buf);
    MlDsa44::verify(&pk, &sig, b"msg", b"", &mut row_v_ws).expect("row-by-row verify");
}

fn check_context_and_mu<P: MlDsaParams>() {
    let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0x3du8; MLDSA_SEED_BYTES];
    let rnd = [0x7eu8; MLDSA_RAND_BYTES];
    let msg = pattern_bytes(311, 5);

    let mut pk = vec![0u8; P::PK_BYTES];
    MlDsa::<P>::keygen_from_seed(&mut pk, None, &seed, &mut ws).expect("keygen");
    let signer = MlDsaSigner::<P>::from_seed(&seed, &mut ws).expect("signer");
    let verifier = MlDsaVerifier::<P>::new(&pk, &mut ws).expect("verifier");

    for ctx_len in [0usize, 1, MLDSA_MAX_CONTEXT_BYTES] {
        let ctx = pattern_bytes(ctx_len, ctx_len as u8);

        let mut mu_s = signer.mu_builder(&ctx).expect("signer mu");
        mu_s.update(&msg[..19]);
        mu_s.update(&msg[19..200]);
        mu_s.update(&msg[200..]);
        let mu = mu_s.finalize();

        let mut mu_v = verifier.mu_builder(&ctx).expect("verifier mu");
        mu_v.update_slices(&[b"", &msg[..50], b"", &msg[50..]]);
        assert_eq!(mu_v.finalize(), mu);

        let mut mu_raw = MlDsa::<P>::mu_builder(&pk, &ctx).expect("raw mu");
        mu_raw.update_slices(&[&msg[..100], &msg[100..]]);
        assert_eq!(mu_raw.finalize(), mu);

        let mut mu_tr = MlDsaMu::from_tr(signer.tr(), &ctx).expect("from_tr mu");
        mu_tr.update(&msg);
        assert_eq!(mu_tr.finalize(), mu);

        let mut sig_det = vec![0u8; P::SIG_BYTES];
        signer
            .sign(
                &mut sig_det,
                &msg,
                &ctx,
                MlDsaSignOpts::deterministic(),
                &mut ws,
            )
            .expect("sign det");

        let mut sig_mu_det = vec![0u8; P::SIG_BYTES];
        signer
            .sign_mu(
                &mut sig_mu_det,
                &mu,
                MlDsaSignOpts::deterministic(),
                &mut ws,
            )
            .expect("sign_mu det");
        assert_eq!(sig_mu_det, sig_det);

        let mut sig_mu_det_chk = vec![0u8; P::SIG_BYTES];
        signer
            .sign_mu(
                &mut sig_mu_det_chk,
                &mu,
                MlDsaSignOpts::deterministic().checked(),
                &mut ws,
            )
            .expect("sign_mu det checked");
        assert_eq!(sig_mu_det_chk, sig_det);

        let mut sig_hedged = vec![0u8; P::SIG_BYTES];
        signer
            .sign(
                &mut sig_hedged,
                &msg,
                &ctx,
                MlDsaSignOpts::hedged(&rnd).checked(),
                &mut ws,
            )
            .expect("sign hedged checked");
        assert_ne!(sig_hedged, sig_det);

        let mut sig_mu_hedged = vec![0u8; P::SIG_BYTES];
        signer
            .sign_mu(
                &mut sig_mu_hedged,
                &mu,
                MlDsaSignOpts::hedged(&rnd),
                &mut ws,
            )
            .expect("sign_mu hedged");
        assert_eq!(sig_mu_hedged, sig_hedged);

        let mut sig_mu_hedged_chk = vec![0u8; P::SIG_BYTES];
        signer
            .sign_mu(
                &mut sig_mu_hedged_chk,
                &mu,
                MlDsaSignOpts::hedged(&rnd).checked(),
                &mut ws,
            )
            .expect("sign_mu hedged checked");
        assert_eq!(sig_mu_hedged_chk, sig_hedged);

        for s in [&sig_det, &sig_hedged] {
            MlDsa::<P>::verify(&pk, s, &msg, &ctx, &mut ws).expect("raw verify");
            verifier
                .verify(s, &msg, &ctx, &mut ws)
                .expect("prep verify");
            verifier.verify_mu(s, &mu, &mut ws).expect("verify_mu");
        }
    }

    let over_ctx = [0u8; MLDSA_MAX_CONTEXT_BYTES + 1];
    let mut sig = vec![0x5au8; P::SIG_BYTES];
    assert_eq!(
        signer.sign(
            &mut sig,
            &msg,
            &over_ctx,
            MlDsaSignOpts::deterministic(),
            &mut ws,
        ),
        Err(Error::InvalidInput)
    );
    assert!(sig.iter().all(|&b| b == 0));
    assert_eq!(
        MlDsa::<P>::verify(&pk, &sig, &msg, &over_ctx, &mut ws),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        verifier.verify(&sig, &msg, &over_ctx, &mut ws),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        signer.mu_builder(&over_ctx).expect_err("expected error"),
        Error::InvalidInput
    );
    assert_eq!(
        verifier.mu_builder(&over_ctx).expect_err("expected error"),
        Error::InvalidInput
    );
    assert_eq!(
        MlDsa::<P>::mu_builder(&pk, &over_ctx).expect_err("expected error"),
        Error::InvalidInput
    );
    assert_eq!(
        MlDsaMu::from_public_key(&pk, &over_ctx).expect_err("expected error"),
        Error::InvalidInput
    );
    assert_eq!(
        MlDsaMu::from_tr(signer.tr(), &over_ctx).expect_err("expected error"),
        Error::InvalidInput
    );
}

#[test]
fn mldsa_streaming_mu_and_context_boundaries() {
    let _g = CapReadGuard::enter();
    check_context_and_mu::<MlDsa44Params>();
    check_context_and_mu::<MlDsa65Params>();
    check_context_and_mu::<MlDsa87Params>();
}

fn check_malformed_and_lengths<P: MlDsaParams>(spec: &VariantSpec) {
    let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0x4bu8; MLDSA_SEED_BYTES];
    let msg = b"malformed-boundary-check";
    let ctx = b"ctx";

    let mut pk = vec![0u8; P::PK_BYTES];
    let mut sk = vec![0u8; P::SK_BYTES];
    MlDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws).expect("keygen");
    let signer = MlDsaSigner::<P>::from_expanded(&sk, &mut ws).expect("valid sk");
    let verifier = MlDsaVerifier::<P>::new(&pk, &mut ws).expect("valid pk");

    let mut sig = vec![0u8; P::SIG_BYTES];
    signer
        .sign(&mut sig, msg, ctx, MlDsaSignOpts::deterministic(), &mut ws)
        .expect("sign");
    let mut mu_b = verifier.mu_builder(ctx).expect("mu");
    mu_b.update(msg);
    let mu = mu_b.finalize();

    // Malformed sk: corrupted rho, tr, out-of-range s1/s2, and corrupted t0.
    let s1_off = 128;
    let s2_off = s1_off + spec.l * spec.polyeta_bytes;
    let t0_off = s2_off + spec.k * spec.polyeta_bytes;

    for bad_sk in [
        {
            let mut s = sk.clone();
            s[0] ^= 1;
            s
        },
        {
            let mut s = sk.clone();
            s[64] ^= 1;
            s
        },
        {
            let mut s = sk.clone();
            s[127] ^= 0x80;
            s
        },
        {
            let mut s = sk.clone();
            s[s1_off] |= spec.eta_oob_mask;
            s
        },
        {
            let mut s = sk.clone();
            s[s2_off] |= spec.eta_oob_mask;
            s
        },
        {
            let mut s = sk.clone();
            s[t0_off] ^= 1;
            s
        },
        {
            let mut s = sk.clone();
            s[P::SK_BYTES - 1] ^= 1;
            s
        },
    ] {
        assert_eq!(
            MlDsaSigner::<P>::from_expanded(&bad_sk, &mut ws).expect_err("expected error"),
            Error::InvalidKey
        );
    }

    // Malformed sig: hint count > omega, non-monotonic counts/indices, nonzero trailing hints, z >= gamma1 - beta.
    let z_off = spec.c_tilde_bytes;
    let hint_off = z_off + spec.l * spec.polyz_bytes;

    let assert_bad_sig = |bad: &[u8], ws: &mut Workspace<'_>| {
        assert_eq!(
            MlDsa::<P>::verify(&pk, bad, msg, ctx, ws),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            verifier.verify(bad, msg, ctx, ws),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            verifier.verify_mu(bad, &mu, ws),
            Err(Error::InvalidSignature)
        );
    };

    // 1. Hint count > omega.
    let mut over_omega = sig.clone();
    over_omega[hint_off..].fill(0);
    over_omega[hint_off + spec.omega + spec.k - 1] = (spec.omega + 1) as u8;
    assert_bad_sig(&over_omega, &mut ws);

    // 2. Non-monotonic cumulative hint counts (counts[0] > counts[1]).
    let mut bad_cum = sig.clone();
    bad_cum[hint_off..].fill(0);
    bad_cum[hint_off] = 1;
    bad_cum[hint_off + 1] = 2;
    bad_cum[hint_off + spec.omega] = 2;
    bad_cum[hint_off + spec.omega + 1] = 1;
    bad_cum[hint_off + spec.omega + 2..hint_off + spec.omega + spec.k].fill(2);
    assert_bad_sig(&bad_cum, &mut ws);

    // 3. Equal hint indices within a polynomial.
    let mut dup_idx = sig.clone();
    dup_idx[hint_off..].fill(0);
    dup_idx[hint_off] = 7;
    dup_idx[hint_off + 1] = 7;
    dup_idx[hint_off + spec.omega..hint_off + spec.omega + spec.k].fill(2);
    assert_bad_sig(&dup_idx, &mut ws);

    // 4. Decreasing hint indices within a polynomial.
    let mut dec_idx = sig.clone();
    dec_idx[hint_off..].fill(0);
    dec_idx[hint_off] = 12;
    dec_idx[hint_off + 1] = 5;
    dec_idx[hint_off + spec.omega..hint_off + spec.omega + spec.k].fill(2);
    assert_bad_sig(&dec_idx, &mut ws);

    // 5. Nonzero trailing hint byte past final cumulative count.
    let mut nonzero_tail = sig.clone();
    nonzero_tail[hint_off..].fill(0);
    nonzero_tail[hint_off + spec.omega - 1] = 1;
    assert_bad_sig(&nonzero_tail, &mut ws);

    // 6. z norm == gamma1 (packed coeff 0 -> gamma1 - 0 = gamma1).
    let mut z_max = sig.clone();
    z_max[z_off] = 0;
    z_max[z_off + 1] = 0;
    z_max[z_off + 2] &= spec.z_high_mask;
    assert_bad_sig(&z_max, &mut ws);

    // 7. z norm == gamma1 - beta (exact boundary; packed coeff beta -> gamma1 - beta).
    let mut z_edge = sig.clone();
    z_edge[z_off] = spec.beta;
    z_edge[z_off + 1] = 0;
    z_edge[z_off + 2] &= spec.z_high_mask;
    assert_bad_sig(&z_edge, &mut ws);

    // Wrong pk / sk / sig lengths (0, len - 1, len + 1).
    for bad_pk_len in [0, P::PK_BYTES - 1, P::PK_BYTES + 1] {
        let mut bad_pk = vec![0x5au8; bad_pk_len];
        let mut dirty_sk = vec![0x5au8; P::SK_BYTES];
        assert_eq!(
            MlDsa::<P>::keygen_from_seed(&mut bad_pk, Some(&mut dirty_sk), &seed, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(bad_pk.iter().all(|&b| b == 0));
        assert!(dirty_sk.iter().all(|&b| b == 0));

        assert_eq!(
            MlDsaVerifier::<P>::new(&bad_pk, &mut ws).expect_err("expected error"),
            Error::InvalidInput
        );
        assert_eq!(
            MlDsa::<P>::mu_builder(&bad_pk, ctx).expect_err("expected error"),
            Error::InvalidInput
        );
        assert_eq!(
            MlDsa::<P>::verify(&bad_pk, &sig, msg, ctx, &mut ws),
            Err(Error::InvalidInput)
        );
    }

    for bad_sk_len in [0, P::SK_BYTES - 1, P::SK_BYTES + 1] {
        let mut dirty_pk = vec![0x5au8; P::PK_BYTES];
        let mut bad_sk = vec![0x5au8; bad_sk_len];
        assert_eq!(
            MlDsa::<P>::keygen_from_seed(&mut dirty_pk, Some(&mut bad_sk), &seed, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(dirty_pk.iter().all(|&b| b == 0));
        assert!(bad_sk.iter().all(|&b| b == 0));

        assert_eq!(
            MlDsaSigner::<P>::from_expanded(&bad_sk, &mut ws).expect_err("expected error"),
            Error::InvalidInput
        );
    }

    for bad_sig_len in [0, P::SIG_BYTES - 1, P::SIG_BYTES + 1] {
        let mut bad_sig = vec![0x5au8; bad_sig_len];
        assert_eq!(
            signer.sign(
                &mut bad_sig,
                msg,
                ctx,
                MlDsaSignOpts::deterministic(),
                &mut ws
            ),
            Err(Error::InvalidInput)
        );
        assert!(bad_sig.iter().all(|&b| b == 0));

        bad_sig.fill(0x5a);
        assert_eq!(
            signer.sign_mu(&mut bad_sig, &mu, MlDsaSignOpts::deterministic(), &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(bad_sig.iter().all(|&b| b == 0));

        assert_eq!(
            MlDsa::<P>::verify(&pk, &bad_sig, msg, ctx, &mut ws),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            verifier.verify(&bad_sig, msg, ctx, &mut ws),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            verifier.verify_mu(&bad_sig, &mu, &mut ws),
            Err(Error::InvalidInput)
        );
    }
}

#[test]
fn mldsa_malformed_keys_signatures_and_lengths() {
    let _g = CapReadGuard::enter();
    check_malformed_and_lengths::<MlDsa44Params>(&SPEC_44);
    check_malformed_and_lengths::<MlDsa65Params>(&SPEC_65);
    check_malformed_and_lengths::<MlDsa87Params>(&SPEC_87);
}

#[test]
fn mldsa_unsupported_cpu() {
    let _cap = CapWriteGuard::enter();
    let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0x21u8; MLDSA_SEED_BYTES];
    let rnd = [0x22u8; MLDSA_RAND_BYTES];
    let mut pk = vec![0u8; MLDSA44_PK_BYTES];
    let mut sk = vec![0u8; MLDSA44_SK_BYTES];
    MlDsa44::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws).expect("keygen");
    let signer = MlDsa44Signer::from_seed(&seed, &mut ws).expect("signer");
    let verifier = MlDsa44Verifier::new(&pk, &mut ws).expect("verifier");
    let mut sig = vec![0u8; MLDSA44_SIG_BYTES];
    signer
        .sign(
            &mut sig,
            b"msg",
            b"",
            MlDsaSignOpts::deterministic(),
            &mut ws,
        )
        .expect("sign");
    let mu = [0x33u8; MLDSA_MU_BYTES];

    let _ = set_cap_mask(0);

    let mut dirty_pk = vec![0x5au8; MLDSA44_PK_BYTES];
    let mut dirty_sk = vec![0x5au8; MLDSA44_SK_BYTES];
    assert_eq!(
        MlDsa44::keygen_from_seed(&mut dirty_pk, Some(&mut dirty_sk), &seed, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(dirty_pk.iter().all(|&b| b == 0));
    assert!(dirty_sk.iter().all(|&b| b == 0));

    assert_eq!(
        MlDsa44Signer::from_seed(&seed, &mut ws).expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        MlDsa44Signer::from_expanded(&sk, &mut ws).expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        MlDsa44Verifier::new(&pk, &mut ws).expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        MlDsa44::mu_builder(&pk, b"").expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        MlDsaMu::from_public_key(&pk, b"").expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        MlDsaMu::from_tr(&[0u8; 64], b"").expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        signer.mu_builder(b"").expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        verifier.mu_builder(b"").expect_err("expected error"),
        Error::UnsupportedCpu
    );

    let mut dirty_sig = vec![0x5au8; MLDSA44_SIG_BYTES];
    assert_eq!(
        signer.sign(
            &mut dirty_sig,
            b"msg",
            b"",
            MlDsaSignOpts::hedged(&rnd),
            &mut ws
        ),
        Err(Error::UnsupportedCpu)
    );
    assert!(dirty_sig.iter().all(|&b| b == 0));

    dirty_sig.fill(0x5a);
    assert_eq!(
        signer.sign_mu(&mut dirty_sig, &mu, MlDsaSignOpts::deterministic(), &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(dirty_sig.iter().all(|&b| b == 0));

    assert_eq!(
        MlDsa44::verify(&pk, &sig, b"msg", b"", &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        verifier.verify(&sig, b"msg", b"", &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        verifier.verify_mu(&sig, &mu, &mut ws),
        Err(Error::UnsupportedCpu)
    );
}

#[test]
fn mldsa_proptest_cross_tier_and_tamper() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(8));
    let strat = (
        any::<[u8; 32]>(),
        prop_vec(any::<u8>(), 0..256),
        prop_vec(any::<u8>(), 0..64),
        0usize..MLDSA44_SIG_BYTES,
    );
    runner
        .run(&strat, |(seed, msg, ctx, flip_pos)| {
            let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
            let mut ws = Workspace::new(&mut ws_buf);
            let mut ref_pk = vec![0u8; MLDSA44_PK_BYTES];
            let mut ref_sig = vec![0u8; MLDSA44_SIG_BYTES];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let mut pk = vec![0u8; MLDSA44_PK_BYTES];
                MlDsa44::keygen_from_seed(&mut pk, None, &seed, &mut ws).expect("kg");
                let signer = MlDsa44Signer::from_seed(&seed, &mut ws).expect("signer");
                let mut sig = vec![0u8; MLDSA44_SIG_BYTES];
                signer
                    .sign(
                        &mut sig,
                        &msg,
                        &ctx,
                        MlDsaSignOpts::deterministic(),
                        &mut ws,
                    )
                    .expect("sign");
                MlDsa44::verify(&pk, &sig, &msg, &ctx, &mut ws).expect("verify");

                let mut bad = sig.clone();
                bad[flip_pos] ^= 1;
                prop_assert_eq!(
                    MlDsa44::verify(&pk, &bad, &msg, &ctx, &mut ws),
                    Err(Error::InvalidSignature)
                );

                if idx == 0 {
                    ref_pk = pk;
                    ref_sig = sig;
                } else {
                    prop_assert_eq!(&pk, &ref_pk);
                    prop_assert_eq!(&sig, &ref_sig);
                }
            }
            Ok(())
        })
        .expect("mldsa proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn mldsa_ctgrind() {
    use turkey::ct::ctgrind_taint;
    use turkey::mldsa::{
        MLDSA65_SIG_BYTES, MLDSA87_PK_BYTES, MLDSA87_SIG_BYTES, MLDSA87_SK_BYTES, MlDsa87,
    };
    let _g = crate::common::ValgrindCapGuard::enter();
    let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    macro_rules! check_mldsa {
        ($ty:ty, $signer_ty:ty, $pk_len:expr, $sk_len:expr, $sig_len:expr, $seed_byte:expr) => {{
            let mut seed = [0u8; 32];
            let mut rnd = [0u8; 32];
            crate::common::fill_pattern(&mut seed, $seed_byte);
            crate::common::fill_pattern(&mut rnd, $seed_byte + 1);

            let mut pk = vec![0u8; $pk_len];
            let mut sk = vec![0u8; $sk_len];
            <$ty>::keygen_from_seed(&mut pk, Some(&mut sk), &seed, &mut ws).expect("mldsa keygen");

            ctgrind_taint(&sk[32..64]);
            ctgrind_taint(&sk[128..]);
            ctgrind_taint(&rnd);

            let signer = <$signer_ty>::from_expanded(&sk, &mut ws).expect("mldsa signer");
            let mut sig = vec![0u8; $sig_len];
            signer
                .sign(
                    &mut sig,
                    b"ctgrind mldsa",
                    b"ctx",
                    MlDsaSignOpts::hedged(&rnd),
                    &mut ws,
                )
                .expect("mldsa sign");
            signer
                .sign(
                    &mut sig,
                    b"ctgrind mldsa",
                    b"ctx",
                    MlDsaSignOpts::deterministic().checked(),
                    &mut ws,
                )
                .expect("mldsa sign_det_checked");
        }};
    }

    check_mldsa!(
        MlDsa44,
        MlDsa44Signer,
        MLDSA44_PK_BYTES,
        MLDSA44_SK_BYTES,
        MLDSA44_SIG_BYTES,
        0x91
    );
    check_mldsa!(
        MlDsa65,
        MlDsa65Signer,
        MLDSA65_PK_BYTES,
        MLDSA65_SK_BYTES,
        MLDSA65_SIG_BYTES,
        0x93
    );
    check_mldsa!(
        MlDsa87,
        MlDsa87Signer,
        MLDSA87_PK_BYTES,
        MLDSA87_SK_BYTES,
        MLDSA87_SIG_BYTES,
        0x95
    );
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn mldsa_dudect() {
    let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let mut pk = [0u8; MLDSA65_PK_BYTES];
    let mut base_sk = [0u8; MLDSA65_SK_BYTES];
    MlDsa65::keygen_from_seed(&mut pk, Some(&mut base_sk), &[0x91u8; 32], &mut ws)
        .expect("mldsa65 kg");
    // Flip a `tr` byte so both classes follow the identical `Err(InvalidKey)` drop path while
    // sharing the same public `rho` (eliminating public ExpandA rejection variance).
    base_sk[64] ^= 0x01;

    sweep_tiers("mldsa", |_| {
        let mut ws = Workspace::new(&mut ws_buf);
        // Secret polynomial unpacking, norm checks, s_dbl packing, NTT, A*s1+s2, power2round, t0 check.
        run_single_tier(
            "mldsa65_from_expanded_secret",
            DudectConfig::slow(),
            |cls, rng| {
                let mut sk = base_sk;
                if cls == 0 {
                    sk[32..64].fill(0);
                    sk[128..].fill(0);
                } else {
                    rng.fill(&mut sk[32..64]);
                    rng.fill(&mut sk[128..]);
                }
                sk
            },
            |sk, reps| {
                for _ in 0..reps {
                    let _ = black_box(MlDsa65Signer::from_expanded(black_box(sk), &mut ws));
                }
            },
        );

        // Verify bad-eta vs bad-tr both run the full constant-time validation without early exit.
        run_single_tier(
            "mldsa65_from_expanded_reject",
            DudectConfig::slow(),
            |cls, _rng| {
                let mut sk = base_sk;
                if cls == 0 {
                    // Corrupt first packed eta nibble (> 2*eta = 8 for ML-DSA-65) so `bad_eta != 0`.
                    sk[128] = 0xff;
                } else {
                    // Leave s1/s2/t0 valid; only `tr` fails at the very end.
                    sk[127] ^= 0x01;
                }
                sk
            },
            |sk, reps| {
                for _ in 0..reps {
                    let _ = black_box(MlDsa65Signer::from_expanded(black_box(sk), &mut ws));
                }
            },
        );
    });
}
