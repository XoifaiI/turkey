use std::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::curve25519::{
    ED25519_BATCH_WS_BYTES, Ed25519, Ed25519BatchItem, Ed25519Signer, Ed25519Verifier, X25519,
    X25519Peer,
};
use turkey::{Error, Workspace, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, pattern_bytes,
    proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

const ED25519_L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

const ED25519_SMALL_ORDER_POINTS: [[u8; 32]; 8] = [
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ],
    [
        0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0x80,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
];

const X25519_LOW_ORDER_U: [[u8; 32]; 10] = [
    [0u8; 32],
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0x80,
    ],
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0x80,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
];

fn add_le32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

#[test]
fn curve25519_contract_send_sync_redacted_and_torsion_rejection() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<X25519Peer>();
    assert_send_sync::<Ed25519Signer>();
    assert_send_sync::<Ed25519Verifier>();
    assert_send_sync::<Ed25519BatchItem<'_>>();

    let signer = Ed25519Signer::new(&[0xdeu8; 32]).expect("ed signer");
    assert_redacted(&signer);

    for pk in &ED25519_SMALL_ORDER_POINTS {
        assert_eq!(Ed25519Verifier::new(pk).unwrap_err(), Error::InvalidKey);
        assert_eq!(
            Ed25519::verify(pk, &[0u8; 64], b"msg"),
            Err(Error::InvalidKey)
        );
    }

    let mut non_canon_y = [0xffu8; 32];
    non_canon_y[0] = 0xed;
    non_canon_y[31] = 0x7f;
    assert_eq!(
        Ed25519Verifier::new(&non_canon_y).unwrap_err(),
        Error::InvalidKey
    );
}

#[test]
fn curve25519_x25519_low_order_non_canonical_and_peer_fallback() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);
    let sk = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];

    let mut u9 = [0u8; 32];
    u9[0] = 9;
    let mut u9_hi = u9;
    u9_hi[31] |= 0x80;
    let mut u_p_plus_9 = [0xffu8; 32];
    u_p_plus_9[0] = 0xf6;
    u_p_plus_9[31] = 0x7f;
    let mut u_p_plus_9_hi = u_p_plus_9;
    u_p_plus_9_hi[31] |= 0x80;

    let mut twist_u2 = [0u8; 32];
    twist_u2[0] = 2;
    let mut twist_u3 = [0u8; 32];
    twist_u3[0] = 3;

    for &mask in &tiers {
        set_cap_mask(mask);

        for u in &X25519_LOW_ORDER_U {
            assert_eq!(X25519::exchange(&sk, u), Err(Error::LowOrderPoint));
            assert_eq!(X25519::exchange_raw(&sk, u).expect("raw"), [0u8; 32]);

            let peer = X25519Peer::new(u).expect("low-order peer init");
            assert!(
                format!("{peer:?}").contains("has_comb: false"),
                "low-order peer should use ladder fallback"
            );
            assert_eq!(peer.exchange(&sk), Err(Error::LowOrderPoint));

            let mut ss_out = [[0xa5u8; 32]; 1];
            assert_eq!(
                X25519::exchange_batch(&mut ss_out, &[sk], &[*u]),
                Err(Error::LowOrderPoint)
            );
            assert_eq!(ss_out[0], [0u8; 32]);
        }

        let pk_expected = X25519::public_from_secret(&sk).expect("pk");
        for u in [&u9, &u9_hi, &u_p_plus_9, &u_p_plus_9_hi] {
            assert_eq!(X25519::exchange(&sk, u).expect("non-canon ex"), pk_expected);
            assert_eq!(
                X25519::exchange_raw(&sk, u).expect("non-canon raw"),
                pk_expected
            );
            let peer = X25519Peer::new(u).expect("non-canon peer");
            assert!(
                format!("{peer:?}").contains("has_comb: true"),
                "prime-order peer should build comb"
            );
            assert_eq!(peer.exchange(&sk).expect("non-canon peer ex"), pk_expected);
        }

        for twist_u in [&twist_u2, &twist_u3] {
            let expected = X25519::exchange(&sk, twist_u).expect("twist ex");
            let peer = X25519Peer::new(twist_u).expect("twist peer");
            assert!(
                format!("{peer:?}").contains("has_comb: false"),
                "twist peer should use ladder fallback"
            );
            assert_eq!(peer.exchange(&sk).expect("twist peer ex"), expected);
        }
    }
}

#[test]
fn curve25519_x25519_batch_sizes_mismatch_and_zeroization() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    const MAX_N: usize = 17;
    let mut sks = [[0u8; 32]; MAX_N];
    let mut pks = [[0u8; 32]; MAX_N];
    for i in 0..MAX_N {
        sks[i].fill((i as u8).wrapping_mul(29).wrapping_add(5));
        pks[i] = X25519::public_from_secret(&sks[i]).expect("pk");
    }

    for &mask in &tiers {
        set_cap_mask(mask);

        for &n in &[0usize, 1, 2, 3, 7, 8, 9, 17] {
            let mut ss_out = vec![[0xa5u8; 32]; n];
            X25519::exchange_batch(&mut ss_out, &sks[..n], &pks[..n]).expect("batch");
            for i in 0..n {
                assert_eq!(ss_out[i], X25519::exchange(&sks[i], &pks[i]).expect("one"));
            }
        }

        let mut ss_mismatch = [[0xa5u8; 32]; 3];
        assert_eq!(
            X25519::exchange_batch(&mut ss_mismatch, &sks[..2], &pks[..3]),
            Err(Error::InvalidInput)
        );
        assert!(ss_mismatch.iter().all(|s| *s == [0u8; 32]));

        ss_mismatch = [[0xa5u8; 32]; 3];
        assert_eq!(
            X25519::exchange_batch(&mut ss_mismatch, &sks[..3], &pks[..2]),
            Err(Error::InvalidInput)
        );
        assert!(ss_mismatch.iter().all(|s| *s == [0u8; 32]));

        for &(n, bad_lane) in &[(2usize, 0usize), (8, 5), (9, 8)] {
            let mut bad_pks = pks[..n].to_vec();
            bad_pks[bad_lane] = X25519_LOW_ORDER_U[2];
            let mut ss_out = vec![[0xa5u8; 32]; n];
            assert_eq!(
                X25519::exchange_batch(&mut ss_out, &sks[..n], &bad_pks),
                Err(Error::LowOrderPoint)
            );
            assert!(
                ss_out.iter().all(|s| *s == [0u8; 32]),
                "all lanes must be zeroized on low-order error (n={n}, bad={bad_lane})"
            );
        }
    }
}

#[test]
fn curve25519_ed25519_strict_sig_validation_and_signing_modes() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let seed = [0x37u8; 32];
    let msg = b"ed25519 strict edge validation";
    let signer = Ed25519Signer::new(&seed).expect("signer");
    let pk = signer.public_key();
    assert_eq!(Ed25519::keygen_from_seed(&seed).expect("keygen"), pk);

    let sig_det = signer.sign_deterministic(msg).expect("det");
    let sig_det_chk = signer.sign_deterministic_checked(msg).expect("det chk");
    assert_eq!(sig_det, sig_det_chk);

    let zero_rnd = [0u8; 32];
    let rnd_a = [0x11u8; 32];
    let sig_hedged_zero = signer.sign(msg, &zero_rnd).expect("hedged zero");
    let sig_hedged_zero_chk = signer
        .sign_checked(msg, &zero_rnd)
        .expect("hedged zero chk");
    assert_eq!(sig_hedged_zero, sig_hedged_zero_chk);
    assert_ne!(
        sig_hedged_zero, sig_det,
        "hedged signing must be domain-separated from deterministic even with zero rnd32"
    );
    let sig_hedged_a = signer.sign(msg, &rnd_a).expect("hedged a");
    let sig_hedged_a_chk = signer.sign_checked(msg, &rnd_a).expect("hedged a chk");
    assert_eq!(sig_hedged_a, sig_hedged_a_chk);
    assert_ne!(sig_hedged_a, sig_hedged_zero);

    let mut bad_sigs: Vec<[u8; 64]> = Vec::new();

    // S == L, S == L + 1, S == 2^256 - 1, and malleable S_valid + L.
    let mut s_eq_l = sig_det;
    s_eq_l[32..64].copy_from_slice(&ED25519_L_BYTES);
    bad_sigs.push(s_eq_l);

    let mut s_l_plus_1 = s_eq_l;
    s_l_plus_1[32] = s_l_plus_1[32].wrapping_add(1);
    bad_sigs.push(s_l_plus_1);

    let mut s_max = sig_det;
    s_max[32..64].fill(0xff);
    bad_sigs.push(s_max);

    let mut s_malleated = sig_det;
    let s_valid: [u8; 32] = sig_det[32..64].try_into().expect("32");
    s_malleated[32..64].copy_from_slice(&add_le32(&s_valid, &ED25519_L_BYTES));
    bad_sigs.push(s_malleated);

    // R non-canonical y == p and y == p + 1.
    let mut r_eq_p = sig_det;
    r_eq_p[0..32].fill(0xff);
    r_eq_p[0] = 0xed;
    r_eq_p[31] = 0x7f;
    bad_sigs.push(r_eq_p);

    let mut r_p_plus_1 = r_eq_p;
    r_p_plus_1[0] = 0xee;
    bad_sigs.push(r_p_plus_1);

    // R with x = 0 and sign bit 1 (y = 1 and y = p - 1 with bit 255 set).
    let mut r_x0_y1_sign1 = sig_det;
    r_x0_y1_sign1[0..32].fill(0);
    r_x0_y1_sign1[0] = 1;
    r_x0_y1_sign1[31] = 0x80;
    bad_sigs.push(r_x0_y1_sign1);

    let mut r_x0_pm1_sign1 = sig_det;
    r_x0_pm1_sign1[0..32].fill(0xff);
    r_x0_pm1_sign1[0] = 0xec;
    bad_sigs.push(r_x0_pm1_sign1);

    // R with canonical y = 2 (off-curve: no square root for x^2).
    let mut r_off_curve = sig_det;
    r_off_curve[0..32].fill(0);
    r_off_curve[0] = 2;
    bad_sigs.push(r_off_curve);

    // All 8 small-order R points.
    for so in &ED25519_SMALL_ORDER_POINTS {
        let mut r_small = sig_det;
        r_small[0..32].copy_from_slice(so);
        bad_sigs.push(r_small);
    }

    let rnd_batch = [0x6bu8; 32];
    let mut ws_buf = vec![0u8; ED25519_BATCH_WS_BYTES];

    for &mask in &tiers {
        set_cap_mask(mask);
        let verifier = Ed25519Verifier::new(&pk).expect("verifier");

        for valid_sig in [&sig_det, &sig_hedged_zero, &sig_hedged_a] {
            Ed25519::verify(&pk, valid_sig, msg).expect("verify");
            verifier.verify(valid_sig, msg).expect("prepared verify");
        }

        for bad_sig in &bad_sigs {
            assert_eq!(
                Ed25519::verify(&pk, bad_sig, msg),
                Err(Error::InvalidSignature)
            );
            assert_eq!(verifier.verify(bad_sig, msg), Err(Error::InvalidSignature));
        }

        // Batch verify and filter with mixed valid + every bad signature variant.
        let mut all_sigs = Vec::with_capacity(bad_sigs.len() + 2);
        all_sigs.push(sig_det);
        all_sigs.extend_from_slice(&bad_sigs);
        all_sigs.push(sig_hedged_a);
        let items: Vec<Ed25519BatchItem<'_>> = all_sigs
            .iter()
            .map(|sig| Ed25519BatchItem { pk: &pk, sig, msg })
            .collect();
        let mut ws = Workspace::new(&mut ws_buf);
        assert_eq!(
            Ed25519::verify_batch(&items, &rnd_batch, &mut ws),
            Err(Error::InvalidSignature)
        );
        let mut valid_out = vec![true; items.len()];
        Ed25519::verify_batch_filter(&mut valid_out, &items, &rnd_batch, &mut ws)
            .expect("filter mixed");
        for (i, &v) in valid_out.iter().enumerate() {
            assert_eq!(v, i == 0 || i == items.len() - 1, "mismatch at {i}");
        }
    }
}

#[test]
fn curve25519_ed25519_batch_edges_and_errors() {
    let _g = CapReadGuard::enter();

    const MAX_N: usize = 9;
    let signer = Ed25519Signer::new(&[0x24u8; 32]).expect("signer");
    let pk = signer.public_key();
    let msgs: Vec<Vec<u8>> = (0..MAX_N).map(|i| pattern_bytes(i * 5, i as u8)).collect();
    let sigs: Vec<[u8; 64]> = msgs
        .iter()
        .map(|m| signer.sign_deterministic(m).expect("sign"))
        .collect();
    let items: Vec<Ed25519BatchItem<'_>> = (0..MAX_N)
        .map(|i| Ed25519BatchItem {
            pk: &pk,
            sig: &sigs[i],
            msg: &msgs[i],
        })
        .collect();
    let rnd = [0x88u8; 32];

    // Empty batch succeeds even with a 0-byte workspace.
    let mut empty_buf = [];
    let mut empty_ws = Workspace::new(&mut empty_buf);
    Ed25519::verify_batch(&[], &rnd, &mut empty_ws).expect("empty batch");
    let mut empty_out: [bool; 0] = [];
    Ed25519::verify_batch_filter(&mut empty_out, &[], &rnd, &mut empty_ws).expect("empty filter");

    let mut ws_buf = vec![0u8; ED25519_BATCH_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    for &n in &[0usize, 1, 2, 7, 8, 9] {
        Ed25519::verify_batch(&items[..n], &rnd, &mut ws).expect("batch n");
        let mut out = vec![false; n];
        Ed25519::verify_batch_filter(&mut out, &items[..n], &rnd, &mut ws).expect("filter n");
        assert!(out.iter().all(|&v| v));
    }

    // Mismatched valid_out length returns InvalidInput and clears valid_out.
    let mut wrong_len = [true; 3];
    assert_eq!(
        Ed25519::verify_batch_filter(&mut wrong_len, &items[..2], &rnd, &mut ws),
        Err(Error::InvalidInput)
    );
    assert!(wrong_len.iter().all(|&v| !v));

    let mut non_empty_for_empty = [true; 2];
    assert_eq!(
        Ed25519::verify_batch_filter(&mut non_empty_for_empty, &[], &rnd, &mut ws),
        Err(Error::InvalidInput)
    );
    assert!(non_empty_for_empty.iter().all(|&v| !v));

    // Short workspace returns BufferTooSmall and clears valid_out.
    let mut small_buf = [0u8; 1024];
    let mut small_ws = Workspace::new(&mut small_buf);
    for &n in &[1usize, 8] {
        assert_eq!(
            Ed25519::verify_batch(&items[..n], &rnd, &mut small_ws),
            Err(Error::BufferTooSmall)
        );
        let mut out = vec![true; n];
        assert_eq!(
            Ed25519::verify_batch_filter(&mut out, &items[..n], &rnd, &mut small_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(out.iter().all(|&v| !v));
    }
}

#[test]
fn curve25519_unsupported_cpu() {
    let _cap = CapWriteGuard::enter();

    let sk = [0x11u8; 32];
    let pk_x = X25519::public_from_secret(&sk).expect("x pk");
    let peer = X25519Peer::new(&pk_x).expect("x peer");
    let signer = Ed25519Signer::new(&sk).expect("ed signer");
    let pk_ed = signer.public_key();
    let verifier = Ed25519Verifier::new(&pk_ed).expect("ed verifier");
    let sig = signer.sign_deterministic(b"msg").expect("sig");
    let rnd = [0x22u8; 32];
    let item = [Ed25519BatchItem {
        pk: &pk_ed,
        sig: &sig,
        msg: b"msg",
    }];
    let mut ws_buf = vec![0u8; ED25519_BATCH_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    set_cap_mask(0);

    assert_eq!(X25519::public_from_secret(&sk), Err(Error::UnsupportedCpu));
    assert_eq!(X25519::exchange(&sk, &pk_x), Err(Error::UnsupportedCpu));
    assert_eq!(X25519::exchange_raw(&sk, &pk_x), Err(Error::UnsupportedCpu));
    assert_eq!(X25519Peer::new(&pk_x).unwrap_err(), Error::UnsupportedCpu);
    assert_eq!(peer.exchange(&sk), Err(Error::UnsupportedCpu));

    let mut ss_out = [[0xa5u8; 32]; 2];
    assert_eq!(
        X25519::exchange_batch(&mut ss_out, &[sk, sk], &[pk_x, pk_x]),
        Err(Error::UnsupportedCpu)
    );
    assert!(ss_out.iter().all(|s| *s == [0u8; 32]));
    assert_eq!(
        X25519::exchange_batch(&mut [], &[], &[]),
        Err(Error::UnsupportedCpu)
    );

    assert_eq!(Ed25519::keygen_from_seed(&sk), Err(Error::UnsupportedCpu));
    assert_eq!(Ed25519Signer::new(&sk).unwrap_err(), Error::UnsupportedCpu);
    assert_eq!(signer.sign(b"msg", &rnd), Err(Error::UnsupportedCpu));
    assert_eq!(
        signer.sign_deterministic(b"msg"),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        signer.sign_checked(b"msg", &rnd),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        signer.sign_deterministic_checked(b"msg"),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        Ed25519Verifier::new(&pk_ed).unwrap_err(),
        Error::UnsupportedCpu
    );
    assert_eq!(verifier.verify(&sig, b"msg"), Err(Error::UnsupportedCpu));
    assert_eq!(
        Ed25519::verify(&pk_ed, &sig, b"msg"),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        Ed25519::verify_batch(&[], &rnd, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        Ed25519::verify_batch(&item, &rnd, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    let mut valid_out = [true; 1];
    assert_eq!(
        Ed25519::verify_batch_filter(&mut valid_out, &item, &rnd, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(!valid_out[0]);
}

#[test]
fn curve25519_x25519_rfc7748_1000_iterations_kat() {
    let _g = CapReadGuard::enter();
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;
    for _ in 0..1000 {
        let next = X25519::exchange_raw(&k, &u).expect("x25519 iter");
        u = k;
        k = next;
    }
    let expected = [
        0x68, 0x4c, 0xf5, 0x9b, 0xa8, 0x33, 0x09, 0x55, 0x28, 0x00, 0xef, 0x56, 0x6f, 0x2f, 0x4d,
        0x3c, 0x1c, 0x38, 0x87, 0xc4, 0x93, 0x60, 0xe3, 0x87, 0x5f, 0x2e, 0xb9, 0x4d, 0x99, 0x53,
        0x2c, 0x51,
    ];
    assert_eq!(k, expected);
}

#[test]
fn curve25519_ed25519_batch_multi_chunk_and_bisection() {
    let _g = CapReadGuard::enter();
    const N: usize = 150;
    let mut pks = Vec::with_capacity(N);
    let mut sigs = Vec::with_capacity(N);
    let mut msgs = Vec::with_capacity(N);

    let shared_signer = Ed25519Signer::new(&[0xaau8; 32]).expect("shared signer");
    for i in 0..N {
        let msg = pattern_bytes(i % 73, i as u8);
        if i % 5 == 0 {
            pks.push(shared_signer.public_key());
            sigs.push(shared_signer.sign_deterministic(&msg).expect("sign"));
        } else {
            let mut seed = [0u8; 32];
            seed[0] = i as u8;
            seed[1] = (i >> 8) as u8;
            let signer = Ed25519Signer::new(&seed).expect("signer");
            pks.push(signer.public_key());
            sigs.push(signer.sign_deterministic(&msg).expect("sign"));
        }
        msgs.push(msg);
    }

    let rnd = [0x5cu8; 32];
    let mut ws_buf = vec![0u8; ED25519_BATCH_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    let items: Vec<Ed25519BatchItem<'_>> = (0..N)
        .map(|i| Ed25519BatchItem {
            pk: &pks[i],
            sig: &sigs[i],
            msg: &msgs[i],
        })
        .collect();
    Ed25519::verify_batch(&items, &rnd, &mut ws).expect("all valid batch");
    let mut valid_out = vec![false; N];
    Ed25519::verify_batch_filter(&mut valid_out, &items, &rnd, &mut ws).expect("filter all valid");
    assert!(valid_out.iter().all(|&v| v));

    for bad_idx in [0usize, 77, 127, 128, N - 1] {
        let mut mutated = sigs.clone();
        mutated[bad_idx][0] ^= 0x80;
        let bad_items: Vec<Ed25519BatchItem<'_>> = (0..N)
            .map(|i| Ed25519BatchItem {
                pk: &pks[i],
                sig: &mutated[i],
                msg: &msgs[i],
            })
            .collect();
        assert_eq!(
            Ed25519::verify_batch(&bad_items, &rnd, &mut ws),
            Err(Error::InvalidSignature)
        );
        Ed25519::verify_batch_filter(&mut valid_out, &bad_items, &rnd, &mut ws)
            .expect("filter single bad");
        for (i, &v) in valid_out.iter().enumerate() {
            assert_eq!(v, i != bad_idx, "mismatch at index {i} (bad={bad_idx})");
        }
    }

    let mut scattered = sigs.clone();
    let bad_set: Vec<usize> = (0..N).filter(|i| i % 10 == 3).collect();
    for &idx in &bad_set {
        scattered[idx][31] ^= 0x01;
    }
    let scattered_items: Vec<Ed25519BatchItem<'_>> = (0..N)
        .map(|i| Ed25519BatchItem {
            pk: &pks[i],
            sig: &scattered[i],
            msg: &msgs[i],
        })
        .collect();
    Ed25519::verify_batch_filter(&mut valid_out, &scattered_items, &rnd, &mut ws)
        .expect("filter scattered");
    for (i, &v) in valid_out.iter().enumerate() {
        assert_eq!(v, !bad_set.contains(&i), "scattered mismatch at {i}");
    }
}

#[test]
fn curve25519_proptest_cross_tier_and_tamper() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(24));
    let strat = (
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        prop_vec(any::<u8>(), 0..256),
        0usize..64,
    );
    runner
        .run(&strat, |(sk_a, sk_b, msg, flip_pos)| {
            let mut ref_ss = [0u8; 32];
            let mut ref_pk = [0u8; 32];
            let mut ref_sig = [0u8; 64];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let pk_a = X25519::public_from_secret(&sk_a).expect("pk_a");
                let pk_b = X25519::public_from_secret(&sk_b).expect("pk_b");
                let ss_ab = X25519::exchange(&sk_a, &pk_b).expect("ss_ab");
                let ss_ba = X25519::exchange(&sk_b, &pk_a).expect("ss_ba");
                prop_assert_eq!(ss_ab, ss_ba);

                let peer = X25519Peer::new(&pk_b).expect("peer");
                prop_assert_eq!(peer.exchange(&sk_a).expect("peer ex"), ss_ab);

                let signer = Ed25519Signer::new(&sk_a).expect("signer");
                let sig = signer.sign_deterministic(&msg).expect("sign");
                Ed25519::verify(&signer.public_key(), &sig, &msg).expect("verify");

                let mut bad_sig = sig;
                bad_sig[flip_pos] ^= 1;
                prop_assert_eq!(
                    Ed25519::verify(&signer.public_key(), &bad_sig, &msg),
                    Err(Error::InvalidSignature)
                );

                if idx == 0 {
                    ref_ss = ss_ab;
                    ref_pk = signer.public_key();
                    ref_sig = sig;
                } else {
                    prop_assert_eq!(ss_ab, ref_ss);
                    prop_assert_eq!(signer.public_key(), ref_pk);
                    prop_assert_eq!(sig, ref_sig);
                }
            }
            Ok(())
        })
        .expect("curve25519 proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn curve25519_ctgrind() {
    use turkey::ct::ctgrind_taint;
    let _g = crate::common::ValgrindCapGuard::enter();
    #[cfg(target_arch = "x86_64")]
    if !turkey::caps().contains(turkey::CpuCaps::X86_ADX) {
        eprintln!("curve25519_ctgrind: skipped (Valgrind VEX x86-64 lacks ADX emulation)");
        return;
    }

    let mut alice_sk = [0u8; 32];
    let mut bob_sk = [0u8; 32];
    let mut ed_seed = [0u8; 32];
    let mut rnd32 = [0u8; 32];
    crate::common::fill_pattern(&mut alice_sk, 0x41);
    crate::common::fill_pattern(&mut bob_sk, 0x42);
    crate::common::fill_pattern(&mut ed_seed, 0x43);
    crate::common::fill_pattern(&mut rnd32, 0x44);

    let bob_pk = X25519::public_from_secret(&bob_sk).expect("bob pk");
    let peer = X25519Peer::new(&bob_pk).expect("peer");

    ctgrind_taint(&alice_sk);
    ctgrind_taint(&ed_seed);
    ctgrind_taint(&rnd32);

    let _ = X25519::public_from_secret(&alice_sk).expect("alice pk");
    let _ = X25519::exchange(&alice_sk, &bob_pk).expect("x25519");
    let _ = X25519::exchange_raw(&alice_sk, &bob_pk).expect("x25519 raw");
    let _ = peer.exchange(&alice_sk).expect("x25519 peer");

    let sks = [alice_sk; 4];
    let pks = [bob_pk; 4];
    let mut sss = [[0u8; 32]; 4];
    X25519::exchange_batch(&mut sss, &sks, &pks).expect("x25519 batch");

    let signer = Ed25519Signer::new(&ed_seed).expect("ed signer");
    let _ = signer.sign(b"ctgrind message", &rnd32).expect("ed sign");
    let _ = signer
        .sign_deterministic(b"ctgrind message")
        .expect("ed sign det");
    let _ = signer
        .sign_checked(b"ctgrind message", &rnd32)
        .expect("ed sign checked");
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn curve25519_dudect() {
    sweep_tiers("curve25519", |_| {
        let peer_pk = X25519::public_from_secret(&[0x77u8; 32]).expect("peer pk");
        run_single_tier(
            "x25519_exchange",
            DudectConfig::medium(),
            |cls, rng| {
                let mut sk = [0u8; 32];
                if cls == 1 {
                    rng.fill(&mut sk);
                }
                sk
            },
            |sk, reps| {
                for _ in 0..reps {
                    let _ = black_box(X25519::exchange(black_box(sk), black_box(&peer_pk)));
                }
            },
        );

        let peer = X25519Peer::new(&peer_pk).expect("peer");
        run_single_tier(
            "x25519_peer_exchange",
            DudectConfig::medium(),
            |cls, rng| {
                let mut sk = [0u8; 32];
                if cls == 1 {
                    rng.fill(&mut sk);
                }
                sk
            },
            |sk, reps| {
                for _ in 0..reps {
                    let _ = black_box(peer.exchange(black_box(sk)));
                }
            },
        );

        run_single_tier(
            "ed25519_sign_det",
            DudectConfig::medium(),
            |cls, rng| {
                let mut seed = [0u8; 32];
                if cls == 1 {
                    rng.fill(&mut seed);
                }
                Ed25519Signer::new(&seed).expect("ed signer")
            },
            |signer, reps| {
                for _ in 0..reps {
                    let _ = black_box(signer.sign_deterministic(black_box(b"dudect ed25519 msg")));
                }
            },
        );
    });
}
