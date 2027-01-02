#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::curve25519::{
    ED25519_BATCH_WS_BYTES, Ed25519, Ed25519BatchItem, Ed25519Signer, Ed25519Verifier, X25519,
    X25519Peer,
};
use turkey::{Error, Workspace, set_cap_mask};
use turkey_fuzz::{
    CapResetGuard, ED25519_L_BYTES, ED25519_SMALL_ORDER_CANONICAL,
    ED25519_SMALL_ORDER_NONCANONICAL, X25519_LOW_ORDER, active_tiers, add_ed25519_jl,
};

const BATCH_SIZES: &[usize] = &[0, 1, 2, 15, 16, 17, 31, 32, 33, 64, 65, 128, 129];

#[derive(Arbitrary, Debug)]
struct BatchMsmCase {
    seed: [u8; 32],
    rnd: [u8; 32],
    size_pick: u8,
    bad_pos: u8,
    inject_bad: bool,
    inject_torsion: bool,
    duplicate_key: bool,
}

#[derive(Arbitrary, Debug)]
enum CurveAction {
    /// C1–C4: X25519 clamping, low-order, non-canonical u, comb vs ladder, and 4/8-way SIMD batches.
    X25519Edges {
        sk: [u8; 32],
        sk_b: [u8; 32],
        peer_u: [u8; 32],
        low_idx: u8,
        set_hi_bit: bool,
        batch_len: u8,
    },
    /// E1–E3: Ed25519 S range (`S + jL`, `S = L`, `[L, 2^253)`), small-order & non-canonical A/R.
    Ed25519MalleabilityAndTorsion {
        seed: [u8; 32],
        msg: Vec<u8>,
        j_mul: u8,
        small_idx: u8,
        noncanon_idx: u8,
    },
    /// E4, E6, M1–M4: Batch verify vs single across Pippenger MSM thresholds (0..=129) with poisoned items.
    Ed25519BatchMsm(BatchMsmCase),
}

fn fuzz_x25519_edges(
    tiers: &[u64],
    sk: &[u8; 32],
    sk_b: &[u8; 32],
    peer_u: &[u8; 32],
    low_idx: u8,
    set_hi_bit: bool,
    batch_len: u8,
) {
    let base9 = {
        let mut b = [0u8; 32];
        b[0] = 9;
        b
    };
    let n_batch = 1 + (usize::from(batch_len) % 24);
    let mut ref_pk = [0u8; 32];
    let mut ref_dh = None;

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);

        // C1: flipping clamped bits (0, 1, 2, 254, 255) must not change the output.
        let pk = X25519::public_from_secret(sk).expect("pk");
        let mut sk_flipped = *sk;
        sk_flipped[0] ^= 0x07;
        sk_flipped[31] ^= 0xc0;
        assert_eq!(X25519::public_from_secret(&sk_flipped).expect("pk2"), pk);

        // C4: comb table `public_from_secret` == Montgomery ladder on u = 9; DH symmetry.
        assert_eq!(X25519::exchange_raw(sk, &base9).expect("ladder9"), pk);
        let pk_b = X25519::public_from_secret(sk_b).expect("pk_b");
        assert_eq!(X25519::exchange(sk, &pk_b), X25519::exchange(sk_b, &pk));

        // C2: all 7 low-order u values (with optional bit 255 set) produce 0 raw / LowOrderPoint.
        let mut low_u = X25519_LOW_ORDER[usize::from(low_idx) % X25519_LOW_ORDER.len()];
        if set_hi_bit {
            low_u[31] |= 0x80;
        }
        assert_eq!(
            X25519::exchange_raw(sk, &low_u).expect("low raw"),
            [0u8; 32]
        );
        assert_eq!(X25519::exchange(sk, &low_u), Err(Error::LowOrderPoint));
        let low_peer = X25519Peer::new(&low_u).expect("low peer");
        assert_eq!(low_peer.exchange(sk), Err(Error::LowOrderPoint));

        // C3: bit 255 on any u is ignored; non-canonical p..p+18 match reduced value.
        let mut u_hi = *peer_u;
        u_hi[31] ^= 0x80;
        let r_a = X25519::exchange(sk, peer_u);
        let r_b = X25519::exchange(sk, &u_hi);
        assert_eq!(r_a, r_b);
        let p_obj = X25519Peer::new(peer_u).expect("peer");
        assert_eq!(p_obj.exchange(sk), r_a);

        // SIMD batch (up to 24 keys, covering 4-way and 8-way batch kernels).
        let mut sks = Vec::with_capacity(n_batch);
        let mut pks = Vec::with_capacity(n_batch);
        for i in 0..n_batch {
            let mut s = *sk;
            s[0] = s[0].wrapping_add(i as u8);
            s[15] ^= (i as u8).wrapping_mul(37);
            let p = X25519::public_from_secret(&s).expect("bp");
            sks.push(s);
            pks.push(p);
        }
        let mut out = vec![[0x5au8; 32]; n_batch];
        X25519::exchange_batch(&mut out, &sks, &pks).expect("x25519 batch");
        for i in 0..n_batch {
            assert_eq!(out[i], X25519::exchange(&sks[i], &pks[i]).expect("single"));
        }

        if idx == 0 {
            ref_pk = pk;
            ref_dh = Some(r_a);
        } else {
            assert_eq!(pk, ref_pk);
            assert_eq!(Some(r_a), ref_dh);
        }
    }
}

fn fuzz_ed25519_edges(
    tiers: &[u64],
    seed: &[u8; 32],
    msg: &[u8],
    j_mul: u8,
    small_idx: u8,
    noncanon_idx: u8,
) {
    if msg.len() > 1024 {
        return;
    }
    let j = 1 + (j_mul % 15);
    let small_pt = ED25519_SMALL_ORDER_CANONICAL[usize::from(small_idx) % 8];
    let noncanon_pt = ED25519_SMALL_ORDER_NONCANONICAL[usize::from(noncanon_idx) % 6];
    let mut ref_sig = [0u8; 64];

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let signer = Ed25519Signer::new(seed).expect("signer");
        let pk = signer.public_key();
        let sig = signer.sign_deterministic(msg).expect("sign");
        Ed25519::verify(&pk, &sig, msg).expect("valid");

        // E1: S + jL (j in 1..=15) and S = L must be rejected.
        let s_orig: [u8; 32] = sig[32..64].try_into().expect("32");
        let mut sig_malleated = sig;
        sig_malleated[32..64].copy_from_slice(&add_ed25519_jl(&s_orig, j));
        assert_eq!(
            Ed25519::verify(&pk, &sig_malleated, msg),
            Err(Error::InvalidSignature)
        );
        let mut sig_eq_l = sig;
        sig_eq_l[32..64].copy_from_slice(&ED25519_L_BYTES);
        assert_eq!(
            Ed25519::verify(&pk, &sig_eq_l, msg),
            Err(Error::InvalidSignature)
        );

        // E2 & E3: small-order and non-canonical encodings rejected in both A and R.
        assert!(Ed25519::verify(&small_pt, &sig, msg).is_err());
        assert!(Ed25519Verifier::new(&small_pt).is_err());
        assert!(Ed25519::verify(&noncanon_pt, &sig, msg).is_err());
        assert!(Ed25519Verifier::new(&noncanon_pt).is_err());

        let mut sig_small_r = sig;
        sig_small_r[..32].copy_from_slice(&small_pt);
        assert_eq!(
            Ed25519::verify(&pk, &sig_small_r, msg),
            Err(Error::InvalidSignature)
        );
        let mut sig_noncanon_r = sig;
        sig_noncanon_r[..32].copy_from_slice(&noncanon_pt);
        assert_eq!(
            Ed25519::verify(&pk, &sig_noncanon_r, msg),
            Err(Error::InvalidSignature)
        );

        if idx == 0 {
            ref_sig = sig;
        } else {
            assert_eq!(sig, ref_sig);
        }
    }
}

fn fuzz_ed25519_batch_msm(tiers: &[u64], case: &BatchMsmCase, ws: &mut Workspace<'_>) {
    let n = BATCH_SIZES[usize::from(case.size_pick) % BATCH_SIZES.len()];
    let mut pks = Vec::with_capacity(n);
    let mut sigs = Vec::with_capacity(n);
    let mut msgs = Vec::with_capacity(n);

    let shared_signer = Ed25519Signer::new(&case.seed).expect("shared signer");
    let shared_pk = shared_signer.public_key();

    for i in 0..n {
        let msg = [
            (i & 0xff) as u8,
            ((i >> 8) & 0xff) as u8,
            case.seed[i % 32],
            case.rnd[i % 32],
        ];
        if case.duplicate_key {
            let sig = shared_signer.sign_deterministic(&msg).expect("sign");
            pks.push(shared_pk);
            sigs.push(sig);
        } else {
            let mut s = case.seed;
            s[0] = s[0].wrapping_add(i as u8);
            s[1] ^= (i as u8).wrapping_mul(17);
            let signer = Ed25519Signer::new(&s).expect("signer");
            let sig = signer.sign_deterministic(&msg).expect("sign");
            pks.push(signer.public_key());
            sigs.push(sig);
        }
        msgs.push(msg);
    }

    let mut expected_valid = vec![true; n];
    if n > 0 && case.inject_bad {
        let pos = usize::from(case.bad_pos) % n;
        sigs[pos][17] ^= 0x01;
        expected_valid[pos] = false;
    }
    if n > 1 && case.inject_torsion {
        let pos = (usize::from(case.bad_pos) + 1) % n;
        pks[pos] = ED25519_SMALL_ORDER_CANONICAL[usize::from(case.bad_pos) % 8];
        expected_valid[pos] = false;
    }

    let items: Vec<Ed25519BatchItem<'_>> = (0..n)
        .map(|i| Ed25519BatchItem {
            pk: &pks[i],
            sig: &sigs[i],
            msg: &msgs[i],
        })
        .collect();
    let all_valid = expected_valid.iter().all(|&v| v);

    for &mask in tiers {
        set_cap_mask(mask);
        let batch_res = Ed25519::verify_batch(&items, &case.rnd, ws);
        if all_valid {
            assert_eq!(batch_res, Ok(()));
        } else {
            assert_eq!(batch_res, Err(Error::InvalidSignature));
        }
        let mut valid_out = vec![false; n];
        Ed25519::verify_batch_filter(&mut valid_out, &items, &case.rnd, ws).expect("filter");
        assert_eq!(valid_out, expected_valid);
    }
}

fuzz_target!(|act: CurveAction| {
    let _reset = CapResetGuard;
    let tiers = active_tiers();
    let mut ws_buf = vec![0u8; ED25519_BATCH_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    match act {
        CurveAction::X25519Edges {
            sk,
            sk_b,
            peer_u,
            low_idx,
            set_hi_bit,
            batch_len,
        } => fuzz_x25519_edges(&tiers, &sk, &sk_b, &peer_u, low_idx, set_hi_bit, batch_len),
        CurveAction::Ed25519MalleabilityAndTorsion {
            seed,
            msg,
            j_mul,
            small_idx,
            noncanon_idx,
        } => fuzz_ed25519_edges(&tiers, &seed, &msg, j_mul, small_idx, noncanon_idx),
        CurveAction::Ed25519BatchMsm(case) => fuzz_ed25519_batch_msm(&tiers, &case, &mut ws),
    }
});
