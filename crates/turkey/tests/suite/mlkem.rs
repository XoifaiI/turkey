use std::hint::black_box;

use proptest::prelude::*;
use turkey::keccak::{Sha3_256, Shake256};
use turkey::mlkem::{
    MLKEM_WS_BYTES, MLKEM768_CT_BYTES, MLKEM768_DK_BYTES, MLKEM768_EK_BYTES, MlKem, MlKem512Dk,
    MlKem512Ek, MlKem512Params, MlKem768, MlKem768Dk, MlKem768Ek, MlKem768Params, MlKem1024Dk,
    MlKem1024Ek, MlKem1024Params, MlKemDk, MlKemEk, MlKemParams,
};
use turkey::{Error, Workspace, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

const MLKEM_POLYBYTES: usize = 384;
const MLKEM_Q: u16 = 3329;

fn set_coeff_12(poly_bytes: &mut [u8], coeff_idx: usize, val: u16) {
    let off = (coeff_idx / 2) * 3;
    if coeff_idx.is_multiple_of(2) {
        poly_bytes[off] = (val & 0xff) as u8;
        poly_bytes[off + 1] = (poly_bytes[off + 1] & 0xf0) | (((val >> 8) & 0x0f) as u8);
    } else {
        poly_bytes[off + 1] = (poly_bytes[off + 1] & 0x0f) | (((val & 0x0f) as u8) << 4);
        poly_bytes[off + 2] = ((val >> 4) & 0xff) as u8;
    }
}

fn check_validation_and_boundaries<P: MlKemParams>(med_ws_len: usize) {
    let s_len = P::EK_BYTES - 32;
    let k = s_len / MLKEM_POLYBYTES;

    let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0xdeu8; 64];
    let rand = [0x27u8; 32];

    let mut ek = vec![0u8; P::EK_BYTES];
    let mut dk = vec![0u8; P::DK_BYTES];
    MlKem::<P>::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("keygen");

    let mut ct = vec![0u8; P::CT_BYTES];
    let mut ss = [0u8; 32];
    MlKem::<P>::encaps(&mut ct, &mut ss, &ek, &rand, &mut ws).expect("encaps");

    let mut ss_raw = [0u8; 32];
    MlKem::<P>::decaps(&mut ss_raw, &dk, &ct, &mut ws).expect("decaps");
    assert_eq!(ss_raw, ss);

    // Prepared handles match raw operations and redact secrets.
    let ek_p = MlKemEk::<P>::new(&ek, &mut ws).expect("ek prepared");
    let dk_p = MlKemDk::<P>::from_seed(&seed, &mut ws).expect("dk from_seed");
    let dk_e = MlKemDk::<P>::from_expanded(&dk, &mut ws).expect("dk from_expanded");
    assert_redacted(&dk_p);
    assert_redacted(&dk_e);

    let mut ct_p = vec![0u8; P::CT_BYTES];
    let mut ss_p = [0u8; 32];
    ek_p.encaps(&mut ct_p, &mut ss_p, &rand, &mut ws)
        .expect("prep encaps");
    assert_eq!(ct_p, ct);
    assert_eq!(ss_p, ss);

    let mut ss_dp = [0u8; 32];
    let mut ss_de = [0u8; 32];
    dk_p.decaps(&mut ss_dp, &ct, &mut ws).expect("dk_p decaps");
    dk_e.decaps(&mut ss_de, &ct, &mut ws).expect("dk_e decaps");
    assert_eq!(ss_dp, ss);
    assert_eq!(ss_de, ss);

    // Implicit rejection equals SHAKE256(z || bad_ct).
    let mut bad_ct = ct.clone();
    bad_ct[P::CT_BYTES - 1] ^= 0x01;
    let mut sh = Shake256::new().expect("shake256");
    sh.update(&seed[32..64]);
    sh.update(&bad_ct);
    let mut expected_rej = [0u8; 32];
    sh.finalize_xof().read(&mut expected_rej);
    assert_ne!(expected_rej, ss);

    for out in [
        {
            let mut o = [0u8; 32];
            MlKem::<P>::decaps(&mut o, &dk, &bad_ct, &mut ws).expect("raw rej");
            o
        },
        {
            let mut o = [0u8; 32];
            dk_p.decaps(&mut o, &bad_ct, &mut ws).expect("dk_p rej");
            o
        },
        {
            let mut o = [0u8; 32];
            dk_e.decaps(&mut o, &bad_ct, &mut ws).expect("dk_e rej");
            o
        },
        {
            let mut o = [0u8; 32];
            MlKem::<P>::decaps_checked(&mut o, &dk, &bad_ct, &mut ws).expect("raw checked rej");
            o
        },
        {
            let mut o = [0u8; 32];
            dk_p.decaps_checked(&mut o, &bad_ct, &mut ws)
                .expect("dk_p checked rej");
            o
        },
    ] {
        assert_eq!(out, expected_rej);
    }

    // Medium workspace without cached `A_hat^T` matches full workspace output.
    {
        let mut med_buf = vec![0u8; med_ws_len];
        let mut med_ws = Workspace::new(&mut med_buf);
        let mut ct_m = vec![0u8; P::CT_BYTES];
        let mut ss_m = [0u8; 32];
        MlKem::<P>::encaps(&mut ct_m, &mut ss_m, &ek, &rand, &mut med_ws).expect("med encaps");
        assert_eq!(ct_m, ct);
        assert_eq!(ss_m, ss);

        let mut ss_dm = [0u8; 32];
        MlKem::<P>::decaps(&mut ss_dm, &dk, &ct, &mut med_ws).expect("med decaps");
        assert_eq!(ss_dm, ss);

        let mut ss_rm = [0u8; 32];
        MlKem::<P>::decaps(&mut ss_rm, &dk, &bad_ct, &mut med_ws).expect("med rej");
        assert_eq!(ss_rm, expected_rej);
    }

    // Non-canonical `ek` coefficient == 3329 rejected in both even and odd 12-bit slots.
    for (poly_idx, coeff_idx) in [(0, 0), (0, 1), (k - 1, 254), (k - 1, 255)] {
        let mut bad_ek = ek.clone();
        set_coeff_12(
            &mut bad_ek[poly_idx * MLKEM_POLYBYTES..],
            coeff_idx,
            MLKEM_Q,
        );
        assert_eq!(
            MlKemEk::<P>::new(&bad_ek, &mut ws).expect_err("expected error"),
            Error::InvalidKey
        );
        let mut ct_out = vec![0x5au8; P::CT_BYTES];
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            MlKem::<P>::encaps(&mut ct_out, &mut ss_out, &bad_ek, &rand, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ct_out.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));
    }

    // Corrupted H(ek) in `dk` rejected (trailing layout: H(ek)[32] || z[32]).
    for byte_idx in [P::DK_BYTES - 64, P::DK_BYTES - 40, P::DK_BYTES - 33] {
        let mut bad_dk = dk.clone();
        bad_dk[byte_idx] ^= 1;
        assert_eq!(
            MlKemDk::<P>::from_expanded(&bad_dk, &mut ws).expect_err("expected error"),
            Error::InvalidKey
        );
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            MlKem::<P>::decaps(&mut ss_out, &bad_dk, &ct, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ss_out.iter().all(|&b| b == 0));
    }

    // Non-canonical secret `s_hat` coefficient == 3329 rejected across all polynomials.
    for (poly_idx, coeff_idx) in [(0, 0), (k - 1, 255)] {
        let mut bad_dk = dk.clone();
        set_coeff_12(
            &mut bad_dk[poly_idx * MLKEM_POLYBYTES..],
            coeff_idx,
            MLKEM_Q,
        );
        assert_eq!(
            MlKemDk::<P>::from_expanded(&bad_dk, &mut ws).expect_err("expected error"),
            Error::InvalidKey
        );
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            MlKem::<P>::decaps(&mut ss_out, &bad_dk, &ct, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ss_out.iter().all(|&b| b == 0));
    }

    // Non-canonical `t_hat` inside `dk` rejected even when `H(ek)` is recomputed to match.
    {
        let mut bad_dk = dk.clone();
        let ek_off = s_len;
        set_coeff_12(
            &mut bad_dk[ek_off + (k - 1) * MLKEM_POLYBYTES..],
            255,
            MLKEM_Q,
        );
        let forged_h = Sha3_256::digest(&bad_dk[ek_off..ek_off + P::EK_BYTES]).expect("sha3");
        let h_off = ek_off + P::EK_BYTES;
        bad_dk[h_off..h_off + 32].copy_from_slice(&forged_h);

        assert_eq!(
            MlKemDk::<P>::from_expanded(&bad_dk, &mut ws).expect_err("expected error"),
            Error::InvalidKey
        );
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            MlKem::<P>::decaps(&mut ss_out, &bad_dk, &ct, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ss_out.iter().all(|&b| b == 0));
    }

    // Wrong lengths return InvalidInput and zeroize all output buffers.
    {
        let mut short_ek = vec![0x5au8; P::EK_BYTES - 1];
        let mut dk_out = vec![0x5au8; P::DK_BYTES];
        assert_eq!(
            MlKem::<P>::keygen_from_seed(&mut short_ek, Some(&mut dk_out), &seed, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(short_ek.iter().all(|&b| b == 0) && dk_out.iter().all(|&b| b == 0));

        let mut ek_out = vec![0x5au8; P::EK_BYTES];
        let mut short_dk = vec![0x5au8; P::DK_BYTES - 1];
        assert_eq!(
            MlKem::<P>::keygen_from_seed(&mut ek_out, Some(&mut short_dk), &seed, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ek_out.iter().all(|&b| b == 0) && short_dk.iter().all(|&b| b == 0));

        assert_eq!(
            MlKemEk::<P>::new(&ek[..P::EK_BYTES - 1], &mut ws).expect_err("expected error"),
            Error::InvalidInput
        );
        assert_eq!(
            MlKemDk::<P>::from_expanded(&dk[..P::DK_BYTES - 1], &mut ws)
                .expect_err("expected error"),
            Error::InvalidInput
        );

        let mut ct_out = vec![0x5au8; P::CT_BYTES];
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            MlKem::<P>::encaps(&mut ct_out, &mut ss_out, &ek[..10], &rand, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ct_out.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));

        let mut short_ct = vec![0x5au8; P::CT_BYTES - 1];
        ss_out.fill(0x5a);
        assert_eq!(
            MlKem::<P>::encaps(&mut short_ct, &mut ss_out, &ek, &rand, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(short_ct.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));

        short_ct.fill(0x5a);
        ss_out.fill(0x5a);
        assert_eq!(
            ek_p.encaps(&mut short_ct, &mut ss_out, &rand, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(short_ct.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            MlKem::<P>::decaps(&mut ss_out, &dk[..P::DK_BYTES - 1], &ct, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            MlKem::<P>::decaps(&mut ss_out, &dk, &ct[..P::CT_BYTES - 1], &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            dk_p.decaps(&mut ss_out, &ct[..P::CT_BYTES - 1], &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            dk_p.decaps_checked(&mut ss_out, &ct[..P::CT_BYTES - 1], &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ss_out.iter().all(|&b| b == 0));
    }

    // Short workspace returns BufferTooSmall, zeroizes all outputs, and stays reusable.
    {
        let mut tiny_buf = [0u8; 64];
        let mut tiny_ws = Workspace::new(&mut tiny_buf);

        let mut ek_out = vec![0x5au8; P::EK_BYTES];
        let mut dk_out = vec![0x5au8; P::DK_BYTES];
        assert_eq!(
            MlKem::<P>::keygen_from_seed(&mut ek_out, Some(&mut dk_out), &seed, &mut tiny_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(ek_out.iter().all(|&b| b == 0) && dk_out.iter().all(|&b| b == 0));

        assert_eq!(
            MlKemDk::<P>::from_seed(&seed, &mut tiny_ws).expect_err("expected error"),
            Error::BufferTooSmall
        );

        let mut ct_out = vec![0x5au8; P::CT_BYTES];
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            MlKem::<P>::encaps(&mut ct_out, &mut ss_out, &ek, &rand, &mut tiny_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(ct_out.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));

        ct_out.fill(0x5a);
        ss_out.fill(0x5a);
        assert_eq!(
            ek_p.encaps(&mut ct_out, &mut ss_out, &rand, &mut tiny_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(ct_out.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            MlKem::<P>::decaps(&mut ss_out, &dk, &ct, &mut tiny_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            dk_p.decaps(&mut ss_out, &ct, &mut tiny_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            MlKem::<P>::decaps_checked(&mut ss_out, &dk, &ct, &mut tiny_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            dk_p.decaps_checked(&mut ss_out, &ct, &mut tiny_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(ss_out.iter().all(|&b| b == 0));
        assert_eq!(tiny_ws.remaining(), 64);
    }
}

#[test]
fn mlkem_contract_send_sync_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<MlKem512Ek>();
    assert_send_sync::<MlKem512Dk>();
    assert_send_sync::<MlKem768Ek>();
    assert_send_sync::<MlKem768Dk>();
    assert_send_sync::<MlKem1024Ek>();
    assert_send_sync::<MlKem1024Dk>();

    check_validation_and_boundaries::<MlKem512Params>(12_288);
    check_validation_and_boundaries::<MlKem768Params>(15_360);
    check_validation_and_boundaries::<MlKem1024Params>(18_432);
}

#[test]
fn mlkem_unsupported_cpu() {
    let _cap = CapWriteGuard::enter();
    let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0x11u8; 64];
    let rand = [0x22u8; 32];

    let mut ek = vec![0u8; MLKEM768_EK_BYTES];
    let mut dk = vec![0u8; MLKEM768_DK_BYTES];
    MlKem768::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("kg");
    let mut ct = vec![0u8; MLKEM768_CT_BYTES];
    let mut ss = [0u8; 32];
    MlKem768::encaps(&mut ct, &mut ss, &ek, &rand, &mut ws).expect("encaps");
    let ek_p = MlKem768Ek::new(&ek, &mut ws).expect("ek_p");
    let dk_p = MlKem768Dk::from_seed(&seed, &mut ws).expect("dk_p");

    set_cap_mask(0);

    let mut ek_out = vec![0x5au8; MLKEM768_EK_BYTES];
    let mut dk_out = vec![0x5au8; MLKEM768_DK_BYTES];
    assert_eq!(
        MlKem768::keygen_from_seed(&mut ek_out, Some(&mut dk_out), &seed, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(ek_out.iter().all(|&b| b == 0) && dk_out.iter().all(|&b| b == 0));

    let mut ct_out = vec![0x5au8; MLKEM768_CT_BYTES];
    let mut ss_out = [0x5au8; 32];
    assert_eq!(
        MlKem768::encaps(&mut ct_out, &mut ss_out, &ek, &rand, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(ct_out.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));

    ct_out.fill(0x5a);
    ss_out.fill(0x5a);
    assert_eq!(
        ek_p.encaps(&mut ct_out, &mut ss_out, &rand, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(ct_out.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));

    ss_out.fill(0x5a);
    assert_eq!(
        MlKem768::decaps(&mut ss_out, &dk, &ct, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(ss_out.iter().all(|&b| b == 0));

    ss_out.fill(0x5a);
    assert_eq!(
        dk_p.decaps(&mut ss_out, &ct, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(ss_out.iter().all(|&b| b == 0));

    ss_out.fill(0x5a);
    assert_eq!(
        MlKem768::decaps_checked(&mut ss_out, &dk, &ct, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(ss_out.iter().all(|&b| b == 0));

    ss_out.fill(0x5a);
    assert_eq!(
        dk_p.decaps_checked(&mut ss_out, &ct, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(ss_out.iter().all(|&b| b == 0));

    assert_eq!(
        MlKem768Ek::new(&ek, &mut ws).expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        MlKem768Dk::from_seed(&seed, &mut ws).expect_err("expected error"),
        Error::UnsupportedCpu
    );
    assert_eq!(
        MlKem768Dk::from_expanded(&dk, &mut ws).expect_err("expected error"),
        Error::UnsupportedCpu
    );
}

fn check_decaps_checked<P: MlKemParams>() {
    let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0x31u8; 64];
    let rand = [0x62u8; 32];
    let mut ek = vec![0u8; P::EK_BYTES];
    let mut dk = vec![0u8; P::DK_BYTES];
    MlKem::<P>::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("kg");
    let mut ct = vec![0u8; P::CT_BYTES];
    let mut ss = [0u8; 32];
    MlKem::<P>::encaps(&mut ct, &mut ss, &ek, &rand, &mut ws).expect("encaps");

    let mut ss_raw = [0u8; 32];
    MlKem::<P>::decaps_checked(&mut ss_raw, &dk, &ct, &mut ws).expect("raw decaps_checked");
    assert_eq!(ss_raw, ss);

    let dk_h = MlKemDk::<P>::from_seed(&seed, &mut ws).expect("dk");
    let mut ss_prep = [0u8; 32];
    dk_h.decaps_checked(&mut ss_prep, &ct, &mut ws)
        .expect("prep decaps_checked");
    assert_eq!(ss_prep, ss);

    ct[0] ^= 0x80;
    let mut ss_rej1 = [0u8; 32];
    let mut ss_rej2 = [0u8; 32];
    dk_h.decaps(&mut ss_rej1, &ct, &mut ws).expect("rej");
    dk_h.decaps_checked(&mut ss_rej2, &ct, &mut ws)
        .expect("rej checked");
    assert_eq!(ss_rej1, ss_rej2);
    assert_ne!(ss_rej1, ss);
}

#[test]
fn mlkem_decaps_checked_all_sizes() {
    let _g = CapReadGuard::enter();
    check_decaps_checked::<MlKem512Params>();
    check_decaps_checked::<MlKem768Params>();
    check_decaps_checked::<MlKem1024Params>();
}

#[test]
fn mlkem_proptest_cross_tier_and_implicit_reject() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(16));
    let strat = (
        any::<[u8; 64]>(),
        any::<[u8; 32]>(),
        0usize..MLKEM768_CT_BYTES,
    );
    runner
        .run(&strat, |(seed, rand, flip_pos)| {
            let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
            let mut ws = Workspace::new(&mut ws_buf);
            let mut ref_ek = vec![0u8; MLKEM768_EK_BYTES];
            let mut ref_ct = vec![0u8; MLKEM768_CT_BYTES];
            let mut ref_ss = [0u8; 32];
            let mut ref_rej = [0u8; 32];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let mut ek = vec![0u8; MLKEM768_EK_BYTES];
                let mut dk = vec![0u8; MLKEM768_DK_BYTES];
                MlKem768::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("kg");
                let mut ct = vec![0u8; MLKEM768_CT_BYTES];
                let mut ss = [0u8; 32];
                MlKem768::encaps(&mut ct, &mut ss, &ek, &rand, &mut ws).expect("enc");
                let mut dec = [0u8; 32];
                MlKem768::decaps(&mut dec, &dk, &ct, &mut ws).expect("dec");
                prop_assert_eq!(dec, ss);

                let mut bad_ct = ct.clone();
                bad_ct[flip_pos] ^= 0x01;
                let mut rej = [0u8; 32];
                MlKem768::decaps(&mut rej, &dk, &bad_ct, &mut ws).expect("rej");
                prop_assert_ne!(rej, ss);

                if idx == 0 {
                    ref_ek = ek;
                    ref_ct = ct;
                    ref_ss = ss;
                    ref_rej = rej;
                } else {
                    prop_assert_eq!(&ek, &ref_ek);
                    prop_assert_eq!(&ct, &ref_ct);
                    prop_assert_eq!(ss, ref_ss);
                    prop_assert_eq!(rej, ref_rej);
                }
            }
            Ok(())
        })
        .expect("mlkem proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn mlkem_ctgrind() {
    use turkey::ct::{ctgrind_declassify, ctgrind_taint};
    use turkey::mlkem::{
        MLKEM512_CT_BYTES, MLKEM512_DK_BYTES, MLKEM512_EK_BYTES, MLKEM1024_CT_BYTES,
        MLKEM1024_DK_BYTES, MLKEM1024_EK_BYTES, MlKem512, MlKem1024,
    };
    let _g = crate::common::ValgrindCapGuard::enter();
    let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);

    macro_rules! check_mlkem {
        ($ty:ty, $dk_ty:ty, $ek_len:expr, $dk_len:expr, $ct_len:expr, $seed_byte:expr) => {{
            let mut seed = [0u8; 64];
            let mut rand32 = [0u8; 32];
            crate::common::fill_pattern(&mut seed, $seed_byte);
            crate::common::fill_pattern(&mut rand32, $seed_byte + 1);
            ctgrind_taint(&seed);
            ctgrind_taint(&rand32);

            let mut ek = [0u8; $ek_len];
            let mut dk_bytes = [0u8; $dk_len];
            <$ty>::keygen_from_seed(&mut ek, Some(&mut dk_bytes), &seed, &mut ws).expect("keygen");
            ctgrind_declassify(&ek);

            let mut ct = [0u8; $ct_len];
            let mut ss_e = [0u8; 32];
            <$ty>::encaps(&mut ct, &mut ss_e, &ek, &rand32, &mut ws).expect("encaps");
            ctgrind_declassify(&ct);

            let dk = <$dk_ty>::from_seed(&seed, &mut ws).expect("dk from_seed");
            let mut ss_d = [0u8; 32];
            dk.decaps(&mut ss_d, &ct, &mut ws).expect("decaps");
            dk.decaps_checked(&mut ss_d, &ct, &mut ws)
                .expect("decaps_checked");

            let mut bad_ct = ct;
            bad_ct[0] ^= 0xff;
            dk.decaps(&mut ss_d, &bad_ct, &mut ws)
                .expect("decaps implicit reject");
        }};
    }

    check_mlkem!(
        MlKem512,
        MlKem512Dk,
        MLKEM512_EK_BYTES,
        MLKEM512_DK_BYTES,
        MLKEM512_CT_BYTES,
        0x51
    );
    check_mlkem!(
        MlKem768,
        MlKem768Dk,
        MLKEM768_EK_BYTES,
        MLKEM768_DK_BYTES,
        MLKEM768_CT_BYTES,
        0x61
    );
    check_mlkem!(
        MlKem1024,
        MlKem1024Dk,
        MLKEM1024_EK_BYTES,
        MLKEM1024_DK_BYTES,
        MLKEM1024_CT_BYTES,
        0x71
    );
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn mlkem_dudect() {
    let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
    sweep_tiers("mlkem", |_| {
        let mut ws = Workspace::new(&mut ws_buf);
        let dk = MlKem768Dk::from_seed(&[0x91u8; 64], &mut ws).expect("dk");
        let mut ek_bytes = [0u8; MLKEM768_EK_BYTES];
        MlKem768::keygen_from_seed(&mut ek_bytes, None, &[0x91u8; 64], &mut ws).expect("ek");
        let ek = MlKem768Ek::new(&ek_bytes, &mut ws).expect("ek prep");
        let mut valid_ct = [0u8; MLKEM768_CT_BYTES];
        let mut ss_e = [0u8; 32];
        ek.encaps(&mut valid_ct, &mut ss_e, &[0x92u8; 32], &mut ws)
            .expect("encaps");

        run_single_tier(
            "mlkem768_decaps_fo",
            DudectConfig::medium(),
            |cls, rng| {
                let mut ct = valid_ct;
                if cls == 1 {
                    let pos = (rng.next_u64() as usize) % MLKEM768_CT_BYTES;
                    ct[pos] ^= 0xff;
                }
                ct
            },
            |ct, reps| {
                let mut ss = [0u8; 32];
                for _ in 0..reps {
                    let _ = black_box(dk.decaps(&mut ss, black_box(ct), &mut ws));
                }
            },
        );

        run_single_tier(
            "mlkem768_encaps",
            DudectConfig::medium(),
            |cls, rng| {
                let mut coins = [0u8; 32];
                if cls == 1 {
                    rng.fill(&mut coins);
                }
                coins
            },
            |coins, reps| {
                let mut ct = [0u8; MLKEM768_CT_BYTES];
                let mut ss = [0u8; 32];
                for _ in 0..reps {
                    let _ = black_box(ek.encaps(&mut ct, &mut ss, black_box(coins), &mut ws));
                }
            },
        );
    });
}
