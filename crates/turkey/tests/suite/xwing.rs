use core::hint::black_box;

use proptest::prelude::*;
use turkey::keccak::Sha3_256;
use turkey::mlkem::{MLKEM768_CT_BYTES, MLKEM768_DK_BYTES, MLKEM768_EK_BYTES, MlKem768};
use turkey::xwing::{
    XWING_CT_BYTES, XWING_DK_BYTES, XWING_EK_BYTES, XWING_WS_BYTES, XWing, XWingDk, XWingEk,
};
use turkey::{Error, Workspace, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

const MLKEM_POLYBYTES: usize = 384;
const MLKEM_Q: u16 = 3329;
const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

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

#[test]
fn xwing_contract_send_sync_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<XWingEk>();
    assert_send_sync::<XWingDk>();

    let mut ws_buf = vec![0u8; XWING_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0xdeu8; 32];
    let rand = [0x42u8; 64];

    let mut ek = [0u8; XWING_EK_BYTES];
    let mut dk = [0u8; XWING_DK_BYTES];
    XWing::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("keygen");
    let mut ct = [0u8; XWING_CT_BYTES];
    let mut ss = [0u8; 32];
    XWing::encaps(&mut ct, &mut ss, &ek, &rand, &mut ws).expect("encaps");

    let mut ss_raw = [0u8; 32];
    XWing::decaps(&mut ss_raw, &dk, &ct, &mut ws).expect("decaps");
    assert_eq!(ss_raw, ss);

    // Prepared handles match raw operations and redact secrets.
    let ek_p = XWingEk::new(&ek, &mut ws).expect("xwing ek");
    let dk_p = XWingDk::from_seed(&seed, &mut ws).expect("xwing dk");
    let dk_e = XWingDk::from_expanded(&dk, &mut ws).expect("xwing dk expanded");
    assert_redacted(&dk_p);
    assert_redacted(&dk_e);

    let mut ct_p = [0u8; XWING_CT_BYTES];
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

    // Corrupted ML-KEM part of `ek` (coeff == 3329) rejected with InvalidKey.
    for (poly_idx, coeff_idx) in [(0, 0), (2, 255)] {
        let mut bad_ek = ek;
        set_coeff_12(
            &mut bad_ek[poly_idx * MLKEM_POLYBYTES..],
            coeff_idx,
            MLKEM_Q,
        );
        assert_eq!(
            XWingEk::new(&bad_ek, &mut ws).unwrap_err(),
            Error::InvalidKey
        );
        let mut ct_out = [0x5au8; XWING_CT_BYTES];
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            XWing::encaps(&mut ct_out, &mut ss_out, &bad_ek, &rand, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ct_out.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));
    }

    // Corrupted ML-KEM part of `dk` (H(ek), s_hat >= 3329, t_hat >= 3329 with forged H(ek)).
    {
        let mut bad_h = dk;
        bad_h[MLKEM768_DK_BYTES - 40] ^= 1;
        assert_eq!(
            XWingDk::from_expanded(&bad_h, &mut ws).unwrap_err(),
            Error::InvalidKey
        );
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            XWing::decaps(&mut ss_out, &bad_h, &ct, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        let mut bad_s = dk;
        set_coeff_12(&mut bad_s[2 * MLKEM_POLYBYTES..], 255, MLKEM_Q);
        assert_eq!(
            XWingDk::from_expanded(&bad_s, &mut ws).unwrap_err(),
            Error::InvalidKey
        );
        ss_out.fill(0x5a);
        assert_eq!(
            XWing::decaps(&mut ss_out, &bad_s, &ct, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        let mut bad_t = dk;
        let ek_off = 3 * MLKEM_POLYBYTES;
        set_coeff_12(&mut bad_t[ek_off + 2 * MLKEM_POLYBYTES..], 255, MLKEM_Q);
        let forged_h = Sha3_256::digest(&bad_t[ek_off..ek_off + MLKEM768_EK_BYTES]).expect("sha3");
        let h_off = ek_off + MLKEM768_EK_BYTES;
        bad_t[h_off..h_off + 32].copy_from_slice(&forged_h);
        assert_eq!(
            XWingDk::from_expanded(&bad_t, &mut ws).unwrap_err(),
            Error::InvalidKey
        );
        ss_out.fill(0x5a);
        assert_eq!(
            XWing::decaps(&mut ss_out, &bad_t, &ct, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ss_out.iter().all(|&b| b == 0));
    }

    // Corrupted `pk_x` in expanded `dk` rejected with InvalidKey.
    for pos in [MLKEM768_DK_BYTES + 32, XWING_DK_BYTES - 1] {
        let mut bad_dk = dk;
        bad_dk[pos] ^= 1;
        assert_eq!(
            XWingDk::from_expanded(&bad_dk, &mut ws).unwrap_err(),
            Error::InvalidKey
        );
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            XWing::decaps(&mut ss_out, &bad_dk, &ct, &mut ws),
            Err(Error::InvalidKey)
        );
        assert!(ss_out.iter().all(|&b| b == 0));
    }

    // Low-order `ct_x` does NOT error in decaps: raw X25519 zero output feeds SHA3-256 combiner.
    {
        let mut ss_m = [0u8; 32];
        MlKem768::decaps(
            &mut ss_m,
            &dk[..MLKEM768_DK_BYTES],
            &ct[..MLKEM768_CT_BYTES],
            &mut ws,
        )
        .expect("mlkem decaps");
        let pk_x = &ek[MLKEM768_EK_BYTES..XWING_EK_BYTES];

        let mut order1 = [0u8; 32];
        order1[0] = 1;
        let mut p_minus_1 = [0xffu8; 32];
        p_minus_1[0] = 0xec;
        p_minus_1[31] = 0x7f;

        for low_ct_x in [[0u8; 32], order1, p_minus_1] {
            let mut low_ct = ct;
            low_ct[MLKEM768_CT_BYTES..XWING_CT_BYTES].copy_from_slice(&low_ct_x);

            let mut comb_in = [0u8; 32 + 32 + 32 + 32 + 6];
            comb_in[0..32].copy_from_slice(&ss_m);
            // Raw X25519 on any low-order point yields all-zero ss_x.
            comb_in[64..96].copy_from_slice(&low_ct_x);
            comb_in[96..128].copy_from_slice(pk_x);
            comb_in[128..134].copy_from_slice(&XWING_LABEL);
            let expected = Sha3_256::digest(&comb_in).expect("sha3");

            let mut ss_r = [0u8; 32];
            let mut ss_p = [0u8; 32];
            let mut ss_e = [0u8; 32];
            let mut ss_c = [0u8; 32];
            XWing::decaps(&mut ss_r, &dk, &low_ct, &mut ws).expect("raw low-order decaps");
            dk_p.decaps(&mut ss_p, &low_ct, &mut ws)
                .expect("dk_p low-order decaps");
            dk_e.decaps(&mut ss_e, &low_ct, &mut ws)
                .expect("dk_e low-order decaps");
            dk_p.decaps_checked(&mut ss_c, &low_ct, &mut ws)
                .expect("dk_p low-order checked");
            assert_eq!(ss_r, expected);
            assert_eq!(ss_p, expected);
            assert_eq!(ss_e, expected);
            assert_eq!(ss_c, expected);
            assert_ne!(ss_r, ss);
        }
    }

    // Wrong lengths return InvalidInput and zeroize all output buffers.
    {
        let mut short_ek = vec![0x5au8; XWING_EK_BYTES - 1];
        let mut dk_out = vec![0x5au8; XWING_DK_BYTES];
        assert_eq!(
            XWing::keygen_from_seed(&mut short_ek, Some(&mut dk_out), &seed, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(short_ek.iter().all(|&b| b == 0) && dk_out.iter().all(|&b| b == 0));

        let mut ek_out = vec![0x5au8; XWING_EK_BYTES];
        let mut short_dk = vec![0x5au8; XWING_DK_BYTES - 1];
        assert_eq!(
            XWing::keygen_from_seed(&mut ek_out, Some(&mut short_dk), &seed, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ek_out.iter().all(|&b| b == 0) && short_dk.iter().all(|&b| b == 0));

        assert_eq!(
            XWingEk::new(&ek[..XWING_EK_BYTES - 1], &mut ws).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            XWingDk::from_expanded(&dk[..XWING_DK_BYTES - 1], &mut ws).unwrap_err(),
            Error::InvalidInput
        );

        let mut ct_out = vec![0x5au8; XWING_CT_BYTES];
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            XWing::encaps(&mut ct_out, &mut ss_out, &[0u8; 10], &rand, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ct_out.iter().all(|&b| b == 0) && ss_out.iter().all(|&b| b == 0));

        let mut short_ct = vec![0x5au8; XWING_CT_BYTES - 1];
        ss_out.fill(0x5a);
        assert_eq!(
            XWing::encaps(&mut short_ct, &mut ss_out, &ek, &rand, &mut ws),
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
            XWing::decaps(&mut ss_out, &dk[..XWING_DK_BYTES - 1], &ct, &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            XWing::decaps(&mut ss_out, &dk, &ct[..XWING_CT_BYTES - 1], &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            dk_p.decaps(&mut ss_out, &ct[..XWING_CT_BYTES - 1], &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ss_out.iter().all(|&b| b == 0));

        ss_out.fill(0x5a);
        assert_eq!(
            dk_p.decaps_checked(&mut ss_out, &ct[..XWING_CT_BYTES - 1], &mut ws),
            Err(Error::InvalidInput)
        );
        assert!(ss_out.iter().all(|&b| b == 0));
    }

    // Short workspace returns BufferTooSmall, zeroizes all outputs, and stays reusable.
    {
        let mut tiny_buf = [0u8; 64];
        let mut tiny_ws = Workspace::new(&mut tiny_buf);

        let mut ek_out = vec![0x5au8; XWING_EK_BYTES];
        let mut dk_out = vec![0x5au8; XWING_DK_BYTES];
        assert_eq!(
            XWing::keygen_from_seed(&mut ek_out, Some(&mut dk_out), &seed, &mut tiny_ws),
            Err(Error::BufferTooSmall)
        );
        assert!(ek_out.iter().all(|&b| b == 0) && dk_out.iter().all(|&b| b == 0));

        assert_eq!(
            XWingDk::from_seed(&seed, &mut tiny_ws).unwrap_err(),
            Error::BufferTooSmall
        );

        let mut ct_out = vec![0x5au8; XWING_CT_BYTES];
        let mut ss_out = [0x5au8; 32];
        assert_eq!(
            XWing::encaps(&mut ct_out, &mut ss_out, &ek, &rand, &mut tiny_ws),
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
            XWing::decaps(&mut ss_out, &dk, &ct, &mut tiny_ws),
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
            XWing::decaps_checked(&mut ss_out, &dk, &ct, &mut tiny_ws),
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
fn xwing_unsupported_cpu() {
    let _cap = CapWriteGuard::enter();
    let mut ws_buf = vec![0u8; XWING_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0x15u8; 32];
    let rand = [0x26u8; 64];

    let mut ek = [0u8; XWING_EK_BYTES];
    let mut dk = [0u8; XWING_DK_BYTES];
    XWing::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("kg");
    let mut ct = [0u8; XWING_CT_BYTES];
    let mut ss = [0u8; 32];
    XWing::encaps(&mut ct, &mut ss, &ek, &rand, &mut ws).expect("encaps");
    let ek_p = XWingEk::new(&ek, &mut ws).expect("ek_p");
    let dk_p = XWingDk::from_seed(&seed, &mut ws).expect("dk_p");

    set_cap_mask(0);

    let mut ek_out = [0x5au8; XWING_EK_BYTES];
    let mut dk_out = [0x5au8; XWING_DK_BYTES];
    assert_eq!(
        XWing::keygen_from_seed(&mut ek_out, Some(&mut dk_out), &seed, &mut ws),
        Err(Error::UnsupportedCpu)
    );
    assert!(ek_out.iter().all(|&b| b == 0) && dk_out.iter().all(|&b| b == 0));

    let mut ct_out = [0x5au8; XWING_CT_BYTES];
    let mut ss_out = [0x5au8; 32];
    assert_eq!(
        XWing::encaps(&mut ct_out, &mut ss_out, &ek, &rand, &mut ws),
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
        XWing::decaps(&mut ss_out, &dk, &ct, &mut ws),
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
        XWing::decaps_checked(&mut ss_out, &dk, &ct, &mut ws),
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
        XWingEk::new(&ek, &mut ws).unwrap_err(),
        Error::UnsupportedCpu
    );
    assert_eq!(
        XWingDk::from_seed(&seed, &mut ws).unwrap_err(),
        Error::UnsupportedCpu
    );
    assert_eq!(
        XWingDk::from_expanded(&dk, &mut ws).unwrap_err(),
        Error::UnsupportedCpu
    );
}

#[test]
fn xwing_decaps_checked() {
    let _g = CapReadGuard::enter();
    let mut ws_buf = vec![0u8; XWING_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let seed = [0x88u8; 32];
    let rand = [0x99u8; 64];
    let mut ek = [0u8; XWING_EK_BYTES];
    let mut dk = [0u8; XWING_DK_BYTES];
    XWing::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("xwing kg");
    let mut ct = [0u8; XWING_CT_BYTES];
    let mut ss = [0u8; 32];
    XWing::encaps(&mut ct, &mut ss, &ek, &rand, &mut ws).expect("xwing encaps");

    let mut ss_raw = [0u8; 32];
    XWing::decaps_checked(&mut ss_raw, &dk, &ct, &mut ws).expect("raw decaps_checked");
    assert_eq!(ss_raw, ss);

    let dk_h = XWingDk::from_seed(&seed, &mut ws).expect("xwing dk");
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
fn xwing_proptest_cross_tier_and_tamper() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(12));
    let strat = (any::<[u8; 32]>(), any::<[u8; 64]>(), 0usize..XWING_CT_BYTES);
    runner
        .run(&strat, |(seed, rand, flip_pos)| {
            let mut ws_buf = vec![0u8; XWING_WS_BYTES];
            let mut ws = Workspace::new(&mut ws_buf);
            let mut ref_ek = [0u8; XWING_EK_BYTES];
            let mut ref_ct = [0u8; XWING_CT_BYTES];
            let mut ref_ss = [0u8; 32];
            let mut ref_rej = [0u8; 32];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let mut ek = [0u8; XWING_EK_BYTES];
                let mut dk = [0u8; XWING_DK_BYTES];
                XWing::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("kg");
                let mut ct = [0u8; XWING_CT_BYTES];
                let mut ss = [0u8; 32];
                XWing::encaps(&mut ct, &mut ss, &ek, &rand, &mut ws).expect("enc");
                let mut dec = [0u8; 32];
                XWing::decaps(&mut dec, &dk, &ct, &mut ws).expect("dec");
                prop_assert_eq!(dec, ss);

                let mut bad_ct = ct;
                bad_ct[flip_pos] ^= 1;
                let mut rej = [0u8; 32];
                XWing::decaps(&mut rej, &dk, &bad_ct, &mut ws).expect("rej");
                prop_assert_ne!(rej, ss);

                if idx == 0 {
                    ref_ek = ek;
                    ref_ct = ct;
                    ref_ss = ss;
                    ref_rej = rej;
                } else {
                    prop_assert_eq!(ek, ref_ek);
                    prop_assert_eq!(ct, ref_ct);
                    prop_assert_eq!(ss, ref_ss);
                    prop_assert_eq!(rej, ref_rej);
                }
            }
            Ok(())
        })
        .expect("xwing proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn xwing_ctgrind() {
    use turkey::ct::{ctgrind_declassify, ctgrind_taint};
    let _g = crate::common::ValgrindCapGuard::enter();
    #[cfg(target_arch = "x86_64")]
    if !turkey::caps().contains(turkey::CpuCaps::X86_ADX) {
        eprintln!("xwing_ctgrind: skipped (Valgrind VEX x86-64 lacks ADX emulation)");
        return;
    }

    let mut ws_buf = vec![0u8; XWING_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let mut xseed = [0u8; 32];
    let mut xrand = [0u8; 64];
    crate::common::fill_pattern(&mut xseed, 0x81);
    crate::common::fill_pattern(&mut xrand, 0x82);
    ctgrind_taint(&xseed);
    ctgrind_taint(&xrand);

    let mut xek = [0u8; XWING_EK_BYTES];
    let mut xdk_bytes = [0u8; XWING_DK_BYTES];
    XWing::keygen_from_seed(&mut xek, Some(&mut xdk_bytes), &xseed, &mut ws).expect("xwing keygen");
    ctgrind_declassify(&xek);
    let mut xct = [0u8; XWING_CT_BYTES];
    let mut xss = [0u8; 32];
    XWing::encaps(&mut xct, &mut xss, &xek, &xrand, &mut ws).expect("xwing encaps");
    ctgrind_declassify(&xct);
    let xdk = XWingDk::from_seed(&xseed, &mut ws).expect("xwing dk");
    xdk.decaps(&mut xss, &xct, &mut ws).expect("xwing decaps");
    xdk.decaps_checked(&mut xss, &xct, &mut ws)
        .expect("xwing decaps_checked");
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn xwing_dudect() {
    let mut ws_buf = vec![0u8; XWING_WS_BYTES];
    sweep_tiers("xwing", |_| {
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x81u8; 32];
        let mut ek = [0u8; XWING_EK_BYTES];
        XWing::keygen_from_seed(&mut ek, None, &seed, &mut ws).expect("xwing kg");
        let dk = XWingDk::from_seed(&seed, &mut ws).expect("xwing dk");
        let mut valid_ct = [0u8; XWING_CT_BYTES];
        let mut ss_e = [0u8; 32];
        XWing::encaps(&mut valid_ct, &mut ss_e, &ek, &[0x82u8; 64], &mut ws).expect("xwing enc");

        run_single_tier(
            "xwing_decaps_fo",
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
    });
}
