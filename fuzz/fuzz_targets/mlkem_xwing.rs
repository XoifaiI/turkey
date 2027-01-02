#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::keccak::{Sha3_256, Shake256};
use turkey::mlkem::{
    MLKEM_SS_BYTES, MLKEM_WS_BYTES, MlKem, MlKem512Params, MlKem768Params, MlKem1024Params,
    MlKemDk, MlKemEk, MlKemParams,
};
use turkey::xwing::{
    XWING_CT_BYTES, XWING_DK_BYTES, XWING_EK_BYTES, XWING_SS_BYTES, XWING_WS_BYTES, XWing, XWingDk,
    XWingEk,
};
use turkey::{Error, Workspace, set_cap_mask};
use turkey_fuzz::{CapResetGuard, X25519_LOW_ORDER, active_tiers, get_packed, set_packed};

const MLKEM_Q: u32 = 3329;
const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

#[derive(Arbitrary, Debug)]
struct XWingCase {
    seed: [u8; 32],
    rand: [u8; 64],
    ct_xor: u8,
    ct_pos: u16,
    low_idx: u8,
    flip_ct_x_hi: bool,
    test_ek_overflow: bool,
}

#[derive(Arbitrary, Debug)]
enum KemAction {
    /// K1: Exact c + 3329 modulus overflow (same residue mod q, illegal 12-bit encoding) + 3328/3329/4095.
    MlKemEkModulus {
        level: u8,
        seed: [u8; 64],
        pick: u16,
        mode: u8,
    },
    /// K2: Mutate H(ek), or mutate embedded ek inside dk *with* and *without* recomputing H(ek).
    MlKemDkHashAndEmbedded {
        level: u8,
        seed: [u8; 64],
        pick: u16,
        repair_hash: bool,
        corrupt_hash_only: bool,
    },
    /// K3 & K5: Exact implicit-rejection oracle J(z || ct) + tight-workspace fallback.
    MlKemRoundtrip {
        level: u8,
        seed: [u8; 64],
        rand: [u8; 32],
        ct_xor: u8,
        ct_pos: u16,
        tight_ws: bool,
    },
    /// K4: Arbitrary raw ek/dk bytes and length boundaries.
    ParseRaw { which: u8, bytes: Vec<u8> },
    /// X1–X4: X-Wing ek K1 overflow, exact combiner oracle on ML-KEM tamper, bit-255 ct_X, low-order X25519.
    XWingSchema(XWingCase),
}

fn coeff_count<P: MlKemParams>() -> usize {
    ((P::EK_BYTES - 32) / 384) * 256
}

fn fuzz_mlkem_ek_modulus<P: MlKemParams>(
    tiers: &[u64],
    seed: &[u8; 64],
    pick: u16,
    mode: u8,
    ws: &mut Workspace<'_>,
) {
    let mut ek = vec![0u8; P::EK_BYTES];
    MlKem::<P>::keygen_from_seed(&mut ek, None, seed, ws).expect("kg");
    let n_coeffs = coeff_count::<P>();
    let poly_bytes = P::EK_BYTES - 32;
    let start = usize::from(pick) % n_coeffs;

    let expect_ok = match mode % 4 {
        0 => {
            // Same residue mod 3329, illegal 12-bit value: only §7.2 modulus check catches it.
            let Some(i) = (0..n_coeffs)
                .map(|o| (start + o) % n_coeffs)
                .find(|&i| get_packed(&ek[..poly_bytes], 12, i) <= 4095 - MLKEM_Q)
            else {
                return;
            };
            let c = get_packed(&ek[..poly_bytes], 12, i);
            set_packed(&mut ek[..poly_bytes], 12, i, c + MLKEM_Q);
            false
        }
        1 => {
            set_packed(&mut ek[..poly_bytes], 12, start, 3328);
            true
        }
        2 => {
            set_packed(&mut ek[..poly_bytes], 12, start, 3329);
            false
        }
        _ => {
            set_packed(&mut ek[..poly_bytes], 12, start, 4095);
            false
        }
    };

    let rand = [0x42u8; 32];
    for &mask in tiers {
        set_cap_mask(mask);
        let mut ct = vec![0x5au8; P::CT_BYTES];
        let mut ss = [0x5au8; MLKEM_SS_BYTES];
        let raw = MlKem::<P>::encaps(&mut ct, &mut ss, &ek, &rand, ws);
        let prep = MlKemEk::<P>::new(&ek, ws);
        assert_eq!(raw.is_ok(), expect_ok);
        assert_eq!(prep.is_ok(), expect_ok);
        if !expect_ok {
            assert_eq!(raw, Err(Error::InvalidKey));
            assert!(ct.iter().all(|&b| b == 0) && ss.iter().all(|&b| b == 0));
        }
    }
}

fn fuzz_mlkem_dk_embedded<P: MlKemParams>(
    tiers: &[u64],
    seed: &[u8; 64],
    pick: u16,
    repair_hash: bool,
    corrupt_hash_only: bool,
    ws: &mut Workspace<'_>,
) {
    let mut ek = vec![0u8; P::EK_BYTES];
    let mut dk = vec![0u8; P::DK_BYTES];
    MlKem::<P>::keygen_from_seed(&mut ek, Some(&mut dk), seed, ws).expect("kg");

    let s_bytes = P::EK_BYTES - 32;
    let ek_start = s_bytes;
    let h_start = ek_start + P::EK_BYTES;

    if corrupt_hash_only {
        dk[h_start + (usize::from(pick) % 32)] ^= 0x01;
    } else {
        let n_coeffs = coeff_count::<P>();
        let i = usize::from(pick) % n_coeffs;
        set_packed(&mut dk[ek_start..ek_start + s_bytes], 12, i, 3329);
        if repair_hash {
            let new_h = Sha3_256::digest(&dk[ek_start..h_start]).expect("sha3");
            dk[h_start..h_start + 32].copy_from_slice(&new_h);
        }
    }

    let ct = vec![0u8; P::CT_BYTES];
    for &mask in tiers {
        set_cap_mask(mask);
        let mut ss = [0x5au8; MLKEM_SS_BYTES];
        assert_eq!(
            MlKem::<P>::decaps(&mut ss, &dk, &ct, ws),
            Err(Error::InvalidKey)
        );
        assert!(ss.iter().all(|&b| b == 0));
        assert!(MlKemDk::<P>::from_expanded(&dk, ws).is_err());
    }
}

fn fuzz_mlkem_roundtrip<P: MlKemParams>(
    tiers: &[u64],
    seed: &[u8; 64],
    rand: &[u8; 32],
    ct_xor: u8,
    ct_pos: u16,
    tight_ws: bool,
    ws: &mut Workspace<'_>,
) {
    let mut ref_ek = Vec::new();
    let mut ref_ct = Vec::new();
    let mut ref_ss = [0u8; MLKEM_SS_BYTES];
    let mut small_ws_buf = vec![0u8; MLKEM_WS_BYTES / 2];

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut ek = vec![0u8; P::EK_BYTES];
        let mut dk = vec![0u8; P::DK_BYTES];
        MlKem::<P>::keygen_from_seed(&mut ek, Some(&mut dk), seed, ws).expect("kg");

        let mut ct = vec![0u8; P::CT_BYTES];
        let mut ss = [0u8; MLKEM_SS_BYTES];
        MlKem::<P>::encaps(&mut ct, &mut ss, &ek, rand, ws).expect("enc");

        if tight_ws {
            let mut tws = Workspace::new(&mut small_ws_buf);
            let mut ct_t = vec![0u8; P::CT_BYTES];
            let mut ss_t = [0u8; MLKEM_SS_BYTES];
            if MlKem::<P>::encaps(&mut ct_t, &mut ss_t, &ek, rand, &mut tws).is_ok() {
                assert_eq!(ct_t, ct);
                assert_eq!(ss_t, ss);
            }
        }

        let ek_p = MlKemEk::<P>::new(&ek, ws).expect("ek_p");
        let mut ct_p = vec![0u8; P::CT_BYTES];
        let mut ss_p = [0u8; MLKEM_SS_BYTES];
        ek_p.encaps(&mut ct_p, &mut ss_p, rand, ws).expect("enc_p");
        assert_eq!(ct_p, ct);
        assert_eq!(ss_p, ss);

        let dk_seed = MlKemDk::<P>::from_seed(seed, ws).expect("dk_seed");
        let dk_exp = MlKemDk::<P>::from_expanded(&dk, ws).expect("dk_exp");

        ct[usize::from(ct_pos) % P::CT_BYTES] ^= ct_xor;

        let mut dec_raw = [0u8; MLKEM_SS_BYTES];
        let mut dec_seed = [0u8; MLKEM_SS_BYTES];
        let mut dec_exp = [0u8; MLKEM_SS_BYTES];
        let mut dec_chk = [0u8; MLKEM_SS_BYTES];
        MlKem::<P>::decaps(&mut dec_raw, &dk, &ct, ws).expect("dec");
        dk_seed.decaps(&mut dec_seed, &ct, ws).expect("dec_seed");
        dk_exp.decaps(&mut dec_exp, &ct, ws).expect("dec_exp");
        dk_exp
            .decaps_checked(&mut dec_chk, &ct, ws)
            .expect("dec_chk");
        assert_eq!(dec_seed, dec_raw);
        assert_eq!(dec_exp, dec_raw);
        assert_eq!(dec_chk, dec_raw);

        if ct_xor == 0 {
            assert_eq!(dec_raw, ss);
        } else {
            // K3 exact oracle: implicit rejection returns SHAKE256(z || ct, 32).
            let z = &dk[P::DK_BYTES - 32..];
            let mut expected_j = [0u8; 32];
            let mut sh = Shake256::new().expect("shake256");
            sh.update_slices(&[z, &ct]);
            sh.finalize_xof().read(&mut expected_j);
            assert_eq!(dec_raw, expected_j);
        }

        if idx == 0 {
            ref_ek = ek;
            ref_ct = ct;
            ref_ss = dec_raw;
        } else {
            assert_eq!(ek, ref_ek);
            assert_eq!(ct, ref_ct);
            assert_eq!(dec_raw, ref_ss);
        }
    }
}

fn fuzz_xwing_schema(tiers: &[u64], case: &XWingCase, ws: &mut Workspace<'_>) {
    let mut ref_ek = [0u8; XWING_EK_BYTES];
    let mut ref_ct = [0u8; XWING_CT_BYTES];
    let mut ref_ss = [0u8; XWING_SS_BYTES];

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut ek = [0u8; XWING_EK_BYTES];
        let mut dk = [0u8; XWING_DK_BYTES];
        XWing::keygen_from_seed(&mut ek, Some(&mut dk), &case.seed, ws).expect("kg");

        if case.test_ek_overflow {
            // X1: K1 modulus overflow inside ek[0..1184] must be rejected.
            let mut bad_ek = ek;
            set_packed(
                &mut bad_ek[..1152],
                12,
                usize::from(case.ct_pos) % 768,
                3329,
            );
            assert_eq!(XWingEk::new(&bad_ek, ws).err(), Some(Error::InvalidKey));
        }

        let mut ct = [0u8; XWING_CT_BYTES];
        let mut ss = [0u8; XWING_SS_BYTES];
        XWing::encaps(&mut ct, &mut ss, &ek, &case.rand, ws).expect("enc");

        let ek_p = XWingEk::new(&ek, ws).expect("ek_p");
        let mut ct_p = [0u8; XWING_CT_BYTES];
        let mut ss_p = [0u8; XWING_SS_BYTES];
        ek_p.encaps(&mut ct_p, &mut ss_p, &case.rand, ws)
            .expect("enc_p");
        assert_eq!(ct_p, ct);
        assert_eq!(ss_p, ss);

        let dk_seed = XWingDk::from_seed(&case.seed, ws).expect("dk_seed");
        let dk_exp = XWingDk::from_expanded(&dk, ws).expect("dk_exp");

        // X3: flipping bit 255 of ct_X changes the combiner input so the final key must change.
        if case.flip_ct_x_hi {
            let mut ct_hi = ct;
            ct_hi[XWING_CT_BYTES - 1] ^= 0x80;
            let mut ss_hi = [0u8; XWING_SS_BYTES];
            dk_seed.decaps(&mut ss_hi, &ct_hi, ws).expect("dec hi");
            assert_ne!(ss_hi, ss);
        }

        // X4: low-order X25519 in ct_X must not panic; all tiers agree.
        let mut ct_low = ct;
        ct_low[1088..1120].copy_from_slice(&X25519_LOW_ORDER[usize::from(case.low_idx) % 7]);
        let mut ss_low = [0u8; XWING_SS_BYTES];
        let _ = dk_seed.decaps(&mut ss_low, &ct_low, ws);

        let mlkem_pos = usize::from(case.ct_pos) % 1088;
        ct[mlkem_pos] ^= case.ct_xor;

        let mut dec_raw = [0u8; XWING_SS_BYTES];
        let mut dec_seed = [0u8; XWING_SS_BYTES];
        let mut dec_exp = [0u8; XWING_SS_BYTES];
        let mut dec_chk = [0u8; XWING_SS_BYTES];
        XWing::decaps(&mut dec_raw, &dk, &ct, ws).expect("dec");
        dk_seed.decaps(&mut dec_seed, &ct, ws).expect("dec_s");
        dk_exp.decaps(&mut dec_exp, &ct, ws).expect("dec_e");
        dk_exp
            .decaps_checked(&mut dec_chk, &ct, ws)
            .expect("dec_chk");
        assert_eq!(dec_seed, dec_raw);
        assert_eq!(dec_exp, dec_raw);
        assert_eq!(dec_chk, dec_raw);

        if case.ct_xor == 0 {
            assert_eq!(dec_raw, ss);
        } else {
            // X3 exact oracle: expand seed -> (d, z, sk_x), recompute J(z||ct_M) and combiner.
            let mut expanded = [0u8; 96];
            Shake256::squeeze(&case.seed, &mut expanded).expect("expand");
            let z = &expanded[32..64];
            let sk_x: &[u8; 32] = expanded[64..96].try_into().expect("32");
            let mut ss_m = [0u8; 32];
            let mut sh = Shake256::new().expect("j");
            sh.update_slices(&[z, &ct[..1088]]);
            sh.finalize_xof().read(&mut ss_m);
            let ct_x: &[u8; 32] = ct[1088..1120].try_into().expect("32");
            let pk_x = &ek[1184..1216];
            let ss_x = turkey::curve25519::X25519::exchange_raw(sk_x, ct_x).expect("x25519");
            let mut comb = Sha3_256::new().expect("comb");
            comb.update_slices(&[&ss_m, &ss_x, ct_x, pk_x, &XWING_LABEL]);
            assert_eq!(dec_raw, comb.finalize());
        }

        if idx == 0 {
            ref_ek = ek;
            ref_ct = ct;
            ref_ss = dec_raw;
        } else {
            assert_eq!(ek, ref_ek);
            assert_eq!(ct, ref_ct);
            assert_eq!(dec_raw, ref_ss);
        }
    }
}

fuzz_target!(|act: KemAction| {
    let _reset = CapResetGuard;
    let mut ws_buf = vec![0u8; MLKEM_WS_BYTES.max(XWING_WS_BYTES)];
    let mut ws = Workspace::new(&mut ws_buf);
    let tiers = active_tiers();

    match act {
        KemAction::MlKemEkModulus {
            level,
            seed,
            pick,
            mode,
        } => match level % 3 {
            0 => fuzz_mlkem_ek_modulus::<MlKem512Params>(&tiers, &seed, pick, mode, &mut ws),
            1 => fuzz_mlkem_ek_modulus::<MlKem768Params>(&tiers, &seed, pick, mode, &mut ws),
            _ => fuzz_mlkem_ek_modulus::<MlKem1024Params>(&tiers, &seed, pick, mode, &mut ws),
        },
        KemAction::MlKemDkHashAndEmbedded {
            level,
            seed,
            pick,
            repair_hash,
            corrupt_hash_only,
        } => match level % 3 {
            0 => fuzz_mlkem_dk_embedded::<MlKem512Params>(
                &tiers,
                &seed,
                pick,
                repair_hash,
                corrupt_hash_only,
                &mut ws,
            ),
            1 => fuzz_mlkem_dk_embedded::<MlKem768Params>(
                &tiers,
                &seed,
                pick,
                repair_hash,
                corrupt_hash_only,
                &mut ws,
            ),
            _ => fuzz_mlkem_dk_embedded::<MlKem1024Params>(
                &tiers,
                &seed,
                pick,
                repair_hash,
                corrupt_hash_only,
                &mut ws,
            ),
        },
        KemAction::MlKemRoundtrip {
            level,
            seed,
            rand,
            ct_xor,
            ct_pos,
            tight_ws,
        } => match level % 3 {
            0 => fuzz_mlkem_roundtrip::<MlKem512Params>(
                &tiers, &seed, &rand, ct_xor, ct_pos, tight_ws, &mut ws,
            ),
            1 => fuzz_mlkem_roundtrip::<MlKem768Params>(
                &tiers, &seed, &rand, ct_xor, ct_pos, tight_ws, &mut ws,
            ),
            _ => fuzz_mlkem_roundtrip::<MlKem1024Params>(
                &tiers, &seed, &rand, ct_xor, ct_pos, tight_ws, &mut ws,
            ),
        },
        KemAction::ParseRaw { which, bytes } => {
            let mut ref_ok = None;
            for &mask in &tiers {
                set_cap_mask(mask);
                let ok = match which % 8 {
                    0 => MlKemEk::<MlKem512Params>::new(&bytes, &mut ws).is_ok(),
                    1 => MlKemEk::<MlKem768Params>::new(&bytes, &mut ws).is_ok(),
                    2 => MlKemEk::<MlKem1024Params>::new(&bytes, &mut ws).is_ok(),
                    3 => MlKemDk::<MlKem512Params>::from_expanded(&bytes, &mut ws).is_ok(),
                    4 => MlKemDk::<MlKem768Params>::from_expanded(&bytes, &mut ws).is_ok(),
                    5 => MlKemDk::<MlKem1024Params>::from_expanded(&bytes, &mut ws).is_ok(),
                    6 => XWingEk::new(&bytes, &mut ws).is_ok(),
                    _ => XWingDk::from_expanded(&bytes, &mut ws).is_ok(),
                };
                if let Some(prev) = ref_ok {
                    assert_eq!(ok, prev);
                } else {
                    ref_ok = Some(ok);
                }
            }
        }
        KemAction::XWingSchema(case) => fuzz_xwing_schema(&tiers, &case, &mut ws),
    }
});
