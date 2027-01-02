use core::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::keccak::{
    SHAKE128_RATE, SHAKE256_RATE, Sha3_256, Sha3_512, Shake128, Shake256, ShakeReader,
};
use turkey::{Error, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, pattern_bytes,
    proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

#[test]
fn keccak_contract_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<Sha3_256>();
    assert_send_sync::<Sha3_512>();
    assert_send_sync::<Shake128>();
    assert_send_sync::<Shake256>();
    assert_send_sync::<ShakeReader>();

    assert_redacted(&Sha3_256::new().expect("sha3_256"));
    assert_redacted(&Sha3_512::new().expect("sha3_512"));
    assert_redacted(&Shake128::new().expect("shake128"));
    assert_redacted(&Shake256::new().expect("shake256"));
    assert_redacted(&Shake128::new().expect("shake128").finalize_xof());
    let mut shake_dbg = Shake128::new().expect("shake128");
    assert_redacted(&shake_dbg.finalize_xof_in_place());

    // Mismatched output lengths zeroize every lane for both x4 and x8 (SHAKE128 and SHAKE256).
    let mut o4_a = [0x5au8; 32];
    let mut o4_b = [0x5au8; 32];
    let mut o4_c = [0x5au8; 32];
    let mut o4_d = [0x5au8; 16];
    assert_eq!(
        Shake128::x4(
            [b"a", b"b", b"c", b"d"],
            &mut [&mut o4_a, &mut o4_b, &mut o4_c, &mut o4_d],
        ),
        Err(Error::InvalidInput)
    );
    assert!(
        o4_a.iter()
            .chain(&o4_b)
            .chain(&o4_c)
            .chain(&o4_d)
            .all(|&b| b == 0)
    );

    o4_a.fill(0x5a);
    o4_b.fill(0x5a);
    o4_c.fill(0x5a);
    o4_d.fill(0x5a);
    assert_eq!(
        Shake256::x4(
            [b"a", b"b", b"c", b"d"],
            &mut [&mut o4_a, &mut o4_b, &mut o4_c, &mut o4_d],
        ),
        Err(Error::InvalidInput)
    );
    assert!(
        o4_a.iter()
            .chain(&o4_b)
            .chain(&o4_c)
            .chain(&o4_d)
            .all(|&b| b == 0)
    );

    // Mismatched input lengths also zeroize every lane.
    let mut o4_eq = [[0x5au8; 32]; 4];
    {
        let [a, b, c, d] = &mut o4_eq;
        assert_eq!(
            Shake128::x4(
                [b"a", b"b", b"cd", b"e"],
                &mut [
                    a.as_mut_slice(),
                    b.as_mut_slice(),
                    c.as_mut_slice(),
                    d.as_mut_slice()
                ],
            ),
            Err(Error::InvalidInput)
        );
    }
    assert!(o4_eq.iter().all(|lane| lane.iter().all(|&b| b == 0)));

    // x8 mismatched output lengths and mismatched input lengths.
    let mut o8_head = [[0x5au8; 40]; 7];
    let mut o8_last = [0x5au8; 24];
    {
        let [a, b, c, d, e, f, g] = &mut o8_head;
        assert_eq!(
            Shake128::x8(
                [b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7"],
                &mut [
                    a.as_mut_slice(),
                    b.as_mut_slice(),
                    c.as_mut_slice(),
                    d.as_mut_slice(),
                    e.as_mut_slice(),
                    f.as_mut_slice(),
                    g.as_mut_slice(),
                    o8_last.as_mut_slice(),
                ],
            ),
            Err(Error::InvalidInput)
        );
    }
    assert!(o8_head.iter().all(|lane| lane.iter().all(|&b| b == 0)));
    assert!(o8_last.iter().all(|&b| b == 0));

    for lane in &mut o8_head {
        lane.fill(0x5a);
    }
    o8_last.fill(0x5a);
    {
        let [a, b, c, d, e, f, g] = &mut o8_head;
        assert_eq!(
            Shake256::x8(
                [b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"7"],
                &mut [
                    a.as_mut_slice(),
                    b.as_mut_slice(),
                    c.as_mut_slice(),
                    d.as_mut_slice(),
                    e.as_mut_slice(),
                    f.as_mut_slice(),
                    g.as_mut_slice(),
                    o8_last.as_mut_slice(),
                ],
            ),
            Err(Error::InvalidInput)
        );
    }
    assert!(o8_head.iter().all(|lane| lane.iter().all(|&b| b == 0)));
    assert!(o8_last.iter().all(|&b| b == 0));

    let mut o8_eq = [[0x5au8; 32]; 8];
    {
        let [a, b, c, d, e, f, g, h] = &mut o8_eq;
        assert_eq!(
            Shake256::x8(
                [b"0", b"1", b"2", b"3", b"4", b"5", b"6", b"77"],
                &mut [
                    a.as_mut_slice(),
                    b.as_mut_slice(),
                    c.as_mut_slice(),
                    d.as_mut_slice(),
                    e.as_mut_slice(),
                    f.as_mut_slice(),
                    g.as_mut_slice(),
                    h.as_mut_slice(),
                ],
            ),
            Err(Error::InvalidInput)
        );
    }
    assert!(o8_eq.iter().all(|lane| lane.iter().all(|&b| b == 0)));
}

#[test]
fn keccak_shake_zero_len_and_rate_boundary_reads() {
    let _g = CapReadGuard::enter();
    let msg = pattern_bytes(311, 0x3a);

    // Zero-length one-shot and batch squeezes.
    Shake128::squeeze(b"", &mut []).expect("shake128 zero empty");
    Shake128::squeeze(&msg, &mut []).expect("shake128 zero msg");
    Shake256::squeeze(b"", &mut []).expect("shake256 zero empty");
    Shake256::squeeze(&msg, &mut []).expect("shake256 zero msg");
    Shake128::x4(
        [&msg, &msg, &msg, &msg],
        &mut [&mut [], &mut [], &mut [], &mut []],
    )
    .expect("shake128 x4 zero out");
    Shake256::x8(
        [&msg, &msg, &msg, &msg, &msg, &msg, &msg, &msg],
        &mut [
            &mut [],
            &mut [],
            &mut [],
            &mut [],
            &mut [],
            &mut [],
            &mut [],
            &mut [],
        ],
    )
    .expect("shake256 x8 zero out");

    // Multi-read across multiple rate boundaries (uneven, exact rate, and 1-byte steps).
    let steps = [0usize, 1, 7, 160, 0, 1, 167, 168, 169, 336];
    let total: usize = steps.iter().sum();

    let mut ref128 = vec![0u8; total];
    Shake128::squeeze(&msg, &mut ref128).expect("shake128 ref");
    let mut s128 = Shake128::new().expect("shake128");
    s128.update(&msg);
    let mut r128 = s128.finalize_xof();
    let mut got128 = vec![0u8; total];
    let mut off = 0usize;
    for &step in &steps {
        r128.read(&mut got128[off..off + step]);
        off += step;
    }
    assert_eq!(got128, ref128);

    // Exact rate-aligned reads + 1-byte-at-a-time reads for SHAKE128.
    let mut s128_rate = Shake128::new().expect("shake128");
    s128_rate.update(&msg);
    let mut r128_rate = s128_rate.finalize_xof();
    let mut exact128 = vec![0u8; SHAKE128_RATE * 3];
    for chunk in exact128.as_chunks_mut::<SHAKE128_RATE>().0 {
        r128_rate.read(&mut []);
        r128_rate.read(chunk);
    }
    assert_eq!(&exact128[..], &ref128[..SHAKE128_RATE * 3]);

    let mut s128_byte = Shake128::new().expect("shake128");
    s128_byte.update(&msg);
    let mut r128_byte = s128_byte.finalize_xof();
    let mut by1_128 = vec![0u8; SHAKE128_RATE * 2 + 5];
    for slot in &mut by1_128 {
        r128_byte.read(core::slice::from_mut(slot));
    }
    assert_eq!(&by1_128[..], &ref128[..by1_128.len()]);

    // Same for SHAKE256 (rate = 136).
    let mut ref256 = vec![0u8; total];
    Shake256::squeeze(&msg, &mut ref256).expect("shake256 ref");
    let mut s256 = Shake256::new().expect("shake256");
    s256.update(&msg);
    let mut r256 = s256.finalize_xof();
    let mut got256 = vec![0u8; total];
    let mut off256 = 0usize;
    for &step in &steps {
        r256.read(&mut got256[off256..off256 + step]);
        off256 += step;
    }
    assert_eq!(got256, ref256);

    let mut s256_rate = Shake256::new().expect("shake256");
    s256_rate.update(&msg);
    let mut r256_rate = s256_rate.finalize_xof();
    let mut exact256 = vec![0u8; SHAKE256_RATE * 3];
    for chunk in exact256.as_chunks_mut::<SHAKE256_RATE>().0 {
        r256_rate.read(&mut []);
        r256_rate.read(chunk);
    }
    assert_eq!(&exact256[..], &ref256[..SHAKE256_RATE * 3]);
}

#[test]
fn keccak_edge_lengths_streaming_and_x8() {
    let _g = CapReadGuard::enter();
    let lengths = [0usize, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 1025];

    for (idx, &len) in lengths.iter().enumerate() {
        let msg = pattern_bytes(len, idx as u8);
        let a = len / 5;
        let b = (len * 2) / 3;
        let slices: [&[u8]; 5] = [b"", &msg[..a], b"", &msg[a..b], &msg[b..]];

        let k256 = Sha3_256::digest(&msg).expect("sha3_256");
        let mut sk256 = Sha3_256::new().expect("sha3_256 new");
        sk256.update_slices(&slices);
        assert_eq!(sk256.finalize(), k256);
        let mut sk256_ip = Sha3_256::new().expect("sha3_256 new");
        sk256_ip.update_slices(&slices);
        let mut k256_ip = [0u8; 32];
        sk256_ip.finalize_in_place(&mut k256_ip);
        assert_eq!(k256_ip, k256);

        let k512 = Sha3_512::digest(&msg).expect("sha3_512");
        let mut sk512 = Sha3_512::new().expect("sha3_512 new");
        sk512.update_slices(&slices);
        assert_eq!(sk512.finalize(), k512);
        let mut sk512_ip = Sha3_512::new().expect("sha3_512 new");
        sk512_ip.update_slices(&slices);
        let mut k512_ip = [0u8; 64];
        sk512_ip.finalize_in_place(&mut k512_ip);
        assert_eq!(k512_ip, k512);

        let mut x128 = [0u8; 200];
        Shake128::squeeze(&msg, &mut x128).expect("shake128");
        let mut sx128 = Shake128::new().expect("shake128 new");
        sx128.update_slices(&slices);
        let mut r128 = sx128.finalize_xof();
        let mut x128_st = [0u8; 200];
        r128.read(&mut x128_st[..33]);
        r128.read(&mut x128_st[33..]);
        assert_eq!(x128_st, x128);

        let mut sx128_ip = Shake128::new().expect("shake128 new");
        sx128_ip.update_slices(&slices);
        let mut x128_ip = [0u8; 200];
        sx128_ip.finalize_in_place(&mut x128_ip);
        assert_eq!(x128_ip, x128);
        sx128_ip.update_slices(&slices);
        let mut x128_xof = [0u8; 200];
        {
            let mut xof = sx128_ip.finalize_xof_in_place();
            xof.read(&mut x128_xof[..33]);
            xof.read(&mut x128_xof[33..]);
        }
        assert_eq!(x128_xof, x128);

        let mut x256 = [0u8; 200];
        Shake256::squeeze(&msg, &mut x256).expect("shake256");
        let mut sx256 = Shake256::new().expect("shake256 new");
        sx256.update_slices(&slices);
        let mut r256 = sx256.finalize_xof();
        let mut x256_st = [0u8; 200];
        r256.read(&mut x256_st[..17]);
        r256.read(&mut x256_st[17..]);
        assert_eq!(x256_st, x256);

        let mut sx256_ip = Shake256::new().expect("shake256 new");
        sx256_ip.update_slices(&slices);
        let mut x256_ip = [0u8; 200];
        sx256_ip.finalize_in_place(&mut x256_ip);
        assert_eq!(x256_ip, x256);
        sx256_ip.update_slices(&slices);
        let mut x256_xof = [0u8; 200];
        {
            let mut xof = sx256_ip.finalize_xof_in_place();
            xof.read(&mut x256_xof[..17]);
            xof.read(&mut x256_xof[17..]);
        }
        assert_eq!(x256_xof, x256);
    }

    let ins: [Vec<u8>; 8] = core::array::from_fn(|i| pattern_bytes(173, i as u8));
    let in_refs: [&[u8]; 8] = core::array::from_fn(|i| ins[i].as_slice());
    let mut o8 = [[0u8; 300]; 8];
    let [a, b, c, d, e, f, g, h] = &mut o8;
    Shake256::x8(
        in_refs,
        &mut [
            a.as_mut_slice(),
            b.as_mut_slice(),
            c.as_mut_slice(),
            d.as_mut_slice(),
            e.as_mut_slice(),
            f.as_mut_slice(),
            g.as_mut_slice(),
            h.as_mut_slice(),
        ],
    )
    .expect("shake256 x8");
    for i in 0..8 {
        let mut expected = [0u8; 300];
        Shake256::squeeze(in_refs[i], &mut expected).expect("shake256 ref");
        assert_eq!(o8[i], expected);
    }
}

#[test]
fn keccak_proptest_cross_tier_and_x4() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(40));
    let strat = (prop_vec(any::<u8>(), 0..512), 1usize..256);
    runner
        .run(&strat, |(msg, xof_len)| {
            let mut ref256 = [0u8; 32];
            let mut ref512 = [0u8; 64];
            let mut ref_x128 = vec![0u8; xof_len];
            let mut ref_x256 = vec![0u8; xof_len];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let d256 = Sha3_256::digest(&msg).expect("sha3_256");
                let d512 = Sha3_512::digest(&msg).expect("sha3_512");
                let mut x128 = vec![0u8; xof_len];
                let mut x256 = vec![0u8; xof_len];
                Shake128::squeeze(&msg, &mut x128).expect("shake128");
                Shake256::squeeze(&msg, &mut x256).expect("shake256");

                let mut o4 = [
                    vec![0u8; xof_len],
                    vec![0u8; xof_len],
                    vec![0u8; xof_len],
                    vec![0u8; xof_len],
                ];
                let [a, b, c, d] = &mut o4;
                Shake128::x4(
                    [&msg, &msg, &msg, &msg],
                    &mut [
                        a.as_mut_slice(),
                        b.as_mut_slice(),
                        c.as_mut_slice(),
                        d.as_mut_slice(),
                    ],
                )
                .expect("x4");
                for lane in &o4 {
                    prop_assert_eq!(lane, &x128);
                }

                if idx == 0 {
                    ref256 = d256;
                    ref512 = d512;
                    ref_x128 = x128;
                    ref_x256 = x256;
                } else {
                    prop_assert_eq!(d256, ref256);
                    prop_assert_eq!(d512, ref512);
                    prop_assert_eq!(&x128, &ref_x128);
                    prop_assert_eq!(&x256, &ref_x256);
                }
            }
            Ok(())
        })
        .expect("keccak proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn keccak_ctgrind() {
    use turkey::ct::ctgrind_taint;
    let _g = crate::common::ValgrindCapGuard::enter();

    let mut msg = [0u8; 257];
    crate::common::fill_pattern(&mut msg, 0x32);
    ctgrind_taint(&msg);

    let _ = Sha3_256::digest(&msg).expect("sha3-256");
    let _ = Sha3_512::digest(&msg).expect("sha3-512");
    let mut xof = [0u8; 168];
    let mut s128 = Shake128::new().expect("shake128");
    s128.update(&msg);
    s128.finalize_xof().read(&mut xof);
    let mut s256 = Shake256::new().expect("shake256");
    s256.update(&msg);
    s256.finalize_xof().read(&mut xof);
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn keccak_dudect() {
    sweep_tiers("keccak", |_| {
        run_single_tier(
            "sha3_256 (256B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut msg = [0u8; 256];
                if cls == 1 {
                    rng.fill(&mut msg);
                }
                msg
            },
            |msg, reps| {
                for _ in 0..reps {
                    let _ = black_box(Sha3_256::digest(black_box(msg)));
                }
            },
        );

        run_single_tier(
            "shake256_squeeze (256B->136B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut msg = [0u8; 256];
                if cls == 1 {
                    rng.fill(&mut msg);
                }
                (msg, [0u8; 136])
            },
            |(msg, out), reps| {
                for _ in 0..reps {
                    let _ = black_box(Shake256::squeeze(black_box(msg), out));
                }
            },
        );
    });
}
