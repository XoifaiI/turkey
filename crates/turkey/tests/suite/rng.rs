use core::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::rng::Rng;
use turkey::{Error, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, pattern_bytes,
    proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

#[test]
fn rng_contract_redacted_bounds_and_os_entropy() {
    assert_send_sync::<Rng>();
    let _g = CapReadGuard::enter();
    let seed = [0xdeu8; 32];
    assert_eq!(
        Rng::from_seed(&[0u8; 31], b"").unwrap_err(),
        Error::InvalidInput
    );

    let mut r1 = Rng::from_seed(&seed, b"pers-a").expect("r1");
    let mut r2 = Rng::from_seed(&seed, b"pers-a").expect("r2");
    let mut r3 = Rng::from_seed(&seed, b"pers-b").expect("r3");
    assert_redacted(&r1);

    for &len in &[0usize, 1, 7, 8, 15, 16, 2047, 2048, 2049, 70_000] {
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        let mut c = vec![0u8; len];
        r1.fill_bytes(&mut a).expect("r1 fill");
        r2.fill_bytes(&mut b).expect("r2 fill");
        r3.fill_bytes(&mut c).expect("r3 fill");
        assert_eq!(a, b);
        if len >= 16 {
            assert_ne!(a, c);
        }
    }

    assert_eq!(r1.reseed(&[0u8; 31], b""), Err(Error::InvalidInput));
    r1.reseed(&[0x99u8; 32], b"addl").expect("reseed");
    assert_ne!(r1.next_u64().expect("u64"), r2.next_u64().expect("u64"));

    assert_eq!(r1.uniform_u64(0), Err(Error::InvalidInput));
    for _ in 0..64 {
        assert_eq!(r1.uniform_u64(1).expect("bound 1"), 0);
        assert!(r1.uniform_u64(7).expect("bound 7") < 7);
        assert!(r1.uniform_u64(1_000_003).expect("bound prime") < 1_000_003);
    }

    #[cfg(feature = "os-entropy")]
    {
        turkey::rng::os_entropy(&mut []).expect("0-byte os entropy");

        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        turkey::rng::os_entropy(&mut a).expect("os entropy a");
        turkey::rng::os_entropy(&mut b).expect("os entropy b");
        assert_ne!(a, b);

        for &len in &[257usize, 1024, 4096] {
            let mut large_a = vec![0u8; len];
            let mut large_b = vec![0u8; len];
            turkey::rng::os_entropy(&mut large_a).expect("large os entropy a");
            turkey::rng::os_entropy(&mut large_b).expect("large os entropy b");
            assert!(large_a.iter().any(|&x| x != 0));
            assert_ne!(large_a, large_b);
        }

        let mut os_rng = Rng::from_os(b"edge-test").expect("from_os");
        os_rng.reseed_os(b"reseed").expect("reseed_os");
        let mut out = [0u8; 64];
        os_rng.fill_bytes(&mut out).expect("os rng fill");
        assert!(out.iter().any(|&x| x != 0));
    }
}

#[test]
fn rng_fill_bytes_empty_is_noop() {
    let _g = CapReadGuard::enter();
    let seed = pattern_bytes(32, 7);
    let mut r_clean = Rng::from_seed(&seed, b"empty-noop").expect("r_clean");
    let mut r_empty = Rng::from_seed(&seed, b"empty-noop").expect("r_empty");

    // Empty calls before first refill, mid-buffer, and at exact 2048-byte boundary.
    r_empty.fill_bytes(&mut []).expect("empty before init");
    let mut a1 = [0u8; 17];
    let mut b1 = [0u8; 17];
    r_clean.fill_bytes(&mut a1).expect("a1");
    r_empty.fill_bytes(&mut b1).expect("b1");
    assert_eq!(a1, b1);

    r_empty.fill_bytes(&mut []).expect("empty mid-buf");
    let mut a2 = vec![0u8; 2031];
    let mut b2 = vec![0u8; 2031];
    r_clean.fill_bytes(&mut a2).expect("a2");
    r_empty.fill_bytes(&mut b2).expect("b2");
    assert_eq!(a2, b2);

    r_empty.fill_bytes(&mut []).expect("empty at boundary");
    let mut a3 = [0u8; 64];
    let mut b3 = [0u8; 64];
    r_clean.fill_bytes(&mut a3).expect("a3");
    r_empty.fill_bytes(&mut b3).expect("b3");
    assert_eq!(a3, b3);
}

#[test]
fn rng_next_u64_crosses_buffer_boundary_mid_word() {
    let _g = CapReadGuard::enter();
    let seed = pattern_bytes(32, 11);

    // Covers pos = 2041..=2048 (leaving 7 down to 0 bytes before the 2048-byte refill),
    // explicitly including pos = 2044 (4 bytes before + 4 bytes after refill).
    for prefix_len in 2041usize..=2048 {
        let mut r_u64 = Rng::from_seed(&seed, b"boundary-u64").expect("r_u64");
        let mut r_bytes = Rng::from_seed(&seed, b"boundary-u64").expect("r_bytes");

        let mut skip_a = vec![0u8; prefix_len];
        let mut skip_b = vec![0u8; prefix_len];
        r_u64.fill_bytes(&mut skip_a).expect("skip_a");
        r_bytes.fill_bytes(&mut skip_b).expect("skip_b");
        assert_eq!(skip_a, skip_b);

        let got = r_u64.next_u64().expect("crossing next_u64");
        let mut raw = [0u8; 8];
        r_bytes.fill_bytes(&mut raw).expect("crossing fill_bytes");
        assert_eq!(got, u64::from_le_bytes(raw), "mismatch at pos={prefix_len}");

        // Follow-up word and slice confirm post-refill buffer position stayed synchronized.
        let next_got = r_u64.next_u64().expect("post-crossing next_u64");
        r_bytes.fill_bytes(&mut raw).expect("post-crossing bytes");
        assert_eq!(next_got, u64::from_le_bytes(raw));

        let mut tail_a = [0u8; 32];
        let mut tail_b = [0u8; 32];
        r_u64.fill_bytes(&mut tail_a).expect("tail_a");
        r_bytes.fill_bytes(&mut tail_b).expect("tail_b");
        assert_eq!(tail_a, tail_b);
    }
}

#[test]
fn rng_uniform_u64_edge_bounds() {
    let _g = CapReadGuard::enter();
    let seed = pattern_bytes(32, 19);
    let mut r1 = Rng::from_seed(&seed, b"uniform-edges").expect("r1");
    let mut r2 = Rng::from_seed(&seed, b"uniform-edges").expect("r2");

    assert_eq!(r1.uniform_u64(0), Err(Error::InvalidInput));
    assert_eq!(r1.uniform_u64(1).expect("bound 1"), 0);

    let mut seen_zero = false;
    let mut seen_one = false;
    for _ in 0..128 {
        let v1 = r1.uniform_u64(2).expect("bound 2");
        let v2 = r2.uniform_u64(2).expect("bound 2 det");
        assert_eq!(v1, v2);
        assert!(v1 < 2);
        seen_zero |= v1 == 0;
        seen_one |= v1 == 1;
    }
    assert!(
        seen_zero && seen_one,
        "uniform_u64(2) failed to hit both 0 and 1"
    );

    let bounds = [
        3u64,
        4,
        16,
        256,
        1u64 << 32,
        (1u64 << 63) - 1,
        1u64 << 63,
        (1u64 << 63) + 1,
        u64::MAX,
    ];
    for &bound in &bounds {
        let mut saw_high = false;
        for _ in 0..64 {
            let v1 = r1.uniform_u64(bound).expect("bound");
            let v2 = r2.uniform_u64(bound).expect("bound det");
            assert_eq!(v1, v2);
            assert!(v1 < bound, "sample {v1} >= bound {bound}");
            if v1 >= bound / 2 {
                saw_high = true;
            }
        }
        assert!(saw_high, "uniform_u64({bound}) never reached upper half");
    }
}

#[test]
fn rng_reseed_clears_buffer_and_mixes_addl() {
    let _g = CapReadGuard::enter();
    let seed = pattern_bytes(32, 23);
    let entropy = pattern_bytes(32, 29);

    let mut r_base = Rng::from_seed(&seed, b"reseed-test").expect("base");
    let mut r_empty = Rng::from_seed(&seed, b"reseed-test").expect("empty");
    let mut r_empty_dup = Rng::from_seed(&seed, b"reseed-test").expect("empty_dup");
    let mut r_addl = Rng::from_seed(&seed, b"reseed-test").expect("addl");

    // Populate internal buffers on all instances before reseeding.
    let mut pre = [0u8; 32];
    for r in [&mut r_base, &mut r_empty, &mut r_empty_dup, &mut r_addl] {
        r.fill_bytes(&mut pre).expect("pre");
    }

    r_empty.reseed(&entropy, b"").expect("reseed empty");
    r_empty_dup.reseed(&entropy, b"").expect("reseed empty dup");
    r_addl.reseed(&entropy, b"domain-tag").expect("reseed addl");

    let mut out_base = [0u8; 64];
    let mut out_empty = [0u8; 64];
    let mut out_empty_dup = [0u8; 64];
    let mut out_addl = [0u8; 64];
    r_base.fill_bytes(&mut out_base).expect("base fill");
    r_empty.fill_bytes(&mut out_empty).expect("empty fill");
    r_empty_dup
        .fill_bytes(&mut out_empty_dup)
        .expect("empty dup fill");
    r_addl.fill_bytes(&mut out_addl).expect("addl fill");

    assert_ne!(
        out_empty, out_base,
        "reseed failed to discard buffered bytes"
    );
    assert_eq!(out_empty, out_empty_dup, "reseed must be deterministic");
    assert_ne!(out_empty, out_addl, "reseed failed to mix addl");

    // Verify length-prefixed framing prevents ambiguity between `entropy` and `addl`.
    let mut r_sep1 = Rng::from_seed(&seed, b"sep").expect("sep1");
    let mut r_sep2 = Rng::from_seed(&seed, b"sep").expect("sep2");
    let mut entropy_plus_a = entropy.clone();
    entropy_plus_a.push(b'a');
    r_sep1.reseed(&entropy_plus_a, b"b").expect("sep1 reseed");
    r_sep2.reseed(&entropy, b"ab").expect("sep2 reseed");
    let mut s1 = [0u8; 32];
    let mut s2 = [0u8; 32];
    r_sep1.fill_bytes(&mut s1).expect("s1");
    r_sep2.fill_bytes(&mut s2).expect("s2");
    assert_ne!(s1, s2);
}

#[test]
fn rng_unsupported_cpu_zeroizes_out() {
    let _cap = CapWriteGuard::enter();
    let seed = [0x42u8; 32];
    let mut rng = Rng::from_seed(&seed, b"cpu-err").expect("rng");
    let mut pre = [0u8; 32];
    rng.fill_bytes(&mut pre).expect("populate buffer");

    let _ = set_cap_mask(0);
    assert_eq!(
        Rng::from_seed(&seed, b"").unwrap_err(),
        Error::UnsupportedCpu
    );
    let mut dirty = [0xaau8; 64];
    assert_eq!(rng.fill_bytes(&mut dirty), Err(Error::UnsupportedCpu));
    assert_eq!(dirty, [0u8; 64]);
    assert_eq!(rng.next_u64(), Err(Error::UnsupportedCpu));
    assert_eq!(rng.uniform_u64(10), Err(Error::UnsupportedCpu));
    assert_eq!(rng.reseed(&seed, b""), Err(Error::UnsupportedCpu));
}

#[test]
fn rng_stream_chunk_invariance_across_refills() {
    let _g = CapReadGuard::enter();
    let seed = pattern_bytes(48, 1);
    let pers = b"turkey-model-check";

    let mut r_a = Rng::from_seed(&seed, pers).expect("r_a");
    let mut r_b = Rng::from_seed(&seed, pers).expect("r_b");
    let mut out_a = vec![0u8; 5000];
    let mut out_b = vec![0u8; 5000];

    let steps_a = [1usize, 7, 13, 64, 500, 1463, 17];
    let steps_b = [257usize, 3, 1024, 31, 700, 19];
    for (rng, out, steps) in [
        (&mut r_a, &mut out_a, &steps_a[..]),
        (&mut r_b, &mut out_b, &steps_b[..]),
    ] {
        let mut off = 0usize;
        let mut si = 0usize;
        while off < out.len() {
            let take = steps[si % steps.len()].min(out.len() - off);
            rng.fill_bytes(&mut out[off..off + take]).expect("chunk");
            off += take;
            si += 1;
        }
    }
    assert_eq!(out_a, out_b);

    let mut r_bulk1 = Rng::from_seed(&seed, pers).expect("r_bulk1");
    let mut r_bulk2 = Rng::from_seed(&seed, pers).expect("r_bulk2");
    let mut bulk1 = vec![0u8; 5000];
    let mut bulk2 = vec![0u8; 5000];
    r_bulk1.fill_bytes(&mut bulk1).expect("bulk1");
    r_bulk2.fill_bytes(&mut bulk2).expect("bulk2");
    assert_eq!(bulk1, bulk2);
    assert_eq!(&bulk1[..2048], &out_a[..2048]);
    assert_ne!(&bulk1[2048..], &out_a[2048..]);
}

#[test]
fn rng_proptest_cross_tier_determinism() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(32));
    let strat = (
        any::<[u8; 32]>(),
        prop_vec(any::<u8>(), 0..64),
        1usize..4200,
    );
    runner
        .run(&strat, |(seed, pers, out_len)| {
            let mut ref_out = vec![0u8; out_len];
            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let mut rng = Rng::from_seed(&seed, &pers).expect("rng");
                let mut out = vec![0u8; out_len];
                rng.fill_bytes(&mut out).expect("fill");
                if idx == 0 {
                    ref_out = out;
                } else {
                    prop_assert_eq!(&out, &ref_out);
                }
            }
            Ok(())
        })
        .expect("rng proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn rng_ctgrind() {
    use turkey::ct::ctgrind_taint;
    let _g = crate::common::ValgrindCapGuard::enter();

    let mut key32 = [0u8; 32];
    crate::common::fill_pattern(&mut key32, 0x33);
    ctgrind_taint(&key32);

    let mut rng = Rng::from_seed(&key32, b"ctgrind").expect("rng");
    rng.reseed(&key32, b"reseed").expect("reseed");
    let mut rnd = [0u8; 128];
    rng.fill_bytes(&mut rnd).expect("fill");
    let _ = rng.next_u64().expect("u64");
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn rng_dudect() {
    sweep_tiers("rng", |_| {
        run_single_tier(
            "rng_seed_and_fill (256B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut seed = [0u8; 32];
                if cls == 1 {
                    rng.fill(&mut seed);
                }
                (seed, [0u8; 256])
            },
            |(seed, out), reps| {
                for _ in 0..reps {
                    let mut r = Rng::from_seed(black_box(seed), b"dudect").expect("rng");
                    let _ = black_box(r.fill_bytes(out));
                }
            },
        );
    });
}
