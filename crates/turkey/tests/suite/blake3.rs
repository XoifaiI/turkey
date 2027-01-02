use core::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::blake3::Blake3;
use turkey::{Error, set_cap_mask};

use crate::common::{
    BrokenExecutor, BrokenMode, CapReadGuard, CapWriteGuard, ScopePool, assert_redacted,
    assert_send_sync, discover_tiers, pattern_bytes, proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

#[test]
fn blake3_contract_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<Blake3>();

    let b3 = Blake3::new().expect("blake3");
    let b3_keyed = Blake3::new_keyed(&[0xdeu8; 32]).expect("blake3 keyed");
    let b3_dk = Blake3::new_derive_key(b"ctx").expect("blake3 derive_key");
    assert_redacted(&b3);
    assert_redacted(&b3_keyed);
    assert_redacted(&b3_dk);

    // Exact seek boundary: `u64::MAX - 31` + 31 bytes fits; 32 bytes overflows and zeroizes.
    let mut exact_out = [0u8; 31];
    b3.finalize_xof(&mut exact_out, u64::MAX - 31)
        .expect("exact max seek");
    let mut b3_out = [0x5au8; 32];
    assert_eq!(
        b3.finalize_xof(&mut b3_out, u64::MAX - 31),
        Err(Error::InvalidInput)
    );
    assert!(b3_out.iter().all(|&b| b == 0));

    // Zero-length outputs succeed at any seek offset.
    b3.finalize_xof(&mut [], 0).expect("empty xof seek 0");
    b3.finalize_xof(&mut [], u64::MAX)
        .expect("empty xof seek max");
    Blake3::xof(b"abc", &mut []).expect("empty xof");
    Blake3::hash_chunks(&mut [], b"", 0).expect("empty hash_chunks");

    // Exact max chunk boundary: `(1 << 54) - 1` with 1 chunk succeeds; 2 chunks fail and zeroize.
    let mut one_cv = [[0u8; 32]; 1];
    Blake3::hash_chunks(&mut one_cv, &[0u8; 1024], (1u64 << 54) - 1)
        .expect("max valid start_chunk");
    let mut cvs = [[0x5au8; 32]; 2];
    assert_eq!(
        Blake3::hash_chunks(&mut cvs, &[0u8; 2048], (1u64 << 54) - 1),
        Err(Error::InvalidInput)
    );
    assert!(cvs.iter().all(|cv| cv.iter().all(|&b| b == 0)));

    cvs[0].fill(0x5a);
    assert_eq!(
        Blake3::hash_chunks(&mut cvs, &[0u8; 2048], 1u64 << 54),
        Err(Error::InvalidInput)
    );
    assert!(cvs.iter().all(|cv| cv.iter().all(|&b| b == 0)));

    cvs[0].fill(0x5a);
    assert_eq!(
        Blake3::hash_chunks(&mut cvs, &[0u8; 1024], 0),
        Err(Error::InvalidInput)
    );
    assert!(cvs.iter().all(|cv| cv.iter().all(|&b| b == 0)));
}

#[test]
fn blake3_xof_seek_keyed_verify_and_empty_context() {
    let _g = CapReadGuard::enter();
    let pool = ScopePool {
        workers: 4,
        min_bytes: 32_768,
    };

    // XOF seek offsets across single-chunk and multi-chunk inputs.
    for &msg_len in &[0usize, 500, 4500] {
        let msg = pattern_bytes(msg_len, 0x17);
        let mut h = Blake3::new().expect("b3");
        h.update(&msg).expect("update");
        let mut full = [0u8; 1200];
        h.finalize_xof(&mut full, 0).expect("full xof");

        for &seek in &[0u64, 1, 63, 64, 65, 127, 128, 1000] {
            let mut slice = [0u8; 137];
            h.finalize_xof(&mut slice, seek).expect("seek xof");
            let off = seek as usize;
            assert_eq!(&slice[..], &full[off..off + slice.len()]);
        }
    }

    // `keyed_verify` accepts valid tag and rejects flipped MAC, wrong key, and wrong message.
    let key = [0x44u8; 32];
    let mut wrong_key = key;
    wrong_key[0] ^= 1;
    for &msg_len in &[0usize, 64, 4097] {
        let msg = pattern_bytes(msg_len, 0x29);
        let mac = Blake3::keyed_hash(&key, &msg).expect("keyed_hash");
        Blake3::keyed_verify(&key, &mac, &msg).expect("valid mac");

        let mut bad_mac = mac;
        bad_mac[31] ^= 0x80;
        assert_eq!(
            Blake3::keyed_verify(&key, &bad_mac, &msg),
            Err(Error::BadTag)
        );
        assert_eq!(
            Blake3::keyed_verify(&wrong_key, &mac, &msg),
            Err(Error::BadTag)
        );
        let mut bad_msg = msg.clone();
        bad_msg.push(0x01);
        assert_eq!(
            Blake3::keyed_verify(&key, &mac, &bad_msg),
            Err(Error::BadTag)
        );
    }

    // `derive_key` with empty context (short and parallel-threshold IKM, plus empty IKM/OKM).
    for &ikm_len in &[0usize, 128, 70_000] {
        let ikm = pattern_bytes(ikm_len, 0x55);
        let mut okm_ser = [0u8; 96];
        let mut okm_par = [0u8; 96];
        let mut okm_stream = [0u8; 96];
        let mut okm_nonempty = [0u8; 96];

        Blake3::derive_key(b"", &ikm, &mut okm_ser).expect("derive_key empty ctx");
        Blake3::derive_key_parallel(b"", &ikm, &mut okm_par, &pool)
            .expect("derive_key_parallel empty ctx");
        let mut dk = Blake3::new_derive_key(b"").expect("new_derive_key empty ctx");
        dk.update(&ikm).expect("dk update");
        dk.finalize_xof(&mut okm_stream, 0).expect("dk xof");

        assert_eq!(okm_ser, okm_par);
        assert_eq!(okm_ser, okm_stream);

        Blake3::derive_key(b"non-empty", &ikm, &mut okm_nonempty).expect("derive_key non-empty");
        assert_ne!(okm_ser, okm_nonempty);
    }
    Blake3::derive_key(b"", b"", &mut []).expect("derive_key zero okm");
    Blake3::xof_parallel(b"abc", &mut [], &pool).expect("xof_parallel zero out");
}

#[test]
fn blake3_parallel_tree_slices_and_broken_executors() {
    let _g = CapReadGuard::enter();
    let pool = ScopePool {
        workers: 4,
        min_bytes: 32_768,
    };
    let key = [0x66u8; 32];

    for (idx, &len) in [0usize, 1, 64, 1023, 1024, 1025, 2048, 4097]
        .iter()
        .enumerate()
    {
        let msg = pattern_bytes(len, idx as u8);
        let a = len / 5;
        let b = (len * 2) / 3;
        let mut h = Blake3::new().expect("b3");
        h.update_slices(&[b"", &msg[..a], b"", &msg[a..b], &msg[b..]])
            .expect("slices");
        assert_eq!(h.finalize(), Blake3::digest(&msg).expect("digest"));
    }

    for &len in &[0usize, 1024, 32_768, 65_536, 100_000, 1_100_000] {
        let data = pattern_bytes(len, (len % 251) as u8);
        assert_eq!(
            Blake3::digest_parallel(&data, &pool).expect("par digest"),
            Blake3::digest(&data).expect("serial digest"),
            "parallel digest mismatch at len {len}"
        );
        let mut xof_par = [0u8; 97];
        let mut xof_ser = [0u8; 97];
        Blake3::xof_parallel(&data, &mut xof_par, &pool).expect("par xof");
        Blake3::xof(&data, &mut xof_ser).expect("ser xof");
        assert_eq!(xof_par, xof_ser);

        assert_eq!(
            Blake3::keyed_hash_parallel(&key, &data, &pool).expect("par keyed"),
            Blake3::keyed_hash(&key, &data).expect("ser keyed")
        );
        let mut dk_par = [0u8; 64];
        let mut dk_ser = [0u8; 64];
        Blake3::derive_key_parallel(b"par-ctx", &data, &mut dk_par, &pool).expect("par dk");
        Blake3::derive_key(b"par-ctx", &data, &mut dk_ser).expect("ser dk");
        assert_eq!(dk_par, dk_ser);
    }

    let four_chunks = pattern_bytes(4 * 1024, 11);
    let mut cvs = [[0u8; 32]; 4];
    Blake3::hash_chunks(&mut cvs, &four_chunks, 0).expect("hash_chunks");
    let left = Blake3::merge_cv(&cvs[0], &cvs[1]).expect("merge left");
    let right = Blake3::merge_cv(&cvs[2], &cvs[3]).expect("merge right");
    Blake3::merge_cv_root(&left, &right, &mut []).expect("merge root empty");
    let mut root_out = [0u8; 32];
    Blake3::merge_cv_root(&left, &right, &mut root_out).expect("merge root");
    assert_eq!(root_out, Blake3::digest(&four_chunks).expect("digest 4k"));

    // Exact 2^54 boundary: 0 chunks at start_chunk == 2^54 succeeds, >=1 chunk or > 2^54 fails.
    Blake3::hash_chunks(&mut [], &[], 1u64 << 54).expect("empty at 2^54");
    assert_eq!(
        Blake3::hash_chunks(&mut [], &[], (1u64 << 54) + 1),
        Err(Error::InvalidInput)
    );
    let mut one_cv = [[0x5au8; 32]; 1];
    assert_eq!(
        Blake3::hash_chunks(&mut one_cv, &[0u8; 1024], 1u64 << 54),
        Err(Error::InvalidInput)
    );
    assert_eq!(one_cv, [[0u8; 32]; 1]);

    let big = pattern_bytes(100_000, 9);
    for mode in [BrokenMode::SkipWorkers, BrokenMode::BadWorkerIndex] {
        let bad = BrokenExecutor(mode);
        let mut out = [0x5au8; 32];
        assert_eq!(
            Blake3::xof_parallel(&big, &mut out, &bad),
            Err(Error::Internal)
        );
        assert!(out.iter().all(|&b| b == 0));
    }
    let dup = BrokenExecutor(BrokenMode::DuplicateWorkerIndex);
    let mut out = [0u8; 32];
    if Blake3::xof_parallel(&big, &mut out, &dup).is_ok() {
        assert_eq!(out, Blake3::digest(&big).expect("ref"));
    }
}

#[test]
fn blake3_proptest_cross_tier_and_streaming() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(40));
    let strat = (
        any::<[u8; 32]>(),
        prop_vec(any::<u8>(), 0..9000),
        1usize..128,
    );
    runner
        .run(&strat, |(key, data, out_len)| {
            let mut ref_d = [0u8; 32];
            let mut ref_k = [0u8; 32];
            let mut ref_xof = vec![0u8; out_len];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let d = Blake3::digest(&data).expect("digest");
                let k = Blake3::keyed_hash(&key, &data).expect("keyed");
                let mut xof = vec![0u8; out_len];
                Blake3::xof(&data, &mut xof).expect("xof");

                let mut st = Blake3::new().expect("new");
                let mid = data.len() / 3;
                st.update(&data[..mid]).expect("u1");
                st.update(&data[mid..]).expect("u2");
                prop_assert_eq!(st.finalize(), d);

                if idx == 0 {
                    ref_d = d;
                    ref_k = k;
                    ref_xof = xof;
                } else {
                    prop_assert_eq!(d, ref_d);
                    prop_assert_eq!(k, ref_k);
                    prop_assert_eq!(&xof, &ref_xof);
                }
            }
            Ok(())
        })
        .expect("blake3 proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn blake3_ctgrind() {
    use turkey::ct::{ctgrind_declassify, ctgrind_taint};
    let _g = crate::common::ValgrindCapGuard::enter();

    let mut key32 = [0u8; 32];
    let mut msg = [0u8; 257];
    crate::common::fill_pattern(&mut key32, 0x33);
    crate::common::fill_pattern(&mut msg, 0x32);
    ctgrind_taint(&key32);
    ctgrind_taint(&msg);

    let _ = Blake3::digest(&msg).expect("b3");
    let btag = Blake3::keyed_hash(&key32, &msg).expect("b3 keyed");
    ctgrind_declassify(&btag);
    Blake3::keyed_verify(&key32, &btag, &msg).expect("b3 verify");
    let mut bad = btag;
    bad[5] ^= 1;
    assert_eq!(Blake3::keyed_verify(&key32, &bad, &msg), Err(Error::BadTag));
    let mut derived = [0u8; 64];
    Blake3::derive_key(b"ctgrind-context", &msg, &mut derived).expect("b3 derive");
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn blake3_dudect() {
    sweep_tiers("blake3", |_| {
        run_single_tier(
            "blake3_keyed_hash (256B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut key = [0u8; 32];
                let mut msg = [0u8; 256];
                if cls == 1 {
                    rng.fill(&mut key);
                    rng.fill(&mut msg);
                }
                (key, msg)
            },
            |(key, msg), reps| {
                for _ in 0..reps {
                    let _ = black_box(Blake3::keyed_hash(black_box(key), black_box(msg)));
                }
            },
        );

        let key = [0x55u8; 32];
        let msg = [0x66u8; 256];
        let good = Blake3::keyed_hash(&key, &msg).expect("b3 keyed");
        run_single_tier(
            "blake3_keyed_verify_bad",
            DudectConfig::fast(),
            |cls, _rng| {
                let mut tag = good;
                if cls == 0 {
                    tag[0] ^= 0x01;
                } else {
                    tag[31] ^= 0x01;
                }
                tag
            },
            |tag, reps| {
                for _ in 0..reps {
                    let _ = black_box(Blake3::keyed_verify(&key, black_box(tag), &msg));
                }
            },
        );

        run_single_tier(
            "blake3_derive_key (64B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut km = [0u8; 64];
                if cls == 1 {
                    rng.fill(&mut km);
                }
                (km, [0u8; 64])
            },
            |(km, out), reps| {
                for _ in 0..reps {
                    let _ = black_box(Blake3::derive_key(b"dudect-context", black_box(km), out));
                }
            },
        );
    });
}
