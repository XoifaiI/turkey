use std::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::aes::{
    AES256GCM_KEY_BYTES, AES256GCM_NONCE_BYTES, AES256GCM_TAG_BYTES, Aes256GcmKey, Aes256GcmSession,
};
use turkey::{Error, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, pattern_bytes,
    proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn unhex_array<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().expect("exact hex array length")
}

#[test]
fn aes_golden_vectors() {
    let _g = CapReadGuard::enter();

    // NIST SP 800-38D TC13 + C2SP Wycheproof AES-256-GCM TC91, TC92, TC104.
    let cases: &[(&str, &str, &str, &str, &str, &str)] = &[
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b",
        ),
        (
            "92ace3e348cd821092cd921aa3546374299ab46209691bc28b8752d17f123c20",
            "00112233445566778899aabb",
            "00000000ffffffff",
            "00010203040506070809",
            "e27abdd2d2a53d2f136b",
            "9a4a2579529301bcfb71c78d4060f52c",
        ),
        (
            "29d3a44f8723dc640239100c365423a312934ac80239212ac3df3421a2098123",
            "00112233445566778899aabb",
            "aabbccddeeff",
            "",
            "",
            "2a7d77fa526b8250cb296078926b5020",
        ),
        (
            "6efca98126918ab564d88c6bec02e8998b2be50e3f906ff9adfdd185f373e756",
            "4abd6cfc83bd06b11efaa2a7",
            "",
            "bbec79c086d41e602d090f7e40494d6bf3faa1dc6df0ab8a88ea5d35d426b248\
             c2ad880351e223f6170d37cc9655e10459e59cbd6d1c092ed31d72ccc7af20",
            "97b4c73a4d8b5b21bc4b50dbb70dfa77b1a7bf0bbe7cf16ecf5bb60ba8070acc\
             5740780435ed145a62a613dd9881b721168fbb3f5af385ee5d4f856cf93cba",
            "27ac8c4010d8e81b7051ceb06b30fe2d",
        ),
    ];

    for &(k_hex, iv_hex, aad_hex, msg_hex, ct_hex, tag_hex) in cases {
        let key_arr: [u8; AES256GCM_KEY_BYTES] = unhex_array(k_hex);
        let iv_arr: [u8; AES256GCM_NONCE_BYTES] = unhex_array(iv_hex);
        let exp_tag: [u8; AES256GCM_TAG_BYTES] = unhex_array(tag_hex);
        let aad = unhex(aad_hex);
        let msg = unhex(msg_hex);
        let exp_ct = unhex(ct_hex);

        let key = Aes256GcmKey::new(&key_arr).expect("aes key");
        let mut ct = vec![0u8; msg.len()];
        let tag = key.seal(&iv_arr, &aad, &msg, &mut ct).expect("seal");
        assert_eq!(ct, exp_ct);
        assert_eq!(tag, exp_tag);

        let mut ip = msg.clone();
        let ip_tag = key.seal_in_place(&iv_arr, &aad, &mut ip).expect("ip seal");
        assert_eq!(ip, exp_ct);
        assert_eq!(ip_tag, exp_tag);

        let mut pt = vec![0x5au8; msg.len()];
        key.open(&iv_arr, &aad, &exp_ct, &exp_tag, &mut pt)
            .expect("open");
        assert_eq!(pt, msg);

        key.open_in_place(&iv_arr, &aad, &mut ip, &exp_tag)
            .expect("ip open");
        assert_eq!(ip, msg);

        let split = msg.len() / 2;
        let mut c0 = vec![0u8; split];
        let mut c1 = vec![0u8; msg.len() - split];
        let s_tag = key
            .seal_slices(
                &iv_arr,
                &[&aad[..aad.len() / 2], &aad[aad.len() / 2..]],
                &[&msg[..split], &msg[split..]],
                &mut [&mut c0, &mut c1],
            )
            .expect("seal_slices");
        assert_eq!(s_tag, exp_tag);
        assert_eq!([&c0[..], &c1[..]].concat(), exp_ct);

        let mut p0 = vec![0x5au8; msg.len() - split];
        let mut p1 = vec![0x5au8; split];
        key.open_slices(
            &iv_arr,
            &[&aad[..aad.len() / 2], &aad[aad.len() / 2..]],
            &[&c0, &c1],
            &exp_tag,
            &mut [&mut p0, &mut p1],
        )
        .expect("open_slices");
        assert_eq!([&p0[..], &p1[..]].concat(), msg);
    }
}

#[test]
fn aes_contract_send_sync_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<Aes256GcmKey>();
    assert_send_sync::<Aes256GcmSession>();

    let key = [0xdeu8; 32];
    let aes = Aes256GcmKey::new(&key).expect("aes key");
    let sess = Aes256GcmSession::new(&aes, [1, 2, 3, 4]).expect("aes sess");
    assert_redacted(&aes);
    assert_redacted(&sess);

    let nonce = [0x22u8; 12];
    let pt_orig = pattern_bytes(48, 9);
    let mut ct = [0u8; 48];
    let tag = aes.seal(&nonce, b"aad", &pt_orig, &mut ct).expect("seal");
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;

    let mut pt = [0x5au8; 48];
    assert_eq!(
        aes.open(&nonce, b"aad", &ct, &bad_tag, &mut pt),
        Err(Error::BadTag)
    );
    assert!(pt.iter().all(|&b| b == 0));

    let mut ip = ct;
    assert_eq!(
        aes.open_in_place(&nonce, b"aad", &mut ip, &bad_tag),
        Err(Error::BadTag)
    );
    assert!(ip.iter().all(|&b| b == 0));

    // Tampered AAD and tampered CT must also fail and zeroize in place.
    let mut ip_aad = ct;
    assert_eq!(
        aes.open_in_place(&nonce, b"bad", &mut ip_aad, &tag),
        Err(Error::BadTag)
    );
    assert!(ip_aad.iter().all(|&b| b == 0));

    let mut ip_ct = ct;
    ip_ct[23] ^= 0x80;
    assert_eq!(
        aes.open_in_place(&nonce, b"aad", &mut ip_ct, &tag),
        Err(Error::BadTag)
    );
    assert!(ip_ct.iter().all(|&b| b == 0));

    let mut s1 = [0x5au8; 19];
    let mut s2 = [0x5au8; 29];
    assert_eq!(
        aes.open_slices(
            &nonce,
            &[b"aad"],
            &[&ct[..10], &ct[10..]],
            &bad_tag,
            &mut [&mut s1, &mut s2],
        ),
        Err(Error::BadTag)
    );
    assert!(s1.iter().all(|&b| b == 0) && s2.iter().all(|&b| b == 0));
}

#[test]
fn aes_invalid_inputs_fragmented_slices_and_unsupported_cpu() {
    let _g = CapWriteGuard::enter();
    let key = Aes256GcmKey::new(&[0x55u8; 32]).expect("aes key");
    let nonce = [0x12u8; 12];
    let pt = pattern_bytes(32, 1);
    let tag = [0u8; AES256GCM_TAG_BYTES];

    let mut short = [0u8; 31];
    let mut long = [0u8; 33];
    assert_eq!(
        key.seal(&nonce, b"aad", &pt, &mut short),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        key.seal(&nonce, b"aad", &pt, &mut long),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        key.open(&nonce, b"aad", &pt, &tag, &mut short),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        key.open(&nonce, b"aad", &pt, &tag, &mut long),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        key.seal_slices(&nonce, &[b"aad"], &[&pt], &mut [&mut short]),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        key.seal_slices(&nonce, &[b"aad"], &[&pt], &mut [&mut long]),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        key.open_slices(&nonce, &[b"aad"], &[&pt], &tag, &mut [&mut short]),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        key.open_slices(&nonce, &[b"aad"], &[&pt], &tag, &mut [&mut long]),
        Err(Error::InvalidInput)
    );

    // Empty slice lists match oneshot empty encryption.
    let empty_tag = key.seal(&nonce, &[], &[], &mut []).expect("empty seal");
    assert_eq!(
        key.seal_slices(&nonce, &[], &[], &mut [])
            .expect("empty slices"),
        empty_tag
    );
    let mut empty_dst = [];
    assert_eq!(
        key.seal_slices(&nonce, &[b""], &[b""], &mut [&mut empty_dst])
            .expect("empty slice entries"),
        empty_tag
    );
    key.open_slices(&nonce, &[], &[], &empty_tag, &mut [])
        .expect("empty open_slices");

    // Heavily fragmented 1..7-byte slices force the staging path across 16B and 256B boundaries.
    for len in [15usize, 16, 17, 255, 256, 257, 300] {
        let msg = pattern_bytes(len, len as u8);
        let aad = pattern_bytes(35, 3);
        let mut ref_ct = vec![0u8; len];
        let ref_tag = key.seal(&nonce, &aad, &msg, &mut ref_ct).expect("seal");

        let pt_frags: Vec<&[u8]> = msg.chunks(3).collect();
        let aad_frags: Vec<&[u8]> = aad.chunks(5).collect();
        let mut ct_bufs: Vec<Vec<u8>> = msg.chunks(7).map(|c| vec![0u8; c.len()]).collect();
        let mut ct_refs: Vec<&mut [u8]> = ct_bufs.iter_mut().map(Vec::as_mut_slice).collect();
        let s_tag = key
            .seal_slices(&nonce, &aad_frags, &pt_frags, &mut ct_refs)
            .expect("frag seal");
        assert_eq!(s_tag, ref_tag);
        let joined: Vec<u8> = ct_bufs.concat();
        assert_eq!(joined, ref_ct);

        let ct_in: Vec<&[u8]> = joined.chunks(5).collect();
        let mut pt_bufs: Vec<Vec<u8>> = msg.chunks(3).map(|c| vec![0x5au8; c.len()]).collect();
        let mut pt_refs: Vec<&mut [u8]> = pt_bufs.iter_mut().map(Vec::as_mut_slice).collect();
        key.open_slices(&nonce, &aad_frags, &ct_in, &s_tag, &mut pt_refs)
            .expect("frag open");
        assert_eq!(pt_bufs.concat(), msg);
    }

    // Failed session seal must not advance the sequence counter.
    let prefix = [0x10, 0x20, 0x30, 0x40];
    let mut sess = Aes256GcmSession::new(&key, prefix).expect("session");
    assert_eq!(sess.seal(b"aad", &pt, &mut short), Err(Error::InvalidInput));
    let mut s_ct = [0u8; 32];
    let (_, n0) = sess.seal(b"aad", &pt, &mut s_ct).expect("session seal 0");
    assert_eq!(&n0[..4], &prefix);
    assert_eq!(&n0[4..], &0u64.to_le_bytes());

    // Unsupported CPU fail-closed checks across all entry points.
    set_cap_mask(0);
    assert_eq!(
        Aes256GcmKey::new(&[0x55u8; 32]).err(),
        Some(Error::UnsupportedCpu)
    );
    let mut out = [0u8; 32];
    assert_eq!(
        key.seal(&nonce, b"aad", &pt, &mut out),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        key.seal_in_place(&nonce, b"aad", &mut out),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        key.open(&nonce, b"aad", &pt, &tag, &mut out),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        key.open_in_place(&nonce, b"aad", &mut out, &tag),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        key.seal_slices(&nonce, &[b"aad"], &[&pt], &mut [&mut out]),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        key.open_slices(&nonce, &[b"aad"], &[&pt], &tag, &mut [&mut out]),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        Aes256GcmSession::new(&key, prefix).err(),
        Some(Error::UnsupportedCpu)
    );
    assert_eq!(sess.seal(b"aad", &pt, &mut out), Err(Error::UnsupportedCpu));
}

#[test]
fn aes_edge_lengths_and_session_scatter_gather() {
    let _g = CapReadGuard::enter();
    let key = Aes256GcmKey::new(&[0x77u8; 32]).expect("aes key");
    let nonce = [0x24u8; 12];

    let lengths = [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 448, 1025, 4097,
    ];
    for (idx, &len) in lengths.iter().enumerate() {
        let pt = pattern_bytes(len, idx as u8);
        let aad = pattern_bytes((idx * 17) % 258, (idx + 7) as u8);
        let mut ct = vec![0u8; len];
        let tag = key.seal(&nonce, &aad, &pt, &mut ct).expect("seal");
        let mut ip = pt.clone();
        assert_eq!(
            key.seal_in_place(&nonce, &aad, &mut ip).expect("ip seal"),
            tag
        );
        assert_eq!(ct, ip);

        let mut dec = vec![0x5au8; len];
        key.open(&nonce, &aad, &ct, &tag, &mut dec).expect("open");
        assert_eq!(dec, pt);
        key.open_in_place(&nonce, &aad, &mut ip, &tag)
            .expect("ip open");
        assert_eq!(ip, pt);
    }

    let prefix = [0xaa, 0xbb, 0xcc, 0xdd];
    let mut sess = Aes256GcmSession::new(&key, prefix).expect("session");
    for seq in 0u64..32 {
        let msg = pattern_bytes((seq as usize) * 37 + 5, seq as u8);
        let aad = pattern_bytes((seq as usize) * 3, (seq + 1) as u8);
        let mut ct = vec![0u8; msg.len()];
        let (tag, s_nonce) = sess.seal(&aad, &msg, &mut ct).expect("session seal");

        assert_eq!(&s_nonce[..4], &prefix);
        assert_eq!(u64::from_le_bytes(s_nonce[4..].try_into().expect("8")), seq);

        let s1 = msg.len() / 5;
        let s2 = msg.len() / 3;
        let s3 = msg.len() - s1 - s2;
        let mut p1 = vec![0u8; s3];
        let mut p2 = vec![0u8; s1];
        let mut p3 = vec![0u8; s2];
        let mut empty = [];
        key.open_slices(
            &s_nonce,
            &[b"", &aad[..aad.len() / 2], b"", &aad[aad.len() / 2..]],
            &[&ct[..s1], b"", &ct[s1..s1 + s2], &ct[s1 + s2..]],
            &tag,
            &mut [&mut p1, &mut empty, &mut p2, &mut p3],
        )
        .expect("open_slices");
        assert_eq!([&p1[..], &p2[..], &p3[..]].concat(), msg);
    }
}

#[test]
fn aes_proptest_cross_tier_slices_and_tamper() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(48));
    let strat = (
        any::<[u8; 32]>(),
        any::<[u8; 12]>(),
        prop_vec(any::<u8>(), 0..300),
        prop_vec(any::<u8>(), 0..2048),
        0usize..16,
    );

    runner
        .run(&strat, |(key, nonce, aad, pt, flip_pos)| {
            let mut ref_ct = vec![0u8; pt.len()];
            let mut ref_tag = [0u8; 16];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let prep = Aes256GcmKey::new(&key).expect("aes key");
                let mut ct = vec![0u8; pt.len()];
                let tag = prep.seal(&nonce, &aad, &pt, &mut ct).expect("seal");

                if idx == 0 {
                    ref_ct = ct.clone();
                    ref_tag = tag;
                } else {
                    prop_assert_eq!(&ct, &ref_ct);
                    prop_assert_eq!(tag, ref_tag);
                }

                let split = pt.len() / 3;
                let mut out_a = vec![0u8; split];
                let mut out_b = vec![0u8; pt.len() - split];
                let tag_s = prep
                    .seal_slices(
                        &nonce,
                        &[&aad[..aad.len() / 2], &aad[aad.len() / 2..]],
                        &[&pt[..split], &pt[split..]],
                        &mut [&mut out_a, &mut out_b],
                    )
                    .expect("seal_slices");
                prop_assert_eq!(tag_s, ref_tag);
                prop_assert_eq!(&[&out_a[..], &out_b[..]].concat(), &ref_ct);

                let mut bad_tag = tag;
                bad_tag[flip_pos] ^= 0x01;
                let mut dec = vec![0x5au8; pt.len()];
                prop_assert_eq!(
                    prep.open(&nonce, &aad, &ct, &bad_tag, &mut dec),
                    Err(Error::BadTag)
                );
                prop_assert!(dec.iter().all(|&b| b == 0));
            }
            Ok(())
        })
        .expect("aes proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn aes_ctgrind() {
    use turkey::ct::{ctgrind_declassify, ctgrind_taint};
    let _g = crate::common::ValgrindCapGuard::enter();

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut aad = [0u8; 37];
    let mut pt = [0u8; 311];
    crate::common::fill_pattern(&mut key, 0x01);
    crate::common::fill_pattern(&mut nonce, 0x02);
    crate::common::fill_pattern(&mut aad, 0x03);
    crate::common::fill_pattern(&mut pt, 0x04);

    ctgrind_taint(&key);
    ctgrind_taint(&pt);

    let prepared = Aes256GcmKey::new(&key).expect("aes key");
    let mut ct = [0u8; 311];
    let tag = prepared.seal(&nonce, &aad, &pt, &mut ct).expect("aes seal");
    ctgrind_declassify(&ct);
    ctgrind_declassify(&tag);

    let mut dec = [0u8; 311];
    prepared
        .open(&nonce, &aad, &ct, &tag, &mut dec)
        .expect("aes open");
    ctgrind_declassify(&dec);
    ctgrind_declassify(&pt);
    assert_eq!(dec, pt);

    let mut bad_tag = tag;
    bad_tag[7] ^= 1;
    assert_eq!(
        prepared.open(&nonce, &aad, &ct, &bad_tag, &mut dec),
        Err(Error::BadTag)
    );

    ctgrind_taint(&pt);
    let mut ct_a = [0u8; 100];
    let mut ct_b = [0u8; 211];
    let tag2 = prepared
        .seal_slices(
            &nonce,
            &[&aad[..13], &aad[13..]],
            &[&pt[..100], &pt[100..]],
            &mut [&mut ct_a, &mut ct_b],
        )
        .expect("seal_slices");
    ctgrind_declassify(&ct_a);
    ctgrind_declassify(&ct_b);
    ctgrind_declassify(&tag2);
    let mut d_a = [0u8; 100];
    let mut d_b = [0u8; 211];
    prepared
        .open_slices(
            &nonce,
            &[&aad[..13], &aad[13..]],
            &[&ct_a, &ct_b],
            &tag2,
            &mut [&mut d_a, &mut d_b],
        )
        .expect("open_slices");

    let mut sess = Aes256GcmSession::new(&prepared, [0x55; 4]).expect("session");
    let mut s_ct = [0u8; 64];
    let _ = sess.seal(&aad, &pt[..64], &mut s_ct).expect("session seal");
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn aes_dudect() {
    let nonce = [0x22u8; 12];
    sweep_tiers("aes", |_| {
        run_single_tier(
            "aes256gcm_seal (256B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut k = [0x11u8; 32];
                let mut pt = [0x33u8; 256];
                if cls == 1 {
                    rng.fill(&mut k);
                    rng.fill(&mut pt);
                }
                let prep = Aes256GcmKey::new(&k).expect("aes key");
                (prep, pt, [0u8; 256])
            },
            |(prep, pt, ct), reps| {
                for _ in 0..reps {
                    let _ = black_box(prep.seal(&nonce, b"aad", black_box(pt), ct));
                }
            },
        );

        let prep = Aes256GcmKey::new(&[0x44u8; 32]).expect("aes key");
        let mut ct = [0u8; 256];
        let good_tag = prep
            .seal(&nonce, b"aad", &[0x55u8; 256], &mut ct)
            .expect("seal");
        run_single_tier(
            "aes256gcm_open_bad_tag (256B)",
            DudectConfig::fast(),
            |cls, _rng| {
                let mut tag = good_tag;
                if cls == 0 {
                    tag[0] ^= 0x01;
                } else {
                    tag[15] ^= 0x01;
                }
                (tag, [0u8; 256])
            },
            |(tag, pt), reps| {
                for _ in 0..reps {
                    let _ = black_box(prep.open(&nonce, b"aad", &ct, black_box(tag), pt));
                }
            },
        );
    });
}
