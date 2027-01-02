use std::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::chacha::{
    ChaCha20Poly1305, STREAM_ABYTES, StreamPull, StreamPush, StreamTag, XChaCha20Poly1305,
};
use turkey::sha2::Sha256;
use turkey::{Error, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, pattern_bytes,
    proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

#[test]
fn chacha_golden_rfc8439_and_xchacha_vectors() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    // RFC 8439 §2.8.2 & draft-irtf-cfrg-xchacha §A.3.1 shared key/aad/plaintext
    let key = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let aad = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    let nonce12 = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let exp_ct = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    let exp_tag = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];

    let nonce24 = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
    ];
    let exp_xct = [
        0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b, 0x95, 0x76, 0x57, 0x94, 0x93, 0xc0, 0xe9,
        0x39, 0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc, 0xbe, 0xd2, 0x90, 0x2c, 0x21, 0x39,
        0x6c, 0xbb, 0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44, 0x0b, 0xf3, 0xa8, 0x2f, 0x4e,
        0xda, 0x7e, 0x39, 0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16, 0xcb, 0x96, 0xb7, 0x2e,
        0x12, 0x13, 0xb4, 0x52, 0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5, 0xd9, 0x45, 0xb1, 0x1b, 0x69,
        0xb9, 0x82, 0xc1, 0xbb, 0x9e, 0x3f, 0x3f, 0xac, 0x2b, 0xc3, 0x69, 0x48, 0x8f, 0x76, 0xb2,
        0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9, 0x21, 0xf9, 0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9, 0x76,
        0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13, 0xb5, 0x2e,
    ];
    let exp_xtag = [
        0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8, 0x78, 0x0a, 0xcf,
        0x49,
    ];

    // Wycheproof tcId 2 (empty AAD, empty plaintext) for ChaCha20-Poly1305 and XChaCha20-Poly1305
    let empty_key = [
        0x80, 0xba, 0x31, 0x92, 0xc8, 0x03, 0xce, 0x96, 0x5e, 0xa3, 0x71, 0xd5, 0xff, 0x07, 0x3c,
        0xf0, 0xf4, 0x3b, 0x6a, 0x2a, 0xb5, 0x76, 0xb2, 0x08, 0x42, 0x6e, 0x11, 0x40, 0x9c, 0x09,
        0xb9, 0xb0,
    ];
    let empty_n12 = [
        0x4d, 0xa5, 0xbf, 0x8d, 0xfd, 0x58, 0x52, 0xc1, 0xea, 0x12, 0x37, 0x9d,
    ];
    let empty_tag = [
        0x76, 0xac, 0xb3, 0x42, 0xcf, 0x31, 0x66, 0xa5, 0xb6, 0x3c, 0x0c, 0x0e, 0xa1, 0x38, 0x3c,
        0x8d,
    ];

    let empty_xkey = [
        0xab, 0x15, 0x62, 0xfa, 0xea, 0x9f, 0x47, 0xaf, 0x3a, 0xe1, 0xc3, 0xd6, 0xd0, 0x30, 0xe3,
        0xaf, 0x23, 0x02, 0x55, 0xdf, 0xf3, 0xdf, 0x58, 0x3c, 0xed, 0x6f, 0xbb, 0xcb, 0xf9, 0xd6,
        0x06, 0xa9,
    ];
    let empty_n24 = [
        0x6a, 0x5e, 0x0c, 0x46, 0x17, 0xe0, 0x70, 0x91, 0xb6, 0x05, 0xa4, 0xde, 0x2c, 0x02, 0xdd,
        0xe1, 0x17, 0xde, 0x2e, 0xbd, 0x53, 0xb2, 0x34, 0x97,
    ];
    let empty_xtag = [
        0xe2, 0x69, 0x7e, 0xa6, 0x87, 0x7a, 0xba, 0x39, 0xd9, 0x55, 0x5a, 0x00, 0xe1, 0x4d, 0xb0,
        0x41,
    ];

    for &mask in &tiers {
        set_cap_mask(mask);

        let mut ct = [0u8; 114];
        let tag = ChaCha20Poly1305::seal(&key, &nonce12, &aad, pt, &mut ct).expect("rfc seal");
        assert_eq!(ct, exp_ct);
        assert_eq!(tag, exp_tag);
        let mut dec = [0u8; 114];
        ChaCha20Poly1305::open(&key, &nonce12, &aad, &ct, &tag, &mut dec).expect("rfc open");
        assert_eq!(&dec[..], &pt[..]);

        let mut xct = [0u8; 114];
        let xtag =
            XChaCha20Poly1305::seal(&key, &nonce24, &aad, pt, &mut xct).expect("xchacha seal");
        assert_eq!(xct, exp_xct);
        assert_eq!(xtag, exp_xtag);
        let mut xdec = [0u8; 114];
        XChaCha20Poly1305::open(&key, &nonce24, &aad, &xct, &xtag, &mut xdec)
            .expect("xchacha open");
        assert_eq!(&xdec[..], &pt[..]);

        // Scatter-gather slices match the exact golden vectors too.
        let mut sc0 = [0u8; 31];
        let mut sc1 = [0u8; 83];
        let stag = ChaCha20Poly1305::seal_slices(
            &key,
            &nonce12,
            &[&[], &aad[..5], &aad[5..]],
            &[&pt[..64], &[], &pt[64..]],
            &mut [&mut sc0, &mut [], &mut sc1],
        )
        .expect("rfc seal_slices");
        assert_eq!(stag, exp_tag);
        assert_eq!(&sc0[..], &exp_ct[..31]);
        assert_eq!(&sc1[..], &exp_ct[31..]);

        let mut xsc0 = [0u8; 19];
        let mut xsc1 = [0u8; 95];
        let xstag = XChaCha20Poly1305::seal_slices(
            &key,
            &nonce24,
            &[&aad[..1], &aad[1..]],
            &[&pt[..100], &pt[100..]],
            &mut [&mut xsc0, &mut xsc1],
        )
        .expect("xchacha seal_slices");
        assert_eq!(xstag, exp_xtag);
        assert_eq!(&xsc0[..], &exp_xct[..19]);
        assert_eq!(&xsc1[..], &exp_xct[19..]);

        assert_eq!(
            ChaCha20Poly1305::seal(&empty_key, &empty_n12, b"", b"", &mut []).expect("empty seal"),
            empty_tag
        );
        ChaCha20Poly1305::open(&empty_key, &empty_n12, b"", b"", &empty_tag, &mut [])
            .expect("empty open");
        assert_eq!(
            XChaCha20Poly1305::seal(&empty_xkey, &empty_n24, b"", b"", &mut [])
                .expect("empty xseal"),
            empty_xtag
        );
        XChaCha20Poly1305::open(&empty_xkey, &empty_n24, b"", b"", &empty_xtag, &mut [])
            .expect("empty xopen");
    }
}

#[test]
fn chacha_contract_redacted_zeroize_and_invalid_inputs() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<ChaCha20Poly1305>();
    assert_send_sync::<XChaCha20Poly1305>();
    assert_send_sync::<StreamPush>();
    assert_send_sync::<StreamPull>();
    assert_send_sync::<StreamTag>();

    let key32 = [0xdeu8; 32];
    let nonce12 = [0x22u8; 12];
    let nonce24 = [0xadu8; 24];
    let ct = [0x33u8; 48];
    let bad_tag = [0xffu8; 16];

    let (mut push, hdr) = StreamPush::new(&key32, &nonce24).expect("push");
    let mut pull = StreamPull::new(&hdr, &key32).expect("pull");
    assert_redacted(&push);
    assert_redacted(&pull);

    // Wrong output buffer lengths on contiguous seal/open.
    let mut short_out = [0u8; 47];
    let mut long_out = [0u8; 49];
    assert_eq!(
        ChaCha20Poly1305::seal(&key32, &nonce12, b"aad", &ct, &mut short_out),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        ChaCha20Poly1305::seal(&key32, &nonce12, b"aad", &ct, &mut long_out),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        ChaCha20Poly1305::open(&key32, &nonce12, b"aad", &ct, &bad_tag, &mut short_out),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        XChaCha20Poly1305::seal(&key32, &nonce24, b"aad", &ct, &mut short_out),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        XChaCha20Poly1305::open(&key32, &nonce24, b"aad", &ct, &bad_tag, &mut long_out),
        Err(Error::InvalidInput)
    );

    // Bad-tag zeroization (out-of-place & in-place) on small, oneshot, and streaming paths.
    let long_aad = [0x44u8; 300];
    for &(len, aad) in &[
        (48usize, &b"aad"[..]),
        (512, &b"aad"[..]),
        (4096, &b"aad"[..]),
        (64, &long_aad[..]),
    ] {
        let fake_ct = vec![0x33u8; len];

        let mut pt = vec![0x5au8; len];
        assert_eq!(
            ChaCha20Poly1305::open(&key32, &nonce12, aad, &fake_ct, &bad_tag, &mut pt),
            Err(Error::BadTag)
        );
        assert!(pt.iter().all(|&b| b == 0));

        let mut ip = vec![0x5au8; len];
        assert_eq!(
            ChaCha20Poly1305::open_in_place(&key32, &nonce12, aad, &mut ip, &bad_tag),
            Err(Error::BadTag)
        );
        assert!(ip.iter().all(|&b| b == 0));

        pt.fill(0x5a);
        assert_eq!(
            XChaCha20Poly1305::open(&key32, &nonce24, aad, &fake_ct, &bad_tag, &mut pt),
            Err(Error::BadTag)
        );
        assert!(pt.iter().all(|&b| b == 0));

        ip.fill(0x5a);
        assert_eq!(
            XChaCha20Poly1305::open_in_place(&key32, &nonce24, aad, &mut ip, &bad_tag),
            Err(Error::BadTag)
        );
        assert!(ip.iter().all(|&b| b == 0));
    }

    // `seal_slices` / `open_slices`: mismatched totals, empty slices, >256B AAD, bad-tag zeroization.
    let mut s1 = [0x5au8; 17];
    let mut s2 = [0x5au8; 30]; // total 47 != 48
    assert_eq!(
        ChaCha20Poly1305::seal_slices(&key32, &nonce12, &[b"aad"], &[&ct], &mut [&mut s1, &mut s2],),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        XChaCha20Poly1305::open_slices(
            &key32,
            &nonce24,
            &[b"aad"],
            &[&ct],
            &bad_tag,
            &mut [&mut s1, &mut s2],
        ),
        Err(Error::InvalidInput)
    );

    let mut s2_ok = [0x5au8; 31];
    assert_eq!(
        ChaCha20Poly1305::open_slices(
            &key32,
            &nonce12,
            &[b"aad"],
            &[&ct],
            &bad_tag,
            &mut [&mut s1, &mut [], &mut s2_ok],
        ),
        Err(Error::BadTag)
    );
    assert!(s1.iter().all(|&b| b == 0) && s2_ok.iter().all(|&b| b == 0));

    s1.fill(0x5a);
    s2_ok.fill(0x5a);
    assert_eq!(
        XChaCha20Poly1305::open_slices(
            &key32,
            &nonce24,
            &[&long_aad[..100], &[], &long_aad[100..]],
            &[&ct[..13], &ct[13..]],
            &bad_tag,
            &mut [&mut s1, &mut s2_ok],
        ),
        Err(Error::BadTag)
    );
    assert!(s1.iter().all(|&b| b == 0) && s2_ok.iter().all(|&b| b == 0));

    // `StreamPush` wrong output buffer sizes and `StreamPull` truncated/mismatched chunks.
    let mut too_short = [0u8; STREAM_ABYTES - 1];
    let mut too_long = [0u8; STREAM_ABYTES + 1];
    assert_eq!(
        push.push(StreamTag::Message, b"", b"", &mut []),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        push.push(StreamTag::Message, b"", b"", &mut too_short),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        push.push(StreamTag::Message, b"", b"", &mut too_long),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        push.push(StreamTag::Message, b"", b"abcd", &mut [0u8; STREAM_ABYTES]),
        Err(Error::InvalidInput)
    );

    assert_eq!(pull.pull(b"", &[], &mut []), Err(Error::InvalidInput));
    assert_eq!(
        pull.pull(b"", &[0u8; STREAM_ABYTES - 1], &mut []),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        pull.pull(b"", &[0u8; STREAM_ABYTES + 4], &mut [0u8; 3]),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        pull.pull(b"", &[0u8; STREAM_ABYTES + 4], &mut [0u8; 5]),
        Err(Error::InvalidInput)
    );

    let bad_chunk = vec![0x77u8; 32 + STREAM_ABYTES];
    let mut pulled = [0x5au8; 32];
    assert_eq!(pull.pull(b"", &bad_chunk, &mut pulled), Err(Error::BadTag));
    assert!(pulled.iter().all(|&b| b == 0));

    // Errors above must not corrupt stream state: a valid chunk still succeeds.
    let mut good_ct = [0u8; 6 + STREAM_ABYTES];
    push.push(StreamTag::Final, b"aad", b"usable", &mut good_ct)
        .expect("push after errors");
    let mut good_pt = [0u8; 6];
    assert_eq!(
        pull.pull(b"aad", &good_ct, &mut good_pt)
            .expect("pull after errors"),
        StreamTag::Final
    );
    assert_eq!(&good_pt, b"usable");
}

#[test]
fn chacha_slices_empty_misaligned_and_long_aad() {
    let _g = CapReadGuard::enter();
    let key = [0x73u8; 32];
    let nonce12 = [0x19u8; 12];
    let nonce24 = [0x29u8; 24];

    // Zero-length message with empty slices only.
    let tag_empty = ChaCha20Poly1305::seal(&key, &nonce12, b"", b"", &mut []).expect("seal empty");
    let stag_empty = ChaCha20Poly1305::seal_slices(&key, &nonce12, &[&[], &[]], &[&[]], &mut [])
        .expect("seal_slices empty");
    assert_eq!(stag_empty, tag_empty);
    ChaCha20Poly1305::open_slices(&key, &nonce12, &[], &[&[]], &stag_empty, &mut [&mut []])
        .expect("open_slices empty");

    // Large payload (> 2048B) + long AAD (> 256B) across misaligned mid-block slice boundaries.
    let aad = pattern_bytes(333, 0x11);
    let pt = pattern_bytes(2701, 0x22);

    let mut ref_ct = vec![0u8; pt.len()];
    let ref_tag = ChaCha20Poly1305::seal(&key, &nonce12, &aad, &pt, &mut ref_ct).expect("ref seal");
    let mut ref_xct = vec![0u8; pt.len()];
    let ref_xtag =
        XChaCha20Poly1305::seal(&key, &nonce24, &aad, &pt, &mut ref_xct).expect("ref xseal");

    let aad_parts: &[&[u8]] = &[
        &[],
        &aad[..1],
        &aad[1..129],
        &[],
        &aad[129..300],
        &aad[300..],
    ];
    let pt_parts: &[&[u8]] = &[
        &[],
        &pt[..1],
        &pt[1..64],
        &pt[64..129],
        &[],
        &pt[129..400],
        &pt[400..1500],
        &pt[1500..],
    ];

    let mut c0 = vec![0u8; 19];
    let mut c1 = vec![0u8; 65];
    let mut c2 = vec![0u8; 512];
    let mut c3 = vec![0u8; pt.len() - 19 - 65 - 512];
    let stag = ChaCha20Poly1305::seal_slices(
        &key,
        &nonce12,
        aad_parts,
        pt_parts,
        &mut [&mut [], &mut c0, &mut c1, &mut c2, &mut c3, &mut []],
    )
    .expect("seal_slices");
    assert_eq!(stag, ref_tag);
    let combined: Vec<u8> = [c0.as_slice(), &c1, &c2, &c3].concat();
    assert_eq!(combined, ref_ct);

    let mut p0 = vec![0x5au8; 7];
    let mut p1 = vec![0x5au8; 1000];
    let mut p2 = vec![0x5au8; pt.len() - 1007];
    ChaCha20Poly1305::open_slices(
        &key,
        &nonce12,
        &[&aad],
        &[&c0, &[], &c1, &c2, &c3],
        &stag,
        &mut [&mut p0, &mut [], &mut p1, &mut p2],
    )
    .expect("open_slices");
    assert_eq!([p0.as_slice(), &p1, &p2].concat(), pt);

    let mut xc0 = vec![0u8; 63];
    let mut xc1 = vec![0u8; pt.len() - 63];
    let xstag = XChaCha20Poly1305::seal_slices(
        &key,
        &nonce24,
        aad_parts,
        pt_parts,
        &mut [&mut xc0, &mut xc1],
    )
    .expect("xseal_slices");
    assert_eq!(xstag, ref_xtag);
    assert_eq!([xc0.as_slice(), &xc1].concat(), ref_xct);

    let mut xp0 = vec![0x5au8; 500];
    let mut xp1 = vec![0x5au8; pt.len() - 500];
    XChaCha20Poly1305::open_slices(
        &key,
        &nonce24,
        aad_parts,
        &[&xc0, &xc1],
        &xstag,
        &mut [&mut xp0, &mut xp1],
    )
    .expect("xopen_slices");
    assert_eq!([xp0.as_slice(), &xp1].concat(), pt);
}

#[test]
fn chacha_edge_lengths_and_stream_ratchet() {
    let _g = CapReadGuard::enter();
    let key = [0x99u8; 32];
    let nonce12 = [0x24u8; 12];
    let nonce24 = [0x12u8; 24];

    let lengths = [
        0usize, 1, 15, 16, 17, 63, 64, 65, 255, 256, 447, 448, 449, 1024, 4097,
    ];
    for (idx, &len) in lengths.iter().enumerate() {
        let pt = pattern_bytes(len, idx as u8);
        let aad = pattern_bytes((idx * 43) % 310, (idx + 5) as u8);

        let mut ct = vec![0u8; len];
        let tag = ChaCha20Poly1305::seal(&key, &nonce12, &aad, &pt, &mut ct).expect("seal");
        let mut ip = pt.clone();
        assert_eq!(
            ChaCha20Poly1305::seal_in_place(&key, &nonce12, &aad, &mut ip).expect("ip seal"),
            tag
        );
        assert_eq!(ct, ip);
        ChaCha20Poly1305::open_in_place(&key, &nonce12, &aad, &mut ip, &tag).expect("ip open");
        assert_eq!(ip, pt);

        let mut xct = vec![0u8; len];
        let xtag = XChaCha20Poly1305::seal(&key, &nonce24, &aad, &pt, &mut xct).expect("xseal");
        let mut xip = pt.clone();
        assert_eq!(
            XChaCha20Poly1305::seal_in_place(&key, &nonce24, &aad, &mut xip).expect("xip seal"),
            xtag
        );
        assert_eq!(xct, xip);
        XChaCha20Poly1305::open_in_place(&key, &nonce24, &aad, &mut xip, &xtag).expect("xip open");
        assert_eq!(xip, pt);
    }

    let long_aad = pattern_bytes(300, 0x99);
    let (mut push, hdr) = StreamPush::new(&key, &nonce24).expect("push");
    let mut pull = StreamPull::new(&hdr, &key).expect("pull");
    let chunks: &[(StreamTag, &[u8], Vec<u8>)] = &[
        (StreamTag::Message, b"aad-0", pattern_bytes(0, 0)),
        (StreamTag::Message, b"aad-1", pattern_bytes(17, 1)),
        (StreamTag::Message, b"aad-447", pattern_bytes(447, 5)),
        (StreamTag::Rekey, b"", pattern_bytes(700, 2)),
        (StreamTag::Message, &long_aad, pattern_bytes(128, 6)),
        (StreamTag::Message, b"after-rekey", pattern_bytes(2049, 3)),
        (StreamTag::Final, b"final-aad", pattern_bytes(64, 4)),
    ];
    let mut wire = Vec::new();
    for (tag, aad, pt) in chunks {
        let mut ct = vec![0u8; pt.len() + STREAM_ABYTES];
        push.push(*tag, aad, pt, &mut ct).expect("push chunk");
        wire.push(ct);
    }
    let mut extra = vec![0u8; STREAM_ABYTES];
    for tag in [StreamTag::Message, StreamTag::Rekey, StreamTag::Final] {
        assert_eq!(
            push.push(tag, b"", b"", &mut extra),
            Err(Error::InvalidInput)
        );
    }

    for (idx, ((exp_tag, aad, exp_pt), ct)) in chunks.iter().zip(wire.iter()).enumerate() {
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        let mut out = vec![0x5au8; exp_pt.len()];
        assert_eq!(pull.pull(aad, &bad_ct, &mut out), Err(Error::BadTag));
        assert!(out.iter().all(|&b| b == 0));

        out.fill(0x5a);
        assert_eq!(pull.pull(b"wrong-aad", ct, &mut out), Err(Error::BadTag));
        assert!(out.iter().all(|&b| b == 0));

        if idx > 0 {
            let mut replay = vec![0x5au8; chunks[0].2.len()];
            assert_eq!(
                pull.pull(chunks[0].1, &wire[0], &mut replay),
                Err(Error::BadTag)
            );
            assert!(replay.iter().all(|&b| b == 0));
        }

        assert_eq!(pull.pull(aad, ct, &mut out).expect("pull"), *exp_tag);
        assert_eq!(out, *exp_pt);
    }
    assert_eq!(pull.pull(b"", &wire[0], &mut []), Err(Error::InvalidInput));

    let (mut p1, h1) = StreamPush::new(&[0x11u8; 32], &[0x22u8; 24]).expect("p1");
    let (mut p2, h2) = StreamPush::new(&[0x11u8; 32], &[0x22u8; 24]).expect("p2");
    let mut c1 = [0u8; 5 + STREAM_ABYTES];
    let mut c2 = [0u8; 5 + STREAM_ABYTES];
    p1.push(StreamTag::Final, b"ad", b"hello", &mut c1)
        .expect("c1");
    p2.push(StreamTag::Final, b"ad", b"hello", &mut c2)
        .expect("c2");
    assert_eq!((h1, c1), (h2, c2));
    assert_ne!(Sha256::digest(&c1).expect("sha256"), [0u8; 32]);
}

#[test]
fn chacha_proptest_cross_tier_and_tamper() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(48));
    let strat = (
        any::<[u8; 32]>(),
        any::<[u8; 24]>(),
        prop_vec(any::<u8>(), 0..320),
        prop_vec(any::<u8>(), 0..2048),
    );
    runner
        .run(&strat, |(key, n24, aad, pt)| {
            let n12: [u8; 12] = n24[..12].try_into().expect("12");
            let mut ref_ct = vec![0u8; pt.len()];
            let mut ref_tag = [0u8; 16];
            let mut ref_xct = vec![0u8; pt.len()];
            let mut ref_xtag = [0u8; 16];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let mut ct = vec![0u8; pt.len()];
                let tag = ChaCha20Poly1305::seal(&key, &n12, &aad, &pt, &mut ct).expect("seal");
                let mut xct = vec![0u8; pt.len()];
                let xtag = XChaCha20Poly1305::seal(&key, &n24, &aad, &pt, &mut xct).expect("xseal");
                if idx == 0 {
                    ref_ct = ct.clone();
                    ref_tag = tag;
                    ref_xct = xct.clone();
                    ref_xtag = xtag;
                } else {
                    prop_assert_eq!(&ct, &ref_ct);
                    prop_assert_eq!(tag, ref_tag);
                    prop_assert_eq!(&xct, &ref_xct);
                    prop_assert_eq!(xtag, ref_xtag);
                }
                let mut bad = tag;
                bad[15] ^= 1;
                let mut dec = vec![0x5au8; pt.len()];
                prop_assert_eq!(
                    ChaCha20Poly1305::open(&key, &n12, &aad, &ct, &bad, &mut dec),
                    Err(Error::BadTag)
                );
                prop_assert!(dec.iter().all(|&b| b == 0));

                let mut ip = ct.clone();
                prop_assert_eq!(
                    ChaCha20Poly1305::open_in_place(&key, &n12, &aad, &mut ip, &bad),
                    Err(Error::BadTag)
                );
                prop_assert!(ip.iter().all(|&b| b == 0));
            }
            Ok(())
        })
        .expect("chacha proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn chacha_ctgrind() {
    use turkey::ct::{ctgrind_declassify, ctgrind_taint};
    let _g = crate::common::ValgrindCapGuard::enter();

    let mut key = [0u8; 32];
    let mut n12 = [0u8; 12];
    let mut n24 = [0u8; 24];
    let mut aad = [0u8; 29];
    crate::common::fill_pattern(&mut key, 0x71);
    crate::common::fill_pattern(&mut n12, 0x72);
    crate::common::fill_pattern(&mut n24, 0x73);
    crate::common::fill_pattern(&mut aad, 0x74);
    ctgrind_taint(&key);

    for len in [73usize, 1024, 4096] {
        let mut pt = vec![0u8; len];
        crate::common::fill_pattern(&mut pt, (len & 0xff) as u8);
        ctgrind_taint(&pt);
        let mut ct = vec![0u8; len];
        let tag = ChaCha20Poly1305::seal(&key, &n12, &aad, &pt, &mut ct).expect("seal");
        ctgrind_declassify(&ct);
        ctgrind_declassify(&tag);
        let mut dec = vec![0u8; len];
        ChaCha20Poly1305::open(&key, &n12, &aad, &ct, &tag, &mut dec).expect("open");
        let mut bad = tag;
        bad[15] ^= 1;
        assert_eq!(
            ChaCha20Poly1305::open(&key, &n12, &aad, &ct, &bad, &mut dec),
            Err(Error::BadTag)
        );
    }

    // Force ChaCha streaming path on AVX2 (`oneshot_end_bytes == usize::MAX`, so AAD > 256 B).
    {
        let mut long_aad = [0u8; 300];
        let mut pt = [0u8; 640];
        crate::common::fill_pattern(&mut long_aad, 0x7a);
        crate::common::fill_pattern(&mut pt, 0x7b);
        ctgrind_taint(&pt);
        let mut ct = [0u8; 640];
        let tag = ChaCha20Poly1305::seal(&key, &n12, &long_aad, &pt, &mut ct).expect("seal");
        ctgrind_declassify(&ct);
        ctgrind_declassify(&tag);
        let mut dec = [0u8; 640];
        ChaCha20Poly1305::open(&key, &n12, &long_aad, &ct, &tag, &mut dec).expect("open");
        let mut bad = tag;
        bad[0] ^= 1;
        assert_eq!(
            ChaCha20Poly1305::open(&key, &n12, &long_aad, &ct, &bad, &mut dec),
            Err(Error::BadTag)
        );
    }

    let mut pt = [0u8; 300];
    crate::common::fill_pattern(&mut pt, 0x88);
    ctgrind_taint(&pt);
    let mut c0 = [0u8; 111];
    let mut c1 = [0u8; 189];
    let xtag = XChaCha20Poly1305::seal_slices(
        &key,
        &n24,
        &[&aad],
        &[&pt[..111], &pt[111..]],
        &mut [&mut c0, &mut c1],
    )
    .expect("xseal_slices");
    ctgrind_declassify(&c0);
    ctgrind_declassify(&c1);
    ctgrind_declassify(&xtag);
    let mut d0 = [0u8; 111];
    let mut d1 = [0u8; 189];
    XChaCha20Poly1305::open_slices(
        &key,
        &n24,
        &[&aad],
        &[&c0, &c1],
        &xtag,
        &mut [&mut d0, &mut d1],
    )
    .expect("xopen_slices");

    let (mut push, hdr) = StreamPush::new(&key, &n24).expect("push");
    let mut pull = StreamPull::new(&hdr, &key).expect("pull");
    for tag_kind in [StreamTag::Message, StreamTag::Rekey, StreamTag::Final] {
        let mut chunk_ct = [0u8; 96 + STREAM_ABYTES];
        push.push(tag_kind, &aad, &pt[..96], &mut chunk_ct)
            .expect("push");
        ctgrind_declassify(&chunk_ct);
        let mut chunk_pt = [0u8; 96];
        assert_eq!(
            pull.pull(&aad, &chunk_ct, &mut chunk_pt).expect("pull"),
            tag_kind
        );
    }
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn chacha_dudect() {
    let n12 = [0x44u8; 12];
    let n24 = [0x55u8; 24];
    sweep_tiers("chacha", |_| {
        run_single_tier(
            "chacha20poly1305_seal (256B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut k = [0u8; 32];
                let mut pt = [0u8; 256];
                if cls == 1 {
                    rng.fill(&mut k);
                    rng.fill(&mut pt);
                }
                (k, pt, [0u8; 256])
            },
            |(k, pt, ct), reps| {
                for _ in 0..reps {
                    let _ = black_box(ChaCha20Poly1305::seal(
                        black_box(k),
                        &n12,
                        b"aad",
                        black_box(pt),
                        ct,
                    ));
                }
            },
        );

        let key = [0x66u8; 32];
        let mut ct = [0u8; 256];
        let good_tag =
            ChaCha20Poly1305::seal(&key, &n12, b"aad", &[0x77u8; 256], &mut ct).expect("seal");
        run_single_tier(
            "chacha_open_bad_tag (256B)",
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
                    let _ = black_box(ChaCha20Poly1305::open(
                        &key,
                        &n12,
                        b"aad",
                        &ct,
                        black_box(tag),
                        pt,
                    ));
                }
            },
        );

        run_single_tier(
            "xchacha20poly1305_seal (256B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut k = [0u8; 32];
                let mut pt = [0u8; 256];
                if cls == 1 {
                    rng.fill(&mut k);
                    rng.fill(&mut pt);
                }
                (k, pt, [0u8; 256])
            },
            |(k, pt, ct), reps| {
                for _ in 0..reps {
                    let _ = black_box(XChaCha20Poly1305::seal(
                        black_box(k),
                        &n24,
                        b"aad",
                        black_box(pt),
                        ct,
                    ));
                }
            },
        );

        let (mut push, hdr) = StreamPush::new(&key, &n24).expect("push");
        let mut pull = StreamPull::new(&hdr, &key).expect("pull");
        let mut wire = [0u8; 256 + STREAM_ABYTES];
        push.push(StreamTag::Message, b"aad", &[0x88u8; 256], &mut wire)
            .expect("push chunk");
        run_single_tier(
            "chacha_stream_bad_tag (256B)",
            DudectConfig::fast(),
            |cls, _rng| {
                let mut bad = wire;
                let tag_off = bad.len() - 16;
                if cls == 0 {
                    bad[tag_off] ^= 0x01;
                } else {
                    bad[tag_off + 15] ^= 0x01;
                }
                (bad, [0u8; 256])
            },
            |(bad, out), reps| {
                for _ in 0..reps {
                    let _ = black_box(pull.pull(b"aad", black_box(bad), out));
                }
            },
        );
    });
}
