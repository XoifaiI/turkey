use std::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::aegis::{
    Aegis, Aegis128L, Aegis128LMac, Aegis128LMacKey, Aegis128LParams, Aegis128X2Mac,
    Aegis128X2MacKey, Aegis128X2Params, Aegis128X4Mac, Aegis128X4MacKey, Aegis128X4Params,
    Aegis256, Aegis256Mac, Aegis256MacKey, Aegis256Params, Aegis256X2Mac, Aegis256X2MacKey,
    Aegis256X2Params, Aegis256X4Mac, Aegis256X4MacKey, Aegis256X4Params, AegisMac, AegisMacKey,
    AegisParams, TAG128_BYTES, TAG256_BYTES,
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

fn check_aead_golden<P: AegisParams>(
    key_hex: &str,
    nonce_hex: &str,
    aad_hex: &str,
    msg_hex: &str,
    ct_hex: &str,
    tag128_hex: &str,
    tag256_hex: &str,
) {
    let key = unhex(key_hex);
    let nonce = unhex(nonce_hex);
    let aad = unhex(aad_hex);
    let msg = unhex(msg_hex);
    let exp_ct = unhex(ct_hex);
    let exp_t128 = unhex(tag128_hex);
    let exp_t256 = unhex(tag256_hex);

    let mut ct = vec![0u8; msg.len()];
    let t128 = Aegis::<P>::seal(&key, &nonce, &aad, &msg, &mut ct).expect("seal 128");
    assert_eq!(ct, exp_ct);
    assert_eq!(&t128[..], &exp_t128[..]);

    let mut ct256 = vec![0u8; msg.len()];
    let t256 = Aegis::<P>::seal_256(&key, &nonce, &aad, &msg, &mut ct256).expect("seal 256");
    assert_eq!(ct256, exp_ct);
    assert_eq!(&t256[..], &exp_t256[..]);

    let mut ip = msg.clone();
    assert_eq!(
        &Aegis::<P>::seal_in_place(&key, &nonce, &aad, &mut ip).expect("ip 128")[..],
        &exp_t128[..]
    );
    assert_eq!(ip, exp_ct);
    Aegis::<P>::open_in_place(&key, &nonce, &aad, &mut ip, &t128).expect("open ip 128");
    assert_eq!(ip, msg);

    assert_eq!(
        &Aegis::<P>::seal_in_place_256(&key, &nonce, &aad, &mut ip).expect("ip 256")[..],
        &exp_t256[..]
    );
    assert_eq!(ip, exp_ct);
    Aegis::<P>::open_in_place(&key, &nonce, &aad, &mut ip, &t256).expect("open ip 256");
    assert_eq!(ip, msg);

    let split = msg.len() / 3;
    let mut c0 = vec![0u8; split];
    let mut c1 = vec![0u8; msg.len() - split];
    let st256 = Aegis::<P>::seal_slices_256(
        &key,
        &nonce,
        &[&aad[..aad.len() / 2], &aad[aad.len() / 2..]],
        &[&msg[..split], &msg[split..]],
        &mut [&mut c0, &mut c1],
    )
    .expect("seal_slices_256");
    assert_eq!(st256, t256);
    assert_eq!([&c0[..], &c1[..]].concat(), exp_ct);

    let mut p0 = vec![0x5au8; msg.len() - split];
    let mut p1 = vec![0x5au8; split];
    Aegis::<P>::open_slices(
        &key,
        &nonce,
        &[&aad[..aad.len() / 2], &aad[aad.len() / 2..]],
        &[&c0, &c1],
        &t256,
        &mut [&mut p0, &mut p1],
    )
    .expect("open_slices 256");
    assert_eq!([&p0[..], &p1[..]].concat(), msg);
}

fn check_mac_golden<P: AegisParams>(
    key_hex: &str,
    nonce_hex: &str,
    data_hex: &str,
    tag128_hex: &str,
    tag256_hex: &str,
) {
    let key = unhex(key_hex);
    let nonce = unhex(nonce_hex);
    let data = unhex(data_hex);
    let exp_t128: [u8; TAG128_BYTES] = unhex(tag128_hex).try_into().expect("16");
    let exp_t256: [u8; TAG256_BYTES] = unhex(tag256_hex).try_into().expect("32");

    assert_eq!(
        AegisMac::<P>::mac(&key, &nonce, &data).expect("mac 128"),
        exp_t128
    );
    assert_eq!(
        AegisMac::<P>::mac_256(&key, &nonce, &data).expect("mac 256"),
        exp_t256
    );
    AegisMac::<P>::verify(&key, &nonce, &exp_t128, &data).expect("verify 128");
    AegisMac::<P>::verify_256(&key, &nonce, &exp_t256, &data).expect("verify 256");

    let mk = AegisMacKey::<P>::new(&key, &nonce).expect("mk");
    assert_eq!(mk.mac(&data).expect("mk mac 128"), exp_t128);
    assert_eq!(mk.mac_256(&data).expect("mk mac 256"), exp_t256);
    mk.verify(&exp_t128, &data).expect("mk verify 128");
    mk.verify_256(&exp_t256, &data).expect("mk verify 256");

    let mut s1 = mk.start().expect("start 128");
    s1.update_slices(&[b"", &data[..7], &data[7..19], b"", &data[19..]])
        .expect("update_slices");
    assert_eq!(s1.finalize(), exp_t128);

    let mut s2 = mk.start().expect("start 256");
    for chunk in data.chunks(5) {
        s2.update(chunk).expect("update");
    }
    assert_eq!(s2.finalize_256(), exp_t256);
}

#[test]
fn aegis_golden_vectors() {
    let _g = CapReadGuard::enter();

    // RFC 10032 official AEAD vectors across all 6 variants (128-bit and 256-bit tags).
    let msg_x = "04050607".repeat(30);
    check_aead_golden::<Aegis128LParams>(
        "10010000000000000000000000000000",
        "10000200000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "c1c0e58bd913006feba00f4b3cc3594e",
        "abe0ece80c24868a226a35d16bdae37a",
        "25835bfbb21632176cf03840687cb968cace4617af1bd0f7d064c639a5c79ee4",
    );
    check_aead_golden::<Aegis128X2Params>(
        "000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f",
        "0102030401020304",
        &msg_x,
        "5795544301997f93621b278809d6331b3bfa6f18e90db12c4aa35965b5e98c5f\
         c6fb4e54bcb6111842c20637252eff747cb3a8f85b37de80919a589fe0f24872\
         bc926360696739e05520647e390989e1eb5fd42f99678a0276a498f8c454761c\
         9d6aacb647ad56be62b29c22cd4b5761b38f43d5a5ee062f",
        "1aebc200804f405cab637f2adebb6d77",
        "c471876f9b4978c44f2ae1ce770cdb11a094ee3feca64e7afcd48bfe52c60eca",
    );
    check_aead_golden::<Aegis128X4Params>(
        "000102030405060708090a0b0c0d0e0f",
        "101112131415161718191a1b1c1d1e1f",
        "0102030401020304",
        &msg_x,
        "e836118562f4479c9d35c17356a833114c21f9aa39e4dda5e5c87f4152a00fce\
         9a7c38f832eafe8b1c12f8a7cf12a81a1ad8a9c24ba9dedfbdaa586ffea67ddc\
         801ea97d9ab4a872f42d0e352e2713dacd609f9442c17517c5a29daf3e2a3fac\
         4ff6b1380c4e46df7b086af6ce6bc1ed594b8dd64aed2a7e",
        "0e56ab94e2e85db80f9d54010caabfb4",
        "69abf0f64a137dd6e122478d777e98bc422823006cf57f5ee822dd78397230b2",
    );
    check_aead_golden::<Aegis256Params>(
        "1001000000000000000000000000000000000000000000000000000000000000",
        "1000020000000000000000000000000000000000000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "754fc3d8c973246dcc6d741412a4b236",
        "3fe91994768b332ed7f570a19ec5896e",
        "1181a1d18091082bf0266f66297d167d2e68b845f61a3b0527d31fc7b7b89f13",
    );
    check_aead_golden::<Aegis256X2Params>(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "0102030401020304",
        &msg_x,
        "72120c2ea8236180d67859001f4729077b7064c414384fe3a7b52f1571f4f8a7\
         d0f01e18db4f3bc0adb150702e5d147a8d36522132761b994c1bd395589e2ccf\
         0790dfe2a3d12d61cd666b2859827739db4037dd3124c78424459376f6cac08e\
         1a7223a2a43e398ce6385cd654a19f481cba3b8f25910b42",
        "635d391828520bf1512763f0c8f5cdbd",
        "b5668d3317159e9cc5d46e4803c3a76ad63bb42b3f47956d94f30db8cb366ad7",
    );
    check_aead_golden::<Aegis256X4Params>(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "0102030401020304",
        &msg_x,
        "bfc2085b7e8017da99b0b6d646ae4d01f4ba8f2e7dfca1d759ae48a135139b9a\
         aac6b4f5db810d426be1fdaff4e1454153a34b11da78ed7e418ee2ee9853042e\
         95536aecbb694cea1b16a478eb0d4d1bf6509b1ce652a45af58e0e46ffccfa2d\
         0426e702391d2ff5813808b81748a490dd656465fed61f09",
        "b63b611b13975e2f3dc3cb6c2397bfcd",
        "7847eace74409ee56c8f4cf63a9c2841ce7c8bd567d7c0ca514c879a190b978c",
    );

    // RFC 10032 official AEGIS-MAC vectors across all 6 variants (128-bit and 256-bit tags).
    let mac_k16 = "10010000000000000000000000000000";
    let mac_n16 = "10000200000000000000000000000000";
    let mac_k32 = "1001000000000000000000000000000000000000000000000000000000000000";
    let mac_n32 = "1000020000000000000000000000000000000000000000000000000000000000";
    let mac_data = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122";
    check_mac_golden::<Aegis128LParams>(
        mac_k16,
        mac_n16,
        mac_data,
        "d3f09b2842ad301687d6902c921d7818",
        "9490e7c89d420c9f37417fa625eb38e8cad53c5cbec55285e8499ea48377f2a3",
    );
    check_mac_golden::<Aegis128X2Params>(
        mac_k16,
        mac_n16,
        mac_data,
        "6873ee34e6b5c59143b6d35c5e4f2c6e",
        "afcba3fc2d63c8d6c7f2d63f3ec8fbbbaf022e15ac120e78ffa7755abccd959c",
    );
    check_mac_golden::<Aegis128X4Params>(
        mac_k16,
        mac_n16,
        mac_data,
        "c45a98fd9ab8956ce616eb008cfe4e53",
        "26fdc76f41b1da7aec7779f6e964beae8904e662f05aca8345ae3befb357412a",
    );
    check_mac_golden::<Aegis256Params>(
        mac_k32,
        mac_n32,
        mac_data,
        "c08e20cfc56f27195a46c9cef5c162d4",
        "a5c906ede3d69545c11e20afa360b221f936e946ed2dba3d7c75ad6dc2784126",
    );
    check_mac_golden::<Aegis256X2Params>(
        mac_k32,
        mac_n32,
        mac_data,
        "fb319cb6dd728a764606fb14d37f2a5e",
        "0844b20ed5147ceae89c7a160263afd4b1382d6b154ecf560ce8a342cb6a8fd1",
    );
    check_mac_golden::<Aegis256X4Params>(
        mac_k32,
        mac_n32,
        mac_data,
        "a51f9bc5beae60cce77f0dbc60761edd",
        "b36a16ef07c36d75a91f437502f24f545b8dfa88648ed116943c29fead3bf10c",
    );
}

fn check_variant_bad_tag_zeroize<P: AegisParams>(key: &[u8], nonce: &[u8]) {
    let pt_orig = pattern_bytes(48, 7);
    let mut ct = [0u8; 48];
    let tag128 = Aegis::<P>::seal(key, nonce, b"aad", &pt_orig, &mut ct).expect("seal 128");
    let tag256 = Aegis::<P>::seal_256(key, nonce, b"aad", &pt_orig, &mut ct).expect("seal 256");

    let mut bad128 = tag128;
    bad128[15] ^= 0x01;
    let mut bad256 = tag256;
    // Flip a bit in the upper 16 bytes to ensure full 256-bit verification.
    bad256[31] ^= 0x80;

    for bad_tag in [&bad128[..], &bad256[..]] {
        let mut out = [0x5au8; 48];
        assert_eq!(
            Aegis::<P>::open(key, nonce, b"aad", &ct, bad_tag, &mut out),
            Err(Error::BadTag)
        );
        assert!(out.iter().all(|&b| b == 0));

        let mut ip = ct;
        assert_eq!(
            Aegis::<P>::open_in_place(key, nonce, b"aad", &mut ip, bad_tag),
            Err(Error::BadTag)
        );
        assert!(ip.iter().all(|&b| b == 0));

        let mut s1 = [0x5au8; 17];
        let mut s2 = [0x5au8; 31];
        assert_eq!(
            Aegis::<P>::open_slices(
                key,
                nonce,
                &[b"aad"],
                &[&ct[..13], &ct[13..]],
                bad_tag,
                &mut [&mut s1, &mut s2],
            ),
            Err(Error::BadTag)
        );
        assert!(s1.iter().all(|&b| b == 0) && s2.iter().all(|&b| b == 0));
    }

    // Tampered AAD and tampered CT must also fail and zeroize in place.
    let mut ip_aad = ct;
    assert_eq!(
        Aegis::<P>::open_in_place(key, nonce, b"bad", &mut ip_aad, &tag128),
        Err(Error::BadTag)
    );
    assert!(ip_aad.iter().all(|&b| b == 0));

    let mut ip_ct = ct;
    ip_ct[21] ^= 0x40;
    assert_eq!(
        Aegis::<P>::open_in_place(key, nonce, b"aad", &mut ip_ct, &tag256),
        Err(Error::BadTag)
    );
    assert!(ip_ct.iter().all(|&b| b == 0));
}

#[test]
fn aegis_contract_send_sync_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<Aegis128LMacKey>();
    assert_send_sync::<Aegis128X2MacKey>();
    assert_send_sync::<Aegis128X4MacKey>();
    assert_send_sync::<Aegis256MacKey>();
    assert_send_sync::<Aegis256X2MacKey>();
    assert_send_sync::<Aegis256X4MacKey>();
    assert_send_sync::<Aegis128LMac>();
    assert_send_sync::<Aegis128X2Mac>();
    assert_send_sync::<Aegis128X4Mac>();
    assert_send_sync::<Aegis256Mac>();
    assert_send_sync::<Aegis256X2Mac>();
    assert_send_sync::<Aegis256X4Mac>();

    let key16 = [0xdeu8; 16];
    let key32 = [0xdeu8; 32];
    let mk = Aegis128LMacKey::new(&key16, &key16).expect("aegis mk");
    let st = mk.start().expect("aegis stream");
    assert_redacted(&mk);
    assert_redacted(&st);

    check_variant_bad_tag_zeroize::<Aegis128LParams>(&key16, &key16);
    check_variant_bad_tag_zeroize::<Aegis128X2Params>(&key16, &key16);
    check_variant_bad_tag_zeroize::<Aegis128X4Params>(&key16, &key16);
    check_variant_bad_tag_zeroize::<Aegis256Params>(&key32, &key32);
    check_variant_bad_tag_zeroize::<Aegis256X2Params>(&key32, &key32);
    check_variant_bad_tag_zeroize::<Aegis256X4Params>(&key32, &key32);
}

fn check_variant_edges<P: AegisParams>(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) {
    let mut ct128 = vec![0u8; pt.len()];
    let tag128 = Aegis::<P>::seal(key, nonce, aad, pt, &mut ct128).expect("seal 128");
    let mut ip128 = pt.to_vec();
    let ip_tag128 = Aegis::<P>::seal_in_place(key, nonce, aad, &mut ip128).expect("ip seal 128");
    assert_eq!((&ct128, tag128), (&ip128, ip_tag128));

    let mut dec128 = vec![0x5au8; pt.len()];
    Aegis::<P>::open(key, nonce, aad, &ct128, &tag128, &mut dec128).expect("open 128");
    assert_eq!(dec128, pt);
    Aegis::<P>::open_in_place(key, nonce, aad, &mut ip128, &tag128).expect("ip open 128");
    assert_eq!(ip128, pt);

    let mut ct256 = vec![0u8; pt.len()];
    let tag256 = Aegis::<P>::seal_256(key, nonce, aad, pt, &mut ct256).expect("seal 256");
    let mut ip256 = pt.to_vec();
    let ip_tag256 =
        Aegis::<P>::seal_in_place_256(key, nonce, aad, &mut ip256).expect("ip seal 256");
    assert_eq!((&ct256, tag256), (&ip256, ip_tag256));
    Aegis::<P>::open_in_place(key, nonce, aad, &mut ip256, &tag256).expect("ip open 256");
    assert_eq!(ip256, pt);

    let split = pt.len() / 3;
    let aad_split = aad.len() / 2;
    let mut c0 = vec![0u8; split];
    let mut c1 = vec![0u8; pt.len() - split];
    let st128 = Aegis::<P>::seal_slices(
        key,
        nonce,
        &[b"", &aad[..aad_split], &aad[aad_split..]],
        &[&pt[..split], b"", &pt[split..]],
        &mut [&mut c0, &mut c1],
    )
    .expect("seal_slices 128");
    assert_eq!(st128, tag128);
    assert_eq!([&c0[..], &c1[..]].concat(), ct128);

    let mut p0 = vec![0x5au8; pt.len() - split];
    let mut p1 = vec![0x5au8; split];
    Aegis::<P>::open_slices(
        key,
        nonce,
        &[&aad[..aad_split], b"", &aad[aad_split..]],
        &[&c0, &c1],
        &st128,
        &mut [&mut p0, &mut p1],
    )
    .expect("open_slices 128");
    assert_eq!([&p0[..], &p1[..]].concat(), pt);
}

fn check_mac_edges<P: AegisParams>(key: &[u8], nonce: &[u8]) {
    let rate = P::RATE_BYTES;
    let lens = [
        0usize,
        1,
        rate - 1,
        rate,
        rate + 1,
        2 * rate - 1,
        2 * rate,
        2 * rate + 1,
        317,
    ];
    let mk = AegisMacKey::<P>::new(key, nonce).expect("mk");

    for (idx, &len) in lens.iter().enumerate() {
        let data = pattern_bytes(len, idx as u8);
        let m128 = AegisMac::<P>::mac(key, nonce, &data).expect("mac128");
        let m256 = AegisMac::<P>::mac_256(key, nonce, &data).expect("mac256");
        assert_eq!(mk.mac(&data).expect("mk mac128"), m128);
        assert_eq!(mk.mac_256(&data).expect("mk mac256"), m256);

        AegisMac::<P>::verify(key, nonce, &m128, &data).expect("verify128");
        AegisMac::<P>::verify_256(key, nonce, &m256, &data).expect("verify256");
        mk.verify(&m128, &data).expect("mk verify128");
        mk.verify_256(&m256, &data).expect("mk verify256");

        let mut bad128 = m128;
        bad128[0] ^= 0x01;
        assert_eq!(
            AegisMac::<P>::verify(key, nonce, &bad128, &data),
            Err(Error::BadTag)
        );
        assert_eq!(mk.verify(&bad128, &data), Err(Error::BadTag));

        let mut bad256 = m256;
        bad256[31] ^= 0x80;
        assert_eq!(
            AegisMac::<P>::verify_256(key, nonce, &bad256, &data),
            Err(Error::BadTag)
        );
        assert_eq!(mk.verify_256(&bad256, &data), Err(Error::BadTag));

        let c1 = len / 5;
        let c2 = len / 2;
        let mut s128 = mk.start().expect("start128");
        s128.update_slices(&[b"", &data[..c1], &data[c1..c2], b"", &data[c2..]])
            .expect("update_slices");
        assert_eq!(s128.finalize(), m128);

        let mut s256 = mk.start().expect("start256");
        for chunk in data.chunks(7) {
            s256.update(chunk).expect("update");
        }
        assert_eq!(s256.finalize_256(), m256);
    }
}

#[test]
fn aegis_edge_lengths_all_variants_and_mac_slices() {
    let _g = CapReadGuard::enter();
    let key16 = [0x42u8; 16];
    let nonce16 = [0x24u8; 16];
    let key32 = [0x42u8; 32];
    let nonce32 = [0x24u8; 32];

    let lengths = [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 448, 1025, 4097,
    ];
    for (idx, &len) in lengths.iter().enumerate() {
        let pt = pattern_bytes(len, idx as u8);
        let aad = pattern_bytes((idx * 19) % 258, (idx + 3) as u8);
        check_variant_edges::<Aegis128LParams>(&key16, &nonce16, &aad, &pt);
        check_variant_edges::<Aegis128X2Params>(&key16, &nonce16, &aad, &pt);
        check_variant_edges::<Aegis128X4Params>(&key16, &nonce16, &aad, &pt);
        check_variant_edges::<Aegis256Params>(&key32, &nonce32, &aad, &pt);
        check_variant_edges::<Aegis256X2Params>(&key32, &nonce32, &aad, &pt);
        check_variant_edges::<Aegis256X4Params>(&key32, &nonce32, &aad, &pt);
    }

    check_mac_edges::<Aegis128LParams>(&key16, &nonce16);
    check_mac_edges::<Aegis128X2Params>(&key16, &nonce16);
    check_mac_edges::<Aegis128X4Params>(&key16, &nonce16);
    check_mac_edges::<Aegis256Params>(&key32, &nonce32);
    check_mac_edges::<Aegis256X2Params>(&key32, &nonce32);
    check_mac_edges::<Aegis256X4Params>(&key32, &nonce32);
}

#[test]
fn aegis_invalid_inputs_and_unsupported_cpu() {
    let _g = CapWriteGuard::enter();
    let k16 = [0x11u8; 16];
    let n16 = [0x22u8; 16];
    let k32 = [0x11u8; 32];
    let pt = [0x33u8; 24];
    let tag16 = [0u8; TAG128_BYTES];
    let mut out = [0u8; 24];
    let mut short = [0u8; 23];
    let mut long = [0u8; 25];

    // Wrong key and nonce lengths.
    for bad_k in [&[][..], &[0u8; 15][..], &[0u8; 17][..], &k32[..]] {
        assert_eq!(
            Aegis128L::seal(bad_k, &n16, b"", &pt, &mut out),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis128L::seal_in_place(bad_k, &n16, b"", &mut out),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis128L::open(bad_k, &n16, b"", &pt, &tag16, &mut out),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis128L::seal_slices(bad_k, &n16, &[], &[&pt], &mut [&mut out]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis128LMacKey::new(bad_k, &n16).err(),
            Some(Error::InvalidInput)
        );
        assert_eq!(
            Aegis128LMac::mac(bad_k, &n16, &pt),
            Err(Error::InvalidInput)
        );
    }
    for bad_n in [&[][..], &[0u8; 31][..], &[0u8; 33][..], &n16[..]] {
        assert_eq!(
            Aegis256::seal_256(&k32, bad_n, b"", &pt, &mut out),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis256::open_in_place(&k32, bad_n, b"", &mut out, &tag16),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis256::open_slices(&k32, bad_n, &[], &[&pt], &tag16, &mut [&mut out]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis256MacKey::new(&k32, bad_n).err(),
            Some(Error::InvalidInput)
        );
    }

    // Wrong tag lengths (only 16 and 32 are valid).
    for bad_tag in [
        &[][..],
        &[0u8; 15][..],
        &[0u8; 17][..],
        &[0u8; 31][..],
        &[0u8; 33][..],
    ] {
        assert_eq!(
            Aegis128L::open(&k16, &n16, b"", &pt, bad_tag, &mut out),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis128L::open_in_place(&k16, &n16, b"", &mut out, bad_tag),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Aegis128L::open_slices(&k16, &n16, &[], &[&pt], bad_tag, &mut [&mut out]),
            Err(Error::InvalidInput)
        );
    }

    // Mismatched output/slice lengths.
    assert_eq!(
        Aegis128L::seal(&k16, &n16, b"", &pt, &mut short),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        Aegis128L::seal(&k16, &n16, b"", &pt, &mut long),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        Aegis128L::open(&k16, &n16, b"", &pt, &tag16, &mut short),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        Aegis128L::seal_slices(&k16, &n16, &[], &[&pt], &mut [&mut short]),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        Aegis128L::open_slices(&k16, &n16, &[], &[&pt], &tag16, &mut [&mut long]),
        Err(Error::InvalidInput)
    );

    // Unsupported CPU must fail closed and zeroize scatter-gather output slices.
    let mk = Aegis128LMacKey::new(&k16, &n16).expect("mk");
    set_cap_mask(0);
    assert_eq!(
        Aegis128L::seal(&k16, &n16, b"", &pt, &mut out),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        Aegis128L::open(&k16, &n16, b"", &pt, &tag16, &mut out),
        Err(Error::UnsupportedCpu)
    );

    let mut ct_s = [0x5au8; 24];
    assert_eq!(
        Aegis128L::seal_slices(&k16, &n16, &[], &[&pt], &mut [&mut ct_s]),
        Err(Error::UnsupportedCpu)
    );
    assert!(ct_s.iter().all(|&b| b == 0));

    let mut pt_s = [0x5au8; 24];
    assert_eq!(
        Aegis128L::open_slices(&k16, &n16, &[], &[&pt], &tag16, &mut [&mut pt_s]),
        Err(Error::UnsupportedCpu)
    );
    assert!(pt_s.iter().all(|&b| b == 0));

    assert_eq!(
        Aegis128LMacKey::new(&k16, &n16).err(),
        Some(Error::UnsupportedCpu)
    );
    assert_eq!(mk.mac(&pt), Err(Error::UnsupportedCpu));
    assert_eq!(mk.start().err(), Some(Error::UnsupportedCpu));
}

fn prop_check_variant<P: AegisParams>(
    tiers: &[u64],
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<(), TestCaseError> {
    let mut ref_ct = vec![0u8; pt.len()];
    let mut ref_tag = [0u8; 16];
    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut ct = vec![0u8; pt.len()];
        let tag = Aegis::<P>::seal(key, nonce, aad, pt, &mut ct).expect("seal");
        if idx == 0 {
            ref_ct = ct.clone();
            ref_tag = tag;
        } else {
            prop_assert_eq!(&ct, &ref_ct);
            prop_assert_eq!(tag, ref_tag);
        }
        let mut bad = tag;
        bad[0] ^= 0x80;
        let mut dec = vec![0x5au8; pt.len()];
        prop_assert_eq!(
            Aegis::<P>::open(key, nonce, aad, &ct, &bad, &mut dec),
            Err(Error::BadTag)
        );
        prop_assert!(dec.iter().all(|&b| b == 0));
    }
    Ok(())
}

#[test]
fn aegis_proptest_cross_tier_and_tamper() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(32));
    let strat = (
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        prop_vec(any::<u8>(), 0..200),
        prop_vec(any::<u8>(), 0..1024),
    );
    runner
        .run(&strat, |(k32, n32, aad, pt)| {
            prop_check_variant::<Aegis128LParams>(&tiers, &k32[..16], &n32[..16], &aad, &pt)?;
            prop_check_variant::<Aegis128X2Params>(&tiers, &k32[..16], &n32[..16], &aad, &pt)?;
            prop_check_variant::<Aegis128X4Params>(&tiers, &k32[..16], &n32[..16], &aad, &pt)?;
            prop_check_variant::<Aegis256Params>(&tiers, &k32, &n32, &aad, &pt)?;
            prop_check_variant::<Aegis256X2Params>(&tiers, &k32, &n32, &aad, &pt)?;
            prop_check_variant::<Aegis256X4Params>(&tiers, &k32, &n32, &aad, &pt)?;
            Ok(())
        })
        .expect("aegis proptest");
}

#[cfg(feature = "ctgrind")]
#[test]
fn aegis_ctgrind() {
    use turkey::aegis::{Aegis128X2, Aegis128X4, Aegis256X2, Aegis256X4};
    use turkey::ct::{ctgrind_declassify, ctgrind_taint};
    let _g = crate::common::ValgrindCapGuard::enter();

    let mut k16 = [0u8; 16];
    let mut k32 = [0u8; 32];
    let mut n16 = [0u8; 16];
    let mut n32 = [0u8; 32];
    let mut aad = [0u8; 45];
    let mut pt = [0u8; 517];
    crate::common::fill_pattern(&mut k16, 0x10);
    crate::common::fill_pattern(&mut k32, 0x20);
    crate::common::fill_pattern(&mut n16, 0x30);
    crate::common::fill_pattern(&mut n32, 0x40);
    crate::common::fill_pattern(&mut aad, 0x50);
    crate::common::fill_pattern(&mut pt, 0x60);

    ctgrind_taint(&k16);
    ctgrind_taint(&k32);
    ctgrind_taint(&pt);

    let mut ct = [0u8; 517];
    let mut dec = [0u8; 517];

    macro_rules! check_aegis {
        ($ty:ty, $k:expr, $n:expr) => {{
            let tag = <$ty>::seal($k, $n, &aad, &pt, &mut ct).expect("aegis seal");
            ctgrind_declassify(&ct);
            ctgrind_declassify(&tag);
            <$ty>::open($k, $n, &aad, &ct, &tag, &mut dec).expect("aegis open");
            let mut bad = tag;
            bad[0] ^= 0x80;
            assert_eq!(
                <$ty>::open($k, $n, &aad, &ct, &bad, &mut dec),
                Err(Error::BadTag)
            );
        }};
    }
    check_aegis!(Aegis128L, &k16, &n16);
    check_aegis!(Aegis128X2, &k16, &n16);
    check_aegis!(Aegis128X4, &k16, &n16);
    check_aegis!(Aegis256, &k32, &n32);
    check_aegis!(Aegis256X2, &k32, &n32);
    check_aegis!(Aegis256X4, &k32, &n32);

    let mut c0 = [0u8; 199];
    let mut c1 = [0u8; 318];
    let tag_s = Aegis128L::seal_slices(
        &k16,
        &n16,
        &[&aad[..17], &aad[17..]],
        &[&pt[..199], &pt[199..]],
        &mut [&mut c0, &mut c1],
    )
    .expect("seal_slices");
    ctgrind_declassify(&c0);
    ctgrind_declassify(&c1);
    ctgrind_declassify(&tag_s);
    let mut d0 = [0u8; 199];
    let mut d1 = [0u8; 318];
    Aegis128L::open_slices(
        &k16,
        &n16,
        &[&aad[..17], &aad[17..]],
        &[&c0, &c1],
        &tag_s,
        &mut [&mut d0, &mut d1],
    )
    .expect("open_slices");

    let mkey = Aegis128LMacKey::new(&k16, &n16).expect("mac key");
    let mut mac = mkey.start().expect("mac start");
    mac.update_slices(&[&pt[..123], &pt[123..]])
        .expect("mac update");
    let mtag = mac.finalize();
    ctgrind_declassify(&mtag);
    Aegis128LMac::verify(&k16, &n16, &mtag, &pt).expect("mac verify");
    let mut bad_m = mtag;
    bad_m[3] ^= 1;
    assert_eq!(
        Aegis128LMac::verify(&k16, &n16, &bad_m, &pt),
        Err(Error::BadTag)
    );
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn aegis_dudect() {
    let n16 = [0x55u8; 16];
    let n32 = [0x66u8; 32];
    sweep_tiers("aegis", |_| {
        run_single_tier(
            "aegis128l_seal (256B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut k = [0u8; 16];
                let mut pt = [0u8; 256];
                if cls == 1 {
                    rng.fill(&mut k);
                    rng.fill(&mut pt);
                }
                (k, pt, [0u8; 256])
            },
            |(k, pt, ct), reps| {
                for _ in 0..reps {
                    let _ = black_box(Aegis128L::seal(
                        black_box(k),
                        &n16,
                        b"aad",
                        black_box(pt),
                        ct,
                    ));
                }
            },
        );

        let key16 = [0x77u8; 16];
        let mut ct = [0u8; 256];
        let good_tag =
            Aegis128L::seal(&key16, &n16, b"aad", &[0x88u8; 256], &mut ct).expect("seal");
        run_single_tier(
            "aegis128l_open_bad_tag (256B)",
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
                    let _ = black_box(Aegis128L::open(
                        &key16,
                        &n16,
                        b"aad",
                        &ct,
                        black_box(tag),
                        pt,
                    ));
                }
            },
        );

        run_single_tier(
            "aegis256x4_seal (1024B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut k = [0u8; 32];
                let mut pt = [0u8; 1024];
                if cls == 1 {
                    rng.fill(&mut k);
                    rng.fill(&mut pt);
                }
                (k, pt, [0u8; 1024])
            },
            |(k, pt, ct), reps| {
                for _ in 0..reps {
                    let _ = black_box(Aegis::<Aegis256X4Params>::seal(
                        black_box(k),
                        &n32,
                        b"aad",
                        black_box(pt),
                        ct,
                    ));
                }
            },
        );

        let mk = Aegis128LMacKey::new(&key16, &n16).expect("mac key");
        let good_mac = mk.mac(&[0x99u8; 256]).expect("mac");
        run_single_tier(
            "aegis128l_mac_verify_bad",
            DudectConfig::fast(),
            |cls, _rng| {
                let mut tag = good_mac;
                if cls == 0 {
                    tag[0] ^= 0x01;
                } else {
                    tag[15] ^= 0x01;
                }
                tag
            },
            |tag, reps| {
                for _ in 0..reps {
                    let _ = black_box(mk.verify(black_box(tag), &[0x99u8; 256]));
                }
            },
        );
    });
}
