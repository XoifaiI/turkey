#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::aegis::{
    Aegis, Aegis128LParams, Aegis128X2Params, Aegis128X4Params, Aegis256Params, Aegis256X2Params,
    Aegis256X4Params, AegisMac, AegisMacKey, AegisParams,
};
use turkey::aes::{Aes256GcmKey, Aes256GcmSession};
use turkey::chacha::{
    ChaCha20Poly1305, STREAM_ABYTES, STREAM_HEADER_BYTES, StreamPull, StreamPush, StreamTag,
    XChaCha20Poly1305,
};
use turkey::{Error, set_cap_mask};
use turkey_fuzz::{CapResetGuard, active_tiers};

#[derive(Arbitrary, Debug)]
struct AeadInput {
    variant: u8,
    key: [u8; 32],
    nonce: [u8; 32],
    aad: Vec<u8>,
    pt: Vec<u8>,
    flip_idx: u16,
    use_tag256: bool,
    misalign: u8,
    raw_hdr: [u8; STREAM_HEADER_BYTES],
    raw_frame: Vec<u8>,
}

fn fuzz_aegis<P: AegisParams>(
    tiers: &[u64],
    inp: &AeadInput,
    key_len: usize,
    check_256_xor_oracle: bool,
) {
    let key = &inp.key[..key_len];
    let nonce = &inp.nonce[..key_len];
    let aad = inp.aad.as_slice();
    let pt = inp.pt.as_slice();
    let flip = usize::from(inp.flip_idx);
    let use_tag256 = inp.use_tag256;
    let am = aad.len() / 2;
    let mm = pt.len() / 3;
    let mut ref_ct = Vec::new();
    let mut ref_tag = Vec::new();
    let mut ref_mac = Vec::new();

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut ct = vec![0u8; pt.len()];
        let mut ip = pt.to_vec();
        let mut c1 = vec![0u8; mm];
        let mut c2 = vec![0u8; pt.len() - mm];

        let t128 = Aegis::<P>::seal(key, nonce, aad, pt, &mut ct).expect("seal128");
        let t256 = Aegis::<P>::seal_256(key, nonce, aad, pt, &mut ct).expect("seal256");

        // A5 extra oracle for the AEGIS-256 family: tag128 == tag256[0..16] ^ tag256[16..32].
        if check_256_xor_oracle {
            let mut xor16 = [0u8; 16];
            for i in 0..16 {
                xor16[i] = t256[i] ^ t256[16 + i];
            }
            assert_eq!(t128, xor16);
        }

        let tag: Vec<u8> = if use_tag256 {
            let t_ip = Aegis::<P>::seal_in_place_256(key, nonce, aad, &mut ip).expect("ip256");
            let t_sl = Aegis::<P>::seal_slices_256(
                key,
                nonce,
                &[&aad[..am], &[], &aad[am..]],
                &[&pt[..mm], &[], &pt[mm..]],
                &mut [&mut c1, &mut [], &mut c2],
            )
            .expect("sl256");
            assert_eq!(t256, t_ip);
            assert_eq!(t256, t_sl);
            t256.to_vec()
        } else {
            let t_ip = Aegis::<P>::seal_in_place(key, nonce, aad, &mut ip).expect("ip");
            let t_sl = Aegis::<P>::seal_slices(
                key,
                nonce,
                &[&aad[..am], &[], &aad[am..]],
                &[&pt[..mm], &[], &pt[mm..]],
                &mut [&mut c1, &mut [], &mut c2],
            )
            .expect("sl");
            assert_eq!(t128, t_ip);
            assert_eq!(t128, t_sl);
            t128.to_vec()
        };
        assert_eq!(ip, ct);
        assert_eq!([&c1[..], &c2[..]].concat(), ct);

        let mut dec = vec![0x5au8; pt.len()];
        Aegis::<P>::open(key, nonce, aad, &ct, &tag, &mut dec).expect("open");
        assert_eq!(dec, pt);
        Aegis::<P>::open_in_place(key, nonce, aad, &mut ip, &tag).expect("open_ip");
        assert_eq!(ip, pt);

        let mut p1 = vec![0x5au8; pt.len() - mm];
        let mut p2 = vec![0x5au8; mm];
        Aegis::<P>::open_slices(
            key,
            nonce,
            &[&aad[..am], &aad[am..]],
            &[&c1, &c2],
            &tag,
            &mut [&mut p1, &mut p2],
        )
        .expect("open_sl");
        assert_eq!([&p1[..], &p2[..]].concat(), pt);

        // A4: tamper tag, and shift a byte between AAD and ciphertext -> BadTag + all-zero output.
        let mut bad = tag.clone();
        let bad_len = bad.len();
        bad[flip % bad_len] ^= 1;
        dec.fill(0x5a);
        assert_eq!(
            Aegis::<P>::open(key, nonce, aad, &ct, &bad, &mut dec),
            Err(Error::BadTag)
        );
        assert!(dec.iter().all(|&b| b == 0));

        if !ct.is_empty() {
            let mut shifted_aad = aad.to_vec();
            shifted_aad.push(ct[0]);
            let mut short_dec = vec![0x5au8; ct.len() - 1];
            assert_eq!(
                Aegis::<P>::open(key, nonce, &shifted_aad, &ct[1..], &tag, &mut short_dec),
                Err(Error::BadTag)
            );
            assert!(short_dec.iter().all(|&b| b == 0));
        }

        p1.fill(0x5a);
        p2.fill(0x5a);
        assert_eq!(
            Aegis::<P>::open_slices(
                key,
                nonce,
                &[&aad[..am], &aad[am..]],
                &[&c1, &c2],
                &bad,
                &mut [&mut p1, &mut p2],
            ),
            Err(Error::BadTag)
        );
        assert!(p1.iter().all(|&b| b == 0) && p2.iter().all(|&b| b == 0));

        let mk = AegisMacKey::<P>::new(key, nonce).expect("mac key");
        let mut st = mk.start().expect("mac start");
        st.update_slices(&[&pt[..mm], &[], &pt[mm..]])
            .expect("mac upd");
        let mac: Vec<u8> = if use_tag256 {
            let m_one = AegisMac::<P>::mac_256(key, nonce, pt).expect("mac256");
            let m_prep = mk.mac_256(pt).expect("prep256");
            let m_st = st.finalize_256();
            assert_eq!(m_one, m_prep);
            assert_eq!(m_one, m_st);
            mk.verify_256(&m_one, pt).expect("ver256");
            AegisMac::<P>::verify_256(key, nonce, &m_one, pt).expect("ver256_one");
            let mut m_bad = m_one;
            m_bad[flip % 32] ^= 1;
            assert_eq!(mk.verify_256(&m_bad, pt), Err(Error::BadTag));
            m_one.to_vec()
        } else {
            let m_one = AegisMac::<P>::mac(key, nonce, pt).expect("mac128");
            let m_prep = mk.mac(pt).expect("prep128");
            let m_st = st.finalize();
            assert_eq!(m_one, m_prep);
            assert_eq!(m_one, m_st);
            mk.verify(&m_one, pt).expect("ver128");
            AegisMac::<P>::verify(key, nonce, &m_one, pt).expect("ver128_one");
            let mut m_bad = m_one;
            m_bad[flip % 16] ^= 1;
            assert_eq!(mk.verify(&m_bad, pt), Err(Error::BadTag));
            m_one.to_vec()
        };

        if idx == 0 {
            ref_ct = ct;
            ref_tag = tag;
            ref_mac = mac;
        } else {
            assert_eq!(ct, ref_ct);
            assert_eq!(tag, ref_tag);
            assert_eq!(mac, ref_mac);
        }
    }
}

fn fuzz_aes(
    tiers: &[u64],
    key: &[u8; 32],
    n12: &[u8; 12],
    aad: &[u8],
    pt: &[u8],
    flip: usize,
    misalign: usize,
) {
    let am = aad.len() / 2;
    let mm = pt.len() / 3;
    let prefix: [u8; 4] = n12[..4].try_into().expect("4");
    let mut ref_ct = Vec::new();
    let mut ref_tag = [0u8; 16];

    let mut pt_padded = vec![0u8; misalign + pt.len()];
    pt_padded[misalign..].copy_from_slice(pt);
    let pt_off = &pt_padded[misalign..];

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let prep = Aes256GcmKey::new(key).expect("aes key");
        let mut ct_padded = vec![0u8; misalign + pt.len()];
        let ct = &mut ct_padded[misalign..];
        let tag = prep.seal(n12, aad, pt_off, ct).expect("seal");

        let mut ip = pt.to_vec();
        let ip_tag = prep.seal_in_place(n12, aad, &mut ip).expect("seal_ip");
        assert_eq!(ip, ct);
        assert_eq!(ip_tag, tag);

        let mut c1 = vec![0u8; mm];
        let mut c2 = vec![0u8; pt.len() - mm];
        let sl_tag = prep
            .seal_slices(
                n12,
                &[&aad[..am], &[], &aad[am..]],
                &[&pt[..mm], &[], &pt[mm..]],
                &mut [&mut c1, &mut [], &mut c2],
            )
            .expect("seal_sl");
        assert_eq!(sl_tag, tag);
        assert_eq!([&c1[..], &c2[..]].concat(), ct);

        let mut dec = vec![0x5au8; pt.len()];
        prep.open(n12, aad, ct, &tag, &mut dec).expect("open");
        assert_eq!(dec, pt);
        prep.open_in_place(n12, aad, &mut ip, &tag)
            .expect("open_ip");
        assert_eq!(ip, pt);

        let mut p1 = vec![0x5au8; pt.len() - mm];
        let mut p2 = vec![0x5au8; mm];
        prep.open_slices(
            n12,
            &[&aad[..am], &aad[am..]],
            &[&c1, &c2],
            &tag,
            &mut [&mut p1, &mut p2],
        )
        .expect("open_sl");
        assert_eq!([&p1[..], &p2[..]].concat(), pt);

        let mut bad = tag;
        bad[flip % 16] ^= 1;
        dec.fill(0x5a);
        assert_eq!(prep.open(n12, aad, ct, &bad, &mut dec), Err(Error::BadTag));
        assert!(dec.iter().all(|&b| b == 0));

        if !ct.is_empty() {
            let mut shifted_aad = aad.to_vec();
            shifted_aad.push(ct[0]);
            let mut short_dec = vec![0x5au8; ct.len() - 1];
            assert_eq!(
                prep.open(n12, &shifted_aad, &ct[1..], &tag, &mut short_dec),
                Err(Error::BadTag)
            );
            assert!(short_dec.iter().all(|&b| b == 0));
        }

        // Session: consecutive seals advance unique nonces; invalid length leaves counter intact.
        let mut sess = Aes256GcmSession::new(&prep, prefix).expect("session");
        let mut s_ct = vec![0u8; pt.len()];
        let (s_tag, s_nonce) = sess.seal(aad, pt, &mut s_ct).expect("sess seal");
        prep.open(&s_nonce, aad, &s_ct, &s_tag, &mut dec)
            .expect("sess open");
        assert_eq!(dec, pt);

        if !pt.is_empty() {
            let mut short = vec![0u8; pt.len() - 1];
            assert_eq!(sess.seal(aad, pt, &mut short), Err(Error::InvalidInput));
        }

        let mut s_ct2 = vec![0u8; pt.len()];
        let (s_tag2, s_nonce2) = sess.seal(aad, pt, &mut s_ct2).expect("sess seal2");
        assert_ne!(s_nonce2, s_nonce);
        assert_eq!(&s_nonce2[..4], &prefix);
        assert_eq!(&s_nonce2[4..], &1u64.to_le_bytes());
        prep.open(&s_nonce2, aad, &s_ct2, &s_tag2, &mut dec)
            .expect("sess open2");
        assert_eq!(dec, pt);

        if idx == 0 {
            ref_ct = ct.to_vec();
            ref_tag = tag;
        } else {
            assert_eq!(ct, ref_ct.as_slice());
            assert_eq!(tag, ref_tag);
        }
    }
}

fn fuzz_chacha(tiers: &[u64], key: &[u8; 32], n12: &[u8; 12], aad: &[u8], pt: &[u8], flip: usize) {
    let am = aad.len() / 2;
    let mm = pt.len() / 3;
    let mut ref_ct = Vec::new();
    let mut ref_tag = [0u8; 16];

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut ct = vec![0u8; pt.len()];
        let tag = ChaCha20Poly1305::seal(key, n12, aad, pt, &mut ct).expect("chacha seal");
        let mut ip = pt.to_vec();
        let ip_tag = ChaCha20Poly1305::seal_in_place(key, n12, aad, &mut ip).expect("ip");
        assert_eq!(ip, ct);
        assert_eq!(ip_tag, tag);

        let mut c1 = vec![0u8; mm];
        let mut c2 = vec![0u8; pt.len() - mm];
        let sl_tag = ChaCha20Poly1305::seal_slices(
            key,
            n12,
            &[&aad[..am], &[], &aad[am..]],
            &[&pt[..mm], &[], &pt[mm..]],
            &mut [&mut c1, &mut [], &mut c2],
        )
        .expect("sl");
        assert_eq!(sl_tag, tag);
        assert_eq!([&c1[..], &c2[..]].concat(), ct);

        let mut dec = vec![0x5au8; pt.len()];
        ChaCha20Poly1305::open(key, n12, aad, &ct, &tag, &mut dec).expect("open");
        assert_eq!(dec, pt);
        ChaCha20Poly1305::open_in_place(key, n12, aad, &mut ip, &tag).expect("open_ip");
        assert_eq!(ip, pt);

        let mut p1 = vec![0x5au8; pt.len() - mm];
        let mut p2 = vec![0x5au8; mm];
        ChaCha20Poly1305::open_slices(
            key,
            n12,
            &[&aad[..am], &aad[am..]],
            &[&c1, &c2],
            &tag,
            &mut [&mut p1, &mut p2],
        )
        .expect("open_sl");
        assert_eq!([&p1[..], &p2[..]].concat(), pt);

        let mut bad = tag;
        bad[flip % 16] ^= 1;
        dec.fill(0x5a);
        assert_eq!(
            ChaCha20Poly1305::open(key, n12, aad, &ct, &bad, &mut dec),
            Err(Error::BadTag)
        );
        assert!(dec.iter().all(|&b| b == 0));

        if !ct.is_empty() {
            let mut shifted_aad = aad.to_vec();
            shifted_aad.push(ct[0]);
            let mut short_dec = vec![0x5au8; ct.len() - 1];
            assert_eq!(
                ChaCha20Poly1305::open(key, n12, &shifted_aad, &ct[1..], &tag, &mut short_dec),
                Err(Error::BadTag)
            );
            assert!(short_dec.iter().all(|&b| b == 0));
        }

        if idx == 0 {
            ref_ct = ct;
            ref_tag = tag;
        } else {
            assert_eq!(ct, ref_ct);
            assert_eq!(tag, ref_tag);
        }
    }
}

fn fuzz_xchacha(tiers: &[u64], key: &[u8; 32], n24: &[u8; 24], aad: &[u8], pt: &[u8], flip: usize) {
    let am = aad.len() / 2;
    let mm = pt.len() / 3;
    let mut ref_ct = Vec::new();
    let mut ref_tag = [0u8; 16];

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut ct = vec![0u8; pt.len()];
        let tag = XChaCha20Poly1305::seal(key, n24, aad, pt, &mut ct).expect("xchacha seal");
        let mut ip = pt.to_vec();
        let ip_tag = XChaCha20Poly1305::seal_in_place(key, n24, aad, &mut ip).expect("ip");
        assert_eq!(ip, ct);
        assert_eq!(ip_tag, tag);

        let mut c1 = vec![0u8; mm];
        let mut c2 = vec![0u8; pt.len() - mm];
        let sl_tag = XChaCha20Poly1305::seal_slices(
            key,
            n24,
            &[&aad[..am], &aad[am..]],
            &[&pt[..mm], &pt[mm..]],
            &mut [&mut c1, &mut c2],
        )
        .expect("sl");
        assert_eq!(sl_tag, tag);
        assert_eq!([&c1[..], &c2[..]].concat(), ct);

        let mut dec = vec![0x5au8; pt.len()];
        XChaCha20Poly1305::open(key, n24, aad, &ct, &tag, &mut dec).expect("open");
        assert_eq!(dec, pt);
        XChaCha20Poly1305::open_in_place(key, n24, aad, &mut ip, &tag).expect("open_ip");
        assert_eq!(ip, pt);

        let mut bad = tag;
        bad[flip % 16] ^= 1;
        dec.fill(0x5a);
        assert_eq!(
            XChaCha20Poly1305::open(key, n24, aad, &ct, &bad, &mut dec),
            Err(Error::BadTag)
        );
        assert!(dec.iter().all(|&b| b == 0));

        if idx == 0 {
            ref_ct = ct;
            ref_tag = tag;
        } else {
            assert_eq!(ct, ref_ct);
            assert_eq!(tag, ref_tag);
        }
    }
}

fn fuzz_stream(tiers: &[u64], inp: &AeadInput, n24: &[u8; 24]) {
    let key = &inp.key;
    let aad = inp.aad.as_slice();
    let pt = inp.pt.as_slice();
    let flip = usize::from(inp.flip_idx);
    let raw_hdr = &inp.raw_hdr;
    let raw_frame = inp.raw_frame.as_slice();
    let s1 = pt.len() / 3;
    let s2 = (2 * pt.len()) / 3;
    let chunks = [
        (StreamTag::Message, &pt[..s1]),
        (StreamTag::Rekey, &pt[s1..s2]),
        (StreamTag::Message, &pt[s1..s2]),
        (StreamTag::Final, &pt[s2..]),
    ];

    let mut ref_wire: Vec<Vec<u8>> = Vec::new();
    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);

        // Raw untrusted header and frame bytes must never panic and must zeroize output on reject.
        let mut raw_pull = StreamPull::new(raw_hdr, key).expect("raw pull init");
        let out_len = raw_frame.len().saturating_sub(STREAM_ABYTES);
        let mut raw_out = vec![0x5au8; out_len];
        if raw_pull.pull(aad, raw_frame, &mut raw_out).is_err() {
            assert!(raw_out.iter().all(|&b| b == 0));
        }

        let (mut push, hdr) = StreamPush::new(key, n24).expect("push init");
        let mut pull = StreamPull::new(&hdr, key).expect("pull init");
        let mut wires = Vec::with_capacity(chunks.len());

        for &(tag, msg) in &chunks {
            let mut wire = vec![0u8; msg.len() + STREAM_ABYTES];
            push.push(tag, aad, msg, &mut wire).expect("push");

            // Bad chunk must zeroize output without advancing stream state.
            let mut bad_wire = wire.clone();
            let bw_len = bad_wire.len();
            bad_wire[flip % bw_len] ^= 1;
            let mut out = vec![0x5au8; msg.len()];
            assert_eq!(pull.pull(aad, &bad_wire, &mut out), Err(Error::BadTag));
            assert!(out.iter().all(|&b| b == 0));

            let got_tag = pull.pull(aad, &wire, &mut out).expect("pull");
            assert_eq!(got_tag, tag);
            assert_eq!(out, msg);
            wires.push(wire);
        }

        let mut extra = [0u8; STREAM_ABYTES];
        assert_eq!(
            push.push(StreamTag::Message, aad, &[], &mut extra),
            Err(Error::InvalidInput)
        );
        assert_eq!(pull.pull(aad, &extra, &mut []), Err(Error::InvalidInput));

        if idx == 0 {
            ref_wire = wires;
        } else {
            assert_eq!(wires, ref_wire);
        }
    }
}

fuzz_target!(|inp: AeadInput| {
    if inp.aad.len() > 2048 || inp.pt.len() > 8192 || inp.raw_frame.len() > 2048 {
        return;
    }
    let _reset = CapResetGuard;
    let tiers = active_tiers();
    let flip = usize::from(inp.flip_idx);
    let misalign = usize::from(inp.misalign % 16);
    let n12: [u8; 12] = inp.nonce[..12].try_into().expect("12");
    let n24: [u8; 24] = inp.nonce[..24].try_into().expect("24");

    match inp.variant % 10 {
        0 => fuzz_aes(&tiers, &inp.key, &n12, &inp.aad, &inp.pt, flip, misalign),
        1 => fuzz_chacha(&tiers, &inp.key, &n12, &inp.aad, &inp.pt, flip),
        2 => fuzz_xchacha(&tiers, &inp.key, &n24, &inp.aad, &inp.pt, flip),
        3 => fuzz_aegis::<Aegis128LParams>(&tiers, &inp, 16, false),
        4 => fuzz_aegis::<Aegis128X2Params>(&tiers, &inp, 16, false),
        5 => fuzz_aegis::<Aegis128X4Params>(&tiers, &inp, 16, false),
        6 => fuzz_aegis::<Aegis256Params>(&tiers, &inp, 32, true),
        7 => fuzz_aegis::<Aegis256X2Params>(&tiers, &inp, 32, true),
        8 => fuzz_aegis::<Aegis256X4Params>(&tiers, &inp, 32, true),
        _ => fuzz_stream(&tiers, &inp, &n24),
    }
});
