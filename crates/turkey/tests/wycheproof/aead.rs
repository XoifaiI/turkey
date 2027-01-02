use turkey::Error;
use turkey::aegis::{
    Aegis, Aegis128LParams, Aegis128X2Params, Aegis128X4Params, Aegis256Params, Aegis256X2Params,
    Aegis256X4Params, AegisMac, AegisMacKey, AegisParams, TAG128_BYTES, TAG256_BYTES,
};
use turkey::aes::{AES256GCM_KEY_BYTES, AES256GCM_NONCE_BYTES, AES256GCM_TAG_BYTES, Aes256GcmKey};
use turkey::chacha::{
    CHACHA20POLY1305_KEY_BYTES, CHACHA20POLY1305_NONCE_BYTES, CHACHA20POLY1305_TAG_BYTES,
    ChaCha20Poly1305, XCHACHA20POLY1305_NONCE_BYTES, XChaCha20Poly1305,
};

use super::format::{
    Expect, OP_AEGIS_MAC, OP_AEGIS128L, OP_AEGIS128X2, OP_AEGIS128X4, OP_AEGIS256, OP_AEGIS256X2,
    OP_AEGIS256X4, OP_AES256GCM, OP_CHACHA20POLY1305, OP_XCHACHA20POLY1305, Stats, VecRecord,
};

pub fn dispatch(rec: &VecRecord<'_>, stats: &mut Stats) -> bool {
    match rec.op {
        OP_AES256GCM => run_aes256gcm(rec, stats),
        OP_AEGIS128L => run_aegis::<Aegis128LParams>("aegis128l", rec, stats),
        OP_AEGIS128X2 => run_aegis::<Aegis128X2Params>("aegis128x2", rec, stats),
        OP_AEGIS128X4 => run_aegis::<Aegis128X4Params>("aegis128x4", rec, stats),
        OP_AEGIS256 => run_aegis::<Aegis256Params>("aegis256", rec, stats),
        OP_AEGIS256X2 => run_aegis::<Aegis256X2Params>("aegis256x2", rec, stats),
        OP_AEGIS256X4 => run_aegis::<Aegis256X4Params>("aegis256x4", rec, stats),
        OP_AEGIS_MAC => run_aegis_mac(rec, stats),
        OP_CHACHA20POLY1305 => run_chacha(rec, stats),
        OP_XCHACHA20POLY1305 => run_xchacha(rec, stats),
        _ => return false,
    }
    true
}

fn run_aes256gcm(rec: &VecRecord<'_>, stats: &mut Stats) {
    let key = rec.field(0);
    let iv = rec.field(1);
    let aad = rec.field(2);
    let msg = rec.field(3);
    let ct = rec.field(4);
    let tag = rec.field(5);

    let (Ok(key_arr), Ok(iv_arr), Ok(tag_arr)) = (
        <&[u8; AES256GCM_KEY_BYTES]>::try_from(key),
        <&[u8; AES256GCM_NONCE_BYTES]>::try_from(iv),
        <&[u8; AES256GCM_TAG_BYTES]>::try_from(tag),
    ) else {
        if rec.expect == Expect::Valid {
            stats.fail("aes256gcm", rec.tc_id, "valid vector has non-standard size");
        } else {
            stats.pass();
        }
        return;
    };

    let Ok(prepared) = Aes256GcmKey::new(key_arr) else {
        stats.fail("aes256gcm", rec.tc_id, "key init failed");
        return;
    };

    let mut pt_out = vec![0x5au8; ct.len()];
    let open_rc = prepared.open(iv_arr, aad, ct, tag_arr, &mut pt_out);
    let mut ip_buf = ct.to_vec();
    let ip_rc = prepared.open_in_place(iv_arr, aad, &mut ip_buf, tag_arr);

    match rec.expect {
        Expect::Valid => {
            if open_rc.is_err() || ip_rc.is_err() || pt_out != msg || ip_buf != msg {
                stats.fail("aes256gcm", rec.tc_id, "valid decrypt failed or mismatched");
                return;
            }
            let mut got_ct = vec![0u8; msg.len()];
            let Ok(got_tag) = prepared.seal(iv_arr, aad, msg, &mut got_ct) else {
                stats.fail("aes256gcm", rec.tc_id, "seal failed");
                return;
            };
            if got_ct != ct || got_tag != *tag_arr {
                stats.fail("aes256gcm", rec.tc_id, "seal ct/tag mismatch");
                return;
            }
            let mut ip_seal = msg.to_vec();
            let Ok(ip_tag) = prepared.seal_in_place(iv_arr, aad, &mut ip_seal) else {
                stats.fail("aes256gcm", rec.tc_id, "seal_in_place failed");
                return;
            };
            if ip_seal != ct || ip_tag != *tag_arr {
                stats.fail("aes256gcm", rec.tc_id, "seal_in_place mismatch");
                return;
            }
            let aad_mid = aad.len() / 2;
            let msg_mid = msg.len() / 3;
            let mut c1 = vec![0u8; msg_mid];
            let mut c2 = vec![0u8; msg.len() - msg_mid];
            let Ok(s_tag) = prepared.seal_slices(
                iv_arr,
                &[&aad[..aad_mid], &aad[aad_mid..]],
                &[&msg[..msg_mid], &msg[msg_mid..]],
                &mut [&mut c1, &mut c2],
            ) else {
                stats.fail("aes256gcm", rec.tc_id, "seal_slices failed");
                return;
            };
            if s_tag != *tag_arr || [&c1[..], &c2[..]].concat() != ct {
                stats.fail("aes256gcm", rec.tc_id, "seal_slices mismatch");
                return;
            }
            let mut p1 = vec![0x5au8; msg.len() - msg_mid];
            let mut p2 = vec![0x5au8; msg_mid];
            if prepared
                .open_slices(
                    iv_arr,
                    &[&aad[..aad_mid], &aad[aad_mid..]],
                    &[&c1, &c2],
                    tag_arr,
                    &mut [&mut p1, &mut p2],
                )
                .is_err()
                || [&p1[..], &p2[..]].concat() != msg
            {
                stats.fail("aes256gcm", rec.tc_id, "open_slices mismatch");
                return;
            }
        }
        Expect::Invalid => {
            if open_rc != Err(Error::BadTag) || ip_rc != Err(Error::BadTag) {
                stats.fail("aes256gcm", rec.tc_id, "invalid tag/ct accepted");
                return;
            }
            if pt_out.iter().any(|&b| b != 0) || ip_buf.iter().any(|&b| b != 0) {
                stats.fail("aes256gcm", rec.tc_id, "failed open did not zeroize output");
                return;
            }
        }
        Expect::Acceptable => {
            if open_rc.is_ok() && pt_out != msg {
                stats.fail("aes256gcm", rec.tc_id, "acceptable open plaintext mismatch");
                return;
            }
            if open_rc.is_err() && pt_out.iter().any(|&b| b != 0) {
                stats.fail(
                    "aes256gcm",
                    rec.tc_id,
                    "failed acceptable open did not wipe",
                );
                return;
            }
        }
    }
    stats.pass();
}

fn run_aegis<P: AegisParams>(name: &str, rec: &VecRecord<'_>, stats: &mut Stats) {
    let key = rec.field(0);
    let nonce = rec.field(1);
    let aad = rec.field(2);
    let msg = rec.field(3);
    let ct = rec.field(4);
    let tag = rec.field(5);

    if key.len() != P::KEY_BYTES
        || nonce.len() != P::NONCE_BYTES
        || (tag.len() != TAG128_BYTES && tag.len() != TAG256_BYTES)
    {
        if rec.expect == Expect::Valid {
            stats.fail(name, rec.tc_id, "valid vector has non-standard size");
        } else {
            stats.pass();
        }
        return;
    }

    let mut pt_out = vec![0x5au8; ct.len()];
    let open_rc = Aegis::<P>::open(key, nonce, aad, ct, tag, &mut pt_out);
    let mut ip_buf = ct.to_vec();
    let ip_rc = Aegis::<P>::open_in_place(key, nonce, aad, &mut ip_buf, tag);

    match rec.expect {
        Expect::Valid => {
            if open_rc.is_err() || ip_rc.is_err() || pt_out != msg || ip_buf != msg {
                stats.fail(name, rec.tc_id, "valid decrypt failed or mismatched");
                return;
            }
            let mut got_ct = vec![0u8; msg.len()];
            let mut ip_seal = msg.to_vec();
            let seal_ok = if tag.len() == TAG128_BYTES {
                let s1 = Aegis::<P>::seal(key, nonce, aad, msg, &mut got_ct);
                let s2 = Aegis::<P>::seal_in_place(key, nonce, aad, &mut ip_seal);
                matches!((s1, s2), (Ok(t1), Ok(t2)) if &t1[..] == tag && &t2[..] == tag)
            } else {
                let s1 = Aegis::<P>::seal_256(key, nonce, aad, msg, &mut got_ct);
                let s2 = Aegis::<P>::seal_in_place_256(key, nonce, aad, &mut ip_seal);
                matches!((s1, s2), (Ok(t1), Ok(t2)) if &t1[..] == tag && &t2[..] == tag)
            };
            if !seal_ok || got_ct != ct || ip_seal != ct {
                stats.fail(name, rec.tc_id, "seal ct/tag mismatch");
                return;
            }
            let am = aad.len() / 2;
            let mm = msg.len() / 3;
            let mut c1 = vec![0u8; mm];
            let mut c2 = vec![0u8; msg.len() - mm];
            let s_ok = if tag.len() == TAG128_BYTES {
                Aegis::<P>::seal_slices(
                    key,
                    nonce,
                    &[&aad[..am], &aad[am..]],
                    &[&msg[..mm], &msg[mm..]],
                    &mut [&mut c1, &mut c2],
                )
                .is_ok_and(|t| &t[..] == tag)
            } else {
                Aegis::<P>::seal_slices_256(
                    key,
                    nonce,
                    &[&aad[..am], &aad[am..]],
                    &[&msg[..mm], &msg[mm..]],
                    &mut [&mut c1, &mut c2],
                )
                .is_ok_and(|t| &t[..] == tag)
            };
            let mut p1 = vec![0x5au8; msg.len() - mm];
            let mut p2 = vec![0x5au8; mm];
            let o_ok = Aegis::<P>::open_slices(
                key,
                nonce,
                &[&aad[..am], &aad[am..]],
                &[&c1, &c2],
                tag,
                &mut [&mut p1, &mut p2],
            )
            .is_ok();
            if !s_ok
                || !o_ok
                || [&c1[..], &c2[..]].concat() != ct
                || [&p1[..], &p2[..]].concat() != msg
            {
                stats.fail(name, rec.tc_id, "seal_slices/open_slices mismatch");
                return;
            }
        }
        Expect::Invalid => {
            if open_rc != Err(Error::BadTag) || ip_rc != Err(Error::BadTag) {
                stats.fail(name, rec.tc_id, "invalid tag/ct accepted");
                return;
            }
            if pt_out.iter().any(|&b| b != 0) || ip_buf.iter().any(|&b| b != 0) {
                stats.fail(name, rec.tc_id, "failed open did not zeroize output");
                return;
            }
            let mut sp1 = vec![0x5au8; ct.len() / 2];
            let mut sp2 = vec![0x5au8; ct.len() - ct.len() / 2];
            if Aegis::<P>::open_slices(key, nonce, &[aad], &[ct], tag, &mut [&mut sp1, &mut sp2])
                != Err(Error::BadTag)
                || sp1.iter().any(|&b| b != 0)
                || sp2.iter().any(|&b| b != 0)
            {
                stats.fail(name, rec.tc_id, "failed open_slices did not reject/wipe");
                return;
            }
        }
        Expect::Acceptable => {
            if open_rc.is_ok() && pt_out != msg {
                stats.fail(name, rec.tc_id, "acceptable open plaintext mismatch");
                return;
            }
        }
    }
    stats.pass();
}

fn check_aegis_mac_variant<P: AegisParams>(name: &str, rec: &VecRecord<'_>, stats: &mut Stats) {
    let key = rec.field(0);
    let nonce = rec.field(1);
    let data = rec.field(2);
    let exp_tag = rec.field(3);

    let Ok(mk) = AegisMacKey::<P>::new(key, nonce) else {
        stats.fail(name, rec.tc_id, "mac key init failed");
        return;
    };
    let Ok(mut stream) = mk.start() else {
        stats.fail(name, rec.tc_id, "mac stream start failed");
        return;
    };
    let split = data.len() / 3;
    if stream.update(&data[..split]).is_err() || stream.update(&data[split..]).is_err() {
        stats.fail(name, rec.tc_id, "mac stream update failed");
        return;
    }

    if let Ok(tag_arr) = <&[u8; TAG128_BYTES]>::try_from(exp_tag) {
        let Ok(one) = AegisMac::<P>::mac(key, nonce, data) else {
            stats.fail(name, rec.tc_id, "one-shot mac 128 failed");
            return;
        };
        let Ok(got) = mk.mac(data) else {
            stats.fail(name, rec.tc_id, "mac 128 failed");
            return;
        };
        let st_got = stream.finalize();
        if one != *tag_arr
            || got != *tag_arr
            || st_got != *tag_arr
            || mk.verify(tag_arr, data).is_err()
            || AegisMac::<P>::verify(key, nonce, tag_arr, data).is_err()
        {
            stats.fail(name, rec.tc_id, "mac 128 mismatch");
            return;
        }
        let mut bad = *tag_arr;
        bad[0] ^= 1;
        if mk.verify(&bad, data) != Err(Error::BadTag)
            || AegisMac::<P>::verify(key, nonce, &bad, data) != Err(Error::BadTag)
        {
            stats.fail(name, rec.tc_id, "tampered mac 128 accepted");
            return;
        }
    } else if let Ok(tag_arr) = <&[u8; TAG256_BYTES]>::try_from(exp_tag) {
        let Ok(one) = AegisMac::<P>::mac_256(key, nonce, data) else {
            stats.fail(name, rec.tc_id, "one-shot mac 256 failed");
            return;
        };
        let Ok(got) = mk.mac_256(data) else {
            stats.fail(name, rec.tc_id, "mac 256 failed");
            return;
        };
        let st_got = stream.finalize_256();
        if one != *tag_arr
            || got != *tag_arr
            || st_got != *tag_arr
            || mk.verify_256(tag_arr, data).is_err()
            || AegisMac::<P>::verify_256(key, nonce, tag_arr, data).is_err()
        {
            stats.fail(name, rec.tc_id, "mac 256 mismatch");
            return;
        }
        let mut bad = *tag_arr;
        bad[31] ^= 1;
        if mk.verify_256(&bad, data) != Err(Error::BadTag)
            || AegisMac::<P>::verify_256(key, nonce, &bad, data) != Err(Error::BadTag)
        {
            stats.fail(name, rec.tc_id, "tampered mac 256 accepted");
            return;
        }
    } else {
        stats.fail(name, rec.tc_id, "unexpected AEGIS MAC tag length");
        return;
    }
    stats.pass();
}

fn run_aegis_mac(rec: &VecRecord<'_>, stats: &mut Stats) {
    match rec.flags {
        0 => check_aegis_mac_variant::<Aegis128LParams>("aegismac-128l", rec, stats),
        1 => check_aegis_mac_variant::<Aegis128X2Params>("aegismac-128x2", rec, stats),
        2 => check_aegis_mac_variant::<Aegis128X4Params>("aegismac-128x4", rec, stats),
        3 => check_aegis_mac_variant::<Aegis256Params>("aegismac-256", rec, stats),
        4 => check_aegis_mac_variant::<Aegis256X2Params>("aegismac-256x2", rec, stats),
        5 => check_aegis_mac_variant::<Aegis256X4Params>("aegismac-256x4", rec, stats),
        _ => stats.fail("aegismac", rec.tc_id, "unknown AEGIS variant id"),
    }
}

fn run_chacha(rec: &VecRecord<'_>, stats: &mut Stats) {
    let key = rec.field(0);
    let iv = rec.field(1);
    let aad = rec.field(2);
    let msg = rec.field(3);
    let ct = rec.field(4);
    let tag = rec.field(5);

    let (Ok(key_arr), Ok(iv_arr), Ok(tag_arr)) = (
        <&[u8; CHACHA20POLY1305_KEY_BYTES]>::try_from(key),
        <&[u8; CHACHA20POLY1305_NONCE_BYTES]>::try_from(iv),
        <&[u8; CHACHA20POLY1305_TAG_BYTES]>::try_from(tag),
    ) else {
        if rec.expect == Expect::Valid {
            stats.fail("chacha20poly1305", rec.tc_id, "bad lengths on valid test");
        } else {
            stats.pass();
        }
        return;
    };

    let mut pt_out = vec![0x5au8; ct.len()];
    let open_rc = ChaCha20Poly1305::open(key_arr, iv_arr, aad, ct, tag_arr, &mut pt_out);
    let mut ip_buf = ct.to_vec();
    let ip_rc = ChaCha20Poly1305::open_in_place(key_arr, iv_arr, aad, &mut ip_buf, tag_arr);

    match rec.expect {
        Expect::Valid => {
            if open_rc.is_err() || ip_rc.is_err() || pt_out != msg || ip_buf != msg {
                stats.fail("chacha20poly1305", rec.tc_id, "valid open mismatch");
                return;
            }
            let mut got_ct = vec![0u8; msg.len()];
            let Ok(got_tag) = ChaCha20Poly1305::seal(key_arr, iv_arr, aad, msg, &mut got_ct) else {
                stats.fail("chacha20poly1305", rec.tc_id, "seal failed");
                return;
            };
            let mut ip_seal = msg.to_vec();
            let Ok(ip_tag) = ChaCha20Poly1305::seal_in_place(key_arr, iv_arr, aad, &mut ip_seal)
            else {
                stats.fail("chacha20poly1305", rec.tc_id, "seal_in_place failed");
                return;
            };
            if got_ct != ct || got_tag != *tag_arr || ip_seal != ct || ip_tag != *tag_arr {
                stats.fail("chacha20poly1305", rec.tc_id, "seal mismatch");
                return;
            }
            let am = aad.len() / 2;
            let mm = msg.len() / 3;
            let mut c1 = vec![0u8; mm];
            let mut c2 = vec![0u8; msg.len() - mm];
            let Ok(s_tag) = ChaCha20Poly1305::seal_slices(
                key_arr,
                iv_arr,
                &[&aad[..am], &aad[am..]],
                &[&msg[..mm], &msg[mm..]],
                &mut [&mut c1, &mut c2],
            ) else {
                stats.fail("chacha20poly1305", rec.tc_id, "seal_slices failed");
                return;
            };
            let mut p1 = vec![0x5au8; msg.len() - mm];
            let mut p2 = vec![0x5au8; mm];
            if s_tag != *tag_arr
                || [&c1[..], &c2[..]].concat() != ct
                || ChaCha20Poly1305::open_slices(
                    key_arr,
                    iv_arr,
                    &[&aad[..am], &aad[am..]],
                    &[&c1, &c2],
                    tag_arr,
                    &mut [&mut p1, &mut p2],
                )
                .is_err()
                || [&p1[..], &p2[..]].concat() != msg
            {
                stats.fail("chacha20poly1305", rec.tc_id, "slices mismatch");
                return;
            }
        }
        Expect::Invalid => {
            if open_rc != Err(Error::BadTag) || ip_rc != Err(Error::BadTag) {
                stats.fail("chacha20poly1305", rec.tc_id, "invalid tag accepted");
                return;
            }
            if pt_out.iter().any(|&b| b != 0) || ip_buf.iter().any(|&b| b != 0) {
                stats.fail("chacha20poly1305", rec.tc_id, "failed open did not wipe");
                return;
            }
        }
        Expect::Acceptable => {
            if open_rc.is_ok() && pt_out != msg {
                stats.fail("chacha20poly1305", rec.tc_id, "acceptable open mismatch");
                return;
            }
        }
    }
    stats.pass();
}

fn run_xchacha(rec: &VecRecord<'_>, stats: &mut Stats) {
    let key = rec.field(0);
    let iv = rec.field(1);
    let aad = rec.field(2);
    let msg = rec.field(3);
    let ct = rec.field(4);
    let tag = rec.field(5);

    let (Ok(key_arr), Ok(iv_arr), Ok(tag_arr)) = (
        <&[u8; CHACHA20POLY1305_KEY_BYTES]>::try_from(key),
        <&[u8; XCHACHA20POLY1305_NONCE_BYTES]>::try_from(iv),
        <&[u8; CHACHA20POLY1305_TAG_BYTES]>::try_from(tag),
    ) else {
        if rec.expect == Expect::Valid {
            stats.fail("xchacha20poly1305", rec.tc_id, "bad lengths on valid test");
        } else {
            stats.pass();
        }
        return;
    };

    let mut pt_out = vec![0x5au8; ct.len()];
    let open_rc = XChaCha20Poly1305::open(key_arr, iv_arr, aad, ct, tag_arr, &mut pt_out);
    let mut ip_buf = ct.to_vec();
    let ip_rc = XChaCha20Poly1305::open_in_place(key_arr, iv_arr, aad, &mut ip_buf, tag_arr);

    match rec.expect {
        Expect::Valid => {
            if open_rc.is_err() || ip_rc.is_err() || pt_out != msg || ip_buf != msg {
                stats.fail("xchacha20poly1305", rec.tc_id, "valid open mismatch");
                return;
            }
            let mut got_ct = vec![0u8; msg.len()];
            let Ok(got_tag) = XChaCha20Poly1305::seal(key_arr, iv_arr, aad, msg, &mut got_ct)
            else {
                stats.fail("xchacha20poly1305", rec.tc_id, "seal failed");
                return;
            };
            let mut ip_seal = msg.to_vec();
            let Ok(ip_tag) = XChaCha20Poly1305::seal_in_place(key_arr, iv_arr, aad, &mut ip_seal)
            else {
                stats.fail("xchacha20poly1305", rec.tc_id, "seal_in_place failed");
                return;
            };
            if got_ct != ct || got_tag != *tag_arr || ip_seal != ct || ip_tag != *tag_arr {
                stats.fail("xchacha20poly1305", rec.tc_id, "seal mismatch");
                return;
            }
            let am = aad.len() / 2;
            let mm = msg.len() / 3;
            let mut c1 = vec![0u8; mm];
            let mut c2 = vec![0u8; msg.len() - mm];
            let Ok(s_tag) = XChaCha20Poly1305::seal_slices(
                key_arr,
                iv_arr,
                &[&aad[..am], &aad[am..]],
                &[&msg[..mm], &msg[mm..]],
                &mut [&mut c1, &mut c2],
            ) else {
                stats.fail("xchacha20poly1305", rec.tc_id, "seal_slices failed");
                return;
            };
            let mut p1 = vec![0x5au8; msg.len() - mm];
            let mut p2 = vec![0x5au8; mm];
            if s_tag != *tag_arr
                || [&c1[..], &c2[..]].concat() != ct
                || XChaCha20Poly1305::open_slices(
                    key_arr,
                    iv_arr,
                    &[&aad[..am], &aad[am..]],
                    &[&c1, &c2],
                    tag_arr,
                    &mut [&mut p1, &mut p2],
                )
                .is_err()
                || [&p1[..], &p2[..]].concat() != msg
            {
                stats.fail("xchacha20poly1305", rec.tc_id, "slices mismatch");
                return;
            }
        }
        Expect::Invalid => {
            if open_rc != Err(Error::BadTag) || ip_rc != Err(Error::BadTag) {
                stats.fail("xchacha20poly1305", rec.tc_id, "invalid tag accepted");
                return;
            }
            if pt_out.iter().any(|&b| b != 0) || ip_buf.iter().any(|&b| b != 0) {
                stats.fail("xchacha20poly1305", rec.tc_id, "failed open did not wipe");
                return;
            }
        }
        Expect::Acceptable => {
            if open_rc.is_ok() && pt_out != msg {
                stats.fail("xchacha20poly1305", rec.tc_id, "acceptable open mismatch");
                return;
            }
        }
    }
    stats.pass();
}
