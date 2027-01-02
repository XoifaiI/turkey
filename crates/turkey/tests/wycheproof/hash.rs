use turkey::Error;
use turkey::blake3::{BLAKE3_KEY_BYTES, BLAKE3_OUT_BYTES, Blake3};
use turkey::keccak::{Sha3_256, Sha3_512, Shake128, Shake256};
use turkey::sha2::{
    HKDF_SHA256_MAX_OKM, HKDF_SHA512_MAX_OKM, HmacSha256, HmacSha256Key, HmacSha512, HmacSha512Key,
    SHA256_BYTES, SHA512_BYTES, Sha256, Sha512, hkdf_sha256, hkdf_sha256_expand,
    hkdf_sha256_extract, hkdf_sha512, hkdf_sha512_expand, hkdf_sha512_extract,
};

use super::format::{
    Expect, OP_BLAKE3, OP_HKDF_SHA256, OP_HKDF_SHA512, OP_HMAC_SHA256, OP_HMAC_SHA512, OP_SHA3_256,
    OP_SHA3_512, OP_SHA256, OP_SHA512, OP_SHAKE128, OP_SHAKE256, Stats, VecRecord,
};

pub fn dispatch(rec: &VecRecord<'_>, stats: &mut Stats) -> bool {
    match rec.op {
        OP_SHA256 => run_sha256(rec, stats),
        OP_SHA512 => run_sha512(rec, stats),
        OP_SHA3_256 => run_sha3_256(rec, stats),
        OP_SHA3_512 => run_sha3_512(rec, stats),
        OP_SHAKE128 => run_shake128(rec, stats),
        OP_SHAKE256 => run_shake256(rec, stats),
        OP_HMAC_SHA256 => run_hmac_sha256(rec, stats),
        OP_HMAC_SHA512 => run_hmac_sha512(rec, stats),
        OP_HKDF_SHA256 => run_hkdf_sha256(rec, stats),
        OP_HKDF_SHA512 => run_hkdf_sha512(rec, stats),
        OP_BLAKE3 => run_blake3(rec, stats),
        _ => return false,
    }
    true
}

fn run_sha256(rec: &VecRecord<'_>, stats: &mut Stats) {
    let msg = rec.field(0);
    let exp = rec.field(1);
    let Ok(got) = Sha256::digest(msg) else {
        stats.fail("sha256", rec.tc_id, "digest failed");
        return;
    };
    let Ok(mut h) = Sha256::new() else {
        stats.fail("sha256", rec.tc_id, "new failed");
        return;
    };
    let split = msg.len() / 3;
    if h.update(&msg[..split]).is_err() || h.update(&msg[split..]).is_err() {
        stats.fail("sha256", rec.tc_id, "streaming update failed");
        return;
    }
    let st = h.finalize();
    if &got[..] != exp || &st[..] != exp {
        stats.fail("sha256", rec.tc_id, "digest mismatch");
        return;
    }
    stats.pass();
}

fn run_sha512(rec: &VecRecord<'_>, stats: &mut Stats) {
    let msg = rec.field(0);
    let exp = rec.field(1);
    let Ok(got) = Sha512::digest(msg) else {
        stats.fail("sha512", rec.tc_id, "digest failed");
        return;
    };
    let Ok(mut h) = Sha512::new() else {
        stats.fail("sha512", rec.tc_id, "new failed");
        return;
    };
    let split = msg.len() / 3;
    if h.update(&msg[..split]).is_err() || h.update(&msg[split..]).is_err() {
        stats.fail("sha512", rec.tc_id, "streaming update failed");
        return;
    }
    let st = h.finalize();
    if &got[..] != exp || &st[..] != exp {
        stats.fail("sha512", rec.tc_id, "digest mismatch");
        return;
    }
    stats.pass();
}

fn run_sha3_256(rec: &VecRecord<'_>, stats: &mut Stats) {
    let msg = rec.field(0);
    let exp = rec.field(1);
    let Ok(got) = Sha3_256::digest(msg) else {
        stats.fail("sha3_256", rec.tc_id, "digest failed");
        return;
    };
    let Ok(mut h) = Sha3_256::new() else {
        stats.fail("sha3_256", rec.tc_id, "new failed");
        return;
    };
    let split = msg.len() / 2;
    h.update(&msg[..split]);
    h.update(&msg[split..]);
    let st = h.finalize();
    if &got[..] != exp || &st[..] != exp {
        stats.fail("sha3_256", rec.tc_id, "digest mismatch");
        return;
    }
    stats.pass();
}

fn run_sha3_512(rec: &VecRecord<'_>, stats: &mut Stats) {
    let msg = rec.field(0);
    let exp = rec.field(1);
    let Ok(got) = Sha3_512::digest(msg) else {
        stats.fail("sha3_512", rec.tc_id, "digest failed");
        return;
    };
    let Ok(mut h) = Sha3_512::new() else {
        stats.fail("sha3_512", rec.tc_id, "new failed");
        return;
    };
    let split = msg.len() / 2;
    h.update(&msg[..split]);
    h.update(&msg[split..]);
    let st = h.finalize();
    if &got[..] != exp || &st[..] != exp {
        stats.fail("sha3_512", rec.tc_id, "digest mismatch");
        return;
    }
    stats.pass();
}

fn run_shake128(rec: &VecRecord<'_>, stats: &mut Stats) {
    let msg = rec.field(0);
    let exp = rec.field(1);
    let mut one = vec![0u8; exp.len()];
    if Shake128::squeeze(msg, &mut one).is_err() {
        stats.fail("shake128", rec.tc_id, "squeeze failed");
        return;
    }
    let Ok(mut h) = Shake128::new() else {
        stats.fail("shake128", rec.tc_id, "new failed");
        return;
    };
    let in_split = msg.len() / 3;
    h.update(&msg[..in_split]);
    h.update(&msg[in_split..]);
    let mut reader = h.finalize_xof();
    let mut stream = vec![0u8; exp.len()];
    let out_split = exp.len() / 2;
    reader.read(&mut stream[..out_split]);
    reader.read(&mut stream[out_split..]);
    if one != exp || stream != exp {
        stats.fail("shake128", rec.tc_id, "output mismatch");
        return;
    }
    stats.pass();
}

fn run_shake256(rec: &VecRecord<'_>, stats: &mut Stats) {
    let msg = rec.field(0);
    let exp = rec.field(1);
    let mut one = vec![0u8; exp.len()];
    if Shake256::squeeze(msg, &mut one).is_err() {
        stats.fail("shake256", rec.tc_id, "squeeze failed");
        return;
    }
    let Ok(mut h) = Shake256::new() else {
        stats.fail("shake256", rec.tc_id, "new failed");
        return;
    };
    let in_split = msg.len() / 3;
    h.update(&msg[..in_split]);
    h.update(&msg[in_split..]);
    let mut reader = h.finalize_xof();
    let mut stream = vec![0u8; exp.len()];
    let out_split = exp.len() / 2;
    reader.read(&mut stream[..out_split]);
    reader.read(&mut stream[out_split..]);
    if one != exp || stream != exp {
        stats.fail("shake256", rec.tc_id, "output mismatch");
        return;
    }
    stats.pass();
}

fn run_hmac_sha256(rec: &VecRecord<'_>, stats: &mut Stats) {
    let key = rec.field(0);
    let msg = rec.field(1);
    let tag = rec.field(2);
    if tag.len() > SHA256_BYTES {
        stats.fail("hmac_sha256", rec.tc_id, "tag exceeds 32 bytes");
        return;
    }

    let Ok(mac_raw) = HmacSha256::mac(key, msg) else {
        stats.fail("hmac_sha256", rec.tc_id, "mac failed");
        return;
    };
    let Ok(prepared) = HmacSha256Key::new(key) else {
        stats.fail("hmac_sha256", rec.tc_id, "key init failed");
        return;
    };
    let Ok(mac_prep) = prepared.mac(msg) else {
        stats.fail("hmac_sha256", rec.tc_id, "prepared mac failed");
        return;
    };
    let Ok(mut st) = prepared.start() else {
        stats.fail("hmac_sha256", rec.tc_id, "stream start failed");
        return;
    };
    let split = msg.len() / 2;
    if st.update(&msg[..split]).is_err() || st.update(&msg[split..]).is_err() {
        stats.fail("hmac_sha256", rec.tc_id, "stream update failed");
        return;
    }
    let mac_stream = st.finalize();
    if mac_raw != mac_prep || mac_raw != mac_stream {
        stats.fail(
            "hmac_sha256",
            rec.tc_id,
            "raw/prepared/streaming disagreement",
        );
        return;
    }

    let matched = &mac_raw[..tag.len()] == tag;
    if let Ok(tag_arr) = <&[u8; SHA256_BYTES]>::try_from(tag) {
        let ver_ok = HmacSha256::verify(key, tag_arr, msg).is_ok();
        if ver_ok != matched {
            stats.fail(
                "hmac_sha256",
                rec.tc_id,
                "verify disagreed with byte compare",
            );
            return;
        }
    }

    match rec.expect {
        Expect::Valid if !matched => {
            stats.fail("hmac_sha256", rec.tc_id, "valid tag mismatch");
            return;
        }
        Expect::Invalid if matched => {
            stats.fail("hmac_sha256", rec.tc_id, "invalid tag matched");
            return;
        }
        _ => {}
    }
    stats.pass();
}

fn run_hmac_sha512(rec: &VecRecord<'_>, stats: &mut Stats) {
    let key = rec.field(0);
    let msg = rec.field(1);
    let tag = rec.field(2);
    if tag.len() > SHA512_BYTES {
        stats.fail("hmac_sha512", rec.tc_id, "tag exceeds 64 bytes");
        return;
    }

    let Ok(mac_raw) = HmacSha512::mac(key, msg) else {
        stats.fail("hmac_sha512", rec.tc_id, "mac failed");
        return;
    };
    let Ok(prepared) = HmacSha512Key::new(key) else {
        stats.fail("hmac_sha512", rec.tc_id, "key init failed");
        return;
    };
    let Ok(mac_prep) = prepared.mac(msg) else {
        stats.fail("hmac_sha512", rec.tc_id, "prepared mac failed");
        return;
    };
    let Ok(mut st) = prepared.start() else {
        stats.fail("hmac_sha512", rec.tc_id, "stream start failed");
        return;
    };
    let split = msg.len() / 2;
    if st.update(&msg[..split]).is_err() || st.update(&msg[split..]).is_err() {
        stats.fail("hmac_sha512", rec.tc_id, "stream update failed");
        return;
    }
    let mac_stream = st.finalize();
    if mac_raw != mac_prep || mac_raw != mac_stream {
        stats.fail(
            "hmac_sha512",
            rec.tc_id,
            "raw/prepared/streaming disagreement",
        );
        return;
    }

    let matched = &mac_raw[..tag.len()] == tag;
    if let Ok(tag_arr) = <&[u8; SHA512_BYTES]>::try_from(tag) {
        let ver_ok = HmacSha512::verify(key, tag_arr, msg).is_ok();
        if ver_ok != matched {
            stats.fail(
                "hmac_sha512",
                rec.tc_id,
                "verify disagreed with byte compare",
            );
            return;
        }
    }

    match rec.expect {
        Expect::Valid if !matched => {
            stats.fail("hmac_sha512", rec.tc_id, "valid tag mismatch");
            return;
        }
        Expect::Invalid if matched => {
            stats.fail("hmac_sha512", rec.tc_id, "invalid tag matched");
            return;
        }
        _ => {}
    }
    stats.pass();
}

fn run_hkdf_sha256(rec: &VecRecord<'_>, stats: &mut Stats) {
    let ikm = rec.field(0);
    let salt = rec.field(1);
    let info = rec.field(2);
    let Ok(sz_bytes): Result<[u8; 4], _> = rec.field(3).try_into() else {
        stats.fail("hkdf_sha256", rec.tc_id, "bad size field");
        return;
    };
    let out_len = u32::from_le_bytes(sz_bytes) as usize;
    let exp_okm = rec.field(4);

    if out_len > HKDF_SHA256_MAX_OKM {
        let mut oversized = vec![0x5au8; HKDF_SHA256_MAX_OKM + 1];
        let rc = hkdf_sha256(salt, ikm, info, &mut oversized);
        if rec.expect == Expect::Valid
            || rc != Err(Error::InvalidInput)
            || oversized.iter().any(|&b| b != 0)
        {
            stats.fail("hkdf_sha256", rec.tc_id, "oversized OKM not rejected/wiped");
            return;
        }
        stats.pass();
        return;
    }

    let mut okm = vec![0x5au8; out_len];
    let rc = hkdf_sha256(salt, ikm, info, &mut okm);
    let Ok(prk) = hkdf_sha256_extract(salt, ikm) else {
        stats.fail("hkdf_sha256", rec.tc_id, "extract failed");
        return;
    };
    let mut okm2 = vec![0x5au8; out_len];
    let rc2 = hkdf_sha256_expand(&prk, info, &mut okm2);

    match rec.expect {
        Expect::Valid => {
            if rc.is_err() || rc2.is_err() || okm != exp_okm || okm2 != exp_okm {
                stats.fail("hkdf_sha256", rec.tc_id, "okm mismatch");
                return;
            }
        }
        Expect::Invalid => {
            if rc.is_ok() && okm == exp_okm {
                stats.fail("hkdf_sha256", rec.tc_id, "invalid hkdf matched");
                return;
            }
        }
        Expect::Acceptable => {}
    }
    stats.pass();
}

fn run_hkdf_sha512(rec: &VecRecord<'_>, stats: &mut Stats) {
    let ikm = rec.field(0);
    let salt = rec.field(1);
    let info = rec.field(2);
    let Ok(sz_bytes): Result<[u8; 4], _> = rec.field(3).try_into() else {
        stats.fail("hkdf_sha512", rec.tc_id, "bad size field");
        return;
    };
    let out_len = u32::from_le_bytes(sz_bytes) as usize;
    let exp_okm = rec.field(4);

    if out_len > HKDF_SHA512_MAX_OKM {
        let mut oversized = vec![0x5au8; HKDF_SHA512_MAX_OKM + 1];
        let rc = hkdf_sha512(salt, ikm, info, &mut oversized);
        if rec.expect == Expect::Valid
            || rc != Err(Error::InvalidInput)
            || oversized.iter().any(|&b| b != 0)
        {
            stats.fail("hkdf_sha512", rec.tc_id, "oversized OKM not rejected/wiped");
            return;
        }
        stats.pass();
        return;
    }

    let mut okm = vec![0x5au8; out_len];
    let rc = hkdf_sha512(salt, ikm, info, &mut okm);
    let Ok(prk) = hkdf_sha512_extract(salt, ikm) else {
        stats.fail("hkdf_sha512", rec.tc_id, "extract failed");
        return;
    };
    let mut okm2 = vec![0x5au8; out_len];
    let rc2 = hkdf_sha512_expand(&prk, info, &mut okm2);

    match rec.expect {
        Expect::Valid => {
            if rc.is_err() || rc2.is_err() || okm != exp_okm || okm2 != exp_okm {
                stats.fail("hkdf_sha512", rec.tc_id, "okm mismatch");
                return;
            }
        }
        Expect::Invalid => {
            if rc.is_ok() && okm == exp_okm {
                stats.fail("hkdf_sha512", rec.tc_id, "invalid hkdf matched");
                return;
            }
        }
        Expect::Acceptable => {}
    }
    stats.pass();
}

fn run_blake3(rec: &VecRecord<'_>, stats: &mut Stats) {
    let input_len = rec.tc_id as usize;
    let key = rec.field(0);
    let context = rec.field(1);
    let exp_hash = rec.field(2);
    let exp_keyed = rec.field(3);
    let exp_derive = rec.field(4);

    let Ok(key_arr): Result<&[u8; BLAKE3_KEY_BYTES], _> = key.try_into() else {
        stats.fail("blake3", rec.tc_id, "bad key length");
        return;
    };

    let msg: Vec<u8> = (0..input_len).map(|i| (i % 251) as u8).collect();

    let Ok(dig) = Blake3::digest(&msg) else {
        stats.fail("blake3", rec.tc_id, "digest failed");
        return;
    };
    let mut xof = vec![0u8; exp_hash.len()];
    if Blake3::xof(&msg, &mut xof).is_err() {
        stats.fail("blake3", rec.tc_id, "xof failed");
        return;
    }
    let Ok(mut h) = Blake3::new() else {
        stats.fail("blake3", rec.tc_id, "new failed");
        return;
    };
    let steps = [1usize, 63, 64, 1024, 2049, 4096];
    let mut off = 0usize;
    let mut si = 0usize;
    while off < msg.len() {
        let take = steps[si % steps.len()].min(msg.len() - off);
        if h.update(&msg[off..off + take]).is_err() {
            stats.fail("blake3", rec.tc_id, "stream update failed");
            return;
        }
        off += take;
        si += 1;
    }
    let mut st_xof = vec![0u8; exp_hash.len()];
    let mut seek_buf = vec![0u8; exp_hash.len().saturating_sub(37)];
    if h.finalize_xof(&mut st_xof, 0).is_err() || h.finalize_xof(&mut seek_buf, 37).is_err() {
        stats.fail("blake3", rec.tc_id, "finalize_xof failed");
        return;
    }
    if dig != exp_hash[..BLAKE3_OUT_BYTES]
        || xof != exp_hash
        || h.finalize() != exp_hash[..BLAKE3_OUT_BYTES]
        || st_xof != exp_hash
        || seek_buf != exp_hash[37.min(exp_hash.len())..]
    {
        stats.fail("blake3", rec.tc_id, "plain hash/xof mismatch");
        return;
    }

    let Ok(k_dig) = Blake3::keyed_hash(key_arr, &msg) else {
        stats.fail("blake3", rec.tc_id, "keyed_hash failed");
        return;
    };
    let Ok(mut kh) = Blake3::new_keyed(key_arr) else {
        stats.fail("blake3", rec.tc_id, "new_keyed failed");
        return;
    };
    let split = msg.len() / 2;
    let mut k_xof = vec![0u8; exp_keyed.len()];
    if kh.update(&msg[..split]).is_err()
        || kh.update(&msg[split..]).is_err()
        || kh.finalize_xof(&mut k_xof, 0).is_err()
    {
        stats.fail("blake3", rec.tc_id, "keyed stream failed");
        return;
    }
    if k_dig != exp_keyed[..BLAKE3_OUT_BYTES]
        || k_xof != exp_keyed
        || Blake3::keyed_verify(key_arr, &k_dig, &msg).is_err()
    {
        stats.fail("blake3", rec.tc_id, "keyed hash/verify mismatch");
        return;
    }

    let mut d_one = vec![0u8; exp_derive.len()];
    if Blake3::derive_key(context, &msg, &mut d_one).is_err() {
        stats.fail("blake3", rec.tc_id, "derive_key failed");
        return;
    }
    let Ok(mut dh) = Blake3::new_derive_key(context) else {
        stats.fail("blake3", rec.tc_id, "new_derive_key failed");
        return;
    };
    let mut d_stream = vec![0u8; exp_derive.len()];
    if dh.update(&msg).is_err() || dh.finalize_xof(&mut d_stream, 0).is_err() {
        stats.fail("blake3", rec.tc_id, "derive_key stream failed");
        return;
    }
    if d_one != exp_derive || d_stream != exp_derive {
        stats.fail("blake3", rec.tc_id, "derive_key mismatch");
        return;
    }

    stats.pass();
}
