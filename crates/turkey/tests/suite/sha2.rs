use core::fmt;
use core::hint::black_box;

use proptest::collection::vec as prop_vec;
use proptest::prelude::*;
use turkey::sha2::{
    HKDF_SHA256_MAX_OKM, HKDF_SHA512_MAX_OKM, HmacSha256, HmacSha256Key, HmacSha512, HmacSha512Key,
    SHA256_BLOCK_BYTES, SHA512_BLOCK_BYTES, Sha256, Sha512, hkdf_sha256, hkdf_sha256_expand,
    hkdf_sha256_extract, hkdf_sha512, hkdf_sha512_expand, hkdf_sha512_extract,
};
use turkey::{Error, set_cap_mask};

use crate::common::{
    CapReadGuard, CapWriteGuard, assert_redacted, assert_send_sync, discover_tiers, pattern_bytes,
    proptest_cfg,
};
use crate::dudect::{DudectConfig, run_single_tier, sweep_tiers};

trait Sha2Family<const DIGEST: usize> {
    const BLOCK_BYTES: usize;
    const HKDF_MAX_OKM: usize;
    const LONG_KEY_LEN: usize;
    const SPLIT_AT: usize;
    const KEY_SEED: u8;
    const BAD_BIT: u8;

    type Hasher: fmt::Debug + Send + Sync;
    type HmacKey: fmt::Debug + Send + Sync;
    type Hmac: fmt::Debug + Send + Sync;

    fn new() -> Result<Self::Hasher, Error>;
    fn update_slices(h: &mut Self::Hasher, slices: &[&[u8]]) -> Result<(), Error>;
    fn finalize(h: Self::Hasher) -> [u8; DIGEST];
    fn finalize_in_place(h: &mut Self::Hasher, out: &mut [u8; DIGEST]);
    fn digest(data: &[u8]) -> Result<[u8; DIGEST], Error>;
    fn digest_batch(msgs: &[&[u8]], out: &mut [[u8; DIGEST]]) -> Result<(), Error>;

    fn hmac_key_new(key: &[u8]) -> Result<Self::HmacKey, Error>;
    fn hmac_key_mac(key: &Self::HmacKey, msg: &[u8]) -> Result<[u8; DIGEST], Error>;
    fn hmac_key_verify(key: &Self::HmacKey, tag: &[u8; DIGEST], msg: &[u8]) -> Result<(), Error>;
    fn hmac_key_start(key: &Self::HmacKey) -> Result<Self::Hmac, Error>;

    fn hmac_update(st: &mut Self::Hmac, data: &[u8]) -> Result<(), Error>;
    fn hmac_update_slices(st: &mut Self::Hmac, slices: &[&[u8]]) -> Result<(), Error>;
    fn hmac_finalize(st: Self::Hmac) -> [u8; DIGEST];
    fn hmac_mac(key: &[u8], msg: &[u8]) -> Result<[u8; DIGEST], Error>;
    fn hmac_verify(key: &[u8], tag: &[u8; DIGEST], msg: &[u8]) -> Result<(), Error>;

    fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Result<[u8; DIGEST], Error>;
    fn hkdf_expand(prk: &[u8; DIGEST], info: &[u8], okm: &mut [u8]) -> Result<(), Error>;
    fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error>;
}

struct Sha256Fam;
struct Sha512Fam;

macro_rules! impl_sha2_family {
    (
        fam: $fam:ty,
        digest: $digest:literal,
        block: $block:expr,
        max_okm: $max_okm:expr,
        long_key: $long_key:literal,
        split: $split:literal,
        seed: $seed:literal,
        bad_bit: $bad_bit:literal,
        hasher: $hasher:ty,
        hmac_key: $hmac_key:ty,
        hmac: $hmac:ty,
        extract: $extract:path,
        expand: $expand:path,
        hkdf: $hkdf:path,
    ) => {
        impl Sha2Family<$digest> for $fam {
            const BLOCK_BYTES: usize = $block;
            const HKDF_MAX_OKM: usize = $max_okm;
            const LONG_KEY_LEN: usize = $long_key;
            const SPLIT_AT: usize = $split;
            const KEY_SEED: u8 = $seed;
            const BAD_BIT: u8 = $bad_bit;

            type Hasher = $hasher;
            type HmacKey = $hmac_key;
            type Hmac = $hmac;

            fn new() -> Result<Self::Hasher, Error> {
                <$hasher>::new()
            }
            fn update_slices(h: &mut Self::Hasher, slices: &[&[u8]]) -> Result<(), Error> {
                h.update_slices(slices)
            }
            fn finalize(h: Self::Hasher) -> [u8; $digest] {
                h.finalize()
            }
            fn finalize_in_place(h: &mut Self::Hasher, out: &mut [u8; $digest]) {
                h.finalize_in_place(out);
            }
            fn digest(data: &[u8]) -> Result<[u8; $digest], Error> {
                <$hasher>::digest(data)
            }
            fn digest_batch(msgs: &[&[u8]], out: &mut [[u8; $digest]]) -> Result<(), Error> {
                <$hasher>::digest_batch(msgs, out)
            }

            fn hmac_key_new(key: &[u8]) -> Result<Self::HmacKey, Error> {
                <$hmac_key>::new(key)
            }
            fn hmac_key_mac(key: &Self::HmacKey, msg: &[u8]) -> Result<[u8; $digest], Error> {
                key.mac(msg)
            }
            fn hmac_key_verify(
                key: &Self::HmacKey,
                tag: &[u8; $digest],
                msg: &[u8],
            ) -> Result<(), Error> {
                key.verify(tag, msg)
            }
            fn hmac_key_start(key: &Self::HmacKey) -> Result<Self::Hmac, Error> {
                key.start()
            }

            fn hmac_update(st: &mut Self::Hmac, data: &[u8]) -> Result<(), Error> {
                st.update(data)
            }
            fn hmac_update_slices(st: &mut Self::Hmac, slices: &[&[u8]]) -> Result<(), Error> {
                st.update_slices(slices)
            }
            fn hmac_finalize(st: Self::Hmac) -> [u8; $digest] {
                st.finalize()
            }
            fn hmac_mac(key: &[u8], msg: &[u8]) -> Result<[u8; $digest], Error> {
                <$hmac>::mac(key, msg)
            }
            fn hmac_verify(key: &[u8], tag: &[u8; $digest], msg: &[u8]) -> Result<(), Error> {
                <$hmac>::verify(key, tag, msg)
            }

            fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Result<[u8; $digest], Error> {
                $extract(salt, ikm)
            }
            fn hkdf_expand(prk: &[u8; $digest], info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
                $expand(prk, info, okm)
            }
            fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
                $hkdf(salt, ikm, info, okm)
            }
        }
    };
}

impl_sha2_family!(
    fam: Sha256Fam,
    digest: 32,
    block: SHA256_BLOCK_BYTES,
    max_okm: HKDF_SHA256_MAX_OKM,
    long_key: 131,
    split: 71,
    seed: 0x21,
    bad_bit: 1,
    hasher: Sha256,
    hmac_key: HmacSha256Key,
    hmac: HmacSha256,
    extract: hkdf_sha256_extract,
    expand: hkdf_sha256_expand,
    hkdf: hkdf_sha256,
);

impl_sha2_family!(
    fam: Sha512Fam,
    digest: 64,
    block: SHA512_BLOCK_BYTES,
    max_okm: HKDF_SHA512_MAX_OKM,
    long_key: 200,
    split: 100,
    seed: 0x42,
    bad_bit: 0x80,
    hasher: Sha512,
    hmac_key: HmacSha512Key,
    hmac: HmacSha512,
    extract: hkdf_sha512_extract,
    expand: hkdf_sha512_expand,
    hkdf: hkdf_sha512,
);

fn check_contract<const D: usize, F: Sha2Family<D>>() {
    assert_send_sync::<F::Hasher>();
    assert_send_sync::<F::HmacKey>();
    assert_send_sync::<F::Hmac>();

    let key = [0xdeu8; 32];
    let hasher = F::new().expect("hasher");
    let hmac_key = F::hmac_key_new(&key).expect("hmac key");
    let hmac = F::hmac_key_start(&hmac_key).expect("hmac");
    assert_redacted(&hasher);
    assert_redacted(&hmac_key);
    assert_redacted(&hmac);

    let prk = [0x11u8; D];
    let mut okm = vec![0x5au8; F::HKDF_MAX_OKM + 1];
    assert_eq!(
        F::hkdf(b"salt", b"ikm", b"info", &mut okm),
        Err(Error::InvalidInput)
    );
    assert!(okm.iter().all(|&b| b == 0));

    okm.fill(0x5a);
    assert_eq!(
        F::hkdf_expand(&prk, b"info", &mut okm),
        Err(Error::InvalidInput)
    );
    assert!(okm.iter().all(|&b| b == 0));
}

fn check_hmac_boundaries<const D: usize, F: Sha2Family<D>>(msg: &[u8]) {
    for &klen in &[
        0usize,
        1,
        F::BLOCK_BYTES - 1,
        F::BLOCK_BYTES,
        F::BLOCK_BYTES + 1,
        F::LONG_KEY_LEN,
    ] {
        let key = pattern_bytes(klen, F::KEY_SEED);
        let mac = F::hmac_mac(&key, msg).expect("hmac mac");
        let prep = F::hmac_key_new(&key).expect("hmac key");
        assert_eq!(F::hmac_key_mac(&prep, msg).expect("prep mac"), mac);

        let mut st = F::hmac_key_start(&prep).expect("hmac start");
        F::hmac_update(&mut st, &msg[..F::SPLIT_AT]).expect("u1");
        F::hmac_update(&mut st, &msg[F::SPLIT_AT..]).expect("u2");
        assert_eq!(F::hmac_finalize(st), mac);

        F::hmac_verify(&key, &mac, msg).expect("hmac verify");
        F::hmac_key_verify(&prep, &mac, msg).expect("prep verify");
        let mut bad = mac;
        bad[D - 1] ^= F::BAD_BIT;
        assert_eq!(F::hmac_verify(&key, &bad, msg), Err(Error::BadTag));
        assert_eq!(F::hmac_key_verify(&prep, &bad, msg), Err(Error::BadTag));

        if klen > F::BLOCK_BYTES {
            let hashed_key = F::digest(&key).expect("hash key");
            assert_eq!(F::hmac_mac(&hashed_key, msg).expect("hashed key mac"), mac);
        }
    }
}

fn check_hkdf_boundaries<const D: usize, F: Sha2Family<D>>(ikm: &[u8], info: &[u8]) {
    // Empty salt must match DigestLen zero bytes (validates precomputed zero-salt midstates).
    let prk_empty = F::hkdf_extract(b"", ikm).expect("extract empty salt");
    let prk_zeros = F::hkdf_extract(&[0u8; D], ikm).expect("extract zero salt");
    assert_eq!(prk_empty, prk_zeros);
    assert_eq!(
        prk_empty,
        F::hmac_mac(&[0u8; D], ikm).expect("hmac zero salt")
    );

    let mut okm_a = vec![0u8; D + 32];
    let mut okm_b = vec![0u8; D + 32];
    F::hkdf(b"", ikm, b"", &mut okm_a).expect("hkdf empty salt/info");
    F::hkdf(&[0u8; D], ikm, b"", &mut okm_b).expect("hkdf zero salt");
    assert_eq!(okm_a, okm_b);

    F::hkdf(b"salt", ikm, info, &mut []).expect("hkdf zero okm");
    F::hkdf_expand(&prk_empty, info, &mut []).expect("expand zero okm");

    // Exact max OKM boundary (255 blocks).
    let mut max_full = vec![0u8; F::HKDF_MAX_OKM];
    let mut max_exp = vec![0u8; F::HKDF_MAX_OKM];
    F::hkdf(b"", ikm, info, &mut max_full).expect("hkdf max okm");
    F::hkdf_expand(&prk_empty, info, &mut max_exp).expect("expand max okm");
    assert_eq!(max_full, max_exp);

    let mut t255_in = Vec::with_capacity(D + info.len() + 1);
    t255_in.extend_from_slice(&max_full[253 * D..254 * D]);
    t255_in.extend_from_slice(info);
    t255_in.push(255);
    assert_eq!(
        &max_full[254 * D..],
        &F::hmac_mac(&prk_empty, &t255_in).expect("t255")[..]
    );
}

fn check_edge_lengths_and_batches<const D: usize, F: Sha2Family<D>>(hmac_key: &[u8]) {
    let lengths = [
        0usize, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 1024, 4097,
    ];
    let hk = F::hmac_key_new(hmac_key).expect("hmac key");

    for (idx, &len) in lengths.iter().enumerate() {
        let msg = pattern_bytes(len, idx as u8);
        let a = len / 5;
        let b = (len * 2) / 3;
        let slices: [&[u8]; 5] = [b"", &msg[..a], b"", &msg[a..b], &msg[b..]];

        let dig = F::digest(&msg).expect("digest");
        let mut h = F::new().expect("new");
        F::update_slices(&mut h, &slices).expect("slices");
        assert_eq!(F::finalize(h), dig);
        let mut h_ip = F::new().expect("new");
        F::update_slices(&mut h_ip, &slices).expect("slices");
        let mut dig_ip = [0u8; D];
        F::finalize_in_place(&mut h_ip, &mut dig_ip);
        assert_eq!(dig_ip, dig);

        let mac = F::hmac_mac(hmac_key, &msg).expect("hmac");
        let mut sh = F::hmac_key_start(&hk).expect("hmac start");
        F::hmac_update_slices(&mut sh, &slices).expect("hmac slices");
        assert_eq!(F::hmac_finalize(sh), mac);
    }

    // Empty and 1-item batches.
    F::digest_batch(&[], &mut []).expect("empty batch");
    let one = pattern_bytes(99, 3);
    let mut one_out = [[0u8; D]; 1];
    F::digest_batch(&[one.as_slice()], &mut one_out).expect("1-item batch");
    assert_eq!(one_out[0], F::digest(&one).expect("ref"));

    // Equal-length multi-lane batches (exercises equal_len fast path).
    for &len in &[0usize, 55, 64, 128, 257] {
        let eq_msgs: Vec<Vec<u8>> = (0..16).map(|i| pattern_bytes(len, i as u8)).collect();
        let eq_refs: Vec<&[u8]> = eq_msgs.iter().map(Vec::as_slice).collect();
        let mut out = vec![[0u8; D]; eq_refs.len()];
        F::digest_batch(&eq_refs, &mut out).expect("eq batch");
        for i in 0..eq_refs.len() {
            assert_eq!(out[i], F::digest(eq_refs[i]).expect("ref"));
        }
    }

    // Heterogeneous batch including > 16-block inputs (exercises ZERO_SINK_BLOCKS clamping).
    let batch_msgs: Vec<Vec<u8>> = (0..17)
        .map(|i| {
            let len = if i == 3 { 3000 } else { i * 41 + (i % 5) };
            pattern_bytes(len, i as u8)
        })
        .collect();
    let batch_refs: Vec<&[u8]> = batch_msgs.iter().map(Vec::as_slice).collect();
    let mut out = vec![[0u8; D]; batch_refs.len()];
    F::digest_batch(&batch_refs, &mut out).expect("batch");
    for i in 0..batch_refs.len() {
        assert_eq!(out[i], F::digest(batch_refs[i]).expect("ref"));
    }

    // Mismatched-length batch errors must zeroize digests_out (both shorter and longer).
    let mut dirty_long = [[0x5au8; D]; 3];
    assert_eq!(
        F::digest_batch(&[b"a".as_slice(), b"b".as_slice()], &mut dirty_long),
        Err(Error::InvalidInput)
    );
    assert_eq!(dirty_long, [[0u8; D]; 3]);
    let mut dirty_short = [[0x5au8; D]; 1];
    assert_eq!(
        F::digest_batch(&[b"a".as_slice(), b"b".as_slice()], &mut dirty_short),
        Err(Error::InvalidInput)
    );
    assert_eq!(dirty_short, [[0u8; D]; 1]);
}

#[test]
fn sha2_contract_send_sync_redacted_and_zeroize() {
    let _g = CapReadGuard::enter();
    check_contract::<32, Sha256Fam>();
    check_contract::<64, Sha512Fam>();
}

#[test]
fn sha2_hmac_key_boundaries_and_bad_tag() {
    let _g = CapReadGuard::enter();
    let msg = pattern_bytes(257, 7);
    check_hmac_boundaries::<32, Sha256Fam>(&msg);
    check_hmac_boundaries::<64, Sha512Fam>(&msg);
}

#[test]
fn sha2_hkdf_empty_salt_zero_len_and_max_okm() {
    let _g = CapReadGuard::enter();
    let ikm = pattern_bytes(43, 0x19);
    let info = b"hkdf-boundary-info";
    check_hkdf_boundaries::<32, Sha256Fam>(&ikm, info);
    check_hkdf_boundaries::<64, Sha512Fam>(&ikm, info);
}

#[test]
fn sha2_edge_lengths_streaming_slices_and_batches() {
    let _g = CapReadGuard::enter();
    let hmac_key = pattern_bytes(73, 9);
    check_edge_lengths_and_batches::<32, Sha256Fam>(&hmac_key);
    check_edge_lengths_and_batches::<64, Sha512Fam>(&hmac_key);
}

#[test]
fn sha2_proptest_cross_tier_streaming_and_hkdf() {
    let cap = CapWriteGuard::enter();
    let tiers = discover_tiers(&cap);

    let mut runner = proptest::test_runner::TestRunner::new(proptest_cfg(48));
    let strat = (
        prop_vec(any::<u8>(), 0..160),
        prop_vec(any::<u8>(), 0..1024),
        prop_vec(any::<u8>(), 0..64),
        0usize..128,
    );
    runner
        .run(&strat, |(key, msg, info, okm_len)| {
            let mut ref256 = [0u8; 32];
            let mut ref512 = [0u8; 64];
            let mut ref_m256 = [0u8; 32];
            let mut ref_m512 = [0u8; 64];
            let mut ref_okm = vec![0u8; okm_len];

            for (idx, &mask) in tiers.iter().enumerate() {
                set_cap_mask(mask);
                let d256 = Sha256::digest(&msg).expect("sha256");
                let d512 = Sha512::digest(&msg).expect("sha512");
                let m256 = HmacSha256::mac(&key, &msg).expect("hmac256");
                let m512 = HmacSha512::mac(&key, &msg).expect("hmac512");
                let mut okm = vec![0u8; okm_len];
                hkdf_sha256(&info, &key, &msg, &mut okm).expect("hkdf256");

                if idx == 0 {
                    ref256 = d256;
                    ref512 = d512;
                    ref_m256 = m256;
                    ref_m512 = m512;
                    ref_okm = okm;
                } else {
                    prop_assert_eq!(d256, ref256);
                    prop_assert_eq!(d512, ref512);
                    prop_assert_eq!(m256, ref_m256);
                    prop_assert_eq!(m512, ref_m512);
                    prop_assert_eq!(&okm, &ref_okm);
                }
            }
            Ok(())
        })
        .expect("sha2 proptest");
}

#[cfg(feature = "ctgrind")]
fn check_ctgrind<const D: usize, F: Sha2Family<D>>(key: &[u8], msg: &[u8]) {
    use turkey::ct::ctgrind_declassify;

    let _ = F::digest(msg).expect("digest");
    let hk = F::hmac_key_new(key).expect("hmac key");
    let mac = F::hmac_key_mac(&hk, msg).expect("hmac mac");
    ctgrind_declassify(&mac);
    F::hmac_key_verify(&hk, &mac, msg).expect("hmac verify");
    let mut bad = mac;
    bad[0] ^= 1;
    assert_eq!(F::hmac_key_verify(&hk, &bad, msg), Err(Error::BadTag));

    let mut okm = [0u8; 77];
    F::hkdf(&key[..16], &key[16..], b"ctx", &mut okm).expect("hkdf");
}

#[cfg(feature = "ctgrind")]
#[test]
fn sha2_ctgrind() {
    use turkey::ct::ctgrind_taint;
    let _g = crate::common::ValgrindCapGuard::enter();

    let mut key = [0u8; 48];
    let mut msg = [0u8; 257];
    crate::common::fill_pattern(&mut key, 0x31);
    crate::common::fill_pattern(&mut msg, 0x32);
    ctgrind_taint(&key);
    ctgrind_taint(&msg);

    check_ctgrind::<32, Sha256Fam>(&key, &msg);
    check_ctgrind::<64, Sha512Fam>(&key, &msg);
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn sha2_dudect() {
    sweep_tiers("sha2", |_| {
        run_single_tier(
            "hmac_sha256 (256B)",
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
                    let _ = black_box(HmacSha256::mac(black_box(key), black_box(msg)));
                }
            },
        );

        let hk = HmacSha256Key::new(&[0x33u8; 32]).expect("hk256");
        let good = hk.mac(&[0x44u8; 256]).expect("mac");
        run_single_tier(
            "hmac_sha256_verify_bad",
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
                    let _ = black_box(hk.verify(black_box(tag), &[0x44u8; 256]));
                }
            },
        );

        run_single_tier(
            "hmac_sha512 (256B)",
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
                    let _ = black_box(HmacSha512::mac(black_box(key), black_box(msg)));
                }
            },
        );

        run_single_tier(
            "hkdf_sha256 (64B)",
            DudectConfig::fast(),
            |cls, rng| {
                let mut ikm = [0u8; 32];
                if cls == 1 {
                    rng.fill(&mut ikm);
                }
                (ikm, [0u8; 64])
            },
            |(ikm, okm), reps| {
                for _ in 0..reps {
                    let _ = black_box(hkdf_sha256(b"salt", black_box(ikm), b"info", okm));
                }
            },
        );
    });
}
