#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::blake3::Blake3;
use turkey::keccak::{Sha3_256, Sha3_512, Shake128, Shake256};
use turkey::sha2::{
    HmacSha256, HmacSha256Key, HmacSha512, HmacSha512Key, Sha256, Sha512, hkdf_sha256,
    hkdf_sha256_expand, hkdf_sha256_extract, hkdf_sha512, hkdf_sha512_expand, hkdf_sha512_extract,
};
use turkey::{Error, ParallelExecutor, set_cap_mask};
use turkey_fuzz::{CapResetGuard, active_tiers};

struct MiniPool;

impl ParallelExecutor for MiniPool {
    fn max_workers(&self) -> usize {
        2
    }

    fn min_chunk_bytes(&self) -> usize {
        32_768
    }

    fn parallel_for(&self, num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync)) {
        std::thread::scope(|s| {
            for w in 0..num_workers {
                s.spawn(move || worker_fn(w));
            }
        });
    }
}

#[derive(Arbitrary, Debug)]
struct HashInput {
    key: Vec<u8>,
    b3_key: [u8; 32],
    msg: Vec<u8>,
    splits: [u16; 4],
    squeeze_cuts: [u8; 4],
    xof_len: u16,
    seek: u8,
    high_seek_off: u8,
    test_large_b3: bool,
}

fuzz_target!(|inp: HashInput| {
    if inp.key.len() > 256 || inp.msg.len() > 8192 {
        return;
    }
    let _reset = CapResetGuard;
    let tiers = active_tiers();

    // H2: Build sorted multi-chunk split points including empty slices.
    let mut pts: [usize; 4] = inp.splits.map(|s| usize::from(s) % (inp.msg.len() + 1));
    pts.sort_unstable();
    let chunks: [&[u8]; 6] = [
        &[],
        &inp.msg[..pts[0]],
        &inp.msg[pts[0]..pts[1]],
        &inp.msg[pts[1]..pts[2]],
        &inp.msg[pts[2]..pts[3]],
        &inp.msg[pts[3]..],
    ];

    let xof_len = (usize::from(inp.xof_len) % 512) + 1;
    let seek = usize::from(inp.seek) % xof_len;

    // Distinct inputs across 16 lanes to exercise AVX-512 16-way SHA-256 and 8-way SHA-512/SHAKE.
    let mut lane_bufs: Vec<Vec<u8>> = Vec::with_capacity(16);
    for i in 0..16usize {
        let len = (inp.msg.len().min(192) + i * 7) % 193;
        let mut v = vec![0u8; len];
        for (j, b) in v.iter_mut().enumerate() {
            let base = inp.msg.get(j).copied().unwrap_or(0);
            *b = base ^ ((i as u8).wrapping_mul(29).wrapping_add(j as u8));
        }
        lane_bufs.push(v);
    }
    let batch16: [&[u8]; 16] = core::array::from_fn(|i| lane_bufs[i].as_slice());
    let batch8: [&[u8]; 8] = core::array::from_fn(|i| lane_bufs[i].as_slice());
    let equal_lane_len = inp.msg.len().min(200);
    let shake_lanes: Vec<Vec<u8>> = (0..8usize)
        .map(|i| {
            let mut v = inp.msg[..equal_lane_len].to_vec();
            for (j, b) in v.iter_mut().enumerate() {
                *b ^= (i as u8).wrapping_mul(37).wrapping_add(j as u8);
            }
            v
        })
        .collect();
    let shake4_in: [&[u8]; 4] = core::array::from_fn(|i| shake_lanes[i].as_slice());
    let shake8_in: [&[u8]; 8] = core::array::from_fn(|i| shake_lanes[i].as_slice());

    let mut ref_s256 = [0u8; 32];
    let mut ref_s512 = [0u8; 64];
    let mut ref_b3 = [0u8; 32];
    let mut ref_b3_hi = [0u8; 96];
    let mut ref_k256 = [0u8; 32];
    let mut ref_k512 = [0u8; 64];
    let mut ref_x128 = vec![0u8; xof_len];
    let mut ref_x256 = vec![0u8; xof_len];

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);

        // H1 & H2: SHA-256 + 16-way batch
        let d256 = Sha256::digest(&inp.msg).expect("sha256");
        let mut h256 = Sha256::new().expect("new");
        h256.update_slices(&chunks).expect("u256");
        assert_eq!(h256.finalize(), d256);

        let mut b256 = [[0u8; 32]; 16];
        Sha256::digest_batch(&batch16, &mut b256).expect("batch256");
        for (item, got) in batch16.iter().zip(b256.iter()) {
            assert_eq!(*got, Sha256::digest(item).expect("s256"));
        }

        // H1 & H2: SHA-512 + 8-way batch
        let d512 = Sha512::digest(&inp.msg).expect("sha512");
        let mut h512 = Sha512::new().expect("new");
        h512.update_slices(&chunks).expect("u512");
        assert_eq!(h512.finalize(), d512);

        let mut b512 = [[0u8; 64]; 8];
        Sha512::digest_batch(&batch8, &mut b512).expect("batch512");
        for (item, got) in batch8.iter().zip(b512.iter()) {
            assert_eq!(*got, Sha512::digest(item).expect("s512"));
        }

        // HMAC-SHA256/512 + HKDF-SHA256/512
        let m256 = HmacSha256::mac(&inp.key, &inp.msg).expect("hmac256");
        let hk256 = HmacSha256Key::new(&inp.key).expect("hk256");
        assert_eq!(hk256.mac(&inp.msg).expect("prep256"), m256);
        let mut hm256 = hk256.start().expect("st256");
        hm256.update_slices(&chunks).expect("hm256");
        assert_eq!(hm256.finalize(), m256);
        HmacSha256::verify(&inp.key, &m256, &inp.msg).expect("ver256");
        let mut bad256 = m256;
        bad256[0] ^= 1;
        assert_eq!(hk256.verify(&bad256, &inp.msg), Err(Error::BadTag));

        let m512 = HmacSha512::mac(&inp.key, &inp.msg).expect("hmac512");
        let hk512 = HmacSha512Key::new(&inp.key).expect("hk512");
        assert_eq!(hk512.mac(&inp.msg).expect("prep512"), m512);
        let mut hm512 = hk512.start().expect("st512");
        hm512.update_slices(&chunks).expect("hm512");
        assert_eq!(hm512.finalize(), m512);
        HmacSha512::verify(&inp.key, &m512, &inp.msg).expect("ver512");
        let mut bad512 = m512;
        bad512[63] ^= 1;
        assert_eq!(hk512.verify(&bad512, &inp.msg), Err(Error::BadTag));

        let okm_len = xof_len.min(128);
        let mut okm256 = vec![0u8; okm_len];
        let mut okm256_b = vec![0u8; okm_len];
        hkdf_sha256(&inp.key, &inp.msg, b"fuzz", &mut okm256).expect("hkdf256");
        let prk256 = hkdf_sha256_extract(&inp.key, &inp.msg).expect("ext256");
        hkdf_sha256_expand(&prk256, b"fuzz", &mut okm256_b).expect("exp256");
        assert_eq!(okm256, okm256_b);

        let mut okm512 = vec![0u8; okm_len];
        let mut okm512_b = vec![0u8; okm_len];
        hkdf_sha512(&inp.key, &inp.msg, b"fuzz", &mut okm512).expect("hkdf512");
        let prk512 = hkdf_sha512_extract(&inp.key, &inp.msg).expect("ext512");
        hkdf_sha512_expand(&prk512, b"fuzz", &mut okm512_b).expect("exp512");
        assert_eq!(okm512, okm512_b);

        // H5–H7: BLAKE3 streaming, modes, seek past 2^38 (crossing 32-bit output block counter).
        let b3 = Blake3::digest(&inp.msg).expect("b3");
        let mut hb3 = Blake3::new().expect("new");
        hb3.update_slices(&chunks).expect("ub3");
        assert_eq!(hb3.finalize(), b3);
        let mut b3_xof = vec![0u8; xof_len];
        let mut b3_seek = vec![0u8; xof_len - seek];
        Blake3::xof(&inp.msg, &mut b3_xof).expect("b3 xof");
        hb3.finalize_xof(&mut b3_seek, seek as u64)
            .expect("b3 seek");
        assert_eq!(&b3_xof[seek..], &b3_seek[..]);

        // H7: Cross offset 2^38 = (1u64 << 38) across block boundary.
        let hi_base = (1u64 << 38) - 32 + u64::from(inp.high_seek_off & 0x3f);
        let mut b3_hi = [0u8; 96];
        hb3.finalize_xof(&mut b3_hi, hi_base).expect("b3 hi");
        let mut b3_hi_part = [0u8; 48];
        hb3.finalize_xof(&mut b3_hi_part, hi_base + 48)
            .expect("b3 hi part");
        assert_eq!(&b3_hi[48..], &b3_hi_part[..]);

        // H6: Mode separation (plain vs keyed vs derive_key).
        let kmac = Blake3::keyed_hash(&inp.b3_key, &inp.msg).expect("b3 keyed");
        assert_ne!(kmac, b3);
        Blake3::keyed_verify(&inp.b3_key, &kmac, &inp.msg).expect("b3 kver");
        let mut bad_kmac = kmac;
        bad_kmac[0] ^= 1;
        assert_eq!(
            Blake3::keyed_verify(&inp.b3_key, &bad_kmac, &inp.msg),
            Err(Error::BadTag)
        );
        let mut d_one = vec![0u8; okm_len];
        let mut d_st = vec![0u8; okm_len];
        Blake3::derive_key(&inp.key, &inp.msg, &mut d_one).expect("b3 dk");
        let mut hdk = Blake3::new_derive_key(&inp.key).expect("b3 ndk");
        hdk.update_slices(&chunks).expect("b3 dk upd");
        hdk.finalize_xof(&mut d_st, 0).expect("b3 dk fin");
        assert_eq!(d_one, d_st);

        // H5: Parallel BLAKE3 past 32 KiB threshold (2^n and 2^n + 1 chunks).
        if inp.test_large_b3 && idx == 0 {
            let big_len = 65_536 + (inp.msg.len() % 1025);
            let mut big = vec![0u8; big_len];
            for (i, b) in big.iter_mut().enumerate() {
                *b = inp.b3_key[i & 31].wrapping_add((i & 0xff) as u8);
            }
            let pool = MiniPool;
            assert_eq!(
                Blake3::digest_parallel(&big, &pool).expect("b3 par"),
                Blake3::digest(&big).expect("b3 ser")
            );
            assert_eq!(
                Blake3::keyed_hash_parallel(&inp.b3_key, &big, &pool).expect("b3k par"),
                Blake3::keyed_hash(&inp.b3_key, &big).expect("b3k ser")
            );
        }

        // H3 & H4: SHA3-256/512 and multi-cut non-rate-aligned SHAKE128/256 squeezes.
        let k256 = Sha3_256::digest(&inp.msg).expect("sha3_256");
        let mut hk3_256 = Sha3_256::new().expect("new");
        hk3_256.update_slices(&chunks);
        assert_eq!(hk3_256.finalize(), k256);

        let k512 = Sha3_512::digest(&inp.msg).expect("sha3_512");
        let mut hk3_512 = Sha3_512::new().expect("new");
        hk3_512.update_slices(&chunks);
        assert_eq!(hk3_512.finalize(), k512);

        let mut x128 = vec![0u8; xof_len];
        let mut x256 = vec![0u8; xof_len];
        Shake128::squeeze(&inp.msg, &mut x128).expect("shake128");
        Shake256::squeeze(&inp.msg, &mut x256).expect("shake256");

        let mut sx128 = Shake128::new().expect("s128");
        sx128.update_slices(&chunks);
        let mut r128 = sx128.finalize_xof();
        let mut sx256 = Shake256::new().expect("s256");
        sx256.update_slices(&chunks);
        let mut r256 = sx256.finalize_xof();
        let mut x128_st = vec![0u8; xof_len];
        let mut x256_st = vec![0u8; xof_len];
        let mut off = 0usize;
        for &c in &inp.squeeze_cuts {
            let take = usize::from(c).min(xof_len - off);
            r128.read(&mut x128_st[off..off + take]);
            r256.read(&mut x256_st[off..off + take]);
            off += take;
        }
        r128.read(&mut x128_st[off..]);
        r256.read(&mut x256_st[off..]);
        assert_eq!(x128_st, x128);
        assert_eq!(x256_st, x256);

        // B1: Multi-lane Shake128 & Shake256 x4/x8 with distinct data in every lane.
        let mut o4_128: [Vec<u8>; 4] = core::array::from_fn(|_| vec![0u8; xof_len]);
        let mut o4_256: [Vec<u8>; 4] = core::array::from_fn(|_| vec![0u8; xof_len]);
        {
            let [a, b, c, d] = &mut o4_128;
            Shake128::x4(
                shake4_in,
                &mut [
                    a.as_mut_slice(),
                    b.as_mut_slice(),
                    c.as_mut_slice(),
                    d.as_mut_slice(),
                ],
            )
            .expect("x4_128");
            let [a, b, c, d] = &mut o4_256;
            Shake256::x4(
                shake4_in,
                &mut [
                    a.as_mut_slice(),
                    b.as_mut_slice(),
                    c.as_mut_slice(),
                    d.as_mut_slice(),
                ],
            )
            .expect("x4_256");
        }
        for i in 0..4 {
            let mut exp128 = vec![0u8; xof_len];
            let mut exp256 = vec![0u8; xof_len];
            Shake128::squeeze(shake4_in[i], &mut exp128).expect("1way128");
            Shake256::squeeze(shake4_in[i], &mut exp256).expect("1way256");
            assert_eq!(o4_128[i], exp128);
            assert_eq!(o4_256[i], exp256);
        }

        let mut o8_128: [Vec<u8>; 8] = core::array::from_fn(|_| vec![0u8; xof_len]);
        let mut o8_256: [Vec<u8>; 8] = core::array::from_fn(|_| vec![0u8; xof_len]);
        {
            let [a, b, c, d, e, f, g, h] = &mut o8_128;
            Shake128::x8(
                shake8_in,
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
            .expect("x8_128");
            let [a, b, c, d, e, f, g, h] = &mut o8_256;
            Shake256::x8(
                shake8_in,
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
            .expect("x8_256");
        }
        for i in 0..8 {
            let mut exp128 = vec![0u8; xof_len];
            let mut exp256 = vec![0u8; xof_len];
            Shake128::squeeze(shake8_in[i], &mut exp128).expect("1way128");
            Shake256::squeeze(shake8_in[i], &mut exp256).expect("1way256");
            assert_eq!(o8_128[i], exp128);
            assert_eq!(o8_256[i], exp256);
        }

        if idx == 0 {
            ref_s256 = d256;
            ref_s512 = d512;
            ref_b3 = b3;
            ref_b3_hi = b3_hi;
            ref_k256 = k256;
            ref_k512 = k512;
            ref_x128 = x128;
            ref_x256 = x256;
        } else {
            assert_eq!(d256, ref_s256);
            assert_eq!(d512, ref_s512);
            assert_eq!(b3, ref_b3);
            assert_eq!(b3_hi, ref_b3_hi);
            assert_eq!(k256, ref_k256);
            assert_eq!(k512, ref_k512);
            assert_eq!(x128, ref_x128);
            assert_eq!(x256, ref_x256);
        }
    }
});
