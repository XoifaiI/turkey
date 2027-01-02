use crate::arch::{SHA512_MAX_BATCH_LANES, Sha512BatchTier, Sha512Ops};

pub const SHA512_BYTES: usize = 64;
pub const SHA512_BLOCK_BYTES: usize = 128;
pub const HKDF_SHA512_MAX_OKM: usize = 255 * SHA512_BYTES;

pub(crate) const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

// Precomputed HMAC-SHA512 midstates for all-zero salt (SHA-512 over 0x36*128 and 0x5c*128).
const HKDF_SHA512_ZERO_IPAD: [u64; 8] = [
    0x1aa8_caac_196a_a9cf,
    0x157b_c66f_facb_b113,
    0x2f58_13b0_1a6d_99fb,
    0x6b15_a012_2ed2_8282,
    0xb31b_dcd9_96d8_1fa6,
    0x1519_61af_57cb_87c1,
    0xdb05_ba3a_6427_21c9,
    0x3aa1_1644_c542_9812,
];
const HKDF_SHA512_ZERO_OPAD: [u64; 8] = [
    0x1efe_832e_03f7_255b,
    0x2b9b_b33f_32f6_0445,
    0xf9d6_07f5_2ec5_b0a3,
    0x11af_e348_1f43_b83d,
    0x68de_e3ab_8db2_72b7,
    0x815f_fb34_f560_a851,
    0xfc69_50d7_e19a_3529,
    0x23f2_e1e9_645f_0fe6,
];

define_sha2_family!(
    hasher: Sha512,
    hmac_key: HmacSha512Key,
    hmac: HmacSha512,
    hkdf_extract: hkdf_sha512_extract,
    hkdf_expand: hkdf_sha512_expand,
    hkdf: hkdf_sha512,
    digest_bytes: SHA512_BYTES,
    block_bytes: SHA512_BLOCK_BYTES,
    hkdf_max_okm: HKDF_SHA512_MAX_OKM,
    pad_limit: 112,
    word: u64,
    word_bytes: 8,
    len_ty: u128,
    len_bytes: 16,
    iv: SHA512_IV,
    zero_salt_ipad: HKDF_SHA512_ZERO_IPAD,
    zero_salt_opad: HKDF_SHA512_ZERO_OPAD,
    ops_ty: Sha512Ops,
    batch_tier_ty: Sha512BatchTier,
    max_batch_lanes: SHA512_MAX_BATCH_LANES,
    ops_fn: arch::sha512_ops,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_BASELINE_MASK, TEST_TIER_MASKS, set_cap_mask};

    const fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn sha512_kats_hmac_hkdf() {
        let _guard = CapMaskGuard::new();
        assert_send_sync::<HmacSha512Key>();

        // FIPS 180-4 "abc"
        let d = Sha512::digest(b"abc").unwrap();
        assert_eq!(&d[..8], &[0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba]);
        let mut h = Sha512::new().unwrap();
        h.update_slices(&[b"a", b"b", b"c"]).unwrap();
        assert_eq!(h.finalize(), d);

        // RFC 4231 TC2
        let mac = HmacSha512::mac(b"Jefe", b"what do ya want for nothing?").unwrap();
        assert_eq!(&mac[..8], &[0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2]);
        assert!(HmacSha512::verify(b"Jefe", &mac, b"what do ya want for nothing?").is_ok());

        // RFC 5869-style HKDF-SHA512 prefix from self_test.c
        let ikm = [0x0bu8; 22];
        let salt = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let mut okm = [0u8; 42];
        hkdf_sha512(&salt, &ikm, &info, &mut okm).unwrap();
        assert_eq!(&okm[..8], &[0x83, 0x23, 0x90, 0x08, 0x6c, 0xda, 0x71, 0xfb]);
    }

    #[test]
    fn sha512_batch_and_cross_tier() {
        let _guard = CapMaskGuard::new();
        let bufs: std::vec::Vec<std::vec::Vec<u8>> = (0..11)
            .map(|i| {
                let len = match i % 4 {
                    0 => 0,
                    1 => 111,
                    2 => 128,
                    _ => 513,
                };
                (0..len).map(|j| ((i * 29 + j * 13) & 0xff) as u8).collect()
            })
            .collect();
        let slices: std::vec::Vec<&[u8]> = bufs.iter().map(std::vec::Vec::as_slice).collect();

        let _ = set_cap_mask(TEST_BASELINE_MASK);
        let baseline: std::vec::Vec<[u8; 64]> =
            slices.iter().map(|s| Sha512::digest(s).unwrap()).collect();

        for &mask in TEST_TIER_MASKS {
            let _ = set_cap_mask(mask);
            let mut batch_out = [[0u8; 64]; 11];
            Sha512::digest_batch(&slices, &mut batch_out).unwrap();
            for (j, (&s, &b)) in slices.iter().zip(batch_out.iter()).enumerate() {
                assert_eq!(Sha512::digest(s).unwrap(), baseline[j]);
                assert_eq!(b, baseline[j]);
            }
        }
        let _ = set_cap_mask(u64::MAX);
    }
}
