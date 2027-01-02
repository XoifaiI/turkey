use crate::arch::{SHA256_MAX_BATCH_LANES, Sha256BatchTier, Sha256Ops};

pub const SHA256_BYTES: usize = 32;
pub const SHA256_BLOCK_BYTES: usize = 64;
pub const HKDF_SHA256_MAX_OKM: usize = 255 * SHA256_BYTES;

pub(crate) const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

// Precomputed HMAC-SHA256 midstates for all-zero salt (SHA-256 over 0x36*64 and 0x5c*64).
const HKDF_SHA256_ZERO_IPAD: [u32; 8] = [
    0xf454_dead,
    0x9725_214f,
    0x90da_f2a0,
    0xdf12_28ea,
    0x64e5_750f,
    0xa392_4181,
    0x824a_932b,
    0xf8e0_4e32,
];
const HKDF_SHA256_ZERO_OPAD: [u32; 8] = [
    0xd385_480f,
    0x7abb_6477,
    0x37c9_c538,
    0x5dd8_2467,
    0x8e04_3a72,
    0x7534_34b0,
    0xdeb8_2818,
    0x361d_45a6,
];

define_sha2_family!(
    hasher: Sha256,
    hmac_key: HmacSha256Key,
    hmac: HmacSha256,
    hkdf_extract: hkdf_sha256_extract,
    hkdf_expand: hkdf_sha256_expand,
    hkdf: hkdf_sha256,
    digest_bytes: SHA256_BYTES,
    block_bytes: SHA256_BLOCK_BYTES,
    hkdf_max_okm: HKDF_SHA256_MAX_OKM,
    pad_limit: 56,
    word: u32,
    word_bytes: 4,
    len_ty: u64,
    len_bytes: 8,
    iv: SHA256_IV,
    zero_salt_ipad: HKDF_SHA256_ZERO_IPAD,
    zero_salt_opad: HKDF_SHA256_ZERO_OPAD,
    ops_ty: Sha256Ops,
    batch_tier_ty: Sha256BatchTier,
    max_batch_lanes: SHA256_MAX_BATCH_LANES,
    ops_fn: arch::sha256_ops,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_TIER_MASKS, set_cap_mask};

    const fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn handles_are_send_sync_and_redacted() {
        let _guard = CapMaskGuard::new();
        assert_send_sync::<HmacSha256Key>();
        let k = HmacSha256Key::new(b"top-secret-key").unwrap();
        let dbg = std::format!("{k:?}");
        assert_eq!(dbg, "HmacSha256Key([REDACTED])");
        assert!(!dbg.contains("secret"));
    }

    #[test]
    fn sha256_nist_kats_and_streaming() {
        let _guard = CapMaskGuard::new();
        // FIPS 180-4 "abc"
        let exp = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(Sha256::digest(b"abc").unwrap(), exp);

        let mut h = Sha256::new().unwrap();
        h.update_slices(&[b"a", b"", b"bc"]).unwrap();
        assert_eq!(h.finalize(), exp);

        let exp_empty = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(Sha256::digest(b"").unwrap(), exp_empty);
    }

    #[test]
    fn hmac_and_hkdf_rfc_vectors() {
        let _guard = CapMaskGuard::new();
        // RFC 4231 Test Case 2
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let exp_mac = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(HmacSha256::mac(key, data).unwrap(), exp_mac);
        assert!(HmacSha256::verify(key, &exp_mac, data).is_ok());
        let mut bad = exp_mac;
        bad[0] ^= 1;
        assert_eq!(HmacSha256::verify(key, &bad, data), Err(Error::BadTag));

        let k = HmacSha256Key::new(key).unwrap();
        let mut ctx = k.start().unwrap();
        ctx.update_slices(&[&data[..10], &data[10..]]).unwrap();
        assert_eq!(ctx.finalize(), exp_mac);

        // RFC 5869 Test Case 1
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let exp_okm = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        let mut okm = [0u8; 42];
        hkdf_sha256(&salt, &ikm, &info, &mut okm).unwrap();
        assert_eq!(okm, exp_okm);

        let mut too_big = std::vec![0x5au8; HKDF_SHA256_MAX_OKM + 1];
        assert_eq!(
            hkdf_sha256(&salt, &ikm, &info, &mut too_big),
            Err(Error::InvalidInput)
        );
        assert!(too_big.iter().all(|&b| b == 0));
    }

    #[test]
    fn batch_and_cross_tier_match_single() {
        let _guard = CapMaskGuard::new();
        let mut bufs: std::vec::Vec<std::vec::Vec<u8>> = (0..19)
            .map(|i| {
                let len = match i % 5 {
                    0 => 0,
                    1 => 55,
                    2 => 64,
                    3 => 130,
                    _ => 513,
                };
                (0..len).map(|j| ((i * 31 + j * 17) & 0xff) as u8).collect()
            })
            .collect();
        let slices: std::vec::Vec<&[u8]> = bufs.iter().map(|v| v.as_slice()).collect();

        let baseline_singles: std::vec::Vec<[u8; 32]> =
            slices.iter().map(|s| Sha256::digest(s).unwrap()).collect();

        for &mask in TEST_TIER_MASKS {
            let _ = set_cap_mask(mask);
            let mut batch_out = [[0u8; 32]; 19];
            Sha256::digest_batch(&slices, &mut batch_out).unwrap();
            for (j, (&s, &b)) in slices.iter().zip(batch_out.iter()).enumerate() {
                assert_eq!(Sha256::digest(s).unwrap(), baseline_singles[j]);
                assert_eq!(b, baseline_singles[j]);
            }
        }

        let mut dirty_batch = [[0x5au8; 32]; 2];
        assert_eq!(
            Sha256::digest_batch(&[b"only-one".as_slice()], &mut dirty_batch),
            Err(Error::InvalidInput)
        );
        assert_eq!(dirty_batch, [[0u8; 32]; 2]);

        let _ = set_cap_mask(0);
        assert_eq!(Sha256::digest(b"abc"), Err(Error::UnsupportedCpu));
        let mut batch_out = [[0x5au8; 32]; 2];
        assert_eq!(
            Sha256::digest_batch(&[b"a".as_slice(), b"b".as_slice()], &mut batch_out),
            Err(Error::UnsupportedCpu)
        );
        assert_eq!(batch_out, [[0u8; 32]; 2]);

        let _ = set_cap_mask(u64::MAX);
        bufs.clear();
    }
}
