#![deny(unsafe_code)]

mod batch;
mod batch_msm;
pub(crate) mod comb;
mod ed25519;
pub(crate) mod pippenger;
pub(crate) mod tables;
mod verify;
mod x25519;

pub use batch::{ED25519_BATCH_WS_BYTES, Ed25519BatchItem};
pub use ed25519::{
    ED25519_PK_BYTES, ED25519_RAND_BYTES, ED25519_SEED_BYTES, ED25519_SIG_BYTES, Ed25519,
    Ed25519Signer, Ed25519Verifier,
};
pub use x25519::{X25519, X25519_PK_BYTES, X25519_SK_BYTES, X25519_SS_BYTES, X25519Peer};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, caps, set_cap_mask};
    use crate::error::Error;
    use crate::ws::Workspace;

    fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let bytes = hex.as_bytes();
        let mut out = [0u8; N];
        for i in 0..N {
            let hi = (bytes[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn x25519_rfc7748_vectors_and_tiers() {
        let _guard = CapMaskGuard::new();
        let orig = caps();

        let alice_sk =
            decode_hex::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pk_exp =
            decode_hex::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_sk =
            decode_hex::<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pk_exp =
            decode_hex::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let ss_exp =
            decode_hex::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        for &mask in crate::cpu::TEST_TIER_MASKS {
            set_cap_mask(mask);
            let alice_pk = X25519::public_from_secret(&alice_sk).unwrap();
            let bob_pk = X25519::public_from_secret(&bob_sk).unwrap();
            assert_eq!(alice_pk, alice_pk_exp);
            assert_eq!(bob_pk, bob_pk_exp);

            let ss_a = X25519::exchange(&alice_sk, &bob_pk).unwrap();
            let ss_b = X25519::exchange(&bob_sk, &alice_pk).unwrap();
            assert_eq!(ss_a, ss_exp);
            assert_eq!(ss_b, ss_exp);

            let peer = X25519Peer::new(&bob_pk).unwrap();
            assert_eq!(peer.exchange(&alice_sk).unwrap(), ss_exp);

            let zero_pk = [0u8; 32];
            assert_eq!(
                X25519::exchange(&alice_sk, &zero_pk),
                Err(Error::LowOrderPoint)
            );
            assert_eq!(
                X25519::exchange_raw(&alice_sk, &zero_pk).unwrap(),
                [0u8; 32]
            );
            let low_peer = X25519Peer::new(&zero_pk).unwrap();
            assert_eq!(low_peer.exchange(&alice_sk), Err(Error::LowOrderPoint));
        }

        set_cap_mask(orig.bits());
        let mut sks = [[0u8; 32]; 11];
        let mut pks = [[0u8; 32]; 11];
        for i in 0..11 {
            sks[i].fill((i as u8).wrapping_mul(17).wrapping_add(3));
            pks[i] = X25519::public_from_secret(&sks[i]).unwrap();
        }
        let mut batch_ss = [[0u8; 32]; 11];
        X25519::exchange_batch(&mut batch_ss, &sks, &pks).unwrap();
        for i in 0..11 {
            assert_eq!(batch_ss[i], X25519::exchange(&sks[i], &pks[i]).unwrap());
        }

        set_cap_mask(u64::MAX);
    }

    #[test]
    fn ed25519_rfc8032_vectors_and_tiers() {
        let _guard = CapMaskGuard::new();

        let seed1 =
            decode_hex::<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk1_exp =
            decode_hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1_exp = decode_hex::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );

        let seed2 =
            decode_hex::<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk2_exp =
            decode_hex::<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig2_exp = decode_hex::<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );

        for &mask in crate::cpu::TEST_TIER_MASKS {
            set_cap_mask(mask);
            let s1 = Ed25519Signer::new(&seed1).unwrap();
            assert_eq!(s1.public_key(), pk1_exp);
            assert_eq!(Ed25519::keygen_from_seed(&seed1).unwrap(), pk1_exp);
            let sig1 = s1.sign_deterministic_checked(b"").unwrap();
            assert_eq!(sig1, sig1_exp);
            Ed25519::verify(&pk1_exp, &sig1, b"").unwrap();
            let v1 = Ed25519Verifier::new(&pk1_exp).unwrap();
            v1.verify(&sig1, b"").unwrap();

            assert_eq!(
                Ed25519::verify(&pk1_exp, &sig1, b"x"),
                Err(Error::InvalidSignature)
            );
            let mut bad_sig = sig1;
            bad_sig[0] ^= 1;
            assert_eq!(v1.verify(&bad_sig, b""), Err(Error::InvalidSignature));

            let s2 = Ed25519Signer::new(&seed2).unwrap();
            assert_eq!(s2.public_key(), pk2_exp);
            let sig2 = s2.sign_deterministic(b"\x72").unwrap();
            assert_eq!(sig2, sig2_exp);
            Ed25519::verify(&pk2_exp, &sig2, b"\x72").unwrap();

            let rnd = [0x42u8; 32];
            let hedged = s2.sign_checked(b"\x72", &rnd).unwrap();
            assert_ne!(hedged, sig2_exp);
            Ed25519::verify(&pk2_exp, &hedged, b"\x72").unwrap();
        }

        set_cap_mask(u64::MAX);
    }

    #[test]
    fn ed25519_batch_verify_and_bisection_filter() {
        let _guard = CapMaskGuard::new();

        const N: usize = 32;
        let mut pks = [[0u8; 32]; N];
        let mut sigs = [[0u8; 64]; N];
        let mut msgs = [[0u8; 16]; N];

        for i in 0..N {
            let mut seed = [0u8; 32];
            seed[0] = (i % 7) as u8;
            seed[1] = 0xa5;
            let signer = Ed25519Signer::new(&seed).unwrap();
            pks[i] = signer.public_key();
            msgs[i].fill(i as u8);
            sigs[i] = signer.sign_deterministic(&msgs[i]).unwrap();
        }

        let rnd = [0x99u8; 32];
        let mut ws_buf = std::vec![0u8; ED25519_BATCH_WS_BYTES];

        for &mask in crate::cpu::TEST_TIER_MASKS {
            set_cap_mask(mask);
            let mut ws = Workspace::new(&mut ws_buf);
            let items: std::vec::Vec<Ed25519BatchItem<'_>> = (0..N)
                .map(|i| Ed25519BatchItem {
                    pk: &pks[i],
                    sig: &sigs[i],
                    msg: &msgs[i],
                })
                .collect();

            Ed25519::verify_batch(&items, &rnd, &mut ws).unwrap();

            let mut bad_sigs = sigs;
            bad_sigs[5][10] ^= 0x80;
            bad_sigs[23][40] ^= 0x01;
            let bad_items: std::vec::Vec<Ed25519BatchItem<'_>> = (0..N)
                .map(|i| Ed25519BatchItem {
                    pk: &pks[i],
                    sig: &bad_sigs[i],
                    msg: &msgs[i],
                })
                .collect();

            assert_eq!(
                Ed25519::verify_batch(&bad_items, &rnd, &mut ws),
                Err(Error::InvalidSignature)
            );
            let mut valid = [false; N];
            Ed25519::verify_batch_filter(&mut valid, &bad_items, &rnd, &mut ws).unwrap();
            for (i, &v) in valid.iter().enumerate() {
                assert_eq!(v, i != 5 && i != 23, "mismatch at index {i}");
            }
        }

        set_cap_mask(u64::MAX);
    }

    #[test]
    fn x25519_peer_exchange_raw_low_order_and_twist() {
        let _guard = CapMaskGuard::new();
        let sk =
            decode_hex::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let low_order_u: [[u8; 32]; 8] = [
            decode_hex::<32>("0000000000000000000000000000000000000000000000000000000000000000"),
            decode_hex::<32>("0100000000000000000000000000000000000000000000000000000000000000"),
            decode_hex::<32>("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
            decode_hex::<32>("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            decode_hex::<32>("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            decode_hex::<32>("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            decode_hex::<32>("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            decode_hex::<32>("0000000000000000000000000000000000000000000000000000000000000080"),
        ];
        let mut twist_u = [0u8; 32];
        twist_u[0] = 2;

        for &mask in crate::cpu::TEST_TIER_MASKS {
            set_cap_mask(mask);
            for u in &low_order_u {
                let peer = X25519Peer::new(u).unwrap();
                assert_eq!(peer.exchange(&sk), Err(Error::LowOrderPoint));
                assert_eq!(peer.exchange_raw(&sk).unwrap(), [0u8; 32]);
            }
            let twist_peer = X25519Peer::new(&twist_u).unwrap();
            let twist_ss = X25519::exchange(&sk, &twist_u).unwrap();
            assert_eq!(twist_peer.exchange(&sk).unwrap(), twist_ss);
            assert_eq!(twist_peer.exchange_raw(&sk).unwrap(), twist_ss);
        }

        set_cap_mask(0);
        let peer_err = X25519Peer::new(&twist_u);
        assert_eq!(peer_err.unwrap_err(), Error::UnsupportedCpu);
        set_cap_mask(u64::MAX);
    }
}
