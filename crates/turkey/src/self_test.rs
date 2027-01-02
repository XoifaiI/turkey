#![deny(unsafe_code)]

use crate::aegis::{Aegis128L, Aegis128LMacKey, Aegis128X4, Aegis256, Aegis256X4};
use crate::aes::Aes256GcmKey;
use crate::blake3::Blake3;
use crate::chacha::{
    ChaCha20Poly1305, STREAM_ABYTES, StreamPull, StreamPush, StreamTag, XChaCha20Poly1305,
};
use crate::cpu::{CpuCaps, caps};
use crate::ct::{SecretBuf, bit_to_mask_u64, ct_cmp, select_u64};
use crate::curve25519::{
    ED25519_BATCH_WS_BYTES, Ed25519, Ed25519BatchItem, Ed25519Signer, Ed25519Verifier, X25519,
};
use crate::error::Error;
use crate::keccak::{Sha3_256, Shake128, Shake256};
use crate::mldsa::{
    MLDSA_WS_BYTES, MLDSA65_PK_BYTES, MLDSA65_SIG_BYTES, MLDSA65_SK_BYTES, MlDsa65, MlDsa65Signer,
    MlDsa65Verifier, MlDsaSignOpts,
};
use crate::rng::Rng;
use crate::sha2::{HmacSha256Key, HmacSha512Key, Sha256, Sha512, hkdf_sha256, hkdf_sha512};
use crate::slhdsa::{
    SLHDSA_WS_BYTES, SlhDsa, SlhDsaParams, SlhDsaSha2_128f, SlhDsaSha2_128fSigner,
    SlhDsaSha2_128fVerifier, SlhDsaShake128f, SlhDsaShake128fSigner, SlhDsaShake128fVerifier,
    SlhDsaSignOpts,
};
use crate::ws::Workspace;
use crate::xwing::{XWING_CT_BYTES, XWING_EK_BYTES, XWING_WS_BYTES, XWing, XWingDk, XWingEk};

pub const SELF_TEST_WS_BYTES: usize = 163_840;

fn check_cpu_baseline() -> Result<(), Error> {
    #[cfg(target_arch = "x86_64")]
    {
        if !caps().contains(CpuCaps::X86_BASELINE) {
            return Err(Error::UnsupportedCpu);
        }
        Ok(())
    }
    #[cfg(target_arch = "aarch64")]
    {
        if !caps().contains(CpuCaps::ARM64_BASELINE) {
            return Err(Error::UnsupportedCpu);
        }
        Ok(())
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(Error::UnsupportedCpu)
    }
}

#[inline(never)]
fn st_core_ct() -> Result<(), Error> {
    let a: [u8; 16] = core::array::from_fn(|i| (i + 1) as u8);
    let mut b = a;
    if !ct_cmp(&a, &b) {
        return Err(Error::SelfTest);
    }
    b[15] ^= 0x01;
    if ct_cmp(&a, &b) {
        return Err(Error::SelfTest);
    }
    let m1 = bit_to_mask_u64(1);
    let m0 = bit_to_mask_u64(0);
    if select_u64(m1, 0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00) != 0x1122_3344_5566_7788 {
        return Err(Error::SelfTest);
    }
    if select_u64(m0, 0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00) != 0x99aa_bbcc_ddee_ff00 {
        return Err(Error::SelfTest);
    }
    Ok(())
}

#[inline(never)]
fn st_hashes_and_kdfs() -> Result<(), Error> {
    const SHA3_256_EMPTY: [u8; 32] = [
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6,
        0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8,
        0x43, 0x4a,
    ];
    const SHA256_ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    const SHA512_ABC_PREFIX: [u8; 8] = [0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba];
    const BLAKE3_EMPTY: [u8; 32] = [
        0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9,
        0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f,
        0x32, 0x62,
    ];
    const HMAC256_TC2: [u8; 32] = [
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75,
        0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec,
        0x38, 0x43,
    ];
    const HMAC512_TC2_PREFIX: [u8; 8] = [0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2];
    const HKDF256_TC1_PREFIX: [u8; 8] = [0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a];
    const HKDF512_TC1_PREFIX: [u8; 8] = [0x83, 0x23, 0x90, 0x08, 0x6c, 0xda, 0x71, 0xfb];
    const SHAKE128_EMPTY_PREFIX: [u8; 8] = [0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d];
    const SHAKE256_EMPTY_PREFIX: [u8; 8] = [0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13];

    let d32 = Sha3_256::digest(b"").map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&d32, &SHA3_256_EMPTY) {
        return Err(Error::SelfTest);
    }

    let mut s_out = [0u8; 32];
    Shake128::squeeze(b"", &mut s_out).map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&s_out[..8], &SHAKE128_EMPTY_PREFIX) {
        return Err(Error::SelfTest);
    }
    Shake256::squeeze(b"", &mut s_out).map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&s_out[..8], &SHAKE256_EMPTY_PREFIX) {
        return Err(Error::SelfTest);
    }

    let d32 = Sha256::digest(b"abc").map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&d32, &SHA256_ABC) {
        return Err(Error::SelfTest);
    }
    let d64 = Sha512::digest(b"abc").map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&d64[..8], &SHA512_ABC_PREFIX) {
        return Err(Error::SelfTest);
    }
    let b3 = Blake3::digest(b"").map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&b3, &BLAKE3_EMPTY) {
        return Err(Error::SelfTest);
    }

    let h256 = HmacSha256Key::new(b"Jefe")
        .and_then(|k| k.mac(b"what do ya want for nothing?"))
        .map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&h256, &HMAC256_TC2) {
        return Err(Error::SelfTest);
    }
    let h512 = HmacSha512Key::new(b"Jefe")
        .and_then(|k| k.mac(b"what do ya want for nothing?"))
        .map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&h512[..8], &HMAC512_TC2_PREFIX) {
        return Err(Error::SelfTest);
    }

    let ikm = [0x0bu8; 22];
    let salt: [u8; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let mut okm = SecretBuf::<42>::zeroed();
    hkdf_sha256(&salt, &ikm, &info, okm.as_mut()).map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&okm[..8], &HKDF256_TC1_PREFIX) {
        return Err(Error::SelfTest);
    }
    hkdf_sha512(&salt, &ikm, &info, okm.as_mut()).map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&okm[..8], &HKDF512_TC1_PREFIX) {
        return Err(Error::SelfTest);
    }
    Ok(())
}

#[inline(never)]
fn st_aeads() -> Result<(), Error> {
    const GCM_TC13_TAG: [u8; 16] = [
        0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb, 0x73,
        0x8b,
    ];
    let zkey = [0u8; 32];
    let ziv = [0u8; 12];
    let gkey = Aes256GcmKey::new(&zkey).map_err(|_| Error::SelfTest)?;
    let mut tag = gkey
        .seal(&ziv, b"", b"", &mut [])
        .map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&tag, &GCM_TC13_TAG) {
        return Err(Error::SelfTest);
    }
    tag[0] ^= 0x01;
    if gkey.open(&ziv, b"", b"", &tag, &mut []) != Err(Error::BadTag) {
        return Err(Error::SelfTest);
    }

    let key: [u8; 32] = core::array::from_fn(|i| 0x80u8.wrapping_add(i as u8));
    let nonce24: [u8; 24] = core::array::from_fn(|i| 0x40u8.wrapping_add(i as u8));
    let pt: [u8; 48] = core::array::from_fn(|i| (i as u8) ^ 0x5a);
    let mut ct = [0u8; 48];
    let mut dec = SecretBuf::<48>::zeroed();

    let mut xtag =
        XChaCha20Poly1305::seal(&key, &nonce24, b"", &pt, &mut ct).map_err(|_| Error::SelfTest)?;
    XChaCha20Poly1305::open(&key, &nonce24, b"", &ct, &xtag, dec.as_mut())
        .map_err(|_| Error::SelfTest)?;
    if !ct_cmp(dec.as_ref(), &pt) {
        return Err(Error::SelfTest);
    }
    xtag[15] ^= 0x01;
    if XChaCha20Poly1305::open(&key, &nonce24, b"", &ct, &xtag, dec.as_mut()) != Err(Error::BadTag)
    {
        return Err(Error::SelfTest);
    }

    let (mut push, hdr) = StreamPush::new(&key, &nonce24).map_err(|_| Error::SelfTest)?;
    let mut pull = StreamPull::new(&hdr, &key).map_err(|_| Error::SelfTest)?;
    let mut stream_ct = [0u8; 48 + STREAM_ABYTES];
    push.push(StreamTag::Final, b"", &pt, &mut stream_ct)
        .map_err(|_| Error::SelfTest)?;
    let got_tag = pull
        .pull(b"", &stream_ct, dec.as_mut())
        .map_err(|_| Error::SelfTest)?;
    if got_tag != StreamTag::Final || !ct_cmp(dec.as_ref(), &pt) {
        return Err(Error::SelfTest);
    }

    let mut aegis_k = [0u8; 16];
    aegis_k[0] = 0x10;
    aegis_k[1] = 0x01;
    let mut aegis_n = [0u8; 16];
    aegis_n[0] = 0x10;
    aegis_n[2] = 0x02;
    let aegis_pt = [0u8; 16];
    const AEGIS_CT_EXP: [u8; 16] = [
        0xc1, 0xc0, 0xe5, 0x8b, 0xd9, 0x13, 0x00, 0x6f, 0xeb, 0xa0, 0x0f, 0x4b, 0x3c, 0xc3, 0x59,
        0x4e,
    ];
    const AEGIS_TAG_EXP: [u8; 16] = [
        0xab, 0xe0, 0xec, 0xe8, 0x0c, 0x24, 0x86, 0x8a, 0x22, 0x6a, 0x35, 0xd1, 0x6b, 0xda, 0xe3,
        0x7a,
    ];
    let mut act = [0u8; 16];
    let mut adec = SecretBuf::<16>::zeroed();
    let mut atag16 = Aegis128L::seal(&aegis_k, &aegis_n, b"", &aegis_pt, &mut act)
        .map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&act, &AEGIS_CT_EXP) || !ct_cmp(&atag16, &AEGIS_TAG_EXP) {
        return Err(Error::SelfTest);
    }
    Aegis128L::open(&aegis_k, &aegis_n, b"", &act, &atag16, adec.as_mut())
        .map_err(|_| Error::SelfTest)?;
    if !ct_cmp(adec.as_ref(), &aegis_pt) {
        return Err(Error::SelfTest);
    }
    atag16[0] ^= 0x01;
    if Aegis128L::open(&aegis_k, &aegis_n, b"", &act, &atag16, adec.as_mut()) != Err(Error::BadTag)
    {
        return Err(Error::SelfTest);
    }

    let mkey = Aegis128LMacKey::new(&aegis_k, &aegis_n).map_err(|_| Error::SelfTest)?;
    let mut mtag = mkey.mac(&pt).map_err(|_| Error::SelfTest)?;
    mkey.verify(&mtag, &pt).map_err(|_| Error::SelfTest)?;
    mtag[15] ^= 0x80;
    if mkey.verify(&mtag, &pt) != Err(Error::BadTag) {
        return Err(Error::SelfTest);
    }

    let nonce32: [u8; 32] = core::array::from_fn(|i| 0x30u8.wrapping_add(i as u8));
    let mut atag32 =
        Aegis256::seal_256(&key, &nonce32, b"", &pt, &mut ct).map_err(|_| Error::SelfTest)?;
    Aegis256::open(&key, &nonce32, b"", &ct, &atag32, dec.as_mut()).map_err(|_| Error::SelfTest)?;
    if !ct_cmp(dec.as_ref(), &pt) {
        return Err(Error::SelfTest);
    }
    atag32[0] ^= 0x01;
    if Aegis256::open(&key, &nonce32, b"", &ct, &atag32, dec.as_mut()) != Err(Error::BadTag) {
        return Err(Error::SelfTest);
    }

    Ok(())
}

#[inline(never)]
fn st_curve25519() -> Result<(), Error> {
    const ALICE_SK: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    const ALICE_PK_EXP: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7,
        0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b,
        0x4e, 0x6a,
    ];
    let pk = X25519::public_from_secret(&ALICE_SK).map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&pk, &ALICE_PK_EXP) {
        return Err(Error::SelfTest);
    }

    const ED_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const ED_PK_EXP: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let signer = Ed25519Signer::new(&ED_SEED).map_err(|_| Error::SelfTest)?;
    let ed_pk = signer.public_key();
    if !ct_cmp(&ed_pk, &ED_PK_EXP) {
        return Err(Error::SelfTest);
    }
    let mut sig = signer
        .sign_deterministic(b"")
        .map_err(|_| Error::SelfTest)?;
    let verifier = Ed25519Verifier::new(&ed_pk).map_err(|_| Error::SelfTest)?;
    verifier.verify(&sig, b"").map_err(|_| Error::SelfTest)?;
    Ed25519::verify(&ed_pk, &sig, b"").map_err(|_| Error::SelfTest)?;
    sig[0] ^= 0x01;
    if verifier.verify(&sig, b"").is_ok() || Ed25519::verify(&ed_pk, &sig, b"").is_ok() {
        return Err(Error::SelfTest);
    }
    Ok(())
}

#[inline(never)]
fn st_rng() -> Result<(), Error> {
    const EXP_RNG_FIRST32: [u8; 32] = [
        0xc7, 0x9a, 0x4a, 0x08, 0xc3, 0x42, 0xb3, 0x9b, 0x13, 0x26, 0x8e, 0x41, 0x4a, 0x28, 0xdf,
        0xe0, 0xeb, 0x24, 0xf7, 0x1e, 0xe0, 0x6f, 0xa7, 0x85, 0x33, 0x7b, 0x11, 0x08, 0x6f, 0xde,
        0x56, 0x9a,
    ];
    let seed = SecretBuf::<32>::new(core::array::from_fn(|i| 0x5a ^ (i as u8)));
    let mut rng1 = Rng::from_seed(seed.as_ref(), b"").map_err(|_| Error::SelfTest)?;
    let mut rng2 = Rng::from_seed(seed.as_ref(), b"").map_err(|_| Error::SelfTest)?;
    let mut out1 = SecretBuf::<64>::zeroed();
    let mut out2 = SecretBuf::<64>::zeroed();
    rng1.fill_bytes(out1.as_mut())
        .map_err(|_| Error::SelfTest)?;
    rng2.fill_bytes(out2.as_mut())
        .map_err(|_| Error::SelfTest)?;
    if !ct_cmp(&out1[..32], &EXP_RNG_FIRST32) || !ct_cmp(out1.as_ref(), out2.as_ref()) {
        return Err(Error::SelfTest);
    }
    rng1.reseed(seed.as_ref(), b"")
        .map_err(|_| Error::SelfTest)?;
    rng1.fill_bytes(&mut out1[..32])
        .map_err(|_| Error::SelfTest)?;
    rng2.fill_bytes(&mut out2[..32])
        .map_err(|_| Error::SelfTest)?;
    if ct_cmp(&out1[..32], &out2[..32]) {
        return Err(Error::SelfTest);
    }
    Ok(())
}

#[inline(never)]
fn st_xwing_ws(ws: &mut Workspace<'_>) -> Result<(), Error> {
    let seed32 = SecretBuf::new(core::array::from_fn(|i| (i + 1) as u8));
    let rand64 = SecretBuf::new(core::array::from_fn(|i| 0x40u8.wrapping_add(i as u8)));
    let mut ss1 = SecretBuf::<32>::zeroed();
    let mut ss2 = SecretBuf::<32>::zeroed();

    ws.secret_scope(|arena| {
        let sub_buf = arena.alloc_aligned(XWING_WS_BYTES, 64)?;
        let xek_bytes = arena.alloc_aligned(XWING_EK_BYTES, 64)?;
        let xct = arena.alloc_aligned(XWING_CT_BYTES, 64)?;
        let mut sub_ws = Workspace::new(sub_buf);

        XWing::keygen_from_seed(xek_bytes, None, &seed32, &mut sub_ws)?;
        {
            let xek = XWingEk::new(xek_bytes, &mut sub_ws)?;
            xek.encaps(xct, &mut ss1, &rand64, &mut sub_ws)?;
        }
        {
            let xdk = XWingDk::from_seed(&seed32, &mut sub_ws)?;
            xdk.decaps(&mut ss2, xct, &mut sub_ws)?;
        }
        if !ct_cmp(ss1.as_ref(), ss2.as_ref()) {
            return Err(Error::SelfTest);
        }
        XWing::encaps(xct, &mut ss2, xek_bytes, &rand64, &mut sub_ws)?;
        if !ct_cmp(ss1.as_ref(), ss2.as_ref()) {
            return Err(Error::SelfTest);
        }
        Ok(())
    })
}

#[inline(never)]
fn st_mldsa_sign_phase(
    seed32: &[u8; 32],
    msg: &[u8],
    dpk: &mut [u8],
    dsk: &mut [u8],
    dsig: &mut [u8],
    sub_ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    MlDsa65::keygen_from_seed(dpk, Some(dsk), seed32, sub_ws)?;
    let signer = MlDsa65Signer::from_expanded(dsk, sub_ws)?;
    signer.sign(dsig, msg, b"", MlDsaSignOpts::deterministic(), sub_ws)?;
    Ok(())
}

#[inline(never)]
fn st_mldsa_verify_phase(
    msg: &[u8],
    dpk: &[u8],
    dsig: &mut [u8],
    sub_ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let verifier = MlDsa65Verifier::new(dpk, sub_ws)?;
    verifier.verify(dsig, msg, b"", sub_ws)?;
    MlDsa65::verify(dpk, dsig, msg, b"", sub_ws)?;
    dsig[0] ^= 0x01;
    if verifier.verify(dsig, msg, b"", sub_ws).is_ok()
        || MlDsa65::verify(dpk, dsig, msg, b"", sub_ws).is_ok()
    {
        return Err(Error::SelfTest);
    }
    Ok(())
}

#[inline(never)]
fn st_mldsa_ws(ws: &mut Workspace<'_>) -> Result<(), Error> {
    let seed32 = SecretBuf::new(core::array::from_fn(|i| (i + 1) as u8));
    let msg = b"selftest";
    ws.secret_scope(|arena| {
        let sub_buf = arena.alloc_aligned(MLDSA_WS_BYTES, 64)?;
        let dpk = arena.alloc_aligned(MLDSA65_PK_BYTES, 64)?;
        let dsk = arena.alloc_aligned(MLDSA65_SK_BYTES, 64)?;
        let dsig = arena.alloc_aligned(MLDSA65_SIG_BYTES, 64)?;
        let mut sub_ws = Workspace::new(sub_buf);

        st_mldsa_sign_phase(&seed32, msg, dpk, dsk, dsig, &mut sub_ws)?;
        st_mldsa_verify_phase(msg, dpk, dsig, &mut sub_ws)?;
        Ok(())
    })
}

#[inline(never)]
fn st_slhdsa_ws(ws: &mut Workspace<'_>) -> Result<(), Error> {
    let slh_seed = SecretBuf::<{ SlhDsaSha2_128f::SEED_BYTES }>::new(core::array::from_fn(|i| {
        0x70u8.wrapping_add(i as u8)
    }));
    let msg = b"slhtest!";

    ws.secret_scope(|arena| {
        let sub_buf = arena.alloc_aligned(SLHDSA_WS_BYTES, 64)?;
        let ssig = arena.alloc_aligned(SlhDsaSha2_128f::SIG_BYTES, 64)?;
        let mut sub_ws = Workspace::new(sub_buf);

        let mut spk = [0u8; SlhDsaSha2_128f::PK_BYTES];
        let mut ssk = SecretBuf::<{ SlhDsaSha2_128f::SK_BYTES }>::zeroed();

        SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(
            &mut spk,
            Some(ssk.as_mut()),
            slh_seed.as_ref(),
            &mut sub_ws,
        )?;
        let s_sha2 = SlhDsaSha2_128fSigner::from_expanded(ssk.as_ref(), &mut sub_ws)?;
        let v_sha2 = SlhDsaSha2_128fVerifier::new(&spk)?;
        s_sha2.sign(ssig, msg, b"", SlhDsaSignOpts::deterministic(), &mut sub_ws)?;
        v_sha2.verify(ssig, msg, b"", &mut sub_ws)?;
        ssig[0] ^= 0x01;
        if SlhDsa::<SlhDsaSha2_128f>::verify(&spk, ssig, msg, b"", &mut sub_ws).is_ok() {
            return Err(Error::SelfTest);
        }

        SlhDsa::<SlhDsaShake128f>::keygen_from_seed(
            &mut spk,
            Some(ssk.as_mut()),
            slh_seed.as_ref(),
            &mut sub_ws,
        )?;
        let s_shake = SlhDsaShake128fSigner::from_expanded(ssk.as_ref(), &mut sub_ws)?;
        let v_shake = SlhDsaShake128fVerifier::new(&spk)?;
        s_shake.sign(ssig, msg, b"", SlhDsaSignOpts::deterministic(), &mut sub_ws)?;
        v_shake.verify(ssig, msg, b"", &mut sub_ws)?;
        ssig[SlhDsaShake128f::SIG_BYTES - 1] ^= 0x80;
        if SlhDsa::<SlhDsaShake128f>::verify(&spk, ssig, msg, b"", &mut sub_ws).is_ok() {
            return Err(Error::SelfTest);
        }
        Ok(())
    })
}

#[inline(never)]
fn st_blake3_wide(ws: &mut Workspace<'_>) -> Result<(), Error> {
    const LEN: usize = 17 * 1024;
    ws.secret_scope(|arena| {
        let buf = arena.alloc_aligned(LEN, 64)?;
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = ((i * 31 + 7) & 0xff) as u8;
        }
        let d_fast = Blake3::digest(buf)?;
        let mut h = Blake3::new()?;
        for chunk in buf.as_chunks::<64>().0 {
            h.update(chunk)?;
        }
        let d_stream = h.finalize();
        if !ct_cmp(&d_fast, &d_stream) {
            return Err(Error::SelfTest);
        }
        Ok(())
    })
}

#[inline(never)]
fn st_aeads_wide(ws: &mut Workspace<'_>) -> Result<(), Error> {
    const AEAD_LEN: usize = 2560;
    const GCM_LEN: usize = 512;
    const AAD_LEN: usize = 64;

    ws.secret_scope(|arena| {
        let pt = arena.alloc_aligned(AEAD_LEN, 64)?;
        let ct = arena.alloc_aligned(AEAD_LEN, 64)?;
        let dec = arena.alloc_aligned(AEAD_LEN, 64)?;
        let aad = arena.alloc_aligned(AAD_LEN, 64)?;

        for (i, b) in pt.iter_mut().enumerate() {
            *b = ((i * 13 + 3) & 0xff) as u8;
        }
        for (i, b) in aad.iter_mut().enumerate() {
            *b = 0xa0u8.wrapping_add(i as u8);
        }
        let key = SecretBuf::new(core::array::from_fn(|i| 0x10u8.wrapping_add(i as u8)));
        let key16 = SecretBuf::<16>::new(core::array::from_fn(|i| 0x10u8.wrapping_add(i as u8)));
        let iv32: [u8; 32] = core::array::from_fn(|i| 0x20u8.wrapping_add(i as u8));
        let iv12: [u8; 12] = core::array::from_fn(|i| iv32[i]);
        let iv16: [u8; 16] = core::array::from_fn(|i| iv32[i]);

        let gcm_key = Aes256GcmKey::new(&key)?;
        let gcm_tag = gcm_key.seal(&iv12, aad, &pt[..GCM_LEN], &mut ct[..GCM_LEN])?;
        gcm_key.open(&iv12, aad, &ct[..GCM_LEN], &gcm_tag, &mut dec[..GCM_LEN])?;
        if !ct_cmp(&dec[..GCM_LEN], &pt[..GCM_LEN]) {
            return Err(Error::SelfTest);
        }
        ct[255] ^= 0x01;
        if gcm_key.open(&iv12, aad, &ct[..GCM_LEN], &gcm_tag, &mut dec[..GCM_LEN])
            != Err(Error::BadTag)
        {
            return Err(Error::SelfTest);
        }

        let chacha_tag = ChaCha20Poly1305::seal(&key, &iv12, aad, pt, ct)?;
        ChaCha20Poly1305::open(&key, &iv12, aad, ct, &chacha_tag, dec)?;
        if !ct_cmp(dec, pt) {
            return Err(Error::SelfTest);
        }
        ct[2048] ^= 0x80;
        if ChaCha20Poly1305::open(&key, &iv12, aad, ct, &chacha_tag, dec) != Err(Error::BadTag) {
            return Err(Error::SelfTest);
        }

        let tag16 = Aegis128L::seal(key16.as_ref(), &iv16, aad, pt, ct)?;
        Aegis128L::open(key16.as_ref(), &iv16, aad, ct, &tag16, dec)?;
        if !ct_cmp(dec, pt) {
            return Err(Error::SelfTest);
        }
        ct[AEAD_LEN - 1] ^= 0x01;
        if Aegis128L::open(key16.as_ref(), &iv16, aad, ct, &tag16, dec) != Err(Error::BadTag) {
            return Err(Error::SelfTest);
        }

        let tag32 = Aegis128X4::seal_256(key16.as_ref(), &iv16, aad, pt, ct)?;
        Aegis128X4::open(key16.as_ref(), &iv16, aad, ct, &tag32, dec)?;
        if !ct_cmp(dec, pt) {
            return Err(Error::SelfTest);
        }
        ct[AEAD_LEN - 1] ^= 0x01;
        if Aegis128X4::open(key16.as_ref(), &iv16, aad, ct, &tag32, dec) != Err(Error::BadTag) {
            return Err(Error::SelfTest);
        }

        let tag32 = Aegis256X4::seal_256(key.as_ref(), &iv32, aad, pt, ct)?;
        Aegis256X4::open(key.as_ref(), &iv32, aad, ct, &tag32, dec)?;
        if !ct_cmp(dec, pt) {
            return Err(Error::SelfTest);
        }
        ct[AEAD_LEN - 1] ^= 0x01;
        if Aegis256X4::open(key.as_ref(), &iv32, aad, ct, &tag32, dec) != Err(Error::BadTag) {
            return Err(Error::SelfTest);
        }
        Ok(())
    })
}

#[inline(never)]
fn st_shake128_x8() -> Result<(), Error> {
    let inputs: [[u8; 16]; 8] =
        core::array::from_fn(|i| core::array::from_fn(|j| (i * 17 + j) as u8));
    let in_refs: [&[u8]; 8] = core::array::from_fn(|i| inputs[i].as_slice());
    let mut outs_x8 = [[0u8; 32]; 8];
    {
        let [o0, o1, o2, o3, o4, o5, o6, o7] = &mut outs_x8;
        let mut out_refs: [&mut [u8]; 8] = [
            o0.as_mut_slice(),
            o1.as_mut_slice(),
            o2.as_mut_slice(),
            o3.as_mut_slice(),
            o4.as_mut_slice(),
            o5.as_mut_slice(),
            o6.as_mut_slice(),
            o7.as_mut_slice(),
        ];
        Shake128::x8(in_refs, &mut out_refs)?;
    }
    let mut out1 = [0u8; 32];
    for (inp, got) in inputs.iter().zip(outs_x8.iter()) {
        Shake128::squeeze(inp, &mut out1)?;
        if !ct_cmp(&out1, got) {
            return Err(Error::SelfTest);
        }
    }
    Ok(())
}

#[inline(never)]
fn st_curve25519_batch(ws: &mut Workspace<'_>) -> Result<(), Error> {
    let sks: [[u8; 32]; 8] =
        core::array::from_fn(|i| core::array::from_fn(|j| (i * 19 + j + 1) as u8));
    let mut pks = [[0u8; 32]; 8];
    for i in 0..8 {
        pks[i] = X25519::public_from_secret(&sks[(i + 1) & 7])?;
    }
    let mut ss = [[0u8; 32]; 8];
    X25519::exchange_batch(&mut ss[..], &sks[..], &pks)?;
    for &i in &[0usize, 7usize] {
        let one = SecretBuf::new(X25519::exchange(&sks[i], &pks[i])?);
        if !ct_cmp(one.as_ref(), &ss[i]) {
            return Err(Error::SelfTest);
        }
    }

    let msg = b"simd";
    let mut ed_pks = [[0u8; 32]; 8];
    let mut ed_sigs = [[0u8; 64]; 8];
    for i in 0..8 {
        let signer = Ed25519Signer::new(&sks[i])?;
        ed_pks[i] = signer.public_key();
        ed_sigs[i] = signer.sign_deterministic(msg)?;
    }

    let rnd: [u8; 32] = core::array::from_fn(|i| 0x55u8.wrapping_add(i as u8));
    ws.secret_scope(|arena| {
        let sub_buf = arena.alloc_aligned(ED25519_BATCH_WS_BYTES, 64)?;
        let mut sub_ws = Workspace::new(sub_buf);

        let items: [Ed25519BatchItem<'_>; 8] = core::array::from_fn(|i| Ed25519BatchItem {
            pk: &ed_pks[i],
            sig: &ed_sigs[i],
            msg: msg.as_slice(),
        });
        Ed25519::verify_batch(&items, &rnd, &mut sub_ws)?;

        ed_sigs[7][0] ^= 0x01;
        let bad_items: [Ed25519BatchItem<'_>; 8] = core::array::from_fn(|i| Ed25519BatchItem {
            pk: &ed_pks[i],
            sig: &ed_sigs[i],
            msg: msg.as_slice(),
        });
        if Ed25519::verify_batch(&bad_items, &rnd, &mut sub_ws) != Err(Error::InvalidSignature) {
            return Err(Error::SelfTest);
        }
        Ok(())
    })
}

fn self_test_core() -> Result<(), Error> {
    st_core_ct()?;
    st_hashes_and_kdfs()?;
    st_aeads()?;
    st_curve25519()?;
    st_rng()?;
    Ok(())
}

pub fn self_test() -> Result<(), Error> {
    check_cpu_baseline()?;
    self_test_core()
}

pub fn self_test_ws(ws: &mut Workspace<'_>) -> Result<(), Error> {
    check_cpu_baseline()?;
    if ws.remaining() < SELF_TEST_WS_BYTES {
        return Err(Error::BufferTooSmall);
    }
    self_test_core()?;

    let map_err = |e: Error| match e {
        Error::BufferTooSmall => Error::BufferTooSmall,
        _ => Error::SelfTest,
    };
    st_xwing_ws(ws).map_err(map_err)?;
    st_mldsa_ws(ws).map_err(map_err)?;
    st_slhdsa_ws(ws).map_err(map_err)?;
    st_blake3_wide(ws).map_err(map_err)?;
    st_aeads_wide(ws).map_err(map_err)?;
    st_shake128_x8().map_err(map_err)?;
    st_curve25519_batch(ws).map_err(map_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_TIER_MASKS, set_cap_mask};

    #[test]
    fn self_test_full_and_cross_tier() {
        let _guard = CapMaskGuard::new();

        let mut ws_buf = std::vec![0u8; SELF_TEST_WS_BYTES];
        for &mask in TEST_TIER_MASKS {
            set_cap_mask(mask);
            let mut ws = Workspace::new(&mut ws_buf);
            self_test().unwrap();
            self_test_ws(&mut ws).unwrap();
        }

        let mut short_buf = std::vec![0u8; SELF_TEST_WS_BYTES - 1];
        let mut short_ws = Workspace::new(&mut short_buf);
        assert_eq!(self_test_ws(&mut short_ws), Err(Error::BufferTooSmall));

        set_cap_mask(0);
        let mut ws = Workspace::new(&mut ws_buf);
        assert_eq!(self_test(), Err(Error::UnsupportedCpu));
        assert_eq!(self_test_ws(&mut ws), Err(Error::UnsupportedCpu));
        set_cap_mask(u64::MAX);
    }
}
