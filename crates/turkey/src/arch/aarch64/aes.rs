use crate::arch::{Aes256GcmKeyRaw, Aes256GcmOps};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_arm64_asm!("aes/aes256gcm_arm64.s");
include_arm64_asm!("aes/aes256gcm_sha3_arm64.s");

unsafe extern "C" {
    fn turkey_aes256gcm_init_arm64(k: *mut Aes256GcmKeyRaw, raw_key: *const u8);
    fn turkey_aes256_encrypt_block_arm64(out: *mut u8, rk: *const u8, inp: *const u8);
    fn turkey_ghash_update_arm64(
        k: *const Aes256GcmKeyRaw,
        acc: *mut u8,
        blocks: *const u8,
        num_blocks: usize,
    );
    fn turkey_aes256gcm_ctr_ghash_enc_arm64(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        pt: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_ctr_ghash_dec_arm64(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        ct: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_seal_arm64(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        pt: *const u8,
        pt_len: usize,
    );
    fn turkey_aes256gcm_open_arm64(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        exp_tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        ct: *const u8,
        ct_len: usize,
    );

    fn turkey_ghash_update_arm64_sha3(
        k: *const Aes256GcmKeyRaw,
        acc: *mut u8,
        blocks: *const u8,
        num_blocks: usize,
    );
    fn turkey_aes256gcm_ctr_ghash_enc_arm64_sha3(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        pt: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_ctr_ghash_dec_arm64_sha3(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        ct: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_seal_arm64_sha3(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        pt: *const u8,
        pt_len: usize,
    );
    fn turkey_aes256gcm_open_arm64_sha3(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        exp_tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        ct: *const u8,
        ct_len: usize,
    );
}

const BASE: Aes256GcmOps = Aes256GcmOps {
    init_key_fn: turkey_aes256gcm_init_arm64,
    enc_block_fn: turkey_aes256_encrypt_block_arm64,
    ghash_blocks_fn: turkey_ghash_update_arm64,
    ctr_ghash_enc_fn: turkey_aes256gcm_ctr_ghash_enc_arm64,
    ctr_ghash_dec_fn: turkey_aes256gcm_ctr_ghash_dec_arm64,
    seal_oneshot_fn: turkey_aes256gcm_seal_arm64,
    open_oneshot_fn: turkey_aes256gcm_open_arm64,
};

static OPS_SHA3: Aes256GcmOps = Aes256GcmOps {
    ghash_blocks_fn: turkey_ghash_update_arm64_sha3,
    ctr_ghash_enc_fn: turkey_aes256gcm_ctr_ghash_enc_arm64_sha3,
    ctr_ghash_dec_fn: turkey_aes256gcm_ctr_ghash_dec_arm64_sha3,
    seal_oneshot_fn: turkey_aes256gcm_seal_arm64_sha3,
    open_oneshot_fn: turkey_aes256gcm_open_arm64_sha3,
    ..BASE
};

static OPS_ARM64: Aes256GcmOps = BASE;

static BACKENDS: [Backend<Aes256GcmOps>; 2] = [
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA3,
        ops: &OPS_SHA3,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE,
        ops: &OPS_ARM64,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Aes256GcmOps> {
    dispatch_pick(&BACKENDS)
}
