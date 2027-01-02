use crate::arch::{Aes256GcmKeyRaw, Aes256GcmOps};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_x86_asm!("aes/aes256gcm_aesni.s");
include_x86_asm!("aes/aes256gcm_vaes256.s");
include_x86_asm!("aes/aes256gcm_vaes.s");

unsafe extern "C" {
    fn turkey_aes256gcm_init_aesni(k: *mut Aes256GcmKeyRaw, raw_key: *const u8);
    fn turkey_aes256_encrypt_block_aesni(out: *mut u8, rk: *const u8, inp: *const u8);
    fn turkey_ghash_update_aesni(
        k: *const Aes256GcmKeyRaw,
        acc: *mut u8,
        blocks: *const u8,
        num_blocks: usize,
    );
    fn turkey_aes256gcm_ctr_ghash_enc_aesni(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        pt: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_ctr_ghash_dec_aesni(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        ct: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_seal_aesni(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        pt: *const u8,
        pt_len: usize,
    );
    fn turkey_aes256gcm_open_aesni(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        exp_tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        ct: *const u8,
        ct_len: usize,
    );

    fn turkey_aes256gcm_init_vaes256(k: *mut Aes256GcmKeyRaw, raw_key: *const u8);
    fn turkey_ghash_update_vaes256(
        k: *const Aes256GcmKeyRaw,
        acc: *mut u8,
        blocks: *const u8,
        num_blocks: usize,
    );
    fn turkey_aes256gcm_ctr_ghash_enc_vaes256(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        pt: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_ctr_ghash_dec_vaes256(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        ct: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_seal_vaes256(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        pt: *const u8,
        pt_len: usize,
    );
    fn turkey_aes256gcm_open_vaes256(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        exp_tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        ct: *const u8,
        ct_len: usize,
    );

    fn turkey_aes256gcm_init_vaes(k: *mut Aes256GcmKeyRaw, raw_key: *const u8);
    fn turkey_ghash_update_vaes(
        k: *const Aes256GcmKeyRaw,
        acc: *mut u8,
        blocks: *const u8,
        num_blocks: usize,
    );
    fn turkey_aes256gcm_ctr_ghash_enc_vaes(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        pt: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_ctr_ghash_dec_vaes(
        k: *const Aes256GcmKeyRaw,
        pt: *mut u8,
        ct: *const u8,
        num_blocks: usize,
        ctr_be: *mut u8,
        acc: *mut u8,
    );
    fn turkey_aes256gcm_seal_vaes(
        k: *const Aes256GcmKeyRaw,
        ct: *mut u8,
        tag: *mut u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        pt: *const u8,
        pt_len: usize,
    );
    fn turkey_aes256gcm_open_vaes(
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

static OPS_VAES: Aes256GcmOps = Aes256GcmOps {
    init_key_fn: turkey_aes256gcm_init_vaes,
    enc_block_fn: turkey_aes256_encrypt_block_aesni,
    ghash_blocks_fn: turkey_ghash_update_vaes,
    ctr_ghash_enc_fn: turkey_aes256gcm_ctr_ghash_enc_vaes,
    ctr_ghash_dec_fn: turkey_aes256gcm_ctr_ghash_dec_vaes,
    seal_oneshot_fn: turkey_aes256gcm_seal_vaes,
    open_oneshot_fn: turkey_aes256gcm_open_vaes,
};

static OPS_VAES256: Aes256GcmOps = Aes256GcmOps {
    init_key_fn: turkey_aes256gcm_init_vaes256,
    enc_block_fn: turkey_aes256_encrypt_block_aesni,
    ghash_blocks_fn: turkey_ghash_update_vaes256,
    ctr_ghash_enc_fn: turkey_aes256gcm_ctr_ghash_enc_vaes256,
    ctr_ghash_dec_fn: turkey_aes256gcm_ctr_ghash_dec_vaes256,
    seal_oneshot_fn: turkey_aes256gcm_seal_vaes256,
    open_oneshot_fn: turkey_aes256gcm_open_vaes256,
};

static OPS_AESNI: Aes256GcmOps = Aes256GcmOps {
    init_key_fn: turkey_aes256gcm_init_aesni,
    enc_block_fn: turkey_aes256_encrypt_block_aesni,
    ghash_blocks_fn: turkey_ghash_update_aesni,
    ctr_ghash_enc_fn: turkey_aes256gcm_ctr_ghash_enc_aesni,
    ctr_ghash_dec_fn: turkey_aes256gcm_ctr_ghash_dec_aesni,
    seal_oneshot_fn: turkey_aes256gcm_seal_aesni,
    open_oneshot_fn: turkey_aes256gcm_open_aesni,
};

static BACKENDS: [Backend<Aes256GcmOps>; 3] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512 | CpuCaps::X86_VAES,
        ops: &OPS_VAES,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_VAES256,
        ops: &OPS_VAES256,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE,
        ops: &OPS_AESNI,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Aes256GcmOps> {
    dispatch_pick(&BACKENDS)
}
