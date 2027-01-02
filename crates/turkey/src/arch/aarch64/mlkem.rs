use crate::arch::{MlKemOps, MlKemPoly};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_arm64_asm!("mlkem/mlkem_neon.s");

unsafe extern "C" {
    fn turkey_mlkem_ntt_neon(r: *mut i16);
    fn turkey_mlkem_ntt_reduce_keccak_neon(r: *mut i16, kst: *mut u64);
    fn turkey_mlkem_poly_add_neon(r: *mut i16, a: *const i16, b: *const i16);
    fn turkey_mlkem_poly_reduce_neon(r: *mut i16);
    fn turkey_mlkem_poly_tomont_neon(r: *mut i16);
    fn turkey_mlkem_poly_tobytes_neon(out: *mut u8, a: *const i16);
    fn turkey_mlkem_poly_frombytes_unchecked_neon(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_frombytes_checked_neon(r: *mut i16, inp: *const u8) -> i32;
    fn turkey_mlkem_poly_decompress_d4_neon(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d5_neon(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d10_neon(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d11_neon(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_cbd_eta2_neon(r: *mut i16, buf: *const u8);
    fn turkey_mlkem_cbd_eta3_neon(r: *mut i16, buf: *const u8);
    fn turkey_mlkem_rej_uniform_neon(
        r: *mut i16,
        len: usize,
        buf: *const u8,
        buflen: usize,
    ) -> usize;
    fn turkey_mlkem_dot_neon(out: *mut i16, a: *const MlKemPoly, b: *const MlKemPoly, k: u32);
    fn turkey_mlkem_matvec_dot_neon(
        u_out: *mut MlKemPoly,
        v_out: *mut MlKemPoly,
        a_mat: *const MlKemPoly,
        t_hat: *const MlKemPoly,
        y_hat: *const MlKemPoly,
        k: u32,
    );
    fn turkey_mlkem_invntt_add_compress_d10_neon(out: *mut u8, u: *mut i16, e1: *const i16);
    fn turkey_mlkem_invntt_add_compress_d11_neon(out: *mut u8, u: *mut i16, e1: *const i16);
    fn turkey_mlkem_invntt_add_msg_compress_d4_neon(
        out: *mut u8,
        v: *mut i16,
        e2: *const i16,
        msg: *const u8,
    );
    fn turkey_mlkem_invntt_add_msg_compress_d5_neon(
        out: *mut u8,
        v: *mut i16,
        e2: *const i16,
        msg: *const u8,
    );
    fn turkey_mlkem_invntt_sub_tomsg_neon(msg: *mut u8, mp: *mut i16, v: *const i16);
}

const BASE: MlKemOps = MlKemOps {
    ntt_fn: turkey_mlkem_ntt_neon,
    ntt_reduce_keccak_fn: None,
    poly_add_fn: turkey_mlkem_poly_add_neon,
    poly_reduce_fn: turkey_mlkem_poly_reduce_neon,
    poly_tomont_fn: turkey_mlkem_poly_tomont_neon,
    poly_tobytes_fn: turkey_mlkem_poly_tobytes_neon,
    poly_frombytes_unchecked_fn: turkey_mlkem_poly_frombytes_unchecked_neon,
    poly_frombytes_checked_fn: turkey_mlkem_poly_frombytes_checked_neon,
    decompress_d4_fn: turkey_mlkem_poly_decompress_d4_neon,
    decompress_d5_fn: turkey_mlkem_poly_decompress_d5_neon,
    decompress_d10_fn: turkey_mlkem_poly_decompress_d10_neon,
    decompress_d11_fn: turkey_mlkem_poly_decompress_d11_neon,
    cbd_eta2_fn: turkey_mlkem_cbd_eta2_neon,
    cbd_eta3_fn: turkey_mlkem_cbd_eta3_neon,
    rej_uniform_fn: turkey_mlkem_rej_uniform_neon,
    dot_fn: turkey_mlkem_dot_neon,
    matvec_dot_fn: turkey_mlkem_matvec_dot_neon,
    invntt_add_compress_d10_fn: turkey_mlkem_invntt_add_compress_d10_neon,
    invntt_add_compress_d11_fn: turkey_mlkem_invntt_add_compress_d11_neon,
    invntt_add_msg_compress_d4_fn: turkey_mlkem_invntt_add_msg_compress_d4_neon,
    invntt_add_msg_compress_d5_fn: turkey_mlkem_invntt_add_msg_compress_d5_neon,
    invntt_sub_tomsg_fn: turkey_mlkem_invntt_sub_tomsg_neon,
};

static OPS_NEON_SHA3: MlKemOps = BASE;

static OPS_NEON: MlKemOps = MlKemOps {
    ntt_reduce_keccak_fn: Some(turkey_mlkem_ntt_reduce_keccak_neon),
    ..BASE
};

static BACKENDS: [Backend<MlKemOps>; 2] = [
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA3,
        ops: &OPS_NEON_SHA3,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE,
        ops: &OPS_NEON,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static MlKemOps> {
    dispatch_pick(&BACKENDS)
}
