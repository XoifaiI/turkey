use crate::arch::{MlKemOps, MlKemPoly};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_x86_asm!("mlkem/mlkem_avx2.s");
include_x86_asm!("mlkem/mlkem_avx512.s");

unsafe extern "C" {
    fn turkey_mlkem_ntt_avx2(r: *mut i16);
    fn turkey_mlkem_poly_add_avx2(r: *mut i16, a: *const i16, b: *const i16);
    fn turkey_mlkem_poly_reduce_avx2(r: *mut i16);
    fn turkey_mlkem_poly_tomont_avx2(r: *mut i16);
    fn turkey_mlkem_poly_tobytes_avx2(out: *mut u8, a: *const i16);
    fn turkey_mlkem_poly_frombytes_unchecked_avx2(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_frombytes_checked_avx2(r: *mut i16, inp: *const u8) -> i32;
    fn turkey_mlkem_poly_decompress_d4_avx2(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d5_avx2(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d10_avx2(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d11_avx2(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_cbd_eta2_avx2(r: *mut i16, buf: *const u8);
    fn turkey_mlkem_cbd_eta3_avx2(r: *mut i16, buf: *const u8);
    fn turkey_mlkem_rej_uniform_avx2(
        r: *mut i16,
        len: usize,
        buf: *const u8,
        buflen: usize,
    ) -> usize;
    fn turkey_mlkem_dot_avx2(out: *mut i16, a: *const MlKemPoly, b: *const MlKemPoly, k: u32);
    fn turkey_mlkem_matvec_dot_avx2(
        u_out: *mut MlKemPoly,
        v_out: *mut MlKemPoly,
        a_mat: *const MlKemPoly,
        t_hat: *const MlKemPoly,
        y_hat: *const MlKemPoly,
        k: u32,
    );
    fn turkey_mlkem_invntt_add_compress_d10_avx2(out: *mut u8, u: *mut i16, e1: *const i16);
    fn turkey_mlkem_invntt_add_compress_d11_avx2(out: *mut u8, u: *mut i16, e1: *const i16);
    fn turkey_mlkem_invntt_add_msg_compress_d4_avx2(
        out: *mut u8,
        v: *mut i16,
        e2: *const i16,
        msg: *const u8,
    );
    fn turkey_mlkem_invntt_add_msg_compress_d5_avx2(
        out: *mut u8,
        v: *mut i16,
        e2: *const i16,
        msg: *const u8,
    );
    fn turkey_mlkem_invntt_sub_tomsg_avx2(msg: *mut u8, mp: *mut i16, v: *const i16);

    fn turkey_mlkem_ntt_avx512(r: *mut i16);
    fn turkey_mlkem_poly_tobytes_avx512(out: *mut u8, a: *const i16);
    fn turkey_mlkem_poly_frombytes_unchecked_avx512(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_frombytes_checked_avx512(r: *mut i16, inp: *const u8) -> i32;
    fn turkey_mlkem_poly_decompress_d4_avx512(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d5_avx512(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d10_avx512(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_poly_decompress_d11_avx512(r: *mut i16, inp: *const u8);
    fn turkey_mlkem_cbd_eta3_avx512(r: *mut i16, buf: *const u8);
    fn turkey_mlkem_rej_uniform_avx512(
        r: *mut i16,
        len: usize,
        buf: *const u8,
        buflen: usize,
    ) -> usize;
    fn turkey_mlkem_dot_avx512(out: *mut i16, a: *const MlKemPoly, b: *const MlKemPoly, k: u32);
    fn turkey_mlkem_matvec_dot_avx512(
        u_out: *mut MlKemPoly,
        v_out: *mut MlKemPoly,
        a_mat: *const MlKemPoly,
        t_hat: *const MlKemPoly,
        y_hat: *const MlKemPoly,
        k: u32,
    );
    fn turkey_mlkem_invntt_add_compress_d10_avx512(out: *mut u8, u: *mut i16, e1: *const i16);
    fn turkey_mlkem_invntt_add_compress_d11_avx512(out: *mut u8, u: *mut i16, e1: *const i16);
    fn turkey_mlkem_invntt_add_msg_compress_d4_avx512(
        out: *mut u8,
        v: *mut i16,
        e2: *const i16,
        msg: *const u8,
    );
    fn turkey_mlkem_invntt_add_msg_compress_d5_avx512(
        out: *mut u8,
        v: *mut i16,
        e2: *const i16,
        msg: *const u8,
    );
    fn turkey_mlkem_invntt_sub_tomsg_avx512(msg: *mut u8, mp: *mut i16, v: *const i16);
}

const BASE_AVX2: MlKemOps = MlKemOps {
    ntt_fn: turkey_mlkem_ntt_avx2,
    ntt_reduce_keccak_fn: None,
    poly_add_fn: turkey_mlkem_poly_add_avx2,
    poly_reduce_fn: turkey_mlkem_poly_reduce_avx2,
    poly_tomont_fn: turkey_mlkem_poly_tomont_avx2,
    poly_tobytes_fn: turkey_mlkem_poly_tobytes_avx2,
    poly_frombytes_unchecked_fn: turkey_mlkem_poly_frombytes_unchecked_avx2,
    poly_frombytes_checked_fn: turkey_mlkem_poly_frombytes_checked_avx2,
    decompress_d4_fn: turkey_mlkem_poly_decompress_d4_avx2,
    decompress_d5_fn: turkey_mlkem_poly_decompress_d5_avx2,
    decompress_d10_fn: turkey_mlkem_poly_decompress_d10_avx2,
    decompress_d11_fn: turkey_mlkem_poly_decompress_d11_avx2,
    cbd_eta2_fn: turkey_mlkem_cbd_eta2_avx2,
    cbd_eta3_fn: turkey_mlkem_cbd_eta3_avx2,
    rej_uniform_fn: turkey_mlkem_rej_uniform_avx2,
    dot_fn: turkey_mlkem_dot_avx2,
    matvec_dot_fn: turkey_mlkem_matvec_dot_avx2,
    invntt_add_compress_d10_fn: turkey_mlkem_invntt_add_compress_d10_avx2,
    invntt_add_compress_d11_fn: turkey_mlkem_invntt_add_compress_d11_avx2,
    invntt_add_msg_compress_d4_fn: turkey_mlkem_invntt_add_msg_compress_d4_avx2,
    invntt_add_msg_compress_d5_fn: turkey_mlkem_invntt_add_msg_compress_d5_avx2,
    invntt_sub_tomsg_fn: turkey_mlkem_invntt_sub_tomsg_avx2,
};

static OPS_AVX512: MlKemOps = MlKemOps {
    ntt_fn: turkey_mlkem_ntt_avx512,
    poly_tobytes_fn: turkey_mlkem_poly_tobytes_avx512,
    poly_frombytes_unchecked_fn: turkey_mlkem_poly_frombytes_unchecked_avx512,
    poly_frombytes_checked_fn: turkey_mlkem_poly_frombytes_checked_avx512,
    decompress_d4_fn: turkey_mlkem_poly_decompress_d4_avx512,
    decompress_d5_fn: turkey_mlkem_poly_decompress_d5_avx512,
    decompress_d10_fn: turkey_mlkem_poly_decompress_d10_avx512,
    decompress_d11_fn: turkey_mlkem_poly_decompress_d11_avx512,
    cbd_eta3_fn: turkey_mlkem_cbd_eta3_avx512,
    rej_uniform_fn: turkey_mlkem_rej_uniform_avx512,
    dot_fn: turkey_mlkem_dot_avx512,
    matvec_dot_fn: turkey_mlkem_matvec_dot_avx512,
    invntt_add_compress_d10_fn: turkey_mlkem_invntt_add_compress_d10_avx512,
    invntt_add_compress_d11_fn: turkey_mlkem_invntt_add_compress_d11_avx512,
    invntt_add_msg_compress_d4_fn: turkey_mlkem_invntt_add_msg_compress_d4_avx512,
    invntt_add_msg_compress_d5_fn: turkey_mlkem_invntt_add_msg_compress_d5_avx512,
    invntt_sub_tomsg_fn: turkey_mlkem_invntt_sub_tomsg_avx512,
    ..BASE_AVX2
};

static OPS_AVX2: MlKemOps = BASE_AVX2;

static BACKENDS: [Backend<MlKemOps>; 2] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512,
        ops: &OPS_AVX512,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE,
        ops: &OPS_AVX2,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static MlKemOps> {
    dispatch_pick(&BACKENDS)
}
