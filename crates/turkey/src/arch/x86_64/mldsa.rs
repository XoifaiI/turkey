use crate::arch::{MlDsaOps, MlDsaPoly};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_x86_asm!("mldsa/mldsa_avx2.s");
include_x86_asm!("mldsa/mldsa_avx512.s");

unsafe extern "C" {
    fn turkey_mldsa_ntt_avx2(r: *mut i32);
    fn turkey_mldsa_invntt_avx2(r: *mut i32);
    fn turkey_mldsa_pointwise_mont_avx2(r: *mut i32, a: *const i32, b: *const i32);
    fn turkey_mldsa_poly_add_avx2(r: *mut i32, a: *const i32, b: *const i32);
    fn turkey_mldsa_poly_reduce_avx2(r: *mut i32);
    fn turkey_mldsa_poly_chknorm_avx2(a: *const i32, bound: i32) -> i32;
    fn turkey_mldsa_polyz17_unpack_avx2(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyz19_unpack_avx2(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_rej_uniform_avx2(
        r: *mut i32,
        len: usize,
        buf: *const u8,
        buflen: usize,
    ) -> usize;
    fn turkey_mldsa_rej_eta2_avx2(r: *mut i32, len: usize, buf: *const u8, buflen: usize) -> usize;
    fn turkey_mldsa_rej_eta4_avx2(r: *mut i32, len: usize, buf: *const u8, buflen: usize) -> usize;
    fn turkey_mldsa_dot_avx2(out: *mut i32, a: *const MlDsaPoly, b: *const MlDsaPoly, l: u32);
    fn turkey_mldsa_dot_sub_avx2(
        out: *mut i32,
        a: *const MlDsaPoly,
        b: *const MlDsaPoly,
        l: u32,
        cp: *const i32,
        t1: *const i32,
    );
    fn turkey_mldsa_decompose_pack_w1_g95232_avx2(
        w0: *mut i32,
        w1: *mut i32,
        w1_buf: *mut u8,
        w: *const i32,
    );
    fn turkey_mldsa_decompose_pack_w1_g261888_avx2(
        w0: *mut i32,
        w1: *mut i32,
        w1_buf: *mut u8,
        w: *const i32,
    );
    fn turkey_mldsa_sparse_cs_add_check_avx2(
        out: *mut i32,
        base: *const i32,
        s_dbl: *const i8,
        pos_plus: *const u8,
        n_plus: u32,
        pos_minus: *const u8,
        n_minus: u32,
        eta: u32,
        bound: i32,
    ) -> i32;
    fn turkey_mldsa_sparse_cs_sub_check_avx2(
        inout: *mut i32,
        s_dbl: *const i8,
        pos_plus: *const u8,
        n_plus: u32,
        pos_minus: *const u8,
        n_minus: u32,
        eta: u32,
        bound: i32,
    ) -> i32;
    fn turkey_mldsa_make_hint_add_avx2(
        hints_out: *mut u8,
        w0: *const i32,
        ct0: *const i32,
        w1: *const i32,
        gamma2: i32,
    ) -> u32;
    fn turkey_mldsa_verify_w1_g95232_avx2(
        w1_buf: *mut u8,
        w: *mut i32,
        hint_positions: *const u8,
        hint_count: usize,
    );
    fn turkey_mldsa_verify_w1_g261888_avx2(
        w1_buf: *mut u8,
        w: *mut i32,
        hint_positions: *const u8,
        hint_count: usize,
    );
    fn turkey_mldsa_poly_power2round_avx2(t1: *mut i32, t0: *mut i32);
    fn turkey_mldsa_polyz17_pack_avx2(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyz19_pack_avx2(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt1_pack_avx2(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt1_unpack_avx2(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyt0_pack_avx2(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt0_unpack_avx2(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyeta2_pack_avx2(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyeta2_unpack_avx2(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyeta4_pack_avx2(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyeta4_unpack_avx2(r: *mut i32, inp: *const u8);

    fn turkey_mldsa_ntt_avx512(r: *mut i32);
    fn turkey_mldsa_invntt_avx512(r: *mut i32);
    fn turkey_mldsa_pointwise_mont_avx512(r: *mut i32, a: *const i32, b: *const i32);
    fn turkey_mldsa_poly_reduce_avx512(r: *mut i32);
    fn turkey_mldsa_poly_chknorm_avx512(a: *const i32, bound: i32) -> i32;
    fn turkey_mldsa_polyz17_unpack_avx512(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyz19_unpack_avx512(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_rej_uniform_avx512(
        r: *mut i32,
        len: usize,
        buf: *const u8,
        buflen: usize,
    ) -> usize;
    fn turkey_mldsa_rej_eta2_avx512(
        r: *mut i32,
        len: usize,
        buf: *const u8,
        buflen: usize,
    ) -> usize;
    fn turkey_mldsa_rej_eta4_avx512(
        r: *mut i32,
        len: usize,
        buf: *const u8,
        buflen: usize,
    ) -> usize;
    fn turkey_mldsa_dot_avx512(out: *mut i32, a: *const MlDsaPoly, b: *const MlDsaPoly, l: u32);
    fn turkey_mldsa_dot_sub_avx512(
        out: *mut i32,
        a: *const MlDsaPoly,
        b: *const MlDsaPoly,
        l: u32,
        cp: *const i32,
        t1: *const i32,
    );
    fn turkey_mldsa_decompose_pack_w1_g95232_avx512(
        w0: *mut i32,
        w1: *mut i32,
        w1_buf: *mut u8,
        w: *const i32,
    );
    fn turkey_mldsa_decompose_pack_w1_g261888_avx512(
        w0: *mut i32,
        w1: *mut i32,
        w1_buf: *mut u8,
        w: *const i32,
    );
    fn turkey_mldsa_sparse_cs_add_check_avx512(
        out: *mut i32,
        base: *const i32,
        s_dbl: *const i8,
        pos_plus: *const u8,
        n_plus: u32,
        pos_minus: *const u8,
        n_minus: u32,
        eta: u32,
        bound: i32,
    ) -> i32;
    fn turkey_mldsa_sparse_cs_sub_check_avx512(
        inout: *mut i32,
        s_dbl: *const i8,
        pos_plus: *const u8,
        n_plus: u32,
        pos_minus: *const u8,
        n_minus: u32,
        eta: u32,
        bound: i32,
    ) -> i32;
    fn turkey_mldsa_make_hint_add_avx512(
        hints_out: *mut u8,
        w0: *const i32,
        ct0: *const i32,
        w1: *const i32,
        gamma2: i32,
    ) -> u32;
    fn turkey_mldsa_verify_w1_g95232_avx512(
        w1_buf: *mut u8,
        w: *mut i32,
        hint_positions: *const u8,
        hint_count: usize,
    );
    fn turkey_mldsa_verify_w1_g261888_avx512(
        w1_buf: *mut u8,
        w: *mut i32,
        hint_positions: *const u8,
        hint_count: usize,
    );
    fn turkey_mldsa_poly_power2round_avx512(t1: *mut i32, t0: *mut i32);
    fn turkey_mldsa_polyz17_pack_avx512(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyz19_pack_avx512(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt1_pack_avx512(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt1_unpack_avx512(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyt0_pack_avx512(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt0_unpack_avx512(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyeta2_pack_avx512(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyeta2_unpack_avx512(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyeta4_pack_avx512(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyeta4_unpack_avx512(r: *mut i32, inp: *const u8);
}

const BASE_AVX2: MlDsaOps = MlDsaOps {
    ntt_fn: turkey_mldsa_ntt_avx2,
    invntt_fn: turkey_mldsa_invntt_avx2,
    invntt_keccak_fn: None,
    pointwise_fn: turkey_mldsa_pointwise_mont_avx2,
    poly_add_fn: turkey_mldsa_poly_add_avx2,
    poly_reduce_fn: turkey_mldsa_poly_reduce_avx2,
    chknorm_fn: turkey_mldsa_poly_chknorm_avx2,
    polyz17_unpack_fn: turkey_mldsa_polyz17_unpack_avx2,
    polyz19_unpack_fn: turkey_mldsa_polyz19_unpack_avx2,
    rej_uniform_fn: turkey_mldsa_rej_uniform_avx2,
    rej_eta2_fn: turkey_mldsa_rej_eta2_avx2,
    rej_eta4_fn: turkey_mldsa_rej_eta4_avx2,
    dot_fn: turkey_mldsa_dot_avx2,
    dot_sub_fn: turkey_mldsa_dot_sub_avx2,
    decompose_pack_w1_g95232_fn: turkey_mldsa_decompose_pack_w1_g95232_avx2,
    decompose_pack_w1_g261888_fn: turkey_mldsa_decompose_pack_w1_g261888_avx2,
    sparse_cs_add_check_fn: turkey_mldsa_sparse_cs_add_check_avx2,
    sparse_cs_sub_check_fn: turkey_mldsa_sparse_cs_sub_check_avx2,
    make_hint_add_fn: turkey_mldsa_make_hint_add_avx2,
    verify_w1_g95232_fn: turkey_mldsa_verify_w1_g95232_avx2,
    verify_w1_g261888_fn: turkey_mldsa_verify_w1_g261888_avx2,
    poly_power2round_fn: turkey_mldsa_poly_power2round_avx2,
    polyz17_pack_fn: turkey_mldsa_polyz17_pack_avx2,
    polyz19_pack_fn: turkey_mldsa_polyz19_pack_avx2,
    polyt1_pack_fn: turkey_mldsa_polyt1_pack_avx2,
    polyt1_unpack_fn: turkey_mldsa_polyt1_unpack_avx2,
    polyt0_pack_fn: turkey_mldsa_polyt0_pack_avx2,
    polyt0_unpack_fn: turkey_mldsa_polyt0_unpack_avx2,
    polyeta2_pack_fn: turkey_mldsa_polyeta2_pack_avx2,
    polyeta2_unpack_fn: turkey_mldsa_polyeta2_unpack_avx2,
    polyeta4_pack_fn: turkey_mldsa_polyeta4_pack_avx2,
    polyeta4_unpack_fn: turkey_mldsa_polyeta4_unpack_avx2,
};

static OPS_AVX512: MlDsaOps = MlDsaOps {
    ntt_fn: turkey_mldsa_ntt_avx512,
    invntt_fn: turkey_mldsa_invntt_avx512,
    pointwise_fn: turkey_mldsa_pointwise_mont_avx512,
    poly_reduce_fn: turkey_mldsa_poly_reduce_avx512,
    chknorm_fn: turkey_mldsa_poly_chknorm_avx512,
    polyz17_unpack_fn: turkey_mldsa_polyz17_unpack_avx512,
    polyz19_unpack_fn: turkey_mldsa_polyz19_unpack_avx512,
    rej_uniform_fn: turkey_mldsa_rej_uniform_avx512,
    rej_eta2_fn: turkey_mldsa_rej_eta2_avx512,
    rej_eta4_fn: turkey_mldsa_rej_eta4_avx512,
    dot_fn: turkey_mldsa_dot_avx512,
    dot_sub_fn: turkey_mldsa_dot_sub_avx512,
    decompose_pack_w1_g95232_fn: turkey_mldsa_decompose_pack_w1_g95232_avx512,
    decompose_pack_w1_g261888_fn: turkey_mldsa_decompose_pack_w1_g261888_avx512,
    sparse_cs_add_check_fn: turkey_mldsa_sparse_cs_add_check_avx512,
    sparse_cs_sub_check_fn: turkey_mldsa_sparse_cs_sub_check_avx512,
    make_hint_add_fn: turkey_mldsa_make_hint_add_avx512,
    verify_w1_g95232_fn: turkey_mldsa_verify_w1_g95232_avx512,
    verify_w1_g261888_fn: turkey_mldsa_verify_w1_g261888_avx512,
    poly_power2round_fn: turkey_mldsa_poly_power2round_avx512,
    polyz17_pack_fn: turkey_mldsa_polyz17_pack_avx512,
    polyz19_pack_fn: turkey_mldsa_polyz19_pack_avx512,
    polyt1_pack_fn: turkey_mldsa_polyt1_pack_avx512,
    polyt1_unpack_fn: turkey_mldsa_polyt1_unpack_avx512,
    polyt0_pack_fn: turkey_mldsa_polyt0_pack_avx512,
    polyt0_unpack_fn: turkey_mldsa_polyt0_unpack_avx512,
    polyeta2_pack_fn: turkey_mldsa_polyeta2_pack_avx512,
    polyeta2_unpack_fn: turkey_mldsa_polyeta2_unpack_avx512,
    polyeta4_pack_fn: turkey_mldsa_polyeta4_pack_avx512,
    polyeta4_unpack_fn: turkey_mldsa_polyeta4_unpack_avx512,
    ..BASE_AVX2
};

static OPS_AVX2: MlDsaOps = BASE_AVX2;

static BACKENDS: [Backend<MlDsaOps>; 2] = [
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
pub(crate) fn ops() -> Option<&'static MlDsaOps> {
    dispatch_pick(&BACKENDS)
}
