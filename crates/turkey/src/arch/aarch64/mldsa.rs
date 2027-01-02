use crate::arch::{MlDsaOps, MlDsaPoly};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_arm64_asm!("mldsa/mldsa_neon.s");

unsafe extern "C" {
    fn turkey_mldsa_ntt_neon(r: *mut i32);
    fn turkey_mldsa_invntt_neon(r: *mut i32);
    fn turkey_mldsa_invntt_keccak_neon(r: *mut i32, kst: *mut u64);
    fn turkey_mldsa_pointwise_mont_neon(r: *mut i32, a: *const i32, b: *const i32);
    fn turkey_mldsa_poly_add_neon(r: *mut i32, a: *const i32, b: *const i32);
    fn turkey_mldsa_poly_reduce_neon(r: *mut i32);
    fn turkey_mldsa_poly_chknorm_neon(a: *const i32, bound: i32) -> i32;
    fn turkey_mldsa_polyz17_unpack_neon(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyz19_unpack_neon(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_rej_uniform_neon(
        r: *mut i32,
        len: usize,
        buf: *const u8,
        buflen: usize,
    ) -> usize;
    fn turkey_mldsa_rej_eta2_neon(r: *mut i32, len: usize, buf: *const u8, buflen: usize) -> usize;
    fn turkey_mldsa_rej_eta4_neon(r: *mut i32, len: usize, buf: *const u8, buflen: usize) -> usize;
    fn turkey_mldsa_dot_neon(out: *mut i32, a: *const MlDsaPoly, b: *const MlDsaPoly, l: u32);
    fn turkey_mldsa_dot_sub_neon(
        out: *mut i32,
        a: *const MlDsaPoly,
        b: *const MlDsaPoly,
        l: u32,
        cp: *const i32,
        t1: *const i32,
    );
    fn turkey_mldsa_decompose_pack_w1_g95232_neon(
        w0: *mut i32,
        w1: *mut i32,
        w1_buf: *mut u8,
        w: *const i32,
    );
    fn turkey_mldsa_decompose_pack_w1_g261888_neon(
        w0: *mut i32,
        w1: *mut i32,
        w1_buf: *mut u8,
        w: *const i32,
    );
    fn turkey_mldsa_sparse_cs_add_check_neon(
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
    fn turkey_mldsa_sparse_cs_sub_check_neon(
        inout: *mut i32,
        s_dbl: *const i8,
        pos_plus: *const u8,
        n_plus: u32,
        pos_minus: *const u8,
        n_minus: u32,
        eta: u32,
        bound: i32,
    ) -> i32;
    fn turkey_mldsa_make_hint_add_neon(
        hints_out: *mut u8,
        w0: *const i32,
        ct0: *const i32,
        w1: *const i32,
        gamma2: i32,
    ) -> u32;
    fn turkey_mldsa_verify_w1_g95232_neon(
        w1_buf: *mut u8,
        w: *mut i32,
        hint_positions: *const u8,
        hint_count: usize,
    );
    fn turkey_mldsa_verify_w1_g261888_neon(
        w1_buf: *mut u8,
        w: *mut i32,
        hint_positions: *const u8,
        hint_count: usize,
    );
    fn turkey_mldsa_poly_power2round_neon(t1: *mut i32, t0: *mut i32);
    fn turkey_mldsa_polyz17_pack_neon(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyz19_pack_neon(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt1_pack_neon(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt1_unpack_neon(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyt0_pack_neon(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyt0_unpack_neon(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyeta2_pack_neon(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyeta2_unpack_neon(r: *mut i32, inp: *const u8);
    fn turkey_mldsa_polyeta4_pack_neon(out: *mut u8, a: *const i32);
    fn turkey_mldsa_polyeta4_unpack_neon(r: *mut i32, inp: *const u8);
}

const BASE: MlDsaOps = MlDsaOps {
    ntt_fn: turkey_mldsa_ntt_neon,
    invntt_fn: turkey_mldsa_invntt_neon,
    invntt_keccak_fn: None,
    pointwise_fn: turkey_mldsa_pointwise_mont_neon,
    poly_add_fn: turkey_mldsa_poly_add_neon,
    poly_reduce_fn: turkey_mldsa_poly_reduce_neon,
    chknorm_fn: turkey_mldsa_poly_chknorm_neon,
    polyz17_unpack_fn: turkey_mldsa_polyz17_unpack_neon,
    polyz19_unpack_fn: turkey_mldsa_polyz19_unpack_neon,
    rej_uniform_fn: turkey_mldsa_rej_uniform_neon,
    rej_eta2_fn: turkey_mldsa_rej_eta2_neon,
    rej_eta4_fn: turkey_mldsa_rej_eta4_neon,
    dot_fn: turkey_mldsa_dot_neon,
    dot_sub_fn: turkey_mldsa_dot_sub_neon,
    decompose_pack_w1_g95232_fn: turkey_mldsa_decompose_pack_w1_g95232_neon,
    decompose_pack_w1_g261888_fn: turkey_mldsa_decompose_pack_w1_g261888_neon,
    sparse_cs_add_check_fn: turkey_mldsa_sparse_cs_add_check_neon,
    sparse_cs_sub_check_fn: turkey_mldsa_sparse_cs_sub_check_neon,
    make_hint_add_fn: turkey_mldsa_make_hint_add_neon,
    verify_w1_g95232_fn: turkey_mldsa_verify_w1_g95232_neon,
    verify_w1_g261888_fn: turkey_mldsa_verify_w1_g261888_neon,
    poly_power2round_fn: turkey_mldsa_poly_power2round_neon,
    polyz17_pack_fn: turkey_mldsa_polyz17_pack_neon,
    polyz19_pack_fn: turkey_mldsa_polyz19_pack_neon,
    polyt1_pack_fn: turkey_mldsa_polyt1_pack_neon,
    polyt1_unpack_fn: turkey_mldsa_polyt1_unpack_neon,
    polyt0_pack_fn: turkey_mldsa_polyt0_pack_neon,
    polyt0_unpack_fn: turkey_mldsa_polyt0_unpack_neon,
    polyeta2_pack_fn: turkey_mldsa_polyeta2_pack_neon,
    polyeta2_unpack_fn: turkey_mldsa_polyeta2_unpack_neon,
    polyeta4_pack_fn: turkey_mldsa_polyeta4_pack_neon,
    polyeta4_unpack_fn: turkey_mldsa_polyeta4_unpack_neon,
};

static OPS_NEON_SHA3: MlDsaOps = BASE;

static OPS_NEON: MlDsaOps = MlDsaOps {
    invntt_keccak_fn: Some(turkey_mldsa_invntt_keccak_neon),
    ..BASE
};

static BACKENDS: [Backend<MlDsaOps>; 2] = [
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
pub(crate) fn ops() -> Option<&'static MlDsaOps> {
    dispatch_pick(&BACKENDS)
}
