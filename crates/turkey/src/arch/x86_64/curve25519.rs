use core::arch::x86_64::{
    _mm256_and_si256, _mm256_andnot_si256, _mm256_cmpeq_epi64, _mm256_loadu_si256, _mm256_or_si256,
    _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_storeu_si256, _mm256_xor_si256,
};

use crate::arch::{Curve25519Ops, ED25519_PIPPENGER_SCRATCH_BYTES, Ed25519Comb4x4, Ed25519Niels};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};
use crate::ct::{bit_to_mask_u64, value_barrier_u64};
use crate::curve25519::comb::{
    epadd_niels, load_clamped, pepadd_niels, scalarmulbase_comb, scalarmulbase_proj_comb,
    scalarmulbase_proj_s2n, unpack_u255_words,
};
use crate::curve25519::pippenger::{PippengerMeta, bucket_and_sort, step_cursors};
use crate::curve25519::tables::ED25519_B_WNAF7_51;

include_x86_s2n_asm!("curve25519/s2n/bignum_add_p25519.s");
include_x86_s2n_asm!("curve25519/s2n/bignum_sub_p25519.s");
include_x86_s2n_asm!("curve25519/s2n/bignum_mul_p25519.s");
include_x86_s2n_asm!("curve25519/s2n/bignum_neg_p25519.s");
include_x86_s2n_asm!("curve25519/s2n/bignum_inv_p25519.s");
include_x86_s2n_asm!("curve25519/s2n/bignum_mod_n25519.s");
include_x86_s2n_asm!("curve25519/s2n/bignum_madd_n25519.s");
include_x86_s2n_asm!("curve25519/s2n/curve25519_x25519.s");
include_x86_s2n_asm!("curve25519/s2n/edwards25519_decode.s");
include_x86_s2n_asm!("curve25519/s2n/edwards25519_encode.s");
include_x86_s2n_asm!("curve25519/s2n/edwards25519_scalarmulbase.s");
include_x86_s2n_asm!("curve25519/s2n/edwards25519_epadd.s");
include_x86_s2n_asm!("curve25519/s2n/edwards25519_epdouble.s");
include_x86_s2n_asm!("curve25519/s2n/edwards25519_pdouble.s");
include_x86_s2n_asm!("curve25519/s2n/edwards25519_pepadd.s");

include_x86_asm!("curve25519/curve25519_ifma_1way.s");
include_x86_asm!("curve25519/curve25519_ifma_comb.s");
include_x86_asm!("curve25519/curve25519_ifma_x8.s");

unsafe extern "C" {
    fn turkey_s2n_bignum_add_p25519(z: *mut u64, x: *const u64, y: *const u64);
    fn turkey_s2n_bignum_sub_p25519(z: *mut u64, x: *const u64, y: *const u64);
    fn turkey_s2n_bignum_mul_p25519(z: *mut u64, x: *const u64, y: *const u64);
    fn turkey_s2n_bignum_neg_p25519(z: *mut u64, x: *const u64);
    fn turkey_s2n_bignum_inv_p25519(z: *mut u64, x: *const u64);
    fn turkey_s2n_bignum_mod_n25519(z: *mut u64, k: u64, x: *const u64);
    fn turkey_s2n_bignum_madd_n25519(z: *mut u64, x: *const u64, y: *const u64, c: *const u64);
    fn turkey_s2n_curve25519_x25519_byte(res: *mut u8, scalar: *const u8, point: *const u8);
    fn turkey_s2n_edwards25519_decode(z: *mut u64, c: *const u8) -> u64;
    fn turkey_s2n_edwards25519_encode(z: *mut u8, p: *const u64);
    fn turkey_s2n_edwards25519_scalarmulbase(res: *mut u64, scalar: *const u64);
    fn turkey_s2n_edwards25519_epadd(p3: *mut u64, p1: *const u64, p2: *const u64);
    fn turkey_s2n_edwards25519_epdouble(p3: *mut u64, p1: *const u64);
    fn turkey_s2n_edwards25519_pdouble(p3: *mut u64, p1: *const u64);
    fn turkey_s2n_edwards25519_pepadd(p3: *mut u64, p1: *const u64, p2: *const u64);
    static turkey_s2n_edwards25519_scalarmulbase_constant: [u8; 48_576];

    fn turkey_x25519_ladder_1way_ifma(proj_out: *mut u64, kw: *const u64, u51: *const u64);
    fn turkey_ed25519_double_mul_straus_ifma(
        out_proj: *mut u64,
        neg_a_xy: *const u64,
        wnaf_s: *const i8,
        wnaf_k: *const i8,
        top_packed: u64,
        b_wnaf7_tbl: *const core::ffi::c_void,
    );
    fn turkey_ed25519_comb4x4_mul_ct_ifma(
        out_proj: *mut u64,
        comb: *const Ed25519Comb4x4,
        scalar: *const u64,
        ops_unused: *const core::ffi::c_void,
    );
    fn turkey_ed25519_verify_comb_double_mul_ifma(
        out_proj: *mut u64,
        comb_neg_a: *const Ed25519Comb4x4,
        base_comb8x2: *const Ed25519Niels,
        base_pt: *const Ed25519Niels,
        k: *const u64,
        s: *const u64,
    );
    fn turkey_x25519_scalarmul_x8_ifma(
        out: *const *mut u8,
        sk: *const *const u8,
        u: *const *const u8,
        count: usize,
    );
    fn turkey_ed25519_decode_x8_ifma(
        xy_out: *mut [u64; 8],
        ok_out: *mut u8,
        enc: *const *const u8,
        count: usize,
    );
    fn turkey_ed25519_pippenger_from_niels8_ifma(
        acc: *mut core::ffi::c_void,
        pts: *const *const Ed25519Niels,
        sub_mask: u32,
    );
    fn turkey_ed25519_pippenger_add_niels8_ifma(
        acc: *mut core::ffi::c_void,
        pts: *const *const Ed25519Niels,
        sub_mask: u32,
        active_mask: u32,
    );
    fn turkey_ed25519_pippenger_triangle8_ifma(
        win_sums_out: *mut [u64; 16],
        win_has_out: *mut u8,
        bkt: *const [[[u64; 8]; 5]; 4],
        cnt: *const u8,
        n_wins: usize,
    );
}

fn s2n_base_table() -> &'static [u8] {
    // SAFETY: Exported read-only 48,576-byte static table in `edwards25519_scalarmulbase.s`.
    unsafe { &turkey_s2n_edwards25519_scalarmulbase_constant }
}

fn scalarmulbase_s2n(res: &mut [u64; 8], scalar: &[u64; 4]) {
    // SAFETY: CPU caps verified by dispatch; fixed-size arrays match s2n ABI.
    unsafe { turkey_s2n_edwards25519_scalarmulbase(res.as_mut_ptr(), scalar.as_ptr()) };
}

fn scalarmulbase_ifma(res: &mut [u64; 8], scalar: &[u64; 4]) {
    scalarmulbase_comb(res, scalar, &OPS_IFMA);
}

fn comb4x4_mul_ct_ifma(
    out_proj: &mut [u64; 12],
    comb: &Ed25519Comb4x4,
    scalar: &[u64; 4],
    _ops: &Curve25519Ops,
) {
    // SAFETY: IFMA capability verified by dispatch; `Ed25519Comb4x4` layout is statically asserted.
    unsafe {
        turkey_ed25519_comb4x4_mul_ct_ifma(
            out_proj.as_mut_ptr(),
            comb,
            scalar.as_ptr(),
            core::ptr::null(),
        );
    }
}

fn verify_comb_double_mul_ifma(
    out_proj: &mut [u64; 12],
    comb_neg_a: &Ed25519Comb4x4,
    base_comb8x2: &[[Ed25519Niels; 128]; 2],
    base_pt: &Ed25519Niels,
    k: &[u64; 4],
    s: &[u64; 4],
) {
    // SAFETY: IFMA capability verified by dispatch; all inputs are fixed-size arrays/structs.
    unsafe {
        turkey_ed25519_verify_comb_double_mul_ifma(
            out_proj.as_mut_ptr(),
            comb_neg_a,
            base_comb8x2[0].as_ptr(),
            base_pt,
            k.as_ptr(),
            s.as_ptr(),
        );
    }
}

/// # Safety
/// Caller must verify AVX2 support.
#[target_feature(enable = "avx2")]
unsafe fn niels_select_ct_avx2_inner(
    out: &mut Ed25519Niels,
    tbl: &[u8],
    idx: u32,
    neg: u32,
    scratch: &mut [u64; 4],
) {
    assert!(tbl.len() >= 8 * core::mem::size_of::<Ed25519Niels>());
    let idx64 = value_barrier_u64(u64::from(idx));
    let v_idx = _mm256_set1_epi64x(idx64.cast_signed());

    let mut acc0 = _mm256_setzero_si256();
    let mut acc1 = _mm256_setzero_si256();
    let mut acc2 = _mm256_setzero_si256();

    let base = tbl.as_ptr();
    for i in 0..8u8 {
        let m = _mm256_cmpeq_epi64(v_idx, _mm256_set1_epi64x(i64::from(i)));
        // SAFETY: `tbl` has at least `8 * 96` readable bytes; `i < 8` keeps all three 32-byte loads in bounds.
        let (e0, e1, e2) = unsafe {
            let ptr = base.add(usize::from(i) * 96);
            (
                _mm256_loadu_si256(ptr.cast()),
                _mm256_loadu_si256(ptr.add(32).cast()),
                _mm256_loadu_si256(ptr.add(64).cast()),
            )
        };
        acc0 = _mm256_or_si256(acc0, _mm256_and_si256(m, e0));
        acc1 = _mm256_or_si256(acc1, _mm256_and_si256(m, e1));
        acc2 = _mm256_or_si256(acc2, _mm256_and_si256(m, e2));
    }

    let neg_mask = bit_to_mask_u64(u64::from(neg & 1));
    let v_neg = _mm256_set1_epi64x(neg_mask.cast_signed());

    let diff = _mm256_and_si256(v_neg, _mm256_xor_si256(acc0, acc1));
    acc0 = _mm256_xor_si256(acc0, diff);
    acc1 = _mm256_xor_si256(acc1, diff);

    // SAFETY: `out.{ypx,ymx,xy2d}` and `scratch` are 32-byte arrays.
    unsafe {
        _mm256_storeu_si256(out.ypx.as_mut_ptr().cast(), acc0);
        _mm256_storeu_si256(out.ymx.as_mut_ptr().cast(), acc1);
        _mm256_storeu_si256(out.xy2d.as_mut_ptr().cast(), acc2);
        turkey_s2n_bignum_neg_p25519(scratch.as_mut_ptr(), out.xy2d.as_ptr());
        let v_neg2 = _mm256_loadu_si256(scratch.as_ptr().cast());
        let res2 = _mm256_or_si256(
            _mm256_and_si256(v_neg, v_neg2),
            _mm256_andnot_si256(v_neg, acc2),
        );
        _mm256_storeu_si256(out.xy2d.as_mut_ptr().cast(), res2);
    }
}

fn niels_select_ct_avx2(
    out: &mut Ed25519Niels,
    tbl: &[u8],
    idx: u32,
    neg: u32,
    scratch: &mut [u64; 4],
) {
    // SAFETY: Baseline x86-64 capability includes AVX2.
    unsafe { niels_select_ct_avx2_inner(out, tbl, idx, neg, scratch) };
}

fn x25519_scalarmul_s2n(out: &mut [u8; 32], sk: &[u8; 32], point: &[u8; 32]) {
    // SAFETY: Fixed-size 32-byte arrays; baseline CPU caps verified.
    unsafe { turkey_s2n_curve25519_x25519_byte(out.as_mut_ptr(), sk.as_ptr(), point.as_ptr()) };
}

fn x25519_scalarmul_1way_ifma(out: &mut [u8; 32], sk: &[u8; 32], u_bytes: &[u8; 32]) {
    let mut kw = [0u64; 4];
    load_clamped(&mut kw, sk);

    let u_w = unpack_u255_words(u_bytes);
    let mask51 = 0x0007_ffff_ffff_ffffu64;
    let u51 = [
        u_w[0] & mask51,
        ((u_w[0] >> 51) | (u_w[1] << 13)) & mask51,
        ((u_w[1] >> 38) | (u_w[2] << 26)) & mask51,
        ((u_w[2] >> 25) | (u_w[3] << 39)) & mask51,
        (u_w[3] >> 12) & mask51,
    ];

    let mut proj = [0u64; 12];
    let mut zinv = [0u64; 4];
    let mut res = [0u64; 4];
    // SAFETY: IFMA capability verified by dispatch; fixed-size arrays match ASM ABI.
    unsafe {
        turkey_x25519_ladder_1way_ifma(proj.as_mut_ptr(), kw.as_ptr(), u51.as_ptr());
        turkey_s2n_bignum_inv_p25519(zinv.as_mut_ptr(), proj[4..8].as_ptr());
        turkey_s2n_bignum_mul_p25519(res.as_mut_ptr(), proj[0..4].as_ptr(), zinv.as_ptr());
    }
    for (i, &w) in res.iter().enumerate() {
        out[8 * i..8 * (i + 1)].copy_from_slice(&w.to_le_bytes());
    }
}

fn scalar_to_wnaf(out: &mut [i8; 257], s: &[u64; 4], w: u32) -> usize {
    let mut a = [s[0], s[1], s[2], s[3], 0u64];
    let mask = (1u64 << w) - 1;
    let half = 1u64 << (w - 1);
    let modulus = 1u64 << w;
    let mut top = 0usize;

    for (i, slot) in out.iter_mut().enumerate() {
        if (a[0] & 1) != 0 {
            let d = a[0] & mask;
            if d >= half {
                *slot = (d as i64 - modulus as i64) as i8;
                let add = modulus - d;
                let (s0, c0) = a[0].overflowing_add(add);
                a[0] = s0;
                let mut carry = u64::from(c0);
                for limb in &mut a[1..] {
                    if carry == 0 {
                        break;
                    }
                    let (sv, cv) = limb.overflowing_add(carry);
                    *limb = sv;
                    carry = u64::from(cv);
                }
            } else {
                *slot = d as i8;
                a[0] -= d;
            }
            top = i + 1;
        } else {
            *slot = 0;
        }
        a[0] = (a[0] >> 1) | (a[1] << 63);
        a[1] = (a[1] >> 1) | (a[2] << 63);
        a[2] = (a[2] >> 1) | (a[3] << 63);
        a[3] = (a[3] >> 1) | (a[4] << 63);
        a[4] >>= 1;
    }
    top
}

fn ed25519_double_mul_1way_ifma(
    out_proj: &mut [u64; 12],
    k: &[u64; 4],
    neg_a_xy: &[u64; 8],
    s: &[u64; 4],
) {
    let mut wnaf_s = [0i8; 257];
    let mut wnaf_k = [0i8; 257];
    let top_s = scalar_to_wnaf(&mut wnaf_s, s, 7);
    let top_k = scalar_to_wnaf(&mut wnaf_k, k, 5);
    let top = top_s.max(top_k);
    if top == 0 {
        out_proj.fill(0);
        out_proj[4] = 1;
        out_proj[8] = 1;
        return;
    }
    let top_u64 = u64::try_from(top).expect("invariant: wnaf top <= 257");
    let top_k_u64 = u64::try_from(top_k).expect("invariant: wnaf top_k <= 257");
    let top_packed = top_u64 | (top_k_u64 << 32);
    // SAFETY: IFMA capability verified by dispatch; all buffers match ASM ABI.
    unsafe {
        turkey_ed25519_double_mul_straus_ifma(
            out_proj.as_mut_ptr(),
            neg_a_xy.as_ptr(),
            wnaf_s.as_ptr(),
            wnaf_k.as_ptr(),
            top_packed,
            ED25519_B_WNAF7_51.0.as_ptr().cast(),
        );
    }
}

fn x25519_scalarmul_x8_ifma(
    out: &mut [[u8; 32]; 8],
    sk: &[&[u8; 32]; 8],
    u: &[&[u8; 32]; 8],
    count: usize,
) {
    assert!(count <= 8);
    let out_ptrs: [*mut u8; 8] = core::array::from_fn(|i| out[i].as_mut_ptr());
    let sk_ptrs: [*const u8; 8] = core::array::from_fn(|i| sk[i].as_ptr());
    let u_ptrs: [*const u8; 8] = core::array::from_fn(|i| u[i].as_ptr());
    // SAFETY: `count <= 8` and all 8 lane pointers point to valid 32-byte buffers; `out` is uniquely borrowed.
    unsafe {
        turkey_x25519_scalarmul_x8_ifma(
            out_ptrs.as_ptr(),
            sk_ptrs.as_ptr(),
            u_ptrs.as_ptr(),
            count,
        );
    }
}

fn ed25519_decode_x8_ifma(
    xy_out: &mut [[u64; 8]; 8],
    ok_out: &mut [u8; 8],
    enc: &[&[u8; 32]; 8],
    count: usize,
) {
    assert!(count <= 8);
    let enc_ptrs: [*const u8; 8] = core::array::from_fn(|i| enc[i].as_ptr());
    // SAFETY: IFMA capability verified; `count <= 8` and all 8 lane buffers are valid for 32 bytes.
    unsafe {
        turkey_ed25519_decode_x8_ifma(
            xy_out.as_mut_ptr(),
            ok_out.as_mut_ptr(),
            enc_ptrs.as_ptr(),
            count,
        );
    }
}

#[repr(C, align(64))]
struct Ep8Buf {
    v: [[[u64; 8]; 5]; 4],
}

#[repr(C, align(64))]
struct IfmaPippengerScratch {
    bkt: [[[[u64; 8]; 5]; 4]; 16],
    meta: PippengerMeta,
}

const _: () = {
    assert!(core::mem::size_of::<Ep8Buf>() == 1280);
    assert!(core::mem::size_of::<IfmaPippengerScratch>() <= ED25519_PIPPENGER_SCRATCH_BYTES);
};

// Matches Curve25519PippengerWin8Fn dispatch signature.
#[allow(clippy::too_many_arguments)]
fn ed25519_pippenger_win8_ifma(
    win_sums_out: &mut [[u64; 16]; 8],
    win_has_out: &mut [u8; 8],
    win_base: usize,
    n_wins: usize,
    a_pts: &[&Ed25519Niels],
    a_digits: &[[i8; 52]],
    r_pts: &[&Ed25519Niels],
    z_digits: &[[i8; 26]],
    scratch: &mut [u8],
) {
    assert!(n_wins <= 8);
    assert!(scratch.len() >= core::mem::size_of::<IfmaPippengerScratch>());
    assert!((scratch.as_ptr() as usize).is_multiple_of(64));
    // SAFETY: `scratch` is 64-byte aligned, sized for `IfmaPippengerScratch`, and uniquely borrowed.
    let state = unsafe { &mut *scratch.as_mut_ptr().cast::<IfmaPippengerScratch>() };

    let n_nonempty = bucket_and_sort(&mut state.meta, win_base, n_wins, a_digits, z_digits);
    if n_nonempty == 0 {
        win_has_out.fill(0);
        return;
    }

    let fallback_pt = a_pts
        .first()
        .or_else(|| r_pts.first())
        .copied()
        .expect("invariant: n_nonempty > 0 implies at least one input point");

    let mut acc = Ep8Buf {
        v: [[[0u64; 8]; 5]; 4],
    };

    let mut off = 0usize;
    while off < n_nonempty {
        let batch = (n_nonempty - off).min(8);
        let mut bidx = [0u8; 8];
        let mut cursor = [0xffffu16; 8];
        for lane in 0..batch {
            bidx[lane] = state.meta.sorted[off + lane];
            cursor[lane] = state.meta.head[usize::from(bidx[lane])];
        }

        let mut pts = [fallback_pt; 8];
        let (_, sub_mask) = step_cursors(
            &mut pts,
            &mut cursor,
            &state.meta,
            a_pts,
            r_pts,
            fallback_pt,
        );
        let mut pt_ptrs: [*const Ed25519Niels; 8] =
            core::array::from_fn(|i| pts[i] as *const Ed25519Niels);
        // SAFETY: IFMA capability verified; `acc` is 64-byte aligned `Ep8Buf`.
        unsafe {
            turkey_ed25519_pippenger_from_niels8_ifma(
                (&mut acc as *mut Ep8Buf).cast(),
                pt_ptrs.as_ptr(),
                sub_mask,
            );
        }

        loop {
            let (active, sub_mask) = step_cursors(
                &mut pts,
                &mut cursor,
                &state.meta,
                a_pts,
                r_pts,
                fallback_pt,
            );
            if active == 0 {
                break;
            }
            for i in 0..8 {
                pt_ptrs[i] = pts[i] as *const Ed25519Niels;
            }
            // SAFETY: IFMA capability verified; `acc` and `pt_ptrs` match ASM ABI.
            unsafe {
                turkey_ed25519_pippenger_add_niels8_ifma(
                    (&mut acc as *mut Ep8Buf).cast(),
                    pt_ptrs.as_ptr(),
                    sub_mask,
                    active,
                );
            }
        }

        for lane in 0..batch {
            let w_lane = usize::from(bidx[lane] >> 4);
            let b_slot = usize::from(bidx[lane] & 15);
            for c in 0..4 {
                for i in 0..5 {
                    state.bkt[b_slot][c][i][w_lane] = acc.v[c][i][lane];
                }
            }
        }
        off += 8;
    }

    // SAFETY: IFMA capability verified; `state.bkt` and `state.meta.cnt` match ASM ABI.
    unsafe {
        turkey_ed25519_pippenger_triangle8_ifma(
            win_sums_out.as_mut_ptr(),
            win_has_out.as_mut_ptr(),
            state.bkt.as_ptr(),
            state.meta.cnt.as_ptr(),
            n_wins,
        );
    }
}

const BASE: Curve25519Ops = Curve25519Ops {
    add_p_fn: turkey_s2n_bignum_add_p25519,
    sub_p_fn: turkey_s2n_bignum_sub_p25519,
    mul_p_fn: turkey_s2n_bignum_mul_p25519,
    neg_p_fn: turkey_s2n_bignum_neg_p25519,
    inv_p_fn: turkey_s2n_bignum_inv_p25519,
    mod_n_fn: turkey_s2n_bignum_mod_n25519,
    madd_n_fn: turkey_s2n_bignum_madd_n25519,
    decode_fn: turkey_s2n_edwards25519_decode,
    encode_fn: turkey_s2n_edwards25519_encode,
    scalarmulbase_fn: scalarmulbase_s2n,
    scalarmulbase_proj_fn: scalarmulbase_proj_s2n,
    comb4x4_mul_ct_fn: crate::curve25519::comb::comb4x4_mul_ct,
    epadd_fn: turkey_s2n_edwards25519_epadd,
    epdouble_fn: turkey_s2n_edwards25519_epdouble,
    pdouble_fn: turkey_s2n_edwards25519_pdouble,
    pepadd_fn: Some(turkey_s2n_edwards25519_pepadd),
    epadd_niels_fn: epadd_niels,
    pepadd_niels_fn: pepadd_niels,
    niels_select_ct_fn: niels_select_ct_avx2,
    s2n_base_table_fn: s2n_base_table,
    x25519_scalarmul_fn: x25519_scalarmul_s2n,
    x25519_scalarmul_x8_fn: None,
    ed25519_double_mul_fn: None,
    ed25519_decode_x8_fn: None,
    ed25519_pippenger_win8_fn: None,
    verify_comb_double_mul_fn: None,
};

static OPS_IFMA: Curve25519Ops = Curve25519Ops {
    scalarmulbase_fn: scalarmulbase_ifma,
    scalarmulbase_proj_fn: scalarmulbase_proj_comb,
    comb4x4_mul_ct_fn: comb4x4_mul_ct_ifma,
    pepadd_fn: None,
    x25519_scalarmul_fn: x25519_scalarmul_1way_ifma,
    x25519_scalarmul_x8_fn: Some(x25519_scalarmul_x8_ifma),
    ed25519_double_mul_fn: Some(ed25519_double_mul_1way_ifma),
    ed25519_decode_x8_fn: Some(ed25519_decode_x8_ifma),
    ed25519_pippenger_win8_fn: Some(ed25519_pippenger_win8_ifma),
    verify_comb_double_mul_fn: Some(verify_comb_double_mul_ifma),
    ..BASE
};

static OPS_BASELINE: Curve25519Ops = BASE;

static BACKENDS: [Backend<Curve25519Ops>; 2] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE
            | CpuCaps::X86_ADX
            | CpuCaps::X86_AVX512
            | CpuCaps::X86_AVX512_IFMA,
        ops: &OPS_IFMA,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_ADX,
        ops: &OPS_BASELINE,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Curve25519Ops> {
    dispatch_pick(&BACKENDS)
}
