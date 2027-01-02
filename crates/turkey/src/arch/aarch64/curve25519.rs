use crate::arch::{
    Curve25519Ops, ED25519_PIPPENGER_SCRATCH_BYTES, Ed25519Comb4x4, Ed25519Niels, NielsSign,
};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};
use crate::ct::{bit_to_mask_u64, select_u64, value_barrier_u64};
use crate::curve25519::comb::{
    comb_recode, scalarmulbase_offset, scalarmulbase_proj_offset, scalarmulbase_proj_s2n,
};
use crate::curve25519::pippenger::{PippengerMeta, bucket_and_sort, step_cursors};

include_arm64_asm!("curve25519/s2n/bignum_add_p25519.s");
include_arm64_asm!("curve25519/s2n/bignum_sub_p25519.s");
include_arm64_asm!("curve25519/s2n/bignum_mul_p25519.s");
include_arm64_asm!("curve25519/s2n/bignum_neg_p25519.s");
include_arm64_asm!("curve25519/s2n/bignum_inv_p25519.s");
include_arm64_asm!("curve25519/s2n/bignum_mod_n25519.s");
include_arm64_asm!("curve25519/s2n/bignum_madd_n25519.s");
include_arm64_asm!("curve25519/s2n/bignum_madd_n25519_alt.s");
include_arm64_asm!("curve25519/s2n/curve25519_x25519_byte.s");
include_arm64_asm!("curve25519/s2n/edwards25519_decode.s");
include_arm64_asm!("curve25519/s2n/edwards25519_decode_alt.s");
include_arm64_asm!("curve25519/s2n/edwards25519_encode.s");
// Included for the 48 KiB `turkey_s2n_edwards25519_scalarmulbase_constant` table shared with `_alt`.
include_arm64_asm!("curve25519/s2n/edwards25519_scalarmulbase.s");
include_arm64_asm!("curve25519/s2n/edwards25519_scalarmulbase_alt.s");
include_arm64_asm!("curve25519/s2n/edwards25519_epadd.s");
include_arm64_asm!("curve25519/s2n/edwards25519_epadd_alt.s");
include_arm64_asm!("curve25519/s2n/edwards25519_epdouble.s");
include_arm64_asm!("curve25519/s2n/edwards25519_epdouble_alt.s");
include_arm64_asm!("curve25519/s2n/edwards25519_pdouble.s");
include_arm64_asm!("curve25519/s2n/edwards25519_pdouble_alt.s");
include_arm64_asm!("curve25519/s2n/edwards25519_pepadd.s");
include_arm64_asm!("curve25519/s2n/edwards25519_pepadd_alt.s");

include_arm64_asm!("curve25519/curve25519_comb_arm64.s");
include_arm64_asm!("curve25519/curve25519_x4_neon.s");

unsafe extern "C" {
    fn turkey_s2n_bignum_add_p25519(z: *mut u64, x: *const u64, y: *const u64);
    fn turkey_s2n_bignum_sub_p25519(z: *mut u64, x: *const u64, y: *const u64);
    fn turkey_s2n_bignum_mul_p25519(z: *mut u64, x: *const u64, y: *const u64);
    fn turkey_s2n_bignum_neg_p25519(z: *mut u64, x: *const u64);
    fn turkey_s2n_bignum_inv_p25519(z: *mut u64, x: *const u64);
    fn turkey_s2n_bignum_mod_n25519(z: *mut u64, k: u64, x: *const u64);
    fn turkey_s2n_bignum_madd_n25519(z: *mut u64, x: *const u64, y: *const u64, c: *const u64);
    fn turkey_s2n_bignum_madd_n25519_alt(z: *mut u64, x: *const u64, y: *const u64, c: *const u64);
    fn turkey_s2n_curve25519_x25519_byte(res: *mut u8, scalar: *const u8, point: *const u8);
    fn turkey_s2n_edwards25519_decode(z: *mut u64, c: *const u8) -> u64;
    fn turkey_s2n_edwards25519_decode_alt(z: *mut u64, c: *const u8) -> u64;
    fn turkey_s2n_edwards25519_encode(z: *mut u8, p: *const u64);
    fn turkey_s2n_edwards25519_scalarmulbase_alt(res: *mut u64, scalar: *const u64);
    fn turkey_s2n_edwards25519_epadd(p3: *mut u64, p1: *const u64, p2: *const u64);
    fn turkey_s2n_edwards25519_epadd_alt(p3: *mut u64, p1: *const u64, p2: *const u64);
    fn turkey_s2n_edwards25519_epdouble(p3: *mut u64, p1: *const u64);
    fn turkey_s2n_edwards25519_epdouble_alt(p3: *mut u64, p1: *const u64);
    fn turkey_s2n_edwards25519_pdouble(p3: *mut u64, p1: *const u64);
    fn turkey_s2n_edwards25519_pdouble_alt(p3: *mut u64, p1: *const u64);
    fn turkey_s2n_edwards25519_pepadd(p3: *mut u64, p1: *const u64, p2: *const u64);
    fn turkey_s2n_edwards25519_pepadd_alt(p3: *mut u64, p1: *const u64, p2: *const u64);
    static turkey_s2n_edwards25519_scalarmulbase_constant: [u8; 48_576];

    fn turkey_fe64_mul_arm64(z: *mut u64, x: *const u64, y: *const u64);
    fn turkey_ed25519_niels_select_ct_neon(
        out: *mut Ed25519Niels,
        tbl: *const u8,
        idx: u32,
        neg: u32,
        scratch: *mut u64,
    );
    fn turkey_ed25519_niels_select_s2n_ct_neon(out: *mut u64, tbl: *const u8, idx: u32, neg: u32);
    fn turkey_ed25519_niels_to_s2n_arm64(out: *mut u64, n2: *const Ed25519Niels, is_sub: i32);
    fn turkey_x25519_scalarmul_x8_neon(
        out: *const *mut u8,
        sk: *const *const u8,
        u: *const *const u8,
        count: usize,
    );
    fn turkey_ed25519_decode_x8_neon(
        xy_out: *mut [u64; 8],
        ok_out: *mut u8,
        enc: *const *const u8,
        count: usize,
    );
    fn turkey_ed25519_pippenger_from_niels4_neon(
        acc: *mut core::ffi::c_void,
        pts: *const *const Ed25519Niels,
        sub_mask: u32,
    );
    fn turkey_ed25519_pippenger_add_niels4_neon(
        acc: *mut core::ffi::c_void,
        pts: *const *const Ed25519Niels,
        sub_mask: u32,
        active_mask: u32,
    );
    fn turkey_ed25519_pippenger_triangle4_neon(
        win_sums_out: *mut [u64; 16],
        win_has_out: *mut u8,
        bkt: *const [[[u32; 8]; 10]; 4],
        cnt: *const u8,
        w_off: usize,
        n_lanes: usize,
    );
}

fn s2n_base_table() -> &'static [u8] {
    // SAFETY: Exported read-only 48,576-byte static table in `edwards25519_scalarmulbase.s`.
    unsafe { &turkey_s2n_edwards25519_scalarmulbase_constant }
}

fn scalarmulbase_neon(res: &mut [u64; 8], scalar: &[u64; 4]) {
    scalarmulbase_offset(res, scalar, &OPS_ARM64_NEON);
}

fn scalarmulbase_alt(res: &mut [u64; 8], scalar: &[u64; 4]) {
    // SAFETY: CPU caps verified by dispatch; fixed-size arrays match s2n ABI.
    unsafe { turkey_s2n_edwards25519_scalarmulbase_alt(res.as_mut_ptr(), scalar.as_ptr()) };
}

fn arm64_epadd_niels(p1: &mut [u64; 16], n2: &Ed25519Niels, sign: NielsSign, ops: &Curve25519Ops) {
    let mut p2 = [0u64; 12];
    // SAFETY: `p2` is 12 limbs; `n2` is valid `Ed25519Niels`.
    unsafe {
        turkey_ed25519_niels_to_s2n_arm64(p2.as_mut_ptr(), n2, i32::from(sign == NielsSign::Sub))
    };
    ops.pepadd_in_place(p1, &p2);
}

fn arm64_pepadd_niels(
    p3: &mut [u64; 12],
    p1: &[u64; 16],
    n2: &Ed25519Niels,
    sign: NielsSign,
    ops: &Curve25519Ops,
) {
    let mut p2 = [0u64; 12];
    let mut tmp = [0u64; 16];
    // SAFETY: `p2` is 12 limbs; `n2` is valid `Ed25519Niels`.
    unsafe {
        turkey_ed25519_niels_to_s2n_arm64(p2.as_mut_ptr(), n2, i32::from(sign == NielsSign::Sub))
    };
    ops.pepadd(&mut tmp, p1, &p2);
    p3.copy_from_slice(&tmp[..12]);
}

fn niels_select_ct_neon(
    out: &mut Ed25519Niels,
    tbl: &[u8],
    idx: u32,
    neg: u32,
    scratch: &mut [u64; 4],
) {
    assert!(tbl.len() >= 8 * core::mem::size_of::<Ed25519Niels>());
    // SAFETY: `tbl` has 8 packed `Ed25519Niels` entries; NEON is baseline on AArch64.
    unsafe {
        turkey_ed25519_niels_select_ct_neon(out, tbl.as_ptr(), idx, neg, scratch.as_mut_ptr());
    }
}

#[derive(Clone, Copy)]
struct Arm64StepFns {
    epdouble: unsafe extern "C" fn(*mut u64, *const u64),
    pepadd: unsafe extern "C" fn(*mut u64, *const u64, *const u64),
}

const STEP_NEON: Arm64StepFns = Arm64StepFns {
    epdouble: turkey_s2n_edwards25519_epdouble,
    pepadd: turkey_s2n_edwards25519_pepadd,
};

const STEP_ALT: Arm64StepFns = Arm64StepFns {
    epdouble: turkey_s2n_edwards25519_epdouble_alt,
    pepadd: turkey_s2n_edwards25519_pepadd_alt,
};

fn comb4x4_mul_ct_common(
    out_proj: &mut [u64; 12],
    comb: &Ed25519Comb4x4,
    scalar: &[u64; 4],
    step: Arm64StepFns,
) {
    let is_even = (scalar[0] & 1) ^ 1;
    let mut recoded = [0u64; 4];
    comb_recode(&mut recoded, scalar);

    let mut acc = [0u64; 16];
    acc[4] = 1;
    acc[8] = 1;
    let mut sel = [0u64; 12];

    for i in (0..16u32).rev() {
        if i < 15 {
            // SAFETY: s2n `epdouble` supports in-place `p3 == p1`.
            unsafe { (step.epdouble)(acc.as_mut_ptr(), acc.as_ptr()) };
        }
        for group in 0..4usize {
            let word = recoded[group];
            let b0 = ((word >> i) & 1) as u32;
            let b1 = ((word >> (i + 16)) & 1) as u32;
            let b2 = ((word >> (i + 32)) & 1) as u32;
            let b3 = ((word >> (i + 48)) & 1) as u32;
            let neg = b3 ^ 1;
            let neg_mask3 = 0u32.wrapping_sub(value_barrier_u64(u64::from(neg)) as u32);
            let idx = ((b2 << 2) | (b1 << 1) | b0) ^ (neg_mask3 & 7);

            // SAFETY: `comb.tbl[group]` holds 8 contiguous `Ed25519Niels` entries.
            unsafe {
                turkey_ed25519_niels_select_s2n_ct_neon(
                    sel.as_mut_ptr(),
                    comb.tbl[group].as_ptr().cast::<u8>(),
                    idx,
                    neg,
                );
                (step.pepadd)(acc.as_mut_ptr(), acc.as_ptr(), sel.as_ptr());
            }
        }
    }

    let mut adj = [0u64; 16];
    // SAFETY: Fixed-size buffers matching s2n ABI.
    unsafe {
        turkey_ed25519_niels_to_s2n_arm64(sel.as_mut_ptr(), &comb.base_pt, 1);
        (step.pepadd)(adj.as_mut_ptr(), acc.as_ptr(), sel.as_ptr());
    }
    let even_mask = bit_to_mask_u64(is_even);
    for w in 0..12 {
        out_proj[w] = select_u64(even_mask, adj[w], acc[w]);
    }
}

fn arm64_comb4x4_mul_ct_neon(
    out_proj: &mut [u64; 12],
    comb: &Ed25519Comb4x4,
    scalar: &[u64; 4],
    _ops: &Curve25519Ops,
) {
    comb4x4_mul_ct_common(out_proj, comb, scalar, STEP_NEON);
}

fn arm64_comb4x4_mul_ct_alt(
    out_proj: &mut [u64; 12],
    comb: &Ed25519Comb4x4,
    scalar: &[u64; 4],
    _ops: &Curve25519Ops,
) {
    comb4x4_mul_ct_common(out_proj, comb, scalar, STEP_ALT);
}

fn verify_comb_double_mul_common(
    out_proj: &mut [u64; 12],
    comb_neg_a: &Ed25519Comb4x4,
    base_comb8x2: &[[Ed25519Niels; 128]; 2],
    base_pt: &Ed25519Niels,
    k: &[u64; 4],
    s: &[u64; 4],
    step: Arm64StepFns,
) {
    let mut ck = [0u64; 4];
    let mut cs = [0u64; 4];
    comb_recode(&mut ck, k);
    comb_recode(&mut cs, s);

    let mut acc = [0u64; 16];
    acc[4] = 1;
    acc[8] = 1;
    let mut p2 = [0u64; 12];

    for i in (0..16u32).rev() {
        if i < 15 {
            // SAFETY: s2n `epdouble` supports in-place `p3 == p1`.
            unsafe { (step.epdouble)(acc.as_mut_ptr(), acc.as_ptr()) };
        }
        for group in 0..2usize {
            let w0 = cs[2 * group];
            let w1 = cs[2 * group + 1];
            let mut idx = (((w0 >> i) & 1)
                | (((w0 >> (i + 16)) & 1) << 1)
                | (((w0 >> (i + 32)) & 1) << 2)
                | (((w0 >> (i + 48)) & 1) << 3)
                | (((w1 >> i) & 1) << 4)
                | (((w1 >> (i + 16)) & 1) << 5)
                | (((w1 >> (i + 32)) & 1) << 6)) as usize;
            let is_sub = (((w1 >> (i + 48)) & 1) ^ 1) as i32;
            if is_sub != 0 {
                idx ^= 0x7f;
            }
            // SAFETY: Fixed-size buffers; `idx < 128`.
            unsafe {
                turkey_ed25519_niels_to_s2n_arm64(
                    p2.as_mut_ptr(),
                    &base_comb8x2[group][idx],
                    is_sub,
                );
                (step.pepadd)(acc.as_mut_ptr(), acc.as_ptr(), p2.as_ptr());
            }
        }
        for group in 0..4usize {
            let word = ck[group];
            let mut idx = (((word >> i) & 1)
                | (((word >> (i + 16)) & 1) << 1)
                | (((word >> (i + 32)) & 1) << 2)) as usize;
            let is_sub = (((word >> (i + 48)) & 1) ^ 1) as i32;
            if is_sub != 0 {
                idx ^= 7;
            }
            // SAFETY: Fixed-size buffers; `idx < 8`.
            unsafe {
                turkey_ed25519_niels_to_s2n_arm64(
                    p2.as_mut_ptr(),
                    &comb_neg_a.tbl[group][idx],
                    is_sub,
                );
                (step.pepadd)(acc.as_mut_ptr(), acc.as_ptr(), p2.as_ptr());
            }
        }
    }

    if (s[0] & 1) == 0 {
        // SAFETY: Fixed-size buffers.
        unsafe {
            turkey_ed25519_niels_to_s2n_arm64(p2.as_mut_ptr(), base_pt, 1);
            (step.pepadd)(acc.as_mut_ptr(), acc.as_ptr(), p2.as_ptr());
        }
    }
    if (k[0] & 1) == 0 {
        // SAFETY: Fixed-size buffers.
        unsafe {
            turkey_ed25519_niels_to_s2n_arm64(p2.as_mut_ptr(), &comb_neg_a.base_pt, 1);
            (step.pepadd)(acc.as_mut_ptr(), acc.as_ptr(), p2.as_ptr());
        }
    }
    out_proj.copy_from_slice(&acc[..12]);
}

fn arm64_verify_comb_double_mul_neon(
    out_proj: &mut [u64; 12],
    comb_neg_a: &Ed25519Comb4x4,
    base_comb8x2: &[[Ed25519Niels; 128]; 2],
    base_pt: &Ed25519Niels,
    k: &[u64; 4],
    s: &[u64; 4],
) {
    verify_comb_double_mul_common(out_proj, comb_neg_a, base_comb8x2, base_pt, k, s, STEP_NEON);
}

fn arm64_verify_comb_double_mul_alt(
    out_proj: &mut [u64; 12],
    comb_neg_a: &Ed25519Comb4x4,
    base_comb8x2: &[[Ed25519Niels; 128]; 2],
    base_pt: &Ed25519Niels,
    k: &[u64; 4],
    s: &[u64; 4],
) {
    verify_comb_double_mul_common(out_proj, comb_neg_a, base_comb8x2, base_pt, k, s, STEP_ALT);
}

fn x25519_scalarmul_s2n(out: &mut [u8; 32], sk: &[u8; 32], point: &[u8; 32]) {
    // SAFETY: Fixed-size 32-byte arrays; baseline CPU caps verified.
    unsafe { turkey_s2n_curve25519_x25519_byte(out.as_mut_ptr(), sk.as_ptr(), point.as_ptr()) };
}

fn x25519_scalarmul_x8_neon(
    out: &mut [[u8; 32]; 8],
    sk: &[&[u8; 32]; 8],
    u: &[&[u8; 32]; 8],
    count: usize,
) {
    assert!(count <= 8);
    let out_ptrs: [*mut u8; 8] = core::array::from_fn(|i| out[i].as_mut_ptr());
    let sk_ptrs: [*const u8; 8] = core::array::from_fn(|i| sk[i].as_ptr());
    let u_ptrs: [*const u8; 8] = core::array::from_fn(|i| u[i].as_ptr());
    // SAFETY: `count <= 8` and all 8 lane pointers are valid 32-byte buffers; NEON is baseline on AArch64.
    unsafe {
        turkey_x25519_scalarmul_x8_neon(
            out_ptrs.as_ptr(),
            sk_ptrs.as_ptr(),
            u_ptrs.as_ptr(),
            count,
        );
    }
}

fn ed25519_decode_x8_neon(
    xy_out: &mut [[u64; 8]; 8],
    ok_out: &mut [u8; 8],
    enc: &[&[u8; 32]; 8],
    count: usize,
) {
    assert!(count <= 8);
    let enc_ptrs: [*const u8; 8] = core::array::from_fn(|i| enc[i].as_ptr());
    // SAFETY: `count <= 8` and all 8 lane pointers are valid 32-byte buffers; NEON is baseline on AArch64.
    unsafe {
        turkey_ed25519_decode_x8_neon(
            xy_out.as_mut_ptr(),
            ok_out.as_mut_ptr(),
            enc_ptrs.as_ptr(),
            count,
        );
    }
}

#[repr(C, align(16))]
struct Ep4Buf {
    v: [[[u32; 4]; 10]; 4],
}

#[repr(C, align(64))]
struct NeonPippengerScratch {
    bkt: [[[[u32; 8]; 10]; 4]; 16],
    meta: PippengerMeta,
}

const _: () = {
    assert!(core::mem::size_of::<Ep4Buf>() == 640);
    assert!(core::mem::size_of::<NeonPippengerScratch>() <= ED25519_PIPPENGER_SCRATCH_BYTES);
};

// Matches Curve25519PippengerWin8Fn dispatch signature.
#[allow(clippy::too_many_arguments)]
fn ed25519_pippenger_win8_neon(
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
    assert!(scratch.len() >= core::mem::size_of::<NeonPippengerScratch>());
    assert!((scratch.as_ptr() as usize).is_multiple_of(64));
    // SAFETY: `scratch` is 64-byte aligned, sized for `NeonPippengerScratch`, and uniquely borrowed.
    let state = unsafe { &mut *scratch.as_mut_ptr().cast::<NeonPippengerScratch>() };

    let n_nonempty = bucket_and_sort(&mut state.meta, win_base, n_wins, a_digits, z_digits);
    win_has_out.fill(0);
    if n_nonempty == 0 {
        return;
    }

    let fallback_pt = a_pts
        .first()
        .or_else(|| r_pts.first())
        .copied()
        .expect("invariant: n_nonempty > 0 implies at least one input point");

    let mut acc = Ep4Buf {
        v: [[[0u32; 4]; 10]; 4],
    };

    let mut off = 0usize;
    while off < n_nonempty {
        let batch = (n_nonempty - off).min(4);
        let mut bidx = [0u8; 4];
        let mut cursor = [0xffffu16; 4];
        for lane in 0..batch {
            bidx[lane] = state.meta.sorted[off + lane];
            cursor[lane] = state.meta.head[usize::from(bidx[lane])];
        }

        let mut pts = [fallback_pt; 4];
        let (_, sub_mask) = step_cursors(
            &mut pts,
            &mut cursor,
            &state.meta,
            a_pts,
            r_pts,
            fallback_pt,
        );
        let mut pt_ptrs: [*const Ed25519Niels; 4] =
            core::array::from_fn(|i| pts[i] as *const Ed25519Niels);
        // SAFETY: NEON baseline verified; `acc` is 16-byte aligned `Ep4Buf`.
        unsafe {
            turkey_ed25519_pippenger_from_niels4_neon(
                (&mut acc as *mut Ep4Buf).cast(),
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
            for i in 0..4 {
                pt_ptrs[i] = pts[i] as *const Ed25519Niels;
            }
            // SAFETY: NEON baseline verified; `acc` and `pt_ptrs` match ASM ABI.
            unsafe {
                turkey_ed25519_pippenger_add_niels4_neon(
                    (&mut acc as *mut Ep4Buf).cast(),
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
                for i in 0..10 {
                    state.bkt[b_slot][c][i][w_lane] = acc.v[c][i][lane];
                }
            }
        }
        off += 4;
    }

    let first_half = n_wins.min(4);
    // SAFETY: NEON baseline verified; `state.bkt` and `state.meta.cnt` match ASM ABI.
    unsafe {
        turkey_ed25519_pippenger_triangle4_neon(
            win_sums_out.as_mut_ptr(),
            win_has_out.as_mut_ptr(),
            state.bkt.as_ptr(),
            state.meta.cnt.as_ptr(),
            0,
            first_half,
        );
        if n_wins > 4 {
            turkey_ed25519_pippenger_triangle4_neon(
                win_sums_out.as_mut_ptr(),
                win_has_out.as_mut_ptr(),
                state.bkt.as_ptr(),
                state.meta.cnt.as_ptr(),
                4,
                n_wins - 4,
            );
        }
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
    scalarmulbase_fn: scalarmulbase_neon,
    scalarmulbase_proj_fn: scalarmulbase_proj_offset,
    comb4x4_mul_ct_fn: arm64_comb4x4_mul_ct_neon,
    epadd_fn: turkey_s2n_edwards25519_epadd,
    epdouble_fn: turkey_s2n_edwards25519_epdouble,
    pdouble_fn: turkey_s2n_edwards25519_pdouble,
    pepadd_fn: Some(turkey_s2n_edwards25519_pepadd),
    epadd_niels_fn: arm64_epadd_niels,
    pepadd_niels_fn: arm64_pepadd_niels,
    niels_select_ct_fn: niels_select_ct_neon,
    s2n_base_table_fn: s2n_base_table,
    x25519_scalarmul_fn: x25519_scalarmul_s2n,
    x25519_scalarmul_x8_fn: Some(x25519_scalarmul_x8_neon),
    ed25519_double_mul_fn: None,
    ed25519_decode_x8_fn: Some(ed25519_decode_x8_neon),
    ed25519_pippenger_win8_fn: Some(ed25519_pippenger_win8_neon),
    verify_comb_double_mul_fn: Some(arm64_verify_comb_double_mul_neon),
};

static OPS_ARM64_NEON: Curve25519Ops = BASE;

static OPS_ARM64_NEON_ALT: Curve25519Ops = Curve25519Ops {
    mul_p_fn: turkey_fe64_mul_arm64,
    madd_n_fn: turkey_s2n_bignum_madd_n25519_alt,
    decode_fn: turkey_s2n_edwards25519_decode_alt,
    scalarmulbase_fn: scalarmulbase_alt,
    scalarmulbase_proj_fn: scalarmulbase_proj_s2n,
    comb4x4_mul_ct_fn: arm64_comb4x4_mul_ct_alt,
    epadd_fn: turkey_s2n_edwards25519_epadd_alt,
    epdouble_fn: turkey_s2n_edwards25519_epdouble_alt,
    pdouble_fn: turkey_s2n_edwards25519_pdouble_alt,
    pepadd_fn: Some(turkey_s2n_edwards25519_pepadd_alt),
    verify_comb_double_mul_fn: Some(arm64_verify_comb_double_mul_alt),
    ..BASE
};

static BACKENDS: [Backend<Curve25519Ops>; 2] = [
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA3,
        ops: &OPS_ARM64_NEON_ALT,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE,
        ops: &OPS_ARM64_NEON,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Curve25519Ops> {
    dispatch_pick(&BACKENDS)
}
