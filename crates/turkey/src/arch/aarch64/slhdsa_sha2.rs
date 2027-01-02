use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vcombine_u8, vdup_n_u8, vdupq_n_u32, vget_low_u8, vld1_u8, vld1q_u8,
    vld1q_u32, vorrq_u32, vqtbl1q_u8, vreinterpretq_u8_u32, vreinterpretq_u32_u8, vrev32q_u8,
    vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1_u8, vst1q_u8,
};

use crate::arch::ops_pqc::SLHDSA_SHA256_K_ALIGNED;
use crate::arch::{SlhDsaForsLeavesArgs, SlhDsaSha2Ops, SlhDsaWotsChainVarArgs, SlhDsaWotsGenArgs};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;
const SLHDSA_W: u32 = 16;

const MASK_M1: [u8; 16] = [
    0x80, 0x80, 0x80, 0x80, 2, 3, 0x80, 0x80, 6, 7, 0, 1, 10, 11, 4, 5,
];
const MASK_M2_16: [u8; 16] = [
    14, 15, 8, 9, 0x80, 0x80, 12, 13, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
];
const MASK_M2_24: [u8; 16] = [
    0x80, 0x80, 0x80, 0x80, 2, 3, 0x80, 0x80, 6, 7, 0, 1, 0x80, 0x80, 4, 5,
];
const PAD16_2: [u32; 4] = [0, 0x8000, 0, 0];
const PAD16_3: [u32; 4] = [0, 0, 0, 816];
const PAD24_2: [u32; 4] = [0, 0, 0, 0x8000];
const PAD24_3: [u32; 4] = [0, 0, 0, 880];
const PAD32_3: [u32; 4] = [0, 0x8000, 0, 944];

#[inline]
#[target_feature(enable = "sha2")]
fn load_u32x4(arr: &[u32; 4]) -> uint32x4_t {
    // SAFETY: `arr` has 4 readable `u32` elements.
    unsafe { vld1q_u32(arr.as_ptr()) }
}

#[inline]
#[target_feature(enable = "sha2")]
fn sha256_k4(off: usize) -> uint32x4_t {
    debug_assert!(off <= 60);
    // SAFETY: `SLHDSA_SHA256_K_ALIGNED.0` has 64 `u32` elements and `off <= 60` leaves >= 4.
    unsafe { vld1q_u32(SLHDSA_SHA256_K_ALIGNED.0[off..].as_ptr()) }
}

#[inline]
#[target_feature(enable = "sha2")]
fn arm64_store_v(out: &mut [u8], v03: uint32x4_t, v47: uint32x4_t, n: usize) {
    debug_assert!(out.len() >= n);
    let b03 = vrev32q_u8(vreinterpretq_u8_u32(v03));
    // SAFETY: `out` has at least `n >= 16` writable bytes.
    unsafe { vst1q_u8(out.as_mut_ptr(), b03) };
    if n == 24 {
        let b47 = vrev32q_u8(vreinterpretq_u8_u32(v47));
        // SAFETY: `n == 24`, so `out[16..]` has at least 8 writable bytes.
        unsafe { vst1_u8(out[16..].as_mut_ptr(), vget_low_u8(b47)) };
    } else if n == 32 {
        let b47 = vrev32q_u8(vreinterpretq_u8_u32(v47));
        // SAFETY: `n == 32`, so `out[16..]` has at least 16 writable bytes.
        unsafe { vst1q_u8(out[16..].as_mut_ptr(), b47) };
    }
}

#[inline]
#[target_feature(enable = "sha2")]
fn arm64_load_v(inp: &[u8], n: usize) -> (uint32x4_t, uint32x4_t) {
    debug_assert!(inp.len() >= n);
    // SAFETY: `inp` has at least `n >= 16` readable bytes.
    let raw03 = unsafe { vld1q_u8(inp.as_ptr()) };
    let v03 = vreinterpretq_u32_u8(vrev32q_u8(raw03));
    let v47 = if n == 24 {
        // SAFETY: `n == 24`, so `inp[16..]` has at least 8 readable bytes.
        let lo = unsafe { vld1_u8(inp[16..].as_ptr()) };
        let b47 = vcombine_u8(lo, vdup_n_u8(0));
        vreinterpretq_u32_u8(vrev32q_u8(b47))
    } else if n == 32 {
        // SAFETY: `n == 32`, so `inp[16..]` has at least 16 readable bytes.
        let raw47 = unsafe { vld1q_u8(inp[16..].as_ptr()) };
        vreinterpretq_u32_u8(vrev32q_u8(raw47))
    } else {
        vdupq_n_u32(0)
    };
    (v03, v47)
}

#[inline]
#[target_feature(enable = "sha2")]
fn arm64_pack_msg(
    w4_w5hi: uint32x4_t,
    v03: uint32x4_t,
    v47: uint32x4_t,
    n: usize,
) -> (uint32x4_t, uint32x4_t, uint32x4_t) {
    let b03 = vreinterpretq_u8_u32(v03);
    // SAFETY: `MASK_M1` and `MASK_M2_16` are 16-byte constant arrays.
    let (km1, km2) = unsafe { (vld1q_u8(MASK_M1.as_ptr()), vld1q_u8(MASK_M2_16.as_ptr())) };

    let m1 = vorrq_u32(w4_w5hi, vreinterpretq_u32_u8(vqtbl1q_u8(b03, km1)));
    if n == 16 {
        let m2 = vorrq_u32(
            vreinterpretq_u32_u8(vqtbl1q_u8(b03, km2)),
            load_u32x4(&PAD16_2),
        );
        let m3 = load_u32x4(&PAD16_3);
        (m1, m2, m3)
    } else if n == 24 {
        let b47 = vreinterpretq_u8_u32(v47);
        // SAFETY: `MASK_M2_24` is a 16-byte constant array.
        let km2_24 = unsafe { vld1q_u8(MASK_M2_24.as_ptr()) };
        let p0 = vreinterpretq_u32_u8(vqtbl1q_u8(b03, km2));
        let p1 = vreinterpretq_u32_u8(vqtbl1q_u8(b47, km2_24));
        let m2 = vorrq_u32(vorrq_u32(p0, p1), load_u32x4(&PAD24_2));
        let m3 = load_u32x4(&PAD24_3);
        (m1, m2, m3)
    } else {
        let b47 = vreinterpretq_u8_u32(v47);
        let m2 = vorrq_u32(
            vreinterpretq_u32_u8(vqtbl1q_u8(b03, km2)),
            vreinterpretq_u32_u8(vqtbl1q_u8(b47, km1)),
        );
        let m3 = vorrq_u32(
            vreinterpretq_u32_u8(vqtbl1q_u8(b47, km2)),
            load_u32x4(&PAD32_3),
        );
        (m1, m2, m3)
    }
}

#[inline]
#[target_feature(enable = "sha2")]
fn arm64_prefix4(mid0: uint32x4_t, mid1: uint32x4_t, m0: uint32x4_t) -> (uint32x4_t, uint32x4_t) {
    let wk = vaddq_u32(m0, sha256_k4(0));
    let abcd_r4 = vsha256hq_u32(mid0, mid1, wk);
    let efgh_r4 = vsha256h2q_u32(mid1, mid0, wk);
    (abcd_r4, efgh_r4)
}

struct Arm64Batch {
    m0: [uint32x4_t; 4],
    m1: [uint32x4_t; 4],
    m2: [uint32x4_t; 4],
    m3: [uint32x4_t; 4],
}

#[inline]
#[target_feature(enable = "sha2")]
fn arm64_compress_from_r4_x4(
    mid: (uint32x4_t, uint32x4_t),
    init: (&[uint32x4_t; 4], &[uint32x4_t; 4]),
    msg_in: &Arm64Batch,
) -> ([uint32x4_t; 4], [uint32x4_t; 4]) {
    let mut a = *init.0;
    let mut e = *init.1;
    let mut m0 = msg_in.m0;
    let mut m1 = msg_in.m1;
    let mut m2 = msg_in.m2;
    let mut m3 = msg_in.m3;

    macro_rules! r4_step {
        ($cur:ident, $nxt0:ident, $nxt2:ident, $nxt3:ident, $off:expr) => {{
            let kv = sha256_k4($off);
            for i in 0..4 {
                let wk = vaddq_u32($cur[i], kv);
                let t = a[i];
                a[i] = vsha256hq_u32(a[i], e[i], wk);
                e[i] = vsha256h2q_u32(e[i], t, wk);
                $nxt0[i] = vsha256su0q_u32($nxt0[i], $cur[i]);
                $nxt0[i] = vsha256su1q_u32($nxt0[i], $nxt2[i], $nxt3[i]);
            }
        }};
    }

    macro_rules! r4_final {
        ($cur:ident, $off:expr) => {{
            let kv = sha256_k4($off);
            for i in 0..4 {
                let wk = vaddq_u32($cur[i], kv);
                let t = a[i];
                a[i] = vsha256hq_u32(a[i], e[i], wk);
                e[i] = vsha256h2q_u32(e[i], t, wk);
            }
        }};
    }

    r4_step!(m1, m0, m2, m3, 4);
    r4_step!(m2, m1, m3, m0, 8);
    r4_step!(m3, m2, m0, m1, 12);
    r4_step!(m0, m3, m1, m2, 16);
    r4_step!(m1, m0, m2, m3, 20);
    r4_step!(m2, m1, m3, m0, 24);
    r4_step!(m3, m2, m0, m1, 28);
    r4_step!(m0, m3, m1, m2, 32);
    r4_step!(m1, m0, m2, m3, 36);
    r4_step!(m2, m1, m3, m0, 40);
    r4_step!(m3, m2, m0, m1, 44);
    r4_step!(m0, m3, m1, m2, 48);

    r4_final!(m1, 52);
    r4_final!(m2, 56);
    r4_final!(m3, 60);

    for (av, ev) in a.iter_mut().zip(e.iter_mut()) {
        *av = vaddq_u32(mid.0, *av);
        *ev = vaddq_u32(mid.1, *ev);
    }
    (a, e)
}

#[inline(never)]
#[target_feature(enable = "sha2")]
fn arm64_wots_gen_chains(args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
    let n = args.n;
    let count = args.count;
    // SAFETY: `args.sha256_mid` has 8 `u32` words.
    let (mid0, mid1) = unsafe {
        (
            vld1q_u32(args.sha256_mid.as_ptr()),
            vld1q_u32(args.sha256_mid[4..].as_ptr()),
        )
    };
    let (sk03, sk47) = arm64_load_v(args.sk_seed, n);

    let w0 = (args.layer << 24) | ((args.tree >> 40) as u32);
    let w1 = (args.tree >> 8) as u32;
    let w2_prf = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_PRF << 16);
    let w2_hash = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_HASH << 16);

    let z = vdupq_n_u32(0);
    let mut batch = Arm64Batch {
        m0: [z; 4],
        m1: [z; 4],
        m2: [z; 4],
        m3: [z; 4],
    };
    let mut m0_h = [z; 4];
    let mut s0_r4 = [z; 4];
    let mut s1_r4 = [z; 4];

    let mut pos = 0usize;
    while pos < count {
        let step = (count - pos).min(4);
        let mut ch_w4 = [0u32; 4];
        for j in 0..4 {
            let idx = pos + if j < step { j } else { 0 };
            let w3 = args.kp[idx] << 16;
            ch_w4[j] = args.chain[idx] << 16;
            batch.m0[j] = load_u32x4(&[w0, w1, w2_prf, w3]);
            m0_h[j] = load_u32x4(&[w0, w1, w2_hash, w3]);
            (s0_r4[j], s1_r4[j]) = arm64_prefix4(mid0, mid1, batch.m0[j]);
            (batch.m1[j], batch.m2[j], batch.m3[j]) =
                arm64_pack_msg(load_u32x4(&[ch_w4[j], 0, 0, 0]), sk03, sk47, n);
        }
        let (mut s0, mut s1) = arm64_compress_from_r4_x4((mid0, mid1), (&s0_r4, &s1_r4), &batch);

        for j in 0..4 {
            (s0_r4[j], s1_r4[j]) = arm64_prefix4(mid0, mid1, m0_h[j]);
        }
        batch.m0 = m0_h;
        for h in 0..(SLHDSA_W - 1) {
            for j in 0..4 {
                let w45 = load_u32x4(&[ch_w4[j], h << 16, 0, 0]);
                (batch.m1[j], batch.m2[j], batch.m3[j]) = arm64_pack_msg(w45, s0[j], s1[j], n);
            }
            (s0, s1) = arm64_compress_from_r4_x4((mid0, mid1), (&s0_r4, &s1_r4), &batch);
        }
        for j in 0..step {
            arm64_store_v(&mut out[pos + j], s0[j], s1[j], n);
        }
        pos += step;
    }
}

#[inline(never)]
#[target_feature(enable = "sha2")]
fn arm64_wots_chain_var(args: &SlhDsaWotsChainVarArgs<'_>, in_out: &mut [[u8; 32]]) {
    let n = args.n;
    let count = args.count;
    // SAFETY: `args.sha256_mid` has 8 `u32` words.
    let (mid0, mid1) = unsafe {
        (
            vld1q_u32(args.sha256_mid.as_ptr()),
            vld1q_u32(args.sha256_mid[4..].as_ptr()),
        )
    };
    let z = vdupq_n_u32(0);
    let (sk03, sk47) = match args.sk_seed {
        Some(sk) => arm64_load_v(sk, n),
        None => (z, z),
    };

    let w0 = (args.layer << 24) | ((args.tree >> 40) as u32);
    let w1 = (args.tree >> 8) as u32;
    let w2_prf = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_PRF << 16) | (args.kp >> 16);
    let w2_hash = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_HASH << 16) | (args.kp >> 16);
    let w3 = args.kp << 16;

    let m0_p_one = load_u32x4(&[w0, w1, w2_prf, w3]);
    let m0_h_one = load_u32x4(&[w0, w1, w2_hash, w3]);
    let (s0_p4, s1_p4) = arm64_prefix4(mid0, mid1, m0_p_one);
    let (s0_h4, s1_h4) = arm64_prefix4(mid0, mid1, m0_h_one);

    let sp0 = [s0_p4; 4];
    let sp1 = [s1_p4; 4];
    let sh0 = [s0_h4; 4];
    let sh1 = [s1_h4; 4];

    let mut batch = Arm64Batch {
        m0: [z; 4],
        m1: [z; 4],
        m2: [z; 4],
        m3: [z; 4],
    };

    let mut pos = 0usize;
    while pos < count {
        let step = (count - pos).min(4);
        let mut ch_w4 = [0u32; 4];
        let mut st_arr = [0u32; 4];
        let mut lim_arr = [0u32; 4];
        let mut max_steps = 0u32;

        for j in 0..step {
            ch_w4[j] = args.chain[pos + j] << 16;
            st_arr[j] = args.start[pos + j];
            lim_arr[j] = args.steps[pos + j];
            max_steps = max_steps.max(lim_arr[j]);
        }

        let (mut s0, mut s1) = if args.sk_seed.is_some() {
            batch.m0 = [m0_p_one; 4];
            for j in 0..4 {
                (batch.m1[j], batch.m2[j], batch.m3[j]) =
                    arm64_pack_msg(load_u32x4(&[ch_w4[j], 0, 0, 0]), sk03, sk47, n);
            }
            arm64_compress_from_r4_x4((mid0, mid1), (&sp0, &sp1), &batch)
        } else {
            let mut s0 = [z; 4];
            let mut s1 = [z; 4];
            for j in 0..step {
                (s0[j], s1[j]) = arm64_load_v(&in_out[pos + j], n);
            }
            (s0, s1)
        };

        batch.m0 = [m0_h_one; 4];
        for s in 0..max_steps {
            for j in 0..4 {
                let w45 = load_u32x4(&[ch_w4[j], (st_arr[j] + s) << 16, 0, 0]);
                (batch.m1[j], batch.m2[j], batch.m3[j]) = arm64_pack_msg(w45, s0[j], s1[j], n);
            }
            let (nxt0, nxt1) = arm64_compress_from_r4_x4((mid0, mid1), (&sh0, &sh1), &batch);
            for j in 0..step {
                if s < lim_arr[j] {
                    s0[j] = nxt0[j];
                    s1[j] = nxt1[j];
                }
            }
        }

        for j in 0..step {
            arm64_store_v(&mut in_out[pos + j], s0[j], s1[j], n);
        }
        pos += step;
    }
}

#[inline(never)]
#[target_feature(enable = "sha2")]
fn arm64_fors_gen_leaves(
    args: &SlhDsaForsLeavesArgs<'_>,
    mut sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; 32]],
) {
    let n = args.n;
    let count = args.count;
    // SAFETY: `args.sha256_mid` has 8 `u32` words.
    let (mid0, mid1) = unsafe {
        (
            vld1q_u32(args.sha256_mid.as_ptr()),
            vld1q_u32(args.sha256_mid[4..].as_ptr()),
        )
    };
    let (sk03, sk47) = arm64_load_v(args.sk_seed, n);

    let w0 = (args.idx_tree >> 40) as u32;
    let w1 = (args.idx_tree >> 8) as u32;
    let w2_prf =
        (((args.idx_tree as u32) & 0xff) << 24) | (ADRS_FORS_PRF << 16) | (args.idx_leaf >> 16);
    let w2_tree =
        (((args.idx_tree as u32) & 0xff) << 24) | (ADRS_FORS_TREE << 16) | (args.idx_leaf >> 16);
    let w3 = args.idx_leaf << 16;

    let m0_p_one = load_u32x4(&[w0, w1, w2_prf, w3]);
    let m0_t_one = load_u32x4(&[w0, w1, w2_tree, w3]);
    let (s0_p4, s1_p4) = arm64_prefix4(mid0, mid1, m0_p_one);
    let (s0_t4, s1_t4) = arm64_prefix4(mid0, mid1, m0_t_one);

    let sp0 = [s0_p4; 4];
    let sp1 = [s1_p4; 4];
    let st0 = [s0_t4; 4];
    let st1 = [s1_t4; 4];

    let z = vdupq_n_u32(0);
    let mut batch = Arm64Batch {
        m0: [z; 4],
        m1: [z; 4],
        m2: [z; 4],
        m3: [z; 4],
    };
    let mut w45 = [z; 4];

    let mut pos = 0usize;
    while pos < count {
        let step = (count - pos).min(4);
        batch.m0 = [m0_p_one; 4];
        for j in 0..4 {
            let lane_off = if j < step { j } else { 0 };
            let lidx = args.start_leaf + (pos + lane_off) as u32;
            w45[j] = load_u32x4(&[lidx >> 16, lidx << 16, 0, 0]);
            (batch.m1[j], batch.m2[j], batch.m3[j]) = arm64_pack_msg(w45[j], sk03, sk47, n);
        }
        let (s0, s1) = arm64_compress_from_r4_x4((mid0, mid1), (&sp0, &sp1), &batch);

        batch.m0 = [m0_t_one; 4];
        for j in 0..4 {
            if j < step
                && args.start_leaf + (pos + j) as u32 == args.target_leaf
                && let Some(sk_dst) = sk_out.as_deref_mut()
            {
                arm64_store_v(sk_dst, s0[j], s1[j], n);
            }
            (batch.m1[j], batch.m2[j], batch.m3[j]) = arm64_pack_msg(w45[j], s0[j], s1[j], n);
        }
        let (s0, s1) = arm64_compress_from_r4_x4((mid0, mid1), (&st0, &st1), &batch);

        for j in 0..step {
            arm64_store_v(&mut leaves_out[pos + j], s0[j], s1[j], n);
        }
        pos += step;
    }
}

fn arm64_wots_gen_chains_entry(args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
    // SAFETY: `dispatch_pick` verified `ARM64_BASELINE | ARM64_SHA2` before selecting this backend.
    unsafe { arm64_wots_gen_chains(args, out) };
}

fn arm64_wots_chain_var_entry(args: &SlhDsaWotsChainVarArgs<'_>, in_out: &mut [[u8; 32]]) {
    // SAFETY: `dispatch_pick` verified `ARM64_BASELINE | ARM64_SHA2` before selecting this backend.
    unsafe { arm64_wots_chain_var(args, in_out) };
}

fn arm64_fors_gen_leaves_entry(
    args: &SlhDsaForsLeavesArgs<'_>,
    sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; 32]],
) {
    // SAFETY: `dispatch_pick` verified `ARM64_BASELINE | ARM64_SHA2` before selecting this backend.
    unsafe { arm64_fors_gen_leaves(args, sk_out, leaves_out) };
}

static OPS_ARM64: SlhDsaSha2Ops = SlhDsaSha2Ops {
    chain_lanes: 16,
    wots_gen_chains_fn: arm64_wots_gen_chains_entry,
    wots_chain_var_fn: arm64_wots_chain_var_entry,
    fors_gen_leaves_fn: arm64_fors_gen_leaves_entry,
};

static BACKENDS: [Backend<SlhDsaSha2Ops>; 1] = [Backend {
    required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA2,
    ops: &OPS_ARM64,
}];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static SlhDsaSha2Ops> {
    dispatch_pick(&BACKENDS)
}
