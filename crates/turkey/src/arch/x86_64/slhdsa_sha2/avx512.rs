use core::arch::x86_64::{
    __m512i, _mm512_add_epi32, _mm512_cmplt_epu32_mask, _mm512_load_si512, _mm512_mask_mov_epi32,
    _mm512_or_si512, _mm512_ror_epi32, _mm512_set1_epi32, _mm512_setzero_si512, _mm512_slli_epi32,
    _mm512_srli_epi32, _mm512_store_si512, _mm512_ternarylogic_epi32,
};

use crate::arch::ops_pqc::SLHDSA_SHA256_K;
use crate::arch::{SlhDsaForsLeavesArgs, SlhDsaWotsChainVarArgs, SlhDsaWotsGenArgs};

use super::{
    ADRS_FORS_PRF, ADRS_FORS_TREE, ADRS_WOTS_HASH, ADRS_WOTS_PRF, SLHDSA_W, load_be32,
    scalar_prefix3, store_be32,
};

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Aligned64<T>(T);

#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
fn avx512_load(arr: &Aligned64<[u32; 16]>) -> __m512i {
    // SAFETY: `Aligned64<[u32; 16]>` is 64-byte aligned and 64 bytes wide.
    unsafe { _mm512_load_si512(arr.0.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
fn avx512_store(arr: &mut Aligned64<[u32; 16]>, v: __m512i) {
    // SAFETY: `Aligned64<[u32; 16]>` is 64-byte aligned and 64 bytes wide.
    unsafe { _mm512_store_si512(arr.0.as_mut_ptr().cast(), v) };
}

#[inline]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
fn avx512_select_lt(s: __m512i, lim: __m512i, tv: __m512i, fv: __m512i) -> __m512i {
    _mm512_mask_mov_epi32(fv, _mm512_cmplt_epu32_mask(s, lim), tv)
}

macro_rules! avx512_rotr {
    ($a:expr, $r:expr, $_l:expr) => {
        _mm512_ror_epi32($a, $r)
    };
}

macro_rules! avx512_xor3 {
    ($a:expr, $b:expr, $c:expr) => {
        _mm512_ternarylogic_epi32($a, $b, $c, 0x96)
    };
}

macro_rules! avx512_ch {
    ($e:expr, $f:expr, $g:expr) => {
        _mm512_ternarylogic_epi32($e, $f, $g, 0xca)
    };
}

macro_rules! avx512_maj {
    ($a:expr, $b:expr, $c:expr) => {
        _mm512_ternarylogic_epi32($a, $b, $c, 0xe8)
    };
}

macro_rules! avx512_shl {
    ($a:expr, $k:expr) => {
        _mm512_slli_epi32($a, $k)
    };
}

macro_rules! avx512_shr {
    ($a:expr, $k:expr) => {
        _mm512_srli_epi32($a, $k)
    };
}

define_vec_sha2_mod!(
    mod_name = avx512_vec,
    feature = "avx512f,avx512bw,avx512dq,avx512vl",
    lanes = 16,
    vec_ty = __m512i,
    aligned = Aligned64,
    zero = _mm512_setzero_si512,
    set1 = _mm512_set1_epi32,
    load = avx512_load,
    store = avx512_store,
    add = _mm512_add_epi32,
    or = _mm512_or_si512,
    shl = avx512_shl,
    shr = avx512_shr,
    rotr = avx512_rotr,
    xor3 = avx512_xor3,
    ch = avx512_ch,
    maj = avx512_maj,
    select_lt = avx512_select_lt,
);

pub(super) use avx512_vec::wots_chain_var;

struct Avx512PairHdr {
    w0: u32,
    w1: u32,
    w2: u32,
    w345: [[__m512i; 3]; 2],
}

// Dual-set 32-lane (2x16) interleaved compression hides 512-bit pipe latency on Zen 4/5 and Xeon.
#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
fn compress_r5_x2(
    vals: &mut [[__m512i; 8]; 2],
    sha256_mid: &[u32; 8],
    st5: &[[__m512i; 8]; 2],
    hdr: &Avx512PairHdr,
    n: usize,
) {
    let mut a0 = st5[0][0];
    let mut b0 = st5[0][1];
    let mut c0 = st5[0][2];
    let mut d0 = st5[0][3];
    let mut e0 = st5[0][4];
    let mut f0 = st5[0][5];
    let mut g0 = st5[0][6];
    let mut h0 = st5[0][7];

    let mut a1 = st5[1][0];
    let mut b1 = st5[1][1];
    let mut c1 = st5[1][2];
    let mut d1 = st5[1][3];
    let mut e1 = st5[1][4];
    let mut f1 = st5[1][5];
    let mut g1 = st5[1][6];
    let mut h1 = st5[1][7];

    let z = _mm512_setzero_si512();
    let mut w0 = [z; 16];
    let mut w1 = [z; 16];

    let vw0 = _mm512_set1_epi32(hdr.w0 as i32);
    let vw1 = _mm512_set1_epi32(hdr.w1 as i32);
    let vw2 = _mm512_set1_epi32(hdr.w2 as i32);
    w0[0] = vw0;
    w1[0] = vw0;
    w0[1] = vw1;
    w1[1] = vw1;
    w0[2] = vw2;
    w1[2] = vw2;
    w0[3] = hdr.w345[0][0];
    w0[4] = hdr.w345[0][1];
    w1[3] = hdr.w345[1][0];
    w1[4] = hdr.w345[1][1];
    avx512_vec::pack_payload(&mut w0, hdr.w345[0][2], &vals[0], n);
    avx512_vec::pack_payload(&mut w1, hdr.w345[1][2], &vals[1], n);

    macro_rules! r2_w {
        (
            $a0:ident, $b0:ident, $c0:ident, $d0:ident, $e0:ident, $f0:ident, $g0:ident, $h0:ident,
            $a1:ident, $b1:ident, $c1:ident, $d1:ident, $e1:ident, $f1:ident, $g1:ident, $h1:ident,
            $idx:expr
        ) => {{
            let kv = _mm512_set1_epi32(SLHDSA_SHA256_K[$idx] as i32);
            let wk0 = _mm512_add_epi32(w0[$idx & 15], kv);
            let wk1 = _mm512_add_epi32(w1[$idx & 15], kv);
            vec_round!(
                _mm512_add_epi32,
                avx512_rotr,
                avx512_xor3,
                avx512_ch,
                avx512_maj,
                $a0,
                $b0,
                $c0,
                $d0,
                $e0,
                $f0,
                $g0,
                $h0,
                wk0
            );
            vec_round!(
                _mm512_add_epi32,
                avx512_rotr,
                avx512_xor3,
                avx512_ch,
                avx512_maj,
                $a1,
                $b1,
                $c1,
                $d1,
                $e1,
                $f1,
                $g1,
                $h1,
                wk1
            );
        }};
    }
    macro_rules! r2_z {
        (
            $a0:ident, $b0:ident, $c0:ident, $d0:ident, $e0:ident, $f0:ident, $g0:ident, $h0:ident,
            $a1:ident, $b1:ident, $c1:ident, $d1:ident, $e1:ident, $f1:ident, $g1:ident, $h1:ident,
            $idx:expr
        ) => {{
            let kv = _mm512_set1_epi32(SLHDSA_SHA256_K[$idx] as i32);
            vec_round!(
                _mm512_add_epi32,
                avx512_rotr,
                avx512_xor3,
                avx512_ch,
                avx512_maj,
                $a0,
                $b0,
                $c0,
                $d0,
                $e0,
                $f0,
                $g0,
                $h0,
                kv
            );
            vec_round!(
                _mm512_add_epi32,
                avx512_rotr,
                avx512_xor3,
                avx512_ch,
                avx512_maj,
                $a1,
                $b1,
                $c1,
                $d1,
                $e1,
                $f1,
                $g1,
                $h1,
                kv
            );
        }};
    }
    macro_rules! r2_sched {
        (
            $a0:ident, $b0:ident, $c0:ident, $d0:ident, $e0:ident, $f0:ident, $g0:ident, $h0:ident,
            $a1:ident, $b1:ident, $c1:ident, $d1:ident, $e1:ident, $f1:ident, $g1:ident, $h1:ident,
            $idx:expr
        ) => {{
            vec_sched_step!(
                _mm512_add_epi32,
                avx512_rotr,
                avx512_xor3,
                avx512_shr,
                w0,
                $idx
            );
            vec_sched_step!(
                _mm512_add_epi32,
                avx512_rotr,
                avx512_xor3,
                avx512_shr,
                w1,
                $idx
            );
            r2_w!(
                $a0, $b0, $c0, $d0, $e0, $f0, $g0, $h0, $a1, $b1, $c1, $d1, $e1, $f1, $g1, $h1,
                $idx
            );
        }};
    }

    r2_w!(
        d0, e0, f0, g0, h0, a0, b0, c0, d1, e1, f1, g1, h1, a1, b1, c1, 5
    );
    r2_w!(
        c0, d0, e0, f0, g0, h0, a0, b0, c1, d1, e1, f1, g1, h1, a1, b1, 6
    );
    r2_w!(
        b0, c0, d0, e0, f0, g0, h0, a0, b1, c1, d1, e1, f1, g1, h1, a1, 7
    );
    r2_w!(
        a0, b0, c0, d0, e0, f0, g0, h0, a1, b1, c1, d1, e1, f1, g1, h1, 8
    );
    r2_w!(
        h0, a0, b0, c0, d0, e0, f0, g0, h1, a1, b1, c1, d1, e1, f1, g1, 9
    );
    if n == 16 {
        r2_z!(
            g0, h0, a0, b0, c0, d0, e0, f0, g1, h1, a1, b1, c1, d1, e1, f1, 10
        );
        r2_z!(
            f0, g0, h0, a0, b0, c0, d0, e0, f1, g1, h1, a1, b1, c1, d1, e1, 11
        );
        r2_z!(
            e0, f0, g0, h0, a0, b0, c0, d0, e1, f1, g1, h1, a1, b1, c1, d1, 12
        );
        r2_z!(
            d0, e0, f0, g0, h0, a0, b0, c0, d1, e1, f1, g1, h1, a1, b1, c1, 13
        );
        r2_z!(
            c0, d0, e0, f0, g0, h0, a0, b0, c1, d1, e1, f1, g1, h1, a1, b1, 14
        );
    } else if n == 24 {
        r2_w!(
            g0, h0, a0, b0, c0, d0, e0, f0, g1, h1, a1, b1, c1, d1, e1, f1, 10
        );
        r2_w!(
            f0, g0, h0, a0, b0, c0, d0, e0, f1, g1, h1, a1, b1, c1, d1, e1, 11
        );
        r2_z!(
            e0, f0, g0, h0, a0, b0, c0, d0, e1, f1, g1, h1, a1, b1, c1, d1, 12
        );
        r2_z!(
            d0, e0, f0, g0, h0, a0, b0, c0, d1, e1, f1, g1, h1, a1, b1, c1, 13
        );
        r2_z!(
            c0, d0, e0, f0, g0, h0, a0, b0, c1, d1, e1, f1, g1, h1, a1, b1, 14
        );
    } else {
        r2_w!(
            g0, h0, a0, b0, c0, d0, e0, f0, g1, h1, a1, b1, c1, d1, e1, f1, 10
        );
        r2_w!(
            f0, g0, h0, a0, b0, c0, d0, e0, f1, g1, h1, a1, b1, c1, d1, e1, 11
        );
        r2_w!(
            e0, f0, g0, h0, a0, b0, c0, d0, e1, f1, g1, h1, a1, b1, c1, d1, 12
        );
        r2_w!(
            d0, e0, f0, g0, h0, a0, b0, c0, d1, e1, f1, g1, h1, a1, b1, c1, 13
        );
        r2_z!(
            c0, d0, e0, f0, g0, h0, a0, b0, c1, d1, e1, f1, g1, h1, a1, b1, 14
        );
    }
    r2_w!(
        b0, c0, d0, e0, f0, g0, h0, a0, b1, c1, d1, e1, f1, g1, h1, a1, 15
    );

    let mut r = 16usize;
    while r < 64 {
        r2_sched!(
            a0, b0, c0, d0, e0, f0, g0, h0, a1, b1, c1, d1, e1, f1, g1, h1, r
        );
        r2_sched!(
            h0,
            a0,
            b0,
            c0,
            d0,
            e0,
            f0,
            g0,
            h1,
            a1,
            b1,
            c1,
            d1,
            e1,
            f1,
            g1,
            r + 1
        );
        r2_sched!(
            g0,
            h0,
            a0,
            b0,
            c0,
            d0,
            e0,
            f0,
            g1,
            h1,
            a1,
            b1,
            c1,
            d1,
            e1,
            f1,
            r + 2
        );
        r2_sched!(
            f0,
            g0,
            h0,
            a0,
            b0,
            c0,
            d0,
            e0,
            f1,
            g1,
            h1,
            a1,
            b1,
            c1,
            d1,
            e1,
            r + 3
        );
        r2_sched!(
            e0,
            f0,
            g0,
            h0,
            a0,
            b0,
            c0,
            d0,
            e1,
            f1,
            g1,
            h1,
            a1,
            b1,
            c1,
            d1,
            r + 4
        );
        r2_sched!(
            d0,
            e0,
            f0,
            g0,
            h0,
            a0,
            b0,
            c0,
            d1,
            e1,
            f1,
            g1,
            h1,
            a1,
            b1,
            c1,
            r + 5
        );
        r2_sched!(
            c0,
            d0,
            e0,
            f0,
            g0,
            h0,
            a0,
            b0,
            c1,
            d1,
            e1,
            f1,
            g1,
            h1,
            a1,
            b1,
            r + 6
        );
        r2_sched!(
            b0,
            c0,
            d0,
            e0,
            f0,
            g0,
            h0,
            a0,
            b1,
            c1,
            d1,
            e1,
            f1,
            g1,
            h1,
            a1,
            r + 7
        );
        r += 8;
    }

    let m0 = _mm512_set1_epi32(sha256_mid[0] as i32);
    let m1 = _mm512_set1_epi32(sha256_mid[1] as i32);
    let m2 = _mm512_set1_epi32(sha256_mid[2] as i32);
    let m3 = _mm512_set1_epi32(sha256_mid[3] as i32);
    vals[0][0] = _mm512_add_epi32(m0, a0);
    vals[1][0] = _mm512_add_epi32(m0, a1);
    vals[0][1] = _mm512_add_epi32(m1, b0);
    vals[1][1] = _mm512_add_epi32(m1, b1);
    vals[0][2] = _mm512_add_epi32(m2, c0);
    vals[1][2] = _mm512_add_epi32(m2, c1);
    vals[0][3] = _mm512_add_epi32(m3, d0);
    vals[1][3] = _mm512_add_epi32(m3, d1);
    if n > 16 {
        let m4 = _mm512_set1_epi32(sha256_mid[4] as i32);
        let m5 = _mm512_set1_epi32(sha256_mid[5] as i32);
        vals[0][4] = _mm512_add_epi32(m4, e0);
        vals[1][4] = _mm512_add_epi32(m4, e1);
        vals[0][5] = _mm512_add_epi32(m5, f0);
        vals[1][5] = _mm512_add_epi32(m5, f1);
        if n > 24 {
            let m6 = _mm512_set1_epi32(sha256_mid[6] as i32);
            let m7 = _mm512_set1_epi32(sha256_mid[7] as i32);
            vals[0][6] = _mm512_add_epi32(m6, g0);
            vals[1][6] = _mm512_add_epi32(m6, g1);
            vals[0][7] = _mm512_add_epi32(m7, h0);
            vals[1][7] = _mm512_add_epi32(m7, h1);
        }
    }
}

#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
pub(super) fn wots_gen_chains_x32(args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
    let count = args.count;
    if count <= 16 {
        avx512_vec::wots_gen_chains(args, out);
        return;
    }

    let n = args.n;
    let w0 = (args.layer << 24) | ((args.tree >> 40) as u32);
    let w1 = (args.tree >> 8) as u32;
    let w2_prf = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_PRF << 16);
    let w2_hash = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_HASH << 16);

    let st3_prf = scalar_prefix3(args.sha256_mid, w0, w1, w2_prf);
    let st3_hash = scalar_prefix3(args.sha256_mid, w0, w1, w2_hash);

    let z = _mm512_setzero_si512();
    let mut lane_tmp = [Aligned64([0u32; 16]); 8];
    let mut st5 = [[z; 8]; 2];
    let mut vals = [[z; 8]; 2];

    let mut pos = 0usize;
    while count - pos > 16 {
        let step1 = (count - (pos + 16)).min(16);
        let mut w3_0 = Aligned64([0u32; 16]);
        let mut w4_0 = Aligned64([0u32; 16]);
        let mut w3_1 = Aligned64([0u32; 16]);
        let mut w4_1 = Aligned64([0u32; 16]);
        for j in 0..16 {
            w3_0.0[j] = args.kp[pos + j] << 16;
            w4_0.0[j] = args.chain[pos + j] << 16;
        }
        for j in 0..step1 {
            w3_1.0[j] = args.kp[pos + 16 + j] << 16;
            w4_1.0[j] = args.chain[pos + 16 + j] << 16;
        }
        let w3_pad = w3_1.0[0];
        let w4_pad = w4_1.0[0];
        w3_1.0[step1..].fill(w3_pad);
        w4_1.0[step1..].fill(w4_pad);

        let mut hdr = Avx512PairHdr {
            w0,
            w1,
            w2: w2_prf,
            w345: [
                [avx512_load(&w3_0), avx512_load(&w4_0), z],
                [avx512_load(&w3_1), avx512_load(&w4_1), z],
            ],
        };

        avx512_vec::broadcast_seed(&mut vals[0], args.sk_seed, n);
        avx512_vec::broadcast_seed(&mut vals[1], args.sk_seed, n);
        st5[0] = avx512_vec::advance_r3_r4(&st3_prf, hdr.w345[0][0], hdr.w345[0][1]);
        st5[1] = avx512_vec::advance_r3_r4(&st3_prf, hdr.w345[1][0], hdr.w345[1][1]);
        compress_r5_x2(&mut vals, args.sha256_mid, &st5, &hdr, n);

        hdr.w2 = w2_hash;
        st5[0] = avx512_vec::advance_r3_r4(&st3_hash, hdr.w345[0][0], hdr.w345[0][1]);
        st5[1] = avx512_vec::advance_r3_r4(&st3_hash, hdr.w345[1][0], hdr.w345[1][1]);
        for h in 0..(SLHDSA_W - 1) {
            let hv = _mm512_set1_epi32((h << 16) as i32);
            hdr.w345[0][2] = hv;
            hdr.w345[1][2] = hv;
            compress_r5_x2(&mut vals, args.sha256_mid, &st5, &hdr, n);
        }

        avx512_vec::store_lanes(&mut out[pos..], &vals[0], &mut lane_tmp, n, 16);
        avx512_vec::store_lanes(&mut out[pos + 16..], &vals[1], &mut lane_tmp, n, step1);
        pos += 16 + step1;
    }

    if pos < count {
        let tail_args = SlhDsaWotsGenArgs {
            sha256_mid: args.sha256_mid,
            sk_seed: args.sk_seed,
            n,
            layer: args.layer,
            tree: args.tree,
            kp: &args.kp[pos..],
            chain: &args.chain[pos..],
            count: count - pos,
        };
        avx512_vec::wots_gen_chains(&tail_args, &mut out[pos..]);
    }
}

#[inline(never)]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
pub(super) fn fors_gen_leaves_x32(
    args: &SlhDsaForsLeavesArgs<'_>,
    mut sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; 32]],
) {
    let count = args.count;
    if count <= 16 {
        avx512_vec::fors_gen_leaves(args, sk_out, leaves_out);
        return;
    }

    let n = args.n;
    let w0 = (args.idx_tree >> 40) as u32;
    let w1 = (args.idx_tree >> 8) as u32;
    let w2_prf =
        (((args.idx_tree as u32) & 0xff) << 24) | (ADRS_FORS_PRF << 16) | (args.idx_leaf >> 16);
    let w2_tree =
        (((args.idx_tree as u32) & 0xff) << 24) | (ADRS_FORS_TREE << 16) | (args.idx_leaf >> 16);
    let w3_s = args.idx_leaf << 16;

    let st3_prf = scalar_prefix3(args.sha256_mid, w0, w1, w2_prf);
    let st3_tree = scalar_prefix3(args.sha256_mid, w0, w1, w2_tree);

    let z = _mm512_setzero_si512();
    let w3 = _mm512_set1_epi32(w3_s as i32);
    let mut lane_tmp = [Aligned64([0u32; 16]); 8];
    let mut st5 = [[z; 8]; 2];
    let mut vals = [[z; 8]; 2];

    let mut pos = 0usize;
    while count - pos > 16 {
        let step1 = (count - (pos + 16)).min(16);
        let mut w4_0 = Aligned64([0u32; 16]);
        let mut w5_0 = Aligned64([0u32; 16]);
        let mut w4_1 = Aligned64([0u32; 16]);
        let mut w5_1 = Aligned64([0u32; 16]);
        for j in 0..16 {
            let l0 = args.start_leaf + (pos + j) as u32;
            w4_0.0[j] = l0 >> 16;
            w5_0.0[j] = l0 << 16;

            let lane1 = if j < step1 { j } else { 0 };
            let l1 = args.start_leaf + (pos + 16 + lane1) as u32;
            w4_1.0[j] = l1 >> 16;
            w5_1.0[j] = l1 << 16;
        }
        let mut hdr = Avx512PairHdr {
            w0,
            w1,
            w2: w2_prf,
            w345: [
                [w3, avx512_load(&w4_0), avx512_load(&w5_0)],
                [w3, avx512_load(&w4_1), avx512_load(&w5_1)],
            ],
        };

        avx512_vec::broadcast_seed(&mut vals[0], args.sk_seed, n);
        avx512_vec::broadcast_seed(&mut vals[1], args.sk_seed, n);
        st5[0] = avx512_vec::advance_r3_r4(&st3_prf, w3, hdr.w345[0][1]);
        st5[1] = avx512_vec::advance_r3_r4(&st3_prf, w3, hdr.w345[1][1]);
        compress_r5_x2(&mut vals, args.sha256_mid, &st5, &hdr, n);

        if let Some(sk_dst) = sk_out.as_deref_mut() {
            let base0 = args.start_leaf + pos as u32;
            let vw = n >> 2;
            if (base0..base0 + 16).contains(&args.target_leaf) {
                let tj = (args.target_leaf - base0) as usize;
                for (idx, (row, &vec)) in
                    lane_tmp.iter_mut().zip(vals[0].iter()).enumerate().take(vw)
                {
                    avx512_store(row, vec);
                    store_be32(&mut sk_dst[idx * 4..], row.0[tj]);
                }
            } else if (base0 + 16..base0 + 16 + step1 as u32).contains(&args.target_leaf) {
                let tj = (args.target_leaf - (base0 + 16)) as usize;
                for (idx, (row, &vec)) in
                    lane_tmp.iter_mut().zip(vals[1].iter()).enumerate().take(vw)
                {
                    avx512_store(row, vec);
                    store_be32(&mut sk_dst[idx * 4..], row.0[tj]);
                }
            }
        }

        hdr.w2 = w2_tree;
        st5[0] = avx512_vec::advance_r3_r4(&st3_tree, w3, hdr.w345[0][1]);
        st5[1] = avx512_vec::advance_r3_r4(&st3_tree, w3, hdr.w345[1][1]);
        compress_r5_x2(&mut vals, args.sha256_mid, &st5, &hdr, n);

        avx512_vec::store_lanes(&mut leaves_out[pos..], &vals[0], &mut lane_tmp, n, 16);
        avx512_vec::store_lanes(
            &mut leaves_out[pos + 16..],
            &vals[1],
            &mut lane_tmp,
            n,
            step1,
        );
        pos += 16 + step1;
    }

    if pos < count {
        let tail_args = SlhDsaForsLeavesArgs {
            sha256_mid: args.sha256_mid,
            sk_seed: args.sk_seed,
            n,
            idx_tree: args.idx_tree,
            idx_leaf: args.idx_leaf,
            start_leaf: args.start_leaf + pos as u32,
            target_leaf: args.target_leaf,
            count: count - pos,
        };
        avx512_vec::fors_gen_leaves(&tail_args, sk_out, &mut leaves_out[pos..]);
    }
}
