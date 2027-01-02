use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_and_si256, _mm256_blendv_epi8, _mm256_cmpgt_epi32,
    _mm256_load_si256, _mm256_or_si256, _mm256_set1_epi32, _mm256_setzero_si256, _mm256_slli_epi32,
    _mm256_srli_epi32, _mm256_store_si256, _mm256_xor_si256,
};

use crate::arch::ops_pqc::SLHDSA_SHA256_K;
use crate::arch::{SlhDsaForsLeavesArgs, SlhDsaSha2Ops, SlhDsaWotsChainVarArgs, SlhDsaWotsGenArgs};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;
const SLHDSA_W: u32 = 16;

#[repr(C, align(32))]
#[derive(Clone, Copy)]
struct Aligned32<T>(T);

#[inline(always)]
fn load_be32(src: &[u8]) -> u32 {
    let bytes: [u8; 4] = src[..4]
        .try_into()
        .expect("invariant: load_be32 slice >= 4 bytes");
    u32::from_be_bytes(bytes)
}

#[inline(always)]
fn store_be32(dst: &mut [u8], val: u32) {
    dst[..4].copy_from_slice(&val.to_be_bytes());
}

#[inline(always)]
fn scalar_round(st: &mut [u32; 8], w: u32, r: usize) {
    let s1 = st[4].rotate_right(6) ^ st[4].rotate_right(11) ^ st[4].rotate_right(25);
    let ch = st[6] ^ (st[4] & (st[5] ^ st[6]));
    let t1 = st[7]
        .wrapping_add(s1)
        .wrapping_add(ch)
        .wrapping_add(SLHDSA_SHA256_K[r])
        .wrapping_add(w);
    let s0 = st[0].rotate_right(2) ^ st[0].rotate_right(13) ^ st[0].rotate_right(22);
    let maj = (st[0] & st[1]) | (st[2] & (st[0] | st[1]));
    let t2 = s0.wrapping_add(maj);
    st[7] = st[6];
    st[6] = st[5];
    st[5] = st[4];
    st[4] = st[3].wrapping_add(t1);
    st[3] = st[2];
    st[2] = st[1];
    st[1] = st[0];
    st[0] = t1.wrapping_add(t2);
}

#[inline(always)]
fn scalar_prefix3(mid: &[u32; 8], w0: u32, w1: u32, w2: u32) -> [u32; 8] {
    let mut st = *mid;
    scalar_round(&mut st, w0, 0);
    scalar_round(&mut st, w1, 1);
    scalar_round(&mut st, w2, 2);
    st
}

#[inline]
#[target_feature(enable = "avx2")]
fn avx2_load(arr: &Aligned32<[u32; 8]>) -> __m256i {
    // SAFETY: `Aligned32<[u32; 8]>` is 32-byte aligned and 32 bytes wide.
    unsafe { _mm256_load_si256(arr.0.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "avx2")]
fn avx2_store(arr: &mut Aligned32<[u32; 8]>, v: __m256i) {
    // SAFETY: `Aligned32<[u32; 8]>` is 32-byte aligned and 32 bytes wide.
    unsafe { _mm256_store_si256(arr.0.as_mut_ptr().cast(), v) };
}

#[inline]
#[target_feature(enable = "avx2")]
fn avx2_select_lt(s: __m256i, lim: __m256i, tv: __m256i, fv: __m256i) -> __m256i {
    // `s` and `lim` are in 0..=15, where signed and unsigned compare are identical.
    let mask = _mm256_cmpgt_epi32(lim, s);
    _mm256_blendv_epi8(fv, tv, mask)
}

macro_rules! avx2_rotr {
    ($a:expr, $r:expr, $l:expr) => {
        _mm256_or_si256(_mm256_srli_epi32($a, $r), _mm256_slli_epi32($a, $l))
    };
}

macro_rules! avx2_xor3 {
    ($a:expr, $b:expr, $c:expr) => {
        _mm256_xor_si256(_mm256_xor_si256($a, $b), $c)
    };
}

macro_rules! avx2_ch {
    ($e:expr, $f:expr, $g:expr) => {
        _mm256_xor_si256($g, _mm256_and_si256($e, _mm256_xor_si256($f, $g)))
    };
}

macro_rules! avx2_maj {
    ($a:expr, $b:expr, $c:expr) => {
        _mm256_or_si256(
            _mm256_and_si256($a, $b),
            _mm256_and_si256($c, _mm256_or_si256($a, $b)),
        )
    };
}

macro_rules! avx2_shl {
    ($a:expr, $k:expr) => {
        _mm256_slli_epi32($a, $k)
    };
}

macro_rules! avx2_shr {
    ($a:expr, $k:expr) => {
        _mm256_srli_epi32($a, $k)
    };
}

macro_rules! vec_round {
    (
        $add:ident, $rotr:ident, $xor3:ident, $ch:ident, $maj:ident,
        $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr
    ) => {{
        let s1 = $xor3!($rotr!($e, 6, 26), $rotr!($e, 11, 21), $rotr!($e, 25, 7));
        let ch = $ch!($e, $f, $g);
        let t1 = $add($add($h, s1), $add(ch, $wk));
        let s0 = $xor3!($rotr!($a, 2, 30), $rotr!($a, 13, 19), $rotr!($a, 22, 10));
        let maj = $maj!($a, $b, $c);
        $d = $add($d, t1);
        $h = $add(t1, $add(s0, maj));
    }};
}

macro_rules! vec_sched_step {
    ($add:ident, $rotr:ident, $xor3:ident, $shr:ident, $w:ident, $r:expr) => {{
        let w2 = $w[($r - 2) & 15];
        let w15 = $w[($r - 15) & 15];
        let sig1 = $xor3!($rotr!(w2, 17, 15), $rotr!(w2, 19, 13), $shr!(w2, 10));
        let sig0 = $xor3!($rotr!(w15, 7, 25), $rotr!(w15, 18, 14), $shr!(w15, 3));
        $w[$r & 15] = $add($add(sig1, $w[($r - 7) & 15]), $add(sig0, $w[$r & 15]));
    }};
}

// Parameterized transposed multi-lane SHA-256 kernels for AVX-512 (16-lane) and AVX2 (8-lane).
macro_rules! define_vec_sha2_mod {
    (
        mod_name = $mod_name:ident,
        feature = $feat:literal,
        lanes = $lanes:literal,
        vec_ty = $vty:ty,
        aligned = $aligned:ident,
        zero = $zero:ident,
        set1 = $set1:ident,
        load = $load:ident,
        store = $store:ident,
        add = $add:ident,
        or = $or:ident,
        shl = $shl:ident,
        shr = $shr:ident,
        rotr = $rotr:ident,
        xor3 = $xor3:ident,
        ch = $ch:ident,
        maj = $maj:ident,
        select_lt = $select_lt:ident,
    ) => {
        mod $mod_name {
            use super::*;

            #[inline]
            #[target_feature(enable = $feat)]
            pub(super) fn advance_r3_r4(st3_scalar: &[u32; 8], w3: $vty, w4: $vty) -> [$vty; 8] {
                let a = $set1(st3_scalar[0] as i32);
                let b = $set1(st3_scalar[1] as i32);
                let mut c = $set1(st3_scalar[2] as i32);
                let mut d = $set1(st3_scalar[3] as i32);
                let e = $set1(st3_scalar[4] as i32);
                let f = $set1(st3_scalar[5] as i32);
                let mut g = $set1(st3_scalar[6] as i32);
                let mut h = $set1(st3_scalar[7] as i32);

                let wk3 = $add(w3, $set1(SLHDSA_SHA256_K[3] as i32));
                vec_round!($add, $rotr, $xor3, $ch, $maj, a, b, c, d, e, f, g, h, wk3);
                let wk4 = $add(w4, $set1(SLHDSA_SHA256_K[4] as i32));
                vec_round!($add, $rotr, $xor3, $ch, $maj, h, a, b, c, d, e, f, g, wk4);

                // Rotate so round 5 enters on (d..h, a..c) and round 16 aligns on (a..h).
                [d, e, f, g, h, a, b, c]
            }

            #[inline]
            #[target_feature(enable = $feat)]
            pub(super) fn pack_payload(
                w: &mut [$vty; 16],
                word7_lo_hi16: $vty,
                v: &[$vty; 8],
                n: usize,
            ) {
                let z = $zero();
                w[5] = $or(word7_lo_hi16, $shr!(v[0], 16));
                w[6] = $or($shl!(v[0], 16), $shr!(v[1], 16));
                w[7] = $or($shl!(v[1], 16), $shr!(v[2], 16));
                w[8] = $or($shl!(v[2], 16), $shr!(v[3], 16));
                if n == 16 {
                    w[9] = $or($shl!(v[3], 16), $set1(0x8000));
                    w[10] = z;
                    w[11] = z;
                    w[12] = z;
                    w[13] = z;
                    w[14] = z;
                    w[15] = $set1(816);
                } else if n == 24 {
                    w[9] = $or($shl!(v[3], 16), $shr!(v[4], 16));
                    w[10] = $or($shl!(v[4], 16), $shr!(v[5], 16));
                    w[11] = $or($shl!(v[5], 16), $set1(0x8000));
                    w[12] = z;
                    w[13] = z;
                    w[14] = z;
                    w[15] = $set1(880);
                } else {
                    w[9] = $or($shl!(v[3], 16), $shr!(v[4], 16));
                    w[10] = $or($shl!(v[4], 16), $shr!(v[5], 16));
                    w[11] = $or($shl!(v[5], 16), $shr!(v[6], 16));
                    w[12] = $or($shl!(v[6], 16), $shr!(v[7], 16));
                    w[13] = $or($shl!(v[7], 16), $set1(0x8000));
                    w[14] = z;
                    w[15] = $set1(944);
                }
            }

            #[inline]
            #[target_feature(enable = $feat)]
            pub(super) fn broadcast_seed(v: &mut [$vty; 8], sk_seed: &[u8], n: usize) {
                let vw = n >> 2;
                for (w, dst) in v.iter_mut().enumerate().take(vw) {
                    *dst = $set1(load_be32(&sk_seed[w * 4..]) as i32);
                }
            }

            #[inline]
            #[target_feature(enable = $feat)]
            pub(super) fn store_lanes(
                out: &mut [[u8; 32]],
                v: &[$vty; 8],
                tmp: &mut [$aligned<[u32; $lanes]>; 8],
                n: usize,
                step: usize,
            ) {
                let vw = n >> 2;
                for (row, &vec) in tmp.iter_mut().zip(v.iter()).take(vw) {
                    $store(row, vec);
                }
                for (j, dst) in out.iter_mut().enumerate().take(step) {
                    for (w, row) in tmp.iter().enumerate().take(vw) {
                        store_be32(&mut dst[w * 4..], row.0[j]);
                    }
                }
            }

            #[inline]
            #[target_feature(enable = $feat)]
            fn load_lanes(
                v: &mut [$vty; 8],
                inp: &[[u8; 32]],
                tmp: &mut [$aligned<[u32; $lanes]>; 8],
                n: usize,
                step: usize,
            ) {
                let vw = n >> 2;
                for (w, (row, dst)) in tmp.iter_mut().zip(v.iter_mut()).enumerate().take(vw) {
                    for j in 0..$lanes {
                        row.0[j] = if j < step {
                            load_be32(&inp[j][w * 4..])
                        } else {
                            0
                        };
                    }
                    *dst = $load(row);
                }
            }

            #[inline(never)]
            #[target_feature(enable = $feat)]
            fn compress_from_r5(
                out: &mut [$vty; 8],
                mid: &[$vty; 8],
                st5: &[$vty; 8],
                w_in: &[$vty; 16],
                n: usize,
            ) {
                let mut a = st5[0];
                let mut b = st5[1];
                let mut c = st5[2];
                let mut d = st5[3];
                let mut e = st5[4];
                let mut f = st5[5];
                let mut g = st5[6];
                let mut h = st5[7];
                let mut w = *w_in;

                macro_rules! rk {
                    ($ra:ident, $rb:ident, $rc:ident, $rd:ident, $re:ident, $rf:ident, $rg:ident, $rh:ident, $wv:expr, $idx:expr) => {{
                        let wk = $add($wv, $set1(SLHDSA_SHA256_K[$idx] as i32));
                        vec_round!(
                            $add, $rotr, $xor3, $ch, $maj, $ra, $rb, $rc, $rd, $re, $rf, $rg, $rh,
                            wk
                        );
                    }};
                }
                macro_rules! rz {
                    ($ra:ident, $rb:ident, $rc:ident, $rd:ident, $re:ident, $rf:ident, $rg:ident, $rh:ident, $idx:expr) => {{
                        let wk = $set1(SLHDSA_SHA256_K[$idx] as i32);
                        vec_round!(
                            $add, $rotr, $xor3, $ch, $maj, $ra, $rb, $rc, $rd, $re, $rf, $rg, $rh,
                            wk
                        );
                    }};
                }

                rk!(d, e, f, g, h, a, b, c, w[5], 5);
                rk!(c, d, e, f, g, h, a, b, w[6], 6);
                rk!(b, c, d, e, f, g, h, a, w[7], 7);
                rk!(a, b, c, d, e, f, g, h, w[8], 8);
                rk!(h, a, b, c, d, e, f, g, w[9], 9);
                if n == 16 {
                    rz!(g, h, a, b, c, d, e, f, 10);
                    rz!(f, g, h, a, b, c, d, e, 11);
                    rz!(e, f, g, h, a, b, c, d, 12);
                    rz!(d, e, f, g, h, a, b, c, 13);
                    rz!(c, d, e, f, g, h, a, b, 14);
                } else if n == 24 {
                    rk!(g, h, a, b, c, d, e, f, w[10], 10);
                    rk!(f, g, h, a, b, c, d, e, w[11], 11);
                    rz!(e, f, g, h, a, b, c, d, 12);
                    rz!(d, e, f, g, h, a, b, c, 13);
                    rz!(c, d, e, f, g, h, a, b, 14);
                } else {
                    rk!(g, h, a, b, c, d, e, f, w[10], 10);
                    rk!(f, g, h, a, b, c, d, e, w[11], 11);
                    rk!(e, f, g, h, a, b, c, d, w[12], 12);
                    rk!(d, e, f, g, h, a, b, c, w[13], 13);
                    rz!(c, d, e, f, g, h, a, b, 14);
                }
                rk!(b, c, d, e, f, g, h, a, w[15], 15);

                let mut r = 16usize;
                while r < 64 {
                    vec_sched_step!($add, $rotr, $xor3, $shr, w, r);
                    rk!(a, b, c, d, e, f, g, h, w[r & 15], r);
                    vec_sched_step!($add, $rotr, $xor3, $shr, w, r + 1);
                    rk!(h, a, b, c, d, e, f, g, w[(r + 1) & 15], r + 1);
                    vec_sched_step!($add, $rotr, $xor3, $shr, w, r + 2);
                    rk!(g, h, a, b, c, d, e, f, w[(r + 2) & 15], r + 2);
                    vec_sched_step!($add, $rotr, $xor3, $shr, w, r + 3);
                    rk!(f, g, h, a, b, c, d, e, w[(r + 3) & 15], r + 3);
                    vec_sched_step!($add, $rotr, $xor3, $shr, w, r + 4);
                    rk!(e, f, g, h, a, b, c, d, w[(r + 4) & 15], r + 4);
                    vec_sched_step!($add, $rotr, $xor3, $shr, w, r + 5);
                    rk!(d, e, f, g, h, a, b, c, w[(r + 5) & 15], r + 5);
                    vec_sched_step!($add, $rotr, $xor3, $shr, w, r + 6);
                    rk!(c, d, e, f, g, h, a, b, w[(r + 6) & 15], r + 6);
                    vec_sched_step!($add, $rotr, $xor3, $shr, w, r + 7);
                    rk!(b, c, d, e, f, g, h, a, w[(r + 7) & 15], r + 7);
                    r += 8;
                }

                out[0] = $add(mid[0], a);
                out[1] = $add(mid[1], b);
                out[2] = $add(mid[2], c);
                out[3] = $add(mid[3], d);
                if n > 16 {
                    out[4] = $add(mid[4], e);
                    out[5] = $add(mid[5], f);
                    if n > 24 {
                        out[6] = $add(mid[6], g);
                        out[7] = $add(mid[7], h);
                    }
                }
            }

            #[inline(never)]
            #[target_feature(enable = $feat)]
            pub(super) fn wots_gen_chains(args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
                let n = args.n;
                let count = args.count;
                let w0 = (args.layer << 24) | ((args.tree >> 40) as u32);
                let w1 = (args.tree >> 8) as u32;
                let w2_prf = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_PRF << 16);
                let w2_hash = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_HASH << 16);

                let st3_prf = scalar_prefix3(args.sha256_mid, w0, w1, w2_prf);
                let st3_hash = scalar_prefix3(args.sha256_mid, w0, w1, w2_hash);

                let mid: [$vty; 8] = core::array::from_fn(|i| $set1(args.sha256_mid[i] as i32));
                let mut sk_v = [$zero(); 8];
                broadcast_seed(&mut sk_v, args.sk_seed, n);

                let mut lane_tmp = [$aligned([0u32; $lanes]); 8];
                let mut w = [$zero(); 16];
                let mut val = [$zero(); 8];
                w[0] = $set1(w0 as i32);
                w[1] = $set1(w1 as i32);

                let mut pos = 0usize;
                while pos < count {
                    let step = (count - pos).min($lanes);
                    let mut w3_arr = $aligned([0u32; $lanes]);
                    let mut w4_arr = $aligned([0u32; $lanes]);
                    for j in 0..step {
                        w3_arr.0[j] = args.kp[pos + j] << 16;
                        w4_arr.0[j] = args.chain[pos + j] << 16;
                    }
                    let w3_pad = w3_arr.0[0];
                    let w4_pad = w4_arr.0[0];
                    w3_arr.0[step..].fill(w3_pad);
                    w4_arr.0[step..].fill(w4_pad);
                    let w3 = $load(&w3_arr);
                    let w4 = $load(&w4_arr);
                    w[2] = $set1(w2_prf as i32);
                    w[3] = w3;
                    w[4] = w4;
                    pack_payload(&mut w, $zero(), &sk_v, n);

                    let st5 = advance_r3_r4(&st3_prf, w3, w4);
                    compress_from_r5(&mut val, &mid, &st5, &w, n);

                    w[2] = $set1(w2_hash as i32);
                    let st5 = advance_r3_r4(&st3_hash, w3, w4);
                    for h in 0..(SLHDSA_W - 1) {
                        pack_payload(&mut w, $set1((h << 16) as i32), &val, n);
                        compress_from_r5(&mut val, &mid, &st5, &w, n);
                    }

                    store_lanes(&mut out[pos..], &val, &mut lane_tmp, n, step);
                    pos += step;
                }
            }

            #[inline(never)]
            #[target_feature(enable = $feat)]
            pub(crate) fn wots_chain_var(
                args: &SlhDsaWotsChainVarArgs<'_>,
                in_out: &mut [[u8; 32]],
            ) {
                let n = args.n;
                let count = args.count;
                let w0 = (args.layer << 24) | ((args.tree >> 40) as u32);
                let w1 = (args.tree >> 8) as u32;
                let w2_prf =
                    (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_PRF << 16) | (args.kp >> 16);
                let w2_hash =
                    (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_HASH << 16) | (args.kp >> 16);
                let w3_s = args.kp << 16;

                let st3_prf = if args.sk_seed.is_some() {
                    scalar_prefix3(args.sha256_mid, w0, w1, w2_prf)
                } else {
                    [0u32; 8]
                };
                let st3_hash = scalar_prefix3(args.sha256_mid, w0, w1, w2_hash);

                let mid: [$vty; 8] = core::array::from_fn(|i| $set1(args.sha256_mid[i] as i32));
                let w3 = $set1(w3_s as i32);
                let mut sk_v = [$zero(); 8];
                if let Some(sk) = args.sk_seed {
                    broadcast_seed(&mut sk_v, sk, n);
                }

                let mut w = [$zero(); 16];
                let mut val = [$zero(); 8];
                let mut next = [$zero(); 8];
                w[0] = $set1(w0 as i32);
                w[1] = $set1(w1 as i32);
                w[3] = w3;

                let mut lane_tmp = [$aligned([0u32; $lanes]); 8];
                let mut pos = 0usize;
                while pos < count {
                    let step = (count - pos).min($lanes);
                    let mut w4_arr = $aligned([0u32; $lanes]);
                    let mut start_arr = $aligned([0u32; $lanes]);
                    let mut steps_arr = $aligned([0u32; $lanes]);
                    let mut max_steps = 0u32;
                    for j in 0..step {
                        w4_arr.0[j] = args.chain[pos + j] << 16;
                        start_arr.0[j] = args.start[pos + j];
                        steps_arr.0[j] = args.steps[pos + j];
                        max_steps = max_steps.max(steps_arr.0[j]);
                    }
                    let w4 = $load(&w4_arr);

                    if args.sk_seed.is_some() {
                        w[2] = $set1(w2_prf as i32);
                        w[4] = w4;
                        pack_payload(&mut w, $zero(), &sk_v, n);
                        let st5 = advance_r3_r4(&st3_prf, w3, w4);
                        compress_from_r5(&mut val, &mid, &st5, &w, n);
                    } else {
                        load_lanes(&mut val, &in_out[pos..], &mut lane_tmp, n, step);
                    }

                    if max_steps > 0 {
                        w[2] = $set1(w2_hash as i32);
                        w[4] = w4;
                        let st5 = advance_r3_r4(&st3_hash, w3, w4);
                        let start_v = $load(&start_arr);
                        let steps_v = $load(&steps_arr);
                        let vw = n >> 2;
                        for s in 0..max_steps {
                            let s_v = $set1(s as i32);
                            let h_v = $add(start_v, s_v);
                            pack_payload(&mut w, $shl!(h_v, 16), &val, n);
                            compress_from_r5(&mut next, &mid, &st5, &w, n);
                            for (dst, &cand) in val.iter_mut().zip(next.iter()).take(vw) {
                                *dst = $select_lt(s_v, steps_v, cand, *dst);
                            }
                        }
                    }

                    store_lanes(&mut in_out[pos..], &val, &mut lane_tmp, n, step);
                    pos += step;
                }
            }

            #[inline(never)]
            #[target_feature(enable = $feat)]
            pub(super) fn fors_gen_leaves(
                args: &SlhDsaForsLeavesArgs<'_>,
                mut sk_out: Option<&mut [u8]>,
                leaves_out: &mut [[u8; 32]],
            ) {
                let n = args.n;
                let count = args.count;
                let w0 = (args.idx_tree >> 40) as u32;
                let w1 = (args.idx_tree >> 8) as u32;
                let w2_prf = (((args.idx_tree as u32) & 0xff) << 24)
                    | (ADRS_FORS_PRF << 16)
                    | (args.idx_leaf >> 16);
                let w2_tree = (((args.idx_tree as u32) & 0xff) << 24)
                    | (ADRS_FORS_TREE << 16)
                    | (args.idx_leaf >> 16);
                let w3_s = args.idx_leaf << 16;

                let st3_prf = scalar_prefix3(args.sha256_mid, w0, w1, w2_prf);
                let st3_tree = scalar_prefix3(args.sha256_mid, w0, w1, w2_tree);

                let mid: [$vty; 8] = core::array::from_fn(|i| $set1(args.sha256_mid[i] as i32));
                let mut sk_v = [$zero(); 8];
                broadcast_seed(&mut sk_v, args.sk_seed, n);
                let w3 = $set1(w3_s as i32);

                let mut w = [$zero(); 16];
                let mut val = [$zero(); 8];
                w[0] = $set1(w0 as i32);
                w[1] = $set1(w1 as i32);
                w[3] = w3;

                let mut lane_tmp = [$aligned([0u32; $lanes]); 8];
                let mut pos = 0usize;
                while pos < count {
                    let step = (count - pos).min($lanes);
                    let mut w4_arr = $aligned([0u32; $lanes]);
                    let mut w5hi_arr = $aligned([0u32; $lanes]);
                    for j in 0..$lanes {
                        let lane_off = if j < step { j } else { 0 };
                        let lidx = args.start_leaf + (pos + lane_off) as u32;
                        w4_arr.0[j] = lidx >> 16;
                        w5hi_arr.0[j] = lidx << 16;
                    }
                    let w4 = $load(&w4_arr);
                    let w5hi = $load(&w5hi_arr);

                    w[2] = $set1(w2_prf as i32);
                    w[4] = w4;
                    pack_payload(&mut w, w5hi, &sk_v, n);
                    let st5 = advance_r3_r4(&st3_prf, w3, w4);
                    compress_from_r5(&mut val, &mid, &st5, &w, n);

                    let base = args.start_leaf + pos as u32;
                    if let Some(sk_dst) = sk_out.as_deref_mut()
                        && (base..base + step as u32).contains(&args.target_leaf)
                    {
                        let tj = (args.target_leaf - base) as usize;
                        let vw = n >> 2;
                        for (idx, (row, &vec)) in
                            lane_tmp.iter_mut().zip(val.iter()).enumerate().take(vw)
                        {
                            $store(row, vec);
                            store_be32(&mut sk_dst[idx * 4..], row.0[tj]);
                        }
                    }

                    w[2] = $set1(w2_tree as i32);
                    pack_payload(&mut w, w5hi, &val, n);
                    let st5 = advance_r3_r4(&st3_tree, w3, w4);
                    compress_from_r5(&mut val, &mid, &st5, &w, n);
                    store_lanes(&mut leaves_out[pos..], &val, &mut lane_tmp, n, step);
                    pos += step;
                }
            }
        }
    };
}

mod avx512;
mod shani;

define_vec_sha2_mod!(
    mod_name = avx2_vec,
    feature = "avx2",
    lanes = 8,
    vec_ty = __m256i,
    aligned = Aligned32,
    zero = _mm256_setzero_si256,
    set1 = _mm256_set1_epi32,
    load = avx2_load,
    store = avx2_store,
    add = _mm256_add_epi32,
    or = _mm256_or_si256,
    shl = avx2_shl,
    shr = avx2_shr,
    rotr = avx2_rotr,
    xor3 = avx2_xor3,
    ch = avx2_ch,
    maj = avx2_maj,
    select_lt = avx2_select_lt,
);

// Dispatch entry points.

fn avx512_wots_gen_chains_x32_entry(args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
    // SAFETY: `dispatch_pick` verified `X86_AVX512` before selecting this backend.
    unsafe { avx512::wots_gen_chains_x32(args, out) };
}

fn avx512_wots_chain_var_entry(args: &SlhDsaWotsChainVarArgs<'_>, in_out: &mut [[u8; 32]]) {
    // SAFETY: `dispatch_pick` verified `X86_AVX512` before selecting this backend.
    unsafe { avx512::wots_chain_var(args, in_out) };
}

fn avx512_fors_gen_leaves_x32_entry(
    args: &SlhDsaForsLeavesArgs<'_>,
    sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; 32]],
) {
    // SAFETY: `dispatch_pick` verified `X86_AVX512` before selecting this backend.
    unsafe { avx512::fors_gen_leaves_x32(args, sk_out, leaves_out) };
}

fn shani_wots_gen_chains_entry(args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
    // SAFETY: `dispatch_pick` verified `X86_BASELINE | X86_SHANI` before selecting this backend.
    unsafe { shani::shani_wots_gen_chains(args, out) };
}

fn shani_wots_chain_var_entry(args: &SlhDsaWotsChainVarArgs<'_>, in_out: &mut [[u8; 32]]) {
    // SAFETY: `dispatch_pick` verified `X86_BASELINE | X86_SHANI` before selecting this backend.
    unsafe { shani::shani_wots_chain_var(args, in_out) };
}

fn shani_fors_gen_leaves_entry(
    args: &SlhDsaForsLeavesArgs<'_>,
    sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; 32]],
) {
    // SAFETY: `dispatch_pick` verified `X86_BASELINE | X86_SHANI` before selecting this backend.
    unsafe { shani::shani_fors_gen_leaves(args, sk_out, leaves_out) };
}

fn avx2_wots_gen_chains_entry(args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
    // SAFETY: `dispatch_pick` verified `X86_BASELINE` (AVX2) before selecting this backend.
    unsafe { avx2_vec::wots_gen_chains(args, out) };
}

fn avx2_wots_chain_var_entry(args: &SlhDsaWotsChainVarArgs<'_>, in_out: &mut [[u8; 32]]) {
    // SAFETY: `dispatch_pick` verified `X86_BASELINE` (AVX2) before selecting this backend.
    unsafe { avx2_vec::wots_chain_var(args, in_out) };
}

fn avx2_fors_gen_leaves_entry(
    args: &SlhDsaForsLeavesArgs<'_>,
    sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; 32]],
) {
    // SAFETY: `dispatch_pick` verified `X86_BASELINE` (AVX2) before selecting this backend.
    unsafe { avx2_vec::fors_gen_leaves(args, sk_out, leaves_out) };
}

static OPS_AVX512_SHANI: SlhDsaSha2Ops = SlhDsaSha2Ops {
    chain_lanes: 32,
    wots_gen_chains_fn: avx512_wots_gen_chains_x32_entry,
    wots_chain_var_fn: shani_wots_chain_var_entry,
    fors_gen_leaves_fn: avx512_fors_gen_leaves_x32_entry,
};

static OPS_AVX512: SlhDsaSha2Ops = SlhDsaSha2Ops {
    chain_lanes: 32,
    wots_gen_chains_fn: avx512_wots_gen_chains_x32_entry,
    wots_chain_var_fn: avx512_wots_chain_var_entry,
    fors_gen_leaves_fn: avx512_fors_gen_leaves_x32_entry,
};

static OPS_SHANI: SlhDsaSha2Ops = SlhDsaSha2Ops {
    chain_lanes: 16,
    wots_gen_chains_fn: shani_wots_gen_chains_entry,
    wots_chain_var_fn: shani_wots_chain_var_entry,
    fors_gen_leaves_fn: shani_fors_gen_leaves_entry,
};

static OPS_AVX2: SlhDsaSha2Ops = SlhDsaSha2Ops {
    chain_lanes: 8,
    wots_gen_chains_fn: avx2_wots_gen_chains_entry,
    wots_chain_var_fn: avx2_wots_chain_var_entry,
    fors_gen_leaves_fn: avx2_fors_gen_leaves_entry,
};

static BACKENDS: [Backend<SlhDsaSha2Ops>; 4] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512 | CpuCaps::X86_SHANI,
        ops: &OPS_AVX512_SHANI,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512,
        ops: &OPS_AVX512,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_SHANI,
        ops: &OPS_SHANI,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE,
        ops: &OPS_AVX2,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static SlhDsaSha2Ops> {
    dispatch_pick(&BACKENDS)
}
