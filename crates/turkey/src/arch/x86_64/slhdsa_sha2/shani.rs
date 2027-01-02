use core::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_cvtsi32_si128, _mm_cvtsi64_si128,
    _mm_cvtsi128_si64, _mm_loadu_si128, _mm_or_si128, _mm_set_epi32, _mm_setr_epi8,
    _mm_setzero_si128, _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32,
    _mm_shuffle_epi8, _mm_shuffle_epi32, _mm_storeu_si128, _mm_unpackhi_epi64, _mm_unpacklo_epi64,
};

use crate::arch::ops_pqc::SLHDSA_SHA256_K_ALIGNED;
use crate::arch::{SlhDsaForsLeavesArgs, SlhDsaWotsChainVarArgs, SlhDsaWotsGenArgs};

use super::{ADRS_FORS_PRF, ADRS_FORS_TREE, ADRS_WOTS_HASH, ADRS_WOTS_PRF, SLHDSA_W};

// 4-way interleaved hardware SHA-NI packed in-register SHA-256 kernels.

struct ShaniBatch {
    m0: [__m128i; 4],
    m1: [__m128i; 4],
    m2: [__m128i; 4],
    m3: [__m128i; 4],
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn shani_k(off: usize) -> __m128i {
    debug_assert!(off <= 60);
    // SAFETY: `SLHDSA_SHA256_K_ALIGNED.0` has 64 `u32` words and `off <= 60` leaves >= 4 words.
    unsafe { _mm_loadu_si128(SLHDSA_SHA256_K_ALIGNED.0[off..].as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn shani_pack_mid(mid: &[u32; 8]) -> (__m128i, __m128i) {
    let s0 = _mm_set_epi32(mid[0] as i32, mid[1] as i32, mid[4] as i32, mid[5] as i32);
    let s1 = _mm_set_epi32(mid[2] as i32, mid[3] as i32, mid[6] as i32, mid[7] as i32);
    (s0, s1)
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn shani_unpack_v(s0: __m128i, s1: __m128i, n: usize) -> (__m128i, __m128i) {
    let v03 = _mm_shuffle_epi32(_mm_unpackhi_epi64(s0, s1), 0xb1);
    let v47 = if n > 16 {
        _mm_shuffle_epi32(_mm_unpacklo_epi64(s0, s1), 0xb1)
    } else {
        _mm_setzero_si128()
    };
    (v03, v47)
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn shani_store_v(out: &mut [u8], v03: __m128i, v47: __m128i, n: usize) {
    debug_assert!(out.len() >= n);
    let bswap = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    let b03 = _mm_shuffle_epi8(v03, bswap);
    // SAFETY: `out` has at least `n >= 16` writable bytes.
    unsafe { _mm_storeu_si128(out.as_mut_ptr().cast(), b03) };
    if n == 24 {
        let b47 = _mm_shuffle_epi8(v47, bswap);
        let lo = _mm_cvtsi128_si64(b47);
        out[16..24].copy_from_slice(&lo.to_le_bytes());
    } else if n == 32 {
        let b47 = _mm_shuffle_epi8(v47, bswap);
        // SAFETY: `n == 32`, so `out[16..]` has at least 16 writable bytes.
        unsafe { _mm_storeu_si128(out[16..].as_mut_ptr().cast(), b47) };
    }
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn shani_load_v(inp: &[u8], n: usize) -> (__m128i, __m128i) {
    debug_assert!(inp.len() >= n);
    let bswap = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    // SAFETY: `inp` has at least `n >= 16` readable bytes.
    let raw03 = unsafe { _mm_loadu_si128(inp.as_ptr().cast()) };
    let v03 = _mm_shuffle_epi8(raw03, bswap);
    let v47 = if n == 24 {
        let lo_bytes: [u8; 8] = inp[16..24]
            .try_into()
            .expect("invariant: shani_load_v n=24 has 24 bytes");
        _mm_shuffle_epi8(_mm_cvtsi64_si128(i64::from_le_bytes(lo_bytes)), bswap)
    } else if n == 32 {
        // SAFETY: `n == 32`, so `inp[16..]` has at least 16 readable bytes.
        let raw47 = unsafe { _mm_loadu_si128(inp[16..].as_ptr().cast()) };
        _mm_shuffle_epi8(raw47, bswap)
    } else {
        _mm_setzero_si128()
    };
    (v03, v47)
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn shani_pack_msg(
    w4_w5hi: __m128i,
    v03: __m128i,
    v47: __m128i,
    n: usize,
) -> (__m128i, __m128i, __m128i) {
    let mask_m1 = _mm_setr_epi8(-1, -1, -1, -1, 2, 3, -1, -1, 6, 7, 0, 1, 10, 11, 4, 5);
    let mask_m2_16 = _mm_setr_epi8(14, 15, 8, 9, -1, -1, 12, 13, -1, -1, -1, -1, -1, -1, -1, -1);
    let m1 = _mm_or_si128(w4_w5hi, _mm_shuffle_epi8(v03, mask_m1));
    if n == 16 {
        let m2 = _mm_or_si128(
            _mm_shuffle_epi8(v03, mask_m2_16),
            _mm_set_epi32(0, 0, 0x8000, 0),
        );
        let m3 = _mm_set_epi32(816, 0, 0, 0);
        (m1, m2, m3)
    } else if n == 24 {
        let mask_m2_24 = _mm_setr_epi8(-1, -1, -1, -1, 2, 3, -1, -1, 6, 7, 0, 1, -1, -1, 4, 5);
        let m2 = _mm_or_si128(
            _mm_or_si128(
                _mm_shuffle_epi8(v03, mask_m2_16),
                _mm_shuffle_epi8(v47, mask_m2_24),
            ),
            _mm_set_epi32(0x8000, 0, 0, 0),
        );
        let m3 = _mm_set_epi32(880, 0, 0, 0);
        (m1, m2, m3)
    } else {
        let m2 = _mm_or_si128(
            _mm_shuffle_epi8(v03, mask_m2_16),
            _mm_shuffle_epi8(v47, mask_m1),
        );
        let m3 = _mm_or_si128(
            _mm_shuffle_epi8(v47, mask_m2_16),
            _mm_set_epi32(944, 0, 0x8000, 0),
        );
        (m1, m2, m3)
    }
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn shani_prefix4(mid0: __m128i, mid1: __m128i, m0: __m128i) -> (__m128i, __m128i) {
    let mut msg = _mm_add_epi32(m0, shani_k(0));
    let s1 = _mm_sha256rnds2_epu32(mid1, mid0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0e);
    let s0 = _mm_sha256rnds2_epu32(mid0, s1, msg);
    (s0, s1)
}

#[inline]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn shani_compress_from_r4_x4(
    mid: (__m128i, __m128i),
    init: (&[__m128i; 4], &[__m128i; 4]),
    msg_in: &ShaniBatch,
) -> ([__m128i; 4], [__m128i; 4]) {
    let mut s0 = *init.0;
    let mut s1 = *init.1;
    let mut m0 = msg_in.m0;
    let mut m1 = msg_in.m1;
    let mut m2 = msg_in.m2;
    let mut m3 = msg_in.m3;

    let k4 = shani_k(4);
    for i in 0..4 {
        let mut msg = _mm_add_epi32(m1[i], k4);
        s1[i] = _mm_sha256rnds2_epu32(s1[i], s0[i], msg);
        m0[i] = _mm_sha256msg1_epu32(m0[i], m1[i]);
        msg = _mm_shuffle_epi32(msg, 0x0e);
        s0[i] = _mm_sha256rnds2_epu32(s0[i], s1[i], msg);
    }

    let k8 = shani_k(8);
    for i in 0..4 {
        let mut msg = _mm_add_epi32(m2[i], k8);
        s1[i] = _mm_sha256rnds2_epu32(s1[i], s0[i], msg);
        m1[i] = _mm_sha256msg1_epu32(m1[i], m2[i]);
        msg = _mm_shuffle_epi32(msg, 0x0e);
        s0[i] = _mm_sha256rnds2_epu32(s0[i], s1[i], msg);
    }

    macro_rules! x4_step {
        ($cur:ident, $nxt:ident, $prv:ident, $off:expr) => {{
            let kv = shani_k($off);
            for i in 0..4 {
                let mut msg = _mm_add_epi32($cur[i], kv);
                s1[i] = _mm_sha256rnds2_epu32(s1[i], s0[i], msg);
                $nxt[i] = _mm_add_epi32($nxt[i], _mm_alignr_epi8($cur[i], $prv[i], 4));
                $prv[i] = _mm_sha256msg1_epu32($prv[i], $cur[i]);
                msg = _mm_shuffle_epi32(msg, 0x0e);
                $nxt[i] = _mm_sha256msg2_epu32($nxt[i], $cur[i]);
                s0[i] = _mm_sha256rnds2_epu32(s0[i], s1[i], msg);
            }
        }};
    }

    x4_step!(m3, m0, m2, 12);
    x4_step!(m0, m1, m3, 16);
    x4_step!(m1, m2, m0, 20);
    x4_step!(m2, m3, m1, 24);
    x4_step!(m3, m0, m2, 28);
    x4_step!(m0, m1, m3, 32);
    x4_step!(m1, m2, m0, 36);
    x4_step!(m2, m3, m1, 40);
    x4_step!(m3, m0, m2, 44);
    x4_step!(m0, m1, m3, 48);

    let k52 = shani_k(52);
    for i in 0..4 {
        let mut msg = _mm_add_epi32(m1[i], k52);
        s1[i] = _mm_sha256rnds2_epu32(s1[i], s0[i], msg);
        m2[i] = _mm_add_epi32(m2[i], _mm_alignr_epi8(m1[i], m0[i], 4));
        msg = _mm_shuffle_epi32(msg, 0x0e);
        m2[i] = _mm_sha256msg2_epu32(m2[i], m1[i]);
        s0[i] = _mm_sha256rnds2_epu32(s0[i], s1[i], msg);
    }

    let k56 = shani_k(56);
    for i in 0..4 {
        let mut msg = _mm_add_epi32(m2[i], k56);
        s1[i] = _mm_sha256rnds2_epu32(s1[i], s0[i], msg);
        m3[i] = _mm_add_epi32(m3[i], _mm_alignr_epi8(m2[i], m1[i], 4));
        msg = _mm_shuffle_epi32(msg, 0x0e);
        m3[i] = _mm_sha256msg2_epu32(m3[i], m2[i]);
        s0[i] = _mm_sha256rnds2_epu32(s0[i], s1[i], msg);
    }

    let k60 = shani_k(60);
    for i in 0..4 {
        let mut msg = _mm_add_epi32(m3[i], k60);
        s1[i] = _mm_sha256rnds2_epu32(s1[i], s0[i], msg);
        msg = _mm_shuffle_epi32(msg, 0x0e);
        s0[i] = _mm_sha256rnds2_epu32(s0[i], s1[i], msg);
    }

    for (a, b) in s0.iter_mut().zip(s1.iter_mut()) {
        *a = _mm_add_epi32(mid.0, *a);
        *b = _mm_add_epi32(mid.1, *b);
    }
    (s0, s1)
}

#[inline(never)]
#[target_feature(enable = "sha,sse4.1,ssse3")]
pub(super) fn shani_wots_gen_chains(args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
    let n = args.n;
    let count = args.count;
    let (mid0, mid1) = shani_pack_mid(args.sha256_mid);
    let (sk03, sk47) = shani_load_v(args.sk_seed, n);

    let w0 = (args.layer << 24) | ((args.tree >> 40) as u32);
    let w1 = (args.tree >> 8) as u32;
    let w2_prf = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_PRF << 16);
    let w2_hash = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_HASH << 16);

    let z = _mm_setzero_si128();
    let mut batch_p = ShaniBatch {
        m0: [z; 4],
        m1: [z; 4],
        m2: [z; 4],
        m3: [z; 4],
    };
    let mut m0_h = [z; 4];
    let mut s0_r4 = [z; 4];
    let mut s1_r4 = [z; 4];
    let mut v03 = [z; 4];
    let mut v47 = [z; 4];

    let mut pos = 0usize;
    while pos < count {
        let step = (count - pos).min(4);
        let mut ch_w4 = [0u32; 4];
        for j in 0..4 {
            let idx = pos + if j < step { j } else { 0 };
            let w3 = args.kp[idx] << 16;
            ch_w4[j] = args.chain[idx] << 16;
            batch_p.m0[j] = _mm_set_epi32(w3 as i32, w2_prf as i32, w1 as i32, w0 as i32);
            m0_h[j] = _mm_set_epi32(w3 as i32, w2_hash as i32, w1 as i32, w0 as i32);
            (s0_r4[j], s1_r4[j]) = shani_prefix4(mid0, mid1, batch_p.m0[j]);
            (batch_p.m1[j], batch_p.m2[j], batch_p.m3[j]) =
                shani_pack_msg(_mm_cvtsi32_si128(ch_w4[j] as i32), sk03, sk47, n);
        }
        let (mut s0, mut s1) = shani_compress_from_r4_x4((mid0, mid1), (&s0_r4, &s1_r4), &batch_p);

        for j in 0..4 {
            (s0_r4[j], s1_r4[j]) = shani_prefix4(mid0, mid1, m0_h[j]);
        }
        batch_p.m0 = m0_h;
        for h in 0..(SLHDSA_W - 1) {
            for j in 0..4 {
                (v03[j], v47[j]) = shani_unpack_v(s0[j], s1[j], n);
                let w4_w5 = _mm_set_epi32(0, 0, (h << 16) as i32, ch_w4[j] as i32);
                (batch_p.m1[j], batch_p.m2[j], batch_p.m3[j]) =
                    shani_pack_msg(w4_w5, v03[j], v47[j], n);
            }
            (s0, s1) = shani_compress_from_r4_x4((mid0, mid1), (&s0_r4, &s1_r4), &batch_p);
        }
        for j in 0..step {
            (v03[j], v47[j]) = shani_unpack_v(s0[j], s1[j], n);
            shani_store_v(&mut out[pos + j], v03[j], v47[j], n);
        }
        pos += step;
    }
}

#[inline(never)]
#[target_feature(enable = "sha,sse4.1,ssse3")]
pub(super) fn shani_wots_chain_var(args: &SlhDsaWotsChainVarArgs<'_>, in_out: &mut [[u8; 32]]) {
    let n = args.n;
    let count = args.count;
    let (mid0, mid1) = shani_pack_mid(args.sha256_mid);
    let z = _mm_setzero_si128();
    let (sk03, sk47) = match args.sk_seed {
        Some(sk) => shani_load_v(sk, n),
        None => (z, z),
    };

    let w0 = (args.layer << 24) | ((args.tree >> 40) as u32);
    let w1 = (args.tree >> 8) as u32;
    let w2_prf = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_PRF << 16) | (args.kp >> 16);
    let w2_hash = (((args.tree as u32) & 0xff) << 24) | (ADRS_WOTS_HASH << 16) | (args.kp >> 16);
    let w3 = args.kp << 16;

    let m0_p_one = _mm_set_epi32(w3 as i32, w2_prf as i32, w1 as i32, w0 as i32);
    let m0_h_one = _mm_set_epi32(w3 as i32, w2_hash as i32, w1 as i32, w0 as i32);
    let (s0_p4, s1_p4) = shani_prefix4(mid0, mid1, m0_p_one);
    let (s0_h4, s1_h4) = shani_prefix4(mid0, mid1, m0_h_one);

    let sp0 = [s0_p4; 4];
    let sp1 = [s1_p4; 4];
    let sh0 = [s0_h4; 4];
    let sh1 = [s1_h4; 4];

    let mut batch = ShaniBatch {
        m0: [z; 4],
        m1: [z; 4],
        m2: [z; 4],
        m3: [z; 4],
    };
    let mut v03 = [z; 4];
    let mut v47 = [z; 4];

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

        if args.sk_seed.is_some() {
            batch.m0 = [m0_p_one; 4];
            for j in 0..4 {
                (batch.m1[j], batch.m2[j], batch.m3[j]) =
                    shani_pack_msg(_mm_cvtsi32_si128(ch_w4[j] as i32), sk03, sk47, n);
            }
            let (s0, s1) = shani_compress_from_r4_x4((mid0, mid1), (&sp0, &sp1), &batch);
            for j in 0..4 {
                (v03[j], v47[j]) = shani_unpack_v(s0[j], s1[j], n);
            }
        } else {
            for j in 0..4 {
                if j < step {
                    (v03[j], v47[j]) = shani_load_v(&in_out[pos + j], n);
                } else {
                    v03[j] = z;
                    v47[j] = z;
                }
            }
        }

        batch.m0 = [m0_h_one; 4];
        for s in 0..max_steps {
            for j in 0..4 {
                let h_i = st_arr[j] + s;
                let w4_w5 = _mm_set_epi32(0, 0, (h_i << 16) as i32, ch_w4[j] as i32);
                (batch.m1[j], batch.m2[j], batch.m3[j]) = shani_pack_msg(w4_w5, v03[j], v47[j], n);
            }
            let (s0, s1) = shani_compress_from_r4_x4((mid0, mid1), (&sh0, &sh1), &batch);
            for j in 0..step {
                if s < lim_arr[j] {
                    (v03[j], v47[j]) = shani_unpack_v(s0[j], s1[j], n);
                }
            }
        }

        for j in 0..step {
            shani_store_v(&mut in_out[pos + j], v03[j], v47[j], n);
        }
        pos += step;
    }
}

#[inline(never)]
#[target_feature(enable = "sha,sse4.1,ssse3")]
pub(super) fn shani_fors_gen_leaves(
    args: &SlhDsaForsLeavesArgs<'_>,
    mut sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; 32]],
) {
    let n = args.n;
    let count = args.count;
    let (mid0, mid1) = shani_pack_mid(args.sha256_mid);
    let (sk03, sk47) = shani_load_v(args.sk_seed, n);

    let w0 = (args.idx_tree >> 40) as u32;
    let w1 = (args.idx_tree >> 8) as u32;
    let w2_prf =
        (((args.idx_tree as u32) & 0xff) << 24) | (ADRS_FORS_PRF << 16) | (args.idx_leaf >> 16);
    let w2_tree =
        (((args.idx_tree as u32) & 0xff) << 24) | (ADRS_FORS_TREE << 16) | (args.idx_leaf >> 16);
    let w3 = args.idx_leaf << 16;

    let m0_p_one = _mm_set_epi32(w3 as i32, w2_prf as i32, w1 as i32, w0 as i32);
    let m0_t_one = _mm_set_epi32(w3 as i32, w2_tree as i32, w1 as i32, w0 as i32);
    let (s0_p4, s1_p4) = shani_prefix4(mid0, mid1, m0_p_one);
    let (s0_t4, s1_t4) = shani_prefix4(mid0, mid1, m0_t_one);

    let sp0 = [s0_p4; 4];
    let sp1 = [s1_p4; 4];
    let st0 = [s0_t4; 4];
    let st1 = [s1_t4; 4];

    let z = _mm_setzero_si128();
    let mut batch = ShaniBatch {
        m0: [z; 4],
        m1: [z; 4],
        m2: [z; 4],
        m3: [z; 4],
    };
    let mut v03 = [z; 4];
    let mut v47 = [z; 4];
    let mut w45 = [z; 4];

    let mut pos = 0usize;
    while pos < count {
        let step = (count - pos).min(4);
        batch.m0 = [m0_p_one; 4];
        for j in 0..4 {
            let lane_off = if j < step { j } else { 0 };
            let lidx = args.start_leaf + (pos + lane_off) as u32;
            w45[j] = _mm_set_epi32(0, 0, (lidx << 16) as i32, (lidx >> 16) as i32);
            (batch.m1[j], batch.m2[j], batch.m3[j]) = shani_pack_msg(w45[j], sk03, sk47, n);
        }
        let (s0, s1) = shani_compress_from_r4_x4((mid0, mid1), (&sp0, &sp1), &batch);

        batch.m0 = [m0_t_one; 4];
        for j in 0..4 {
            (v03[j], v47[j]) = shani_unpack_v(s0[j], s1[j], n);
            if j < step
                && args.start_leaf + (pos + j) as u32 == args.target_leaf
                && let Some(sk_dst) = sk_out.as_deref_mut()
            {
                shani_store_v(sk_dst, v03[j], v47[j], n);
            }
            (batch.m1[j], batch.m2[j], batch.m3[j]) = shani_pack_msg(w45[j], v03[j], v47[j], n);
        }
        let (s0, s1) = shani_compress_from_r4_x4((mid0, mid1), (&st0, &st1), &batch);

        for j in 0..step {
            (v03[j], v47[j]) = shani_unpack_v(s0[j], s1[j], n);
            shani_store_v(&mut leaves_out[pos + j], v03[j], v47[j], n);
        }
        pos += step;
    }
}
