use crate::arch::{KeccakBatchBuf, KeccakOps};
use crate::ct::zeroize_words;
use crate::keccak::sample::{batch_lanes_for, batch_slot_index};
use crate::keccak::{SHAKE_DOMAIN_SEP, SHAKE256_RATE};
use crate::{load_le64, store_le64};

use super::hash::{
    ADRS_FORS_PRF, ADRS_FORS_TREE, ADRS_WOTS_HASH, ADRS_WOTS_PRF, Adrs, ForsLeavesSpec, SlhDsaCtx,
    WotsChainInit, WotsChainVarSpec, WotsGenSpec,
};
use super::params::{SLHDSA_ADRS_BYTES, SLHDSA_MAX_N, SLHDSA_W};

const SHAKE256_PAD_WORD: usize = 16;

#[inline]
#[must_use]
fn adrs_u64(hi_be: u32, lo_be: u32) -> u64 {
    let mut b = [0u8; 8];
    b[0..4].copy_from_slice(&hi_be.to_be_bytes());
    b[4..8].copy_from_slice(&lo_be.to_be_bytes());
    u64::from_le_bytes(b)
}

#[inline]
#[must_use]
fn tree_u64(tree: u64) -> u64 {
    u64::from_le_bytes(tree.to_be_bytes())
}

#[inline]
fn keccak_batch_zero_tail_pad(kst: &mut KeccakBatchBuf, start_word: usize, pad_word: usize) {
    let lanes = kst.lanes;
    for w in start_word..25 {
        let val = if w == pad_word {
            0x8000_0000_0000_0000u64
        } else {
            0u64
        };
        for j in 0..lanes {
            kst.words[batch_slot_index(lanes, w, j)] = val;
        }
    }
}

#[inline]
fn shake_load_lane(
    kst: &mut KeccakBatchBuf,
    j: usize,
    nw: usize,
    pk_w: &[u64; 4],
    adrs_w: [u64; 4],
    payload: &[u64; 4],
) {
    let lanes = kst.lanes;
    for w in 0..nw {
        kst.words[batch_slot_index(lanes, w, j)] = pk_w[w];
        kst.words[batch_slot_index(lanes, nw + 4 + w, j)] = payload[w];
    }
    for (k, &aw) in adrs_w.iter().enumerate() {
        kst.words[batch_slot_index(lanes, nw + k, j)] = aw;
    }
    kst.words[batch_slot_index(lanes, 2 * nw + 4, j)] = u64::from(SHAKE_DOMAIN_SEP);
}

#[inline]
fn shake_load_1way(
    st1: &mut [u64; 25],
    nw: usize,
    pk_w: &[u64; 4],
    adrs_w: [u64; 4],
    payload: &[u64; 4],
) {
    let dom_w = 2 * nw + 4;
    for w in 0..nw {
        st1[nw + 4 + w] = payload[w];
        st1[w] = pk_w[w];
    }
    st1[nw..nw + 4].copy_from_slice(&adrs_w);
    st1[dom_w] = u64::from(SHAKE_DOMAIN_SEP);
    for (w, slot) in st1.iter_mut().enumerate().skip(dom_w + 1) {
        *slot = if w == SHAKE256_PAD_WORD {
            0x8000_0000_0000_0000u64
        } else {
            0u64
        };
    }
}

#[inline]
pub(super) fn shake_1blk_one(
    ctx: &SlhDsaCtx,
    kops: &KeccakOps,
    out: &mut [u8],
    buf: &[u8; 128],
    in_len: usize,
) {
    let nw_out = ctx.p.n >> 3;
    debug_assert!(in_len <= 128 && (in_len & 7) == 0);
    let nw_in = in_len >> 3;

    let mut st1 = [0u64; 25];
    for w in 0..nw_in {
        st1[w] = load_le64(&buf[w * 8..]);
    }
    st1[nw_in] = u64::from(SHAKE_DOMAIN_SEP);
    st1[SHAKE256_PAD_WORD] |= 0x8000_0000_0000_0000u64;
    (kops.permute_1way)(&mut st1);
    for w in 0..nw_out {
        store_le64(&mut out[w * 8..], st1[w]);
    }
}

pub(super) fn shake_1blk_batch(
    ctx: &SlhDsaCtx,
    kops: &KeccakOps,
    out: &mut [[u8; SLHDSA_MAX_N]],
    bufs: &[[u8; 128]],
    in_len: usize,
    count: usize,
) {
    let n = ctx.p.n;
    let nw_out = n >> 3;
    debug_assert!(in_len <= 128 && (in_len & 7) == 0);
    let nw_in = in_len >> 3;

    let mut kst = KeccakBatchBuf {
        words: [0u64; 200],
        lanes: 0,
    };

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let lanes = batch_lanes_for(kops, rem);
        if lanes >= 2 {
            let step = rem.min(lanes);
            kst.lanes = lanes;
            let dom = u64::from(SHAKE_DOMAIN_SEP)
                | if nw_in == SHAKE256_PAD_WORD {
                    0x8000_0000_0000_0000u64
                } else {
                    0u64
                };
            for j in 0..lanes {
                let src = &bufs[pos + if j < step { j } else { 0 }];
                for w in 0..nw_in {
                    kst.words[batch_slot_index(lanes, w, j)] = load_le64(&src[w * 8..]);
                }
                kst.words[batch_slot_index(lanes, nw_in, j)] = dom;
            }
            keccak_batch_zero_tail_pad(&mut kst, nw_in + 1, SHAKE256_PAD_WORD);
            (kops.batch_permute)(&mut kst);
            for j in 0..step {
                for w in 0..nw_out {
                    store_le64(
                        &mut out[pos + j][w * 8..],
                        kst.words[batch_slot_index(lanes, w, j)],
                    );
                }
            }
            pos += step;
        } else {
            shake_1blk_one(ctx, kops, &mut out[pos], &bufs[pos], in_len);
            pos += 1;
        }
    }
}

pub(super) fn shake_t_l_one(
    ctx: &SlhDsaCtx,
    kops: &KeccakOps,
    out: &mut [u8],
    adrs: &Adrs,
    input: &[u8],
) {
    let n = ctx.p.n;
    let nw_out = n >> 3;
    let rate = SHAKE256_RATE;
    let hdr_len = n + SLHDSA_ADRS_BYTES;
    let head_in = rate - hdr_len;
    let in_len = input.len();

    let mut s1 = [0u64; 25];
    let mut blk = [0u8; SHAKE256_RATE];

    blk[..n].copy_from_slice(&ctx.pk_seed[..n]);
    blk[n..hdr_len].copy_from_slice(&adrs.b);
    blk[hdr_len..rate].copy_from_slice(&input[..head_in]);
    for (w, slot) in s1[..17].iter_mut().enumerate() {
        *slot ^= load_le64(&blk[w * 8..]);
    }
    (kops.permute_1way)(&mut s1);

    let mut off = head_in;
    if let Some(absorb_fn) = kops.absorb_blocks
        && in_len - off >= rate
    {
        let nblks = (in_len - off) / rate;
        absorb_fn(&mut s1, rate, &input[off..off + nblks * rate], nblks);
        off += nblks * rate;
    } else {
        while in_len - off >= rate {
            let chunk = &input[off..];
            for (w, slot) in s1[..17].iter_mut().enumerate() {
                *slot ^= load_le64(&chunk[w * 8..]);
            }
            (kops.permute_1way)(&mut s1);
            off += rate;
        }
    }

    let rem_tail = in_len - off;
    blk.fill(0);
    if rem_tail > 0 {
        blk[..rem_tail].copy_from_slice(&input[off..]);
    }
    blk[rem_tail] ^= SHAKE_DOMAIN_SEP;
    blk[rate - 1] ^= 0x80;
    for (w, slot) in s1[..17].iter_mut().enumerate() {
        *slot ^= load_le64(&blk[w * 8..]);
    }
    (kops.permute_1way)(&mut s1);

    for (w, &word) in s1[..nw_out].iter().enumerate() {
        store_le64(&mut out[w * 8..], word);
    }
}

pub(super) fn shake_t_l_batch(
    ctx: &SlhDsaCtx,
    kops: &KeccakOps,
    out_flat: &mut [u8],
    adrs: &[Adrs],
    in_flat: &[u8],
    in_len: usize,
    count: usize,
) {
    let n = ctx.p.n;
    let nw_out = n >> 3;
    let rate = SHAKE256_RATE;
    let hdr_len = n + SLHDSA_ADRS_BYTES;
    let head_in = rate - hdr_len;

    let mut kst = KeccakBatchBuf {
        words: [0u64; 200],
        lanes: 0,
    };
    let mut blk = [0u8; SHAKE256_RATE];

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let lanes = batch_lanes_for(kops, rem);
        if lanes >= 2 {
            let step = rem.min(lanes);
            kst.words.fill(0);
            kst.lanes = lanes;

            for j in 0..step {
                let src = &in_flat[(pos + j) * in_len..(pos + j + 1) * in_len];
                blk[..n].copy_from_slice(&ctx.pk_seed[..n]);
                blk[n..hdr_len].copy_from_slice(&adrs[pos + j].b);
                blk[hdr_len..rate].copy_from_slice(&src[..head_in]);
                for w in 0..17 {
                    kst.words[batch_slot_index(lanes, w, j)] ^= load_le64(&blk[w * 8..]);
                }
            }
            (kops.batch_permute)(&mut kst);

            let mut off = head_in;
            while in_len - off >= rate {
                for j in 0..step {
                    let src = &in_flat[(pos + j) * in_len + off..];
                    for w in 0..17 {
                        kst.words[batch_slot_index(lanes, w, j)] ^= load_le64(&src[w * 8..]);
                    }
                }
                (kops.batch_permute)(&mut kst);
                off += rate;
            }

            let rem_tail = in_len - off;
            for j in 0..step {
                blk.fill(0);
                if rem_tail > 0 {
                    let src = &in_flat[(pos + j) * in_len + off..(pos + j + 1) * in_len];
                    blk[..rem_tail].copy_from_slice(src);
                }
                blk[rem_tail] ^= SHAKE_DOMAIN_SEP;
                blk[rate - 1] ^= 0x80;
                for w in 0..17 {
                    kst.words[batch_slot_index(lanes, w, j)] ^= load_le64(&blk[w * 8..]);
                }
            }
            (kops.batch_permute)(&mut kst);

            for j in 0..step {
                let dst = &mut out_flat[(pos + j) * n..(pos + j + 1) * n];
                for w in 0..nw_out {
                    store_le64(&mut dst[w * 8..], kst.words[batch_slot_index(lanes, w, j)]);
                }
            }
            pos += step;
        } else {
            shake_t_l_one(
                ctx,
                kops,
                &mut out_flat[pos * n..(pos + 1) * n],
                &adrs[pos],
                &in_flat[pos * in_len..(pos + 1) * in_len],
            );
            pos += 1;
        }
    }
}

pub(super) fn shake_wots_gen_chains(
    ctx: &SlhDsaCtx,
    kops: &KeccakOps,
    spec: &WotsGenSpec<'_>,
    out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    let n = ctx.p.n;
    let nw = n >> 3;
    let dom_w = 2 * nw + 4;

    let mut pk_w = [0u64; 4];
    let mut sk_w = [0u64; 4];
    for w in 0..nw {
        pk_w[w] = load_le64(&ctx.pk_seed[w * 8..]);
        sk_w[w] = load_le64(&ctx.sk_seed[w * 8..]);
    }
    let adrs_w0 = adrs_u64(spec.layer, 0);
    let adrs_w1 = tree_u64(spec.tree);

    let mut kst = KeccakBatchBuf {
        words: [0u64; 200],
        lanes: 0,
    };
    let mut adrs_h2 = [0u64; 8];
    let mut lane_ch = [0u32; 8];
    let mut cur = [0u64; 4];

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let lanes = batch_lanes_for(kops, rem);
        if lanes >= 2 {
            let step = rem.min(lanes);
            kst.lanes = lanes;

            for j in 0..lanes {
                let idx = pos + if j < step { j } else { 0 };
                lane_ch[j] = spec.chain[idx];
                adrs_h2[j] = adrs_u64(ADRS_WOTS_HASH, spec.kp[idx]);
                shake_load_lane(
                    &mut kst,
                    j,
                    nw,
                    &pk_w,
                    [
                        adrs_w0,
                        adrs_w1,
                        adrs_u64(ADRS_WOTS_PRF, spec.kp[idx]),
                        adrs_u64(lane_ch[j], 0),
                    ],
                    &sk_w,
                );
            }
            keccak_batch_zero_tail_pad(&mut kst, dom_w + 1, SHAKE256_PAD_WORD);
            (kops.batch_permute)(&mut kst);

            for h in 0..(SLHDSA_W - 1) {
                for j in 0..lanes {
                    for (w, slot) in cur[..nw].iter_mut().enumerate() {
                        *slot = kst.words[batch_slot_index(lanes, w, j)];
                    }
                    shake_load_lane(
                        &mut kst,
                        j,
                        nw,
                        &pk_w,
                        [adrs_w0, adrs_w1, adrs_h2[j], adrs_u64(lane_ch[j], h)],
                        &cur,
                    );
                }
                keccak_batch_zero_tail_pad(&mut kst, dom_w + 1, SHAKE256_PAD_WORD);
                (kops.batch_permute)(&mut kst);
            }

            for j in 0..step {
                for w in 0..nw {
                    store_le64(
                        &mut out[pos + j][w * 8..],
                        kst.words[batch_slot_index(lanes, w, j)],
                    );
                }
            }
            pos += step;
        } else {
            let mut st1 = [0u64; 25];
            shake_load_1way(
                &mut st1,
                nw,
                &pk_w,
                [
                    adrs_w0,
                    adrs_w1,
                    adrs_u64(ADRS_WOTS_PRF, spec.kp[pos]),
                    adrs_u64(spec.chain[pos], 0),
                ],
                &sk_w,
            );
            (kops.permute_1way)(&mut st1);

            let h2 = adrs_u64(ADRS_WOTS_HASH, spec.kp[pos]);
            for h in 0..(SLHDSA_W - 1) {
                cur[..nw].copy_from_slice(&st1[..nw]);
                shake_load_1way(
                    &mut st1,
                    nw,
                    &pk_w,
                    [adrs_w0, adrs_w1, h2, adrs_u64(spec.chain[pos], h)],
                    &cur,
                );
                (kops.permute_1way)(&mut st1);
            }
            for (w, &word) in st1[..nw].iter().enumerate() {
                store_le64(&mut out[pos][w * 8..], word);
            }
            zeroize_words(&mut st1);
            pos += 1;
        }
    }

    zeroize_words(&mut sk_w);
    zeroize_words(&mut cur);
    zeroize_words(&mut kst.words);
}

pub(super) fn shake_wots_chain_var(
    ctx: &SlhDsaCtx,
    kops: &KeccakOps,
    spec: &WotsChainVarSpec<'_>,
    in_out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    let n = ctx.p.n;
    let nw = n >> 3;
    let dom_w = 2 * nw + 4;
    let from_prf = spec.init == WotsChainInit::FromPrf;

    let mut pk_w = [0u64; 4];
    let mut sk_w = [0u64; 4];
    for w in 0..nw {
        pk_w[w] = load_le64(&ctx.pk_seed[w * 8..]);
        if from_prf {
            sk_w[w] = load_le64(&ctx.sk_seed[w * 8..]);
        }
    }
    let adrs_w0 = adrs_u64(spec.layer, 0);
    let adrs_w1 = tree_u64(spec.tree);
    let adrs_p2 = adrs_u64(ADRS_WOTS_PRF, spec.kp);
    let adrs_h2 = adrs_u64(ADRS_WOTS_HASH, spec.kp);

    let mut kst = KeccakBatchBuf {
        words: [0u64; 200],
        lanes: 0,
    };
    let mut cur_v = [[0u64; 4]; 8];

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let lanes = batch_lanes_for(kops, rem);
        if lanes >= 2 {
            let step = rem.min(lanes);
            kst.lanes = lanes;
            let mut max_steps = 0u32;
            for j in 0..step {
                max_steps = max_steps.max(spec.steps[pos + j]);
            }

            if from_prf {
                for j in 0..lanes {
                    let idx = pos + if j < step { j } else { 0 };
                    shake_load_lane(
                        &mut kst,
                        j,
                        nw,
                        &pk_w,
                        [adrs_w0, adrs_w1, adrs_p2, adrs_u64(spec.chain[idx], 0)],
                        &sk_w,
                    );
                }
                keccak_batch_zero_tail_pad(&mut kst, dom_w + 1, SHAKE256_PAD_WORD);
                (kops.batch_permute)(&mut kst);
                for (j, cur) in cur_v[..step].iter_mut().enumerate() {
                    for (w, slot) in cur[..nw].iter_mut().enumerate() {
                        *slot = kst.words[batch_slot_index(lanes, w, j)];
                    }
                }
            } else {
                for (j, cur) in cur_v[..step].iter_mut().enumerate() {
                    for (w, slot) in cur[..nw].iter_mut().enumerate() {
                        *slot = load_le64(&in_out[pos + j][w * 8..]);
                    }
                }
            }
            for cur in &mut cur_v[step..lanes] {
                *cur = [0u64; 4];
            }

            for s in 0..max_steps {
                for (j, cur) in cur_v[..lanes].iter().enumerate() {
                    let idx = pos + if j < step { j } else { 0 };
                    let h_i = if j < step { spec.start[idx] + s } else { 0 };
                    shake_load_lane(
                        &mut kst,
                        j,
                        nw,
                        &pk_w,
                        [adrs_w0, adrs_w1, adrs_h2, adrs_u64(spec.chain[idx], h_i)],
                        cur,
                    );
                }
                keccak_batch_zero_tail_pad(&mut kst, dom_w + 1, SHAKE256_PAD_WORD);
                (kops.batch_permute)(&mut kst);
                for (j, cur) in cur_v[..step].iter_mut().enumerate() {
                    if s < spec.steps[pos + j] {
                        for (w, slot) in cur[..nw].iter_mut().enumerate() {
                            *slot = kst.words[batch_slot_index(lanes, w, j)];
                        }
                    }
                }
            }

            for (j, cur) in cur_v[..step].iter().enumerate() {
                for (w, &word) in cur[..nw].iter().enumerate() {
                    store_le64(&mut in_out[pos + j][w * 8..], word);
                }
            }
            pos += step;
        } else {
            let mut st1 = [0u64; 25];
            let mut cur = [0u64; 4];
            if from_prf {
                shake_load_1way(
                    &mut st1,
                    nw,
                    &pk_w,
                    [adrs_w0, adrs_w1, adrs_p2, adrs_u64(spec.chain[pos], 0)],
                    &sk_w,
                );
                (kops.permute_1way)(&mut st1);
                cur[..nw].copy_from_slice(&st1[..nw]);
            } else {
                for (w, slot) in cur[..nw].iter_mut().enumerate() {
                    *slot = load_le64(&in_out[pos][w * 8..]);
                }
            }
            for s in 0..spec.steps[pos] {
                shake_load_1way(
                    &mut st1,
                    nw,
                    &pk_w,
                    [
                        adrs_w0,
                        adrs_w1,
                        adrs_h2,
                        adrs_u64(spec.chain[pos], spec.start[pos] + s),
                    ],
                    &cur,
                );
                (kops.permute_1way)(&mut st1);
                cur[..nw].copy_from_slice(&st1[..nw]);
            }
            for (w, &word) in cur[..nw].iter().enumerate() {
                store_le64(&mut in_out[pos][w * 8..], word);
            }
            if from_prf {
                zeroize_words(&mut st1);
                zeroize_words(&mut cur);
            }
            pos += 1;
        }
    }

    if from_prf {
        zeroize_words(&mut sk_w);
        for c in &mut cur_v {
            zeroize_words(c);
        }
        zeroize_words(&mut kst.words);
    }
}

pub(super) fn shake_fors_gen_leaves(
    ctx: &SlhDsaCtx,
    kops: &KeccakOps,
    spec: ForsLeavesSpec,
    mut sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    let n = ctx.p.n;
    let nw = n >> 3;
    let dom_w = 2 * nw + 4;

    let mut pk_w = [0u64; 4];
    let mut sk_w = [0u64; 4];
    for w in 0..nw {
        pk_w[w] = load_le64(&ctx.pk_seed[w * 8..]);
        sk_w[w] = load_le64(&ctx.sk_seed[w * 8..]);
    }
    let adrs_w1 = tree_u64(spec.idx_tree);
    let adrs_p2 = adrs_u64(ADRS_FORS_PRF, spec.idx_leaf);
    let adrs_t2 = adrs_u64(ADRS_FORS_TREE, spec.idx_leaf);

    let mut kst = KeccakBatchBuf {
        words: [0u64; 200],
        lanes: 0,
    };
    let mut adrs_w3 = [0u64; 8];
    let mut leaf_sk = [0u64; 4];

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let lanes = batch_lanes_for(kops, rem);
        if lanes >= 2 {
            let step = rem.min(lanes);
            kst.lanes = lanes;

            for (j, slot) in adrs_w3[..lanes].iter_mut().enumerate() {
                let lidx = spec.start_leaf + (pos + if j < step { j } else { 0 }) as u32;
                *slot = adrs_u64(0, lidx);
                shake_load_lane(&mut kst, j, nw, &pk_w, [0, adrs_w1, adrs_p2, *slot], &sk_w);
            }
            keccak_batch_zero_tail_pad(&mut kst, dom_w + 1, SHAKE256_PAD_WORD);
            (kops.batch_permute)(&mut kst);

            for j in 0..lanes {
                let save_sk = j < step && spec.start_leaf + (pos + j) as u32 == spec.target_leaf;
                for (w, slot) in leaf_sk[..nw].iter_mut().enumerate() {
                    *slot = kst.words[batch_slot_index(lanes, w, j)];
                }
                if save_sk && let Some(ref mut sk_dst) = sk_out {
                    for (w, &word) in leaf_sk[..nw].iter().enumerate() {
                        store_le64(&mut sk_dst[w * 8..], word);
                    }
                }
                shake_load_lane(
                    &mut kst,
                    j,
                    nw,
                    &pk_w,
                    [0, adrs_w1, adrs_t2, adrs_w3[j]],
                    &leaf_sk,
                );
            }
            keccak_batch_zero_tail_pad(&mut kst, dom_w + 1, SHAKE256_PAD_WORD);
            (kops.batch_permute)(&mut kst);

            for j in 0..step {
                for w in 0..nw {
                    store_le64(
                        &mut leaves_out[pos + j][w * 8..],
                        kst.words[batch_slot_index(lanes, w, j)],
                    );
                }
            }
            pos += step;
        } else {
            let mut st1 = [0u64; 25];
            let lidx = spec.start_leaf + pos as u32;
            let w3 = adrs_u64(0, lidx);
            shake_load_1way(&mut st1, nw, &pk_w, [0, adrs_w1, adrs_p2, w3], &sk_w);
            (kops.permute_1way)(&mut st1);

            if lidx == spec.target_leaf
                && let Some(ref mut sk_dst) = sk_out
            {
                for (w, &word) in st1[..nw].iter().enumerate() {
                    store_le64(&mut sk_dst[w * 8..], word);
                }
            }
            leaf_sk[..nw].copy_from_slice(&st1[..nw]);
            shake_load_1way(&mut st1, nw, &pk_w, [0, adrs_w1, adrs_t2, w3], &leaf_sk);
            (kops.permute_1way)(&mut st1);

            for (w, &word) in st1[..nw].iter().enumerate() {
                store_le64(&mut leaves_out[pos][w * 8..], word);
            }
            zeroize_words(&mut st1);
            pos += 1;
        }
    }

    zeroize_words(&mut sk_w);
    zeroize_words(&mut leaf_sk);
    zeroize_words(&mut kst.words);
}
