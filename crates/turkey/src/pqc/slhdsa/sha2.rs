use crate::arch::{Sha256Ops, Sha512Ops};
use crate::ct::{zeroize, zeroize_words};

use super::hash::{
    ADRS_FORS_PRF, ADRS_FORS_TREE, ADRS_WOTS_HASH, ADRS_WOTS_PRF, Adrs, ForsLeavesSpec, SlhDsaCtx,
    WotsChainInit, WotsChainVarSpec, WotsGenSpec,
};
use super::params::{SLHDSA_ADRSC_BYTES, SLHDSA_MAX_LANES, SLHDSA_MAX_N, SLHDSA_W};

static ZERO_BLK: [u8; 256] = [0u8; 256];

#[repr(C, align(64))]
struct AlignedSha256H([u32; 16 * 8]);

#[repr(C, align(64))]
struct AlignedSha512H([u64; 8 * 8]);

#[inline]
fn store_sha256_trunc(out: &mut [u8], h: &[u32], n: usize) {
    for (dst, &w) in out[..n]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(h[..n / 4].iter())
    {
        *dst = w.to_be_bytes();
    }
}

#[inline]
fn store_sha512_trunc(out: &mut [u8], h: &[u64], n: usize) {
    for (dst, &w) in out[..n]
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(h[..n / 8].iter())
    {
        *dst = w.to_be_bytes();
    }
}

#[inline]
pub(super) fn sha256_1blk_one(ctx: &SlhDsaCtx, ops: &Sha256Ops, out: &mut [u8], blk: &[u8; 64]) {
    let mut h = ctx.sha256_mid;
    ops.compress_blocks(&mut h, blk);
    store_sha256_trunc(out, &h, ctx.p.n);
}

#[inline]
pub(super) fn sha512_1blk_one(ctx: &SlhDsaCtx, ops: &Sha512Ops, out: &mut [u8], blk: &[u8; 128]) {
    let mut h = ctx.sha512_mid;
    ops.compress_blocks(&mut h, blk);
    store_sha512_trunc(out, &h, ctx.p.n);
}

#[inline]
fn sha256_1blk_batch_with_state(
    ctx: &SlhDsaCtx,
    ops: &Sha256Ops,
    h_states: &mut AlignedSha256H,
    out: &mut [[u8; SLHDSA_MAX_N]],
    blks: &[[u8; 64]],
    count: usize,
) {
    let n = ctx.p.n;
    let mut lane_slices: [&[u8]; 16] = [&ZERO_BLK[..]; 16];

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let tier = ops.batch.iter().flatten().find(|t| rem >= t.min_count);
        if let Some(t) = tier {
            let lanes = t.lanes;
            let step = rem.min(lanes);
            for j in 0..lanes {
                h_states.0[j * 8..(j + 1) * 8].copy_from_slice(&ctx.sha256_mid);
                lane_slices[j] = if j < step { &blks[pos + j] } else { &blks[pos] };
            }
            ops.compress_batch_tier(t, &mut h_states.0, &lane_slices, 1);
            for j in 0..step {
                store_sha256_trunc(&mut out[pos + j], &h_states.0[j * 8..(j + 1) * 8], n);
            }
            pos += step;
        } else {
            let h: &mut [u32; 8] = (&mut h_states.0[..8])
                .try_into()
                .expect("invariant: h_states holds 16 * 8 words");
            *h = ctx.sha256_mid;
            ops.compress_blocks(h, &blks[pos]);
            store_sha256_trunc(&mut out[pos], h, n);
            pos += 1;
        }
    }
}

#[inline]
pub(super) fn sha256_1blk_batch(
    ctx: &SlhDsaCtx,
    ops: &Sha256Ops,
    out: &mut [[u8; SLHDSA_MAX_N]],
    blks: &[[u8; 64]],
    count: usize,
) {
    let mut h_states = AlignedSha256H([0u32; 16 * 8]);
    sha256_1blk_batch_with_state(ctx, ops, &mut h_states, out, blks, count);
}

#[inline]
pub(super) fn sha512_1blk_batch(
    ctx: &SlhDsaCtx,
    ops: &Sha512Ops,
    out: &mut [[u8; SLHDSA_MAX_N]],
    blks: &[[u8; 128]],
    count: usize,
) {
    let n = ctx.p.n;
    let mut h_states = AlignedSha512H([0u64; 8 * 8]);
    let mut lane_slices: [&[u8]; 8] = [&ZERO_BLK[..]; 8];

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let tier = ops.batch.iter().flatten().find(|t| rem >= t.min_count);
        if let Some(t) = tier {
            let lanes = t.lanes;
            let step = rem.min(lanes);
            for j in 0..lanes {
                h_states.0[j * 8..(j + 1) * 8].copy_from_slice(&ctx.sha512_mid);
                lane_slices[j] = if j < step { &blks[pos + j] } else { &blks[pos] };
            }
            ops.compress_batch_tier(t, &mut h_states.0, &lane_slices, 1);
            for j in 0..step {
                store_sha512_trunc(&mut out[pos + j], &h_states.0[j * 8..(j + 1) * 8], n);
            }
            pos += step;
        } else {
            sha512_1blk_one(ctx, ops, &mut out[pos], &blks[pos]);
            pos += 1;
        }
    }
}

pub(super) fn sha256_t_l_one(
    ctx: &SlhDsaCtx,
    ops: &Sha256Ops,
    out: &mut [u8],
    adrs: &Adrs,
    input: &[u8],
) {
    const BLK: usize = 64;
    let n = ctx.p.n;
    let in_len = input.len();
    let head_in = BLK - SLHDSA_ADRSC_BYTES;
    let rem_after_first = in_len - head_in;
    let full_mid = rem_after_first >> 6;
    let tail_off = head_in + (full_mid << 6);
    let tail_len = in_len - tail_off;
    let ntail = if tail_len <= 55 { 1usize } else { 2usize };
    let total_bits = ((BLK + SLHDSA_ADRSC_BYTES + in_len) as u64) << 3;

    let mut h = ctx.sha256_mid;
    let mut scratch = [0u8; 2 * BLK];
    adrs.compress(&mut scratch[..SLHDSA_ADRSC_BYTES]);
    scratch[SLHDSA_ADRSC_BYTES..BLK].copy_from_slice(&input[..head_in]);
    ops.compress_blocks(&mut h, &scratch[..BLK]);
    if full_mid > 0 {
        ops.compress_blocks(&mut h, &input[head_in..head_in + full_mid * BLK]);
    }
    let tail_bytes = ntail * BLK;
    scratch[..tail_bytes].fill(0);
    if tail_len > 0 {
        scratch[..tail_len].copy_from_slice(&input[tail_off..]);
    }
    scratch[tail_len] = 0x80;
    scratch[tail_bytes - 8..tail_bytes].copy_from_slice(&total_bits.to_be_bytes());
    ops.compress_blocks(&mut h, &scratch[..tail_bytes]);
    store_sha256_trunc(out, &h, n);
}

pub(super) fn sha512_t_l_one(
    ctx: &SlhDsaCtx,
    ops: &Sha512Ops,
    out: &mut [u8],
    adrs: &Adrs,
    input: &[u8],
) {
    const BLK: usize = 128;
    let n = ctx.p.n;
    let in_len = input.len();
    let head_in = BLK - SLHDSA_ADRSC_BYTES;
    let rem_after_first = in_len - head_in;
    let full_mid = rem_after_first >> 7;
    let tail_off = head_in + (full_mid << 7);
    let tail_len = in_len - tail_off;
    let ntail = if tail_len <= 111 { 1usize } else { 2usize };
    let total_bits = ((BLK + SLHDSA_ADRSC_BYTES + in_len) as u64) << 3;

    let mut h = ctx.sha512_mid;
    let mut scratch = [0u8; 2 * BLK];
    adrs.compress(&mut scratch[..SLHDSA_ADRSC_BYTES]);
    scratch[SLHDSA_ADRSC_BYTES..BLK].copy_from_slice(&input[..head_in]);
    ops.compress_blocks(&mut h, &scratch[..BLK]);
    if full_mid > 0 {
        ops.compress_blocks(&mut h, &input[head_in..head_in + full_mid * BLK]);
    }
    let tail_bytes = ntail * BLK;
    scratch[..tail_bytes].fill(0);
    if tail_len > 0 {
        scratch[..tail_len].copy_from_slice(&input[tail_off..]);
    }
    scratch[tail_len] = 0x80;
    scratch[tail_bytes - 8..tail_bytes].copy_from_slice(&total_bits.to_be_bytes());
    ops.compress_blocks(&mut h, &scratch[..tail_bytes]);
    store_sha512_trunc(out, &h, n);
}

pub(super) fn sha256_t_l_batch(
    ctx: &SlhDsaCtx,
    ops: &Sha256Ops,
    out_flat: &mut [u8],
    adrs: &[Adrs],
    in_flat: &[u8],
    in_len: usize,
    count: usize,
) {
    let n = ctx.p.n;
    const BLK: usize = 64;
    let head_in = BLK - SLHDSA_ADRSC_BYTES;
    let rem_after_first = in_len - head_in;
    let full_mid = rem_after_first >> 6;
    let tail_off = head_in + (full_mid << 6);
    let tail_len = in_len - tail_off;
    let ntail = if tail_len <= 55 { 1usize } else { 2usize };
    let total_bits = ((BLK + SLHDSA_ADRSC_BYTES + in_len) as u64) << 3;

    #[repr(C, align(64))]
    struct AlignedScratch([[u8; 2 * BLK]; 16]);
    let mut h_states = AlignedSha256H([0u32; 16 * 8]);
    let mut scratch = AlignedScratch([[0u8; 2 * BLK]; 16]);

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let tier = ops.batch.iter().flatten().find(|t| rem >= t.min_count);
        if let Some(t) = tier {
            let lanes = t.lanes;
            let step = rem.min(lanes);
            for j in 0..lanes {
                h_states.0[j * 8..(j + 1) * 8].copy_from_slice(&ctx.sha256_mid);
                if j < step {
                    let src = &in_flat[(pos + j) * in_len..(pos + j + 1) * in_len];
                    adrs[pos + j].compress(&mut scratch.0[j][..SLHDSA_ADRSC_BYTES]);
                    scratch.0[j][SLHDSA_ADRSC_BYTES..BLK].copy_from_slice(&src[..head_in]);
                }
            }
            let first_slices: [&[u8]; 16] = core::array::from_fn(|j| {
                if j < step {
                    &scratch.0[j][..]
                } else {
                    &scratch.0[0][..]
                }
            });
            ops.compress_batch_tier(t, &mut h_states.0, &first_slices, 1);

            if full_mid > 0 {
                let mid_slices: [&[u8]; 16] = core::array::from_fn(|j| {
                    if j < lanes {
                        let idx = if j < step { pos + j } else { pos };
                        &in_flat[idx * in_len + head_in..]
                    } else {
                        &ZERO_BLK[..]
                    }
                });
                ops.compress_batch_tier(t, &mut h_states.0, &mid_slices, full_mid);
            }

            let tail_bytes = ntail * BLK;
            for j in 0..step {
                scratch.0[j][..tail_bytes].fill(0);
                if tail_len > 0 {
                    let src = &in_flat[(pos + j) * in_len + tail_off..(pos + j + 1) * in_len];
                    scratch.0[j][..tail_len].copy_from_slice(src);
                }
                scratch.0[j][tail_len] = 0x80;
                scratch.0[j][tail_bytes - 8..tail_bytes].copy_from_slice(&total_bits.to_be_bytes());
            }
            let tail_slices: [&[u8]; 16] = core::array::from_fn(|j| {
                if j < step {
                    &scratch.0[j][..]
                } else {
                    &ZERO_BLK[..]
                }
            });
            ops.compress_batch_tier(t, &mut h_states.0, &tail_slices, ntail);

            for j in 0..step {
                store_sha256_trunc(
                    &mut out_flat[(pos + j) * n..(pos + j + 1) * n],
                    &h_states.0[j * 8..(j + 1) * 8],
                    n,
                );
            }
            pos += step;
        } else {
            sha256_t_l_one(
                ctx,
                ops,
                &mut out_flat[pos * n..(pos + 1) * n],
                &adrs[pos],
                &in_flat[pos * in_len..(pos + 1) * in_len],
            );
            pos += 1;
        }
    }
}

pub(super) fn sha512_t_l_batch(
    ctx: &SlhDsaCtx,
    ops: &Sha512Ops,
    out_flat: &mut [u8],
    adrs: &[Adrs],
    in_flat: &[u8],
    in_len: usize,
    count: usize,
) {
    let n = ctx.p.n;
    const BLK: usize = 128;
    let head_in = BLK - SLHDSA_ADRSC_BYTES;
    let rem_after_first = in_len - head_in;
    let full_mid = rem_after_first >> 7;
    let tail_off = head_in + (full_mid << 7);
    let tail_len = in_len - tail_off;
    let ntail = if tail_len <= 111 { 1usize } else { 2usize };
    let total_bits = ((BLK + SLHDSA_ADRSC_BYTES + in_len) as u64) << 3;

    #[repr(C, align(64))]
    struct AlignedScratch([[u8; 2 * BLK]; 8]);
    let mut h_states = AlignedSha512H([0u64; 8 * 8]);
    let mut scratch = AlignedScratch([[0u8; 2 * BLK]; 8]);

    let mut pos = 0usize;
    while pos < count {
        let rem = count - pos;
        let tier = ops.batch.iter().flatten().find(|t| rem >= t.min_count);
        if let Some(t) = tier {
            let lanes = t.lanes;
            let step = rem.min(lanes);
            for j in 0..lanes {
                h_states.0[j * 8..(j + 1) * 8].copy_from_slice(&ctx.sha512_mid);
                if j < step {
                    let src = &in_flat[(pos + j) * in_len..(pos + j + 1) * in_len];
                    adrs[pos + j].compress(&mut scratch.0[j][..SLHDSA_ADRSC_BYTES]);
                    scratch.0[j][SLHDSA_ADRSC_BYTES..BLK].copy_from_slice(&src[..head_in]);
                }
            }
            let first_slices: [&[u8]; 8] = core::array::from_fn(|j| {
                if j < step {
                    &scratch.0[j][..]
                } else {
                    &scratch.0[0][..]
                }
            });
            ops.compress_batch_tier(t, &mut h_states.0, &first_slices, 1);

            if full_mid > 0 {
                let mid_slices: [&[u8]; 8] = core::array::from_fn(|j| {
                    if j < lanes {
                        let idx = if j < step { pos + j } else { pos };
                        &in_flat[idx * in_len + head_in..]
                    } else {
                        &ZERO_BLK[..]
                    }
                });
                ops.compress_batch_tier(t, &mut h_states.0, &mid_slices, full_mid);
            }

            let tail_bytes = ntail * BLK;
            for j in 0..step {
                scratch.0[j][..tail_bytes].fill(0);
                if tail_len > 0 {
                    let src = &in_flat[(pos + j) * in_len + tail_off..(pos + j + 1) * in_len];
                    scratch.0[j][..tail_len].copy_from_slice(src);
                }
                scratch.0[j][tail_len] = 0x80;
                scratch.0[j][tail_bytes - 8..tail_bytes].copy_from_slice(&total_bits.to_be_bytes());
            }
            let tail_slices: [&[u8]; 8] = core::array::from_fn(|j| {
                if j < step {
                    &scratch.0[j][..]
                } else {
                    &ZERO_BLK[..]
                }
            });
            ops.compress_batch_tier(t, &mut h_states.0, &tail_slices, ntail);

            for j in 0..step {
                store_sha512_trunc(
                    &mut out_flat[(pos + j) * n..(pos + j + 1) * n],
                    &h_states.0[j * 8..(j + 1) * 8],
                    n,
                );
            }
            pos += step;
        } else {
            sha512_t_l_one(
                ctx,
                ops,
                &mut out_flat[pos * n..(pos + 1) * n],
                &adrs[pos],
                &in_flat[pos * in_len..(pos + 1) * in_len],
            );
            pos += 1;
        }
    }
}

pub(super) fn sha2_wots_gen_chains(
    ctx: &SlhDsaCtx,
    ops: &Sha256Ops,
    spec: &WotsGenSpec<'_>,
    out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    let n = ctx.p.n;
    let total_bits = ((64 + SLHDSA_ADRSC_BYTES + n) as u64) << 3;
    let mut blks = [[0u8; 64]; SLHDSA_MAX_LANES];
    let mut h_states = AlignedSha256H([0u32; 16 * 8]);

    let mut adrs = Adrs::zero();
    adrs.set_layer(spec.layer);
    adrs.set_tree(spec.tree);
    adrs.set_type_and_clear(ADRS_WOTS_PRF);
    for i in 0..count {
        adrs.set_keypair(spec.kp[i]);
        adrs.set_chain(spec.chain[i]);
        adrs.set_hash(0);
        adrs.compress(&mut blks[i][..SLHDSA_ADRSC_BYTES]);
        blks[i][SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n].copy_from_slice(&ctx.sk_seed[..n]);
        blks[i][SLHDSA_ADRSC_BYTES + n] = 0x80;
        blks[i][56..64].copy_from_slice(&total_bits.to_be_bytes());
    }
    sha256_1blk_batch_with_state(ctx, ops, &mut h_states, out, &blks, count);

    // Only byte 9 (type), bytes 18..22 (hash), and bytes 22..22+n (payload) change.
    for blk in &mut blks[..count] {
        blk[9] = ADRS_WOTS_HASH as u8;
    }
    for h in 0..(SLHDSA_W - 1) {
        let h_be = h.to_be_bytes();
        for i in 0..count {
            blks[i][18..22].copy_from_slice(&h_be);
            blks[i][SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n].copy_from_slice(&out[i][..n]);
        }
        sha256_1blk_batch_with_state(ctx, ops, &mut h_states, out, &blks, count);
    }

    for blk in &mut blks[..count] {
        zeroize(blk);
    }
    zeroize_words(&mut h_states.0);
}

pub(super) fn sha2_wots_chain_var(
    ctx: &SlhDsaCtx,
    ops: &Sha256Ops,
    spec: &WotsChainVarSpec<'_>,
    in_out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    let n = ctx.p.n;
    let total_bits = ((64 + SLHDSA_ADRSC_BYTES + n) as u64) << 3;
    let lanes = ctx.f_lanes.clamp(1, 16);
    let mut blks = [[0u8; 64]; 16];
    let mut tmp = [[0u8; SLHDSA_MAX_N]; 16];
    let mut h_states = AlignedSha256H([0u32; 16 * 8]);

    for blk in &mut blks[..lanes] {
        blk[SLHDSA_ADRSC_BYTES + n] = 0x80;
        blk[56..64].copy_from_slice(&total_bits.to_be_bytes());
    }

    let mut base_adrs = Adrs::zero();
    base_adrs.set_layer(spec.layer);
    base_adrs.set_tree(spec.tree);
    base_adrs.set_type_and_clear(match spec.init {
        WotsChainInit::FromPrf => ADRS_WOTS_PRF,
        WotsChainInit::FromInput => ADRS_WOTS_HASH,
    });
    base_adrs.set_keypair(spec.kp);

    let mut pos = 0usize;
    while pos < count {
        let step = (count - pos).min(lanes);
        let mut max_steps = 0u32;
        for j in 0..step {
            max_steps = max_steps.max(spec.steps[pos + j]);
        }

        match spec.init {
            WotsChainInit::FromPrf => {
                for j in 0..step {
                    base_adrs.set_chain(spec.chain[pos + j]);
                    base_adrs.set_hash(0);
                    base_adrs.compress(&mut blks[j][..SLHDSA_ADRSC_BYTES]);
                    blks[j][SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n]
                        .copy_from_slice(&ctx.sk_seed[..n]);
                }
                sha256_1blk_batch_with_state(
                    ctx,
                    ops,
                    &mut h_states,
                    &mut in_out[pos..pos + step],
                    &blks,
                    step,
                );
                for blk in &mut blks[..step] {
                    blk[9] = ADRS_WOTS_HASH as u8;
                }
            }
            WotsChainInit::FromInput => {
                for j in 0..step {
                    base_adrs.set_chain(spec.chain[pos + j]);
                    base_adrs.set_hash(0);
                    base_adrs.compress(&mut blks[j][..SLHDSA_ADRSC_BYTES]);
                }
            }
        }

        for s in 0..max_steps {
            for j in 0..step {
                let h_i = spec.start[pos + j] + s;
                blks[j][18..22].copy_from_slice(&h_i.to_be_bytes());
                blks[j][SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n]
                    .copy_from_slice(&in_out[pos + j][..n]);
            }
            sha256_1blk_batch_with_state(ctx, ops, &mut h_states, &mut tmp[..step], &blks, step);
            for j in 0..step {
                if s < spec.steps[pos + j] {
                    in_out[pos + j][..n].copy_from_slice(&tmp[j][..n]);
                }
            }
        }
        pos += step;
    }

    if spec.init == WotsChainInit::FromPrf {
        for blk in &mut blks[..lanes] {
            zeroize(blk);
        }
        for t in &mut tmp[..lanes] {
            zeroize(t);
        }
        zeroize_words(&mut h_states.0);
    }
}

pub(super) fn sha2_fors_gen_leaves(
    ctx: &SlhDsaCtx,
    ops: &Sha256Ops,
    spec: ForsLeavesSpec,
    mut sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    let n = ctx.p.n;
    let total_bits = ((64 + SLHDSA_ADRSC_BYTES + n) as u64) << 3;
    let mut blks = [[0u8; 64]; SLHDSA_MAX_LANES];
    let mut h_states = AlignedSha256H([0u32; 16 * 8]);

    let mut adrs = Adrs::zero();
    adrs.set_layer(0);
    adrs.set_tree(spec.idx_tree);
    adrs.set_type_and_clear(ADRS_FORS_PRF);
    adrs.set_keypair(spec.idx_leaf);

    for (i, blk) in blks[..count].iter_mut().enumerate() {
        adrs.set_tree_index(spec.start_leaf + i as u32);
        adrs.compress(&mut blk[..SLHDSA_ADRSC_BYTES]);
        blk[SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n].copy_from_slice(&ctx.sk_seed[..n]);
        blk[SLHDSA_ADRSC_BYTES + n] = 0x80;
        blk[56..64].copy_from_slice(&total_bits.to_be_bytes());
    }
    sha256_1blk_batch_with_state(ctx, ops, &mut h_states, leaves_out, &blks, count);

    if let Some(ref mut sk_dst) = sk_out
        && spec.target_leaf >= spec.start_leaf
        && spec.target_leaf < spec.start_leaf + count as u32
    {
        let idx = (spec.target_leaf - spec.start_leaf) as usize;
        sk_dst[..n].copy_from_slice(&leaves_out[idx][..n]);
    }

    for i in 0..count {
        blks[i][9] = ADRS_FORS_TREE as u8;
        blks[i][SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n].copy_from_slice(&leaves_out[i][..n]);
    }
    sha256_1blk_batch_with_state(ctx, ops, &mut h_states, leaves_out, &blks, count);

    for blk in &mut blks[..count] {
        zeroize(blk);
    }
    zeroize_words(&mut h_states.0);
}
