//! Batched SHAKE polynomial sampling and lane-piggybacked serial hashing for ML-KEM and ML-DSA.

use crate::arch::{self, KeccakBatchBuf, KeccakOps};
use crate::ct::{zeroize, zeroize_words};
use crate::error::Error;
use crate::keccak::{SHA3_256_RATE, SHA3_512_RATE, SHAKE_DOMAIN_SEP, SHAKE128_RATE, SHAKE256_RATE};
use crate::ws::{PublicArena, SecretArena};
use crate::{load_le64, store_le64};

pub(crate) const KECCAK_SAMPLE_COEFFS: usize = 256;
const MAX_LANES: usize = 8;
const MAX_PIGGYBACK: usize = 2;
const SEED_MAX: usize = 66;
// ML-DSA ExpandA draws 5 SHAKE128 blocks = 840 bytes on the initial pass.
const MAX_FIRST: usize = 5 * SHAKE128_RATE;

#[derive(Clone, Copy)]
pub(crate) struct SampleItem {
    pub(crate) suffix: u16,
    pub(crate) first_len: u16,
}

pub(crate) struct SampleJob<'a> {
    pub(crate) rate: usize,
    pub(crate) refill_len: usize,
    pub(crate) prefix: &'a [u8],
    pub(crate) suffix_len: usize,
    pub(crate) items: &'a [SampleItem],
}

pub(crate) struct PiggybackHash<'a> {
    pub(crate) prefix: &'a [u8],
    pub(crate) input: &'a [u8],
    pub(crate) out: &'a mut [u8],
    pub(crate) domain_sep: u8,
}

struct PiggybackState<'a, 'b> {
    hashes: &'a mut [PiggybackHash<'b>],
    done: &'a mut [usize],
    full: &'a [usize],
    secret: bool,
}

#[derive(Clone, Copy)]
enum LaneSlot {
    Virgin,
    IdleDirty,
    Active { item: usize, off: usize },
}

#[inline]
fn div_rate(len: usize, rate: usize) -> usize {
    match rate {
        SHAKE128_RATE => len / SHAKE128_RATE,
        SHA3_256_RATE => len / SHA3_256_RATE,
        _ => len / SHA3_512_RATE,
    }
}

#[inline]
fn div_ceil_small(n: usize, d: usize) -> usize {
    match d {
        0 | 1 => n,
        2 => n.div_ceil(2),
        3 => n.div_ceil(3),
        4 => n.div_ceil(4),
        5 => n.div_ceil(5),
        6 => n.div_ceil(6),
        7 => n.div_ceil(7),
        8 => n.div_ceil(8),
        _ => {
            let mut q = 0usize;
            let mut rem = n;
            while rem > 0 {
                rem = rem.saturating_sub(d);
                q += 1;
            }
            q
        }
    }
}

#[inline]
fn batch_lane_zero(buf: &mut KeccakBatchBuf, lane: usize) {
    let lanes = buf.lanes;
    for w in 0..25 {
        buf.words[batch_slot_index(lanes, w, lane)] = 0;
    }
}

#[inline]
fn batch_lane_xor(buf: &mut KeccakBatchBuf, lane: usize, words: &[u64]) {
    let lanes = buf.lanes;
    for (w, &val) in words.iter().enumerate() {
        buf.words[batch_slot_index(lanes, w, lane)] ^= val;
    }
}

#[inline]
fn batch_lane_xor_word(buf: &mut KeccakBatchBuf, lane: usize, word_idx: usize, val: u64) {
    let idx = batch_slot_index(buf.lanes, word_idx, lane);
    buf.words[idx] ^= val;
}

#[inline]
fn batch_lane_get(buf: &KeccakBatchBuf, lane: usize, out: &mut [u8]) {
    let lanes = buf.lanes;
    let full = out.len() / 8;
    for w in 0..full {
        let idx = batch_slot_index(lanes, w, lane);
        store_le64(&mut out[w * 8..], buf.words[idx]);
    }
    let rem = out.len() & 7;
    if rem > 0 {
        let idx = batch_slot_index(lanes, full, lane);
        let bytes = buf.words[idx].to_le_bytes();
        out[full * 8..].copy_from_slice(&bytes[..rem]);
    }
}

#[inline]
fn batch_lane_extract_words(buf: &KeccakBatchBuf, lane: usize, out: &mut [u64; 25]) {
    let lanes = buf.lanes;
    for (w, dst) in out.iter_mut().enumerate() {
        *dst = buf.words[batch_slot_index(lanes, w, lane)];
    }
}

#[inline]
fn fill_seed(dst: &mut [u8], job: &SampleJob<'_>, index: usize) {
    let plen = job.prefix.len();
    dst[..plen].copy_from_slice(job.prefix);
    let suf_bytes = job.items[index].suffix.to_le_bytes();
    dst[plen..plen + job.suffix_len].copy_from_slice(&suf_bytes[..job.suffix_len]);
}

#[inline]
fn fill_padded_seed_words(words: &mut [u64; 9], job: &SampleJob<'_>, index: usize) -> usize {
    let pref_words = job.prefix.len() / 8;
    for (i, slot) in words[..pref_words].iter_mut().enumerate() {
        *slot = load_le64(&job.prefix[i * 8..]);
    }
    let suf = job.items[index].suffix;
    words[pref_words] = if job.suffix_len == 1 {
        u64::from(suf & 0xff) | (u64::from(SHAKE_DOMAIN_SEP) << 8)
    } else {
        u64::from(suf) | (u64::from(SHAKE_DOMAIN_SEP) << 16)
    };
    pref_words + 1
}

fn absorb_seed_into_lane(
    buf: &mut KeccakBatchBuf,
    lane: usize,
    job: &SampleJob<'_>,
    index: usize,
    secret: bool,
) {
    let mut words = [0u64; 9];
    let nwords = fill_padded_seed_words(&mut words, job, index);
    batch_lane_xor(buf, lane, &words[..nwords]);
    batch_lane_xor_word(buf, lane, job.rate / 8 - 1, 0x8000_0000_0000_0000);
    if secret {
        zeroize_words(&mut words[..nwords]);
    }
}

fn piggyback_block_words(
    words: &mut [u64; 17],
    h: &PiggybackHash<'_>,
    blk_idx: usize,
    full_blocks: usize,
    secret: bool,
) {
    const RATE: usize = SHA3_256_RATE;
    let start = blk_idx * RATE;
    if blk_idx < full_blocks && start >= h.prefix.len() {
        let src = &h.input[start - h.prefix.len()..];
        for (i, slot) in words.iter_mut().enumerate() {
            *slot = load_le64(&src[i * 8..]);
        }
        return;
    }

    let mut blk = [0u8; RATE];
    let total = h.prefix.len() + h.input.len();
    let take = if blk_idx < full_blocks {
        RATE
    } else {
        total - start
    };

    if start < h.prefix.len() {
        let n1 = (h.prefix.len() - start).min(take);
        blk[..n1].copy_from_slice(&h.prefix[start..start + n1]);
        if take > n1 {
            blk[n1..take].copy_from_slice(&h.input[..take - n1]);
        }
    } else if take > 0 {
        let off = start - h.prefix.len();
        blk[..take].copy_from_slice(&h.input[off..off + take]);
    }

    if blk_idx == full_blocks {
        blk[take] ^= h.domain_sep;
        blk[RATE - 1] ^= 0x80;
    }

    for (i, slot) in words.iter_mut().enumerate() {
        *slot = load_le64(&blk[i * 8..]);
    }
    if secret {
        zeroize(&mut blk);
    }
}

fn piggyback_finish_1way(
    ops: &KeccakOps,
    state: &mut [u64; 25],
    h: &mut PiggybackHash<'_>,
    mut blk_idx: usize,
    full_blocks: usize,
    secret: bool,
) {
    let mut words = [0u64; 17];
    if let Some(absorb_fn) = ops.absorb_blocks
        && blk_idx < full_blocks
    {
        if blk_idx == 0 && !h.prefix.is_empty() {
            piggyback_block_words(&mut words, h, 0, full_blocks, secret);
            for (s, &w) in state[..17].iter_mut().zip(&words) {
                *s ^= w;
            }
            (ops.permute_1way)(state);
            blk_idx = 1;
        }
        if blk_idx < full_blocks && blk_idx * SHA3_256_RATE >= h.prefix.len() {
            let contig = full_blocks - blk_idx;
            let off = blk_idx * SHA3_256_RATE - h.prefix.len();
            absorb_fn(
                state,
                SHA3_256_RATE,
                &h.input[off..off + contig * SHA3_256_RATE],
                contig,
            );
            blk_idx = full_blocks;
        }
    }
    while blk_idx <= full_blocks {
        piggyback_block_words(&mut words, h, blk_idx, full_blocks, secret);
        for (s, &w) in state[..17].iter_mut().zip(&words) {
            *s ^= w;
        }
        (ops.permute_1way)(state);
        blk_idx += 1;
    }
    if secret {
        zeroize_words(&mut words);
    }

    let full_out = h.out.len() / 8;
    for i in 0..full_out {
        store_le64(&mut h.out[i * 8..], state[i]);
    }
    let rem_out = h.out.len() & 7;
    if rem_out > 0 {
        let bytes = state[full_out].to_le_bytes();
        h.out[full_out * 8..].copy_from_slice(&bytes[..rem_out]);
    }
}

fn piggyback_step(
    ops: &KeccakOps,
    st: &mut KeccakBatchBuf,
    pb: &mut PiggybackState<'_, '_>,
    base_lane: usize,
) -> usize {
    let mut words = [0u64; 17];
    for (hi, h) in pb.hashes.iter().enumerate() {
        if pb.done[hi] <= pb.full[hi] {
            piggyback_block_words(&mut words, h, pb.done[hi], pb.full[hi], pb.secret);
            batch_lane_xor(st, base_lane + hi, &words);
        }
    }
    if pb.secret {
        zeroize_words(&mut words);
    }

    (ops.batch_permute)(st);

    let mut active = 0usize;
    for (hi, h) in pb.hashes.iter_mut().enumerate() {
        if pb.done[hi] <= pb.full[hi] {
            pb.done[hi] += 1;
            if pb.done[hi] > pb.full[hi] {
                batch_lane_get(st, base_lane + hi, h.out);
            } else {
                active += 1;
            }
        }
    }
    active
}

fn finish_remaining_piggybacks(
    ops: &KeccakOps,
    st: &KeccakBatchBuf,
    pb: &mut PiggybackState<'_, '_>,
    base_lane: usize,
) {
    for (hi, h) in pb.hashes.iter_mut().enumerate() {
        if pb.done[hi] <= pb.full[hi] {
            let mut s1 = [0u64; 25];
            batch_lane_extract_words(st, base_lane + hi, &mut s1);
            piggyback_finish_1way(ops, &mut s1, h, pb.done[hi], pb.full[hi], pb.secret);
            if pb.secret {
                zeroize_words(&mut s1);
            }
            pb.done[hi] = pb.full[hi] + 1;
        }
    }
}

#[inline]
fn squeeze_lanes_from_batch(
    ops: &KeccakOps,
    st: &KeccakBatchBuf,
    bufs: &mut [u8],
    stride: usize,
    batch: usize,
    off: usize,
    take: usize,
) {
    debug_assert!(stride > 0);
    if let Some(store_x8) = ops.batch_store_x8
        && st.lanes == 8
    {
        let mut rest = bufs;
        let mut slices: [&mut [u8]; 8] = core::array::from_fn(|_| {
            let cur = core::mem::take(&mut rest);
            let (head, tail) = cur.split_at_mut(stride);
            rest = tail;
            head
        });
        store_x8(st, &mut slices, off, take);
    } else {
        for j in 0..batch {
            let base = j * stride + off;
            batch_lane_get(st, j, &mut bufs[base..base + take]);
        }
    }
}

#[inline]
fn squeeze_refill_lanes(
    ops: &KeccakOps,
    st: &KeccakBatchBuf,
    bufs: &mut [u8],
    stride: usize,
    have: &[usize],
    take: usize,
) {
    if let Some(store_x8) = ops.batch_store_x8
        && st.lanes == 8
    {
        let mut rest = bufs;
        let mut slices: [&mut [u8]; 8] = core::array::from_fn(|_| {
            let cur = core::mem::take(&mut rest);
            let (head, tail) = cur.split_at_mut(stride);
            rest = tail;
            head
        });
        store_x8(st, &mut slices, 0, take);
    } else {
        for (j, &count) in have.iter().enumerate() {
            if count < KECCAK_SAMPLE_COEFFS {
                let base = j * stride;
                batch_lane_get(st, j, &mut bufs[base..base + take]);
            }
        }
    }
}

#[inline]
fn dispatch_batch_slices(
    bufs: &[u8],
    stride: usize,
    batch: usize,
    slice_len: usize,
    pos: usize,
    have: &mut [usize],
    consume: &mut impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) {
    let ptrs: [&[u8]; MAX_LANES] = core::array::from_fn(|j| {
        if j < batch {
            let base = j * stride;
            &bufs[base..base + slice_len]
        } else {
            &[][..]
        }
    });
    consume(pos, batch, &mut have[..batch], &ptrs[..batch], slice_len);
}

fn sample_one(
    ops: &'static KeccakOps,
    job: &SampleJob<'_>,
    index: usize,
    secret: bool,
    consume: &mut impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) {
    let first_len = usize::from(job.items[index].first_len);
    debug_assert!(first_len <= MAX_FIRST && job.refill_len <= first_len);
    let mut buf = [0u8; MAX_FIRST];
    let mut have = [0usize; 1];

    if job.refill_len == 0 {
        debug_assert_eq!(job.rate, SHAKE256_RATE);
        let seed_len = job.prefix.len() + job.suffix_len;
        let mut seed = [0u8; SEED_MAX];
        fill_seed(&mut seed, job, index);
        crate::keccak::oneshot_with_ops(
            ops,
            job.rate,
            SHAKE_DOMAIN_SEP,
            &seed[..seed_len],
            &mut buf[..first_len],
        );
        let slices: [&[u8]; 1] = [&buf[..first_len]];
        consume(index, 1, &mut have, &slices, first_len);
        if secret {
            zeroize(&mut seed[..seed_len]);
            zeroize(&mut buf[..first_len]);
        }
    } else {
        let mut state = [0u64; 25];
        let mut words = [0u64; 9];
        let nwords = fill_padded_seed_words(&mut words, job, index);
        state[..nwords].copy_from_slice(&words[..nwords]);
        if secret {
            zeroize_words(&mut words[..nwords]);
        }
        state[job.rate / 8 - 1] ^= 0x8000_0000_0000_0000;

        let mut len = first_len;
        while have[0] < KECCAK_SAMPLE_COEFFS {
            let mut off = 0usize;
            while off < len {
                (ops.permute_1way)(&mut state);
                let take = (len - off).min(job.rate);
                let fw = take / 8;
                for i in 0..fw {
                    store_le64(&mut buf[off + i * 8..], state[i]);
                }
                let tr = take & 7;
                if tr > 0 {
                    let bytes = state[fw].to_le_bytes();
                    buf[off + fw * 8..off + take].copy_from_slice(&bytes[..tr]);
                }
                off += take;
            }
            let slices: [&[u8]; 1] = [&buf[..len]];
            consume(index, 1, &mut have, &slices, len);
            len = job.refill_len;
        }
        if secret {
            zeroize_words(&mut state);
            zeroize(&mut buf[..first_len]);
        }
    }
}

fn sample_lanes(
    ops: &KeccakOps,
    job: &SampleJob<'_>,
    pos: usize,
    lanes: usize,
    arena: &mut PublicArena<'_>,
    secret: bool,
    consume: &mut impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> usize {
    let batch = (job.items.len() - pos).min(lanes);
    let mut first_len = 0usize;
    for item in &job.items[pos..pos + batch] {
        first_len = first_len.max(usize::from(item.first_len));
    }

    arena.sub_arena(|sub| {
        let Ok(st) = sub.alloc_zeroed::<KeccakBatchBuf>(64) else {
            return 0;
        };
        let Ok(bufs) = sub.alloc_aligned(lanes * first_len, 64) else {
            return 0;
        };
        st.lanes = lanes;
        for j in 0..batch {
            absorb_seed_into_lane(st, j, job, pos + j, secret);
        }

        let mut have = [0usize; MAX_LANES];
        if job.refill_len == 0 {
            let mut off = 0usize;
            while off < first_len {
                (ops.batch_permute)(st);
                let take = (first_len - off).min(job.rate);
                squeeze_lanes_from_batch(ops, st, bufs, first_len, batch, off, take);
                off += take;
            }
            dispatch_batch_slices(bufs, first_len, batch, first_len, pos, &mut have, consume);
        } else {
            let nblocks = div_rate(first_len, job.rate);
            for b in 0..nblocks {
                (ops.batch_permute)(st);
                squeeze_lanes_from_batch(ops, st, bufs, first_len, batch, b * job.rate, job.rate);
            }
            dispatch_batch_slices(bufs, first_len, batch, first_len, pos, &mut have, consume);
            while have[..batch].iter().any(|&h| h < KECCAK_SAMPLE_COEFFS) {
                (ops.batch_permute)(st);
                squeeze_refill_lanes(ops, st, bufs, first_len, &have[..batch], job.refill_len);
                dispatch_batch_slices(
                    bufs,
                    first_len,
                    batch,
                    job.refill_len,
                    pos,
                    &mut have,
                    consume,
                );
            }
        }
        batch
    })
}

fn sample_tail(
    ops: &'static KeccakOps,
    job: &SampleJob<'_>,
    mut pos: usize,
    mut arena: Option<&mut PublicArena<'_>>,
    secret: bool,
    consume: &mut impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) {
    while pos < job.items.len() {
        let lanes = batch_lanes_for(ops, job.items.len() - pos);
        let done = if lanes > 1
            && let Some(a) = arena.as_deref_mut()
        {
            sample_lanes(ops, job, pos, lanes, a, secret, consume)
        } else {
            0
        };
        if done == 0 {
            sample_one(ops, job, pos, secret, consume);
            pos += 1;
        } else {
            pos += done;
        }
    }
}

fn sample_fixed_sched(
    ops: &KeccakOps,
    job: &SampleJob<'_>,
    start_pos: usize,
    pb: &mut PiggybackState<'_, '_>,
    lanes: usize,
    arena: &mut PublicArena<'_>,
    consume: &mut impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> usize {
    let nhashes = pb.hashes.len();
    let n_sample = lanes - nhashes;
    let first0 = usize::from(job.items[start_pos].first_len);
    let mut max_first = first0;
    let mut uniform = true;
    for item in &job.items[start_pos + 1..] {
        let fl = usize::from(item.first_len);
        max_first = max_first.max(fl);
        if fl != first0 {
            uniform = false;
        }
    }

    let use_bulk = uniform && ops.batch_store_x8.is_some() && lanes == 8;
    let buf_slots = if use_bulk { lanes } else { n_sample };

    arena.sub_arena(|sub| {
        let Ok(st) = sub.alloc_zeroed::<KeccakBatchBuf>(64) else {
            return 0;
        };
        let Ok(bufs) = sub.alloc_aligned(buf_slots * max_first, 64) else {
            return 0;
        };
        st.lanes = lanes;

        let mut slots = [LaneSlot::Virgin; MAX_LANES];
        let mut next_item = start_pos;

        loop {
            let mut busy = 0usize;
            for (j, slot) in slots[..n_sample].iter_mut().enumerate() {
                if !matches!(*slot, LaneSlot::Active { .. }) && next_item < job.items.len() {
                    if matches!(*slot, LaneSlot::IdleDirty) {
                        batch_lane_zero(st, j);
                    }
                    absorb_seed_into_lane(st, j, job, next_item, pb.secret);
                    *slot = LaneSlot::Active {
                        item: next_item,
                        off: 0,
                    };
                    next_item += 1;
                }
                if matches!(*slot, LaneSlot::Active { .. }) {
                    busy += 1;
                }
            }
            if busy == 0 {
                break;
            }

            let _ = piggyback_step(ops, st, pb, n_sample);

            if use_bulk {
                // Uniform `first_len` keeps every active lane at the same byte offset.
                let off0 = slots[..n_sample]
                    .iter()
                    .find_map(|s| match *s {
                        LaneSlot::Active { off, .. } => Some(off),
                        _ => None,
                    })
                    .expect("invariant: busy > 0 implies an active lane");
                let take = (max_first - off0).min(job.rate);
                squeeze_lanes_from_batch(ops, st, bufs, max_first, n_sample, off0, take);
                for (j, slot) in slots[..n_sample].iter_mut().enumerate() {
                    let LaneSlot::Active { item, off } = *slot else {
                        continue;
                    };
                    let new_off = off + take;
                    if new_off >= max_first {
                        let mut dummy = [0usize; 1];
                        let s: [&[u8]; 1] = [&bufs[j * max_first..(j + 1) * max_first]];
                        consume(item, 1, &mut dummy, &s, max_first);
                        *slot = LaneSlot::IdleDirty;
                    } else {
                        *slot = LaneSlot::Active { item, off: new_off };
                    }
                }
            } else {
                for (j, slot) in slots[..n_sample].iter_mut().enumerate() {
                    let LaneSlot::Active { item, off } = *slot else {
                        continue;
                    };
                    let target = usize::from(job.items[item].first_len);
                    let take = (target - off).min(job.rate);
                    let base = j * max_first;
                    batch_lane_get(st, j, &mut bufs[base + off..base + off + take]);
                    let new_off = off + take;
                    if new_off >= target {
                        let mut dummy = [0usize; 1];
                        let s: [&[u8]; 1] = [&bufs[base..base + target]];
                        consume(item, 1, &mut dummy, &s, target);
                        *slot = LaneSlot::IdleDirty;
                    } else {
                        *slot = LaneSlot::Active { item, off: new_off };
                    }
                }
            }
        }

        finish_remaining_piggybacks(ops, st, pb, n_sample);
        job.items.len() - start_pos
    })
}

fn sample_rej_piggyback(
    ops: &KeccakOps,
    job: &SampleJob<'_>,
    pb: &mut PiggybackState<'_, '_>,
    lanes: usize,
    arena: &mut PublicArena<'_>,
    consume: &mut impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> usize {
    let nhashes = pb.hashes.len();
    let n_sample = lanes - nhashes;
    let first_len = usize::from(job.items[0].first_len);
    let nblocks = div_rate(first_len, job.rate);

    arena.sub_arena(|sub| {
        let Ok(st) = sub.alloc_zeroed::<KeccakBatchBuf>(64) else {
            return 0;
        };
        let Ok(bufs) = sub.alloc_aligned(lanes * first_len, 64) else {
            return 0;
        };
        st.lanes = lanes;

        let mut pos = 0usize;
        let mut active = nhashes;

        while active > 0 && pos < job.items.len() {
            let batch = (job.items.len() - pos).min(n_sample);
            for j in 0..batch {
                if pos > 0 {
                    batch_lane_zero(st, j);
                }
                absorb_seed_into_lane(st, j, job, pos + j, pb.secret);
            }

            for b in 0..nblocks {
                active = piggyback_step(ops, st, pb, n_sample);
                squeeze_lanes_from_batch(ops, st, bufs, first_len, batch, b * job.rate, job.rate);
            }

            let mut have = [0usize; MAX_LANES];
            dispatch_batch_slices(bufs, first_len, batch, first_len, pos, &mut have, consume);
            while have[..batch].iter().any(|&h| h < KECCAK_SAMPLE_COEFFS) {
                active = piggyback_step(ops, st, pb, n_sample);
                squeeze_refill_lanes(ops, st, bufs, first_len, &have[..batch], job.refill_len);
                dispatch_batch_slices(
                    bufs,
                    first_len,
                    batch,
                    job.refill_len,
                    pos,
                    &mut have,
                    consume,
                );
            }
            pos += batch;
        }

        finish_remaining_piggybacks(ops, st, pb, n_sample);
        pos
    })
}

#[inline]
pub(crate) fn batch_slot_index(lanes: usize, word_idx: usize, lane: usize) -> usize {
    debug_assert!(word_idx < 25 && lane < lanes);
    #[cfg(target_arch = "aarch64")]
    {
        if lane < 2 {
            word_idx * 2 + lane
        } else {
            50 + word_idx
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        word_idx * lanes + lane
    }
}

#[inline]
pub(crate) fn batch_lanes_for(ops: &KeccakOps, count: usize) -> usize {
    if count <= 1 {
        1
    } else if ops.max_batch_lanes == 8 {
        if count >= 5 { 8 } else { 4 }
    } else if ops.max_batch_lanes == 4 {
        4
    } else if count >= 3 {
        3
    } else {
        ops.min_batch_lanes
    }
}

/// Internal driver; secret callers must reach this only through `*_secret` with a [`SecretArena`].
fn keccak_sample_piggyback_impl(
    job: &SampleJob<'_>,
    hashes: &mut [PiggybackHash<'_>],
    mut arena: Option<&mut PublicArena<'_>>,
    secret: bool,
    mut consume: impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> Result<(), Error> {
    let ops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
    let nhashes = hashes.len();
    debug_assert!(nhashes <= MAX_PIGGYBACK);

    let mut h_full = [0usize; MAX_PIGGYBACK];
    let mut h_done = [0usize; MAX_PIGGYBACK];
    let mut max_h_blks = 0usize;
    for (hi, h) in hashes.iter().enumerate() {
        let total = h.prefix.len() + h.input.len();
        h_full[hi] = div_rate(total, SHA3_256_RATE);
        max_h_blks = max_h_blks.max(h_full[hi] + 1);
    }

    let mut pos = 0usize;
    if let Some(a) = arena.as_deref_mut()
        && !job.items.is_empty()
    {
        let mut lanes = batch_lanes_for(ops, job.items.len() + nhashes);
        if lanes == 8 {
            if nhashes > 0 {
                let item_blks =
                    div_rate(usize::from(job.items[0].first_len) + job.rate - 1, job.rate).max(1);
                let needed_batches = div_ceil_small(max_h_blks, item_blks).max(1);
                // Prefer x4 when x8 would finish sampling before the serial hash ends and x4 fits.
                let x4_cap = 4 - nhashes;
                if needed_batches > 1
                    && job.items.len() < needed_batches * (8 - nhashes)
                    && job.items.len() <= needed_batches * x4_cap
                {
                    lanes = 4;
                }
            } else if job.refill_len == 0 {
                let tot_blks: usize = job
                    .items
                    .iter()
                    .map(|it| div_rate(usize::from(it.first_len) + job.rate - 1, job.rate))
                    .sum();
                if tot_blks <= 8 {
                    lanes = 4;
                }
            }
        }

        if lanes > nhashes && lanes > 1 {
            let mut pb = PiggybackState {
                hashes,
                done: &mut h_done,
                full: &h_full,
                secret,
            };
            if job.refill_len == 0 {
                let n_sample = lanes - nhashes;
                if nhashes > 0 && job.items.len() > lanes {
                    let item_blks =
                        div_rate(usize::from(job.items[0].first_len) + job.rate - 1, job.rate);
                    let plain_batches = div_ceil_small(job.items.len(), lanes);
                    if item_blks >= 2 && job.items.len() > plain_batches * n_sample {
                        pos = sample_lanes(ops, job, 0, lanes, a, secret, &mut consume);
                    }
                }
                pos += sample_fixed_sched(ops, job, pos, &mut pb, lanes, a, &mut consume);
            } else if nhashes > 0 {
                pos = sample_rej_piggyback(ops, job, &mut pb, lanes, a, &mut consume);
            }
        }
    }

    for (hi, h) in hashes.iter_mut().enumerate() {
        if h_done[hi] <= h_full[hi] {
            let mut s1 = [0u64; 25];
            piggyback_finish_1way(ops, &mut s1, h, 0, h_full[hi], secret);
            if secret {
                zeroize_words(&mut s1);
            }
        }
    }

    sample_tail(ops, job, pos, arena, secret, &mut consume);
    Ok(())
}

fn keccak_sample_impl(
    job: &SampleJob<'_>,
    arena: Option<&mut PublicArena<'_>>,
    secret: bool,
    mut consume: impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> Result<(), Error> {
    let ops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
    if job.refill_len == 0 && job.items.len() > 1 {
        let first0 = job.items[0].first_len;
        if job.items[1..].iter().any(|it| it.first_len != first0) {
            return keccak_sample_piggyback_impl(job, &mut [], arena, secret, consume);
        }
    }
    sample_tail(ops, job, 0, arena, secret, &mut consume);
    Ok(())
}

/// Samples public `job` items while piggybacking up to 2 public rate-136 hashes into spare SIMD lanes.
pub(crate) fn keccak_sample_piggyback_public(
    job: &SampleJob<'_>,
    hashes: &mut [PiggybackHash<'_>],
    arena: Option<&mut PublicArena<'_>>,
    consume: impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> Result<(), Error> {
    keccak_sample_piggyback_impl(job, hashes, arena, false, consume)
}

/// Samples `job` with up to 2 piggybacked hashes when any input is secret; requires [`SecretArena`].
pub(crate) fn keccak_sample_piggyback_secret(
    job: &SampleJob<'_>,
    hashes: &mut [PiggybackHash<'_>],
    arena: Option<&mut SecretArena<'_>>,
    consume: impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> Result<(), Error> {
    keccak_sample_piggyback_impl(
        job,
        hashes,
        arena.map(SecretArena::as_public),
        true,
        consume,
    )
}

pub(crate) fn keccak_sample_public(
    job: &SampleJob<'_>,
    arena: Option<&mut PublicArena<'_>>,
    consume: impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> Result<(), Error> {
    keccak_sample_impl(job, arena, false, consume)
}

pub(crate) fn keccak_sample_secret(
    job: &SampleJob<'_>,
    arena: Option<&mut SecretArena<'_>>,
    consume: impl FnMut(usize, usize, &mut [usize], &[&[u8]], usize),
) -> Result<(), Error> {
    keccak_sample_impl(job, arena.map(SecretArena::as_public), true, consume)
}

pub(crate) fn hash_pair_136(
    out0: &mut [u8; 32],
    dom0: u8,
    in0: &[u8],
    out1: &mut [u8; 32],
    dom1: u8,
    prefix1: &[u8; 32],
    in1: &[u8],
) -> Result<(), Error> {
    let ops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
    if let Some(fast) = ops.hash_pair_136 {
        fast(out0, dom0, in0, out1, dom1, prefix1, in1);
        return Ok(());
    }

    let h0 = PiggybackHash {
        prefix: &[],
        input: in0,
        out: out0,
        domain_sep: dom0,
    };
    let h1 = PiggybackHash {
        prefix: prefix1,
        input: in1,
        out: out1,
        domain_sep: dom1,
    };
    let full0 = div_rate(in0.len(), SHA3_256_RATE);
    let full1 = div_rate(32 + in1.len(), SHA3_256_RATE);

    let mut st = KeccakBatchBuf {
        words: [0u64; 200],
        lanes: ops.min_batch_lanes,
    };
    let mut done = [0usize; 2];
    let full = [full0, full1];
    let mut hashes = [h0, h1];
    let mut pb = PiggybackState {
        hashes: &mut hashes,
        done: &mut done,
        full: &full,
        secret: true,
    };
    while pb.done[0] <= pb.full[0] || pb.done[1] <= pb.full[1] {
        let _ = piggyback_step(ops, &mut st, &mut pb, 0);
    }
    zeroize_words(&mut st.words);
    Ok(())
}
