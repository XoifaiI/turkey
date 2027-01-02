use crate::Error;
use crate::arch::{self, Blake3BlockFlags, Blake3Ops, DitGuard};
use crate::ct::{WipeOnErr, zeroize, zeroize_words};
use crate::par::{PAR_DEFAULT_MIN_BYTES, ParConfig, ParallelExecutor, par_map_mut};

use super::{
    BATCH_CHUNKS, BLAKE3_CHUNK_BYTES, BLAKE3_IV, BLAKE3_OUT_BYTES, Blake3, FLAG_CHUNK_END,
    FLAG_CHUNK_START, FLAG_PARENT, FLAG_ROOT, MAX_CHUNKS, MAX_DEPTH, is_secret_flags,
};

pub(super) struct Output {
    pub(super) input_cv: [u32; 8],
    pub(super) block: [u8; 64],
    pub(super) counter: u64,
    pub(super) block_len: u32,
    pub(super) flags: u32,
}

impl Drop for Output {
    #[inline]
    fn drop(&mut self) {
        if is_secret_flags(self.flags) {
            zeroize_words(&mut self.input_cv);
            zeroize(&mut self.block);
        }
    }
}

#[inline]
pub(super) fn load_key_words_into(key: &[u8; 32], dst: &mut [u32; 8]) {
    let chunks = key.as_chunks::<4>().0;
    for (slot, chunk) in dst.iter_mut().zip(chunks.iter()) {
        *slot = u32::from_le_bytes(*chunk);
    }
}

#[inline]
fn store_words_le(dst: &mut [u8], words: &[u32]) {
    for (slot, &word) in dst.as_chunks_mut::<4>().0.iter_mut().zip(words.iter()) {
        *slot = word.to_le_bytes();
    }
}

#[inline]
fn write_partial_words_le(dst: &mut [u8], words: &[u32]) {
    let full = dst.len() / 4;
    store_words_le(&mut dst[..full * 4], &words[..full]);
    let rem = dst.len() & 3;
    if rem > 0 {
        let word = words[full];
        for (i, slot) in dst[full * 4..].iter_mut().enumerate() {
            *slot = (word >> (i * 8)) as u8;
        }
    }
}

/// Largest power-of-two complete subtree starting at `counter` within `avail >= 1` chunks.
#[inline]
pub(super) fn subtree_size(counter: u64, avail: usize) -> usize {
    let mut count = 1usize;
    while count <= avail / 2 && u64::try_from(count).is_ok_and(|c| (counter & c) == 0) {
        count *= 2;
    }
    count
}

pub(super) fn reduce_subtree_cvs(
    ops: &Blake3Ops,
    cvs: &mut [[u32; 8]],
    mut count: usize,
    target: usize,
    key: &[u32; 8],
    flags: u32,
) {
    while count > target {
        count /= 2;
        ops.hash_parents_in_place(cvs, count, key, flags);
    }
}

pub(super) fn parent_cv_words(
    ops: &Blake3Ops,
    left: &[u32; 8],
    right: &[u32; 8],
    key: &[u32; 8],
    flags: u32,
) -> [u32; 8] {
    let mut blk = [0u8; 64];
    store_words_le(&mut blk[..32], left);
    store_words_le(&mut blk[32..], right);
    let mut out = [0u32; 16];
    ops.compress(&mut out, key, &blk, 0, 64, flags | FLAG_PARENT);
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&out[..8]);
    if is_secret_flags(flags) {
        zeroize(&mut blk);
        zeroize_words(&mut out);
    }
    cv
}

pub(super) fn output_cv(ops: &Blake3Ops, output: &Output) -> [u32; 8] {
    let mut words = [0u32; 16];
    ops.compress(
        &mut words,
        &output.input_cv,
        &output.block,
        output.counter,
        output.block_len,
        output.flags,
    );
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&words[..8]);
    if is_secret_flags(output.flags) {
        zeroize_words(&mut words);
    }
    cv
}

pub(super) fn make_parent_output(
    out: &mut Output,
    left: &[u32; 8],
    right: &[u32; 8],
    key: &[u32; 8],
    flags: u32,
) {
    out.input_cv = *key;
    store_words_le(&mut out.block[..32], left);
    store_words_le(&mut out.block[32..], right);
    out.counter = 0;
    out.block_len = 64;
    out.flags = flags | FLAG_PARENT;
}

pub(super) fn squeeze_root(ops: &Blake3Ops, root: &Output, mut out: &mut [u8], seek_offset: u64) {
    let mut block_ctr = seek_offset / 64;
    let mut skip = (seek_offset & 63) as usize;
    let mut words = [0u32; 16];
    let mut block_bytes = [0u8; 64];

    while !out.is_empty() {
        ops.compress(
            &mut words,
            &root.input_cv,
            &root.block,
            block_ctr,
            root.block_len,
            root.flags,
        );
        block_ctr += 1;
        if skip == 0 {
            let take = out.len().min(64);
            write_partial_words_le(&mut out[..take], &words);
            out = &mut out[take..];
        } else {
            store_words_le(&mut block_bytes, &words);
            let avail = 64 - skip;
            let take = out.len().min(avail);
            out[..take].copy_from_slice(&block_bytes[skip..skip + take]);
            out = &mut out[take..];
            skip = 0;
        }
    }
    if is_secret_flags(root.flags) {
        zeroize_words(&mut words);
        zeroize(&mut block_bytes);
    }
}

fn oneshot_single_chunk(
    ops: &Blake3Ops,
    out: &mut [u8],
    key: &[u32; 8],
    flags: u32,
    mut data: &[u8],
) {
    if !data.is_empty() && (data.len() & 63) == 0 && out.len() <= 32 {
        let mut cv = *key;
        ops.compress_blocks(
            &mut cv,
            data,
            data.len() >> 6,
            0,
            Blake3BlockFlags {
                base: flags,
                start: FLAG_CHUNK_START,
                end: FLAG_CHUNK_END | FLAG_ROOT,
            },
        );
        write_partial_words_le(out, &cv);
        if is_secret_flags(flags) {
            zeroize_words(&mut cv);
        }
        return;
    }

    let mut root = Output {
        input_cv: *key,
        block: [0u8; 64],
        counter: 0,
        block_len: 0,
        flags: flags | FLAG_CHUNK_START,
    };
    if data.len() > 64 {
        let blocks = (data.len() - 1) / 64;
        ops.compress_blocks(
            &mut root.input_cv,
            data,
            blocks,
            0,
            Blake3BlockFlags {
                base: flags,
                start: FLAG_CHUNK_START,
                end: 0,
            },
        );
        root.flags = flags;
        data = &data[blocks * 64..];
    }
    root.block[..data.len()].copy_from_slice(data);
    root.block_len = u32::try_from(data.len()).expect("invariant: block tail <= 64");
    root.flags |= FLAG_CHUNK_END | FLAG_ROOT;
    squeeze_root(ops, &root, out, 0);
}

// Keep multi-chunk stack arrays out of the single-chunk oneshot fast path.
#[inline(never)]
fn oneshot_multi_chunk(
    ops: &Blake3Ops,
    out: &mut [u8],
    key: &[u32; 8],
    flags: u32,
    mut data: &[u8],
) {
    let secret = is_secret_flags(flags);
    let mut cv_stack = [[0u32; 8]; MAX_DEPTH];
    let mut cv_sz = [0u64; MAX_DEPTH];
    let mut sp = 0usize;
    let mut max_sp = 0usize;
    let mut chunk_counter = 0u64;

    let mut full_chunks = data.len() / BLAKE3_CHUNK_BYTES;
    let tail_len = data.len() - full_chunks * BLAKE3_CHUNK_BYTES;

    let mut cvs = [[0u32; 8]; BATCH_CHUNKS];
    let mut max_batch = 0usize;
    while full_chunks > 0 {
        let batch = full_chunks.min(BATCH_CHUNKS);
        max_batch = max_batch.max(batch);
        ops.hash_chunks(&mut cvs[..batch], data, batch, key, chunk_counter, flags);
        data = &data[batch * BLAKE3_CHUNK_BYTES..];
        full_chunks -= batch;

        let mut i = 0usize;
        while i < batch {
            let count = subtree_size(chunk_counter, batch - i);
            while sp >= 2 && cv_sz[sp - 1] == cv_sz[sp - 2] {
                sp -= 1;
                cv_stack[sp - 1] =
                    parent_cv_words(ops, &cv_stack[sp - 1], &cv_stack[sp], key, flags);
                cv_sz[sp - 1] <<= 1;
            }
            // A subtree spanning the whole message stops at 2 CVs so the root parent gets `FLAG_ROOT`.
            let whole_msg =
                chunk_counter == 0 && count == batch && full_chunks == 0 && tail_len == 0;
            let left = if whole_msg { 2 } else { 1 };
            let each_sz = if whole_msg {
                (count >> 1) as u64
            } else {
                count as u64
            };
            reduce_subtree_cvs(ops, &mut cvs[i..], count, left, key, flags);
            for j in 0..left {
                cv_stack[sp] = cvs[i + j];
                cv_sz[sp] = each_sz;
                sp += 1;
            }
            max_sp = max_sp.max(sp);
            chunk_counter += count as u64;
            i += count;
        }
    }

    let mut root = Output {
        input_cv: *key,
        block: [0u8; 64],
        counter: chunk_counter,
        block_len: 0,
        flags,
    };

    if tail_len > 0 {
        while sp >= 2 && cv_sz[sp - 1] == cv_sz[sp - 2] {
            sp -= 1;
            cv_stack[sp - 1] = parent_cv_words(ops, &cv_stack[sp - 1], &cv_stack[sp], key, flags);
            cv_sz[sp - 1] <<= 1;
        }
        let mut rem = data;
        let mut block_flags = flags | FLAG_CHUNK_START;
        if rem.len() > 64 {
            let blocks = (rem.len() - 1) / 64;
            ops.compress_blocks(
                &mut root.input_cv,
                rem,
                blocks,
                chunk_counter,
                Blake3BlockFlags {
                    base: flags,
                    start: FLAG_CHUNK_START,
                    end: 0,
                },
            );
            block_flags = flags;
            rem = &rem[blocks * 64..];
        }
        root.block[..rem.len()].copy_from_slice(rem);
        root.block_len = u32::try_from(rem.len()).expect("invariant: block tail <= 64");
        root.flags = block_flags | FLAG_CHUNK_END;

        let mut right_cv = [0u32; 8];
        let had_parents = sp > 0;
        while sp > 0 {
            sp -= 1;
            right_cv = output_cv(ops, &root);
            make_parent_output(&mut root, &cv_stack[sp], &right_cv, key, flags);
        }
        if secret && had_parents {
            zeroize_words(&mut right_cv);
        }
    } else {
        while sp > 2 {
            sp -= 1;
            cv_stack[sp - 1] = parent_cv_words(ops, &cv_stack[sp - 1], &cv_stack[sp], key, flags);
        }
        make_parent_output(&mut root, &cv_stack[0], &cv_stack[1], key, flags);
    }
    root.flags |= FLAG_ROOT;
    squeeze_root(ops, &root, out, 0);
    if secret {
        zeroize_words(&mut cvs[..max_batch]);
        zeroize_words(&mut cv_stack[..max_sp]);
    }
}

pub(super) fn oneshot_with_key(
    ops: &Blake3Ops,
    out: &mut [u8],
    key: &[u32; 8],
    flags: u32,
    data: &[u8],
) {
    if out.is_empty() {
        return;
    }
    if data.len() <= BLAKE3_CHUNK_BYTES {
        oneshot_single_chunk(ops, out, key, flags, data);
    } else {
        oneshot_multi_chunk(ops, out, key, flags, data);
    }
}

fn hash_subtree_cv(
    ops: &Blake3Ops,
    ptr: &[u8],
    subtree_chunks: usize,
    key: &[u32; 8],
    ctr: u64,
    flags: u32,
    out_cv: &mut [u32; 8],
) {
    let mut cvs = [[0u32; 8]; BATCH_CHUNKS];
    ops.hash_chunks(
        &mut cvs[..subtree_chunks],
        ptr,
        subtree_chunks,
        key,
        ctr,
        flags,
    );
    reduce_subtree_cvs(
        ops,
        &mut cvs[..subtree_chunks],
        subtree_chunks,
        1,
        key,
        flags,
    );
    *out_cv = cvs[0];
    if is_secret_flags(flags) {
        zeroize_words(&mut cvs[..subtree_chunks]);
    }
}

pub(super) fn parallel_with_key(
    ops: &'static Blake3Ops,
    out: &mut [u8],
    key: &[u32; 8],
    flags: u32,
    data: &[u8],
    exec: &dyn ParallelExecutor,
) -> Result<(), Error> {
    if out.is_empty() {
        return Ok(());
    }
    let min_bytes = if exec.min_chunk_bytes() > 0 {
        exec.min_chunk_bytes().max(32_768)
    } else {
        PAR_DEFAULT_MIN_BYTES
    };
    if data.len() < min_bytes {
        oneshot_with_key(ops, out, key, flags, data);
        return Ok(());
    }

    let subtree_chunks = if data.len() >= 1_048_576 {
        64usize
    } else {
        16usize
    };
    let subtree_bytes = subtree_chunks * BLAKE3_CHUNK_BYTES;
    let full_subtrees = (data.len() - 1) / subtree_bytes;
    if full_subtrees < 2 {
        oneshot_with_key(ops, out, key, flags, data);
        return Ok(());
    }

    let mut hasher = Blake3::from_key(ops, key, flags);
    let is_secret = is_secret_flags(flags);
    let mut wave_cvs = [[0u32; 8]; BATCH_CHUNKS];
    let mut max_wave = 0usize;
    let mut done_subtrees = 0usize;

    while done_subtrees < full_subtrees {
        let wave = (full_subtrees - done_subtrees).min(BATCH_CHUNKS);
        max_wave = max_wave.max(wave);
        let base_data = &data[done_subtrees * subtree_bytes..];
        let base_chunk = (done_subtrees * subtree_chunks) as u64;
        let cfg = ParConfig {
            min_chunks: 2,
            work_bytes: data.len(),
            slot_bytes: 0,
            secret: is_secret,
        };
        let par_res = par_map_mut(
            Some(exec),
            None,
            &mut wave_cvs[..wave],
            cfg,
            |task_idx, out_cv, _ws| {
                let ptr = &base_data[task_idx * subtree_bytes..];
                let ctr = base_chunk + (task_idx * subtree_chunks) as u64;
                hash_subtree_cv(ops, ptr, subtree_chunks, key, ctr, flags, out_cv);
                Ok(())
            },
        );
        if let Err(e) = par_res {
            if is_secret {
                zeroize_words(&mut wave_cvs[..max_wave]);
            }
            zeroize(out);
            return Err(e);
        }

        for cv in &wave_cvs[..wave] {
            done_subtrees += 1;
            hasher.chunk_counter += subtree_chunks as u64;
            hasher.add_chunk_cv(*cv, done_subtrees as u64);
        }
    }
    if is_secret {
        zeroize_words(&mut wave_cvs[..max_wave]);
    }

    let consumed = full_subtrees * subtree_bytes;
    hasher.update_inner(&data[consumed..]);
    hasher.finalize_into(out, 0);
    Ok(())
}

pub(super) fn hash_chunks(
    out_cvs: &mut [[u8; BLAKE3_OUT_BYTES]],
    data: &[u8],
    start_chunk: u64,
) -> Result<(), Error> {
    let wipe_all = |cvs: &mut [[u8; BLAKE3_OUT_BYTES]]| {
        for cv in cvs.iter_mut() {
            zeroize(cv);
        }
    };
    let count = out_cvs.len();
    let valid_len = count
        .checked_mul(BLAKE3_CHUNK_BYTES)
        .is_some_and(|expected| data.len() == expected);
    let valid_range = start_chunk <= MAX_CHUNKS
        && u64::try_from(count).is_ok_and(|n| n <= MAX_CHUNKS - start_chunk);
    if !valid_len || !valid_range {
        wipe_all(out_cvs);
        return Err(Error::InvalidInput);
    }
    let Some(ops) = arch::blake3_ops() else {
        wipe_all(out_cvs);
        return Err(Error::UnsupportedCpu);
    };
    if count == 0 {
        return Ok(());
    }

    let _dit = DitGuard::enter();
    let mut cvs = [[0u32; 8]; BATCH_CHUNKS];
    let mut done = 0usize;
    while done < count {
        let batch = (count - done).min(BATCH_CHUNKS);
        ops.hash_chunks(
            &mut cvs[..batch],
            &data[done * BLAKE3_CHUNK_BYTES..],
            batch,
            &BLAKE3_IV,
            start_chunk + done as u64,
            0,
        );
        for (dst, words) in out_cvs[done..done + batch].iter_mut().zip(&cvs[..batch]) {
            store_words_le(dst, words);
        }
        done += batch;
    }
    Ok(())
}

pub(super) fn merge_cv(
    left: &[u8; BLAKE3_OUT_BYTES],
    right: &[u8; BLAKE3_OUT_BYTES],
) -> Result<[u8; BLAKE3_OUT_BYTES], Error> {
    let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
    let _dit = DitGuard::enter();
    let mut lw = [0u32; 8];
    let mut rw = [0u32; 8];
    load_key_words_into(left, &mut lw);
    load_key_words_into(right, &mut rw);
    let parent = parent_cv_words(ops, &lw, &rw, &BLAKE3_IV, 0);
    let mut out = [0u8; BLAKE3_OUT_BYTES];
    store_words_le(&mut out, &parent);
    Ok(out)
}

pub(super) fn merge_cv_root(
    left: &[u8; BLAKE3_OUT_BYTES],
    right: &[u8; BLAKE3_OUT_BYTES],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut guard = WipeOnErr::new(out);
    let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
    if guard.is_empty() {
        guard.commit();
        return Ok(());
    }
    let _dit = DitGuard::enter();
    let mut lw = [0u32; 8];
    let mut rw = [0u32; 8];
    load_key_words_into(left, &mut lw);
    load_key_words_into(right, &mut rw);
    let mut root = Output {
        input_cv: BLAKE3_IV,
        block: [0u8; 64],
        counter: 0,
        block_len: 64,
        flags: 0,
    };
    make_parent_output(&mut root, &lw, &rw, &BLAKE3_IV, FLAG_ROOT);
    squeeze_root(ops, &root, &mut guard, 0);
    guard.commit();
    Ok(())
}
