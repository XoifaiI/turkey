pub(crate) const SHA256_MAX_BATCH_LANES: usize = 16;
pub(crate) const SHA512_MAX_BATCH_LANES: usize = 8;

#[derive(Clone, Copy)]
pub(crate) struct Sha256BatchTier {
    pub(crate) compress: unsafe extern "C" fn(*mut u32, *const *const u8, usize),
    pub(crate) lanes: usize,
    pub(crate) min_count: usize,
}

pub(crate) struct Sha256Ops {
    pub(crate) compress_blocks_fn: unsafe extern "C" fn(*mut u32, *const u8, usize),
    pub(crate) compress_tail_fn:
        Option<unsafe extern "C" fn(*mut u32, *const u8, usize, *const u8, usize)>,
    pub(crate) batch: [Option<Sha256BatchTier>; 2],
}

impl Sha256Ops {
    #[inline]
    pub(crate) fn compress_blocks(&self, h: &mut [u32; 8], blocks: &[u8]) {
        let nblocks = blocks.len() / 64;
        if nblocks == 0 {
            return;
        }
        // SAFETY: `h` has 8 words, `blocks` has `nblocks * 64` readable bytes, CPU caps verified.
        unsafe {
            (self.compress_blocks_fn)(h.as_mut_ptr(), blocks.as_ptr(), nblocks);
        }
    }

    #[inline]
    pub(crate) fn compress_with_tail(
        &self,
        h: &mut [u32; 8],
        blocks: &[u8],
        tail: &[u8],
        ntail: usize,
    ) {
        assert!(ntail == 1 || ntail == 2);
        assert!(tail.len() >= ntail * 64);
        let nblocks = blocks.len() / 64;
        if let Some(fused) = self.compress_tail_fn {
            // SAFETY: `blocks` has `nblocks * 64` B, `tail` has `ntail * 64` B, CPU caps verified.
            unsafe {
                fused(
                    h.as_mut_ptr(),
                    blocks.as_ptr(),
                    nblocks,
                    tail.as_ptr(),
                    ntail,
                );
            }
        } else {
            if nblocks > 0 {
                self.compress_blocks(h, blocks);
            }
            // SAFETY: `tail` has at least `ntail * 64` readable bytes.
            unsafe {
                (self.compress_blocks_fn)(h.as_mut_ptr(), tail.as_ptr(), ntail);
            }
        }
    }

    #[inline]
    pub(crate) fn compress_batch_tier(
        &self,
        tier: &Sha256BatchTier,
        h_states: &mut [u32],
        inputs: &[&[u8]],
        nblocks: usize,
    ) {
        let lanes = tier.lanes;
        assert!(lanes <= SHA256_MAX_BATCH_LANES);
        assert!(h_states.len() >= lanes * 8);
        assert!(inputs.len() >= lanes);
        if nblocks == 0 {
            return;
        }
        let need_bytes = nblocks
            .checked_mul(64)
            .expect("invariant: sha256 batch byte overflow");
        let mut ptrs = [core::ptr::null::<u8>(); SHA256_MAX_BATCH_LANES];
        for (dst, &src) in ptrs[..lanes].iter_mut().zip(&inputs[..lanes]) {
            assert!(src.len() >= need_bytes);
            *dst = src.as_ptr();
        }
        // SAFETY: `h_states` has `lanes * 8` words, each lane has `nblocks * 64` B, CPU caps verified.
        unsafe {
            (tier.compress)(h_states.as_mut_ptr(), ptrs.as_ptr(), nblocks);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Sha512BatchTier {
    pub(crate) compress: unsafe extern "C" fn(*mut u64, *const *const u8, usize),
    pub(crate) lanes: usize,
    pub(crate) min_count: usize,
}

pub(crate) struct Sha512Ops {
    pub(crate) compress_blocks_fn: unsafe extern "C" fn(*mut u64, *const u8, usize),
    pub(crate) batch: [Option<Sha512BatchTier>; 2],
}

impl Sha512Ops {
    #[inline]
    pub(crate) fn compress_blocks(&self, h: &mut [u64; 8], blocks: &[u8]) {
        let nblocks = blocks.len() / 128;
        if nblocks == 0 {
            return;
        }
        // SAFETY: `h` has 8 words, `blocks` has `nblocks * 128` readable bytes, CPU caps verified.
        unsafe {
            (self.compress_blocks_fn)(h.as_mut_ptr(), blocks.as_ptr(), nblocks);
        }
    }

    #[inline]
    pub(crate) fn compress_with_tail(
        &self,
        h: &mut [u64; 8],
        blocks: &[u8],
        tail: &[u8],
        ntail: usize,
    ) {
        assert!(ntail == 1 || ntail == 2);
        assert!(tail.len() >= ntail * 128);
        if !blocks.is_empty() {
            self.compress_blocks(h, blocks);
        }
        self.compress_blocks(h, &tail[..ntail * 128]);
    }

    #[inline]
    pub(crate) fn compress_batch_tier(
        &self,
        tier: &Sha512BatchTier,
        h_states: &mut [u64],
        inputs: &[&[u8]],
        nblocks: usize,
    ) {
        let lanes = tier.lanes;
        assert!(lanes <= SHA512_MAX_BATCH_LANES);
        assert!(h_states.len() >= lanes * 8);
        assert!(inputs.len() >= lanes);
        if nblocks == 0 {
            return;
        }
        let need_bytes = nblocks
            .checked_mul(128)
            .expect("invariant: sha512 batch byte overflow");
        let mut ptrs = [core::ptr::null::<u8>(); SHA512_MAX_BATCH_LANES];
        for (dst, &src) in ptrs[..lanes].iter_mut().zip(&inputs[..lanes]) {
            assert!(src.len() >= need_bytes);
            *dst = src.as_ptr();
        }
        // SAFETY: `h_states` has `lanes * 8` words, each lane has `nblocks * 128` B, CPU caps verified.
        unsafe {
            (tier.compress)(h_states.as_mut_ptr(), ptrs.as_ptr(), nblocks);
        }
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub(crate) struct KeccakBatchBuf {
    pub(crate) words: [u64; 200],
    pub(crate) lanes: usize,
}

// SAFETY: `KeccakBatchBuf` is `#[repr(C)]` containing `[u64; 200]` and `usize`; any bit pattern is valid.
unsafe impl crate::ws::AnyBitPattern for KeccakBatchBuf {}

pub(crate) type KeccakAbsorbFn = fn(&mut [u64; 25], usize, &[u8], usize);
pub(crate) type KeccakOneshotFn = fn(usize, u8, &mut [u8], &[u8]);
pub(crate) type KeccakShakeX4Fn = fn(usize, &mut [&mut [u8]; 4], [&[u8]; 4]);
pub(crate) type KeccakShakeX8Fn = fn(usize, &mut [&mut [u8]; 8], [&[u8]; 8]);
pub(crate) type KeccakStoreBlockFn = fn(&KeccakBatchBuf, &mut [&mut [u8]], usize, usize);
pub(crate) type KeccakHashPair136Fn =
    fn(&mut [u8; 32], u8, &[u8], &mut [u8; 32], u8, &[u8; 32], &[u8]);

pub(crate) struct KeccakOps {
    pub(crate) permute_1way: fn(&mut [u64; 25]),
    pub(crate) absorb_blocks: Option<KeccakAbsorbFn>,
    pub(crate) sponge_oneshot: Option<KeccakOneshotFn>,
    pub(crate) hash_pair_136: Option<KeccakHashPair136Fn>,
    pub(crate) shake_x4: KeccakShakeX4Fn,
    pub(crate) shake_x8: KeccakShakeX8Fn,
    pub(crate) batch_permute: fn(&mut KeccakBatchBuf),
    pub(crate) batch_store_x8: Option<KeccakStoreBlockFn>,
    pub(crate) max_batch_lanes: usize,
    pub(crate) min_batch_lanes: usize,
}

pub(crate) struct Blake3Ops {
    pub(crate) compress_fn: unsafe extern "C" fn(*mut u32, *const u32, *const u8, u64, u32, u32),
    pub(crate) compress_blocks_fn:
        unsafe extern "C" fn(*mut u32, *const u8, usize, u64, u32, u32, u32),
    pub(crate) hash_chunks_fn:
        unsafe extern "C" fn(*mut u32, *const u8, usize, *const u32, u64, u32),
    pub(crate) hash_parents_fn: unsafe extern "C" fn(*mut u32, *const u32, usize, *const u32, u32),
}

#[derive(Clone, Copy)]
pub(crate) struct Blake3BlockFlags {
    pub(crate) base: u32,
    pub(crate) start: u32,
    pub(crate) end: u32,
}

impl Blake3Ops {
    #[inline]
    pub(crate) fn compress(
        &self,
        out: &mut [u32; 16],
        cv: &[u32; 8],
        block: &[u8; 64],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) {
        // SAFETY: Fixed-size slices match exact assembly ABI; CPU caps verified by `dispatch_pick`.
        unsafe {
            (self.compress_fn)(
                out.as_mut_ptr(),
                cv.as_ptr(),
                block.as_ptr(),
                counter,
                block_len,
                flags,
            );
        }
    }

    #[inline]
    pub(crate) fn compress_blocks(
        &self,
        cv: &mut [u32; 8],
        blocks: &[u8],
        num_blocks: usize,
        counter: u64,
        flags: Blake3BlockFlags,
    ) {
        let need = num_blocks
            .checked_mul(64)
            .expect("invariant: blake3 block byte overflow");
        assert!(blocks.len() >= need);
        if num_blocks == 0 {
            return;
        }
        // SAFETY: `blocks` holds at least `num_blocks * 64` readable bytes; CPU caps verified.
        unsafe {
            (self.compress_blocks_fn)(
                cv.as_mut_ptr(),
                blocks.as_ptr(),
                num_blocks,
                counter,
                flags.base,
                flags.start,
                flags.end,
            );
        }
    }

    #[inline]
    pub(crate) fn hash_chunks(
        &self,
        out_cvs: &mut [[u32; 8]],
        chunks: &[u8],
        num_chunks: usize,
        key: &[u32; 8],
        start_counter: u64,
        flags: u32,
    ) {
        let need = num_chunks
            .checked_mul(1024)
            .expect("invariant: blake3 chunk byte overflow");
        assert!(out_cvs.len() >= num_chunks && chunks.len() >= need);
        if num_chunks == 0 {
            return;
        }
        // SAFETY: `out_cvs` and `chunks` are disjoint (`&mut` vs `&`) and sized for `num_chunks`.
        unsafe {
            (self.hash_chunks_fn)(
                out_cvs.as_mut_ptr().cast::<u32>(),
                chunks.as_ptr(),
                num_chunks,
                key.as_ptr(),
                start_counter,
                flags,
            );
        }
    }

    #[inline]
    pub(crate) fn hash_parents_in_place(
        &self,
        cvs: &mut [[u32; 8]],
        num_parents: usize,
        key: &[u32; 8],
        flags: u32,
    ) {
        let need = num_parents
            .checked_mul(2)
            .expect("invariant: blake3 parent count overflow");
        assert!(num_parents.is_power_of_two() && cvs.len() >= need);
        let ptr = cvs.as_mut_ptr().cast::<u32>();
        // SAFETY: BLAKE3 `hash_parents` explicitly supports `out_cvs == child_cvs` in place.
        unsafe {
            (self.hash_parents_fn)(ptr, ptr, num_parents, key.as_ptr(), flags);
        }
    }
}
