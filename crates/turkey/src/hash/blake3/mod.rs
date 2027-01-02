mod tree;

use core::fmt;

use crate::Error;
use crate::arch::{self, Blake3BlockFlags, Blake3Ops, DitGuard};
use crate::ct::{SecretBuf, WipeOnErr, verify_tag_eq, zeroize, zeroize_words};
use crate::par::ParallelExecutor;

use self::tree::{
    Output, load_key_words_into, make_parent_output, oneshot_with_key, output_cv, parent_cv_words,
    reduce_subtree_cvs, squeeze_root, subtree_size,
};

pub const BLAKE3_OUT_BYTES: usize = 32;
pub const BLAKE3_KEY_BYTES: usize = 32;
pub const BLAKE3_CHUNK_BYTES: usize = 1024;

pub(super) const MAX_DEPTH: usize = 54;
pub(super) const MAX_CHUNKS: u64 = 1u64 << MAX_DEPTH;
pub(super) const BATCH_CHUNKS: usize = 64;

pub(super) const FLAG_CHUNK_START: u32 = 1 << 0;
pub(super) const FLAG_CHUNK_END: u32 = 1 << 1;
pub(super) const FLAG_PARENT: u32 = 1 << 2;
pub(super) const FLAG_ROOT: u32 = 1 << 3;
pub(super) const FLAG_KEYED_HASH: u32 = 1 << 4;
pub(super) const FLAG_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
pub(super) const FLAG_DERIVE_KEY_MATERIAL: u32 = 1 << 6;
const FLAG_SECRET_MASK: u32 = FLAG_KEYED_HASH | FLAG_DERIVE_KEY_MATERIAL;

#[inline]
pub(super) const fn is_secret_flags(flags: u32) -> bool {
    (flags & FLAG_SECRET_MASK) != 0
}

pub(super) const BLAKE3_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

pub struct Blake3 {
    ops: &'static Blake3Ops,
    chunk_cv: [u32; 8],
    key: [u32; 8],
    buf: [u8; 64],
    pub(super) chunk_counter: u64,
    buf_len: u8,
    blocks_compressed: u8,
    cv_stack_len: u8,
    flags: u32,
    cv_stack: [[u32; 8]; MAX_DEPTH],
}

impl fmt::Debug for Blake3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Blake3([REDACTED])")
    }
}

impl Drop for Blake3 {
    fn drop(&mut self) {
        zeroize_words(&mut self.chunk_cv);
        zeroize_words(&mut self.key);
        zeroize(&mut self.buf);
        for cv in &mut self.cv_stack {
            zeroize_words(cv);
        }
        self.chunk_counter = 0;
        self.buf_len = 0;
        self.blocks_compressed = 0;
        self.cv_stack_len = 0;
        self.flags = 0;
    }
}

impl Blake3 {
    pub(super) fn from_key(ops: &'static Blake3Ops, key: &[u32; 8], flags: u32) -> Self {
        Self {
            ops,
            chunk_cv: *key,
            key: *key,
            buf: [0u8; 64],
            chunk_counter: 0,
            buf_len: 0,
            blocks_compressed: 0,
            cv_stack_len: 0,
            flags,
            cv_stack: [[0u32; 8]; MAX_DEPTH],
        }
    }

    #[inline]
    const fn is_secret(&self) -> bool {
        is_secret_flags(self.flags)
    }

    #[inline]
    fn bytes_used(&self) -> u64 {
        (self.chunk_counter << 10)
            + u64::from(self.blocks_compressed) * 64
            + u64::from(self.buf_len)
    }

    pub(super) fn add_chunk_cv(&mut self, mut cur: [u32; 8], mut total_chunks: u64) {
        while (total_chunks & 1) == 0 {
            self.cv_stack_len -= 1;
            let sp = usize::from(self.cv_stack_len);
            cur = parent_cv_words(self.ops, &self.cv_stack[sp], &cur, &self.key, self.flags);
            total_chunks >>= 1;
        }
        self.cv_stack[usize::from(self.cv_stack_len)] = cur;
        self.cv_stack_len += 1;
        if self.is_secret() {
            zeroize_words(&mut cur);
        }
    }

    fn finalize_current_chunk(&mut self) {
        let mut blk = [0u8; 64];
        let mut out = [0u32; 16];
        let bl = usize::from(self.buf_len);
        blk[..bl].copy_from_slice(&self.buf[..bl]);
        let mut bflags = self.flags | FLAG_CHUNK_END;
        if self.blocks_compressed == 0 {
            bflags |= FLAG_CHUNK_START;
        }
        self.ops.compress(
            &mut out,
            &self.chunk_cv,
            &blk,
            self.chunk_counter,
            u32::from(self.buf_len),
            bflags,
        );
        let mut cv = [0u32; 8];
        cv.copy_from_slice(&out[..8]);
        self.chunk_counter += 1;
        self.add_chunk_cv(cv, self.chunk_counter);
        self.chunk_cv = self.key;
        self.buf_len = 0;
        self.blocks_compressed = 0;
        if self.is_secret() {
            zeroize(&mut blk);
            zeroize_words(&mut out);
            zeroize_words(&mut cv);
        }
    }

    // Keep the 2 KiB chunk CV batch buffer out of the single-chunk update fast path.
    #[inline(never)]
    fn update_full_chunks<'a>(&mut self, mut data: &'a [u8]) -> &'a [u8] {
        let mut full_chunks = (data.len() - 1) / BLAKE3_CHUNK_BYTES;
        let mut cvs = [[0u32; 8]; BATCH_CHUNKS];
        let mut max_batch = 0usize;
        while full_chunks > 0 {
            let batch = full_chunks.min(BATCH_CHUNKS);
            max_batch = max_batch.max(batch);
            self.ops.hash_chunks(
                &mut cvs[..batch],
                data,
                batch,
                &self.key,
                self.chunk_counter,
                self.flags,
            );
            let mut i = 0usize;
            while i < batch {
                let count = subtree_size(self.chunk_counter, batch - i);
                reduce_subtree_cvs(self.ops, &mut cvs[i..], count, 1, &self.key, self.flags);
                self.chunk_counter += count as u64;
                let shift = count.trailing_zeros();
                self.add_chunk_cv(cvs[i], self.chunk_counter >> shift);
                i += count;
            }
            data = &data[batch * BLAKE3_CHUNK_BYTES..];
            full_chunks -= batch;
        }
        if self.is_secret() {
            zeroize_words(&mut cvs[..max_batch]);
        }
        data
    }

    pub(super) fn update_inner(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.blocks_compressed == 15 && self.buf_len == 64 {
                self.finalize_current_chunk();
            }

            if self.blocks_compressed == 0 && self.buf_len == 0 && data.len() > BLAKE3_CHUNK_BYTES {
                data = self.update_full_chunks(data);
                continue;
            }

            if self.buf_len == 64 {
                let start_flag = if self.blocks_compressed == 0 {
                    FLAG_CHUNK_START
                } else {
                    0
                };
                self.ops.compress_blocks(
                    &mut self.chunk_cv,
                    &self.buf,
                    1,
                    self.chunk_counter,
                    Blake3BlockFlags {
                        base: self.flags,
                        start: start_flag,
                        end: 0,
                    },
                );
                self.blocks_compressed += 1;
                self.buf_len = 0;
            }

            if self.buf_len == 0 && self.blocks_compressed < 15 && data.len() > 64 {
                let room = usize::from(15 - self.blocks_compressed);
                let blocks = ((data.len() - 1) / 64).min(room);
                let start_flag = if self.blocks_compressed == 0 {
                    FLAG_CHUNK_START
                } else {
                    0
                };
                self.ops.compress_blocks(
                    &mut self.chunk_cv,
                    data,
                    blocks,
                    self.chunk_counter,
                    Blake3BlockFlags {
                        base: self.flags,
                        start: start_flag,
                        end: 0,
                    },
                );
                self.blocks_compressed +=
                    u8::try_from(blocks).expect("invariant: blocks <= 15 - blocks_compressed");
                data = &data[blocks * 64..];
            }

            let bl = usize::from(self.buf_len);
            let take = (64 - bl).min(data.len());
            self.buf[bl..bl + take].copy_from_slice(&data[..take]);
            self.buf_len = u8::try_from(bl + take).expect("invariant: buf_len <= 64");
            data = &data[take..];
        }
    }

    pub(super) fn finalize_into(&self, out: &mut [u8], seek_offset: u64) {
        let bl = usize::from(self.buf_len);
        let mut flags = self.flags | FLAG_CHUNK_END;
        if self.blocks_compressed == 0 {
            flags |= FLAG_CHUNK_START;
        }
        let mut root = Output {
            input_cv: self.chunk_cv,
            block: [0u8; 64],
            counter: self.chunk_counter,
            block_len: u32::from(self.buf_len),
            flags,
        };
        root.block[..bl].copy_from_slice(&self.buf[..bl]);
        let mut right_cv = [0u32; 8];
        let mut sp = usize::from(self.cv_stack_len);
        while sp > 0 {
            sp -= 1;
            right_cv = output_cv(self.ops, &root);
            make_parent_output(
                &mut root,
                &self.cv_stack[sp],
                &right_cv,
                &self.key,
                self.flags,
            );
        }
        if self.is_secret() && self.cv_stack_len > 0 {
            zeroize_words(&mut right_cv);
        }
        root.flags |= FLAG_ROOT;
        squeeze_root(self.ops, &root, out, seek_offset);
    }

    pub fn new() -> Result<Self, Error> {
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        Ok(Self::from_key(ops, &BLAKE3_IV, 0))
    }

    pub fn new_keyed(key: &[u8; BLAKE3_KEY_BYTES]) -> Result<Self, Error> {
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut kw = [0u32; 8];
        load_key_words_into(key, &mut kw);
        let hasher = Self::from_key(ops, &kw, FLAG_KEYED_HASH);
        zeroize_words(&mut kw);
        Ok(hasher)
    }

    pub fn new_derive_key(context: &[u8]) -> Result<Self, Error> {
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut derived = SecretBuf::<32>::zeroed();
        oneshot_with_key(
            ops,
            derived.as_array_mut(),
            &BLAKE3_IV,
            FLAG_DERIVE_KEY_CONTEXT,
            context,
        );
        let mut kw = [0u32; 8];
        load_key_words_into(derived.as_array(), &mut kw);
        let hasher = Self::from_key(ops, &kw, FLAG_DERIVE_KEY_MATERIAL);
        zeroize_words(&mut kw);
        Ok(hasher)
    }

    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        let Ok(len) = u64::try_from(data.len()) else {
            return Err(Error::InvalidInput);
        };
        if self.chunk_counter >= MAX_CHUNKS || len > u64::MAX - self.bytes_used() {
            return Err(Error::InvalidInput);
        }
        let bl = usize::from(self.buf_len);
        if bl + data.len() <= 64 && !(self.blocks_compressed == 15 && bl == 64) {
            self.buf[bl..bl + data.len()].copy_from_slice(data);
            self.buf_len = u8::try_from(bl + data.len()).expect("invariant: buf_len <= 64");
            return Ok(());
        }
        let _dit = DitGuard::enter();
        self.update_inner(data);
        Ok(())
    }

    pub fn update_slices(&mut self, slices: &[&[u8]]) -> Result<(), Error> {
        let mut total = 0u64;
        for s in slices {
            let len = u64::try_from(s.len()).map_err(|_| Error::InvalidInput)?;
            total = total.checked_add(len).ok_or(Error::InvalidInput)?;
        }
        if self.chunk_counter >= MAX_CHUNKS || total > u64::MAX - self.bytes_used() {
            return Err(Error::InvalidInput);
        }
        let _dit = DitGuard::enter();
        for s in slices {
            self.update_inner(s);
        }
        Ok(())
    }

    #[must_use]
    pub fn finalize(&self) -> [u8; BLAKE3_OUT_BYTES] {
        let mut out = [0u8; BLAKE3_OUT_BYTES];
        let _dit = DitGuard::enter();
        self.finalize_into(&mut out, 0);
        out
    }

    /// Zeroizes `out` if `seek_offset + out.len()` overflows `u64`.
    pub fn finalize_xof(&self, out: &mut [u8], seek_offset: u64) -> Result<(), Error> {
        let mut guard = WipeOnErr::new(out);
        let len = u64::try_from(guard.len()).map_err(|_| Error::InvalidInput)?;
        if len > u64::MAX - seek_offset {
            return Err(Error::InvalidInput);
        }
        if guard.is_empty() {
            guard.commit();
            return Ok(());
        }
        let _dit = DitGuard::enter();
        self.finalize_into(&mut guard, seek_offset);
        guard.commit();
        Ok(())
    }

    pub fn digest(data: &[u8]) -> Result<[u8; BLAKE3_OUT_BYTES], Error> {
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut out = [0u8; BLAKE3_OUT_BYTES];
        oneshot_with_key(ops, &mut out, &BLAKE3_IV, 0, data);
        Ok(out)
    }

    pub fn xof(data: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let mut guard = WipeOnErr::new(out);
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        oneshot_with_key(ops, &mut guard, &BLAKE3_IV, 0, data);
        guard.commit();
        Ok(())
    }

    pub fn keyed_hash(
        key: &[u8; BLAKE3_KEY_BYTES],
        data: &[u8],
    ) -> Result<[u8; BLAKE3_OUT_BYTES], Error> {
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut kw = [0u32; 8];
        load_key_words_into(key, &mut kw);
        let mut out = [0u8; BLAKE3_OUT_BYTES];
        oneshot_with_key(ops, &mut out, &kw, FLAG_KEYED_HASH, data);
        zeroize_words(&mut kw);
        Ok(out)
    }

    pub fn keyed_verify(
        key: &[u8; BLAKE3_KEY_BYTES],
        mac: &[u8; BLAKE3_OUT_BYTES],
        data: &[u8],
    ) -> Result<(), Error> {
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut kw = [0u32; 8];
        load_key_words_into(key, &mut kw);
        let mut expected = SecretBuf::<BLAKE3_OUT_BYTES>::zeroed();
        oneshot_with_key(ops, expected.as_array_mut(), &kw, FLAG_KEYED_HASH, data);
        zeroize_words(&mut kw);
        if !verify_tag_eq(expected.as_array(), mac) {
            return Err(Error::BadTag);
        }
        Ok(())
    }

    pub fn derive_key(context: &[u8], ikm: &[u8], okm_out: &mut [u8]) -> Result<(), Error> {
        let mut out = WipeOnErr::new(okm_out);
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut derived = SecretBuf::<32>::zeroed();
        oneshot_with_key(
            ops,
            derived.as_array_mut(),
            &BLAKE3_IV,
            FLAG_DERIVE_KEY_CONTEXT,
            context,
        );
        let mut kw = [0u32; 8];
        load_key_words_into(derived.as_array(), &mut kw);
        oneshot_with_key(ops, &mut out, &kw, FLAG_DERIVE_KEY_MATERIAL, ikm);
        zeroize_words(&mut kw);
        out.commit();
        Ok(())
    }

    /// Falls back to single-threaded hashing below `exec.min_chunk_bytes().max(32 KiB)`.
    pub fn xof_parallel(
        data: &[u8],
        out: &mut [u8],
        exec: &dyn ParallelExecutor,
    ) -> Result<(), Error> {
        let mut guard = WipeOnErr::new(out);
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        tree::parallel_with_key(ops, &mut guard, &BLAKE3_IV, 0, data, exec)?;
        guard.commit();
        Ok(())
    }

    pub fn digest_parallel(
        data: &[u8],
        exec: &dyn ParallelExecutor,
    ) -> Result<[u8; BLAKE3_OUT_BYTES], Error> {
        let mut out = [0u8; BLAKE3_OUT_BYTES];
        Self::xof_parallel(data, &mut out, exec)?;
        Ok(out)
    }

    pub fn keyed_hash_parallel(
        key: &[u8; BLAKE3_KEY_BYTES],
        data: &[u8],
        exec: &dyn ParallelExecutor,
    ) -> Result<[u8; BLAKE3_OUT_BYTES], Error> {
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut kw = [0u32; 8];
        load_key_words_into(key, &mut kw);
        let mut out = [0u8; BLAKE3_OUT_BYTES];
        let res = tree::parallel_with_key(ops, &mut out, &kw, FLAG_KEYED_HASH, data, exec);
        zeroize_words(&mut kw);
        res?;
        Ok(out)
    }

    pub fn derive_key_parallel(
        context: &[u8],
        ikm: &[u8],
        okm_out: &mut [u8],
        exec: &dyn ParallelExecutor,
    ) -> Result<(), Error> {
        let mut out = WipeOnErr::new(okm_out);
        let ops = arch::blake3_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut derived = SecretBuf::<32>::zeroed();
        oneshot_with_key(
            ops,
            derived.as_array_mut(),
            &BLAKE3_IV,
            FLAG_DERIVE_KEY_CONTEXT,
            context,
        );
        let mut kw = [0u32; 8];
        load_key_words_into(derived.as_array(), &mut kw);
        let res = tree::parallel_with_key(ops, &mut out, &kw, FLAG_DERIVE_KEY_MATERIAL, ikm, exec);
        zeroize_words(&mut kw);
        res?;
        out.commit();
        Ok(())
    }

    /// Produces non-root chaining values; requires `data.len() == out_cvs.len() * 1024` and `start_chunk + out_cvs.len() <= 2^54`.
    pub fn hash_chunks(
        out_cvs: &mut [[u8; BLAKE3_OUT_BYTES]],
        data: &[u8],
        start_chunk: u64,
    ) -> Result<(), Error> {
        tree::hash_chunks(out_cvs, data, start_chunk)
    }

    /// Merges two child CVs without setting `ROOT`; use [`Blake3::merge_cv_root`] for the top of a multi-chunk tree.
    pub fn merge_cv(
        left: &[u8; BLAKE3_OUT_BYTES],
        right: &[u8; BLAKE3_OUT_BYTES],
    ) -> Result<[u8; BLAKE3_OUT_BYTES], Error> {
        tree::merge_cv(left, right)
    }

    /// Merges the top two CVs of a multi-chunk tree with `ROOT` set and squeezes `out.len()` XOF bytes.
    pub fn merge_cv_root(
        left: &[u8; BLAKE3_OUT_BYTES],
        right: &[u8; BLAKE3_OUT_BYTES],
        out: &mut [u8],
    ) -> Result<(), Error> {
        tree::merge_cv_root(left, right, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_BASELINE_MASK, TEST_TIER_MASKS, set_cap_mask};

    #[test]
    fn blake3_official_kat_and_modes() {
        let _guard = CapMaskGuard::new();

        // Official BLAKE3 empty-input vector
        let exp_empty = [
            0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
            0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
            0xe4, 0x1f, 0x32, 0x62,
        ];
        assert_eq!(Blake3::digest(b"").unwrap(), exp_empty);

        let key = [0x33u8; 32];
        let msg: std::vec::Vec<u8> = (0..70000).map(|i| (i % 251) as u8).collect();
        let mac = Blake3::keyed_hash(&key, &msg).unwrap();
        assert!(Blake3::keyed_verify(&key, &mac, &msg).is_ok());
        let mut bad = mac;
        bad[31] ^= 1;
        assert_eq!(Blake3::keyed_verify(&key, &bad, &msg), Err(Error::BadTag));

        let mut h = Blake3::new_keyed(&key).unwrap();
        h.update(&msg[..333]).unwrap();
        h.update(&msg[333..4096]).unwrap();
        h.update(&msg[4096..]).unwrap();
        assert_eq!(h.finalize(), mac);

        let mut xof_full = [0u8; 150];
        let mut xof_seek = [0u8; 50];
        h.finalize_xof(&mut xof_full, 0).unwrap();
        h.finalize_xof(&mut xof_seek, 73).unwrap();
        assert_eq!(&xof_full[73..123], &xof_seek[..]);

        let mut okm1 = [0u8; 64];
        Blake3::derive_key(b"turkey-rust phase1 test", &msg[..2500], &mut okm1).unwrap();
        let mut dk = Blake3::new_derive_key(b"turkey-rust phase1 test").unwrap();
        dk.update(&msg[..2500]).unwrap();
        let mut okm2 = [0u8; 64];
        dk.finalize_xof(&mut okm2, 0).unwrap();
        assert_eq!(okm1, okm2);
    }

    #[test]
    fn blake3_cross_tier_large_and_edge_lengths() {
        let _guard = CapMaskGuard::new();
        let lengths = [
            0usize, 1, 63, 64, 65, 1024, 1025, 2048, 4096, 16384, 65536, 70001,
        ];
        let buf: std::vec::Vec<u8> = (0..70001).map(|i| (i % 251) as u8).collect();

        let _ = set_cap_mask(TEST_BASELINE_MASK);
        let refs: std::vec::Vec<[u8; 32]> = lengths
            .iter()
            .map(|&n| Blake3::digest(&buf[..n]).unwrap())
            .collect();

        for &mask in TEST_TIER_MASKS {
            let _ = set_cap_mask(mask);
            for (&n, &expected) in lengths.iter().zip(refs.iter()) {
                assert_eq!(Blake3::digest(&buf[..n]).unwrap(), expected);
                let mut h = Blake3::new().unwrap();
                let split = n / 3;
                h.update(&buf[..split]).unwrap();
                h.update(&buf[split..n]).unwrap();
                assert_eq!(h.finalize(), expected);
            }
        }
        let _ = set_cap_mask(u64::MAX);
    }
}
