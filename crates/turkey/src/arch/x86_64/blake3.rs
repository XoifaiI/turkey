use crate::arch::Blake3Ops;
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_x86_asm!("blake3/blake3_avx2.s");
include_x86_asm!("blake3/blake3_avx512.s");

unsafe extern "C" {
    fn turkey_blake3_compress_avx2(
        out: *mut u32,
        cv: *const u32,
        block: *const u8,
        counter: u64,
        block_len: u32,
        flags: u32,
    );
    fn turkey_blake3_compress_blocks_avx2(
        cv: *mut u32,
        blocks: *const u8,
        num_blocks: usize,
        counter: u64,
        flags: u32,
        start_flag: u32,
        end_flag: u32,
    );
    fn turkey_blake3_hash_chunks_avx2(
        out_cvs: *mut u32,
        chunks: *const u8,
        num_chunks: usize,
        key: *const u32,
        start_counter: u64,
        flags: u32,
    );
    fn turkey_blake3_hash_parents_avx2(
        out_cvs: *mut u32,
        child_cvs: *const u32,
        num_parents: usize,
        key: *const u32,
        flags: u32,
    );

    fn turkey_blake3_compress_avx512(
        out: *mut u32,
        cv: *const u32,
        block: *const u8,
        counter: u64,
        block_len: u32,
        flags: u32,
    );
    fn turkey_blake3_compress_blocks_avx512(
        cv: *mut u32,
        blocks: *const u8,
        num_blocks: usize,
        counter: u64,
        flags: u32,
        start_flag: u32,
        end_flag: u32,
    );
    fn turkey_blake3_hash_chunks_avx512(
        out_cvs: *mut u32,
        chunks: *const u8,
        num_chunks: usize,
        key: *const u32,
        start_counter: u64,
        flags: u32,
    );
    fn turkey_blake3_hash_parents_avx512(
        out_cvs: *mut u32,
        child_cvs: *const u32,
        num_parents: usize,
        key: *const u32,
        flags: u32,
    );
}

static OPS_AVX512: Blake3Ops = Blake3Ops {
    compress_fn: turkey_blake3_compress_avx512,
    compress_blocks_fn: turkey_blake3_compress_blocks_avx512,
    hash_chunks_fn: turkey_blake3_hash_chunks_avx512,
    hash_parents_fn: turkey_blake3_hash_parents_avx512,
};

static OPS_AVX2: Blake3Ops = Blake3Ops {
    compress_fn: turkey_blake3_compress_avx2,
    compress_blocks_fn: turkey_blake3_compress_blocks_avx2,
    hash_chunks_fn: turkey_blake3_hash_chunks_avx2,
    hash_parents_fn: turkey_blake3_hash_parents_avx2,
};

static BACKENDS: [Backend<Blake3Ops>; 2] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512,
        ops: &OPS_AVX512,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE,
        ops: &OPS_AVX2,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Blake3Ops> {
    dispatch_pick(&BACKENDS)
}
