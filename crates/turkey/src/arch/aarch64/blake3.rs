use crate::arch::Blake3Ops;
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_arm64_asm!("blake3/blake3_neon.s");
include_arm64_asm!("blake3/blake3_sve2.s");

unsafe extern "C" {
    fn turkey_blake3_compress_neon(
        out: *mut u32,
        cv: *const u32,
        block: *const u8,
        counter: u64,
        block_len: u32,
        flags: u32,
    );
    fn turkey_blake3_compress_blocks_neon(
        cv: *mut u32,
        blocks: *const u8,
        num_blocks: usize,
        counter: u64,
        flags: u32,
        start_flag: u32,
        end_flag: u32,
    );
    fn turkey_blake3_hash_chunks_neon(
        out_cvs: *mut u32,
        chunks: *const u8,
        num_chunks: usize,
        key: *const u32,
        start_counter: u64,
        flags: u32,
    );
    fn turkey_blake3_hash_parents_neon(
        out_cvs: *mut u32,
        child_cvs: *const u32,
        num_parents: usize,
        key: *const u32,
        flags: u32,
    );
    fn turkey_blake3_hash_chunks_sve2(
        out_cvs: *mut u32,
        chunks: *const u8,
        num_chunks: usize,
        key: *const u32,
        start_counter: u64,
        flags: u32,
    );
    fn turkey_blake3_hash_parents_sve2(
        out_cvs: *mut u32,
        child_cvs: *const u32,
        num_parents: usize,
        key: *const u32,
        flags: u32,
    );
}

const BASE: Blake3Ops = Blake3Ops {
    compress_fn: turkey_blake3_compress_neon,
    compress_blocks_fn: turkey_blake3_compress_blocks_neon,
    hash_chunks_fn: turkey_blake3_hash_chunks_neon,
    hash_parents_fn: turkey_blake3_hash_parents_neon,
};

static OPS_SVE2: Blake3Ops = Blake3Ops {
    hash_chunks_fn: turkey_blake3_hash_chunks_sve2,
    hash_parents_fn: turkey_blake3_hash_parents_sve2,
    ..BASE
};

static OPS_NEON: Blake3Ops = BASE;

static BACKENDS: [Backend<Blake3Ops>; 2] = [
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SVE2,
        ops: &OPS_SVE2,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE,
        ops: &OPS_NEON,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Blake3Ops> {
    dispatch_pick(&BACKENDS)
}
