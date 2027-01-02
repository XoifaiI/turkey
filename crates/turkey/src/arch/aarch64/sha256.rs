use crate::arch::{Sha256BatchTier, Sha256Ops};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_arm64_asm!("sha2/sha256_arm64.s");
include_arm64_asm!("sha2/sha256_x4_arm64.s");

unsafe extern "C" {
    fn turkey_sha256_compress_arm64(h: *mut u32, blocks: *const u8, nblocks: usize);
    fn turkey_sha256_compress_tail_arm64(
        h: *mut u32,
        blocks: *const u8,
        nblocks: usize,
        tail: *const u8,
        ntail: usize,
    );
    fn turkey_sha256_compress_x4_arm64(h_states: *mut u32, ptrs: *const *const u8, nblocks: usize);
}

static OPS_ARM64: Sha256Ops = Sha256Ops {
    compress_blocks_fn: turkey_sha256_compress_arm64,
    compress_tail_fn: Some(turkey_sha256_compress_tail_arm64),
    batch: [
        Some(Sha256BatchTier {
            compress: turkey_sha256_compress_x4_arm64,
            lanes: 4,
            min_count: 3,
        }),
        None,
    ],
};

static BACKENDS: [Backend<Sha256Ops>; 1] = [Backend {
    required_caps: CpuCaps::ARM64_BASELINE,
    ops: &OPS_ARM64,
}];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Sha256Ops> {
    dispatch_pick(&BACKENDS)
}
