use crate::arch::{Sha512BatchTier, Sha512Ops};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_arm64_asm!("sha2/sha512_neon.s");
include_arm64_asm!("sha2/sha512_arm64.s");
include_arm64_asm!("sha2/sha512_x2_arm64.s");

unsafe extern "C" {
    fn turkey_sha512_compress_neon(h: *mut u64, blocks: *const u8, nblocks: usize);
    fn turkey_sha512_compress_arm64(h: *mut u64, blocks: *const u8, nblocks: usize);
    fn turkey_sha512_compress_x2_arm64(h_states: *mut u64, ptrs: *const *const u8, nblocks: usize);
}

static OPS_ARM64: Sha512Ops = Sha512Ops {
    compress_blocks_fn: turkey_sha512_compress_arm64,
    batch: [
        Some(Sha512BatchTier {
            compress: turkey_sha512_compress_x2_arm64,
            lanes: 2,
            min_count: 2,
        }),
        None,
    ],
};

static OPS_NEON: Sha512Ops = Sha512Ops {
    compress_blocks_fn: turkey_sha512_compress_neon,
    batch: [None, None],
};

static BACKENDS: [Backend<Sha512Ops>; 2] = [
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA512 | CpuCaps::ARM64_SHA3,
        ops: &OPS_ARM64,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE,
        ops: &OPS_NEON,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Sha512Ops> {
    dispatch_pick(&BACKENDS)
}
