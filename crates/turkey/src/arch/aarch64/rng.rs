use crate::arch::RngOps;
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_arm64_asm!("rng/rng_arm64.s");

unsafe extern "C" {
    fn turkey_rng_gen_arm64(key: *const u8, next_key: *mut u8, out: *mut u8, nblocks: usize);
}

static OPS_ARM64: RngOps = RngOps {
    gen_blocks_fn: turkey_rng_gen_arm64,
};

static BACKENDS: [Backend<RngOps>; 1] = [Backend {
    required_caps: CpuCaps::ARM64_BASELINE,
    ops: &OPS_ARM64,
}];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static RngOps> {
    dispatch_pick(&BACKENDS)
}
