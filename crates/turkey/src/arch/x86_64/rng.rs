use crate::arch::RngOps;
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_x86_asm!("rng/rng_aes.s");
include_x86_asm!("rng/rng_vaes.s");

unsafe extern "C" {
    fn turkey_rng_gen_aesni(key: *const u8, next_key: *mut u8, out: *mut u8, nblocks: usize);
    fn turkey_rng_gen_vaes256(key: *const u8, next_key: *mut u8, out: *mut u8, nblocks: usize);
    fn turkey_rng_gen_vaes(key: *const u8, next_key: *mut u8, out: *mut u8, nblocks: usize);
}

static OPS_VAES: RngOps = RngOps {
    gen_blocks_fn: turkey_rng_gen_vaes,
};
static OPS_VAES256: RngOps = RngOps {
    gen_blocks_fn: turkey_rng_gen_vaes256,
};
static OPS_AESNI: RngOps = RngOps {
    gen_blocks_fn: turkey_rng_gen_aesni,
};

static BACKENDS: [Backend<RngOps>; 3] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512 | CpuCaps::X86_VAES,
        ops: &OPS_VAES,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_VAES256,
        ops: &OPS_VAES256,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE,
        ops: &OPS_AESNI,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static RngOps> {
    dispatch_pick(&BACKENDS)
}
