use crate::arch::{Sha512BatchTier, Sha512Ops};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_x86_asm!("sha2/sha512_avx2.s");
include_x86_asm!("sha2/sha512_avx512.s");
include_x86_asm!("sha2/sha512_shani.s");
include_x86_asm!("sha2/sha512_x4_avx2.s");
include_x86_asm!("sha2/sha512_x8_avx512.s");

unsafe extern "C" {
    fn turkey_sha512_compress_avx2(h: *mut u64, blocks: *const u8, nblocks: usize);
    fn turkey_sha512_compress_avx512(h: *mut u64, blocks: *const u8, nblocks: usize);
    fn turkey_sha512_compress_shani(h: *mut u64, blocks: *const u8, nblocks: usize);
    fn turkey_sha512_compress_x4_avx2(h_states: *mut u64, ptrs: *const *const u8, nblocks: usize);
    fn turkey_sha512_compress_x8_avx512(h_states: *mut u64, ptrs: *const *const u8, nblocks: usize);
}

static OPS_SHANI_AVX512: Sha512Ops = Sha512Ops {
    compress_blocks_fn: turkey_sha512_compress_shani,
    batch: [
        Some(Sha512BatchTier {
            compress: turkey_sha512_compress_x8_avx512,
            lanes: 8,
            min_count: 6,
        }),
        None,
    ],
};

// Hardware SHA512-NI (~210 cyc/blk) beats 4-way AVX2 (~325 cyc/lane) at every batch size.
static OPS_SHANI_AVX2: Sha512Ops = Sha512Ops {
    compress_blocks_fn: turkey_sha512_compress_shani,
    batch: [None, None],
};

static OPS_AVX512: Sha512Ops = Sha512Ops {
    compress_blocks_fn: turkey_sha512_compress_avx512,
    batch: [
        Some(Sha512BatchTier {
            compress: turkey_sha512_compress_x8_avx512,
            lanes: 8,
            min_count: 3,
        }),
        None,
    ],
};

static OPS_AVX2: Sha512Ops = Sha512Ops {
    compress_blocks_fn: turkey_sha512_compress_avx2,
    batch: [
        Some(Sha512BatchTier {
            compress: turkey_sha512_compress_x4_avx2,
            lanes: 4,
            min_count: 3,
        }),
        None,
    ],
};

static BACKENDS: [Backend<Sha512Ops>; 4] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_SHA512NI | CpuCaps::X86_AVX512,
        ops: &OPS_SHANI_AVX512,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_SHA512NI,
        ops: &OPS_SHANI_AVX2,
    },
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
pub(crate) fn ops() -> Option<&'static Sha512Ops> {
    dispatch_pick(&BACKENDS)
}
