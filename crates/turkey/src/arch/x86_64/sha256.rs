use crate::arch::{Sha256BatchTier, Sha256Ops};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};

include_x86_asm!("sha2/sha256_avx2.s");
include_x86_asm!("sha2/sha256_shani.s");
include_x86_asm!("sha2/sha256_x2_shani.s");
include_x86_asm!("sha2/sha256_x8_avx2.s");
include_x86_asm!("sha2/sha256_x16_avx512.s");

unsafe extern "C" {
    fn turkey_sha256_compress_avx2(h: *mut u32, blocks: *const u8, nblocks: usize);
    fn turkey_sha256_compress_shani(h: *mut u32, blocks: *const u8, nblocks: usize);
    fn turkey_sha256_compress_tail_shani(
        h: *mut u32,
        blocks: *const u8,
        nblocks: usize,
        tail: *const u8,
        ntail: usize,
    );
    fn turkey_sha256_compress_x2_shani(h_states: *mut u32, ptrs: *const *const u8, nblocks: usize);
    fn turkey_sha256_compress_x8_avx2(h_states: *mut u32, ptrs: *const *const u8, nblocks: usize);
    fn turkey_sha256_compress_x16_avx512(
        h_states: *mut u32,
        ptrs: *const *const u8,
        nblocks: usize,
    );
}

static OPS_AVX512_SHANI: Sha256Ops = Sha256Ops {
    compress_blocks_fn: turkey_sha256_compress_shani,
    compress_tail_fn: Some(turkey_sha256_compress_tail_shani),
    batch: [
        Some(Sha256BatchTier {
            compress: turkey_sha256_compress_x16_avx512,
            lanes: 16,
            min_count: 12,
        }),
        Some(Sha256BatchTier {
            compress: turkey_sha256_compress_x2_shani,
            lanes: 2,
            min_count: 2,
        }),
    ],
};

static OPS_AVX512: Sha256Ops = Sha256Ops {
    compress_blocks_fn: turkey_sha256_compress_avx2,
    compress_tail_fn: None,
    batch: [
        Some(Sha256BatchTier {
            compress: turkey_sha256_compress_x16_avx512,
            lanes: 16,
            min_count: 9,
        }),
        Some(Sha256BatchTier {
            compress: turkey_sha256_compress_x8_avx2,
            lanes: 8,
            min_count: 3,
        }),
    ],
};

static OPS_SHANI: Sha256Ops = Sha256Ops {
    compress_blocks_fn: turkey_sha256_compress_shani,
    compress_tail_fn: Some(turkey_sha256_compress_tail_shani),
    batch: [
        Some(Sha256BatchTier {
            compress: turkey_sha256_compress_x2_shani,
            lanes: 2,
            min_count: 2,
        }),
        None,
    ],
};

static OPS_AVX2: Sha256Ops = Sha256Ops {
    compress_blocks_fn: turkey_sha256_compress_avx2,
    compress_tail_fn: None,
    batch: [
        Some(Sha256BatchTier {
            compress: turkey_sha256_compress_x8_avx2,
            lanes: 8,
            min_count: 3,
        }),
        None,
    ],
};

static BACKENDS: [Backend<Sha256Ops>; 4] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512 | CpuCaps::X86_SHANI,
        ops: &OPS_AVX512_SHANI,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512,
        ops: &OPS_AVX512,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_SHANI,
        ops: &OPS_SHANI,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE,
        ops: &OPS_AVX2,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static Sha256Ops> {
    dispatch_pick(&BACKENDS)
}
