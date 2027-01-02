// Assembly FFI, SIMD intrinsics, and CPU feature probes live exclusively under arch.
#![allow(unsafe_code)]

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod consts;
mod ops_aead;
mod ops_curve;
mod ops_hash;
mod ops_pqc;
pub(crate) mod poly1305;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use self::aarch64 as imp;
#[cfg(target_arch = "x86_64")]
use self::x86_64 as imp;

pub(crate) use self::ops_aead::{
    AegisOps, AegisStateBuf, Aes256GcmKeyRaw, Aes256GcmOps, CHACHA_ONESHOT_KS_BYTES,
    CHACHA_SMALL_BYTES, ChachaOps, RngOps,
};
pub(crate) use self::ops_curve::{
    Curve25519Ops, ED25519_BATCH_CHUNK, ED25519_PIPPENGER_SCRATCH_BYTES, Ed25519Comb4x4,
    Ed25519Niels, NielsSign,
};
pub(crate) use self::ops_hash::{
    Blake3BlockFlags, Blake3Ops, KeccakBatchBuf, KeccakOps, SHA256_MAX_BATCH_LANES,
    SHA512_MAX_BATCH_LANES, Sha256BatchTier, Sha256Ops, Sha512BatchTier, Sha512Ops,
};
pub(crate) use self::ops_pqc::{
    AlignedArray, MlDsaOps, MlDsaPoly, MlDsaSDbl, MlKemOps, MlKemPoly, SlhDsaForsLeavesArgs,
    SlhDsaSha2Ops, SlhDsaWotsChainVarArgs, SlhDsaWotsGenArgs,
};

pub(crate) struct DitGuard {
    #[cfg(target_arch = "aarch64")]
    prev_dit: u64,
}

impl DitGuard {
    #[inline(always)]
    #[must_use]
    pub(crate) fn enter() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self {
                prev_dit: imp::dit_enter(),
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self {}
        }
    }
}

impl Drop for DitGuard {
    #[inline(always)]
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        {
            imp::dit_exit(self.prev_dit);
        }
    }
}

#[inline]
#[must_use]
pub(crate) fn detect_cpu_caps() -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        imp::detect_cpu_caps()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

macro_rules! arch_ops_fn {
    ($fn_name:ident, $submod:ident, $ops_ty:ty) => {
        #[inline]
        #[must_use]
        pub(crate) fn $fn_name() -> Option<&'static $ops_ty> {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                imp::$submod::ops()
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                None
            }
        }
    };
}

arch_ops_fn!(sha256_ops, sha256, Sha256Ops);
arch_ops_fn!(sha512_ops, sha512, Sha512Ops);
arch_ops_fn!(keccak_ops, keccak, KeccakOps);
arch_ops_fn!(blake3_ops, blake3, Blake3Ops);
arch_ops_fn!(aes256gcm_ops, aes, Aes256GcmOps);
arch_ops_fn!(chacha_ops, chacha, ChachaOps);
arch_ops_fn!(rng_ops, rng, RngOps);
arch_ops_fn!(curve25519_ops, curve25519, Curve25519Ops);
arch_ops_fn!(mlkem_ops, mlkem, MlKemOps);
arch_ops_fn!(mldsa_ops, mldsa, MlDsaOps);
arch_ops_fn!(slhdsa_sha2_ops, slhdsa_sha2, SlhDsaSha2Ops);

#[inline]
#[must_use]
pub(crate) fn aegis_ops(variant: crate::aegis::AegisVariant) -> Option<&'static AegisOps> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        imp::aegis::ops(variant)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = variant;
        None
    }
}
