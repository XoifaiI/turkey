#![no_std]

#[cfg(test)]
extern crate std;

mod aead;
mod arch;
pub mod curve25519;
mod hash;
mod pqc;
pub mod rng;
mod runtime;
pub mod self_test;

pub use crate::aead::{aegis, aes, chacha};
pub use crate::hash::{blake3, keccak, sha2};
pub use crate::pqc::{mldsa, mlkem, slhdsa, xwing};
pub use crate::runtime::{cpu, ct, par, ws};
pub(crate) use crate::runtime::{error, iov};

pub use crate::cpu::{CpuCaps, caps, set_cap_mask};
pub use crate::ct::{SecretBuf, ct_cmp, ct_cswap_bytes, ct_select_bytes, zeroize};
pub use crate::error::Error;
pub use crate::par::{PAR_DEFAULT_MIN_BYTES, PAR_MAX_WORKERS, ParallelExecutor};
pub use crate::self_test::{SELF_TEST_WS_BYTES, self_test, self_test_ws};
pub use crate::ws::Workspace;

#[inline]
#[must_use]
pub(crate) fn load_le64(src: &[u8]) -> u64 {
    let bytes: [u8; 8] = src[..8]
        .try_into()
        .expect("invariant: load_le64 slice >= 8 bytes");
    u64::from_le_bytes(bytes)
}

#[inline]
pub(crate) fn store_le64(dst: &mut [u8], value: u64) {
    dst[..8].copy_from_slice(&value.to_le_bytes());
}
