#[cfg(feature = "os-entropy")]
mod os_entropy;

use core::fmt;

use crate::Error;
use crate::arch::{self, DitGuard, RngOps};
use crate::blake3::Blake3;
use crate::ct::{SecretBuf, zeroize};

pub const RNG_MIN_SEED_BYTES: usize = 32;

const AES_BLOCK_BYTES: usize = 16;
const BUF_BYTES: usize = 2048;
const BUF_BLOCKS: usize = BUF_BYTES / AES_BLOCK_BYTES;
const MAX_CHUNK_BYTES: usize = 65536;

const _: () = {
    assert!(BUF_BYTES.is_multiple_of(AES_BLOCK_BYTES));
    assert!(BUF_BYTES >= 8);
    assert!(MAX_CHUNK_BYTES >= BUF_BYTES);
    assert!(MAX_CHUNK_BYTES.is_multiple_of(AES_BLOCK_BYTES));
};

/// Fast-key-erasure AES-256-CTR CSPRNG.
/// [`Rng::from_os`] auto-reseeds on Unix `fork()`; [`Rng::from_seed`] stays deterministic.
#[repr(C, align(64))]
pub struct Rng {
    buf: [u8; BUF_BYTES],
    key: [u8; 32],
    pos: usize,
    #[cfg(all(unix, feature = "os-entropy"))]
    fork_stamp: Option<os_entropy::ForkStamp>,
}

impl fmt::Debug for Rng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rng([REDACTED])")
    }
}

impl Drop for Rng {
    fn drop(&mut self) {
        zeroize(&mut self.key);
        zeroize(&mut self.buf);
        self.pos = BUF_BYTES;
    }
}

fn mix_blake3(
    domain: &[u8],
    old_key: Option<&[u8; 32]>,
    part1: &[u8],
    part2: &[u8],
    out: &mut [u8; 32],
) -> Result<(), Error> {
    let part1_len = u64::try_from(part1.len()).map_err(|_| Error::InvalidInput)?;
    let part2_len = u64::try_from(part2.len()).map_err(|_| Error::InvalidInput)?;

    let mut ctx = Blake3::new_derive_key(domain)?;
    if let Some(old) = old_key {
        ctx.update(old)?;
    }
    ctx.update(&part1_len.to_le_bytes())?;
    if !part1.is_empty() {
        ctx.update(part1)?;
    }
    ctx.update(&part2_len.to_le_bytes())?;
    if !part2.is_empty() {
        ctx.update(part2)?;
    }
    ctx.finalize_xof(out, 0)
}

/// Zeroizes `out` on [`Error::OsEntropy`].
#[cfg(feature = "os-entropy")]
pub fn os_entropy(out: &mut [u8]) -> Result<(), Error> {
    os_entropy::fill(out)
}

impl Rng {
    /// Requires `seed.len() >= RNG_MIN_SEED_BYTES`; deterministic (does not reseed on fork).
    pub fn from_seed(seed: &[u8], pers: &[u8]) -> Result<Self, Error> {
        if seed.len() < RNG_MIN_SEED_BYTES {
            return Err(Error::InvalidInput);
        }
        let _ops = arch::rng_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        Self::init_from_seed(seed, pers)
    }

    fn init_from_seed(seed: &[u8], pers: &[u8]) -> Result<Self, Error> {
        let mut key = SecretBuf::<32>::zeroed();
        mix_blake3(b"turkey-rng-v1-init", None, seed, pers, key.as_array_mut())?;
        Ok(Self {
            buf: [0u8; BUF_BYTES],
            key: *key.as_array(),
            pos: BUF_BYTES,
            #[cfg(all(unix, feature = "os-entropy"))]
            fork_stamp: None,
        })
    }

    /// On Unix, tracks process forks and automatically reseeds from OS entropy in the child.
    #[cfg(feature = "os-entropy")]
    pub fn from_os(pers: &[u8]) -> Result<Self, Error> {
        let _ops = arch::rng_ops().ok_or(Error::UnsupportedCpu)?;
        // Capture stamp before reading OS entropy so a fork mid-call fails safe and reseeds.
        #[cfg(unix)]
        let stamp = os_entropy::ForkStamp::current();
        let _dit = DitGuard::enter();
        let mut seed = SecretBuf::<RNG_MIN_SEED_BYTES>::zeroed();
        os_entropy(seed.as_array_mut())?;
        #[cfg(unix)]
        {
            let mut rng = Self::init_from_seed(seed.as_array(), pers)?;
            rng.fork_stamp = Some(stamp);
            Ok(rng)
        }
        #[cfg(not(unix))]
        {
            Self::init_from_seed(seed.as_array(), pers)
        }
    }

    fn reseed_inner(&mut self, entropy: &[u8], addl: &[u8]) -> Result<(), Error> {
        let mut next_key = SecretBuf::<32>::zeroed();
        mix_blake3(
            b"turkey-rng-v1-reseed",
            Some(&self.key),
            entropy,
            addl,
            next_key.as_array_mut(),
        )?;
        self.key = *next_key.as_array();
        zeroize(&mut self.buf);
        self.pos = BUF_BYTES;
        Ok(())
    }

    /// Requires `entropy.len() >= RNG_MIN_SEED_BYTES`; clears buffered output.
    pub fn reseed(&mut self, entropy: &[u8], addl: &[u8]) -> Result<(), Error> {
        if entropy.len() < RNG_MIN_SEED_BYTES {
            return Err(Error::InvalidInput);
        }
        let _ops = arch::rng_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        self.reseed_inner(entropy, addl)
    }

    #[cfg(feature = "os-entropy")]
    pub fn reseed_os(&mut self, addl: &[u8]) -> Result<(), Error> {
        let _ops = arch::rng_ops().ok_or(Error::UnsupportedCpu)?;
        #[cfg(unix)]
        let stamp = self.fork_stamp.map(|_| os_entropy::ForkStamp::current());
        let _dit = DitGuard::enter();
        let mut seed = SecretBuf::<RNG_MIN_SEED_BYTES>::zeroed();
        os_entropy(seed.as_array_mut())?;
        self.reseed_inner(seed.as_array(), addl)?;
        #[cfg(unix)]
        if let Some(now) = stamp {
            self.fork_stamp = Some(now);
        }
        Ok(())
    }

    /// Erases consumed internal buffer bytes for backtracking resistance; zeroizes `out` on error.
    pub fn fill_bytes(&mut self, mut out: &mut [u8]) -> Result<(), Error> {
        let ops = arch::rng_ops().ok_or_else(|| {
            zeroize(out);
            Error::UnsupportedCpu
        })?;
        #[cfg(all(unix, feature = "os-entropy"))]
        if let Err(e) = self.reseed_if_forked() {
            zeroize(out);
            return Err(e);
        }
        if out.is_empty() {
            return Ok(());
        }

        let avail = BUF_BYTES - self.pos;
        if avail > 0 {
            let take = out.len().min(avail);
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            zeroize(&mut self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
        if out.is_empty() {
            return Ok(());
        }

        let _dit = DitGuard::enter();
        self.fill_slow(ops, out);
        Ok(())
    }

    pub fn next_u64(&mut self) -> Result<u64, Error> {
        let ops = arch::rng_ops().ok_or(Error::UnsupportedCpu)?;
        #[cfg(all(unix, feature = "os-entropy"))]
        self.reseed_if_forked()?;
        Ok(self.next_u64_checked(ops))
    }

    /// Returns a uniform value in `0..upper_bound`; rejects `upper_bound == 0` with
    /// [`Error::InvalidInput`].
    pub fn uniform_u64(&mut self, upper_bound: u64) -> Result<u64, Error> {
        if upper_bound == 0 {
            return Err(Error::InvalidInput);
        }
        let ops = arch::rng_ops().ok_or(Error::UnsupportedCpu)?;
        #[cfg(all(unix, feature = "os-entropy"))]
        self.reseed_if_forked()?;
        if upper_bound == 1 {
            return Ok(0);
        }
        let mask = u64::MAX >> (upper_bound - 1).leading_zeros();
        loop {
            let sample = self.next_u64_checked(ops) & mask;
            if sample < upper_bound {
                return Ok(sample);
            }
        }
    }
}

impl Rng {
    #[cfg(all(unix, feature = "os-entropy"))]
    #[inline]
    fn reseed_if_forked(&mut self) -> Result<(), Error> {
        if let Some(stamp) = self.fork_stamp
            && os_entropy::ForkStamp::current() != stamp
        {
            self.reseed_os(b"turkey-rng-v1-fork")?;
        }
        Ok(())
    }

    #[inline(never)]
    fn fill_slow(&mut self, ops: &RngOps, mut out: &mut [u8]) {
        if out.len() >= BUF_BYTES {
            let mut next_key = SecretBuf::<32>::zeroed();
            while out.len() >= BUF_BYTES {
                let chunk = out.len().min(MAX_CHUNK_BYTES);
                let nblocks = chunk / AES_BLOCK_BYTES;
                let nbytes = nblocks * AES_BLOCK_BYTES;
                ops.gen_blocks(
                    &self.key,
                    next_key.as_array_mut(),
                    &mut out[..nbytes],
                    nblocks,
                );
                self.key = *next_key.as_array();
                out = &mut out[nbytes..];
            }
        }

        if !out.is_empty() {
            self.refill_under_dit(ops);
            let take = out.len();
            out.copy_from_slice(&self.buf[..take]);
            zeroize(&mut self.buf[..take]);
            self.pos = take;
        }
    }

    /// Assumes caller already entered `DitGuard`.
    fn refill_under_dit(&mut self, ops: &RngOps) {
        let mut next_key = SecretBuf::<32>::zeroed();
        ops.gen_blocks(
            &self.key,
            next_key.as_array_mut(),
            &mut self.buf,
            BUF_BLOCKS,
        );
        self.key = *next_key.as_array();
        self.pos = 0;
    }

    #[inline]
    fn next_u64_checked(&mut self, ops: &RngOps) -> u64 {
        if BUF_BYTES - self.pos >= 8 {
            let val = crate::load_le64(&self.buf[self.pos..]);
            zeroize(&mut self.buf[self.pos..self.pos + 8]);
            self.pos += 8;
            return val;
        }
        self.next_u64_slow(ops)
    }

    #[inline(never)]
    fn next_u64_slow(&mut self, ops: &RngOps) -> u64 {
        let _dit = DitGuard::enter();
        let avail = BUF_BYTES - self.pos;
        if avail == 0 {
            self.refill_under_dit(ops);
            let val = crate::load_le64(&self.buf);
            zeroize(&mut self.buf[..8]);
            self.pos = 8;
            return val;
        }
        let mut raw = SecretBuf::<8>::zeroed();
        raw[..avail].copy_from_slice(&self.buf[self.pos..BUF_BYTES]);
        zeroize(&mut self.buf[self.pos..BUF_BYTES]);
        self.pos = BUF_BYTES;
        self.refill_under_dit(ops);
        let need = 8 - avail;
        raw[avail..].copy_from_slice(&self.buf[..need]);
        zeroize(&mut self.buf[..need]);
        self.pos = need;
        u64::from_le_bytes(*raw.as_array())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_TIER_MASKS, set_cap_mask};

    #[test]
    fn rng_exact_kat_reseed_and_cross_tier() {
        let _guard = CapMaskGuard::new();

        // Independent 32-byte KAT matching C self_test.c (`seed[i] = 0x5a ^ i`, `pers = &[]`).
        let exp_first32 = [
            0xc7, 0x9a, 0x4a, 0x08, 0xc3, 0x42, 0xb3, 0x9b, 0x13, 0x26, 0x8e, 0x41, 0x4a, 0x28,
            0xdf, 0xe0, 0xeb, 0x24, 0xf7, 0x1e, 0xe0, 0x6f, 0xa7, 0x85, 0x33, 0x7b, 0x11, 0x08,
            0x6f, 0xde, 0x56, 0x9a,
        ];
        let seed: [u8; 32] = core::array::from_fn(|i| 0x5a ^ (i as u8));

        for &mask in TEST_TIER_MASKS {
            let _ = set_cap_mask(mask);
            let mut rng = Rng::from_seed(&seed, &[]).unwrap();
            assert_eq!(std::format!("{rng:?}"), "Rng([REDACTED])");

            let mut out = [0u8; 64];
            rng.fill_bytes(&mut out).unwrap();
            assert_eq!(&out[..32], &exp_first32);

            let mut big = std::vec![0u8; 5000];
            rng.fill_bytes(&mut big).unwrap();

            let mut rng2 = Rng::from_seed(&seed, &[]).unwrap();
            let mut out_a = [0u8; 32];
            let mut out_b = [0u8; 32];
            rng2.fill_bytes(&mut out_a).unwrap();
            assert_eq!(out_a, exp_first32);
            rng2.reseed(&seed, b"addl").unwrap();
            rng2.fill_bytes(&mut out_b).unwrap();
            assert_ne!(out_a, out_b);

            assert_eq!(rng2.uniform_u64(0), Err(Error::InvalidInput));
            assert_eq!(rng2.uniform_u64(1).unwrap(), 0);
            for _ in 0..200 {
                assert!(rng2.uniform_u64(1000).unwrap() < 1000);
            }
        }
        let _ = set_cap_mask(u64::MAX);
    }

    #[cfg(feature = "os-entropy")]
    #[test]
    fn os_entropy_and_from_os_work() {
        let _guard = CapMaskGuard::new();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        os_entropy(&mut a).unwrap();
        os_entropy(&mut b).unwrap();
        assert_ne!(a, b);
        let mut r = Rng::from_os(b"test").unwrap();
        r.fill_bytes(&mut a).unwrap();
        assert_ne!(a, [0u8; 32]);
    }

    #[cfg(all(unix, feature = "os-entropy"))]
    #[test]
    #[allow(unsafe_code)] // POSIX pipe/fork FFI required to test Unix fork-reseed behavior.
    fn rng_from_os_reseeds_on_unix_fork() {
        unsafe extern "C" {
            fn pipe(fds: *mut i32) -> i32;
            fn fork() -> i32;
            fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
            fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
            fn close(fd: i32) -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn _exit(status: i32) -> !;
        }

        let _guard = CapMaskGuard::new();
        let mut os_fill = Rng::from_os(b"fork-os-fill").unwrap();
        let mut os_u64 = Rng::from_os(b"fork-os-u64").unwrap();
        let mut os_uni = Rng::from_os(b"fork-os-uni").unwrap();
        let mut det_rng = Rng::from_seed(&[0x33u8; 32], b"fork-det").unwrap();

        // Populate every internal buffer before fork so the cached fast path is exercised.
        let mut pre = [0u8; 32];
        os_fill.fill_bytes(&mut pre).unwrap();
        os_u64.fill_bytes(&mut pre).unwrap();
        os_uni.fill_bytes(&mut pre).unwrap();
        det_rng.fill_bytes(&mut pre).unwrap();

        // Wire layout: [fill: 32B][next_u64: 8B][uniform_u64: 8B][det_fill: 32B] = 80B.
        const MSG_LEN: usize = 80;
        let mut fds = [0i32; 2];
        // SAFETY: Standard POSIX `pipe`/`fork` in a unit test; child only uses stack buffers,
        // `Rng` draw methods, `write`, `close`, and `_exit`. Safe Rust has no `fork()` API.
        unsafe {
            assert_eq!(pipe(fds.as_mut_ptr()), 0);
            let pid = fork();
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                close(fds[0]);
                let mut child_buf = [0u8; MSG_LEN];
                if os_fill.fill_bytes(&mut child_buf[0..32]).is_err()
                    || det_rng.fill_bytes(&mut child_buf[48..80]).is_err()
                {
                    _exit(2);
                }
                let Ok(u) = os_u64.next_u64() else {
                    _exit(2);
                };
                let Ok(uni) = os_uni.uniform_u64(u64::MAX) else {
                    _exit(2);
                };
                child_buf[32..40].copy_from_slice(&u.to_le_bytes());
                child_buf[40..48].copy_from_slice(&uni.to_le_bytes());
                let n = write(fds[1], child_buf.as_ptr().cast(), child_buf.len());
                close(fds[1]);
                _exit(if usize::try_from(n) == Ok(MSG_LEN) {
                    0
                } else {
                    3
                });
            }
            close(fds[1]);
            let mut child_buf = [0u8; MSG_LEN];
            let mut got = 0usize;
            while got < child_buf.len() {
                let n = read(
                    fds[0],
                    child_buf.as_mut_ptr().add(got).cast(),
                    child_buf.len() - got,
                );
                assert!(n > 0, "short read from child pipe");
                got += usize::try_from(n).unwrap();
            }
            close(fds[0]);
            let mut status = 0i32;
            assert_eq!(waitpid(pid, &mut status, 0), pid);
            assert_eq!(status, 0, "child exited abnormally: {status}");

            let mut parent_os = [0u8; 32];
            let mut parent_det = [0u8; 32];
            os_fill.fill_bytes(&mut parent_os).unwrap();
            let parent_u64 = os_u64.next_u64().unwrap();
            let parent_uni = os_uni.uniform_u64(u64::MAX).unwrap();
            det_rng.fill_bytes(&mut parent_det).unwrap();

            let child_u64 = u64::from_le_bytes(child_buf[32..40].try_into().unwrap());
            let child_uni = u64::from_le_bytes(child_buf[40..48].try_into().unwrap());

            assert_ne!(
                &child_buf[0..32],
                &parent_os,
                "Rng::from_os fill_bytes failed to reseed in forked child"
            );
            assert_ne!(&child_buf[0..32], &[0u8; 32]);
            assert_ne!(
                child_u64, parent_u64,
                "Rng::from_os next_u64 failed to reseed in forked child"
            );
            assert_ne!(
                child_uni, parent_uni,
                "Rng::from_os uniform_u64 failed to reseed in forked child"
            );
            assert_eq!(
                &child_buf[48..80],
                &parent_det,
                "Rng::from_seed must remain deterministic across fork"
            );
        }
    }
}
