use core::fmt;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;

use proptest::test_runner::Config as ProptestConfig;
use turkey::ParallelExecutor;
use turkey::{cpu, set_cap_mask};

static CAP_LOCK: RwLock<()> = RwLock::new(());

pub struct CapReadGuard {
    _lock: RwLockReadGuard<'static, ()>,
}

pub struct CapWriteGuard {
    _lock: RwLockWriteGuard<'static, ()>,
}

impl CapReadGuard {
    pub fn enter() -> Self {
        let lock = CAP_LOCK.read().unwrap_or_else(|e| e.into_inner());
        Self { _lock: lock }
    }
}

impl CapWriteGuard {
    pub fn enter() -> Self {
        let lock = CAP_LOCK.write().unwrap_or_else(|e| e.into_inner());
        let _ = set_cap_mask(u64::MAX);
        Self { _lock: lock }
    }
}

impl Drop for CapWriteGuard {
    fn drop(&mut self) {
        let _ = set_cap_mask(u64::MAX);
    }
}

pub fn discover_tiers(_guard: &CapWriteGuard) -> Vec<u64> {
    let mut seen = Vec::new();
    let mut masks = Vec::new();
    for &m in cpu::TEST_TIER_MASKS.iter().rev() {
        let eff = cpu::set_cap_mask_raw(m);
        if !seen.contains(&eff) {
            seen.push(eff);
            masks.push(m);
        }
    }
    let _ = set_cap_mask(u64::MAX);
    masks
}

pub const fn assert_send_sync<T: Send + Sync>() {}

pub fn assert_redacted<T: fmt::Debug>(val: &T) {
    let text = format!("{val:?}");
    assert!(
        text.contains("[REDACTED]"),
        "secret Debug output missing [REDACTED]: {text}"
    );
    assert!(
        !text.contains("222"),
        "secret Debug output leaked raw byte 0xde (222): {text}"
    );
}

pub fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(usize::from(seed) * 17)) & 0xff) as u8)
        .collect()
}

#[cfg(feature = "ctgrind")]
pub fn fill_pattern(dst: &mut [u8], seed: u8) {
    for (i, b) in dst.iter_mut().enumerate() {
        *b = seed.wrapping_add((i.wrapping_mul(37)) as u8);
    }
}

pub fn proptest_cfg(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[cfg(feature = "ctgrind")]
pub struct ValgrindCapGuard {
    _cap: CapWriteGuard,
}

#[cfg(feature = "ctgrind")]
impl ValgrindCapGuard {
    pub fn enter() -> Self {
        let cap = CapWriteGuard::enter();
        if std::env::var("TURKEY_CTGRIND_REQUIRE_VALGRIND").as_deref() == Ok("1") {
            assert!(
                turkey::ct::ctgrind_running(),
                "TURKEY_CTGRIND_REQUIRE_VALGRIND=1 set, but process is not running under Valgrind"
            );
        }
        #[cfg(target_arch = "x86_64")]
        if turkey::ct::ctgrind_running() {
            // Valgrind 3.22 emulates x86-64 through AVX2 + AES-NI + PCLMUL + ADX + SHA-NI,
            // not AVX-512; clamp the dispatch mask so every supported kernel executes cleanly.
            set_cap_mask(
                turkey::CpuCaps::X86_BASELINE
                    | turkey::CpuCaps::X86_ADX
                    | turkey::CpuCaps::X86_SHANI,
            );
        }
        Self { _cap: cap }
    }
}

pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn fill(&mut self, dst: &mut [u8]) {
        let mut i = 0usize;
        while i < dst.len() {
            let w = self.next_u64().to_le_bytes();
            let take = (dst.len() - i).min(8);
            dst[i..i + take].copy_from_slice(&w[..take]);
            i += take;
        }
    }
}

pub struct ScopePool {
    pub workers: usize,
    pub min_bytes: usize,
}

impl ParallelExecutor for ScopePool {
    fn max_workers(&self) -> usize {
        self.workers
    }

    fn min_chunk_bytes(&self) -> usize {
        self.min_bytes
    }

    fn parallel_for(&self, num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync)) {
        thread::scope(|s| {
            for w in 0..num_workers {
                s.spawn(move || worker_fn(w));
            }
        });
    }
}

pub enum BrokenMode {
    SkipWorkers,
    BadWorkerIndex,
    DuplicateWorkerIndex,
}

pub struct BrokenExecutor(pub BrokenMode);

impl ParallelExecutor for BrokenExecutor {
    fn max_workers(&self) -> usize {
        4
    }

    fn min_chunk_bytes(&self) -> usize {
        32_768
    }

    fn parallel_for(&self, num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync)) {
        match self.0 {
            BrokenMode::SkipWorkers => {}
            BrokenMode::BadWorkerIndex => worker_fn(num_workers),
            BrokenMode::DuplicateWorkerIndex => {
                let barrier = std::sync::Barrier::new(2);
                thread::scope(|s| {
                    for _ in 0..2 {
                        let b = &barrier;
                        s.spawn(move || {
                            b.wait();
                            worker_fn(0);
                        });
                    }
                });
            }
        }
    }
}
