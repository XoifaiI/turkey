//! Native-hardware Welch's t-test timing leak detector (Reparaz et al. `dudect`).
//!
//! Runs directly on the host silicon (x86-64 `lfence; rdtsc` or AArch64 `isb; mrs cntvct_el0`),
//! pins the measurement thread to the highest-frequency core, pre-generates randomized A/B
//! input chunks outside the timed loop, auto-calibrates inner repetitions to clear the timer
//! resolution floor, and checks both first-order (mean across 11 percentile crops) and
//! second-order (variance) Welch's `t` statistics across every active CPU tier.

use core::hint::black_box;
use std::env;
use std::sync::OnceLock;

use turkey::{CpuCaps, caps, set_cap_mask};

use crate::common::{CapWriteGuard, SplitMix64, discover_tiers};

pub const DEFAULT_MAX_T: f64 = 10.0;
const MAX_CHUNK_LEN: usize = 512;
const CALIBRATION_ITERS: usize = 64;
const CROP_PERCENTILES: &[u8] = &[10, 20, 30, 40, 50, 60, 70, 80, 90, 95, 100];

#[derive(Clone, Copy)]
pub struct DudectConfig {
    pub base_samples: usize,
    pub min_batch_ticks: u64,
    pub max_reps: usize,
    pub warmup_iters: usize,
}

impl DudectConfig {
    #[must_use]
    pub const fn fast() -> Self {
        Self {
            base_samples: 12_000,
            min_batch_ticks: default_min_batch_ticks(),
            max_reps: 64,
            warmup_iters: 1_500,
        }
    }

    #[must_use]
    pub const fn medium() -> Self {
        Self {
            base_samples: 6_000,
            min_batch_ticks: default_min_batch_ticks(),
            max_reps: 16,
            warmup_iters: 600,
        }
    }

    #[must_use]
    pub const fn slow() -> Self {
        Self {
            base_samples: 2_000,
            min_batch_ticks: default_min_batch_ticks(),
            max_reps: 4,
            warmup_iters: 128,
        }
    }

    #[must_use]
    pub const fn very_slow() -> Self {
        Self {
            base_samples: 400,
            min_batch_ticks: 1,
            max_reps: 1,
            warmup_iters: 24,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DudectReport {
    pub max_abs_t: f64,
    pub first_order_t: f64,
    pub second_order_t: f64,
    pub worst_crop_pct: u8,
    pub median_ticks: u64,
    pub reps: usize,
    pub samples: usize,
}

#[derive(Clone, Copy)]
enum TierMode {
    All,
    TopOnly,
}

#[derive(Clone, Copy)]
struct RuntimeSettings {
    tiers: TierMode,
    scale: f64,
    max_t: f64,
}

impl RuntimeSettings {
    fn from_env() -> Self {
        let tiers = match env::var("TURKEY_DUDECT_TIERS").as_deref() {
            Ok("top") => TierMode::TopOnly,
            _ => TierMode::All,
        };
        let scale = env::var("TURKEY_DUDECT_SCALE")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|&x| x.is_finite() && x > 0.0)
            .unwrap_or(1.0);
        let max_t = env::var("TURKEY_DUDECT_MAX_T")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|&x| x.is_finite() && x > 1.0)
            .unwrap_or(DEFAULT_MAX_T);
        Self {
            tiers,
            scale,
            max_t,
        }
    }

    fn scaled_samples(self, base: usize) -> usize {
        let scaled = ((base as f64) * self.scale).round() as usize;
        scaled.max(128) & !1
    }
}

const fn default_min_batch_ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        1_200
    }
    #[cfg(target_arch = "aarch64")]
    {
        120
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        2_000
    }
}

#[cfg(target_arch = "x86_64")]
const TICK_UNIT: &str = "cycles";
#[cfg(target_arch = "aarch64")]
const TICK_UNIT: &str = "cntvct";
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const TICK_UNIT: &str = "ns";

// Reads architectural serialized hardware cycle/counter ticks directly with zero OS syscall overhead.
#[allow(unsafe_code)]
#[inline(always)]
fn read_ticks_start() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `lfence` (SSE2) and `rdtsc` are architectural x86-64 baseline instructions;
        // safe Rust has no cycle-accurate serialized hardware counter.
        unsafe {
            core::arch::x86_64::_mm_lfence();
            let t = core::arch::x86_64::_rdtsc();
            core::arch::x86_64::_mm_lfence();
            t
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let val: u64;
        // SAFETY: `isb` and unprivileged `mrs cntvct_el0` are mandatory ARMv8.0 instructions;
        // safe Rust's `Instant` incurs vDSO overhead and hides raw counter ticks.
        unsafe {
            core::arch::asm!(
                "isb",
                "mrs {}, cntvct_el0",
                "isb",
                out(reg) val,
                options(nomem, nostack),
            );
        }
        val
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

// Reads hardware timer end fence matching `read_ticks_start`.
#[allow(unsafe_code)]
#[inline(always)]
fn read_ticks_end() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `lfence` (SSE2) and `rdtsc` are architectural x86-64 baseline instructions.
        unsafe {
            core::arch::x86_64::_mm_lfence();
            let t = core::arch::x86_64::_rdtsc();
            core::arch::x86_64::_mm_lfence();
            t
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let val: u64;
        // SAFETY: `isb` and `mrs cntvct_el0` are mandatory ARMv8.0 instructions.
        unsafe {
            core::arch::asm!(
                "isb",
                "mrs {}, cntvct_el0",
                "isb",
                out(reg) val,
                options(nomem, nostack),
            );
        }
        val
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
fn aarch64_cntfrq_hz() -> u64 {
    let freq: u64;
    // SAFETY: `mrs cntfrq_el0` is an unprivileged mandatory ARMv8.0 register read.
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
    }
    freq
}

#[inline(always)]
fn measure_ticks<R>(f: impl FnOnce() -> R) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let t0 = read_ticks_start();
        let _ = black_box(f());
        let t1 = read_ticks_end();
        t1.wrapping_sub(t0)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let t0 = std::time::Instant::now();
        let _ = black_box(f());
        t0.elapsed().as_nanos() as u64
    }
}

// OS thread-affinity pinning to avoid cross-core TSC skew (x86) and big.LITTLE migrations (ARM64).
#[allow(unsafe_code)]
fn pin_to_perf_core_once() {
    static PINNED: OnceLock<()> = OnceLock::new();
    PINNED.get_or_init(|| {
        #[cfg(windows)]
        {
            unsafe extern "system" {
                fn GetCurrentThread() -> *mut core::ffi::c_void;
                fn SetThreadAffinityMask(
                    thread: *mut core::ffi::c_void,
                    affinity_mask: usize,
                ) -> usize;
            }
            // SAFETY: `GetCurrentThread()` returns a valid pseudo-handle; mask `1` selects CPU 0.
            let prev = unsafe { SetThreadAffinityMask(GetCurrentThread(), 1usize) };
            let status = if prev != 0 {
                "CPU 0"
            } else {
                "unpinned (affinity denied)"
            };
            println!("[dudect] host=windows-x86_64, affinity={status}, timer={TICK_UNIT}");
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // Select the highest-frequency online core so big.LITTLE SoCs stay on the prime core.
            let mut best_cpu = 0usize;
            let mut best_khz = 0u64;
            for cpu_id in 0..128usize {
                let path = format!("/sys/devices/system/cpu/cpu{cpu_id}/cpufreq/cpuinfo_max_freq");
                if let Ok(raw) = std::fs::read_to_string(&path)
                    && let Ok(khz) = raw.trim().parse::<u64>()
                    && khz >= best_khz
                {
                    best_khz = khz;
                    best_cpu = cpu_id;
                }
            }

            unsafe extern "C" {
                fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const usize) -> i32;
            }
            let mut mask = [0usize; 16];
            let word = best_cpu / (usize::BITS as usize);
            let bit = best_cpu % (usize::BITS as usize);
            if word < mask.len() {
                mask[word] = 1usize << bit;
            }
            // SAFETY: `pid = 0` targets the calling thread; `mask` is valid for `size_of_val(&mask)` bytes.
            let rc = unsafe { sched_setaffinity(0, core::mem::size_of_val(&mask), mask.as_ptr()) };

            #[cfg(target_arch = "aarch64")]
            let timer_desc = format!(
                "{TICK_UNIT} ({:.2} MHz)",
                (aarch64_cntfrq_hz() as f64) / 1_000_000.0
            );
            #[cfg(not(target_arch = "aarch64"))]
            let timer_desc = TICK_UNIT.to_owned();

            let core_desc = if rc == 0 {
                if best_khz > 0 {
                    format!("CPU {best_cpu} ({} MHz)", best_khz / 1000)
                } else {
                    format!("CPU {best_cpu}")
                }
            } else {
                "unpinned (sched_setaffinity failed)".to_owned()
            };
            println!(
                "[dudect] host={}-{}, affinity={core_desc}, timer={timer_desc}",
                env::consts::OS,
                env::consts::ARCH,
            );
        }
    });
}

fn format_caps_short(c: CpuCaps) -> String {
    let mut parts = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        let table: &[(u64, &str)] = &[
            (CpuCaps::X86_BASELINE, "AVX2"),
            (CpuCaps::X86_ADX, "ADX"),
            (CpuCaps::X86_SHANI, "SHANI"),
            (CpuCaps::X86_SHA512NI, "SHA512NI"),
            (CpuCaps::X86_VAES256, "VAES256"),
            (CpuCaps::X86_AVX512, "AVX512"),
            (CpuCaps::X86_VAES, "VAES512"),
            (CpuCaps::X86_AVX512_IFMA, "IFMA"),
        ];
        for &(bit, name) in table {
            if c.contains(bit) {
                parts.push(name);
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let table: &[(u64, &str)] = &[
            (CpuCaps::ARM64_BASELINE, "NEON+AES+PMULL+SHA2"),
            (CpuCaps::ARM64_SHA3, "SHA3"),
            (CpuCaps::ARM64_SHA512, "SHA512"),
            (CpuCaps::ARM64_SVE2, "SVE2"),
            (CpuCaps::ARM64_DIT, "DIT"),
        ];
        for &(bit, name) in table {
            if c.contains(bit) {
                parts.push(name);
            }
        }
    }
    if parts.is_empty() {
        "NONE".to_owned()
    } else {
        parts.join("+")
    }
}

#[derive(Default, Clone, Copy)]
struct OnlineStats {
    n: f64,
    mean: f64,
    m2: f64,
}

impl OnlineStats {
    #[inline]
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let delta = x - self.mean;
        self.mean += delta / self.n;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    #[inline]
    fn variance(&self) -> f64 {
        if self.n > 1.0 {
            self.m2 / (self.n - 1.0)
        } else {
            0.0
        }
    }
}

fn welch_t(a: &OnlineStats, b: &OnlineStats) -> f64 {
    if a.n < 30.0 || b.n < 30.0 {
        return 0.0;
    }
    let denom = (a.variance() / a.n + b.variance() / b.n).sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (a.mean - b.mean) / denom
    }
}

fn calibrate_reps<T, Prep, Run>(cfg: DudectConfig, prep: &mut Prep, run: &mut Run) -> usize
where
    Prep: FnMut(u8, &mut SplitMix64) -> T,
    Run: FnMut(&mut T, usize),
{
    if cfg.max_reps <= 1 || cfg.min_batch_ticks <= 1 {
        return 1;
    }
    let mut rng = SplitMix64(0xca11_b4a7_0000_0001);
    let mut sample = prep(0, &mut rng);
    let mut ticks = [0u64; CALIBRATION_ITERS];
    for slot in &mut ticks {
        *slot = measure_ticks(|| run(&mut sample, 1));
    }
    ticks.sort_unstable();
    let med = ticks[ticks.len() / 2].max(1);
    let needed = cfg.min_batch_ticks.div_ceil(med) as usize;
    needed.clamp(1, cfg.max_reps)
}

fn measure_once<T, Prep, Run>(
    cfg: DudectConfig,
    samples: usize,
    reps: usize,
    seed: u64,
    prep: &mut Prep,
    run: &mut Run,
) -> DudectReport
where
    Prep: FnMut(u8, &mut SplitMix64) -> T,
    Run: FnMut(&mut T, usize),
{
    let mut rng = SplitMix64(seed);
    let mut warm0 = prep(0, &mut rng);
    let mut warm1 = prep(1, &mut rng);
    for i in 0..cfg.warmup_iters {
        if (i & 1) == 0 {
            let _ = black_box(measure_ticks(|| run(&mut warm0, reps)));
        } else {
            let _ = black_box(measure_ticks(|| run(&mut warm1, reps)));
        }
    }

    let mut classes = Vec::with_capacity(samples);
    let mut times = Vec::with_capacity(samples);
    let mut chunk_cls = Vec::with_capacity(MAX_CHUNK_LEN);
    let mut chunk_inputs: Vec<T> = Vec::with_capacity(MAX_CHUNK_LEN);

    let mut remaining = samples;
    while remaining > 0 {
        let pairs = (remaining / 2).clamp(1, MAX_CHUNK_LEN / 2);
        chunk_cls.clear();
        chunk_inputs.clear();
        for _ in 0..pairs {
            let first = (rng.next_u64() & 1) as u8;
            let second = first ^ 1;
            chunk_cls.push(first);
            chunk_inputs.push(prep(first, &mut rng));
            chunk_cls.push(second);
            chunk_inputs.push(prep(second, &mut rng));
        }

        // Tight measurement pass with zero RNG/allocation interference.
        for (&cls, inp) in chunk_cls.iter().zip(chunk_inputs.iter_mut()) {
            let dt = measure_ticks(|| run(inp, reps));
            classes.push(cls);
            times.push(dt);
        }
        remaining = remaining.saturating_sub(pairs * 2);
    }

    let mut sorted = times.clone();
    sorted.sort_unstable();
    let median_ticks = sorted[sorted.len() / 2];

    let mut first_order_t = 0.0_f64;
    let mut worst_crop_pct = 100u8;
    let mut full_s0 = OnlineStats::default();
    let mut full_s1 = OnlineStats::default();

    for &pct in CROP_PERCENTILES {
        let cutoff = if pct == 100 {
            u64::MAX
        } else {
            let idx = (sorted.len() * usize::from(pct)) / 100;
            sorted[idx.min(sorted.len() - 1)]
        };
        let mut s0 = OnlineStats::default();
        let mut s1 = OnlineStats::default();
        for (&c, &t) in classes.iter().zip(times.iter()) {
            if t <= cutoff {
                if c == 0 {
                    s0.push(t as f64);
                } else {
                    s1.push(t as f64);
                }
            }
        }
        if pct == 95 {
            full_s0 = s0;
            full_s1 = s1;
        }
        let abs_t = welch_t(&s0, &s1).abs();
        if abs_t > first_order_t {
            first_order_t = abs_t;
            worst_crop_pct = pct;
        }
    }

    // Second-order t-test on centered squared residuals (95% crop) catches variance leaks.
    let cutoff95 = sorted[(sorted.len() * 95 / 100).min(sorted.len() - 1)];
    let mut v0 = OnlineStats::default();
    let mut v1 = OnlineStats::default();
    for (&c, &t) in classes.iter().zip(times.iter()) {
        if t <= cutoff95 {
            let tf = t as f64;
            if c == 0 {
                let d = tf - full_s0.mean;
                v0.push(d * d);
            } else {
                let d = tf - full_s1.mean;
                v1.push(d * d);
            }
        }
    }
    let second_order_t = welch_t(&v0, &v1).abs();
    let max_abs_t = first_order_t.max(second_order_t);

    DudectReport {
        max_abs_t,
        first_order_t,
        second_order_t,
        worst_crop_pct,
        median_ticks,
        reps,
        samples: times.len(),
    }
}

/// Evaluates one `dudect` case and returns its report without asserting (used by self-check tests).
pub fn evaluate_case<T, Prep, Run>(cfg: DudectConfig, mut prep: Prep, mut run: Run) -> DudectReport
where
    Prep: FnMut(u8, &mut SplitMix64) -> T,
    Run: FnMut(&mut T, usize),
{
    pin_to_perf_core_once();
    let settings = RuntimeSettings::from_env();
    let samples = settings.scaled_samples(cfg.base_samples);
    let reps = calibrate_reps(cfg, &mut prep, &mut run);
    measure_once(
        cfg,
        samples,
        reps,
        0x6475_6465_6374_0001 ^ (samples as u64),
        &mut prep,
        &mut run,
    )
}

/// Runs a single-tier `dudect` case (for tier-independent constant-time primitives) and asserts pass.
pub fn run_single_tier<T, Prep, Run>(label: &str, cfg: DudectConfig, mut prep: Prep, mut run: Run)
where
    Prep: FnMut(u8, &mut SplitMix64) -> T,
    Run: FnMut(&mut T, usize),
{
    pin_to_perf_core_once();
    let settings = RuntimeSettings::from_env();
    let samples = settings.scaled_samples(cfg.base_samples);
    let reps = calibrate_reps(cfg, &mut prep, &mut run);
    let seed = 0x6475_6465_6374_0001 ^ (samples as u64);

    let mut report = measure_once(cfg, samples, reps, seed, &mut prep, &mut run);
    if report.max_abs_t >= settings.max_t {
        report = measure_once(
            cfg,
            samples,
            reps,
            seed ^ 0x9e37_79b9_7f4a_7c15,
            &mut prep,
            &mut run,
        );
    }

    println!(
        "dudect {label:<30}: max|t|={:5.2} (t1={:5.2} @{:>3}%, t2={:5.2}, reps={:>2}, n={:>6}, med={} {TICK_UNIT})",
        report.max_abs_t,
        report.first_order_t,
        report.worst_crop_pct,
        report.second_order_t,
        report.reps,
        report.samples,
        report.median_ticks,
    );
    assert!(
        report.max_abs_t < settings.max_t,
        "dudect {label}: potential timing leak (max |t| = {:.2} >= {:.2}, t1={:.2} @{}%, t2={:.2})",
        report.max_abs_t,
        settings.max_t,
        report.first_order_t,
        report.worst_crop_pct,
        report.second_order_t,
    );
}

/// Sweeps every active CPU tier on the host (or top tier if `TURKEY_DUDECT_TIERS=top`) and runs
/// `body` for each tier. Inside `body`, call [`run_single_tier`] for each timing check.
pub fn sweep_tiers(suite_name: &str, mut body: impl FnMut(&str)) {
    pin_to_perf_core_once();
    let guard = CapWriteGuard::enter();
    let settings = RuntimeSettings::from_env();

    let masks: Vec<u64> = match settings.tiers {
        TierMode::TopOnly => vec![u64::MAX],
        TierMode::All => discover_tiers(&guard),
    };

    for (idx, &mask) in masks.iter().enumerate() {
        let _ = set_cap_mask(mask);
        let tier_label = format_caps_short(caps());
        println!(
            "--- dudect [{suite_name}] tier {}/{}: [{tier_label}] ---",
            idx + 1,
            masks.len()
        );
        body(&tier_label);
    }
    let _ = set_cap_mask(u64::MAX);
}
