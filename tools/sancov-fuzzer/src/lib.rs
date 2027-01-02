//! Pure-Rust LLVM SanitizerCoverage (`-C passes=sancov-module`) coverage-guided fuzz driver.
//!
//! Drop-in replacement for `libfuzzer-sys` when cross-compiling `#![no_main]` fuzz targets to
//! static `aarch64-unknown-linux-musl` binaries for on-device Android ARM64 fuzzing without a C++
//! cross-toolchain.

#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::{CStr, c_char, c_int};
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub use arbitrary;

const MAX_COV_RANGES: usize = 256;
const DEFAULT_MAX_LEN: usize = 16_384;
const DEFAULT_SECS: u64 = 15;

// Registered from `.init_array` before `main`, so these must stay lock-free and allocation-free.
static COV_PTRS: [AtomicPtr<u8>; MAX_COV_RANGES] =
    [const { AtomicPtr::new(ptr::null_mut()) }; MAX_COV_RANGES];
static COV_LENS: [AtomicUsize; MAX_COV_RANGES] = [const { AtomicUsize::new(0) }; MAX_COV_RANGES];
static COV_COUNT: AtomicUsize = AtomicUsize::new(0);

static CURRENT_INPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static ARTIFACT_PREFIX: Mutex<Option<String>> = Mutex::new(None);

/// # Safety
/// `start..stop` must denote a static writable LLVM SanitizerCoverage 8-bit counter section.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
    if start.is_null() || stop <= start {
        return;
    }
    let len = stop as usize - start as usize;
    let idx = COV_COUNT.fetch_add(1, Ordering::AcqRel);
    if idx < MAX_COV_RANGES {
        COV_PTRS[idx].store(start, Ordering::Release);
        COV_LENS[idx].store(len, Ordering::Release);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_pcs_init(_pcs_beg: *const usize, _pcs_end: *const usize) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_pc_indir(_callee: usize) {}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp1(_a: u8, _b: u8) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp2(_a: u16, _b: u16) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp4(_a: u32, _b: u32) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp8(_a: u64, _b: u64) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp1(_a: u8, _b: u8) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp2(_a: u16, _b: u16) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp4(_a: u32, _b: u32) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp8(_a: u64, _b: u64) {}
#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_switch(_val: u64, _cases: *const u64) {}

#[derive(Clone, Copy)]
pub enum Corpus {
    Keep,
    Reject,
}

pub trait FuzzResult {
    fn into_corpus(self) -> Corpus;
}

impl FuzzResult for () {
    #[inline]
    fn into_corpus(self) -> Corpus {
        Corpus::Keep
    }
}

impl FuzzResult for Corpus {
    #[inline]
    fn into_corpus(self) -> Corpus {
        self
    }
}

#[macro_export]
macro_rules! fuzz_target {
    (|$bytes:ident| $body:block) => {
        #[allow(unsafe_code)]
        const _: () = {
            #[unsafe(no_mangle)]
            pub extern "Rust" fn __turkey_sancov_target(data: &[u8]) -> $crate::Corpus {
                let $bytes: &[u8] = data;
                let res = (|| $body)();
                $crate::FuzzResult::into_corpus(res)
            }
        };
    };
    (|$bytes:ident: &[u8]| $body:block) => {
        $crate::fuzz_target!(|$bytes| $body);
    };
    (|$input:ident: $ty:ty| $body:block) => {
        #[allow(unsafe_code)]
        const _: () = {
            #[unsafe(no_mangle)]
            pub extern "Rust" fn __turkey_sancov_target(data: &[u8]) -> $crate::Corpus {
                let mut u = $crate::arbitrary::Unstructured::new(data);
                let Ok($input) = <$ty as $crate::arbitrary::Arbitrary>::arbitrary(&mut u) else {
                    return $crate::Corpus::Reject;
                };
                let res = (|| $body)();
                $crate::FuzzResult::into_corpus(res)
            }
        };
    };
}

unsafe extern "Rust" {
    fn __turkey_sancov_target(data: &[u8]) -> Corpus;
}

struct Rng64(u64);

impl Rng64 {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        // SplitMix64: fast, full-period, zero state edge cases.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    fn usize_below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

#[inline]
fn hit_bucket(count: u8) -> u8 {
    match count {
        0 => 0,
        1 => 1 << 0,
        2 => 1 << 1,
        3 => 1 << 2,
        4..=7 => 1 << 3,
        8..=15 => 1 << 4,
        16..=31 => 1 << 5,
        32..=127 => 1 << 6,
        128..=255 => 1 << 7,
    }
}

struct CovTracker {
    ranges: Vec<(*mut u8, usize)>,
    seen: Vec<u8>,
    edges: usize,
    features: usize,
}

impl CovTracker {
    fn collect() -> Self {
        let count = COV_COUNT.load(Ordering::Acquire).min(MAX_COV_RANGES);
        let mut ranges = Vec::with_capacity(count);
        let mut total = 0usize;
        for i in 0..count {
            let p = COV_PTRS[i].load(Ordering::Acquire);
            let len = COV_LENS[i].load(Ordering::Acquire);
            if !p.is_null() && len > 0 {
                ranges.push((p, len));
                total += len;
            }
        }
        Self {
            ranges,
            seen: vec![0u8; total],
            edges: 0,
            features: 0,
        }
    }

    fn reset_counters(&self) {
        for &(p, len) in &self.ranges {
            // SAFETY: `__sanitizer_cov_8bit_counters_init` registered writable static sections.
            unsafe {
                ptr::write_bytes(p, 0, len);
            }
        }
    }

    fn harvest(&mut self) -> bool {
        let mut found_new = false;
        let mut off = 0usize;
        for &(p, len) in &self.ranges {
            // SAFETY: Registered static counter section valid for `len` bytes.
            let slice = unsafe { core::slice::from_raw_parts(p, len) };
            for (i, &raw) in slice.iter().enumerate() {
                if raw == 0 {
                    continue;
                }
                let bit = hit_bucket(raw);
                let prev = self.seen[off + i];
                if (prev & bit) == 0 {
                    if prev == 0 {
                        self.edges += 1;
                    }
                    self.seen[off + i] = prev | bit;
                    self.features += 1;
                    found_new = true;
                }
            }
            off += len;
        }
        found_new
    }
}

const INTERESTING_U8: &[u8] = &[0, 1, 2, 16, 32, 64, 127, 128, 254, 255];
const INTERESTING_U16: &[u16] = &[0, 1, 255, 256, 3328, 3329, 4095, 32767, 32768, 65535];

fn mutate(buf: &mut Vec<u8>, corpus: &[Vec<u8>], max_len: usize, rng: &mut Rng64) {
    let ops = 1 + rng.usize_below(6);
    for _ in 0..ops {
        match rng.usize_below(10) {
            0 if !buf.is_empty() => {
                let i = rng.usize_below(buf.len());
                buf[i] ^= 1u8 << rng.usize_below(8);
            }
            1 if !buf.is_empty() => {
                let i = rng.usize_below(buf.len());
                buf[i] = rng.next_u64() as u8;
            }
            2 if !buf.is_empty() => {
                let i = rng.usize_below(buf.len());
                let delta = (rng.next_u64() % 71) as i16 - 35;
                buf[i] = buf[i].wrapping_add(delta as u8);
            }
            3 if !buf.is_empty() => {
                let i = rng.usize_below(buf.len());
                buf[i] = INTERESTING_U8[rng.usize_below(INTERESTING_U8.len())];
            }
            4 if buf.len() >= 2 => {
                let i = rng.usize_below(buf.len() - 1);
                let v = INTERESTING_U16[rng.usize_below(INTERESTING_U16.len())].to_le_bytes();
                buf[i..i + 2].copy_from_slice(&v);
            }
            5 if buf.len() < max_len => {
                let add = (1 + rng.usize_below(64)).min(max_len - buf.len());
                let pos = rng.usize_below(buf.len() + 1);
                let b = rng.next_u64() as u8;
                let repeated = (rng.next_u64() & 1) == 0;
                buf.splice(
                    pos..pos,
                    (0..add).map(|_| if repeated { b } else { rng.next_u64() as u8 }),
                );
            }
            6 if buf.len() > 1 => {
                let del = 1 + rng.usize_below(buf.len().min(64));
                let pos = rng.usize_below(buf.len() - del + 1);
                buf.drain(pos..pos + del);
            }
            7 if buf.len() >= 4 => {
                let len = 1 + rng.usize_below((buf.len() / 2).min(64));
                let src = rng.usize_below(buf.len() - len + 1);
                let dst = rng.usize_below(buf.len() - len + 1);
                buf.copy_within(src..src + len, dst);
            }
            8 if !corpus.is_empty() && buf.len() < max_len => {
                let other = &corpus[rng.usize_below(corpus.len())];
                if !other.is_empty() {
                    let cut_a = rng.usize_below(buf.len() + 1);
                    let cut_b = rng.usize_below(other.len());
                    buf.truncate(cut_a);
                    let take = (other.len() - cut_b).min(max_len - buf.len());
                    buf.extend_from_slice(&other[cut_b..cut_b + take]);
                }
            }
            _ => {
                let new_len = rng.usize_below(max_len.min(512) + 1);
                buf.resize(new_len, 0);
                for slot in buf.iter_mut() {
                    *slot = rng.next_u64() as u8;
                }
            }
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn parse_args(argc: c_int, argv: *const *const c_char) -> (Option<PathBuf>, u64, usize, u64) {
    let mut corpus_dir = None;
    let mut max_secs = DEFAULT_SECS;
    let mut max_len = DEFAULT_MAX_LEN;
    let mut seed = 0x7475_726b_6579_4152u64;

    for i in 1..argc.max(0) as usize {
        // SAFETY: `argv` has `argc` non-null C-string entries from the OS loader.
        let arg_ptr = unsafe { *argv.add(i) };
        if arg_ptr.is_null() {
            continue;
        }
        // SAFETY: OS `argv[i]` is NUL-terminated.
        let Ok(arg) = unsafe { CStr::from_ptr(arg_ptr) }.to_str() else {
            continue;
        };
        if let Some(v) = arg.strip_prefix("-max_total_time=") {
            if let Ok(s) = v.parse::<u64>() {
                max_secs = s;
            }
        } else if let Some(v) = arg.strip_prefix("-max_len=") {
            if let Ok(l) = v.parse::<usize>() {
                max_len = l.max(1);
            }
        } else if let Some(v) = arg.strip_prefix("-seed=") {
            if let Ok(s) = v.parse::<u64>() {
                seed = s;
            }
        } else if let Some(v) = arg.strip_prefix("-artifact_prefix=") {
            if let Ok(mut guard) = ARTIFACT_PREFIX.lock() {
                *guard = Some(v.to_owned());
            }
        } else if !arg.starts_with('-') && corpus_dir.is_none() {
            corpus_dir = Some(PathBuf::from(arg));
        }
    }

    (corpus_dir, max_secs, max_len, seed)
}

#[unsafe(no_mangle)]
pub extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    let (corpus_dir, max_secs, max_len, seed) = parse_args(argc, argv);

    std::panic::set_hook(Box::new(|info| {
        eprintln!("CRASH: {info}");
        if let Ok(inp) = CURRENT_INPUT.lock() {
            let h = fnv1a_64(&inp);
            eprintln!("CRASH_LEN: {} HASH: {h:016x}", inp.len());
            if let Ok(pref) = ARTIFACT_PREFIX.lock()
                && let Some(p) = pref.as_deref()
            {
                let path = format!("{p}crash-{h:016x}");
                let _ = fs::write(&path, &*inp);
                eprintln!("ARTIFACT: {path}");
            }
        }
        std::process::abort();
    }));

    let mut cov = CovTracker::collect();
    let mut rng = Rng64::new(seed);
    let mut corpus: Vec<Vec<u8>> = Vec::new();

    if let Some(ref dir) = corpus_dir
        && let Ok(entries) = fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            if let Ok(bytes) = fs::read(entry.path())
                && bytes.len() <= max_len
            {
                corpus.push(bytes);
            }
        }
    }
    if corpus.is_empty() {
        corpus.push(Vec::new());
        corpus.push(vec![0u8; 32]);
        corpus.push(vec![0xffu8; 64]);
        corpus.push((0u8..=255).collect());
        corpus.push(vec![0x5au8; 512]);
    }

    let mut executed = 0u64;
    let mut new_units = 0u64;
    let start = Instant::now();
    let deadline = Duration::from_secs(max_secs);

    // Run initial seed corpus first.
    let initial = corpus.clone();
    for unit in &initial {
        if let Ok(mut cur) = CURRENT_INPUT.lock() {
            cur.clear();
            cur.extend_from_slice(unit);
        }
        cov.reset_counters();
        // SAFETY: Generated by `fuzz_target!` in the binary crate.
        let _ = unsafe { __turkey_sancov_target(unit) };
        let _ = cov.harvest();
        executed += 1;
    }

    let mut scratch = Vec::with_capacity(max_len);
    while start.elapsed() < deadline {
        let base = &corpus[rng.usize_below(corpus.len())];
        scratch.clear();
        scratch.extend_from_slice(base);
        mutate(&mut scratch, &corpus, max_len, &mut rng);

        if let Ok(mut cur) = CURRENT_INPUT.lock() {
            cur.clear();
            cur.extend_from_slice(&scratch);
        }
        cov.reset_counters();
        // SAFETY: Generated by `fuzz_target!` in the binary crate.
        let res = unsafe { __turkey_sancov_target(&scratch) };
        executed += 1;

        if matches!(res, Corpus::Keep) && cov.harvest() {
            let unit = scratch.clone();
            if let Some(ref dir) = corpus_dir {
                let h = fnv1a_64(&unit);
                let _ = fs::write(dir.join(format!("{h:016x}")), &unit);
            }
            corpus.push(unit);
            new_units += 1;
        }
    }

    let elapsed = start.elapsed().as_secs_f64().max(1e-6);
    let eps = (executed as f64 / elapsed) as u64;
    let total_bytes: usize = corpus.iter().map(Vec::len).sum();
    println!(
        "DONE cov: {} ft: {} corp: {}/{}b units: {} exec/s: {} new: {} ranges: {}",
        cov.edges,
        cov.features,
        corpus.len(),
        total_bytes,
        executed,
        eps,
        new_units,
        cov.ranges.len(),
    );
    0
}
