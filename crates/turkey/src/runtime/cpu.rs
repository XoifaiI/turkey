use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch;

const CAP_INIT_BIT: u64 = 1u64 << 63;
/// Internal microarchitecture hint: native 512-bit VAES pipes (Intel AVX-512, full Zen 5+).
pub(crate) const CAP_X86_NATIVE_512: u64 = 1u64 << 48;
const CAP_PUBLIC_MASK: u64 = !(CAP_INIT_BIT | CAP_X86_NATIVE_512);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CpuCaps(u64);

impl CpuCaps {
    pub const X86_BASELINE: u64 = 1u64 << 0; // AVX2 + AES-NI + PCLMUL + BMI1/2 + ADX
    pub const X86_SHANI: u64 = 1u64 << 1;
    pub const X86_SHA512NI: u64 = 1u64 << 2;
    pub const X86_VAES256: u64 = 1u64 << 3;
    pub const X86_AVX512: u64 = 1u64 << 4;
    pub const X86_VAES: u64 = 1u64 << 5;
    pub const X86_AVX512_IFMA: u64 = 1u64 << 6;
    pub const X86_ADX: u64 = 1u64 << 7;

    pub const ARM64_NEON: u64 = 1u64 << 16;
    pub const ARM64_AES: u64 = 1u64 << 17;
    pub const ARM64_PMULL: u64 = 1u64 << 18;
    pub const ARM64_SHA2: u64 = 1u64 << 19;
    pub const ARM64_SHA3: u64 = 1u64 << 20;
    pub const ARM64_SHA512: u64 = 1u64 << 21;
    pub const ARM64_DIT: u64 = 1u64 << 22;
    pub const ARM64_SB: u64 = 1u64 << 23;
    pub const ARM64_SVE2: u64 = 1u64 << 24;
    pub const ARM64_BASELINE: u64 =
        Self::ARM64_NEON | Self::ARM64_AES | Self::ARM64_PMULL | Self::ARM64_SHA2;

    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn contains(self, required: u64) -> bool {
        (self.0 & required) == required
    }
}

const CAP_NAMES: &[(u64, &str)] = &[
    (CpuCaps::X86_BASELINE, "AVX2/AES-NI/PCLMUL"),
    (CpuCaps::X86_SHANI, "SHA-NI"),
    (CpuCaps::X86_SHA512NI, "SHA512NI"),
    (CpuCaps::X86_VAES256, "VAES256"),
    (CpuCaps::X86_AVX512, "AVX-512"),
    (CpuCaps::X86_VAES, "VAES/VPCLMUL"),
    (CpuCaps::X86_AVX512_IFMA, "IFMA"),
    (CpuCaps::X86_ADX, "ADX"),
    (CpuCaps::ARM64_NEON, "NEON"),
    (CpuCaps::ARM64_AES, "AES"),
    (CpuCaps::ARM64_PMULL, "PMULL"),
    (CpuCaps::ARM64_SHA2, "SHA2"),
    (CpuCaps::ARM64_SHA3, "SHA3"),
    (CpuCaps::ARM64_SHA512, "SHA512"),
    (CpuCaps::ARM64_DIT, "DIT"),
    (CpuCaps::ARM64_SB, "SB"),
    (CpuCaps::ARM64_SVE2, "SVE2"),
];

impl fmt::Display for CpuCaps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for &(bit, name) in CAP_NAMES {
            if (self.0 & bit) != 0 {
                if !first {
                    f.write_str(" ")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        if first {
            f.write_str("none")?;
        }
        Ok(())
    }
}

static DETECTED_CACHE: AtomicU64 = AtomicU64::new(0);
static EFFECTIVE_CACHE: AtomicU64 = AtomicU64::new(0);

fn ensure_detected() -> u64 {
    let cached = DETECTED_CACHE.load(Ordering::Acquire);
    if (cached & CAP_INIT_BIT) != 0 {
        return cached & !CAP_INIT_BIT;
    }
    let probed = apply_mask(arch::detect_cpu_caps() & !CAP_INIT_BIT, u64::MAX);
    DETECTED_CACHE.store(probed | CAP_INIT_BIT, Ordering::Release);
    probed
}

fn apply_mask(detected: u64, mask: u64) -> u64 {
    // Never mask off ARM64 DIT/SB side-channel hardening.
    let keep_hardening = detected & (CpuCaps::ARM64_DIT | CpuCaps::ARM64_SB);
    let mut eff = (detected & mask) | keep_hardening;

    // Enforce ISA dependency closure so dispatch invariants always hold.
    if (eff & CpuCaps::X86_BASELINE) == 0 {
        eff &= !(CpuCaps::X86_SHANI
            | CpuCaps::X86_SHA512NI
            | CpuCaps::X86_VAES256
            | CpuCaps::X86_AVX512
            | CpuCaps::X86_VAES
            | CpuCaps::X86_AVX512_IFMA
            | CpuCaps::X86_ADX
            | CAP_X86_NATIVE_512);
    }
    if (eff & CpuCaps::X86_AVX512) == 0 {
        eff &= !(CpuCaps::X86_VAES | CpuCaps::X86_AVX512_IFMA | CAP_X86_NATIVE_512);
    }
    if (eff & CpuCaps::X86_VAES256) == 0 {
        eff &= !(CpuCaps::X86_VAES | CAP_X86_NATIVE_512);
    }
    if (eff & CpuCaps::X86_VAES) == 0 {
        eff &= !CAP_X86_NATIVE_512;
    }
    if (eff & CpuCaps::ARM64_NEON) == 0 {
        eff &= !(CpuCaps::ARM64_AES
            | CpuCaps::ARM64_PMULL
            | CpuCaps::ARM64_SHA2
            | CpuCaps::ARM64_SHA3
            | CpuCaps::ARM64_SHA512
            | CpuCaps::ARM64_SVE2);
    }
    if (eff & CpuCaps::ARM64_BASELINE) != CpuCaps::ARM64_BASELINE {
        eff &= !(CpuCaps::ARM64_SHA3 | CpuCaps::ARM64_SHA512 | CpuCaps::ARM64_SVE2);
    }
    if (eff & CpuCaps::ARM64_SHA3) == 0 {
        eff &= !CpuCaps::ARM64_SVE2;
    }
    eff
}

#[must_use]
pub fn caps() -> CpuCaps {
    CpuCaps(caps_fast() & CAP_PUBLIC_MASK)
}

pub fn set_cap_mask(mask: u64) -> CpuCaps {
    CpuCaps(set_cap_mask_raw(mask) & CAP_PUBLIC_MASK)
}

#[doc(hidden)]
pub fn set_cap_mask_raw(mask: u64) -> u64 {
    let detected = ensure_detected();
    let eff = apply_mask(detected, mask);
    EFFECTIVE_CACHE.store(eff | CAP_INIT_BIT, Ordering::Release);
    eff
}

#[inline(always)]
pub(crate) fn caps_fast() -> u64 {
    let cached = EFFECTIVE_CACHE.load(Ordering::Relaxed);
    if (cached & CAP_INIT_BIT) != 0 {
        return cached & !CAP_INIT_BIT;
    }
    let detected = ensure_detected();
    match EFFECTIVE_CACHE.compare_exchange(
        0,
        detected | CAP_INIT_BIT,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => detected,
        Err(existing) => existing & !CAP_INIT_BIT,
    }
}

#[cfg(test)]
pub(crate) static CAP_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) struct CapMaskGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl CapMaskGuard {
    pub(crate) fn new() -> Self {
        let lock = CAP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ = set_cap_mask(u64::MAX);
        Self { _lock: lock }
    }
}

#[cfg(test)]
impl Drop for CapMaskGuard {
    fn drop(&mut self) {
        let _ = set_cap_mask(u64::MAX);
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) const TEST_BASELINE_MASK: u64 = CpuCaps::X86_BASELINE | CpuCaps::X86_ADX;

#[cfg(all(test, target_arch = "aarch64"))]
pub(crate) const TEST_BASELINE_MASK: u64 = CpuCaps::ARM64_BASELINE;

#[cfg(target_arch = "x86_64")]
#[doc(hidden)]
pub const TEST_TIER_MASKS: &[u64] = &[
    CpuCaps::X86_BASELINE | CpuCaps::X86_ADX,
    CpuCaps::X86_BASELINE | CpuCaps::X86_ADX | CpuCaps::X86_SHANI,
    CpuCaps::X86_BASELINE | CpuCaps::X86_ADX | CpuCaps::X86_VAES256,
    CpuCaps::X86_BASELINE | CpuCaps::X86_ADX | CpuCaps::X86_AVX512,
    CpuCaps::X86_BASELINE
        | CpuCaps::X86_ADX
        | CpuCaps::X86_VAES256
        | CpuCaps::X86_AVX512
        | CpuCaps::X86_VAES,
    CpuCaps::X86_BASELINE
        | CpuCaps::X86_ADX
        | CpuCaps::X86_VAES256
        | CpuCaps::X86_AVX512
        | CpuCaps::X86_VAES
        | CAP_X86_NATIVE_512,
    CpuCaps::X86_BASELINE | CpuCaps::X86_ADX | CpuCaps::X86_AVX512 | CpuCaps::X86_AVX512_IFMA,
    u64::MAX,
];

#[cfg(target_arch = "aarch64")]
#[doc(hidden)]
pub const TEST_TIER_MASKS: &[u64] = &[
    CpuCaps::ARM64_BASELINE,
    CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA3,
    CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA512,
    CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA3 | CpuCaps::ARM64_SHA512,
    u64::MAX,
];

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[doc(hidden)]
pub const TEST_TIER_MASKS: &[u64] = &[u64::MAX];

pub(crate) struct Backend<T: 'static> {
    pub required_caps: u64,
    pub ops: &'static T,
}

#[inline]
#[must_use]
pub(crate) fn dispatch_pick<T: 'static>(backends: &[Backend<T>]) -> Option<&'static T> {
    let active = caps_fast();
    for entry in backends {
        if (active & entry.required_caps) == entry.required_caps {
            return Some(entry.ops);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_mask_enforces_x86_closure_and_monotonicity() {
        let full_x86 = CpuCaps::X86_BASELINE
            | CpuCaps::X86_SHANI
            | CpuCaps::X86_SHA512NI
            | CpuCaps::X86_VAES256
            | CpuCaps::X86_AVX512
            | CpuCaps::X86_VAES
            | CpuCaps::X86_AVX512_IFMA
            | CpuCaps::X86_ADX
            | CAP_X86_NATIVE_512;

        assert_eq!(apply_mask(0, u64::MAX), 0);
        assert_eq!(apply_mask(full_x86, u64::MAX), full_x86);
        assert_eq!(apply_mask(full_x86, !CpuCaps::X86_BASELINE), 0);

        let no_512 = apply_mask(full_x86, !CpuCaps::X86_AVX512);
        assert_eq!(
            no_512
                & (CpuCaps::X86_AVX512
                    | CpuCaps::X86_VAES
                    | CpuCaps::X86_AVX512_IFMA
                    | CAP_X86_NATIVE_512),
            0
        );
        assert_ne!(no_512 & CpuCaps::X86_BASELINE, 0);
        assert_ne!(no_512 & CpuCaps::X86_VAES256, 0);

        let no_vaes256 = apply_mask(full_x86, !CpuCaps::X86_VAES256);
        assert_eq!(
            no_vaes256 & (CpuCaps::X86_VAES256 | CpuCaps::X86_VAES | CAP_X86_NATIVE_512),
            0
        );
        assert_ne!(no_vaes256 & CpuCaps::X86_AVX512, 0);

        let no_vaes = apply_mask(full_x86, !CpuCaps::X86_VAES);
        assert_eq!(no_vaes & (CpuCaps::X86_VAES | CAP_X86_NATIVE_512), 0);
        assert_ne!(no_vaes & CpuCaps::X86_VAES256, 0);

        // Monotonicity: a subset mask yields a subset effective capability set.
        let masks = [
            0u64,
            CpuCaps::X86_BASELINE,
            CpuCaps::X86_BASELINE | CpuCaps::X86_VAES256,
            CpuCaps::X86_BASELINE | CpuCaps::X86_VAES256 | CpuCaps::X86_AVX512,
            CpuCaps::X86_BASELINE | CpuCaps::X86_VAES256 | CpuCaps::X86_AVX512 | CpuCaps::X86_VAES,
            u64::MAX,
        ];
        for pair in masks.windows(2) {
            let a = apply_mask(full_x86, pair[0]);
            let b = apply_mask(full_x86, pair[1]);
            assert_eq!(a & b, a);
        }
    }

    #[test]
    fn apply_mask_enforces_arm64_closure_and_preserves_hardening() {
        let hardening = CpuCaps::ARM64_DIT | CpuCaps::ARM64_SB;
        let full_arm = CpuCaps::ARM64_BASELINE
            | CpuCaps::ARM64_SHA3
            | CpuCaps::ARM64_SHA512
            | CpuCaps::ARM64_SVE2
            | hardening;

        assert_eq!(apply_mask(full_arm, 0), hardening);
        assert_eq!(apply_mask(full_arm, !CpuCaps::ARM64_NEON), hardening);

        let partial = apply_mask(full_arm, CpuCaps::ARM64_NEON | CpuCaps::ARM64_AES);
        assert_eq!(
            partial & (CpuCaps::ARM64_SHA3 | CpuCaps::ARM64_SHA512 | CpuCaps::ARM64_SVE2),
            0
        );
        assert_eq!(partial & hardening, hardening);

        let no_sha3 = apply_mask(full_arm, !CpuCaps::ARM64_SHA3);
        assert_eq!(no_sha3 & (CpuCaps::ARM64_SHA3 | CpuCaps::ARM64_SVE2), 0);
        assert_ne!(no_sha3 & CpuCaps::ARM64_SHA512, 0);
        assert_eq!(no_sha3 & CpuCaps::ARM64_BASELINE, CpuCaps::ARM64_BASELINE);
    }

    #[test]
    fn cpu_caps_display_and_dispatch() {
        assert_eq!(std::format!("{}", CpuCaps(0)), "none");
        assert_eq!(
            std::format!("{}", CpuCaps(CpuCaps::X86_BASELINE | CpuCaps::X86_SHANI)),
            "AVX2/AES-NI/PCLMUL SHA-NI"
        );
        assert_eq!(
            std::format!(
                "{}",
                CpuCaps(CpuCaps::ARM64_NEON | CpuCaps::ARM64_DIT | CpuCaps::ARM64_SB)
            ),
            "NEON DIT SB"
        );

        let _guard = CapMaskGuard::new();
        let live = caps();
        let rendered = std::format!("{live}");
        assert!(!rendered.is_empty());
        assert_eq!(rendered, rendered.trim());

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        assert_ne!(TEST_BASELINE_MASK, 0);

        static FAST: u8 = 1;
        static BASE: u8 = 2;
        let table = [
            Backend {
                required_caps: CAP_PUBLIC_MASK,
                ops: &FAST,
            },
            Backend {
                required_caps: 0,
                ops: &BASE,
            },
        ];
        assert_eq!(dispatch_pick(&table), Some(&BASE));
        assert_eq!(dispatch_pick::<u8>(&[]), None);
    }
}
