macro_rules! define_arm64_asm_macro {
    ($abi_dir:literal) => {
        macro_rules! include_arm64_asm {
            ($rel:literal) => {
                core::arch::global_asm!(
                    include_str!(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/asm-gen/",
                        $abi_dir,
                        "/",
                        $rel
                    )),
                    options(raw)
                );
            };
        }
    };
}

#[cfg(target_os = "macos")]
define_arm64_asm_macro!("aarch64-macho");
#[cfg(target_os = "windows")]
define_arm64_asm_macro!("aarch64-win64");
#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
define_arm64_asm_macro!("aarch64-elf");

pub(crate) mod aegis;
pub(crate) mod aes;
pub(crate) mod blake3;
pub(crate) mod chacha;
pub(crate) mod curve25519;
pub(crate) mod keccak;
pub(crate) mod mldsa;
pub(crate) mod mlkem;
pub(crate) mod rng;
pub(crate) mod sha256;
pub(crate) mod sha512;
pub(crate) mod slhdsa_sha2;

use crate::cpu::{CpuCaps, caps_fast};

const DIT_BIT: u64 = 1u64 << 24;

#[inline(always)]
#[must_use]
pub(crate) fn dit_enter() -> u64 {
    if (caps_fast() & CpuCaps::ARM64_DIT) == 0 {
        return DIT_BIT;
    }
    let prev: u64;
    // SAFETY: `CpuCaps::ARM64_DIT` verified FEAT_DIT is supported on this CPU.
    // Omit `nomem` on the `msr` write so LLVM cannot reorder memory ops across the DIT boundary.
    unsafe {
        core::arch::asm!(
            "mrs {0}, S3_3_C4_C2_5",
            out(reg) prev,
            options(nomem, nostack, preserves_flags)
        );
        if (prev & DIT_BIT) == 0 {
            core::arch::asm!(
                "msr S3_3_C4_C2_5, {0}",
                in(reg) DIT_BIT,
                options(nostack, preserves_flags)
            );
        }
    }
    prev
}

#[inline(always)]
pub(crate) fn dit_exit(prev: u64) {
    if (prev & DIT_BIT) == 0 {
        // SAFETY: `prev` can only have `DIT_BIT == 0` when `dit_enter` verified FEAT_DIT.
        // Omit `nomem` so LLVM cannot sink secret memory ops past the DIT exit.
        unsafe {
            core::arch::asm!("msr S3_3_C4_C2_5, xzr", options(nostack, preserves_flags));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[must_use]
pub(crate) fn detect_cpu_caps() -> u64 {
    unsafe extern "C" {
        fn getauxval(kind: core::ffi::c_ulong) -> core::ffi::c_ulong;
    }
    const AT_HWCAP: core::ffi::c_ulong = 16;
    const AT_HWCAP2: core::ffi::c_ulong = 26;
    // SAFETY: `getauxval` is provided by libc/bionic on Linux and Android.
    let (hwcap, hwcap2): (u64, u64) = unsafe { (getauxval(AT_HWCAP), getauxval(AT_HWCAP2)) };

    let mut caps = 0u64;
    if (hwcap & (1u64 << 1)) != 0 {
        caps |= CpuCaps::ARM64_NEON;
        if (hwcap & (1u64 << 3)) != 0 {
            caps |= CpuCaps::ARM64_AES;
        }
        if (hwcap & (1u64 << 4)) != 0 {
            caps |= CpuCaps::ARM64_PMULL;
        }
        if (hwcap & (1u64 << 6)) != 0 {
            caps |= CpuCaps::ARM64_SHA2;
        }
        if (hwcap & (1u64 << 17)) != 0 {
            caps |= CpuCaps::ARM64_SHA3;
        }
        if (hwcap & (1u64 << 21)) != 0 {
            caps |= CpuCaps::ARM64_SHA512;
        }
        // Require both SVE and SVE2 (some Apple M4 hypervisor guests advertise SVE2 without SVE).
        if (hwcap & (1u64 << 22)) != 0 && (hwcap2 & (1u64 << 1)) != 0 {
            caps |= CpuCaps::ARM64_SVE2;
        }
    }
    if (hwcap & (1u64 << 24)) != 0 {
        caps |= CpuCaps::ARM64_DIT;
    }
    if (hwcap & (1u64 << 29)) != 0 {
        caps |= CpuCaps::ARM64_SB;
    }
    caps
}

#[cfg(target_os = "macos")]
#[must_use]
pub(crate) fn detect_cpu_caps() -> u64 {
    unsafe extern "C" {
        fn sysctlbyname(
            name: *const core::ffi::c_char,
            oldp: *mut core::ffi::c_void,
            oldlenp: *mut usize,
            newp: *mut core::ffi::c_void,
            newlen: usize,
        ) -> core::ffi::c_int;
    }
    fn has_flag(name: &core::ffi::CStr) -> bool {
        let mut val: core::ffi::c_int = 0;
        let mut len = core::mem::size_of::<core::ffi::c_int>();
        // SAFETY: Valid NUL-terminated name and properly sized `val` buffer.
        let rc = unsafe {
            sysctlbyname(
                name.as_ptr(),
                (&mut val as *mut core::ffi::c_int).cast(),
                &mut len,
                core::ptr::null_mut(),
                0,
            )
        };
        rc == 0 && val != 0
    }

    let mut caps = CpuCaps::ARM64_BASELINE;
    if has_flag(c"hw.optional.arm.FEAT_SHA3") || has_flag(c"hw.optional.armv8_2_sha3") {
        caps |= CpuCaps::ARM64_SHA3;
    }
    if has_flag(c"hw.optional.arm.FEAT_SHA512") || has_flag(c"hw.optional.armv8_2_sha512") {
        caps |= CpuCaps::ARM64_SHA512;
    }
    if has_flag(c"hw.optional.arm.FEAT_DIT") {
        caps |= CpuCaps::ARM64_DIT;
    }
    if has_flag(c"hw.optional.arm.FEAT_SB") {
        caps |= CpuCaps::ARM64_SB;
    }
    caps
}

#[cfg(target_os = "windows")]
#[must_use]
pub(crate) fn detect_cpu_caps() -> u64 {
    unsafe extern "system" {
        fn IsProcessorFeaturePresent(feature: u32) -> i32;
    }
    let mut caps = CpuCaps::ARM64_NEON;
    // SAFETY: Standard Win32 kernel32 API taking plain feature IDs.
    unsafe {
        if IsProcessorFeaturePresent(30) != 0 {
            caps |= CpuCaps::ARM64_AES | CpuCaps::ARM64_PMULL | CpuCaps::ARM64_SHA2;
        }
        if IsProcessorFeaturePresent(64) != 0 {
            caps |= CpuCaps::ARM64_SHA3;
        }
        if IsProcessorFeaturePresent(65) != 0 {
            caps |= CpuCaps::ARM64_SHA512;
        }
        if IsProcessorFeaturePresent(46) != 0 && IsProcessorFeaturePresent(47) != 0 {
            caps |= CpuCaps::ARM64_SVE2;
        }
        // Windows `IsProcessorFeaturePresent` has no `PF_ARM_*` ID for `FEAT_DIT`/`FEAT_SB`.
    }
    caps
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
#[must_use]
pub(crate) fn detect_cpu_caps() -> u64 {
    CpuCaps::ARM64_NEON
}
