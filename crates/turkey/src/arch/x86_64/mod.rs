macro_rules! define_x86_asm_macros {
    ($abi_dir:literal) => {
        macro_rules! include_x86_asm {
            ($rel:literal) => {
                core::arch::global_asm!(
                    include_str!(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/asm-gen/",
                        $abi_dir,
                        "/",
                        $rel
                    )),
                    options(raw, att_syntax)
                );
            };
        }

        macro_rules! include_x86_s2n_asm {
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

#[cfg(target_os = "windows")]
define_x86_asm_macros!("x86_64-win64");
#[cfg(target_os = "macos")]
define_x86_asm_macros!("x86_64-macho");
#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
define_x86_asm_macros!("x86_64-sysv");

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

use core::arch::x86_64::__cpuid_count;

use crate::cpu::{CAP_X86_NATIVE_512, CpuCaps};

/// # Safety
/// Caller must verify CPUID leaf 1 ECX bit 27 (`OSXSAVE`) is set before invoking.
#[inline(always)]
unsafe fn xgetbv0() -> u64 {
    let eax: u32;
    let edx: u32;
    // SAFETY: Caller verified OSXSAVE is enabled; `xgetbv` reads XCR0 (ecx=0).
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") eax,
            out("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    (u64::from(edx) << 32) | u64::from(eax)
}

#[inline]
fn cpuid_count(leaf: u32, sub_leaf: u32) -> core::arch::x86_64::CpuidResult {
    // `__cpuid_count` became safe in Rust 1.94; keep the unsafe block for MSRV 1.89.
    #[allow(unused_unsafe)]
    // SAFETY: CPUID is always available on x86-64.
    unsafe {
        __cpuid_count(leaf, sub_leaf)
    }
}

#[must_use]
pub(crate) fn detect_cpu_caps() -> u64 {
    let r0 = cpuid_count(0, 0);
    let max_leaf = r0.eax;
    if max_leaf < 1 {
        return 0;
    }

    let r1 = cpuid_count(1, 0);
    let ecx1 = r1.ecx;

    let has_pclmul = (ecx1 >> 1) & 1;
    let has_ssse3 = (ecx1 >> 9) & 1;
    let has_sse41 = (ecx1 >> 19) & 1;
    let has_sse42 = (ecx1 >> 20) & 1;
    let has_popcnt = (ecx1 >> 23) & 1;
    let has_aes = (ecx1 >> 25) & 1;
    let has_osxsave = (ecx1 >> 27) & 1;
    let has_avx = (ecx1 >> 28) & 1;

    let (os_avx, os_avx512) = if has_osxsave != 0 {
        // SAFETY: `has_osxsave != 0` guarantees XGETBV is enabled by the OS.
        let xcr0 = unsafe { xgetbv0() };
        (
            u32::from((xcr0 & 0x06) == 0x06),
            u32::from((xcr0 & 0xe6) == 0xe6),
        )
    } else {
        (0, 0)
    };

    let (ebx7, ecx7, eax7_1) = if max_leaf >= 7 {
        let r7 = cpuid_count(7, 0);
        let eax7_1 = if r7.eax >= 1 {
            cpuid_count(7, 1).eax
        } else {
            0
        };
        (r7.ebx, r7.ecx, eax7_1)
    } else {
        (0, 0, 0)
    };

    let has_bmi1 = (ebx7 >> 3) & 1;
    let has_avx2 = (ebx7 >> 5) & 1;
    let has_bmi2 = (ebx7 >> 8) & 1;
    let has_avx512f = (ebx7 >> 16) & 1;
    let has_avx512dq = (ebx7 >> 17) & 1;
    let has_adx = (ebx7 >> 19) & 1;
    let has_ifma = (ebx7 >> 21) & 1;
    let has_sha = (ebx7 >> 29) & 1;
    let has_avx512bw = (ebx7 >> 30) & 1;
    let has_avx512vl = (ebx7 >> 31) & 1;

    let has_avx512vbmi = (ecx7 >> 1) & 1;
    let has_avx512vbmi2 = (ecx7 >> 6) & 1;
    let has_vaes = (ecx7 >> 9) & 1;
    let has_vpclmul = (ecx7 >> 10) & 1;
    let has_sha512 = eax7_1 & 1;

    let rext0 = cpuid_count(0x8000_0000, 0);
    let has_lzcnt = if rext0.eax >= 0x8000_0001 {
        (cpuid_count(0x8000_0001, 0).ecx >> 5) & 1
    } else {
        0
    };

    let baseline_ok = has_pclmul
        & has_ssse3
        & has_sse41
        & has_sse42
        & has_popcnt
        & has_aes
        & has_avx
        & os_avx
        & has_bmi1
        & has_avx2
        & has_bmi2
        & has_lzcnt;

    let mut caps = 0u64;
    if baseline_ok != 0 {
        caps |= CpuCaps::X86_BASELINE;
        if has_adx != 0 {
            caps |= CpuCaps::X86_ADX;
        }

        if has_sha != 0 {
            caps |= CpuCaps::X86_SHANI;
        }
        if has_sha512 != 0 {
            caps |= CpuCaps::X86_SHA512NI;
        }
        if (has_vaes & has_vpclmul) != 0 {
            caps |= CpuCaps::X86_VAES256;
        }

        // Require Ice Lake+ AVX-512 (VBMI/VBMI2) to skip Skylake-X L2 downclocking.
        let avx512_ok = os_avx512
            & has_avx512f
            & has_avx512dq
            & has_avx512bw
            & has_avx512vl
            & has_avx512vbmi
            & has_avx512vbmi2;
        if avx512_ok != 0 {
            caps |= CpuCaps::X86_AVX512;
            if (has_vaes & has_vpclmul) != 0 {
                caps |= CpuCaps::X86_VAES;
                // Zen 4 (family 0x19) and mobile Zen 5 APUs (Strix Point 0x24, Krackan Point 0x60)
                // double-pump 512-bit VAES over 256-bit pipes; Intel AVX-512 and full Zen 5+
                // have native 512-bit VAES pipes.
                let base_model = (r1.eax >> 4) & 0xf;
                let base_fam = (r1.eax >> 8) & 0xf;
                let ext_model = (r1.eax >> 16) & 0xf;
                let ext_fam = (r1.eax >> 20) & 0xff;
                let disp_fam = if base_fam == 0xf {
                    base_fam + ext_fam
                } else {
                    base_fam
                };
                let disp_model = if base_fam == 0x6 || base_fam == 0xf {
                    (ext_model << 4) | base_model
                } else {
                    base_model
                };
                let is_amd =
                    r0.ebx == 0x6874_7541 && r0.edx == 0x6974_6e65 && r0.ecx == 0x444d_4163;
                let is_amd_256_fpu = is_amd
                    && (disp_fam == 0x19
                        || (disp_fam == 0x1a && (disp_model == 0x24 || disp_model == 0x60)));
                if !is_amd_256_fpu {
                    caps |= CAP_X86_NATIVE_512;
                }
            }
            if has_ifma != 0 {
                caps |= CpuCaps::X86_AVX512_IFMA;
            }
        }
    }

    caps
}
