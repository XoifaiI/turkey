use std::collections::BTreeSet;
use std::hint::black_box;

use turkey::aegis::Aegis128L;
use turkey::aes::Aes256GcmKey;
use turkey::blake3::Blake3;
use turkey::chacha::ChaCha20Poly1305;
use turkey::ct::{bit_to_mask_u64, select_u64};
use turkey::curve25519::X25519;
use turkey::keccak::Sha3_256;
use turkey::mlkem::{MLKEM_WS_BYTES, MLKEM768_EK_BYTES, MlKem768};
use turkey::rng::Rng;
use turkey::sha2::{HmacSha256, HmacSha512, Sha256, Sha512};
use turkey::xwing::XWING_WS_BYTES;
use turkey::{
    CpuCaps, Error, SELF_TEST_WS_BYTES, SecretBuf, Workspace, caps, ct_cmp, ct_cswap_bytes,
    ct_select_bytes, self_test, self_test_ws, set_cap_mask, zeroize,
};

use crate::common::{
    BrokenExecutor, BrokenMode, CapReadGuard, CapWriteGuard, ScopePool, assert_redacted,
    assert_send_sync, pattern_bytes,
};
use crate::dudect::{DEFAULT_MAX_T, DudectConfig, evaluate_case, run_single_tier};

#[test]
fn core_secret_buf_redacted() {
    let _g = CapReadGuard::enter();
    assert_send_sync::<Error>();
    assert_send_sync::<CpuCaps>();
    assert_send_sync::<SecretBuf<32>>();
    assert_redacted(&SecretBuf::new([0xdeu8; 32]));
}

#[test]
fn core_error_display_and_std_error() {
    let all = [
        Error::BadTag,
        Error::InvalidSignature,
        Error::InvalidKey,
        Error::LowOrderPoint,
        Error::InvalidInput,
        Error::BufferTooSmall,
        Error::UnsupportedCpu,
        Error::OsEntropy,
        Error::OsLockFailed,
        Error::SelfTest,
        Error::Internal,
    ];
    let mut messages = BTreeSet::new();
    for err in all {
        let rendered = format!("{err}");
        assert!(!rendered.is_empty());
        assert!(
            messages.insert(rendered),
            "duplicate Display message for {err:?}"
        );
        let dyn_err: &dyn core::error::Error = &err;
        assert!(dyn_err.source().is_none());
    }
}

#[test]
fn core_ct_primitives_exhaustive_bitflips() {
    assert_eq!(bit_to_mask_u64(0), 0);
    assert_eq!(bit_to_mask_u64(1), u64::MAX);
    assert_eq!(bit_to_mask_u64(2), 0);
    assert_eq!(bit_to_mask_u64(3), u64::MAX);

    let vals = [
        0u64,
        1,
        2,
        0x7fff_ffff,
        0x8000_0000,
        0x7fff_ffff_ffff_ffff,
        0x8000_0000_0000_0000,
        u64::MAX - 1,
        u64::MAX,
    ];
    for &a in &vals {
        for &b in &vals {
            assert_eq!(select_u64(u64::MAX, a, b), a);
            assert_eq!(select_u64(0, a, b), b);
        }
    }

    assert!(!ct_cmp(&[], &[]));
    assert!(!ct_cmp(&[0u8; 3], &[0u8; 4]));

    let a: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1));
    let mut b = a;
    assert!(ct_cmp(&a, &b));
    for pos in 0..a.len() {
        for bit in 0..8u8 {
            b[pos] ^= 1u8 << bit;
            assert!(!ct_cmp(&a, &b), "missed bit {bit} at byte {pos}");
            b[pos] ^= 1u8 << bit;
        }
    }

    let mut out = [0u8; 64];
    let other: [u8; 64] = core::array::from_fn(|i| 0xffu8.wrapping_sub(i as u8));
    ct_select_bytes(&mut out, u64::MAX, &a, &other);
    assert_eq!(out, a);
    ct_select_bytes(&mut out, 0, &a, &other);
    assert_eq!(out, other);
    ct_select_bytes(&mut [], u64::MAX, &[], &[]);

    let mut x = a;
    let mut y = other;
    ct_cswap_bytes(0, &mut x, &mut y);
    assert_eq!((x, y), (a, other));
    ct_cswap_bytes(u64::MAX, &mut x, &mut y);
    assert_eq!((x, y), (other, a));
    ct_cswap_bytes(u64::MAX, &mut [], &mut []);

    zeroize(&mut x);
    assert!(x.iter().all(|&byte| byte == 0));
}

#[test]
fn core_workspace_recovers_after_too_small_and_wipes() {
    let _g = CapReadGuard::enter();
    let mut backing = vec![0xa5u8; MLKEM_WS_BYTES.max(XWING_WS_BYTES)];

    {
        let mut short_ws = Workspace::new(&mut backing[..512]);
        assert_eq!(short_ws.capacity(), 512);
        assert_eq!(short_ws.remaining(), 512);
        let mut ek = vec![0x5au8; MLKEM768_EK_BYTES];
        assert_eq!(
            MlKem768::keygen_from_seed(&mut ek, None, &[7u8; 64], &mut short_ws),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(short_ws.remaining(), 512);
    }

    backing.fill(0x5a);
    let mut ws = Workspace::new(&mut backing);
    let mut ek = vec![0u8; MLKEM768_EK_BYTES];
    MlKem768::keygen_from_seed(&mut ek, None, &[7u8; 64], &mut ws).expect("mlkem keygen");
    assert_eq!(ws.remaining(), ws.capacity());
    ws.clear();
    assert!(backing.iter().all(|&b| b == 0));
}

#[test]
fn core_cap_mask_closure_and_unsupported_cpu() {
    let _cap = CapWriteGuard::enter();
    let orig = caps();
    assert_ne!(orig.bits(), 0, "expected supported x86-64 or AArch64 host");

    let masked = set_cap_mask(0);
    let hardening = CpuCaps::ARM64_DIT | CpuCaps::ARM64_SB;
    assert_eq!(masked.bits() & !hardening, 0);
    assert_eq!(masked.bits() & hardening, orig.bits() & hardening);

    assert_eq!(
        Aes256GcmKey::new(&[0u8; 32]).unwrap_err(),
        Error::UnsupportedCpu
    );
    assert_eq!(
        Aegis128L::seal(&[0u8; 16], &[0u8; 16], &[], &[], &mut []),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(
        ChaCha20Poly1305::seal(&[0u8; 32], &[0u8; 12], &[], &[], &mut []),
        Err(Error::UnsupportedCpu)
    );
    assert_eq!(Sha256::digest(b""), Err(Error::UnsupportedCpu));
    assert_eq!(Sha512::digest(b""), Err(Error::UnsupportedCpu));
    assert_eq!(Sha3_256::digest(b""), Err(Error::UnsupportedCpu));
    assert_eq!(Blake3::digest(b""), Err(Error::UnsupportedCpu));
    assert_eq!(HmacSha256::mac(b"k", b"m"), Err(Error::UnsupportedCpu));
    assert_eq!(HmacSha512::mac(b"k", b"m"), Err(Error::UnsupportedCpu));
    assert_eq!(
        X25519::public_from_secret(&[1u8; 32]),
        Err(Error::UnsupportedCpu)
    );

    let mut out = [0x5au8; 32];
    assert_eq!(Blake3::xof(b"abc", &mut out), Err(Error::UnsupportedCpu));
    assert!(out.iter().all(|&b| b == 0));

    let mut rng_buf = [0x5au8; 16];
    let _ = set_cap_mask(u64::MAX);
    let mut rng = Rng::from_seed(&[9u8; 32], b"").expect("rng");
    let _ = set_cap_mask(0);
    assert_eq!(rng.fill_bytes(&mut rng_buf), Err(Error::UnsupportedCpu));
    assert!(rng_buf.iter().all(|&b| b == 0));

    let restored = set_cap_mask(u64::MAX);
    assert_eq!(restored, orig);
    self_test().expect("self_test must pass after restoring caps");
}

#[test]
fn core_cpu_caps_monotonicity_closure_and_display() {
    let _cap = CapWriteGuard::enter();
    let orig = caps();
    assert_eq!(caps(), orig);
    assert!(orig.contains(0));
    assert!(orig.contains(orig.bits()));
    assert_eq!(set_cap_mask(u64::MAX), orig);

    let orig_str = format!("{orig}");
    assert!(!orig_str.is_empty());
    assert_ne!(orig_str, "none");
    assert_eq!(orig_str, orig_str.trim());

    #[cfg(target_arch = "x86_64")]
    {
        let no_base = set_cap_mask(!CpuCaps::X86_BASELINE);
        assert_eq!(
            no_base.bits()
                & (CpuCaps::X86_BASELINE
                    | CpuCaps::X86_SHANI
                    | CpuCaps::X86_SHA512NI
                    | CpuCaps::X86_VAES256
                    | CpuCaps::X86_AVX512
                    | CpuCaps::X86_VAES
                    | CpuCaps::X86_AVX512_IFMA
                    | CpuCaps::X86_ADX),
            0
        );
        assert_eq!(format!("{no_base}"), "none");

        let no_512 = set_cap_mask(!CpuCaps::X86_AVX512);
        assert_eq!(
            no_512.bits() & (CpuCaps::X86_AVX512 | CpuCaps::X86_VAES | CpuCaps::X86_AVX512_IFMA),
            0
        );
        if orig.contains(CpuCaps::X86_BASELINE) {
            assert!(no_512.contains(CpuCaps::X86_BASELINE));
        }

        let no_vaes256 = set_cap_mask(!CpuCaps::X86_VAES256);
        assert_eq!(
            no_vaes256.bits() & (CpuCaps::X86_VAES256 | CpuCaps::X86_VAES),
            0
        );

        let chain = [
            0u64,
            CpuCaps::X86_BASELINE,
            CpuCaps::X86_BASELINE | CpuCaps::X86_VAES256,
            CpuCaps::X86_BASELINE | CpuCaps::X86_VAES256 | CpuCaps::X86_AVX512,
            u64::MAX,
        ];
        for pair in chain.windows(2) {
            let a = set_cap_mask(pair[0]).bits();
            let b = set_cap_mask(pair[1]).bits();
            assert_eq!(a & b, a, "capability mask violated monotonicity");
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        let hardening = CpuCaps::ARM64_DIT | CpuCaps::ARM64_SB;
        let no_neon = set_cap_mask(!CpuCaps::ARM64_NEON);
        assert_eq!(no_neon.bits() & !hardening, 0);
        assert_eq!(no_neon.bits() & hardening, orig.bits() & hardening);

        let neon_only = set_cap_mask(CpuCaps::ARM64_NEON);
        assert_eq!(
            neon_only.bits() & (CpuCaps::ARM64_SHA3 | CpuCaps::ARM64_SHA512 | CpuCaps::ARM64_SVE2),
            0
        );
        assert_eq!(self_test(), Err(Error::UnsupportedCpu));

        if orig.contains(CpuCaps::ARM64_BASELINE) {
            let base = set_cap_mask(CpuCaps::ARM64_BASELINE);
            assert!(base.contains(CpuCaps::ARM64_BASELINE));
            self_test().expect("arm64 baseline self_test");
        }
    }

    assert_eq!(set_cap_mask(u64::MAX), orig);
}

#[test]
fn core_self_test_ws_boundaries_and_unsupported_cpu() {
    let _cap = CapWriteGuard::enter();
    let mut buf = vec![0u8; SELF_TEST_WS_BYTES];

    {
        let mut ws = Workspace::new(&mut buf);
        self_test().expect("self_test");
        self_test_ws(&mut ws).expect("self_test_ws");
    }

    {
        let mut short_ws = Workspace::new(&mut buf[..SELF_TEST_WS_BYTES - 1]);
        assert_eq!(self_test_ws(&mut short_ws), Err(Error::BufferTooSmall));
    }
    {
        let mut empty_ws = Workspace::new(&mut []);
        assert_eq!(self_test_ws(&mut empty_ws), Err(Error::BufferTooSmall));
    }

    let _ = set_cap_mask(0);
    let mut ws = Workspace::new(&mut buf);
    assert_eq!(self_test(), Err(Error::UnsupportedCpu));
    assert_eq!(self_test_ws(&mut ws), Err(Error::UnsupportedCpu));
    let _ = set_cap_mask(u64::MAX);
}

#[test]
fn core_parallel_executor_parity_zero_and_broken_modes() {
    let _g = CapReadGuard::enter();
    let pool = ScopePool {
        workers: 4,
        min_bytes: 32_768,
    };

    // Zero-length input must succeed without touching the executor.
    let empty_ref = Blake3::digest(b"").expect("empty digest");
    assert_eq!(
        Blake3::digest_parallel(b"", &BrokenExecutor(BrokenMode::SkipWorkers))
            .expect("empty parallel"),
        empty_ref
    );

    let data = pattern_bytes(256 * 1024, 0x37);
    let expected = Blake3::digest(&data).expect("serial digest");
    assert_eq!(
        Blake3::digest_parallel(&data, &pool).expect("parallel digest"),
        expected
    );

    for mode in [BrokenMode::SkipWorkers, BrokenMode::BadWorkerIndex] {
        let mut out = [0x5au8; 32];
        assert_eq!(
            Blake3::xof_parallel(&data, &mut out, &BrokenExecutor(mode)),
            Err(Error::Internal)
        );
        assert!(out.iter().all(|&b| b == 0));
    }

    let mut dup_out = [0x5au8; 32];
    let dup_res = Blake3::xof_parallel(
        &data,
        &mut dup_out,
        &BrokenExecutor(BrokenMode::DuplicateWorkerIndex),
    );
    match dup_res {
        Err(Error::Internal) => assert!(dup_out.iter().all(|&b| b == 0)),
        Ok(()) => assert_eq!(dup_out, expected),
        Err(other) => panic!("unexpected error from duplicate worker executor: {other:?}"),
    }
}

#[test]
fn core_iov_fragmented_and_empty_slices() {
    let _g = CapReadGuard::enter();
    let key32 = [0x42u8; 32];
    let key16 = [0x24u8; 16];
    let nonce12 = [0x11u8; 12];
    let nonce16 = [0x12u8; 16];
    let aad = pattern_bytes(29, 0x05);
    let pt = pattern_bytes(64, 0x09);

    // AES-256-GCM: empty slices, asymmetric fragmented splits, and BadTag wipe.
    let aes = Aes256GcmKey::new(&key32).expect("aes");
    let empty_tag = aes.seal(&nonce12, b"", b"", &mut []).expect("aes empty");
    assert_eq!(
        aes.seal_slices(&nonce12, &[], &[], &mut [])
            .expect("aes empty slices"),
        empty_tag
    );
    aes.open_slices(&nonce12, &[], &[], &empty_tag, &mut [])
        .expect("aes open empty slices");

    let mut ct_ref = [0u8; 64];
    let tag_ref = aes
        .seal(&nonce12, &aad, &pt, &mut ct_ref)
        .expect("aes seal");
    let mut c0 = [0u8; 7];
    let mut c1 = [0u8; 13];
    let mut c2 = [0u8; 44];
    let tag_s = aes
        .seal_slices(
            &nonce12,
            &[b"", &aad[..5], b"", &aad[5..], b""],
            &[&pt[..1], b"", &pt[1..18], &pt[18..21], &pt[21..]],
            &mut [&mut [], &mut c0, &mut c1, &mut [], &mut c2],
        )
        .expect("aes seal_slices");
    assert_eq!(tag_s, tag_ref);
    assert_eq!([&c0[..], &c1[..], &c2[..]].concat(), ct_ref);

    let mut p0 = [0x5au8; 19];
    let mut p1 = [0x5au8; 45];
    let mut bad_tag = tag_ref;
    bad_tag[0] ^= 0x01;
    assert_eq!(
        aes.open_slices(
            &nonce12,
            &[&aad[..]],
            &[&c0, &c1, &c2],
            &bad_tag,
            &mut [&mut [], &mut p0, &mut [], &mut p1],
        ),
        Err(Error::BadTag)
    );
    assert!(p0.iter().all(|&b| b == 0) && p1.iter().all(|&b| b == 0));

    // ChaCha20-Poly1305 and AEGIS-128L fragmented slice parity.
    let mut ch_ref = [0u8; 64];
    let ch_tag = ChaCha20Poly1305::seal(&key32, &nonce12, &aad, &pt, &mut ch_ref).expect("chacha");
    let mut ch0 = [0u8; 11];
    let mut ch1 = [0u8; 53];
    assert_eq!(
        ChaCha20Poly1305::seal_slices(
            &key32,
            &nonce12,
            &[b"", &aad[..3], &aad[3..]],
            &[&pt[..33], b"", &pt[33..]],
            &mut [&mut ch0, &mut [], &mut ch1],
        )
        .expect("chacha slices"),
        ch_tag
    );
    assert_eq!([&ch0[..], &ch1[..]].concat(), ch_ref);

    let mut ae_ref = [0u8; 64];
    let ae_tag = Aegis128L::seal(&key16, &nonce16, &aad, &pt, &mut ae_ref).expect("aegis");
    let mut ae0 = [0u8; 25];
    let mut ae1 = [0u8; 39];
    assert_eq!(
        Aegis128L::seal_slices(
            &key16,
            &nonce16,
            &[&aad[..7], b"", &aad[7..]],
            &[b"", &pt[..10], &pt[10..]],
            &mut [&mut [], &mut ae0, &mut ae1],
        )
        .expect("aegis slices"),
        ae_tag
    );
    assert_eq!([&ae0[..], &ae1[..]].concat(), ae_ref);
}

#[cfg(feature = "ctgrind")]
#[test]
fn core_ctgrind_ct_primitives() {
    use turkey::ct::{ctgrind_declassify, ctgrind_taint};
    let _g = crate::common::ValgrindCapGuard::enter();

    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    let mut out = [0u8; 64];
    crate::common::fill_pattern(&mut a, 0x11);
    crate::common::fill_pattern(&mut b, 0x22);
    let mask_bytes = u64::MAX.to_le_bytes();

    ctgrind_taint(&a);
    ctgrind_taint(&b);
    ctgrind_taint(&mask_bytes);
    let mask = u64::from_le_bytes(mask_bytes);

    let eq_same = ct_cmp(&a, &a);
    let eq_diff = ct_cmp(&a, &b);
    ct_select_bytes(&mut out, mask, &a, &b);
    ct_cswap_bytes(mask, &mut a, &mut b);

    let eq_same_b = u8::from(eq_same);
    let eq_diff_b = u8::from(eq_diff);
    ctgrind_declassify(core::slice::from_ref(&eq_same_b));
    ctgrind_declassify(core::slice::from_ref(&eq_diff_b));
    ctgrind_declassify(&out);
    ctgrind_declassify(&a);
    ctgrind_declassify(&b);
    assert_eq!((eq_same_b, eq_diff_b), (1, 0));
    assert_eq!(out, b);
}

#[test]
#[ignore = "statistical timing test; run via `cargo run -p xtask -- dudect`"]
fn core_dudect_ct_primitives() {
    let _g = CapReadGuard::enter();

    // Self-check: verify the dudect engine reliably catches a real secret-dependent branch.
    let leak = evaluate_case(
        DudectConfig::fast(),
        |cls, rng| {
            let mut x = rng.next_u64();
            if cls == 0 {
                x &= !1;
            } else {
                x |= 1;
            }
            x
        },
        |inp, reps| {
            let mut acc = *inp;
            for _ in 0..reps {
                if (acc & 1) != 0 {
                    for i in 0..32u64 {
                        acc = black_box(acc.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ i);
                    }
                } else {
                    acc = black_box(acc ^ 0x55aa);
                }
            }
            black_box(acc);
        },
    );
    println!(
        "dudect {:<30}: max|t|={:5.2} (planted-leak self-check, must be >= {:.1})",
        "planted_branch_control", leak.max_abs_t, DEFAULT_MAX_T
    );
    assert!(
        leak.max_abs_t >= DEFAULT_MAX_T,
        "dudect failed to detect planted branch leak: max |t| = {:.2}",
        leak.max_abs_t
    );

    run_single_tier(
        "ct_cmp (64B eq vs neq@0)",
        DudectConfig::fast(),
        |cls, rng| {
            let mut a = [0x42u8; 64];
            let mut b = [0x42u8; 64];
            if cls == 1 {
                rng.fill(&mut a);
                rng.fill(&mut b);
                b[0] = a[0] ^ 0x01;
            }
            (a, b)
        },
        |(a, b), reps| {
            for _ in 0..reps {
                black_box(ct_cmp(black_box(a), black_box(b)));
            }
        },
    );

    run_single_tier(
        "ct_cmp (64B neq@0 vs neq@63)",
        DudectConfig::fast(),
        |cls, rng| {
            let mut a = [0u8; 64];
            rng.fill(&mut a);
            let mut b = a;
            if cls == 0 {
                b[0] ^= 0x01;
            } else {
                b[63] ^= 0x01;
            }
            (a, b)
        },
        |(a, b), reps| {
            for _ in 0..reps {
                black_box(ct_cmp(black_box(a), black_box(b)));
            }
        },
    );

    run_single_tier(
        "ct_select_bytes (64B)",
        DudectConfig::fast(),
        |cls, rng| {
            let mut a = [0u8; 64];
            let mut b = [0u8; 64];
            rng.fill(&mut a);
            rng.fill(&mut b);
            let mask = if cls == 0 { 0u64 } else { u64::MAX };
            (mask, a, b, [0u8; 64])
        },
        |(mask, a, b, out), reps| {
            for _ in 0..reps {
                ct_select_bytes(black_box(out), black_box(*mask), black_box(a), black_box(b));
            }
        },
    );

    run_single_tier(
        "ct_cswap_bytes (64B)",
        DudectConfig::fast(),
        |cls, rng| {
            let mut a = [0u8; 64];
            let mut b = [0u8; 64];
            rng.fill(&mut a);
            rng.fill(&mut b);
            let mask = if cls == 0 { 0u64 } else { u64::MAX };
            (mask, a, b)
        },
        |(mask, a, b), reps| {
            for _ in 0..reps {
                ct_cswap_bytes(black_box(*mask), black_box(a), black_box(b));
            }
        },
    );
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod arm64_dit {
    use core::arch::asm;

    const DIT_BIT: u64 = 1u64 << 24;

    pub fn read_dit() -> bool {
        let val: u64;
        // SAFETY: Reading `S3_3_C4_C2_5` (DIT) is valid on AArch64 CPUs reporting `CpuCaps::ARM64_DIT`.
        unsafe {
            asm!("mrs {v}, S3_3_C4_C2_5", v = out(reg) val, options(nomem, nostack));
        }
        (val & DIT_BIT) != 0
    }

    pub fn write_dit(enable: bool) {
        let val: u64 = if enable { DIT_BIT } else { 0 };
        // SAFETY: Writing `S3_3_C4_C2_5` (DIT) is valid on AArch64 CPUs reporting `CpuCaps::ARM64_DIT`.
        unsafe {
            asm!("msr S3_3_C4_C2_5, {v}", v = in(reg) val, options(nomem, nostack));
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn core_arm64_dit_preserved_on_success_and_error() {
    use turkey::chacha::XChaCha20Poly1305;
    use turkey::curve25519::Ed25519Signer;
    use turkey::mldsa::{MLDSA_WS_BYTES, MLDSA44_SIG_BYTES, MlDsa44Signer, MlDsaSignOpts};
    use turkey::slhdsa::{
        SLHDSA_WS_BYTES, SlhDsaParams, SlhDsaSha2_128f, SlhDsaSha2_128fSigner, SlhDsaSignOpts,
    };

    let _cap = CapWriteGuard::enter();
    if !caps().contains(CpuCaps::ARM64_DIT) {
        eprintln!("arm64_dit test: CPU lacks FEAT_DIT, skipping");
        return;
    }

    let orig_dit = arm64_dit::read_dit();
    let mut ws_buf = vec![0u8; MLDSA_WS_BYTES.max(SLHDSA_WS_BYTES)];
    let mut ws = Workspace::new(&mut ws_buf);

    for initial in [false, true] {
        arm64_dit::write_dit(initial);
        assert_eq!(arm64_dit::read_dit(), initial);

        let key32 = [0x42u8; 32];
        let key16 = [0x42u8; 16];
        let nonce12 = [0x11u8; 12];
        let nonce24 = [0x11u8; 24];
        let mut buf = [0x33u8; 64];

        let aes = Aes256GcmKey::new(&key32).expect("aes");
        assert_eq!(arm64_dit::read_dit(), initial, "after Aes256GcmKey::new");
        let tag = aes.seal_in_place(&nonce12, b"aad", &mut buf).expect("seal");
        assert_eq!(arm64_dit::read_dit(), initial, "after Aes256GcmKey::seal");
        let mut bad = tag;
        bad[0] ^= 1;
        assert_eq!(
            aes.open_in_place(&nonce12, b"aad", &mut buf, &bad),
            Err(Error::BadTag)
        );
        assert_eq!(arm64_dit::read_dit(), initial, "after Aes256GcmKey BadTag");

        let _ = Aegis128L::seal_in_place(&key16, &key16, b"aad", &mut buf).expect("aegis");
        assert_eq!(arm64_dit::read_dit(), initial, "after Aegis128L::seal");
        let _ =
            ChaCha20Poly1305::seal_in_place(&key32, &nonce12, b"aad", &mut buf).expect("chacha");
        assert_eq!(arm64_dit::read_dit(), initial, "after ChaCha20::seal");
        let _ =
            XChaCha20Poly1305::seal_in_place(&key32, &nonce24, b"aad", &mut buf).expect("xchacha");
        assert_eq!(arm64_dit::read_dit(), initial, "after XChaCha20::seal");

        let _ = Sha256::digest(&buf).expect("sha256");
        assert_eq!(arm64_dit::read_dit(), initial, "after Sha256");
        let _ = Sha512::digest(&buf).expect("sha512");
        assert_eq!(arm64_dit::read_dit(), initial, "after Sha512");
        let _ = Sha3_256::digest(&buf).expect("sha3");
        assert_eq!(arm64_dit::read_dit(), initial, "after Sha3_256");
        let _ = Blake3::digest(&buf).expect("blake3");
        assert_eq!(arm64_dit::read_dit(), initial, "after Blake3");
        let _ = X25519::exchange(&key32, &[0u8; 32]);
        assert_eq!(arm64_dit::read_dit(), initial, "after X25519 LowOrderPoint");

        let signer = Ed25519Signer::new(&key32).expect("ed signer");
        let _ = signer.sign_deterministic(&buf).expect("ed sign");
        assert_eq!(arm64_dit::read_dit(), initial, "after Ed25519 sign");

        let mut ek = vec![0u8; MLKEM768_EK_BYTES];
        MlKem768::keygen_from_seed(&mut ek, None, &[0x55u8; 64], &mut ws).expect("mlkem");
        assert_eq!(arm64_dit::read_dit(), initial, "after ML-KEM keygen");

        let dsa = MlDsa44Signer::from_seed(&key32, &mut ws).expect("mldsa");
        let mut sig = vec![0u8; MLDSA44_SIG_BYTES];
        dsa.sign(
            &mut sig,
            b"msg",
            b"",
            MlDsaSignOpts::deterministic(),
            &mut ws,
        )
        .expect("mldsa sign");
        assert_eq!(arm64_dit::read_dit(), initial, "after ML-DSA sign");
        assert_eq!(
            dsa.sign(
                &mut sig,
                b"msg",
                &[0u8; 256],
                MlDsaSignOpts::deterministic(),
                &mut ws,
            ),
            Err(Error::InvalidInput)
        );
        assert_eq!(arm64_dit::read_dit(), initial, "after ML-DSA error");

        let slh = SlhDsaSha2_128fSigner::from_seed(&[0x66u8; SlhDsaSha2_128f::SEED_BYTES], &mut ws)
            .expect("slhdsa");
        let mut slh_sig = vec![0u8; SlhDsaSha2_128f::SIG_BYTES];
        slh.sign(
            &mut slh_sig,
            b"msg",
            b"",
            SlhDsaSignOpts::deterministic(),
            &mut ws,
        )
        .expect("slh sign");
        assert_eq!(arm64_dit::read_dit(), initial, "after SLH-DSA sign");

        let mut rng = Rng::from_seed(&key32, b"").expect("rng");
        rng.fill_bytes(&mut buf).expect("rng fill");
        assert_eq!(arm64_dit::read_dit(), initial, "after Rng::fill_bytes");
    }

    arm64_dit::write_dit(orig_dit);
}
