#![deny(unsafe_code)]

mod aead;
mod curve25519;
mod format;
mod hash;
mod pqc;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use turkey::curve25519::ED25519_BATCH_WS_BYTES;
use turkey::mldsa::MLDSA_WS_BYTES;
use turkey::mlkem::MLKEM_WS_BYTES;
use turkey::slhdsa::SLHDSA_WS_BYTES;
use turkey::xwing::XWING_WS_BYTES;
use turkey::{CpuCaps, Workspace, caps, set_cap_mask};

use self::curve25519::{Ed25519BatchQueue, X25519BatchQueue};
use self::format::{RecordIter, Stats};

const WYCHEPROOF_COMMIT: &str = "cb2308fa39a7451e03405ef4796d62dc9924d82d";

struct CapResetGuard;

impl Drop for CapResetGuard {
    fn drop(&mut self) {
        let _ = set_cap_mask(u64::MAX);
    }
}

fn find_vectors_path() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("TURKEY_WYCHEPROOF_BIN") {
        let p = PathBuf::from(explicit);
        return p.exists().then_some(p);
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().and_then(|p| p.parent())?;
    let default = workspace_root
        .join(".cache")
        .join("wycheproof")
        .join(WYCHEPROOF_COMMIT)
        .join("vectors.bin");
    default.exists().then_some(default)
}

#[derive(Clone, Copy)]
enum TierSelection {
    All,
    DefaultOnly,
}

fn collect_tier_masks(selection: TierSelection) -> Vec<(u64, CpuCaps)> {
    let full = set_cap_mask(u64::MAX);
    if matches!(selection, TierSelection::DefaultOnly) {
        return vec![(u64::MAX, full)];
    }

    let mut seen_raw: Vec<u64> = Vec::new();
    let mut tiers: Vec<(u64, CpuCaps)> = Vec::new();
    for &mask in turkey::cpu::TEST_TIER_MASKS.iter().rev() {
        let raw = turkey::cpu::set_cap_mask_raw(mask);
        if !seen_raw.contains(&raw) {
            seen_raw.push(raw);
            tiers.push((mask, turkey::caps()));
        }
    }
    let _ = set_cap_mask(u64::MAX);
    tiers
}

fn format_caps(c: CpuCaps) -> String {
    let mut names = Vec::new();
    let table: &[(u64, &str)] = &[
        (CpuCaps::X86_BASELINE, "AVX2+AESNI+PCLMUL+BMI2"),
        (CpuCaps::X86_ADX, "ADX"),
        (CpuCaps::X86_SHANI, "SHANI"),
        (CpuCaps::X86_SHA512NI, "SHA512NI"),
        (CpuCaps::X86_VAES256, "VAES256"),
        (CpuCaps::X86_AVX512, "AVX512"),
        (CpuCaps::X86_VAES, "VAES"),
        (CpuCaps::X86_AVX512_IFMA, "IFMA"),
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
    for &(bit, name) in table {
        if c.contains(bit) {
            names.push(name);
        }
    }
    if names.is_empty() {
        "NONE".to_owned()
    } else {
        names.join(" ")
    }
}

#[test]
fn wycheproof_all_tiers() {
    let required = env::var("TURKEY_WYCHEPROOF_REQUIRED").is_ok_and(|v| v == "1");
    let Some(path) = find_vectors_path() else {
        if required {
            panic!(
                "TURKEY_WYCHEPROOF_REQUIRED=1 but vectors.bin was not found; \
                 run `cargo run -p xtask -- wycheproof --pack-only`"
            );
        }
        eprintln!(
            "wycheproof: skipped (vectors.bin not cached; run `cargo run -p xtask -- wycheproof`)"
        );
        return;
    };

    let data = fs::read(&path).expect("failed to read vectors.bin");
    let _reset = CapResetGuard;

    let selection = if env::var("TURKEY_WYCHEPROOF_SINGLE_TIER").is_ok_and(|v| v == "1") {
        TierSelection::DefaultOnly
    } else {
        TierSelection::All
    };
    let tiers = collect_tier_masks(selection);
    assert!(!tiers.is_empty(), "no runnable ISA tiers discovered");

    let ws_size = MLDSA_WS_BYTES
        .max(SLHDSA_WS_BYTES)
        .max(MLKEM_WS_BYTES)
        .max(XWING_WS_BYTES)
        .max(ED25519_BATCH_WS_BYTES);
    let mut ws_buf = vec![0u8; ws_size];

    let mut total_failed = 0usize;
    let mut all_failures = Vec::new();

    for (tier_idx, &(mask, expected_caps)) in tiers.iter().enumerate() {
        let active = set_cap_mask(mask);
        assert_eq!(active, expected_caps);
        assert_eq!(caps(), expected_caps);

        let t0 = Instant::now();
        let mut stats = Stats::default();
        let mut x_queue = X25519BatchQueue::new();
        let mut ed_queue = Ed25519BatchQueue::new();
        let mut ws = Workspace::new(&mut ws_buf);

        let iter = RecordIter::new(&data).expect("valid TRKWYP01 stream");
        for item in iter {
            let rec = item.expect("valid TRKWYP01 record");
            let handled = aead::dispatch(&rec, &mut stats)
                || hash::dispatch(&rec, &mut stats)
                || curve25519::dispatch(&rec, &mut x_queue, &mut ed_queue, &mut ws, &mut stats)
                || pqc::dispatch(&rec, &mut ws, &mut stats);
            if !handled {
                stats.fail("dispatch", rec.tc_id, &format!("unknown opcode {}", rec.op));
            }
        }
        x_queue.flush(&mut stats);
        ed_queue.flush(&mut ws, &mut stats);

        let elapsed = t0.elapsed();
        eprintln!(
            "wycheproof tier {}/{} [{}]: {} passed, {} skipped, {} failed ({:.2}s)",
            tier_idx + 1,
            tiers.len(),
            format_caps(active),
            stats.passed,
            stats.skipped,
            stats.failed,
            elapsed.as_secs_f64()
        );
        assert!(stats.passed > 0, "tier ran 0 vectors");

        total_failed += stats.failed;
        for f in stats.failures {
            all_failures.push(format!("[tier {}] {f}", tier_idx + 1));
        }
    }

    assert_eq!(
        total_failed,
        0,
        "wycheproof failures ({total_failed} total):\n{}",
        all_failures.join("\n")
    );
}
