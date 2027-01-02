//! Native-hardware constant-time execution-trace verification across all 13 modules and CPU tiers.
//!
//! Runs natively on:
//! - x86-64 Linux (WSL Zen 4): under DynamoRIO (`tools/ct-trace/dr_ct_trace.c`), covering AVX-512,
//!   VAES-512, IFMA, VAES256, SHA-NI, and AVX2 via `cargo run -p xtask -- ct-trace`.
//! - AArch64 Android/Linux phone: under built-in `ptrace` hardware single-step (`arm64_ptrace.rs`),
//!   covering NEON, AES, PMULL, SHA2, SHA3, SHA512, SVE2, and hardware DIT.

#![deny(unsafe_code)]

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
mod arm64_ptrace;

use core::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use turkey::aegis::{Aegis, Aegis128L, Aegis128LMacKey, Aegis256X4Params};
use turkey::aes::Aes256GcmKey;
use turkey::blake3::Blake3;
use turkey::chacha::{
    ChaCha20Poly1305, STREAM_ABYTES, StreamPull, StreamPush, StreamTag, XChaCha20Poly1305,
};
use turkey::curve25519::{Ed25519Signer, X25519, X25519Peer};
use turkey::keccak::{Sha3_256, Shake256};
use turkey::mldsa::{MLDSA_WS_BYTES, MLDSA65_PK_BYTES, MLDSA65_SK_BYTES, MlDsa65, MlDsa65Signer};
use turkey::mlkem::{
    MLKEM_WS_BYTES, MLKEM768_CT_BYTES, MLKEM768_EK_BYTES, MlKem768, MlKem768Dk, MlKem768Ek,
};
use turkey::rng::Rng;
use turkey::sha2::{HmacSha256, HmacSha256Key, HmacSha512, hkdf_sha256};
use turkey::slhdsa::{SLHDSA_WS_BYTES, SlhDsa, SlhDsaParams, SlhDsaSha2_128f, SlhDsaShake128f};
use turkey::xwing::{XWING_CT_BYTES, XWING_EK_BYTES, XWING_WS_BYTES, XWing, XWingDk};
use turkey::{
    CpuCaps, Workspace, caps, cpu, ct_cmp, ct_cswap_bytes, ct_select_bytes, set_cap_mask,
};

pub const TRACE_FLAG_ACTIVE: u64 = 1 << 0;
pub const TRACE_FLAG_PC_DIVERGED: u64 = 1 << 1;
pub const TRACE_FLAG_MEM_DIVERGED: u64 = 1 << 2;
pub const TRACE_FLAG_VARLAT: u64 = 1 << 3;
pub const TRACE_FLAG_LEN_DIVERGED: u64 = 1 << 4;

const WARMUP_CLASS: u64 = u64::MAX;
const SECRET_CLASSES: u64 = 4;

static NEXT_CASE_ID: AtomicU64 = AtomicU64::new(1);
static IN_PTRACE_CHILD: AtomicBool = AtomicBool::new(false);
static MARKER_SINK: AtomicU64 = AtomicU64::new(0);

// Exported C ABI marker symbols wrapped by DynamoRIO (`drwrap`) on x86-64 Linux.
// Distinct atomic stores prevent LLVM/LLD identical-code-folding from merging the markers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn turkey_ct_trace_begin(case_id: u64, class_id: u64) -> u64 {
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android")
    ))]
    if IN_PTRACE_CHILD.load(Ordering::Relaxed) {
        arm64_ptrace::emit_begin_trap(case_id, class_id);
        return 1;
    }
    let v = case_id ^ class_id ^ 0x1111_0001;
    MARKER_SINK.store(v, Ordering::SeqCst);
    black_box(v)
}

// Exported C ABI marker symbol wrapped by DynamoRIO (`drwrap`) on x86-64 Linux.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn turkey_ct_trace_end(case_id: u64, class_id: u64) -> u64 {
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android")
    ))]
    if IN_PTRACE_CHILD.load(Ordering::Relaxed) {
        arm64_ptrace::emit_end_trap(case_id, class_id);
        return 2;
    }
    let v = case_id.wrapping_mul(3).wrapping_add(class_id) ^ 0x2222_0002;
    MARKER_SINK.fetch_add(v, Ordering::SeqCst);
    black_box(v)
}

// Exported C ABI marker symbol whose return value is replaced by the tracer with the status bitmask.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn turkey_ct_trace_query_result() -> u64 {
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android")
    ))]
    if IN_PTRACE_CHILD.load(Ordering::Relaxed) {
        return arm64_ptrace::emit_query_trap();
    }
    let _ = black_box(MARKER_SINK.load(Ordering::SeqCst));
    black_box(0)
}

fn fill_secret_class(dst: &mut [u8], class_id: u64, salt: u8) {
    match class_id {
        0 => dst.fill(0x00),
        1 => dst.fill(0xff),
        2 => {
            for (i, b) in dst.iter_mut().enumerate() {
                *b = if (i & 1) == 0 { 0x55 } else { 0xaa };
            }
        }
        _ => {
            let mut x = 0x9e37_79b9_7f4a_7c15u64
                ^ (class_id.wrapping_mul(0xbf58_476d_1ce4_e5b9))
                ^ u64::from(salt);
            for b in dst.iter_mut() {
                x ^= x >> 30;
                x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
                x ^= x >> 27;
                x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
                x ^= x >> 31;
                *b = (x & 0xff) as u8;
            }
        }
    }
}

// Non-inlined wrapper prevents LLVM from unrolling `0..SECRET_CLASSES` to distinct call-site PCs.
#[inline(never)]
fn invoke_traced<S>(case_id: u64, class_id: u64, state: &mut S, exec: &mut impl FnMut(&mut S)) {
    let _ = turkey_ct_trace_begin(case_id, class_id);
    exec(state);
    let _ = turkey_ct_trace_end(case_id, class_id);
}

fn run_trace_raw_classes<S>(
    classes: u64,
    state: &mut S,
    mut load_class: impl FnMut(&mut S, u64),
    mut exec: impl FnMut(&mut S),
) -> u64 {
    let case_id = NEXT_CASE_ID.fetch_add(1, Ordering::Relaxed);

    // Warmup pass settles lazy PLT resolution and one-time static initialization before class 0.
    load_class(state, 0);
    invoke_traced(case_id, WARMUP_CLASS, state, &mut exec);

    for class_id in 0..classes {
        load_class(state, class_id);
        invoke_traced(case_id, class_id, state, &mut exec);
    }

    let flags = turkey_ct_trace_query_result();
    assert!(
        (flags & TRACE_FLAG_ACTIVE) != 0,
        "ct_trace is not running under DynamoRIO or ARM64 ptrace (query returned 0x{flags:x})"
    );
    flags
}

fn run_trace_raw<S>(
    state: &mut S,
    load_class: impl FnMut(&mut S, u64),
    exec: impl FnMut(&mut S),
) -> u64 {
    run_trace_raw_classes(SECRET_CLASSES, state, load_class, exec)
}

fn assert_ct_trace_classes<S>(
    label: &str,
    classes: u64,
    state: &mut S,
    load_class: impl FnMut(&mut S, u64),
    exec: impl FnMut(&mut S),
) {
    let flags = run_trace_raw_classes(classes, state, load_class, exec);
    let errs = flags & !TRACE_FLAG_ACTIVE;
    assert_eq!(
        errs,
        0,
        "ct-trace FAIL [{label}]: flags=0x{flags:x} (pc={}, mem={}, varlat={}, len={})",
        (flags & TRACE_FLAG_PC_DIVERGED) != 0,
        (flags & TRACE_FLAG_MEM_DIVERGED) != 0,
        (flags & TRACE_FLAG_VARLAT) != 0,
        (flags & TRACE_FLAG_LEN_DIVERGED) != 0,
    );
    println!("ct-trace PASS {label}");
}

fn assert_ct_trace<S>(
    label: &str,
    state: &mut S,
    load_class: impl FnMut(&mut S, u64),
    exec: impl FnMut(&mut S),
) {
    assert_ct_trace_classes(label, SECRET_CLASSES, state, load_class, exec);
}

fn discover_tiers() -> Vec<u64> {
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

fn format_caps(c: CpuCaps) -> String {
    let mut parts = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        for &(bit, name) in &[
            (CpuCaps::X86_BASELINE, "AVX2"),
            (CpuCaps::X86_ADX, "ADX"),
            (CpuCaps::X86_SHANI, "SHANI"),
            (CpuCaps::X86_SHA512NI, "SHA512NI"),
            (CpuCaps::X86_VAES256, "VAES256"),
            (CpuCaps::X86_AVX512, "AVX512"),
            (CpuCaps::X86_VAES, "VAES512"),
            (CpuCaps::X86_AVX512_IFMA, "IFMA"),
        ] {
            if c.contains(bit) {
                parts.push(name);
            }
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        for &(bit, name) in &[
            (CpuCaps::ARM64_BASELINE, "NEON+AES+PMULL+SHA2"),
            (CpuCaps::ARM64_SHA3, "SHA3"),
            (CpuCaps::ARM64_SHA512, "SHA512"),
            (CpuCaps::ARM64_SVE2, "SVE2"),
            (CpuCaps::ARM64_DIT, "DIT"),
        ] {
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

#[inline(never)]
fn planted_secret_branch(secret: u8) -> u64 {
    if black_box(secret) == 0 {
        black_box(0x1111_2222u64)
    } else {
        black_box(0x3333_4444u64).wrapping_mul(3)
    }
}

#[inline(never)]
fn planted_secret_lookup(table: &[u64; 256], secret: u8) -> u64 {
    black_box(table[usize::from(black_box(secret))])
}

#[inline(never)]
fn planted_secret_div(a: u64, b: u64) -> u64 {
    let denom = black_box(b) | 1;
    black_box(black_box(a) / denom)
}

fn check_negative_controls() {
    let mut secret_byte = 0u8;
    let f_branch = run_trace_raw(
        &mut secret_byte,
        |s, cls| *s = if cls == 0 { 0 } else { 1 },
        |s| {
            let _ = planted_secret_branch(*s);
        },
    );
    assert!(
        (f_branch & (TRACE_FLAG_PC_DIVERGED | TRACE_FLAG_LEN_DIVERGED)) != 0,
        "negative control FAILED to catch planted secret branch: flags=0x{f_branch:x}"
    );
    println!("ct-trace CONTROL planted_branch caught (flags=0x{f_branch:x})");

    let mut table_state = ([0u64; 256], 0u8);
    for (i, slot) in table_state.0.iter_mut().enumerate() {
        *slot = (i as u64).wrapping_mul(0x9e37_79b9);
    }
    let f_mem = run_trace_raw(
        &mut table_state,
        |(_, idx), cls| *idx = (cls as u8).wrapping_mul(53),
        |(tbl, idx)| {
            let _ = planted_secret_lookup(tbl, *idx);
        },
    );
    assert!(
        (f_mem & TRACE_FLAG_MEM_DIVERGED) != 0,
        "negative control FAILED to catch planted secret table lookup: flags=0x{f_mem:x}"
    );
    println!("ct-trace CONTROL planted_table_lookup caught (flags=0x{f_mem:x})");

    let mut div_state = (0u64, 1u64);
    let f_div = run_trace_raw(
        &mut div_state,
        |(a, b), cls| {
            *a = 0x1234_5678_9abc_def0 ^ cls;
            *b = 3 + cls * 2;
        },
        |(a, b)| {
            let _ = planted_secret_div(*a, *b);
        },
    );
    assert!(
        (f_div & TRACE_FLAG_VARLAT) != 0,
        "negative control FAILED to catch planted variable-latency div: flags=0x{f_div:x}"
    );
    println!("ct-trace CONTROL planted_varlat_div caught (flags=0x{f_div:x})");
}

fn check_core_primitives() {
    let mut cmp_state = ([0u8; 64], [0u8; 64]);
    assert_ct_trace(
        "core::ct_cmp",
        &mut cmp_state,
        |(a, b), cls| {
            fill_secret_class(a, cls, 1);
            *b = *a;
            if cls == 1 {
                b[0] ^= 1;
            } else if cls == 2 {
                b[63] ^= 1;
            }
        },
        |(a, b)| {
            black_box(ct_cmp(black_box(a), black_box(b)));
        },
    );

    let mut sel_state = (0u64, [0u8; 64], [0u8; 64], [0u8; 64]);
    assert_ct_trace(
        "core::ct_select_and_cswap",
        &mut sel_state,
        |(mask, a, b, _), cls| {
            *mask = if (cls & 1) == 0 { 0 } else { u64::MAX };
            fill_secret_class(a, cls, 2);
            fill_secret_class(b, cls ^ 1, 3);
        },
        |(mask, a, b, out)| {
            ct_select_bytes(out, *mask, a, b);
            ct_cswap_bytes(*mask, a, b);
        },
    );
}

fn check_tier_algorithms(tier: &str, fast_only_pqc: bool) {
    // 1. AES-256-GCM
    let mut aes_st = ([0u8; 32], [0x11u8; 12], [0u8; 256], [0u8; 256], [0u8; 16]);
    assert_ct_trace(
        &format!("[{tier}] aes256gcm::seal_open"),
        &mut aes_st,
        |(k, _, pt, _, _), cls| {
            fill_secret_class(k, cls, 10);
            fill_secret_class(pt, cls, 11);
        },
        |(k, n, pt, ct, tag)| {
            let prep = Aes256GcmKey::new(k).expect("aes key");
            *tag = prep.seal(n, b"aad-ct-trace", pt, ct).expect("aes seal");
            prep.open(n, b"aad-ct-trace", ct, tag, pt)
                .expect("aes open");
        },
    );

    // 2. ChaCha20-Poly1305, XChaCha20-Poly1305, Stream
    let mut chacha_st = ([0u8; 32], [0x22u8; 12], [0u8; 256], [0u8; 256]);
    assert_ct_trace(
        &format!("[{tier}] chacha20poly1305::seal_open"),
        &mut chacha_st,
        |(k, _, pt, _), cls| {
            fill_secret_class(k, cls, 20);
            fill_secret_class(pt, cls, 21);
        },
        |(k, n, pt, ct)| {
            let tag = ChaCha20Poly1305::seal(k, n, b"aad", pt, ct).expect("seal");
            ChaCha20Poly1305::open(k, n, b"aad", ct, &tag, pt).expect("open");
        },
    );

    let mut stream_st = (
        [0u8; 32],
        [0x33u8; 24],
        [0u8; 128],
        [0u8; 128 + STREAM_ABYTES],
        [0u8; 128],
    );
    assert_ct_trace(
        &format!("[{tier}] xchacha_and_stream"),
        &mut stream_st,
        |(k, _, pt, _, _), cls| {
            fill_secret_class(k, cls, 22);
            fill_secret_class(pt, cls, 23);
        },
        |(k, n24, pt, wire, dec)| {
            let tag = XChaCha20Poly1305::seal(k, n24, b"aad", pt, dec).expect("xseal");
            XChaCha20Poly1305::open(k, n24, b"aad", dec, &tag, pt).expect("xopen");
            let (mut push, hdr) = StreamPush::new(k, n24).expect("push");
            let mut pull = StreamPull::new(&hdr, k).expect("pull");
            push.push(StreamTag::Message, b"aad", pt, wire)
                .expect("push");
            let _ = pull.pull(b"aad", wire, dec).expect("pull");
        },
    );

    // 3. AEGIS (128L + 256X4 + MAC)
    let mut aegis_st = ([0u8; 32], [0x44u8; 32], [0u8; 512], [0u8; 512]);
    assert_ct_trace(
        &format!("[{tier}] aegis::128l_256x4_mac"),
        &mut aegis_st,
        |(k, _, pt, _), cls| {
            fill_secret_class(k, cls, 30);
            fill_secret_class(pt, cls, 31);
        },
        |(k, n, pt, ct)| {
            let k16: &[u8; 16] = k[..16].try_into().expect("16");
            let n16: &[u8; 16] = n[..16].try_into().expect("16");
            let t1 = Aegis128L::seal(k16, n16, b"aad", pt, ct).expect("aegis128l");
            Aegis128L::open(k16, n16, b"aad", ct, &t1, pt).expect("open128l");
            let t2 = Aegis::<Aegis256X4Params>::seal(k, n, b"aad", pt, ct).expect("aegis256x4");
            Aegis::<Aegis256X4Params>::open(k, n, b"aad", ct, &t2, pt).expect("open256x4");
            let mk = Aegis128LMacKey::new(k16, n16).expect("mk");
            let mac = mk.mac(pt).expect("mac");
            mk.verify(&mac, pt).expect("verify");
        },
    );

    // 4. SHA-2 (HMAC-256, HMAC-512, HKDF-256)
    let mut sha2_st = ([0u8; 32], [0u8; 256], [0u8; 64]);
    assert_ct_trace(
        &format!("[{tier}] sha2::hmac_hkdf"),
        &mut sha2_st,
        |(k, msg, _), cls| {
            fill_secret_class(k, cls, 40);
            fill_secret_class(msg, cls, 41);
        },
        |(k, msg, okm)| {
            let hk = HmacSha256Key::new(k).expect("hk");
            let m256 = hk.mac(msg).expect("m256");
            hk.verify(&m256, msg).expect("v256");
            let _ = black_box(HmacSha256::mac(k, msg).expect("hmac256"));
            let _ = black_box(HmacSha512::mac(k, msg).expect("hmac512"));
            hkdf_sha256(b"salt", k, b"info", okm).expect("hkdf");
        },
    );

    // 5. BLAKE3 (keyed + derive_key)
    let mut b3_st = ([0u8; 32], [0u8; 256], [0u8; 64]);
    assert_ct_trace(
        &format!("[{tier}] blake3::keyed_derive"),
        &mut b3_st,
        |(k, msg, _), cls| {
            fill_secret_class(k, cls, 50);
            fill_secret_class(msg, cls, 51);
        },
        |(k, msg, out)| {
            let tag = Blake3::keyed_hash(k, msg).expect("b3k");
            Blake3::keyed_verify(k, &tag, msg).expect("b3v");
            Blake3::derive_key(b"ct-trace-ctx", msg, out).expect("b3d");
        },
    );

    // 6. Keccak (SHA3-256 + SHAKE256)
    let mut kec_st = ([0u8; 256], [0u8; 136]);
    assert_ct_trace(
        &format!("[{tier}] keccak::sha3_shake256"),
        &mut kec_st,
        |(msg, _), cls| fill_secret_class(msg, cls, 60),
        |(msg, out)| {
            let _ = black_box(Sha3_256::digest(msg).expect("sha3"));
            Shake256::squeeze(msg, out).expect("shake256");
        },
    );

    // 7. RNG
    let mut rng_st = ([0u8; 32], [0u8; 128]);
    assert_ct_trace(
        &format!("[{tier}] rng::seed_fill"),
        &mut rng_st,
        |(seed, _), cls| fill_secret_class(seed, cls, 70),
        |(seed, out)| {
            let mut r = Rng::from_seed(seed, b"ct-trace").expect("rng");
            r.fill_bytes(out).expect("fill");
        },
    );

    // 8. Curve25519 (X25519, X25519Peer, Ed25519 sign)
    let peer_pk = X25519::public_from_secret(&[0x77u8; 32]).expect("peer pk");
    let peer = X25519Peer::new(&peer_pk).expect("peer");
    let mut curve_st = ([0u8; 32], [0u8; 32], [0u8; 64]);
    assert_ct_trace(
        &format!("[{tier}] curve25519::x25519_ed25519"),
        &mut curve_st,
        |(sk, _, _), cls| fill_secret_class(sk, cls, 80),
        |(sk, ss, sig)| {
            *ss = X25519::exchange(sk, &peer_pk).expect("x25519");
            *ss = peer.exchange(sk).expect("peer");
            let signer = Ed25519Signer::new(sk).expect("ed");
            *sig = signer.sign_deterministic(b"ct-trace-msg").expect("ed sign");
        },
    );

    // 9. ML-KEM-768 (decaps FO valid vs tampered ct + encaps secret coins)
    let mut mlkem_ws = vec![0u8; MLKEM_WS_BYTES];
    let (dk, ek, valid_ct) = {
        let mut ws = Workspace::new(&mut mlkem_ws);
        let dk = MlKem768Dk::from_seed(&[0x91u8; 64], &mut ws).expect("dk");
        let mut ek_bytes = [0u8; MLKEM768_EK_BYTES];
        MlKem768::keygen_from_seed(&mut ek_bytes, None, &[0x91u8; 64], &mut ws).expect("ek");
        let ek = MlKem768Ek::new(&ek_bytes, &mut ws).expect("ek prep");
        let mut ct = [0u8; MLKEM768_CT_BYTES];
        let mut ss = [0u8; 32];
        ek.encaps(&mut ct, &mut ss, &[0x92u8; 32], &mut ws)
            .expect("enc");
        (dk, ek, ct)
    };
    let mut kem_st = (
        valid_ct,
        [0u8; 32],
        [0u8; MLKEM768_CT_BYTES],
        [0u8; 32],
        mlkem_ws,
    );
    assert_ct_trace(
        &format!("[{tier}] mlkem768::encaps_decaps_fo"),
        &mut kem_st,
        |(ct, coins, _, _, _), cls| {
            *ct = valid_ct;
            if cls > 0 {
                ct[(cls as usize * 17) % MLKEM768_CT_BYTES] ^= 0xff;
            }
            fill_secret_class(coins, cls, 90);
        },
        |(ct, coins, ct_out, ss, ws_buf)| {
            let mut ws = Workspace::new(ws_buf);
            dk.decaps(ss, ct, &mut ws).expect("decaps");
            ek.encaps(ct_out, ss, coins, &mut ws).expect("encaps");
        },
    );

    // 10. X-Wing (hybrid decaps FO)
    let mut xw_ws = vec![0u8; XWING_WS_BYTES];
    let (xw_dk, xw_valid_ct) = {
        let mut ws = Workspace::new(&mut xw_ws);
        let mut ek = [0u8; XWING_EK_BYTES];
        XWing::keygen_from_seed(&mut ek, None, &[0x81u8; 32], &mut ws).expect("xw kg");
        let dk = XWingDk::from_seed(&[0x81u8; 32], &mut ws).expect("xw dk");
        let mut ct = [0u8; XWING_CT_BYTES];
        let mut ss = [0u8; 32];
        XWing::encaps(&mut ct, &mut ss, &ek, &[0x82u8; 64], &mut ws).expect("xw enc");
        (dk, ct)
    };
    let mut xw_st = (xw_valid_ct, [0u8; 32], xw_ws);
    assert_ct_trace(
        &format!("[{tier}] xwing::decaps_fo"),
        &mut xw_st,
        |(ct, _, _), cls| {
            *ct = xw_valid_ct;
            if cls > 0 {
                ct[(cls as usize * 19) % MLKEM768_CT_BYTES] ^= 0xff;
            }
        },
        |(ct, ss, ws_buf)| {
            let mut ws = Workspace::new(ws_buf);
            xw_dk.decaps(ss, ct, &mut ws).expect("xw dec");
        },
    );

    // 11. ML-DSA-65 (from_expanded with shared public `rho` and distinct secret s1/s2/t0/K)
    let mut dsa_ws = vec![0u8; MLDSA_WS_BYTES];
    let mut base_sk = [0u8; MLDSA65_SK_BYTES];
    {
        let mut ws = Workspace::new(&mut dsa_ws);
        let mut pk = [0u8; MLDSA65_PK_BYTES];
        MlDsa65::keygen_from_seed(&mut pk, Some(&mut base_sk), &[0x91u8; 32], &mut ws)
            .expect("dsa kg");
        base_sk[64] ^= 0x01;
    }
    let mut dsa_st = (base_sk, dsa_ws);
    assert_ct_trace(
        &format!("[{tier}] mldsa65::from_expanded"),
        &mut dsa_st,
        |(sk, _), cls| {
            *sk = base_sk;
            fill_secret_class(&mut sk[32..64], cls, 100);
            fill_secret_class(&mut sk[128..], cls, 101);
        },
        |(sk, ws_buf)| {
            let mut ws = Workspace::new(ws_buf);
            let _ = black_box(MlDsa65Signer::from_expanded(sk, &mut ws));
        },
    );

    // 12. SLH-DSA (SHA2-128f + SHAKE-128f keygen — full secret WOTS+ chains & XMSS tree)
    if !fast_only_pqc {
        // Under ARM64 ptrace single-step, 2 secret classes (`0x00` vs random) keep SLH-DSA fast.
        let slh_classes = if IN_PTRACE_CHILD.load(Ordering::Relaxed) {
            2
        } else {
            SECRET_CLASSES
        };
        let mut slh_ws = vec![0u8; SLHDSA_WS_BYTES];
        let mut slh_sha2_st = (
            [0u8; SlhDsaSha2_128f::SEED_BYTES],
            [0u8; SlhDsaSha2_128f::PK_BYTES],
            [0u8; SlhDsaSha2_128f::SK_BYTES],
            slh_ws,
        );
        assert_ct_trace_classes(
            &format!("[{tier}] slhdsa::sha2_128f_keygen"),
            slh_classes,
            &mut slh_sha2_st,
            |(seed, _, _, _), cls| fill_secret_class(seed, if cls == 0 { 0 } else { 3 }, 110),
            |(seed, pk, sk, ws_buf)| {
                let mut ws = Workspace::new(ws_buf);
                SlhDsa::<SlhDsaSha2_128f>::keygen_from_seed(pk, Some(sk), seed, &mut ws)
                    .expect("slh sha2 kg");
            },
        );
        slh_ws = slh_sha2_st.3;

        let mut slh_shake_st = (
            [0u8; SlhDsaShake128f::SEED_BYTES],
            [0u8; SlhDsaShake128f::PK_BYTES],
            [0u8; SlhDsaShake128f::SK_BYTES],
            slh_ws,
        );
        assert_ct_trace_classes(
            &format!("[{tier}] slhdsa::shake_128f_keygen"),
            slh_classes,
            &mut slh_shake_st,
            |(seed, _, _, _), cls| fill_secret_class(seed, if cls == 0 { 0 } else { 3 }, 111),
            |(seed, pk, sk, ws_buf)| {
                let mut ws = Workspace::new(ws_buf);
                SlhDsa::<SlhDsaShake128f>::keygen_from_seed(pk, Some(sk), seed, &mut ws)
                    .expect("slh shake kg");
            },
        );
    }
}

fn run_all_checks() {
    check_negative_controls();
    check_core_primitives();

    let tiers = discover_tiers();
    let skip_slh_slow = std::env::var("TURKEY_CT_TRACE_SKIP_SLH").as_deref() == Ok("1");
    for (idx, &mask) in tiers.iter().enumerate() {
        let _ = set_cap_mask(mask);
        let label = format_caps(caps());
        println!(
            "=== ct-trace tier {}/{}: [{label}] ===",
            idx + 1,
            tiers.len()
        );
        // Under ARM64 ptrace single-step, run full SLH-DSA on top + baseline tiers to stay fast.
        let fast_only = skip_slh_slow
            || (IN_PTRACE_CHILD.load(Ordering::Relaxed) && idx != 0 && idx + 1 != tiers.len());
        check_tier_algorithms(&label, fast_only);
    }
    let _ = set_cap_mask(u64::MAX);
}

#[test]
#[ignore = "native ct-trace verifier; run via `cargo run -p xtask -- ct-trace` (x86-64) or on ARM64"]
fn ct_trace_all_tiers() {
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android")
    ))]
    {
        if turkey_ct_trace_query_result() == 0 {
            arm64_ptrace::run_under_ptrace(|| {
                IN_PTRACE_CHILD.store(true, Ordering::Relaxed);
                run_all_checks();
            });
            return;
        }
    }

    run_all_checks();
}
