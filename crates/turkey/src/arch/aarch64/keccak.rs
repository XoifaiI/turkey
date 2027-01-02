use crate::arch::{KeccakBatchBuf, KeccakOps};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};
use crate::ct::{zeroize, zeroize_words};
use crate::{load_le64, store_le64};

include_arm64_asm!("keccak/keccak_x1_arm64.s");
include_arm64_asm!("keccak/keccak_hybrid_neon_arm64.s");
include_arm64_asm!("keccak/keccak_sha3_arm64.s");
include_arm64_asm!("keccak/keccak_sve2_arm64.s");

#[repr(C)]
struct X2Io {
    in0: *const u8,
    in1: *const u8,
    n_full_in: u64,
    last_x2: *const u64,
    out0: *mut u8,
    out1: *mut u8,
    n_full_out: u64,
    tail0: *mut u8,
    tail1: *mut u8,
    rate: u64,
}

#[repr(C)]
struct Pair136Io {
    in0: *const u8,
    blk0_last: *const u8,
    out0: *mut u8,
    full0: u64,
    blk1_first: *const u8,
    in1_after_first: *const u8,
    blk1_last: *const u8,
    out1: *mut u8,
    full1: u64,
}

unsafe extern "C" {
    fn turkey_keccak_f1600_arm64(state: *mut u64);
    fn turkey_keccak_absorb_blocks_arm64(
        state: *mut u64,
        rate: u32,
        data: *const u8,
        nblocks: usize,
    );
    fn turkey_keccak_oneshot_arm64(
        rate: u32,
        data: *const u8,
        n_full_in: usize,
        last_blk: *const u8,
        out: *mut u8,
        n_full_out: usize,
        last_out: *mut u8,
        tail_mode: usize,
    );
    fn turkey_keccak_x3_permute_neon_arm64(st: *mut u64);
    fn turkey_keccak_x3_squeeze_blocks_neon_arm64(
        st: *mut u64,
        rate: u32,
        out0: *mut u8,
        out1: *mut u8,
        out2: *mut u8,
        nblocks: usize,
    );
    fn turkey_keccak_x3_squeeze_final_neon_arm64(
        st: *mut u64,
        rate: u32,
        out0: *mut u8,
        out1: *mut u8,
        out2: *mut u8,
        nblocks: usize,
    );

    fn turkey_keccak_f1600_sha3_arm64(state: *mut u64);
    fn turkey_keccak_absorb_blocks_sha3_arm64(
        state: *mut u64,
        rate: u32,
        data: *const u8,
        nblocks: usize,
    );
    fn turkey_keccak_oneshot_sha3_arm64(
        rate: u32,
        data: *const u8,
        n_full_in: usize,
        last_blk: *const u8,
        out: *mut u8,
        n_full_out: usize,
        last_out: *mut u8,
        tail_mode: usize,
    );
    fn turkey_keccak_f1600_x2_sha3_arm64(st: *mut u64);
    fn turkey_keccak_x2_oneshot_sha3_arm64(io: *const X2Io);
    fn turkey_keccak_hash_pair_136_sha3_arm64(io: *const Pair136Io);
    fn turkey_keccak_x3_permute_sha3_arm64(st: *mut u64);
    fn turkey_keccak_x3_squeeze_blocks_sha3_arm64(
        st: *mut u64,
        rate: u32,
        out0: *mut u8,
        out1: *mut u8,
        out2: *mut u8,
        nblocks: usize,
    );
    fn turkey_keccak_x3_squeeze_final_sha3_arm64(
        st: *mut u64,
        rate: u32,
        out0: *mut u8,
        out1: *mut u8,
        out2: *mut u8,
        nblocks: usize,
    );

    fn turkey_keccak_f1600_sve2(state: *mut u64);
    fn turkey_keccak_absorb_blocks_sve2(
        state: *mut u64,
        rate: u32,
        data: *const u8,
        nblocks: usize,
    );
    fn turkey_keccak_oneshot_sve2(
        rate: u32,
        data: *const u8,
        n_full_in: usize,
        last_blk: *const u8,
        out: *mut u8,
        n_full_out: usize,
        last_out: *mut u8,
        tail_mode: usize,
    );
    fn turkey_keccak_f1600_x2_sve2(st: *mut u64);
    fn turkey_keccak_x2_oneshot_sve2(io: *const X2Io);
    fn turkey_keccak_hash_pair_136_sve2(io: *const Pair136Io);
}

#[inline]
fn assert_valid_rate(rate: usize) {
    assert!(rate == 168 || rate == 136 || rate == 72);
}

#[inline]
fn div_rate(len: usize, rate: usize) -> usize {
    match rate {
        168 => len / 168,
        136 => len / 136,
        _ => len / 72,
    }
}

fn absorb_blocks_arm64(
    s: &mut [u64; 25],
    rate: usize,
    data: &[u8],
    n: usize,
    f: unsafe extern "C" fn(*mut u64, u32, *const u8, usize),
) {
    assert_valid_rate(rate);
    let need = n
        .checked_mul(rate)
        .expect("invariant: keccak absorb byte overflow");
    assert!(data.len() >= need);
    if n == 0 {
        return;
    }
    let rate_u32 = u32::try_from(rate).expect("invariant: keccak rate fits in u32");
    // SAFETY: `data` holds at least `n * rate` readable bytes; CPU caps verified by dispatch.
    unsafe { f(s.as_mut_ptr(), rate_u32, data.as_ptr(), n) };
}

fn pad_tail_u64(dst: &mut [u64], nlanes: usize, domain_sep: u8, tail: &[u8]) {
    let full = tail.len() >> 3;
    for i in 0..full {
        dst[i] = load_le64(&tail[i * 8..(i + 1) * 8]);
    }
    let rem = tail.len() & 7;
    let mut w = u64::from(domain_sep) << (rem * 8);
    let base = full * 8;
    for j in 0..rem {
        w |= u64::from(tail[base + j]) << (j * 8);
    }
    dst[full] = w;
    for slot in &mut dst[full + 1..nlanes] {
        *slot = 0;
    }
}

fn sponge_oneshot_common(
    rate: usize,
    domain_sep: u8,
    out: &mut [u8],
    data: &[u8],
    f: unsafe extern "C" fn(u32, *const u8, usize, *const u8, *mut u8, usize, *mut u8, usize),
) {
    assert_valid_rate(rate);
    if out.is_empty() {
        return;
    }
    #[repr(C, align(16))]
    struct AlignedBlk([u64; 21]);
    let mut last_blk = AlignedBlk([0u64; 21]);

    let n_full_in = div_rate(data.len(), rate);
    let rem_in = data.len() - n_full_in * rate;
    let asm_n_full_in = if n_full_in == 0 && rate > 72 && rem_in <= 64 {
        pad_tail_u64(&mut last_blk.0, 9, domain_sep, data);
        usize::MAX
    } else {
        let rl = rate / 8;
        pad_tail_u64(&mut last_blk.0, rl, domain_sep, &data[n_full_in * rate..]);
        last_blk.0[rl - 1] ^= 0x8000_0000_0000_0000;
        n_full_in
    };

    let n_full_out = div_rate(out.len(), rate);
    let rem_out = out.len() - n_full_out * rate;
    let (tail_mode, last_out_ptr) = if rem_out == 32 {
        (1usize, core::ptr::null_mut())
    } else if rem_out == 64 {
        (2usize, core::ptr::null_mut())
    } else if rem_out > 0 {
        (3usize, last_blk.0.as_mut_ptr().cast::<u8>())
    } else {
        (0usize, core::ptr::null_mut())
    };
    let rate_u32 = u32::try_from(rate).expect("invariant: keccak rate fits in u32");

    // SAFETY: Buffer lengths and alignment match the AArch64 assembly ABI; CPU caps verified.
    unsafe {
        f(
            rate_u32,
            data.as_ptr(),
            asm_n_full_in,
            last_blk.0.as_ptr().cast::<u8>(),
            out.as_mut_ptr(),
            n_full_out,
            last_out_ptr,
            tail_mode,
        );
    }

    if tail_mode == 3 {
        let mut off = n_full_out * rate;
        let fw = rem_out / 8;
        for &word in last_blk.0.iter().take(fw) {
            store_le64(&mut out[off..off + 8], word);
            off += 8;
        }
        let tr = rem_out & 7;
        if tr > 0 {
            let word = last_blk.0[fw];
            for j in 0..tr {
                out[off + j] = (word >> (j * 8)) as u8;
            }
        }
    }
    zeroize_words(&mut last_blk.0);
}

fn x2_shake_oneshot(
    rate: usize,
    out0: &mut [u8],
    out1: &mut [u8],
    in0: &[u8],
    in1: &[u8],
    f: unsafe extern "C" fn(*const X2Io),
) {
    assert_valid_rate(rate);
    assert_eq!(in0.len(), in1.len());
    assert_eq!(out0.len(), out1.len());
    if out0.is_empty() {
        return;
    }
    #[repr(C, align(16))]
    struct AlignedX2([u64; 42]);
    let mut last_x2 = AlignedX2([0u64; 42]);

    let n_full_in = div_rate(in0.len(), rate);
    let rem_in = in0.len() - n_full_in * rate;
    let in_off = n_full_in * rate;

    let pad_x2 = |dst: &mut [u64], nlanes: usize, t0: &[u8], t1: &[u8]| {
        let full = t0.len() >> 3;
        for i in 0..full {
            dst[i * 2] = load_le64(&t0[i * 8..(i + 1) * 8]);
            dst[i * 2 + 1] = load_le64(&t1[i * 8..(i + 1) * 8]);
        }
        let rem = t0.len() & 7;
        let d0 = 0x1fu64 << (rem * 8);
        let (mut w0, mut w1) = (d0, d0);
        let base = full * 8;
        for j in 0..rem {
            w0 |= u64::from(t0[base + j]) << (j * 8);
            w1 |= u64::from(t1[base + j]) << (j * 8);
        }
        dst[full * 2] = w0;
        dst[full * 2 + 1] = w1;
        for i in full + 1..nlanes {
            dst[i * 2] = 0;
            dst[i * 2 + 1] = 0;
        }
    };

    let asm_n_full_in = if n_full_in == 0 && rate > 72 && rem_in <= 64 {
        pad_x2(&mut last_x2.0, 9, in0, in1);
        u64::MAX
    } else {
        let rl = rate / 8;
        pad_x2(&mut last_x2.0, rl, &in0[in_off..], &in1[in_off..]);
        last_x2.0[(rl - 1) * 2] ^= 0x8000_0000_0000_0000;
        last_x2.0[(rl - 1) * 2 + 1] ^= 0x8000_0000_0000_0000;
        u64::try_from(n_full_in).expect("invariant: usize fits in u64")
    };

    let n_full_out = div_rate(out0.len(), rate);
    let rem_out = out0.len() - n_full_out * rate;
    let mut tail_buf = [0u8; 336];
    let (tail0, tail1) = if rem_out > 0 {
        (tail_buf.as_mut_ptr(), tail_buf[rate..].as_mut_ptr())
    } else {
        (core::ptr::null_mut(), core::ptr::null_mut())
    };

    let io = X2Io {
        in0: in0.as_ptr(),
        in1: in1.as_ptr(),
        n_full_in: asm_n_full_in,
        last_x2: last_x2.0.as_ptr(),
        out0: out0.as_mut_ptr(),
        out1: out1.as_mut_ptr(),
        n_full_out: u64::try_from(n_full_out).expect("invariant: usize fits in u64"),
        tail0,
        tail1,
        rate: u64::try_from(rate).expect("invariant: keccak rate fits in u64"),
    };
    // SAFETY: `io` points to valid disjoint buffers matching the AArch64 x2 ABI.
    unsafe { f(&io) };

    if rem_out > 0 {
        let out_off = n_full_out * rate;
        out0[out_off..].copy_from_slice(&tail_buf[..rem_out]);
        out1[out_off..].copy_from_slice(&tail_buf[rate..rate + rem_out]);
    }
    zeroize(&mut tail_buf);
    zeroize_words(&mut last_x2.0);
}

#[repr(C, align(16))]
struct X3State {
    v: [u64; 50],
    s: [u64; 25],
}

struct X3Kernels {
    permute: unsafe extern "C" fn(*mut u64),
    sq_blocks: unsafe extern "C" fn(*mut u64, u32, *mut u8, *mut u8, *mut u8, usize),
    sq_final: unsafe extern "C" fn(*mut u64, u32, *mut u8, *mut u8, *mut u8, usize),
}

const X3_NEON: X3Kernels = X3Kernels {
    permute: turkey_keccak_x3_permute_neon_arm64,
    sq_blocks: turkey_keccak_x3_squeeze_blocks_neon_arm64,
    sq_final: turkey_keccak_x3_squeeze_final_neon_arm64,
};

const X3_SHA3: X3Kernels = X3Kernels {
    permute: turkey_keccak_x3_permute_sha3_arm64,
    sq_blocks: turkey_keccak_x3_squeeze_blocks_sha3_arm64,
    sq_final: turkey_keccak_x3_squeeze_final_sha3_arm64,
};

fn x3_shake(rate: usize, outs: [&mut [u8]; 3], ins: [&[u8]; 3], k: &X3Kernels) {
    assert_valid_rate(rate);
    let [out0, out1, out2] = outs;
    let [in0, in1, in2] = ins;
    assert!(in0.len() == in1.len() && in0.len() == in2.len());
    assert!(out0.len() == out1.len() && out0.len() == out2.len());
    if out0.is_empty() {
        return;
    }
    let mut st = X3State {
        v: [0u64; 50],
        s: [0u64; 25],
    };
    let rl = rate / 8;
    let mut rem_in = in0.len();
    let mut off = 0usize;
    while rem_in >= rate {
        for i in 0..rl {
            let b = off + i * 8;
            st.v[i * 2] ^= load_le64(&in0[b..b + 8]);
            st.v[i * 2 + 1] ^= load_le64(&in1[b..b + 8]);
            st.s[i] ^= load_le64(&in2[b..b + 8]);
        }
        // SAFETY: `st` has exact 400 + 200 byte layout expected by x3 kernels.
        unsafe { (k.permute)(st.v.as_mut_ptr()) };
        off += rate;
        rem_in -= rate;
    }
    let fl = rem_in >> 3;
    for i in 0..fl {
        let b = off + i * 8;
        st.v[i * 2] ^= load_le64(&in0[b..b + 8]);
        st.v[i * 2 + 1] ^= load_le64(&in1[b..b + 8]);
        st.s[i] ^= load_le64(&in2[b..b + 8]);
    }
    let tail = rem_in & 7;
    let d0 = 0x1fu64 << (tail * 8);
    let (mut w0, mut w1, mut w2) = (d0, d0, d0);
    let base = off + fl * 8;
    for j in 0..tail {
        w0 |= u64::from(in0[base + j]) << (j * 8);
        w1 |= u64::from(in1[base + j]) << (j * 8);
        w2 |= u64::from(in2[base + j]) << (j * 8);
    }
    st.v[fl * 2] ^= w0;
    st.v[fl * 2 + 1] ^= w1;
    st.s[fl] ^= w2;
    st.v[(rl - 1) * 2] ^= 0x8000_0000_0000_0000;
    st.v[(rl - 1) * 2 + 1] ^= 0x8000_0000_0000_0000;
    st.s[rl - 1] ^= 0x8000_0000_0000_0000;

    let rate_u32 = u32::try_from(rate).expect("invariant: keccak rate fits in u32");
    let nblocks = div_rate(out0.len(), rate);
    if nblocks * rate == out0.len() {
        // SAFETY: Output slices are exact multiples of `rate`.
        unsafe {
            (k.sq_final)(
                st.v.as_mut_ptr(),
                rate_u32,
                out0.as_mut_ptr(),
                out1.as_mut_ptr(),
                out2.as_mut_ptr(),
                nblocks,
            );
        }
    } else {
        let mut o_off = 0usize;
        if nblocks > 0 {
            // SAFETY: Output slices hold at least `nblocks * rate` bytes.
            unsafe {
                (k.sq_blocks)(
                    st.v.as_mut_ptr(),
                    rate_u32,
                    out0.as_mut_ptr(),
                    out1.as_mut_ptr(),
                    out2.as_mut_ptr(),
                    nblocks,
                );
            }
            o_off = nblocks * rate;
        }
        let rem_out = out0.len() - o_off;
        if rem_out > 0 {
            // SAFETY: Permute x3 state in place.
            unsafe { (k.permute)(st.v.as_mut_ptr()) };
            let fw = rem_out >> 3;
            for i in 0..fw {
                let b = o_off + i * 8;
                store_le64(&mut out0[b..b + 8], st.v[i * 2]);
                store_le64(&mut out1[b..b + 8], st.v[i * 2 + 1]);
                store_le64(&mut out2[b..b + 8], st.s[i]);
            }
            let tr = rem_out & 7;
            if tr > 0 {
                let b = o_off + fw * 8;
                let w0 = st.v[fw * 2];
                let w1 = st.v[fw * 2 + 1];
                let w2 = st.s[fw];
                for j in 0..tr {
                    let shift = j * 8;
                    out0[b + j] = (w0 >> shift) as u8;
                    out1[b + j] = (w1 >> shift) as u8;
                    out2[b + j] = (w2 >> shift) as u8;
                }
            }
        }
    }
    zeroize_words(&mut st.v);
    zeroize_words(&mut st.s);
}

fn permute_base(s: &mut [u64; 25]) {
    // SAFETY: Baseline AArch64 verified.
    unsafe { turkey_keccak_f1600_arm64(s.as_mut_ptr()) };
}
fn absorb_base(s: &mut [u64; 25], rate: usize, data: &[u8], n: usize) {
    absorb_blocks_arm64(s, rate, data, n, turkey_keccak_absorb_blocks_arm64);
}
fn oneshot_base(rate: usize, dom: u8, out: &mut [u8], data: &[u8]) {
    sponge_oneshot_common(rate, dom, out, data, turkey_keccak_oneshot_arm64);
}
fn shake_x4_base(rate: usize, outs: &mut [&mut [u8]; 4], ins: [&[u8]; 4]) {
    let [o0, o1, o2, o3] = outs;
    x3_shake(rate, [o0, o1, o2], [ins[0], ins[1], ins[2]], &X3_NEON);
    oneshot_base(rate, 0x1f, o3, ins[3]);
}
fn shake_x8_base(rate: usize, outs: &mut [&mut [u8]; 8], ins: [&[u8]; 8]) {
    let [o0, o1, o2, o3, o4, o5, o6, o7] = outs;
    x3_shake(rate, [o0, o1, o2], [ins[0], ins[1], ins[2]], &X3_NEON);
    x3_shake(rate, [o3, o4, o5], [ins[3], ins[4], ins[5]], &X3_NEON);
    oneshot_base(rate, 0x1f, o6, ins[6]);
    oneshot_base(rate, 0x1f, o7, ins[7]);
}
fn batch_permute_base(buf: &mut KeccakBatchBuf) {
    // SAFETY: `buf.words` is 64-byte aligned and holds >= 75 u64s.
    unsafe { turkey_keccak_x3_permute_neon_arm64(buf.words.as_mut_ptr()) };
}

fn permute_sha3(s: &mut [u64; 25]) {
    // SAFETY: FEAT_SHA3 verified.
    unsafe { turkey_keccak_f1600_sha3_arm64(s.as_mut_ptr()) };
}
fn absorb_sha3(s: &mut [u64; 25], rate: usize, data: &[u8], n: usize) {
    absorb_blocks_arm64(s, rate, data, n, turkey_keccak_absorb_blocks_sha3_arm64);
}
fn oneshot_sha3(rate: usize, dom: u8, out: &mut [u8], data: &[u8]) {
    sponge_oneshot_common(rate, dom, out, data, turkey_keccak_oneshot_sha3_arm64);
}
fn shake_x4_sha3(rate: usize, outs: &mut [&mut [u8]; 4], ins: [&[u8]; 4]) {
    let [o0, o1, o2, o3] = outs;
    x2_shake_oneshot(
        rate,
        o0,
        o1,
        ins[0],
        ins[1],
        turkey_keccak_x2_oneshot_sha3_arm64,
    );
    x2_shake_oneshot(
        rate,
        o2,
        o3,
        ins[2],
        ins[3],
        turkey_keccak_x2_oneshot_sha3_arm64,
    );
}
fn shake_x8_sha3(rate: usize, outs: &mut [&mut [u8]; 8], ins: [&[u8]; 8]) {
    let [o0, o1, o2, o3, o4, o5, o6, o7] = outs;
    x3_shake(rate, [o0, o1, o2], [ins[0], ins[1], ins[2]], &X3_SHA3);
    x3_shake(rate, [o3, o4, o5], [ins[3], ins[4], ins[5]], &X3_SHA3);
    x2_shake_oneshot(
        rate,
        o6,
        o7,
        ins[6],
        ins[7],
        turkey_keccak_x2_oneshot_sha3_arm64,
    );
}
fn batch_permute_sha3(buf: &mut KeccakBatchBuf) {
    // SAFETY: FEAT_SHA3 verified; `buf.words` holds 200 u64s.
    unsafe {
        if buf.lanes == 3 {
            turkey_keccak_x3_permute_sha3_arm64(buf.words.as_mut_ptr());
        } else {
            turkey_keccak_f1600_x2_sha3_arm64(buf.words.as_mut_ptr());
        }
    }
}

fn permute_sve2(s: &mut [u64; 25]) {
    // SAFETY: SVE2 + FEAT_SHA3 verified.
    unsafe { turkey_keccak_f1600_sve2(s.as_mut_ptr()) };
}
fn absorb_sve2(s: &mut [u64; 25], rate: usize, data: &[u8], n: usize) {
    absorb_blocks_arm64(s, rate, data, n, turkey_keccak_absorb_blocks_sve2);
}
fn oneshot_sve2(rate: usize, dom: u8, out: &mut [u8], data: &[u8]) {
    sponge_oneshot_common(rate, dom, out, data, turkey_keccak_oneshot_sve2);
}
fn shake_x4_sve2(rate: usize, outs: &mut [&mut [u8]; 4], ins: [&[u8]; 4]) {
    let [o0, o1, o2, o3] = outs;
    x2_shake_oneshot(rate, o0, o1, ins[0], ins[1], turkey_keccak_x2_oneshot_sve2);
    x2_shake_oneshot(rate, o2, o3, ins[2], ins[3], turkey_keccak_x2_oneshot_sve2);
}
fn shake_x8_sve2(rate: usize, outs: &mut [&mut [u8]; 8], ins: [&[u8]; 8]) {
    let [o0, o1, o2, o3, o4, o5, o6, o7] = outs;
    x3_shake(rate, [o0, o1, o2], [ins[0], ins[1], ins[2]], &X3_SHA3);
    x3_shake(rate, [o3, o4, o5], [ins[3], ins[4], ins[5]], &X3_SHA3);
    x2_shake_oneshot(rate, o6, o7, ins[6], ins[7], turkey_keccak_x2_oneshot_sve2);
}
fn batch_permute_sve2(buf: &mut KeccakBatchBuf) {
    // SAFETY: SVE2 + FEAT_SHA3 verified; `buf.words` holds 200 u64s.
    unsafe {
        if buf.lanes == 3 {
            turkey_keccak_x3_permute_sha3_arm64(buf.words.as_mut_ptr());
        } else {
            turkey_keccak_f1600_x2_sve2(buf.words.as_mut_ptr());
        }
    }
}

fn hash_pair_136_arm64(
    (out0, dom0, in0): (&mut [u8; 32], u8, &[u8]),
    (out1, dom1, prefix1, in1): (&mut [u8; 32], u8, &[u8; 32], &[u8]),
    f: unsafe extern "C" fn(*const Pair136Io),
) {
    const RATE: usize = 136;
    let full0 = in0.len() / RATE;
    let total1 = 32 + in1.len();
    let full1 = total1 / RATE;

    let mut blk0_last = [0u8; RATE];
    let rem0 = in0.len() - full0 * RATE;
    if rem0 > 0 {
        blk0_last[..rem0].copy_from_slice(&in0[full0 * RATE..]);
    }
    blk0_last[rem0] ^= dom0;
    blk0_last[RATE - 1] ^= 0x80;

    let mut blk1_first = [0u8; RATE];
    if full1 > 0 {
        blk1_first[..32].copy_from_slice(prefix1);
        blk1_first[32..].copy_from_slice(&in1[..RATE - 32]);
    }

    let mut blk1_last = [0u8; RATE];
    let rem1 = total1 - full1 * RATE;
    if full1 == 0 {
        blk1_last[..32].copy_from_slice(prefix1);
        if !in1.is_empty() {
            blk1_last[32..32 + in1.len()].copy_from_slice(in1);
        }
    } else if rem1 > 0 {
        let off = full1 * RATE - 32;
        blk1_last[..rem1].copy_from_slice(&in1[off..off + rem1]);
    }
    blk1_last[rem1] ^= dom1;
    blk1_last[RATE - 1] ^= 0x80;

    let in1_after_first = if full1 > 1 {
        // SAFETY: `full1 > 1` implies `in1.len() >= RATE - 32 + RATE > RATE - 32`.
        unsafe { in1.as_ptr().add(RATE - 32) }
    } else {
        in1.as_ptr()
    };

    let io = Pair136Io {
        in0: in0.as_ptr(),
        blk0_last: blk0_last.as_ptr(),
        out0: out0.as_mut_ptr(),
        full0: u64::try_from(full0).expect("invariant: usize fits in u64"),
        blk1_first: blk1_first.as_ptr(),
        in1_after_first,
        blk1_last: blk1_last.as_ptr(),
        out1: out1.as_mut_ptr(),
        full1: u64::try_from(full1).expect("invariant: usize fits in u64"),
    };
    // SAFETY: `io` points to valid disjoint buffers matching the AArch64 pair136 ABI.
    unsafe { f(&io) };
}

fn hash_pair_136_sha3(
    out0: &mut [u8; 32],
    dom0: u8,
    in0: &[u8],
    out1: &mut [u8; 32],
    dom1: u8,
    prefix1: &[u8; 32],
    in1: &[u8],
) {
    hash_pair_136_arm64(
        (out0, dom0, in0),
        (out1, dom1, prefix1, in1),
        turkey_keccak_hash_pair_136_sha3_arm64,
    );
}

fn hash_pair_136_sve2(
    out0: &mut [u8; 32],
    dom0: u8,
    in0: &[u8],
    out1: &mut [u8; 32],
    dom1: u8,
    prefix1: &[u8; 32],
    in1: &[u8],
) {
    hash_pair_136_arm64(
        (out0, dom0, in0),
        (out1, dom1, prefix1, in1),
        turkey_keccak_hash_pair_136_sve2,
    );
}

static OPS_SVE2: KeccakOps = KeccakOps {
    permute_1way: permute_sve2,
    absorb_blocks: Some(absorb_sve2),
    sponge_oneshot: Some(oneshot_sve2),
    hash_pair_136: Some(hash_pair_136_sve2),
    shake_x4: shake_x4_sve2,
    shake_x8: shake_x8_sve2,
    batch_permute: batch_permute_sve2,
    batch_store_x8: None,
    max_batch_lanes: 3,
    min_batch_lanes: 2,
};

static OPS_SHA3: KeccakOps = KeccakOps {
    permute_1way: permute_sha3,
    absorb_blocks: Some(absorb_sha3),
    sponge_oneshot: Some(oneshot_sha3),
    hash_pair_136: Some(hash_pair_136_sha3),
    shake_x4: shake_x4_sha3,
    shake_x8: shake_x8_sha3,
    batch_permute: batch_permute_sha3,
    batch_store_x8: None,
    max_batch_lanes: 3,
    min_batch_lanes: 2,
};

static OPS_BASE: KeccakOps = KeccakOps {
    permute_1way: permute_base,
    absorb_blocks: Some(absorb_base),
    sponge_oneshot: Some(oneshot_base),
    hash_pair_136: None,
    shake_x4: shake_x4_base,
    shake_x8: shake_x8_base,
    batch_permute: batch_permute_base,
    batch_store_x8: None,
    max_batch_lanes: 3,
    min_batch_lanes: 3,
};

static BACKENDS: [Backend<KeccakOps>; 3] = [
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA3 | CpuCaps::ARM64_SVE2,
        ops: &OPS_SVE2,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA3,
        ops: &OPS_SHA3,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE,
        ops: &OPS_BASE,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static KeccakOps> {
    dispatch_pick(&BACKENDS)
}
