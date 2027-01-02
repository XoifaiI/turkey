use crate::arch::{KeccakBatchBuf, KeccakOps};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};
use crate::ct::zeroize_words;
use crate::{load_le64, store_le64};

include_x86_asm!("keccak/keccak_x1.s");
include_x86_asm!("keccak/keccak_x4_avx2.s");
include_x86_asm!("keccak/keccak_x1_avx512.s");
include_x86_asm!("keccak/keccak_x4_avx512.s");
include_x86_asm!("keccak/keccak_x8_avx512.s");

unsafe extern "C" {
    fn turkey_keccak_x1_asm(state: *mut u64);
    fn turkey_keccak_x4_avx2_asm(state: *mut u64);
    fn turkey_keccak_x1_avx512_asm(
        state: *mut u64,
        data: *const u8,
        rate_lanes: usize,
        nblocks: usize,
    );
    fn turkey_keccak_x1_squeeze_avx512_asm(
        state: *mut u64,
        out: *mut u8,
        rate_lanes: usize,
        nblocks: usize,
    );
    fn turkey_keccak_x4_avx512_asm(state: *mut u64);
    fn turkey_keccak_x8_avx512_asm(state: *mut u64);
    fn turkey_keccak_x8_xor_bytes_avx512_asm(
        state: *mut u64,
        ins: *const *const u8,
        off: usize,
        len: usize,
    );
    fn turkey_keccak_x8_store_bytes_avx512_asm(
        state: *const u64,
        outs: *const *mut u8,
        off: usize,
        len: usize,
    );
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

#[repr(C, align(32))]
struct X4State([u64; 100]);

#[repr(C, align(64))]
struct X8State([u64; 200]);

fn x4_absorb_once(
    st: &mut [u64; 100],
    rate: usize,
    domain_sep: u8,
    ins: [&[u8]; 4],
    permute: unsafe extern "C" fn(*mut u64),
) {
    assert_valid_rate(rate);
    assert!(ins[1..].iter().all(|s| s.len() == ins[0].len()));
    st.fill(0);
    let rate_lanes = rate / 8;
    let mut rem_len = ins[0].len();
    let mut off = 0usize;

    while rem_len >= rate {
        for i in 0..rate_lanes {
            let b = off + i * 8;
            for k in 0..4 {
                st[i * 4 + k] ^= load_le64(&ins[k][b..b + 8]);
            }
        }
        // SAFETY: `st` is >= 32-byte aligned and CPU caps were verified.
        unsafe { permute(st.as_mut_ptr()) };
        off += rate;
        rem_len -= rate;
    }

    let full_lanes = rem_len / 8;
    for i in 0..full_lanes {
        let b = off + i * 8;
        for k in 0..4 {
            st[i * 4 + k] ^= load_le64(&ins[k][b..b + 8]);
        }
    }

    let tail = rem_len & 7;
    let d0 = u64::from(domain_sep) << (tail * 8);
    let base = off + full_lanes * 8;
    for k in 0..4 {
        let mut w = d0;
        for j in 0..tail {
            w |= u64::from(ins[k][base + j]) << (j * 8);
        }
        st[full_lanes * 4 + k] ^= w;
    }
    let last = (rate_lanes - 1) * 4;
    for k in 0..4 {
        st[last + k] ^= 0x8000_0000_0000_0000;
    }
}

fn x4_squeeze_bytes(
    st: &mut [u64; 100],
    rate: usize,
    outs: &mut [&mut [u8]; 4],
    permute: unsafe extern "C" fn(*mut u64),
) {
    assert_valid_rate(rate);
    assert!(outs[1..].iter().all(|s| s.len() == outs[0].len()));
    let rate_lanes = rate / 8;
    let mut out_len = outs[0].len();
    let mut off = 0usize;

    while out_len >= rate {
        // SAFETY: `st` is properly aligned and CPU caps verified.
        unsafe { permute(st.as_mut_ptr()) };
        for i in 0..rate_lanes {
            let b = off + i * 8;
            for (k, o) in outs.iter_mut().enumerate() {
                store_le64(&mut o[b..b + 8], st[i * 4 + k]);
            }
        }
        off += rate;
        out_len -= rate;
    }

    if out_len > 0 {
        // SAFETY: `st` is properly aligned and CPU caps verified.
        unsafe { permute(st.as_mut_ptr()) };
        let full_lanes = out_len / 8;
        for i in 0..full_lanes {
            let b = off + i * 8;
            for (k, o) in outs.iter_mut().enumerate() {
                store_le64(&mut o[b..b + 8], st[i * 4 + k]);
            }
        }
        let rem = out_len & 7;
        if rem > 0 {
            let base = off + full_lanes * 8;
            for (k, o) in outs.iter_mut().enumerate() {
                let word = st[full_lanes * 4 + k];
                for j in 0..rem {
                    o[base + j] = (word >> (j * 8)) as u8;
                }
            }
        }
    }
}

fn shake_x4_avx2(rate: usize, outs: &mut [&mut [u8]; 4], ins: [&[u8]; 4]) {
    let mut st = X4State([0u64; 100]);
    x4_absorb_once(&mut st.0, rate, 0x1f, ins, turkey_keccak_x4_avx2_asm);
    x4_squeeze_bytes(&mut st.0, rate, outs, turkey_keccak_x4_avx2_asm);
    zeroize_words(&mut st.0);
}

fn shake_x4_avx512(rate: usize, outs: &mut [&mut [u8]; 4], ins: [&[u8]; 4]) {
    let mut st = X4State([0u64; 100]);
    x4_absorb_once(&mut st.0, rate, 0x1f, ins, turkey_keccak_x4_avx512_asm);
    x4_squeeze_bytes(&mut st.0, rate, outs, turkey_keccak_x4_avx512_asm);
    zeroize_words(&mut st.0);
}

fn shake_x8_avx2(rate: usize, outs: &mut [&mut [u8]; 8], ins: [&[u8]; 8]) {
    let (lo, hi) = outs.split_at_mut(4);
    let mut o_lo: [&mut [u8]; 4] = [&mut [], &mut [], &mut [], &mut []];
    for (dst, src) in o_lo.iter_mut().zip(lo.iter_mut()) {
        *dst = src;
    }
    shake_x4_avx2(rate, &mut o_lo, [ins[0], ins[1], ins[2], ins[3]]);

    let mut o_hi: [&mut [u8]; 4] = [&mut [], &mut [], &mut [], &mut []];
    for (dst, src) in o_hi.iter_mut().zip(hi.iter_mut()) {
        *dst = src;
    }
    shake_x4_avx2(rate, &mut o_hi, [ins[4], ins[5], ins[6], ins[7]]);
}

fn shake_x8_avx512(rate: usize, outs: &mut [&mut [u8]; 8], ins: [&[u8]; 8]) {
    assert_valid_rate(rate);
    assert!(ins[1..].iter().all(|s| s.len() == ins[0].len()));
    assert!(outs[1..].iter().all(|s| s.len() == outs[0].len()));
    let mut st = X8State([0u64; 200]);
    let in_ptrs: [*const u8; 8] = core::array::from_fn(|k| ins[k].as_ptr());
    let mut out_ptrs: [*mut u8; 8] = core::array::from_fn(|k| outs[k].as_mut_ptr());

    let mut rem_in = ins[0].len();
    let mut in_off = 0usize;
    while rem_in >= rate {
        // SAFETY: All 8 input slices have equal length `>= in_off + rate`; `st` is 64-byte aligned.
        unsafe {
            turkey_keccak_x8_xor_bytes_avx512_asm(
                st.0.as_mut_ptr(),
                in_ptrs.as_ptr(),
                in_off,
                rate,
            );
            turkey_keccak_x8_avx512_asm(st.0.as_mut_ptr());
        }
        in_off += rate;
        rem_in -= rate;
    }
    if rem_in > 0 {
        // SAFETY: All 8 input slices have `rem_in` readable bytes at `in_off`.
        unsafe {
            turkey_keccak_x8_xor_bytes_avx512_asm(
                st.0.as_mut_ptr(),
                in_ptrs.as_ptr(),
                in_off,
                rem_in,
            );
        }
    }
    let pad = (rem_in / 8) * 8;
    let d0 = 0x1fu64 << ((rem_in & 7) * 8);
    let last = (rate / 8 - 1) * 8;
    for k in 0..8 {
        st.0[pad + k] ^= d0;
        st.0[last + k] ^= 0x8000_0000_0000_0000;
    }

    let mut rem_out = outs[0].len();
    let mut out_off = 0usize;
    while rem_out > 0 {
        let n = rem_out.min(rate);
        // SAFETY: All 8 output slices have `n` writable bytes at `out_off`; `st` is 64-byte aligned.
        unsafe {
            turkey_keccak_x8_avx512_asm(st.0.as_mut_ptr());
            turkey_keccak_x8_store_bytes_avx512_asm(
                st.0.as_ptr(),
                out_ptrs.as_mut_ptr(),
                out_off,
                n,
            );
        }
        out_off += n;
        rem_out -= n;
    }
    zeroize_words(&mut st.0);
}

fn permute_1way_avx2(state: &mut [u64; 25]) {
    // SAFETY: AVX2 baseline verified; `state` has 25 `u64` words.
    unsafe { turkey_keccak_x1_asm(state.as_mut_ptr()) };
}

fn permute_1way_avx512(state: &mut [u64; 25]) {
    // SAFETY: AVX-512 verified; `nblocks = 1` with `data = null` runs 1 permutation.
    unsafe { turkey_keccak_x1_avx512_asm(state.as_mut_ptr(), core::ptr::null(), 0, 1) };
}

fn absorb_blocks_avx512(state: &mut [u64; 25], rate: usize, data: &[u8], nblocks: usize) {
    assert_valid_rate(rate);
    let need = nblocks
        .checked_mul(rate)
        .expect("invariant: keccak absorb byte overflow");
    assert!(data.len() >= need);
    if nblocks == 0 {
        return;
    }
    // SAFETY: `data` has at least `nblocks * rate` readable bytes; AVX-512 verified.
    unsafe {
        turkey_keccak_x1_avx512_asm(state.as_mut_ptr(), data.as_ptr(), rate / 8, nblocks);
    }
}

fn sponge_oneshot_avx512(rate: usize, domain_sep: u8, out: &mut [u8], data: &[u8]) {
    assert_valid_rate(rate);
    let mut state = [0u64; 25];
    let full_blocks = div_rate(data.len(), rate);
    let mut rem_in = data;
    if full_blocks > 0 {
        let full_bytes = full_blocks * rate;
        absorb_blocks_avx512(&mut state, rate, &data[..full_bytes], full_blocks);
        rem_in = &data[full_bytes..];
    }
    let full_words = rem_in.len() / 8;
    for i in 0..full_words {
        state[i] ^= load_le64(&rem_in[i * 8..(i + 1) * 8]);
    }
    let tail = rem_in.len() & 7;
    let mut w = u64::from(domain_sep) << (tail * 8);
    let base = full_words * 8;
    for j in 0..tail {
        w |= u64::from(rem_in[base + j]) << (j * 8);
    }
    state[full_words] ^= w;
    state[rate / 8 - 1] ^= 0x8000_0000_0000_0000;

    let full_out = div_rate(out.len(), rate);
    let mut rem_out = out;
    if full_out > 0 {
        let full_bytes = full_out * rate;
        // SAFETY: `rem_out` has `full_bytes` writable bytes; AVX-512 verified.
        unsafe {
            turkey_keccak_x1_squeeze_avx512_asm(
                state.as_mut_ptr(),
                rem_out.as_mut_ptr(),
                rate / 8,
                full_out,
            );
        }
        rem_out = &mut rem_out[full_bytes..];
    }
    if !rem_out.is_empty() {
        permute_1way_avx512(&mut state);
        let fw = rem_out.len() / 8;
        for i in 0..fw {
            store_le64(&mut rem_out[i * 8..(i + 1) * 8], state[i]);
        }
        let tr = rem_out.len() & 7;
        if tr > 0 {
            let word = state[fw];
            for j in 0..tr {
                rem_out[fw * 8 + j] = (word >> (j * 8)) as u8;
            }
        }
    }
    zeroize_words(&mut state);
}

fn batch_permute_avx2(buf: &mut KeccakBatchBuf) {
    // SAFETY: `buf.words` is 64-byte aligned and holds >= 100 u64s; AVX2 verified.
    unsafe { turkey_keccak_x4_avx2_asm(buf.words.as_mut_ptr()) };
}

fn batch_permute_avx512(buf: &mut KeccakBatchBuf) {
    // SAFETY: `buf.words` is 64-byte aligned and holds 200 u64s; AVX-512 verified.
    unsafe {
        if buf.lanes == 8 {
            turkey_keccak_x8_avx512_asm(buf.words.as_mut_ptr());
        } else {
            turkey_keccak_x4_avx512_asm(buf.words.as_mut_ptr());
        }
    }
}

fn batch_store_x8_avx512(buf: &KeccakBatchBuf, outs: &mut [&mut [u8]], off: usize, len: usize) {
    assert_eq!(buf.lanes, 8);
    assert!(outs.len() >= 8 && len <= 192);
    let end = off
        .checked_add(len)
        .expect("invariant: keccak store offset overflow");
    for o in &outs[..8] {
        assert!(o.len() >= end);
    }
    let mut ptrs: [*mut u8; 8] = core::array::from_fn(|k| outs[k].as_mut_ptr());
    // SAFETY: `buf.words` is 64-byte aligned, AVX-512 verified, and all 8 `outs` have >= `off + len` bytes.
    unsafe {
        turkey_keccak_x8_store_bytes_avx512_asm(buf.words.as_ptr(), ptrs.as_mut_ptr(), off, len);
    }
}

static OPS_AVX512: KeccakOps = KeccakOps {
    permute_1way: permute_1way_avx512,
    absorb_blocks: Some(absorb_blocks_avx512),
    sponge_oneshot: Some(sponge_oneshot_avx512),
    hash_pair_136: None,
    shake_x4: shake_x4_avx512,
    shake_x8: shake_x8_avx512,
    batch_permute: batch_permute_avx512,
    batch_store_x8: Some(batch_store_x8_avx512),
    max_batch_lanes: 8,
    min_batch_lanes: 4,
};

static OPS_AVX2: KeccakOps = KeccakOps {
    permute_1way: permute_1way_avx2,
    absorb_blocks: None,
    sponge_oneshot: None,
    hash_pair_136: None,
    shake_x4: shake_x4_avx2,
    shake_x8: shake_x8_avx2,
    batch_permute: batch_permute_avx2,
    batch_store_x8: None,
    max_batch_lanes: 4,
    min_batch_lanes: 4,
};

static BACKENDS: [Backend<KeccakOps>; 2] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512,
        ops: &OPS_AVX512,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE,
        ops: &OPS_AVX2,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static KeccakOps> {
    dispatch_pick(&BACKENDS)
}
