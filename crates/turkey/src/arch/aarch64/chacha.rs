use crate::arch::poly1305::{
    MASK26, P64Mac, Poly1305State, p64_from_r44, p64_mul_reduce, p64_to_r44, poly1305_aead_small,
};
use crate::arch::{CHACHA_ONESHOT_KS_BYTES, CHACHA_SMALL_BYTES, ChachaOps};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};
use crate::ct::{SecretBuf, zeroize_words};

include_arm64_asm!("chacha/chacha20_neon.s");
include_arm64_asm!("chacha/chacha20_sve2.s");
include_arm64_asm!("chacha/poly1305_arm64.s");

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct P64Pow([u64; 4]);

impl P64Pow {
    #[inline]
    #[must_use]
    const fn from_limbs(r: &[u64; 3]) -> Self {
        Self([r[0], r[1], r[2], 0])
    }

    #[inline]
    #[must_use]
    const fn limbs(&self) -> [u64; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }
}

#[repr(C)]
struct Arm64StitchArgs {
    ct: *mut u8,
    pt: *const u8,
    nchunks: usize,
    key: *const u8,
    nonce: *const u8,
    h: *mut u64,
    pk: *const P64Pow,
    prev_ct: *const u8,
    ctr: u32,
    last_blks: u32,
}

const _: () = {
    assert!(core::mem::size_of::<P64Pow>() == 32);
    assert!(core::mem::offset_of!(Arm64StitchArgs, last_blks) == 68);
};

unsafe extern "C" {
    fn turkey_chacha20_block_neon(out: *mut u8, key: *const u8, ctr: u32, nonce: *const u8);
    fn turkey_hchacha20_neon(out: *mut u8, key: *const u8, nonce16: *const u8);
    fn turkey_chacha20_otk_xor_blk1_neon_asm(
        otk: *mut u8,
        out: *mut u8,
        inp: *const u8,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_blk1_aead_neon_asm(
        out: *mut u8,
        inp: *const u8,
        tag: *mut u8,
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        open_ct: *const u8,
    );
    fn turkey_chacha20_blk4_aead_neon_asm(
        out: *mut u8,
        inp: *const u8,
        tag: *mut u8,
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        open_ct: *const u8,
    );
    fn turkey_chacha20_otk_xor_4v_neon_asm(
        otk: *mut u8,
        out: *mut u8,
        inp: *const u8,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_ks_5blks_neon_asm(ks: *mut u8, key: *const u8, ctr: u32, nonce: *const u8);
    fn turkey_chacha20_xor_8blks_neon_asm(
        out: *mut u8,
        inp: *const u8,
        nchunks8: usize,
        key: *const u8,
        ctr: u32,
        nonce: *const u8,
    );
    fn turkey_chacha20_xor_8blks_neon_wide_asm(
        out: *mut u8,
        inp: *const u8,
        nchunks8: usize,
        key: *const u8,
        ctr: u32,
        nonce: *const u8,
    );
    fn turkey_chacha20_seal_stitch_neon_asm(args: *const Arm64StitchArgs);

    fn turkey_chacha20_otk_xor_blk1_sve2_asm(
        otk: *mut u8,
        out: *mut u8,
        inp: *const u8,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_blk1_aead_sve2_asm(
        out: *mut u8,
        inp: *const u8,
        tag: *mut u8,
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        open_ct: *const u8,
    );
    fn turkey_chacha20_blk4_aead_sve2_asm(
        out: *mut u8,
        inp: *const u8,
        tag: *mut u8,
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: usize,
        open_ct: *const u8,
    );
    fn turkey_chacha20_otk_xor_4v_sve2_asm(
        otk: *mut u8,
        out: *mut u8,
        inp: *const u8,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_otk_xor_8v_sve2_asm(
        otk: *mut u8,
        out: *mut u8,
        inp: *const u8,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_ks_5blks_sve2_asm(ks: *mut u8, key: *const u8, ctr: u32, nonce: *const u8);
    fn turkey_chacha20_xor_9blks_sve2_asm(
        out: *mut u8,
        inp: *const u8,
        nchunks9: usize,
        key: *const u8,
        ctr: u32,
        nonce: *const u8,
    );
    fn turkey_chacha20_seal_stitch_sve2_asm(args: *const Arm64StitchArgs);

    fn turkey_poly1305_p64_4way_asm(
        h: *mut u64,
        pk: *const P64Pow,
        data: *const u8,
        nchunks4: usize,
    );
    fn turkey_poly1305_neon_2l4b_asm(
        h26: *mut u64,
        data: *const u8,
        nchunks4: usize,
        pw: *const u32,
    );
    fn turkey_poly1305_hybrid_14b_asm(
        h26: *mut u64,
        data: *const u8,
        nchunks14: usize,
        pw_neon: *const u32,
        pk_s: *const P64Pow,
        hs: *mut u64,
    );
}

fn p64_to_r26(inp: &[u64; 3]) -> [u64; 5] {
    let mut c = (inp[2] >> 2) * 5;
    let mut s0 = u128::from(inp[0]) + u128::from(c);
    let mut s1 = u128::from(inp[1]) + (s0 >> 64);
    let mut lo = s0 as u64;
    let mut hi = s1 as u64;
    let mut top = (inp[2] & 3) + (s1 >> 64) as u64;

    c = (top >> 2) * 5;
    s0 = u128::from(lo) + u128::from(c);
    s1 = u128::from(hi) + (s0 >> 64);
    lo = s0 as u64;
    hi = s1 as u64;
    top = (top & 3) + (s1 >> 64) as u64;

    [
        lo & MASK26,
        (lo >> 26) & MASK26,
        ((lo >> 52) | (hi << 12)) & MASK26,
        (hi >> 14) & MASK26,
        (hi >> 40) | (top << 24),
    ]
}

fn r26_to_p64(b: &[u64; 5]) -> [u64; 3] {
    let (mut b0, mut b1, mut b2, mut b3, mut b4) = (b[0], b[1], b[2], b[3], b[4]);
    let mut c = b0 >> 26;
    b0 &= MASK26;
    b1 += c;
    c = b1 >> 26;
    b1 &= MASK26;
    b2 += c;
    c = b2 >> 26;
    b2 &= MASK26;
    b3 += c;
    c = b3 >> 26;
    b3 &= MASK26;
    b4 += c;
    c = b4 >> 26;
    b4 &= MASK26;
    b0 += c * 5;
    c = b0 >> 26;
    b0 &= MASK26;
    b1 += c;

    let lo128 = u128::from(b0) + (u128::from(b1) << 26) + (u128::from(b2) << 52);
    let hi128 = (lo128 >> 64) + (u128::from(b3) << 14) + (u128::from(b4) << 40);
    [lo128 as u64, hi128 as u64, (hi128 >> 64) as u64]
}

fn pack_pw_r26(pw: &mut [u32; 20], a: &[u64; 5], b: &[u64; 5]) {
    for i in 0..5 {
        pw[2 * i] = a[i] as u32;
        pw[2 * i + 1] = b[i] as u32;
    }
    for i in 1..5 {
        pw[2 * i + 8] = (a[i] * 5) as u32;
        pw[2 * i + 9] = (b[i] * 5) as u32;
    }
    pw[18] = 0;
    pw[19] = 0;
}

fn prepare_pk4(r1: &[u64; 3]) -> [P64Pow; 4] {
    let r2 = p64_mul_reduce(r1, r1);
    let r3 = p64_mul_reduce(&r2, r1);
    let r4 = p64_mul_reduce(&r2, &r2);
    [
        P64Pow::from_limbs(r1),
        P64Pow::from_limbs(&r2),
        P64Pow::from_limbs(&r3),
        P64Pow::from_limbs(&r4),
    ]
}

fn poly1305_bulk_hybrid14(
    h: &mut [u64; 3],
    r1: &[u64; 3],
    pk4_opt: Option<&[P64Pow; 4]>,
    mut data: &[u8],
    mut nblocks: usize,
) -> usize {
    let need = nblocks
        .checked_mul(16)
        .expect("invariant: poly1305 block byte overflow");
    assert!(data.len() >= need);
    if nblocks < 4 {
        return 0;
    }
    let mut done = 0usize;
    let mut pk14 = [P64Pow::default(); 6];
    if nblocks >= 28 {
        let (r2, r3, r4) = if let Some(pk) = pk4_opt {
            (pk[1].limbs(), pk[2].limbs(), pk[3].limbs())
        } else {
            let r2 = p64_mul_reduce(r1, r1);
            let r3 = p64_mul_reduce(&r2, r1);
            let r4 = p64_mul_reduce(&r2, &r2);
            (r2, r3, r4)
        };
        let r5 = p64_mul_reduce(&r4, r1);
        let r6 = p64_mul_reduce(&r4, &r2);
        let r7 = p64_mul_reduce(&r6, r1);
        let r8 = p64_mul_reduce(&r4, &r4);
        let r14 = p64_mul_reduce(&r8, &r6);
        let mut pw14 = [[0u32; 20]; 3];
        pack_pw_r26(&mut pw14[0], &p64_to_r26(&r2), &p64_to_r26(&r4));
        pack_pw_r26(&mut pw14[1], &p64_to_r26(&r6), &p64_to_r26(&r14));
        pack_pw_r26(&mut pw14[2], &p64_to_r26(&r7), &p64_to_r26(&r8));
        pk14 = [
            P64Pow::from_limbs(r1),
            P64Pow::from_limbs(&r2),
            P64Pow::from_limbs(&r3),
            P64Pow::from_limbs(&r4),
            P64Pow::from_limbs(&r5),
            P64Pow::from_limbs(&r14),
        ];

        let n14 = nblocks / 14;
        let mut h26 = p64_to_r26(h);
        let mut hs = [0u64; 3];
        // SAFETY: Baseline AArch64 verified; `data` holds `n14 * 224` bytes.
        unsafe {
            turkey_poly1305_hybrid_14b_asm(
                h26.as_mut_ptr(),
                data.as_ptr(),
                n14,
                pw14.as_ptr().cast::<u32>(),
                pk14.as_ptr(),
                hs.as_mut_ptr(),
            );
        }
        let hn = r26_to_p64(&h26);
        let hs_r = p64_mul_reduce(&hs, r1);
        let c0 = u128::from(hn[0]) + u128::from(hs_r[0]);
        let c1 = u128::from(hn[1]) + u128::from(hs_r[1]) + (c0 >> 64);
        let c2 = hn[2] + hs_r[2] + (c1 >> 64) as u64;
        let carry = (c2 >> 2) * 5;
        let f0 = u128::from(c0 as u64) + u128::from(carry);
        let f1 = u128::from(c1 as u64) + (f0 >> 64);
        *h = [f0 as u64, f1 as u64, (c2 & 3) + (f1 >> 64) as u64];

        for row in &mut pw14 {
            zeroize_words(row);
        }
        zeroize_words(&mut h26);
        zeroize_words(&mut hs);

        done = n14 * 14;
        data = &data[done * 16..];
        nblocks -= done;
    }
    let n4 = nblocks / 4;
    if n4 > 0 {
        if let Some(pk) = pk4_opt {
            // SAFETY: Baseline AArch64 verified; `data` holds `n4 * 64` bytes.
            unsafe {
                turkey_poly1305_p64_4way_asm(h.as_mut_ptr(), pk.as_ptr(), data.as_ptr(), n4);
            }
        } else if done > 0 {
            // SAFETY: Baseline AArch64 verified; `data` holds `n4 * 64` bytes.
            unsafe {
                turkey_poly1305_p64_4way_asm(h.as_mut_ptr(), pk14.as_ptr(), data.as_ptr(), n4);
            }
        } else {
            let mut owned = prepare_pk4(r1);
            // SAFETY: Baseline AArch64 verified; `data` holds `n4 * 64` bytes.
            unsafe {
                turkey_poly1305_p64_4way_asm(h.as_mut_ptr(), owned.as_ptr(), data.as_ptr(), n4);
            }
            zeroize_words(&mut owned);
        }
        done += n4 * 4;
    }
    zeroize_words(&mut pk14);
    done
}

fn poly1305_simd_arm64(st: &mut Poly1305State, data: &[u8], nblocks: usize) -> usize {
    if nblocks < 4 {
        return 0;
    }
    let mut h = p64_from_r44(&st.h);
    let mut r1 = p64_from_r44(&st.r[0]);
    let mut pk = prepare_pk4(&r1);
    let done = poly1305_bulk_hybrid14(&mut h, &r1, Some(&pk), data, nblocks);
    st.h = p64_to_r44(&h);
    zeroize_words(&mut pk);
    zeroize_words(&mut h);
    zeroize_words(&mut r1);
    done
}

fn poly1305_simd_neon(st: &mut Poly1305State, data: &[u8], nblocks: usize) -> usize {
    let need = nblocks
        .checked_mul(16)
        .expect("invariant: poly1305 block byte overflow");
    assert!(data.len() >= need);
    let n4 = nblocks / 4;
    if n4 == 0 {
        return 0;
    }
    let mut h = p64_from_r44(&st.h);
    let mut r1 = p64_from_r44(&st.r[0]);
    let mut r2 = p64_mul_reduce(&r1, &r1);
    let mut r4 = p64_mul_reduce(&r2, &r2);
    let mut pw4 = [[0u32; 20]; 2];
    pack_pw_r26(&mut pw4[0], &p64_to_r26(&r2), &p64_to_r26(&r4));
    pack_pw_r26(&mut pw4[1], &p64_to_r26(&r1), &p64_to_r26(&r2));
    let mut h26 = p64_to_r26(&h);
    // SAFETY: Baseline NEON verified; `data` holds `n4 * 64` bytes.
    unsafe {
        turkey_poly1305_neon_2l4b_asm(
            h26.as_mut_ptr(),
            data.as_ptr(),
            n4,
            pw4.as_ptr().cast::<u32>(),
        );
    }
    h = r26_to_p64(&h26);
    st.h = p64_to_r44(&h);
    for row in &mut pw4 {
        zeroize_words(row);
    }
    zeroize_words(&mut h26);
    zeroize_words(&mut h);
    zeroize_words(&mut r1);
    zeroize_words(&mut r2);
    zeroize_words(&mut r4);
    n4 * 4
}

fn hchacha20_arm64(out: &mut [u8; 32], key: &[u8; 32], nonce16: &[u8; 16]) {
    // SAFETY: Baseline AArch64 NEON verified.
    unsafe { turkey_hchacha20_neon(out.as_mut_ptr(), key.as_ptr(), nonce16.as_ptr()) };
}

fn block_arm64(out: &mut [u8; 64], key: &[u8; 32], ctr: u32, nonce: &[u8; 12]) {
    // SAFETY: Baseline AArch64 NEON verified.
    unsafe { turkey_chacha20_block_neon(out.as_mut_ptr(), key.as_ptr(), ctr, nonce.as_ptr()) };
}

const XOR_NEON: u8 = 0;
const XOR_NEON_WIDE: u8 = 1;
const XOR_SVE2: u8 = 2;

/// # Safety
/// `out` and `inp` must be valid for `len` bytes (disjoint or exact in-place), and CPU caps for `TIER` verified.
unsafe fn xor_arm64_raw<const CHUNK: usize, const TIER: u8>(
    mut out: *mut u8,
    mut inp: *const u8,
    mut len: usize,
    key: &[u8; 32],
    mut ctr: u32,
    nonce: &[u8; 12],
) {
    let blocks_per_chunk = CHUNK / 64;
    if len >= CHUNK {
        let nchunks = len / CHUNK;
        let done = nchunks * CHUNK;
        let ctr_inc = u32::try_from(nchunks * blocks_per_chunk)
            .expect("invariant: chacha block count fits in u32");
        // SAFETY: Caller verified `out`/`inp` cover `done` bytes and CPU caps for `TIER`.
        unsafe {
            match TIER {
                XOR_SVE2 => turkey_chacha20_xor_9blks_sve2_asm(
                    out,
                    inp,
                    nchunks,
                    key.as_ptr(),
                    ctr,
                    nonce.as_ptr(),
                ),
                XOR_NEON_WIDE => turkey_chacha20_xor_8blks_neon_wide_asm(
                    out,
                    inp,
                    nchunks,
                    key.as_ptr(),
                    ctr,
                    nonce.as_ptr(),
                ),
                _ => turkey_chacha20_xor_8blks_neon_asm(
                    out,
                    inp,
                    nchunks,
                    key.as_ptr(),
                    ctr,
                    nonce.as_ptr(),
                ),
            }
            inp = inp.add(done);
            out = out.add(done);
        }
        ctr = ctr.wrapping_add(ctr_inc);
        len -= done;
    }
    if len == 0 {
        return;
    }
    let mut ks = SecretBuf::<CHUNK>::zeroed();
    // SAFETY: `ks` holds `CHUNK` bytes and caller verified `out`/`inp` cover `len < CHUNK` bytes.
    unsafe {
        if len > 320 {
            match TIER {
                XOR_SVE2 => turkey_chacha20_xor_9blks_sve2_asm(
                    ks.as_mut_ptr(),
                    core::ptr::null(),
                    1,
                    key.as_ptr(),
                    ctr,
                    nonce.as_ptr(),
                ),
                XOR_NEON_WIDE => turkey_chacha20_xor_8blks_neon_wide_asm(
                    ks.as_mut_ptr(),
                    core::ptr::null(),
                    1,
                    key.as_ptr(),
                    ctr,
                    nonce.as_ptr(),
                ),
                _ => turkey_chacha20_xor_8blks_neon_asm(
                    ks.as_mut_ptr(),
                    core::ptr::null(),
                    1,
                    key.as_ptr(),
                    ctr,
                    nonce.as_ptr(),
                ),
            }
        } else if len > 64 {
            if TIER == XOR_SVE2 {
                turkey_chacha20_ks_5blks_sve2_asm(
                    ks.as_mut_ptr(),
                    key.as_ptr(),
                    ctr,
                    nonce.as_ptr(),
                );
            } else {
                turkey_chacha20_ks_5blks_neon_asm(
                    ks.as_mut_ptr(),
                    key.as_ptr(),
                    ctr,
                    nonce.as_ptr(),
                );
            }
        } else {
            turkey_chacha20_block_neon(ks.as_mut_ptr(), key.as_ptr(), ctr, nonce.as_ptr());
        }
        for (i, &k) in ks.iter().enumerate().take(len) {
            *out.add(i) = *inp.add(i) ^ k;
        }
    }
}

fn xor_arm64<const CHUNK: usize, const TIER: u8>(
    out: &mut [u8],
    inp_opt: Option<&[u8]>,
    key: &[u8; 32],
    ctr: u32,
    nonce: &[u8; 12],
) {
    if let Some(inp) = inp_opt {
        assert_eq!(out.len(), inp.len());
    }
    let out_ptr = out.as_mut_ptr();
    let inp_ptr = inp_opt.map_or(out_ptr.cast_const(), <[u8]>::as_ptr);
    // SAFETY: `out` and `inp_ptr` have equal verified length (disjoint or exact in-place); CPU caps verified.
    unsafe { xor_arm64_raw::<CHUNK, TIER>(out_ptr, inp_ptr, out.len(), key, ctr, nonce) };
}

/// # Safety
/// `out` must be valid for `len` bytes; `inp` must be null or valid for `len` bytes (disjoint or exact in-place).
unsafe fn otk_small_arm64<const IS_SVE2: bool>(
    otk: &mut [u8; 32],
    out: *mut u8,
    inp: *const u8,
    len: usize,
    key: &[u8; 32],
    nonce: &[u8; 12],
) {
    assert!(len <= CHACHA_SMALL_BYTES);
    // SAFETY: CPU caps verified by dispatch; `len <= 448` and caller verified `out`/`inp`.
    unsafe {
        if len == 64 {
            if IS_SVE2 {
                turkey_chacha20_otk_xor_blk1_sve2_asm(
                    otk.as_mut_ptr(),
                    out,
                    inp,
                    key.as_ptr(),
                    nonce.as_ptr(),
                );
            } else {
                turkey_chacha20_otk_xor_blk1_neon_asm(
                    otk.as_mut_ptr(),
                    out,
                    inp,
                    key.as_ptr(),
                    nonce.as_ptr(),
                );
            }
            return;
        }
        if len == 256 {
            if IS_SVE2 {
                turkey_chacha20_otk_xor_4v_sve2_asm(
                    otk.as_mut_ptr(),
                    out,
                    inp,
                    key.as_ptr(),
                    nonce.as_ptr(),
                );
            } else {
                turkey_chacha20_otk_xor_4v_neon_asm(
                    otk.as_mut_ptr(),
                    out,
                    inp,
                    key.as_ptr(),
                    nonce.as_ptr(),
                );
            }
            return;
        }
        let mut ks = SecretBuf::<512>::zeroed();
        let src = if len < 64 {
            if IS_SVE2 {
                turkey_chacha20_otk_xor_blk1_sve2_asm(
                    otk.as_mut_ptr(),
                    ks.as_mut_ptr(),
                    core::ptr::null(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                );
            } else {
                turkey_chacha20_otk_xor_blk1_neon_asm(
                    otk.as_mut_ptr(),
                    ks.as_mut_ptr(),
                    core::ptr::null(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                );
            }
            &ks[..len]
        } else if len < 256 {
            if IS_SVE2 {
                turkey_chacha20_otk_xor_4v_sve2_asm(
                    otk.as_mut_ptr(),
                    ks.as_mut_ptr(),
                    core::ptr::null(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                );
            } else {
                turkey_chacha20_otk_xor_4v_neon_asm(
                    otk.as_mut_ptr(),
                    ks.as_mut_ptr(),
                    core::ptr::null(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                );
            }
            &ks[..len]
        } else if IS_SVE2 {
            turkey_chacha20_otk_xor_8v_sve2_asm(
                otk.as_mut_ptr(),
                ks.as_mut_ptr(),
                core::ptr::null(),
                key.as_ptr(),
                nonce.as_ptr(),
            );
            &ks[..len]
        } else {
            turkey_chacha20_xor_8blks_neon_asm(
                ks.as_mut_ptr(),
                core::ptr::null(),
                1,
                key.as_ptr(),
                0,
                nonce.as_ptr(),
            );
            otk.copy_from_slice(&ks[..32]);
            &ks[64..64 + len]
        };
        if inp.is_null() {
            core::ptr::copy_nonoverlapping(src.as_ptr(), out, len);
        } else {
            for (i, &k) in src.iter().enumerate() {
                *out.add(i) = *inp.add(i) ^ k;
            }
        }
    }
}

fn otk_xor_arm64<const IS_SVE2: bool>(
    otk: &mut [u8; 32],
    out: &mut [u8],
    inp_opt: Option<&[u8]>,
    key: &[u8; 32],
    nonce: &[u8; 12],
) {
    if let Some(inp) = inp_opt {
        assert_eq!(out.len(), inp.len());
    }
    let out_ptr = out.as_mut_ptr();
    let inp_ptr = inp_opt.map_or(out_ptr.cast_const(), <[u8]>::as_ptr);
    // SAFETY: `out` and `inp_ptr` have equal verified length (disjoint or exact in-place).
    unsafe { otk_small_arm64::<IS_SVE2>(otk, out_ptr, inp_ptr, out.len(), key, nonce) };
}

fn otk_ks_arm64<const IS_SVE2: bool>(
    otk: &mut [u8; 32],
    ks_out: &mut [u8],
    key: &[u8; 32],
    nonce: &[u8; 12],
) {
    // SAFETY: `ks_out` is uniquely borrowed and `inp` is null (pure keystream mode).
    unsafe {
        otk_small_arm64::<IS_SVE2>(
            otk,
            ks_out.as_mut_ptr(),
            core::ptr::null(),
            ks_out.len(),
            key,
            nonce,
        );
    }
}

fn ks_arm64<const CHUNK: usize, const IS_SVE2: bool>(
    ks: &mut [u8; CHACHA_ONESHOT_KS_BYTES],
    _want: usize,
    key: &[u8; 32],
    ctr: u32,
    nonce: &[u8; 12],
) -> usize {
    const { assert!(CHUNK <= CHACHA_ONESHOT_KS_BYTES) };
    // SAFETY: `CHUNK <= CHACHA_ONESHOT_KS_BYTES` checked at compile time; CPU caps verified by dispatch.
    unsafe {
        if IS_SVE2 {
            turkey_chacha20_xor_9blks_sve2_asm(
                ks.as_mut_ptr(),
                core::ptr::null(),
                1,
                key.as_ptr(),
                ctr,
                nonce.as_ptr(),
            );
        } else {
            turkey_chacha20_xor_8blks_neon_asm(
                ks.as_mut_ptr(),
                core::ptr::null(),
                1,
                key.as_ptr(),
                ctr,
                nonce.as_ptr(),
            );
        }
    }
    CHUNK
}

fn seal_stitched_arm64<const IS_SVE2: bool>(
    st: &mut Poly1305State,
    ct: &mut [u8],
    pt_opt: Option<&[u8]>,
    key: &[u8; 32],
    ctr: u32,
    nonce: &[u8; 12],
) -> usize {
    if let Some(pt) = pt_opt {
        assert_eq!(ct.len(), pt.len());
    }
    let chunk = if IS_SVE2 { 512usize } else { 448usize };
    let blks = if IS_SVE2 { 8usize } else { 7usize };
    let last_blks = if IS_SVE2 { 8u32 } else { 7u32 };
    let nchunks = ct.len() / chunk;
    if nchunks == 0 {
        return 0;
    }
    let mut h = p64_from_r44(&st.h);
    let mut r1 = p64_from_r44(&st.r[0]);
    let mut pk = prepare_pk4(&r1);
    let ct_ptr = ct.as_mut_ptr();
    let pt_ptr = pt_opt.map_or(ct_ptr.cast_const(), <[u8]>::as_ptr);
    let args = Arm64StitchArgs {
        ct: ct_ptr,
        pt: pt_ptr,
        nchunks,
        key: key.as_ptr(),
        nonce: nonce.as_ptr(),
        h: h.as_mut_ptr(),
        pk: pk.as_ptr(),
        prev_ct: core::ptr::null(),
        ctr,
        last_blks,
    };
    let done = nchunks * chunk;
    // SAFETY: Caps verified; `ct_ptr`/`pt_ptr` cover `done` bytes and `done >= chunk`.
    unsafe {
        if IS_SVE2 {
            turkey_chacha20_seal_stitch_sve2_asm(&args);
        } else {
            turkey_chacha20_seal_stitch_neon_asm(&args);
        }
        turkey_poly1305_p64_4way_asm(h.as_mut_ptr(), pk.as_ptr(), ct_ptr.add(done - chunk), blks);
    }
    st.h = p64_to_r44(&h);
    zeroize_words(&mut pk);
    zeroize_words(&mut h);
    zeroize_words(&mut r1);
    done
}

fn seal_oneshot_arm64<const IS_SVE2: bool>(
    ct: &mut [u8],
    pt_opt: Option<&[u8]>,
    tag: &mut [u8; 16],
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
) {
    if let Some(pt) = pt_opt {
        assert_eq!(ct.len(), pt.len());
    }
    let pt_len = ct.len();
    let ct_ptr = ct.as_mut_ptr();
    let pt_ptr = pt_opt.map_or(ct_ptr.cast_const(), <[u8]>::as_ptr);
    if (pt_len == 64 || pt_len == 256) && (aad.len() & 15) == 0 {
        // SAFETY: Fast single-call 64B/256B AEAD kernel; lengths and CPU caps verified.
        unsafe {
            match (IS_SVE2, pt_len) {
                (true, 64) => turkey_chacha20_blk1_aead_sve2_asm(
                    ct_ptr,
                    pt_ptr,
                    tag.as_mut_ptr(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    core::ptr::null(),
                ),
                (true, _) => turkey_chacha20_blk4_aead_sve2_asm(
                    ct_ptr,
                    pt_ptr,
                    tag.as_mut_ptr(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    core::ptr::null(),
                ),
                (false, 64) => turkey_chacha20_blk1_aead_neon_asm(
                    ct_ptr,
                    pt_ptr,
                    tag.as_mut_ptr(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    core::ptr::null(),
                ),
                (false, _) => turkey_chacha20_blk4_aead_neon_asm(
                    ct_ptr,
                    pt_ptr,
                    tag.as_mut_ptr(),
                    key.as_ptr(),
                    nonce.as_ptr(),
                    aad.as_ptr(),
                    aad.len(),
                    core::ptr::null(),
                ),
            }
        }
        return;
    }
    let mut otk = SecretBuf::<32>::zeroed();
    if pt_len <= CHACHA_SMALL_BYTES {
        // SAFETY: `ct` and `pt_ptr` have verified equal length `<= CHACHA_SMALL_BYTES`.
        unsafe {
            otk_small_arm64::<IS_SVE2>(otk.as_array_mut(), ct_ptr, pt_ptr, pt_len, key, nonce);
        }
        *tag = poly1305_aead_small(otk.as_ref(), aad, ct);
        return;
    }
    let mut blk0 = SecretBuf::<64>::zeroed();
    block_arm64(blk0.as_array_mut(), key, 0, nonce);
    otk.copy_from_slice(&blk0[..32]);
    // SAFETY: `ct` and `pt_ptr` have verified equal length; CPU caps verified by dispatch.
    unsafe {
        if IS_SVE2 {
            xor_arm64_raw::<576, XOR_SVE2>(ct_ptr, pt_ptr, pt_len, key, 1, nonce);
        } else {
            xor_arm64_raw::<512, XOR_NEON_WIDE>(ct_ptr, pt_ptr, pt_len, key, 1, nonce);
        }
    }
    *tag = poly1305_aead_long_arm64(otk.as_ref(), aad, ct);
}

fn poly1305_aead_long_arm64(key: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let aad_len = u64::try_from(aad.len()).expect("invariant: usize fits in u64");
    let ct_len = u64::try_from(ct.len()).expect("invariant: usize fits in u64");
    let mut mac = P64Mac::new(key);
    mac.absorb_padded(aad);
    let done = poly1305_bulk_hybrid14(&mut mac.h, &mac.r, None, ct, ct.len() / 16);
    mac.absorb_padded(&ct[done * 16..]);
    mac.step_block(aad_len, ct_len);
    mac.finalize(key)
}

const BASE_NEON: ChachaOps = ChachaOps {
    hchacha20: hchacha20_arm64,
    chacha20_block: block_arm64,
    chacha20_xor: xor_arm64::<512, XOR_NEON>,
    otk_xor_small: otk_xor_arm64::<false>,
    otk_ks_small: otk_ks_arm64::<false>,
    poly1305_blocks_simd: Some(poly1305_simd_neon),
    seal_stitched: None,
    stitched_min_bytes: 0,
    oneshot_min_bytes: CHACHA_SMALL_BYTES + 1,
    oneshot_end_bytes: 2048,
    seal_interleaved: seal_oneshot_arm64::<false>,
    ks_tag_interleaved: None,
    chacha20_ks: ks_arm64::<512, false>,
    poly1305_aead_long: Some(poly1305_aead_long_arm64),
};

static OPS_NEON: ChachaOps = BASE_NEON;

static OPS_SHA3: ChachaOps = ChachaOps {
    chacha20_xor: xor_arm64::<512, XOR_NEON_WIDE>,
    poly1305_blocks_simd: Some(poly1305_simd_arm64),
    seal_stitched: Some(seal_stitched_arm64::<false>),
    stitched_min_bytes: 448,
    ..BASE_NEON
};

static OPS_SVE2: ChachaOps = ChachaOps {
    chacha20_xor: xor_arm64::<576, XOR_SVE2>,
    otk_xor_small: otk_xor_arm64::<true>,
    otk_ks_small: otk_ks_arm64::<true>,
    poly1305_blocks_simd: Some(poly1305_simd_arm64),
    seal_stitched: Some(seal_stitched_arm64::<true>),
    stitched_min_bytes: 512,
    seal_interleaved: seal_oneshot_arm64::<true>,
    chacha20_ks: ks_arm64::<576, true>,
    ..BASE_NEON
};

static BACKENDS: [Backend<ChachaOps>; 3] = [
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SVE2,
        ops: &OPS_SVE2,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE | CpuCaps::ARM64_SHA3,
        ops: &OPS_SHA3,
    },
    Backend {
        required_caps: CpuCaps::ARM64_BASELINE,
        ops: &OPS_NEON,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static ChachaOps> {
    dispatch_pick(&BACKENDS)
}
