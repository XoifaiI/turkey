use crate::arch::poly1305::{
    P64Mac, Poly1305State, mul44, p64_from_r44, p64_to_r44, r26_to_r44, r44_to_r26,
};
use crate::arch::{CHACHA_ONESHOT_KS_BYTES, CHACHA_SMALL_BYTES, ChachaOps};
use crate::cpu::{Backend, CpuCaps, dispatch_pick};
use crate::ct::{SecretBuf, zeroize_words};

include_x86_asm!("chacha/chacha20_avx2.s");
include_x86_asm!("chacha/chacha20_avx512.s");
include_x86_asm!("chacha/chacha20_ifma.s");
include_x86_asm!("chacha/poly1305_avx2.s");

#[repr(C)]
struct IfmaPolyArgs {
    h: *mut u64,
    data: *const u8,
    nchunks8: usize,
    r4_arr: *const u64,
    first_buf: *const u8,
    hibit_mask: u8,
    h_lane_mask: u8,
    _pad: [u8; 6],
}

#[repr(C)]
struct IfmaSealArgs {
    h: *mut u64,
    ct: *mut u8,
    pt: *const u8,
    n1024: usize,
    key: *const u8,
    nonce: *const u8,
    rp_soa: *const u64,
    r16_5: *const u64,
    r8_5: *const u64,
    ctr: u32,
    _pad: u32,
}

#[repr(C)]
struct Avx2StitchArgs {
    out: *mut u8,
    inp: *const u8,
    n512: usize,
    key: *const u8,
    nonce: *const u8,
    mac: *mut u64,
    mac_src: *const u8,
    mac_blocks: usize,
    ctr: u32,
    _pad: u32,
}

#[repr(C)]
struct PolyAvx2Args {
    b_out: *mut u64,
    init_h: *const u64,
    data: *const u8,
    nchunks4: usize,
    r4_tbl: *const u64,
    r8_tbl: *const u64,
    fold_tbl: *const u64,
}

const _: () = {
    assert!(core::mem::offset_of!(IfmaPolyArgs, h_lane_mask) == 41);
    assert!(core::mem::offset_of!(IfmaSealArgs, ctr) == 72);
    assert!(core::mem::offset_of!(Avx2StitchArgs, ctr) == 64);
    assert!(core::mem::offset_of!(PolyAvx2Args, fold_tbl) == 48);
};

unsafe extern "C" {
    fn turkey_chacha20_block_avx2(out: *mut u8, key: *const u8, ctr: u32, nonce: *const u8);
    fn turkey_hchacha20_avx2(out: *mut u8, key: *const u8, nonce16: *const u8);
    fn turkey_chacha20_otk_xor_avx2(
        otk: *mut u8,
        out: *mut u8,
        inp: *const u8,
        len: usize,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_otk_ks_avx2(
        otk: *mut u8,
        ks_out: *mut u8,
        len: usize,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_ks_avx2(
        ks: *mut u8,
        len: usize,
        key: *const u8,
        ctr: u32,
        nonce: *const u8,
    ) -> usize;
    fn turkey_chacha20_xor_avx2(
        out: *mut u8,
        inp: *const u8,
        len: usize,
        key: *const u8,
        ctr: u32,
        nonce: *const u8,
    );

    fn turkey_chacha20_block_avx512(out: *mut u8, key: *const u8, ctr: u32, nonce: *const u8);
    fn turkey_hchacha20_avx512(out: *mut u8, key: *const u8, nonce16: *const u8);
    fn turkey_chacha20_otk_xor_avx512(
        otk: *mut u8,
        out: *mut u8,
        inp: *const u8,
        len: usize,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_otk_ks_avx512(
        otk: *mut u8,
        ks_out: *mut u8,
        len: usize,
        key: *const u8,
        nonce: *const u8,
    );
    fn turkey_chacha20_ks_avx512(
        ks: *mut u8,
        len: usize,
        key: *const u8,
        ctr: u32,
        nonce: *const u8,
    ) -> usize;
    fn turkey_chacha20_xor_avx512(
        out: *mut u8,
        inp: *const u8,
        len: usize,
        key: *const u8,
        ctr: u32,
        nonce: *const u8,
    );

    fn turkey_poly1305_ifma_blocks_asm(args: *const IfmaPolyArgs);
    fn turkey_chacha20_poly1305_seal_ifma_asm(args: *const IfmaSealArgs);
    fn turkey_chacha20_seal_stitch_avx2_asm(args: *const Avx2StitchArgs);
    fn turkey_poly1305_blocks_avx2_asm(args: *const PolyAvx2Args);
}

#[inline]
fn xor_tail(out: &mut [u8], inp: &[u8], ks: &[u8]) {
    for ((o, &i), &k) in out.iter_mut().zip(inp.iter()).zip(ks.iter()) {
        *o = i ^ k;
    }
}

#[inline]
fn xor_tail_in_place(buf: &mut [u8], ks: &[u8]) {
    for (b, &k) in buf.iter_mut().zip(ks.iter()) {
        *b ^= k;
    }
}

fn ifma_prep_powers(r4: &[[u64; 3]; 4]) -> ([[u64; 8]; 3], [u64; 5], [u64; 5]) {
    let r5 = mul44(&r4[3], &r4[0]);
    let r6 = mul44(&r4[3], &r4[1]);
    let r7 = mul44(&r4[3], &r4[2]);
    let r8 = mul44(&r4[3], &r4[3]);

    let mut rp_soa = [[0u64; 8]; 3];
    for k in 0..3 {
        rp_soa[k] = [
            r8[k], r4[3][k], r7[k], r4[2][k], r6[k], r4[1][k], r5[k], r4[0][k],
        ];
    }
    let r8_5 = [r8[0], r8[1], r8[2], r8[1] * 20, r8[2] * 20];
    let r16 = mul44(&r8, &r8);
    let r16_5 = [r16[0], r16[1], r16[2], r16[1] * 20, r16[2] * 20];
    (rp_soa, r16_5, r8_5)
}

fn poly1305_blocks_ifma(st: &mut Poly1305State, data: &[u8], nchunks8: usize) {
    let need = nchunks8
        .checked_mul(128)
        .expect("invariant: poly1305 ifma byte overflow");
    assert!(data.len() >= need);
    if nchunks8 == 0 {
        return;
    }
    st.ensure_powers4();
    let args = IfmaPolyArgs {
        h: st.h.as_mut_ptr(),
        data: data.as_ptr(),
        nchunks8,
        r4_arr: st.r.as_ptr().cast::<u64>(),
        first_buf: core::ptr::null(),
        hibit_mask: 0xff,
        h_lane_mask: 0x01,
        _pad: [0; 6],
    };
    // SAFETY: IFMA caps verified; `data` holds `nchunks8 * 128` bytes.
    unsafe { turkey_poly1305_ifma_blocks_asm(&args) };
}

fn poly1305_simd_ifma(st: &mut Poly1305State, data: &[u8], nblocks: usize) -> usize {
    if nblocks >= 16 {
        let nchunks8 = nblocks / 8;
        poly1305_blocks_ifma(st, data, nchunks8);
        return nchunks8 * 8;
    }
    0
}

fn poly1305_aead_long_ifma(key: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    const HIBIT_MASKS: [u8; 8] = [0xff, 0x80, 0xa0, 0xa8, 0xaa, 0xea, 0xfa, 0xfe];
    const HLANE_MASKS: [u8; 8] = [0x01, 0x80, 0x20, 0x08, 0x02, 0x40, 0x10, 0x04];

    let mut mac = P64Mac::new(key);
    mac.absorb_padded(aad);

    let nblocks = ct.len() / 16;
    let head_blks = nblocks & 7;
    let nchunks8 = nblocks / 8;

    if nblocks > 0 {
        #[repr(C, align(64))]
        struct AlignedFirst([u8; 128]);
        let mut r = [[0u64; 3]; 4];
        r[0] = p64_to_r44(&mac.r);
        r[1] = mul44(&r[0], &r[0]);
        r[2] = mul44(&r[1], &r[0]);
        r[3] = mul44(&r[1], &r[1]);
        let mut h = p64_to_r44(&mac.h);
        let mut first_buf = AlignedFirst([0u8; 128]);
        let first_ptr = if head_blks > 0 {
            first_buf.0[(8 - head_blks) * 16..].copy_from_slice(&ct[..head_blks * 16]);
            first_buf.0.as_ptr()
        } else {
            core::ptr::null()
        };
        let args = IfmaPolyArgs {
            h: h.as_mut_ptr(),
            data: ct[head_blks * 16..].as_ptr(),
            nchunks8,
            r4_arr: r.as_ptr().cast::<u64>(),
            first_buf: first_ptr,
            hibit_mask: HIBIT_MASKS[head_blks],
            h_lane_mask: HLANE_MASKS[head_blks],
            _pad: [0; 6],
        };
        // SAFETY: IFMA caps verified; pointers cover `first_buf` and `nchunks8 * 128` bytes.
        unsafe { turkey_poly1305_ifma_blocks_asm(&args) };
        mac.h = p64_from_r44(&h);
        for limb in &mut r {
            zeroize_words(limb);
        }
        zeroize_words(&mut h);
    }

    let aad_len = u64::try_from(aad.len()).expect("invariant: usize fits in u64");
    let ct_len = u64::try_from(ct.len()).expect("invariant: usize fits in u64");
    mac.absorb_padded(&ct[nblocks * 16..]);
    mac.step_block(aad_len, ct_len);
    mac.finalize(key)
}

fn seal_stitched_ifma(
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
    let n1024 = ct.len() / 1024;
    if n1024 == 0 {
        return 0;
    }
    st.ensure_powers4();
    #[repr(C, align(64))]
    struct AlignedSoa([[u64; 8]; 3]);
    impl Drop for AlignedSoa {
        fn drop(&mut self) {
            for row in &mut self.0 {
                zeroize_words(row);
            }
        }
    }
    let (soa_raw, mut r16_5, mut r8_5) = ifma_prep_powers(&st.r);
    let rp_soa = AlignedSoa(soa_raw);
    let ct_ptr = ct.as_mut_ptr();
    let pt_ptr = pt_opt.map_or(ct_ptr.cast_const(), <[u8]>::as_ptr);
    let args = IfmaSealArgs {
        h: st.h.as_mut_ptr(),
        ct: ct_ptr,
        pt: pt_ptr,
        n1024,
        key: key.as_ptr(),
        nonce: nonce.as_ptr(),
        rp_soa: rp_soa.0.as_ptr().cast::<u64>(),
        r16_5: r16_5.as_ptr(),
        r8_5: r8_5.as_ptr(),
        ctr,
        _pad: 0,
    };
    // SAFETY: IFMA caps verified; `ct` and `pt_ptr` cover `n1024 * 1024` bytes (disjoint or in-place).
    unsafe { turkey_chacha20_poly1305_seal_ifma_asm(&args) };
    zeroize_words(&mut r16_5);
    zeroize_words(&mut r8_5);
    n1024 * 1024
}

fn seal_oneshot_ifma(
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
    let mut otk = SecretBuf::<32>::zeroed();
    let len = ct.len();
    let head = len.min(960);
    let ct_ptr = ct.as_mut_ptr();
    let pt_ptr = pt_opt.map_or(ct_ptr.cast_const(), <[u8]>::as_ptr);
    // SAFETY: AVX-512 caps verified; buffers have length `len` (disjoint or exact in-place).
    unsafe {
        turkey_chacha20_otk_xor_avx512(
            otk.as_mut_ptr(),
            ct_ptr,
            pt_ptr,
            head,
            key.as_ptr(),
            nonce.as_ptr(),
        );
        if len > head {
            turkey_chacha20_xor_avx512(
                ct_ptr.add(head),
                pt_ptr.add(head),
                len - head,
                key.as_ptr(),
                16,
                nonce.as_ptr(),
            );
        }
    }
    *tag = poly1305_aead_long_ifma(otk.as_ref(), aad, ct);
}

fn poly_fill_bcast_r26(tbl: &mut [[u64; 4]; 9], r: &[u64; 5]) {
    for lane in 0..4 {
        tbl[0][lane] = r[0];
        tbl[1][lane] = r[1];
        tbl[2][lane] = r[2];
        tbl[3][lane] = r[3];
        tbl[4][lane] = r[4];
        tbl[5][lane] = r[1] * 5;
        tbl[6][lane] = r[2] * 5;
        tbl[7][lane] = r[3] * 5;
        tbl[8][lane] = r[4] * 5;
    }
}

fn poly1305_blocks_avx2(st: &mut Poly1305State, data: &[u8], nchunks4: usize) {
    let need = nchunks4
        .checked_mul(64)
        .expect("invariant: poly1305 avx2 byte overflow");
    assert!(data.len() >= need);
    if nchunks4 == 0 {
        return;
    }
    st.ensure_powers4();
    #[repr(C, align(32))]
    struct AlignedTbl([[u64; 4]; 9]);
    impl Drop for AlignedTbl {
        fn drop(&mut self) {
            for row in &mut self.0 {
                zeroize_words(row);
            }
        }
    }

    let mut r1 = r44_to_r26(&st.r[0]);
    let mut r2 = r44_to_r26(&st.r[1]);
    let mut r3 = r44_to_r26(&st.r[2]);
    let mut r4 = r44_to_r26(&st.r[3]);
    let mut init_h = r44_to_r26(&st.h);
    let mut b_out = [0u64; 5];

    let mut r4_tbl = AlignedTbl([[0; 4]; 9]);
    let mut r8_tbl = AlignedTbl([[0; 4]; 9]);
    let mut fold_tbl = AlignedTbl([[0; 4]; 9]);

    poly_fill_bcast_r26(&mut r4_tbl.0, &r4);
    if nchunks4 >= 2 {
        let mut r8_44 = mul44(&st.r[3], &st.r[3]);
        let mut r8 = r44_to_r26(&r8_44);
        poly_fill_bcast_r26(&mut r8_tbl.0, &r8);
        zeroize_words(&mut r8_44);
        zeroize_words(&mut r8);
    }
    for k in 0..5 {
        fold_tbl.0[k] = [r4[k], r2[k], r3[k], r1[k]];
    }
    for k in 1..5 {
        for l in 0..4 {
            fold_tbl.0[4 + k][l] = fold_tbl.0[k][l] * 5;
        }
    }
    let args = PolyAvx2Args {
        b_out: b_out.as_mut_ptr(),
        init_h: init_h.as_ptr(),
        data: data.as_ptr(),
        nchunks4,
        r4_tbl: r4_tbl.0.as_ptr().cast::<u64>(),
        r8_tbl: r8_tbl.0.as_ptr().cast::<u64>(),
        fold_tbl: fold_tbl.0.as_ptr().cast::<u64>(),
    };
    // SAFETY: AVX2 baseline verified; tables are 32-byte aligned and `data` holds `nchunks4 * 64` B.
    unsafe { turkey_poly1305_blocks_avx2_asm(&args) };
    st.h = r26_to_r44(&b_out);
    zeroize_words(&mut b_out);
    zeroize_words(&mut init_h);
    zeroize_words(&mut r1);
    zeroize_words(&mut r2);
    zeroize_words(&mut r3);
    zeroize_words(&mut r4);
}

fn poly1305_simd_avx2(st: &mut Poly1305State, data: &[u8], nblocks: usize) -> usize {
    let nchunks4 = nblocks / 4;
    if nchunks4 >= 4 {
        poly1305_blocks_avx2(st, data, nchunks4);
        return nchunks4 * 4;
    }
    0
}

fn seal_interleaved_avx2(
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
    assert!(pt_len >= CHACHA_SMALL_BYTES);
    let mut ks = SecretBuf::<512>::zeroed();
    let mut otk = SecretBuf::<32>::zeroed();

    let ct_ptr = ct.as_mut_ptr();
    let pt_ptr = pt_opt.map_or(ct_ptr.cast_const(), <[u8]>::as_ptr);
    // SAFETY: AVX2 verified; `ct` and `pt_ptr` have `pt_len >= 448` bytes.
    unsafe {
        turkey_chacha20_otk_xor_avx2(
            otk.as_mut_ptr(),
            ct_ptr,
            pt_ptr,
            448,
            key.as_ptr(),
            nonce.as_ptr(),
        );
    }
    let mut mac = P64Mac::new(otk.as_ref());
    mac.absorb_padded(aad);
    let mut mac_words = [mac.h[0], mac.h[1], mac.h[2], mac.r[0], mac.r[1], mac.s1];

    let mut done = 448usize;
    let mut absorbed = 0usize;
    let mut ctr = 8u32;
    let n512 = (pt_len - done) / 512;

    if n512 > 0 {
        // SAFETY: `n512 > 0` implies `pt_len >= 448 + 512 = 960`.
        let inp448 = unsafe { pt_ptr.add(448) };
        let a0 = Avx2StitchArgs {
            out: ct[448..].as_mut_ptr(),
            inp: inp448,
            n512: 1,
            key: key.as_ptr(),
            nonce: nonce.as_ptr(),
            mac: mac_words.as_mut_ptr(),
            mac_src: ct.as_ptr(),
            mac_blocks: 28,
            ctr: 8,
            _pad: 0,
        };
        // SAFETY: AVX2 verified; `ct[448..960]` and `ct[0..448]` are valid non-overlapping chunks.
        unsafe { turkey_chacha20_seal_stitch_avx2_asm(&a0) };
        absorbed = 448;
        done = 960;
        ctr = 16;

        if n512 > 1 {
            let bulk = n512 - 1;
            // SAFETY: `done + bulk * 512 <= pt_len`, so `pt_ptr.add(done)` is in bounds.
            let inp_done = unsafe { pt_ptr.add(done) };
            let a1 = Avx2StitchArgs {
                out: ct[done..].as_mut_ptr(),
                inp: inp_done,
                n512: bulk,
                key: key.as_ptr(),
                nonce: nonce.as_ptr(),
                mac: mac_words.as_mut_ptr(),
                mac_src: ct[absorbed..].as_ptr(),
                mac_blocks: bulk * 32,
                ctr,
                _pad: 0,
            };
            // SAFETY: AVX2 verified; buffers cover `bulk * 512` bytes.
            unsafe { turkey_chacha20_seal_stitch_avx2_asm(&a1) };
            absorbed += bulk * 512;
            done += bulk * 512;
            let blks = u32::try_from(bulk * 8).expect("invariant: chacha block count fits in u32");
            ctr = ctr.wrapping_add(blks);
        }
    }

    if done < pt_len {
        let blocks = ((done - absorbed) / 16).min(32);
        let at = Avx2StitchArgs {
            out: ks.as_mut_ptr(),
            inp: core::ptr::null(),
            n512: 1,
            key: key.as_ptr(),
            nonce: nonce.as_ptr(),
            mac: mac_words.as_mut_ptr(),
            mac_src: ct[absorbed..].as_ptr(),
            mac_blocks: blocks,
            ctr,
            _pad: 0,
        };
        // SAFETY: AVX2 verified; `ks` is 512 B and `ct[absorbed..]` has `blocks * 16` B.
        unsafe { turkey_chacha20_seal_stitch_avx2_asm(&at) };
        absorbed += blocks * 16;
        let rem = pt_len - done;
        if let Some(pt) = pt_opt {
            xor_tail(&mut ct[done..], &pt[done..], &ks[..rem]);
        } else {
            xor_tail_in_place(&mut ct[done..], &ks[..rem]);
        }
    }

    let aad_len = u64::try_from(aad.len()).expect("invariant: usize fits in u64");
    let pt_len_u64 = u64::try_from(pt_len).expect("invariant: usize fits in u64");
    mac.h = [mac_words[0], mac_words[1], mac_words[2]];
    zeroize_words(&mut mac_words);
    mac.absorb_padded(&ct[absorbed..]);
    mac.step_block(aad_len, pt_len_u64);
    *tag = mac.finalize(otk.as_ref());
}

fn ks_tag_interleaved_avx2(
    ks: &mut [u8; CHACHA_ONESHOT_KS_BYTES],
    tag: &mut [u8; 16],
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> usize {
    // SAFETY: AVX2 verified; `ks` holds 1536 bytes.
    unsafe { turkey_chacha20_ks_avx2(ks.as_mut_ptr(), 512, key.as_ptr(), 0, nonce.as_ptr()) };
    let mut mac = P64Mac::new(ks);
    mac.absorb_padded(aad);
    let mut mac_words = [mac.h[0], mac.h[1], mac.h[2], mac.r[0], mac.r[1], mac.s1];

    let mut ks_len = 512usize;
    let mut absorbed = 0usize;
    let extra_chunks = if ct.len() > 960 {
        2usize
    } else if ct.len() > 448 {
        1usize
    } else {
        0usize
    };
    if extra_chunks > 0 {
        let blks = (ct.len() / 16).min(extra_chunks * 32);
        let ak = Avx2StitchArgs {
            out: ks[512..].as_mut_ptr(),
            inp: core::ptr::null(),
            n512: extra_chunks,
            key: key.as_ptr(),
            nonce: nonce.as_ptr(),
            mac: mac_words.as_mut_ptr(),
            mac_src: ct.as_ptr(),
            mac_blocks: blks,
            ctr: 8,
            _pad: 0,
        };
        // SAFETY: AVX2 verified; `ks[512..]` holds `extra_chunks * 512` B.
        unsafe { turkey_chacha20_seal_stitch_avx2_asm(&ak) };
        absorbed = blks * 16;
        ks_len += extra_chunks * 512;
    }
    mac.h = [mac_words[0], mac_words[1], mac_words[2]];
    zeroize_words(&mut mac_words);

    if ct.len() - absorbed >= 512 {
        let nchunks4 = (ct.len() - absorbed) / 64;
        let mut st = Poly1305State::new(ks, &OPS_AVX2);
        st.r[0] = p64_to_r44(&mac.r);
        st.h = p64_to_r44(&mac.h);
        poly1305_blocks_avx2(&mut st, &ct[absorbed..], nchunks4);
        mac.h = p64_from_r44(&st.h);
        absorbed += nchunks4 * 64;
    }
    let aad_len = u64::try_from(aad.len()).expect("invariant: usize fits in u64");
    let ct_len = u64::try_from(ct.len()).expect("invariant: usize fits in u64");
    mac.absorb_padded(&ct[absorbed..]);
    mac.step_block(aad_len, ct_len);
    *tag = mac.finalize(ks);
    ks_len
}

macro_rules! define_chacha_wrappers {
    ($modname:ident, $hch:ident, $blk:ident, $xor:ident, $otkx:ident, $otkk:ident, $ks:ident) => {
        mod $modname {
            use super::*;

            pub(super) fn hchacha20(out: &mut [u8; 32], key: &[u8; 32], nonce16: &[u8; 16]) {
                // SAFETY: Verified CPU caps; fixed-size arrays match ABI.
                unsafe { $hch(out.as_mut_ptr(), key.as_ptr(), nonce16.as_ptr()) };
            }
            pub(super) fn block(out: &mut [u8; 64], key: &[u8; 32], ctr: u32, nonce: &[u8; 12]) {
                // SAFETY: Verified CPU caps; fixed-size arrays match ABI.
                unsafe { $blk(out.as_mut_ptr(), key.as_ptr(), ctr, nonce.as_ptr()) };
            }
            pub(super) fn xor(
                out: &mut [u8],
                inp_opt: Option<&[u8]>,
                key: &[u8; 32],
                ctr: u32,
                nonce: &[u8; 12],
            ) {
                if let Some(inp) = inp_opt {
                    assert_eq!(out.len(), inp.len());
                }
                if out.is_empty() {
                    return;
                }
                let out_ptr = out.as_mut_ptr();
                let inp_ptr = inp_opt.map_or(out_ptr.cast_const(), <[u8]>::as_ptr);
                // SAFETY: Verified CPU caps; disjoint slices of equal length or exact in-place.
                unsafe {
                    $xor(
                        out_ptr,
                        inp_ptr,
                        out.len(),
                        key.as_ptr(),
                        ctr,
                        nonce.as_ptr(),
                    );
                }
            }
            pub(super) fn otk_xor(
                otk: &mut [u8; 32],
                out: &mut [u8],
                inp_opt: Option<&[u8]>,
                key: &[u8; 32],
                nonce: &[u8; 12],
            ) {
                assert!(out.len() <= CHACHA_SMALL_BYTES);
                if let Some(inp) = inp_opt {
                    assert_eq!(out.len(), inp.len());
                }
                let out_ptr = out.as_mut_ptr();
                let inp_ptr = inp_opt.map_or(out_ptr.cast_const(), <[u8]>::as_ptr);
                // SAFETY: Verified CPU caps; `out.len() <= 448`, disjoint or exact in-place.
                unsafe {
                    $otkx(
                        otk.as_mut_ptr(),
                        out_ptr,
                        inp_ptr,
                        out.len(),
                        key.as_ptr(),
                        nonce.as_ptr(),
                    );
                }
            }
            pub(super) fn otk_ks(
                otk: &mut [u8; 32],
                ks_out: &mut [u8],
                key: &[u8; 32],
                nonce: &[u8; 12],
            ) {
                assert!(ks_out.len() <= CHACHA_SMALL_BYTES);
                // SAFETY: Verified CPU caps; `ks_out.len() <= 448`.
                unsafe {
                    $otkk(
                        otk.as_mut_ptr(),
                        ks_out.as_mut_ptr(),
                        ks_out.len(),
                        key.as_ptr(),
                        nonce.as_ptr(),
                    );
                }
            }
            pub(super) fn ks(
                ks: &mut [u8; CHACHA_ONESHOT_KS_BYTES],
                want: usize,
                key: &[u8; 32],
                ctr: u32,
                nonce: &[u8; 12],
            ) -> usize {
                let len = want.min(CHACHA_ONESHOT_KS_BYTES);
                // SAFETY: Verified CPU caps; kernels write whole blocks up to 1024 B <= CHACHA_ONESHOT_KS_BYTES (1536 B).
                unsafe { $ks(ks.as_mut_ptr(), len, key.as_ptr(), ctr, nonce.as_ptr()) }
            }
        }
    };
}

define_chacha_wrappers!(
    w_avx2,
    turkey_hchacha20_avx2,
    turkey_chacha20_block_avx2,
    turkey_chacha20_xor_avx2,
    turkey_chacha20_otk_xor_avx2,
    turkey_chacha20_otk_ks_avx2,
    turkey_chacha20_ks_avx2
);
define_chacha_wrappers!(
    w_avx512,
    turkey_hchacha20_avx512,
    turkey_chacha20_block_avx512,
    turkey_chacha20_xor_avx512,
    turkey_chacha20_otk_xor_avx512,
    turkey_chacha20_otk_ks_avx512,
    turkey_chacha20_ks_avx512
);

static OPS_IFMA: ChachaOps = ChachaOps {
    hchacha20: w_avx512::hchacha20,
    chacha20_block: w_avx512::block,
    chacha20_xor: w_avx512::xor,
    otk_xor_small: w_avx512::otk_xor,
    otk_ks_small: w_avx512::otk_ks,
    poly1305_blocks_simd: Some(poly1305_simd_ifma),
    seal_stitched: Some(seal_stitched_ifma),
    stitched_min_bytes: 1024,
    oneshot_min_bytes: CHACHA_SMALL_BYTES + 1,
    oneshot_end_bytes: 2048,
    seal_interleaved: seal_oneshot_ifma,
    ks_tag_interleaved: None,
    chacha20_ks: w_avx512::ks,
    poly1305_aead_long: Some(poly1305_aead_long_ifma),
};

static OPS_AVX2: ChachaOps = ChachaOps {
    hchacha20: w_avx2::hchacha20,
    chacha20_block: w_avx2::block,
    chacha20_xor: w_avx2::xor,
    otk_xor_small: w_avx2::otk_xor,
    otk_ks_small: w_avx2::otk_ks,
    poly1305_blocks_simd: Some(poly1305_simd_avx2),
    seal_stitched: None,
    stitched_min_bytes: 0,
    oneshot_min_bytes: CHACHA_SMALL_BYTES + 1,
    oneshot_end_bytes: usize::MAX,
    seal_interleaved: seal_interleaved_avx2,
    ks_tag_interleaved: Some(ks_tag_interleaved_avx2),
    chacha20_ks: w_avx2::ks,
    poly1305_aead_long: None,
};

static BACKENDS: [Backend<ChachaOps>; 2] = [
    Backend {
        required_caps: CpuCaps::X86_BASELINE | CpuCaps::X86_AVX512 | CpuCaps::X86_AVX512_IFMA,
        ops: &OPS_IFMA,
    },
    Backend {
        required_caps: CpuCaps::X86_BASELINE,
        ops: &OPS_AVX2,
    },
];

#[inline]
#[must_use]
pub(crate) fn ops() -> Option<&'static ChachaOps> {
    dispatch_pick(&BACKENDS)
}
