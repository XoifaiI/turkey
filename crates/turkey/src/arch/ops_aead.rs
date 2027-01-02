use crate::arch::poly1305::{Poly1305SimdFn, Poly1305State};
use crate::ct::{zeroize, zeroize_words};

/// Assembly ABI: kernels hard-code `rk` at offset 0 (240 B) and `h_pow` at offset 256 (256 B).
#[repr(C, align(64))]
#[derive(Clone)]
pub(crate) struct Aes256GcmKeyRaw {
    pub(crate) rk: [[u8; 16]; 15],
    pub(crate) _pad: [u8; 16],
    pub(crate) h_pow: [[u64; 2]; 16],
}

const _: () = {
    assert!(core::mem::offset_of!(Aes256GcmKeyRaw, rk) == 0);
    assert!(core::mem::offset_of!(Aes256GcmKeyRaw, h_pow) == 256);
    assert!(core::mem::size_of::<Aes256GcmKeyRaw>() == 512);
};

impl Aes256GcmKeyRaw {
    #[must_use]
    pub(crate) const fn zeroed() -> Self {
        Self {
            rk: [[0u8; 16]; 15],
            _pad: [0u8; 16],
            h_pow: [[0u64; 2]; 16],
        }
    }
}

impl Drop for Aes256GcmKeyRaw {
    fn drop(&mut self) {
        for rk in &mut self.rk {
            zeroize(rk);
        }
        zeroize(&mut self._pad);
        for h in &mut self.h_pow {
            zeroize_words(h);
        }
    }
}

pub(crate) struct Aes256GcmOps {
    pub(crate) init_key_fn: unsafe extern "C" fn(*mut Aes256GcmKeyRaw, *const u8),
    pub(crate) enc_block_fn: unsafe extern "C" fn(*mut u8, *const u8, *const u8),
    pub(crate) ghash_blocks_fn:
        unsafe extern "C" fn(*const Aes256GcmKeyRaw, *mut u8, *const u8, usize),
    pub(crate) ctr_ghash_enc_fn:
        unsafe extern "C" fn(*const Aes256GcmKeyRaw, *mut u8, *const u8, usize, *mut u8, *mut u8),
    pub(crate) ctr_ghash_dec_fn:
        unsafe extern "C" fn(*const Aes256GcmKeyRaw, *mut u8, *const u8, usize, *mut u8, *mut u8),
    pub(crate) seal_oneshot_fn: unsafe extern "C" fn(
        *const Aes256GcmKeyRaw,
        *mut u8,
        *mut u8,
        *const u8,
        *const u8,
        usize,
        *const u8,
        usize,
    ),
    pub(crate) open_oneshot_fn: unsafe extern "C" fn(
        *const Aes256GcmKeyRaw,
        *mut u8,
        *mut u8,
        *const u8,
        *const u8,
        usize,
        *const u8,
        usize,
    ),
}

impl Aes256GcmOps {
    #[inline]
    pub(crate) fn init_key(&self, k: &mut Aes256GcmKeyRaw, raw_key: &[u8; 32]) {
        // SAFETY: `k` has exact verified 64-byte aligned ABI layout; CPU caps verified.
        unsafe { (self.init_key_fn)(k, raw_key.as_ptr()) };
    }

    #[inline]
    pub(crate) fn enc_block(&self, k: &Aes256GcmKeyRaw, out: &mut [u8; 16], inp: &[u8; 16]) {
        // SAFETY: `k.rk` holds 15 round keys; `out` and `inp` are 16-byte arrays.
        unsafe { (self.enc_block_fn)(out.as_mut_ptr(), k.rk.as_ptr().cast::<u8>(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn ghash_blocks(&self, k: &Aes256GcmKeyRaw, acc: &mut [u8; 16], blocks: &[u8]) {
        let n = blocks.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: `blocks` holds `n * 16` readable bytes; CPU caps verified.
        unsafe { (self.ghash_blocks_fn)(k, acc.as_mut_ptr(), blocks.as_ptr(), n) };
    }

    #[inline]
    pub(crate) fn ctr_ghash_enc(
        &self,
        k: &Aes256GcmKeyRaw,
        ct: &mut [u8],
        pt: &[u8],
        ctr_be: &mut [u8; 16],
        acc: &mut [u8; 16],
    ) {
        let n = pt.len() / 16;
        assert!(ct.len() >= n * 16);
        if n == 0 {
            return;
        }
        // SAFETY: Disjoint slices of at least `n * 16` bytes; CPU caps verified.
        unsafe {
            (self.ctr_ghash_enc_fn)(
                k,
                ct.as_mut_ptr(),
                pt.as_ptr(),
                n,
                ctr_be.as_mut_ptr(),
                acc.as_mut_ptr(),
            );
        }
    }

    #[inline]
    pub(crate) fn ctr_ghash_dec(
        &self,
        k: &Aes256GcmKeyRaw,
        pt: &mut [u8],
        ct: &[u8],
        ctr_be: &mut [u8; 16],
        acc: &mut [u8; 16],
    ) {
        let n = ct.len() / 16;
        assert!(pt.len() >= n * 16);
        if n == 0 {
            return;
        }
        // SAFETY: Disjoint slices of at least `n * 16` bytes; CPU caps verified.
        unsafe {
            (self.ctr_ghash_dec_fn)(
                k,
                pt.as_mut_ptr(),
                ct.as_ptr(),
                n,
                ctr_be.as_mut_ptr(),
                acc.as_mut_ptr(),
            );
        }
    }

    #[inline]
    pub(crate) fn seal_oneshot(
        &self,
        k: &Aes256GcmKeyRaw,
        ct: &mut [u8],
        tag: &mut [u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
    ) {
        assert_eq!(ct.len(), pt.len());
        // SAFETY: Disjoint Rust slices; lengths verified by caller; CPU caps verified.
        unsafe {
            (self.seal_oneshot_fn)(
                k,
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                pt.as_ptr(),
                pt.len(),
            );
        }
    }

    #[inline]
    pub(crate) fn seal_in_place(
        &self,
        k: &Aes256GcmKeyRaw,
        buf: &mut [u8],
        tag: &mut [u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
    ) {
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        // SAFETY: AES-256-GCM one-shot kernels support exact in-place (`ct == pt`).
        unsafe {
            (self.seal_oneshot_fn)(
                k,
                ptr,
                tag.as_mut_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                ptr,
                len,
            );
        }
    }

    #[inline]
    pub(crate) fn open_oneshot(
        &self,
        k: &Aes256GcmKeyRaw,
        pt: &mut [u8],
        exp_tag: &mut [u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
    ) {
        assert_eq!(pt.len(), ct.len());
        // SAFETY: Disjoint Rust slices; lengths verified by caller; CPU caps verified.
        unsafe {
            (self.open_oneshot_fn)(
                k,
                pt.as_mut_ptr(),
                exp_tag.as_mut_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                ct.len(),
            );
        }
    }

    #[inline]
    pub(crate) fn open_in_place(
        &self,
        k: &Aes256GcmKeyRaw,
        buf: &mut [u8],
        exp_tag: &mut [u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
    ) {
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        // SAFETY: AES-256-GCM one-shot kernels support exact in-place (`pt == ct`).
        unsafe {
            (self.open_oneshot_fn)(
                k,
                ptr,
                exp_tag.as_mut_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                ptr,
                len,
            );
        }
    }
}

pub(crate) const CHACHA_SMALL_BYTES: usize = 448;
pub(crate) const CHACHA_ONESHOT_KS_BYTES: usize = 1536;

pub(crate) type Hchacha20Fn = fn(&mut [u8; 32], &[u8; 32], &[u8; 16]);
pub(crate) type Chacha20BlockFn = fn(&mut [u8; 64], &[u8; 32], u32, &[u8; 12]);
pub(crate) type Chacha20XorFn = fn(&mut [u8], Option<&[u8]>, &[u8; 32], u32, &[u8; 12]);
pub(crate) type ChachaOtkXorSmallFn =
    fn(&mut [u8; 32], &mut [u8], Option<&[u8]>, &[u8; 32], &[u8; 12]);
pub(crate) type ChachaOtkKsSmallFn = fn(&mut [u8; 32], &mut [u8], &[u8; 32], &[u8; 12]);
pub(crate) type ChachaSealStitchedFn =
    fn(&mut Poly1305State, &mut [u8], Option<&[u8]>, &[u8; 32], u32, &[u8; 12]) -> usize;
pub(crate) type ChachaSealInterleavedFn =
    fn(&mut [u8], Option<&[u8]>, &mut [u8; 16], &[u8; 32], &[u8; 12], &[u8]);
pub(crate) type ChachaKsTagInterleavedFn = fn(
    &mut [u8; CHACHA_ONESHOT_KS_BYTES],
    &mut [u8; 16],
    &[u8; 32],
    &[u8; 12],
    &[u8],
    &[u8],
) -> usize;
pub(crate) type Chacha20KsFn =
    fn(&mut [u8; CHACHA_ONESHOT_KS_BYTES], usize, &[u8; 32], u32, &[u8; 12]) -> usize;
pub(crate) type Poly1305AeadLongFn = fn(&[u8], &[u8], &[u8]) -> [u8; 16];

/// `src: Option<&[u8]>` reads `src` out-of-place when `Some`, or operates in place on `dst` when `None`.
pub(crate) struct ChachaOps {
    pub(crate) hchacha20: Hchacha20Fn,
    pub(crate) chacha20_block: Chacha20BlockFn,
    pub(crate) chacha20_xor: Chacha20XorFn,
    pub(crate) otk_xor_small: ChachaOtkXorSmallFn,
    pub(crate) otk_ks_small: ChachaOtkKsSmallFn,
    pub(crate) poly1305_blocks_simd: Option<Poly1305SimdFn>,
    pub(crate) seal_stitched: Option<ChachaSealStitchedFn>,
    pub(crate) stitched_min_bytes: usize,
    pub(crate) oneshot_min_bytes: usize,
    pub(crate) oneshot_end_bytes: usize,
    pub(crate) seal_interleaved: ChachaSealInterleavedFn,
    pub(crate) ks_tag_interleaved: Option<ChachaKsTagInterleavedFn>,
    pub(crate) chacha20_ks: Chacha20KsFn,
    pub(crate) poly1305_aead_long: Option<Poly1305AeadLongFn>,
}

pub(crate) struct RngOps {
    pub(crate) gen_blocks_fn: unsafe extern "C" fn(*const u8, *mut u8, *mut u8, usize),
}

impl RngOps {
    #[inline]
    pub(crate) fn gen_blocks(
        &self,
        key: &[u8; 32],
        next_key: &mut [u8; 32],
        out: &mut [u8],
        nblocks: usize,
    ) {
        let need = nblocks
            .checked_mul(16)
            .expect("invariant: rng block byte overflow");
        assert!(out.len() >= need);
        // SAFETY: `key`/`next_key` are disjoint 32-byte arrays, `out` has `nblocks * 16` B, CPU caps verified.
        unsafe {
            (self.gen_blocks_fn)(
                key.as_ptr(),
                next_key.as_mut_ptr(),
                out.as_mut_ptr(),
                nblocks,
            );
        }
    }
}

#[repr(C, align(64))]
pub(crate) struct AegisStateBuf {
    pub(crate) bytes: [u8; 512],
}

impl AegisStateBuf {
    #[must_use]
    pub(crate) const fn zeroed() -> Self {
        Self { bytes: [0u8; 512] }
    }
}

pub(crate) struct AegisOps {
    pub(crate) key_bytes: usize,
    pub(crate) nonce_bytes: usize,
    pub(crate) rate_bytes: usize,
    pub(crate) init_fn: unsafe extern "C" fn(*mut u8, *const u8, *const u8),
    pub(crate) absorb_fn: unsafe extern "C" fn(*mut u8, *const u8, usize),
    pub(crate) enc_fn: unsafe extern "C" fn(*mut u8, *mut u8, *const u8, usize),
    pub(crate) dec_fn: unsafe extern "C" fn(*mut u8, *mut u8, *const u8, usize),
    pub(crate) dec_partial_fn: unsafe extern "C" fn(*mut u8, *mut u8, *const u8, usize),
    pub(crate) finalize_fn: unsafe extern "C" fn(*mut u8, *mut u8, usize, u64, u64),
    pub(crate) finalize_mac_fn: unsafe extern "C" fn(*mut u8, *mut u8, usize, u64),
    pub(crate) seal_oneshot_fn: unsafe extern "C" fn(
        *mut u8,
        *mut u8,
        usize,
        *const u8,
        *const u8,
        *const u8,
        usize,
        *const u8,
        usize,
    ),
    pub(crate) open_oneshot_fn: unsafe extern "C" fn(
        *mut u8,
        *mut u8,
        usize,
        *const u8,
        *const u8,
        *const u8,
        usize,
        *const u8,
        usize,
    ),
    pub(crate) mac_oneshot_fn: unsafe extern "C" fn(*const u8, *mut u8, usize, *const u8, usize),
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
macro_rules! define_aegis_ops {
    (
        $static_name:ident,
        $key_bytes:expr,
        $nonce_bytes:expr,
        $rate_bytes:expr,
        $init:ident,
        $absorb:ident,
        $enc:ident,
        $dec:ident,
        $dec_partial:ident,
        $finalize:ident,
        $fin_mac:ident,
        $seal:ident,
        $open:ident,
        $mac:ident
    ) => {
        unsafe extern "C" {
            fn $init(st: *mut u8, key: *const u8, nonce: *const u8);
            fn $absorb(st: *mut u8, data: *const u8, nblocks: usize);
            fn $enc(st: *mut u8, ct: *mut u8, pt: *const u8, nblocks: usize);
            fn $dec(st: *mut u8, pt: *mut u8, ct: *const u8, nblocks: usize);
            fn $dec_partial(st: *mut u8, pt: *mut u8, ct: *const u8, len: usize);
            fn $finalize(st: *mut u8, tag: *mut u8, tag_len: usize, ad_bits: u64, msg_bits: u64);
            fn $fin_mac(st: *mut u8, tag: *mut u8, tag_len: usize, data_bits: u64);
            fn $seal(
                ct: *mut u8,
                tag: *mut u8,
                tag_len: usize,
                key: *const u8,
                nonce: *const u8,
                aad: *const u8,
                aad_len: usize,
                pt: *const u8,
                pt_len: usize,
            );
            fn $open(
                pt: *mut u8,
                expected_tag: *mut u8,
                tag_len: usize,
                key: *const u8,
                nonce: *const u8,
                aad: *const u8,
                aad_len: usize,
                ct: *const u8,
                ct_len: usize,
            );
            fn $mac(
                init_st: *const u8,
                tag: *mut u8,
                tag_len: usize,
                data: *const u8,
                data_len: usize,
            );
        }

        static $static_name: crate::arch::AegisOps = crate::arch::AegisOps {
            key_bytes: $key_bytes,
            nonce_bytes: $nonce_bytes,
            rate_bytes: $rate_bytes,
            init_fn: $init,
            absorb_fn: $absorb,
            enc_fn: $enc,
            dec_fn: $dec,
            dec_partial_fn: $dec_partial,
            finalize_fn: $finalize,
            finalize_mac_fn: $fin_mac,
            seal_oneshot_fn: $seal,
            open_oneshot_fn: $open,
            mac_oneshot_fn: $mac,
        };
    };
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) use define_aegis_ops;

impl AegisOps {
    #[inline]
    pub(crate) fn init(&self, st: &mut AegisStateBuf, key: &[u8], nonce: &[u8]) {
        assert!(key.len() == self.key_bytes && nonce.len() == self.nonce_bytes);
        // SAFETY: `st` is 64-byte aligned (512 B >= max variant state); `key`/`nonce` sizes and CPU caps verified.
        unsafe {
            (self.init_fn)(st.bytes.as_mut_ptr(), key.as_ptr(), nonce.as_ptr());
        }
    }

    #[inline]
    pub(crate) fn absorb_blocks(&self, st: &mut AegisStateBuf, blocks: &[u8], nblocks: usize) {
        if nblocks == 0 {
            return;
        }
        let need = nblocks
            .checked_mul(self.rate_bytes)
            .expect("invariant: aegis absorb byte overflow");
        assert!(blocks.len() >= need);
        // SAFETY: `st` is 64-byte aligned; `blocks` holds at least `nblocks * rate_bytes` readable bytes.
        unsafe {
            (self.absorb_fn)(st.bytes.as_mut_ptr(), blocks.as_ptr(), nblocks);
        }
    }

    #[inline]
    pub(crate) fn enc_blocks(
        &self,
        st: &mut AegisStateBuf,
        ct: &mut [u8],
        pt: &[u8],
        nblocks: usize,
    ) {
        if nblocks == 0 {
            return;
        }
        let need = nblocks
            .checked_mul(self.rate_bytes)
            .expect("invariant: aegis enc byte overflow");
        assert!(ct.len() >= need && pt.len() >= need);
        // SAFETY: `st` is 64-byte aligned; `ct` and `pt` are disjoint slices covering `nblocks * rate_bytes` bytes.
        unsafe {
            (self.enc_fn)(st.bytes.as_mut_ptr(), ct.as_mut_ptr(), pt.as_ptr(), nblocks);
        }
    }

    #[inline]
    pub(crate) fn dec_blocks(
        &self,
        st: &mut AegisStateBuf,
        pt: &mut [u8],
        ct: &[u8],
        nblocks: usize,
    ) {
        if nblocks == 0 {
            return;
        }
        let need = nblocks
            .checked_mul(self.rate_bytes)
            .expect("invariant: aegis dec byte overflow");
        assert!(pt.len() >= need && ct.len() >= need);
        // SAFETY: `st` is 64-byte aligned; `pt` and `ct` are disjoint slices covering `nblocks * rate_bytes` bytes.
        unsafe {
            (self.dec_fn)(st.bytes.as_mut_ptr(), pt.as_mut_ptr(), ct.as_ptr(), nblocks);
        }
    }

    #[inline]
    pub(crate) fn dec_partial(&self, st: &mut AegisStateBuf, pt: &mut [u8], ct: &[u8]) {
        assert!(pt.len() == ct.len() && ct.len() < self.rate_bytes);
        if ct.is_empty() {
            return;
        }
        // SAFETY: `st` is 64-byte aligned; `pt` and `ct` are disjoint and cover `< rate_bytes` bytes.
        unsafe {
            (self.dec_partial_fn)(
                st.bytes.as_mut_ptr(),
                pt.as_mut_ptr(),
                ct.as_ptr(),
                ct.len(),
            );
        }
    }

    #[inline]
    pub(crate) fn finalize(
        &self,
        st: &mut AegisStateBuf,
        tag_out: &mut [u8],
        ad_bits: u64,
        msg_bits: u64,
    ) {
        assert!(tag_out.len() == 16 || tag_out.len() == 32);
        // SAFETY: `tag_out` is 16 or 32 bytes; `st` is initialized and 64-byte aligned.
        unsafe {
            (self.finalize_fn)(
                st.bytes.as_mut_ptr(),
                tag_out.as_mut_ptr(),
                tag_out.len(),
                ad_bits,
                msg_bits,
            );
        }
    }

    #[inline]
    pub(crate) fn finalize_mac(&self, st: &mut AegisStateBuf, tag_out: &mut [u8], data_bits: u64) {
        assert!(tag_out.len() == 16 || tag_out.len() == 32);
        // SAFETY: `tag_out` is 16 or 32 bytes; `st` is initialized and 64-byte aligned.
        unsafe {
            (self.finalize_mac_fn)(
                st.bytes.as_mut_ptr(),
                tag_out.as_mut_ptr(),
                tag_out.len(),
                data_bits,
            );
        }
    }

    #[inline]
    pub(crate) fn seal_oneshot(
        &self,
        ct_out: &mut [u8],
        tag_out: &mut [u8],
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) {
        assert!(
            ct_out.len() == pt.len()
                && key.len() == self.key_bytes
                && nonce.len() == self.nonce_bytes
                && (tag_out.len() == 16 || tag_out.len() == 32)
        );
        // SAFETY: Disjoint slices; key, nonce, tag, and payload lengths verified above.
        unsafe {
            (self.seal_oneshot_fn)(
                ct_out.as_mut_ptr(),
                tag_out.as_mut_ptr(),
                tag_out.len(),
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                pt.as_ptr(),
                pt.len(),
            );
        }
    }

    #[inline]
    pub(crate) fn seal_in_place(
        &self,
        buf: &mut [u8],
        tag_out: &mut [u8],
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) {
        assert!(
            key.len() == self.key_bytes
                && nonce.len() == self.nonce_bytes
                && (tag_out.len() == 16 || tag_out.len() == 32)
        );
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        // SAFETY: AEGIS one-shot kernels support exact in-place (`ct == pt`); lengths verified above.
        unsafe {
            (self.seal_oneshot_fn)(
                ptr,
                tag_out.as_mut_ptr(),
                tag_out.len(),
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                ptr,
                len,
            );
        }
    }

    #[inline]
    pub(crate) fn open_oneshot(
        &self,
        pt_out: &mut [u8],
        expected_tag: &mut [u8],
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) {
        assert!(
            pt_out.len() == ct.len()
                && key.len() == self.key_bytes
                && nonce.len() == self.nonce_bytes
                && (expected_tag.len() == 16 || expected_tag.len() == 32)
        );
        // SAFETY: Disjoint slices; key, nonce, tag, and payload lengths verified above.
        unsafe {
            (self.open_oneshot_fn)(
                pt_out.as_mut_ptr(),
                expected_tag.as_mut_ptr(),
                expected_tag.len(),
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                ct.as_ptr(),
                ct.len(),
            );
        }
    }

    #[inline]
    pub(crate) fn open_in_place(
        &self,
        buf: &mut [u8],
        expected_tag: &mut [u8],
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) {
        assert!(
            key.len() == self.key_bytes
                && nonce.len() == self.nonce_bytes
                && (expected_tag.len() == 16 || expected_tag.len() == 32)
        );
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        // SAFETY: AEGIS one-shot open kernels support exact in-place (`pt == ct`); lengths verified above.
        unsafe {
            (self.open_oneshot_fn)(
                ptr,
                expected_tag.as_mut_ptr(),
                expected_tag.len(),
                key.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                ptr,
                len,
            );
        }
    }

    #[inline]
    pub(crate) fn mac_oneshot(&self, init_st: &AegisStateBuf, tag_out: &mut [u8], data: &[u8]) {
        assert!(tag_out.len() == 16 || tag_out.len() == 32);
        // SAFETY: `init_st` is 64-byte aligned; `tag_out` is 16 or 32 bytes.
        unsafe {
            (self.mac_oneshot_fn)(
                init_st.bytes.as_ptr(),
                tag_out.as_mut_ptr(),
                tag_out.len(),
                data.as_ptr(),
                data.len(),
            );
        }
    }
}
