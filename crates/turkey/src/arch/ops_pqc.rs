#[repr(C, align(64))]
pub struct AlignedArray<T, const N: usize>(pub(crate) [T; N]);

impl<T: Copy + Default, const N: usize> Default for AlignedArray<T, N> {
    fn default() -> Self {
        Self([T::default(); N])
    }
}

impl<T, const N: usize> AsRef<[T]> for AlignedArray<T, N> {
    #[inline]
    fn as_ref(&self) -> &[T] {
        &self.0
    }
}

impl<T, const N: usize> AsMut<[T]> for AlignedArray<T, N> {
    #[inline]
    fn as_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct MlKemPoly {
    pub(crate) coeffs: [i16; 256],
}

impl Default for MlKemPoly {
    fn default() -> Self {
        Self { coeffs: [0; 256] }
    }
}

// SAFETY: `MlKemPoly` is `#[repr(C)]` containing only `[i16; 256]`; any bit pattern is valid.
unsafe impl crate::ws::AnyBitPattern for MlKemPoly {}

const _: () = {
    assert!(core::mem::size_of::<MlKemPoly>() == 512);
    assert!(core::mem::align_of::<MlKemPoly>() == 64);
};

pub(crate) struct MlKemOps {
    pub(crate) ntt_fn: unsafe extern "C" fn(*mut i16),
    pub(crate) ntt_reduce_keccak_fn: Option<unsafe extern "C" fn(*mut i16, *mut u64)>,
    pub(crate) poly_add_fn: unsafe extern "C" fn(*mut i16, *const i16, *const i16),
    pub(crate) poly_reduce_fn: unsafe extern "C" fn(*mut i16),
    pub(crate) poly_tomont_fn: unsafe extern "C" fn(*mut i16),
    pub(crate) poly_tobytes_fn: unsafe extern "C" fn(*mut u8, *const i16),
    pub(crate) poly_frombytes_unchecked_fn: unsafe extern "C" fn(*mut i16, *const u8),
    pub(crate) poly_frombytes_checked_fn: unsafe extern "C" fn(*mut i16, *const u8) -> i32,
    pub(crate) decompress_d4_fn: unsafe extern "C" fn(*mut i16, *const u8),
    pub(crate) decompress_d5_fn: unsafe extern "C" fn(*mut i16, *const u8),
    pub(crate) decompress_d10_fn: unsafe extern "C" fn(*mut i16, *const u8),
    pub(crate) decompress_d11_fn: unsafe extern "C" fn(*mut i16, *const u8),
    pub(crate) cbd_eta2_fn: unsafe extern "C" fn(*mut i16, *const u8),
    pub(crate) cbd_eta3_fn: unsafe extern "C" fn(*mut i16, *const u8),
    pub(crate) rej_uniform_fn: unsafe extern "C" fn(*mut i16, usize, *const u8, usize) -> usize,
    pub(crate) dot_fn: unsafe extern "C" fn(*mut i16, *const MlKemPoly, *const MlKemPoly, u32),
    pub(crate) matvec_dot_fn: unsafe extern "C" fn(
        *mut MlKemPoly,
        *mut MlKemPoly,
        *const MlKemPoly,
        *const MlKemPoly,
        *const MlKemPoly,
        u32,
    ),
    pub(crate) invntt_add_compress_d10_fn: unsafe extern "C" fn(*mut u8, *mut i16, *const i16),
    pub(crate) invntt_add_compress_d11_fn: unsafe extern "C" fn(*mut u8, *mut i16, *const i16),
    pub(crate) invntt_add_msg_compress_d4_fn:
        unsafe extern "C" fn(*mut u8, *mut i16, *const i16, *const u8),
    pub(crate) invntt_add_msg_compress_d5_fn:
        unsafe extern "C" fn(*mut u8, *mut i16, *const i16, *const u8),
    pub(crate) invntt_sub_tomsg_fn: unsafe extern "C" fn(*mut u8, *mut i16, *const i16),
}

impl MlKemOps {
    #[inline]
    pub(crate) fn ntt(&self, r: &mut MlKemPoly) {
        // SAFETY: `r` is 64-byte aligned with 256 `i16` coefficients; CPU caps verified.
        unsafe { (self.ntt_fn)(r.coeffs.as_mut_ptr()) };
    }

    #[inline]
    #[must_use]
    pub(crate) fn ntt_reduce_keccak(&self, r: &mut MlKemPoly, kst: &mut [u64; 25]) -> bool {
        if let Some(f) = self.ntt_reduce_keccak_fn {
            // SAFETY: Fixed-size polynomial and 25-word Keccak state; CPU caps verified.
            unsafe { f(r.coeffs.as_mut_ptr(), kst.as_mut_ptr()) };
            true
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn poly_add_in_place(&self, a: &mut MlKemPoly, b: &MlKemPoly) {
        let ptr = a.coeffs.as_mut_ptr();
        // SAFETY: `poly_add` supports `r == a`; fixed-size polynomials.
        unsafe { (self.poly_add_fn)(ptr, ptr, b.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn poly_reduce(&self, r: &mut MlKemPoly) {
        // SAFETY: Fixed-size 64-byte aligned polynomial; CPU caps verified.
        unsafe { (self.poly_reduce_fn)(r.coeffs.as_mut_ptr()) };
    }

    #[inline]
    pub(crate) fn poly_tomont(&self, r: &mut MlKemPoly) {
        // SAFETY: Fixed-size 64-byte aligned polynomial; CPU caps verified.
        unsafe { (self.poly_tomont_fn)(r.coeffs.as_mut_ptr()) };
    }

    #[inline]
    pub(crate) fn poly_tobytes(&self, out: &mut [u8], a: &MlKemPoly) {
        assert!(out.len() >= 384);
        // SAFETY: `out` has >= 384 writable bytes; `a` is 256 `i16` coeffs.
        unsafe { (self.poly_tobytes_fn)(out.as_mut_ptr(), a.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn poly_frombytes_unchecked(&self, r: &mut MlKemPoly, inp: &[u8]) {
        assert!(inp.len() >= 384);
        // SAFETY: `inp` has >= 384 readable bytes; `r` is 256 `i16` coeffs.
        unsafe { (self.poly_frombytes_unchecked_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    #[must_use]
    pub(crate) fn poly_frombytes_checked(&self, r: &mut MlKemPoly, inp: &[u8]) -> i32 {
        assert!(inp.len() >= 384);
        // SAFETY: `inp` has >= 384 readable bytes; returns 0 on valid canonical coeffs.
        unsafe { (self.poly_frombytes_checked_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) }
    }

    #[inline]
    pub(crate) fn decompress_d4(&self, r: &mut MlKemPoly, inp: &[u8]) {
        assert!(inp.len() >= 128);
        // SAFETY: `inp` has >= 128 readable bytes; `r` is 64-byte aligned.
        unsafe { (self.decompress_d4_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn decompress_d5(&self, r: &mut MlKemPoly, inp: &[u8]) {
        assert!(inp.len() >= 160);
        // SAFETY: `inp` has >= 160 readable bytes; `r` is 64-byte aligned.
        unsafe { (self.decompress_d5_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn decompress_d10(&self, r: &mut MlKemPoly, inp: &[u8]) {
        assert!(inp.len() >= 320);
        // SAFETY: `inp` has >= 320 readable bytes; `r` is 64-byte aligned.
        unsafe { (self.decompress_d10_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn decompress_d11(&self, r: &mut MlKemPoly, inp: &[u8]) {
        assert!(inp.len() >= 352);
        // SAFETY: `inp` has >= 352 readable bytes; `r` is 64-byte aligned.
        unsafe { (self.decompress_d11_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn cbd_eta2(&self, r: &mut MlKemPoly, buf: &[u8]) {
        assert!(buf.len() >= 128);
        // SAFETY: `buf` has >= 128 readable bytes; `r` is 64-byte aligned.
        unsafe { (self.cbd_eta2_fn)(r.coeffs.as_mut_ptr(), buf.as_ptr()) };
    }

    #[inline]
    pub(crate) fn cbd_eta3(&self, r: &mut MlKemPoly, buf: &[u8]) {
        assert!(buf.len() >= 192);
        // SAFETY: `buf` has >= 192 readable bytes; `r` is 64-byte aligned.
        unsafe { (self.cbd_eta3_fn)(r.coeffs.as_mut_ptr(), buf.as_ptr()) };
    }

    #[inline]
    #[must_use]
    pub(crate) fn rej_uniform(&self, r: &mut [i16], buf: &[u8]) -> usize {
        // SAFETY: `r` has `r.len()` writable `i16` slots and `buf` has `buf.len()` readable bytes.
        unsafe { (self.rej_uniform_fn)(r.as_mut_ptr(), r.len(), buf.as_ptr(), buf.len()) }
    }

    #[inline]
    pub(crate) fn dot(&self, out: &mut MlKemPoly, a: &[MlKemPoly], b: &[MlKemPoly], k: usize) {
        let k_u32 = u32::try_from(k).expect("invariant: mlkem rank fits in u32");
        assert!(a.len() >= k && b.len() >= k);
        // SAFETY: `a` and `b` hold at least `k` 64-byte aligned polynomials.
        unsafe { (self.dot_fn)(out.coeffs.as_mut_ptr(), a.as_ptr(), b.as_ptr(), k_u32) };
    }

    #[inline]
    pub(crate) fn matvec_dot(
        &self,
        u_out: &mut [MlKemPoly],
        v_out: Option<&mut MlKemPoly>,
        a_mat: &[MlKemPoly],
        t_hat: Option<&[MlKemPoly]>,
        y_hat: &[MlKemPoly],
        k: usize,
    ) {
        let k_u32 = u32::try_from(k).expect("invariant: mlkem rank fits in u32");
        let kk = k.checked_mul(k).expect("invariant: mlkem k*k overflow");
        assert!(u_out.len() >= k && a_mat.len() >= kk && y_hat.len() >= k);
        let v_ptr = v_out.map_or(core::ptr::null_mut(), |v| v as *mut MlKemPoly);
        let t_ptr = t_hat.map_or(core::ptr::null(), |t| {
            assert!(t.len() >= k);
            t.as_ptr()
        });
        // SAFETY: All slices are sized for `k` / `k*k` polynomials; optional `v`/`t` may be null.
        unsafe {
            (self.matvec_dot_fn)(
                u_out.as_mut_ptr(),
                v_ptr,
                a_mat.as_ptr(),
                t_ptr,
                y_hat.as_ptr(),
                k_u32,
            );
        }
    }

    #[inline]
    pub(crate) fn invntt_add_compress_d10(
        &self,
        out: &mut [u8],
        u: &mut MlKemPoly,
        e1: &MlKemPoly,
    ) {
        assert!(out.len() >= 320);
        // SAFETY: `out` has >= 320 writable bytes; `u` and `e1` are 64-byte aligned polynomials.
        unsafe {
            (self.invntt_add_compress_d10_fn)(
                out.as_mut_ptr(),
                u.coeffs.as_mut_ptr(),
                e1.coeffs.as_ptr(),
            );
        }
    }

    #[inline]
    pub(crate) fn invntt_add_compress_d11(
        &self,
        out: &mut [u8],
        u: &mut MlKemPoly,
        e1: &MlKemPoly,
    ) {
        assert!(out.len() >= 352);
        // SAFETY: `out` has >= 352 writable bytes; `u` and `e1` are 64-byte aligned polynomials.
        unsafe {
            (self.invntt_add_compress_d11_fn)(
                out.as_mut_ptr(),
                u.coeffs.as_mut_ptr(),
                e1.coeffs.as_ptr(),
            );
        }
    }

    #[inline]
    pub(crate) fn invntt_add_msg_compress_d4(
        &self,
        out: &mut [u8],
        v: &mut MlKemPoly,
        e2: &MlKemPoly,
        msg: &[u8; 32],
    ) {
        assert!(out.len() >= 128);
        // SAFETY: `out` has >= 128 writable bytes; `msg` is 32 bytes.
        unsafe {
            (self.invntt_add_msg_compress_d4_fn)(
                out.as_mut_ptr(),
                v.coeffs.as_mut_ptr(),
                e2.coeffs.as_ptr(),
                msg.as_ptr(),
            );
        }
    }

    #[inline]
    pub(crate) fn invntt_add_msg_compress_d5(
        &self,
        out: &mut [u8],
        v: &mut MlKemPoly,
        e2: &MlKemPoly,
        msg: &[u8; 32],
    ) {
        assert!(out.len() >= 160);
        // SAFETY: `out` has >= 160 writable bytes; `msg` is 32 bytes.
        unsafe {
            (self.invntt_add_msg_compress_d5_fn)(
                out.as_mut_ptr(),
                v.coeffs.as_mut_ptr(),
                e2.coeffs.as_ptr(),
                msg.as_ptr(),
            );
        }
    }

    #[inline]
    pub(crate) fn invntt_sub_tomsg(&self, msg: &mut [u8; 32], mp: &mut MlKemPoly, v: &MlKemPoly) {
        // SAFETY: `msg` is 32 bytes; `mp` and `v` are 64-byte aligned polynomials.
        unsafe {
            (self.invntt_sub_tomsg_fn)(msg.as_mut_ptr(), mp.coeffs.as_mut_ptr(), v.coeffs.as_ptr());
        }
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct MlDsaPoly {
    pub(crate) coeffs: [i32; 256],
}

impl Default for MlDsaPoly {
    fn default() -> Self {
        Self { coeffs: [0; 256] }
    }
}

// SAFETY: `MlDsaPoly` is `#[repr(C)]` containing only `[i32; 256]`; any bit pattern is valid.
unsafe impl crate::ws::AnyBitPattern for MlDsaPoly {}

/// Doubled secret polynomial: `d[0..256] = -s[0..256]`, `d[256..512] = +s[0..256]`.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct MlDsaSDbl {
    pub(crate) d: [i8; 512],
}

impl Default for MlDsaSDbl {
    fn default() -> Self {
        Self { d: [0; 512] }
    }
}

const _: () = {
    assert!(core::mem::size_of::<MlDsaPoly>() == 1024);
    assert!(core::mem::align_of::<MlDsaPoly>() == 64);
    assert!(core::mem::size_of::<MlDsaSDbl>() == 512);
    assert!(core::mem::align_of::<MlDsaSDbl>() == 64);
};

pub(crate) struct MlDsaOps {
    pub(crate) ntt_fn: unsafe extern "C" fn(*mut i32),
    pub(crate) invntt_fn: unsafe extern "C" fn(*mut i32),
    pub(crate) invntt_keccak_fn: Option<unsafe extern "C" fn(*mut i32, *mut u64)>,
    pub(crate) pointwise_fn: unsafe extern "C" fn(*mut i32, *const i32, *const i32),
    pub(crate) poly_add_fn: unsafe extern "C" fn(*mut i32, *const i32, *const i32),
    pub(crate) poly_reduce_fn: unsafe extern "C" fn(*mut i32),
    pub(crate) chknorm_fn: unsafe extern "C" fn(*const i32, i32) -> i32,
    pub(crate) polyz17_unpack_fn: unsafe extern "C" fn(*mut i32, *const u8),
    pub(crate) polyz19_unpack_fn: unsafe extern "C" fn(*mut i32, *const u8),
    pub(crate) rej_uniform_fn: unsafe extern "C" fn(*mut i32, usize, *const u8, usize) -> usize,
    pub(crate) rej_eta2_fn: unsafe extern "C" fn(*mut i32, usize, *const u8, usize) -> usize,
    pub(crate) rej_eta4_fn: unsafe extern "C" fn(*mut i32, usize, *const u8, usize) -> usize,
    pub(crate) dot_fn: unsafe extern "C" fn(*mut i32, *const MlDsaPoly, *const MlDsaPoly, u32),
    pub(crate) dot_sub_fn: unsafe extern "C" fn(
        *mut i32,
        *const MlDsaPoly,
        *const MlDsaPoly,
        u32,
        *const i32,
        *const i32,
    ),
    pub(crate) decompose_pack_w1_g95232_fn:
        unsafe extern "C" fn(*mut i32, *mut i32, *mut u8, *const i32),
    pub(crate) decompose_pack_w1_g261888_fn:
        unsafe extern "C" fn(*mut i32, *mut i32, *mut u8, *const i32),
    pub(crate) sparse_cs_add_check_fn: unsafe extern "C" fn(
        *mut i32,
        *const i32,
        *const i8,
        *const u8,
        u32,
        *const u8,
        u32,
        u32,
        i32,
    ) -> i32,
    pub(crate) sparse_cs_sub_check_fn:
        unsafe extern "C" fn(*mut i32, *const i8, *const u8, u32, *const u8, u32, u32, i32) -> i32,
    pub(crate) make_hint_add_fn:
        unsafe extern "C" fn(*mut u8, *const i32, *const i32, *const i32, i32) -> u32,
    pub(crate) verify_w1_g95232_fn: unsafe extern "C" fn(*mut u8, *mut i32, *const u8, usize),
    pub(crate) verify_w1_g261888_fn: unsafe extern "C" fn(*mut u8, *mut i32, *const u8, usize),
    pub(crate) poly_power2round_fn: unsafe extern "C" fn(*mut i32, *mut i32),
    pub(crate) polyz17_pack_fn: unsafe extern "C" fn(*mut u8, *const i32),
    pub(crate) polyz19_pack_fn: unsafe extern "C" fn(*mut u8, *const i32),
    pub(crate) polyt1_pack_fn: unsafe extern "C" fn(*mut u8, *const i32),
    pub(crate) polyt1_unpack_fn: unsafe extern "C" fn(*mut i32, *const u8),
    pub(crate) polyt0_pack_fn: unsafe extern "C" fn(*mut u8, *const i32),
    pub(crate) polyt0_unpack_fn: unsafe extern "C" fn(*mut i32, *const u8),
    pub(crate) polyeta2_pack_fn: unsafe extern "C" fn(*mut u8, *const i32),
    pub(crate) polyeta2_unpack_fn: unsafe extern "C" fn(*mut i32, *const u8),
    pub(crate) polyeta4_pack_fn: unsafe extern "C" fn(*mut u8, *const i32),
    pub(crate) polyeta4_unpack_fn: unsafe extern "C" fn(*mut i32, *const u8),
}

impl MlDsaOps {
    #[inline]
    pub(crate) fn ntt(&self, r: &mut MlDsaPoly) {
        // SAFETY: `r` is 64-byte aligned with 256 `i32` coeffs; CPU caps verified.
        unsafe { (self.ntt_fn)(r.coeffs.as_mut_ptr()) };
    }

    #[inline]
    pub(crate) fn invntt(&self, r: &mut MlDsaPoly) {
        // SAFETY: `r` is 64-byte aligned with 256 `i32` coeffs; CPU caps verified.
        unsafe { (self.invntt_fn)(r.coeffs.as_mut_ptr()) };
    }

    #[inline]
    #[must_use]
    pub(crate) fn invntt_keccak(&self, r: &mut MlDsaPoly, kst: &mut [u64; 25]) -> bool {
        if let Some(f) = self.invntt_keccak_fn {
            // SAFETY: Fixed-size polynomial and 25-word Keccak state; CPU caps verified.
            unsafe { f(r.coeffs.as_mut_ptr(), kst.as_mut_ptr()) };
            true
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn pointwise(&self, r: &mut MlDsaPoly, a: &MlDsaPoly, b: &MlDsaPoly) {
        // SAFETY: Fixed-size 64-byte aligned polynomials; CPU caps verified.
        unsafe { (self.pointwise_fn)(r.coeffs.as_mut_ptr(), a.coeffs.as_ptr(), b.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn poly_add_in_place(&self, a: &mut MlDsaPoly, b: &MlDsaPoly) {
        let ptr = a.coeffs.as_mut_ptr();
        // SAFETY: `poly_add` supports `r == a`; fixed-size polynomials.
        unsafe { (self.poly_add_fn)(ptr, ptr, b.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn poly_reduce(&self, r: &mut MlDsaPoly) {
        // SAFETY: Fixed-size 64-byte aligned polynomial; CPU caps verified.
        unsafe { (self.poly_reduce_fn)(r.coeffs.as_mut_ptr()) };
    }

    #[inline]
    #[must_use]
    pub(crate) fn chknorm(&self, a: &MlDsaPoly, bound: i32) -> i32 {
        // SAFETY: Fixed-size 64-byte aligned polynomial; CPU caps verified.
        unsafe { (self.chknorm_fn)(a.coeffs.as_ptr(), bound) }
    }

    #[inline]
    pub(crate) fn polyz17_unpack(&self, r: &mut MlDsaPoly, inp: &[u8]) {
        assert!(inp.len() >= 576);
        // SAFETY: `inp` has >= 576 readable bytes; `r` is 64-byte aligned.
        unsafe { (self.polyz17_unpack_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyz19_unpack(&self, r: &mut MlDsaPoly, inp: &[u8]) {
        assert!(inp.len() >= 640);
        // SAFETY: `inp` has >= 640 readable bytes; `r` is 64-byte aligned.
        unsafe { (self.polyz19_unpack_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    #[must_use]
    pub(crate) fn rej_uniform(&self, r: &mut [i32], buf: &[u8]) -> usize {
        // SAFETY: Valid slices; CPU caps verified.
        unsafe { (self.rej_uniform_fn)(r.as_mut_ptr(), r.len(), buf.as_ptr(), buf.len()) }
    }

    #[inline]
    #[must_use]
    pub(crate) fn rej_eta2(&self, r: &mut [i32], buf: &[u8]) -> usize {
        // SAFETY: Valid slices; CPU caps verified.
        unsafe { (self.rej_eta2_fn)(r.as_mut_ptr(), r.len(), buf.as_ptr(), buf.len()) }
    }

    #[inline]
    #[must_use]
    pub(crate) fn rej_eta4(&self, r: &mut [i32], buf: &[u8]) -> usize {
        // SAFETY: Valid slices; CPU caps verified.
        unsafe { (self.rej_eta4_fn)(r.as_mut_ptr(), r.len(), buf.as_ptr(), buf.len()) }
    }

    #[inline]
    pub(crate) fn dot(&self, out: &mut MlDsaPoly, a: &[MlDsaPoly], b: &[MlDsaPoly], l: usize) {
        let l_u32 = u32::try_from(l).expect("invariant: mldsa rank fits in u32");
        assert!(a.len() >= l && b.len() >= l);
        // SAFETY: `a` and `b` hold at least `l` 64-byte aligned polynomials.
        unsafe { (self.dot_fn)(out.coeffs.as_mut_ptr(), a.as_ptr(), b.as_ptr(), l_u32) };
    }

    #[inline]
    pub(crate) fn dot_sub(
        &self,
        out: &mut MlDsaPoly,
        a: &[MlDsaPoly],
        b: &[MlDsaPoly],
        l: usize,
        cp: &MlDsaPoly,
        t1: &MlDsaPoly,
    ) {
        let l_u32 = u32::try_from(l).expect("invariant: mldsa rank fits in u32");
        assert!(a.len() >= l && b.len() >= l);
        // SAFETY: All slices/polys properly sized and aligned; CPU caps verified.
        unsafe {
            (self.dot_sub_fn)(
                out.coeffs.as_mut_ptr(),
                a.as_ptr(),
                b.as_ptr(),
                l_u32,
                cp.coeffs.as_ptr(),
                t1.coeffs.as_ptr(),
            );
        }
    }

    #[inline]
    pub(crate) fn decompose_pack_w1_g95232(
        &self,
        w0: &mut MlDsaPoly,
        w1: &mut MlDsaPoly,
        w1_buf: &mut [u8],
        w: &MlDsaPoly,
    ) {
        assert!(w1_buf.len() >= 192);
        // SAFETY: Fixed-size buffers; CPU caps verified.
        unsafe {
            (self.decompose_pack_w1_g95232_fn)(
                w0.coeffs.as_mut_ptr(),
                w1.coeffs.as_mut_ptr(),
                w1_buf.as_mut_ptr(),
                w.coeffs.as_ptr(),
            );
        }
    }

    #[inline]
    pub(crate) fn decompose_pack_w1_g261888(
        &self,
        w0: &mut MlDsaPoly,
        w1: &mut MlDsaPoly,
        w1_buf: &mut [u8],
        w: &MlDsaPoly,
    ) {
        assert!(w1_buf.len() >= 128);
        // SAFETY: Fixed-size buffers; CPU caps verified.
        unsafe {
            (self.decompose_pack_w1_g261888_fn)(
                w0.coeffs.as_mut_ptr(),
                w1.coeffs.as_mut_ptr(),
                w1_buf.as_mut_ptr(),
                w.coeffs.as_ptr(),
            );
        }
    }

    #[inline]
    #[must_use]
    // Mirrors the 9-argument sparse c*s assembly kernel ABI.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sparse_cs_add_check(
        &self,
        out: &mut MlDsaPoly,
        base: &MlDsaPoly,
        s_dbl: &MlDsaSDbl,
        pos_plus: &[u8],
        pos_minus: &[u8],
        eta: u32,
        bound: i32,
    ) -> i32 {
        let n_plus = u32::try_from(pos_plus.len()).expect("invariant: pos_plus fits in u32");
        let n_minus = u32::try_from(pos_minus.len()).expect("invariant: pos_minus fits in u32");
        // SAFETY: `s_dbl.d` has 512 bytes; `u8` entries in `pos_plus`/`pos_minus` are `< 256` by type.
        unsafe {
            (self.sparse_cs_add_check_fn)(
                out.coeffs.as_mut_ptr(),
                base.coeffs.as_ptr(),
                s_dbl.d.as_ptr(),
                pos_plus.as_ptr(),
                n_plus,
                pos_minus.as_ptr(),
                n_minus,
                eta,
                bound,
            )
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn sparse_cs_sub_check(
        &self,
        inout: &mut MlDsaPoly,
        s_dbl: &MlDsaSDbl,
        pos_plus: &[u8],
        pos_minus: &[u8],
        eta: u32,
        bound: i32,
    ) -> i32 {
        let n_plus = u32::try_from(pos_plus.len()).expect("invariant: pos_plus fits in u32");
        let n_minus = u32::try_from(pos_minus.len()).expect("invariant: pos_minus fits in u32");
        // SAFETY: `s_dbl.d` has 512 bytes; `u8` entries in `pos_plus`/`pos_minus` are `< 256` by type.
        unsafe {
            (self.sparse_cs_sub_check_fn)(
                inout.coeffs.as_mut_ptr(),
                s_dbl.d.as_ptr(),
                pos_plus.as_ptr(),
                n_plus,
                pos_minus.as_ptr(),
                n_minus,
                eta,
                bound,
            )
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn make_hint_add(
        &self,
        hints_out: &mut [u8],
        w0: &MlDsaPoly,
        ct0: &MlDsaPoly,
        w1: &MlDsaPoly,
        gamma2: i32,
    ) -> u32 {
        assert!(hints_out.len() >= 256);
        // SAFETY: Fixed-size 256-entry buffers; CPU caps verified.
        unsafe {
            (self.make_hint_add_fn)(
                hints_out.as_mut_ptr(),
                w0.coeffs.as_ptr(),
                ct0.coeffs.as_ptr(),
                w1.coeffs.as_ptr(),
                gamma2,
            )
        }
    }

    #[inline]
    pub(crate) fn verify_w1_g95232(
        &self,
        w1_buf: &mut [u8],
        w: &mut MlDsaPoly,
        hint_positions: &[u8],
    ) {
        assert!(w1_buf.len() >= 192);
        // SAFETY: Valid slices; hint positions are verified bytes `< 256`.
        unsafe {
            (self.verify_w1_g95232_fn)(
                w1_buf.as_mut_ptr(),
                w.coeffs.as_mut_ptr(),
                hint_positions.as_ptr(),
                hint_positions.len(),
            );
        }
    }

    #[inline]
    pub(crate) fn verify_w1_g261888(
        &self,
        w1_buf: &mut [u8],
        w: &mut MlDsaPoly,
        hint_positions: &[u8],
    ) {
        assert!(w1_buf.len() >= 128);
        // SAFETY: Valid slices; hint positions are verified bytes `< 256`.
        unsafe {
            (self.verify_w1_g261888_fn)(
                w1_buf.as_mut_ptr(),
                w.coeffs.as_mut_ptr(),
                hint_positions.as_ptr(),
                hint_positions.len(),
            );
        }
    }

    #[inline]
    pub(crate) fn poly_power2round(&self, t1: &mut MlDsaPoly, t0: &mut MlDsaPoly) {
        // SAFETY: Fixed-size 64-byte aligned polynomials; CPU caps verified.
        unsafe { (self.poly_power2round_fn)(t1.coeffs.as_mut_ptr(), t0.coeffs.as_mut_ptr()) };
    }

    #[inline]
    pub(crate) fn polyz17_pack(&self, out: &mut [u8], a: &MlDsaPoly) {
        assert!(out.len() >= 576);
        // SAFETY: `out` has >= 576 writable bytes; CPU caps verified.
        unsafe { (self.polyz17_pack_fn)(out.as_mut_ptr(), a.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyz19_pack(&self, out: &mut [u8], a: &MlDsaPoly) {
        assert!(out.len() >= 640);
        // SAFETY: `out` has >= 640 writable bytes; CPU caps verified.
        unsafe { (self.polyz19_pack_fn)(out.as_mut_ptr(), a.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyt1_pack(&self, out: &mut [u8], a: &MlDsaPoly) {
        assert!(out.len() >= 320);
        // SAFETY: `out` has >= 320 writable bytes; CPU caps verified.
        unsafe { (self.polyt1_pack_fn)(out.as_mut_ptr(), a.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyt1_unpack(&self, r: &mut MlDsaPoly, inp: &[u8]) {
        assert!(inp.len() >= 320);
        // SAFETY: `inp` has >= 320 readable bytes; CPU caps verified.
        unsafe { (self.polyt1_unpack_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyt0_pack(&self, out: &mut [u8], a: &MlDsaPoly) {
        assert!(out.len() >= 416);
        // SAFETY: `out` has >= 416 writable bytes; CPU caps verified.
        unsafe { (self.polyt0_pack_fn)(out.as_mut_ptr(), a.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyt0_unpack(&self, r: &mut MlDsaPoly, inp: &[u8]) {
        assert!(inp.len() >= 416);
        // SAFETY: `inp` has >= 416 readable bytes; CPU caps verified.
        unsafe { (self.polyt0_unpack_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyeta2_pack(&self, out: &mut [u8], a: &MlDsaPoly) {
        assert!(out.len() >= 96);
        // SAFETY: `out` has >= 96 writable bytes; CPU caps verified.
        unsafe { (self.polyeta2_pack_fn)(out.as_mut_ptr(), a.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyeta2_unpack(&self, r: &mut MlDsaPoly, inp: &[u8]) {
        assert!(inp.len() >= 96);
        // SAFETY: `inp` has >= 96 readable bytes; CPU caps verified.
        unsafe { (self.polyeta2_unpack_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyeta4_pack(&self, out: &mut [u8], a: &MlDsaPoly) {
        assert!(out.len() >= 128);
        // SAFETY: `out` has >= 128 writable bytes; CPU caps verified.
        unsafe { (self.polyeta4_pack_fn)(out.as_mut_ptr(), a.coeffs.as_ptr()) };
    }

    #[inline]
    pub(crate) fn polyeta4_unpack(&self, r: &mut MlDsaPoly, inp: &[u8]) {
        assert!(inp.len() >= 128);
        // SAFETY: `inp` has >= 128 readable bytes; CPU caps verified.
        unsafe { (self.polyeta4_unpack_fn)(r.coeffs.as_mut_ptr(), inp.as_ptr()) };
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) const SLHDSA_SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) static SLHDSA_SHA256_K_ALIGNED: AlignedArray<u32, 64> = AlignedArray(SLHDSA_SHA256_K);

pub(crate) struct SlhDsaWotsGenArgs<'a> {
    pub(crate) sha256_mid: &'a [u32; 8],
    pub(crate) sk_seed: &'a [u8],
    pub(crate) n: usize,
    pub(crate) layer: u32,
    pub(crate) tree: u64,
    pub(crate) kp: &'a [u32],
    pub(crate) chain: &'a [u32],
    pub(crate) count: usize,
}

pub(crate) struct SlhDsaWotsChainVarArgs<'a> {
    pub(crate) sha256_mid: &'a [u32; 8],
    pub(crate) sk_seed: Option<&'a [u8]>,
    pub(crate) n: usize,
    pub(crate) layer: u32,
    pub(crate) tree: u64,
    pub(crate) kp: u32,
    pub(crate) chain: &'a [u32],
    pub(crate) start: &'a [u32],
    pub(crate) steps: &'a [u32],
    pub(crate) count: usize,
}

pub(crate) struct SlhDsaForsLeavesArgs<'a> {
    pub(crate) sha256_mid: &'a [u32; 8],
    pub(crate) sk_seed: &'a [u8],
    pub(crate) n: usize,
    pub(crate) idx_tree: u64,
    pub(crate) idx_leaf: u32,
    pub(crate) start_leaf: u32,
    pub(crate) target_leaf: u32,
    pub(crate) count: usize,
}

pub(crate) type SlhDsaWotsGenFn = fn(&SlhDsaWotsGenArgs<'_>, &mut [[u8; 32]]);
pub(crate) type SlhDsaWotsChainVarFn = fn(&SlhDsaWotsChainVarArgs<'_>, &mut [[u8; 32]]);
pub(crate) type SlhDsaForsLeavesFn =
    fn(&SlhDsaForsLeavesArgs<'_>, Option<&mut [u8]>, &mut [[u8; 32]]);

pub(crate) struct SlhDsaSha2Ops {
    pub(crate) chain_lanes: usize,
    pub(crate) wots_gen_chains_fn: SlhDsaWotsGenFn,
    pub(crate) wots_chain_var_fn: SlhDsaWotsChainVarFn,
    pub(crate) fors_gen_leaves_fn: SlhDsaForsLeavesFn,
}

impl SlhDsaSha2Ops {
    #[inline]
    pub(crate) fn wots_gen_chains(&self, args: &SlhDsaWotsGenArgs<'_>, out: &mut [[u8; 32]]) {
        assert!(args.n == 16 || args.n == 24 || args.n == 32);
        assert!(args.sk_seed.len() >= args.n);
        assert!(
            args.kp.len() >= args.count
                && args.chain.len() >= args.count
                && out.len() >= args.count
        );
        (self.wots_gen_chains_fn)(args, out);
    }

    #[inline]
    pub(crate) fn wots_chain_var(
        &self,
        args: &SlhDsaWotsChainVarArgs<'_>,
        in_out: &mut [[u8; 32]],
    ) {
        assert!(args.n == 16 || args.n == 24 || args.n == 32);
        if let Some(sk) = args.sk_seed {
            assert!(sk.len() >= args.n);
        }
        assert!(
            args.chain.len() >= args.count
                && args.start.len() >= args.count
                && args.steps.len() >= args.count
                && in_out.len() >= args.count
        );
        (self.wots_chain_var_fn)(args, in_out);
    }

    #[inline]
    pub(crate) fn fors_gen_leaves(
        &self,
        args: &SlhDsaForsLeavesArgs<'_>,
        sk_out: Option<&mut [u8]>,
        leaves_out: &mut [[u8; 32]],
    ) {
        assert!(args.n == 16 || args.n == 24 || args.n == 32);
        assert!(args.sk_seed.len() >= args.n);
        if let Some(ref sk) = sk_out {
            assert!(sk.len() >= args.n);
        }
        assert!(leaves_out.len() >= args.count);
        (self.fors_gen_leaves_fn)(args, sk_out, leaves_out);
    }
}
