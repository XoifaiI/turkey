/// Affine-Niels point `(Y + X, Y - X, 2*d*X*Y)` mod `p = 2^255 - 19` (96 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Ed25519Niels {
    pub(crate) ypx: [u64; 4],
    pub(crate) ymx: [u64; 4],
    pub(crate) xy2d: [u64; 4],
}

// SAFETY: `Ed25519Niels` is `#[repr(C)]` containing only `[u64; 4]` arrays; any bit pattern is valid.
unsafe impl crate::ws::AnyBitPattern for Ed25519Niels {}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Ed25519Comb4x4 {
    pub(crate) tbl: [[Ed25519Niels; 8]; 4],
    pub(crate) base_pt: Ed25519Niels,
}

impl Ed25519Comb4x4 {
    #[must_use]
    pub(crate) const fn zeroed() -> Self {
        let zero = Ed25519Niels {
            ypx: [0; 4],
            ymx: [0; 4],
            xy2d: [0; 4],
        };
        Self {
            tbl: [[zero; 8]; 4],
            base_pt: zero,
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<Ed25519Niels>() == 96);
    assert!(core::mem::offset_of!(Ed25519Comb4x4, tbl) == 0);
    assert!(core::mem::offset_of!(Ed25519Comb4x4, base_pt) == 3072);
    assert!(core::mem::size_of::<Ed25519Comb4x4>() == 3168);
};

pub(crate) const ED25519_BATCH_CHUNK: usize = 64;
pub(crate) const ED25519_PIPPENGER_SCRATCH_BYTES: usize = 25_600;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NielsSign {
    Add,
    Sub,
}

pub(crate) type Curve25519CombMulFn =
    fn(&mut [u64; 12], &Ed25519Comb4x4, &[u64; 4], &Curve25519Ops);
pub(crate) type Curve25519BaseProjFn = fn(&mut [u64; 12], &[u64; 4], &Curve25519Ops);
pub(crate) type Curve25519EpaddNielsFn =
    fn(&mut [u64; 16], &Ed25519Niels, NielsSign, &Curve25519Ops);
pub(crate) type Curve25519PepaddNielsFn =
    fn(&mut [u64; 12], &[u64; 16], &Ed25519Niels, NielsSign, &Curve25519Ops);
pub(crate) type Curve25519NielsSelectFn = fn(&mut Ed25519Niels, &[u8], u32, u32, &mut [u64; 4]);
pub(crate) type Curve25519X25519X8Fn =
    fn(&mut [[u8; 32]; 8], &[&[u8; 32]; 8], &[&[u8; 32]; 8], usize);
pub(crate) type Curve25519DoubleMulFn = fn(&mut [u64; 12], &[u64; 4], &[u64; 8], &[u64; 4]);
pub(crate) type Curve25519DecodeX8Fn = fn(&mut [[u64; 8]; 8], &mut [u8; 8], &[&[u8; 32]; 8], usize);
pub(crate) type Curve25519PippengerWin8Fn = fn(
    &mut [[u64; 16]; 8],
    &mut [u8; 8],
    usize,
    usize,
    &[&Ed25519Niels],
    &[[i8; 52]],
    &[&Ed25519Niels],
    &[[i8; 26]],
    &mut [u8],
);
pub(crate) type Curve25519VerifyCombDoubleFn = fn(
    &mut [u64; 12],
    &Ed25519Comb4x4,
    &[[Ed25519Niels; 128]; 2],
    &Ed25519Niels,
    &[u64; 4],
    &[u64; 4],
);

pub(crate) struct Curve25519Ops {
    pub(crate) add_p_fn: unsafe extern "C" fn(*mut u64, *const u64, *const u64),
    pub(crate) sub_p_fn: unsafe extern "C" fn(*mut u64, *const u64, *const u64),
    pub(crate) mul_p_fn: unsafe extern "C" fn(*mut u64, *const u64, *const u64),
    pub(crate) neg_p_fn: unsafe extern "C" fn(*mut u64, *const u64),
    pub(crate) inv_p_fn: unsafe extern "C" fn(*mut u64, *const u64),
    pub(crate) mod_n_fn: unsafe extern "C" fn(*mut u64, u64, *const u64),
    pub(crate) madd_n_fn: unsafe extern "C" fn(*mut u64, *const u64, *const u64, *const u64),
    pub(crate) decode_fn: unsafe extern "C" fn(*mut u64, *const u8) -> u64,
    pub(crate) encode_fn: unsafe extern "C" fn(*mut u8, *const u64),
    pub(crate) scalarmulbase_fn: fn(&mut [u64; 8], &[u64; 4]),
    pub(crate) scalarmulbase_proj_fn: Curve25519BaseProjFn,
    pub(crate) comb4x4_mul_ct_fn: Curve25519CombMulFn,
    pub(crate) epadd_fn: unsafe extern "C" fn(*mut u64, *const u64, *const u64),
    pub(crate) epdouble_fn: unsafe extern "C" fn(*mut u64, *const u64),
    pub(crate) pdouble_fn: unsafe extern "C" fn(*mut u64, *const u64),
    pub(crate) pepadd_fn: Option<unsafe extern "C" fn(*mut u64, *const u64, *const u64)>,
    pub(crate) epadd_niels_fn: Curve25519EpaddNielsFn,
    pub(crate) pepadd_niels_fn: Curve25519PepaddNielsFn,
    pub(crate) niels_select_ct_fn: Curve25519NielsSelectFn,
    pub(crate) s2n_base_table_fn: fn() -> &'static [u8],
    pub(crate) x25519_scalarmul_fn: fn(&mut [u8; 32], &[u8; 32], &[u8; 32]),
    pub(crate) x25519_scalarmul_x8_fn: Option<Curve25519X25519X8Fn>,
    pub(crate) ed25519_double_mul_fn: Option<Curve25519DoubleMulFn>,
    pub(crate) ed25519_decode_x8_fn: Option<Curve25519DecodeX8Fn>,
    pub(crate) ed25519_pippenger_win8_fn: Option<Curve25519PippengerWin8Fn>,
    pub(crate) verify_comb_double_mul_fn: Option<Curve25519VerifyCombDoubleFn>,
}

impl Curve25519Ops {
    #[inline]
    pub(crate) fn add_p(&self, z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4]) {
        // SAFETY: Fixed-size 4-limb arrays match s2n-bignum ABI; CPU caps verified.
        unsafe { (self.add_p_fn)(z.as_mut_ptr(), x.as_ptr(), y.as_ptr()) };
    }

    #[inline]
    pub(crate) fn sub_p(&self, z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4]) {
        // SAFETY: Fixed-size 4-limb arrays match s2n-bignum ABI; CPU caps verified.
        unsafe { (self.sub_p_fn)(z.as_mut_ptr(), x.as_ptr(), y.as_ptr()) };
    }

    #[inline]
    pub(crate) fn mul_p(&self, z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4]) {
        // SAFETY: Fixed-size 4-limb arrays match s2n-bignum ABI; CPU caps verified.
        unsafe { (self.mul_p_fn)(z.as_mut_ptr(), x.as_ptr(), y.as_ptr()) };
    }

    #[inline]
    pub(crate) fn neg_p(&self, z: &mut [u64; 4], x: &[u64; 4]) {
        // SAFETY: Fixed-size 4-limb arrays match s2n-bignum ABI; CPU caps verified.
        unsafe { (self.neg_p_fn)(z.as_mut_ptr(), x.as_ptr()) };
    }

    #[inline]
    pub(crate) fn inv_p(&self, z: &mut [u64; 4], x: &[u64; 4]) {
        // SAFETY: Fixed-size 4-limb arrays match s2n-bignum ABI; CPU caps verified.
        unsafe { (self.inv_p_fn)(z.as_mut_ptr(), x.as_ptr()) };
    }

    #[inline]
    pub(crate) fn mod_n(&self, z: &mut [u64; 4], x: &[u64]) {
        let len = u64::try_from(x.len()).expect("invariant: usize fits in u64");
        // SAFETY: `z` is 4 limbs and `x` holds `len` limbs; CPU caps verified.
        unsafe { (self.mod_n_fn)(z.as_mut_ptr(), len, x.as_ptr()) };
    }

    #[inline]
    pub(crate) fn madd_n(&self, z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4], c: &[u64; 4]) {
        // SAFETY: Fixed-size 4-limb arrays match s2n-bignum ABI; CPU caps verified.
        unsafe { (self.madd_n_fn)(z.as_mut_ptr(), x.as_ptr(), y.as_ptr(), c.as_ptr()) };
    }

    #[inline]
    pub(crate) fn madd_n_in_place(&self, z: &mut [u64; 4], x: &[u64; 4], y: &[u64; 4]) {
        let ptr = z.as_mut_ptr();
        // SAFETY: s2n-bignum `madd_n25519` supports aliasing `z == c`.
        unsafe { (self.madd_n_fn)(ptr, x.as_ptr(), y.as_ptr(), ptr) };
    }

    #[inline]
    #[must_use]
    pub(crate) fn decode(&self, z: &mut [u64; 8], c: &[u8; 32]) -> bool {
        // SAFETY: `z` is 8 limbs (affine X, Y), `c` is 32 bytes; returns 0 on valid point.
        unsafe { (self.decode_fn)(z.as_mut_ptr(), c.as_ptr()) == 0 }
    }

    #[inline]
    pub(crate) fn encode(&self, z: &mut [u8; 32], p: &[u64; 8]) {
        // SAFETY: `z` is 32 bytes, `p` is 8 limbs; CPU caps verified.
        unsafe { (self.encode_fn)(z.as_mut_ptr(), p.as_ptr()) };
    }

    #[inline]
    pub(crate) fn scalarmulbase(&self, res: &mut [u64; 8], scalar: &[u64; 4]) {
        (self.scalarmulbase_fn)(res, scalar);
    }

    #[inline]
    pub(crate) fn scalarmulbase_proj(&self, out_proj: &mut [u64; 12], scalar: &[u64; 4]) {
        (self.scalarmulbase_proj_fn)(out_proj, scalar, self);
    }

    #[inline]
    pub(crate) fn comb4x4_mul_ct(
        &self,
        out_proj: &mut [u64; 12],
        comb: &Ed25519Comb4x4,
        scalar: &[u64; 4],
    ) {
        (self.comb4x4_mul_ct_fn)(out_proj, comb, scalar, self);
    }

    #[inline]
    pub(crate) fn epadd(&self, p3: &mut [u64; 16], p1: &[u64; 16], p2: &[u64; 16]) {
        // SAFETY: Fixed-size 16-limb extended points; CPU caps verified.
        unsafe { (self.epadd_fn)(p3.as_mut_ptr(), p1.as_ptr(), p2.as_ptr()) };
    }

    #[inline]
    pub(crate) fn epadd_in_place(&self, p1: &mut [u64; 16], p2: &[u64; 16]) {
        let ptr = p1.as_mut_ptr();
        // SAFETY: s2n-bignum `epadd` supports `p3 == p1`.
        unsafe { (self.epadd_fn)(ptr, ptr, p2.as_ptr()) };
    }

    #[inline]
    pub(crate) fn epdouble(&self, p3: &mut [u64; 16], p1: &[u64; 16]) {
        // SAFETY: `p1` has 16 limbs (reads first 12); `p3` has 16 limbs.
        unsafe { (self.epdouble_fn)(p3.as_mut_ptr(), p1.as_ptr()) };
    }

    #[inline]
    pub(crate) fn epdouble_in_place(&self, p: &mut [u64; 16]) {
        let ptr = p.as_mut_ptr();
        // SAFETY: s2n-bignum `epdouble` supports in-place `p3 == p1`.
        unsafe { (self.epdouble_fn)(ptr, ptr) };
    }

    #[inline]
    pub(crate) fn pdouble_in_place(&self, p: &mut [u64; 12]) {
        let ptr = p.as_mut_ptr();
        // SAFETY: s2n-bignum `pdouble` supports in-place `p3 == p1`.
        unsafe { (self.pdouble_fn)(ptr, ptr) };
    }

    #[inline]
    pub(crate) fn pdouble_ext_in_place(&self, p: &mut [u64; 16]) {
        let ptr = p.as_mut_ptr();
        // SAFETY: `pdouble` reads/writes only the first 12 limbs `(X, Y, Z)`.
        unsafe { (self.pdouble_fn)(ptr, ptr) };
    }

    #[cfg(target_arch = "aarch64")]
    #[inline]
    pub(crate) fn pepadd(&self, p3: &mut [u64; 16], p1: &[u64; 16], p2: &[u64; 12]) {
        let f = self
            .pepadd_fn
            .expect("invariant: pepadd_fn required for this backend");
        // SAFETY: `p3` and `p1` are 16 limbs, `p2` is 12 limbs; CPU caps verified.
        unsafe { f(p3.as_mut_ptr(), p1.as_ptr(), p2.as_ptr()) };
    }

    #[inline]
    pub(crate) fn pepadd_in_place(&self, p1: &mut [u64; 16], p2: &[u64; 12]) {
        let f = self
            .pepadd_fn
            .expect("invariant: pepadd_fn required for this backend");
        let ptr = p1.as_mut_ptr();
        // SAFETY: s2n-bignum `pepadd` supports `p3 == p1`.
        unsafe { f(ptr, ptr, p2.as_ptr()) };
    }

    #[inline]
    pub(crate) fn epadd_niels_in_place(
        &self,
        p1: &mut [u64; 16],
        n2: &Ed25519Niels,
        sign: NielsSign,
    ) {
        (self.epadd_niels_fn)(p1, n2, sign, self);
    }

    #[inline]
    pub(crate) fn pepadd_niels(
        &self,
        p3: &mut [u64; 12],
        p1: &[u64; 16],
        n2: &Ed25519Niels,
        sign: NielsSign,
    ) {
        (self.pepadd_niels_fn)(p3, p1, n2, sign, self);
    }

    #[inline]
    pub(crate) fn pepadd_niels_ext_in_place(
        &self,
        p1: &mut [u64; 16],
        n2: &Ed25519Niels,
        sign: NielsSign,
    ) {
        let mut out = [0u64; 12];
        (self.pepadd_niels_fn)(&mut out, p1, n2, sign, self);
        p1[..12].copy_from_slice(&out);
    }

    #[inline]
    pub(crate) fn niels_select_ct(
        &self,
        out: &mut Ed25519Niels,
        tbl: &[u8],
        idx: u32,
        neg: u32,
        scratch: &mut [u64; 4],
    ) {
        assert!(tbl.len() >= 8 * core::mem::size_of::<Ed25519Niels>());
        (self.niels_select_ct_fn)(out, tbl, idx, neg, scratch);
    }

    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn niels_select_ct_entries(
        &self,
        out: &mut Ed25519Niels,
        tbl: &[Ed25519Niels; 8],
        idx: u32,
        neg: u32,
        scratch: &mut [u64; 4],
    ) {
        // SAFETY: `Ed25519Niels` is `#[repr(C)]` with zero padding (96 B), so `[Ed25519Niels; 8]` is 768 initialized bytes.
        let bytes = unsafe { core::slice::from_raw_parts(tbl.as_ptr().cast::<u8>(), 8 * 96) };
        (self.niels_select_ct_fn)(out, bytes, idx, neg, scratch);
    }

    #[inline]
    #[must_use]
    pub(crate) fn s2n_base_table(&self) -> &'static [u8] {
        (self.s2n_base_table_fn)()
    }

    #[inline]
    pub(crate) fn x25519_scalarmul(&self, out: &mut [u8; 32], sk: &[u8; 32], point: &[u8; 32]) {
        (self.x25519_scalarmul_fn)(out, sk, point);
    }
}
