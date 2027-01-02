// Inline asm for value barriers, DSE-proof zeroize, Valgrind ctgrind requests, and speculation barriers.
#![allow(unsafe_code)]

use core::fmt;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::arch::DitGuard;

#[inline(always)]
#[must_use]
pub fn value_barrier_u8(x: u8) -> u8 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut v = x;
        // SAFETY: Empty inline asm obscures `v` from LLVM; emits no instructions and touches no memory.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg_byte) v,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        v
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut v = u32::from(x);
        // SAFETY: Empty inline asm obscures `v` from LLVM; emits no instructions and touches no memory.
        unsafe {
            core::arch::asm!(
                "/* {0:w} */",
                inout(reg) v,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        v as u8
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        core::hint::black_box(x)
    }
}

#[inline(always)]
#[must_use]
pub fn value_barrier_u64(mut x: u64) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        // SAFETY: Empty inline asm merely obscures `x` from LLVM's optimizer; emits zero instructions.
        unsafe {
            core::arch::asm!(
                "/* {0} */",
                inout(reg) x,
                options(pure, nomem, nostack, preserves_flags)
            );
        }
        x
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        x = core::hint::black_box(x);
        x
    }
}

#[inline(always)]
#[must_use]
pub fn bit_to_mask_u64(bit: u64) -> u64 {
    value_barrier_u64(0u64.wrapping_sub(bit & 1))
}

#[inline(always)]
#[must_use]
pub fn select_u64(mask: u64, a: u64, b: u64) -> u64 {
    b ^ (mask & (a ^ b))
}

#[inline(always)]
#[must_use]
pub(crate) fn nonzero_mask_u64(x: u64) -> u64 {
    let v = value_barrier_u64(x);
    let bit = (v | v.wrapping_neg()) >> 63;
    bit_to_mask_u64(bit)
}

#[inline(always)]
#[must_use]
pub(crate) fn lt_mask_u64(a: u64, b: u64) -> u64 {
    let va = value_barrier_u64(a);
    let vb = value_barrier_u64(b);
    let bit = (va ^ ((va ^ vb) | (va.wrapping_sub(vb) ^ vb))) >> 63;
    bit_to_mask_u64(bit)
}

/// Assumes caller already entered `DitGuard`.
#[inline]
pub(crate) fn ct_select_bytes_inner(out: &mut [u8], mask: u64, a: &[u8], b: &[u8]) {
    assert_eq!(out.len(), a.len(), "ct_select_bytes length mismatch");
    assert_eq!(out.len(), b.len(), "ct_select_bytes length mismatch");
    if out.is_empty() {
        return;
    }
    let m = value_barrier_u8((value_barrier_u64(mask) & 0xff) as u8);
    for i in 0..out.len() {
        out[i] = b[i] ^ (m & (a[i] ^ b[i]));
    }
}

#[inline]
pub fn ct_select_bytes(out: &mut [u8], mask: u64, a: &[u8], b: &[u8]) {
    let _dit = DitGuard::enter();
    ct_select_bytes_inner(out, mask, a, b);
}

#[inline]
pub fn ct_cswap_bytes(mask: u64, a: &mut [u8], b: &mut [u8]) {
    assert_eq!(a.len(), b.len(), "ct_cswap_bytes length mismatch");
    if a.is_empty() {
        return;
    }
    let _dit = DitGuard::enter();
    let m = value_barrier_u8((value_barrier_u64(mask) & 0xff) as u8);
    for i in 0..a.len() {
        let delta = m & (a[i] ^ b[i]);
        a[i] ^= delta;
        b[i] ^= delta;
    }
}

#[inline]
pub fn zeroize(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let ptr = buf.as_mut_ptr();
        // SAFETY: `ptr` is valid for `buf.len()` writable bytes; the asm block has an implicit
        // memory clobber (no `nomem`/`readonly`), preventing LLVM DSE from eliminating `write_bytes`.
        unsafe {
            ptr::write_bytes(ptr, 0, buf.len());
            core::arch::asm!(
                "/* zeroize {0} */",
                in(reg) ptr,
                options(nostack, preserves_flags)
            );
        }
        compiler_fence(Ordering::SeqCst);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        for slot in buf.iter_mut() {
            // SAFETY: `slot` is a valid, aligned, uniquely borrowed `&mut u8`.
            unsafe {
                ptr::write_volatile(slot, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

#[inline]
pub(crate) fn zeroize_words<T: Copy + Default>(words: &mut [T]) {
    if words.is_empty() {
        return;
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        words.fill(T::default());
        let ptr = words.as_mut_ptr().cast::<u8>();
        // SAFETY: `words.fill(T::default())` wrote valid default values; the asm memory clobber
        // (no `nomem`/`readonly`) prevents LLVM DSE from eliminating the fill.
        unsafe {
            core::arch::asm!(
                "/* zeroize_words {0} */",
                in(reg) ptr,
                options(nostack, preserves_flags)
            );
        }
        compiler_fence(Ordering::SeqCst);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let zero = T::default();
        for slot in words.iter_mut() {
            // SAFETY: `slot` is a valid, aligned, uniquely borrowed `&mut T`.
            unsafe {
                ptr::write_volatile(slot, zero);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Prefer [`SecretBuf::zeroed`] + in-place writes over moving `[u8; N]` by value,
/// which can leave a pre-move stack copy.
#[repr(transparent)]
pub struct SecretBuf<const N: usize>([u8; N]);

impl<const N: usize> SecretBuf<N> {
    #[inline]
    #[must_use]
    pub const fn zeroed() -> Self {
        Self([0u8; N])
    }

    #[inline]
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    #[inline]
    #[must_use]
    pub fn from_slice(src: &[u8]) -> Self {
        let mut buf = Self::zeroed();
        buf.0.copy_from_slice(src);
        buf
    }

    #[inline]
    #[must_use]
    pub const fn as_array(&self) -> &[u8; N] {
        &self.0
    }

    #[inline]
    #[must_use]
    pub fn as_array_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    #[inline]
    pub fn wipe(&mut self) {
        zeroize(&mut self.0);
    }
}

impl<const N: usize> Default for SecretBuf<N> {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}

impl<const N: usize> From<[u8; N]> for SecretBuf<N> {
    #[inline]
    fn from(bytes: [u8; N]) -> Self {
        Self::new(bytes)
    }
}

impl<const N: usize> Deref for SecretBuf<N> {
    type Target = [u8; N];

    #[inline]
    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> DerefMut for SecretBuf<N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> AsRef<[u8]> for SecretBuf<N> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsMut<[u8]> for SecretBuf<N> {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> fmt::Debug for SecretBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBuf([REDACTED])")
    }
}

impl<const N: usize> Drop for SecretBuf<N> {
    #[inline]
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

pub(crate) struct WipeOnErr<'a> {
    buf: &'a mut [u8],
    committed: bool,
}

impl<'a> WipeOnErr<'a> {
    #[inline]
    #[must_use]
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            committed: false,
        }
    }

    #[inline]
    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl fmt::Debug for WipeOnErr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WipeOnErr([REDACTED])")
    }
}

impl Deref for WipeOnErr<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.buf
    }
}

impl DerefMut for WipeOnErr<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.buf
    }
}

impl Drop for WipeOnErr<'_> {
    #[inline]
    fn drop(&mut self) {
        if !self.committed {
            zeroize(self.buf);
        }
    }
}

#[inline]
#[must_use]
pub(crate) fn ct_diff_bytes(a: &[u8], b: &[u8]) -> u64 {
    debug_assert_eq!(a.len(), b.len());
    let mut diff = 0u64;
    let mut left = a.len();
    while left >= 8 {
        left -= 8;
        let wa = crate::load_le64(&a[left..]);
        let wb = crate::load_le64(&b[left..]);
        diff |= value_barrier_u64(wa ^ wb);
    }
    while left > 0 {
        left -= 1;
        diff |= u64::from(value_barrier_u8(a[left] ^ b[left]));
    }
    diff
}

/// Assumes caller already entered `DitGuard`.
#[inline]
#[must_use]
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    let diff = ct_diff_bytes(a, b);
    (nonzero_mask_u64(diff) & 1) == 0
}

/// Places a speculation barrier on the success path so speculative execution cannot
/// proceed into plaintext release past a failed tag check.
#[inline]
#[must_use]
pub(crate) fn verify_tag_eq(expected: &[u8], provided: &[u8]) -> bool {
    let ok = declassify_bool(ct_eq(expected, provided));
    if ok {
        speculation_barrier();
    }
    ok
}

/// Returns `false` on length mismatch or empty slices.
#[inline]
#[must_use]
pub fn ct_cmp(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    let _dit = DitGuard::enter();
    let eq = ct_eq(a, b);
    speculation_barrier();
    eq
}

#[cfg(all(feature = "ctgrind", target_arch = "x86_64"))]
#[inline]
fn valgrind_request(args: [usize; 6], default: usize) -> usize {
    let mut res = default;
    // SAFETY: Valgrind x86-64 client-request NOP sequence; pure no-op outside Valgrind.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") res,
            options(nostack)
        );
    }
    res
}

#[cfg(all(feature = "ctgrind", target_arch = "aarch64"))]
#[inline]
fn valgrind_request(args: [usize; 6], default: usize) -> usize {
    let mut res = default;
    // SAFETY: Official Valgrind AArch64 client-request NOP sequence (`ror` + `orr x10, x10, x10`).
    unsafe {
        core::arch::asm!(
            "ror x12, x12, #3",
            "ror x12, x12, #13",
            "ror x12, x12, #51",
            "ror x12, x12, #61",
            "orr x10, x10, x10",
            in("x4") args.as_ptr(),
            inout("x3") res,
            options(nostack)
        );
    }
    res
}

#[cfg(feature = "ctgrind")]
#[inline]
#[must_use]
pub fn ctgrind_running() -> bool {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        valgrind_request([0x1001, 0, 0, 0, 0, 0], 0) != 0
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

#[cfg(feature = "ctgrind")]
#[inline]
pub fn ctgrind_taint(buf: &[u8]) {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if !buf.is_empty() {
        const VG_MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
        let _ = valgrind_request(
            [
                VG_MAKE_MEM_UNDEFINED,
                buf.as_ptr().addr(),
                buf.len(),
                0,
                0,
                0,
            ],
            0,
        );
    }
}

#[inline]
pub fn ctgrind_declassify(buf: &[u8]) {
    #[cfg(all(
        feature = "ctgrind",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if !buf.is_empty() {
        const VG_MAKE_MEM_DEFINED: usize = 0x4d43_0002;
        let _ = valgrind_request(
            [VG_MAKE_MEM_DEFINED, buf.as_ptr().addr(), buf.len(), 0, 0, 0],
            0,
        );
    }
    #[cfg(not(all(
        feature = "ctgrind",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    let _ = buf;
}

#[inline]
pub(crate) fn declassify_slice<T>(slice: &[T]) {
    #[cfg(all(
        feature = "ctgrind",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let nbytes = core::mem::size_of_val(slice);
        if nbytes > 0 {
            const VG_MAKE_MEM_DEFINED: usize = 0x4d43_0002;
            let _ = valgrind_request(
                [VG_MAKE_MEM_DEFINED, slice.as_ptr().addr(), nbytes, 0, 0, 0],
                0,
            );
        }
    }
    #[cfg(not(all(
        feature = "ctgrind",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    let _ = slice;
}

#[inline(always)]
#[must_use]
pub(crate) fn declassify_bool(v: bool) -> bool {
    #[cfg(all(
        feature = "ctgrind",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let byte = u8::from(v);
        ctgrind_declassify(core::slice::from_ref(&byte));
        byte != 0
    }
    #[cfg(not(all(
        feature = "ctgrind",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        v
    }
}

#[inline(always)]
#[must_use]
pub(crate) fn declassify_u8(v: u8) -> u8 {
    #[cfg(all(
        feature = "ctgrind",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        ctgrind_declassify(core::slice::from_ref(&v));
        v
    }
    #[cfg(not(all(
        feature = "ctgrind",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        v
    }
}

#[inline]
pub fn speculation_barrier() {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `lfence` is baseline SSE2 on all x86-64 CPUs.
        unsafe {
            core::arch::asm!("lfence", options(nostack, preserves_flags));
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if (crate::cpu::caps_fast() & crate::cpu::CpuCaps::ARM64_SB) != 0 {
            // Raw encoding of ARMv8.5 `sb` so baseline armv8-a targets assemble cleanly.
            // SAFETY: `CpuCaps::ARM64_SB` verified FEAT_SB is supported on this CPU.
            unsafe {
                core::arch::asm!(".inst 0xd50330ff", options(nostack, preserves_flags));
            }
        } else {
            // SAFETY: `dsb sy; isb` is architectural on all ARMv8-A CPUs.
            unsafe {
                core::arch::asm!("dsb sy", "isb", options(nostack, preserves_flags));
            }
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        compiler_fence(Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use core::mem::ManuallyDrop;

    use super::*;

    #[test]
    fn ct_masks_and_u64_edge_values() {
        assert_eq!(bit_to_mask_u64(0), 0);
        assert_eq!(bit_to_mask_u64(1), u64::MAX);
        assert_eq!(bit_to_mask_u64(2), 0);
        assert_eq!(bit_to_mask_u64(u64::MAX), u64::MAX);

        assert_eq!(nonzero_mask_u64(0), 0);
        assert_eq!(nonzero_mask_u64(1), u64::MAX);
        assert_eq!(nonzero_mask_u64(1u64 << 63), u64::MAX);
        assert_eq!(nonzero_mask_u64(u64::MAX), u64::MAX);

        let vals = [
            0u64,
            1,
            2,
            0x7fff_ffff,
            0x8000_0000,
            i64::MAX as u64,
            1u64 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &a in &vals {
            for &b in &vals {
                assert_eq!(lt_mask_u64(a, b), if a < b { u64::MAX } else { 0 });
                assert_eq!(select_u64(u64::MAX, a, b), a);
                assert_eq!(select_u64(0, a, b), b);
            }
        }
    }

    #[test]
    fn ct_eq_cmp_verify_tag_and_byte_ops() {
        assert!(!ct_eq(&[], &[]));
        assert!(!ct_cmp(&[], &[]));
        assert!(!verify_tag_eq(&[], &[]));
        assert!(!ct_eq(&[1, 2], &[1, 2, 3]));
        assert!(!verify_tag_eq(&[1, 2], &[1, 2, 3]));

        for len in [1usize, 7, 8, 9, 15, 16, 31, 32, 64] {
            let a: std::vec::Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(13).wrapping_add(5))
                .collect();
            let mut b = a.clone();
            assert!(ct_eq(&a, &b));
            assert!(ct_cmp(&a, &b));
            assert!(verify_tag_eq(&a, &b));

            for pos in 0..len {
                b[pos] ^= 0x80;
                assert!(!ct_eq(&a, &b));
                assert!(!ct_cmp(&a, &b));
                assert!(!verify_tag_eq(&a, &b));
                b[pos] ^= 0x80;
            }

            let other: std::vec::Vec<u8> = (0..len).map(|i| 0xffu8.wrapping_sub(i as u8)).collect();
            let mut out = std::vec![0u8; len];
            ct_select_bytes(&mut out, u64::MAX, &a, &other);
            assert_eq!(out, a);
            ct_select_bytes(&mut out, 0, &a, &other);
            assert_eq!(out, other);

            let mut x = a.clone();
            let mut y = other.clone();
            ct_cswap_bytes(0, &mut x, &mut y);
            assert_eq!(
                (x.as_slice(), y.as_slice()),
                (a.as_slice(), other.as_slice())
            );
            ct_cswap_bytes(u64::MAX, &mut x, &mut y);
            assert_eq!(
                (x.as_slice(), y.as_slice()),
                (other.as_slice(), a.as_slice())
            );
        }

        let mut empty_b = [];
        zeroize(&mut empty_b);
        let mut words = [0x1122_3344_5566_7788u64; 4];
        zeroize_words(&mut words);
        assert_eq!(words, [0u64; 4]);
        let mut empty_w: [u32; 0] = [];
        zeroize_words(&mut empty_w);
        speculation_barrier();
    }

    #[test]
    fn secret_buf_words_and_wipe_on_err_redact_and_wipe_on_drop() {
        let mut buf = SecretBuf::<32>::zeroed();
        buf.copy_from_slice(&[0xa5u8; 32]);
        assert_eq!(std::format!("{buf:?}"), "SecretBuf([REDACTED])");
        assert_eq!(buf.as_array(), &[0xa5u8; 32]);
        buf.wipe();
        assert_eq!(buf.as_array(), &[0u8; 32]);

        // Verify `SecretBuf::drop` physically zeroes its backing bytes without moving by value.
        let mut raw_buf = ManuallyDrop::new(SecretBuf::<16>::from_slice(&[0x5au8; 16]));
        assert_eq!(raw_buf.as_array(), &[0x5au8; 16]);
        // SAFETY: `raw_buf` is owned `#[repr(transparent)]` stack storage; dropping once and
        // reading bytes via `read_volatile` is valid because `[u8; 16]` accepts all bit patterns.
        unsafe {
            ManuallyDrop::drop(&mut raw_buf);
            let base = ptr::from_ref(&raw_buf).cast::<u8>();
            for i in 0..16 {
                assert_eq!(ptr::read_volatile(base.add(i)), 0);
            }
        }

        let mut out = [0x77u8; 16];
        {
            let mut g = WipeOnErr::new(&mut out);
            assert_eq!(std::format!("{g:?}"), "WipeOnErr([REDACTED])");
            g[0] = 0x11;
        }
        assert_eq!(out, [0u8; 16]);

        let mut out2 = [0x77u8; 16];
        {
            let mut g = WipeOnErr::new(&mut out2);
            g[0] = 0x22;
            g.commit();
        }
        assert_eq!(out2[0], 0x22);
    }
}
