// Raw pointer casting to hand out aligned typed scratch slices from an initialized `&mut [u8]` buffer.
#![allow(unsafe_code)]

use core::fmt;
use core::mem::{align_of, size_of};
use core::slice;

use crate::ct::zeroize;
use crate::error::Error;

/// # Safety
/// Every bit pattern of `size_of::<Self>()` initialized bytes must be a valid `Self`
/// with no interior mutability. Tail or interior padding is allowed because values
/// are never read back as raw bytes through this trait.
pub(crate) unsafe trait AnyBitPattern: Copy + 'static {}

// SAFETY: Every bit pattern is valid for primitive integers and arrays thereof.
unsafe impl AnyBitPattern for u8 {}
// SAFETY: Every bit pattern is valid for `i8`.
unsafe impl AnyBitPattern for i8 {}
// SAFETY: Every bit pattern is valid for `u16`.
unsafe impl AnyBitPattern for u16 {}
// SAFETY: Every bit pattern is valid for `i16`.
unsafe impl AnyBitPattern for i16 {}
// SAFETY: Every bit pattern is valid for `u32`.
unsafe impl AnyBitPattern for u32 {}
// SAFETY: Every bit pattern is valid for `i32`.
unsafe impl AnyBitPattern for i32 {}
// SAFETY: Every bit pattern is valid for `u64`.
unsafe impl AnyBitPattern for u64 {}
// SAFETY: Every bit pattern is valid for `usize`.
unsafe impl AnyBitPattern for usize {}
// SAFETY: Arrays of `AnyBitPattern` elements accept any bit pattern.
unsafe impl<T: AnyBitPattern, const N: usize> AnyBitPattern for [T; N] {}

/// Caller-supplied scratch buffer; secret scopes zeroize to their high-water mark on exit.
pub struct Workspace<'a> {
    buf: &'a mut [u8],
}

impl fmt::Debug for Workspace<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Workspace")
            .field("capacity", &self.buf.len())
            .finish()
    }
}

struct ArenaWipeGuard<'a> {
    buf: &'a mut [u8],
    high_water: usize,
}

impl Drop for ArenaWipeGuard<'_> {
    fn drop(&mut self) {
        if self.high_water > 0 {
            zeroize(&mut self.buf[..self.high_water]);
        }
    }
}

struct SubHwGuard<'a> {
    parent_hw: &'a mut usize,
    base_used: usize,
    sub_hw: usize,
}

impl Drop for SubHwGuard<'_> {
    fn drop(&mut self) {
        if self.sub_hw > 0 {
            let peak = self.base_used + self.sub_hw;
            if peak > *self.parent_hw {
                *self.parent_hw = peak;
            }
        }
    }
}

impl<'a> Workspace<'a> {
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf }
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub fn clear(&mut self) {
        zeroize(self.buf);
    }

    /// Runs `f` with a secret-classified arena that wipes to its high-water mark on any exit.
    pub(crate) fn secret_scope<R>(&mut self, f: impl FnOnce(&mut SecretArena<'_>) -> R) -> R {
        let mut guard = ArenaWipeGuard {
            buf: self.buf,
            high_water: 0,
        };
        let total = guard.buf.len();
        {
            let mut arena = SecretArena {
                inner: PublicArena {
                    rem: &mut guard.buf[..],
                    total,
                    high_water: &mut guard.high_water,
                },
            };
            f(&mut arena)
        }
    }

    /// Runs `f` with a public-only arena (no exit wipe); cannot be passed to secret helpers.
    pub(crate) fn public_scope<R>(&mut self, f: impl FnOnce(&mut PublicArena<'_>) -> R) -> R {
        let mut high_water = 0usize;
        let total = self.buf.len();
        let mut arena = PublicArena {
            rem: self.buf,
            total,
            high_water: &mut high_water,
        };
        f(&mut arena)
    }
}

/// Scratch bump arena for public-only data; cannot be promoted to [`SecretArena`].
pub(crate) struct PublicArena<'a> {
    rem: &'a mut [u8],
    total: usize,
    high_water: &'a mut usize,
}

impl<'a> PublicArena<'a> {
    #[must_use]
    pub(crate) fn remaining(&self) -> usize {
        self.rem.len()
    }

    pub(crate) fn sub_arena<R>(&mut self, f: impl FnOnce(&mut PublicArena<'_>) -> R) -> R {
        let sub_total = self.rem.len();
        let mut guard = SubHwGuard {
            parent_hw: self.high_water,
            base_used: self.total - sub_total,
            sub_hw: 0,
        };
        {
            let mut sub = PublicArena {
                rem: self.rem,
                total: sub_total,
                high_water: &mut guard.sub_hw,
            };
            f(&mut sub)
        }
    }

    pub(crate) fn alloc_aligned(
        &mut self,
        len: usize,
        align: usize,
    ) -> Result<&'a mut [u8], Error> {
        if !align.is_power_of_two() {
            return Err(Error::InvalidInput);
        }
        let base_addr = self.rem.as_ptr().addr();
        let aligned_addr = base_addr
            .checked_add(align - 1)
            .ok_or(Error::BufferTooSmall)?
            & !(align - 1);
        let pad = aligned_addr - base_addr;
        let end = pad.checked_add(len).ok_or(Error::BufferTooSmall)?;
        if end > self.rem.len() {
            return Err(Error::BufferTooSmall);
        }
        let cur = core::mem::take(&mut self.rem);
        let (taken, rest) = cur.split_at_mut(end);
        self.rem = rest;
        let used = self.total - self.rem.len();
        if used > *self.high_water {
            *self.high_water = used;
        }
        Ok(&mut taken[pad..end])
    }

    /// Allocates an aligned scratch slice over initialized backing bytes without clearing them.
    pub(crate) fn alloc_slice_scratch<T: AnyBitPattern>(
        &mut self,
        count: usize,
        min_align: usize,
    ) -> Result<&'a mut [T], Error> {
        let align = min_align.max(align_of::<T>());
        if size_of::<T>() == 0 && count > isize::MAX as usize {
            return Err(Error::BufferTooSmall);
        }
        let bytes = count
            .checked_mul(size_of::<T>())
            .ok_or(Error::BufferTooSmall)?;
        let raw = self.alloc_aligned(bytes, align)?;
        let ptr = raw.as_mut_ptr().cast::<T>();
        debug_assert!(ptr.addr().is_multiple_of(align_of::<T>()));
        // SAFETY: `raw` is uniquely borrowed, initialized, aligned to `T`, and `T: AnyBitPattern`
        // accepts any bit pattern; safe Rust cannot reinterpret `&mut [u8]` as `&mut [T]`.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    pub(crate) fn alloc_scratch<T: AnyBitPattern>(
        &mut self,
        min_align: usize,
    ) -> Result<&'a mut T, Error> {
        let slice = self.alloc_slice_scratch::<T>(1, min_align)?;
        slice.first_mut().ok_or(Error::BufferTooSmall)
    }

    pub(crate) fn alloc_slice_zeroed<T: AnyBitPattern>(
        &mut self,
        count: usize,
        min_align: usize,
    ) -> Result<&'a mut [T], Error> {
        let align = min_align.max(align_of::<T>());
        if size_of::<T>() == 0 && count > isize::MAX as usize {
            return Err(Error::BufferTooSmall);
        }
        let bytes = count
            .checked_mul(size_of::<T>())
            .ok_or(Error::BufferTooSmall)?;
        let raw = self.alloc_aligned(bytes, align)?;
        raw.fill(0);
        let ptr = raw.as_mut_ptr().cast::<T>();
        debug_assert!(ptr.addr().is_multiple_of(align_of::<T>()));
        // SAFETY: `raw` is uniquely borrowed, zeroed, aligned to `T`, and `T: AnyBitPattern`
        // makes all-zero valid; safe Rust cannot reinterpret `&mut [u8]` as `&mut [T]`.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, count) })
    }

    pub(crate) fn alloc_zeroed<T: AnyBitPattern>(
        &mut self,
        min_align: usize,
    ) -> Result<&'a mut T, Error> {
        let slice = self.alloc_slice_zeroed::<T>(1, min_align)?;
        slice.first_mut().ok_or(Error::BufferTooSmall)
    }
}

/// Scratch bump arena backed by an exit-wipe guard; required by all secret-handling helpers.
pub(crate) struct SecretArena<'a> {
    inner: PublicArena<'a>,
}

impl<'a> SecretArena<'a> {
    #[must_use]
    #[inline]
    pub(crate) fn remaining(&self) -> usize {
        self.inner.remaining()
    }

    /// Borrows this arena for a public-only helper while still tracking its allocations for exit wipe.
    #[inline]
    pub(crate) fn as_public(&mut self) -> &mut PublicArena<'a> {
        &mut self.inner
    }

    pub(crate) fn sub_arena<R>(&mut self, f: impl FnOnce(&mut SecretArena<'_>) -> R) -> R {
        let sub_total = self.inner.rem.len();
        let mut guard = SubHwGuard {
            parent_hw: self.inner.high_water,
            base_used: self.inner.total - sub_total,
            sub_hw: 0,
        };
        {
            let mut sub = SecretArena {
                inner: PublicArena {
                    rem: self.inner.rem,
                    total: sub_total,
                    high_water: &mut guard.sub_hw,
                },
            };
            f(&mut sub)
        }
    }

    #[inline]
    pub(crate) fn alloc_aligned(
        &mut self,
        len: usize,
        align: usize,
    ) -> Result<&'a mut [u8], Error> {
        self.inner.alloc_aligned(len, align)
    }

    #[inline]
    pub(crate) fn alloc_slice_scratch<T: AnyBitPattern>(
        &mut self,
        count: usize,
        min_align: usize,
    ) -> Result<&'a mut [T], Error> {
        self.inner.alloc_slice_scratch(count, min_align)
    }

    #[inline]
    pub(crate) fn alloc_scratch<T: AnyBitPattern>(
        &mut self,
        min_align: usize,
    ) -> Result<&'a mut T, Error> {
        self.inner.alloc_scratch(min_align)
    }

    #[inline]
    pub(crate) fn alloc_slice_zeroed<T: AnyBitPattern>(
        &mut self,
        count: usize,
        min_align: usize,
    ) -> Result<&'a mut [T], Error> {
        self.inner.alloc_slice_zeroed(count, min_align)
    }

    #[inline]
    pub(crate) fn alloc_zeroed<T: AnyBitPattern>(
        &mut self,
        min_align: usize,
    ) -> Result<&'a mut T, Error> {
        self.inner.alloc_zeroed(min_align)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_alignment_from_unaligned_base_and_high_water_wipe() {
        let mut backing = [0xccu8; 512];
        let used_peak;
        {
            let mut ws = Workspace::new(&mut backing[3..]);
            assert_eq!(ws.capacity(), 509);
            assert_eq!(ws.remaining(), 509);
            assert_eq!(std::format!("{ws:?}"), "Workspace { capacity: 509 }");

            used_peak = ws.secret_scope(|arena| {
                let p32 = arena.alloc_aligned(40, 32).unwrap();
                assert!(p32.as_ptr().addr().is_multiple_of(32));
                p32.fill(0xaa);

                let p64 = arena.as_public().alloc_aligned(128, 64).unwrap();
                assert!(p64.as_ptr().addr().is_multiple_of(64));
                p64.fill(0x55);

                509 - arena.remaining()
            });
        }
        assert!(backing[3..3 + used_peak].iter().all(|&b| b == 0));
        assert_eq!(backing[511], 0xcc);

        backing.fill(0x5a);
        let mut ws2 = Workspace::new(&mut backing);
        ws2.clear();
        assert!(backing.iter().all(|&b| b == 0));
    }

    #[test]
    fn workspace_public_scope_skips_exit_wipe() {
        let mut backing = [0x42u8; 256];
        {
            let mut ws = Workspace::new(&mut backing);
            ws.public_scope(|arena| {
                let s = arena.alloc_slice_scratch::<u64>(4, 64).unwrap();
                assert!(s.as_ptr().addr().is_multiple_of(64));
                s.fill(0x1122_3344_5566_7788);
            });
        }
        assert!(backing.contains(&0x88));
    }

    #[test]
    fn workspace_invalid_align_overflow_zero_size_and_capacity_bounds() {
        let mut backing = [0xa5u8; 192];
        let mut ws = Workspace::new(&mut backing);
        ws.secret_scope(|arena| {
            let start_rem = arena.remaining();
            assert_eq!(arena.alloc_aligned(16, 0), Err(Error::InvalidInput));
            assert_eq!(arena.alloc_aligned(16, 3), Err(Error::InvalidInput));
            assert_eq!(arena.alloc_aligned(16, 24), Err(Error::InvalidInput));
            assert_eq!(
                arena.alloc_aligned(usize::MAX, 64),
                Err(Error::BufferTooSmall)
            );
            assert_eq!(
                arena.alloc_aligned(1, 1usize << (usize::BITS - 1)),
                Err(Error::BufferTooSmall)
            );
            assert_eq!(
                arena.alloc_slice_zeroed::<u64>(usize::MAX, 8),
                Err(Error::BufferTooSmall)
            );
            assert_eq!(
                arena.alloc_slice_scratch::<u64>(usize::MAX, 8),
                Err(Error::BufferTooSmall)
            );
            assert_eq!(
                arena.alloc_aligned(start_rem + 1, 1),
                Err(Error::BufferTooSmall)
            );
            assert_eq!(arena.remaining(), start_rem);

            let empty = arena.alloc_aligned(0, 1).unwrap();
            assert!(empty.is_empty());

            let words = arena.alloc_slice_zeroed::<u64>(4, 64).unwrap();
            assert!(words.as_ptr().addr().is_multiple_of(64));
            assert_eq!(words, &[0u64; 4]);

            let arr = arena.alloc_zeroed::<[u32; 4]>(16).unwrap();
            assert!(core::ptr::from_mut(arr).addr().is_multiple_of(16));
            assert_eq!(arr, &[0u32; 4]);

            let rest = arena.remaining();
            let exact = arena.alloc_aligned(rest, 1).unwrap();
            assert_eq!(exact.len(), rest);
            assert_eq!(arena.remaining(), 0);
            assert_eq!(arena.alloc_aligned(1, 1), Err(Error::BufferTooSmall));
            assert!(arena.alloc_aligned(0, 1).unwrap().is_empty());
        });
    }

    #[test]
    fn workspace_sub_arena_checkpoint_and_unwind_wipe() {
        let mut backing = [0xeeu8; 320];
        {
            let mut ws = Workspace::new(&mut backing);
            ws.secret_scope(|arena| {
                let head = arena.alloc_aligned(32, 16).unwrap();
                head.fill(0x11);
                let after_head = arena.remaining();

                arena.sub_arena(|sub| {
                    let tmp = sub.alloc_aligned(128, 64).unwrap();
                    tmp.fill(0x22);
                    assert!(sub.remaining() < after_head);
                });
                assert_eq!(arena.remaining(), after_head);

                arena.sub_arena(|sub| {
                    let tmp2 = sub.as_public().alloc_aligned(64, 64).unwrap();
                    tmp2.fill(0x33);
                });
                assert_eq!(arena.remaining(), after_head);
            });
        }
        assert!(backing[..160].iter().all(|&b| b == 0));

        backing.fill(0xcc);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut ws = Workspace::new(&mut backing);
            ws.secret_scope(|arena| {
                let a = arena.alloc_aligned(32, 1).unwrap();
                a.fill(0xde);
                arena.sub_arena(|sub| {
                    let b = sub.alloc_aligned(64, 1).unwrap();
                    b.fill(0xde);
                    panic!("unwind check");
                });
            });
        }));
        assert!(res.is_err());
        assert!(backing[..96].iter().all(|&b| b == 0));
    }
}
