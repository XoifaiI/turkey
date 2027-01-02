mod os;
mod trampoline;

use core::any::Any;
use core::ffi::c_void;
use core::fmt;
use core::marker::PhantomData;
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use turkey::{Error, Workspace, zeroize};

use self::os::RawMapping;

pub const SECRET_ARENA_MIN_STACK: usize = 32_768;
pub const SECRET_ARENA_MAX_STACK: usize = 16 * 1024 * 1024;
pub const SELF_TEST_STACK_BYTES: usize = 512 * 1024;

const DEFAULT_ALIGN: usize = 64;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SealState {
    ReadWrite,
    ReadOnly,
    NoAccess,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaOptions {
    /// Also refuses `seal_noaccess` on Windows, where `PAGE_NOACCESS` unlocks pages.
    pub require_lock: bool,
    pub require_memfd_secret: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ArenaFlags(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallbackState {
    Idle,
    Active,
}

/// After `fork()`, the arena belongs exclusively to the parent: every call in the child
/// returns an error and [`Drop`] is safe.
pub struct SecretArena {
    map: RawMapping,
    used: usize,
    callback: CallbackState,
    // Keep `!Sync` while allowing `Send`.
    _not_sync: PhantomData<*mut u8>,
}

pub struct ArenaAlloc<'a> {
    arena: &'a mut SecretArena,
}

// SAFETY: `SecretArena` exclusively owns its virtual mapping; all mutating ops take `&mut self`
// and ownership checks are process-scoped, not thread-scoped.
#[allow(unsafe_code)]
unsafe impl Send for SecretArena {}

impl fmt::Debug for ArenaFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: &[(ArenaFlags, &str)] = &[
            (ArenaFlags::GUARDED, "GUARDED"),
            (ArenaFlags::MLOCKED, "MLOCKED"),
            (ArenaFlags::DONTDUMP, "DONTDUMP"),
            (ArenaFlags::WIPEONFORK, "WIPEONFORK"),
            (ArenaFlags::MEMFD_SECRET, "MEMFD_SECRET"),
            (ArenaFlags::DONTFORK, "DONTFORK"),
        ];
        f.write_str("ArenaFlags(")?;
        let mut first = true;
        for &(flag, name) in NAMES {
            if self.contains(flag) {
                if !first {
                    f.write_str(" | ")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        if first {
            f.write_str("0")?;
        }
        f.write_str(")")
    }
}

impl fmt::Debug for SecretArena {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretArena")
            .field("capacity", &self.capacity())
            .field("used", &self.used())
            .field("flags", &self.flags())
            .field("seal_state", &self.seal_state())
            .field("contents", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for ArenaAlloc<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaAlloc")
            .field("capacity", &self.capacity())
            .field("used", &self.used())
            .field("contents", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SecretArena {
    fn drop(&mut self) {
        if self.callback == CallbackState::Active {
            return;
        }
        os::release_arena(&mut self.map);
        self.used = 0;
    }
}

impl ArenaOptions {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            require_lock: false,
            require_memfd_secret: false,
        }
    }

    #[must_use]
    pub const fn with_require_lock(mut self, yes: bool) -> Self {
        self.require_lock = yes;
        self
    }

    #[must_use]
    pub const fn with_require_memfd_secret(mut self, yes: bool) -> Self {
        self.require_memfd_secret = yes;
        self
    }
}

impl ArenaFlags {
    pub const GUARDED: Self = Self(1 << 0);
    pub const MLOCKED: Self = Self(1 << 1);
    pub const DONTDUMP: Self = Self(1 << 2);
    pub const WIPEONFORK: Self = Self(1 << 3);
    pub const MEMFD_SECRET: Self = Self(1 << 4);
    // Bit 5 is reserved to match the C `TURKEY_ARENA_FLAG_*` bitmask.
    pub const DONTFORK: Self = Self(1 << 6);

    #[inline]
    pub(crate) const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    #[cfg(windows)]
    pub(crate) const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[inline]
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// Operates on whole OS pages: unlocking one buffer also unlocks other data on the same page.
pub fn mem_lock(buf: &mut [u8]) -> Result<(), Error> {
    os::mem_lock(buf)
}

pub fn mem_unlock_and_zero(buf: &mut [u8]) -> Result<(), Error> {
    if buf.is_empty() {
        return Err(Error::InvalidInput);
    }
    zeroize(buf);
    os::mem_unlock(buf)
}

impl SecretArena {
    pub fn new(min_bytes: usize, options: ArenaOptions) -> Result<Self, Error> {
        if min_bytes == 0 {
            return Err(Error::InvalidInput);
        }
        let map = os::alloc_guarded_arena(min_bytes, options)?;
        Ok(Self {
            map,
            used: 0,
            callback: CallbackState::Idle,
            _not_sync: PhantomData,
        })
    }

    #[inline]
    fn usable(&self) -> bool {
        !self.map.map_base.is_null() && os::is_owner(&self.map)
    }

    #[must_use]
    pub fn flags(&self) -> ArenaFlags {
        if self.usable() {
            self.map.flags
        } else {
            ArenaFlags::default()
        }
    }

    #[must_use]
    pub fn seal_state(&self) -> Option<SealState> {
        if self.usable() {
            Some(self.map.prot_state)
        } else {
            None
        }
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        if self.usable() {
            self.map.usable_len
        } else {
            0
        }
    }

    #[must_use]
    pub fn used(&self) -> usize {
        if self.usable() { self.used } else { 0 }
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.capacity().saturating_sub(self.used())
    }

    fn reserve(&mut self, bytes: usize, align: usize) -> Result<usize, Error> {
        if bytes == 0 || !self.usable() || self.map.prot_state != SealState::ReadWrite {
            return Err(Error::InvalidInput);
        }
        let eff_align = if align == 0 { DEFAULT_ALIGN } else { align };
        if !eff_align.is_power_of_two() || eff_align > self.map.page_size {
            return Err(Error::InvalidInput);
        }
        let mask = eff_align - 1;
        let off = self
            .used
            .checked_add(mask)
            .map(|v| v & !mask)
            .ok_or(Error::BufferTooSmall)?;
        if off > self.map.usable_len || bytes > self.map.usable_len - off {
            return Err(Error::BufferTooSmall);
        }
        self.used = off + bytes;
        Ok(off)
    }

    /// `align == 0` defaults to 64-byte alignment; otherwise must be a power of two `<= page_size`.
    pub fn alloc(&mut self, bytes: usize, align: usize) -> Result<&mut [u8], Error> {
        let off = self.reserve(bytes, align)?;
        let slice = self.map.usable_slice_mut(off, bytes)?;
        zeroize(slice);
        Ok(slice)
    }

    pub fn alloc_workspace(&mut self, cap_bytes: usize) -> Result<Workspace<'_>, Error> {
        let buf = self.alloc(cap_bytes, DEFAULT_ALIGN)?;
        Ok(Workspace::new(buf))
    }

    pub fn reset(&mut self) -> Result<(), Error> {
        if !self.usable()
            || self.map.prot_state != SealState::ReadWrite
            || self.callback != CallbackState::Idle
        {
            return Err(Error::InvalidInput);
        }
        if self.used > 0 {
            let slice = self.map.usable_slice_mut(0, self.used)?;
            zeroize(slice);
            self.used = 0;
        }
        Ok(())
    }

    /// On Windows, `PAGE_NOACCESS` unlocks pages; fails with [`Error::OsLockFailed`] if
    /// [`ArenaOptions::require_lock`] was set.
    pub fn seal_noaccess(&mut self) -> Result<(), Error> {
        if !self.usable() || self.callback != CallbackState::Idle {
            return Err(Error::InvalidInput);
        }
        os::apply_arena_prot(&mut self.map, SealState::NoAccess)
    }

    pub fn seal_readonly(&mut self) -> Result<(), Error> {
        if !self.usable() || self.callback != CallbackState::Idle {
            return Err(Error::InvalidInput);
        }
        os::apply_arena_prot(&mut self.map, SealState::ReadOnly)
    }

    pub fn unseal_readwrite(&mut self) -> Result<(), Error> {
        if !self.usable() || self.callback != CallbackState::Idle {
            return Err(Error::InvalidInput);
        }
        os::apply_arena_prot(&mut self.map, SealState::ReadWrite)
    }

    /// Runs `f` on a temporary guarded stack carved from this arena, wiping the stack and any
    /// allocations `f` made on return. Panics in `f` are caught on the secret stack, the caller's
    /// stack and OS thread bounds are restored, the secret stack is wiped, and only then is the
    /// panic resumed.
    pub fn call_on_stack<R, F>(&mut self, stack_bytes: usize, f: F) -> Result<R, Error>
    where
        F: FnOnce(&mut ArenaAlloc<'_>) -> R,
    {
        if !(SECRET_ARENA_MIN_STACK..=SECRET_ARENA_MAX_STACK).contains(&stack_bytes)
            || !self.usable()
            || self.map.prot_state != SealState::ReadWrite
            || self.callback != CallbackState::Idle
        {
            return Err(Error::InvalidInput);
        }

        let saved_used = self.used;
        let aligned_bytes = (stack_bytes + (DEFAULT_ALIGN - 1)) & !(DEFAULT_ALIGN - 1);
        let guard_size = self.map.guard_size;
        let guard_prot = os::stack_guard_prot();

        // Guard below the stack when prior allocations exist so overflows fault instead of corrupting them.
        let guard_off = if saved_used > 0 {
            Some(self.reserve(guard_size, self.map.page_size)?)
        } else {
            None
        };
        let stack_off = match self.reserve(aligned_bytes, DEFAULT_ALIGN) {
            Ok(off) => off,
            Err(e) => {
                self.used = saved_used;
                return Err(e);
            }
        };
        if let Some(g_off) = guard_off
            && let Err(e) = os::set_subrange_prot(&self.map, g_off, guard_size, guard_prot)
        {
            self.used = saved_used;
            return Err(e);
        }

        let (stack_bottom, stack_top) = match self.map.subrange_ptrs(stack_off, aligned_bytes) {
            Ok(ptrs) => ptrs,
            Err(e) => {
                if let Some(g_off) = guard_off
                    && os::set_subrange_prot(&self.map, g_off, guard_size, SealState::ReadWrite)
                        .is_err()
                {
                    self.map.prot_state = guard_prot;
                }
                self.used = saved_used;
                return Err(e);
            }
        };

        struct CallCtx<R, F> {
            arena: *mut SecretArena,
            func: Option<F>,
            result: Option<Result<R, Box<dyn Any + Send>>>,
        }

        extern "C" fn thunk<R, F>(raw: *mut c_void)
        where
            F: FnOnce(&mut ArenaAlloc<'_>) -> R,
        {
            // SAFETY: `raw` points to the live `CallCtx<R, F>` on the caller's suspended stack;
            // the C trampoline passes it as an opaque `*mut c_void`.
            #[allow(unsafe_code)]
            let ctx = unsafe { &mut *raw.cast::<CallCtx<R, F>>() };
            let Some(func) = ctx.func.take() else {
                return;
            };
            let res = catch_unwind(AssertUnwindSafe(|| {
                // SAFETY: `call_on_stack` holds `&mut SecretArena` and does not touch it until
                // `thunk` returns; reborrowing across the C trampoline requires unsafe.
                #[allow(unsafe_code)]
                let arena = unsafe { &mut *ctx.arena };
                let mut alloc = ArenaAlloc { arena };
                func(&mut alloc)
            }));
            ctx.result = Some(res);
        }

        self.callback = CallbackState::Active;
        let mut call_ctx = CallCtx {
            arena: ptr::from_mut(self),
            func: Some(f),
            result: None,
        };

        // SAFETY: `stack_bottom..stack_top` is committed RW guarded memory (`>= 32 KiB`),
        // `thunk` catches all panics, and `call_ctx` stays pinned on the caller's suspended stack;
        // switching the CPU stack pointer requires calling the assembly trampoline.
        #[allow(unsafe_code)]
        let switch_res = unsafe {
            trampoline::switch_and_call(
                stack_bottom,
                stack_top,
                thunk::<R, F>,
                ptr::from_mut(&mut call_ctx).cast::<c_void>(),
            )
        };
        self.callback = CallbackState::Idle;

        let mut post_err: Option<Error> = None;
        if self.usable() {
            if self.map.prot_state != SealState::ReadWrite
                && os::apply_arena_prot(&mut self.map, SealState::ReadWrite).is_err()
            {
                post_err = Some(Error::OsLockFailed);
            }
            if self.map.prot_state == SealState::ReadWrite {
                let wipe_end = self.used.max(stack_off + aligned_bytes);
                let wipe_len = wipe_end - stack_off;
                if let Ok(slice) = self.map.usable_slice_mut(stack_off, wipe_len) {
                    zeroize(slice);
                } else {
                    post_err = Some(Error::Internal);
                }
                self.used = saved_used;
            } else {
                post_err = Some(Error::OsLockFailed);
            }

            if let Some(g_off) = guard_off {
                if os::set_subrange_prot(&self.map, g_off, guard_size, SealState::ReadWrite)
                    .is_err()
                {
                    self.map.prot_state = guard_prot;
                    post_err = Some(Error::OsLockFailed);
                } else if os::relock_guard_after_stack(&mut self.map, g_off, guard_size).is_err() {
                    post_err = Some(Error::OsLockFailed);
                }
            }
        } else {
            post_err = Some(Error::InvalidInput);
        }

        switch_res?;
        match call_ctx.result {
            Some(Ok(val)) => {
                if let Some(err) = post_err {
                    return Err(err);
                }
                Ok(val)
            }
            Some(Err(panic_payload)) => resume_unwind(panic_payload),
            None => Err(Error::Internal),
        }
    }
}

impl ArenaAlloc<'_> {
    #[must_use]
    pub fn flags(&self) -> ArenaFlags {
        self.arena.flags()
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.arena.capacity()
    }

    #[must_use]
    pub fn used(&self) -> usize {
        self.arena.used()
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.arena.remaining()
    }

    pub fn alloc(&mut self, bytes: usize, align: usize) -> Result<&mut [u8], Error> {
        self.arena.alloc(bytes, align)
    }

    pub fn alloc_workspace(&mut self, cap_bytes: usize) -> Result<Workspace<'_>, Error> {
        self.arena.alloc_workspace(cap_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turkey::curve25519::Ed25519Signer;
    use turkey::self_test::{SELF_TEST_WS_BYTES, self_test_ws};

    fn assert_bytes(arena: &SecretArena, off: usize, len: usize, expected: u8) {
        let slice = arena.map.usable_slice_ro(off, len).unwrap();
        assert!(slice.iter().all(|&b| b == expected));
    }

    #[test]
    fn public_types_satisfy_thread_safety_contracts() {
        const fn assert_send<T: Send>() {}
        const fn assert_send_sync<T: Send + Sync>() {}

        assert_send::<SecretArena>();
        assert_send::<ArenaAlloc<'_>>();
        assert_send_sync::<ArenaOptions>();
        assert_send_sync::<ArenaFlags>();
        assert_send_sync::<SealState>();
    }

    #[test]
    fn mem_lock_and_unlock_zeroes_buffer() {
        let mut buf = [0xa5u8; 256];
        let lock_res = mem_lock(&mut buf);
        // Unprivileged containers may hit RLIMIT_MEMLOCK; unlock_and_zero must still wipe.
        if lock_res.is_ok() {
            mem_unlock_and_zero(&mut buf).unwrap();
        } else {
            assert_eq!(lock_res, Err(Error::OsLockFailed));
            let _ = mem_unlock_and_zero(&mut buf);
        }
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(mem_lock(&mut []), Err(Error::InvalidInput));
        assert_eq!(mem_unlock_and_zero(&mut []), Err(Error::InvalidInput));
    }

    #[test]
    fn arena_rejects_invalid_capacity_and_alignment() {
        assert_eq!(
            SecretArena::new(0, ArenaOptions::new()).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            SecretArena::new(usize::MAX, ArenaOptions::new()).unwrap_err(),
            Error::InvalidInput
        );

        let mut arena = SecretArena::new(8192, ArenaOptions::new()).unwrap();
        assert_eq!(arena.alloc(0, 64), Err(Error::InvalidInput));
        assert_eq!(arena.alloc(64, 3), Err(Error::InvalidInput));
        assert_eq!(arena.alloc(64, 48), Err(Error::InvalidInput));
        assert_eq!(arena.alloc(64, 1 << 24), Err(Error::InvalidInput));
        assert_eq!(arena.alloc_workspace(0).unwrap_err(), Error::InvalidInput);

        let p0 = arena.alloc(17, 0).unwrap();
        assert!(p0.as_ptr().addr().is_multiple_of(64));
        let p1 = arena.alloc(13, 0).unwrap();
        assert!(p1.as_ptr().addr().is_multiple_of(64));
        let p2 = arena.alloc(8, 8).unwrap();
        assert!(p2.as_ptr().addr().is_multiple_of(8));

        assert_eq!(arena.alloc(usize::MAX, 64), Err(Error::BufferTooSmall));
        let rem = arena.remaining();
        let tail = arena.alloc(rem, 1).unwrap();
        assert_eq!(tail.len(), rem);
        assert_eq!(arena.remaining(), 0);
        assert_eq!(arena.alloc(1, 1), Err(Error::BufferTooSmall));
    }

    #[test]
    fn arena_alloc_seal_reset_preserves_and_wipes_data() {
        let mut arena = SecretArena::new(16 * 1024, ArenaOptions::default()).unwrap();
        assert!(arena.flags().contains(ArenaFlags::GUARDED));
        assert_eq!(arena.seal_state(), Some(SealState::ReadWrite));
        assert!(arena.capacity() >= 16 * 1024);
        assert_eq!(arena.used(), 0);
        assert_eq!(arena.remaining(), arena.capacity());

        {
            let buf = arena.alloc(128, 64).unwrap();
            assert_eq!(buf.len(), 128);
            assert!(buf.iter().all(|&b| b == 0));
            buf.fill(0x5a);
        }
        assert!(arena.used() >= 128);

        arena.seal_readonly().unwrap();
        arena.seal_readonly().unwrap();
        assert_eq!(arena.seal_state(), Some(SealState::ReadOnly));
        assert_bytes(&arena, 0, 128, 0x5a);
        assert_eq!(arena.alloc(64, 64), Err(Error::InvalidInput));
        assert_eq!(arena.reset(), Err(Error::InvalidInput));
        assert_eq!(
            arena.call_on_stack(SECRET_ARENA_MIN_STACK, |_| ()),
            Err(Error::InvalidInput)
        );

        arena.seal_noaccess().unwrap();
        arena.seal_noaccess().unwrap();
        assert_eq!(arena.seal_state(), Some(SealState::NoAccess));
        assert_eq!(arena.alloc(64, 64), Err(Error::InvalidInput));

        arena.unseal_readwrite().unwrap();
        arena.unseal_readwrite().unwrap();
        assert_eq!(arena.seal_state(), Some(SealState::ReadWrite));
        assert_bytes(&arena, 0, 128, 0x5a);

        arena.reset().unwrap();
        assert_eq!(arena.used(), 0);
        assert_bytes(&arena, 0, 128, 0);

        // Dropping while sealed `NoAccess` must cleanly unseal, wipe, and release.
        arena.alloc(64, 64).unwrap().fill(0xcc);
        arena.seal_noaccess().unwrap();
        drop(arena);
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let mut arena = SecretArena::new(128 * 1024, ArenaOptions::new()).unwrap();
        let secret = b"SUPER_SECRET_KEY_MATERIAL_123456";
        let dst = arena.alloc(secret.len(), 64).unwrap();
        dst.copy_from_slice(secret);

        let rendered = format!("{arena:?}");
        assert!(rendered.contains("SecretArena"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("GUARDED"));
        assert!(!rendered.contains("SUPER_SECRET"));

        arena
            .call_on_stack(SECRET_ARENA_MIN_STACK, |alloc| {
                let inner = format!("{alloc:?}");
                assert!(inner.contains("ArenaAlloc"));
                assert!(inner.contains("[REDACTED]"));
                assert!(!inner.contains("SUPER_SECRET"));
            })
            .unwrap();
    }

    #[test]
    fn call_on_stack_runs_crypto_and_wipes_on_return() {
        let mut arena = SecretArena::new(1024 * 1024, ArenaOptions::default()).unwrap();

        {
            let earlier = arena.alloc(64, 64).unwrap();
            earlier.fill(0x3cu8);
        }
        let used_before = arena.used();
        let arena_lo = arena.map.usable_base.addr();
        let arena_hi = arena_lo + arena.capacity();

        let (sig, sp_in_arena) = arena
            .call_on_stack(SELF_TEST_STACK_BYTES, |alloc| {
                let mut probe = [0u8; 128];
                for (i, b) in probe.iter_mut().enumerate() {
                    *b = 0xa0u8.wrapping_add((i & 0x3f) as u8);
                }
                let sp_addr = core::hint::black_box(probe.as_ptr()).addr();
                let in_bounds = sp_addr >= arena_lo && sp_addr < arena_hi;

                let mut ws = alloc.alloc_workspace(SELF_TEST_WS_BYTES).unwrap();
                self_test_ws(&mut ws).unwrap();

                let seed = [0x42u8; 32];
                let signer = Ed25519Signer::new(&seed).unwrap();
                let sig = signer.sign_deterministic(b"secret-stack").unwrap();
                (sig, in_bounds)
            })
            .unwrap();

        assert!(sp_in_arena);
        assert_eq!(arena.used(), used_before);
        assert_ne!(sig, [0u8; 64]);

        assert_bytes(&arena, used_before, arena.capacity() - used_before, 0);
        assert_bytes(&arena, 0, 64, 0x3c);
    }

    #[test]
    fn call_on_stack_rejects_reentrancy_ops() {
        let mut arena = SecretArena::new(256 * 1024, ArenaOptions::new()).unwrap();
        arena.alloc(64, 64).unwrap().fill(0x5a);
        let used_before = arena.used();

        arena
            .call_on_stack(SECRET_ARENA_MIN_STACK, |alloc| {
                assert_eq!(alloc.arena.reset(), Err(Error::InvalidInput));
                assert_eq!(alloc.arena.seal_readonly(), Err(Error::InvalidInput));
                assert_eq!(alloc.arena.seal_noaccess(), Err(Error::InvalidInput));
                assert_eq!(alloc.arena.unseal_readwrite(), Err(Error::InvalidInput));
                assert_eq!(
                    alloc.arena.call_on_stack(SECRET_ARENA_MIN_STACK, |_| ()),
                    Err(Error::InvalidInput)
                );
            })
            .unwrap();

        assert_eq!(arena.used(), used_before);
        assert_bytes(&arena, 0, 64, 0x5a);
    }

    #[test]
    fn call_on_stack_catches_panic_wipes_and_resumes() {
        let mut arena = SecretArena::new(256 * 1024, ArenaOptions::default()).unwrap();
        arena.alloc(64, 64).unwrap().fill(0x4b);
        let used_before = arena.used();

        let res = catch_unwind(AssertUnwindSafe(|| {
            let _ = arena.call_on_stack(65_536, |alloc| {
                let scratch = alloc.alloc(2048, 64).unwrap();
                scratch.fill(0xde);
                panic!("intentional panic on secret stack");
            });
        }));
        assert!(res.is_err());
        assert_eq!(arena.used(), used_before);
        assert_eq!(arena.seal_state(), Some(SealState::ReadWrite));
        assert_bytes(&arena, 0, 64, 0x4b);
        let check = arena.alloc(65_536, 64).unwrap();
        assert!(check.iter().all(|&b| b == 0));
    }

    #[test]
    fn call_on_stack_rejects_invalid_stack_sizes() {
        let mut arena = SecretArena::new(64 * 1024, ArenaOptions::default()).unwrap();
        assert_eq!(arena.call_on_stack(4096, |_| ()), Err(Error::InvalidInput));
        assert_eq!(
            arena.call_on_stack(SECRET_ARENA_MAX_STACK + 4096, |_| ()),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            arena.call_on_stack(128 * 1024, |_| ()),
            Err(Error::BufferTooSmall)
        );

        // Prior allocation requires a >= 64 KiB guard below the stack, leaving no room in a 64 KiB arena.
        arena.alloc(64, 64).unwrap();
        let used_before = arena.used();
        assert_eq!(
            arena.call_on_stack(SECRET_ARENA_MIN_STACK, |_| ()),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(arena.used(), used_before);
    }

    #[cfg(windows)]
    #[test]
    fn windows_options_enforce_lock_and_reject_memfd_secret() {
        let req_memfd = ArenaOptions::new().with_require_memfd_secret(true);
        assert_eq!(
            SecretArena::new(4096, req_memfd).unwrap_err(),
            Error::OsLockFailed
        );
        let req_lock = ArenaOptions::new().with_require_lock(true);
        if let Ok(mut arena) = SecretArena::new(4096, req_lock) {
            assert!(arena.flags().contains(ArenaFlags::MLOCKED));
            assert_eq!(arena.seal_noaccess(), Err(Error::OsLockFailed));
            arena.seal_readonly().unwrap();
            assert!(arena.flags().contains(ArenaFlags::MLOCKED));
            arena.unseal_readwrite().unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_memfd_secret_policy_matches_capabilities() {
        let probe = SecretArena::new(8192, ArenaOptions::new()).unwrap();
        let flags = probe.flags();
        drop(probe);

        let req = ArenaOptions::new().with_require_memfd_secret(true);
        if flags.contains(ArenaFlags::MEMFD_SECRET) {
            assert!(flags.contains(ArenaFlags::MLOCKED));
            assert!(flags.contains(ArenaFlags::DONTDUMP));
            assert!(flags.contains(ArenaFlags::DONTFORK));
            assert!(!flags.contains(ArenaFlags::WIPEONFORK));

            let mut arena = SecretArena::new(4096, req).unwrap();
            assert!(arena.flags().contains(ArenaFlags::MEMFD_SECRET));
            arena.alloc(64, 64).unwrap().fill(0xcc);
            arena.seal_readonly().unwrap();
            assert_bytes(&arena, 0, 64, 0xcc);
            arena.seal_noaccess().unwrap();
            arena.unseal_readwrite().unwrap();
            assert_bytes(&arena, 0, 64, 0xcc);
        } else {
            assert_eq!(
                SecretArena::new(4096, req).unwrap_err(),
                Error::OsLockFailed
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn fork_child_cannot_use_parent_arena() {
        // Test-only POSIX fork/waitpid/mmap FFI requires unsafe.
        #[allow(unsafe_code)]
        unsafe extern "C" {
            fn fork() -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn mmap(
                addr: *mut c_void,
                length: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: i64,
            ) -> *mut c_void;
            fn _exit(status: i32) -> !;
        }

        const PROT_RW: i32 = 1 | 2;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const MAP_PRIV_ANON: i32 = 0x02 | 0x20;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const MAP_PRIV_ANON: i32 = 0x02 | 0x1000;
        const MAP_FAILED: *mut c_void = ptr::without_provenance_mut(usize::MAX);

        let mut arena = SecretArena::new(16 * 1024, ArenaOptions::default()).unwrap();
        arena.alloc(64, 64).unwrap().fill(0x77);

        // SAFETY: Test-only fork; child touches only `arena` and async-signal-safe `mmap`/`_exit`.
        #[allow(unsafe_code)]
        let pid = unsafe { fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let rejected = arena.capacity() == 0
                && arena.used() == 0
                && arena.remaining() == 0
                && arena.flags().is_empty()
                && arena.seal_state().is_none()
                && arena.alloc(64, 64).is_err()
                && arena.reset().is_err()
                && arena.seal_readonly().is_err()
                && arena.seal_noaccess().is_err()
                && arena.unseal_readwrite().is_err()
                && arena.call_on_stack(SECRET_ARENA_MIN_STACK, |_| ()).is_err();

            // Dropping the inherited arena must not clobber the child's own newer mappings.
            // SAFETY: Allocates one private anonymous RW page owned by the child.
            #[allow(unsafe_code)]
            let own = unsafe { mmap(ptr::null_mut(), 4096, PROT_RW, MAP_PRIV_ANON, -1, 0) };
            let own_ok = if own != MAP_FAILED && !own.is_null() {
                let byte = own.cast::<u8>();
                // SAFETY: `byte` points to our freshly mapped 4096-byte RW page.
                #[allow(unsafe_code)]
                unsafe {
                    ptr::write_volatile(byte, 0x3c);
                }
                drop(arena);
                // SAFETY: Child's own page must remain mapped and intact after `drop(arena)`.
                #[allow(unsafe_code)]
                unsafe {
                    ptr::read_volatile(byte) == 0x3c
                }
            } else {
                drop(arena);
                false
            };

            // SAFETY: `_exit` terminates the child immediately without running parent destructors.
            #[allow(unsafe_code)]
            unsafe {
                _exit(if rejected && own_ok { 0 } else { 1 });
            }
        } else {
            let mut status = 0i32;
            // SAFETY: `pid` is our child process and `status` is writable.
            #[allow(unsafe_code)]
            let waited = unsafe { waitpid(pid, &mut status, 0) };
            assert_eq!(waited, pid);
            assert_eq!(status, 0, "child failed fork isolation checks");
            assert!(arena.capacity() >= 16 * 1024);
            assert_bytes(&arena, 0, 64, 0x77);
            arena.reset().unwrap();
        }
    }
}
