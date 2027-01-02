// Raw POSIX mmap/mprotect/mlock/madvise/syscall FFI requires unsafe.
#![allow(unsafe_code)]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;

use turkey::Error;

use super::{MIN_GUARD_BYTES, RawMapping};
use crate::{ArenaFlags, ArenaOptions, SealState};

const PROT_NONE: i32 = 0;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MAP_SHARED: i32 = 0x01;
const MAP_PRIVATE: i32 = 0x02;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAP_ANONYMOUS: i32 = 0x20;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const MAP_ANONYMOUS: i32 = 0x1000;

const MAP_FAILED: *mut c_void = ptr::without_provenance_mut(usize::MAX);

#[cfg(any(target_os = "linux", target_os = "android"))]
const SC_PAGESIZE: i32 = 30;
#[cfg(target_os = "macos")]
const SC_PAGESIZE: i32 = 29;
#[cfg(target_os = "freebsd")]
const SC_PAGESIZE: i32 = 47;
#[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
const SC_PAGESIZE: i32 = 28;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
const SC_PAGESIZE: i32 = 30;

#[cfg(any(target_os = "linux", target_os = "android"))]
const MADV_DONTFORK: i32 = 10;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MADV_DONTDUMP: i32 = 16;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MADV_DODUMP: i32 = 17;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MADV_WIPEONFORK: i32 = 18;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const O_CLOEXEC: isize = 0x80000;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MREMAP_MAYMOVE: i32 = 1;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MREMAP_FIXED: i32 = 2;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const EINTR: i32 = 4;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const SYS_MEMFD_SECRET: isize = 447;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SYS_GETRANDOM: isize = 318;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const SYS_GETRANDOM: isize = 278;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const INHERIT_NONE: i32 = 2;

const FORK_ALIVE_SENTINEL: u64 = 0x5452_4b46_4f52_4b31;

static FORK_GEN: AtomicU64 = AtomicU64::new(1);
static ATFORK_ONCE: Once = Once::new();

unsafe extern "C" {
    fn sysconf(name: i32) -> isize;
    fn getpid() -> i32;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> i32;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn mlock(addr: *const c_void, len: usize) -> i32;
    fn munlock(addr: *const c_void, len: usize) -> i32;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn madvise(addr: *mut c_void, length: usize, advice: i32) -> i32;
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    fn minherit(addr: *mut c_void, len: usize, inherit: i32) -> i32;
    fn pthread_atfork(
        prepare: Option<extern "C" fn()>,
        parent: Option<extern "C" fn()>,
        child: Option<extern "C" fn()>,
    ) -> i32;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn syscall(num: isize, ...) -> isize;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn ftruncate(fd: i32, length: i64) -> i32;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn close(fd: i32) -> i32;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn mremap(
        old_addr: *mut c_void,
        old_size: usize,
        new_size: usize,
        flags: i32,
        ...
    ) -> *mut c_void;
}

extern "C" fn atfork_child() {
    FORK_GEN.fetch_add(1, Ordering::Relaxed);
}

fn ensure_atfork() {
    ATFORK_ONCE.call_once(|| {
        // SAFETY: `atfork_child` is async-signal-safe (only increments a lock-free atomic).
        unsafe {
            let _ = pthread_atfork(None, None, Some(atfork_child));
        }
    });
}

fn query_page_size() -> usize {
    // SAFETY: `sysconf` accepts a constant `_SC_PAGESIZE` selector with no pointer args.
    let ps = unsafe { sysconf(SC_PAGESIZE) };
    usize::try_from(ps).ok().filter(|&n| n > 0).unwrap_or(4096)
}

fn query_pid() -> u32 {
    // SAFETY: `getpid` is thread-safe and takes no pointer arguments.
    unsafe { getpid() }.cast_unsigned()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn madvise_aligned(buf: &mut [u8], advice: i32) {
    let page_size = query_page_size();
    if !page_size.is_power_of_two() {
        return;
    }
    let ptr = buf.as_mut_ptr();
    let addr = ptr.addr();
    let start = addr & !(page_size - 1);
    let offset = addr - start;
    let Some(total) = offset.checked_add(buf.len()) else {
        return;
    };
    let Some(aligned) = total
        .checked_add(page_size - 1)
        .map(|v| v & !(page_size - 1))
    else {
        return;
    };
    // SAFETY: `start` is page-aligned and covers `buf`; dump advice never alters memory contents.
    unsafe {
        let _ = madvise(ptr.with_addr(start).cast::<c_void>(), aligned, advice);
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
/// # Safety
/// `base..base + len` must be a valid writable `memfd_secret` mapping and `page_size > 0`.
unsafe fn memfd_secret_fault_in(base: *mut u8, len: usize, page_size: usize) -> bool {
    let mut off = 0usize;
    while off < len {
        loop {
            // SAFETY: `getrandom` writes 1 byte per page and returns `EFAULT` instead of `SIGBUS`
            // if `RLIMIT_MEMLOCK` is exceeded; `0usize` fills the full register width on aarch64.
            let nread = unsafe {
                syscall(
                    SYS_GETRANDOM,
                    base.add(off).cast::<c_void>(),
                    1usize,
                    0usize,
                )
            };
            if nread == 1 {
                break;
            }
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == EINTR {
                continue;
            }
            return false;
        }
        off += page_size;
    }
    true
}

pub(crate) fn mem_lock(buf: &mut [u8]) -> Result<(), Error> {
    if buf.is_empty() {
        return Err(Error::InvalidInput);
    }
    // SAFETY: `buf` is a valid non-empty slice for the duration of the syscall.
    if unsafe { mlock(buf.as_ptr().cast::<c_void>(), buf.len()) } != 0 {
        return Err(Error::OsLockFailed);
    }
    // Never set `MADV_WIPEONFORK` on arbitrary caller stack/heap pages.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    madvise_aligned(buf, MADV_DONTDUMP);
    Ok(())
}

pub(crate) fn mem_unlock(buf: &mut [u8]) -> Result<(), Error> {
    if buf.is_empty() {
        return Err(Error::InvalidInput);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    madvise_aligned(buf, MADV_DODUMP);
    // SAFETY: `buf` is a valid non-empty slice for the duration of the syscall.
    if unsafe { munlock(buf.as_ptr().cast::<c_void>(), buf.len()) } != 0 {
        return Err(Error::OsLockFailed);
    }
    Ok(())
}

/// # Safety
/// `base..base + len` must be a page-aligned mapped region owned by the arena.
pub(crate) unsafe fn set_page_prot(
    base: *mut u8,
    len: usize,
    state: SealState,
) -> Result<(), Error> {
    let prot = match state {
        SealState::ReadWrite => PROT_READ | PROT_WRITE,
        SealState::ReadOnly => PROT_READ,
        SealState::NoAccess => PROT_NONE,
    };
    // SAFETY: Caller guarantees `base..base + len` is a page-aligned region owned by the arena.
    if unsafe { mprotect(base.cast::<c_void>(), len, prot) } != 0 {
        return Err(Error::OsLockFailed);
    }
    Ok(())
}

pub(crate) fn apply_arena_prot(map: &mut RawMapping, new_state: SealState) -> Result<(), Error> {
    if map.prot_state == new_state {
        return Ok(());
    }
    // SAFETY: `usable_base..usable_base + usable_len` is page-aligned and owned by `map`.
    unsafe { set_page_prot(map.usable_base, map.usable_len, new_state)? };
    map.prot_state = new_state;
    Ok(())
}

pub(crate) fn relock_guard_after_stack(
    _map: &mut RawMapping,
    _guard_offset: usize,
    _guard_size: usize,
) -> Result<(), Error> {
    Ok(())
}

pub(crate) fn is_owner(map: &RawMapping) -> bool {
    if map.owner_pid != query_pid() {
        return false;
    }
    if map.fork_gen != FORK_GEN.load(Ordering::Relaxed) {
        return false;
    }
    if !map.fork_marker.is_null() {
        // SAFETY: `fork_marker` is a dedicated page-aligned RW page marked `MADV_WIPEONFORK`
        // (zeroed by the kernel on fork/clone even across PID namespaces).
        let sentinel = unsafe { ptr::read_volatile(map.fork_marker.cast::<u64>()) };
        if sentinel != FORK_ALIVE_SENTINEL {
            return false;
        }
    }
    true
}

pub(crate) fn alloc_guarded_arena(
    min_bytes: usize,
    options: ArenaOptions,
) -> Result<RawMapping, Error> {
    if min_bytes == 0 {
        return Err(Error::InvalidInput);
    }
    ensure_atfork();
    let fork_gen = FORK_GEN.load(Ordering::Relaxed);

    let page_size = query_page_size();
    if !page_size.is_power_of_two() {
        return Err(Error::Internal);
    }
    let guard_size = page_size.max(MIN_GUARD_BYTES);
    let usable_len = min_bytes
        .checked_add(page_size - 1)
        .map(|v| v & !(page_size - 1))
        .ok_or(Error::InvalidInput)?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let marker_size = page_size;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let marker_size = 0usize;

    let map_len = guard_size
        .checked_mul(2)
        .and_then(|g| g.checked_add(marker_size))
        .and_then(|t| t.checked_add(usable_len))
        .ok_or(Error::InvalidInput)?;
    if map_len > isize::MAX as usize {
        return Err(Error::InvalidInput);
    }

    // SAFETY: Reserve contiguous `[optional marker | guard | usable | guard]` with `PROT_NONE`.
    let raw = unsafe {
        mmap(
            ptr::null_mut(),
            map_len,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == MAP_FAILED || raw.is_null() {
        return Err(Error::OsLockFailed);
    }
    let map_base = raw.cast::<u8>();
    // SAFETY: `marker_size + guard_size < map_len <= isize::MAX` within the reserved mapping.
    let usable_base = unsafe { map_base.add(marker_size + guard_size) };
    let mut fork_marker = ptr::null_mut();
    let mut flags = ArenaFlags::GUARDED;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if marker_size > 0 {
        // SAFETY: `map_base..map_base + marker_size` is the dedicated page-aligned leading marker page.
        unsafe {
            if mprotect(
                map_base.cast::<c_void>(),
                marker_size,
                PROT_READ | PROT_WRITE,
            ) == 0
            {
                if madvise(map_base.cast::<c_void>(), marker_size, MADV_WIPEONFORK) == 0 {
                    let _ = madvise(map_base.cast::<c_void>(), marker_size, MADV_DONTDUMP);
                    ptr::write_volatile(map_base.cast::<u64>(), FORK_ALIVE_SENTINEL);
                    fork_marker = map_base;
                } else {
                    let _ = mprotect(map_base.cast::<c_void>(), marker_size, PROT_NONE);
                }
            }
        }
    }

    // Try Linux `memfd_secret` at a kernel-chosen address first so a refusal never
    // leaves an unmapped hole at `usable_base`, then atomically `mremap` into place.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        // SAFETY: `memfd_secret(O_CLOEXEC)` returns a new fd or `-1`.
        let fd = unsafe { syscall(SYS_MEMFD_SECRET, O_CLOEXEC) };
        if let Ok(fd_i32) = i32::try_from(fd)
            && fd_i32 >= 0
        {
            // SAFETY: `fd_i32` is an open `memfd_secret` descriptor.
            if let Ok(trunc_len) = i64::try_from(usable_len)
                && trunc_len > 0
                && unsafe { ftruncate(fd_i32, trunc_len) } == 0
            {
                // SAFETY: Map at a kernel-chosen address to verify allocation before moving.
                let mut sec = unsafe {
                    mmap(
                        ptr::null_mut(),
                        usable_len,
                        PROT_READ | PROT_WRITE,
                        MAP_SHARED,
                        fd_i32,
                        0,
                    )
                };
                if sec != MAP_FAILED && !sec.is_null() {
                    // SAFETY: `sec..sec + usable_len` is a freshly mapped writable `memfd_secret` region.
                    let ok =
                        unsafe { memfd_secret_fault_in(sec.cast::<u8>(), usable_len, page_size) };
                    // SAFETY: `sec` is a valid mapping; `mremap` atomically replaces `usable_base`.
                    if ok && unsafe { madvise(sec, usable_len, MADV_DONTFORK) } == 0 {
                        let moved = unsafe {
                            mremap(
                                sec,
                                usable_len,
                                usable_len,
                                MREMAP_MAYMOVE | MREMAP_FIXED,
                                usable_base.cast::<c_void>(),
                            )
                        };
                        if moved == usable_base.cast::<c_void>() {
                            flags = flags
                                .with(ArenaFlags::MEMFD_SECRET)
                                .with(ArenaFlags::MLOCKED)
                                .with(ArenaFlags::DONTFORK);
                            sec = MAP_FAILED;
                        }
                    }
                    if sec != MAP_FAILED {
                        // SAFETY: Release temporary mapping when falling back to anonymous pages.
                        unsafe {
                            let _ = munmap(sec, usable_len);
                        }
                    }
                }
            }
            // SAFETY: Close the temporary `memfd_secret` fd; the mapping keeps its pages alive.
            unsafe {
                let _ = close(fd_i32);
            }
        }
    }

    if !flags.contains(ArenaFlags::MEMFD_SECRET) {
        if options.require_memfd_secret {
            // SAFETY: Release the reserved region on failure.
            unsafe {
                let _ = munmap(map_base.cast::<c_void>(), map_len);
            }
            return Err(Error::OsLockFailed);
        }
        // SAFETY: `usable_base` is still our reserved anonymous `PROT_NONE` VMA.
        if unsafe {
            mprotect(
                usable_base.cast::<c_void>(),
                usable_len,
                PROT_READ | PROT_WRITE,
            )
        } != 0
        {
            // SAFETY: Release the reserved region on failure.
            unsafe {
                let _ = munmap(map_base.cast::<c_void>(), map_len);
            }
            return Err(Error::OsLockFailed);
        }
        // SAFETY: `usable_base..usable_base + usable_len` is mapped RW memory.
        if unsafe { mlock(usable_base.cast::<c_void>(), usable_len) } == 0 {
            flags = flags.with(ArenaFlags::MLOCKED);
        } else if options.require_lock {
            // SAFETY: Release the reserved region when mandatory lock fails.
            unsafe {
                let _ = munmap(map_base.cast::<c_void>(), map_len);
            }
            return Err(Error::OsLockFailed);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `usable_base..usable_base + usable_len` is page-aligned mapped memory.
        if unsafe { madvise(usable_base.cast::<c_void>(), usable_len, MADV_DONTDUMP) } == 0 {
            flags = flags.with(ArenaFlags::DONTDUMP);
        }
        if !flags.contains(ArenaFlags::MEMFD_SECRET) {
            // SAFETY: Anonymous private mapping supports `MADV_WIPEONFORK` or `MADV_DONTFORK`.
            if unsafe { madvise(usable_base.cast::<c_void>(), usable_len, MADV_WIPEONFORK) } == 0 {
                flags = flags.with(ArenaFlags::WIPEONFORK);
            } else if unsafe { madvise(usable_base.cast::<c_void>(), usable_len, MADV_DONTFORK) }
                == 0
            {
                flags = flags.with(ArenaFlags::DONTFORK);
            }
        }
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    if !flags.contains(ArenaFlags::MEMFD_SECRET) {
        // SAFETY: `usable_base..usable_base + usable_len` is page-aligned mapped memory.
        if unsafe { minherit(usable_base.cast::<c_void>(), usable_len, INHERIT_NONE) } == 0 {
            flags = flags.with(ArenaFlags::DONTFORK);
        }
    }

    // Zero pages (and wipe `memfd_secret_fault_in` probe bytes) so pages are resident before use.
    // SAFETY: `usable_base..usable_base + usable_len` is exclusively owned RW memory (`<= isize::MAX`).
    let usable_slice = unsafe { core::slice::from_raw_parts_mut(usable_base, usable_len) };
    turkey::zeroize(usable_slice);

    Ok(RawMapping {
        map_base,
        map_len,
        usable_base,
        usable_len,
        page_size,
        guard_size,
        fork_marker,
        fork_gen,
        owner_pid: query_pid(),
        flags,
        prot_state: SealState::ReadWrite,
    })
}

pub(crate) fn release_arena(map: &mut RawMapping) {
    if map.map_base.is_null() {
        return;
    }
    // In a forked child whose pages were dropped via `DONTFORK`/`MEMFD_SECRET`,
    // never touch or unmap addresses that may belong to the child's own mappings.
    let dropped_on_fork =
        map.flags.contains(ArenaFlags::DONTFORK) || map.flags.contains(ArenaFlags::MEMFD_SECRET);
    if dropped_on_fork && !is_owner(map) {
        map.map_base = ptr::null_mut();
        map.map_len = 0;
        map.usable_base = ptr::null_mut();
        map.usable_len = 0;
        map.fork_marker = ptr::null_mut();
        return;
    }

    if map.prot_state != SealState::ReadWrite {
        // Best-effort unseal during teardown; skip zeroize below if still inaccessible.
        let _ = apply_arena_prot(map, SealState::ReadWrite);
    }
    if map.prot_state == SealState::ReadWrite && !map.usable_base.is_null() && map.usable_len > 0 {
        // SAFETY: `usable_base..usable_base + usable_len` is exclusively owned RW memory.
        let slice = unsafe { core::slice::from_raw_parts_mut(map.usable_base, map.usable_len) };
        turkey::zeroize(slice);
    }
    if map.flags.contains(ArenaFlags::MLOCKED) && !map.flags.contains(ArenaFlags::MEMFD_SECRET) {
        // SAFETY: `usable_base..usable_base + usable_len` was locked with `mlock`.
        unsafe {
            let _ = munlock(map.usable_base.cast::<c_void>(), map.usable_len);
        }
    }
    // SAFETY: `map_base..map_base + map_len` was created by `mmap`.
    unsafe {
        let _ = munmap(map.map_base.cast::<c_void>(), map.map_len);
    }
    map.map_base = ptr::null_mut();
    map.map_len = 0;
    map.usable_base = ptr::null_mut();
    map.usable_len = 0;
    map.fork_marker = ptr::null_mut();
}
