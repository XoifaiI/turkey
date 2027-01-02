// Raw Win32 VirtualAlloc/VirtualProtect/VirtualLock FFI requires unsafe.
#![allow(unsafe_code)]

use core::ffi::c_void;
use core::ptr;

use turkey::Error;

use super::{MIN_GUARD_BYTES, RawMapping};
use crate::{ArenaFlags, ArenaOptions, SealState};

const MEM_COMMIT: u32 = 0x0000_1000;
const MEM_RESERVE: u32 = 0x0000_2000;
const MEM_RELEASE: u32 = 0x0000_8000;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;

#[repr(C)]
struct SystemInfo {
    _oem_id: u32,
    page_size: u32,
    _min_app_addr: *mut c_void,
    _max_app_addr: *mut c_void,
    _active_proc_mask: usize,
    _num_processors: u32,
    _processor_type: u32,
    _alloc_granularity: u32,
    _processor_level: u16,
    _processor_revision: u16,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemInfo(info: *mut SystemInfo);
    fn GetCurrentProcessId() -> u32;
    fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
    fn VirtualProtect(
        addr: *mut c_void,
        size: usize,
        new_protect: u32,
        old_protect: *mut u32,
    ) -> i32;
    fn VirtualLock(addr: *mut c_void, size: usize) -> i32;
    fn VirtualUnlock(addr: *mut c_void, size: usize) -> i32;
}

fn query_page_size() -> usize {
    let mut si = SystemInfo {
        _oem_id: 0,
        page_size: 0,
        _min_app_addr: ptr::null_mut(),
        _max_app_addr: ptr::null_mut(),
        _active_proc_mask: 0,
        _num_processors: 0,
        _processor_type: 0,
        _alloc_granularity: 0,
        _processor_level: 0,
        _processor_revision: 0,
    };
    // SAFETY: `si` is a properly sized, writable Win32 `SYSTEM_INFO` struct.
    unsafe { GetSystemInfo(&mut si) };
    usize::try_from(si.page_size)
        .ok()
        .filter(|&n| n > 0)
        .unwrap_or(4096)
}

fn query_pid() -> u32 {
    // SAFETY: `GetCurrentProcessId` is thread-safe and takes no pointer arguments.
    unsafe { GetCurrentProcessId() }
}

pub(crate) fn mem_lock(buf: &mut [u8]) -> Result<(), Error> {
    if buf.is_empty() {
        return Err(Error::InvalidInput);
    }
    // SAFETY: `buf` is a valid non-empty slice for the duration of the Win32 call.
    if unsafe { VirtualLock(buf.as_mut_ptr().cast::<c_void>(), buf.len()) } == 0 {
        return Err(Error::OsLockFailed);
    }
    Ok(())
}

pub(crate) fn mem_unlock(buf: &mut [u8]) -> Result<(), Error> {
    if buf.is_empty() {
        return Err(Error::InvalidInput);
    }
    // SAFETY: `buf` is a valid non-empty slice for the duration of the Win32 call.
    if unsafe { VirtualUnlock(buf.as_mut_ptr().cast::<c_void>(), buf.len()) } == 0 {
        return Err(Error::OsLockFailed);
    }
    Ok(())
}

/// # Safety
/// `base..base + len` must be a committed page-aligned region owned by the arena.
pub(crate) unsafe fn set_page_prot(
    base: *mut u8,
    len: usize,
    state: SealState,
) -> Result<(), Error> {
    let prot = match state {
        SealState::ReadWrite => PAGE_READWRITE,
        SealState::ReadOnly => PAGE_READONLY,
        SealState::NoAccess => PAGE_NOACCESS,
    };
    let mut old_prot = 0u32;
    // SAFETY: Caller guarantees `base..base + len` is a committed page-aligned arena region.
    if unsafe { VirtualProtect(base.cast::<c_void>(), len, prot, &mut old_prot) } == 0 {
        return Err(Error::OsLockFailed);
    }
    Ok(())
}

pub(crate) fn apply_arena_prot(map: &mut RawMapping, new_state: SealState) -> Result<(), Error> {
    if map.prot_state == new_state {
        return Ok(());
    }
    if new_state == SealState::NoAccess && map.require_lock {
        // Windows drops `VirtualLock` on `PAGE_NOACCESS` pages; refuse when locking is mandatory.
        return Err(Error::OsLockFailed);
    }
    // SAFETY: `usable_base..usable_base + usable_len` is committed, page-aligned arena memory.
    unsafe { set_page_prot(map.usable_base, map.usable_len, new_state)? };
    map.prot_state = new_state;
    if new_state == SealState::NoAccess {
        map.flags = map.flags.without(ArenaFlags::MLOCKED);
    } else if !map.flags.contains(ArenaFlags::MLOCKED) {
        // SAFETY: `usable_base..usable_base + usable_len` is committed and readable.
        if unsafe { VirtualLock(map.usable_base.cast::<c_void>(), map.usable_len) } != 0 {
            map.flags = map.flags.with(ArenaFlags::MLOCKED);
        }
    }
    Ok(())
}

pub(crate) fn relock_guard_after_stack(
    map: &mut RawMapping,
    guard_offset: usize,
    guard_size: usize,
) -> Result<(), Error> {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: Caller validated `guard_offset + guard_size <= usable_len` and restored RW protection.
        let guard_ptr = unsafe { map.usable_base.add(guard_offset) };
        if map.flags.contains(ArenaFlags::MLOCKED)
            && unsafe { VirtualLock(guard_ptr.cast::<c_void>(), guard_size) } == 0
        {
            map.flags = map.flags.without(ArenaFlags::MLOCKED);
            if map.require_lock {
                return Err(Error::OsLockFailed);
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (map, guard_offset, guard_size);
    }
    Ok(())
}

pub(crate) fn is_owner(map: &RawMapping) -> bool {
    map.owner_pid == query_pid()
}

pub(crate) fn alloc_guarded_arena(
    min_bytes: usize,
    options: ArenaOptions,
) -> Result<RawMapping, Error> {
    if min_bytes == 0 {
        return Err(Error::InvalidInput);
    }
    if options.require_memfd_secret {
        return Err(Error::OsLockFailed);
    }
    let page_size = query_page_size();
    if !page_size.is_power_of_two() {
        return Err(Error::Internal);
    }
    let guard_size = page_size.max(MIN_GUARD_BYTES);
    let usable_len = min_bytes
        .checked_add(page_size - 1)
        .map(|v| v & !(page_size - 1))
        .ok_or(Error::InvalidInput)?;
    let map_len = guard_size
        .checked_mul(2)
        .and_then(|g| usable_len.checked_add(g))
        .ok_or(Error::InvalidInput)?;
    if map_len > isize::MAX as usize {
        return Err(Error::InvalidInput);
    }

    // SAFETY: Reserve `[guard | usable | guard]` with `PAGE_NOACCESS`; null lets the OS pick the address.
    let raw = unsafe { VirtualAlloc(ptr::null_mut(), map_len, MEM_RESERVE, PAGE_NOACCESS) };
    if raw.is_null() {
        return Err(Error::OsLockFailed);
    }
    let map_base = raw.cast::<u8>();
    // SAFETY: `guard_size < map_len <= isize::MAX` within the reserved allocation.
    let usable_base = unsafe { map_base.add(guard_size) };

    // SAFETY: Commit only the usable region between the two `PAGE_NOACCESS` guard regions.
    let committed = unsafe {
        VirtualAlloc(
            usable_base.cast::<c_void>(),
            usable_len,
            MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    if committed.is_null() {
        // SAFETY: `map_base` was returned by `VirtualAlloc(..., MEM_RESERVE, ...)`.
        unsafe { VirtualFree(map_base.cast::<c_void>(), 0, MEM_RELEASE) };
        return Err(Error::OsLockFailed);
    }

    let mut flags = ArenaFlags::GUARDED;
    // SAFETY: `usable_base..usable_base + usable_len` is committed RW memory.
    if unsafe { VirtualLock(usable_base.cast::<c_void>(), usable_len) } != 0 {
        flags = flags.with(ArenaFlags::MLOCKED);
    } else if options.require_lock {
        // SAFETY: Release the reserved+committed region when mandatory lock fails.
        unsafe { VirtualFree(map_base.cast::<c_void>(), 0, MEM_RELEASE) };
        return Err(Error::OsLockFailed);
    }

    Ok(RawMapping {
        map_base,
        usable_base,
        usable_len,
        page_size,
        guard_size,
        owner_pid: query_pid(),
        flags,
        prot_state: SealState::ReadWrite,
        require_lock: options.require_lock,
    })
}

pub(crate) fn release_arena(map: &mut RawMapping) {
    if map.map_base.is_null() {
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
    if map.flags.contains(ArenaFlags::MLOCKED) {
        // SAFETY: `usable_base..usable_base + usable_len` was locked via `VirtualLock`.
        unsafe { VirtualUnlock(map.usable_base.cast::<c_void>(), map.usable_len) };
    }
    // SAFETY: `map_base` was returned by `VirtualAlloc(..., MEM_RESERVE, ...)`.
    unsafe { VirtualFree(map.map_base.cast::<c_void>(), 0, MEM_RELEASE) };
    map.map_base = ptr::null_mut();
    map.usable_base = ptr::null_mut();
    map.usable_len = 0;
}
