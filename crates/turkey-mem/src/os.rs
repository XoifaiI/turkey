#[cfg(unix)]
mod posix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use self::posix as imp;
#[cfg(windows)]
use self::windows as imp;

use turkey::Error;

use crate::{ArenaFlags, ArenaOptions, SealState};

// 64 KiB minimum so large stack frames cannot step over a single guard page.
pub(crate) const MIN_GUARD_BYTES: usize = 65_536;

pub(crate) struct RawMapping {
    pub(crate) map_base: *mut u8,
    #[cfg(unix)]
    pub(crate) map_len: usize,
    pub(crate) usable_base: *mut u8,
    pub(crate) usable_len: usize,
    pub(crate) page_size: usize,
    pub(crate) guard_size: usize,
    #[cfg(unix)]
    pub(crate) fork_marker: *mut u8,
    #[cfg(unix)]
    pub(crate) fork_gen: u64,
    pub(crate) owner_pid: u32,
    pub(crate) flags: ArenaFlags,
    pub(crate) prot_state: SealState,
    #[cfg(windows)]
    pub(crate) require_lock: bool,
}

impl RawMapping {
    pub(crate) fn usable_slice_mut(
        &mut self,
        offset: usize,
        len: usize,
    ) -> Result<&mut [u8], Error> {
        if self.usable_base.is_null() || self.prot_state != SealState::ReadWrite {
            return Err(Error::InvalidInput);
        }
        let end = offset.checked_add(len).ok_or(Error::BufferTooSmall)?;
        if end > self.usable_len {
            return Err(Error::BufferTooSmall);
        }
        // SAFETY: `offset + len <= usable_len <= isize::MAX`, `prot_state == ReadWrite`, and
        // `&mut self` guarantees exclusive access to the committed arena mapping; raw OS
        // mappings require unsafe to view as a Rust slice.
        #[allow(unsafe_code)]
        let slice = unsafe { core::slice::from_raw_parts_mut(self.usable_base.add(offset), len) };
        Ok(slice)
    }

    #[cfg(test)]
    pub(crate) fn usable_slice_ro(&self, offset: usize, len: usize) -> Result<&[u8], Error> {
        if self.usable_base.is_null()
            || !matches!(self.prot_state, SealState::ReadWrite | SealState::ReadOnly)
        {
            return Err(Error::InvalidInput);
        }
        let end = offset.checked_add(len).ok_or(Error::BufferTooSmall)?;
        if end > self.usable_len {
            return Err(Error::BufferTooSmall);
        }
        // SAFETY: `offset + len <= usable_len <= isize::MAX` and pages are readable (`RW` or `RO`);
        // raw OS mappings require unsafe to view as a Rust slice.
        #[allow(unsafe_code)]
        let slice = unsafe { core::slice::from_raw_parts(self.usable_base.add(offset), len) };
        Ok(slice)
    }

    pub(crate) fn subrange_ptrs(
        &self,
        offset: usize,
        len: usize,
    ) -> Result<(*mut u8, *mut u8), Error> {
        if self.usable_base.is_null() {
            return Err(Error::InvalidInput);
        }
        let end = offset.checked_add(len).ok_or(Error::BufferTooSmall)?;
        if end > self.usable_len {
            return Err(Error::BufferTooSmall);
        }
        // SAFETY: `offset <= end <= usable_len <= isize::MAX` within the single arena allocation;
        // pointer arithmetic on the OS mapping base requires unsafe.
        #[allow(unsafe_code)]
        let ptrs = unsafe { (self.usable_base.add(offset), self.usable_base.add(end)) };
        Ok(ptrs)
    }
}

pub(crate) fn mem_lock(buf: &mut [u8]) -> Result<(), Error> {
    imp::mem_lock(buf)
}

pub(crate) fn mem_unlock(buf: &mut [u8]) -> Result<(), Error> {
    imp::mem_unlock(buf)
}

pub(crate) fn alloc_guarded_arena(
    min_bytes: usize,
    options: ArenaOptions,
) -> Result<RawMapping, Error> {
    imp::alloc_guarded_arena(min_bytes, options)
}

pub(crate) fn set_subrange_prot(
    map: &RawMapping,
    offset: usize,
    len: usize,
    state: SealState,
) -> Result<(), Error> {
    if map.usable_base.is_null()
        || len == 0
        || !offset.is_multiple_of(map.page_size)
        || !len.is_multiple_of(map.page_size)
    {
        return Err(Error::InvalidInput);
    }
    let end = offset.checked_add(len).ok_or(Error::InvalidInput)?;
    if end > map.usable_len {
        return Err(Error::InvalidInput);
    }
    // SAFETY: `offset..end` is page-aligned and contained in `map.usable_base..map.usable_len`;
    // OS page-protection FFI requires unsafe.
    #[allow(unsafe_code)]
    unsafe {
        imp::set_page_prot(map.usable_base.add(offset), len, state)
    }
}

pub(crate) fn apply_arena_prot(map: &mut RawMapping, new_state: SealState) -> Result<(), Error> {
    imp::apply_arena_prot(map, new_state)
}

pub(crate) fn relock_guard_after_stack(
    map: &mut RawMapping,
    guard_offset: usize,
    guard_size: usize,
) -> Result<(), Error> {
    if map.usable_base.is_null()
        || guard_size == 0
        || !guard_offset.is_multiple_of(map.page_size)
        || !guard_size.is_multiple_of(map.page_size)
    {
        return Err(Error::InvalidInput);
    }
    let end = guard_offset
        .checked_add(guard_size)
        .ok_or(Error::InvalidInput)?;
    if end > map.usable_len {
        return Err(Error::InvalidInput);
    }
    imp::relock_guard_after_stack(map, guard_offset, guard_size)
}

pub(crate) fn is_owner(map: &RawMapping) -> bool {
    imp::is_owner(map)
}

pub(crate) fn release_arena(map: &mut RawMapping) {
    imp::release_arena(map);
}

#[inline]
pub(crate) const fn stack_guard_prot() -> SealState {
    // On Windows x64, `__chkstk` probes with writes so `PAGE_READONLY` catches overflows
    // while keeping `VirtualLock` intact; on POSIX and Windows ARM64, use `NoAccess`.
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        SealState::ReadOnly
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        SealState::NoAccess
    }
}
