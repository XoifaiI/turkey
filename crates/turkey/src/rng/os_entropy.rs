#![allow(unsafe_code)] // Isolated FFI boundary for OS CSPRNG and POSIX fork tracking.

use crate::ct::WipeOnErr;
use crate::error::Error;

#[cfg(target_os = "windows")]
const MAX_BCRYPT_CHUNK: usize = 0x7fff_ffff;
#[cfg(target_os = "windows")]
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[cfg(any(target_os = "linux", target_os = "android"))]
const EINTR: i32 = 4;
#[cfg(any(target_os = "linux", target_os = "android"))]
const ENOSYS: i32 = 38;
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_EINTR_RETRIES: usize = 64;

/// Process fork stamp combining a `pthread_atfork` child counter (catches `CLONE_NEWPID`
/// container forks where PID stays 1) and `getpid()` (catches raw `clone`/`vfork`).
#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForkStamp {
    epoch: u64,
    pid: i32,
}

#[cfg(unix)]
mod unix_fork {
    use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

    const REG_UNREGISTERED: u8 = 0;
    const REG_REGISTERING: u8 = 1;
    const REG_REGISTERED: u8 = 2;
    // Cap spin-waiting so a thread forked mid-registration never deadlocks in the child.
    const MAX_ATFORK_WAIT_SPINS: usize = 10_000;

    static REG_STATE: AtomicU8 = AtomicU8::new(REG_UNREGISTERED);
    static FORK_EPOCH: AtomicU64 = AtomicU64::new(0);

    extern "C" fn on_child_fork() {
        FORK_EPOCH.fetch_add(1, Ordering::Release);
    }

    unsafe extern "C" {
        fn getpid() -> i32;
        fn pthread_atfork(
            prepare: Option<extern "C" fn()>,
            parent: Option<extern "C" fn()>,
            child: Option<extern "C" fn()>,
        ) -> i32;
    }

    fn ensure_atfork_registered() {
        if REG_STATE.load(Ordering::Acquire) == REG_REGISTERED {
            return;
        }
        if REG_STATE
            .compare_exchange(
                REG_UNREGISTERED,
                REG_REGISTERING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            // SAFETY: `on_child_fork` performs only a single async-signal-safe atomic add;
            // safe `#![no_std]` Rust has no POSIX `pthread_atfork` binding.
            let rc = unsafe { pthread_atfork(None, None, Some(on_child_fork)) };
            // On transient failure (e.g. ENOMEM), revert to unregistered so later calls retry
            // while `getpid()` continues catching standard forks.
            let next = if rc == 0 {
                REG_REGISTERED
            } else {
                REG_UNREGISTERED
            };
            REG_STATE.store(next, Ordering::Release);
            return;
        }
        for _ in 0..MAX_ATFORK_WAIT_SPINS {
            if REG_STATE.load(Ordering::Acquire) != REG_REGISTERING {
                return;
            }
            core::hint::spin_loop();
        }
    }

    #[inline]
    pub(super) fn current_stamp() -> super::ForkStamp {
        ensure_atfork_registered();
        // SAFETY: `getpid()` takes no pointers and is an infallible POSIX syscall/vDSO;
        // safe `#![no_std]` Rust has no `std::process::id`.
        let pid = unsafe { getpid() };
        let epoch = FORK_EPOCH.load(Ordering::Acquire);
        super::ForkStamp { epoch, pid }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_entropy {
    use core::ffi::{c_char, c_void};

    use super::{EINTR, ENOSYS, MAX_EINTR_RETRIES};
    use crate::error::Error;

    // On x86_64 and aarch64 Linux/Android, O_RDONLY is 0 and O_CLOEXEC is 0o2000000.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const OPEN_FLAGS: i32 = 0x0008_0000;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const OPEN_FLAGS: i32 = 0;

    unsafe extern "C" {
        fn getrandom(buf: *mut c_void, buflen: usize, flags: u32) -> isize;
        fn open(path: *const c_char, oflag: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        #[cfg(target_os = "linux")]
        fn __errno_location() -> *mut i32;
        #[cfg(target_os = "android")]
        fn __errno() -> *mut i32;
    }

    struct FdGuard(i32);

    impl Drop for FdGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an open file descriptor owned exclusively by `FdGuard`;
            // safe `#![no_std]` Rust has no POSIX fd cleanup API.
            unsafe {
                let _ = close(self.0); // Best-effort fd close on drop.
            }
        }
    }

    #[inline]
    fn last_errno() -> i32 {
        #[cfg(target_os = "linux")]
        // SAFETY: `__errno_location()` always returns a valid thread-local `*mut i32` in glibc/musl;
        // safe `#![no_std]` Rust has no `std::io::Error::last_os_error`.
        unsafe {
            *__errno_location()
        }
        #[cfg(target_os = "android")]
        // SAFETY: `__errno()` always returns a valid thread-local `*mut i32` in Bionic;
        // safe `#![no_std]` Rust has no `std::io::Error::last_os_error`.
        unsafe {
            *__errno()
        }
    }

    fn fill_dev_urandom(out: &mut [u8]) -> Result<(), Error> {
        let mut retries = 0usize;
        let fd = loop {
            // SAFETY: `c"/dev/urandom"` is NUL-terminated static storage; `open` without
            // `O_CREAT` takes no mode argument; safe `#![no_std]` Rust has no `std::fs::File`.
            let raw = unsafe { open(c"/dev/urandom".as_ptr(), OPEN_FLAGS) };
            if raw >= 0 {
                break FdGuard(raw);
            }
            if last_errno() == EINTR && retries < MAX_EINTR_RETRIES {
                retries += 1;
                continue;
            }
            return Err(Error::OsEntropy);
        };

        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            const F_SETFD: i32 = 2;
            const FD_CLOEXEC: i32 = 1;
            // SAFETY: `fd.0` is a valid open descriptor; `F_SETFD` takes one `i32` flag;
            // safe `#![no_std]` Rust has no POSIX `fcntl` API.
            let _ = unsafe { fcntl(fd.0, F_SETFD, FD_CLOEXEC) };
        }

        let mut done = 0usize;
        let mut read_retries = 0usize;
        while done < out.len() {
            let tail = &mut out[done..];
            // SAFETY: `fd.0` is open and `tail` is valid writable memory of `tail.len()` bytes;
            // safe `#![no_std]` Rust has no `std::io::Read` for OS file descriptors.
            let n = unsafe { read(fd.0, tail.as_mut_ptr().cast(), tail.len()) };
            if let Ok(got) = usize::try_from(n)
                && got > 0
                && got <= tail.len()
            {
                done += got;
                read_retries = 0;
            } else if n < 0 && last_errno() == EINTR && read_retries < MAX_EINTR_RETRIES {
                read_retries += 1;
            } else {
                return Err(Error::OsEntropy);
            }
        }
        Ok(())
    }

    pub(super) fn fill(out: &mut [u8]) -> Result<(), Error> {
        let mut done = 0usize;
        let mut retries = 0usize;
        while done < out.len() {
            let tail = &mut out[done..];
            // SAFETY: `tail` is a valid writable slice of `tail.len()` bytes passed to libc
            // `getrandom`; safe `#![no_std]` Rust has no OS entropy API.
            let n = unsafe { getrandom(tail.as_mut_ptr().cast(), tail.len(), 0) };
            if let Ok(got) = usize::try_from(n)
                && got > 0
                && got <= tail.len()
            {
                done += got;
                retries = 0;
            } else if n < 0 {
                let err = last_errno();
                if err == EINTR && retries < MAX_EINTR_RETRIES {
                    retries += 1;
                } else if err == ENOSYS {
                    return fill_dev_urandom(tail);
                } else {
                    return Err(Error::OsEntropy);
                }
            } else {
                return Err(Error::OsEntropy);
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
impl ForkStamp {
    #[inline]
    #[must_use]
    pub(crate) fn current() -> Self {
        unix_fork::current_stamp()
    }
}

pub(crate) fn fill(out: &mut [u8]) -> Result<(), Error> {
    if out.is_empty() {
        return Ok(());
    }
    let mut guard = WipeOnErr::new(out);

    #[cfg(target_os = "windows")]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                alg: *mut core::ffi::c_void,
                buf: *mut u8,
                len: u32,
                flags: u32,
            ) -> i32;
        }
        for chunk in guard.chunks_mut(MAX_BCRYPT_CHUNK) {
            let len = u32::try_from(chunk.len())
                .expect("invariant: chunk length capped at MAX_BCRYPT_CHUNK");
            // SAFETY: `chunk` is valid writable memory of `len` bytes and `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
            // accepts a null algorithm handle; safe `#![no_std]` Rust has no OS entropy API.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    len,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status < 0 {
                return Err(Error::OsEntropy);
            }
        }
        guard.commit();
        Ok(())
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        unsafe extern "C" {
            fn arc4random_buf(buf: *mut core::ffi::c_void, nbytes: usize);
        }
        // SAFETY: `guard` is valid writable memory of `guard.len()` bytes and `arc4random_buf`
        // is infallible on Apple/BSD; safe `#![no_std]` Rust has no OS entropy API.
        unsafe { arc4random_buf(guard.as_mut_ptr().cast(), guard.len()) };
        guard.commit();
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux_entropy::fill(&mut guard)?;
        guard.commit();
        Ok(())
    }

    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        let _ = &mut guard;
        Err(Error::OsEntropy)
    }
}
