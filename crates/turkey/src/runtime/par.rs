// Disjoint per-chunk slice indexing and per-worker workspace partitioning guarded by atomics.
#![allow(unsafe_code)]

use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

use crate::arch::DitGuard;
use crate::ct::zeroize;
use crate::error::Error;
use crate::ws::{SecretArena, Workspace};

pub const PAR_MAX_WORKERS: usize = 64;

pub const PAR_DEFAULT_MIN_BYTES: usize = 65_536;

// `slot_busy` uses one bit per worker inside an `AtomicU64`.
const _: () = assert!(PAR_MAX_WORKERS <= u64::BITS as usize);

/// Must invoke `worker_fn(0..num_workers)` and join all workers before returning;
/// violations (bad/duplicate indices, unjoined workers, skipped chunks) yield [`Error::Internal`].
pub trait ParallelExecutor {
    fn max_workers(&self) -> usize;

    /// Returns `0` to use [`PAR_DEFAULT_MIN_BYTES`].
    fn min_chunk_bytes(&self) -> usize {
        0
    }

    fn parallel_for(&self, num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync));
}

pub(crate) struct ParConfig {
    pub(crate) min_chunks: usize,
    pub(crate) work_bytes: usize,
    pub(crate) slot_bytes: usize,
    pub(crate) secret: bool,
}

const ERR_NONE: i32 = 0;
const ERR_BAD_TAG: i32 = 1;
const ERR_INVALID_SIGNATURE: i32 = 2;
const ERR_INVALID_KEY: i32 = 3;
const ERR_LOW_ORDER_POINT: i32 = 4;
const ERR_INVALID_INPUT: i32 = 5;
const ERR_BUFFER_TOO_SMALL: i32 = 6;
const ERR_UNSUPPORTED_CPU: i32 = 7;
const ERR_OS_ENTROPY: i32 = 8;
const ERR_OS_LOCK_FAILED: i32 = 9;
const ERR_SELF_TEST: i32 = 10;
const ERR_INTERNAL: i32 = 11;

fn encode_err(e: Error) -> i32 {
    match e {
        Error::BadTag => ERR_BAD_TAG,
        Error::InvalidSignature => ERR_INVALID_SIGNATURE,
        Error::InvalidKey => ERR_INVALID_KEY,
        Error::LowOrderPoint => ERR_LOW_ORDER_POINT,
        Error::InvalidInput => ERR_INVALID_INPUT,
        Error::BufferTooSmall => ERR_BUFFER_TOO_SMALL,
        Error::UnsupportedCpu => ERR_UNSUPPORTED_CPU,
        Error::OsEntropy => ERR_OS_ENTROPY,
        Error::OsLockFailed => ERR_OS_LOCK_FAILED,
        Error::SelfTest => ERR_SELF_TEST,
        Error::Internal => ERR_INTERNAL,
    }
}

fn decode_err(code: i32) -> Error {
    match code {
        ERR_BAD_TAG => Error::BadTag,
        ERR_INVALID_SIGNATURE => Error::InvalidSignature,
        ERR_INVALID_KEY => Error::InvalidKey,
        ERR_LOW_ORDER_POINT => Error::LowOrderPoint,
        ERR_INVALID_INPUT => Error::InvalidInput,
        ERR_BUFFER_TOO_SMALL => Error::BufferTooSmall,
        ERR_UNSUPPORTED_CPU => Error::UnsupportedCpu,
        ERR_OS_ENTROPY => Error::OsEntropy,
        ERR_OS_LOCK_FAILED => Error::OsLockFailed,
        ERR_SELF_TEST => Error::SelfTest,
        _ => Error::Internal,
    }
}

fn record_err(slot: &AtomicI32, err: Error) {
    let _ = slot.compare_exchange(
        ERR_NONE,
        encode_err(err),
        Ordering::AcqRel,
        Ordering::Acquire,
    );
}

struct WorkQueue<'a, T> {
    ptr: *mut T,
    len: usize,
    next: AtomicUsize,
    _marker: PhantomData<&'a mut [T]>,
}

// SAFETY: Each element index is handed out at most once via atomic `next`.
unsafe impl<T: Send> Sync for WorkQueue<'_, T> {}

struct ClaimedItem<'a, T> {
    idx: usize,
    ptr: *mut T,
    _marker: PhantomData<&'a mut T>,
}

impl<T> ClaimedItem<'_, T> {
    #[inline]
    fn idx(&self) -> usize {
        self.idx
    }

    #[inline]
    fn as_mut(&mut self) -> &mut T {
        // SAFETY: `WorkQueue::claim_next` yields each in-bounds element at most once.
        unsafe { &mut *self.ptr }
    }
}

impl<'a, T> WorkQueue<'a, T> {
    fn new(slice: &'a mut [T]) -> Self {
        Self {
            ptr: slice.as_mut_ptr(),
            len: slice.len(),
            next: AtomicUsize::new(0),
            _marker: PhantomData,
        }
    }

    fn claim_next(&self) -> Option<ClaimedItem<'_, T>> {
        if self.next.load(Ordering::Relaxed) >= self.len {
            return None;
        }
        let idx = self.next.fetch_add(1, Ordering::Relaxed);
        if idx >= self.len {
            return None;
        }
        // SAFETY: `idx < self.len`, so `self.ptr.add(idx)` is in-bounds of the borrowed slice.
        let ptr = unsafe { self.ptr.add(idx) };
        Some(ClaimedItem {
            idx,
            ptr,
            _marker: PhantomData,
        })
    }
}

struct SyncWsPool<'p> {
    base: *mut u8,
    stride: usize,
    workers: usize,
    slot_seen: AtomicU64,
    slot_busy: AtomicU64,
    _marker: PhantomData<&'p mut [u8]>,
}

// SAFETY: Worker `w` only accesses disjoint slot `w` while holding bit `w` in `slot_busy`.
unsafe impl Sync for SyncWsPool<'_> {}

struct WorkerSlot<'a, 'p> {
    pool: &'a SyncWsPool<'p>,
    first_err: &'a AtomicI32,
    bit: u64,
    ptr: *mut u8,
    len: usize,
    secret: bool,
    completed: bool,
}

impl WorkerSlot<'_, '_> {
    #[inline]
    fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
        if self.len == 0 {
            return None;
        }
        // SAFETY: Holding `self.bit` in `slot_busy` guarantees exclusive ownership of `ptr..ptr+len`.
        Some(unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) })
    }

    #[inline]
    fn finish(mut self) {
        self.completed = true;
    }
}

impl Drop for WorkerSlot<'_, '_> {
    fn drop(&mut self) {
        if self.secret
            && let Some(buf) = self.as_mut_slice()
        {
            zeroize(buf);
        }
        if !self.completed {
            record_err(self.first_err, Error::Internal);
        }
        self.pool.slot_busy.fetch_and(!self.bit, Ordering::Release);
    }
}

impl<'p> SyncWsPool<'p> {
    fn empty(workers: usize) -> Self {
        debug_assert!(workers <= PAR_MAX_WORKERS);
        Self {
            base: ptr::null_mut(),
            stride: 0,
            workers,
            slot_seen: AtomicU64::new(0),
            slot_busy: AtomicU64::new(0),
            _marker: PhantomData,
        }
    }

    fn new(buf: &'p mut [u8], stride: usize, workers: usize) -> Self {
        debug_assert!(workers <= PAR_MAX_WORKERS);
        debug_assert_eq!(workers.checked_mul(stride), Some(buf.len()));
        Self {
            base: buf.as_mut_ptr(),
            stride,
            workers,
            slot_seen: AtomicU64::new(0),
            slot_busy: AtomicU64::new(0),
            _marker: PhantomData,
        }
    }

    fn acquire<'a>(
        &'a self,
        worker_idx: usize,
        first_err: &'a AtomicI32,
        cfg: &ParConfig,
    ) -> Result<WorkerSlot<'a, 'p>, Error> {
        if worker_idx >= self.workers {
            return Err(Error::Internal);
        }
        let bit = 1u64 << worker_idx;
        if (self.slot_seen.fetch_or(bit, Ordering::Acquire) & bit) != 0 {
            return Err(Error::Internal);
        }
        if (self.slot_busy.fetch_or(bit, Ordering::Acquire) & bit) != 0 {
            return Err(Error::Internal);
        }
        let ptr = if self.stride > 0 {
            // SAFETY: `worker_idx < self.workers` and `buf.len() == workers * stride`.
            unsafe { self.base.add(worker_idx * self.stride) }
        } else {
            ptr::null_mut()
        };
        Ok(WorkerSlot {
            pool: self,
            first_err,
            bit,
            ptr,
            len: self.stride,
            secret: cfg.secret,
            completed: false,
        })
    }

    fn any_busy(&self) -> bool {
        self.slot_busy.load(Ordering::Acquire) != 0
    }
}

pub(crate) fn par_map_mut<T, F>(
    exec: Option<&dyn ParallelExecutor>,
    ws: Option<&mut Workspace<'_>>,
    items: &mut [T],
    cfg: ParConfig,
    f: F,
) -> Result<(), Error>
where
    T: Send,
    F: Fn(usize, &mut T, Option<&mut Workspace<'_>>) -> Result<(), Error> + Sync,
{
    let n_chunks = items.len();
    if n_chunks == 0 {
        return Ok(());
    }

    let stride = if cfg.slot_bytes > 0 {
        cfg.slot_bytes.checked_add(63).ok_or(Error::InvalidInput)? & !63usize
    } else {
        0
    };

    let min_chunks = cfg.min_chunks.max(2);
    let mut workers = 1usize;
    if let Some(ex) = exec
        && n_chunks >= min_chunks
    {
        let min_bytes = if ex.min_chunk_bytes() > 0 {
            ex.min_chunk_bytes()
        } else {
            PAR_DEFAULT_MIN_BYTES
        };
        let bytes_ok = cfg.work_bytes == 0 || cfg.work_bytes >= min_bytes;
        if bytes_ok {
            let req = ex.max_workers().clamp(1, PAR_MAX_WORKERS);
            workers = req.min(n_chunks);
        }
    }

    if workers <= 1 {
        return run_serial(ws, items, stride, &cfg, &f);
    }

    let Some(ex) = exec else {
        return run_serial(ws, items, stride, &cfg, &f);
    };

    if stride > 0 {
        let Some(ws_ref) = ws else {
            return Err(Error::InvalidInput);
        };
        return ws_ref.secret_scope(|arena| {
            let max_fit = arena.remaining().saturating_sub(63) / stride;
            let eff_workers = workers.min(max_fit);
            if eff_workers <= 1 {
                return run_serial_in_arena(arena, items, stride, &cfg, &f);
            }
            let pool_bytes = eff_workers
                .checked_mul(stride)
                .ok_or(Error::BufferTooSmall)?;
            let pool_slice = arena.alloc_aligned(pool_bytes, 64)?;
            let pool = SyncWsPool::new(pool_slice, stride, eff_workers);
            run_parallel(ex, items, &pool, &cfg, &f)
        });
    }

    let empty_pool = SyncWsPool::empty(workers);
    run_parallel(ex, items, &empty_pool, &cfg, &f)
}

fn run_serial_in_arena<T, F>(
    arena: &mut SecretArena<'_>,
    items: &mut [T],
    stride: usize,
    cfg: &ParConfig,
    f: &F,
) -> Result<(), Error>
where
    F: Fn(usize, &mut T, Option<&mut Workspace<'_>>) -> Result<(), Error>,
{
    let _dit = if cfg.secret {
        Some(DitGuard::enter())
    } else {
        None
    };
    let slot = arena.alloc_aligned(stride, 64)?;
    let mut local_ws = Workspace::new(slot);
    for (idx, item) in items.iter_mut().enumerate() {
        f(idx, item, Some(&mut local_ws))?;
    }
    Ok(())
}

fn run_serial<T, F>(
    ws: Option<&mut Workspace<'_>>,
    items: &mut [T],
    stride: usize,
    cfg: &ParConfig,
    f: &F,
) -> Result<(), Error>
where
    F: Fn(usize, &mut T, Option<&mut Workspace<'_>>) -> Result<(), Error>,
{
    if stride > 0 {
        let Some(ws_ref) = ws else {
            return Err(Error::InvalidInput);
        };
        return ws_ref.secret_scope(|arena| run_serial_in_arena(arena, items, stride, cfg, f));
    }
    let _dit = if cfg.secret {
        Some(DitGuard::enter())
    } else {
        None
    };
    for (idx, item) in items.iter_mut().enumerate() {
        f(idx, item, None)?;
    }
    Ok(())
}

fn run_parallel<T, F>(
    exec: &dyn ParallelExecutor,
    items: &mut [T],
    pool: &SyncWsPool<'_>,
    cfg: &ParConfig,
    f: &F,
) -> Result<(), Error>
where
    T: Send,
    F: Fn(usize, &mut T, Option<&mut Workspace<'_>>) -> Result<(), Error> + Sync,
{
    let n_chunks = items.len();
    let queue = WorkQueue::new(items);
    let done_chunks = AtomicUsize::new(0);
    let first_err = AtomicI32::new(ERR_NONE);

    let worker_closure = |worker_idx: usize| {
        let _dit = if cfg.secret {
            Some(DitGuard::enter())
        } else {
            None
        };
        let Ok(mut slot) = pool.acquire(worker_idx, &first_err, cfg) else {
            record_err(&first_err, Error::Internal);
            return;
        };

        while first_err.load(Ordering::Acquire) == ERR_NONE {
            let Some(mut claimed) = queue.claim_next() else {
                break;
            };
            let idx = claimed.idx();
            let item = claimed.as_mut();
            let res = if let Some(slot_bytes) = slot.as_mut_slice() {
                let mut w_ws = Workspace::new(slot_bytes);
                f(idx, item, Some(&mut w_ws))
            } else {
                f(idx, item, None)
            };
            if let Err(e) = res {
                record_err(&first_err, e);
                break;
            }
            done_chunks.fetch_add(1, Ordering::Release);
        }

        slot.finish();
    };

    exec.parallel_for(pool.workers, &worker_closure);

    if pool.any_busy() {
        return Err(Error::Internal);
    }
    let err_code = first_err.load(Ordering::Acquire);
    if err_code != ERR_NONE {
        return Err(decode_err(err_code));
    }
    if done_chunks.load(Ordering::Acquire) != n_chunks {
        return Err(Error::Internal);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use super::*;

    struct ThreadPool(usize);

    impl ParallelExecutor for ThreadPool {
        fn max_workers(&self) -> usize {
            self.0
        }

        fn parallel_for(&self, num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync)) {
            thread::scope(|s| {
                for w in 0..num_workers {
                    s.spawn(move || worker_fn(w));
                }
            });
        }
    }

    struct PanicIfCalledExec;

    impl ParallelExecutor for PanicIfCalledExec {
        fn max_workers(&self) -> usize {
            4
        }

        fn min_chunk_bytes(&self) -> usize {
            4096
        }

        fn parallel_for(&self, _num_workers: usize, _worker_fn: &(dyn Fn(usize) + Sync)) {
            panic!("executor should not have been invoked");
        }
    }

    struct SkipWorkersExec;

    impl ParallelExecutor for SkipWorkersExec {
        fn max_workers(&self) -> usize {
            4
        }

        fn parallel_for(&self, _num_workers: usize, _worker_fn: &(dyn Fn(usize) + Sync)) {}
    }

    struct BadIdxExec;

    impl ParallelExecutor for BadIdxExec {
        fn max_workers(&self) -> usize {
            4
        }

        fn parallel_for(&self, num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync)) {
            worker_fn(num_workers);
            for w in 0..num_workers {
                worker_fn(w);
            }
        }
    }

    struct DupWorkerExec;

    impl ParallelExecutor for DupWorkerExec {
        fn max_workers(&self) -> usize {
            4
        }

        fn parallel_for(&self, _num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync)) {
            let barrier = Barrier::new(2);
            thread::scope(|s| {
                for _ in 0..2 {
                    let b = &barrier;
                    s.spawn(move || {
                        b.wait();
                        worker_fn(0);
                    });
                }
            });
        }
    }

    #[test]
    fn par_map_mut_zero_chunks_and_serial_edges() {
        let mut empty: [usize; 0] = [];
        let cfg = ParConfig {
            min_chunks: 2,
            work_bytes: 0,
            slot_bytes: 0,
            secret: false,
        };
        par_map_mut(
            Some(&PanicIfCalledExec),
            None,
            &mut empty,
            cfg,
            |_, _, _| unreachable!(),
        )
        .unwrap();

        let mut items = [0usize; 4];
        par_map_mut(
            Some(&PanicIfCalledExec),
            None,
            &mut items,
            ParConfig {
                min_chunks: 2,
                work_bytes: 1024,
                slot_bytes: 0,
                secret: false,
            },
            |idx, slot, ws| {
                assert!(ws.is_none());
                *slot = idx + 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(items, [1, 2, 3, 4]);

        // Missing workspace when `slot_bytes > 0` and stride overflow return `InvalidInput`.
        assert_eq!(
            par_map_mut(
                None,
                None,
                &mut items,
                ParConfig {
                    min_chunks: 2,
                    work_bytes: 0,
                    slot_bytes: 64,
                    secret: false,
                },
                |_, _, _| Ok(()),
            ),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            par_map_mut(
                None,
                None,
                &mut items,
                ParConfig {
                    min_chunks: 2,
                    work_bytes: 0,
                    slot_bytes: usize::MAX,
                    secret: false,
                },
                |_, _, _| Ok(()),
            ),
            Err(Error::InvalidInput)
        );

        let mut tiny = [0u8; 64];
        let mut tiny_ws = Workspace::new(&mut tiny);
        assert_eq!(
            par_map_mut(
                None,
                Some(&mut tiny_ws),
                &mut items,
                ParConfig {
                    min_chunks: 2,
                    work_bytes: 0,
                    slot_bytes: 192,
                    secret: false,
                },
                |_, _, _| Ok(()),
            ),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn par_map_mut_multithreaded_secret_wipe_tight_ws_and_errors() {
        let mut backing = std::vec![0xccu8; 4096];
        let mut ws = Workspace::new(&mut backing[7..]);
        let pool = ThreadPool(8);

        let mut items = [0usize; 64];
        par_map_mut(
            Some(&pool),
            Some(&mut ws),
            &mut items,
            ParConfig {
                min_chunks: 2,
                work_bytes: 0,
                slot_bytes: 192,
                secret: true,
            },
            |idx, slot, w_ws| {
                let w = w_ws.expect("worker workspace");
                w.secret_scope(|arena| {
                    let scratch = arena.alloc_aligned(128, 64)?;
                    assert!(scratch.as_ptr().addr().is_multiple_of(64));
                    scratch.fill(0xa0 | ((idx & 0x1f) as u8));
                    Ok(())
                })?;
                *slot = idx + 10;
                Ok(())
            },
        )
        .unwrap();
        for (i, &v) in items.iter().enumerate() {
            assert_eq!(v, i + 10);
        }
        assert!(backing[7..7 + 8 * 192].iter().all(|&b| b == 0));

        // Exact error variant propagates losslessly without collapsing into `Error::Internal`.
        let mut ws = Workspace::new(&mut backing[7..]);
        for expected in [Error::BadTag, Error::InvalidSignature, Error::LowOrderPoint] {
            let err = par_map_mut(
                Some(&pool),
                Some(&mut ws),
                &mut items,
                ParConfig {
                    min_chunks: 2,
                    work_bytes: 0,
                    slot_bytes: 192,
                    secret: true,
                },
                |idx, _, _| if idx == 17 { Err(expected) } else { Ok(()) },
            );
            assert_eq!(err, Err(expected));
        }

        // Tight workspace fitting only 1 slot degrades gracefully to serial and wipes.
        let mut one_backing = [0xeeu8; 320];
        let mut one_ws = Workspace::new(&mut one_backing);
        let mut small = [0usize; 16];
        par_map_mut(
            Some(&pool),
            Some(&mut one_ws),
            &mut small,
            ParConfig {
                min_chunks: 2,
                work_bytes: 0,
                slot_bytes: 192,
                secret: true,
            },
            |idx, slot, w_ws| {
                let w = w_ws.expect("serial slot");
                w.secret_scope(|arena| {
                    let s = arena.alloc_aligned(128, 64)?;
                    s.fill(0x55);
                    Ok(())
                })?;
                *slot = idx + 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(small.iter().enumerate().all(|(i, &v)| v == i + 1));
        assert!(one_backing[..192].iter().all(|&b| b == 0));
    }

    #[test]
    fn par_map_mut_broken_executors_fail_closed() {
        let mut backing = std::vec![0u8; 4096];
        let mut ws = Workspace::new(&mut backing);
        let mut items = [0usize; 16];

        assert_eq!(
            par_map_mut(
                Some(&SkipWorkersExec),
                Some(&mut ws),
                &mut items,
                ParConfig {
                    min_chunks: 2,
                    work_bytes: 0,
                    slot_bytes: 128,
                    secret: true,
                },
                |_, _, _| Ok(()),
            ),
            Err(Error::Internal)
        );

        assert_eq!(
            par_map_mut(
                Some(&BadIdxExec),
                Some(&mut ws),
                &mut items,
                ParConfig {
                    min_chunks: 2,
                    work_bytes: 0,
                    slot_bytes: 128,
                    secret: true,
                },
                |_, _, _| Ok(()),
            ),
            Err(Error::Internal)
        );

        // Duplicate worker 0 must always be rejected (both concurrent and sequential).
        let res = par_map_mut(
            Some(&DupWorkerExec),
            Some(&mut ws),
            &mut items,
            ParConfig {
                min_chunks: 2,
                work_bytes: 0,
                slot_bytes: 128,
                secret: true,
            },
            |_, _, _| Ok(()),
        );
        assert_eq!(res, Err(Error::Internal));
    }
}
