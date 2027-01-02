#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::blake3::Blake3;
use turkey::mlkem::{MLKEM_WS_BYTES, MLKEM768_EK_BYTES, MlKem768};
use turkey::{
    Error, ParallelExecutor, Workspace, ct_cmp, ct_cswap_bytes, ct_select_bytes, set_cap_mask,
    zeroize,
};
use turkey_fuzz::{CapResetGuard, active_tiers};

#[derive(Arbitrary, Debug, Clone, Copy)]
enum FaultMode {
    Valid,
    SkipWorkers,
    BadIndex,
    DuplicateIndex,
}

struct FuzzExecutor {
    workers: usize,
    mode: FaultMode,
}

impl ParallelExecutor for FuzzExecutor {
    fn max_workers(&self) -> usize {
        self.workers
    }

    fn min_chunk_bytes(&self) -> usize {
        32_768
    }

    fn parallel_for(&self, num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync)) {
        match self.mode {
            FaultMode::Valid => {
                std::thread::scope(|s| {
                    for w in 0..num_workers {
                        s.spawn(move || worker_fn(w));
                    }
                });
            }
            FaultMode::SkipWorkers => {}
            FaultMode::BadIndex => worker_fn(num_workers),
            FaultMode::DuplicateIndex => {
                for _ in 0..num_workers {
                    worker_fn(0);
                }
            }
        }
    }
}

#[derive(Arbitrary, Debug)]
struct RuntimeInput {
    a: Vec<u8>,
    b: Vec<u8>,
    mask_bit: bool,
    ws_offset: u8,
    ws_len: u16,
    seed: [u8; 64],
    par_mode: FaultMode,
    workers: u8,
    par_extra_bytes: u16,
}

fuzz_target!(|inp: RuntimeInput| {
    if inp.a.len() > 1024 || inp.b.len() > 1024 {
        return;
    }
    let _reset = CapResetGuard;

    // Constant-time byte primitives: exact algebraic specifications (ct_cmp fails closed on empty).
    assert_eq!(ct_cmp(&inp.a, &inp.b), !inp.a.is_empty() && inp.a == inp.b);
    let len = inp.a.len().min(inp.b.len());
    let a = &inp.a[..len];
    let b = &inp.b[..len];
    assert_eq!(ct_cmp(a, b), !a.is_empty() && a == b);

    let mask = if inp.mask_bit { u64::MAX } else { 0 };
    let mut sel = vec![0x5au8; len];
    ct_select_bytes(&mut sel, mask, a, b);
    assert_eq!(sel, if inp.mask_bit { a } else { b });

    let mut sa = a.to_vec();
    let mut sb = b.to_vec();
    ct_cswap_bytes(mask, &mut sa, &mut sb);
    if inp.mask_bit {
        assert_eq!(sa, b);
        assert_eq!(sb, a);
    } else {
        assert_eq!(sa, a);
        assert_eq!(sb, b);
    }

    zeroize(&mut sel);
    assert!(sel.iter().all(|&x| x == 0));

    // Workspace: unaligned base slice, tight-vs-sufficient capacity, and secret-wipe verification.
    let off = usize::from(inp.ws_offset % 64);
    let cap = usize::from(inp.ws_len).min(MLKEM_WS_BYTES);
    let mut backing = vec![0xccu8; off + cap];
    let mut ek = [0u8; MLKEM768_EK_BYTES];
    for &tmask in active_tiers().iter().take(2) {
        set_cap_mask(tmask);
        backing.fill(0xcc);
        let mut ws = Workspace::new(&mut backing[off..off + cap]);
        assert_eq!(ws.capacity(), cap);
        let res = MlKem768::keygen_from_seed(&mut ek, None, &inp.seed, &mut ws);
        if cap == MLKEM_WS_BYTES {
            assert_eq!(res, Ok(()));
        } else if let Err(e) = res {
            assert_eq!(e, Error::BufferTooSmall);
        }
        ws.clear();
        assert!(backing[off..off + cap].iter().all(|&x| x == 0));
        assert!(backing[..off].iter().all(|&x| x == 0xcc));
    }

    // ParallelExecutor fail-closed behavior under valid and broken executors.
    let big_len = 65_536 + usize::from(inp.par_extra_bytes % 4096);
    let mut big = vec![0u8; big_len];
    for (i, slot) in big.iter_mut().enumerate() {
        *slot = inp.seed[i & 63].wrapping_add((i & 0xff) as u8);
    }
    let exec = FuzzExecutor {
        workers: 2 + usize::from(inp.workers % 3),
        mode: inp.par_mode,
    };
    let expected = Blake3::digest(&big).expect("b3");
    let par = Blake3::digest_parallel(&big, &exec);
    match inp.par_mode {
        FaultMode::Valid => assert_eq!(par, Ok(expected)),
        _ => assert_eq!(par, Err(Error::Internal)),
    }
});
