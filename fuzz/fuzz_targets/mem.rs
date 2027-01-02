#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::Error;
use turkey::sha2::Sha256;
use turkey_mem::{
    ArenaOptions, SECRET_ARENA_MIN_STACK, SealState, SecretArena, mem_lock, mem_unlock_and_zero,
};

#[derive(Arbitrary, Debug)]
enum MemOp {
    Alloc { bytes: u16, align_pow: u8, fill: u8 },
    AllocBadAlign { bytes: u8, align: u16 },
    Reset,
    SealReadOnly,
    SealNoAccess,
    UnsealReadWrite,
    CallOnStack { stack_kb: u8, payload: [u8; 32] },
    MemLockSlice(Vec<u8>),
}

#[derive(Arbitrary, Debug)]
struct MemInput {
    cap_kb: u8,
    ops: Vec<MemOp>,
}

fuzz_target!(|inp: MemInput| {
    if inp.ops.len() > 32 {
        return;
    }
    let cap = (usize::from(inp.cap_kb % 32) + 1) * 4096;
    let Ok(mut arena) = SecretArena::new(cap, ArenaOptions::default()) else {
        return;
    };
    assert_eq!(arena.seal_state(), Some(SealState::ReadWrite));
    assert!(arena.capacity() >= cap);

    let mut expected_state = SealState::ReadWrite;

    for op in &inp.ops {
        match *op {
            MemOp::Alloc {
                bytes,
                align_pow,
                fill,
            } => {
                let len = usize::from(bytes % 4096);
                let align = if align_pow == 0 {
                    0
                } else {
                    1usize << usize::from(align_pow % 12)
                };
                let res = arena.alloc(len, align);
                if len == 0 || expected_state != SealState::ReadWrite {
                    assert_eq!(res, Err(Error::InvalidInput));
                } else if let Ok(slice) = res {
                    assert_eq!(slice.len(), len);
                    assert!(slice.iter().all(|&b| b == 0));
                    slice.fill(fill);
                }
            }
            MemOp::AllocBadAlign { bytes, align } => {
                let len = usize::from(bytes).max(1);
                let a = usize::from(align);
                if a != 0 && !a.is_power_of_two() {
                    assert_eq!(arena.alloc(len, a), Err(Error::InvalidInput));
                }
            }
            MemOp::Reset => {
                let res = arena.reset();
                if expected_state == SealState::ReadWrite {
                    assert_eq!(res, Ok(()));
                    assert_eq!(arena.used(), 0);
                } else {
                    assert_eq!(res, Err(Error::InvalidInput));
                }
            }
            MemOp::SealReadOnly => {
                if arena.seal_readonly().is_ok() {
                    expected_state = SealState::ReadOnly;
                    assert_eq!(arena.seal_state(), Some(SealState::ReadOnly));
                }
            }
            MemOp::SealNoAccess => {
                if arena.seal_noaccess().is_ok() {
                    expected_state = SealState::NoAccess;
                    assert_eq!(arena.seal_state(), Some(SealState::NoAccess));
                }
            }
            MemOp::UnsealReadWrite => {
                if arena.unseal_readwrite().is_ok() {
                    expected_state = SealState::ReadWrite;
                    assert_eq!(arena.seal_state(), Some(SealState::ReadWrite));
                }
            }
            MemOp::CallOnStack { stack_kb, payload } => {
                let stack_bytes = SECRET_ARENA_MIN_STACK + usize::from(stack_kb % 32) * 1024;
                if expected_state != SealState::ReadWrite {
                    let res = arena.call_on_stack(stack_bytes, |_| 1usize);
                    assert_eq!(res, Err(Error::InvalidInput));
                    continue;
                }
                let expected = Sha256::digest(&payload).expect("sha256");
                let res = arena.call_on_stack(stack_bytes, |alloc| {
                    let _ = alloc.alloc(64, 64);
                    Sha256::digest(&payload).expect("sha256 on stack")
                });
                if let Ok(got) = res {
                    assert_eq!(got, expected);
                }
            }
            MemOp::MemLockSlice(ref raw) => {
                if raw.is_empty() || raw.len() > 8192 {
                    continue;
                }
                let mut buf = raw.clone();
                if mem_lock(&mut buf).is_ok() {
                    assert_eq!(mem_unlock_and_zero(&mut buf), Ok(()));
                    assert!(buf.iter().all(|&b| b == 0));
                }
            }
        }
    }
});
