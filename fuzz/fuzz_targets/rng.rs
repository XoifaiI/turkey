#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::rng::Rng;
use turkey::{Error, set_cap_mask};
use turkey_fuzz::{CapResetGuard, active_tiers};

#[derive(Arbitrary, Debug)]
struct RngInput {
    seed: [u8; 32],
    seed2: [u8; 32],
    pers: Vec<u8>,
    addl: Vec<u8>,
    fill_len: u16,
    bound: u64,
}

fuzz_target!(|inp: RngInput| {
    if inp.pers.len() > 256 || inp.addl.len() > 256 {
        return;
    }
    let _reset = CapResetGuard;
    let tiers = active_tiers();
    let fill_len = usize::from(inp.fill_len) % 4097;
    let bound = inp.bound.max(1);

    let mut ref_out = Vec::new();
    let mut ref_u64 = 0u64;
    let mut ref_uni = 0u64;

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);

        assert_eq!(
            Rng::from_seed(&inp.seed[..31], &inp.pers).err(),
            Some(Error::InvalidInput)
        );

        let mut rng = Rng::from_seed(&inp.seed, &inp.pers).expect("rng init");
        assert_eq!(rng.uniform_u64(0), Err(Error::InvalidInput));
        assert_eq!(
            rng.reseed(&inp.seed2[..16], &inp.addl),
            Err(Error::InvalidInput)
        );
        rng.reseed(&inp.seed2, &inp.addl).expect("reseed");

        let mut out = vec![0u8; fill_len];
        rng.fill_bytes(&mut out).expect("fill");
        let v_u64 = rng.next_u64().expect("next_u64");
        let v_uni = rng.uniform_u64(bound).expect("uniform");
        assert!(v_uni < bound);

        if idx == 0 {
            ref_out = out;
            ref_u64 = v_u64;
            ref_uni = v_uni;
        } else {
            assert_eq!(out, ref_out);
            assert_eq!(v_u64, ref_u64);
            assert_eq!(v_uni, ref_uni);
        }
    }
});
