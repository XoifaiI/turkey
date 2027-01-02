#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::slhdsa::{
    SLHDSA_PAR_SLOT_BYTES, SLHDSA_WS_BYTES, SlhDsa, SlhDsaParams, SlhDsaSha2_128f, SlhDsaSha2_128s,
    SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f,
    SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s,
    SlhDsaSignOpts, SlhDsaSigner, SlhDsaVerifier,
};
use turkey::{Error, ParallelExecutor, Workspace, set_cap_mask};
use turkey_fuzz::{CapResetGuard, active_tiers};

struct MiniPool;

impl ParallelExecutor for MiniPool {
    fn max_workers(&self) -> usize {
        2
    }

    fn min_chunk_bytes(&self) -> usize {
        0
    }

    fn parallel_for(&self, num_workers: usize, worker_fn: &(dyn Fn(usize) + Sync)) {
        std::thread::scope(|s| {
            for w in 0..num_workers {
                s.spawn(move || worker_fn(w));
            }
        });
    }
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum SlhDsaAllSet {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum SlhDsaFastSet {
    Sha2_128f,
    Sha2_192f,
    Sha2_256f,
    Shake128f,
    Shake192f,
    Shake256f,
}

#[derive(Arbitrary, Debug)]
struct SlhDsaSignCase {
    set: SlhDsaFastSet,
    seed: [u8; 96],
    rnd: [u8; 32],
    msg: Vec<u8>,
    ctx: Vec<u8>,
    hedged: bool,
    use_parallel: bool,
    flip_idx: u16,
}

#[derive(Arbitrary, Debug)]
enum SlhDsaAction {
    /// S1: All 12 parameter sets (including all 6 `s` sets) for length & decode verification.
    Verify {
        set: SlhDsaAllSet,
        pk: Vec<u8>,
        sig: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
    },
    /// S1: All 12 parameter sets for secret key parsing.
    ParseSk { set: SlhDsaAllSet, sk: Vec<u8> },
    /// S2, S4, S6: Full keygen/sign/verify, section tampering, context framing, parallel split-XMSS.
    SignVerify(SlhDsaSignCase),
}

fn fuzz_verify<P: SlhDsaParams>(
    tiers: &[u64],
    pk: &[u8],
    sig: &[u8],
    msg: &[u8],
    ctx: &[u8],
    ws: &mut Workspace<'_>,
) {
    let mut ref_res = None;
    for &mask in tiers {
        set_cap_mask(mask);
        let res = SlhDsa::<P>::verify(pk, sig, msg, ctx, ws);
        if let Ok(v) = SlhDsaVerifier::<P>::new(pk) {
            assert_eq!(v.verify(sig, msg, ctx, ws), res);
        }
        if let Some(prev) = ref_res {
            assert_eq!(res, prev);
        } else {
            ref_res = Some(res);
        }
    }
}

fn fuzz_parse_sk<P: SlhDsaParams>(tiers: &[u64], sk: &[u8], ws: &mut Workspace<'_>) {
    let mut ref_ok = None;
    for &mask in tiers {
        set_cap_mask(mask);
        let ok = SlhDsaSigner::<P>::from_expanded(sk, ws).is_ok();
        if let Some(prev) = ref_ok {
            assert_eq!(ok, prev);
        } else {
            ref_ok = Some(ok);
        }
    }
}

fn fuzz_sign_verify<P: SlhDsaParams>(tiers: &[u64], case: &SlhDsaSignCase, ws: &mut Workspace<'_>) {
    if case.msg.len() > 256 || case.ctx.len() > 255 {
        return;
    }
    let mut ref_pk = Vec::new();
    let mut ref_sig = Vec::new();
    let mut par_ws_buf = vec![0u8; SLHDSA_WS_BYTES + 2 * SLHDSA_PAR_SLOT_BYTES];
    let pool = MiniPool;

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut pk = vec![0u8; P::PK_BYTES];
        let mut sk = vec![0u8; P::SK_BYTES];
        SlhDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), &case.seed[..P::SEED_BYTES], ws)
            .expect("kg");

        let mut bad_sk = sk.clone();
        bad_sk[P::SK_BYTES - 1] ^= 1;
        assert_eq!(
            SlhDsaSigner::<P>::from_expanded(&bad_sk, ws).err(),
            Some(Error::InvalidKey)
        );

        let signer = SlhDsaSigner::<P>::from_expanded(&sk, ws).expect("signer");
        let mut pk2 = vec![0u8; P::PK_BYTES];
        signer.public_key(&mut pk2).expect("pk");
        assert_eq!(pk2, pk);

        let mut opts = if case.hedged {
            SlhDsaSignOpts::hedged(&case.rnd[..P::RAND_BYTES])
        } else {
            SlhDsaSignOpts::deterministic()
        };
        let mut sig = vec![0u8; P::SIG_BYTES];
        signer
            .sign(&mut sig, &case.msg, &case.ctx, opts, ws)
            .expect("sign");

        if case.use_parallel && idx == 0 {
            opts = opts.parallel(&pool);
            let mut sig_par = vec![0u8; P::SIG_BYTES];
            let mut pws = Workspace::new(&mut par_ws_buf);
            signer
                .sign(&mut sig_par, &case.msg, &case.ctx, opts, &mut pws)
                .expect("sign par");
            assert_eq!(sig_par, sig);
        }

        let verifier = SlhDsaVerifier::<P>::new(&pk).expect("verifier");
        verifier
            .verify(&sig, &case.msg, &case.ctx, ws)
            .expect("verify_prep");
        SlhDsa::<P>::verify(&pk, &sig, &case.msg, &case.ctx, ws).expect("verify_raw");

        // S4: context > 255 rejected; shifting 1 byte between ctx and msg rejected.
        let long_ctx = [0x11u8; 256];
        assert_eq!(
            verifier.verify(&sig, &case.msg, &long_ctx, ws),
            Err(Error::InvalidInput)
        );
        if !case.msg.is_empty() && case.ctx.len() < 255 {
            let mut shifted = case.ctx.clone();
            shifted.push(case.msg[0]);
            assert_eq!(
                verifier.verify(&sig, &case.msg[1..], &shifted, ws),
                Err(Error::InvalidSignature)
            );
        }

        // S2: tamper R, FORS, or hypertree byte -> rejected.
        let mut bad_sig = sig.clone();
        bad_sig[usize::from(case.flip_idx) % P::SIG_BYTES] ^= 1;
        assert_eq!(
            verifier.verify(&bad_sig, &case.msg, &case.ctx, ws),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            SlhDsa::<P>::verify(&pk, &bad_sig, &case.msg, &case.ctx, ws),
            Err(Error::InvalidSignature)
        );

        if idx == 0 {
            ref_pk = pk;
            ref_sig = sig;
        } else {
            assert_eq!(pk, ref_pk);
            assert_eq!(sig, ref_sig);
        }
    }
}

macro_rules! dispatch_all {
    ($set:expr, $fn:ident, $($arg:expr),+) => {
        match $set {
            SlhDsaAllSet::Sha2_128s => $fn::<SlhDsaSha2_128s>($($arg),+),
            SlhDsaAllSet::Sha2_128f => $fn::<SlhDsaSha2_128f>($($arg),+),
            SlhDsaAllSet::Sha2_192s => $fn::<SlhDsaSha2_192s>($($arg),+),
            SlhDsaAllSet::Sha2_192f => $fn::<SlhDsaSha2_192f>($($arg),+),
            SlhDsaAllSet::Sha2_256s => $fn::<SlhDsaSha2_256s>($($arg),+),
            SlhDsaAllSet::Sha2_256f => $fn::<SlhDsaSha2_256f>($($arg),+),
            SlhDsaAllSet::Shake128s => $fn::<SlhDsaShake128s>($($arg),+),
            SlhDsaAllSet::Shake128f => $fn::<SlhDsaShake128f>($($arg),+),
            SlhDsaAllSet::Shake192s => $fn::<SlhDsaShake192s>($($arg),+),
            SlhDsaAllSet::Shake192f => $fn::<SlhDsaShake192f>($($arg),+),
            SlhDsaAllSet::Shake256s => $fn::<SlhDsaShake256s>($($arg),+),
            SlhDsaAllSet::Shake256f => $fn::<SlhDsaShake256f>($($arg),+),
        }
    };
}

fuzz_target!(|act: SlhDsaAction| {
    let _reset = CapResetGuard;
    let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let tiers = active_tiers();

    match act {
        SlhDsaAction::Verify {
            set,
            pk,
            sig,
            msg,
            ctx,
        } => dispatch_all!(set, fuzz_verify, &tiers, &pk, &sig, &msg, &ctx, &mut ws),
        SlhDsaAction::ParseSk { set, sk } => {
            dispatch_all!(set, fuzz_parse_sk, &tiers, &sk, &mut ws)
        }
        SlhDsaAction::SignVerify(case) => match case.set {
            SlhDsaFastSet::Sha2_128f => fuzz_sign_verify::<SlhDsaSha2_128f>(&tiers, &case, &mut ws),
            SlhDsaFastSet::Sha2_192f => fuzz_sign_verify::<SlhDsaSha2_192f>(&tiers, &case, &mut ws),
            SlhDsaFastSet::Sha2_256f => fuzz_sign_verify::<SlhDsaSha2_256f>(&tiers, &case, &mut ws),
            SlhDsaFastSet::Shake128f => fuzz_sign_verify::<SlhDsaShake128f>(&tiers, &case, &mut ws),
            SlhDsaFastSet::Shake192f => fuzz_sign_verify::<SlhDsaShake192f>(&tiers, &case, &mut ws),
            SlhDsaFastSet::Shake256f => fuzz_sign_verify::<SlhDsaShake256f>(&tiers, &case, &mut ws),
        },
    }
});
