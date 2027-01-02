#![no_main]
#![deny(unsafe_code)]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use turkey::mldsa::{
    MLDSA_WS_BYTES, MlDsa, MlDsa44Params, MlDsa65Params, MlDsa87Params, MlDsaParams, MlDsaSignOpts,
    MlDsaSigner, MlDsaVerifier,
};
use turkey::{Error, Workspace, set_cap_mask};
use turkey_fuzz::mldsa_zero_t1::{ForgeSpec, SPEC_44, SPEC_65, SPEC_87, build_zero_t1_sig};
use turkey_fuzz::{CapResetGuard, active_tiers};

#[derive(Arbitrary, Debug, Clone, Copy)]
enum HintMutation {
    Swapped,
    Repeated,
    DirtyPadding(u8),
    FallingCounter,
    CounterOverOmega(u8),
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum NormEdge {
    LastLegalPos,
    LastLegalNeg,
    FirstIllegalPos,
    FirstIllegalNeg,
    UseHintSweep,
}

#[derive(Arbitrary, Debug)]
struct ZeroT1Case {
    level: u8,
    rho: [u8; 32],
    msg: [u8; 16],
    poly_idx: u8,
    coeff_idx: u8,
    edge: NormEdge,
    hint_seed: [u8; 16],
}

#[derive(Arbitrary, Debug)]
struct SignVerifyCase {
    level: u8,
    seed: [u8; 32],
    rnd: [u8; 32],
    msg: Vec<u8>,
    ctx: Vec<u8>,
    flip_idx: u16,
    tight_ws: bool,
}

#[derive(Arbitrary, Debug)]
enum MlDsaAction {
    /// D1: Five single-reason hint mutations on a valid signature.
    HintMutate {
        level: u8,
        seed: [u8; 32],
        msg: [u8; 32],
        mutation: HintMutation,
    },
    /// D2 & D3: Zero-t1 forgery isolating the z-norm check and end-to-end UseHint.
    ZeroT1Forge(ZeroT1Case),
    /// D4 & D5: Lengths, arbitrary pk/sig parsing, and context framing boundaries.
    VerifyRawAndFraming {
        level: u8,
        pk: Vec<u8>,
        sig: Vec<u8>,
        msg: Vec<u8>,
        ctx: Vec<u8>,
    },
    /// D6: Full sign/verify + MlDsaMu + tight-workspace row-by-row fallback.
    SignVerify(SignVerifyCase),
    /// D7: Private key decode with targeted out-of-range s1/s2 eta nibbles.
    ParseSk {
        level: u8,
        seed: [u8; 32],
        corrupt_byte: u16,
        corrupt_val: u8,
        raw_sk: Vec<u8>,
        use_raw: bool,
    },
}

fn spec_for(level: u8) -> ForgeSpec {
    match level % 3 {
        0 => SPEC_44,
        1 => SPEC_65,
        _ => SPEC_87,
    }
}

fn fuzz_hint_mutate<P: MlDsaParams>(
    spec: ForgeSpec,
    tiers: &[u64],
    seed: &[u8; 32],
    msg: &[u8; 32],
    mutation: HintMutation,
    ws: &mut Workspace<'_>,
) {
    let mut pk = vec![0u8; P::PK_BYTES];
    let mut sk = vec![0u8; P::SK_BYTES];
    MlDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), seed, ws).expect("kg");
    let signer = MlDsaSigner::<P>::from_seed(seed, ws).expect("signer");
    let mut sig = vec![0u8; P::SIG_BYTES];
    signer
        .sign(&mut sig, msg, b"", MlDsaSignOpts::deterministic(), ws)
        .expect("sign");

    let h_off = P::SIG_BYTES - (spec.omega + spec.k);
    let mut mutated = sig.clone();
    let h = &mut mutated[h_off..];
    let total = usize::from(h[spec.omega + spec.k - 1]);

    let applied = match mutation {
        HintMutation::Swapped => {
            let mut prev = 0usize;
            let mut ok = false;
            for r in 0..spec.k {
                let end = usize::from(h[spec.omega + r]);
                if end >= prev + 2 {
                    h.swap(prev, prev + 1);
                    ok = true;
                    break;
                }
                prev = end;
            }
            ok
        }
        HintMutation::Repeated => {
            if total > 0 && total < spec.omega {
                let mut prev = 0usize;
                let mut ok = false;
                for r in 0..spec.k {
                    let end = usize::from(h[spec.omega + r]);
                    if end > prev {
                        let dup = h[prev];
                        for p in (prev + 1..=total).rev() {
                            h[p] = h[p - 1];
                        }
                        h[prev] = dup;
                        for r2 in r..spec.k {
                            h[spec.omega + r2] += 1;
                        }
                        ok = true;
                        break;
                    }
                    prev = end;
                }
                ok
            } else {
                false
            }
        }
        HintMutation::DirtyPadding(val) => {
            if total < spec.omega {
                h[total] = val | 1;
                true
            } else {
                false
            }
        }
        HintMutation::FallingCounter => {
            let mut ok = false;
            for r in 1..spec.k {
                let prev = h[spec.omega + r - 1];
                if prev > 0 {
                    h[spec.omega + r] = prev - 1;
                    ok = true;
                    break;
                }
            }
            ok
        }
        HintMutation::CounterOverOmega(choice) => {
            let bad = if (choice & 1) == 0 {
                (spec.omega + 1) as u8
            } else {
                255u8
            };
            h[spec.omega + spec.k - 1] = bad;
            true
        }
    };

    if !applied {
        return;
    }

    for &mask in tiers {
        set_cap_mask(mask);
        assert_eq!(
            MlDsa::<P>::verify(&pk, &mutated, msg, b"", ws),
            Err(Error::InvalidSignature)
        );
        let v = MlDsaVerifier::<P>::new(&pk, ws).expect("verifier");
        assert_eq!(
            v.verify(&mutated, msg, b"", ws),
            Err(Error::InvalidSignature)
        );
    }
}

fn fuzz_zero_t1<P: MlDsaParams>(
    spec: ForgeSpec,
    tiers: &[u64],
    case: &ZeroT1Case,
    ws: &mut Workspace<'_>,
) {
    let mut z_polys = vec![[0i32; 256]; spec.l];
    let limit = spec.gamma1 - spec.beta;
    let p_i = usize::from(case.poly_idx) % spec.l;
    let c_i = usize::from(case.coeff_idx);

    let (val, expect_ok) = match case.edge {
        NormEdge::LastLegalPos => (limit - 1, true),
        NormEdge::LastLegalNeg => (-(limit - 1), true),
        NormEdge::FirstIllegalPos => (limit, false),
        NormEdge::FirstIllegalNeg => (-limit, false),
        NormEdge::UseHintSweep => (0, true),
    };

    // Populate a non-trivial small z vector so A*z exercises arbitrary residues across all rows.
    for (j, poly) in z_polys.iter_mut().enumerate() {
        for (n, slot) in poly.iter_mut().enumerate() {
            let b = case.hint_seed[(j * 7 + n) % case.hint_seed.len()];
            *slot = i32::from(b) - 128;
        }
    }
    if !matches!(case.edge, NormEdge::UseHintSweep) {
        z_polys[p_i][c_i] = val;
    }

    // Build well-formed strictly increasing hints (total <= omega) to exercise UseHint end-to-end.
    let mut hint_rows: Vec<Vec<u8>> = vec![Vec::new(); spec.k];
    let mut used = 0usize;
    for (r, row) in hint_rows.iter_mut().enumerate() {
        let count = usize::from(case.hint_seed[r % case.hint_seed.len()] % 6);
        let mut idx = case.hint_seed[(r + 5) % case.hint_seed.len()] % 32;
        for _ in 0..count {
            if used >= spec.omega {
                break;
            }
            row.push(idx);
            used += 1;
            let step = 1 + (case.hint_seed[(used + r) % case.hint_seed.len()] % 23);
            match idx.checked_add(step) {
                Some(next) => idx = next,
                None => break,
            }
        }
    }

    let (pk, sig) = build_zero_t1_sig(spec, &case.rho, &case.msg, b"", &z_polys, &hint_rows);

    for &mask in tiers {
        set_cap_mask(mask);
        let raw_res = MlDsa::<P>::verify(&pk, &sig, &case.msg, b"", ws);
        let v = MlDsaVerifier::<P>::new(&pk, ws).expect("zero-t1 verifier");
        let prep_res = v.verify(&sig, &case.msg, b"", ws);
        if expect_ok {
            assert_eq!(raw_res, Ok(()), "zero-t1 legal sig rejected (raw)");
            assert_eq!(prep_res, Ok(()), "zero-t1 legal sig rejected (prep)");
        } else {
            assert_eq!(raw_res, Err(Error::InvalidSignature));
            assert_eq!(prep_res, Err(Error::InvalidSignature));
        }
    }
}

fn fuzz_verify<P: MlDsaParams>(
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
        let res = MlDsa::<P>::verify(pk, sig, msg, ctx, ws);
        if let Ok(v) = MlDsaVerifier::<P>::new(pk, ws) {
            assert_eq!(v.verify(sig, msg, ctx, ws), res);
        }
        if let Some(prev) = ref_res {
            assert_eq!(res, prev);
        } else {
            ref_res = Some(res);
        }
    }
}

fn fuzz_parse_sk<P: MlDsaParams>(
    tiers: &[u64],
    seed: &[u8; 32],
    corrupt_byte: u16,
    corrupt_val: u8,
    raw_sk: &[u8],
    use_raw: bool,
    ws: &mut Workspace<'_>,
) {
    let sk_buf = if use_raw {
        raw_sk.to_vec()
    } else {
        let mut pk = vec![0u8; P::PK_BYTES];
        let mut sk = vec![0u8; P::SK_BYTES];
        MlDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), seed, ws).expect("kg");
        let pos = 128 + (usize::from(corrupt_byte) % (P::SK_BYTES - 128));
        sk[pos] = corrupt_val;
        sk
    };

    let mut ref_ok = None;
    for &mask in tiers {
        set_cap_mask(mask);
        let ok = MlDsaSigner::<P>::from_expanded(&sk_buf, ws).is_ok();
        if let Some(prev) = ref_ok {
            assert_eq!(ok, prev);
        } else {
            ref_ok = Some(ok);
        }
    }
}

fn fuzz_sign_verify<P: MlDsaParams>(tiers: &[u64], case: &SignVerifyCase, ws: &mut Workspace<'_>) {
    let msg = case.msg.as_slice();
    let ctx = case.ctx.as_slice();
    if msg.len() > 1024 || ctx.len() > 255 {
        return;
    }
    let split = msg.len() / 2;
    let mut ref_pk = Vec::new();
    let mut ref_sig = Vec::new();

    // Tight workspace forces row-by-row ExpandA fallback in keygen and verify.
    let mut small_ws_buf = vec![0u8; MLDSA_WS_BYTES / 2];

    for (idx, &mask) in tiers.iter().enumerate() {
        set_cap_mask(mask);
        let mut pk = vec![0u8; P::PK_BYTES];
        let mut sk = vec![0u8; P::SK_BYTES];
        MlDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), &case.seed, ws).expect("kg");

        let signer_seed = MlDsaSigner::<P>::from_seed(&case.seed, ws).expect("signer_seed");
        let signer_exp = MlDsaSigner::<P>::from_expanded(&sk, ws).expect("signer_exp");
        let verifier = MlDsaVerifier::<P>::new(&pk, ws).expect("verifier");

        let mut sig_det = vec![0u8; P::SIG_BYTES];
        let mut sig_exp = vec![0u8; P::SIG_BYTES];
        signer_seed
            .sign(&mut sig_det, msg, ctx, MlDsaSignOpts::deterministic(), ws)
            .expect("sign_seed");
        signer_exp
            .sign(&mut sig_exp, msg, ctx, MlDsaSignOpts::deterministic(), ws)
            .expect("sign_exp");
        assert_eq!(sig_det, sig_exp);

        if case.tight_ws {
            let mut tws = Workspace::new(&mut small_ws_buf);
            if let Err(e) = MlDsa::<P>::verify(&pk, &sig_det, msg, ctx, &mut tws) {
                assert_eq!(e, Error::BufferTooSmall);
            }
        }
        MlDsa::<P>::verify(&pk, &sig_det, msg, ctx, ws).expect("verify_raw");
        verifier
            .verify(&sig_det, msg, ctx, ws)
            .expect("verify_prep");

        // D5: context > 255 rejected; shifting 1 byte between ctx and msg rejected.
        let long_ctx = [0x42u8; 256];
        assert_eq!(
            MlDsa::<P>::verify(&pk, &sig_det, msg, &long_ctx, ws),
            Err(Error::InvalidInput)
        );
        if !msg.is_empty() && ctx.len() < 255 {
            let mut shifted_ctx = ctx.to_vec();
            shifted_ctx.push(msg[0]);
            assert_eq!(
                verifier.verify(&sig_det, &msg[1..], &shifted_ctx, ws),
                Err(Error::InvalidSignature)
            );
        }

        let mut mu_b = signer_seed.mu_builder(ctx).expect("mu_b");
        mu_b.update(&msg[..split]);
        mu_b.update(&msg[split..]);
        let mu = mu_b.finalize();
        let mut sig_mu = vec![0u8; P::SIG_BYTES];
        signer_seed
            .sign_mu(&mut sig_mu, &mu, MlDsaSignOpts::deterministic(), ws)
            .expect("sign_mu");
        assert_eq!(sig_mu, sig_det);
        verifier.verify_mu(&sig_det, &mu, ws).expect("verify_mu");

        let mut sig_hedged = vec![0u8; P::SIG_BYTES];
        signer_seed
            .sign(
                &mut sig_hedged,
                msg,
                ctx,
                MlDsaSignOpts::hedged(&case.rnd).checked(),
                ws,
            )
            .expect("sign_hedged");
        verifier
            .verify(&sig_hedged, msg, ctx, ws)
            .expect("verify_hedged");

        let mut bad_sig = sig_det.clone();
        bad_sig[usize::from(case.flip_idx) % P::SIG_BYTES] ^= 1;
        assert_eq!(
            verifier.verify(&bad_sig, msg, ctx, ws),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            MlDsa::<P>::verify(&pk, &bad_sig, msg, ctx, ws),
            Err(Error::InvalidSignature)
        );

        if idx == 0 {
            ref_pk = pk;
            ref_sig = sig_det;
        } else {
            assert_eq!(pk, ref_pk);
            assert_eq!(sig_det, ref_sig);
        }
    }
}

fuzz_target!(|act: MlDsaAction| {
    let _reset = CapResetGuard;
    let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
    let mut ws = Workspace::new(&mut ws_buf);
    let tiers = active_tiers();

    match act {
        MlDsaAction::HintMutate {
            level,
            seed,
            msg,
            mutation,
        } => {
            let spec = spec_for(level);
            match level % 3 {
                0 => {
                    fuzz_hint_mutate::<MlDsa44Params>(spec, &tiers, &seed, &msg, mutation, &mut ws)
                }
                1 => {
                    fuzz_hint_mutate::<MlDsa65Params>(spec, &tiers, &seed, &msg, mutation, &mut ws)
                }
                _ => {
                    fuzz_hint_mutate::<MlDsa87Params>(spec, &tiers, &seed, &msg, mutation, &mut ws)
                }
            }
        }
        MlDsaAction::ZeroT1Forge(case) => {
            let spec = spec_for(case.level);
            match case.level % 3 {
                0 => fuzz_zero_t1::<MlDsa44Params>(spec, &tiers, &case, &mut ws),
                1 => fuzz_zero_t1::<MlDsa65Params>(spec, &tiers, &case, &mut ws),
                _ => fuzz_zero_t1::<MlDsa87Params>(spec, &tiers, &case, &mut ws),
            }
        }
        MlDsaAction::VerifyRawAndFraming {
            level,
            pk,
            sig,
            msg,
            ctx,
        } => match level % 3 {
            0 => fuzz_verify::<MlDsa44Params>(&tiers, &pk, &sig, &msg, &ctx, &mut ws),
            1 => fuzz_verify::<MlDsa65Params>(&tiers, &pk, &sig, &msg, &ctx, &mut ws),
            _ => fuzz_verify::<MlDsa87Params>(&tiers, &pk, &sig, &msg, &ctx, &mut ws),
        },
        MlDsaAction::ParseSk {
            level,
            seed,
            corrupt_byte,
            corrupt_val,
            raw_sk,
            use_raw,
        } => match level % 3 {
            0 => fuzz_parse_sk::<MlDsa44Params>(
                &tiers,
                &seed,
                corrupt_byte,
                corrupt_val,
                &raw_sk,
                use_raw,
                &mut ws,
            ),
            1 => fuzz_parse_sk::<MlDsa65Params>(
                &tiers,
                &seed,
                corrupt_byte,
                corrupt_val,
                &raw_sk,
                use_raw,
                &mut ws,
            ),
            _ => fuzz_parse_sk::<MlDsa87Params>(
                &tiers,
                &seed,
                corrupt_byte,
                corrupt_val,
                &raw_sk,
                use_raw,
                &mut ws,
            ),
        },
        MlDsaAction::SignVerify(case) => match case.level % 3 {
            0 => fuzz_sign_verify::<MlDsa44Params>(&tiers, &case, &mut ws),
            1 => fuzz_sign_verify::<MlDsa65Params>(&tiers, &case, &mut ws),
            _ => fuzz_sign_verify::<MlDsa87Params>(&tiers, &case, &mut ws),
        },
    }
});
