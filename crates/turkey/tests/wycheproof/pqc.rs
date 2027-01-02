use turkey::Workspace;
use turkey::mldsa::{
    MLDSA_MU_BYTES, MLDSA_RAND_BYTES, MLDSA_SEED_BYTES, MlDsa, MlDsa44Params, MlDsa65Params,
    MlDsa87Params, MlDsaParams, MlDsaSignOpts, MlDsaSigner, MlDsaVerifier,
};
use turkey::mlkem::{
    MLKEM_RAND_BYTES, MLKEM_SEED_BYTES, MLKEM_SS_BYTES, MlKem, MlKem512Params, MlKem768Params,
    MlKem1024Params, MlKemDk, MlKemEk, MlKemParams,
};
use turkey::slhdsa::{
    SlhDsa, SlhDsaParams, SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s,
    SlhDsaSha2_256f, SlhDsaSha2_256s, SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f,
    SlhDsaShake192s, SlhDsaShake256f, SlhDsaShake256s, SlhDsaSignOpts, SlhDsaSigner,
    SlhDsaVerifier,
};

use super::format::{
    Expect, FLAG_MLDSA_FROM_SEED, FLAG_MLDSA_INTERNAL_MU, FLAG_MLDSA_RANDOMIZED,
    FLAG_SLHDSA_INTERNAL, FLAG_SLHDSA_RANDOMIZED, OP_MLDSA_SIGN, OP_MLDSA_VERIFY,
    OP_MLKEM_DECAPS_EXP, OP_MLKEM_DECAPS_SEED, OP_MLKEM_ENCAPS, OP_MLKEM_KEYGEN, OP_SLHDSA_KEYGEN,
    OP_SLHDSA_SIGN, OP_SLHDSA_VERIFY, Stats, VecRecord,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum MlKemDecapsMode {
    FromSeed,
    FromExpanded,
}

pub fn dispatch(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) -> bool {
    match rec.op {
        OP_MLKEM_KEYGEN => dispatch_mlkem_keygen(rec, ws, stats),
        OP_MLKEM_ENCAPS => dispatch_mlkem_encaps(rec, ws, stats),
        OP_MLKEM_DECAPS_SEED => dispatch_mlkem_decaps(rec, MlKemDecapsMode::FromSeed, ws, stats),
        OP_MLKEM_DECAPS_EXP => dispatch_mlkem_decaps(rec, MlKemDecapsMode::FromExpanded, ws, stats),
        OP_MLDSA_VERIFY => dispatch_mldsa_verify(rec, ws, stats),
        OP_MLDSA_SIGN => dispatch_mldsa_sign(rec, ws, stats),
        OP_SLHDSA_KEYGEN => dispatch_slhdsa_keygen(rec, ws, stats),
        OP_SLHDSA_SIGN => dispatch_slhdsa_sign(rec, ws, stats),
        OP_SLHDSA_VERIFY => dispatch_slhdsa_verify(rec, ws, stats),
        _ => return false,
    }
    true
}

fn dispatch_mlkem_keygen(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    match rec.flags & 3 {
        0 => run_mlkem_keygen::<MlKem512Params>(rec, ws, stats),
        1 => run_mlkem_keygen::<MlKem768Params>(rec, ws, stats),
        2 => run_mlkem_keygen::<MlKem1024Params>(rec, ws, stats),
        _ => stats.fail("mlkem_keygen", rec.tc_id, "invalid level"),
    }
}

fn run_mlkem_keygen<P: MlKemParams>(
    rec: &VecRecord<'_>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    let seed = rec.field(0);
    let exp_ek = rec.field(1);
    let exp_dk = rec.field(2);

    let Ok(seed_arr): Result<&[u8; MLKEM_SEED_BYTES], _> = seed.try_into() else {
        if rec.expect == Expect::Valid {
            stats.fail("mlkem_keygen", rec.tc_id, "bad seed len on valid test");
        } else {
            stats.pass();
        }
        return;
    };

    let mut ek = vec![0u8; P::EK_BYTES];
    let mut dk = vec![0u8; P::DK_BYTES];
    if MlKem::<P>::keygen_from_seed(&mut ek, Some(&mut dk), seed_arr, ws).is_err()
        || ek != exp_ek
        || dk != exp_dk
    {
        stats.fail("mlkem_keygen", rec.tc_id, "ek/dk mismatch");
        return;
    }
    stats.pass();
}

fn dispatch_mlkem_encaps(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    match rec.flags & 3 {
        0 => run_mlkem_encaps::<MlKem512Params>(rec, ws, stats),
        1 => run_mlkem_encaps::<MlKem768Params>(rec, ws, stats),
        2 => run_mlkem_encaps::<MlKem1024Params>(rec, ws, stats),
        _ => stats.fail("mlkem_encaps", rec.tc_id, "invalid level"),
    }
}

fn run_mlkem_encaps<P: MlKemParams>(
    rec: &VecRecord<'_>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    let ek = rec.field(0);
    let m = rec.field(1);
    let exp_c = rec.field(2);
    let exp_k = rec.field(3);

    let Ok(m_arr): Result<&[u8; MLKEM_RAND_BYTES], _> = m.try_into() else {
        if rec.expect == Expect::Valid {
            stats.fail("mlkem_encaps", rec.tc_id, "bad m len on valid test");
        } else {
            stats.pass();
        }
        return;
    };

    let mut ct_raw = vec![0x5au8; P::CT_BYTES];
    let mut ss_raw = [0x5au8; MLKEM_SS_BYTES];
    let rc_raw = MlKem::<P>::encaps(&mut ct_raw, &mut ss_raw, ek, m_arr, ws);

    let mut ct_prep = vec![0x5au8; P::CT_BYTES];
    let mut ss_prep = [0x5au8; MLKEM_SS_BYTES];
    let prep_init = MlKemEk::<P>::new(ek, ws);
    let rc_prep = match &prep_init {
        Ok(handle) => handle.encaps(&mut ct_prep, &mut ss_prep, m_arr, ws),
        Err(e) => Err(*e),
    };

    if rec.expect == Expect::Valid {
        if rc_raw.is_err()
            || rc_prep.is_err()
            || ct_raw != exp_c
            || &ss_raw[..] != exp_k
            || ct_prep != exp_c
            || &ss_prep[..] != exp_k
        {
            stats.fail("mlkem_encaps", rec.tc_id, "encaps mismatch");
            return;
        }
    } else if rc_raw.is_ok() || rc_prep.is_ok() {
        stats.fail("mlkem_encaps", rec.tc_id, "invalid ek accepted");
        return;
    } else if ct_raw.iter().any(|&b| b != 0) || ss_raw.iter().any(|&b| b != 0) {
        stats.fail("mlkem_encaps", rec.tc_id, "failed encaps did not wipe");
        return;
    }
    stats.pass();
}

fn dispatch_mlkem_decaps(
    rec: &VecRecord<'_>,
    mode: MlKemDecapsMode,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    match rec.flags & 3 {
        0 => run_mlkem_decaps::<MlKem512Params>(rec, mode, ws, stats),
        1 => run_mlkem_decaps::<MlKem768Params>(rec, mode, ws, stats),
        2 => run_mlkem_decaps::<MlKem1024Params>(rec, mode, ws, stats),
        _ => stats.fail("mlkem_decaps", rec.tc_id, "invalid level"),
    }
}

fn run_mlkem_decaps<P: MlKemParams>(
    rec: &VecRecord<'_>,
    mode: MlKemDecapsMode,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    let from_seed = mode == MlKemDecapsMode::FromSeed;
    let name = match mode {
        MlKemDecapsMode::FromSeed => "mlkem_decaps_seed",
        MlKemDecapsMode::FromExpanded => "mlkem_decaps_exp",
    };
    let key = rec.field(0);
    let ct = rec.field(1);
    let exp_k = rec.field(2);

    let want_key_len = if from_seed {
        MLKEM_SEED_BYTES
    } else {
        P::DK_BYTES
    };
    if key.len() != want_key_len || ct.len() != P::CT_BYTES {
        if rec.expect == Expect::Valid {
            stats.fail(name, rec.tc_id, "bad lengths on valid test");
        } else {
            stats.pass();
        }
        return;
    }

    let dk_handle = match mode {
        MlKemDecapsMode::FromSeed => {
            let Ok(seed_arr): Result<&[u8; MLKEM_SEED_BYTES], _> = key.try_into() else {
                stats.fail(name, rec.tc_id, "seed length mismatch");
                return;
            };
            MlKemDk::<P>::from_seed(seed_arr, ws)
        }
        MlKemDecapsMode::FromExpanded => MlKemDk::<P>::from_expanded(key, ws),
    };

    let mut ss_prep = [0x5au8; MLKEM_SS_BYTES];
    let rc_prep = match &dk_handle {
        Ok(h) => h.decaps(&mut ss_prep, ct, ws),
        Err(e) => Err(*e),
    };

    let mut ss_raw = [0x5au8; MLKEM_SS_BYTES];
    let rc_raw = if from_seed {
        Ok(())
    } else {
        MlKem::<P>::decaps(&mut ss_raw, key, ct, ws)
    };

    if rec.expect == Expect::Valid {
        let raw_ok = from_seed || (rc_raw.is_ok() && &ss_raw[..] == exp_k);
        if rc_prep.is_err() || &ss_prep[..] != exp_k || !raw_ok {
            stats.fail(name, rec.tc_id, "decaps mismatch");
            return;
        }
        if rec.tc_id % 16 == 0
            && let Ok(h) = &dk_handle
        {
            let mut ss_chk = [0x5au8; MLKEM_SS_BYTES];
            if h.decaps_checked(&mut ss_chk, ct, ws).is_err() || &ss_chk[..] != exp_k {
                stats.fail(name, rec.tc_id, "decaps_checked mismatch");
                return;
            }
        }
    } else {
        let raw_accepted = !from_seed && rc_raw.is_ok();
        if rc_prep.is_ok() || raw_accepted {
            stats.fail(name, rec.tc_id, "invalid dk accepted");
            return;
        }
        if !from_seed && ss_raw.iter().any(|&b| b != 0) {
            stats.fail(name, rec.tc_id, "failed raw decaps did not wipe ss_out");
            return;
        }
    }
    stats.pass();
}

fn dispatch_mldsa_verify(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    match rec.flags & 3 {
        0 => run_mldsa_verify::<MlDsa44Params>(rec, ws, stats),
        1 => run_mldsa_verify::<MlDsa65Params>(rec, ws, stats),
        2 => run_mldsa_verify::<MlDsa87Params>(rec, ws, stats),
        _ => stats.fail("mldsa_verify", rec.tc_id, "invalid level"),
    }
}

fn run_mldsa_verify<P: MlDsaParams>(
    rec: &VecRecord<'_>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    let pk = rec.field(0);
    let msg = rec.field(1);
    let ctx = rec.field(2);
    let sig = rec.field(3);

    let rc_raw = MlDsa::<P>::verify(pk, sig, msg, ctx, ws);
    let rc_prep = match MlDsaVerifier::<P>::new(pk, ws) {
        Ok(v) => v.verify(sig, msg, ctx, ws),
        Err(e) => Err(e),
    };

    if rec.expect == Expect::Valid {
        if rc_raw.is_err() || rc_prep.is_err() {
            stats.fail("mldsa_verify", rec.tc_id, "valid signature rejected");
            return;
        }
    } else if rc_raw.is_ok() || rc_prep.is_ok() {
        stats.fail("mldsa_verify", rec.tc_id, "invalid signature accepted");
        return;
    }
    stats.pass();
}

fn dispatch_mldsa_sign(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    match rec.flags & 3 {
        0 => run_mldsa_sign::<MlDsa44Params>(rec, ws, stats),
        1 => run_mldsa_sign::<MlDsa65Params>(rec, ws, stats),
        2 => run_mldsa_sign::<MlDsa87Params>(rec, ws, stats),
        _ => stats.fail("mldsa_sign", rec.tc_id, "invalid level"),
    }
}

fn run_mldsa_sign<P: MlDsaParams>(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    let from_seed = (rec.flags & FLAG_MLDSA_FROM_SEED) != 0;
    let internal_mu = (rec.flags & FLAG_MLDSA_INTERNAL_MU) != 0;
    let randomized = (rec.flags & FLAG_MLDSA_RANDOMIZED) != 0;

    let key = rec.field(0);
    let payload = rec.field(1);
    let ctx = rec.field(2);
    let rnd = rec.field(3);
    let exp_sig = rec.field(4);

    let want_key_len = if from_seed {
        MLDSA_SEED_BYTES
    } else {
        P::SK_BYTES
    };
    if key.len() != want_key_len
        || (internal_mu && payload.len() != MLDSA_MU_BYTES)
        || (randomized && rnd.len() != MLDSA_RAND_BYTES)
    {
        if rec.expect == Expect::Valid {
            stats.fail("mldsa_sign", rec.tc_id, "bad lengths on valid sign test");
        } else {
            stats.pass();
        }
        return;
    }

    let signer_res = if from_seed {
        let Ok(seed_arr): Result<&[u8; MLDSA_SEED_BYTES], _> = key.try_into() else {
            stats.fail("mldsa_sign", rec.tc_id, "seed length mismatch");
            return;
        };
        MlDsaSigner::<P>::from_seed(seed_arr, ws)
    } else {
        MlDsaSigner::<P>::from_expanded(key, ws)
    };

    let mut sig_out = vec![0x5au8; P::SIG_BYTES];
    let use_checked = rec.expect == Expect::Valid && rec.tc_id % 8 == 0;
    let rc = match signer_res {
        Err(e) => Err(e),
        Ok(signer) => {
            let mut opts = if randomized {
                let Ok(rnd_arr): Result<&[u8; MLDSA_RAND_BYTES], _> = rnd.try_into() else {
                    stats.fail("mldsa_sign", rec.tc_id, "rnd length mismatch");
                    return;
                };
                MlDsaSignOpts::hedged(rnd_arr)
            } else {
                MlDsaSignOpts::deterministic()
            };
            if use_checked {
                opts = opts.checked();
            }
            if internal_mu {
                let Ok(mu_arr): Result<&[u8; MLDSA_MU_BYTES], _> = payload.try_into() else {
                    stats.fail("mldsa_sign", rec.tc_id, "mu length mismatch");
                    return;
                };
                signer.sign_mu(&mut sig_out, mu_arr, opts, ws)
            } else {
                signer.sign(&mut sig_out, payload, ctx, opts, ws)
            }
        }
    };

    if rec.expect == Expect::Valid {
        if rc.is_err() || sig_out != exp_sig {
            stats.fail("mldsa_sign", rec.tc_id, "signature mismatch");
            return;
        }
    } else if rc.is_ok() {
        stats.fail("mldsa_sign", rec.tc_id, "invalid sign succeeded");
        return;
    }
    stats.pass();
}

macro_rules! dispatch_slhdsa {
    ($pid:expr, $func:ident, $rec:expr, $ws:expr, $stats:expr, $suite:literal) => {
        match $pid {
            0 => $func::<SlhDsaSha2_128s>($rec, $ws, $stats),
            1 => $func::<SlhDsaSha2_128f>($rec, $ws, $stats),
            2 => $func::<SlhDsaSha2_192s>($rec, $ws, $stats),
            3 => $func::<SlhDsaSha2_192f>($rec, $ws, $stats),
            4 => $func::<SlhDsaSha2_256s>($rec, $ws, $stats),
            5 => $func::<SlhDsaSha2_256f>($rec, $ws, $stats),
            6 => $func::<SlhDsaShake128s>($rec, $ws, $stats),
            7 => $func::<SlhDsaShake128f>($rec, $ws, $stats),
            8 => $func::<SlhDsaShake192s>($rec, $ws, $stats),
            9 => $func::<SlhDsaShake192f>($rec, $ws, $stats),
            10 => $func::<SlhDsaShake256s>($rec, $ws, $stats),
            11 => $func::<SlhDsaShake256f>($rec, $ws, $stats),
            _ => $stats.fail($suite, $rec.tc_id, "invalid SLH-DSA param id"),
        }
    };
}

fn dispatch_slhdsa_keygen(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    dispatch_slhdsa!(
        rec.flags & 0x0f,
        run_slhdsa_keygen,
        rec,
        ws,
        stats,
        "slhdsa_keygen"
    );
}

fn run_slhdsa_keygen<P: SlhDsaParams>(
    rec: &VecRecord<'_>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    let seed = rec.field(0);
    let exp_pk = rec.field(1);
    let exp_sk = rec.field(2);

    let mut pk = vec![0u8; P::PK_BYTES];
    let mut sk = vec![0u8; P::SK_BYTES];
    if SlhDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), seed, ws).is_err()
        || pk != exp_pk
        || sk != exp_sk
    {
        stats.fail("slhdsa_keygen", rec.tc_id, "pk/sk mismatch");
        return;
    }
    stats.pass();
}

fn dispatch_slhdsa_sign(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    dispatch_slhdsa!(
        rec.flags & 0x0f,
        run_slhdsa_sign,
        rec,
        ws,
        stats,
        "slhdsa_sign"
    );
}

fn run_slhdsa_sign<P: SlhDsaParams>(
    rec: &VecRecord<'_>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    // Public API exposes FIPS 205 pure mode (domain-separated M'); skip internal-interface vectors.
    if (rec.flags & FLAG_SLHDSA_INTERNAL) != 0 {
        stats.skip();
        return;
    }
    let is_rand = (rec.flags & FLAG_SLHDSA_RANDOMIZED) != 0;
    let sk = rec.field(0);
    let exp_pk = rec.field(1);
    let msg = rec.field(2);
    let ctx = rec.field(3);
    let rnd = rec.field(4);
    let exp_sig = rec.field(5);

    let Ok(signer) = SlhDsaSigner::<P>::from_expanded(sk, ws) else {
        stats.fail("slhdsa_sign", rec.tc_id, "signer from_expanded failed");
        return;
    };
    let mut got_pk = vec![0u8; P::PK_BYTES];
    if signer.public_key(&mut got_pk).is_err() || got_pk != exp_pk {
        stats.fail("slhdsa_sign", rec.tc_id, "signer public_key mismatch");
        return;
    }

    let mut sig = vec![0u8; P::SIG_BYTES];
    let opts = if is_rand {
        SlhDsaSignOpts::hedged(rnd)
    } else {
        SlhDsaSignOpts::deterministic()
    };
    let rc = signer.sign(&mut sig, msg, ctx, opts, ws);
    if rc.is_err() || sig != exp_sig {
        stats.fail("slhdsa_sign", rec.tc_id, "signature mismatch");
        return;
    }
    stats.pass();
}

fn dispatch_slhdsa_verify(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    dispatch_slhdsa!(
        rec.flags & 0x0f,
        run_slhdsa_verify,
        rec,
        ws,
        stats,
        "slhdsa_verify"
    );
}

fn run_slhdsa_verify<P: SlhDsaParams>(
    rec: &VecRecord<'_>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    if (rec.flags & FLAG_SLHDSA_INTERNAL) != 0 {
        stats.skip();
        return;
    }
    let pk = rec.field(0);
    let msg = rec.field(1);
    let ctx = rec.field(2);
    let sig = rec.field(3);

    let rc_raw = SlhDsa::<P>::verify(pk, sig, msg, ctx, ws);
    let rc_prep = match SlhDsaVerifier::<P>::new(pk) {
        Ok(v) => v.verify(sig, msg, ctx, ws),
        Err(e) => Err(e),
    };

    if rec.expect == Expect::Valid {
        if rc_raw.is_err() || rc_prep.is_err() {
            stats.fail("slhdsa_verify", rec.tc_id, "valid signature rejected");
            return;
        }
    } else if rc_raw.is_ok() || rc_prep.is_ok() {
        stats.fail("slhdsa_verify", rec.tc_id, "invalid signature accepted");
        return;
    }
    stats.pass();
}
