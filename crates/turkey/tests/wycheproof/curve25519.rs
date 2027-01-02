use turkey::curve25519::{
    ED25519_PK_BYTES, ED25519_SEED_BYTES, ED25519_SIG_BYTES, Ed25519, Ed25519BatchItem,
    Ed25519Signer, Ed25519Verifier, X25519, X25519_PK_BYTES, X25519_SK_BYTES, X25519_SS_BYTES,
    X25519Peer,
};
use turkey::xwing::{
    XWING_CT_BYTES, XWING_DK_BYTES, XWING_EK_BYTES, XWING_ENCAPS_RAND_BYTES, XWING_SEED_BYTES,
    XWING_SS_BYTES, XWing, XWingDk, XWingEk,
};
use turkey::{Error, Workspace};

use super::format::{
    Expect, FLAG_ED25519_MIXED_ORDER, FLAG_ED25519_SMALL_ORDER, FLAG_X25519_ZERO_SHARED,
    OP_ED25519_SIGN, OP_ED25519_VERIFY, OP_X25519, OP_XWING, Stats, VecRecord,
};

const MAX_BATCH_QUEUE: usize = 256;

const BATCH_RND: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x0f,
];

pub struct Ed25519BatchQueue<'a> {
    items: Vec<Ed25519BatchItem<'a>>,
    expected: Vec<bool>,
    tc_ids: Vec<u32>,
}

impl<'a> Ed25519BatchQueue<'a> {
    pub fn new() -> Self {
        Self {
            items: Vec::with_capacity(MAX_BATCH_QUEUE),
            expected: Vec::with_capacity(MAX_BATCH_QUEUE),
            tc_ids: Vec::with_capacity(MAX_BATCH_QUEUE),
        }
    }

    fn push(
        &mut self,
        item: Ed25519BatchItem<'a>,
        want_ok: bool,
        tc_id: u32,
        ws: &mut Workspace<'_>,
        stats: &mut Stats,
    ) {
        if self.items.len() == MAX_BATCH_QUEUE {
            self.flush(ws, stats);
        }
        self.items.push(item);
        self.expected.push(want_ok);
        self.tc_ids.push(tc_id);
    }

    pub fn flush(&mut self, ws: &mut Workspace<'_>, stats: &mut Stats) {
        if self.items.is_empty() {
            return;
        }
        let mut valid_out = vec![false; self.items.len()];
        if Ed25519::verify_batch_filter(&mut valid_out, &self.items, &BATCH_RND, ws).is_err() {
            stats.fail("ed25519_batch", self.tc_ids[0], "verify_batch_filter error");
        } else {
            for i in 0..self.items.len() {
                if valid_out[i] != self.expected[i] {
                    stats.fail(
                        "ed25519_batch",
                        self.tc_ids[i],
                        "batch filter disagreed with individual verify",
                    );
                }
            }
        }
        self.items.clear();
        self.expected.clear();
        self.tc_ids.clear();
    }
}

pub struct X25519BatchQueue {
    sks: Vec<[u8; X25519_SK_BYTES]>,
    pks: Vec<[u8; X25519_PK_BYTES]>,
    expected: Vec<[u8; X25519_SS_BYTES]>,
    tc_ids: Vec<u32>,
}

impl X25519BatchQueue {
    pub fn new() -> Self {
        Self {
            sks: Vec::with_capacity(64),
            pks: Vec::with_capacity(64),
            expected: Vec::with_capacity(64),
            tc_ids: Vec::with_capacity(64),
        }
    }

    fn push(
        &mut self,
        sk: [u8; X25519_SK_BYTES],
        pk: [u8; X25519_PK_BYTES],
        exp: [u8; X25519_SS_BYTES],
        tc_id: u32,
        stats: &mut Stats,
    ) {
        if self.sks.len() == 64 {
            self.flush(stats);
        }
        self.sks.push(sk);
        self.pks.push(pk);
        self.expected.push(exp);
        self.tc_ids.push(tc_id);
    }

    pub fn flush(&mut self, stats: &mut Stats) {
        if self.sks.is_empty() {
            return;
        }
        let mut out = vec![[0u8; X25519_SS_BYTES]; self.sks.len()];
        if X25519::exchange_batch(&mut out, &self.sks, &self.pks).is_err() {
            stats.fail("x25519_batch", self.tc_ids[0], "exchange_batch failed");
        } else {
            for i in 0..self.sks.len() {
                if out[i] != self.expected[i] {
                    stats.fail(
                        "x25519_batch",
                        self.tc_ids[i],
                        "exchange_batch disagreed with single exchange",
                    );
                }
            }
        }
        self.sks.clear();
        self.pks.clear();
        self.expected.clear();
        self.tc_ids.clear();
    }
}

pub fn dispatch<'a>(
    rec: &VecRecord<'a>,
    x_queue: &mut X25519BatchQueue,
    ed_queue: &mut Ed25519BatchQueue<'a>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) -> bool {
    match rec.op {
        OP_X25519 => run_x25519(rec, x_queue, stats),
        OP_ED25519_VERIFY => run_ed25519_verify(rec, ed_queue, ws, stats),
        OP_ED25519_SIGN => run_ed25519_sign(rec, ed_queue, ws, stats),
        OP_XWING => run_xwing(rec, ws, stats),
        _ => return false,
    }
    true
}

fn run_x25519(rec: &VecRecord<'_>, x_queue: &mut X25519BatchQueue, stats: &mut Stats) {
    let Ok(sk): Result<&[u8; X25519_SK_BYTES], _> = rec.field(0).try_into() else {
        stats.fail("x25519", rec.tc_id, "bad private key length");
        return;
    };
    let Ok(pk): Result<&[u8; X25519_PK_BYTES], _> = rec.field(1).try_into() else {
        stats.fail("x25519", rec.tc_id, "bad public key length");
        return;
    };
    let Ok(exp): Result<&[u8; X25519_SS_BYTES], _> = rec.field(2).try_into() else {
        stats.fail("x25519", rec.tc_id, "bad shared secret length");
        return;
    };

    let Ok(ss_raw) = X25519::exchange_raw(sk, pk) else {
        stats.fail("x25519", rec.tc_id, "exchange_raw failed");
        return;
    };
    if ss_raw != *exp {
        stats.fail("x25519", rec.tc_id, "exchange_raw mismatch");
        return;
    }

    let is_zero = (rec.flags & FLAG_X25519_ZERO_SHARED) != 0;
    let strict_rc = X25519::exchange(sk, pk);
    if is_zero {
        if strict_rc != Err(Error::LowOrderPoint) {
            stats.fail("x25519", rec.tc_id, "expected LowOrderPoint");
            return;
        }
    } else if strict_rc != Ok(*exp) {
        stats.fail("x25519", rec.tc_id, "strict exchange mismatch");
        return;
    }

    let Ok(peer) = X25519Peer::new(pk) else {
        stats.fail("x25519", rec.tc_id, "peer init failed");
        return;
    };
    let peer_rc = peer.exchange(sk);
    if peer_rc != strict_rc {
        stats.fail("x25519", rec.tc_id, "prepared peer disagreed with exchange");
        return;
    }

    if !is_zero {
        x_queue.push(*sk, *pk, *exp, rec.tc_id, stats);
    }

    stats.pass();
}

struct Ed25519Case<'a> {
    pk: &'a [u8],
    msg: &'a [u8],
    sig: &'a [u8],
    expect: Expect,
    flags: u8,
    tc_id: u32,
}

fn verify_ed25519_case<'a>(
    case: Ed25519Case<'a>,
    ed_queue: &mut Ed25519BatchQueue<'a>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    let (Ok(pk), Ok(sig)) = (
        <&[u8; ED25519_PK_BYTES]>::try_from(case.pk),
        <&[u8; ED25519_SIG_BYTES]>::try_from(case.sig),
    ) else {
        if case.expect == Expect::Valid {
            stats.fail(
                "ed25519",
                case.tc_id,
                "valid vector has non-standard length",
            );
        } else {
            stats.pass();
        }
        return;
    };

    // Turkey rejects all 8 small-order keys and accepts valid mixed-order keys.
    let want_ok = match case.expect {
        Expect::Valid => true,
        Expect::Invalid => false,
        Expect::Acceptable => {
            (case.flags & FLAG_ED25519_SMALL_ORDER) == 0
                && (case.flags & FLAG_ED25519_MIXED_ORDER) != 0
        }
    };

    let ok_raw = Ed25519::verify(pk, sig, case.msg).is_ok();
    let ok_prep = Ed25519Verifier::new(pk).is_ok_and(|v| v.verify(sig, case.msg).is_ok());

    if ok_raw != want_ok || ok_prep != want_ok {
        let reason = if want_ok {
            "rejected valid/mixed-order sig"
        } else {
            "accepted invalid/small-order sig"
        };
        stats.fail("ed25519", case.tc_id, reason);
        return;
    }

    ed_queue.push(
        Ed25519BatchItem {
            pk,
            sig,
            msg: case.msg,
        },
        want_ok,
        case.tc_id,
        ws,
        stats,
    );
    stats.pass();
}

fn run_ed25519_verify<'a>(
    rec: &VecRecord<'a>,
    ed_queue: &mut Ed25519BatchQueue<'a>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    verify_ed25519_case(
        Ed25519Case {
            pk: rec.field(0),
            msg: rec.field(1),
            sig: rec.field(2),
            expect: rec.expect,
            flags: rec.flags,
            tc_id: rec.tc_id,
        },
        ed_queue,
        ws,
        stats,
    );
}

fn run_ed25519_sign<'a>(
    rec: &VecRecord<'a>,
    ed_queue: &mut Ed25519BatchQueue<'a>,
    ws: &mut Workspace<'_>,
    stats: &mut Stats,
) {
    let Ok(seed): Result<&[u8; ED25519_SEED_BYTES], _> = rec.field(0).try_into() else {
        stats.fail("ed25519_sign", rec.tc_id, "bad seed length");
        return;
    };
    let Ok(pk): Result<&[u8; ED25519_PK_BYTES], _> = rec.field(1).try_into() else {
        stats.fail("ed25519_sign", rec.tc_id, "bad pk length");
        return;
    };
    let msg = rec.field(2);
    let Ok(sig): Result<&[u8; ED25519_SIG_BYTES], _> = rec.field(3).try_into() else {
        stats.fail("ed25519_sign", rec.tc_id, "bad sig length");
        return;
    };

    let Ok(pk_gen) = Ed25519::keygen_from_seed(seed) else {
        stats.fail("ed25519_sign", rec.tc_id, "keygen failed");
        return;
    };
    let Ok(signer) = Ed25519Signer::new(seed) else {
        stats.fail("ed25519_sign", rec.tc_id, "signer init failed");
        return;
    };
    let Ok(sig_det) = signer.sign_deterministic(msg) else {
        stats.fail("ed25519_sign", rec.tc_id, "sign_deterministic failed");
        return;
    };
    let Ok(sig_chk) = signer.sign_deterministic_checked(msg) else {
        stats.fail(
            "ed25519_sign",
            rec.tc_id,
            "sign_deterministic_checked failed",
        );
        return;
    };

    if pk_gen != *pk || signer.public_key() != *pk {
        stats.fail("ed25519_sign", rec.tc_id, "public key mismatch");
        return;
    }
    if sig_det != *sig || sig_chk != *sig {
        stats.fail("ed25519_sign", rec.tc_id, "signature mismatch");
        return;
    }

    verify_ed25519_case(
        Ed25519Case {
            pk: rec.field(1),
            msg,
            sig: rec.field(3),
            expect: Expect::Valid,
            flags: 0,
            tc_id: rec.tc_id,
        },
        ed_queue,
        ws,
        stats,
    );
}

fn run_xwing(rec: &VecRecord<'_>, ws: &mut Workspace<'_>, stats: &mut Stats) {
    let Ok(seed): Result<&[u8; XWING_SEED_BYTES], _> = rec.field(0).try_into() else {
        stats.fail("xwing", rec.tc_id, "bad seed length");
        return;
    };
    let Ok(eseed): Result<&[u8; XWING_ENCAPS_RAND_BYTES], _> = rec.field(1).try_into() else {
        stats.fail("xwing", rec.tc_id, "bad eseed length");
        return;
    };
    let pk = rec.field(2);
    let ct = rec.field(3);
    let Ok(exp_ss): Result<&[u8; XWING_SS_BYTES], _> = rec.field(4).try_into() else {
        stats.fail("xwing", rec.tc_id, "bad ss length");
        return;
    };

    if pk.len() != XWING_EK_BYTES || ct.len() != XWING_CT_BYTES {
        stats.fail("xwing", rec.tc_id, "bad pk/ct length");
        return;
    }

    let mut ek = [0u8; XWING_EK_BYTES];
    let mut dk = [0u8; XWING_DK_BYTES];
    if XWing::keygen_from_seed(&mut ek, Some(&mut dk), seed, ws).is_err() || ek != pk {
        stats.fail("xwing", rec.tc_id, "keygen mismatch");
        return;
    }

    let mut got_ct = [0u8; XWING_CT_BYTES];
    let mut got_ss = [0u8; XWING_SS_BYTES];
    if XWing::encaps(&mut got_ct, &mut got_ss, pk, eseed, ws).is_err()
        || got_ct != ct
        || got_ss != *exp_ss
    {
        stats.fail("xwing", rec.tc_id, "raw encaps mismatch");
        return;
    }

    let Ok(ek_p) = XWingEk::new(pk, ws) else {
        stats.fail("xwing", rec.tc_id, "prepared ek init failed");
        return;
    };
    got_ct.fill(0);
    got_ss.fill(0);
    if ek_p.encaps(&mut got_ct, &mut got_ss, eseed, ws).is_err()
        || got_ct != ct
        || got_ss != *exp_ss
    {
        stats.fail("xwing", rec.tc_id, "prepared encaps mismatch");
        return;
    }

    got_ss.fill(0);
    if XWing::decaps(&mut got_ss, &dk, ct, ws).is_err() || got_ss != *exp_ss {
        stats.fail("xwing", rec.tc_id, "raw decaps mismatch");
        return;
    }

    let Ok(dk_seed) = XWingDk::from_seed(seed, ws) else {
        stats.fail("xwing", rec.tc_id, "dk from_seed failed");
        return;
    };
    got_ss.fill(0);
    if dk_seed.decaps(&mut got_ss, ct, ws).is_err() || got_ss != *exp_ss {
        stats.fail("xwing", rec.tc_id, "dk from_seed decaps mismatch");
        return;
    }

    let Ok(dk_exp) = XWingDk::from_expanded(&dk, ws) else {
        stats.fail("xwing", rec.tc_id, "dk from_expanded failed");
        return;
    };
    got_ss.fill(0);
    if dk_exp.decaps(&mut got_ss, ct, ws).is_err() || got_ss != *exp_ss {
        stats.fail("xwing", rec.tc_id, "dk from_expanded decaps mismatch");
        return;
    }
    got_ss.fill(0);
    if dk_exp.decaps_checked(&mut got_ss, ct, ws).is_err() || got_ss != *exp_ss {
        stats.fail(
            "xwing",
            rec.tc_id,
            "dk from_expanded decaps_checked mismatch",
        );
        return;
    }

    stats.pass();
}
