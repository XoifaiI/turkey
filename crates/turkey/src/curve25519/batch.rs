use crate::arch::{
    self, Curve25519Ops, DitGuard, ED25519_BATCH_CHUNK, ED25519_PIPPENGER_SCRATCH_BYTES,
    Ed25519Niels, NielsSign,
};
use crate::curve25519::batch_msm::{
    BatchEntries, BatchScratch, affine_to_neg_niels, pippenger_compute_error,
};
use crate::curve25519::comb::{
    affine_neg, decode_canonical_non_small_order_y, ext_neg, load_le64, proj_is_identity,
    proj_to_ext,
};
use crate::curve25519::ed25519::{
    ED25519_PK_BYTES, ED25519_RAND_BYTES, ED25519_SIG_BYTES, Ed25519, hash_k, scalar_is_canonical,
};
use crate::curve25519::verify::verify_halfsize;
use crate::error::Error;
use crate::keccak::Shake256;
use crate::ws::{SecretArena, Workspace};

pub const ED25519_BATCH_WS_BYTES: usize = 65_536;

// Below this many signatures, individual verifies beat one MSM.
const BATCH_MSM_MIN: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct Ed25519BatchItem<'a> {
    pub pk: &'a [u8; ED25519_PK_BYTES],
    pub sig: &'a [u8; ED25519_SIG_BYTES],
    pub msg: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BatchMode {
    AllOrNothing,
    FilterInvalid,
}

struct BisectState<'a, 'b> {
    entries: &'a BatchEntries<'b>,
    valid_out: &'a mut [bool],
    ops: &'a Curve25519Ops,
    scratch: &'a mut BatchScratch<'b>,
    pippenger_scratch: Option<&'a mut [u8]>,
}

struct ChunkPlan<'a> {
    unique_pk_job: [Option<usize>; ED25519_BATCH_CHUNK],
    num_unique_pks: usize,
    item_pk_slot: [Option<usize>; ED25519_BATCH_CHUNK],
    item_r_job: [Option<usize>; ED25519_BATCH_CHUNK],
    item_scalars: [[u64; 4]; ED25519_BATCH_CHUNK],
    decode_jobs: [&'a [u8; 32]; 2 * ED25519_BATCH_CHUNK],
    num_jobs: usize,
}

struct ChunkInput<'a> {
    items: &'a [Ed25519BatchItem<'a>],
    offset: usize,
    rnd32: &'a [u8; ED25519_RAND_BYTES],
    mode: BatchMode,
}

#[must_use]
fn halve_p25519(inp: &[u64; 4]) -> [u64; 4] {
    let mut t = *inp;
    if (t[0] & 1) != 0 {
        let (s0, c0) = t[0].overflowing_add(0xffff_ffff_ffff_ffed);
        let (s1, c1a) = t[1].overflowing_add(0xffff_ffff_ffff_ffff);
        let (s1, c1b) = s1.overflowing_add(u64::from(c0));
        let (s2, c2a) = t[2].overflowing_add(0xffff_ffff_ffff_ffff);
        let (s2, c2b) = s2.overflowing_add(u64::from(c1a | c1b));
        let s3 = t[3]
            .wrapping_add(0x7fff_ffff_ffff_ffff)
            .wrapping_add(u64::from(c2a | c2b));
        t = [s0, s1, s2, s3];
    }
    [
        (t[0] >> 1) | (t[1] << 63),
        (t[1] >> 1) | (t[2] << 63),
        (t[2] >> 1) | (t[3] << 63),
        t[3] >> 1,
    ]
}

#[must_use]
fn verify_single_entry(entries: &BatchEntries<'_>, idx: usize, ops: &Curve25519Ops) -> bool {
    if let Some(double_mul) = ops.ed25519_double_mul_fn {
        let neg_a = affine_neg(&entries.a_xy[idx], ops);
        let mut r_proj = [0u64; 12];
        double_mul(&mut r_proj, &entries.k[idx], &neg_a, &entries.s[idx]);
        if (r_proj[8] | r_proj[9] | r_proj[10] | r_proj[11]) == 0 {
            return false;
        }
        let r_ext = proj_to_ext(&r_proj, ops);
        let mut diff = [0u64; 12];
        ops.pepadd_niels(&mut diff, &r_ext, &entries.neg_r[idx], NielsSign::Add);
        ops.pdouble_in_place(&mut diff);
        ops.pdouble_in_place(&mut diff);
        ops.pdouble_in_place(&mut diff);
        return proj_is_identity(&diff);
    }

    // Recover affine `R = (x, y)` from `neg_r = (y - x, y + x, ...)` without re-decoding.
    let mut two_x = [0u64; 4];
    let mut two_y = [0u64; 4];
    ops.sub_p(&mut two_x, &entries.neg_r[idx].ymx, &entries.neg_r[idx].ypx);
    ops.add_p(&mut two_y, &entries.neg_r[idx].ypx, &entries.neg_r[idx].ymx);
    let rx = halve_p25519(&two_x);
    let ry = halve_p25519(&two_y);
    let r_xy = [rx[0], rx[1], rx[2], rx[3], ry[0], ry[1], ry[2], ry[3]];
    let mut acc_proj = [0u64; 12];
    verify_halfsize(
        &mut acc_proj,
        &entries.a_xy[idx],
        &r_xy,
        &entries.k[idx],
        &entries.s[idx],
        ops,
    );
    proj_is_identity(&acc_proj)
}

fn verify_slice(
    entries: &BatchEntries<'_>,
    start: usize,
    count: usize,
    valid_out: &mut [bool],
    ops: &Curve25519Ops,
) {
    for i in start..start + count {
        valid_out[entries.orig_idx[i]] = verify_single_entry(entries, i, ops);
    }
}

fn bisect_known_bad(
    st: &mut BisectState<'_, '_>,
    start: usize,
    count: usize,
    parent_err: &[u64; 16],
    mut both_bad_budget: usize,
) {
    if count <= 1 {
        return;
    }
    if count <= BATCH_MSM_MIN {
        verify_slice(st.entries, start, count, st.valid_out, st.ops);
        return;
    }

    let mid = count / 2;
    let err_left = pippenger_compute_error(
        st.entries,
        start,
        mid,
        st.ops,
        st.scratch,
        st.pippenger_scratch.as_deref_mut(),
    );

    let mut neg_left = [0u64; 16];
    let mut err_right = [0u64; 16];
    ext_neg(&mut neg_left, &err_left, st.ops);
    st.ops.epadd(&mut err_right, parent_err, &neg_left);

    let left_ok = proj_is_identity(&err_left);
    let right_ok = proj_is_identity(&err_right);

    if !left_ok && !right_ok {
        if both_bad_budget == 0 {
            verify_slice(st.entries, start, count, st.valid_out, st.ops);
            return;
        }
        both_bad_budget -= 1;
    }

    if left_ok {
        for i in start..start + mid {
            st.valid_out[st.entries.orig_idx[i]] = true;
        }
    } else {
        bisect_known_bad(st, start, mid, &err_left, both_bad_budget);
    }

    if right_ok {
        for i in start + mid..start + count {
            st.valid_out[st.entries.orig_idx[i]] = true;
        }
    } else {
        bisect_known_bad(st, start + mid, count - mid, &err_right, both_bad_budget);
    }
}

fn bisect_chunk(st: &mut BisectState<'_, '_>, count: usize) {
    if count == 0 {
        return;
    }
    if count < BATCH_MSM_MIN {
        verify_slice(st.entries, 0, count, st.valid_out, st.ops);
        return;
    }
    let err = pippenger_compute_error(
        st.entries,
        0,
        count,
        st.ops,
        st.scratch,
        st.pippenger_scratch.as_deref_mut(),
    );
    if proj_is_identity(&err) {
        for i in 0..count {
            st.valid_out[st.entries.orig_idx[i]] = true;
        }
        return;
    }
    bisect_known_bad(st, 0, count, &err, 1);
}

fn verify_each(
    mut valid_out: Option<&mut [bool]>,
    items: &[Ed25519BatchItem<'_>],
) -> Result<(), Error> {
    for (i, item) in items.iter().enumerate() {
        let res = Ed25519::verify(item.pk, item.sig, item.msg);
        match res {
            Ok(()) => {
                if let Some(out) = valid_out.as_deref_mut() {
                    out[i] = true;
                }
            }
            Err(Error::InvalidKey | Error::InvalidSignature) => {
                if let Some(out) = valid_out.as_deref_mut() {
                    out[i] = false;
                } else {
                    return Err(Error::InvalidSignature);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[must_use]
fn collect_chunk_jobs<'a>(chunk_items: &[Ed25519BatchItem<'a>]) -> ChunkPlan<'a> {
    let mut unique_pks: [&'a [u8; 32]; ED25519_BATCH_CHUNK] =
        [chunk_items[0].pk; ED25519_BATCH_CHUNK];
    let mut plan = ChunkPlan {
        unique_pk_job: [None; ED25519_BATCH_CHUNK],
        num_unique_pks: 0,
        item_pk_slot: [None; ED25519_BATCH_CHUNK],
        item_r_job: [None; ED25519_BATCH_CHUNK],
        item_scalars: [[0u64; 4]; ED25519_BATCH_CHUNK],
        decode_jobs: [chunk_items[0].pk; 2 * ED25519_BATCH_CHUNK],
        num_jobs: 0,
    };

    for (i, item) in chunk_items.iter().enumerate() {
        for w in 0..4 {
            plan.item_scalars[i][w] = load_le64(&item.sig[32 + 8 * w..]);
        }
        if !scalar_is_canonical(&plan.item_scalars[i]) {
            continue;
        }
        let pk_slot = unique_pks[..plan.num_unique_pks]
            .iter()
            .position(|&pk| pk == item.pk)
            .unwrap_or_else(|| {
                let slot = plan.num_unique_pks;
                unique_pks[slot] = item.pk;
                if decode_canonical_non_small_order_y(item.pk).is_some() {
                    plan.unique_pk_job[slot] = Some(plan.num_jobs);
                    plan.decode_jobs[plan.num_jobs] = item.pk;
                    plan.num_jobs += 1;
                }
                plan.num_unique_pks += 1;
                slot
            });
        plan.item_pk_slot[i] = Some(pk_slot);
        let r_bytes: &[u8; 32] = item.sig[..32].try_into().expect("invariant: 64 >= 32");
        if plan.unique_pk_job[pk_slot].is_some()
            && decode_canonical_non_small_order_y(r_bytes).is_some()
        {
            plan.item_r_job[i] = Some(plan.num_jobs);
            plan.decode_jobs[plan.num_jobs] = r_bytes;
            plan.num_jobs += 1;
        }
    }
    plan
}

#[must_use]
fn decode_chunk_points(
    plan: &mut ChunkPlan<'_>,
    count: usize,
    dec_xy: &mut [[u64; 8]],
    job_ok: &mut [u8; 2 * ED25519_BATCH_CHUNK],
    ops: &Curve25519Ops,
) -> usize {
    let mut job = 0usize;
    if let Some(dec_x8) = ops.ed25519_decode_x8_fn {
        let mut xy8 = [[0u64; 8]; 8];
        let mut ok8 = [0u8; 8];
        while plan.num_jobs - job >= 2 {
            let batch = (plan.num_jobs - job).min(8);
            let enc8: [&[u8; 32]; 8] = core::array::from_fn(|lane| {
                if lane < batch {
                    plan.decode_jobs[job + lane]
                } else {
                    plan.decode_jobs[job]
                }
            });
            dec_x8(&mut xy8, &mut ok8, &enc8, batch);
            dec_xy[job..job + batch].copy_from_slice(&xy8[..batch]);
            job_ok[job..job + batch].copy_from_slice(&ok8[..batch]);
            job += batch;
        }
    }
    while job < plan.num_jobs {
        job_ok[job] = u8::from(ops.decode(&mut dec_xy[job], plan.decode_jobs[job]));
        job += 1;
    }

    let mut valid_entries = 0usize;
    for i in 0..count {
        let Some(r_job) = plan.item_r_job[i] else {
            continue;
        };
        let pk_slot = plan.item_pk_slot[i].expect("invariant: r_job implies pk_slot");
        let pk_job = plan.unique_pk_job[pk_slot].expect("invariant: r_job implies pk_job");
        if job_ok[r_job] == 0 || job_ok[pk_job] == 0 {
            plan.item_r_job[i] = None;
            continue;
        }
        valid_entries += 1;
    }
    valid_entries
}

fn fill_chunk_randomizers(
    entries: &mut BatchEntries<'_>,
    chunk: &ChunkInput<'_>,
    plan: &ChunkPlan<'_>,
    dec_xy: &[[u64; 8]],
    uniq_neg_a: &[Ed25519Niels],
    ops: &Curve25519Ops,
) -> Result<(), Error> {
    let mut rand_shake = Shake256::new()?;
    rand_shake.update(chunk.rnd32);
    rand_shake.update(&(chunk.offset as u64).to_le_bytes());

    let mut dst = 0usize;
    for (i, item) in chunk.items.iter().enumerate() {
        rand_shake.update(item.pk);
        rand_shake.update(item.sig);
        let Some(r_job) = plan.item_r_job[i] else {
            continue;
        };
        let pk_slot = plan.item_pk_slot[i].expect("invariant: r_job implies pk_slot");
        let pk_job = plan.unique_pk_job[pk_slot].expect("invariant: r_job implies pk_job");

        entries.orig_idx[dst] = chunk.offset + i;
        entries.a_xy[dst] = dec_xy[pk_job];
        entries.s[dst] = plan.item_scalars[i];
        entries.neg_a[dst] = uniq_neg_a[pk_slot];
        affine_to_neg_niels(&mut entries.neg_r[dst], &dec_xy[r_job], ops);

        let r_bytes: &[u8; 32] = item.sig[..32].try_into().expect("invariant: 64 >= 32");
        entries.k[dst] = hash_k(r_bytes, item.pk, item.msg, ops)?;
        // Bind k_i = H(R_i || pk_i || msg_i) into the randomizer sponge so fixed/weak rnd32
        // still cannot yield message independent multipliers.
        for &w in &entries.k[dst] {
            rand_shake.update(&w.to_le_bytes());
        }
        dst += 1;
    }

    let mut reader = rand_shake.finalize_xof();
    let mut rand_bytes = [0u8; 16];
    let zero4 = [0u64; 4];
    for idx in 0..dst {
        reader.read(&mut rand_bytes);
        entries.z[idx] = [
            load_le64(&rand_bytes[0..8]) | 1,
            load_le64(&rand_bytes[8..16]),
            0,
            0,
        ];
        ops.madd_n(
            &mut entries.zk[idx],
            &entries.z[idx],
            &entries.k[idx],
            &zero4,
        );
    }
    Ok(())
}

fn randomise_chunk_entries(
    entries: &mut BatchEntries<'_>,
    chunk: &ChunkInput<'_>,
    ops: &Curve25519Ops,
    sub: &mut SecretArena<'_>,
) -> Result<usize, Error> {
    let dec_xy = sub.alloc_slice_zeroed::<[u64; 8]>(2 * ED25519_BATCH_CHUNK, 64)?;
    let uniq_neg_a = sub.alloc_slice_zeroed::<Ed25519Niels>(ED25519_BATCH_CHUNK, 64)?;

    let mut plan = collect_chunk_jobs(chunk.items);
    let mut job_ok = [0u8; 2 * ED25519_BATCH_CHUNK];
    let valid_entries = decode_chunk_points(&mut plan, chunk.items.len(), dec_xy, &mut job_ok, ops);
    if chunk.mode == BatchMode::AllOrNothing && valid_entries != chunk.items.len() {
        return Err(Error::InvalidSignature);
    }

    for u in 0..plan.num_unique_pks {
        if let Some(pk_job) = plan.unique_pk_job[u]
            && job_ok[pk_job] != 0
        {
            affine_to_neg_niels(&mut uniq_neg_a[u], &dec_xy[pk_job], ops);
        }
    }

    {
        let _dit = DitGuard::enter();
        fill_chunk_randomizers(entries, chunk, &plan, dec_xy, uniq_neg_a, ops)?;
    }
    Ok(valid_entries)
}

fn check_chunk<'a>(
    entries: &BatchEntries<'a>,
    n_entries: usize,
    valid_out: Option<&mut [bool]>,
    ops: &Curve25519Ops,
    scratch: &mut BatchScratch<'a>,
    sub: &mut SecretArena<'_>,
) -> Result<(), Error> {
    let pippenger_scratch = if ops.ed25519_pippenger_win8_fn.is_some() {
        sub.alloc_aligned(ED25519_PIPPENGER_SCRATCH_BYTES, 64).ok()
    } else {
        None
    };

    if let Some(out) = valid_out {
        let mut st = BisectState {
            entries,
            valid_out: out,
            ops,
            scratch,
            pippenger_scratch,
        };
        bisect_chunk(&mut st, n_entries);
    } else {
        let err = pippenger_compute_error(entries, 0, n_entries, ops, scratch, pippenger_scratch);
        if !proj_is_identity(&err) {
            return Err(Error::InvalidSignature);
        }
    }
    Ok(())
}

fn batch_core(
    mut valid_out: Option<&mut [bool]>,
    items: &[Ed25519BatchItem<'_>],
    rnd32: &[u8; ED25519_RAND_BYTES],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    if let Some(out) = valid_out.as_deref_mut() {
        out.fill(false);
        if out.len() != items.len() {
            return Err(Error::InvalidInput);
        }
    }

    let ops = arch::curve25519_ops().ok_or(Error::UnsupportedCpu)?;
    if items.is_empty() {
        return Ok(());
    }

    ws.secret_scope(|arena| {
        let mut entries = BatchEntries {
            neg_a: arena.alloc_slice_zeroed::<Ed25519Niels>(ED25519_BATCH_CHUNK, 64)?,
            neg_r: arena.alloc_slice_zeroed::<Ed25519Niels>(ED25519_BATCH_CHUNK, 64)?,
            z: arena.alloc_slice_zeroed::<[u64; 4]>(ED25519_BATCH_CHUNK, 64)?,
            s: arena.alloc_slice_zeroed::<[u64; 4]>(ED25519_BATCH_CHUNK, 64)?,
            k: arena.alloc_slice_zeroed::<[u64; 4]>(ED25519_BATCH_CHUNK, 64)?,
            zk: arena.alloc_slice_zeroed::<[u64; 4]>(ED25519_BATCH_CHUNK, 64)?,
            a_xy: arena.alloc_slice_zeroed::<[u64; 8]>(ED25519_BATCH_CHUNK, 64)?,
            orig_idx: arena.alloc_slice_zeroed::<usize>(ED25519_BATCH_CHUNK, 64)?,
        };
        let mut scratch = BatchScratch {
            buckets: arena.alloc_slice_zeroed::<[u64; 16]>(17, 64)?,
            uniq_a_idx: arena.alloc_slice_zeroed::<usize>(ED25519_BATCH_CHUNK, 64)?,
            uniq_a_zk: arena.alloc_slice_zeroed::<[u64; 4]>(ED25519_BATCH_CHUNK, 64)?,
            a_digits: arena.alloc_slice_zeroed::<[i8; 52]>(ED25519_BATCH_CHUNK, 64)?,
            z_digits: arena.alloc_slice_zeroed::<[i8; 26]>(ED25519_BATCH_CHUNK, 64)?,
        };

        let mode = if valid_out.is_some() {
            BatchMode::FilterInvalid
        } else {
            BatchMode::AllOrNothing
        };
        let mut offset = 0usize;
        while offset < items.len() {
            let count = (items.len() - offset).min(ED25519_BATCH_CHUNK);
            let chunk_items = &items[offset..offset + count];

            if count < BATCH_MSM_MIN {
                let sub_out = valid_out
                    .as_deref_mut()
                    .map(|o| &mut o[offset..offset + count]);
                return verify_each(sub_out, chunk_items);
            }

            let chunk = ChunkInput {
                items: chunk_items,
                offset,
                rnd32,
                mode,
            };
            let n_entries =
                arena.sub_arena(|sub| randomise_chunk_entries(&mut entries, &chunk, ops, sub))?;

            arena.sub_arena(|sub| {
                check_chunk(
                    &entries,
                    n_entries,
                    valid_out.as_deref_mut(),
                    ops,
                    &mut scratch,
                    sub,
                )
            })?;

            offset += ED25519_BATCH_CHUNK;
        }

        Ok(())
    })
}

impl Ed25519 {
    pub fn verify_batch(
        items: &[Ed25519BatchItem<'_>],
        rnd32: &[u8; ED25519_RAND_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        batch_core(None, items, rnd32, ws)
    }

    pub fn verify_batch_filter(
        valid_out: &mut [bool],
        items: &[Ed25519BatchItem<'_>],
        rnd32: &[u8; ED25519_RAND_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let res = batch_core(Some(valid_out), items, rnd32, ws);
        if res.is_err() {
            valid_out.fill(false);
        }
        res
    }
}
