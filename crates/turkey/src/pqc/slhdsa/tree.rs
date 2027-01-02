use core::convert::Infallible;

use crate::error::Error;
use crate::ws::{PublicArena, SecretArena};

use super::hash::{
    ADRS_FORS_ROOTS, ADRS_FORS_TREE, ADRS_TREE, ADRS_WOTS_PK, Adrs, ForsLeavesSpec, SlhDsaCtx,
    WotsChainInit, WotsChainVarSpec, WotsGenSpec, f_batch, fors_gen_leaves, h_batch, h_one, t_l,
    t_l_batch, wots_chain_var, wots_gen_chains,
};
use super::params::{
    HashKind, SLHDSA_MAX_A, SLHDSA_MAX_HP, SLHDSA_MAX_K, SLHDSA_MAX_LANES, SLHDSA_MAX_LEN,
    SLHDSA_MAX_N, SLHDSA_W,
};

const MAX_TREE_HEIGHT: usize = if SLHDSA_MAX_A > SLHDSA_MAX_HP {
    SLHDSA_MAX_A
} else {
    SLHDSA_MAX_HP
};

struct ChunkReduceSpec<'a> {
    adrs_template: &'a Adrs,
    base_leaf: u32,
    base_h: u32,
    b_h: u32,
    target_idx: u32,
}

struct TreeHashSpec {
    base_leaf: u32,
    height: u32,
    b_h: u32,
    target_leaf: u32,
    adrs: Adrs,
}

#[derive(Clone, Copy)]
pub(super) struct XmssSubtreeSpec {
    pub(super) layer: u32,
    pub(super) tree: u64,
    pub(super) start_leaf: u32,
    pub(super) sub_h: u32,
    pub(super) target_leaf: u32,
}

#[derive(Clone, Copy)]
pub(super) struct XmssTopSpec {
    pub(super) layer: u32,
    pub(super) tree: u64,
    pub(super) sub_h: u32,
    pub(super) top_h: u32,
    pub(super) target_leaf: u32,
}

#[derive(Clone, Copy)]
pub(super) struct ForsTreeSpec {
    pub(super) idx_tree: u64,
    pub(super) idx_leaf: u32,
    pub(super) tree_idx: u32,
    pub(super) target_idx: u32,
}

fn wots_chain_lengths(digits: &mut [u32; SLHDSA_MAX_LEN], msg_n: &[u8], n: usize) {
    let mut csum = 0u32;
    for (i, &byte) in msg_n[..n].iter().enumerate() {
        let hi = u32::from(byte >> 4);
        let lo = u32::from(byte & 0x0f);
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (15 - hi) + (15 - lo);
    }
    let len1 = 2 * n;
    digits[len1] = (csum >> 8) & 0x0f;
    digits[len1 + 1] = (csum >> 4) & 0x0f;
    digits[len1 + 2] = csum & 0x0f;
}

fn wots_gen_leaves(
    ctx: &SlhDsaCtx,
    leaves_out: &mut [u8],
    layer: u32,
    tree: u64,
    start_leaf: u32,
    count: usize,
    arena: &mut SecretArena<'_>,
) -> Result<(), Error> {
    let p = ctx.p;
    let n = p.n;
    let len = p.len;
    let pk_stride = len * n;

    arena.sub_arena(|sub| {
        let pk_buf = sub.alloc_aligned(count * pk_stride, 64)?;

        let lane_cap = ctx.f_lanes.min(SLHDSA_MAX_LANES);
        let mut chains_per_wave = 1usize;
        if p.hash_kind == HashKind::Shake && ctx.f_lanes == 3 && count == 8 {
            // 3 chains x 8 leaves = 24 = 8 exact 3-way Keccak batches.
            chains_per_wave = 3;
        } else {
            while (chains_per_wave + 1) * count <= lane_cap {
                chains_per_wave += 1;
            }
        }

        let mut kp_arr = [0u32; SLHDSA_MAX_LANES];
        let mut chain_arr = [0u32; SLHDSA_MAX_LANES];
        let mut out_tmp = [[0u8; SLHDSA_MAX_N]; SLHDSA_MAX_LANES];

        let mut c = 0usize;
        while c < len {
            let c_cnt = (len - c).min(chains_per_wave);
            let mut total = 0usize;
            for ci in 0..c_cnt {
                for b in 0..count {
                    kp_arr[total] = start_leaf + b as u32;
                    chain_arr[total] = (c + ci) as u32;
                    total += 1;
                }
            }
            let spec = WotsGenSpec {
                layer,
                tree,
                kp: &kp_arr,
                chain: &chain_arr,
            };
            wots_gen_chains(ctx, &spec, &mut out_tmp, total);

            let mut idx = 0usize;
            for ci in 0..c_cnt {
                for b in 0..count {
                    let dst = b * pk_stride + (c + ci) * n;
                    pk_buf[dst..dst + n].copy_from_slice(&out_tmp[idx][..n]);
                    idx += 1;
                }
            }
            c += c_cnt;
        }

        let mut pk_adrs = [Adrs::zero(); SLHDSA_MAX_LANES];
        for (b, adrs) in pk_adrs[..count].iter_mut().enumerate() {
            adrs.set_layer(layer);
            adrs.set_tree(tree);
            adrs.set_type_and_clear(ADRS_WOTS_PK);
            adrs.set_keypair(start_leaf + b as u32);
        }
        t_l_batch(ctx, leaves_out, &pk_adrs, pk_buf, pk_stride, count);
        Ok(())
    })
}

fn reduce_chunk(
    ctx: &SlhDsaCtx,
    nodes: &mut [[u8; SLHDSA_MAX_N]; SLHDSA_MAX_LANES],
    mut auth_out: Option<&mut [u8]>,
    spec: &ChunkReduceSpec<'_>,
) {
    let n = ctx.p.n;
    let mut h_adrs = [Adrs::zero(); SLHDSA_MAX_LANES / 2];
    let mut out_tmp = [[0u8; SLHDSA_MAX_N]; SLHDSA_MAX_LANES / 2];

    let mut cnt = 1u32 << spec.b_h;
    let mut base_idx = spec.base_leaf;

    for lvl in 0..spec.b_h {
        if let Some(ref mut auth) = auth_out {
            let sib = (spec.target_idx >> lvl) ^ 1;
            if sib >= base_idx && sib < base_idx + cnt {
                let off = (lvl as usize) * n;
                auth[off..off + n].copy_from_slice(&nodes[(sib - base_idx) as usize][..n]);
            }
        }
        let pairs = (cnt >> 1) as usize;
        let parent_base = base_idx >> 1;
        let mut left_ptrs: [&[u8]; SLHDSA_MAX_LANES / 2] = [&[]; SLHDSA_MAX_LANES / 2];
        let mut right_ptrs: [&[u8]; SLHDSA_MAX_LANES / 2] = [&[]; SLHDSA_MAX_LANES / 2];
        for j in 0..pairs {
            h_adrs[j] = *spec.adrs_template;
            h_adrs[j].set_tree_height(spec.base_h + lvl + 1);
            h_adrs[j].set_tree_index(parent_base + j as u32);
            left_ptrs[j] = &nodes[2 * j][..n];
            right_ptrs[j] = &nodes[2 * j + 1][..n];
        }
        h_batch(ctx, &mut out_tmp, &h_adrs, &left_ptrs, &right_ptrs, pairs);
        for j in 0..pairs {
            nodes[j][..n].copy_from_slice(&out_tmp[j][..n]);
        }
        cnt = pairs as u32;
        base_idx = parent_base;
    }
}

fn treehash<E>(
    ctx: &SlhDsaCtx,
    root_out: &mut [u8],
    mut auth_out: Option<&mut [u8]>,
    spec: &TreeHashSpec,
    mut gen_chunk: impl FnMut(u32, &mut [[u8; SLHDSA_MAX_N]; SLHDSA_MAX_LANES]) -> Result<(), E>,
) -> Result<(), E> {
    debug_assert!((spec.height as usize) <= MAX_TREE_HEIGHT);
    let n = ctx.p.n;
    let num_leaves = 1u32 << spec.height;
    let chunk_sz = 1u32 << spec.b_h;
    let in_sub = auth_out.is_some()
        && spec.target_leaf >= spec.base_leaf
        && spec.target_leaf < spec.base_leaf + num_leaves;

    let mut adrs = spec.adrs;
    let mut nodes = [[0u8; SLHDSA_MAX_N]; SLHDSA_MAX_LANES];
    let mut stack = [[0u8; SLHDSA_MAX_N]; MAX_TREE_HEIGHT + 1];
    let mut stack_h = [0u32; MAX_TREE_HEIGHT + 1];
    let mut single_out = [0u8; SLHDSA_MAX_N];
    let mut sp = 0usize;

    let mut chunk = 0u32;
    while chunk < num_leaves {
        let chunk_global = spec.base_leaf + chunk;
        gen_chunk(chunk_global, &mut nodes)?;

        let auth_opt = if in_sub {
            auth_out.as_deref_mut()
        } else {
            None
        };
        reduce_chunk(
            ctx,
            &mut nodes,
            auth_opt,
            &ChunkReduceSpec {
                adrs_template: &adrs,
                base_leaf: chunk_global,
                base_h: 0,
                b_h: spec.b_h,
                target_idx: spec.target_leaf,
            },
        );

        let mut h = spec.b_h;
        let mut idx = chunk_global >> spec.b_h;
        while h < spec.height && sp > 0 && stack_h[sp - 1] == h {
            if in_sub && let Some(ref mut auth) = auth_out {
                let sib = (spec.target_leaf >> h) ^ 1;
                let off = (h as usize) * n;
                if sib == idx - 1 {
                    auth[off..off + n].copy_from_slice(&stack[sp - 1][..n]);
                } else if sib == idx {
                    auth[off..off + n].copy_from_slice(&nodes[0][..n]);
                }
            }
            idx >>= 1;
            h += 1;
            adrs.set_tree_height(h);
            adrs.set_tree_index(idx);
            h_one(
                ctx,
                &mut single_out,
                &adrs,
                &stack[sp - 1][..n],
                &nodes[0][..n],
            );
            nodes[0][..n].copy_from_slice(&single_out[..n]);
            sp -= 1;
        }
        if h == spec.height {
            root_out[..n].copy_from_slice(&nodes[0][..n]);
        } else {
            stack[sp][..n].copy_from_slice(&nodes[0][..n]);
            stack_h[sp] = h;
            sp += 1;
        }

        chunk += chunk_sz;
    }

    Ok(())
}

pub(super) fn base_2b(out: &mut [u32], input: &[u8], b: u32) {
    debug_assert!((1..=SLHDSA_MAX_A as u32).contains(&b));
    let mut idx = 0usize;
    let mut bits = 0u32;
    let mut total = 0u32;
    let mask = (1u32 << b) - 1;

    for slot in out.iter_mut() {
        while bits < b {
            total = (total << 8) | u32::from(input[idx]);
            idx += 1;
            bits += 8;
        }
        bits -= b;
        *slot = (total >> bits) & mask;
    }
}

pub(super) fn wots_sign(ctx: &SlhDsaCtx, sig_out: &mut [u8], msg_n: &[u8], adrs_base: &Adrs) {
    let n = ctx.p.n;
    let len = ctx.p.len;

    let mut digits = [0u32; SLHDSA_MAX_LEN];
    let mut chain_arr = [0u32; SLHDSA_MAX_LEN];
    let mut start_arr = [0u32; SLHDSA_MAX_LEN];
    let mut steps_arr = [0u32; SLHDSA_MAX_LEN];
    let mut vals = [[0u8; SLHDSA_MAX_N]; SLHDSA_MAX_LEN];

    // Bucket-sort chains by public step count (0..15) so SIMD batches stay uniform.
    wots_chain_lengths(&mut digits, msg_n, n);
    let mut out_i = 0usize;
    for d in 0..SLHDSA_W {
        for (c, &dig) in digits[..len].iter().enumerate() {
            if dig == d {
                chain_arr[out_i] = c as u32;
                start_arr[out_i] = 0;
                steps_arr[out_i] = d;
                out_i += 1;
            }
        }
    }

    let spec = WotsChainVarSpec {
        init: WotsChainInit::FromPrf,
        layer: adrs_base.layer(),
        tree: adrs_base.tree(),
        kp: adrs_base.keypair(),
        chain: &chain_arr,
        start: &start_arr,
        steps: &steps_arr,
    };
    wots_chain_var(ctx, &spec, &mut vals, out_i);

    for i in 0..out_i {
        let c = chain_arr[i] as usize;
        sig_out[c * n..(c + 1) * n].copy_from_slice(&vals[i][..n]);
    }
}

pub(super) fn wots_pk_from_sig(
    ctx: &SlhDsaCtx,
    pk_out: &mut [u8],
    sig: &[u8],
    msg_n: &[u8],
    adrs_base: &Adrs,
    arena: &mut PublicArena<'_>,
) -> Result<(), Error> {
    let n = ctx.p.n;
    let len = ctx.p.len;
    let pk_bytes = len * n;

    arena.sub_arena(|sub| {
        let tmp_pk = sub.alloc_aligned(pk_bytes, 64)?;
        tmp_pk.copy_from_slice(&sig[..pk_bytes]);

        let mut digits = [0u32; SLHDSA_MAX_LEN];
        let mut chain_arr = [0u32; SLHDSA_MAX_LEN];
        let mut start_arr = [0u32; SLHDSA_MAX_LEN];
        let mut steps_arr = [0u32; SLHDSA_MAX_LEN];
        let mut vals = [[0u8; SLHDSA_MAX_N]; SLHDSA_MAX_LEN];

        wots_chain_lengths(&mut digits, msg_n, n);
        let mut out_i = 0usize;
        for rem in 1..SLHDSA_W {
            let d = (SLHDSA_W - 1) - rem;
            for (c, &dig) in digits[..len].iter().enumerate() {
                if dig == d {
                    chain_arr[out_i] = c as u32;
                    start_arr[out_i] = d;
                    steps_arr[out_i] = rem;
                    vals[out_i][..n].copy_from_slice(&tmp_pk[c * n..(c + 1) * n]);
                    out_i += 1;
                }
            }
        }

        if out_i > 0 {
            let spec = WotsChainVarSpec {
                init: WotsChainInit::FromInput,
                layer: adrs_base.layer(),
                tree: adrs_base.tree(),
                kp: adrs_base.keypair(),
                chain: &chain_arr,
                start: &start_arr,
                steps: &steps_arr,
            };
            wots_chain_var(ctx, &spec, &mut vals, out_i);
            for i in 0..out_i {
                let c = chain_arr[i] as usize;
                tmp_pk[c * n..(c + 1) * n].copy_from_slice(&vals[i][..n]);
            }
        }

        let mut pk_adrs = *adrs_base;
        pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
        pk_adrs.set_keypair(adrs_base.keypair());
        t_l(ctx, pk_out, &pk_adrs, tmp_pk);
        Ok(())
    })
}

pub(super) fn xmss_subtree(
    ctx: &SlhDsaCtx,
    root_out: &mut [u8],
    auth_out: Option<&mut [u8]>,
    spec: XmssSubtreeSpec,
    arena: &mut SecretArena<'_>,
) -> Result<(), Error> {
    let n = ctx.p.n;
    let b_h = spec.sub_h.min(4);
    let chunk_sz = 1usize << b_h;

    let mut tree_adrs = Adrs::zero();
    tree_adrs.set_layer(spec.layer);
    tree_adrs.set_tree(spec.tree);
    tree_adrs.set_type_and_clear(ADRS_TREE);

    let th_spec = TreeHashSpec {
        base_leaf: spec.start_leaf,
        height: spec.sub_h,
        b_h,
        target_leaf: spec.target_leaf,
        adrs: tree_adrs,
    };
    let mut flat_leaves = [0u8; SLHDSA_MAX_LANES * SLHDSA_MAX_N];
    treehash(ctx, root_out, auth_out, &th_spec, |chunk_start, nodes| {
        wots_gen_leaves(
            ctx,
            &mut flat_leaves,
            spec.layer,
            spec.tree,
            chunk_start,
            chunk_sz,
            arena,
        )?;
        for j in 0..chunk_sz {
            nodes[j][..n].copy_from_slice(&flat_leaves[j * n..(j + 1) * n]);
        }
        Ok(())
    })
}

pub(super) fn xmss_reduce_top(
    ctx: &SlhDsaCtx,
    root_out: &mut [u8],
    upper_auth: Option<&mut [u8]>,
    sub_roots: &[u8],
    spec: XmssTopSpec,
) {
    let n = ctx.p.n;
    let count = 1usize << spec.top_h;
    debug_assert!(count <= SLHDSA_MAX_LANES);
    let mut nodes = [[0u8; SLHDSA_MAX_N]; SLHDSA_MAX_LANES];
    for j in 0..count {
        nodes[j][..n].copy_from_slice(&sub_roots[j * n..(j + 1) * n]);
    }

    let mut tree_adrs = Adrs::zero();
    tree_adrs.set_layer(spec.layer);
    tree_adrs.set_tree(spec.tree);
    tree_adrs.set_type_and_clear(ADRS_TREE);

    let chunk_spec = ChunkReduceSpec {
        adrs_template: &tree_adrs,
        base_leaf: 0,
        base_h: spec.sub_h,
        b_h: spec.top_h,
        target_idx: spec.target_leaf >> spec.sub_h,
    };
    reduce_chunk(ctx, &mut nodes, upper_auth, &chunk_spec);
    root_out[..n].copy_from_slice(&nodes[0][..n]);
}

pub(super) fn xmss_root_from_auth(
    ctx: &SlhDsaCtx,
    root_out: &mut [u8],
    leaf: &[u8],
    layer: u32,
    tree: u64,
    leaf_idx: u32,
    auth_path: &[u8],
) {
    let n = ctx.p.n;
    let mut node = [0u8; SLHDSA_MAX_N];
    node[..n].copy_from_slice(&leaf[..n]);
    let mut next = [0u8; SLHDSA_MAX_N];

    let mut tree_adrs = Adrs::zero();
    tree_adrs.set_layer(layer);
    tree_adrs.set_tree(tree);
    tree_adrs.set_type_and_clear(ADRS_TREE);

    let mut idx = leaf_idx;
    for h in 0..ctx.p.hp {
        let auth_i = &auth_path[(h as usize) * n..(h as usize + 1) * n];
        let (l, r) = if (idx & 1) == 0 {
            (&node[..n], auth_i)
        } else {
            (auth_i, &node[..n])
        };
        idx >>= 1;
        tree_adrs.set_tree_height(h + 1);
        tree_adrs.set_tree_index(idx);
        h_one(ctx, &mut next, &tree_adrs, l, r);
        node[..n].copy_from_slice(&next[..n]);
    }
    root_out[..n].copy_from_slice(&node[..n]);
}

pub(super) fn fors_tree(
    ctx: &SlhDsaCtx,
    sig_tree_out: Option<&mut [u8]>,
    root_out: &mut [u8],
    spec: ForsTreeSpec,
) {
    let n = ctx.p.n;
    let a = ctx.p.a;
    let base_leaf = spec.tree_idx << a;
    let target_global = base_leaf + spec.target_idx;
    let b_h = if ctx.f_lanes >= 32 { 5u32 } else { 4u32 };
    let chunk_sz = 1usize << b_h;

    let mut fors_adrs = Adrs::zero();
    fors_adrs.set_layer(0);
    fors_adrs.set_tree(spec.idx_tree);
    fors_adrs.set_type_and_clear(ADRS_FORS_TREE);
    fors_adrs.set_keypair(spec.idx_leaf);

    let (mut sk_out, auth_out) = match sig_tree_out {
        Some(s) => {
            let (sk, auth) = s.split_at_mut(n);
            (Some(sk), Some(auth))
        }
        None => (None, None),
    };

    let th_spec = TreeHashSpec {
        base_leaf,
        height: a,
        b_h,
        target_leaf: target_global,
        adrs: fors_adrs,
    };
    let res: Result<(), Infallible> =
        treehash(ctx, root_out, auth_out, &th_spec, |chunk_global, nodes| {
            fors_gen_leaves(
                ctx,
                ForsLeavesSpec {
                    idx_tree: spec.idx_tree,
                    idx_leaf: spec.idx_leaf,
                    start_leaf: chunk_global,
                    target_leaf: target_global,
                },
                sk_out.as_deref_mut(),
                nodes,
                chunk_sz,
            );
            Ok(())
        });
    match res {
        Ok(()) => {}
        Err(never) => match never {},
    }
}

pub(super) fn fors_pk_from_sig(
    ctx: &SlhDsaCtx,
    pk_out: &mut [u8],
    sig_fors: &[u8],
    md: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    arena: &mut PublicArena<'_>,
) -> Result<(), Error> {
    let n = ctx.p.n;
    let a = ctx.p.a;
    let k = ctx.p.k;
    let tree_sig_bytes = (1 + a as usize) * n;

    arena.sub_arena(|sub| {
        let roots = sub.alloc_aligned(k * n, 64)?;

        let mut indices = [0u32; SLHDSA_MAX_K];
        base_2b(&mut indices[..k], md, a);

        let mut adrs_arr = [Adrs::zero(); SLHDSA_MAX_LANES];
        let mut buf_a = [[0u8; SLHDSA_MAX_N]; SLHDSA_MAX_LANES];
        let mut buf_b = [[0u8; SLHDSA_MAX_N]; SLHDSA_MAX_LANES];
        let max_b = ctx.h_lanes.max(ctx.f_lanes).min(SLHDSA_MAX_LANES);

        let mut i = 0usize;
        while i < k {
            let batch = (k - i).min(max_b);
            let mut cur_idx = [0u32; SLHDSA_MAX_LANES];
            let mut in_ptrs: [&[u8]; SLHDSA_MAX_LANES] = [&[]; SLHDSA_MAX_LANES];

            for j in 0..batch {
                let t = (i + j) as u32;
                cur_idx[j] = (t << a) + indices[t as usize];
                adrs_arr[j] = Adrs::zero();
                adrs_arr[j].set_layer(0);
                adrs_arr[j].set_tree(idx_tree);
                adrs_arr[j].set_type_and_clear(ADRS_FORS_TREE);
                adrs_arr[j].set_keypair(idx_leaf);
                adrs_arr[j].set_tree_height(0);
                adrs_arr[j].set_tree_index(cur_idx[j]);
                in_ptrs[j] = &sig_fors[(t as usize) * tree_sig_bytes..][..n];
            }
            let (mut cur, mut next) = (&mut buf_a, &mut buf_b);
            f_batch(ctx, cur, &adrs_arr, &in_ptrs, batch);

            for h in 0..a {
                let mut left_ptrs: [&[u8]; SLHDSA_MAX_LANES] = [&[]; SLHDSA_MAX_LANES];
                let mut right_ptrs: [&[u8]; SLHDSA_MAX_LANES] = [&[]; SLHDSA_MAX_LANES];
                for j in 0..batch {
                    let t = i + j;
                    let auth_h = &sig_fors[t * tree_sig_bytes + (1 + h as usize) * n..][..n];
                    if (cur_idx[j] & 1) == 0 {
                        left_ptrs[j] = &cur[j][..n];
                        right_ptrs[j] = auth_h;
                    } else {
                        left_ptrs[j] = auth_h;
                        right_ptrs[j] = &cur[j][..n];
                    }
                    cur_idx[j] >>= 1;
                    adrs_arr[j].set_tree_height(h + 1);
                    adrs_arr[j].set_tree_index(cur_idx[j]);
                }
                h_batch(ctx, next, &adrs_arr, &left_ptrs, &right_ptrs, batch);
                core::mem::swap(&mut cur, &mut next);
            }

            for (j, node) in cur[..batch].iter().enumerate() {
                let t = i + j;
                roots[t * n..(t + 1) * n].copy_from_slice(&node[..n]);
            }
            i += batch;
        }

        let mut pk_adrs = Adrs::zero();
        pk_adrs.set_layer(0);
        pk_adrs.set_tree(idx_tree);
        pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
        pk_adrs.set_keypair(idx_leaf);
        t_l(ctx, pk_out, &pk_adrs, roots);
        Ok(())
    })
}
