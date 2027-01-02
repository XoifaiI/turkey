use core::fmt;

use crate::arch::DitGuard;
use crate::ct::{WipeOnErr, ct_eq};
use crate::error::Error;
use crate::par::{ParConfig, ParallelExecutor, par_map_mut};
use crate::ws::Workspace;

use super::hash::{
    ADRS_FORS_ROOTS, ADRS_WOTS_HASH, Adrs, SlhDsaCtx, SlhDsaOps, h_msg, msg_len_ok,
    precompute_midstates, prf_msg, t_l,
};
use super::keygen::SlhDsaSigner;
use super::params::{
    MAX_SPLIT_SUBTREES, ParamsDesc, SLHDSA_MAX_CTX_BYTES, SLHDSA_MAX_D, SLHDSA_MAX_K, SLHDSA_MAX_M,
    SLHDSA_MAX_N, SLHDSA_PAR_SLOT_BYTES, SLHDSA_WS_BYTES, SlhDsaParams,
};
use super::tree::{
    ForsTreeSpec, XmssSubtreeSpec, XmssTopSpec, base_2b, fors_tree, wots_sign, xmss_reduce_top,
    xmss_subtree,
};
use super::verify::{VerifyInputs, VerifyKeyRef, parse_digest, verify_core};

// max(k + d * sub_per_layer) <= 17 + 7 * 16 = 129.
const MAX_SIGN_CHUNKS: usize = 129;
// max(d * sub_per_layer) <= 7 * 16 = 112 (128s/192s).
const MAX_TOTAL_SPLIT_SUBTREES: usize = 7 * MAX_SPLIT_SUBTREES;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootFaultCheck {
    Standard,
    DoubleRoot,
}

#[derive(Clone, Copy)]
enum SlhDsaSignMode<'a> {
    Hedged(&'a [u8]),
    Deterministic,
}

#[derive(Clone, Copy)]
pub struct SlhDsaSignOpts<'a> {
    mode: SlhDsaSignMode<'a>,
    fault_check: RootFaultCheck,
    exec: Option<&'a dyn ParallelExecutor>,
}

impl<'a> SlhDsaSignOpts<'a> {
    #[inline]
    #[must_use]
    pub const fn hedged(rnd: &'a [u8]) -> Self {
        Self {
            mode: SlhDsaSignMode::Hedged(rnd),
            fault_check: RootFaultCheck::Standard,
            exec: None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn deterministic() -> Self {
        Self {
            mode: SlhDsaSignMode::Deterministic,
            fault_check: RootFaultCheck::Standard,
            exec: None,
        }
    }

    /// Double-computes FORS and XMSS roots before WOTS+ signing to detect transient faults.
    #[inline]
    #[must_use]
    pub const fn checked(mut self) -> Self {
        self.fault_check = RootFaultCheck::DoubleRoot;
        self
    }

    #[inline]
    #[must_use]
    pub const fn parallel(mut self, exec: &'a dyn ParallelExecutor) -> Self {
        self.exec = Some(exec);
        self
    }
}

impl fmt::Debug for SlhDsaSignOpts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaSignOpts")
            .field(
                "mode",
                &match self.mode {
                    SlhDsaSignMode::Hedged(_) => "Hedged([REDACTED])",
                    SlhDsaSignMode::Deterministic => "Deterministic",
                },
            )
            .field("checked", &(self.fault_check == RootFaultCheck::DoubleRoot))
            .field("parallel", &self.exec.is_some())
            .finish()
    }
}

struct HypertreePath {
    idx_tree: u64,
    idx_leaf: u32,
    fors_indices: [u32; SLHDSA_MAX_K],
    layer_trees: [u64; SLHDSA_MAX_D],
    layer_leaves: [u32; SLHDSA_MAX_D],
}

impl HypertreePath {
    #[must_use]
    fn from_digest(p: &ParamsDesc, digest: &[u8]) -> Self {
        let (idx_tree, idx_leaf) = parse_digest(p, digest);
        let mut fors_indices = [0u32; SLHDSA_MAX_K];
        base_2b(&mut fors_indices[..p.k], digest, p.a);

        let mut layer_trees = [0u64; SLHDSA_MAX_D];
        let mut layer_leaves = [0u32; SLHDSA_MAX_D];
        let leaf_mask = (1u32 << p.hp) - 1;
        let mut cur_tree = idx_tree;
        let mut cur_leaf = idx_leaf;
        for layer in 0..p.d {
            layer_trees[layer] = cur_tree;
            layer_leaves[layer] = cur_leaf;
            cur_leaf = (cur_tree & u64::from(leaf_mask)) as u32;
            cur_tree >>= p.hp;
        }
        Self {
            idx_tree,
            idx_leaf,
            fors_indices,
            layer_trees,
            layer_leaves,
        }
    }
}

enum SignChunkOut<'a> {
    Fors {
        tree_idx: u32,
        sig_dst: Option<&'a mut [u8]>,
        root_dst: &'a mut [u8],
    },
    Xmss {
        layer: u32,
        sub_idx: u32,
        auth_dst: Option<&'a mut [u8]>,
        root_dst: &'a mut [u8],
    },
}

struct PhaseAOut<'a> {
    sig_fors: Option<&'a mut [u8]>,
    sig_ht: Option<&'a mut [u8]>,
    fors_roots: &'a mut [u8],
    ht_roots: &'a mut [u8],
}

fn run_phase_a_pass(
    ctx: &SlhDsaCtx,
    path: &HypertreePath,
    mut out: PhaseAOut<'_>,
    ws: &mut Workspace<'_>,
    exec: Option<&dyn ParallelExecutor>,
) -> Result<(), Error> {
    let p = ctx.p;
    let n = p.n;
    let use_split = exec.is_some() && p.hp >= 6;
    let sub_h = if use_split { 5u32 } else { p.hp };
    let top_h = p.hp - sub_h;
    let sub_per_layer = 1usize << top_h;
    let tree_sig_bytes = (1 + p.a as usize) * n;
    let layer_stride = (p.len + p.hp as usize) * n;

    debug_assert!(p.d * sub_per_layer <= MAX_TOTAL_SPLIT_SUBTREES);
    let mut sub_roots = [0u8; MAX_TOTAL_SPLIT_SUBTREES * SLHDSA_MAX_N];
    let total_chunks = p.k + p.d * sub_per_layer;
    debug_assert!(total_chunks <= MAX_SIGN_CHUNKS);

    // Fixed-capacity stack array avoids heap allocation under #![no_std]; 0..cidx are all Some.
    let mut chunks: [Option<SignChunkOut<'_>>; MAX_SIGN_CHUNKS] = [const { None }; MAX_SIGN_CHUNKS];
    let mut cidx = 0usize;

    let mut fors_sig_rem = out.sig_fors;
    let mut fors_root_rem = &mut out.fors_roots[..p.k * n];
    for tree_idx in 0..p.k {
        let (root_dst, r_rest) = fors_root_rem.split_at_mut(n);
        fors_root_rem = r_rest;
        let sig_dst = fors_sig_rem.take().map(|s| {
            let (head, tail) = s.split_at_mut(tree_sig_bytes);
            fors_sig_rem = Some(tail);
            head
        });
        chunks[cidx] = Some(SignChunkOut::Fors {
            tree_idx: tree_idx as u32,
            sig_dst,
            root_dst,
        });
        cidx += 1;
    }

    let mut ht_sig_rem = out.sig_ht.as_deref_mut();
    let mut ht_root_rem = &mut out.ht_roots[..p.d * n];
    let mut sub_root_rem = &mut sub_roots[..p.d * sub_per_layer * n];
    for (layer, &layer_leaf) in path.layer_leaves.iter().enumerate().take(p.d) {
        let (layer_ht_root, h_rest) = ht_root_rem.split_at_mut(n);
        ht_root_rem = h_rest;
        let (layer_sub_roots, s_rest) = sub_root_rem.split_at_mut(sub_per_layer * n);
        sub_root_rem = s_rest;

        let mut layer_auth_slot = ht_sig_rem.take().map(|s| {
            let (layer_buf, tail) = s.split_at_mut(layer_stride);
            ht_sig_rem = Some(tail);
            &mut layer_buf[p.len * n..p.len * n + (sub_h as usize) * n]
        });

        let target_sub = (layer_leaf >> sub_h) as usize;
        if use_split {
            let mut sr_rem = layer_sub_roots;
            for sub_idx in 0..sub_per_layer {
                let (root_dst, sr_rest) = sr_rem.split_at_mut(n);
                sr_rem = sr_rest;
                let auth_dst = if sub_idx == target_sub {
                    layer_auth_slot.take()
                } else {
                    None
                };
                chunks[cidx] = Some(SignChunkOut::Xmss {
                    layer: layer as u32,
                    sub_idx: sub_idx as u32,
                    auth_dst,
                    root_dst,
                });
                cidx += 1;
            }
        } else {
            chunks[cidx] = Some(SignChunkOut::Xmss {
                layer: layer as u32,
                sub_idx: 0,
                auth_dst: layer_auth_slot.take(),
                root_dst: layer_ht_root,
            });
            cidx += 1;
        }
    }

    let cfg = ParConfig {
        min_chunks: 2,
        work_bytes: 0,
        slot_bytes: SLHDSA_PAR_SLOT_BYTES,
        secret: true,
    };
    par_map_mut(
        exec,
        Some(ws),
        &mut chunks[..cidx],
        cfg,
        |_idx, slot, w_ws| {
            let Some(chunk) = slot.as_mut() else {
                return Err(Error::Internal);
            };
            match chunk {
                SignChunkOut::Fors {
                    tree_idx,
                    sig_dst,
                    root_dst,
                } => {
                    fors_tree(
                        ctx,
                        sig_dst.as_deref_mut(),
                        root_dst,
                        ForsTreeSpec {
                            idx_tree: path.idx_tree,
                            idx_leaf: path.idx_leaf,
                            tree_idx: *tree_idx,
                            target_idx: path.fors_indices[*tree_idx as usize],
                        },
                    );
                    Ok(())
                }
                SignChunkOut::Xmss {
                    layer,
                    sub_idx,
                    auth_dst,
                    root_dst,
                } => {
                    let w = w_ws.ok_or(Error::BufferTooSmall)?;
                    let l = *layer as usize;
                    w.secret_scope(|arena| {
                        xmss_subtree(
                            ctx,
                            root_dst,
                            auth_dst.as_deref_mut(),
                            XmssSubtreeSpec {
                                layer: *layer,
                                tree: path.layer_trees[l],
                                start_leaf: *sub_idx << sub_h,
                                sub_h,
                                target_leaf: path.layer_leaves[l],
                            },
                            arena,
                        )
                    })
                }
            }
        },
    )?;

    if use_split {
        for layer in 0..p.d {
            let upper_auth = out.sig_ht.as_deref_mut().map(|s| {
                let off = layer * layer_stride + p.len * n + (sub_h as usize) * n;
                &mut s[off..off + (top_h as usize) * n]
            });
            let sr_off = layer * sub_per_layer * n;
            xmss_reduce_top(
                ctx,
                &mut out.ht_roots[layer * n..(layer + 1) * n],
                upper_auth,
                &sub_roots[sr_off..sr_off + sub_per_layer * n],
                XmssTopSpec {
                    layer: layer as u32,
                    tree: path.layer_trees[layer],
                    sub_h,
                    top_h,
                    target_leaf: path.layer_leaves[layer],
                },
            );
        }
    }
    Ok(())
}

fn sign_build_trees(
    ctx: &SlhDsaCtx,
    pk_root: &[u8],
    path: &HypertreePath,
    sig_parts: (&mut [u8], &mut [u8]),
    fault_check: RootFaultCheck,
    ws: &mut Workspace<'_>,
    exec: Option<&dyn ParallelExecutor>,
) -> Result<
    (
        [u8; SLHDSA_MAX_K * SLHDSA_MAX_N],
        [u8; SLHDSA_MAX_D * SLHDSA_MAX_N],
    ),
    Error,
> {
    let p = ctx.p;
    let n = p.n;
    let mut fors_roots = [0u8; SLHDSA_MAX_K * SLHDSA_MAX_N];
    let mut ht_roots = [0u8; SLHDSA_MAX_D * SLHDSA_MAX_N];

    run_phase_a_pass(
        ctx,
        path,
        PhaseAOut {
            sig_fors: Some(sig_parts.0),
            sig_ht: Some(sig_parts.1),
            fors_roots: &mut fors_roots,
            ht_roots: &mut ht_roots,
        },
        ws,
        exec,
    )?;

    let top_off = (p.d - 1) * n;
    if !crate::ct::declassify_bool(ct_eq(&ht_roots[top_off..top_off + n], &pk_root[..n])) {
        return Err(Error::Internal);
    }

    if fault_check == RootFaultCheck::DoubleRoot {
        let mut chk_fors = [0u8; SLHDSA_MAX_K * SLHDSA_MAX_N];
        let mut chk_ht = [0u8; SLHDSA_MAX_D * SLHDSA_MAX_N];
        run_phase_a_pass(
            ctx,
            path,
            PhaseAOut {
                sig_fors: None,
                sig_ht: None,
                fors_roots: &mut chk_fors,
                ht_roots: &mut chk_ht,
            },
            ws,
            exec,
        )?;
        let ok = ct_eq(&chk_fors[..p.k * n], &fors_roots[..p.k * n])
            & ct_eq(&chk_ht[..p.d * n], &ht_roots[..p.d * n]);
        if !crate::ct::declassify_bool(ok) {
            return Err(Error::Internal);
        }
    }

    // The FORS and XMSS Merkle roots are public values reconstructed by the verifier
    // from the signature and used as public WOTS+ chain lengths (`base_2b`).
    crate::ct::ctgrind_declassify(&fors_roots[..p.k * n]);
    crate::ct::ctgrind_declassify(&ht_roots[..p.d * n]);
    Ok((fors_roots, ht_roots))
}

fn sign_wots_layers(
    ctx: &SlhDsaCtx,
    path: &HypertreePath,
    fors_roots: &[u8],
    ht_roots: &[u8],
    sig_ht: &mut [u8],
) {
    let p = ctx.p;
    let n = p.n;
    let layer_stride = (p.len + p.hp as usize) * n;

    let mut fors_pk_adrs = Adrs::zero();
    fors_pk_adrs.set_layer(0);
    fors_pk_adrs.set_tree(path.idx_tree);
    fors_pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
    fors_pk_adrs.set_keypair(path.idx_leaf);

    let mut cur_msg = [0u8; SLHDSA_MAX_N];
    t_l(ctx, &mut cur_msg, &fors_pk_adrs, &fors_roots[..p.k * n]);

    for layer in 0..p.d {
        let mut wots_adrs = Adrs::zero();
        wots_adrs.set_layer(layer as u32);
        wots_adrs.set_tree(path.layer_trees[layer]);
        wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        wots_adrs.set_keypair(path.layer_leaves[layer]);

        let wots_dst = &mut sig_ht[layer * layer_stride..layer * layer_stride + p.len * n];
        wots_sign(ctx, wots_dst, &cur_msg, &wots_adrs);
        cur_msg[..n].copy_from_slice(&ht_roots[layer * n..(layer + 1) * n]);
    }
}

impl<P: SlhDsaParams> SlhDsaSigner<P> {
    /// Self-verifies the completed signature before release (catching top-tree and signature faults).
    /// Pass [`SlhDsaSignOpts::checked`] to also recompute lower-layer roots against grafting-tree faults.
    pub fn sign(
        &self,
        sig_out: &mut [u8],
        msg: &[u8],
        ctx: &[u8],
        opts: SlhDsaSignOpts<'_>,
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let p = P::DESC;
        let mut sig_guard = WipeOnErr::new(sig_out);
        let opt_rand = match opts.mode {
            SlhDsaSignMode::Hedged(rnd) => {
                if rnd.len() != P::RAND_BYTES {
                    return Err(Error::InvalidInput);
                }
                rnd
            }
            SlhDsaSignMode::Deterministic => &self.pk_seed[..P::N],
        };
        if sig_guard.len() != p.sig_bytes
            || ctx.len() > SLHDSA_MAX_CTX_BYTES
            || !msg_len_ok(&p, ctx.len(), msg.len())
        {
            return Err(Error::InvalidInput);
        }
        let ops = SlhDsaOps::fetch(&p)?;
        if ws.remaining() < SLHDSA_WS_BYTES {
            return Err(Error::BufferTooSmall);
        }
        let _dit = DitGuard::enter();
        let n = p.n;

        {
            let mut digest = [0u8; SLHDSA_MAX_M];
            prf_msg(&p, &mut sig_guard[..n], &self.sk_prf, opt_rand, ctx, msg)?;
            h_msg(
                &p,
                &mut digest,
                &sig_guard[..n],
                &self.pk_seed,
                &self.pk_root,
                ctx,
                msg,
            )?;

            // Both `R` (prefix of the signature) and the message digest (which selects public
            // FORS/XMSS leaf indices revealed in the signature) are public per FIPS 205.
            crate::ct::ctgrind_declassify(&sig_guard[..n]);
            crate::ct::ctgrind_declassify(&digest);

            let path = HypertreePath::from_digest(&p, &digest);
            let slh_ctx = SlhDsaCtx::new(
                ops,
                p,
                &self.pk_seed,
                Some(&self.sk_seed),
                self.sha256_mid,
                self.sha512_mid,
            );
            let fors_bytes = p.k * (1 + p.a as usize) * n;

            let (sig_fors, sig_ht) = sig_guard[n..].split_at_mut(fors_bytes);
            let (fors_roots, ht_roots) = sign_build_trees(
                &slh_ctx,
                &self.pk_root,
                &path,
                (sig_fors, sig_ht),
                opts.fault_check,
                ws,
                opts.exec,
            )?;
            sign_wots_layers(&slh_ctx, &path, &fors_roots, &ht_roots, sig_ht);
        }

        // Always self-verify before release, recomputing SHA-2 midstates from PK.seed
        // so even a corrupted cached midstate or pk_seed is detected.
        crate::ct::ctgrind_declassify(&sig_guard);
        crate::ct::ctgrind_declassify(&self.pk_seed[..n]);
        crate::ct::ctgrind_declassify(&self.pk_root[..n]);
        let (sha256_mid, sha512_mid) = precompute_midstates(ops, &p, &self.pk_seed);
        let key_ref = VerifyKeyRef {
            pk_seed: &self.pk_seed,
            pk_root: &self.pk_root,
            sha256_mid,
            sha512_mid,
        };
        let verify_res = ws.public_scope(|arena| {
            verify_core(
                ops,
                p,
                &key_ref,
                VerifyInputs {
                    sig: &sig_guard,
                    msg,
                    ctx_str: ctx,
                },
                arena,
            )
        });
        if verify_res.is_err() {
            return Err(Error::Internal);
        }
        sig_guard.commit();
        Ok(())
    }
}
