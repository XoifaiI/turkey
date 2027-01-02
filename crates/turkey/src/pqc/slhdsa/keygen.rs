use core::fmt;
use core::marker::PhantomData;

use crate::arch::DitGuard;
use crate::ct::{WipeOnErr, ct_eq, zeroize};
use crate::error::Error;
use crate::par::{ParConfig, ParallelExecutor, par_map_mut};
use crate::ws::Workspace;

use super::hash::{SlhDsaCtx, SlhDsaOps, precompute_midstates};
use super::params::{
    MAX_SPLIT_SUBTREES, ParamsDesc, SLHDSA_MAX_N, SLHDSA_PAR_SLOT_BYTES, SLHDSA_WS_BYTES,
    SlhDsaParams,
};
use super::tree::{XmssSubtreeSpec, XmssTopSpec, xmss_reduce_top, xmss_subtree};

pub struct SlhDsaSigner<P: SlhDsaParams> {
    pub(super) sha256_mid: [u32; 8],
    pub(super) sha512_mid: [u64; 8],
    pub(super) sk_seed: [u8; SLHDSA_MAX_N],
    pub(super) sk_prf: [u8; SLHDSA_MAX_N],
    pub(super) pk_seed: [u8; SLHDSA_MAX_N],
    pub(super) pk_root: [u8; SLHDSA_MAX_N],
    _marker: PhantomData<P>,
}

impl<P: SlhDsaParams> fmt::Debug for SlhDsaSigner<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SlhDsaSigner([REDACTED])")
    }
}

impl<P: SlhDsaParams> Drop for SlhDsaSigner<P> {
    fn drop(&mut self) {
        // Only `sk_seed` and `sk_prf` are secret; `pk_seed`, `pk_root`, and
        // `PK.seed`-derived SHA-2 midstates are public.
        zeroize(&mut self.sk_seed);
        zeroize(&mut self.sk_prf);
    }
}

struct KeygenPublic {
    pk_root: [u8; SLHDSA_MAX_N],
    sha256_mid: [u32; 8],
    sha512_mid: [u64; 8],
}

fn compute_keygen_root(
    ops: SlhDsaOps,
    p: ParamsDesc,
    sk_seed_s: &[u8],
    pk_seed_s: &[u8],
    ws: &mut Workspace<'_>,
    exec: Option<&dyn ParallelExecutor>,
) -> Result<KeygenPublic, Error> {
    let n = p.n;
    let (sha256_mid, sha512_mid) = precompute_midstates(ops, &p, pk_seed_s);
    let ctx = SlhDsaCtx::new(ops, p, pk_seed_s, Some(sk_seed_s), sha256_mid, sha512_mid);

    let mut pk_root = [0u8; SLHDSA_MAX_N];
    let top_layer = (p.d - 1) as u32;
    if exec.is_some() && p.hp >= 6 {
        let sub_h = 5u32;
        let top_h = p.hp - sub_h;
        let sub_count = 1usize << top_h;
        let mut sub_roots = [[0u8; SLHDSA_MAX_N]; MAX_SPLIT_SUBTREES];
        let cfg = ParConfig {
            min_chunks: 2,
            work_bytes: 0,
            slot_bytes: SLHDSA_PAR_SLOT_BYTES,
            secret: true,
        };
        let par_res = par_map_mut(
            exec,
            Some(ws),
            &mut sub_roots[..sub_count],
            cfg,
            |sub_idx, dst, w_ws| {
                let w = w_ws.ok_or(Error::BufferTooSmall)?;
                w.secret_scope(|arena| {
                    xmss_subtree(
                        &ctx,
                        dst,
                        None,
                        XmssSubtreeSpec {
                            layer: top_layer,
                            tree: 0,
                            start_leaf: (sub_idx as u32) << sub_h,
                            sub_h,
                            target_leaf: 0,
                        },
                        arena,
                    )
                })
            },
        );
        par_res?;
        let mut flat = [0u8; MAX_SPLIT_SUBTREES * SLHDSA_MAX_N];
        for j in 0..sub_count {
            flat[j * n..(j + 1) * n].copy_from_slice(&sub_roots[j][..n]);
        }
        xmss_reduce_top(
            &ctx,
            &mut pk_root,
            None,
            &flat[..sub_count * n],
            XmssTopSpec {
                layer: top_layer,
                tree: 0,
                sub_h,
                top_h,
                target_leaf: 0,
            },
        );
    } else {
        ws.secret_scope(|arena| {
            xmss_subtree(
                &ctx,
                &mut pk_root,
                None,
                XmssSubtreeSpec {
                    layer: top_layer,
                    tree: 0,
                    start_leaf: 0,
                    sub_h: p.hp,
                    target_leaf: 0,
                },
                arena,
            )
        })?;
    }
    Ok(KeygenPublic {
        pk_root,
        sha256_mid,
        sha512_mid,
    })
}

pub(super) fn keygen_from_seed_inner<P: SlhDsaParams>(
    pk_out: &mut [u8],
    sk_out: Option<&mut [u8]>,
    seed: &[u8],
    ws: &mut Workspace<'_>,
    exec: Option<&dyn ParallelExecutor>,
) -> Result<(), Error> {
    let p = P::DESC;
    let mut pk_guard = WipeOnErr::new(pk_out);
    let mut sk_guard = sk_out.map(WipeOnErr::new);
    if pk_guard.len() != p.pk_bytes
        || seed.len() != p.seed_bytes
        || sk_guard.as_ref().is_some_and(|s| s.len() != p.sk_bytes)
    {
        return Err(Error::InvalidInput);
    }
    let ops = SlhDsaOps::fetch(&p)?;
    if ws.remaining() < SLHDSA_WS_BYTES {
        return Err(Error::BufferTooSmall);
    }
    let _dit = DitGuard::enter();
    let n = p.n;
    let pk_root = compute_keygen_root(ops, p, &seed[..n], &seed[2 * n..3 * n], ws, exec)?.pk_root;

    pk_guard[..n].copy_from_slice(&seed[2 * n..3 * n]);
    pk_guard[n..2 * n].copy_from_slice(&pk_root[..n]);
    if let Some(ref mut s) = sk_guard {
        s[..3 * n].copy_from_slice(seed);
        s[3 * n..4 * n].copy_from_slice(&pk_root[..n]);
    }
    pk_guard.commit();
    if let Some(s) = sk_guard {
        s.commit();
    }
    Ok(())
}

impl<P: SlhDsaParams> SlhDsaSigner<P> {
    fn from_seed_inner(
        seed: &[u8],
        ws: &mut Workspace<'_>,
        exec: Option<&dyn ParallelExecutor>,
    ) -> Result<Self, Error> {
        let p = P::DESC;
        if seed.len() != p.seed_bytes {
            return Err(Error::InvalidInput);
        }
        let ops = SlhDsaOps::fetch(&p)?;
        if ws.remaining() < SLHDSA_WS_BYTES {
            return Err(Error::BufferTooSmall);
        }
        let n = p.n;
        let sk_seed_s = &seed[..n];
        let sk_prf_s = &seed[n..2 * n];
        let pk_seed_s = &seed[2 * n..3 * n];

        let pub_out = {
            let _dit = DitGuard::enter();
            compute_keygen_root(ops, p, sk_seed_s, pk_seed_s, ws, exec)
        }?;

        let mut signer = Self {
            sha256_mid: pub_out.sha256_mid,
            sha512_mid: pub_out.sha512_mid,
            sk_seed: [0u8; SLHDSA_MAX_N],
            sk_prf: [0u8; SLHDSA_MAX_N],
            pk_seed: [0u8; SLHDSA_MAX_N],
            pk_root: pub_out.pk_root,
            _marker: PhantomData,
        };
        signer.sk_seed[..n].copy_from_slice(sk_seed_s);
        signer.sk_prf[..n].copy_from_slice(sk_prf_s);
        signer.pk_seed[..n].copy_from_slice(pk_seed_s);
        Ok(signer)
    }

    fn from_expanded_inner(
        sk_bytes: &[u8],
        ws: &mut Workspace<'_>,
        exec: Option<&dyn ParallelExecutor>,
    ) -> Result<Self, Error> {
        let p = P::DESC;
        if sk_bytes.len() != p.sk_bytes {
            return Err(Error::InvalidInput);
        }
        let n = p.n;
        let signer = Self::from_seed_inner(&sk_bytes[..3 * n], ws, exec)?;
        let ok = ct_eq(&signer.pk_root[..n], &sk_bytes[3 * n..4 * n]);
        if !crate::ct::declassify_bool(ok) {
            return Err(Error::InvalidKey);
        }
        Ok(signer)
    }

    pub fn from_seed(seed: &[u8], ws: &mut Workspace<'_>) -> Result<Self, Error> {
        Self::from_seed_inner(seed, ws, None)
    }

    pub fn from_seed_parallel(
        seed: &[u8],
        ws: &mut Workspace<'_>,
        exec: &dyn ParallelExecutor,
    ) -> Result<Self, Error> {
        Self::from_seed_inner(seed, ws, Some(exec))
    }

    pub fn from_expanded(sk_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<Self, Error> {
        Self::from_expanded_inner(sk_bytes, ws, None)
    }

    pub fn from_expanded_parallel(
        sk_bytes: &[u8],
        ws: &mut Workspace<'_>,
        exec: &dyn ParallelExecutor,
    ) -> Result<Self, Error> {
        Self::from_expanded_inner(sk_bytes, ws, Some(exec))
    }

    pub fn public_key(&self, pk_out: &mut [u8]) -> Result<(), Error> {
        let p = P::DESC;
        let mut out = WipeOnErr::new(pk_out);
        if out.len() != p.pk_bytes {
            return Err(Error::InvalidInput);
        }
        out[..p.n].copy_from_slice(&self.pk_seed[..p.n]);
        out[p.n..2 * p.n].copy_from_slice(&self.pk_root[..p.n]);
        out.commit();
        Ok(())
    }
}
