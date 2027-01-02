pub(super) const SLHDSA_MAX_N: usize = 32;
pub(super) const SLHDSA_MAX_D: usize = 22;
pub(super) const SLHDSA_MAX_HP: usize = 9;
pub(super) const SLHDSA_MAX_A: usize = 14;
pub(super) const SLHDSA_MAX_K: usize = 35;
pub(super) const SLHDSA_MAX_M: usize = 49;
pub(super) const SLHDSA_MAX_LEN: usize = 67;
pub(super) const SLHDSA_W: u32 = 16;
pub(super) const SLHDSA_ADRS_BYTES: usize = 32;
pub(super) const SLHDSA_ADRSC_BYTES: usize = 22;
pub(super) const SLHDSA_MAX_LANES: usize = 32;
// 2^(9 - 5) = 16 for 128s/192s.
pub(super) const MAX_SPLIT_SUBTREES: usize = 16;

pub const SLHDSA_MAX_CTX_BYTES: usize = 255;

pub const SLHDSA_WS_BYTES: usize = 49_152;

/// Per-worker scratch for parallel SLH-DSA; size [`Workspace`](crate::Workspace) to
/// `SLHDSA_WS_BYTES + W * SLHDSA_PAR_SLOT_BYTES` (clamped if smaller).
pub const SLHDSA_PAR_SLOT_BYTES: usize = 36_864;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashKind {
    Sha2Cat1,
    // SHA-256 for F/PRF; SHA-512 for H/T_l/H_msg/PRF_msg.
    Sha2Cat35,
    Shake,
}

#[derive(Clone, Copy, Debug)]
pub struct ParamsDesc {
    pub(super) hash_kind: HashKind,
    pub(super) n: usize,
    pub(super) d: usize,
    pub(super) hp: u32,
    pub(super) a: u32,
    pub(super) k: usize,
    pub(super) m: usize,
    pub(super) len: usize,
    pub(super) md_bytes: usize,
    pub(super) tree_bytes: usize,
    pub(super) leaf_bytes: usize,
    pub(super) tree_bits: u32,
    pub(super) seed_bytes: usize,
    pub(super) pk_bytes: usize,
    pub(super) sk_bytes: usize,
    pub(super) sig_bytes: usize,
}

pub(super) mod private {
    use super::ParamsDesc;

    pub trait Sealed {
        const DESC: ParamsDesc;
    }
}

pub trait SlhDsaParams: private::Sealed + Copy + 'static {
    const N: usize;
    const SEED_BYTES: usize;
    const RAND_BYTES: usize;
    const PK_BYTES: usize;
    const SK_BYTES: usize;
    const SIG_BYTES: usize;
}

macro_rules! define_param_set {
    (
        $(#[$meta:meta])*
        $name:ident,
        hash = $hash:expr,
        n = $n:expr, h = $h:expr, d = $d:expr, hp = $hp:expr,
        a = $a:expr, k = $k:expr, m = $m:expr,
        len = $len:expr, md_bytes = $md:expr,
        tree_bytes = $tb:expr, leaf_bytes = $lb:expr, tree_bits = $tbits:expr,
        sig_bytes = $sig:expr
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug)]
        pub struct $name;

        impl private::Sealed for $name {
            const DESC: ParamsDesc = {
                assert!($d * ($hp as usize) == $h);
                ParamsDesc {
                    hash_kind: $hash,
                    n: $n,
                    d: $d,
                    hp: $hp,
                    a: $a,
                    k: $k,
                    m: $m,
                    len: $len,
                    md_bytes: $md,
                    tree_bytes: $tb,
                    leaf_bytes: $lb,
                    tree_bits: $tbits,
                    seed_bytes: 3 * $n,
                    pk_bytes: 2 * $n,
                    sk_bytes: 4 * $n,
                    sig_bytes: $sig,
                }
            };
        }

        impl SlhDsaParams for $name {
            const N: usize = $n;
            const SEED_BYTES: usize = 3 * $n;
            const RAND_BYTES: usize = $n;
            const PK_BYTES: usize = 2 * $n;
            const SK_BYTES: usize = 4 * $n;
            const SIG_BYTES: usize = $sig;
        }
    };
}

define_param_set!(
    SlhDsaSha2_128s,
    hash = HashKind::Sha2Cat1,
    n = 16,
    h = 63,
    d = 7,
    hp = 9,
    a = 12,
    k = 14,
    m = 30,
    len = 35,
    md_bytes = 21,
    tree_bytes = 7,
    leaf_bytes = 2,
    tree_bits = 54,
    sig_bytes = 7_856
);

define_param_set!(
    SlhDsaSha2_128f,
    hash = HashKind::Sha2Cat1,
    n = 16,
    h = 66,
    d = 22,
    hp = 3,
    a = 6,
    k = 33,
    m = 34,
    len = 35,
    md_bytes = 25,
    tree_bytes = 8,
    leaf_bytes = 1,
    tree_bits = 63,
    sig_bytes = 17_088
);

define_param_set!(
    SlhDsaSha2_192s,
    hash = HashKind::Sha2Cat35,
    n = 24,
    h = 63,
    d = 7,
    hp = 9,
    a = 14,
    k = 17,
    m = 39,
    len = 51,
    md_bytes = 30,
    tree_bytes = 7,
    leaf_bytes = 2,
    tree_bits = 54,
    sig_bytes = 16_224
);

define_param_set!(
    SlhDsaSha2_192f,
    hash = HashKind::Sha2Cat35,
    n = 24,
    h = 66,
    d = 22,
    hp = 3,
    a = 8,
    k = 33,
    m = 42,
    len = 51,
    md_bytes = 33,
    tree_bytes = 8,
    leaf_bytes = 1,
    tree_bits = 63,
    sig_bytes = 35_664
);

define_param_set!(
    SlhDsaSha2_256s,
    hash = HashKind::Sha2Cat35,
    n = 32,
    h = 64,
    d = 8,
    hp = 8,
    a = 14,
    k = 22,
    m = 47,
    len = 67,
    md_bytes = 39,
    tree_bytes = 7,
    leaf_bytes = 1,
    tree_bits = 56,
    sig_bytes = 29_792
);

define_param_set!(
    SlhDsaSha2_256f,
    hash = HashKind::Sha2Cat35,
    n = 32,
    h = 68,
    d = 17,
    hp = 4,
    a = 9,
    k = 35,
    m = 49,
    len = 67,
    md_bytes = 40,
    tree_bytes = 8,
    leaf_bytes = 1,
    tree_bits = 64,
    sig_bytes = 49_856
);

define_param_set!(
    SlhDsaShake128s,
    hash = HashKind::Shake,
    n = 16,
    h = 63,
    d = 7,
    hp = 9,
    a = 12,
    k = 14,
    m = 30,
    len = 35,
    md_bytes = 21,
    tree_bytes = 7,
    leaf_bytes = 2,
    tree_bits = 54,
    sig_bytes = 7_856
);

define_param_set!(
    SlhDsaShake128f,
    hash = HashKind::Shake,
    n = 16,
    h = 66,
    d = 22,
    hp = 3,
    a = 6,
    k = 33,
    m = 34,
    len = 35,
    md_bytes = 25,
    tree_bytes = 8,
    leaf_bytes = 1,
    tree_bits = 63,
    sig_bytes = 17_088
);

define_param_set!(
    SlhDsaShake192s,
    hash = HashKind::Shake,
    n = 24,
    h = 63,
    d = 7,
    hp = 9,
    a = 14,
    k = 17,
    m = 39,
    len = 51,
    md_bytes = 30,
    tree_bytes = 7,
    leaf_bytes = 2,
    tree_bits = 54,
    sig_bytes = 16_224
);

define_param_set!(
    SlhDsaShake192f,
    hash = HashKind::Shake,
    n = 24,
    h = 66,
    d = 22,
    hp = 3,
    a = 8,
    k = 33,
    m = 42,
    len = 51,
    md_bytes = 33,
    tree_bytes = 8,
    leaf_bytes = 1,
    tree_bits = 63,
    sig_bytes = 35_664
);

define_param_set!(
    SlhDsaShake256s,
    hash = HashKind::Shake,
    n = 32,
    h = 64,
    d = 8,
    hp = 8,
    a = 14,
    k = 22,
    m = 47,
    len = 67,
    md_bytes = 39,
    tree_bytes = 7,
    leaf_bytes = 1,
    tree_bits = 56,
    sig_bytes = 29_792
);

define_param_set!(
    SlhDsaShake256f,
    hash = HashKind::Shake,
    n = 32,
    h = 68,
    d = 17,
    hp = 4,
    a = 9,
    k = 35,
    m = 49,
    len = 67,
    md_bytes = 40,
    tree_bytes = 8,
    leaf_bytes = 1,
    tree_bits = 64,
    sig_bytes = 49_856
);
