use crate::arch::{MlDsaPoly, MlDsaSDbl};
use crate::keccak::SHAKE256_RATE;

use super::{MlDsa, MlDsaSigner, MlDsaVerifier};

pub const MLDSA_SEED_BYTES: usize = 32;
pub const MLDSA_RAND_BYTES: usize = 32;
pub const MLDSA_MU_BYTES: usize = 64;
pub const MLDSA_MAX_CONTEXT_BYTES: usize = 255;
pub const MLDSA_WS_BYTES: usize = 131_072;

pub const MLDSA44_PK_BYTES: usize = 1312;
pub const MLDSA44_SK_BYTES: usize = 2560;
pub const MLDSA44_SIG_BYTES: usize = 2420;

pub const MLDSA65_PK_BYTES: usize = 1952;
pub const MLDSA65_SK_BYTES: usize = 4032;
pub const MLDSA65_SIG_BYTES: usize = 3309;

pub const MLDSA87_PK_BYTES: usize = 2592;
pub const MLDSA87_SK_BYTES: usize = 4896;
pub const MLDSA87_SIG_BYTES: usize = 4627;

pub(super) const MLDSA_N: usize = 256;
pub(super) const MLDSA_MAX_K: usize = 8;
pub(super) const MLDSA_MAX_L: usize = 7;
pub(super) const MLDSA_D: u32 = 13;
pub(super) const MLDSA_MAX_TAU: usize = 60;
pub(super) const MLDSA_POLYT1_PACKEDBYTES: usize = 320;
pub(super) const MLDSA_POLYT0_PACKEDBYTES: usize = 416;
const MLDSA_POLYETA2_PACKEDBYTES: usize = 96;
const MLDSA_POLYETA4_PACKEDBYTES: usize = 128;
const MLDSA_POLYZ17_PACKEDBYTES: usize = 576;
const MLDSA_POLYZ19_PACKEDBYTES: usize = 640;
const MLDSA_POLYW1_44_BYTES: usize = 192;
const MLDSA_POLYW1_65_BYTES: usize = 128;

const _: () = {
    assert!(MLDSA_MAX_CONTEXT_BYTES == u8::MAX as usize);
    assert!(SHAKE256_RATE == 136);
};

pub(super) use private::{Eta, Gamma1, Gamma2};

pub(super) mod private {
    use crate::arch::{MlDsaPoly, MlDsaSDbl};

    use super::{
        MLDSA_POLYETA2_PACKEDBYTES, MLDSA_POLYETA4_PACKEDBYTES, MLDSA_POLYW1_44_BYTES,
        MLDSA_POLYW1_65_BYTES, MLDSA_POLYZ17_PACKEDBYTES, MLDSA_POLYZ19_PACKEDBYTES,
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Eta {
        Two,
        Four,
    }

    impl Eta {
        #[inline]
        #[must_use]
        pub const fn value_u32(self) -> u32 {
            match self {
                Self::Two => 2,
                Self::Four => 4,
            }
        }

        #[inline]
        #[must_use]
        pub const fn value_i32(self) -> i32 {
            match self {
                Self::Two => 2,
                Self::Four => 4,
            }
        }

        #[inline]
        #[must_use]
        pub const fn norm_bound(self) -> i32 {
            self.value_i32() + 1
        }

        #[inline]
        #[must_use]
        pub const fn packed_bytes(self) -> usize {
            match self {
                Self::Two => MLDSA_POLYETA2_PACKEDBYTES,
                Self::Four => MLDSA_POLYETA4_PACKEDBYTES,
            }
        }

        #[inline]
        #[must_use]
        pub const fn sample_first_len(self) -> u16 {
            match self {
                Self::Two => 136,
                Self::Four => 272,
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Gamma1 {
        Bits17,
        Bits19,
    }

    impl Gamma1 {
        #[inline]
        #[must_use]
        pub const fn value(self) -> i32 {
            match self {
                Self::Bits17 => 1 << 17,
                Self::Bits19 => 1 << 19,
            }
        }

        #[inline]
        #[must_use]
        pub const fn polyz_bytes(self) -> usize {
            match self {
                Self::Bits17 => MLDSA_POLYZ17_PACKEDBYTES,
                Self::Bits19 => MLDSA_POLYZ19_PACKEDBYTES,
            }
        }

        #[inline]
        #[must_use]
        pub const fn polyz_bytes_u16(self) -> u16 {
            match self {
                Self::Bits17 => 576,
                Self::Bits19 => 640,
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Gamma2 {
        Div88,
        Div32,
    }

    impl Gamma2 {
        #[inline]
        #[must_use]
        pub const fn value(self) -> i32 {
            match self {
                Self::Div88 => 95_232,
                Self::Div32 => 261_888,
            }
        }

        #[inline]
        #[must_use]
        pub const fn polyw1_bytes(self) -> usize {
            match self {
                Self::Div88 => MLDSA_POLYW1_44_BYTES,
                Self::Div32 => MLDSA_POLYW1_65_BYTES,
            }
        }
    }

    pub trait Sealed {
        const K: usize;
        const L: usize;
        const ETA: Eta;
        const TAU: usize;
        const BETA: i32;
        const GAMMA1: Gamma1;
        const GAMMA2: Gamma2;
        const OMEGA: usize;
        const C_TILDE_BYTES: usize;

        type KPoly: Default + AsRef<[MlDsaPoly]> + AsMut<[MlDsaPoly]>;
        type MatPoly: Default + AsRef<[MlDsaPoly]> + AsMut<[MlDsaPoly]>;
        type LSdbl: Default + AsRef<[MlDsaSDbl]> + AsMut<[MlDsaSDbl]>;
        type KSdbl: Default + AsRef<[MlDsaSDbl]> + AsMut<[MlDsaSDbl]>;
    }
}

pub trait MlDsaParams: private::Sealed {
    const PK_BYTES: usize;
    const SK_BYTES: usize;
    const SIG_BYTES: usize;
}

pub struct MlDsa44Params;
pub struct MlDsa65Params;
pub struct MlDsa87Params;

macro_rules! impl_mldsa_params {
    (
        $ty:ty, $k:literal, $l:literal, $kl:literal, $eta:expr, $tau:literal,
        $g1:expr, $g2:expr, $omega:literal, $ctilde:literal,
        $pk:expr, $sk:expr, $sig:expr
    ) => {
        impl private::Sealed for $ty {
            const K: usize = $k;
            const L: usize = $l;
            const ETA: Eta = $eta;
            const TAU: usize = $tau;
            const BETA: i32 = $tau * ($eta).value_i32();
            const GAMMA1: Gamma1 = $g1;
            const GAMMA2: Gamma2 = $g2;
            const OMEGA: usize = $omega;
            const C_TILDE_BYTES: usize = $ctilde;

            type KPoly = crate::arch::AlignedArray<MlDsaPoly, $k>;
            type MatPoly = crate::arch::AlignedArray<MlDsaPoly, $kl>;
            type LSdbl = crate::arch::AlignedArray<MlDsaSDbl, $l>;
            type KSdbl = crate::arch::AlignedArray<MlDsaSDbl, $k>;
        }
        impl MlDsaParams for $ty {
            const PK_BYTES: usize = $pk;
            const SK_BYTES: usize = $sk;
            const SIG_BYTES: usize = $sig;
        }
        const _: () = {
            assert!(<$ty as private::Sealed>::K * <$ty as private::Sealed>::L == $kl);
            assert!(
                <$ty as private::Sealed>::K <= MLDSA_MAX_K
                    && <$ty as private::Sealed>::L <= MLDSA_MAX_L
                    && <$ty as private::Sealed>::TAU <= MLDSA_MAX_TAU
            );
            assert!(<$ty as private::Sealed>::OMEGA < MLDSA_N);
            assert!(
                <$ty as private::Sealed>::C_TILDE_BYTES <= 64
                    && <$ty as private::Sealed>::C_TILDE_BYTES.is_multiple_of(8)
            );
            assert!(
                <$ty as MlDsaParams>::PK_BYTES
                    == 32 + <$ty as private::Sealed>::K * MLDSA_POLYT1_PACKEDBYTES
            );
            assert!(
                <$ty as MlDsaParams>::SK_BYTES
                    == 128
                        + (<$ty as private::Sealed>::L + <$ty as private::Sealed>::K)
                            * <$ty as private::Sealed>::ETA.packed_bytes()
                        + <$ty as private::Sealed>::K * MLDSA_POLYT0_PACKEDBYTES
            );
            assert!(
                <$ty as MlDsaParams>::SIG_BYTES
                    == <$ty as private::Sealed>::C_TILDE_BYTES
                        + <$ty as private::Sealed>::L
                            * <$ty as private::Sealed>::GAMMA1.polyz_bytes()
                        + <$ty as private::Sealed>::OMEGA
                        + <$ty as private::Sealed>::K
            );
            assert!(
                <$ty as private::Sealed>::GAMMA1.polyz_bytes()
                    == <$ty as private::Sealed>::GAMMA1.polyz_bytes_u16() as usize
            );
            assert!(
                (<$ty as private::Sealed>::ETA.sample_first_len() as usize)
                    .is_multiple_of(SHAKE256_RATE)
            );
        };
    };
}

impl_mldsa_params!(
    MlDsa44Params,
    4,
    4,
    16,
    Eta::Two,
    39,
    Gamma1::Bits17,
    Gamma2::Div88,
    80,
    32,
    MLDSA44_PK_BYTES,
    MLDSA44_SK_BYTES,
    MLDSA44_SIG_BYTES
);
impl_mldsa_params!(
    MlDsa65Params,
    6,
    5,
    30,
    Eta::Four,
    49,
    Gamma1::Bits19,
    Gamma2::Div32,
    55,
    48,
    MLDSA65_PK_BYTES,
    MLDSA65_SK_BYTES,
    MLDSA65_SIG_BYTES
);
impl_mldsa_params!(
    MlDsa87Params,
    8,
    7,
    56,
    Eta::Two,
    60,
    Gamma1::Bits19,
    Gamma2::Div32,
    75,
    64,
    MLDSA87_PK_BYTES,
    MLDSA87_SK_BYTES,
    MLDSA87_SIG_BYTES
);

pub type MlDsa44 = MlDsa<MlDsa44Params>;
pub type MlDsa65 = MlDsa<MlDsa65Params>;
pub type MlDsa87 = MlDsa<MlDsa87Params>;

pub type MlDsa44Signer = MlDsaSigner<MlDsa44Params>;
pub type MlDsa65Signer = MlDsaSigner<MlDsa65Params>;
pub type MlDsa87Signer = MlDsaSigner<MlDsa87Params>;

pub type MlDsa44Verifier = MlDsaVerifier<MlDsa44Params>;
pub type MlDsa65Verifier = MlDsaVerifier<MlDsa65Params>;
pub type MlDsa87Verifier = MlDsaVerifier<MlDsa87Params>;
