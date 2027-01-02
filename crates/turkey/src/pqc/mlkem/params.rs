use crate::arch::MlKemPoly;

use super::{MlKem, MlKemDk, MlKemEk};

pub const MLKEM_SEED_BYTES: usize = 64;
pub const MLKEM_RAND_BYTES: usize = 32;
pub const MLKEM_SS_BYTES: usize = 32;
pub const MLKEM_WS_BYTES: usize = 24_576;

pub const MLKEM512_EK_BYTES: usize = 800;
pub const MLKEM512_DK_BYTES: usize = 1632;
pub const MLKEM512_CT_BYTES: usize = 768;

pub const MLKEM768_EK_BYTES: usize = 1184;
pub const MLKEM768_DK_BYTES: usize = 2400;
pub const MLKEM768_CT_BYTES: usize = 1088;

pub const MLKEM1024_EK_BYTES: usize = 1568;
pub const MLKEM1024_DK_BYTES: usize = 3168;
pub const MLKEM1024_CT_BYTES: usize = 1568;

pub(super) const MLKEM_POLYBYTES: usize = 384;
pub(super) const MLKEM_MAX_K: usize = 4;
pub(super) const MLKEM_MAX_NOISE_POLYS: usize = 2 * MLKEM_MAX_K + 1;

pub(super) use private::{CiphertextShape, Eta};

pub(super) mod private {
    use crate::arch::MlKemPoly;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Eta {
        Eta2,
        Eta3,
    }

    impl Eta {
        #[inline]
        #[must_use]
        pub const fn prf_bytes(self) -> u16 {
            match self {
                Self::Eta2 => 128,
                Self::Eta3 => 192,
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum CiphertextShape {
        D10D4,
        D11D5,
    }

    pub trait Sealed {
        const K: usize;
        const K_U8: u8;
        const ETA1: Eta;
        const ETA2: Eta;
        const CT_SHAPE: CiphertextShape;
        const C1_BYTES: usize;
        type VecPoly: Default + AsRef<[MlKemPoly]> + AsMut<[MlKemPoly]>;
        type MatPoly: Default + AsRef<[MlKemPoly]> + AsMut<[MlKemPoly]>;
    }
}

pub trait MlKemParams: private::Sealed {
    const EK_BYTES: usize;
    const DK_BYTES: usize;
    const CT_BYTES: usize;
}

pub struct MlKem512Params;
pub struct MlKem768Params;
pub struct MlKem1024Params;

macro_rules! impl_mlkem_params {
    (
        $ty:ty, $k:literal, $kk:literal, $eta1:expr, $eta2:expr,
        $shape:expr, $c1:expr, $ek:expr, $dk:expr, $ct:expr
    ) => {
        impl private::Sealed for $ty {
            const K: usize = $k;
            const K_U8: u8 = $k;
            const ETA1: Eta = $eta1;
            const ETA2: Eta = $eta2;
            const CT_SHAPE: CiphertextShape = $shape;
            const C1_BYTES: usize = $c1;
            type VecPoly = crate::arch::AlignedArray<MlKemPoly, $k>;
            type MatPoly = crate::arch::AlignedArray<MlKemPoly, $kk>;
        }
        impl MlKemParams for $ty {
            const EK_BYTES: usize = $ek;
            const DK_BYTES: usize = $dk;
            const CT_BYTES: usize = $ct;
        }
    };
}

impl_mlkem_params!(
    MlKem512Params,
    2,
    4,
    Eta::Eta3,
    Eta::Eta2,
    CiphertextShape::D10D4,
    2 * 320,
    MLKEM512_EK_BYTES,
    MLKEM512_DK_BYTES,
    MLKEM512_CT_BYTES
);
impl_mlkem_params!(
    MlKem768Params,
    3,
    9,
    Eta::Eta2,
    Eta::Eta2,
    CiphertextShape::D10D4,
    3 * 320,
    MLKEM768_EK_BYTES,
    MLKEM768_DK_BYTES,
    MLKEM768_CT_BYTES
);
impl_mlkem_params!(
    MlKem1024Params,
    4,
    16,
    Eta::Eta2,
    Eta::Eta2,
    CiphertextShape::D11D5,
    4 * 352,
    MLKEM1024_EK_BYTES,
    MLKEM1024_DK_BYTES,
    MLKEM1024_CT_BYTES
);

pub type MlKem512 = MlKem<MlKem512Params>;
pub type MlKem768 = MlKem<MlKem768Params>;
pub type MlKem1024 = MlKem<MlKem1024Params>;

pub type MlKem512Ek = MlKemEk<MlKem512Params>;
pub type MlKem768Ek = MlKemEk<MlKem768Params>;
pub type MlKem1024Ek = MlKemEk<MlKem1024Params>;

pub type MlKem512Dk = MlKemDk<MlKem512Params>;
pub type MlKem768Dk = MlKemDk<MlKem768Params>;
pub type MlKem1024Dk = MlKemDk<MlKem1024Params>;
