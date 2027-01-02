#[cfg(target_arch = "x86_64")]
use crate::arch::Ed25519Comb4x4;
use crate::arch::Ed25519Niels;

/// Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
pub(crate) const ED25519_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

pub(crate) const ED25519_2D: [u64; 4] = [
    0xebd69b9426b2f159,
    0x00e0149a8283b156,
    0x198e80f2eef3d130,
    0x2406d9dc56dffce7,
];

pub(crate) const ED25519_SMALL_ORDER_Y: [[u64; 4]; 5] = [
    [
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
    ],
    [
        0x0000000000000001,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
    ],
    [
        0xb027b2c28f95e826,
        0xf098eff289f4c345,
        0x3933c6d305acdfd5,
        0x05fc536d880238b1,
    ],
    [
        0x4fd84d3d706a17c7,
        0x0f67100d760b3cba,
        0xc6cc392cfa53202a,
        0x7a03ac9277fdc74e,
    ],
    [
        0xffffffffffffffec,
        0xffffffffffffffff,
        0xffffffffffffffff,
        0x7fffffffffffffff,
    ],
];

pub(crate) const ED25519_BASE_NIELS: Ed25519Niels = Ed25519Niels {
    ypx: [
        0x2fbc93c6f58c3b85,
        0xcf932dc6fb8c0e19,
        0x270b4898643d42c2,
        0x07cf9d3a33d4ba65,
    ],
    ymx: [
        0x9d103905d740913e,
        0xfd399f05d140beb3,
        0xa5c18434688f8a09,
        0x44fd2f9298f81267,
    ],
    xy2d: [
        0xabc91205877aaa68,
        0x26d9e823ccaac49e,
        0x5a1b7dcbdd43598c,
        0x6f117b689f0c65a8,
    ],
};

pub(crate) static ED25519_BASE_COMB8X2: [[Ed25519Niels; 128]; 2] = [
    [
        Ed25519Niels {
            ypx: [
                0xb6c61fca811346a0,
                0x2efb996e59fc4016,
                0x27595b22800719c6,
                0x3664c685bf87377e,
            ],
            ymx: [
                0x41156a7b0b71e181,
                0xd530a57b45393fcf,
                0xfc1139a82b251f0b,
                0x5fc34e6bce8f1281,
            ],
            xy2d: [
                0x0fa6c4ee8c22e6d9,
                0xf731bf1e376387b2,
                0x4d0bbc216a6ac89a,
                0x71de39e906cfd9e9,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xeef5b2a74998f24e,
                0xea936adbfeaf79e5,
                0x42adbf4a3fb1f684,
                0x57232fd6b05e4106,
            ],
            ymx: [
                0xd77a8c82bc7bf5ea,
                0x1078186842e5d909,
                0x283632e25e7b0020,
                0x0bb0da9dd97f060b,
            ],
            xy2d: [
                0x63d20c08d3336315,
                0x1812865f89ad6f77,
                0xa03111386656fd66,
                0x2dcbfa06737cf4d8,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf4b661c70edf774d,
                0x54b49554c676d8d7,
                0x4a0cf345d5ddc906,
                0x6ec9b9626290c3e5,
            ],
            ymx: [
                0x35db3ca240a4a9bb,
                0x0a39c2facc83c63c,
                0xc8f10818b5ed6d85,
                0x46c3eea8e1cf9e5a,
            ],
            xy2d: [
                0x436d3c12176d3c76,
                0x1fe20668aa79b190,
                0x2f90e00b69db9d07,
                0x41e07b307f2be4cd,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x4a346eeb80621284,
                0xfd0ab941ec7bf4c6,
                0x3c5e552246825761,
                0x1a76fa672779d3f8,
            ],
            ymx: [
                0x5df3bdeccda7dd37,
                0x4d162317ae1ca406,
                0xa31c9a0632f9580c,
                0x3fe6bfe111406e2a,
            ],
            xy2d: [
                0x900e9bb40e140ab1,
                0xff49e9fc1d25c759,
                0x4d40a799e9083527,
                0x114a999c3c38c381,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x299e3fbf0c1b7b7f,
                0x1a74b49cbf95c5a9,
                0xc76964120c39805a,
                0x4f15bde0a0fdd504,
            ],
            ymx: [
                0x1bd00b1ef76665f1,
                0xcbb145f795ecdc36,
                0xfac0911bf8526a77,
                0x3c92898219b7f0a0,
            ],
            xy2d: [
                0x02722d59c1fef46d,
                0xdaec1c78df5eb505,
                0x1e582209f160ead6,
                0x06fa3e83da5ebb9d,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x99604f3b880dcf18,
                0x6099013ab67a3890,
                0x1c114d36793bb3d9,
                0x507db344fa762f09,
            ],
            ymx: [
                0xce1e22ffc07acfcc,
                0x2e0ad711d76f8a21,
                0xc0b6ae1652477dea,
                0x42c7f8438f93a4ba,
            ],
            xy2d: [
                0x3dbafeff0a602a9d,
                0x8e9644e87a4e4677,
                0x0a0d63bd2ee63871,
                0x46c5dbd6fa8b3a97,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe373cf6cef246432,
                0x37fbe7ea8b80d96d,
                0xe5ea450e2fa23279,
                0x71ffdf9ab798c586,
            ],
            ymx: [
                0x4578500149888e3c,
                0xe2e0585e0dbf1649,
                0x46227354ae660109,
                0x43cf9bda5949981c,
            ],
            xy2d: [
                0x8fbc295288bfd68f,
                0x7fe946ce98877534,
                0x0b57bb5e52a161bc,
                0x7da8c132c32b4394,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb6e589e7ba6acf8d,
                0x6a887f1bab7566ca,
                0x2778e25428b09a3e,
                0x4397b213f3450014,
            ],
            ymx: [
                0xeecc30ca4ab2edc7,
                0x87b9a10aacfd2109,
                0xf97ae99aa855a06b,
                0x3a62e9afa19df722,
            ],
            xy2d: [
                0x283252ba9ec1679d,
                0xa5dab398f4bc92e5,
                0xd2efeaf7dae45ecb,
                0x69c0c739b4064c17,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x5249f48fa512bf76,
                0x1fde31546dc40492,
                0xf0cdfd8edf548008,
                0x715d50d1f4ee4b3e,
            ],
            ymx: [
                0x6397a1250a4da7ae,
                0xbc2df5db2ffab677,
                0x2c9ecbd31bf319ba,
                0x63b8d22cb1f5ea9c,
            ],
            xy2d: [
                0x73f4c41d64939729,
                0xf12c85301b23270c,
                0x03b819b5a8211ca3,
                0x2dd46bd4ff1388f3,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb7887a496000f733,
                0xc6e5e7db9bcb5a76,
                0x8372dd874ba1becc,
                0x3a82822b06d8f454,
            ],
            ymx: [
                0x72372ca126392555,
                0x784d40edceaa5324,
                0xa4815cf0db7d06ad,
                0x7d35f8fc1d9734cb,
            ],
            xy2d: [
                0x06ddf076f8a6b6cc,
                0x9e5cd8bcfa71829f,
                0x5c37a748a5a7147e,
                0x52b5c7379d95a964,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x12f5cd64a9b7d3b6,
                0xfadab068670e1c7b,
                0xea6af7749a92ca55,
                0x04bf21a2b264b9a8,
            ],
            ymx: [
                0x5f1f7a431e9afbde,
                0x42045477312ee166,
                0x19f6349a1f165842,
                0x746be5d71de0d460,
            ],
            xy2d: [
                0x38bea722376c4d76,
                0xba917d79d0e0549a,
                0xeddea16065d7e7ff,
                0x3bd285c10fb04a86,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x81e5d55f2abfacb7,
                0x05159bb0e54f4dfe,
                0x72ef11530bcfb332,
                0x6926e128ad826ed0,
            ],
            ymx: [
                0x91fefdf2ec5e126e,
                0x34888213346d4cd6,
                0x3e1baed1218c636e,
                0x381504c9eb97d161,
            ],
            xy2d: [
                0xc03fe13c9946a43a,
                0x06db29ba44c4bccb,
                0x571c4d8ea8614b83,
                0x00c56f8d35ad4a96,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x3ad8c20be6e946c9,
                0x72ad39faf8ebbf6b,
                0x292b439ef37c9777,
                0x608e982181b560b6,
            ],
            ymx: [
                0x26d8bb84e213adab,
                0xa05d9411f95103dd,
                0xfbc7a698a63ddf5f,
                0x307c4f015ef6e913,
            ],
            xy2d: [
                0x8852af7495df43b5,
                0xe1af1bc6ec0691ca,
                0x74fc86df7de80a73,
                0x74d91ec2c6156379,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc0eaff82124b4a8f,
                0x11c5c84813fb9c72,
                0x82e68d61df777d4c,
                0x0c32a84b3b812469,
            ],
            ymx: [
                0xd4f8d5b2a31b1f3b,
                0x5c1054c939854e83,
                0x39f33719310f46d9,
                0x7375ae788125ac9a,
            ],
            xy2d: [
                0xbc06363e039e6cb3,
                0xf1206db431af6a70,
                0xb82b1e58ee624306,
                0x3a5af2be164a14b1,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xbbae6faa684f2677,
                0xf7b5dd3aee7dff6b,
                0x243d72f8c3f16fee,
                0x6e3089d21a94f264,
            ],
            ymx: [
                0xb6b0992e07ebed4d,
                0x24ef6185966a6489,
                0xf4b05621d9ade76e,
                0x3ccafc9a16de3454,
            ],
            xy2d: [
                0x24d081131eaac079,
                0xc1254ff2f27662df,
                0x627140097ee008a9,
                0x09381f52bdb90bb3,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x6490470d8b6bc4c6,
                0xc41bbbc7013032cf,
                0x8a8575756385f49a,
                0x09a634772e8013b3,
            ],
            ymx: [
                0x32eb155a0a145398,
                0x4ef88f707d4c7ab0,
                0xb6253adf44473c31,
                0x03355323fa73afb5,
            ],
            xy2d: [
                0x0fa5f0f57ba08edf,
                0xedbe39ad8aed1830,
                0x04a6e4b7eb5b13a4,
                0x1d02d5a0a204ae03,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x3bcfc68443029ca4,
                0xe44e32eb84acd22d,
                0x2eba1f4ead5771b3,
                0x0539908604cc9f6b,
            ],
            ymx: [
                0x2e14bb67b1634bf2,
                0x122061b67cafeada,
                0x5875f3fd70bd1eef,
                0x1ca977b01d5eeaff,
            ],
            xy2d: [
                0xeb66076c92eac946,
                0xe3e65363e45713f4,
                0x1cbaac4477257450,
                0x1bd9ec8440691a58,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x38f7aadecd035173,
                0x3a059e21207ecd5f,
                0xb9bb5fb8d9a54422,
                0x7b405d360d02e8a5,
            ],
            ymx: [
                0xaef82d5639a7ba08,
                0x17b2ebc449ebf526,
                0x98ca01ef7a3fbac1,
                0x2718750928418164,
            ],
            xy2d: [
                0xfa181f91c7266704,
                0x01c124667077fa26,
                0xaa753bfe671b033b,
                0x536c0a4f14b54392,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xed8b9de5ba7b78bb,
                0xd38f6c329903fdfc,
                0x34c9ff178cd1b933,
                0x27a3091a858031aa,
            ],
            ymx: [
                0x2d6d365d07cce055,
                0x6ffc35fda4fd03ff,
                0x40394bddfad94a16,
                0x4214a4d1e681efef,
            ],
            xy2d: [
                0x9b11d1b99c87e6e2,
                0x3fa5b4dff14bc150,
                0xf7241c1ad4fd636b,
                0x36a2fd4b3d4ecde7,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xec5a3d2103afe3b8,
                0x4c704370ab0f482c,
                0xc67938ab2c8d96c6,
                0x2c78255dea61dd02,
            ],
            ymx: [
                0xeecf99a765041f8c,
                0x842a281519731307,
                0x1645a4a5c3e41043,
                0x209268657c8667c8,
            ],
            xy2d: [
                0x7873710e4aecad32,
                0x7a7c37e8cf577c73,
                0x35a797d82575bd34,
                0x2c379f8a7c4fd651,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe82b1aa0880e13b6,
                0x7b35143211aaf209,
                0xa0b3c19b0afe97ee,
                0x2c31569f8eb920e3,
            ],
            ymx: [
                0x601f312da37cbb84,
                0xca1b94fc74a32ad5,
                0x6faccde481412e50,
                0x79f653052a25cd66,
            ],
            xy2d: [
                0x2c717dd906ed5eea,
                0x17bd5dccb8388f45,
                0x940a0db5c3a8dc5c,
                0x564566a42b8b1c21,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x5a002ac9999f4c01,
                0x1f34c5f5c84a97d6,
                0x2c45fa653eebde2c,
                0x664b750b9bbb8cdb,
            ],
            ymx: [
                0x0df4cb2d88a9887e,
                0x7f87a5de51982d16,
                0x7c055bb52a6f6c85,
                0x5709ae8b88b896ef,
            ],
            xy2d: [
                0x8e77053dae938a97,
                0x1a09051ddeb6c5f3,
                0xd425132b053323a1,
                0x62361519989bfe94,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x36c1a9efd24771df,
                0xffd5641e1745f440,
                0xe22ede64ffecbde3,
                0x750166e341aee319,
            ],
            ymx: [
                0xffd9e9f157b384c2,
                0xce1f286b57d254f4,
                0xfce04f4759d90238,
                0x5ec9ed885421f00c,
            ],
            xy2d: [
                0xf153a5faa7e8ca66,
                0xc6cc0858e36d4df6,
                0xe45dfbeab1cbbfe7,
                0x25ef24fc23dd48ca,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x80017ac1433f1e34,
                0xd4f4c726d1aad928,
                0xee36730356100e5d,
                0x59bbdf08a9d73f11,
            ],
            ymx: [
                0xcb91b4a379b39a5e,
                0x688df68028100df9,
                0x73f1fd0e0f1d8745,
                0x4fdb59e02ed5340d,
            ],
            xy2d: [
                0x6dd6e216509f39c1,
                0x61f146817c2abb9a,
                0x6cd597f889839408,
                0x7a850590d60ad487,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd7851991eca31c51,
                0x33279d4d7a45449c,
                0xb38f806433c0f723,
                0x50ff92dca616c277,
            ],
            ymx: [
                0xbadf543b7de90c07,
                0x59f43b7592d16cec,
                0xf6dca6fcee190541,
                0x22da5cf309829a60,
            ],
            xy2d: [
                0x01ddb684fcbe9f77,
                0x12840b1f699bd466,
                0x35dbfb9f58d9df86,
                0x7a84b9b89ccc24ff,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x00e6c7484d69644c,
                0x2d05288d4aa3087d,
                0x4bf032d0bf890baa,
                0x4ebf833c4b8952a7,
            ],
            ymx: [
                0x0a3f979f94519f31,
                0x8b2aa66fdc17b9f5,
                0x3e0467f9b93f681a,
                0x60181c6a82785323,
            ],
            xy2d: [
                0xa1258374839af2f4,
                0xaa09a78290a1b667,
                0x2aab6f7c12da478d,
                0x024fc55daf54adb9,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x43c4f353cc2ec0ec,
                0x34510de63a6b9c95,
                0xf4d1a6e01ca7d69c,
                0x10b3b557f8076e6f,
            ],
            ymx: [
                0xed3c3053847fe610,
                0xdd2a603a6e742829,
                0x241291c563be1e47,
                0x4071fc77d78787a5,
            ],
            xy2d: [
                0x22396cd2a3156c44,
                0x21fd3165026ea7b4,
                0xa315cbc9d7f1f2e9,
                0x6d5a35141fb40b2b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x452f0943ac53be8d,
                0xf03cd77649bb2796,
                0x730a98810119f33c,
                0x3fbfb4b4a2632a24,
            ],
            ymx: [
                0xe971c2f23f559f19,
                0x84da56a00a1fa686,
                0x106d220a54bb49a9,
                0x50ea56acc7819ba4,
            ],
            xy2d: [
                0x7b73baac51e27b84,
                0xa98c045930420314,
                0xc1711ee2ba89f1d2,
                0x5a8fba541f66261f,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0085e49dba7a6cfb,
                0xe42ed71ab28d27c9,
                0x480b8911bab98e1a,
                0x7c8e5c205379260d,
            ],
            ymx: [
                0x363aca708b932910,
                0xa39050061957ef8a,
                0xc379ade0efdb943c,
                0x59b11c728a482746,
            ],
            xy2d: [
                0xde64edabf0b02b1f,
                0xd40e1d9aa903df07,
                0xc702763b38c4474a,
                0x0fe8c0c55c9a1816,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x30760fdc0169dbf4,
                0xfbd8ef335d28d8c2,
                0xdb50151a152dcc18,
                0x03d8737210017e40,
            ],
            ymx: [
                0x6810dcba33740669,
                0xc9e5324c8ab4eee2,
                0xda2b21f098ccfee7,
                0x047ca3152086d8be,
            ],
            xy2d: [
                0x200e9d594af65a8d,
                0xb78e829ad1612fc4,
                0x5741ffd06b68fd50,
                0x592ac06e6a182397,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc0f8e47046caaa59,
                0x70587e3440b1a42d,
                0x0c4d9a05dc182cf0,
                0x572e8c66834d4436,
            ],
            ymx: [
                0x6bf2fc631a1c4312,
                0x99aeee638e0d3a32,
                0x25c398d450010330,
                0x0396ec6fb49ee42f,
            ],
            xy2d: [
                0x802df563920276f2,
                0x949d32746aceb672,
                0x300d75620fa76be0,
                0x77e7babe07a5e18e,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x689bc2c1ee748509,
                0x52266ac03cd1ab65,
                0xc5f01c8a0fe4a35d,
                0x4562297735aad3b1,
            ],
            ymx: [
                0x2c89199c261633f9,
                0x809ece0625d1dba5,
                0xd7f1cb1a7a1a9d26,
                0x00318a917ccd3e47,
            ],
            xy2d: [
                0x0454ef7122b30d70,
                0x04e6f5011a4587ff,
                0x9ea35284b631a45c,
                0x258c0dd3cbcf5647,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x6cc4d92580ac0106,
                0x80837325dfb41f97,
                0xc59399de8eb6b915,
                0x66f46fbc9a438d72,
            ],
            ymx: [
                0x25db57418a499e2b,
                0xe0cfe056b3357711,
                0x76b6d4c90d461548,
                0x4b4f5a0ef09b55be,
            ],
            xy2d: [
                0x3389fba11deba0ee,
                0xc35813ca6f477d7d,
                0x18fadcfbe06c0c0d,
                0x17eae3c4f2773f5e,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0888b6d4ae3b4107,
                0x968c5f88ff237f3a,
                0xf9916757307c0594,
                0x52eb66f0bcaf6c46,
            ],
            ymx: [
                0x28da9344b154debe,
                0x09f2e12316f5c957,
                0x2f4df5c273d6b8c9,
                0x21e6cda35d8e923f,
            ],
            xy2d: [
                0x9365b68599dd5286,
                0x7a94f45b6150069c,
                0x814e578b83412858,
                0x613b5c81622015db,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe24cdad915cfa0be,
                0x9e7327127269f3be,
                0x50e53edea1fc79ef,
                0x6d2da188ba249ff8,
            ],
            ymx: [
                0xe64bc51b7337034e,
                0x9edeb1af5c0430d1,
                0xcecb5969659b67c9,
                0x235db4d5fdc04649,
            ],
            xy2d: [
                0xe47643ffb937c5ff,
                0x5f31855e4c9367a4,
                0x38d4a6de3695fa32,
                0x67c4e587534a6ddd,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0b08fcfccec8d26f,
                0x4b237f80c0ee151f,
                0x71065828db7ceaf1,
                0x310015fa7e7a0762,
            ],
            ymx: [
                0x3626709ca301f7b2,
                0x51ac08400b574f21,
                0x0e625daefdfec9c6,
                0x57e45ab5fc325539,
            ],
            xy2d: [
                0xc3e623380424827e,
                0xa4b197caadd28a6a,
                0x6dad37f85432b333,
                0x3c56ce9499d22f9a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x9be4d476c7d89130,
                0xb88daf8a703aa2ad,
                0x958bc3933601199b,
                0x0191a518020bbf91,
            ],
            ymx: [
                0xcc7f1d835774b3a4,
                0x847c1a3d91c177d3,
                0x0e18700b83517ece,
                0x28a5e3afa8c2909e,
            ],
            xy2d: [
                0xf697bf272ab9ae5b,
                0x4165e8a9afb51d8c,
                0x01e7946972bb0708,
                0x3ff42b8174707786,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe313406a50a87dd1,
                0x07682f08ec9a0246,
                0x04cbdc236ec7887d,
                0x5e85ca67a7405fba,
            ],
            ymx: [
                0x408cd755a19777b2,
                0x8b4f237154296b4c,
                0x7cc1f634673363f0,
                0x6a0de21e15d55a20,
            ],
            xy2d: [
                0x3b56d549899f22d4,
                0x6bc2b4b5404b2779,
                0x275a80ae40bd5ad0,
                0x56868c0c25b3aed9,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb83bf3063b7464fd,
                0xdbcf990a11c208cd,
                0x2d11ca52d36c20ea,
                0x61a87cb8dc1425aa,
            ],
            ymx: [
                0x88fead7b7986cd92,
                0x94e5aab71f261fa7,
                0x54b2d65344638a8c,
                0x683e8b0c40b37ca6,
            ],
            xy2d: [
                0x6fcf4db7d62bc2db,
                0x079f5e54d1b67e3a,
                0xe42a7811351f5bf7,
                0x5d9d826c90ba01d9,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xfb44c9dea7f06fe4,
                0xc2e6a724b4521003,
                0x7d63016159fc94ee,
                0x1590d0fc9d945862,
            ],
            ymx: [
                0x1a5955254ea86f12,
                0x9bee955d5ef17272,
                0x1fb68f49bc022d44,
                0x32010bd6c077866b,
            ],
            xy2d: [
                0xdc1b7638709b4680,
                0x3eed35d1ae38c0ec,
                0x33fd7c772e75d0ff,
                0x5962b6a0efac99b6,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x99447faba274bd6c,
                0x01e68b7e80f91f44,
                0xd891117eab83f27f,
                0x24fe33b9466ad34e,
            ],
            ymx: [
                0xb2ee258736380ab3,
                0x1e66866c97b64092,
                0xc5b28a517e8bedac,
                0x65aa97ae79cbcf68,
            ],
            xy2d: [
                0xaad1ce56a0309043,
                0x5b14316be9586767,
                0xe2b025c5685ccbce,
                0x45f65a3373868aca,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x78cbf764412c826a,
                0xdf91cf2710d1be87,
                0x23f2f9ff0c0f3984,
                0x64e379a389171573,
            ],
            ymx: [
                0xe1082a88d6961c80,
                0x0d7b7b5598e7e39f,
                0xae4243735175b342,
                0x7bb25bae7c7960fd,
            ],
            xy2d: [
                0xd78ae78727de1849,
                0x7b0a5ecab8f20c32,
                0x8e17557b430fa082,
                0x3c15a9b06bd8b163,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc8cd1aa89e2eb27e,
                0x184d494b33f46bb4,
                0x6fc3add6ef6a32d0,
                0x17d2d082d6331b27,
            ],
            ymx: [
                0xd1f439aba59e284c,
                0x6a489e91e0b89043,
                0x8d882aba07bbef8b,
                0x73cae07183e71952,
            ],
            xy2d: [
                0x33b937529f9dcaa3,
                0x9c04381037f19ee4,
                0xc269830b8c2a91cb,
                0x479475ba7e97f00c,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7ff96c901e2bc22b,
                0xa8a68fa203266b90,
                0x175741c5fe7265bc,
                0x44f438ab1b13b4e6,
            ],
            ymx: [
                0xe38644d0c14aaf8f,
                0x8ebaea622e3ff367,
                0xda2a0df5baf296fe,
                0x30c2037267cf161e,
            ],
            xy2d: [
                0x2e554239d0852700,
                0xad09dcc98797096f,
                0xf1ec0357e4751301,
                0x30a6ca0d66675b21,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x70d0d4f8bba24cec,
                0xac243c68035f334c,
                0x88bbd67948507e89,
                0x7c12c25c6fc0ac1c,
            ],
            ymx: [
                0xdd239696a990c675,
                0x9161fac7fe5ce578,
                0xbefb44f937f362d6,
                0x0900ef8c047b0bd1,
            ],
            xy2d: [
                0xfdbf1f68409f82e7,
                0x0dbb2fc5d1bfb93b,
                0x2ef783d147f39f74,
                0x6772dec100b1b14e,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xdef35db6dce01d5e,
                0x8b696856c17e9348,
                0x41ed82af61777d75,
                0x01c94fb7c60b1624,
            ],
            ymx: [
                0xd65569939bb54dea,
                0x43fd42df90085fe7,
                0xc94e2a5e5caa338f,
                0x75cbaf73a21206c4,
            ],
            xy2d: [
                0xebf688fb554f8928,
                0xe6776ac70887da44,
                0xf9baca0048d11a90,
                0x6cac54c5ed070378,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf7fbf0d74ded67b2,
                0x4cc545964bf94295,
                0x0c5dce03d7792cb6,
                0x1c49696fc0b0f11f,
            ],
            ymx: [
                0x0599b95e4411d4b3,
                0xa346adedcb22af08,
                0xe4fe0e3dbe38e6f0,
                0x39486c4084bdcf53,
            ],
            xy2d: [
                0x1d0d3215506157ca,
                0x3ef2e31313018499,
                0xb5f558d7f556693b,
                0x3900c527fac584a3,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc5716716b11d48cc,
                0xd7cef8bff2822f9b,
                0x5c97c0a393ff3c1e,
                0x490448b309bbd766,
            ],
            ymx: [
                0x344777384c7e372a,
                0x5899769b5298fb17,
                0x7fbf35ba0f3ecbf7,
                0x116c35029dfd0926,
            ],
            xy2d: [
                0x9a2bce9515d9c18d,
                0xbc6a5b80b80dbde7,
                0xee805187fe39de74,
                0x1bba189ed28dbfa9,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x08276c2b2229acf1,
                0xeb91909e721f0542,
                0x32e9eb9207877009,
                0x1c28a501ac62d509,
            ],
            ymx: [
                0xdd02425ab9b2723a,
                0x5deb05625f2932c3,
                0xfc0bd2efbc7fba6a,
                0x63cfed70ac7bc148,
            ],
            xy2d: [
                0xd77fc245a78be483,
                0x57ec8f805889e588,
                0x20c46a9389f054ff,
                0x237ad37b61e1626d,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc3364025f9547fd1,
                0x0789bbcd9b91398f,
                0xc2a8ffc3b506c38c,
                0x28edb959c01ba994,
            ],
            ymx: [
                0x33598745f74a28dd,
                0x37644e818c695ee1,
                0x4760b5a171ff20df,
                0x03897f4a3b43ffea,
            ],
            xy2d: [
                0xe71d096f697d5bd5,
                0xe77c816bae94b1bb,
                0xc40437471ea4e734,
                0x173ff4f6822f230f,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x4694558ff2457a30,
                0xde4e9e45c84aa4fd,
                0x128dd61480039a63,
                0x1ea6dd6f137868a4,
            ],
            ymx: [
                0x2c568dffa3b65e99,
                0x86fec138aca89ba1,
                0x364e91a02f246df5,
                0x6ebe3a49a544249f,
            ],
            xy2d: [
                0x7029b1c5a272d9e9,
                0xdadc989dd1e0b6ab,
                0xc2c3fb2b2011f82e,
                0x31e274e52cea6794,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb328ee6496270f81,
                0x004673177e8400bb,
                0xee7318b291def2ec,
                0x245bae0248efc110,
            ],
            ymx: [
                0x8b946f0f122707dd,
                0xd7fb44f5e510e3a3,
                0x40b76980d06bee4f,
                0x372d06170450bf6d,
            ],
            xy2d: [
                0xebb8870cb4fb4caf,
                0x30c97e6abf30bc6b,
                0xf0c79a41511df908,
                0x139789510ab95dcc,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8d1ad1abcdd7ef13,
                0x4fe317d4928a8b8b,
                0x18da45a12dfc892f,
                0x14526c527814831f,
            ],
            ymx: [
                0x1f96a94117acae24,
                0xb2279d27b5bab8d3,
                0xa365a0033821893d,
                0x241a0f3733e24660,
            ],
            xy2d: [
                0xa83035ec01939d81,
                0x8eb2fb8c3bd21da3,
                0xf5979fed28ee8eb1,
                0x30d4e1ab4b7048b3,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x5ef3e30f108ab9f7,
                0xbae9bf58156e8602,
                0xb2421ead88436f9e,
                0x2311d9a23a7fae95,
            ],
            ymx: [
                0x5c72709a19c016f7,
                0x5e49afa9aa2e8134,
                0xbf308142a1bc38f3,
                0x30837d7279883280,
            ],
            xy2d: [
                0x63c378c56c55943c,
                0x1b834dbd1a65d8a1,
                0x193b0863b5a7e30c,
                0x27e15f5f0c0c10e6,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x9d81c169a5a8bbc6,
                0x9caef3d06e2109b2,
                0xeccf3342d27014df,
                0x251685257e77c249,
            ],
            ymx: [
                0x26cd8bdf32907eb1,
                0x03233bb02770b460,
                0x3f4fb4f09b8a089d,
                0x26a8b9572dc28a37,
            ],
            xy2d: [
                0xd770e901c0a97fdc,
                0x7a6abe0897dd9a67,
                0xe755d9159059a932,
                0x14a2196f0a24af8a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd94b57f7cc845f39,
                0x4abb2a45fadc4f8d,
                0x7c518a6c126a60b5,
                0x2754ffc97f9f3a6b,
            ],
            ymx: [
                0xafd222e0323378be,
                0x3254f197da5dc49c,
                0x1d64ff077cdabf91,
                0x4f939ac63e3fe82a,
            ],
            xy2d: [
                0xfaf545328fe7a284,
                0xe6dd269f43a4ff05,
                0x26a14d058e92e47f,
                0x2c01e2c5ecfba0e6,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd339936f122286a6,
                0x259ce9565f0633bd,
                0x141d6488f256fba7,
                0x64a2f682c930910d,
            ],
            ymx: [
                0xe2c7ee0d64b125e1,
                0x6f9e4f0d0fbbbb14,
                0xc0cdcede2b38a7e9,
                0x41cf09ee357543da,
            ],
            xy2d: [
                0xb69b6a6a54575f1f,
                0xa34a84cd6c8f064a,
                0x72a75052f4a1141d,
                0x1bf122a7571c11eb,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x5c627d63128f6190,
                0x3f9765b76bb92203,
                0x9203004481e53f83,
                0x3ea7d6100754cc0c,
            ],
            ymx: [
                0x031623baf018aa2e,
                0x34460aedb6a3f040,
                0x9c929d3059f21465,
                0x3e226ff64b57fb98,
            ],
            xy2d: [
                0x739d20e5e3e15f6c,
                0xb9d387931b0a750a,
                0x2fd272ab6287e287,
                0x1b4a90a01f26ed2a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x528b85928be8e80c,
                0x396bca5db5ed0a36,
                0xe918fe0a621a224a,
                0x05d9c88b5f77a59e,
            ],
            ymx: [
                0xeb6289f6964f32c4,
                0x9ab16050844b630e,
                0xda79e1f1987e6fa7,
                0x26ebb8ef4a7d511f,
            ],
            xy2d: [
                0xbf51027fcf7dee69,
                0xca4aa5089b3d5e07,
                0x42f1d0bc83319a09,
                0x1180b0d020100f71,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xbddf95c7cc4ed80c,
                0xf8742628591952ce,
                0xc0a521a792cbdef5,
                0x3e2014fe5ee1924a,
            ],
            ymx: [
                0xd3f0fd2475cf5067,
                0x7197f1aeb4e2c7df,
                0x427e2b73b47ff7a4,
                0x42ba588086cbedd0,
            ],
            xy2d: [
                0xb88c71666072aa3e,
                0xb1360d70579a11fe,
                0x171d8cffe803504d,
                0x390c0b633c7f74e5,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x98c591d01e784b9e,
                0xb99d24ad0346bcfe,
                0xa5ccd7d8926db4b9,
                0x65f207656f691fd7,
            ],
            ymx: [
                0x679f7b841f72da22,
                0xfae98d785885d633,
                0xcfd10a85b442ad6a,
                0x1deea53a7edfd4f1,
            ],
            xy2d: [
                0xaa2a36dba6432fe9,
                0xc6fe42dbb6a62279,
                0x17ab423e4a42684b,
                0x4420991f0c0ae47a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb0efef65f4e71a15,
                0x761a2b2b081c6e51,
                0xec6e9200c1e51b82,
                0x2ed028a57e24b2f4,
            ],
            ymx: [
                0x4f4e1e7c188cf1d1,
                0xdb4488d3cefe95fb,
                0x1b383b0a3c895b64,
                0x18638fc6dfcdcde9,
            ],
            xy2d: [
                0x1755ae13c580411b,
                0xa2b20d7797e0453a,
                0x15532d45535223b4,
                0x68a62e4be2a5dc5b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x18f331837f54baa4,
                0xe0ae7ac866ad32c1,
                0x45506de57d216b27,
                0x64d753b503310e16,
            ],
            ymx: [
                0x277fd2a410e20915,
                0xbbc99144954d483e,
                0x96ae08a488c7cc75,
                0x51461318d91cb63a,
            ],
            xy2d: [
                0xc70e4d08dee5dc59,
                0x0bb416bc9a6631e3,
                0xf3be0ffe438a49b3,
                0x5df0a16760523d53,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x67b1996aa66523c5,
                0xe166d6eb55c8aea6,
                0x7f7afde3eb921a82,
                0x533686dde882c7bf,
            ],
            ymx: [
                0x37931ba396eb0ee2,
                0xcb93e26959ea34d2,
                0x8eece79bf2b77d24,
                0x4b32a1f22351f269,
            ],
            xy2d: [
                0xf8dfd2623081dad0,
                0x411485608bd4afbf,
                0x829b6bd68df44ffa,
                0x56b4c1b2b58200cd,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xde48b57d0479e339,
                0xf91c5d546edd2e22,
                0xee0a29dd10748b86,
                0x24862b40aea88d17,
            ],
            ymx: [
                0x28d7b519942eabe1,
                0xf8074676ad6a115d,
                0x441b3f856633f1ef,
                0x012480cfddd33a8b,
            ],
            xy2d: [
                0xe9a31372db3d8d5d,
                0xf88a6d5c5fd4281b,
                0xc1ff798a30177912,
                0x2312a5ff8b3e5994,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0d2da4c8aff21c07,
                0xb510e3442753c499,
                0x7cb2b2afc16cdc87,
                0x74214b43f1857e5c,
            ],
            ymx: [
                0x4e0763db4563bdf6,
                0x03b46953c27b6aac,
                0x9ec7e15051c91bfc,
                0x474aeacb60ae562a,
            ],
            xy2d: [
                0x071b407b352a7eac,
                0xbaf11f4053caa48f,
                0x53ee540c639e9a2a,
                0x31dfa3e55c6d5dee,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe73b8d66f4310dd4,
                0xa2bbd0d570ee02f5,
                0x1f80c732cce390a7,
                0x747590ef4c4977f0,
            ],
            ymx: [
                0xf44be55a79f3b8b7,
                0x263d8392617b7186,
                0x4632a2a67159521b,
                0x3d42e378db42a589,
            ],
            xy2d: [
                0x279dfb4bb4119dbb,
                0xece3e7561b2bf5a9,
                0x1c11fde72fb112bc,
                0x018cb68fc70fc0f4,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x9a734d00ba2f495a,
                0x29a02f3c08b8d26e,
                0x6ad4bc1b4ec52be8,
                0x4001ea4163520a83,
            ],
            ymx: [
                0xb76b2e20ac7d6915,
                0x0fad8392c52300f5,
                0xd45e3214e74f1a66,
                0x1e7486b0ce75d3bc,
            ],
            xy2d: [
                0x48742a2210dca541,
                0x2af880aed0caa16a,
                0x433bf0e6cfeaa628,
                0x7dd7a76111136e4f,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xde8c88d0d2863bdf,
                0xf18be7c084a829b6,
                0xa986e6cbd61d0c9b,
                0x0eeb324223b89c6b,
            ],
            ymx: [
                0x3b6df7ff7b08806d,
                0xe373f88c78945fae,
                0x0e6d319f0abd6ed4,
                0x039b01047ff372b9,
            ],
            xy2d: [
                0x54dfd950b187ce7c,
                0x0d65f4e315f1dedf,
                0xbe0f3af6a659157d,
                0x103aaa068b1412d3,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x87f152b92ba79498,
                0xf536b39bf15d6c2f,
                0x0022852966081539,
                0x668a8cf933a22f31,
            ],
            ymx: [
                0x904b3975ac2b74e8,
                0xf5258c4afee9e7dc,
                0xf15caa049bb65dce,
                0x21688780087e8cba,
            ],
            xy2d: [
                0x7e09ccb8178c9245,
                0x76ab8ccb255a15b2,
                0x1dd99a1dda977690,
                0x787b681515af6a92,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xbd25d404dd72cfe0,
                0xcc8aa10a60bd0238,
                0x2e270f5b9d8bee20,
                0x73741947dfa33e08,
            ],
            ymx: [
                0x38662595d1cb9fc7,
                0x5d6c1bda0928f9f9,
                0xf5cac506bee6544b,
                0x7b2cb71a93988fa2,
            ],
            xy2d: [
                0x74d49b58e2ed8bc4,
                0x9758844324e2eb21,
                0xc41be25735f49b7e,
                0x67c7adc6bdfa3b02,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x189dce1a6e3f006f,
                0xb8aee33985b311ee,
                0x86e7a0133119c158,
                0x1b9722b43098b46a,
            ],
            ymx: [
                0x924179210e0f6c69,
                0xe3363784ea541af5,
                0x840619cfc6586db6,
                0x050966d3fc6fe73d,
            ],
            xy2d: [
                0x3f0091a45d2fba2b,
                0xbf7cba4521f2b788,
                0xc3b2e3c2b5a379e1,
                0x4733ca9e7b7c4e11,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x318c1c8596735a84,
                0xdc563db2e8746ef5,
                0xb9559b77a51fcc22,
                0x1413cbb6ba74986b,
            ],
            ymx: [
                0x00f8015744f41774,
                0xe5a572f87988329e,
                0xd2b57a1aa7648732,
                0x79f9f9599f576139,
            ],
            xy2d: [
                0x3d5fe94fce00e029,
                0xd5fdfd0fe98b17de,
                0xa39a70ac3fd407a2,
                0x531836d45a1089c4,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x39a834375f21f216,
                0xf044b6c54e32e25c,
                0xb4c6e96d7e59c3e2,
                0x1e087c099ba8f267,
            ],
            ymx: [
                0xf921c5d466cd646f,
                0xe30bee386820f2c4,
                0x99fc6904e233ddf9,
                0x126e5ae73a3966b3,
            ],
            xy2d: [
                0xc22743a8c3110cbb,
                0x068d89acf57c55fb,
                0xb8e54b00cddead25,
                0x1dab0bb67bbaed9a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0e281baff163d477,
                0xdb6d57401c152905,
                0x909480e236b652b1,
                0x51a69805e71fbc30,
            ],
            ymx: [
                0xdf8f179b5e1d395b,
                0x43cf73cbb186a8ef,
                0x261f9b06c8f996ef,
                0x041344a0e8bf2d7b,
            ],
            xy2d: [
                0xac9cdc35ac0aeeb6,
                0x747b266b33dee4e3,
                0xc879121db7515b7b,
                0x525e246d64d29f72,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x5e8d067de5927085,
                0x451abbe57bf9dbaf,
                0x954874b3210cf809,
                0x5de62d95b8393a45,
            ],
            ymx: [
                0x792e9b76129096dd,
                0x2ae5bc7e81332aa4,
                0x24f3de297200a063,
                0x5daa4cede02c1529,
            ],
            xy2d: [
                0x19c09b483aa5f326,
                0x4b1398407b46080c,
                0xf7d69bedae408f73,
                0x52f68071877aa410,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb97d37436100f2d9,
                0x405f1b083e10ea44,
                0xfc8975a5fbec7fb9,
                0x182da9812984efac,
            ],
            ymx: [
                0x4ecccfc614abc2e9,
                0xbf2eee5ba978c2de,
                0xee13fb7feaf7d8ce,
                0x253310ded68db2c4,
            ],
            xy2d: [
                0x099864c9fb7e4372,
                0x60bd66c112c96810,
                0x05accfd1d907f0ec,
                0x7b4b72c4df2def32,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xca8f8f45ed9952d8,
                0x1453c39ce3c1b017,
                0x85504cfec1f2c2a1,
                0x757958748f59a9a8,
            ],
            ymx: [
                0x2a2a845f0f5d4b8e,
                0x21ef937853e6282e,
                0xe7334d0633dd110c,
                0x13c04b96690a66d7,
            ],
            xy2d: [
                0x4eccd412739ef766,
                0xc757e84f7c70ed76,
                0x42be21528c9f2355,
                0x669fed0cd2a515be,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf2bbc2720cc59e76,
                0xbf9e625fe30ed725,
                0x34ea32fa2914549a,
                0x62f721e3f2cb1509,
            ],
            ymx: [
                0x7605ce6e4b325b9e,
                0x32d0b3e33055c203,
                0x4920a93b17ba7801,
                0x16b7e34c9eff80d4,
            ],
            xy2d: [
                0x01303f846ea7a9ef,
                0x802ebff1beb4b5cb,
                0xa89684cc0608fc15,
                0x1cec155a2b66020f,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8b7c3f46ed42716d,
                0xd7aaf91a41f9a409,
                0xd5b5defae1309888,
                0x3d29b1e6f145da06,
            ],
            ymx: [
                0x6ef76de40dcbfdee,
                0x44e3a775be2210b8,
                0x7c3e9dcf949f086a,
                0x36aca8f4d7a9623c,
            ],
            xy2d: [
                0x76f2b846f9e75b80,
                0x295fce166e7e8037,
                0x691e72bd055f6137,
                0x2eba1f1fccac243b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7a4d14c57e611865,
                0x6897613f5baa016d,
                0x954f0875c6602789,
                0x19e962d233fe606b,
            ],
            ymx: [
                0x0c0f01be751562ff,
                0xf116944c0401b5dc,
                0x6cf1217ea4b9cfe3,
                0x16338e5f206ede40,
            ],
            xy2d: [
                0xc1ab224094cf0773,
                0x2904cde2334d5751,
                0xfa880d9e8bd6ea1b,
                0x2a1b8c5b4fcbd0a9,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x97b51cbd0ec95dfd,
                0x9f867c0593efa5a3,
                0x4841cf88ce9f2ad4,
                0x28a9f73807ef5564,
            ],
            ymx: [
                0xe794224133313f92,
                0xb35290b0edb22a75,
                0x4df082ebbe1d6862,
                0x6e731ac9a4c138b5,
            ],
            xy2d: [
                0x7c3c7fdabef8f01f,
                0x4b9c05b82bb59e0e,
                0x044c36a4f7bf053c,
                0x74dc3402ee46f537,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8c5cacbdca415d50,
                0x8bae73de22a94b7d,
                0x0341ed2282fc7aed,
                0x27640d35149fb8b3,
            ],
            ymx: [
                0x98d4444330d051f4,
                0x2a82969c83c3a5ec,
                0x96b3bf4e9e630e8f,
                0x63b353c23838915d,
            ],
            xy2d: [
                0x8400114ffcfea2f7,
                0x56fcc0dc66980540,
                0xdc628cc9fbf4ecd8,
                0x1a98d2d868812a18,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x6370cd3da81b4c49,
                0x3f367ceb782c07c3,
                0x71704cda87f55ef2,
                0x0248f340e20d4725,
            ],
            ymx: [
                0xf1769fb4f5f49ce8,
                0x20713d0ede0929d7,
                0x884bee861a4e12dc,
                0x75dd209c93ba2edd,
            ],
            xy2d: [
                0xa231af9091ec05c2,
                0x26dd9a752d188762,
                0xfcd54b1afb5d74f7,
                0x5d1cf474e31372bf,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc0a60d34985905eb,
                0x0d4881a4c15f9209,
                0x6e47f61cdb4474c3,
                0x58fbfef3f508a36f,
            ],
            ymx: [
                0x2432128dc8d98a30,
                0x1745d67835babe8a,
                0x38cfeccc88f079d2,
                0x23d3146c75e8f50c,
            ],
            xy2d: [
                0xf62cfdc02b1ff6a0,
                0xf6c458fdb7c166cb,
                0xdf1b1a8e2f180e6e,
                0x1cfd7a6a4597eddc,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd453508640f2f43f,
                0x1e0d6cd3122205b6,
                0x1ddff9471b9250a9,
                0x55db9ec71884f670,
            ],
            ymx: [
                0x77e77d3c19aa797c,
                0xb641defdb31450c2,
                0x56fd58888b9eb374,
                0x05ade5057f48eda0,
            ],
            xy2d: [
                0xfee868037c08c30d,
                0x1e4671f2432fb866,
                0xf6297021765fb0f2,
                0x00724e7307514e87,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x9cb34cbebcdd0997,
                0x1a60d6bb2df6f435,
                0x556e55b0b52b1fe6,
                0x28b56cbac0fc9e43,
            ],
            ymx: [
                0x5e5498d399236745,
                0x3b21c7a899a3a60f,
                0x18812575d8f0e97c,
                0x59191311cf401305,
            ],
            xy2d: [
                0x9ef77637d23663e8,
                0xf1e8f3dfd58c0695,
                0xcca8ad14a0198b46,
                0x2e38557b33dc225b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe7d961e845669c65,
                0x348aeb6ce3fe1496,
                0xc5b7b7df70130deb,
                0x4948dc4f4be7ac1e,
            ],
            ymx: [
                0xb8a0bc758f76e2a5,
                0x10653a4c439819ce,
                0x849a9200378b1365,
                0x1f10c04571f5ba76,
            ],
            xy2d: [
                0x8820b3922ac92f6b,
                0x64d62f99e0cc9d99,
                0x93e4ab144dfd5571,
                0x16bcef6babcc9413,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd32f7d74cf40311b,
                0x582044c05dba4282,
                0x0f5c77deb3aea62e,
                0x13c09078741b5512,
            ],
            ymx: [
                0xb777f9d3ca813fa2,
                0x7580a6040c09eca9,
                0x2877e9866125ff43,
                0x17c2207524b1c792,
            ],
            xy2d: [
                0xe0f873ea09e6f727,
                0xfcd757d46523fe06,
                0xab23f406e49bb0dc,
                0x09027ede732979fc,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x2d70109e1f2e2876,
                0xdd663e6b7df06d89,
                0x32129c2b44d3129f,
                0x71993efa1e5ae654,
            ],
            ymx: [
                0xdae667ac41ed0ce6,
                0xbfc40a29af15ba54,
                0x96f56b037ce9f250,
                0x2c3c39b76dec7b38,
            ],
            xy2d: [
                0x3e039b95f4b61535,
                0x3220ac49884de6cc,
                0x8480493213491c44,
                0x5c15a9ae42335ce3,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc482a261a691db93,
                0xd45ad5e25e5778c5,
                0xc88202d77380f475,
                0x05df1510bda01508,
            ],
            ymx: [
                0xff22289e6919b316,
                0x3df1e6c879dbb4f9,
                0x76c092f9b8d3f49d,
                0x45d3d282654cacc7,
            ],
            xy2d: [
                0x0fb6a218151afd7d,
                0x194a86eed01c0b00,
                0xade3db99a5bb77ee,
                0x26c37019d85b5356,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x5e43832c292a8e43,
                0xaa6e98fd24c15614,
                0xf59a234e45f1fdd3,
                0x5467fccff11d9d4c,
            ],
            ymx: [
                0x8ab3d583845df0ce,
                0xe11a8d285f272cac,
                0x5c29513c1fefd1cc,
                0x20e9509b7d456472,
            ],
            xy2d: [
                0x8b7223e416b75b87,
                0xd7d3f2a924c74e78,
                0x9c49bd920c165848,
                0x5a319e18cc736cbf,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc2cdc3559573f093,
                0xc44de804ed4d390e,
                0x7ae900de7ba05c8f,
                0x664c7f398824bb8d,
            ],
            ymx: [
                0xeeb86676d349c477,
                0x0b19f297ad8989a4,
                0xa5d69d2fbfde8a9a,
                0x650867ef4122b2ff,
            ],
            xy2d: [
                0xc257c8908d0771ac,
                0x1d7b56a4ce743555,
                0x676e3cbae78417ff,
                0x30f050dd12d879bc,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x67e267775c574185,
                0xafe77ec67b475a01,
                0x4b7893812caff4b8,
                0x548f5a2f67667a1d,
            ],
            ymx: [
                0x68435a867fc6d2ce,
                0xdb9a5c06dde741d8,
                0x2d2081e3df8e3dff,
                0x3871bdcb786c06c0,
            ],
            xy2d: [
                0x288be444381dd293,
                0x7a714b53f4cc9842,
                0x7516da798ce4e845,
                0x6fa35de448db9f18,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf98ed527632d1923,
                0xf37133002d0a4d1f,
                0x6a3815d26d4604e7,
                0x69c96256cd339bfa,
            ],
            ymx: [
                0x6d2e7902b502741f,
                0xf2903d9de2e7af1b,
                0xd3107ebca1581e35,
                0x18f7aef325ed1391,
            ],
            xy2d: [
                0x76b1a6edf957a1a4,
                0xae4b81d7d3cdfa59,
                0x000dedcc08060532,
                0x3b5a77282f601ed1,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x500c3f76b7c9be7d,
                0xc68e50c789cee9b2,
                0x979abfb692c44552,
                0x2d767c27e3730310,
            ],
            ymx: [
                0x24f85f369e20133f,
                0xb144b0c89dd0a41d,
                0xbb2d2877cbc39258,
                0x697b6b13f4d5fdf6,
            ],
            xy2d: [
                0x8d2e60bc6be0f797,
                0x4e811ff3b2be5ec5,
                0x75c048ec18a38be5,
                0x15ae5bb84d7ba483,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x9dbecb36a1340b86,
                0x7d251980d983d1fe,
                0x400475c65c4ae928,
                0x7b1a151d27eac47d,
            ],
            ymx: [
                0x8ba6ecc69bfd7e7e,
                0x2d9975148ffa1539,
                0xe35fe71dc0954cf0,
                0x5536253281543519,
            ],
            xy2d: [
                0xea2d5d6037aeb7c1,
                0xe68f71a0a90c8845,
                0x02c84cecc7f4e8a7,
                0x21bbec51be32d6f4,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x6d5951a4764b711e,
                0xff228bef790fd0fe,
                0xfe1775baea6f628e,
                0x53aa72164535fb0d,
            ],
            ymx: [
                0x6f018b8df22dd7a2,
                0x8a9210608b324369,
                0xe34aa98035a50045,
                0x5e884d9cb0015fa0,
            ],
            xy2d: [
                0xe5c40f6544fb0886,
                0x05aa3fec867eb72b,
                0xd8c0184b539ab06f,
                0x341ff7ea7e654825,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x114759afdbffced0,
                0xf149725be64d098c,
                0x8c2dae791d1ab83c,
                0x720a0895d141b3fe,
            ],
            ymx: [
                0x7e21c8e6b4a920c4,
                0x0ca3ab565b9b0d92,
                0x855b38a726e37392,
                0x08c6ca025010b904,
            ],
            xy2d: [
                0xe2e76401b36651df,
                0x2bc3c6990d850613,
                0xa55267873dc613c3,
                0x0c64f85b92e588d2,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x90bd6794479ae99f,
                0xdab51a3d6e496517,
                0xf03ec66706b0b602,
                0x3840469ea5b8854b,
            ],
            ymx: [
                0xd04bff86929c6a54,
                0x2429631552cd22ba,
                0x24e89b65dffe57a8,
                0x4fe672f49ac1c875,
            ],
            xy2d: [
                0xcdc92bebd0603056,
                0xe0bd683c0e64b8c8,
                0x40babae079b744d3,
                0x5cbe80ac4846dbf1,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x743c5e94c93e4afa,
                0x85f313722d7968e1,
                0x19dcc618a6a44614,
                0x7e59277a4040f4b2,
            ],
            ymx: [
                0x688dc8c7dbb5359f,
                0x523c3e8aed1c2eb7,
                0xa27327cefbd82bdb,
                0x70e70f0a8fbb9072,
            ],
            xy2d: [
                0xe8141e17271d4720,
                0x57e54d11ab095ddb,
                0x92306ed0faf0c312,
                0x41b4702695e9eb44,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xa56adfeac184b70f,
                0x2b8ec3f004c3b733,
                0xa431768243e85a58,
                0x66d0f25248e9e501,
            ],
            ymx: [
                0x0c60c0351f95de41,
                0x6c64026dd8813f4d,
                0x9e123be9a4c394f9,
                0x147ce29b9d957c66,
            ],
            xy2d: [
                0xb54f05e40e7fdd97,
                0x2096b8b32fb6532f,
                0xdc96703a532d7c54,
                0x3ff988e93d381b66,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x575d332d093b73ee,
                0x9e64d9bdf2c381cb,
                0x9a8a62de0df3582a,
                0x3b2b02e343241e4f,
            ],
            ymx: [
                0x0884f0fcac0ec248,
                0x257fb3ab95c3f291,
                0x9b8e30bf59eb2e58,
                0x51424e35453597c5,
            ],
            xy2d: [
                0x7920077ace6e71c4,
                0x0db92f8d1b6e3238,
                0xf375bd658ac56010,
                0x6692470ad8cc30f9,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x881390aa88e97a96,
                0x0eaf580e814d41dd,
                0xa5381661b8b0d88d,
                0x4a6bcde9e21d0aad,
            ],
            ymx: [
                0xd2cce6f4d44aa04e,
                0xcefa107fbb7b5b53,
                0xd5383c850ecf27e3,
                0x306c38b9f278d710,
            ],
            xy2d: [
                0x42793d4408244182,
                0x7a1f988537d61f68,
                0xe9df3af3c95c3f76,
                0x50d9f67fd6d1afd4,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x748a19b595c0d698,
                0xe31986cb24fb4fcc,
                0xb94cb150203dc572,
                0x1b4d35f344a9c7d0,
            ],
            ymx: [
                0x324fed290ec3663e,
                0x5fbad4369e72d415,
                0x2a40a5bcf126b2ed,
                0x4718c9fd4cf46b33,
            ],
            xy2d: [
                0x439ed70b78e5e963,
                0x3f31a32acbb82ffd,
                0xaefac526e081b0fb,
                0x69573d0d013c280e,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc29696c0f69c12cc,
                0x35a586eac0476b0d,
                0x0f6008394eae720c,
                0x447f51b531474526,
            ],
            ymx: [
                0x66c5a3a8d3b87c9b,
                0x945e73fb452084f6,
                0xb132c8e772d35482,
                0x24185893b97620be,
            ],
            xy2d: [
                0xaa62e6ae059eb83b,
                0x28ad0a90d3460efc,
                0xc168a41b3afe1493,
                0x4a97594e3fbd0b39,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x022802eaee52adda,
                0x11aa35e705bcc868,
                0xfbebd238b9fbb7bb,
                0x40fe9cea37c7f972,
            ],
            ymx: [
                0xb8a9ce1edaa50eec,
                0x558d107fe9609791,
                0x0bdada6549073a3b,
                0x3f25813606952a4a,
            ],
            xy2d: [
                0x0c789288beaac270,
                0x92c867ec38d576cc,
                0x0056847e908dee60,
                0x763ba7c29b25b050,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x83f96871c8a4da01,
                0x144c04b4f02f9165,
                0x458d7d8dc06ceaa5,
                0x76d8ce5f8c1e9895,
            ],
            ymx: [
                0x7da8cf19d08f5b2b,
                0x394596ada2324a00,
                0xecb4dfbb5848e7d4,
                0x0d7801b1892fee00,
            ],
            xy2d: [
                0x796d71062d23f3bc,
                0x202768201aebad6f,
                0x125bec61e08c1330,
                0x6c5dd1c3d1abc529,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x13f055a579eb542c,
                0x2772e3d0432eb189,
                0x1b28d23413fa977d,
                0x25275487bc7b0603,
            ],
            ymx: [
                0x2cc4b519fbc4bea5,
                0x059db1c4d85cadde,
                0xb896d611cf2b0a03,
                0x397887f7d450ddcb,
            ],
            xy2d: [
                0xe3528f09d041235d,
                0xc8305845671c485e,
                0xa13dad8fcfceaa91,
                0x152b482e846c0dcd,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xa1f0d74f1f066987,
                0xd8b9314516e9b4d0,
                0x76dcccbfeee39998,
                0x7f16690d60134593,
            ],
            ymx: [
                0x586126d8e6b58878,
                0x991e6af4a01170c1,
                0x16feddc721c7b7d7,
                0x284326d4afa3b824,
            ],
            xy2d: [
                0x4b8fe52d27989376,
                0x6048bae267de4515,
                0x8bedd87e06d37216,
                0x5e021835e72d0e16,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x44118eaca8816d5a,
                0x4c14589486ca02ea,
                0xc5e7596c607fce42,
                0x015bedfeccd23f83,
            ],
            ymx: [
                0x56f3a0b054bf8137,
                0x3e1584c96845116f,
                0xd25663861cea69f9,
                0x170c20983d53ce56,
            ],
            xy2d: [
                0x6c1bd37d257b821a,
                0xdf3a05e00b348dbd,
                0x2f046601b0ea56d0,
                0x47ba31b4cb56fa10,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xa874e9f9f73ed963,
                0x9455641020086a5c,
                0x8d89c5bc17950fb2,
                0x1ee8e47f5b575535,
            ],
            ymx: [
                0xf7a7822599b89541,
                0xa36f777d6b038642,
                0x4b000aae71b104cb,
                0x79cb9b09fb32b4cc,
            ],
            xy2d: [
                0x14ab52ef8d3387f4,
                0xfe73103ecfc8970e,
                0xa4daf5d7a28c1ccc,
                0x0204df65b5277269,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x82792f7a384080f8,
                0xd85346e85958fddc,
                0xdc579f94fdbd12de,
                0x7567fc601fb88c8a,
            ],
            ymx: [
                0x95b388b7118c2902,
                0xbac97437c66a2d4b,
                0x346fe948f05d641f,
                0x5249593326d82f0a,
            ],
            xy2d: [
                0xdb8a9ab27b948643,
                0xdca3d492db67c0a1,
                0x171fc1fce09e6214,
                0x33d24408f77ed5fc,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x671cd065d167e88b,
                0x9b3c741d4be759d2,
                0x4f0eb2ded257dd5c,
                0x0f2bead61ad4eb0a,
            ],
            ymx: [
                0x488822ca25cf3c15,
                0x4c66c6a307c21711,
                0xf5d8c75c75555b94,
                0x4de8e9635b4fed7d,
            ],
            xy2d: [
                0xdb014943f0d7dd29,
                0xad403925c58e2feb,
                0xe9a7c4d15fff10be,
                0x6673bf0cf226a668,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8a90e44992c71850,
                0x86871465d226d0ba,
                0x122675fc7a4f918d,
                0x63588ceb7f975100,
            ],
            ymx: [
                0x0b5e7e711b25eb93,
                0xb1d4a57458c21220,
                0x4712f15bfbc91d7f,
                0x47347e07b31e0d0c,
            ],
            xy2d: [
                0x6daa1ef6110b8b43,
                0x3a0bc3eb76b28fd0,
                0x7841fe7a23d09ed2,
                0x01f30d101b628c83,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x86bc1d30f2307ff6,
                0x60a8aee86c02c476,
                0x61dd3b949f2a12c1,
                0x6d9f0b626107d7e4,
            ],
            ymx: [
                0x17efd9880814f1aa,
                0x9545819fd10d7d66,
                0x6a6b6e645d9dfc25,
                0x6fcf13ba1cfc8db9,
            ],
            xy2d: [
                0x86f94930b4e873cc,
                0xb9a71e5813f46963,
                0xb41cfd6bc5228260,
                0x7a70dccb8969a032,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc0ea545b647c9dc0,
                0x1ef380b9f44ddfb5,
                0xace9a89dbb1bfc05,
                0x0d002ec48adf3eca,
            ],
            ymx: [
                0x75eca4438fb1da0f,
                0xe80b19f37fc98123,
                0xd90e89b7145f41a1,
                0x2555327b90fed9e2,
            ],
            xy2d: [
                0x911a69ac2303940b,
                0xefc7d8f96e7499c0,
                0x2e52087aa33e2fd1,
                0x2aede2c72cd85f7a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x927d0d703b106076,
                0x2f78c0814806b347,
                0x01c54d005f658437,
                0x30ef78c411e02a97,
            ],
            ymx: [
                0xd38d828a851475a1,
                0x3959ad7eb4320ece,
                0xca4fe86a309bbe84,
                0x265d5b61f332de12,
            ],
            xy2d: [
                0x0dd38c37657a8910,
                0x8773f1c86ae48ce2,
                0xea73e17d59f95244,
                0x52887447482a6537,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf554457a3c3f15e5,
                0x610bf6f7b8a1f4cb,
                0x1c5ceddf048eb68d,
                0x0b3f8ce867248884,
            ],
            ymx: [
                0x2d155b7a08dfab19,
                0x99404ec749a16c19,
                0x5ec9f3fb06187c45,
                0x23f27b5313991b5f,
            ],
            xy2d: [
                0x9e32418acc76cb86,
                0x9451e5f1952862dd,
                0x2472f2116e9dbf9b,
                0x6504c13452f52897,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x98c2aaa9e2f4943a,
                0xc544e893ebeb245d,
                0xff6db5d39a1e2c36,
                0x4fc7014d1ceb4933,
            ],
            ymx: [
                0xb405ac66a2099ea9,
                0x61db95e6840e7f46,
                0xec94b6094898882c,
                0x48d06668ee645554,
            ],
            xy2d: [
                0xf93d83f512c332ec,
                0x829365ec5112e17a,
                0x567c6095b8411509,
                0x2b46894245e9b037,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8c59acf66f9ade46,
                0x5ad4ca0120c38e49,
                0xcae6bd87f3b641a6,
                0x08f482793fdd2761,
            ],
            ymx: [
                0x4d478683e277fe8c,
                0xa57f2c4334db2456,
                0x0c80421097bff8be,
                0x75e2fe84d09d3999,
            ],
            xy2d: [
                0x426a096e1bd0eb9d,
                0xa6a8a1b3c1190273,
                0x52670ead9ac6825d,
                0x6dba324d078f5e5b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x1d707d4f91b6f501,
                0x4135502bf06d5477,
                0xb7bd00496dd73c2b,
                0x54212a301c980b80,
            ],
            ymx: [
                0xe5f332287b2b574c,
                0x93c271aceca9b525,
                0x8cd420976564980a,
                0x467959c8fe4a2cf4,
            ],
            xy2d: [
                0x615114aa34fdcf39,
                0xda46eda3cf10d4e2,
                0xedda9e0cb0a5db33,
                0x0f57ab943e217591,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x086151740b9c54a9,
                0xd07a81b38deffe0f,
                0xfccb062a8496f0c0,
                0x7f43f2e4a6a682e2,
            ],
            ymx: [
                0x68023efae2355043,
                0xd222c8676c3956f2,
                0x9bc800141bda9bc2,
                0x022254c1239e72a1,
            ],
            xy2d: [
                0xeff1f5328eccbbd3,
                0x1bd5212f85b98db3,
                0x8c596883fc4096a6,
                0x250d7cf38fb5aef4,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb3d80716bbfd896e,
                0xca4615f9d2f84711,
                0x4abb4412b71a550e,
                0x26a6ace83bf6fd71,
            ],
            ymx: [
                0xb0c6b151937695d6,
                0x585575eef3341546,
                0x91507a711fc39574,
                0x598373716616b400,
            ],
            xy2d: [
                0xc8b22d614362dc7c,
                0x895e404324c691f7,
                0x8e025ca3640c4b1c,
                0x2b35f67be4265faa,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x2d99ac458fabc83c,
                0xda6415ef60b95451,
                0x53c1216e0b8c4d52,
                0x67b290054a253df1,
            ],
            ymx: [
                0x7e8e3aae3ff4de81,
                0xb92d5ac92d2b35e1,
                0xd4055ce712de69be,
                0x2ad3cf0c62d8c512,
            ],
            xy2d: [
                0xb794ec30e0701112,
                0x4dcb0fe2105a9b02,
                0x35170a7304b9702a,
                0x4c7ba5eab43e8b58,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf3d2c2a671e4ae5c,
                0x783a3b156f73e6ba,
                0xac8bef228fc424e9,
                0x799e5ad14054f460,
            ],
            ymx: [
                0x3f36d1c79de73426,
                0xc093f2e9fa7e66e0,
                0xbb56ef5a6bb327e8,
                0x2f706027f52be62a,
            ],
            xy2d: [
                0x76f4b01d4edaed88,
                0x7d1afd8ae3effedc,
                0x6c987e65bb8f368b,
                0x0fedb13f7401cc2c,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x118ab1b5ccd655b7,
                0x95a310dbdfacb6c3,
                0xbce3299d7b6df7c7,
                0x2b7115d0471ada38,
            ],
            ymx: [
                0x40d42155d5883e21,
                0x2ffe6de51893f92c,
                0xcc1b2acf518b44aa,
                0x257ec29851284f61,
            ],
            xy2d: [
                0xd92733b95bcd17fb,
                0x5c544f92cd595bab,
                0x2486a570497b693d,
                0x32e132907922649b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7718e04ebbd7c32e,
                0xcb507ae5f0e8f901,
                0x281d57dd53bcb8f3,
                0x44c257e207a7ce8a,
            ],
            ymx: [
                0xdab47add45131e9d,
                0x3112f299469e3446,
                0x64df66950d3ff304,
                0x6d45f0679156954d,
            ],
            xy2d: [
                0x2a0320e3b5fc9760,
                0x93e5444ab7e5bf8a,
                0xba79a4de46c5c1d9,
                0x6409585a0ec5fcf3,
            ],
        },
    ],
    [
        Ed25519Niels {
            ypx: [
                0x89ddfd3e31aacc0e,
                0x6cdc7f06bef2a2ac,
                0x10e3134244269709,
                0x3a18f31263f55149,
            ],
            ymx: [
                0xfc0f1d1956caaf67,
                0xbe71407c5bd18d76,
                0x582823f568f213b5,
                0x4fbc269f7692a6c5,
            ],
            xy2d: [
                0x5142bac26ce43cb5,
                0x7dace10d52be4e44,
                0xf72b67aa4165d0ee,
                0x7696ae553f2dabfd,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x1211db0506ebb01a,
                0xf3dbd095f424de3a,
                0x80ebb7abc40d1410,
                0x6e8972f5e05ba6b4,
            ],
            ymx: [
                0x60c579d5ecc87a64,
                0xf5026a60ebef78dc,
                0x439b1aaf17d23f57,
                0x7b03fd1fb8196b8c,
            ],
            xy2d: [
                0x976b8025342b9da4,
                0x1f1784b4444f7022,
                0x5ce9e1ccd1254a08,
                0x1ba15a7918756044,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc756ad1189858d7f,
                0x86a8caad007aecc4,
                0x0e50806d59e99da7,
                0x30953b012e99903a,
            ],
            ymx: [
                0x75c0afbc865dc52f,
                0x5e65db335330c695,
                0xf7f2420f70544ee2,
                0x284f7de256c8ced5,
            ],
            xy2d: [
                0xfbedea2cf53c60a3,
                0x8ac4fbe53e8d1504,
                0x16b8706ca1fca735,
                0x45273aba37b12e37,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x1cdb8caafc4af0e2,
                0x7ad6ed2faf6f4349,
                0xe02e33cba0c8773e,
                0x6ff70e239022d4d9,
            ],
            ymx: [
                0x1f572f0a53ee0070,
                0x33c76c33dca0c593,
                0x70acd394d64085b8,
                0x6d31b5c5e1cb4108,
            ],
            xy2d: [
                0x7b48f00569151e6b,
                0x835b68dcf0861557,
                0x399d597881dd4a97,
                0x2234764d3dd8ba68,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x1308e67f0afabc6b,
                0x2fe0aad294886aab,
                0xde5a94a4b21e636d,
                0x75874b65c6a49aa9,
            ],
            ymx: [
                0x1e474b195328e005,
                0xf0ef6e37b8e9b604,
                0x9ab6ffa4fdfc99e3,
                0x2329973d9d73ec38,
            ],
            xy2d: [
                0xbb73b09de0c24023,
                0xaf286bf0528a4bfa,
                0xde6def14559f3d9a,
                0x57955fe9062b3ce0,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8f99bb5269105160,
                0xb8334d5dc139eb96,
                0x21c68247e23258c2,
                0x5c89c41cd96bbb07,
            ],
            ymx: [
                0x733a180fba358ef7,
                0x5496d449db571d32,
                0xa7aa368dc5e204c0,
                0x6b82afa794682563,
            ],
            xy2d: [
                0x89ec0cf9ad44f5eb,
                0xc73f24e71524c16a,
                0x3daaacc35867b6a6,
                0x2217f3565077bc3e,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xcde21310c493fdfa,
                0x3d4977e434ce45db,
                0xac8539a596f81a96,
                0x14a57ffe3130b97e,
            ],
            ymx: [
                0x40c842a42c11b8fd,
                0x0b2d45447938ec3e,
                0x1e5e84da7c3b2c49,
                0x707ac17b7450648c,
            ],
            xy2d: [
                0x785104673e090982,
                0x95da4870e15d13bc,
                0x73736cd4a765bbf6,
                0x4f7cb32ff664b3eb,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x18caf5675a7e20b9,
                0x1bca3ea3878fc0ba,
                0xba6eba19b59ec113,
                0x63160d5cb0594594,
            ],
            ymx: [
                0x84280b0d95682ec8,
                0xfcaa4791659db172,
                0xdf02c986ad556da6,
                0x4c394bdd55d4845c,
            ],
            xy2d: [
                0x2396e77aba6f4e20,
                0x774fe9d44692ad5e,
                0xd96a675253b14d0b,
                0x78725bc4fbf08c2c,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x26cd4fe00d278ec8,
                0x8b27e735cdb06585,
                0x93b847cdc8221d23,
                0x750aeadcb83f91fa,
            ],
            ymx: [
                0xf141577dfd0587c7,
                0x22a32105126d35f6,
                0xfb2d2dc672832332,
                0x4da82d21a0430a88,
            ],
            xy2d: [
                0xbf0e159ad6658c06,
                0xc2aeba3530c78de9,
                0x6fc20cfc44eac6ba,
                0x603fce52b1267850,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xccc4afa13aab85aa,
                0x29da18c8c6e7426b,
                0x96d547adac077664,
                0x513ce171df5eb15c,
            ],
            ymx: [
                0x9bc055455a05a473,
                0x216f74d65721002f,
                0xc680f410e214fc2b,
                0x56c8ef67c9573f3e,
            ],
            xy2d: [
                0x95a29c59b6b73a48,
                0x7601a874fa638b14,
                0x49dedfbe9f746be5,
                0x4d8e099b2e4915fc,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xaeb427deb7afba5c,
                0xcafc17e92288a423,
                0x9ec9050258a1cc32,
                0x4bd9bfcb1688e8fb,
            ],
            ymx: [
                0x475350ae765d57ff,
                0xf1b8da1074b716bc,
                0xaa58e7c903cd9d35,
                0x0c5ed9b0094f0fe8,
            ],
            xy2d: [
                0x97211b83f0da2908,
                0x98ac16de2865c8be,
                0x1fdf31f2d4eb53fa,
                0x465745f1e76309eb,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x6be6daa66328ae77,
                0x9f2d45cd64ca406a,
                0x61296b9ef5974df1,
                0x79c96d9f51890ea6,
            ],
            ymx: [
                0xaff52f87f142d799,
                0x6e092f3e16d70eea,
                0xe4035849a95da107,
                0x3d77d973105692da,
            ],
            xy2d: [
                0xcab8f0cd92e0f08f,
                0x34e31fe9d1d1ab67,
                0x910730356b52df1c,
                0x1eec6cf4923976b8,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xa8af92259cf45539,
                0xd43b6ce46aac8de1,
                0x3e326700a969ff26,
                0x6cc7842bcd70b068,
            ],
            ymx: [
                0x30d48da0ce7d5e31,
                0x718a249496be089d,
                0xc0d445882f494596,
                0x78fc051c28fca87a,
            ],
            xy2d: [
                0xbe375d6e61d67cc0,
                0x34aa7c70fc62333a,
                0x880438beda935072,
                0x2ae9414e53e38846,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc13b0e353cdb6a29,
                0x5ebaa56d51dc7c73,
                0x2be2b4e861aaf6d2,
                0x161b9446f5d35e2b,
            ],
            ymx: [
                0xcb9eb894034a266a,
                0x097f1eb12d573ba6,
                0x5620643210c912b7,
                0x0c4286653a1aa7b3,
            ],
            xy2d: [
                0xa5d32e666acd8706,
                0x1b77fe5f05e43401,
                0xd7c9a6fa7e826e94,
                0x1da8a147f28797ab,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc9b931ee866c1e42,
                0xb11937e99b74f337,
                0xdb8ba022c4602ed9,
                0x57610f757216bf29,
            ],
            ymx: [
                0x2f0566828958357b,
                0xc89956d375961074,
                0xea1368f76619b58c,
                0x22c4a1fdcec9b817,
            ],
            xy2d: [
                0x1f24f97bb047b66a,
                0x176aea995e4f6f39,
                0x000aa4199d5d6ef1,
                0x1645fb66e8665d2f,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x3fdb098ad1e0d399,
                0x14e3d283fb6bc04e,
                0x956c0990055deb13,
                0x0a6c17f3f691e0c1,
            ],
            ymx: [
                0xa602b45f3a5a8dc7,
                0x37a716797bb14085,
                0xcb2f9b0a86a275e0,
                0x7ef45f19d91ea1fd,
            ],
            xy2d: [
                0xff8b953c27e611d7,
                0x86dc023e96f12f7e,
                0x81eea156d1f0d750,
                0x27fe46f965d34b86,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xa132fc52f3ae6c7f,
                0xa8fc973fe581fdb1,
                0x0013ee9c5130d7c8,
                0x6688e86e199ecbc3,
            ],
            ymx: [
                0x8aae28d806362c98,
                0xcf23ff62f481a65f,
                0x9b6776c199941159,
                0x5d1fddaf4958a844,
            ],
            xy2d: [
                0xfda55964c0f94859,
                0x3e24350387694511,
                0xb72ade6168bad275,
                0x36b55419dc581299,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x4b076ab39014af9b,
                0xee4318a2e72f5190,
                0x7cae5c61fb1f9db2,
                0x66c0fca71c93313d,
            ],
            ymx: [
                0x56d2930ebeaceabf,
                0x7e79aee244c67ef1,
                0x4da2ab2947433fbc,
                0x780a709efb5b3e9a,
            ],
            xy2d: [
                0xb9d0c6f9e068e655,
                0xceb7d8146e571528,
                0xfbbc536f97d265d8,
                0x4b4c439461f3135b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x069f47bd1b69e9ff,
                0xefb0f4b373155e25,
                0x9ba837c43abc95f3,
                0x2a78d233b9a46019,
            ],
            ymx: [
                0xc2d1f83e606371a7,
                0x93ffcafc628ae921,
                0x81dd0b94de8d7d9b,
                0x30fc6b90ce252495,
            ],
            xy2d: [
                0xf599a2345616c48b,
                0x9151dbffaea9d113,
                0xf6845287b22ecd54,
                0x0049852000d54733,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0ab24aa871d84ba9,
                0x5d75cff2e7c2c746,
                0xc7f1d68b7f82e656,
                0x4be3b8ba8c7200bc,
            ],
            ymx: [
                0x3dd93e23fb598e8d,
                0x8981f39923d5f9b3,
                0xda88f9f89179da44,
                0x486eaea7e9c9b11a,
            ],
            xy2d: [
                0x5e8af746fd4dddfa,
                0x655497df82b4c335,
                0x392db4d1918f2e6c,
                0x18f0dfebe2012692,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7ad7c5d4c03992c2,
                0xf1438d673ac4c579,
                0x36271de21a86e38d,
                0x65a21950fae7949d,
            ],
            ymx: [
                0xd402891ab0b7c878,
                0xce235c886502af05,
                0xfde44fed44b888ff,
                0x25e291aab331efb9,
            ],
            xy2d: [
                0xd7e80a66e7ac8959,
                0x3bed635cc7906aee,
                0xad2cb8f3aa9f6c5b,
                0x58a99a1d95a0d35d,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x2c3994be78e3f0bd,
                0x8fabc786968c3bdf,
                0x4286ec022830db48,
                0x6458c43bf6dc3f8e,
            ],
            ymx: [
                0x7a9eb59d069ea616,
                0x93b50ba271272599,
                0xa20e594e9cabc3fe,
                0x547d8e41a31812b1,
            ],
            xy2d: [
                0xf5c676ad337633cb,
                0x2a46b152c15379e4,
                0xfdd146181d799d06,
                0x5c6c42b4801a92d1,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x194aa1eb2b6a0d9c,
                0x6378e82d7f95514a,
                0xb1fab53d3f94499d,
                0x14add04edb3ff2d3,
            ],
            ymx: [
                0x12dd370e0f000045,
                0x40029a80444e98be,
                0x71ef3f23d1c80b05,
                0x298bd664a752a160,
            ],
            xy2d: [
                0x0e19cd0dc5748ca8,
                0x7a5f06ad3c1a82d2,
                0xdc24f11eb8c185b7,
                0x508a5c6ea1417404,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x9416c5f9bb188063,
                0xc488e16c3c6d0a25,
                0x023543b0c66ea161,
                0x206a3d9f0e1731c4,
            ],
            ymx: [
                0x664006b654b4e7b0,
                0x6f9bcb5957bc7124,
                0xf5b4fbe11498f239,
                0x7553faae6afd33d7,
            ],
            xy2d: [
                0x6103b3c2ef1145a9,
                0xbbed1855eb95908d,
                0x6b105e2dd886835b,
                0x05086ef737f53637,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x2d88b72382454eba,
                0x9007e5150542d7df,
                0xff67dc0600705f13,
                0x490b69246d47799d,
            ],
            ymx: [
                0x605e928c445daecd,
                0x70ec15cda629a14c,
                0x89c210a0d6dd54e3,
                0x3c862b79ad0c4281,
            ],
            xy2d: [
                0xd467d3c6a227bd22,
                0xe624da4809a1deaa,
                0x7f5a8f9369f782de,
                0x481acdc38e79c2f0,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8b4e32c8634be74f,
                0xdac0e6ed86f0c7d9,
                0xcc03fe897bb8f27d,
                0x331ed17d3dbea476,
            ],
            ymx: [
                0xb32b58615a783d4a,
                0x623b1cdd2765c5be,
                0xdba6a5d2b0027b81,
                0x79a19a8998288fd7,
            ],
            xy2d: [
                0xf2eadcd7072eeabe,
                0x7cde4491b72155be,
                0x2dd612466c91f48d,
                0x7d8ed94ffcc63563,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x3491c91f75865ad5,
                0x70627a095e24322b,
                0xa86c26a70088d903,
                0x64a91253f593e80b,
            ],
            ymx: [
                0x6ecac1eb7e9b9823,
                0xd4ae04d77adbe0d7,
                0x7a07bce72c353bdc,
                0x130e13fa73032088,
            ],
            xy2d: [
                0x555ccf0cc3f50b49,
                0xc252d7db1e01335f,
                0xabf13b753e7b487b,
                0x3855e77d896e2d2a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x5cacaef0c85f2025,
                0x71c830be8387fa37,
                0x4f01d4554e1e0d17,
                0x37c01ffd4f363ca4,
            ],
            ymx: [
                0x1ce08ca6c6d8dac7,
                0x23b321e0dbea52bb,
                0xdb26d7d2fe7096d0,
                0x2bf9cf9e7f3335e1,
            ],
            xy2d: [
                0x6ec3d24d0013992a,
                0x5d8734dc3978dc94,
                0xbb3c13693bdc726a,
                0x6ef4b854bd283ae0,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x44ec552437e3da01,
                0xe26072d0cf19bab5,
                0x85d8007b15f2c873,
                0x59d9137152fded1e,
            ],
            ymx: [
                0xc78623f16f984abc,
                0x875f4d3cafae5143,
                0x1e9973c9209ab4bc,
                0x19839e0ce8f99c75,
            ],
            xy2d: [
                0x8f2996d2f2a26529,
                0x5c8d086531ecadba,
                0x4f1a173ed0436d46,
                0x25d2321d6a7cb30c,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd55794a1525a94d8,
                0xcfeafb0929359403,
                0xa1a87e823a82040c,
                0x6e3b1b9ba96867cf,
            ],
            ymx: [
                0x74523c0de0b7a99a,
                0x327713d8447f1087,
                0xcb57a0e6bc8adcd1,
                0x671b40c251766274,
            ],
            xy2d: [
                0x011b942e7b778503,
                0xcad4a616d102252c,
                0xb7d03e98cdc436c8,
                0x342dde3ed92f9d62,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0c5b18be632f7eef,
                0x6c3d246b7b836c7e,
                0xa549bb4aede5d5b1,
                0x14ea7d295028bc09,
            ],
            ymx: [
                0xc9634709146dab15,
                0xf8ca9aee7b3ec13f,
                0x05f8b8243b5e4027,
                0x2a0cdd901994fefb,
            ],
            xy2d: [
                0x6ab57ae4eee2d75b,
                0x88d5bc02d4994135,
                0xa945dbd419869501,
                0x358f48f9b0bdeed7,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8288e82bb91ba289,
                0x79e8df8deaa19a90,
                0x906105d22e78bf37,
                0x2c31c0959b0e7008,
            ],
            ymx: [
                0x8dbca89935dcdf34,
                0xe21670cf63893190,
                0x4755237f5d345664,
                0x6e55413f52b3b13f,
            ],
            xy2d: [
                0xc623ddd5af21f8e0,
                0x59fb83c36d7bdfeb,
                0x30dc959b7c6093b3,
                0x438f64328207c383,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xea0df910e50dbf43,
                0x4eba3ab03034c619,
                0x8c6fdf26b77b3489,
                0x46061d2fba6794be,
            ],
            ymx: [
                0xb544f9c4ee65fef2,
                0x04ef1fa57ac4d0a3,
                0x7b3fe9449ef66ce8,
                0x08d2a6eb83d03a3e,
            ],
            xy2d: [
                0x8ff8a4c2a45311f2,
                0x44b24f748d27d26f,
                0xd92eb536e420d54a,
                0x03282d9fad308133,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x285ece8f8a1d55d2,
                0x51f05f6e94da5940,
                0xa4e640a4bc4095ff,
                0x589396f10a87de13,
            ],
            ymx: [
                0x42f6bc1123021682,
                0x0b6dbf554d0970a4,
                0x4144c9e11c717181,
                0x089b17562adc089d,
            ],
            xy2d: [
                0x9c35e86ee7a9e027,
                0x874f235ba976ba59,
                0x0bf0b24bc5d960b1,
                0x1f34df71416e6a7c,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xa664f04eb8b58971,
                0xd4dcf2187f08c731,
                0x3fb34bd4b4a0622b,
                0x7ec9670baf1edd34,
            ],
            ymx: [
                0x498eaae62326bc0e,
                0xc7133340454d8890,
                0xf8c54bc8db47b800,
                0x03c85d60077c6ba1,
            ],
            xy2d: [
                0xafc9926f5fe6b4bc,
                0x7f5e3ff920f85237,
                0x63adb08594689c36,
                0x68db4280ed85af76,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x11a77971023b2a85,
                0x9757b6a3c28f0cf8,
                0x19c54ded8edfe5c2,
                0x53c576483a80a1f2,
            ],
            ymx: [
                0xedfc315b19753f2b,
                0x5d5c85200566ff65,
                0x241ac119aa5b238f,
                0x6d71b75c202f6135,
            ],
            xy2d: [
                0xced181977fe1c5ff,
                0xa8c9caed637f1546,
                0x345a2bc47cb6cb6c,
                0x7919589972a9cb61,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x2f804706ac1f5810,
                0x282842663fc1bbe1,
                0x1735646fc6f71320,
                0x7251bd2674afddc4,
            ],
            ymx: [
                0xc5b5ca3a8dd8f37b,
                0x64504d0b644a35f0,
                0xbdbb503946fd3dcb,
                0x7bc6822524b93c66,
            ],
            xy2d: [
                0xa66f96c1a3aee3a1,
                0x933877d19305fb98,
                0xba64fba00b0df12d,
                0x0fd2be8bf47ce13f,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xcdd955496cfe5906,
                0xfbdf9fb9bcbd9fd7,
                0x3a75aa075cda22e7,
                0x1c4e643c326c8aa6,
            ],
            ymx: [
                0xc2975d2f68e06034,
                0x6a7631d8cc52d44e,
                0x4f4bda512551e8eb,
                0x68bebef5a90f98a0,
            ],
            xy2d: [
                0xbf1b743fca040592,
                0x3a807b2a36513941,
                0x450c6a453b523a27,
                0x3b9f220916c72e5a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb1faf85704aea49a,
                0xed52be7f4ce92d9f,
                0x22013b20bf23a971,
                0x7954c47936f6f4e3,
            ],
            ymx: [
                0xed050d5cd08255f8,
                0xad49771a5ff15518,
                0x9903a1fdb0cab1e7,
                0x0582f57e2407b6e1,
            ],
            xy2d: [
                0x645d11c21a71d234,
                0x3f23e13910939ec3,
                0x8e9722120fc558c0,
                0x1dc63d5711f35259,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x92347efe23915224,
                0x41303a2eab1e039d,
                0x68a5c18619b47511,
                0x5a53a7288356b953,
            ],
            ymx: [
                0xa78b6347c3bd4fbc,
                0xea1e93171e07f6df,
                0x0b019b9e0a2dc471,
                0x76adfa25b114843b,
            ],
            xy2d: [
                0x877d509f1d4e5b23,
                0xa18c8f016a5bf240,
                0xb6f7a8e2bf0e6af9,
                0x321a7323495b8306,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0bc08c8172c6b3cc,
                0x259d648af6479063,
                0xa41fe3d75ed75603,
                0x6c030c5df2baef26,
            ],
            ymx: [
                0xd9bb63438298bfcb,
                0x30ef9475f6c8b93d,
                0x3bc52fdf85e7fe51,
                0x326704e094b58c38,
            ],
            xy2d: [
                0x751d97a9cd370853,
                0x280e1b55f3223b02,
                0xba326e5e1315cf13,
                0x668c37559345ee96,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xeeaef8f27d667ffd,
                0x25381c7740802fa8,
                0x5f3be0170bea642b,
                0x5b78c9ef3b188ddd,
            ],
            ymx: [
                0xce2ba7a95192106a,
                0xc708f91e84967b8f,
                0x500c986de10f0002,
                0x32a2dbd93af87bb1,
            ],
            xy2d: [
                0xfdaf6d5e54af3013,
                0x5f5349cce2158724,
                0xb208f19bb438e262,
                0x6152f1b904e1cac1,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x490fc099efaeec62,
                0x6bed54197e7490d4,
                0xbec46578ce2b5abc,
                0x26d030cb8982c3bd,
            ],
            ymx: [
                0xa859a69c4e3ed4b5,
                0xb97fe381b6b1a88d,
                0x9ac6ee02b8786f8e,
                0x257ce2d31344d39a,
            ],
            xy2d: [
                0xec451dc84756f275,
                0x61b12225010e7864,
                0x707f214d12020c5c,
                0x5c7b7abd8aad8d57,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x47f85dd254a5a33e,
                0xd408684b978fbe8f,
                0x7d4f96bafca20ad0,
                0x7b634fdb175036a5,
            ],
            ymx: [
                0xce3e3d451a70e779,
                0xb0c1e3e9fb640c58,
                0x39c460b737249850,
                0x4b18191c9df828b2,
            ],
            xy2d: [
                0x09e8707f11c6d3da,
                0xe8c23779514c2705,
                0xb6b19fdf7251522d,
                0x150ef6687a1d2527,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xcf563a10032a7ac6,
                0x7782a67a7a2f1865,
                0x0f6362558628a76e,
                0x139444f76d39e231,
            ],
            ymx: [
                0xb40cda50ccc0d4a6,
                0x27c1ef2d90a6cfca,
                0xaf67507b6c3e46da,
                0x36329dc360ad2a47,
            ],
            xy2d: [
                0xa04e25be983caaef,
                0x74d8139162653ba7,
                0xa49fd4b546b1d1eb,
                0x6e40f0366dd4461b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x35a817148be3b442,
                0xfc5facdfdd395617,
                0x8cbe277dbd78c21e,
                0x70c0f8b3c98139ae,
            ],
            ymx: [
                0x565260a824ce6889,
                0xafda8e269af3ccdd,
                0x5dcfede421b603b6,
                0x6f3a7f1bf14b3dde,
            ],
            xy2d: [
                0x9cc79ef41daae0b2,
                0xede67165530ff152,
                0xf11d1b0921f46c1c,
                0x366a664f6d446bbc,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7204efda899eaa5c,
                0x7fec2b7360155526,
                0x415972292bf1170b,
                0x681a7b4c04b16fe4,
            ],
            ymx: [
                0x59b5525336ede0d5,
                0x8634f2bfb063d670,
                0x1766ed981c87de96,
                0x4e42e72826b6b884,
            ],
            xy2d: [
                0x50927b30c9b88ba9,
                0x1fe8e72a6720511e,
                0xfb8487303b248a7e,
                0x4a072f2a61b32a1d,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xa63083dcce516d54,
                0xc63cc88fca545bc5,
                0x1030d5372e3cd215,
                0x4af152c191cf1205,
            ],
            ymx: [
                0x65f66ab11a081102,
                0x2313fe884113bfad,
                0x402b1983b805b4a8,
                0x7798428b8c21e63a,
            ],
            xy2d: [
                0xe7a35a5049792ec6,
                0x59f3edf4963ff9ef,
                0x8687cb8fa270139e,
                0x03167207d20f7a57,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x2d5a9fcf6afdd5a3,
                0xdc830e00c0a6a8d9,
                0x7eb0ac4a55642a2c,
                0x635ca252c44709d5,
            ],
            ymx: [
                0xdee9472858473dc2,
                0x954a33037f6528fa,
                0xf95db5d1e219dbff,
                0x0ca5e3338878b8e1,
            ],
            xy2d: [
                0x7fda47b2bb7686a8,
                0x0d8dcd4bc60a9302,
                0x65aa2448cb26c5cf,
                0x11e59d217c7951ff,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x703668b4dd915c6e,
                0xce0050582bab6d01,
                0xba25ae6214f06d0d,
                0x26a205e9ec7911d1,
            ],
            ymx: [
                0x8bd0e5f80f0eec47,
                0xa68a4fc62513c85e,
                0xe64d0e23a6ea97df,
                0x0898382b1752066d,
            ],
            xy2d: [
                0x501a1b7bebebf625,
                0xd5416335d72a1bf8,
                0x3e299b605f85a583,
                0x77c06ee44a758267,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf6ac260645ba58fb,
                0x5579b58079fecaef,
                0xa49e05fcaff7a036,
                0x32bc10967f57eb71,
            ],
            ymx: [
                0xb5bd1bd614480bbd,
                0xec3535f4d4c84095,
                0xf62c203fb3a500f0,
                0x52df2aa32ec8ece8,
            ],
            xy2d: [
                0x723f4cffad9e84bc,
                0x529678389a3e79c6,
                0x6f1d4ec91617c3d5,
                0x5c18a2d5e8229c90,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xab8f1fad5d1c2abd,
                0x9f6d1afe504e27f9,
                0x12065a65ef4f4d3e,
                0x51adf8abc77a1c10,
            ],
            ymx: [
                0x936aaa036643b117,
                0x1f4ac9e943983e56,
                0xce5d602ab8841a34,
                0x122a3abcf21495f9,
            ],
            xy2d: [
                0xa4037a151d2dd537,
                0x1c20e8dcd6bde8c4,
                0x238f0610fb591e37,
                0x1358ed013752bd10,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x323705a72968e21f,
                0x49abcbf07332c6d1,
                0x800720b8a9e9ba74,
                0x5dbc7624835ad23e,
            ],
            ymx: [
                0x1f368cdd7daa0b03,
                0x8131617239622b57,
                0xf55e1bb0f22e7915,
                0x45f1624a89776ca4,
            ],
            xy2d: [
                0x1d8bef186669794f,
                0x87d564b8650477db,
                0xd587ef8a4df27a61,
                0x43084402a1f92e33,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xcee12068fe79741d,
                0xf2f00d2eed27fad4,
                0xd2d80d706eb9a023,
                0x0596b59774c1e9e2,
            ],
            ymx: [
                0x6e418515d8af3023,
                0x63ab4692b45923f6,
                0xbda9cf02be71aa98,
                0x5662adb179e4aa7f,
            ],
            xy2d: [
                0x9207f0b4fca0583a,
                0x0551a72557222eab,
                0x2fb3d3d0c68d87e0,
                0x38819f2ea7c4ab92,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd8c70360eec19bfa,
                0xdf760950fb6d272c,
                0xf25205c198ec2219,
                0x721f24af2b774a6d,
            ],
            ymx: [
                0x27f9850460231a75,
                0xbc205566ad290222,
                0x50f2a485afeb1bd8,
                0x5025bc0313d7831f,
            ],
            xy2d: [
                0x31b2c8cfac69abad,
                0x31a0908f289db64a,
                0x808960387b751b87,
                0x4a7b3b1f88c4a119,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb52f4fc7cc4e9748,
                0x68db30440489b046,
                0x4998b5d570019b65,
                0x3fd27430fb8f1cb4,
            ],
            ymx: [
                0xa02e95b86e2ae549,
                0x80f8a70a00b94094,
                0x301d241b304a0073,
                0x339b6bb85da71b75,
            ],
            xy2d: [
                0x90ba542f5f0ba3e8,
                0x2bf47631af1d114d,
                0xe415bcad037e71e3,
                0x5ade14d72f53ec75,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x07961de1635fdbfe,
                0xa44f30b22c9e683a,
                0x994b0fbdf86acf30,
                0x541c1042770684d8,
            ],
            ymx: [
                0x290d5644c4dbbafc,
                0x7f7f81f5bd8713cd,
                0x57b2af859512fdf7,
                0x0d3e3305a2bce29c,
            ],
            xy2d: [
                0xa958915f9af6645f,
                0x5715ee956b2dad20,
                0xf1d9dff5c258130a,
                0x616edbb17d42d12a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf5cfae96aecc831a,
                0xab6e9f7b3764b2fa,
                0x7ca0f82707e20562,
                0x3cc2b0803cbe0293,
            ],
            ymx: [
                0xb7266657c6faa914,
                0x28a1203f36258198,
                0xa249faaa9b975300,
                0x42d1696ef98a860e,
            ],
            xy2d: [
                0xfd7bc469e4681973,
                0xef0ea156a8374c65,
                0xe75de5375a94c46a,
                0x44ca3cb315f6594b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xebd11780da16efbe,
                0xdd5b65092159d29f,
                0x5f97624e973ce251,
                0x2a5d1b4f3b827e72,
            ],
            ymx: [
                0x02fee6c7fd94d709,
                0xf871cc8cb8a021c6,
                0xf8f6da1f8e9abd07,
                0x409d4ff28ebaedaa,
            ],
            xy2d: [
                0x39a4a7ffc0ca4489,
                0xee4d438d21cc26dd,
                0xaaf96f3b9098aac7,
                0x6174255dd5876aa6,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe4d0d840d50423ee,
                0xaf48ed459602ee92,
                0xd6b5b5b7e0c3557d,
                0x0642879e399f6a5e,
            ],
            ymx: [
                0xd291ac783919a50f,
                0x12ab94e4b72cfed0,
                0x81ce2547159554c0,
                0x60958c214a1e493b,
            ],
            xy2d: [
                0x273bc5f025d87ed4,
                0xc4a9fdade74cbae1,
                0xee7ec4106d289fa2,
                0x294bffb8999ef4a5,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe1c8a6e183979f8a,
                0xddbb50ff3504443d,
                0x85ca20e37c799a93,
                0x04059b27526a0daf,
            ],
            ymx: [
                0x4e1b538b0423fd20,
                0x7ccdb2b781fb3572,
                0x51a16a1a777a2cc4,
                0x0d5aa983c4a3baaf,
            ],
            xy2d: [
                0x52494396a3eafb03,
                0x4aca89853f28fcc7,
                0x4fb9bddb8a1b2b45,
                0x0b2d20d28a806f17,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7eed664b2167946a,
                0xf295be6a808ef712,
                0x40b3dd53b9acc388,
                0x6126fe0deb90df95,
            ],
            ymx: [
                0x8e1327253b754135,
                0x450b0cab41a221be,
                0x813ad79a4833c236,
                0x71cd73d1d5d4736d,
            ],
            xy2d: [
                0x570e7a7c01871f10,
                0xc76314170268ee5b,
                0xf5632d5b1539fe07,
                0x03cdc147051a7d51,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x661ae1d0fb3cb5e2,
                0xf931428d54339a97,
                0x6480bfdfc7d44047,
                0x6899e183a4299967,
            ],
            ymx: [
                0xe6f4e72a3068968e,
                0x9171da3c45f67103,
                0x6c9ef5dc527e1ee5,
                0x74c94f7dba17d62a,
            ],
            xy2d: [
                0x3785fd00e25bffcf,
                0x9e274dacb191c19f,
                0xc87b952249a7c3fb,
                0x712414d5ffae73c8,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x3a48f2da771957e2,
                0xb6cd723f14a9f9d4,
                0x5cbb89d5671489a0,
                0x29bcb72ef6d38ccc,
            ],
            ymx: [
                0x56eb1a81e27d53c8,
                0x01f1ef0274baf2f1,
                0xea2ad7551d2d5ce0,
                0x4401f8af11898d1e,
            ],
            xy2d: [
                0x2be2614f7f03751c,
                0xef13f19865cb230e,
                0x37146593ba1c8e9d,
                0x15a1a650a6a7ee75,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd2e1076fa9819886,
                0x71cec6cab2ad4e1f,
                0xa0abdc7007812602,
                0x14ca7f5e3a52eab4,
            ],
            ymx: [
                0x4963b337030906b0,
                0x248521ab5709e402,
                0x10d865de26ababe8,
                0x6b6c0d0d0788bd93,
            ],
            xy2d: [
                0xf4e40f13cf8003dc,
                0xb0af1cc01a7a1931,
                0xf4535437203442ce,
                0x20417edf40fdd09d,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x3bb744e34787363d,
                0x39d68f5c1fe70292,
                0xccb8c358f1066a5d,
                0x2391b5963c41c47f,
            ],
            ymx: [
                0x088581a64addd26a,
                0xfb1d27ee02da0caf,
                0xcd24360b75414ad0,
                0x678f53f69cb4cf5f,
            ],
            xy2d: [
                0x1308be22b2094daf,
                0x805773452c072882,
                0x843e39c4340f3d96,
                0x6ae437b8d9e3f010,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x5847bba676cb5c2f,
                0xd3cd340b95279b30,
                0x8e9a900e3f267e69,
                0x6bf370698d3e738b,
            ],
            ymx: [
                0xb58381bf140d5b62,
                0x27762b869ccd072e,
                0x7143357f10aece6c,
                0x06f7e23ca26e05ad,
            ],
            xy2d: [
                0x866502b560607d70,
                0xe982c9d6b476fcdb,
                0xe4c428e21645044e,
                0x23b598a945a44214,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x8b2b5c1f0b4642c3,
                0x100946710b884bdd,
                0x19f0e62d21a3d2af,
                0x06f17a3cf8690045,
            ],
            ymx: [
                0x1eb7c38d67b6384f,
                0x8397c7c64576a6e1,
                0x4f0fe78935ccb572,
                0x122b961f40e621bf,
            ],
            xy2d: [
                0xbab114302ef8d3a7,
                0x838873917e762e5e,
                0x0f94631307fbb88f,
                0x4ea45a7a86135456,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc54bc26e866257f5,
                0x5e54c19a903f8521,
                0xa7075d1765d74209,
                0x57e219c3626d968d,
            ],
            ymx: [
                0x3f182f319f4d000c,
                0xde5ca93a18c342c3,
                0xdbe56bc3b97497cd,
                0x5b84369def8500f7,
            ],
            xy2d: [
                0x29b8eb7dc43a2280,
                0x77e47a4e6e0912d7,
                0x0ef422dec634afd7,
                0x3ba483fc99595826,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x3927ee76ce45ff57,
                0xde60eae151d9ee6f,
                0x9b34b3bea216235d,
                0x3f6c75b25526b46a,
            ],
            ymx: [
                0xe741a71977b6e51a,
                0x5e6f878d5ea82de9,
                0x111646542e4b0d6c,
                0x6148d82740ee5982,
            ],
            xy2d: [
                0x10a6dd915dd04463,
                0xfd33f13fb4e0a3c1,
                0x757078235030c197,
                0x4a4846bf79aaee1d,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x98894d73b48e2a2d,
                0x6de74d486459dbdf,
                0x2eb57c5a3c1a01ce,
                0x015850ee18fe65e1,
            ],
            ymx: [
                0x46fa82632675476a,
                0x41675e3dbc588458,
                0x2ab94583e5ae4add,
                0x250624d6b941abcd,
            ],
            xy2d: [
                0x8bd9a97922ea160e,
                0x3263fb9e38fdd210,
                0xe1e9e10ce0f10a44,
                0x773f57e959f6cfa7,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xca5817151736412d,
                0xb9266a52674056f7,
                0xd201fcae0dfee449,
                0x2a24325f96c39dd4,
            ],
            ymx: [
                0x8c309e2bbb957845,
                0x1597264d081e32b3,
                0x9b7f3a64cfd74121,
                0x14cffa7813f2296b,
            ],
            xy2d: [
                0x83f82a20ff3af2b3,
                0x8845998887b79ede,
                0xfec986f69f301720,
                0x0830e52dae25be5e,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x1cb8e541b8093c72,
                0x6068519f9618a36d,
                0xf21c86cb2cfa56c8,
                0x6c794870633f7564,
            ],
            ymx: [
                0xbea41c6332bca9c1,
                0xe8a301770fdd0314,
                0x83518fe4578211af,
                0x6f931c268880b7ce,
            ],
            xy2d: [
                0x33dfddc131cd9cb5,
                0xe6227f3651e9d401,
                0xaadad0effa68a97e,
                0x53e48c51d417d4c5,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x13e3475db83c2bf7,
                0x657bb5865857f2f3,
                0x7f72af10d32a2b7f,
                0x12867eb1039fec1f,
            ],
            ymx: [
                0x78be336dd5b714c3,
                0xb443ec3be284e2d7,
                0x07de58b2b64802c9,
                0x075d17bdd45c78b7,
            ],
            xy2d: [
                0x4aed9818de6d744c,
                0x179b44d934bf2920,
                0x2f9ed1167f09a74d,
                0x49a33b497b840e9b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7d776ec98051d0e3,
                0xb97141c5c624d762,
                0x71916e48a0e29d7a,
                0x07fcba8b30ae4453,
            ],
            ymx: [
                0x4e9e6dc4880055ac,
                0xe2ef185926fe0181,
                0x9126cd15826b8823,
                0x46ed3f09b8b5cd3f,
            ],
            xy2d: [
                0xa1e72f94f6de57a9,
                0xfe96fbee08f15609,
                0x6287d33f4500e27d,
                0x645904db30425676,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x12058f43f443ab46,
                0xc98c5c09d993a9da,
                0xa9308e35422c7103,
                0x61c64720189ba1c4,
            ],
            ymx: [
                0x2f4aa8911758bee9,
                0x706597cafa629004,
                0x01dad6734b6e0683,
                0x2334c8f9ce1dd70d,
            ],
            xy2d: [
                0x08fa843d0bfa8286,
                0x940f2294d859b5ae,
                0xa2c14bde2dd1c684,
                0x7c204a78b3d929ca,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7f03e83903d76fa1,
                0xd25537eb5f31d6fa,
                0xdfc8825781f9914d,
                0x7dc0d6bc43c89076,
            ],
            ymx: [
                0x8e42ac470c241241,
                0xad9971d056f01cf5,
                0x0806699c3a74be69,
                0x36756381f7accd20,
            ],
            xy2d: [
                0x66b1d2f8db54ff18,
                0xe415ad35579a25b5,
                0x06eed570a793c52b,
                0x77701c1ff2456e19,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x397e56bbff9144dc,
                0xb3ae02fc2de8b0ce,
                0xd97654956e64b2a1,
                0x037742b8295f05cc,
            ],
            ymx: [
                0x29f1128f67e23707,
                0xfbdeba97a3cd6b92,
                0xa004e75f3b7449dd,
                0x66c4786a0bc4a0cb,
            ],
            xy2d: [
                0x81bc31b1a3f4b909,
                0x7458516f28b43171,
                0x8adcf9d319c96010,
                0x211d31f016cf5bf6,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x08cced324e6fc05d,
                0x99e4f85e555ab1bf,
                0xfd029fca1b474484,
                0x65e9eb00101c6c3e,
            ],
            ymx: [
                0xdc279f7fdd30ae23,
                0x2bca0ac802f85a2f,
                0x08e066a26df9b200,
                0x5c4950e522c3bede,
            ],
            xy2d: [
                0xa3fcbb6ae8b9592b,
                0xfa710b1efb29c0e9,
                0x4e8117ec91208641,
                0x45b2c9d22b26e028,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x763b96f175f8e1e1,
                0xe52aa7689cf14863,
                0x0da827c5917db032,
                0x372f598804bfa44f,
            ],
            ymx: [
                0x1b302a4e080d359e,
                0x79c56a1d31ce329b,
                0x5f7602276045ce35,
                0x4ed84d87e0eeb72f,
            ],
            xy2d: [
                0x596936202d3b06df,
                0x1b05858b9286bb26,
                0x2f61ef2409945929,
                0x217f1096625403a9,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe8d80fb92310fcf4,
                0xd975811ca80ccf29,
                0xd180b21732b874ea,
                0x4c7399f83dd6db52,
            ],
            ymx: [
                0x83243d4e1dc8d34a,
                0x80df681b1d19fb0a,
                0x23357903b8d868be,
                0x45b903cdee3f625e,
            ],
            xy2d: [
                0xf9d5ce2ffca16f8f,
                0x4b4571bf4ecb3c1c,
                0x31b6b813639636fc,
                0x4f1589790933d86b,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd984987f77cdc61d,
                0x392029004d814c21,
                0x8b86b0d76d4ff23c,
                0x676f71346af40705,
            ],
            ymx: [
                0x40590b161bc9c1c7,
                0x15fc85dcae1dd32c,
                0x82aeb1a598adfc73,
                0x2fe601a99d1b7ea6,
            ],
            xy2d: [
                0xfce71f32015f1fd8,
                0xf23cfd0b9043c00a,
                0x2b435d729d284e34,
                0x2c3a8da709faae9e,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x6cf44d66ea2b2131,
                0xa35baf92118f70ea,
                0x9780a28a70c35114,
                0x2f5c36b70c0be9be,
            ],
            ymx: [
                0x71a424c768f6ecf1,
                0x21a09d7f838d1449,
                0x01769ed1205aae08,
                0x235e2f09bbb7b42c,
            ],
            xy2d: [
                0x9150980b521d7602,
                0xda7a02504a05d1dc,
                0x6035eb6a564dd2a0,
                0x1304f581254af1f2,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x1136c76a05f4c8aa,
                0x92c0b1d7dd0fd8e8,
                0x1f8fe7fbe67e1c15,
                0x6131e05828d6bd2a,
            ],
            ymx: [
                0xece7fe6ee9976c6f,
                0xa1e444c478155376,
                0xd42a72f3bcb5d538,
                0x41ef70dde8b6a468,
            ],
            xy2d: [
                0x06592151c2dafb74,
                0x7dfb07cf0c74af15,
                0xb81789f4431a7741,
                0x26bb4e414da86d44,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe663cfdbc5592e1e,
                0x7425da8c8bf6ce7e,
                0xcb8be18afd2abb07,
                0x094bb0c96b615aab,
            ],
            ymx: [
                0x311b59435a55c536,
                0x00dbb17ebfaef6cc,
                0xf877a773a2c57098,
                0x3196eb2f7920023b,
            ],
            xy2d: [
                0x4ec623d9d0253c4f,
                0x4cc1ba61b2fba218,
                0xecc0f8d3e8a30dbe,
                0x42e19a9977e94a37,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x4f468522181dca5f,
                0x34d9586b73e7b52f,
                0x9ec6f67b875fc7bb,
                0x74e76f0e3066c805,
            ],
            ymx: [
                0xa8f05e38ed726edc,
                0xc9a376036461bc9e,
                0xdcb4e94f7fec8759,
                0x558b2a8439447727,
            ],
            xy2d: [
                0x7ec5973b99412803,
                0xa775087febc6e10a,
                0x41eab425c824a019,
                0x17e80cb21836cb27,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x307aaec00b46f7e8,
                0xec8c1577f7716c8b,
                0x1dcaa72d37efbe3f,
                0x52e44047c844a181,
            ],
            ymx: [
                0xb465733459618362,
                0x2f6b2beb2bc3ba54,
                0xe22f0ba5800227b7,
                0x645f35f38773fd0b,
            ],
            xy2d: [
                0x75c1b376bb789e43,
                0x16425fdcf08a1db5,
                0xc913c1c8f03a973b,
                0x04a39bb464b4aa46,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x129b51b139b10f19,
                0x42abbe77840d9408,
                0x19b144cef277eb69,
                0x5c256e35cffd2872,
            ],
            ymx: [
                0x7b9129d76d41494c,
                0x4a18bf2697150447,
                0xea70fa8258fb9671,
                0x60f3458c77fe7c5f,
            ],
            xy2d: [
                0x4d74d8326a23511d,
                0xcc0d0e0dabeefa7f,
                0x6b90c6ee1d03531f,
                0x055557f6e3b9ceef,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd98d0a4778542768,
                0x6ddfaa3e71d057d1,
                0xa21633eb86ce5c22,
                0x6ab23909eb91c274,
            ],
            ymx: [
                0xf0c4c884f8dc3548,
                0x0b875fb432f975ca,
                0x383cb28bbba51ada,
                0x071756c7a3d021a0,
            ],
            xy2d: [
                0x2f268fc126a1a854,
                0x5dce9454782a3fc0,
                0x039f5a6226fd6660,
                0x1cdfaa6442d2a8ad,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x69722bc16475667e,
                0x586ebfd8d2082073,
                0x60cdb9fee9b9d318,
                0x6f72f6bcaf07760d,
            ],
            ymx: [
                0xbd6297588376650a,
                0x7f8b0e19262d634c,
                0x43e9afde994255ac,
                0x1a498f6ee0c6b992,
            ],
            xy2d: [
                0x720dcb3c7786fc0c,
                0xd42d2039236db003,
                0x13c51bf41a0d23af,
                0x2ec7353245c540ea,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xa25144e3da130807,
                0x23e027eed8a81b7d,
                0x951dc7c13ac17851,
                0x370c2540907580bb,
            ],
            ymx: [
                0x30e86d1edf43af6f,
                0xa9c1db95bb854384,
                0x41092f48f1e275ee,
                0x6eabaf2117f9899a,
            ],
            xy2d: [
                0xe4d18d1f65fc7d3f,
                0x81ddfecedf27a73a,
                0x98b27eb8e770b426,
                0x21d2fa54ec95810d,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc22443441034b985,
                0xf1e6d400b8e9d684,
                0xea7656893fcbd1cc,
                0x1bfe5ea3862dda46,
            ],
            ymx: [
                0x91a2583f380f8092,
                0xca21fe14339dc450,
                0xcdf5a8a1a485d13f,
                0x70a98f703bc27267,
            ],
            xy2d: [
                0xc767d9673e5fe917,
                0xe3a721512007e5ab,
                0x2b911c57b9b79168,
                0x77a14624e693a323,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xdf5415660f69b1cd,
                0xda7666953c500bad,
                0x8232418d7ca016f5,
                0x77c95dfbefada5f7,
            ],
            ymx: [
                0x86b4256a7c5ce55d,
                0x36370d6c8866eea9,
                0xf672a85c32c2941d,
                0x14c5da89afc75343,
            ],
            xy2d: [
                0x65d83a4df51f7d4e,
                0xc93822e8a0176988,
                0xd80966decadec647,
                0x65680dedc6a1649f,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xaeaab9c57034cf78,
                0x6aeb067a7db7a795,
                0x3474442f459efd79,
                0x196e265fcc103f32,
            ],
            ymx: [
                0xef82bc33ccee9a5f,
                0x678aeb3083db0677,
                0x0c0307bfcb8f22e1,
                0x4c0f9e6f1967c790,
            ],
            xy2d: [
                0xed23f02f16e27fb7,
                0x0f07dbd201862bb6,
                0x17fd0b5cc4d307ff,
                0x34ecac6465b670f5,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x49f008a7cc7fe6f6,
                0x6ad2bdf90d07fbe8,
                0xf5e59060a9aa64b7,
                0x4ba458e2dc575aae,
            ],
            ymx: [
                0x2ba820ebf870ad2e,
                0xf4d111c9fd894a0c,
                0x249ba2d84c8cd314,
                0x2472c5d741ac2079,
            ],
            xy2d: [
                0x521dd2d67d6fb799,
                0x55c12939766e6f7b,
                0xddcb6a713c33f629,
                0x79d0603382ff6b96,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x523d0168bf94be22,
                0xb786802091d4a650,
                0xe6ff51c96d7d307f,
                0x19ae497cf9e74548,
            ],
            ymx: [
                0x82f6492a1e82844f,
                0xf1bcbf6616bc12b2,
                0x6bd6b643cd2dc842,
                0x150d2cacd83587e7,
            ],
            xy2d: [
                0x5a2b8a4ec6515549,
                0x9624e69d177f5953,
                0x0c7f869d22875b48,
                0x1d9489ef581ae2b3,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7c86fd0fece4d393,
                0x5f25ca3c01c85440,
                0xd01979c0430f16dc,
                0x7f9b8fbd8798d355,
            ],
            ymx: [
                0x6ee8b79f48347af2,
                0x2f599af0ba15f558,
                0xbbbae8d74488497c,
                0x71fd485366e8cbcf,
            ],
            xy2d: [
                0xc008d3b47253c150,
                0xdb19ddd312c69419,
                0x06fda94819649d06,
                0x4e39bdbb6fa8604a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x33eeafe91340a222,
                0x361bb02342dc8026,
                0x03a66e14ca7a87cf,
                0x23e85db299377ecf,
            ],
            ymx: [
                0x59ab3526b573b1f4,
                0xf9078ff3b4ec42b6,
                0x5bcfbe985176c9c2,
                0x1cded52a50600f74,
            ],
            xy2d: [
                0x4d538c8e12c18911,
                0x8725cc7a819762cc,
                0x98912f31f1d805db,
                0x1293151dfe74f9a4,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf0628d2b6a37a924,
                0x01d38655d04e831d,
                0xd73209901bb86e69,
                0x1b1a00e39edef3d8,
            ],
            ymx: [
                0xfadf8a51d63f6376,
                0xe0e607703f676124,
                0x7fb635becf55fb96,
                0x07b2223b2adec1da,
            ],
            xy2d: [
                0xb2f3e6f16adb3730,
                0xbb9c0677b3ae0cb3,
                0xd5ea617504155067,
                0x32fd0d4358f76b81,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd503166e73540550,
                0x9583370114ff84e3,
                0xdf017f3038684ab1,
                0x0dca60ef1fd418ba,
            ],
            ymx: [
                0xcb2f201cda49734d,
                0xf6a878b97f3dfe92,
                0x31317e817ee81df0,
                0x28cad3671750dacc,
            ],
            xy2d: [
                0xe131565965dd864e,
                0x9a6d0e6c697f6e7f,
                0xf4253a962c0a62a7,
                0x2d8a8287d4e25384,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7f41fd190d2c5671,
                0x656dd027763035ca,
                0xd4ab215451f5a274,
                0x68255552ac044caa,
            ],
            ymx: [
                0xd8bad24f2cca7b13,
                0x139486f2591c6222,
                0x2383538b17a7178f,
                0x63c3eb4bbbfb2079,
            ],
            xy2d: [
                0xe6cbda5d4b5045e4,
                0x390dc256e1ca0606,
                0x7568862ec0d89d8f,
                0x1b8b08e471de762a,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe43bcd81e8fbb58f,
                0xbc34dad25dfc4a01,
                0x9b869b96d7d25c70,
                0x4c6a8418e69a0dc8,
            ],
            ymx: [
                0xb80cf48e3a7beffd,
                0xd9d37cad3a609b87,
                0xfb420f2855cdbe2d,
                0x565b068d8f63c494,
            ],
            xy2d: [
                0x1de8e326f156db0b,
                0x02db46b9938defc3,
                0x2a92379970aea90a,
                0x5e36037ef31a4764,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xdd8bc84f964b910e,
                0x67891d9de54df20f,
                0xf973fd09529aea09,
                0x2dd91f662dc5539f,
            ],
            ymx: [
                0x87d4138077ff0256,
                0x222db66c51f5316c,
                0x1f87dd8eb9c121fe,
                0x6052cecc3da3e490,
            ],
            xy2d: [
                0x89ddfe229b4c1d06,
                0xc638289b8502e25d,
                0xb7ce067cfe58a39e,
                0x5d9ad4ab1c83a864,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe8c4a45925b92e47,
                0x5fcd434ef7a89f48,
                0x9f414de520ebffce,
                0x00a77d09736f500f,
            ],
            ymx: [
                0xb1daf07b55e247de,
                0x0b84d8664e2531a6,
                0x1833bdf81efc1763,
                0x6c94fef9d679fcb6,
            ],
            xy2d: [
                0x77b0d10591611222,
                0x99042f2e7e999ab8,
                0x1c3bf0c0f5a1b546,
                0x52fb3139d06d0703,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x771028fc2c8ef690,
                0xba5f3332f357b474,
                0x06ed6d665447fd40,
                0x4c4c601178ab4161,
            ],
            ymx: [
                0x5bc4a0248d31d4da,
                0xdfcc3a99d6bddc0e,
                0x3a3f3a0d6878b7f2,
                0x4af5a77530ff272f,
            ],
            xy2d: [
                0xa359c2b5f67c6f31,
                0x6255365fe085b6e3,
                0x57439a124e45c9a1,
                0x70fa639285ea0b54,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x228979c39689dae4,
                0x46dce1a4c9360a34,
                0xe331a6ecc0a33f52,
                0x4c8d1479b5119bb1,
            ],
            ymx: [
                0x356761153561f069,
                0x001a4846b92f2ba6,
                0x20efd044b2edaa25,
                0x6c83a874d4461feb,
            ],
            xy2d: [
                0x5e5eb9a6f12442a8,
                0x229aa8bb15607670,
                0x6a577b507cd30524,
                0x74f446cb9b7ff538,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xd26482a664d2fb83,
                0x2efb62c948c032ec,
                0x4ed1526e907e11e1,
                0x201f22da835e255c,
            ],
            ymx: [
                0x40003ccc34995fe5,
                0x0df2f54d28e410c5,
                0xc6954fd29c87c1fb,
                0x0666349626304018,
            ],
            xy2d: [
                0xa8c4af81e3c693b4,
                0x203398a0c58bfa85,
                0x44e790edf2b6dd28,
                0x01d15898a9f90cd7,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x3f2ec57ff57c893d,
                0x89aa79ca48e7b4f3,
                0xa6a400c2c9152bf4,
                0x3ae89f1fde42802a,
            ],
            ymx: [
                0x370299985aa9831c,
                0xaaa0d0e63c61c48e,
                0x99a823a7549c593c,
                0x274b38bd1c049577,
            ],
            xy2d: [
                0x8ab290b90a3862cf,
                0x468c9a7253154cd1,
                0xcaecec1878a8a71f,
                0x3a2fee71fbcc8df0,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb7e0b054293a31bb,
                0x9dd69926dee3807c,
                0xe3726b20a6fecc7e,
                0x41327dcef1beaee1,
            ],
            ymx: [
                0x27e99826f5f15a05,
                0xbd522c959936f5a2,
                0xb8695afe9a0877f3,
                0x6cc0a8a4721f1c96,
            ],
            xy2d: [
                0x7cc2582b5adfd884,
                0x57a36cf4436fe830,
                0x480da421a9e9ce3f,
                0x1ad633b412613b90,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe90ab5dc1d436455,
                0xe8831752761de980,
                0x4ba3a87a21e7fe19,
                0x14ac3a9559593bc7,
            ],
            ymx: [
                0x0f51becf58925f70,
                0x6aca429b5ed7eefe,
                0x1e78b2ac7626f3c6,
                0x7b27515d1b60818d,
            ],
            xy2d: [
                0x48a56cbc9d401d02,
                0xcdd5508cd8bc76e0,
                0x903ccbf3f5a32d8b,
                0x0cc14bc11db99400,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xc8127f971290371f,
                0x62b5fe9d29a323c0,
                0xf2b83c413a42fd3e,
                0x4abec754a9539867,
            ],
            ymx: [
                0xadb368d7067ddf55,
                0xb70abe1eefff6c59,
                0x3c02ceecf619ca7c,
                0x154286d199817461,
            ],
            xy2d: [
                0xd07db0b3aca3b073,
                0x078d08afcf713dce,
                0x4b35b0592da0884f,
                0x3e8b3a848a968ded,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf48a8c03626d37ff,
                0x2a2eddca452f2476,
                0xaf1df28640eb715d,
                0x67bbfd1b0747d5c4,
            ],
            ymx: [
                0xd2b4d16a36bae166,
                0x59fa1b9ca93e784c,
                0xea52a3e11346a73b,
                0x38c01347069268b9,
            ],
            xy2d: [
                0xc71ddc99857792ae,
                0x32c48abad62eed89,
                0x531af496f4a602c7,
                0x19420d48a1319825,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x0115daa996b7347d,
                0xe70dcc9399ef9744,
                0xb2e309a4ede5daac,
                0x005b6a66ea4d070a,
            ],
            ymx: [
                0x1ee32a96821f93f7,
                0x7e8ce295dabaa0b4,
                0xedeb8999021053fa,
                0x1b23ade731df5210,
            ],
            xy2d: [
                0xe24aadd437b17a20,
                0x8b63606b31cc9e5c,
                0x071f33419a0a473f,
                0x337019069ae862a1,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x019eaa32d166d2d2,
                0xc8c8f6719a50506c,
                0x9b263807e30ed9d0,
                0x374092dee005dbe7,
            ],
            ymx: [
                0x12d158918f4c47e4,
                0x849dd786087911e6,
                0xe618feea234c461f,
                0x7bd8867a92199645,
            ],
            xy2d: [
                0x3bf9491116daaa4a,
                0xdd7416f04efe0e9f,
                0x73425300f241bd13,
                0x0824f18ac385b421,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x11574f4748921d40,
                0x9f33ed51e1c5a109,
                0xabb626ab9a67a1b1,
                0x36335d04903187bd,
            ],
            ymx: [
                0xf36b6baf319aae9b,
                0xcc1a6f82c5442886,
                0x11206c0647e95efe,
                0x7cf99f488c328ace,
            ],
            xy2d: [
                0x48533eb8ecde734e,
                0xfd8e7e8538b38038,
                0xefc3ce2395e982de,
                0x17bd6097f5d1c488,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x92ba958b1c0a2530,
                0xa5f5bc618efe176a,
                0x521604e467234387,
                0x1634105270795936,
            ],
            ymx: [
                0x9ea50c9b81f28db6,
                0xb16b963e885b346f,
                0x107defb73dadd30a,
                0x238c30750d438cfe,
            ],
            xy2d: [
                0xb7edbac71ab90264,
                0x526a41b216832295,
                0x1fef1d0a1d38e1b1,
                0x44789f3d0f8c3d81,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xefc2817af7bc39fc,
                0xe5e2e531471b4904,
                0x8536f8ddceaab3d9,
                0x600c96355e2272f7,
            ],
            ymx: [
                0xdeefa9bde35cd622,
                0x44f1c69669327c8d,
                0xf93635cfcc696b17,
                0x527a43ee3987e695,
            ],
            xy2d: [
                0x2811ca87a39f76c5,
                0x72240e319f983fa2,
                0x5c9cec6e4df0426f,
                0x5cad4443a960f652,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xf7514956ce822baa,
                0x10c1419610163bbe,
                0xd14306d67f42953b,
                0x1d6794aad48b2fa2,
            ],
            ymx: [
                0xfa9c3fff67d3fef9,
                0x9927f192534c4e8a,
                0xdabdf04b66b928e4,
                0x6c45ad5fd0e6aeb3,
            ],
            xy2d: [
                0xaca714a5d47b82a4,
                0xf67ec884fc1106d6,
                0x21074a66557c3cad,
                0x2f11deeddadc7c1e,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xe5ac330bb4fad468,
                0xbea15ed2d106d4f0,
                0x3a102fcb77e865ba,
                0x02f019aee9dc2d64,
            ],
            ymx: [
                0x519407c3bd8a4220,
                0x1359e0c235417875,
                0x4adb8488093af196,
                0x50f2733d2a01d203,
            ],
            xy2d: [
                0x84fe4170f73cc938,
                0xca1c25194ff93009,
                0xad23883a79a0d28e,
                0x39ba35494108eef2,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x1cd5f2611b85dceb,
                0x79ec36057c0efbac,
                0x17e09f886d776841,
                0x4509079a059f5949,
            ],
            ymx: [
                0x2c16ca653217ba81,
                0x287f41882c64ff7d,
                0xf09512b09c60ab91,
                0x2524f0b1da9cf28e,
            ],
            xy2d: [
                0xf30b0e4734a35f46,
                0xbdfaf55bd4d5fa48,
                0x0d3bf96f0ef77249,
                0x47d21176071f35d7,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xddd3bed68308456e,
                0x1512ab4fc9704668,
                0xd44ad18fd08d7376,
                0x40dcc41df3d6cc21,
            ],
            ymx: [
                0x1eb2a6a72654994b,
                0xe3c361d283053bab,
                0x492f3500a80198ca,
                0x4219257e6ccf642a,
            ],
            xy2d: [
                0x5233028482e6f4dc,
                0x442822fa88491e17,
                0x64f2caf6d96815c4,
                0x362f43a960a57572,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xfd8e02bbccc65701,
                0x0423aa1894d5524f,
                0x7ff11bef8c186f39,
                0x6a280050ea5d175b,
            ],
            ymx: [
                0x1dd944f2d2fce28f,
                0x9ade9b35ee980c6e,
                0x1b5a88bf9393ae4d,
                0x0e238641c28a3d4e,
            ],
            xy2d: [
                0x10c1132e04521132,
                0x48413590a9c8dd49,
                0x2054636c798dbba6,
                0x54f9ef5bb841bbe2,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x87a0ab538de55373,
                0x0c9690508a56de50,
                0x73a449a1b81753a1,
                0x042e9545a1f7ebaa,
            ],
            ymx: [
                0x7758d7953523ba92,
                0x80c7be7b811eda25,
                0x726e80f6882569fc,
                0x133f1b9e9865e14f,
            ],
            xy2d: [
                0x32148dcb7b91d92d,
                0x26a881e4bcf57f34,
                0xa83077f94029f908,
                0x122a721260abe4ab,
            ],
        },
        Ed25519Niels {
            ypx: [
                0xb54eb8eb88aa97ce,
                0xae703f107944290a,
                0x94067e2c1dabbc83,
                0x511c4f8ae1ef682c,
            ],
            ymx: [
                0x0bba8a149d3e7800,
                0x2edaad9b6c386ccc,
                0xa4527f27d21af9ee,
                0x2bbf3c6ad6c257d1,
            ],
            xy2d: [
                0xe4208480e9cdb062,
                0xea1a8762fbaa9a75,
                0x2a5f5522d10afa30,
                0x5f75c5eaa753debe,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x328f535f5ba31aba,
                0xcdab2abb30a02614,
                0xaab1ed12cd1252f5,
                0x1c9f2f0be568abd2,
            ],
            ymx: [
                0xe95da28760e9db66,
                0x5ecc0976c89ab65d,
                0x5a22d5dfea7595c6,
                0x6fbb69e05556d989,
            ],
            xy2d: [
                0x9afe7edada8f5bdf,
                0x3f3adbada41b1ffa,
                0x31a93e332ea2fbe4,
                0x19ea482139b23678,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x966de9c100f27de3,
                0x9d10c80ebcaba4fc,
                0x4e5a9d941e20bbb1,
                0x356739c8346e1683,
            ],
            ymx: [
                0x2ae43ffc707a5439,
                0x40b6f58a12437ff4,
                0x898e0c334a0989cc,
                0x57c69580b1125705,
            ],
            xy2d: [
                0x9526971185a36f90,
                0x76cccc2fcf846c05,
                0x13d88fdb63b58096,
                0x24bcc76d60fcbad0,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x7e43e0c0829890db,
                0x90f69edf5b6f61f1,
                0x5566029b65bc5c10,
                0x0937750e14034918,
            ],
            ymx: [
                0x276739a26b1a3331,
                0x568d837eb10d84d4,
                0xa74632d36ea4b064,
                0x56e391d94d8e4987,
            ],
            xy2d: [
                0x35193b070ceb993c,
                0x282f9379a3f9c96d,
                0xd6996332812050ae,
                0x6faeec10ceab3d11,
            ],
        },
        Ed25519Niels {
            ypx: [
                0x95e0cdde43627fc9,
                0xd267ff6dcc747442,
                0x57a026bb296f685a,
                0x58c1bcfbd98f90a3,
            ],
            ymx: [
                0xda5416f7ccaaa6d4,
                0x1fa7ac5f083161e6,
                0x854a4595688e7e76,
                0x7e489902354f9a98,
            ],
            xy2d: [
                0x62ef9394d4bf9b51,
                0xa41c7f0a4a424e52,
                0x7c350b00eb8ced4d,
                0x752ce37c5809ede1,
            ],
        },
    ],
];

#[cfg(target_arch = "x86_64")]
pub(crate) static ED25519_BASE_COMB4X4: Ed25519Comb4x4 = Ed25519Comb4x4 {
    tbl: [
        [
            Ed25519Niels {
                ypx: [
                    0x706fe14d65bb351a,
                    0xd75b4a8d939a8cc3,
                    0xa3163c23807474b6,
                    0x2366108e24bd7918,
                ],
                ymx: [
                    0xe34b9081886dac97,
                    0x25bfe21bc8bd762f,
                    0x845121ed9066ebd8,
                    0x032a1e6f7c458858,
                ],
                xy2d: [
                    0x24b86f19de10b33a,
                    0x723322dbc30fffe4,
                    0xd887f2b3c639df9d,
                    0x68c35b0771554b08,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xc0c538f6dc7d465d,
                    0x0b2dc538201e4706,
                    0x8cd5a623836ac726,
                    0x165336a270906e2e,
                ],
                ymx: [
                    0xe4275f6eabbc2cb5,
                    0xa35a844470df7ae4,
                    0x89566f8811834c0f,
                    0x3995ef286653299f,
                ],
                xy2d: [
                    0xf501a8d994f64cca,
                    0xf213f693c5abbb01,
                    0x5858bd6ba7b2b43b,
                    0x0d1772d68b3df959,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xb92ab80bc2a62f50,
                    0xdd6343d390198796,
                    0x845da0b9a6732191,
                    0x4f568c7d9c716907,
                ],
                ymx: [
                    0xbb0ad6a2d1efba7c,
                    0xa78b1010d14f7c69,
                    0xbef1dc7ed0fe029b,
                    0x420c0cefe663efdb,
                ],
                xy2d: [
                    0x9b6e46a372982849,
                    0x294fe15694cdc8a3,
                    0x0fda33ff2ed2cf9b,
                    0x212cb6a4c3228b77,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xf55fc60f76f5f9c6,
                    0xbf101ce3609cdc7d,
                    0x8e7193a9773f7bff,
                    0x19d9755fbc4076a5,
                ],
                ymx: [
                    0x625fe9d9ed6f12d6,
                    0x03d610e4761af218,
                    0x04de48bfa54d581b,
                    0x093a36002b6b3c6d,
                ],
                xy2d: [
                    0x47240a76f812b061,
                    0x5389769c4f1b60d6,
                    0x662c5d75c25d15bc,
                    0x57879ea9c631fd91,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x43e1fa1e9c905942,
                    0x2f0ad8dcdd5419fd,
                    0xceee59cf1df5b36d,
                    0x69a651f92a9ef4be,
                ],
                ymx: [
                    0x464349b79c22ffe4,
                    0x8336fda60a635a18,
                    0xf924045ac235cc18,
                    0x1c97e7766e52e7b2,
                ],
                xy2d: [
                    0x840b71689892df9c,
                    0x9c64fd457b39cd44,
                    0xc1c98399e3ff71b8,
                    0x6877fa4161b3d95c,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x5c169b1d458e1e10,
                    0x015a8f49810eb77f,
                    0x1bf8f3bf63f7b116,
                    0x44cf68a869cb18ce,
                ],
                ymx: [
                    0x79b6a898c700112a,
                    0x2cc28858aa6a6a35,
                    0x8ba6c62c62453a2e,
                    0x392d41549b5cb695,
                ],
                xy2d: [
                    0xc6ddad7cc9ef54cd,
                    0xb5ec3ba008d375e4,
                    0x184d322f43b097c6,
                    0x73f43305694e7689,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x7e402e3970332733,
                    0x4af0d1d503b50459,
                    0x0a06832a9d70e722,
                    0x2cd6a500c142f99e,
                ],
                ymx: [
                    0xa7aec981f29efa7a,
                    0x02bea5577136baba,
                    0x75515540bcd34f94,
                    0x7db7e65818e24d0f,
                ],
                xy2d: [
                    0x8ca972c3c625b32d,
                    0x36edf5a34789f76b,
                    0xa152122695049586,
                    0x3edb40129e8af17f,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x2cc66856ecd921df,
                    0x89fbdc3d42e1d00b,
                    0x4e4c86852264fe0a,
                    0x6a06667448df4dda,
                ],
                ymx: [
                    0x8930af90a6c6dce0,
                    0x209d4372763186a4,
                    0xfa5529464d1a17fd,
                    0x74488a983ba105db,
                ],
                xy2d: [
                    0x8f92ba94f7a78abc,
                    0xf246a44367471899,
                    0xfd0df57b06b731a8,
                    0x72f25cf1b7c293ee,
                ],
            },
        ],
        [
            Ed25519Niels {
                ypx: [
                    0x6e8004ae8e19c901,
                    0x8cef2a3cb499f962,
                    0x4193e4aa8133a09a,
                    0x7fd47dc66bd103bb,
                ],
                ymx: [
                    0x77ae6a95c9a42f23,
                    0xe3fafe9916da0fe0,
                    0x488ee1170be148ea,
                    0x4d0d483854b9c6da,
                ],
                xy2d: [
                    0x2c65f0f7c9bf2498,
                    0xd86df2dbfc04acaa,
                    0x66df5317d69f8036,
                    0x152d28a0dc1eb190,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x1efd57ac9176a7ad,
                    0x1e34f1ec3bad5448,
                    0xc55cedae45ba3cb4,
                    0x107fe35bdd2121a5,
                ],
                ymx: [
                    0x8a0d4eb32e4f381e,
                    0xbd563ed4300eb336,
                    0xb8fb4801b92f3dcd,
                    0x7916e06b63cada68,
                ],
                xy2d: [
                    0xb113dd40558121ed,
                    0x1fd93c528d1c6279,
                    0xfced7dac81be86ba,
                    0x59bbd959bb0d50db,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x7b1778e2fd25cd6c,
                    0x597eca22d7125aab,
                    0x6ca136cc5102b9c3,
                    0x3cd398b4a20f79b7,
                ],
                ymx: [
                    0x389e111706d1796d,
                    0x62dce2cc948ef366,
                    0x55564c80f0d20c38,
                    0x4d58d926c4df0665,
                ],
                xy2d: [
                    0x45797c0b3164892a,
                    0x5ad7b0b2ff8b96c4,
                    0x2a43ff8823986bee,
                    0x590af46ea9e28d1e,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xd3d7d36aa67c6c66,
                    0x96ec5ba053e74d51,
                    0x4ea7536afa2b7a1a,
                    0x537bfa7b4c4d7fcd,
                ],
                ymx: [
                    0xc7c41f049c6a22af,
                    0x2fec9e47546d2de9,
                    0x12c2636aaa07f8b9,
                    0x370fd1f1c3d27b71,
                ],
                xy2d: [
                    0x230cc4cba81b7858,
                    0xc9260fd60078f3ec,
                    0x4bdac6fbe5cf6527,
                    0x1b553f483fb19c1a,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xbbf326e6a4c6d48a,
                    0xecc15ce9e89c49ea,
                    0x12f22a9629d5c2c0,
                    0x035efe7c5cabbcdb,
                ],
                ymx: [
                    0xe55d821ce0cb7e9e,
                    0x7151944cff44b211,
                    0x355a62766949f5b4,
                    0x4585603203010f39,
                ],
                xy2d: [
                    0x0d163acbc9148ed4,
                    0x97c7a99baf975c4c,
                    0x50f755db64fafea9,
                    0x4688c8b8781b43c0,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x1738e85e3cacb00f,
                    0x147751286dbe4b34,
                    0xd87bab793e484f7f,
                    0x3e4ca87e736068be,
                ],
                ymx: [
                    0x29e4fa3a22a1e6f1,
                    0xfc6ef1b05f1c1cd1,
                    0x540a6744fa94ba0c,
                    0x61b5e6c1fd3c01a6,
                ],
                xy2d: [
                    0xd93b83d200b924e2,
                    0x2d49b104a2981f02,
                    0x2197d24a907a47ac,
                    0x612a1f992375fe51,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x7615d9279c1fda7a,
                    0x16c43822ce4c1ada,
                    0xd2a71a1c1b1584fc,
                    0x602084ee76724699,
                ],
                ymx: [
                    0xc736c272a518217c,
                    0x70ea81eb01f259a0,
                    0xbff31f8313627206,
                    0x3a89abe4cb7e655a,
                ],
                xy2d: [
                    0x5ee7106e5dee11da,
                    0x40fc5480881af676,
                    0x1a3b400c0d043c2e,
                    0x2f21fd150c22af57,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x742d1b9ccef127a9,
                    0x0f9006fe06421d00,
                    0x46b1971692313156,
                    0x3a20b3aee0e4feda,
                ],
                ymx: [
                    0x32bbdb154a728b53,
                    0x8737d322b1884e27,
                    0x8d272364764b4b19,
                    0x4c228c1878f6afe6,
                ],
                xy2d: [
                    0x65f605e92e6620a0,
                    0x7baae475575d7310,
                    0x0fce2d6cb45e8830,
                    0x64d36fad36296f8a,
                ],
            },
        ],
        [
            Ed25519Niels {
                ypx: [
                    0x7a2aa08ed95113d0,
                    0x4c309e9cf95ead04,
                    0x745ce180f1107744,
                    0x2c7bfb38c323d6d7,
                ],
                ymx: [
                    0x0183dcb7bf9b977a,
                    0xe1f61dcb404b5e93,
                    0xdcba8349a4fd5798,
                    0x698419efd33b7df4,
                ],
                xy2d: [
                    0x158f563a38fb4680,
                    0x361965b09b396775,
                    0x3163d773d00ced7b,
                    0x765b9da136449b65,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xe0f3bd4ad9ff05a9,
                    0xe3587b2150f5153f,
                    0x0e88710bb2fb41e2,
                    0x2c497606c24ae33a,
                ],
                ymx: [
                    0xf040e5fd10d5b5e7,
                    0xd8a31663c9358aab,
                    0x7ad2203c347bd5a2,
                    0x0be1b1d077bb8587,
                ],
                xy2d: [
                    0x3c3c85fe99a64f3e,
                    0x3573f2aef494068c,
                    0x5211dd8f32d5a550,
                    0x6e69cb77ec1a2bdc,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xfb0e3b1f725be329,
                    0x68af12265df24c72,
                    0x49344ddff14051bd,
                    0x71e8251406f863d5,
                ],
                ymx: [
                    0xaac50c66bb17b9be,
                    0x624f88ede2291b9f,
                    0xcecbea4484a48cb3,
                    0x21f68a4f33264aa0,
                ],
                xy2d: [
                    0x133ac808b79499dc,
                    0xd0e708197567e245,
                    0x8666a52a3d973562,
                    0x3763b40979527d47,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x1413d20335de4288,
                    0x79f1b4ed5482e7b0,
                    0xbdd54bf0cea620fd,
                    0x34aab64604b04d51,
                ],
                ymx: [
                    0xccae01a108d9d36c,
                    0x8a0f38af9cc61720,
                    0x702dc73aadef5150,
                    0x32bcc38bf5b52e8f,
                ],
                xy2d: [
                    0x8e9a181728031573,
                    0x9ca268e62024e390,
                    0xbb45f832c9085828,
                    0x0f354b3cb7444727,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x69727efef15c7195,
                    0x6968963647ebae54,
                    0xc604ffe13673ea71,
                    0x5d9be4c1e64e65bc,
                ],
                ymx: [
                    0xa3631de8bbd1d432,
                    0xaf01dd9bd4da7bab,
                    0x3e4470e832b8345e,
                    0x4c7fee77d7930d76,
                ],
                xy2d: [
                    0x203675bcafcc183f,
                    0xaf7f3cd8a99a3ec5,
                    0xccda0dd656cbc85d,
                    0x06c06670e9137890,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x0c4d0eb18d191645,
                    0x0ecc7b74c7924e27,
                    0x56123ced18de3751,
                    0x74388ca3f3b8b496,
                ],
                ymx: [
                    0x309f13c6265bda23,
                    0x5b6fc68be7122b10,
                    0x43a4b063450f9630,
                    0x592115f1e7acfe20,
                ],
                xy2d: [
                    0x2ff9c9865f0fddb3,
                    0xe6bffbd087c1959a,
                    0x3e2a63869601a66e,
                    0x56b1febb50b5b24d,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x6a138793bbd8138a,
                    0x9aff968f358b4639,
                    0x9ea1b06a5e68dcef,
                    0x7abe19a9031fcbfc,
                ],
                ymx: [
                    0x4079226acbff0aa4,
                    0xe1da96601cf22798,
                    0x0a31ae2eedfcec62,
                    0x1033304d874b7869,
                ],
                xy2d: [
                    0x6bd801a9c539acab,
                    0x52b98d6cfa1e55d5,
                    0xe3e436185aa3d184,
                    0x1fd1057a70684c8f,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xc700cf54bfc90980,
                    0x7fae803374df48f2,
                    0x65383f79312a5309,
                    0x4a8bb4a6ab7add0d,
                ],
                ymx: [
                    0xbfd82ebf54e0a3da,
                    0xc47e6980e9187457,
                    0xb6e032624213c7f0,
                    0x57093dca3a070625,
                ],
                xy2d: [
                    0xa2e8f8d67d638ef6,
                    0xe4a063c95ca8b347,
                    0xbe12b8777401cadb,
                    0x05ca5d839f67e301,
                ],
            },
        ],
        [
            Ed25519Niels {
                ypx: [
                    0xe69f63ed6d4f5d29,
                    0x136f72a15563b077,
                    0x84c92893f7e53deb,
                    0x6d68ca0692da68b5,
                ],
                ymx: [
                    0x832a8481a53195af,
                    0xb37f46a092600a43,
                    0x6f9d5a5f221fbc6b,
                    0x6840fc5b99927c64,
                ],
                xy2d: [
                    0x98b4422bcf9b2d43,
                    0x01d5e899dbb30885,
                    0x8ccb3345f8a9f482,
                    0x01a225b8420ba250,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x54dc7ce306c00b14,
                    0x004e27f51e6104b4,
                    0x66187ee27d852893,
                    0x21674e54fbf3616a,
                ],
                ymx: [
                    0x6620b7e387388d18,
                    0xf30f80d45c772386,
                    0xcefbe0ae01782797,
                    0x0b5a246bf4d17bf9,
                ],
                xy2d: [
                    0x78330f6d9c3417dd,
                    0x7ea63d119a08be73,
                    0x21444a99ff272fd9,
                    0x76e045b88a91d466,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xded63dd21aa40d10,
                    0xabf32a4aa4cff1c7,
                    0xd5d951cc8c5e7f5a,
                    0x17c063cd818c3372,
                ],
                ymx: [
                    0x103bf166dce8a8a6,
                    0x3a0062fed101054a,
                    0x76f3d2c780f21787,
                    0x3aef47231add6c85,
                ],
                xy2d: [
                    0xadaa16de0b501a37,
                    0xe3907eff155f1164,
                    0xe8b022b076754292,
                    0x0b0d77d6b76caf53,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xdfe63be6181161b8,
                    0x0aedaeff06ff7402,
                    0x13132c4c786095a6,
                    0x3452857574739dbf,
                ],
                ymx: [
                    0xc83327007edb2966,
                    0x385df21cb372054e,
                    0x4dee45f3c04a8f93,
                    0x22a1fe704aee47df,
                ],
                xy2d: [
                    0x3ac49e8c8f22a66f,
                    0x129b4d5cae9de792,
                    0x07557bd16333b07b,
                    0x256a96579e7b0f0d,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xde2d088026fa183f,
                    0x1e9427df29603d59,
                    0x1a0d265fccc0eb82,
                    0x622187fca00ac550,
                ],
                ymx: [
                    0xc4ff59aae66bc233,
                    0x0b93868894d15357,
                    0x603112b7c737fa62,
                    0x145cf050052e9038,
                ],
                xy2d: [
                    0xb58bd1f1cac735b5,
                    0xb889c0bfe53a7a20,
                    0x54cb07766aac14c3,
                    0x1cba5d2aba7073ad,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x07b82ecb7dfce3df,
                    0x75c095aa60045c33,
                    0xf3b0d3a341268095,
                    0x5c690f92186fb3d7,
                ],
                ymx: [
                    0x0859fed925a74a40,
                    0x5b09f9e306e92e2a,
                    0x3c8c3e3275f4a445,
                    0x4f0a0763bca94233,
                ],
                xy2d: [
                    0x6e8a980d59950678,
                    0xbcbd909c3afbb1f1,
                    0xbb5d98319832c713,
                    0x27e81713c4756d5d,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0x2e287e6dae0c072c,
                    0x6ab283e0f9230944,
                    0xe29d2c77f4f6983b,
                    0x52add1acc3002a94,
                ],
                ymx: [
                    0x7b25cdfbf6d6982b,
                    0xad7a10819b62c557,
                    0xbf3abd2d1bab7b58,
                    0x07ff4052de15795b,
                ],
                xy2d: [
                    0xe1c1d884e477b980,
                    0xd21d5305de1fb91f,
                    0xe5bb374f31193583,
                    0x16f76593fdc03624,
                ],
            },
            Ed25519Niels {
                ypx: [
                    0xc99194401b5229ab,
                    0x852f3758db79fd54,
                    0x514e6c929a7ae0a5,
                    0x7b9ffae5bdaeb778,
                ],
                ymx: [
                    0xbaab12c902027244,
                    0x36edc41c9e8be474,
                    0x46fc08726a594a11,
                    0x663a588f710bf461,
                ],
                xy2d: [
                    0x08a67f882a7a525b,
                    0xe884ac72a198d018,
                    0x38cb5ab60642b15d,
                    0x70eacca64b21cff4,
                ],
            },
        ],
    ],
    base_pt: ED25519_BASE_NIELS,
};

#[cfg(target_arch = "x86_64")]
#[repr(C, align(64))]
pub(crate) struct AlignedWnaf7Table(pub(crate) [[[u64; 4]; 5]; 32]);

#[cfg(target_arch = "x86_64")]
pub(crate) static ED25519_B_WNAF7_51: AlignedWnaf7Table = AlignedWnaf7Table([
    [
        [
            0x03905d740913e,
            0x493c6f58c3b85,
            0x11205877aaa68,
            0x0000000000002,
        ],
        [
            0x0ba2817d673a2,
            0x0df7181c325f7,
            0x479955893d579,
            0x0000000000000,
        ],
        [
            0x23e2827f4e67c,
            0x0f50b0b3e4cb7,
            0x50d66309b67a0,
            0x0000000000000,
        ],
        [
            0x133d2e0c21a34,
            0x5329385a44c32,
            0x2d42d0dbee5ee,
            0x0000000000000,
        ],
        [
            0x44fd2f9298f81,
            0x07cf9d3a33d4b,
            0x6f117b689f0c6,
            0x0000000000000,
        ],
    ],
    [
        [
            0x11fe8a4fcd265,
            0x5b0a84cee9730,
            0x6933f0dd0d889,
            0x0000000000002,
        ],
        [
            0x7bcb8374faacc,
            0x61d10c97155e4,
            0x44386bb4c4295,
            0x0000000000000,
        ],
        [
            0x52f5af4ef4d4f,
            0x4059cc8096a10,
            0x3cb6d3162508c,
            0x0000000000000,
        ],
        [
            0x5314098f98d10,
            0x47a608da8014f,
            0x26368b872a2c6,
            0x0000000000000,
        ],
        [
            0x2ab91587555bd,
            0x7a164e1b9a80f,
            0x5a2826af12b9b,
            0x0000000000000,
        ],
    ],
    [
        [
            0x182c3a447d6ba,
            0x2bc4408a5bb33,
            0x3dbf1812a8285,
            0x0000000000002,
        ],
        [
            0x22964e536eff2,
            0x078ebdda05442,
            0x0fa17ba3f9797,
            0x0000000000000,
        ],
        [
            0x192821f540053,
            0x2ffb112354123,
            0x6f69cb49c3820,
            0x0000000000000,
        ],
        [
            0x2f9f19e788e5c,
            0x375ee8df5862d,
            0x34d5a0db3858d,
            0x0000000000000,
        ],
        [
            0x154a7e73eb1b5,
            0x2945ccf146e20,
            0x43aabe696b3bb,
            0x0000000000000,
        ],
    ],
    [
        [
            0x72c9aaa3221b1,
            0x25cd0944ea3bf,
            0x36dc801b8b3a2,
            0x0000000000002,
        ],
        [
            0x267774474f74d,
            0x75673b81a4d63,
            0x0e0a7d4935e30,
            0x0000000000000,
        ],
        [
            0x064b0e9b28085,
            0x150b925d1c0d4,
            0x1deb7cecc0d7d,
            0x0000000000000,
        ],
        [
            0x3f04ef53b27c9,
            0x13f38d9294114,
            0x053a94e20dd2c,
            0x0000000000000,
        ],
        [
            0x1d6edd5d2e531,
            0x461bea69283c9,
            0x7a9fbb1c6a0f9,
            0x0000000000000,
        ],
    ],
    [
        [
            0x6217e039d8064,
            0x6678aa6a8632f,
            0x4e8bf9045af1b,
            0x0000000000002,
        ],
        [
            0x6dea408337e6d,
            0x5ea3788d8b365,
            0x514e33a45e0d6,
            0x0000000000000,
        ],
        [
            0x57ac112628206,
            0x21bd6d6994279,
            0x7533c5b8bfe0f,
            0x0000000000000,
        ],
        [
            0x647cb65e30473,
            0x7ace75919e4e3,
            0x583557b7e14c9,
            0x0000000000000,
        ],
        [
            0x49c05a51fadc9,
            0x34b9ed338add7,
            0x73c172021b008,
            0x0000000000000,
        ],
    ],
    [
        [
            0x75b0249864348,
            0x700848a802ade,
            0x32cc5fd6089e9,
            0x0000000000002,
        ],
        [
            0x52ee11070262b,
            0x1e04605c4e5f7,
            0x426505c949b05,
            0x0000000000000,
        ],
        [
            0x237ae54fb5acd,
            0x5c0d01b9767fb,
            0x46a18880c7ad2,
            0x0000000000000,
        ],
        [
            0x3bfd1d03aaab5,
            0x7d7889f42388b,
            0x4a4221888ccda,
            0x0000000000000,
        ],
        [
            0x18ab598029d5c,
            0x4275aae2546d8,
            0x3dc65522b53df,
            0x0000000000000,
        ],
    ],
    [
        [
            0x7013b327fbf93,
            0x0c222a2007f6d,
            0x0a119732ea378,
            0x0000000000002,
        ],
        [
            0x1336eeded6a0d,
            0x356b79bdb77ee,
            0x63bf1ba8e2a6c,
            0x0000000000000,
        ],
        [
            0x2b565a2bbf3af,
            0x41ee81efe12ce,
            0x69f94cc90df9a,
            0x0000000000000,
        ],
        [
            0x253ce89591955,
            0x120a9bd07097d,
            0x431d1779bfc48,
            0x0000000000000,
        ],
        [
            0x0267882d17602,
            0x234fd7eec346f,
            0x497ba6fdaa097,
            0x0000000000000,
        ],
    ],
    [
        [
            0x3cd86468ccf0b,
            0x6cc0313cfeaa0,
            0x2762f9bd0b516,
            0x0000000000002,
        ],
        [
            0x48553221ac081,
            0x1a313848da499,
            0x1c6e7fbddcbb3,
            0x0000000000000,
        ],
        [
            0x6c9464b4e0a6e,
            0x7cb534219230a,
            0x75909c3ace2bd,
            0x0000000000000,
        ],
        [
            0x75fba84180403,
            0x39596dedefd60,
            0x42101972d3ec9,
            0x0000000000000,
        ],
        [
            0x43b5cd4218d05,
            0x61e22917f12de,
            0x511d61210ae4d,
            0x0000000000000,
        ],
    ],
    [
        [
            0x386484420de87,
            0x676ef950e9d81,
            0x182b8a5c8c854,
            0x0000000000002,
        ],
        [
            0x2d6b25db68102,
            0x1b81ae089f258,
            0x73fcbe5406d8e,
            0x0000000000000,
        ],
        [
            0x650b4962873c0,
            0x63c4922951883,
            0x5de3430cff451,
            0x0000000000000,
        ],
        [
            0x4081cfd271394,
            0x2f1d54d9b3237,
            0x554b967ac8c41,
            0x0000000000000,
        ],
        [
            0x71a7fe6fe2482,
            0x6d325924ddb85,
            0x4746c4b6559ee,
            0x0000000000000,
        ],
    ],
    [
        [
            0x546c864741147,
            0x77b3c6dc69a2b,
            0x0f1cf79f10e67,
            0x0000000000002,
        ],
        [
            0x3a1df99092690,
            0x4edf13ec2fa6e,
            0x43ccb0a2b7ea2,
            0x0000000000000,
        ],
        [
            0x1ca8cc9f4d6bb,
            0x4e85ad77beac8,
            0x05089dfff776a,
            0x0000000000000,
        ],
        [
            0x36b7fc9cd3b03,
            0x7dba2b28e7bda,
            0x1dd84e1d38b88,
            0x0000000000000,
        ],
        [
            0x219663497db5e,
            0x5c9a51de34fe9,
            0x4804503c60822,
            0x0000000000000,
        ],
    ],
    [
        [
            0x021d23a36d175,
            0x49ed02ca37fc7,
            0x2f5d278451edf,
            0x0000000000002,
        ],
        [
            0x4fd3373c6476d,
            0x474c2b5957884,
            0x730b133997342,
            0x0000000000000,
        ],
        [
            0x20e291eeed02a,
            0x5b8388e816683,
            0x6965420eb6975,
            0x0000000000000,
        ],
        [
            0x62f2ecf2e7210,
            0x4b6c454b76be4,
            0x308a3bfa516cf,
            0x0000000000000,
        ],
        [
            0x771e098858de4,
            0x553398a516506,
            0x5a5ed1d68ff5a,
            0x0000000000000,
        ],
    ],
    [
        [
            0x5e0c558527359,
            0x5122afe150e83,
            0x068145e134b83,
            0x0000000000002,
        ],
        [
            0x3395b73afd75c,
            0x4afc966bb0232,
            0x1e4860982c3cc,
            0x0000000000000,
        ],
        [
            0x072afa4e4b970,
            0x1c478833c8268,
            0x068fb5f13d799,
            0x0000000000000,
        ],
        [
            0x62214329e0f6d,
            0x17839c3fc148f,
            0x7c9283744547e,
            0x0000000000000,
        ],
        [
            0x019b60135fefd,
            0x44acb897d8bf9,
            0x150c49fde6ad2,
            0x0000000000000,
        ],
    ],
    [
        [
            0x1863c9cdca868,
            0x3f29509471138,
            0x7704b47a0b976,
            0x0000000000002,
        ],
        [
            0x3770e295a1709,
            0x729eeb4ca31cf,
            0x2ae82e91aab17,
            0x0000000000000,
        ],
        [
            0x0d85a3720fd13,
            0x69c22b575bfbc,
            0x50bd6429806cd,
            0x0000000000000,
        ],
        [
            0x5e0ff1f71ab06,
            0x4910857bce212,
            0x68055158fd8ea,
            0x0000000000000,
        ],
        [
            0x78a6d7791e05f,
            0x6b2b5a075bb99,
            0x725c7ffc4ad55,
            0x0000000000000,
        ],
    ],
    [
        [
            0x02bf71cd098c0,
            0x26715d1cf99b2,
            0x6c426c2ac5053,
            0x0000000000002,
        ],
        [
            0x49dabcc6cd230,
            0x2205441a69c88,
            0x5a65ece4b095e,
            0x0000000000000,
        ],
        [
            0x40a6533f905b2,
            0x448427dcd4b54,
            0x0c44086f26bb6,
            0x0000000000000,
        ],
        [
            0x573efac2eb8a4,
            0x1d191e88abdc5,
            0x7429568197885,
            0x0000000000000,
        ],
        [
            0x4cd54625f855f,
            0x794cc9277cb1f,
            0x7008357b6fcc8,
            0x0000000000000,
        ],
    ],
    [
        [
            0x39fbb82584a34,
            0x0672738773f01,
            0x3771cc0577de5,
            0x0000000000002,
        ],
        [
            0x47a568f257a03,
            0x752bf799f6171,
            0x3ca06bb8b9952,
            0x0000000000000,
        ],
        [
            0x14d88091ead91,
            0x6b4a6dae33323,
            0x00b81c5d50390,
            0x0000000000000,
        ],
        [
            0x2145b18b1ce24,
            0x7b54696ead1dc,
            0x43512340780ec,
            0x0000000000000,
        ],
        [
            0x13a92a3669d6d,
            0x06ef7e9851ad0,
            0x3c296ddf8a2af,
            0x0000000000000,
        ],
    ],
    [
        [
            0x34d2ebb1f2541,
            0x515f9d914a713,
            0x2ed2436bda3e8,
            0x0000000000002,
        ],
        [
            0x0e815b723ff9d,
            0x73191ff2255d5,
            0x02afd00f291ea,
            0x0000000000000,
        ],
        [
            0x286b416e25443,
            0x54f5cc2a4bdef,
            0x0be7381dea321,
            0x0000000000000,
        ],
        [
            0x0bdfe38d1bee8,
            0x3dd57fc118bcf,
            0x3e952d4b2b193,
            0x0000000000000,
        ],
        [
            0x0a892c7007477,
            0x7a99d393490c7,
            0x286762d28302f,
            0x0000000000000,
        ],
    ],
    [
        [
            0x58e2bce2ef5bd,
            0x036093ce35b25,
            0x512a66d597c6a,
            0x0000000000002,
        ],
        [
            0x68ce8f78c6f8a,
            0x3b64d7552e9cf,
            0x0609a70a57551,
            0x0000000000000,
        ],
        [
            0x6ee26e39261b2,
            0x71ee0fe0b8460,
            0x026c08a3c464c,
            0x0000000000000,
        ],
        [
            0x33d0aa50bcf9d,
            0x69d0660c969e5,
            0x4531fc8ee39e1,
            0x0000000000000,
        ],
        [
            0x7686f2a3d6f17,
            0x32f1da046a9d9,
            0x561305f8a9ad2,
            0x0000000000000,
        ],
    ],
    [
        [
            0x2cc28e7b0c0d5,
            0x4978dec92aed1,
            0x1f773003ad2aa,
            0x0000000000002,
        ],
        [
            0x77b60eb8a6ce4,
            0x069adae7ca201,
            0x005642cc10f76,
            0x0000000000000,
        ],
        [
            0x4042985c277a6,
            0x11ee923290f55,
            0x03b48f82cfca6,
            0x0000000000000,
        ],
        [
            0x636657b46d3eb,
            0x69641898d916c,
            0x2403c10ee4329,
            0x0000000000000,
        ],
        [
            0x030a1aef2c57c,
            0x00aaec53e35d4,
            0x20be9c1c24065,
            0x0000000000000,
        ],
    ],
    [
        [
            0x0e44ae2025e60,
            0x387d8249673a6,
            0x23283a2f81037,
            0x0000000000002,
        ],
        [
            0x5f97b9727041c,
            0x5bea8dc927c2a,
            0x477aff97e23d1,
            0x0000000000000,
        ],
        [
            0x5683472c0ecec,
            0x5bd8ed5650ef0,
            0x0b8958dbcbb68,
            0x0000000000000,
        ],
        [
            0x188882eb1ce7c,
            0x0ef0e3fcd40e1,
            0x0205b97e8add6,
            0x0000000000000,
        ],
        [
            0x69764c545067e,
            0x750ab3361f0ac,
            0x54f96b3fb7075,
            0x0000000000000,
        ],
    ],
    [
        [
            0x5afc616b11ecd,
            0x5f20429669279,
            0x32df737b8856b,
            0x0000000000002,
        ],
        [
            0x39f4aec8f22ef,
            0x08fafae4941f5,
            0x0608342f14e06,
            0x0000000000000,
        ],
        [
            0x3b39e1625d92e,
            0x15d83c4eb7688,
            0x3967889d74175,
            0x0000000000000,
        ],
        [
            0x5f85bd4508873,
            0x1cf379eca4146,
            0x1211907fba550,
            0x0000000000000,
        ],
        [
            0x78e6839fbe85d,
            0x3d7fe9c52bb75,
            0x70f268f350088,
            0x0000000000000,
        ],
    ],
    [
        [
            0x4112070dcf355,
            0x64583b1805f47,
            0x71f4b8c78338a,
            0x0000000000002,
        ],
        [
            0x7dcff9c22e464,
            0x22c1baf832cd0,
            0x62cfc16bc2b23,
            0x0000000000000,
        ],
        [
            0x54ada60e03325,
            0x132c01bd4d717,
            0x17cf51280d9aa,
            0x0000000000000,
        ],
        [
            0x25cd98eef769a,
            0x4ecf4c3a75b8f,
            0x3bbae5e20a95a,
            0x0000000000000,
        ],
        [
            0x404e56c039b8c,
            0x7c0d345cfad88,
            0x20d754762aaec,
            0x0000000000000,
        ],
    ],
    [
        [
            0x4feb135b9f543,
            0x7c36fc73bb758,
            0x04a9cdf51f95d,
            0x0000000000002,
        ],
        [
            0x63bd192ad93ae,
            0x4a6c797734bd1,
            0x5d963fbd596b8,
            0x0000000000000,
        ],
        [
            0x44e2ea612cdf7,
            0x0ef248ab3950e,
            0x22d9b68ace54a,
            0x0000000000000,
        ],
        [
            0x670f4991583ab,
            0x63154c9a53ec8,
            0x4a98e8836c599,
            0x0000000000000,
        ],
        [
            0x38b8ada8790b4,
            0x2b8f1e46f3cee,
            0x049aeb32ceba1,
            0x0000000000000,
        ],
    ],
    [
        [
            0x67d3c63dcfe7e,
            0x07d0b75fc7931,
            0x25b0a52ecbd81,
            0x0000000000002,
        ],
        [
            0x112f0adc81aee,
            0x16f4ce4ba754a,
            0x5dc0695fce4a9,
            0x0000000000000,
        ],
        [
            0x53df04c827165,
            0x5ace4c03fbe49,
            0x3b928c575047d,
            0x0000000000000,
        ],
        [
            0x2fe5b33b430f0,
            0x27e0ec12a159c,
            0x23bf3512686e5,
            0x0000000000000,
        ],
        [
            0x51c665e0c8d62,
            0x795ee17530f67,
            0x6cd19bf49dc54,
            0x0000000000000,
        ],
    ],
    [
        [
            0x7619052179ca3,
            0x6612165afc386,
            0x50be3d39357a1,
            0x0000000000002,
        ],
        [
            0x0c16593f0afd0,
            0x1171aa36203ff,
            0x3ab33d294a7b6,
            0x0000000000000,
        ],
        [
            0x265c4795c7428,
            0x2642ea820a8aa,
            0x4c479ba59edb3,
            0x0000000000000,
        ],
        [
            0x31c40515d5442,
            0x1f3bb7b313f10,
            0x4c30d184d326f,
            0x0000000000000,
        ],
        [
            0x7520f3db40b2e,
            0x5e01b3a7429e4,
            0x71092c9ccef3c,
            0x0000000000000,
        ],
    ],
    [
        [
            0x0523f0364918c,
            0x3d8ac74051dcf,
            0x56e31f0f9218a,
            0x0000000000002,
        ],
        [
            0x687f56d638a7b,
            0x10ab6f543d0ad,
            0x5635f88e102f8,
            0x0000000000000,
        ],
        [
            0x20796928ad013,
            0x5d0f3ac0fda90,
            0x2cbc5d969a5b8,
            0x0000000000000,
        ],
        [
            0x5d38405a54f33,
            0x5ef1d2573e5e4,
            0x533fbc98b347a,
            0x0000000000000,
        ],
        [
            0x0ea15b03d0257,
            0x4173a5bb7137a,
            0x5fc565614a4e3,
            0x0000000000000,
        ],
    ],
    [
        [
            0x6570dc46d7ae5,
            0x2e1e67790988e,
            0x1827406651770,
            0x0000000000002,
        ],
        [
            0x18a9f1b91e26d,
            0x1e38b9ae44912,
            0x4d144f286c265,
            0x0000000000000,
        ],
        [
            0x436b6183f42ab,
            0x648fbb4075654,
            0x17488f0ee9281,
            0x0000000000000,
        ],
        [
            0x550acaa4f8198,
            0x28df1d840cd72,
            0x19e6cdb5c760c,
            0x0000000000000,
        ],
        [
            0x62711c414c454,
            0x3214c7409d466,
            0x5bea94073ecb8,
            0x0000000000000,
        ],
    ],
    [
        [
            0x5bf0912c89be4,
            0x0ce63f343d2f8,
            0x63b34c3318301,
            0x0000000000002,
        ],
        [
            0x62fadcaf38c83,
            0x1e0a87d1e368e,
            0x0e0e62d04d0b1,
            0x0000000000000,
        ],
        [
            0x25ec196b3ce2c,
            0x045edbc019eea,
            0x676a233726701,
            0x0000000000000,
        ],
        [
            0x77655ff4f017b,
            0x6979aed28d0d1,
            0x29e9a042d9769,
            0x0000000000000,
        ],
        [
            0x3aacd5c148f61,
            0x4ad0785944f1b,
            0x3aff0cb1d9028,
            0x0000000000000,
        ],
    ],
    [
        [
            0x5c7eb3a20405e,
            0x6430bf4c53505,
            0x0d89ed603f5e4,
            0x0000000000002,
        ],
        [
            0x5fdb5aad930f8,
            0x264c3e4507244,
            0x51e1604018af8,
            0x0000000000000,
        ],
        [
            0x4a757e63b8c47,
            0x74c9f19a39270,
            0x0b8eedc4a2218,
            0x0000000000000,
        ],
        [
            0x28e9492972456,
            0x73f84f799bc47,
            0x51ba98b9384d0,
            0x0000000000000,
        ],
        [
            0x110e7e86f4cd2,
            0x2ccf9f732bd99,
            0x05c557e0b9693,
            0x0000000000000,
        ],
    ],
    [
        [
            0x1ce311fc97e6f,
            0x6bbb089c20eb0,
            0x16336fed69abf,
            0x0000000000002,
        ],
        [
            0x6023f3fb5db1f,
            0x6df41fb0b9eee,
            0x4f066b929f9ec,
            0x0000000000000,
        ],
        [
            0x7b49775e8fc98,
            0x51087ed87e16f,
            0x4e9ff9e6c5b93,
            0x0000000000000,
        ],
        [
            0x3ad70adbf5045,
            0x102db5c9fa731,
            0x18c89bc4bb2ba,
            0x0000000000000,
        ],
        [
            0x6e154c178fe98,
            0x289fef0841861,
            0x6afbf642a95ca,
            0x0000000000000,
        ],
    ],
    [
        [
            0x0de0c62f5d2c1,
            0x55070f913a8cc,
            0x47f9308b8190f,
            0x0000000000002,
        ],
        [
            0x49601cf734fb5,
            0x765619eac2bbc,
            0x414235c621f82,
            0x0000000000000,
        ],
        [
            0x6b5c38263f0f6,
            0x3ab5225f47459,
            0x31f5ff41a5a76,
            0x0000000000000,
        ],
        [
            0x4623ef5b56d06,
            0x76ced14ab5b48,
            0x6736773aab96d,
            0x0000000000000,
        ],
        [
            0x0db4b851b9503,
            0x12c093cedb801,
            0x33aa8799c6635,
            0x0000000000000,
        ],
    ],
    [
        [
            0x7f51ebd085cf2,
            0x0f588fc156cb1,
            0x4d5107f18c781,
            0x0000000000002,
        ],
        [
            0x12cfa67e3f5e1,
            0x363414da4f069,
            0x64a4fd3a51a5e,
            0x0000000000000,
        ],
        [
            0x1800cf1e3d46a,
            0x7296ad9b68aea,
            0x4f4cd0448bb37,
            0x0000000000000,
        ],
        [
            0x54337615ff0a8,
            0x4d3711316ae43,
            0x671d38543151e,
            0x0000000000000,
        ],
        [
            0x233c6f29e8e21,
            0x212cd0c1c8d58,
            0x1db7778911914,
            0x0000000000000,
        ],
    ],
    [
        [
            0x352397c6bc26f,
            0x14769dd701ab6,
            0x017ed0920b962,
            0x0000000000002,
        ],
        [
            0x18a7aa0227bbe,
            0x28339f1b4b667,
            0x187e33b53b6fd,
            0x0000000000000,
        ],
        [
            0x5e68cc1ea5f8b,
            0x4ab214b8ae37b,
            0x55829907a1463,
            0x0000000000000,
        ],
        [
            0x6fe3e3a7a1d5f,
            0x25f0aefa0b0fe,
            0x641f248e0a792,
            0x0000000000000,
        ],
        [
            0x31ad97ad26e2a,
            0x7ae2ca8a017d2,
            0x1ed1fc53a6622,
            0x0000000000000,
        ],
    ],
]);
