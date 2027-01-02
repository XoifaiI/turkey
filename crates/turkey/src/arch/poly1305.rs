use crate::arch::ChachaOps;
use crate::ct::{bit_to_mask_u64, select_u64, zeroize, zeroize_words};
use crate::{load_le64, store_le64};

pub(crate) const MASK44: u64 = 0x0000_0fff_ffff_ffff;
pub(crate) const MASK42: u64 = 0x0000_03ff_ffff_ffff;
pub(crate) const MASK26: u64 = 0x03ff_ffff;

#[inline]
#[must_use]
pub(crate) fn mul44(a: &[u64; 3], b: &[u64; 3]) -> [u64; 3] {
    let s1 = b[1] * 20;
    let s2 = b[2] * 20;
    let d0 = u128::from(a[0]) * u128::from(b[0])
        + u128::from(a[1]) * u128::from(s2)
        + u128::from(a[2]) * u128::from(s1);
    let mut d1 = u128::from(a[0]) * u128::from(b[1])
        + u128::from(a[1]) * u128::from(b[0])
        + u128::from(a[2]) * u128::from(s2);
    let mut d2 = u128::from(a[0]) * u128::from(b[2])
        + u128::from(a[1]) * u128::from(b[1])
        + u128::from(a[2]) * u128::from(b[0]);

    let mut c = (d0 >> 44) as u64;
    let mut o0 = (d0 as u64) & MASK44;
    d1 += u128::from(c);
    c = (d1 >> 44) as u64;
    let mut o1 = (d1 as u64) & MASK44;
    d2 += u128::from(c);
    c = (d2 >> 42) as u64;
    let o2 = (d2 as u64) & MASK42;
    o0 += c * 5;
    c = o0 >> 44;
    o0 &= MASK44;
    o1 += c;
    [o0, o1, o2]
}

#[cfg(target_arch = "x86_64")]
#[inline]
#[must_use]
pub(crate) fn r44_to_r26(inp: &[u64; 3]) -> [u64; 5] {
    let (mut a0, mut a1, mut a2) = (inp[0], inp[1], inp[2]);
    let mut c = a1 >> 44;
    a1 &= MASK44;
    a2 += c;
    c = a2 >> 42;
    a2 &= MASK42;
    a0 += c * 5;
    c = a0 >> 44;
    a0 &= MASK44;
    a1 += c;
    c = a1 >> 44;
    a1 &= MASK44;
    a2 += c;
    [
        a0 & MASK26,
        ((a0 >> 26) | (a1 << 18)) & MASK26,
        (a1 >> 8) & MASK26,
        ((a1 >> 34) | (a2 << 10)) & MASK26,
        a2 >> 16,
    ]
}

#[cfg(target_arch = "x86_64")]
#[inline]
#[must_use]
pub(crate) fn r26_to_r44(b: &[u64; 5]) -> [u64; 3] {
    let (mut b0, mut b1, mut b2, mut b3, mut b4) = (b[0], b[1], b[2], b[3], b[4]);
    let mut c = b0 >> 26;
    b0 &= MASK26;
    b1 += c;
    c = b1 >> 26;
    b1 &= MASK26;
    b2 += c;
    c = b2 >> 26;
    b2 &= MASK26;
    b3 += c;
    c = b3 >> 26;
    b3 &= MASK26;
    b4 += c;
    c = b4 >> 26;
    b4 &= MASK26;
    b0 += c * 5;
    c = b0 >> 26;
    b0 &= MASK26;
    b1 += c;

    let mut a0 = b0 + ((b1 & 0x3ffff) << 26);
    let mut a1 = (b1 >> 18) + (b2 << 8) + ((b3 & 0x3ff) << 34);
    let mut a2 = (b3 >> 10) + (b4 << 16);

    c = a1 >> 44;
    a1 &= MASK44;
    a2 += c;
    c = a2 >> 42;
    a2 &= MASK42;
    a0 += c * 5;
    c = a0 >> 44;
    a0 &= MASK44;
    a1 += c;
    [a0, a1, a2]
}

#[inline]
#[must_use]
pub(crate) fn p64_from_r44(inp: &[u64; 3]) -> [u64; 3] {
    let r0 = inp[0];
    let mut r1 = inp[1];
    let mut r2 = inp[2];
    let c = r1 >> 44;
    r1 &= MASK44;
    r2 += c;
    let lo = r0 | (r1 << 44);
    let hi = (r1 >> 20) | (r2 << 24);
    let top = r2 >> 40;
    let f0 = u128::from(lo) + u128::from(top >> 2) * 5;
    let f1 = u128::from(hi) + (f0 >> 64);
    [f0 as u64, f1 as u64, (top & 3) + (f1 >> 64) as u64]
}

#[inline]
#[must_use]
pub(crate) fn p64_to_r44(inp: &[u64; 3]) -> [u64; 3] {
    let mut h0 = inp[0] & MASK44;
    let mut h1 = ((inp[0] >> 44) | (inp[1] << 20)) & MASK44;
    let mut h2 = (inp[1] >> 24) | (inp[2] << 40);
    let mut c = h2 >> 42;
    h2 &= MASK42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= MASK44;
    h1 += c;
    [h0, h1, h2]
}

#[cfg(target_arch = "aarch64")]
#[inline]
#[must_use]
pub(crate) fn p64_mul_reduce(a: &[u64; 3], b: &[u64; 3]) -> [u64; 3] {
    let p00 = u128::from(a[0]) * u128::from(b[0]);
    let p01 = u128::from(a[0]) * u128::from(b[1]);
    let p10 = u128::from(a[1]) * u128::from(b[0]);
    let p11 = u128::from(a[1]) * u128::from(b[1]);
    let p02 = u128::from(a[0]) * u128::from(b[2]);
    let p20 = u128::from(a[2]) * u128::from(b[0]);
    let p12 = u128::from(a[1]) * u128::from(b[2]);
    let p21 = u128::from(a[2]) * u128::from(b[1]);
    let p22 = a[2].wrapping_mul(b[2]);

    let s0 = p00 as u64;
    let t1 = (p00 >> 64) + u128::from(p01 as u64) + u128::from(p10 as u64);
    let s1 = t1 as u64;
    let t2 = (t1 >> 64)
        + (p01 >> 64)
        + (p10 >> 64)
        + u128::from(p11 as u64)
        + u128::from(p02 as u64)
        + u128::from(p20 as u64);
    let s2 = t2 as u64;
    let t3 = (t2 >> 64)
        + (p11 >> 64)
        + (p02 >> 64)
        + (p20 >> 64)
        + u128::from(p12 as u64)
        + u128::from(p21 as u64);
    let s3 = t3 as u64;
    let s4 = (t3 >> 64) as u64 + (p12 >> 64) as u64 + (p21 >> 64) as u64 + p22;

    let q0 = (s2 >> 2) | (s3 << 62);
    let q1 = (s3 >> 2) | (s4 << 62);
    let q2 = s4 >> 2;

    let c0 = u128::from(s0) + u128::from(q0) * 5;
    let c1 = u128::from(s1) + u128::from(q1) * 5 + (c0 >> 64);
    let h2 = (s2 & 3) + q2 * 5 + (c1 >> 64) as u64;
    let f0 = u128::from(c0 as u64) + u128::from(h2 >> 2) * 5;
    let f1 = u128::from(c1 as u64) + (f0 >> 64);
    [f0 as u64, f1 as u64, (h2 & 3) + (f1 >> 64) as u64]
}

pub(crate) struct P64Mac {
    pub(crate) h: [u64; 3],
    pub(crate) r: [u64; 3],
    pub(crate) s1: u64,
}

impl Drop for P64Mac {
    fn drop(&mut self) {
        zeroize_words(&mut self.h);
        zeroize_words(&mut self.r);
        zeroize_words(core::slice::from_mut(&mut self.s1));
    }
}

impl P64Mac {
    #[inline]
    #[must_use]
    pub(crate) fn new(key: &[u8]) -> Self {
        let r0 = load_le64(&key[0..8]) & 0x0fff_fffc_0fff_ffff;
        let r1 = load_le64(&key[8..16]) & 0x0fff_fffc_0fff_fffc;
        Self {
            h: [0; 3],
            r: [r0, r1, 0],
            s1: r1 + (r1 >> 2),
        }
    }

    #[inline]
    pub(crate) fn step_block(&mut self, m0: u64, m1: u64) {
        let d0 = u128::from(self.h[0]) + u128::from(m0);
        let nh0 = d0 as u64;
        let d1 = u128::from(self.h[1]) + u128::from(m1) + (d0 >> 64);
        let nh1 = d1 as u64;
        let nh2 = self.h[2] + 1 + (d1 >> 64) as u64;

        let p0 = u128::from(nh0) * u128::from(self.r[0]) + u128::from(nh1) * u128::from(self.s1);
        let p1 = u128::from(nh0) * u128::from(self.r[1])
            + u128::from(nh1) * u128::from(self.r[0])
            + (p0 >> 64)
            + u128::from(nh2) * u128::from(self.s1);
        let p2 = (p1 >> 64) as u64 + nh2 * self.r[0];

        let c = (p2 & !3u64) + (p2 >> 2);
        let s0 = u128::from(p0 as u64) + u128::from(c);
        let s1w = u128::from(p1 as u64) + (s0 >> 64);
        self.h[0] = s0 as u64;
        self.h[1] = s1w as u64;
        self.h[2] = (p2 & 3) + (s1w >> 64) as u64;
    }

    #[inline]
    pub(crate) fn absorb_padded(&mut self, mut src: &[u8]) {
        while src.len() >= 16 {
            self.step_block(load_le64(&src[0..8]), load_le64(&src[8..16]));
            src = &src[16..];
        }
        if !src.is_empty() {
            let mut tail = [0u8; 16];
            tail[..src.len()].copy_from_slice(src);
            self.step_block(load_le64(&tail[0..8]), load_le64(&tail[8..16]));
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn finalize(&self, key: &[u8]) -> [u8; 16] {
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];

        let f0 = u128::from(h0) + u128::from(h2 >> 2) * 5;
        let f1 = u128::from(h1) + (f0 >> 64);
        h0 = f0 as u64;
        h1 = f1 as u64;
        h2 = (h2 & 3) + (f1 >> 64) as u64;

        let g0 = u128::from(h0) + 5;
        let g1 = u128::from(h1) + (g0 >> 64);
        let g2 = h2 + (g1 >> 64) as u64;

        let mask = bit_to_mask_u64(g2 >> 2);
        h0 = select_u64(mask, g0 as u64, h0);
        h1 = select_u64(mask, g1 as u64, h1);

        let t0 = u128::from(h0) + u128::from(load_le64(&key[16..24]));
        let t1 = h1
            .wrapping_add(load_le64(&key[24..32]))
            .wrapping_add((t0 >> 64) as u64);
        let mut tag = [0u8; 16];
        store_le64(&mut tag[0..8], t0 as u64);
        store_le64(&mut tag[8..16], t1);
        tag
    }
}

#[must_use]
pub(crate) fn poly1305_aead_small(key: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let aad_len = u64::try_from(aad.len()).expect("invariant: usize fits in u64");
    let ct_len = u64::try_from(ct.len()).expect("invariant: usize fits in u64");
    let mut mac = P64Mac::new(key);
    mac.absorb_padded(aad);
    mac.absorb_padded(ct);
    mac.step_block(aad_len, ct_len);
    mac.finalize(key)
}

pub(crate) type Poly1305SimdFn = fn(&mut Poly1305State, &[u8], usize) -> usize;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PowersState {
    Uninit,
    Deferred,
    Ready,
}

pub(crate) struct Poly1305State {
    pub(crate) r: [[u64; 3]; 4],
    pub(crate) s: [[u64; 2]; 4],
    pub(crate) h: [u64; 3],
    pub(crate) pad: [u64; 2],
    buf: [u8; 64],
    buf_len: usize,
    blocks_simd: Option<Poly1305SimdFn>,
    powers: PowersState,
}

impl Drop for Poly1305State {
    fn drop(&mut self) {
        for limb in &mut self.r {
            zeroize_words(limb);
        }
        for limb in &mut self.s {
            zeroize_words(limb);
        }
        zeroize_words(&mut self.h);
        zeroize_words(&mut self.pad);
        zeroize(&mut self.buf);
        self.buf_len = 0;
    }
}

#[inline]
fn load_blk44(blk: &[u8], hibit: u64) -> [u64; 3] {
    let lo = load_le64(&blk[0..8]);
    let hi = load_le64(&blk[8..16]);
    [
        lo & MASK44,
        ((lo >> 44) | (hi << 20)) & MASK44,
        (hi >> 24) | (hibit << 40),
    ]
}

impl Poly1305State {
    #[must_use]
    pub(crate) fn new(key: &[u8], ops: &ChachaOps) -> Self {
        let lo = load_le64(&key[0..8]) & 0x0fff_fffc_0fff_ffff;
        let hi = load_le64(&key[8..16]) & 0x0fff_fffc_0fff_fffc;
        let r0 = [
            lo & MASK44,
            ((lo >> 44) | (hi << 20)) & MASK44,
            (hi >> 24) & MASK42,
        ];
        let mut r = [[0u64; 3]; 4];
        r[0] = r0;
        let mut s = [[0u64; 2]; 4];
        s[0] = [r0[1] * 20, r0[2] * 20];
        Self {
            r,
            s,
            h: [0; 3],
            pad: [load_le64(&key[16..24]), load_le64(&key[24..32])],
            buf: [0u8; 64],
            buf_len: 0,
            blocks_simd: ops.poly1305_blocks_simd,
            powers: PowersState::Uninit,
        }
    }

    pub(crate) fn ensure_powers4(&mut self) {
        if self.powers != PowersState::Ready {
            self.r[1] = mul44(&self.r[0], &self.r[0]);
            self.r[2] = mul44(&self.r[1], &self.r[0]);
            self.r[3] = mul44(&self.r[1], &self.r[1]);
            for k in 1..4 {
                self.s[k] = [self.r[k][1] * 20, self.r[k][2] * 20];
            }
            self.powers = PowersState::Ready;
        }
    }

    fn process_blocks(&mut self, mut data: &[u8], mut nblocks: usize) {
        let need = nblocks
            .checked_mul(16)
            .expect("invariant: poly1305 block byte overflow");
        assert!(data.len() >= need);
        if nblocks >= 4 {
            if self.powers == PowersState::Uninit && nblocks < 8 {
                self.powers = PowersState::Deferred;
            } else {
                self.ensure_powers4();
                if let Some(simd_fn) = self.blocks_simd {
                    let done = simd_fn(self, data, nblocks);
                    data = &data[done * 16..];
                    nblocks -= done;
                }
                let nchunks4 = nblocks / 4;
                if nchunks4 > 0 {
                    let (mut h0, mut h1, mut h2) = (self.h[0], self.h[1], self.h[2]);
                    for _ in 0..nchunks4 {
                        let m3 = load_blk44(&data[48..64], 1);
                        let mut d0 = u128::from(m3[0]) * u128::from(self.r[0][0])
                            + u128::from(m3[1]) * u128::from(self.s[0][1])
                            + u128::from(m3[2]) * u128::from(self.s[0][0]);
                        let mut d1 = u128::from(m3[0]) * u128::from(self.r[0][1])
                            + u128::from(m3[1]) * u128::from(self.r[0][0])
                            + u128::from(m3[2]) * u128::from(self.s[0][1]);
                        let mut d2 = u128::from(m3[0]) * u128::from(self.r[0][2])
                            + u128::from(m3[1]) * u128::from(self.r[0][1])
                            + u128::from(m3[2]) * u128::from(self.r[0][0]);

                        let m2 = load_blk44(&data[32..48], 1);
                        d0 += u128::from(m2[0]) * u128::from(self.r[1][0])
                            + u128::from(m2[1]) * u128::from(self.s[1][1])
                            + u128::from(m2[2]) * u128::from(self.s[1][0]);
                        d1 += u128::from(m2[0]) * u128::from(self.r[1][1])
                            + u128::from(m2[1]) * u128::from(self.r[1][0])
                            + u128::from(m2[2]) * u128::from(self.s[1][1]);
                        d2 += u128::from(m2[0]) * u128::from(self.r[1][2])
                            + u128::from(m2[1]) * u128::from(self.r[1][1])
                            + u128::from(m2[2]) * u128::from(self.r[1][0]);

                        let m1 = load_blk44(&data[16..32], 1);
                        d0 += u128::from(m1[0]) * u128::from(self.r[2][0])
                            + u128::from(m1[1]) * u128::from(self.s[2][1])
                            + u128::from(m1[2]) * u128::from(self.s[2][0]);
                        d1 += u128::from(m1[0]) * u128::from(self.r[2][1])
                            + u128::from(m1[1]) * u128::from(self.r[2][0])
                            + u128::from(m1[2]) * u128::from(self.s[2][1]);
                        d2 += u128::from(m1[0]) * u128::from(self.r[2][2])
                            + u128::from(m1[1]) * u128::from(self.r[2][1])
                            + u128::from(m1[2]) * u128::from(self.r[2][0]);

                        let mut m0 = load_blk44(&data[0..16], 1);
                        m0[0] += h0;
                        m0[1] += h1;
                        m0[2] += h2;
                        d0 += u128::from(m0[0]) * u128::from(self.r[3][0])
                            + u128::from(m0[1]) * u128::from(self.s[3][1])
                            + u128::from(m0[2]) * u128::from(self.s[3][0]);
                        d1 += u128::from(m0[0]) * u128::from(self.r[3][1])
                            + u128::from(m0[1]) * u128::from(self.r[3][0])
                            + u128::from(m0[2]) * u128::from(self.s[3][1]);
                        d2 += u128::from(m0[0]) * u128::from(self.r[3][2])
                            + u128::from(m0[1]) * u128::from(self.r[3][1])
                            + u128::from(m0[2]) * u128::from(self.r[3][0]);

                        let mut c = (d0 >> 44) as u64;
                        h0 = (d0 as u64) & MASK44;
                        d1 += u128::from(c);
                        c = (d1 >> 44) as u64;
                        h1 = (d1 as u64) & MASK44;
                        d2 += u128::from(c);
                        c = (d2 >> 42) as u64;
                        h2 = (d2 as u64) & MASK42;
                        h0 += c * 5;
                        c = h0 >> 44;
                        h0 &= MASK44;
                        h1 += c;

                        data = &data[64..];
                        nblocks -= 4;
                    }
                    self.h = [h0, h1, h2];
                }
            }
        }

        if nblocks > 0 {
            let (mut h0, mut h1, mut h2) = (self.h[0], self.h[1], self.h[2]);
            let [r0, r1, r2] = self.r[0];
            let [s1, s2] = self.s[0];
            while nblocks > 0 {
                let m = load_blk44(&data[0..16], 1);
                h0 += m[0];
                h1 += m[1];
                h2 += m[2];
                let d0 = u128::from(h0) * u128::from(r0)
                    + u128::from(h1) * u128::from(s2)
                    + u128::from(h2) * u128::from(s1);
                let mut d1 = u128::from(h0) * u128::from(r1)
                    + u128::from(h1) * u128::from(r0)
                    + u128::from(h2) * u128::from(s2);
                let mut d2 = u128::from(h0) * u128::from(r2)
                    + u128::from(h1) * u128::from(r1)
                    + u128::from(h2) * u128::from(r0);
                let mut c = (d0 >> 44) as u64;
                h0 = (d0 as u64) & MASK44;
                d1 += u128::from(c);
                c = (d1 >> 44) as u64;
                h1 = (d1 as u64) & MASK44;
                d2 += u128::from(c);
                c = (d2 >> 42) as u64;
                h2 = (d2 as u64) & MASK42;
                h0 += c * 5;
                c = h0 >> 44;
                h0 &= MASK44;
                h1 += c;
                data = &data[16..];
                nblocks -= 1;
            }
            self.h = [h0, h1, h2];
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..].copy_from_slice(&data[..need]);
            let tmp = self.buf;
            self.process_blocks(&tmp, 4);
            data = &data[need..];
            self.buf_len = 0;
        }
        let chunks = data.len() / 64;
        if chunks > 0 {
            let bytes = chunks * 64;
            self.process_blocks(&data[..bytes], chunks * 4);
            data = &data[bytes..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(crate) fn pad16(&mut self, data_len: usize) {
        let rem = data_len & 15;
        if rem != 0 {
            static ZEROS: [u8; 16] = [0u8; 16];
            self.update(&ZEROS[..16 - rem]);
        }
    }

    pub(crate) fn flush_blocks(&mut self) {
        if self.buf_len >= 16 {
            let full = self.buf_len / 16;
            let tmp = self.buf;
            self.process_blocks(&tmp[..full * 16], full);
            let rem = self.buf_len - full * 16;
            if rem > 0 {
                self.buf.copy_within(full * 16..self.buf_len, 0);
            }
            self.buf_len = rem;
        }
    }

    #[must_use]
    pub(crate) fn finalize_aead(mut self, aad_len: u64, ct_len: u64) -> [u8; 16] {
        let mut lens = [0u8; 16];
        store_le64(&mut lens[0..8], aad_len);
        store_le64(&mut lens[8..16], ct_len);
        self.update(&lens);
        self.flush_blocks();

        if self.buf_len > 0 {
            let mut last = [0u8; 16];
            last[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            last[self.buf_len] = 1;
            let m = load_blk44(&last, 0);
            let tmp = [self.h[0] + m[0], self.h[1] + m[1], self.h[2] + m[2]];
            self.h = mul44(&tmp, &self.r[0]);
        }

        let (mut h0, mut h1, mut h2) = (self.h[0], self.h[1], self.h[2]);
        let mut c = h1 >> 44;
        h1 &= MASK44;
        h2 += c;
        c = h2 >> 42;
        h2 &= MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= MASK44;
        h1 += c;
        c = h1 >> 44;
        h1 &= MASK44;
        h2 += c;
        c = h2 >> 42;
        h2 &= MASK42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= MASK44;
        h1 += c;

        let mut g0 = h0 + 5;
        c = g0 >> 44;
        g0 &= MASK44;
        let mut g1 = h1 + c;
        c = g1 >> 44;
        g1 &= MASK44;
        let g2 = h2.wrapping_add(c).wrapping_sub(1u64 << 42);

        let mask = bit_to_mask_u64((g2 >> 63) ^ 1);
        h0 = select_u64(mask, g0, h0);
        h1 = select_u64(mask, g1, h1);
        h2 = select_u64(mask, g2, h2);

        let f0 = h0 | (h1 << 44);
        let f1 = (h1 >> 20) | (h2 << 24);
        let t0 = u128::from(f0) + u128::from(self.pad[0]);
        let t1 = f1.wrapping_add(self.pad[1]).wrapping_add((t0 >> 64) as u64);

        let mut tag = [0u8; 16];
        store_le64(&mut tag[0..8], t0 as u64);
        store_le64(&mut tag[8..16], t1);
        tag
    }
}
