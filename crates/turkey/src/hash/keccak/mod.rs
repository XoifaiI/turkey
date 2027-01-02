//! FIPS 202 SHA-3 and SHAKE streaming, one-shot, and multi-way sponges.

pub(crate) mod sample;

use core::fmt;

use crate::Error;
use crate::arch::{self, DitGuard, KeccakOps};
use crate::ct::{zeroize, zeroize_words};
use crate::{load_le64, store_le64};

pub const SHA3_256_BYTES: usize = 32;
pub const SHA3_512_BYTES: usize = 64;

pub const SHAKE128_RATE: usize = 168;
pub const SHAKE256_RATE: usize = 136;
pub const SHA3_256_RATE: usize = 136;
pub const SHA3_512_RATE: usize = 72;

pub(crate) const SHA3_DOMAIN_SEP: u8 = 0x06;
pub(crate) const SHAKE_DOMAIN_SEP: u8 = 0x1f;

struct Sponge {
    ops: &'static KeccakOps,
    state: [u64; 25],
    rate: usize,
    pos: usize,
    domain_sep: u8,
}

impl Drop for Sponge {
    fn drop(&mut self) {
        zeroize_words(&mut self.state);
        self.pos = 0;
    }
}

/// FIPS 202 SHA-3 sponge. Only [`Sha3_256`] and [`Sha3_512`] parameter sets are supported.
///
/// ```compile_fail
/// use turkey::keccak::Sha3;
/// let _ = Sha3::<104, 48>::digest(b"abc");
/// ```
///
/// ```compile_fail
/// use turkey::keccak::Sha3;
/// let _ = Sha3::<0, 32>::new();
/// ```
pub struct Sha3<const RATE: usize, const OUT: usize>(Sponge);

impl<const RATE: usize, const OUT: usize> fmt::Debug for Sha3<RATE, OUT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha3_{}([REDACTED])", OUT * 8)
    }
}

pub type Sha3_256 = Sha3<SHA3_256_RATE, SHA3_256_BYTES>;
pub type Sha3_512 = Sha3<SHA3_512_RATE, SHA3_512_BYTES>;

pub struct ShakeReader(Sponge);

impl fmt::Debug for ShakeReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShakeReader([REDACTED])")
    }
}

pub struct ShakeXof<'a>(&'a mut Sponge);

impl fmt::Debug for ShakeXof<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShakeXof([REDACTED])")
    }
}

impl Drop for ShakeXof<'_> {
    fn drop(&mut self) {
        zeroize_words(&mut self.0.state);
        self.0.pos = 0;
    }
}

/// FIPS 202 SHAKE XOF sponge. Only [`Shake128`] and [`Shake256`] rates are supported.
///
/// ```compile_fail
/// use turkey::keccak::Shake;
/// let mut out = [0u8; 32];
/// let _ = Shake::<64>::squeeze(b"abc", &mut out);
/// ```
///
/// ```compile_fail
/// use turkey::keccak::Shake;
/// let _ = Shake::<0>::new();
/// ```
pub struct Shake<const RATE: usize>(Sponge);

impl<const RATE: usize> fmt::Debug for Shake<RATE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bits = (200 - RATE) * 4;
        write!(f, "Shake{bits}([REDACTED])")
    }
}

pub type Shake128 = Shake<SHAKE128_RATE>;
pub type Shake256 = Shake<SHAKE256_RATE>;

type ShakeBatchFn<const LANES: usize> =
    fn(&KeccakOps, usize, &mut [&mut [u8]; LANES], [&[u8]; LANES]);

#[inline]
fn xor_bytes_into_state(state: &mut [u64; 25], offset: usize, src: &[u8]) {
    let mut pos = offset;
    let mut idx = 0usize;
    while idx < src.len() && (pos & 7) != 0 {
        state[pos >> 3] ^= u64::from(src[idx]) << ((pos & 7) * 8);
        pos += 1;
        idx += 1;
    }
    while idx + 8 <= src.len() {
        state[pos >> 3] ^= load_le64(&src[idx..]);
        pos += 8;
        idx += 8;
    }
    while idx < src.len() {
        state[pos >> 3] ^= u64::from(src[idx]) << ((pos & 7) * 8);
        pos += 1;
        idx += 1;
    }
}

#[inline]
fn copy_bytes_from_state(state: &[u64; 25], offset: usize, dst: &mut [u8]) {
    let mut pos = offset;
    let mut idx = 0usize;
    while idx < dst.len() && (pos & 7) != 0 {
        dst[idx] = (state[pos >> 3] >> ((pos & 7) * 8)) as u8;
        pos += 1;
        idx += 1;
    }
    while idx + 8 <= dst.len() {
        store_le64(&mut dst[idx..], state[pos >> 3]);
        pos += 8;
        idx += 8;
    }
    while idx < dst.len() {
        dst[idx] = (state[pos >> 3] >> ((pos & 7) * 8)) as u8;
        pos += 1;
        idx += 1;
    }
}

pub(crate) fn oneshot_with_ops(
    ops: &'static KeccakOps,
    rate: usize,
    domain_sep: u8,
    data: &[u8],
    out: &mut [u8],
) {
    if out.is_empty() {
        return;
    }
    if let Some(fast) = ops.sponge_oneshot {
        fast(rate, domain_sep, out, data);
        return;
    }
    let mut sp = Sponge {
        ops,
        state: [0u64; 25],
        rate,
        pos: 0,
        domain_sep,
    };
    sp.absorb(data);
    sp.pad_and_permute();
    sp.squeeze_into(out);
}

fn sponge_oneshot(rate: usize, domain_sep: u8, data: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let ops = arch::keccak_ops().ok_or_else(|| {
        zeroize(out);
        Error::UnsupportedCpu
    })?;
    if out.is_empty() {
        return Ok(());
    }
    let _dit = DitGuard::enter();
    oneshot_with_ops(ops, rate, domain_sep, data, out);
    Ok(())
}

fn run_shake_batch<const LANES: usize>(
    rate: usize,
    ins: [&[u8]; LANES],
    outs: &mut [&mut [u8]; LANES],
    run: ShakeBatchFn<LANES>,
) -> Result<(), Error> {
    let in_len = ins[0].len();
    let out_len = outs[0].len();
    let equal =
        ins[1..].iter().all(|s| s.len() == in_len) && outs[1..].iter().all(|s| s.len() == out_len);
    if !equal {
        for o in outs.iter_mut() {
            zeroize(o);
        }
        return Err(Error::InvalidInput);
    }
    let Some(ops) = arch::keccak_ops() else {
        for o in outs.iter_mut() {
            zeroize(o);
        }
        return Err(Error::UnsupportedCpu);
    };
    if out_len == 0 {
        return Ok(());
    }
    let _dit = DitGuard::enter();
    run(ops, rate, outs, ins);
    Ok(())
}

impl Sponge {
    fn new(rate: usize, domain_sep: u8) -> Result<Self, Error> {
        let ops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
        Ok(Self {
            ops,
            state: [0u64; 25],
            rate,
            pos: 0,
            domain_sep,
        })
    }

    fn absorb(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.pos > 0 {
            let take = (self.rate - self.pos).min(data.len());
            xor_bytes_into_state(&mut self.state, self.pos, &data[..take]);
            self.pos += take;
            data = &data[take..];
            if self.pos == self.rate {
                (self.ops.permute_1way)(&mut self.state);
                self.pos = 0;
            }
        }
        let full_blocks = match self.rate {
            SHAKE128_RATE => data.len() / SHAKE128_RATE,
            SHA3_256_RATE => data.len() / SHA3_256_RATE,
            SHA3_512_RATE => data.len() / SHA3_512_RATE,
            _ => unreachable!("invariant: validated Keccak rate"),
        };
        if full_blocks > 0 {
            let full_bytes = full_blocks * self.rate;
            if let Some(absorb_fn) = self.ops.absorb_blocks {
                absorb_fn(&mut self.state, self.rate, &data[..full_bytes], full_blocks);
            } else {
                let mut off = 0usize;
                while off < full_bytes {
                    xor_bytes_into_state(&mut self.state, 0, &data[off..off + self.rate]);
                    (self.ops.permute_1way)(&mut self.state);
                    off += self.rate;
                }
            }
            data = &data[full_bytes..];
        }
        if !data.is_empty() {
            xor_bytes_into_state(&mut self.state, 0, data);
            self.pos = data.len();
        }
    }

    fn pad_and_permute(&mut self) {
        self.state[self.pos >> 3] ^= u64::from(self.domain_sep) << ((self.pos & 7) * 8);
        let last = self.rate - 1;
        self.state[last >> 3] ^= 0x80u64 << ((last & 7) * 8);
        (self.ops.permute_1way)(&mut self.state);
        self.pos = 0;
    }

    fn squeeze_into(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == self.rate {
                (self.ops.permute_1way)(&mut self.state);
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(out.len());
            copy_bytes_from_state(&self.state, self.pos, &mut out[..take]);
            self.pos += take;
            out = &mut out[take..];
        }
    }
}

impl<const RATE: usize, const OUT: usize> Sha3<RATE, OUT> {
    const VALID: () = assert!(
        (RATE == SHA3_256_RATE && OUT == SHA3_256_BYTES)
            || (RATE == SHA3_512_RATE && OUT == SHA3_512_BYTES),
        "unsupported Sha3 parameters: use Sha3_256 or Sha3_512",
    );

    pub fn new() -> Result<Self, Error> {
        let () = Self::VALID;
        Ok(Self(Sponge::new(RATE, SHA3_DOMAIN_SEP)?))
    }

    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let _dit = DitGuard::enter();
        self.0.absorb(data);
    }

    pub fn update_slices(&mut self, slices: &[&[u8]]) {
        if slices.iter().all(|s| s.is_empty()) {
            return;
        }
        let _dit = DitGuard::enter();
        for s in slices {
            self.0.absorb(s);
        }
    }

    /// Finalizes and wipes `self` in place without moving sponge state on the stack.
    pub fn finalize_in_place(&mut self, out: &mut [u8; OUT]) {
        let _dit = DitGuard::enter();
        self.0.pad_and_permute();
        self.0.squeeze_into(out);
        zeroize_words(&mut self.0.state);
        self.0.pos = 0;
    }

    #[inline(always)]
    #[must_use]
    pub fn finalize(mut self) -> [u8; OUT] {
        let mut out = [0u8; OUT];
        self.finalize_in_place(&mut out);
        out
    }

    pub(crate) fn digest_into(data: &[u8], out: &mut [u8; OUT]) -> Result<(), Error> {
        let () = Self::VALID;
        sponge_oneshot(RATE, SHA3_DOMAIN_SEP, data, out)
    }

    pub fn digest(data: &[u8]) -> Result<[u8; OUT], Error> {
        let () = Self::VALID;
        let mut out = [0u8; OUT];
        Self::digest_into(data, &mut out)?;
        Ok(out)
    }
}

impl ShakeReader {
    pub fn read(&mut self, out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        let _dit = DitGuard::enter();
        self.0.squeeze_into(out);
    }
}

impl ShakeXof<'_> {
    pub fn read(&mut self, out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        let _dit = DitGuard::enter();
        self.0.squeeze_into(out);
    }
}

impl<const RATE: usize> Shake<RATE> {
    const VALID: () = assert!(
        RATE == SHAKE128_RATE || RATE == SHAKE256_RATE,
        "unsupported Shake rate: use Shake128 or Shake256",
    );

    pub fn new() -> Result<Self, Error> {
        let () = Self::VALID;
        Ok(Self(Sponge::new(RATE, SHAKE_DOMAIN_SEP)?))
    }

    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let _dit = DitGuard::enter();
        self.0.absorb(data);
    }

    pub fn update_slices(&mut self, slices: &[&[u8]]) {
        if slices.iter().all(|s| s.is_empty()) {
            return;
        }
        let _dit = DitGuard::enter();
        for s in slices {
            self.0.absorb(s);
        }
    }

    /// Finalizes, squeezes into `out`, and wipes `self` in place without moving sponge state on the stack.
    pub fn finalize_in_place(&mut self, out: &mut [u8]) {
        let _dit = DitGuard::enter();
        self.0.pad_and_permute();
        self.0.squeeze_into(out);
        zeroize_words(&mut self.0.state);
        self.0.pos = 0;
    }

    /// Finalizes in place for incremental XOF reads without moving sponge state on the stack.
    /// Dropping the returned reader wipes and resets `self`.
    #[must_use]
    pub fn finalize_xof_in_place(&mut self) -> ShakeXof<'_> {
        let _dit = DitGuard::enter();
        self.0.pad_and_permute();
        ShakeXof(&mut self.0)
    }

    #[inline(always)]
    #[must_use]
    pub fn finalize_xof(mut self) -> ShakeReader {
        let _dit = DitGuard::enter();
        self.0.pad_and_permute();
        ShakeReader(self.0)
    }

    pub fn squeeze(data: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let () = Self::VALID;
        sponge_oneshot(RATE, SHAKE_DOMAIN_SEP, data, out)
    }

    /// All 4 inputs must share one length and all 4 outputs must share one length; zeroizes `outs` on error.
    pub fn x4(ins: [&[u8]; 4], outs: &mut [&mut [u8]; 4]) -> Result<(), Error> {
        let () = Self::VALID;
        run_shake_batch(RATE, ins, outs, |ops, rate, outs, ins| {
            (ops.shake_x4)(rate, outs, ins);
        })
    }

    /// All 8 inputs must share one length and all 8 outputs must share one length; zeroizes `outs` on error.
    pub fn x8(ins: [&[u8]; 8], outs: &mut [&mut [u8]; 8]) -> Result<(), Error> {
        let () = Self::VALID;
        run_shake_batch(RATE, ins, outs, |ops, rate, outs, ins| {
            (ops.shake_x8)(rate, outs, ins);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_BASELINE_MASK, TEST_TIER_MASKS, set_cap_mask};

    #[test]
    fn fips202_kats_and_streaming() {
        let _guard = CapMaskGuard::new();

        let exp256 = [
            0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61,
            0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa, 0x82, 0xd8, 0x0a, 0x4b,
            0x80, 0xf8, 0x43, 0x4a,
        ];
        assert_eq!(Sha3_256::digest(b"").unwrap(), exp256);

        let d512 = Sha3_512::digest(b"").unwrap();
        assert_eq!(
            &d512[..8],
            &[0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5]
        );

        let mut s128 = [0u8; 32];
        Shake128::squeeze(b"", &mut s128).unwrap();
        assert_eq!(
            &s128[..8],
            &[0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d]
        );

        let mut s256 = [0u8; 32];
        Shake256::squeeze(b"", &mut s256).unwrap();
        assert_eq!(
            &s256[..8],
            &[0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13]
        );

        let msg = [0xab_u8; 400];
        let mut one = [0u8; 505];
        Shake128::squeeze(&msg, &mut one).unwrap();

        let mut sh = Shake128::new().unwrap();
        sh.update(&msg[..13]);
        sh.update(&msg[13..200]);
        sh.update(&msg[200..]);
        let mut reader = sh.finalize_xof();
        let mut stream = [0u8; 505];
        reader.read(&mut stream[..17]);
        reader.read(&mut stream[17..350]);
        reader.read(&mut stream[350..]);
        assert_eq!(stream, one);
    }

    #[test]
    fn keccak_cross_tier_and_x4_x8() {
        let _guard = CapMaskGuard::new();
        let ins: [[u8; 200]; 8] =
            core::array::from_fn(|k| core::array::from_fn(|i| ((k * 37 + i * 11) & 0xff) as u8));
        let in_refs: [&[u8]; 8] = core::array::from_fn(|k| ins[k].as_slice());

        let _ = set_cap_mask(TEST_BASELINE_MASK);
        let mut ref_out = [[0u8; 509]; 8];
        for k in 0..8 {
            Shake128::squeeze(in_refs[k], &mut ref_out[k]).unwrap();
        }

        for &mask in TEST_TIER_MASKS {
            let _ = set_cap_mask(mask);
            for k in 0..8 {
                let mut o = [0u8; 509];
                Shake128::squeeze(in_refs[k], &mut o).unwrap();
                assert_eq!(o, ref_out[k]);
            }

            let mut o4 = [[0u8; 509]; 4];
            let [a, b, c, d] = &mut o4;
            Shake128::x4(
                [in_refs[0], in_refs[1], in_refs[2], in_refs[3]],
                &mut [
                    a.as_mut_slice(),
                    b.as_mut_slice(),
                    c.as_mut_slice(),
                    d.as_mut_slice(),
                ],
            )
            .unwrap();
            for k in 0..4 {
                assert_eq!(o4[k], ref_out[k]);
            }

            let mut o8 = [[0u8; 509]; 8];
            let [a, b, c, d, e, f, g, h] = &mut o8;
            Shake128::x8(
                in_refs,
                &mut [
                    a.as_mut_slice(),
                    b.as_mut_slice(),
                    c.as_mut_slice(),
                    d.as_mut_slice(),
                    e.as_mut_slice(),
                    f.as_mut_slice(),
                    g.as_mut_slice(),
                    h.as_mut_slice(),
                ],
            )
            .unwrap();
            for k in 0..8 {
                assert_eq!(o8[k], ref_out[k]);
            }
        }
        let _ = set_cap_mask(u64::MAX);
    }
}
