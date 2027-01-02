use crate::ct::zeroize;
use crate::error::Error;

fn sum_len_values(lens: impl IntoIterator<Item = usize>) -> Result<u64, Error> {
    let mut total = 0u64;
    for len in lens {
        let len_u64 = u64::try_from(len).map_err(|_| Error::InvalidInput)?;
        total = total.checked_add(len_u64).ok_or(Error::InvalidInput)?;
    }
    Ok(total)
}

pub(crate) fn sum_lens(slices: &[&[u8]]) -> Result<u64, Error> {
    sum_len_values(slices.iter().map(|s| s.len()))
}

pub(crate) fn sum_mut_lens(slices: &[&mut [u8]]) -> Result<u64, Error> {
    sum_len_values(slices.iter().map(|s| s.len()))
}

pub(crate) fn zeroize_slices(slices: &mut [&mut [u8]]) {
    for s in slices.iter_mut() {
        zeroize(s);
    }
}

pub(crate) struct SliceReader<'a> {
    slices: &'a [&'a [u8]],
    idx: usize,
    off: usize,
}

impl<'a> SliceReader<'a> {
    #[inline]
    #[must_use]
    pub(crate) fn new(slices: &'a [&'a [u8]]) -> Self {
        Self {
            slices,
            idx: 0,
            off: 0,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn peek(&mut self) -> &'a [u8] {
        while self.idx < self.slices.len() && self.off == self.slices[self.idx].len() {
            self.idx += 1;
            self.off = 0;
        }
        if self.idx < self.slices.len() {
            &self.slices[self.idx][self.off..]
        } else {
            &[]
        }
    }

    #[inline]
    pub(crate) fn consume(&mut self, n: usize) {
        debug_assert!(
            n == 0 || (self.idx < self.slices.len() && n <= self.slices[self.idx].len() - self.off)
        );
        self.off += n;
    }

    pub(crate) fn read_exact(&mut self, mut dst: &mut [u8]) {
        while !dst.is_empty() {
            let chunk = self.peek();
            assert!(!chunk.is_empty(), "invariant: SliceReader exhausted");
            let take = chunk.len().min(dst.len());
            dst[..take].copy_from_slice(&chunk[..take]);
            self.off += take;
            dst = &mut dst[take..];
        }
    }
}

pub(crate) struct SliceWriter<'a, 'b> {
    slices: &'a mut [&'b mut [u8]],
    idx: usize,
    off: usize,
}

impl<'a, 'b> SliceWriter<'a, 'b> {
    #[inline]
    #[must_use]
    pub(crate) fn new(slices: &'a mut [&'b mut [u8]]) -> Self {
        Self {
            slices,
            idx: 0,
            off: 0,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn peek_mut(&mut self) -> &mut [u8] {
        while self.idx < self.slices.len() && self.off == self.slices[self.idx].len() {
            self.idx += 1;
            self.off = 0;
        }
        if self.idx < self.slices.len() {
            &mut self.slices[self.idx][self.off..]
        } else {
            &mut []
        }
    }

    #[inline]
    pub(crate) fn consume(&mut self, n: usize) {
        debug_assert!(
            n == 0 || (self.idx < self.slices.len() && n <= self.slices[self.idx].len() - self.off)
        );
        self.off += n;
    }

    pub(crate) fn write_all(&mut self, mut src: &[u8]) {
        while !src.is_empty() {
            let avail = {
                let chunk = self.peek_mut();
                assert!(!chunk.is_empty(), "invariant: SliceWriter exhausted");
                let take = chunk.len().min(src.len());
                chunk[..take].copy_from_slice(&src[..take]);
                take
            };
            self.off += avail;
            src = &src[avail..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sum_lens_empty_fragmented_and_overflow() {
        assert_eq!(sum_lens(&[]), Ok(0));
        assert_eq!(sum_lens(&[b"", b"ab", b"", b"cde", b""]), Ok(5));

        let mut a = [1u8; 3];
        let mut b = [2u8; 4];
        assert_eq!(sum_mut_lens(&[]), Ok(0));
        assert_eq!(sum_mut_lens(&[&mut a[..], &mut [][..], &mut b[..]]), Ok(7));

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(sum_len_values([usize::MAX, 1]), Err(Error::InvalidInput));
            assert_eq!(
                sum_len_values([usize::MAX / 2, usize::MAX / 2, 2]),
                Err(Error::InvalidInput)
            );
        }
    }

    #[test]
    fn zeroize_slices_wipes_all_segments() {
        let mut a = [0xaa; 5];
        let mut b = [0xbb; 9];
        zeroize_slices(&mut [&mut [][..], &mut a[..], &mut [][..], &mut b[..]]);
        assert_eq!(a, [0u8; 5]);
        assert_eq!(b, [0u8; 9]);
    }

    #[test]
    fn slice_reader_and_writer_across_empty_and_fragmented_segments() {
        let parts: [&[u8]; 6] = [b"", b"ab", b"", b"c", b"defg", b""];
        let mut reader = SliceReader::new(&parts);
        assert_eq!(reader.peek(), b"ab");
        reader.consume(1);
        assert_eq!(reader.peek(), b"b");
        let mut out = [0u8; 6];
        reader.read_exact(&mut out);
        assert_eq!(&out, b"bcdefg");
        assert_eq!(reader.peek(), b"");

        let mut w0 = [0u8; 2];
        let mut w1 = [0u8; 1];
        let mut w2 = [0u8; 4];
        {
            let mut dsts: [&mut [u8]; 6] = [&mut [], &mut w0, &mut [], &mut w1, &mut w2, &mut []];
            let mut writer = SliceWriter::new(&mut dsts);
            assert_eq!(writer.peek_mut().len(), 2);
            writer.peek_mut()[0] = b'A';
            writer.consume(1);
            writer.write_all(b"BCDEFG");
            assert!(writer.peek_mut().is_empty());
        }
        assert_eq!(&w0, b"AB");
        assert_eq!(&w1, b"C");
        assert_eq!(&w2, b"DEFG");
    }

    #[test]
    #[should_panic(expected = "SliceReader exhausted")]
    fn slice_reader_panics_on_overread() {
        let parts: [&[u8]; 1] = [b"ab"];
        let mut reader = SliceReader::new(&parts);
        let mut out = [0u8; 3];
        reader.read_exact(&mut out);
    }

    #[test]
    #[should_panic(expected = "SliceWriter exhausted")]
    fn slice_writer_panics_on_overwrite() {
        let mut w = [0u8; 2];
        let mut dsts: [&mut [u8]; 1] = [&mut w];
        let mut writer = SliceWriter::new(&mut dsts);
        writer.write_all(b"abc");
    }
}
