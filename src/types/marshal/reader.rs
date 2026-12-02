//! Cursor and sealed encode/decode traits for TPM wire form.

pub(crate) mod sealed {
    use crate::types::error::{Error, Result};

    /// Cursor over received bytes; every read is bounds-checked.
    pub struct Reader<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> Reader<'a> {
        /// Start reading `buf` from the beginning.
        pub fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }

        /// Bytes left.
        pub fn remaining(&self) -> usize {
            self.buf.len() - self.pos
        }

        /// Current offset.
        pub fn position(&self) -> usize {
            self.pos
        }

        /// Bytes between `start` and the current offset.
        ///
        /// # Panics
        ///
        /// Panics if `start` is past the current read position (programmer misuse).
        pub fn since(&self, start: usize) -> &'a [u8] {
            assert!(
                start <= self.pos,
                "Reader::since: start ({start}) > position ({})",
                self.pos
            );
            &self.buf[start..self.pos]
        }

        /// Take `n` raw bytes.
        pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
            if self.remaining() < n {
                return Err(Error::invalid("structure truncated"));
            }
            let out = &self.buf[self.pos..self.pos + n];
            self.pos += n;
            Ok(out)
        }

        /// Take all remaining bytes.
        pub fn rest(&mut self) -> &'a [u8] {
            let out = &self.buf[self.pos..];
            self.pos = self.buf.len();
            out
        }

        /// Big-endian `u8`.
        pub fn u8(&mut self) -> Result<u8> {
            Ok(self.bytes(1)?[0])
        }

        /// Big-endian `u16`.
        pub fn u16(&mut self) -> Result<u16> {
            let b = self.bytes(2)?;
            Ok(u16::from_be_bytes([b[0], b[1]]))
        }

        /// Big-endian `u32`.
        pub fn u32(&mut self) -> Result<u32> {
            let b = self.bytes(4)?;
            Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }

        /// Big-endian `u64`.
        pub fn u64(&mut self) -> Result<u64> {
            let b = self.bytes(8)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(b);
            Ok(u64::from_be_bytes(a))
        }

        /// `UINT16` size followed by that many bytes.
        pub fn sized(&mut self) -> Result<&'a [u8]> {
            let n = usize::from(self.u16()?);
            self.bytes(n)
        }

        /// Fail if bytes remain.
        pub fn finish(&self) -> Result<()> {
            if self.remaining() != 0 {
                return Err(Error::invalid("trailing bytes after structure"));
            }
            Ok(())
        }
    }

    /// Append the TPM wire form.
    pub trait Encode {
        /// Append `self` to `out`.
        fn encode(&self, out: &mut Vec<u8>);
    }

    /// Strictly parse the TPM wire form.
    pub trait Decode: Sized {
        /// Read one value from `r`.
        fn decode(r: &mut Reader<'_>) -> Result<Self>;
    }
}

pub use sealed::{Decode, Encode, Reader};

#[cfg(test)]
mod tests {
    use super::Reader;

    #[test]
    fn reader_bounds() {
        let mut r = Reader::new(&[0, 1, 0, 0, 0, 2, 9]);
        assert_eq!(r.u16().unwrap(), 1);
        assert_eq!(r.u32().unwrap(), 2);
        assert_eq!(r.position(), 6);
        assert!(r.finish().is_err());
        assert_eq!(r.u8().unwrap(), 9);
        assert!(r.u8().is_err());
        assert!(r.u64().is_err());
        r.finish().unwrap();
        let mut r = Reader::new(&[0, 2, 0xAA, 0xBB, 1]);
        assert_eq!(r.sized().unwrap(), &[0xAA, 0xBB]);
        assert_eq!(r.since(0).len(), 4);
        assert_eq!(r.rest(), &[1]);
        assert_eq!(r.remaining(), 0);
    }
}
