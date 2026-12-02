//! TPM2B-style `UINT16` size-prefixed encode/decode helpers.

use crate::types::error::{Error, Result};

use super::{Decode, Encode, Reader};

/// Append `buf` as a TPM2B body: `UINT16` length, then the bytes.
///
/// `max` is the type's `MAX_SIZE`. `TryFrom` and `Decode` reject longer
/// buffers first; this still refuses to emit a truncated length.
///
/// # Panics
/// Panics if `max` does not fit in `u16` or `buf.len()` is greater than `max`.
pub(crate) fn encode_tpm2b(buf: &[u8], max: usize, out: &mut Vec<u8>) {
    if max > usize::from(u16::MAX) || buf.len() > max {
        panic!(
            "TPM2B length {} exceeds MAX_SIZE {max} (UINT16 limit {})",
            buf.len(),
            u16::MAX
        );
    }
    // INVARIANT: buf.len() <= max <= u16::MAX, so the conversion cannot truncate.
    let len = u16::try_from(buf.len()).unwrap();
    len.encode(out);
    out.extend_from_slice(buf);
}

/// Append `v` in its TPM2B (`UINT16`-size-prefixed) form.
///
/// # Panics
/// Panics if the encoded body does not fit in `u16`. The output is restored
/// to its previous length before the panic, so a truncated size is not left behind.
pub fn encode_sized<T: Encode + ?Sized>(v: &T, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    v.encode(out);
    let len = out.len() - start - 2;
    let Ok(n) = u16::try_from(len) else {
        out.truncate(start);
        panic!("TPM2B size {len} exceeds UINT16");
    };
    out[start..start + 2].copy_from_slice(&n.to_be_bytes());
}

/// Read a TPM2B-wrapped `T`, requiring the inner structure to fill the size exactly.
pub fn decode_sized<T: Decode>(r: &mut Reader<'_>) -> Result<T> {
    let body = r.sized()?;
    if body.is_empty() {
        return Err(Error::invalid("empty sized structure"));
    }
    let mut inner = Reader::new(body);
    let v = T::decode(&mut inner)?;
    inner.finish()?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sized_round_trip_and_errors() {
        let mut out = Vec::new();
        encode_sized(&0xAABBu16, &mut out);
        assert_eq!(out, [0, 2, 0xAA, 0xBB]);
        let mut r = Reader::new(&out);
        assert_eq!(decode_sized::<u16>(&mut r).unwrap(), 0xAABB);
        assert!(decode_sized::<u16>(&mut Reader::new(&[0, 0])).is_err());
        assert!(decode_sized::<u8>(&mut Reader::new(&[0, 2, 1, 2])).is_err());
    }

    struct OversizeBody;

    impl Encode for OversizeBody {
        fn encode(&self, out: &mut Vec<u8>) {
            out.resize(out.len() + usize::from(u16::MAX) + 1, 0xAB);
        }
    }

    #[test]
    fn encode_sized_does_not_clamp_over_u16() {
        let mut out = vec![0x11];
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            encode_sized(&OversizeBody, &mut out);
        }));
        assert!(panicked.is_err());
        assert_eq!(out, vec![0x11]);
    }
}
