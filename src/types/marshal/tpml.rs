//! `TPML_*` `UINT32`-counted list encode/decode helpers.

use crate::types::error::{Error, Result};

use super::{Decode, Encode, Reader};

/// Append a `UINT32`-counted list (`TPML_*`).
///
/// # Panics
/// Panics if `items.len()` does not fit in `u32`, instead of writing a clamped count.
pub fn encode_list<T: Encode>(items: &[T], out: &mut Vec<u8>) {
    let Ok(count) = u32::try_from(items.len()) else {
        panic!("TPML count {} exceeds UINT32", items.len());
    };
    count.encode(out);
    for i in items {
        i.encode(out);
    }
}

/// Read a `UINT32`-counted list with at most `max` entries.
pub fn decode_list<T: Decode>(r: &mut Reader<'_>, max: usize) -> Result<Vec<T>> {
    let count = r.u32()? as usize;
    if count > max {
        return Err(Error::invalid("list count exceeds maximum"));
    }
    let mut v = Vec::with_capacity(count);
    for _ in 0..count {
        v.push(T::decode(r)?);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_round_trip_and_max() {
        let mut out = Vec::new();
        encode_list(&[1u16, 2], &mut out);
        assert_eq!(out, [0, 0, 0, 2, 0, 1, 0, 2]);
        assert_eq!(
            decode_list::<u16>(&mut Reader::new(&out), 2).unwrap(),
            vec![1, 2]
        );
        assert!(decode_list::<u16>(&mut Reader::new(&out), 1).is_err());
    }
}
