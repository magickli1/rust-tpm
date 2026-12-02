//! Integer and scalar `Encode` / `Decode` implementations.

use crate::types::error::{Error, Result};

use super::{Decode, Encode, Reader};

impl Encode for u8 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }
}
impl Decode for u8 {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.u8()
    }
}
impl Encode for u16 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_be_bytes());
    }
}
impl Decode for u16 {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.u16()
    }
}
impl Encode for u32 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_be_bytes());
    }
}
impl Decode for u32 {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.u32()
    }
}
impl Encode for u64 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_be_bytes());
    }
}
impl Decode for u64 {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        r.u64()
    }
}
impl Encode for i8 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_be_bytes());
    }
}
impl Decode for i8 {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(i8::from_be_bytes([r.u8()?]))
    }
}
impl Encode for i16 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_be_bytes());
    }
}
impl Decode for i16 {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.bytes(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }
}
impl Encode for i32 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_be_bytes());
    }
}
impl Decode for i32 {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(i32::from_be_bytes(r.u32()?.to_be_bytes()))
    }
}
impl Encode for i64 {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_be_bytes());
    }
}
impl Decode for i64 {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(i64::from_be_bytes(r.u64()?.to_be_bytes()))
    }
}
/// Raw bytes, appended as-is (pre-marshaled lists).
impl Encode for [u8] {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}
/// `TPMI_YES_NO`.
impl Encode for bool {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(u8::from(*self));
    }
}
impl Decode for bool {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        match r.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::invalid("TPMI_YES_NO out of range")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_round_trip() {
        let mut out = Vec::new();
        7u8.encode(&mut out);
        0x0102u16.encode(&mut out);
        0x0304_0506u32.encode(&mut out);
        0x0708_090A_0B0C_0D0Eu64.encode(&mut out);
        true.encode(&mut out);
        (-1i8).encode(&mut out);
        let mut r = Reader::new(&out);
        assert_eq!(u8::decode(&mut r).unwrap(), 7);
        assert_eq!(u16::decode(&mut r).unwrap(), 0x0102);
        assert_eq!(u32::decode(&mut r).unwrap(), 0x0304_0506);
        assert_eq!(u64::decode(&mut r).unwrap(), 0x0708_090A_0B0C_0D0E);
        assert!(bool::decode(&mut r).unwrap());
        assert!(bool::decode(&mut r).is_err());
    }
}
