use crate::types::error::{Error, Result};
use crate::types::marshal::{Decode, Encode, Reader};

/// Arithmetic comparison for PolicyNV / PolicyCounterTimer (`TPM_EO`).
#[doc(alias = "TPM_EO")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ArithmeticOperation {
    /// A = B
    Eq = 0x0000,
    /// A ≠ B
    Neq = 0x0001,
    /// A > B signed
    SignedGt = 0x0002,
    /// A > B unsigned
    UnsignedGt = 0x0003,
    /// A < B signed
    SignedLt = 0x0004,
    /// A < B unsigned
    UnsignedLt = 0x0005,
    /// A ≥ B signed
    SignedGe = 0x0006,
    /// A ≥ B unsigned
    UnsignedGe = 0x0007,
    /// A ≤ B signed
    SignedLe = 0x0008,
    /// A ≤ B unsigned
    UnsignedLe = 0x0009,
    /// All bits SET in B are SET in A
    BitSet = 0x000A,
    /// All bits SET in B are CLEAR in A
    BitClear = 0x000B,
}

impl Encode for ArithmeticOperation {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u16).encode(out);
    }
}

impl Decode for ArithmeticOperation {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u16()? {
            0x0000 => Self::Eq,
            0x0001 => Self::Neq,
            0x0002 => Self::SignedGt,
            0x0003 => Self::UnsignedGt,
            0x0004 => Self::SignedLt,
            0x0005 => Self::UnsignedLt,
            0x0006 => Self::SignedGe,
            0x0007 => Self::UnsignedGe,
            0x0008 => Self::SignedLe,
            0x0009 => Self::UnsignedLe,
            0x000A => Self::BitSet,
            0x000B => Self::BitClear,
            _ => return Err(Error::invalid("unknown arithmetic operation")),
        })
    }
}
