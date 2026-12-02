use crate::types::error::Result;
use crate::types::marshal::{Decode, Encode, Reader};

/// Any algorithm identifier (`TPM_ALG_ID`).
#[doc(alias = "TPM_ALG_ID")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AlgorithmId(u16);

impl AlgorithmId {
    /// Wrap a raw `TPM_ALG_ID`.
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }
    /// Raw value.
    pub const fn value(self) -> u16 {
        self.0
    }
}

impl From<u16> for AlgorithmId {
    fn from(raw: u16) -> Self {
        Self(raw)
    }
}

impl Encode for AlgorithmId {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }
}
impl Decode for AlgorithmId {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(r.u16()?))
    }
}
