//! Attached-component output (`TPMS_AC_OUTPUT`).

use crate::types::error::Result;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// One Attached-Component output entry (`TPMS_AC_OUTPUT`).
#[doc(alias = "TPMS_AC_OUTPUT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcOutput {
    /// `TPM_AT` tag.
    pub tag: u32,
    /// Value.
    pub data: u32,
}

impl Encode for AcOutput {
    fn encode(&self, out: &mut Vec<u8>) {
        self.tag.encode(out);
        self.data.encode(out);
    }
}

impl Decode for AcOutput {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            tag: r.u32()?,
            data: r.u32()?,
        })
    }
}

impl_marshal!(AcOutput);

impl std::fmt::Display for AcOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AcOutput {{ tag: {}, data: {} }}", self.tag, self.data)
    }
}
