//! ECC point (`TPMS_ECC_POINT` / `TPM2B_ECC_POINT`).

use crate::types::algorithm::ecc::EccParameter;
use crate::types::error::Result;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// ECC point (`TPMS_ECC_POINT`; `TPM2B_ECC_POINT` when sized).
#[doc(alias = "TPMS_ECC_POINT")]
#[doc(alias = "TPM2B_ECC_POINT")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EccPoint {
    /// X coordinate.
    pub x: EccParameter,
    /// Y coordinate.
    pub y: EccParameter,
}

impl Encode for EccPoint {
    fn encode(&self, out: &mut Vec<u8>) {
        self.x.encode(out);
        self.y.encode(out);
    }
}

impl Decode for EccPoint {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            x: EccParameter::decode(r)?,
            y: EccParameter::decode(r)?,
        })
    }
}

impl_marshal!(EccPoint);
