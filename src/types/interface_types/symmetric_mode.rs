use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::marshal::{Decode, Encode, Reader};

/// Block-cipher mode (`TPMI_ALG_SYM_MODE`).
#[doc(alias = "TPMI_ALG_SYM_MODE")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SymmetricMode {
    /// Counter mode.
    Ctr,
    /// Output feedback.
    Ofb,
    /// Cipher block chaining.
    Cbc,
    /// Cipher feedback.
    Cfb,
    /// Electronic codebook.
    Ecb,
    /// `TPM_ALG_NULL` (use the key's default mode).
    Null,
}

impl SymmetricMode {
    const fn id(self) -> u16 {
        match self {
            Self::Ctr => TPM_ALG_CTR,
            Self::Ofb => TPM_ALG_OFB,
            Self::Cbc => TPM_ALG_CBC,
            Self::Cfb => TPM_ALG_CFB,
            Self::Ecb => TPM_ALG_ECB,
            Self::Null => TPM_ALG_NULL,
        }
    }
}

impl Encode for SymmetricMode {
    fn encode(&self, out: &mut Vec<u8>) {
        self.id().encode(out);
    }
}
impl Decode for SymmetricMode {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u16()? {
            TPM_ALG_CTR => Self::Ctr,
            TPM_ALG_OFB => Self::Ofb,
            TPM_ALG_CBC => Self::Cbc,
            TPM_ALG_CFB => Self::Cfb,
            TPM_ALG_ECB => Self::Ecb,
            TPM_ALG_NULL => Self::Null,
            _ => return Err(Error::invalid("unknown symmetric mode")),
        })
    }
}
