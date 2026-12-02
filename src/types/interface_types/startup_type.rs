use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::marshal::{Decode, Encode, Reader};

/// `TPM_SU` startup / shutdown type.
#[doc(alias = "TPM_SU")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum StartupType {
    /// Initialize or shut down without resuming saved state.
    Clear = TPM_SU_CLEAR,
    /// Save or resume TPM state.
    State = TPM_SU_STATE,
}

impl Encode for StartupType {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u16).encode(out);
    }
}

impl Decode for StartupType {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u16()? {
            TPM_SU_CLEAR => Self::Clear,
            TPM_SU_STATE => Self::State,
            _ => return Err(Error::invalid("unknown startup type")),
        })
    }
}
