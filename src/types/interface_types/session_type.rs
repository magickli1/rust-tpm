use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::marshal::{Decode, Encode, Reader};

/// `TPM_SE` session type.
#[doc(alias = "TPM_SE")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionType {
    /// HMAC session.
    Hmac = TPM_SE_HMAC,
    /// Policy session.
    Policy = TPM_SE_POLICY,
    /// Trial policy session (digest computation only).
    Trial = TPM_SE_TRIAL,
}

impl Encode for SessionType {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u8).encode(out);
    }
}

impl Decode for SessionType {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u8()? {
            TPM_SE_HMAC => Self::Hmac,
            TPM_SE_POLICY => Self::Policy,
            TPM_SE_TRIAL => Self::Trial,
            _ => return Err(Error::invalid("unknown session type")),
        })
    }
}
