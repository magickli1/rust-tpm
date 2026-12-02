use std::fmt;
use std::ops::Deref;

use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::sized_buffers::byte_fmt;

/// ECC coordinate or scalar (`TPM2B_ECC_PARAMETER`).
#[doc(alias = "TPM2B_ECC_PARAMETER")]
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct EccParameter(Vec<u8>);

impl EccParameter {
    /// Largest payload accepted by this crate (TPM implementations may be smaller).
    pub const MAX_SIZE: usize = 128;

    /// Payload bytes (without the size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Take the payload bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl TryFrom<Vec<u8>> for EccParameter {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        if v.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_ECC_PARAMETER too large"));
        }
        Ok(Self(v))
    }
}

impl TryFrom<&[u8]> for EccParameter {
    type Error = Error;
    fn try_from(v: &[u8]) -> Result<Self> {
        Self::try_from(v.to_vec())
    }
}

impl Deref for EccParameter {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for EccParameter {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for EccParameter {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::types::marshal::encode_tpm2b(&self.0, Self::MAX_SIZE, out);
    }
}

impl Decode for EccParameter {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.sized()?;
        if b.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_ECC_PARAMETER exceeds maximum size"));
        }
        Ok(Self(b.to_vec()))
    }
}

impl_marshal!(EccParameter);

impl fmt::Debug for EccParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "EccParameter", &self.0)
    }
}

impl fmt::Display for EccParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "EccParameter", &self.0)
    }
}
