use std::fmt;
use std::ops::Deref;

use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::sized_buffers::byte_fmt;

/// NV read / write payload (`TPM2B_MAX_NV_BUFFER`).
#[doc(alias = "TPM2B_MAX_NV_BUFFER")]
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct MaxNvBuffer(Vec<u8>);

impl MaxNvBuffer {
    /// Largest payload accepted by this crate (TPM implementations may be smaller).
    pub const MAX_SIZE: usize = 2048;

    /// Payload bytes (without the size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Take the payload bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl TryFrom<Vec<u8>> for MaxNvBuffer {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        if v.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_MAX_NV_BUFFER too large"));
        }
        Ok(Self(v))
    }
}

impl TryFrom<&[u8]> for MaxNvBuffer {
    type Error = Error;
    fn try_from(v: &[u8]) -> Result<Self> {
        Self::try_from(v.to_vec())
    }
}

impl Deref for MaxNvBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for MaxNvBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for MaxNvBuffer {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::types::marshal::encode_tpm2b(&self.0, Self::MAX_SIZE, out);
    }
}

impl Decode for MaxNvBuffer {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.sized()?;
        if b.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_MAX_NV_BUFFER exceeds maximum size"));
        }
        Ok(Self(b.to_vec()))
    }
}

impl_marshal!(MaxNvBuffer);

impl fmt::Debug for MaxNvBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "MaxNvBuffer", &self.0)
    }
}

impl fmt::Display for MaxNvBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "MaxNvBuffer", &self.0)
    }
}
