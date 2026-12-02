use std::fmt;
use std::ops::Deref;

use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::sized_buffers::byte_fmt;

/// Symmetric IV (`TPM2B_IV`).
#[doc(alias = "TPM2B_IV")]
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Iv(Vec<u8>);

impl Iv {
    /// Largest payload accepted by this crate (TPM implementations may be smaller).
    pub const MAX_SIZE: usize = 16;

    /// Payload bytes (without the size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Take the payload bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl TryFrom<Vec<u8>> for Iv {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        if v.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_IV too large"));
        }
        Ok(Self(v))
    }
}

impl TryFrom<&[u8]> for Iv {
    type Error = Error;
    fn try_from(v: &[u8]) -> Result<Self> {
        Self::try_from(v.to_vec())
    }
}

impl Deref for Iv {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Iv {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for Iv {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::types::marshal::encode_tpm2b(&self.0, Self::MAX_SIZE, out);
    }
}

impl Decode for Iv {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.sized()?;
        if b.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_IV exceeds maximum size"));
        }
        Ok(Self(b.to_vec()))
    }
}

impl_marshal!(Iv);

impl fmt::Debug for Iv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "Iv", &self.0)
    }
}

impl fmt::Display for Iv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "Iv", &self.0)
    }
}
