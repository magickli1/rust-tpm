use std::fmt;
use std::ops::Deref;

use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::sized_buffers::byte_fmt;

/// Session nonce (`TPM2B_NONCE`).
#[doc(alias = "TPM2B_NONCE")]
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Nonce(Vec<u8>);

impl Nonce {
    /// Largest payload accepted by this crate (TPM implementations may be smaller).
    pub const MAX_SIZE: usize = 64;

    /// Payload bytes (without the size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Take the payload bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    /// Fresh random nonce of `len` bytes. `len` must be at most [`Nonce::MAX_SIZE`].
    pub fn random(len: usize) -> Result<Nonce> {
        if len > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_NONCE too large"));
        }
        let mut v = vec![0u8; len];
        getrandom::fill(&mut v).map_err(|_| Error::invalid("system RNG unavailable"))?;
        Ok(Nonce(v))
    }
}

impl TryFrom<Vec<u8>> for Nonce {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        if v.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_NONCE too large"));
        }
        Ok(Self(v))
    }
}

impl TryFrom<&[u8]> for Nonce {
    type Error = Error;
    fn try_from(v: &[u8]) -> Result<Self> {
        Self::try_from(v.to_vec())
    }
}

impl Deref for Nonce {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Nonce {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for Nonce {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::types::marshal::encode_tpm2b(&self.0, Self::MAX_SIZE, out);
    }
}

impl Decode for Nonce {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.sized()?;
        if b.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_NONCE exceeds maximum size"));
        }
        Ok(Self(b.to_vec()))
    }
}

impl_marshal!(Nonce);

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "Nonce", &self.0)
    }
}

impl fmt::Display for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "Nonce", &self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_rejects_over_max() {
        assert!(Nonce::random(Nonce::MAX_SIZE + 1).is_err());
        assert_eq!(Nonce::random(16).unwrap().len(), 16);
    }
}
