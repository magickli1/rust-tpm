use std::fmt;
use std::ops::Deref;

use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::sized_buffers::byte_fmt;

/// Digest of any supported hash (`TPM2B_DIGEST`).
#[doc(alias = "TPM2B_DIGEST")]
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Digest(Vec<u8>);

impl Digest {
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

    /// Digest from owned bytes (caller must match the active hash algorithm).
    ///
    /// # Panics
    /// Panics if `v.len()` is greater than [`Digest::MAX_SIZE`].
    /// Fallible callers use [`TryFrom`].
    pub fn from_vec(v: Vec<u8>) -> Digest {
        Self::try_from(v).unwrap_or_else(|_| panic!("TPM2B_DIGEST exceeds MAX_SIZE"))
    }
}

impl TryFrom<Vec<u8>> for Digest {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        if v.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_DIGEST too large"));
        }
        Ok(Self(v))
    }
}

impl TryFrom<&[u8]> for Digest {
    type Error = Error;
    fn try_from(v: &[u8]) -> Result<Self> {
        Self::try_from(v.to_vec())
    }
}

impl Deref for Digest {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for Digest {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::types::marshal::encode_tpm2b(&self.0, Self::MAX_SIZE, out);
    }
}

impl Decode for Digest {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.sized()?;
        if b.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_DIGEST exceeds maximum size"));
        }
        Ok(Self(b.to_vec()))
    }
}

impl_marshal!(Digest);

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "Digest", &self.0)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_hex(f, "Digest", &self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::marshal::Marshal;

    #[test]
    fn try_from_rejects_oversize_before_encode() {
        assert!(Digest::try_from(vec![0u8; Digest::MAX_SIZE + 1]).is_err());
        assert!(Digest::try_from(vec![0u8; usize::from(u16::MAX) + 1]).is_err());
        let full = Digest::try_from(vec![0x5A; Digest::MAX_SIZE]).unwrap();
        let wire = full.to_tpm_bytes();
        assert_eq!(
            usize::from(u16::from_be_bytes([wire[0], wire[1]])),
            Digest::MAX_SIZE
        );
    }

    #[test]
    #[should_panic(expected = "TPM2B_DIGEST exceeds MAX_SIZE")]
    fn from_vec_rejects_over_max() {
        let _ = Digest::from_vec(vec![0u8; Digest::MAX_SIZE + 1]);
    }
}
