use std::fmt;
use std::ops::Deref;

use zeroize::Zeroize;

use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::sized_buffers::byte_fmt;

/// Sealed data / unseal output (`TPM2B_SENSITIVE_DATA`).
///
/// Zeroized on drop. `Debug`/`Display` show hex under `debug_assertions` and redact in release builds.
#[doc(alias = "TPM2B_SENSITIVE_DATA")]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SensitiveData(Vec<u8>);

impl SensitiveData {
    /// Largest payload accepted by this crate (TPM implementations may be smaller).
    pub const MAX_SIZE: usize = 256;

    /// Payload bytes (without the size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SensitiveData {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl TryFrom<Vec<u8>> for SensitiveData {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        if v.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_SENSITIVE_DATA too large"));
        }
        Ok(Self(v))
    }
}

impl TryFrom<&[u8]> for SensitiveData {
    type Error = Error;
    fn try_from(v: &[u8]) -> Result<Self> {
        Self::try_from(v.to_vec())
    }
}

impl Deref for SensitiveData {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SensitiveData {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for SensitiveData {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::types::marshal::encode_tpm2b(&self.0, Self::MAX_SIZE, out);
    }
}

impl Decode for SensitiveData {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.sized()?;
        if b.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_SENSITIVE_DATA exceeds maximum size"));
        }
        Ok(Self(b.to_vec()))
    }
}

impl_marshal!(SensitiveData);

impl fmt::Debug for SensitiveData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_sensitive(f, "SensitiveData", &self.0)
    }
}

impl fmt::Display for SensitiveData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_sensitive(f, "SensitiveData", &self.0)
    }
}
