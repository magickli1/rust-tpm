use std::fmt;
use std::ops::Deref;

use zeroize::Zeroize;

use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::sized_buffers::byte_fmt;

/// External sensitive area: marshaled `TPMT_SENSITIVE` (`TPM2B_SENSITIVE`).
///
/// Zeroized on drop. `Debug`/`Display` show hex under `debug_assertions` and redact in release builds.
#[doc(alias = "TPM2B_SENSITIVE")]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Sensitive(Vec<u8>);

impl Sensitive {
    /// Largest payload accepted by this crate (TPM implementations may be smaller).
    pub const MAX_SIZE: usize = 2048;

    /// Payload bytes (without the size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Sensitive {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl TryFrom<Vec<u8>> for Sensitive {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        if v.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_SENSITIVE too large"));
        }
        Ok(Self(v))
    }
}

impl TryFrom<&[u8]> for Sensitive {
    type Error = Error;
    fn try_from(v: &[u8]) -> Result<Self> {
        Self::try_from(v.to_vec())
    }
}

impl Deref for Sensitive {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Sensitive {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for Sensitive {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::types::marshal::encode_tpm2b(&self.0, Self::MAX_SIZE, out);
    }
}

impl Decode for Sensitive {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.sized()?;
        if b.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_SENSITIVE exceeds maximum size"));
        }
        Ok(Self(b.to_vec()))
    }
}

impl_marshal!(Sensitive);

impl fmt::Debug for Sensitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_sensitive(f, "Sensitive", &self.0)
    }
}

impl fmt::Display for Sensitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_sensitive(f, "Sensitive", &self.0)
    }
}
