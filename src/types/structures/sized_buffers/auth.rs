use std::fmt;
use std::ops::Deref;

use zeroize::Zeroize;

use crate::types::error::{Error, Result};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::sized_buffers::byte_fmt;

/// Authorization value (`TPM2B_AUTH`).
///
/// Zeroized on drop. `Debug`/`Display` show hex under `debug_assertions` and
/// redact in release builds.
#[doc(alias = "TPM2B_AUTH")]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Auth(Vec<u8>);

impl Auth {
    /// Largest payload accepted by this crate (TPM implementations may be smaller).
    pub const MAX_SIZE: usize = 64;

    /// Payload bytes (without the size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Copy with trailing zero octets removed (TPM authValue comparison rule).
    pub fn stripped(&self) -> Auth {
        let end = self.0.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        Auth(self.0[..end].to_vec())
    }
}

impl Drop for Auth {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl TryFrom<Vec<u8>> for Auth {
    type Error = Error;
    fn try_from(v: Vec<u8>) -> Result<Self> {
        if v.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_AUTH too large"));
        }
        Ok(Self(v))
    }
}

impl TryFrom<&[u8]> for Auth {
    type Error = Error;
    fn try_from(v: &[u8]) -> Result<Self> {
        Self::try_from(v.to_vec())
    }
}

impl Deref for Auth {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Auth {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Encode for Auth {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::types::marshal::encode_tpm2b(&self.0, Self::MAX_SIZE, out);
    }
}

impl Decode for Auth {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let b = r.sized()?;
        if b.len() > Self::MAX_SIZE {
            return Err(Error::invalid("TPM2B_AUTH exceeds maximum size"));
        }
        Ok(Self(b.to_vec()))
    }
}

impl_marshal!(Auth);

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_sensitive(f, "Auth", &self.0)
    }
}

impl fmt::Display for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        byte_fmt::fmt_sensitive(f, "Auth", &self.0)
    }
}
