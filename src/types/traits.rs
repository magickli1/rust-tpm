//! Sealed public codec traits ([`Marshal`] / [`Unmarshal`]).

use crate::types::error::Result;
use crate::types::marshal::{Decode, Encode, Reader};

/// Serialize to TPM wire bytes (sealed; implemented by rust-tpm types).
pub trait Marshal: Encode {
    /// TPM wire bytes (inner `TPMT`/`TPMS` form for TPM2B-merged types).
    fn to_tpm_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

/// Parse from TPM wire bytes (sealed; implemented by rust-tpm types).
pub trait Unmarshal: Decode {
    /// Parse exactly `bytes`; trailing bytes are an error.
    fn from_tpm_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let v = Self::decode(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

/// Implement the public [`Marshal`] / [`Unmarshal`] markers.
macro_rules! impl_marshal {
    ($($t:ty),* $(,)?) => {
        $(
            impl $crate::types::traits::Marshal for $t {}
            impl $crate::types::traits::Unmarshal for $t {}
        )*
    };
}
pub(crate) use impl_marshal;
