//! Digest list (`TPML_DIGEST`).

use crate::types::error::{Error, Result};
use crate::types::marshal::{decode_list, encode_list, impl_marshal, Decode, Encode, Reader};
use crate::types::structures::digest::Digest;

/// Digest list (`TPML_DIGEST`, up to 8 entries).
#[doc(alias = "TPML_DIGEST")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DigestList(Vec<Digest>);

impl DigestList {
    /// Maximum entries.
    pub const MAX: usize = 8;

    /// Entries.
    pub fn digests(&self) -> &[Digest] {
        &self.0
    }
}

impl TryFrom<Vec<Digest>> for DigestList {
    type Error = Error;
    fn try_from(v: Vec<Digest>) -> Result<Self> {
        if v.len() > Self::MAX {
            return Err(Error::invalid("TPML_DIGEST holds at most 8 digests"));
        }
        Ok(Self(v))
    }
}

impl Encode for DigestList {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_list(&self.0, out);
    }
}

impl Decode for DigestList {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(decode_list(r, Self::MAX)?))
    }
}

impl_marshal!(DigestList);
