//! Hash-and-digest pair (`TPMT_HA`).

use crate::types::error::{Error, Result};
use crate::types::interface_types::HashingAlgorithm;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::digest::Digest;

/// A digest tagged with its algorithm (`TPMT_HA`); digest length = algorithm size.
#[doc(alias = "TPMT_HA")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedHash {
    hash: HashingAlgorithm,
    digest: Digest,
}

impl TaggedHash {
    /// Pair `digest` with `hash`; lengths must match.
    pub fn new(hash: HashingAlgorithm, digest: Digest) -> Result<Self> {
        if hash == HashingAlgorithm::Null || digest.len() != hash.digest_size() {
            return Err(Error::invalid("digest size does not match hash algorithm"));
        }
        Ok(Self { hash, digest })
    }
    /// Algorithm.
    pub fn hash(&self) -> HashingAlgorithm {
        self.hash
    }
    /// Digest bytes.
    pub fn digest(&self) -> &Digest {
        &self.digest
    }
}

impl Encode for TaggedHash {
    fn encode(&self, out: &mut Vec<u8>) {
        self.hash.encode(out);
        out.extend_from_slice(&self.digest);
    }
}

impl Decode for TaggedHash {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let hash = HashingAlgorithm::decode(r)?;
        if hash == HashingAlgorithm::Null {
            return Ok(Self {
                hash,
                digest: Digest::default(),
            });
        }
        let digest = Digest::from_vec(r.bytes(hash.digest_size())?.to_vec());
        Ok(Self { hash, digest })
    }
}

impl_marshal!(TaggedHash);
