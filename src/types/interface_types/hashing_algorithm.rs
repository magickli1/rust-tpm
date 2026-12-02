use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::marshal::{Decode, Encode, Reader};

use super::AlgorithmId;

/// Hash algorithm selector (`TPMI_ALG_HASH`, nullable via [`HashingAlgorithm::Null`]).
#[doc(alias = "TPMI_ALG_HASH")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashingAlgorithm {
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SM3-256.
    Sm3_256,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// `TPM_ALG_NULL`.
    Null,
    /// Wire value not known to this crate (preserved for round-trip).
    Unknown(AlgorithmId),
}

impl HashingAlgorithm {
    /// `TPM_ALG_ID` value.
    pub const fn id(self) -> u16 {
        match self {
            Self::Sha1 => TPM_ALG_SHA1,
            Self::Sha256 => TPM_ALG_SHA256,
            Self::Sha384 => TPM_ALG_SHA384,
            Self::Sha512 => TPM_ALG_SHA512,
            Self::Sm3_256 => TPM_ALG_SM3_256,
            Self::Sha3_256 => TPM_ALG_SHA3_256,
            Self::Sha3_384 => TPM_ALG_SHA3_384,
            Self::Sha3_512 => TPM_ALG_SHA3_512,
            Self::Null => TPM_ALG_NULL,
            Self::Unknown(id) => id.value(),
        }
    }

    /// Digest size in bytes (`0` for `Null` / [`HashingAlgorithm::Unknown`]).
    pub const fn digest_size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 | Self::Sm3_256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
            Self::Null | Self::Unknown(_) => 0,
        }
    }
}

impl TryFrom<u16> for HashingAlgorithm {
    type Error = Error;
    fn try_from(raw: u16) -> Result<Self> {
        Ok(match raw {
            TPM_ALG_SHA1 => Self::Sha1,
            TPM_ALG_SHA256 => Self::Sha256,
            TPM_ALG_SHA384 => Self::Sha384,
            TPM_ALG_SHA512 => Self::Sha512,
            TPM_ALG_SM3_256 => Self::Sm3_256,
            TPM_ALG_SHA3_256 => Self::Sha3_256,
            TPM_ALG_SHA3_384 => Self::Sha3_384,
            TPM_ALG_SHA3_512 => Self::Sha3_512,
            TPM_ALG_NULL => Self::Null,
            v => Self::Unknown(AlgorithmId::new(v)),
        })
    }
}

impl From<HashingAlgorithm> for AlgorithmId {
    fn from(h: HashingAlgorithm) -> Self {
        AlgorithmId::new(h.id())
    }
}

impl Encode for HashingAlgorithm {
    fn encode(&self, out: &mut Vec<u8>) {
        self.id().encode(out);
    }
}
impl Decode for HashingAlgorithm {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Self::try_from(r.u16()?)
    }
}

impl std::fmt::Display for HashingAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sha1 => f.write_str("SHA1"),
            Self::Sha256 => f.write_str("SHA256"),
            Self::Sha384 => f.write_str("SHA384"),
            Self::Sha512 => f.write_str("SHA512"),
            Self::Sm3_256 => f.write_str("SM3_256"),
            Self::Sha3_256 => f.write_str("SHA3_256"),
            Self::Sha3_384 => f.write_str("SHA3_384"),
            Self::Sha3_512 => f.write_str("SHA3_512"),
            Self::Null => f.write_str("NULL"),
            Self::Unknown(id) => write!(f, "UNKNOWN(0x{:04X})", id.value()),
        }
    }
}
