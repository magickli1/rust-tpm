//! Symmetric definitions (`TPMT_SYM_DEF` / `TPMT_SYM_DEF_OBJECT`).

use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::interface_types::{HashingAlgorithm, SymmetricMode};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// Symmetric algorithm definition (`TPMT_SYM_DEF` / `TPMT_SYM_DEF_OBJECT`).
#[doc(alias = "TPMT_SYM_DEF_OBJECT")]
#[doc(alias = "TPMT_SYM_DEF")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SymmetricDefinition {
    /// `TPM_ALG_NULL`.
    Null,
    /// XOR obfuscation (sessions only).
    Xor(HashingAlgorithm),
    /// AES.
    Aes {
        /// Key size in bits.
        key_bits: u16,
        /// Block mode.
        mode: SymmetricMode,
    },
    /// SM4.
    Sm4 {
        /// Key size in bits.
        key_bits: u16,
        /// Block mode.
        mode: SymmetricMode,
    },
    /// Camellia.
    Camellia {
        /// Key size in bits.
        key_bits: u16,
        /// Block mode.
        mode: SymmetricMode,
    },
}

impl SymmetricDefinition {
    /// AES-128-CFB, the storage-key / Low-Range EK default.
    pub const AES_128_CFB: Self = Self::Aes {
        key_bits: 128,
        mode: SymmetricMode::Cfb,
    };

    /// AES-256-CFB (High-Range EK templates H-3/H-4/H-6/H-7).
    pub const AES_256_CFB: Self = Self::Aes {
        key_bits: 256,
        mode: SymmetricMode::Cfb,
    };

    /// SM4-128-CFB (EK template H-5).
    pub const SM4_128_CFB: Self = Self::Sm4 {
        key_bits: 128,
        mode: SymmetricMode::Cfb,
    };
}

impl Encode for SymmetricDefinition {
    fn encode(&self, out: &mut Vec<u8>) {
        let (alg, bits, mode) = match *self {
            Self::Null => return TPM_ALG_NULL.encode(out),
            Self::Xor(h) => {
                TPM_ALG_XOR.encode(out);
                return h.encode(out);
            }
            Self::Aes { key_bits, mode } => (TPM_ALG_AES, key_bits, mode),
            Self::Sm4 { key_bits, mode } => (TPM_ALG_SM4, key_bits, mode),
            Self::Camellia { key_bits, mode } => (TPM_ALG_CAMELLIA, key_bits, mode),
        };
        alg.encode(out);
        bits.encode(out);
        mode.encode(out);
    }
}

impl Decode for SymmetricDefinition {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let alg = r.u16()?;
        Ok(match alg {
            TPM_ALG_NULL => Self::Null,
            TPM_ALG_XOR => Self::Xor(HashingAlgorithm::decode(r)?),
            TPM_ALG_AES | TPM_ALG_SM4 | TPM_ALG_CAMELLIA => {
                let key_bits = r.u16()?;
                let mode = SymmetricMode::decode(r)?;
                match alg {
                    TPM_ALG_AES => Self::Aes { key_bits, mode },
                    TPM_ALG_SM4 => Self::Sm4 { key_bits, mode },
                    _ => Self::Camellia { key_bits, mode },
                }
            }
            _ => return Err(Error::invalid("unknown symmetric algorithm")),
        })
    }
}

impl_marshal!(SymmetricDefinition);
