//! Algorithm schemes (`TPMT_KDF_SCHEME`, `TPMT_RSA_SCHEME`, `TPMT_ECC_SCHEME`, `TPMT_KEYEDHASH_SCHEME`).

use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::interface_types::{AlgorithmId, HashingAlgorithm};
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// Key derivation scheme (`TPMT_KDF_SCHEME`).
#[doc(alias = "TPMT_KDF_SCHEME")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfScheme {
    /// `TPM_ALG_NULL`.
    Null,
    /// MGF1.
    Mgf1(HashingAlgorithm),
    /// KDF1 (SP800-56A).
    Kdf1Sp800_56a(HashingAlgorithm),
    /// KDF2.
    Kdf2(HashingAlgorithm),
    /// KDF1 (SP800-108).
    Kdf1Sp800_108(HashingAlgorithm),
}

impl Encode for KdfScheme {
    fn encode(&self, out: &mut Vec<u8>) {
        let (alg, h) = match *self {
            Self::Null => return TPM_ALG_NULL.encode(out),
            Self::Mgf1(h) => (TPM_ALG_MGF1, h),
            Self::Kdf1Sp800_56a(h) => (TPM_ALG_KDF1_SP800_56A, h),
            Self::Kdf2(h) => (TPM_ALG_KDF2, h),
            Self::Kdf1Sp800_108(h) => (TPM_ALG_KDF1_SP800_108, h),
        };
        alg.encode(out);
        h.encode(out);
    }
}

impl Decode for KdfScheme {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let alg = r.u16()?;
        if alg == TPM_ALG_NULL {
            return Ok(Self::Null);
        }
        let h = HashingAlgorithm::decode(r)?;
        Ok(match alg {
            TPM_ALG_MGF1 => Self::Mgf1(h),
            TPM_ALG_KDF1_SP800_56A => Self::Kdf1Sp800_56a(h),
            TPM_ALG_KDF2 => Self::Kdf2(h),
            TPM_ALG_KDF1_SP800_108 => Self::Kdf1Sp800_108(h),
            _ => return Err(Error::invalid("unknown KDF scheme")),
        })
    }
}

/// RSA / ECC key scheme (`TPMT_RSA_SCHEME`, `TPMT_ECC_SCHEME`, `TPMT_RSA_DECRYPT`).
#[doc(alias = "TPMT_RSA_SCHEME")]
#[doc(alias = "TPMT_ECC_SCHEME")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AsymmetricScheme {
    /// `TPM_ALG_NULL`.
    Null,
    /// RSASSA-PKCS1-v1_5.
    RsaSsa(HashingAlgorithm),
    /// RSAES-PKCS1-v1_5.
    RsaEs,
    /// RSASSA-PSS.
    RsaPss(HashingAlgorithm),
    /// RSAES-OAEP.
    Oaep(HashingAlgorithm),
    /// ECDSA.
    EcDsa(HashingAlgorithm),
    /// ECDH.
    EcDh(HashingAlgorithm),
    /// ECDAA.
    EcDaa {
        /// Hash algorithm.
        hash: HashingAlgorithm,
        /// Commit counter.
        count: u16,
    },
    /// SM2.
    Sm2(HashingAlgorithm),
    /// EC-Schnorr.
    EcSchnorr(HashingAlgorithm),
    /// ECMQV.
    EcMqv(HashingAlgorithm),
}

/// RSA decryption padding scheme (`TPMT_RSA_DECRYPT`): `Null`, `RsaEs`, or `Oaep`.
#[doc(alias = "TPMT_RSA_DECRYPT")]
pub type RsaDecryptScheme = AsymmetricScheme;

impl Encode for AsymmetricScheme {
    fn encode(&self, out: &mut Vec<u8>) {
        let (alg, h) = match *self {
            Self::Null => return TPM_ALG_NULL.encode(out),
            Self::RsaEs => return TPM_ALG_RSAES.encode(out),
            Self::EcDaa { hash, count } => {
                TPM_ALG_ECDAA.encode(out);
                hash.encode(out);
                return count.encode(out);
            }
            Self::RsaSsa(h) => (TPM_ALG_RSASSA, h),
            Self::RsaPss(h) => (TPM_ALG_RSAPSS, h),
            Self::Oaep(h) => (TPM_ALG_OAEP, h),
            Self::EcDsa(h) => (TPM_ALG_ECDSA, h),
            Self::EcDh(h) => (TPM_ALG_ECDH, h),
            Self::Sm2(h) => (TPM_ALG_SM2, h),
            Self::EcSchnorr(h) => (TPM_ALG_ECSCHNORR, h),
            Self::EcMqv(h) => (TPM_ALG_ECMQV, h),
        };
        alg.encode(out);
        h.encode(out);
    }
}

impl Decode for AsymmetricScheme {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let alg = r.u16()?;
        match alg {
            TPM_ALG_NULL => return Ok(Self::Null),
            TPM_ALG_RSAES => return Ok(Self::RsaEs),
            _ => {}
        }
        let h = HashingAlgorithm::decode(r)?;
        Ok(match alg {
            TPM_ALG_ECDAA => Self::EcDaa {
                hash: h,
                count: r.u16()?,
            },
            TPM_ALG_RSASSA => Self::RsaSsa(h),
            TPM_ALG_RSAPSS => Self::RsaPss(h),
            TPM_ALG_OAEP => Self::Oaep(h),
            TPM_ALG_ECDSA => Self::EcDsa(h),
            TPM_ALG_ECDH => Self::EcDh(h),
            TPM_ALG_SM2 => Self::Sm2(h),
            TPM_ALG_ECSCHNORR => Self::EcSchnorr(h),
            TPM_ALG_ECMQV => Self::EcMqv(h),
            _ => return Err(Error::invalid("unknown asymmetric scheme")),
        })
    }
}

/// Keyed-hash object scheme (`TPMT_KEYEDHASH_SCHEME`).
#[doc(alias = "TPMT_KEYEDHASH_SCHEME")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyedHashScheme {
    /// `TPM_ALG_NULL` (sealed data object).
    Null,
    /// HMAC key.
    Hmac(HashingAlgorithm),
    /// XOR obfuscation key.
    Xor {
        /// Hash algorithm.
        hash: HashingAlgorithm,
        /// KDF algorithm.
        kdf: AlgorithmId,
    },
}

impl Encode for KeyedHashScheme {
    fn encode(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Null => TPM_ALG_NULL.encode(out),
            Self::Hmac(h) => {
                TPM_ALG_HMAC.encode(out);
                h.encode(out);
            }
            Self::Xor { hash, kdf } => {
                TPM_ALG_XOR.encode(out);
                hash.encode(out);
                kdf.encode(out);
            }
        }
    }
}

impl Decode for KeyedHashScheme {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u16()? {
            TPM_ALG_NULL => Self::Null,
            TPM_ALG_HMAC => Self::Hmac(HashingAlgorithm::decode(r)?),
            TPM_ALG_XOR => Self::Xor {
                hash: HashingAlgorithm::decode(r)?,
                kdf: AlgorithmId::decode(r)?,
            },
            _ => return Err(Error::invalid("unknown keyed-hash scheme")),
        })
    }
}

impl_marshal!(KdfScheme, AsymmetricScheme, KeyedHashScheme);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{from_tpm_bytes, to_tpm_bytes};

    #[test]
    fn keyed_hash_scheme_roundtrip_bytes() {
        let hmac = KeyedHashScheme::Hmac(HashingAlgorithm::Sha256);
        let bytes = to_tpm_bytes(&hmac);
        assert_eq!(from_tpm_bytes::<KeyedHashScheme>(&bytes).unwrap(), hmac);

        let xor = KeyedHashScheme::Xor {
            hash: HashingAlgorithm::Sha256,
            kdf: AlgorithmId::new(TPM_ALG_NULL),
        };
        let bytes = to_tpm_bytes(&xor);
        assert_eq!(from_tpm_bytes::<KeyedHashScheme>(&bytes).unwrap(), xor);
    }
}
