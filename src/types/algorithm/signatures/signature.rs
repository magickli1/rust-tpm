//! Signature schemes and signatures (`TPMT_SIG_SCHEME`, `TPMT_SIGNATURE`).

use crate::types::constants::*;
use crate::types::error::{Error, Result};
use crate::types::interface_types::HashingAlgorithm;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::digest::TaggedHash;
use crate::types::{EccParameter, PublicKeyRsa};

/// Signing scheme selector (`TPMT_SIG_SCHEME`).
#[doc(alias = "TPMT_SIG_SCHEME")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureScheme {
    /// `TPM_ALG_NULL` (use the key's scheme).
    Null,
    /// RSASSA-PKCS1-v1_5.
    RsaSsa(HashingAlgorithm),
    /// RSASSA-PSS.
    RsaPss(HashingAlgorithm),
    /// ECDSA.
    EcDsa(HashingAlgorithm),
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
    /// HMAC.
    Hmac(HashingAlgorithm),
}

impl Encode for SignatureScheme {
    fn encode(&self, out: &mut Vec<u8>) {
        let (alg, h) = match *self {
            Self::Null => return TPM_ALG_NULL.encode(out),
            Self::EcDaa { hash, count } => {
                TPM_ALG_ECDAA.encode(out);
                hash.encode(out);
                return count.encode(out);
            }
            Self::RsaSsa(h) => (TPM_ALG_RSASSA, h),
            Self::RsaPss(h) => (TPM_ALG_RSAPSS, h),
            Self::EcDsa(h) => (TPM_ALG_ECDSA, h),
            Self::Sm2(h) => (TPM_ALG_SM2, h),
            Self::EcSchnorr(h) => (TPM_ALG_ECSCHNORR, h),
            Self::Hmac(h) => (TPM_ALG_HMAC, h),
        };
        alg.encode(out);
        h.encode(out);
    }
}

impl Decode for SignatureScheme {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let alg = r.u16()?;
        if alg == TPM_ALG_NULL {
            return Ok(Self::Null);
        }
        let h = HashingAlgorithm::decode(r)?;
        Ok(match alg {
            TPM_ALG_ECDAA => Self::EcDaa {
                hash: h,
                count: r.u16()?,
            },
            TPM_ALG_RSASSA => Self::RsaSsa(h),
            TPM_ALG_RSAPSS => Self::RsaPss(h),
            TPM_ALG_ECDSA => Self::EcDsa(h),
            TPM_ALG_SM2 => Self::Sm2(h),
            TPM_ALG_ECSCHNORR => Self::EcSchnorr(h),
            TPM_ALG_HMAC => Self::Hmac(h),
            _ => return Err(Error::invalid("unknown signature scheme")),
        })
    }
}

/// A signature (`TPMT_SIGNATURE`).
#[doc(alias = "TPMT_SIGNATURE")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signature {
    /// `TPM_ALG_NULL`.
    Null,
    /// RSASSA-PKCS1-v1_5.
    RsaSsa {
        /// Hash algorithm.
        hash: HashingAlgorithm,
        /// Signature bytes.
        sig: PublicKeyRsa,
    },
    /// RSASSA-PSS.
    RsaPss {
        /// Hash algorithm.
        hash: HashingAlgorithm,
        /// Signature bytes.
        sig: PublicKeyRsa,
    },
    /// ECC signature (ECDSA, ECDAA, SM2, EC-Schnorr).
    Ecc {
        /// `TPM_ALG_ECDSA`, `_ECDAA`, `_SM2`, or `_ECSCHNORR`.
        scheme: u16,
        /// Hash algorithm.
        hash: HashingAlgorithm,
        /// `r` component.
        r: EccParameter,
        /// `s` component.
        s: EccParameter,
    },
    /// HMAC.
    Hmac(TaggedHash),
}

impl Encode for Signature {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => TPM_ALG_NULL.encode(out),
            Self::RsaSsa { hash, sig } | Self::RsaPss { hash, sig } => {
                let alg = if matches!(self, Self::RsaSsa { .. }) {
                    TPM_ALG_RSASSA
                } else {
                    TPM_ALG_RSAPSS
                };
                alg.encode(out);
                hash.encode(out);
                sig.encode(out);
            }
            Self::Ecc { scheme, hash, r, s } => {
                scheme.encode(out);
                hash.encode(out);
                r.encode(out);
                s.encode(out);
            }
            Self::Hmac(ha) => {
                TPM_ALG_HMAC.encode(out);
                ha.encode(out);
            }
        }
    }
}

impl Decode for Signature {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let alg = r.u16()?;
        Ok(match alg {
            TPM_ALG_NULL => Self::Null,
            TPM_ALG_RSASSA => Self::RsaSsa {
                hash: HashingAlgorithm::decode(r)?,
                sig: PublicKeyRsa::decode(r)?,
            },
            TPM_ALG_RSAPSS => Self::RsaPss {
                hash: HashingAlgorithm::decode(r)?,
                sig: PublicKeyRsa::decode(r)?,
            },
            TPM_ALG_ECDSA | TPM_ALG_ECDAA | TPM_ALG_SM2 | TPM_ALG_ECSCHNORR => Self::Ecc {
                scheme: alg,
                hash: HashingAlgorithm::decode(r)?,
                r: EccParameter::decode(r)?,
                s: EccParameter::decode(r)?,
            },
            TPM_ALG_HMAC => Self::Hmac(TaggedHash::decode(r)?),
            _ => return Err(Error::invalid("unknown signature algorithm")),
        })
    }
}

impl_marshal!(SignatureScheme, Signature);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::marshal::{Marshal, Unmarshal};
    use crate::types::Digest;

    #[test]
    fn schemes_round_trip() {
        let h = HashingAlgorithm::Sha256;
        for s in [
            SignatureScheme::Null,
            SignatureScheme::RsaSsa(h),
            SignatureScheme::RsaPss(h),
            SignatureScheme::EcDsa(h),
            SignatureScheme::EcDaa { hash: h, count: 1 },
            SignatureScheme::Sm2(h),
            SignatureScheme::EcSchnorr(h),
            SignatureScheme::Hmac(h),
        ] {
            assert_eq!(
                SignatureScheme::from_tpm_bytes(&s.to_tpm_bytes()).unwrap(),
                s
            );
        }
        assert_eq!(SignatureScheme::EcDsa(h).to_tpm_bytes(), [0, 0x18, 0, 0x0b]);
        assert!(SignatureScheme::from_tpm_bytes(&[0, 0x99, 0, 0x0b]).is_err());
    }

    #[test]
    fn signatures_round_trip() {
        let h = HashingAlgorithm::Sha256;
        let p = |b: u8| EccParameter::try_from(vec![b; 32]).unwrap();
        for s in [
            Signature::Null,
            Signature::RsaSsa {
                hash: h,
                sig: PublicKeyRsa::try_from(vec![1u8; 256]).unwrap(),
            },
            Signature::RsaPss {
                hash: h,
                sig: PublicKeyRsa::try_from(vec![2u8; 256]).unwrap(),
            },
            Signature::Ecc {
                scheme: TPM_ALG_ECDSA,
                hash: h,
                r: p(1),
                s: p(2),
            },
            Signature::Hmac(TaggedHash::new(h, Digest::try_from(vec![3u8; 32]).unwrap()).unwrap()),
        ] {
            assert_eq!(Signature::from_tpm_bytes(&s.to_tpm_bytes()).unwrap(), s);
        }
        assert!(Signature::from_tpm_bytes(&[0, 0x99]).is_err());
    }
}
