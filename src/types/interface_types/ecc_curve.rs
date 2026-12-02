use crate::types::constants::*;
use crate::types::error::Result;
use crate::types::marshal::{Decode, Encode, Reader};

/// `TPM_ECC_CURVE` identifier.
#[doc(alias = "TPM_ECC_CURVE")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EccCurve {
    /// NIST P-192.
    NistP192,
    /// NIST P-224.
    NistP224,
    /// NIST P-256.
    NistP256,
    /// NIST P-384.
    NistP384,
    /// NIST P-521.
    NistP521,
    /// BN P-256.
    BnP256,
    /// BN P-638.
    BnP638,
    /// SM2 P-256.
    Sm2P256,
    /// Curve not known to this crate.
    Unknown(u16),
}

impl EccCurve {
    /// Raw `TPM_ECC_CURVE` value.
    pub const fn value(self) -> u16 {
        match self {
            Self::NistP192 => TPM_ECC_NIST_P192,
            Self::NistP224 => TPM_ECC_NIST_P224,
            Self::NistP256 => TPM_ECC_NIST_P256,
            Self::NistP384 => TPM_ECC_NIST_P384,
            Self::NistP521 => TPM_ECC_NIST_P521,
            Self::BnP256 => TPM_ECC_BN_P256,
            Self::BnP638 => TPM_ECC_BN_P638,
            Self::Sm2P256 => TPM_ECC_SM2_P256,
            Self::Unknown(v) => v,
        }
    }
}

impl From<u16> for EccCurve {
    fn from(raw: u16) -> Self {
        match raw {
            TPM_ECC_NIST_P192 => Self::NistP192,
            TPM_ECC_NIST_P224 => Self::NistP224,
            TPM_ECC_NIST_P256 => Self::NistP256,
            TPM_ECC_NIST_P384 => Self::NistP384,
            TPM_ECC_NIST_P521 => Self::NistP521,
            TPM_ECC_BN_P256 => Self::BnP256,
            TPM_ECC_BN_P638 => Self::BnP638,
            TPM_ECC_SM2_P256 => Self::Sm2P256,
            v => Self::Unknown(v),
        }
    }
}

impl Encode for EccCurve {
    fn encode(&self, out: &mut Vec<u8>) {
        self.value().encode(out);
    }
}
impl Decode for EccCurve {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self::from(r.u16()?))
    }
}
