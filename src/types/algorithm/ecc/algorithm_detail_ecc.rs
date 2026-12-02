//! ECC algorithm detail (`TPMS_ALGORITHM_DETAIL_ECC`).

use crate::types::algorithm::ecc::EccParameter;
use crate::types::algorithm::schemes::{AsymmetricScheme, KdfScheme};
use crate::types::error::Result;
use crate::types::interface_types::EccCurve;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// ECC curve parameters (`TPMS_ALGORITHM_DETAIL_ECC`).
#[doc(alias = "TPMS_ALGORITHM_DETAIL_ECC")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmDetailEcc {
    /// Curve identifier.
    pub curve: EccCurve,
    /// Key size in bits.
    pub key_size: u16,
    /// Default KDF.
    pub kdf: KdfScheme,
    /// Default signing scheme.
    pub sign: AsymmetricScheme,
    /// Field prime.
    pub p: EccParameter,
    /// Coefficient a.
    pub a: EccParameter,
    /// Coefficient b.
    pub b: EccParameter,
    /// Generator x.
    pub g_x: EccParameter,
    /// Generator y.
    pub g_y: EccParameter,
    /// Group order.
    pub n: EccParameter,
    /// Cofactor.
    pub h: EccParameter,
}

impl Encode for AlgorithmDetailEcc {
    fn encode(&self, out: &mut Vec<u8>) {
        self.curve.encode(out);
        self.key_size.encode(out);
        self.kdf.encode(out);
        self.sign.encode(out);
        self.p.encode(out);
        self.a.encode(out);
        self.b.encode(out);
        self.g_x.encode(out);
        self.g_y.encode(out);
        self.n.encode(out);
        self.h.encode(out);
    }
}

impl Decode for AlgorithmDetailEcc {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            curve: EccCurve::decode(r)?,
            key_size: r.u16()?,
            kdf: KdfScheme::decode(r)?,
            sign: AsymmetricScheme::decode(r)?,
            p: EccParameter::decode(r)?,
            a: EccParameter::decode(r)?,
            b: EccParameter::decode(r)?,
            g_x: EccParameter::decode(r)?,
            g_y: EccParameter::decode(r)?,
            n: EccParameter::decode(r)?,
            h: EccParameter::decode(r)?,
        })
    }
}

impl_marshal!(AlgorithmDetailEcc);
