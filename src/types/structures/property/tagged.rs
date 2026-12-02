//! Property structures (`TPMS_TAGGED_PROPERTY`, `TPMS_ALG_PROPERTY`, `TPMS_TAGGED_PCR_SELECT`).

use crate::types::error::Result;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::structures::digest::TaggedHash;

/// One `TPMS_TAGGED_PROPERTY` entry.
#[doc(alias = "TPMS_TAGGED_PROPERTY")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaggedProperty {
    /// Property identifier (`TPM_PT`).
    pub property: u32,
    /// Property value.
    pub value: u32,
}

impl Encode for TaggedProperty {
    fn encode(&self, out: &mut Vec<u8>) {
        self.property.encode(out);
        self.value.encode(out);
    }
}

impl Decode for TaggedProperty {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            property: r.u32()?,
            value: r.u32()?,
        })
    }
}

/// One `TPMS_ALG_PROPERTY` entry.
#[doc(alias = "TPMS_ALG_PROPERTY")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmProperty {
    /// Algorithm identifier.
    pub algorithm: u16,
    /// `TPMA_ALGORITHM` bits.
    pub properties: u32,
}

impl Encode for AlgorithmProperty {
    fn encode(&self, out: &mut Vec<u8>) {
        self.algorithm.encode(out);
        self.properties.encode(out);
    }
}

impl Decode for AlgorithmProperty {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            algorithm: r.u16()?,
            properties: r.u32()?,
        })
    }
}

/// One `TPMS_TAGGED_PCR_SELECT` entry.
#[doc(alias = "TPMS_TAGGED_PCR_SELECT")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedPcrSelect {
    /// `TPM_PT_PCR` property.
    pub tag: u32,
    /// PCR bitmap.
    pub select: Vec<u8>,
}

impl Encode for TaggedPcrSelect {
    fn encode(&self, out: &mut Vec<u8>) {
        self.tag.encode(out);
        (self.select.len() as u8).encode(out);
        out.extend_from_slice(&self.select);
    }
}

impl Decode for TaggedPcrSelect {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let tag = r.u32()?;
        let n = usize::from(r.u8()?);
        Ok(Self {
            tag,
            select: r.bytes(n)?.to_vec(),
        })
    }
}

/// One `TPMS_TAGGED_POLICY` entry (`TPM_CAP_AUTH_POLICIES`).
#[doc(alias = "TPMS_TAGGED_POLICY")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedPolicy {
    /// Entity the policy authorizes.
    pub handle: u32,
    /// Policy digest.
    pub policy_hash: TaggedHash,
}

impl Encode for TaggedPolicy {
    fn encode(&self, out: &mut Vec<u8>) {
        self.handle.encode(out);
        self.policy_hash.encode(out);
    }
}

impl Decode for TaggedPolicy {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            handle: r.u32()?,
            policy_hash: TaggedHash::decode(r)?,
        })
    }
}

/// One `TPMS_ACT_DATA` entry (`TPM_CAP_ACT`).
#[doc(alias = "TPMS_ACT_DATA")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActData {
    /// ACT handle.
    pub handle: u32,
    /// Timeout.
    pub timeout: u32,
    /// `TPMA_ACT` bits.
    pub attributes: u32,
}

impl Encode for ActData {
    fn encode(&self, out: &mut Vec<u8>) {
        self.handle.encode(out);
        self.timeout.encode(out);
        self.attributes.encode(out);
    }
}

impl Decode for ActData {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            handle: r.u32()?,
            timeout: r.u32()?,
            attributes: r.u32()?,
        })
    }
}

impl_marshal!(
    TaggedProperty,
    AlgorithmProperty,
    TaggedPcrSelect,
    TaggedPolicy,
    ActData
);
