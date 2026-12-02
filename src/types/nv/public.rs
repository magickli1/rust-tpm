//! NV index public area (`TPMS_NV_PUBLIC`).

use crate::types::error::{Error, Result};
use crate::types::handles::NvIndexHandle;
use crate::types::interface_types::HashingAlgorithm;
use crate::types::marshal::{decode_sized, encode_sized, impl_marshal, Decode, Encode, Reader};
use crate::types::{Digest, Name};

use crate::types::attributes::NvIndexAttributes;

/// NV index public area (`TPMS_NV_PUBLIC`; `TPM2B_NV_PUBLIC` when sized).
#[doc(alias = "TPMS_NV_PUBLIC")]
#[doc(alias = "TPM2B_NV_PUBLIC")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvPublic {
    nv_index: NvIndexHandle,
    name_alg: HashingAlgorithm,
    attributes: NvIndexAttributes,
    auth_policy: Digest,
    data_size: u16,
}

impl NvPublic {
    /// Start a builder.
    pub fn builder() -> NvPublicBuilder {
        NvPublicBuilder::default()
    }
    /// Index handle.
    pub fn nv_index(&self) -> NvIndexHandle {
        self.nv_index
    }
    /// Name algorithm.
    pub fn name_alg(&self) -> HashingAlgorithm {
        self.name_alg
    }
    /// Attributes.
    pub fn attributes(&self) -> NvIndexAttributes {
        self.attributes
    }
    /// Policy digest.
    pub fn auth_policy(&self) -> &Digest {
        &self.auth_policy
    }
    /// Data size in bytes.
    pub fn data_size(&self) -> u16 {
        self.data_size
    }

    /// Index Name: `nameAlg ‖ H_nameAlg(TPMS_NV_PUBLIC)`.
    pub fn name(&self) -> Result<Name> {
        let mut raw = Vec::new();
        self.encode(&mut raw);
        let mut v = self.name_alg.id().to_be_bytes().to_vec();
        v.extend_from_slice(&crate::types::marshal::digest(self.name_alg, &[&raw])?);
        Name::try_from(v)
    }

    /// `TPM2B_NV_PUBLIC` bytes.
    pub fn to_tpm2b_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_sized(self, &mut out);
        out
    }

    /// Parse exact `TPM2B_NV_PUBLIC` bytes.
    pub fn from_tpm2b_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let v = decode_sized(&mut r)?;
        r.finish()?;
        Ok(v)
    }

    /// Copy with extra attribute bits set (Name changes accordingly).
    pub fn with_attributes_set(&self, bits: NvIndexAttributes) -> Self {
        let mut v = self.clone();
        v.attributes = v.attributes | bits;
        v
    }
}

impl Encode for NvPublic {
    fn encode(&self, out: &mut Vec<u8>) {
        self.nv_index.encode(out);
        self.name_alg.encode(out);
        self.attributes.bits().encode(out);
        self.auth_policy.encode(out);
        self.data_size.encode(out);
    }
}

impl Decode for NvPublic {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            nv_index: NvIndexHandle::new(r.u32()?)?,
            name_alg: HashingAlgorithm::decode(r)?,
            attributes: NvIndexAttributes::from_bits(r.u32()?),
            auth_policy: Digest::decode(r)?,
            data_size: r.u16()?,
        })
    }
}

impl_marshal!(NvPublic);

/// Builder for [`NvPublic`].
#[derive(Debug, Default)]
pub struct NvPublicBuilder {
    nv_index: Option<NvIndexHandle>,
    name_alg: Option<HashingAlgorithm>,
    attributes: NvIndexAttributes,
    auth_policy: Digest,
    data_size: u16,
}

impl NvPublicBuilder {
    /// Index handle (required).
    pub fn with_nv_index(mut self, index: NvIndexHandle) -> Self {
        self.nv_index = Some(index);
        self
    }
    /// Name algorithm (default SHA-256).
    pub fn with_name_alg(mut self, alg: HashingAlgorithm) -> Self {
        self.name_alg = Some(alg);
        self
    }
    /// Attributes.
    pub fn with_attributes(mut self, attributes: NvIndexAttributes) -> Self {
        self.attributes = attributes;
        self
    }
    /// Policy digest.
    pub fn with_auth_policy(mut self, policy: Digest) -> Self {
        self.auth_policy = policy;
        self
    }
    /// Data size.
    pub fn with_data_size(mut self, size: u16) -> Self {
        self.data_size = size;
        self
    }
    /// Validate.
    pub fn build(self) -> Result<NvPublic> {
        let nv_index = self
            .nv_index
            .ok_or(Error::invalid("NV public requires an index handle"))?;
        let name_alg = self.name_alg.unwrap_or(HashingAlgorithm::Sha256);
        if name_alg == HashingAlgorithm::Null {
            return Err(Error::invalid("NV nameAlg must not be NULL"));
        }
        Ok(NvPublic {
            nv_index,
            name_alg,
            attributes: self.attributes,
            auth_policy: self.auth_policy,
            data_size: self.data_size,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::marshal::{Marshal, Unmarshal};

    pub(crate) fn sample() -> NvPublic {
        NvPublic::builder()
            .with_nv_index(NvIndexHandle::new(0x0150_0010).unwrap())
            .with_attributes(NvIndexAttributes::auth_read_write())
            .with_data_size(32)
            .build()
            .unwrap()
    }

    #[test]
    fn encoding_matches_legacy_define_space() {
        let p = sample();
        assert_eq!(
            p.to_tpm_bytes(),
            [0x01, 0x50, 0x00, 0x10, 0x00, 0x0b, 0x02, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00, 0x20]
        );
        assert_eq!(NvPublic::from_tpm_bytes(&p.to_tpm_bytes()).unwrap(), p);
        assert_eq!(NvPublic::from_tpm2b_bytes(&p.to_tpm2b_bytes()).unwrap(), p);
        assert_eq!(p.data_size(), 32);
        assert_eq!(p.name_alg(), HashingAlgorithm::Sha256);
        assert!(p.auth_policy().is_empty());
        assert_eq!(p.nv_index().value(), 0x0150_0010);
    }

    #[test]
    fn name_changes_when_written() {
        let p = sample();
        let written = p.with_attributes_set(NvIndexAttributes::WRITTEN);
        assert!(written.attributes().contains(NvIndexAttributes::WRITTEN));
        assert_ne!(p.name().unwrap(), written.name().unwrap());
        assert_eq!(p.name().unwrap().len(), 34);
    }

    #[test]
    fn builder_validation() {
        assert!(NvPublic::builder().build().is_err());
        assert!(NvPublic::builder()
            .with_nv_index(NvIndexHandle::new(0x0100_0000).unwrap())
            .with_name_alg(HashingAlgorithm::Null)
            .build()
            .is_err());
        let p = NvPublic::builder()
            .with_nv_index(NvIndexHandle::new(0x0100_0000).unwrap())
            .with_name_alg(HashingAlgorithm::Sha384)
            .with_auth_policy(Digest::try_from(vec![1u8; 48]).unwrap())
            .with_attributes(NvIndexAttributes::owner_read_write() | NvIndexAttributes::NT_COUNTER)
            .build()
            .unwrap();
        assert_eq!(p.attributes().bits() & 0xF0, 0x10);
        assert!(NvIndexAttributes::from_bits(0).contains(NvIndexAttributes::default()));
        assert_eq!(p.name().unwrap().len(), 2 + 48);
    }

    #[test]
    fn name_rejects_unsupported_hash() {
        for alg in [
            HashingAlgorithm::Sha1,
            HashingAlgorithm::Sha3_256,
            HashingAlgorithm::Sm3_256,
        ] {
            let p = NvPublic::builder()
                .with_nv_index(NvIndexHandle::new(0x0100_0000).unwrap())
                .with_name_alg(alg)
                .build()
                .unwrap();
            assert!(p.name().is_err(), "{alg}");
        }
    }
}
