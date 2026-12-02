//! Creation data (`TPMS_CREATION_DATA`).

use crate::types::error::Result;
use crate::types::interface_types::HashingAlgorithm;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};
use crate::types::{Data, Digest, Name, PcrSelectionList};

/// Creation data (`TPMS_CREATION_DATA`).
///
/// The sized `TPM2B_CREATION_DATA` wrapper is applied by the command layer.
#[doc(alias = "TPMS_CREATION_DATA")]
#[doc(alias = "TPM2B_CREATION_DATA")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreationData {
    raw: Vec<u8>,
    pcr_select: PcrSelectionList,
    pcr_digest: Digest,
    locality: u8,
    parent_name_alg: HashingAlgorithm,
    parent_name: Name,
    parent_qualified_name: Name,
    outside_info: Data,
}

impl CreationData {
    /// Assemble `TPMS_CREATION_DATA` from its fields.
    pub fn new(
        pcr_select: PcrSelectionList,
        pcr_digest: Digest,
        locality: u8,
        parent_name_alg: HashingAlgorithm,
        parent_name: Name,
        parent_qualified_name: Name,
        outside_info: Data,
    ) -> Self {
        let mut raw = Vec::new();
        pcr_select.encode(&mut raw);
        pcr_digest.encode(&mut raw);
        locality.encode(&mut raw);
        parent_name_alg.encode(&mut raw);
        parent_name.encode(&mut raw);
        parent_qualified_name.encode(&mut raw);
        outside_info.encode(&mut raw);
        Self {
            raw,
            pcr_select,
            pcr_digest,
            locality,
            parent_name_alg,
            parent_name,
            parent_qualified_name,
            outside_info,
        }
    }

    /// Wire bytes of `TPMS_CREATION_DATA` (no size prefix).
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// PCR selection included in the creation digest.
    pub fn pcr_select(&self) -> &PcrSelectionList {
        &self.pcr_select
    }

    /// Digest of the selected PCR values.
    pub fn pcr_digest(&self) -> &Digest {
        &self.pcr_digest
    }

    /// Locality at creation (`TPMA_LOCALITY`).
    pub fn locality(&self) -> u8 {
        self.locality
    }

    /// Name algorithm of the parent (`TPM_ALG_NULL` for a hierarchy parent).
    pub fn parent_name_alg(&self) -> HashingAlgorithm {
        self.parent_name_alg
    }

    /// Name of the parent.
    pub fn parent_name(&self) -> &Name {
        &self.parent_name
    }

    /// Qualified name of the parent.
    pub fn parent_qualified_name(&self) -> &Name {
        &self.parent_qualified_name
    }

    /// Caller-supplied outside info.
    pub fn outside_info(&self) -> &Data {
        &self.outside_info
    }
}

impl Default for CreationData {
    fn default() -> Self {
        Self::new(
            PcrSelectionList::default(),
            Digest::default(),
            0,
            HashingAlgorithm::Null,
            Name::default(),
            Name::default(),
            Data::default(),
        )
    }
}

impl Encode for CreationData {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.raw);
    }
}

impl Decode for CreationData {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let start = r.position();
        let pcr_select = PcrSelectionList::decode(r)?;
        let pcr_digest = Digest::decode(r)?;
        let locality = r.u8()?;
        let parent_name_alg = HashingAlgorithm::decode(r)?;
        let parent_name = Name::decode(r)?;
        let parent_qualified_name = Name::decode(r)?;
        let outside_info = Data::decode(r)?;
        Ok(Self {
            raw: r.since(start).to_vec(),
            pcr_select,
            pcr_digest,
            locality,
            parent_name_alg,
            parent_name,
            parent_qualified_name,
            outside_info,
        })
    }
}

impl_marshal!(CreationData);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::interface_types::HashingAlgorithm;
    use crate::types::marshal::{Marshal, Unmarshal};
    use crate::types::PcrSelectionList;

    const EMPTY: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0];

    #[test]
    fn empty_creation_data_is_structured() {
        let c = CreationData::default();
        assert_eq!(c.as_bytes(), EMPTY);
        assert_eq!(c.to_tpm_bytes(), EMPTY);
        let back = CreationData::from_tpm_bytes(EMPTY).unwrap();
        assert_eq!(back, c);
        assert!(back.pcr_select().is_empty());
        assert!(back.pcr_digest().is_empty());
        assert_eq!(back.locality(), 0);
        assert_eq!(back.parent_name_alg(), HashingAlgorithm::Null);
        assert!(back.parent_name().is_empty());
        assert!(back.parent_qualified_name().is_empty());
        assert!(back.outside_info().is_empty());
    }

    #[test]
    fn rejects_truncated_and_trailing_bytes() {
        assert!(CreationData::from_tpm_bytes(&[]).is_err());
        assert!(CreationData::from_tpm_bytes(&[1, 2, 3]).is_err());
        assert!(CreationData::from_tpm_bytes(&EMPTY[..EMPTY.len() - 1]).is_err());
        let mut trailing = EMPTY.to_vec();
        trailing.push(0);
        assert!(CreationData::from_tpm_bytes(&trailing).is_err());
    }

    #[test]
    fn populated_fields_round_trip() {
        let c = CreationData::new(
            PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0]).unwrap(),
            Digest::try_from(vec![0xAB; 32]).unwrap(),
            0x01,
            HashingAlgorithm::Sha256,
            Name::try_from(vec![0x00, 0x0B, 0x11]).unwrap(),
            Name::from_handle(0x4000_0001),
            Data::try_from(vec![0xEE]).unwrap(),
        );
        let back = CreationData::from_tpm_bytes(c.as_bytes()).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.pcr_select().selections()[0].indices(), vec![0]);
        assert_eq!(back.pcr_digest().as_bytes(), &[0xAB; 32]);
        assert_eq!(back.locality(), 0x01);
        assert_eq!(back.parent_name_alg(), HashingAlgorithm::Sha256);
        assert_eq!(back.parent_name().as_bytes(), &[0x00, 0x0B, 0x11]);
        assert_eq!(back.parent_qualified_name().as_bytes(), &[0x40, 0, 0, 1]);
        assert_eq!(back.outside_info().as_bytes(), &[0xEE]);
    }
}
