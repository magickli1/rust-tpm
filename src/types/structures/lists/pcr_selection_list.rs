//! PCR selection list (`TPML_PCR_SELECTION`).

use crate::types::error::{Error, Result};
use crate::types::interface_types::HashingAlgorithm;
use crate::types::marshal::{decode_list, encode_list, impl_marshal, Decode, Encode, Reader};
use crate::types::structures::pcr::{PcrSelection, PcrSlot};

/// Banks per list (`HASH_COUNT` upper bound used for decoding).
const MAX_BANKS: usize = 16;

/// PCR selection list (`TPML_PCR_SELECTION`). Empty = no selection.
#[doc(alias = "TPML_PCR_SELECTION")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PcrSelectionList(Vec<PcrSelection>);

impl PcrSelectionList {
    /// Start a builder.
    pub fn builder() -> PcrSelectionListBuilder {
        PcrSelectionListBuilder::default()
    }

    /// One bank with the given PCR indices.
    pub fn from_indices(hash: HashingAlgorithm, indices: &[u8]) -> Result<Self> {
        let slots = indices
            .iter()
            .map(|&i| PcrSlot::try_from(i))
            .collect::<Result<Vec<_>>>()?;
        Self::builder().with_selection(hash, &slots).build()
    }

    /// Bank selections.
    pub fn selections(&self) -> &[PcrSelection] {
        &self.0
    }

    /// No banks selected.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Encode for PcrSelectionList {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_list(&self.0, out);
    }
}

impl Decode for PcrSelectionList {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(decode_list(r, MAX_BANKS)?))
    }
}

/// Builder for [`PcrSelectionList`].
#[derive(Debug, Default)]
pub struct PcrSelectionListBuilder {
    selections: Vec<PcrSelection>,
}

impl PcrSelectionListBuilder {
    /// Add a bank selection.
    pub fn with_selection(mut self, hash: HashingAlgorithm, slots: &[PcrSlot]) -> Self {
        self.selections.push(PcrSelection::new(hash, slots));
        self
    }

    /// Validate (non-NULL banks, no duplicate banks).
    pub fn build(self) -> Result<PcrSelectionList> {
        for (i, s) in self.selections.iter().enumerate() {
            if s.hash() == HashingAlgorithm::Null {
                return Err(Error::invalid("PCR bank must not be NULL"));
            }
            if self.selections[..i].iter().any(|o| o.hash() == s.hash()) {
                return Err(Error::invalid("duplicate PCR bank in selection"));
            }
        }
        Ok(PcrSelectionList(self.selections))
    }
}

impl_marshal!(PcrSelectionList);

#[cfg(test)]
mod tests {
    use super::PcrSelection;
    use super::*;
    use crate::types::marshal::{Marshal, Unmarshal};

    #[test]
    fn selection_encoding() {
        let l = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0, 7, 16]).unwrap();
        assert_eq!(l.to_tpm_bytes(), [0, 0, 0, 1, 0, 0x0b, 3, 0x81, 0x00, 0x01]);
        assert_eq!(
            PcrSelectionList::from_tpm_bytes(&l.to_tpm_bytes()).unwrap(),
            l
        );
        assert_eq!(l.selections()[0].indices(), vec![0, 7, 16]);
        assert_eq!(l.selections()[0].hash(), HashingAlgorithm::Sha256);
        assert_eq!(l.selections()[0].select_bytes(), &[0x81, 0, 1]);
        let wide = PcrSelectionList::from_indices(HashingAlgorithm::Sha1, &[24]).unwrap();
        assert_eq!(wide.selections()[0].select_bytes().len(), 4);
        assert!(PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[32]).is_err());
        assert!(PcrSelectionList::default().is_empty());
    }

    #[test]
    fn builder_rejects_duplicates_and_null() {
        let s = [PcrSlot::try_from(1).unwrap()];
        assert!(PcrSelectionList::builder()
            .with_selection(HashingAlgorithm::Sha256, &s)
            .with_selection(HashingAlgorithm::Sha256, &s)
            .build()
            .is_err());
        assert!(PcrSelectionList::builder()
            .with_selection(HashingAlgorithm::Null, &s)
            .build()
            .is_err());
        assert!(PcrSelection::decode(&mut Reader::new(&[0, 0x0b, 33])).is_err());
    }
}
