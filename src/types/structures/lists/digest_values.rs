//! Per-bank digest list (`TPML_DIGEST_VALUES`).

use crate::types::error::{Error, Result};
use crate::types::interface_types::HashingAlgorithm;
use crate::types::marshal::{decode_list, encode_list, impl_marshal, Decode, Encode, Reader};
use crate::types::structures::digest::Digest;
use crate::types::structures::digest::TaggedHash;

/// Banks per list (`HASH_COUNT` upper bound used for decoding).
const MAX_BANKS: usize = 16;

/// Per-bank digests for PCR_Extend / PCR_Event (`TPML_DIGEST_VALUES`).
#[doc(alias = "TPML_DIGEST_VALUES")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DigestValues(Vec<TaggedHash>);

impl DigestValues {
    /// Build from `(algorithm, digest)` pairs; each digest must match its algorithm size.
    pub fn new(values: impl IntoIterator<Item = (HashingAlgorithm, Digest)>) -> Result<Self> {
        let v = values
            .into_iter()
            .map(|(h, d)| TaggedHash::new(h, d))
            .collect::<Result<Vec<_>>>()?;
        if v.len() > MAX_BANKS {
            return Err(Error::invalid("too many PCR digests"));
        }
        Ok(Self(v))
    }

    /// Entries.
    pub fn values(&self) -> &[TaggedHash] {
        &self.0
    }
}

impl Encode for DigestValues {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_list(&self.0, out);
    }
}

impl Decode for DigestValues {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(decode_list(r, MAX_BANKS)?))
    }
}

impl_marshal!(DigestValues);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::marshal::{Marshal, Unmarshal};
    use crate::types::structures::digest::TaggedHash;
    use crate::types::DigestList;

    #[test]
    fn digest_lists() {
        let d = Digest::try_from(vec![0xAAu8; 32]).unwrap();
        let l = DigestList::try_from(vec![d.clone(), d.clone()]).unwrap();
        assert_eq!(DigestList::from_tpm_bytes(&l.to_tpm_bytes()).unwrap(), l);
        assert_eq!(l.digests().len(), 2);
        assert!(DigestList::try_from(vec![d.clone(); 9]).is_err());
        let v = DigestValues::new([(HashingAlgorithm::Sha256, d.clone())]).unwrap();
        let b = v.to_tpm_bytes();
        assert_eq!(&b[..6], &[0, 0, 0, 1, 0, 0x0b]);
        assert_eq!(b.len(), 4 + 2 + 32);
        assert_eq!(DigestValues::from_tpm_bytes(&b).unwrap(), v);
        assert_eq!(v.values()[0].digest(), &d);
        assert_eq!(v.values()[0].hash(), HashingAlgorithm::Sha256);
        assert!(DigestValues::new([(HashingAlgorithm::Sha1, d.clone())]).is_err());
        assert!(DigestValues::new(vec![(HashingAlgorithm::Sha256, d); 17]).is_err());
        let null = TaggedHash::from_tpm_bytes(&[0, 0x10]).unwrap();
        assert_eq!(null.hash(), HashingAlgorithm::Null);
    }
}
