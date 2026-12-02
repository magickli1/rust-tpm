//! Shared Name validation for object commands.

use crate::command::error::Result;
use crate::command::structures::{Name, Public};

pub(crate) const NAME_MISMATCH: &str = "returned Name does not match the returned public area";

/// `Ok(true)` when `name` is the Name of `public`.
///
/// A failure to compute the local Name is returned. It is not treated as a match.
pub(crate) fn name_matches(public: &Public, name: &Name) -> Result<bool> {
    Ok(public.name()? == *name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::structures::{PublicBuilder, PublicParameters};
    use crate::command::tpmi::HashingAlgorithm;
    use crate::types::KeyedHashScheme;

    fn keyed_hash(alg: HashingAlgorithm) -> Public {
        PublicBuilder::new(PublicParameters::KeyedHash(KeyedHashScheme::Null))
            .with_name_alg(alg)
            .build()
            .unwrap()
    }

    #[test]
    fn sha2_names_match_and_mismatch() {
        for alg in [
            HashingAlgorithm::Sha256,
            HashingAlgorithm::Sha384,
            HashingAlgorithm::Sha512,
        ] {
            let public = keyed_hash(alg);
            let name = public.name().unwrap();
            assert!(name_matches(&public, &name).unwrap(), "{alg}");
            let mut raw = name.as_bytes().to_vec();
            let last = raw.len() - 1;
            raw[last] ^= 0xff;
            let other = Name::try_from(raw).unwrap();
            assert!(!name_matches(&public, &other).unwrap(), "{alg}");
        }
    }

    #[test]
    fn uncomputable_name_is_not_a_match() {
        let public = keyed_hash(HashingAlgorithm::Sha1);
        let err = name_matches(&public, &Name::from_handle(0x4000_0001)).unwrap_err();
        assert!(err.to_string().contains("SHA-256/384/512"), "{err}");
    }
}
