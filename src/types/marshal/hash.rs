//! Hash helper for Name computation (SHA-2).

use sha2::{Sha256, Sha384, Sha512};

use crate::types::error::{Error, Result};
use crate::types::interface_types::HashingAlgorithm;

/// `H(parts[0] ‖ parts[1] ‖ …)` for supported hash algorithms.
pub(crate) fn digest(alg: HashingAlgorithm, parts: &[&[u8]]) -> Result<Vec<u8>> {
    fn run<D: sha2::Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = D::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }
    match alg {
        HashingAlgorithm::Sha256 => Ok(run::<Sha256>(parts)),
        HashingAlgorithm::Sha384 => Ok(run::<Sha384>(parts)),
        HashingAlgorithm::Sha512 => Ok(run::<Sha512>(parts)),
        _ => Err(Error::invalid(
            "hash algorithm not supported for Name (SHA-256/384/512 only)",
        )),
    }
}
