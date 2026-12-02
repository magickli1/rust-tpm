//! Digest sizes and PCR extend for algorithms carried in event logs.
//!
//! ASCII IMA template hashes do not carry a TPM algorithm id. A 32-byte
//! value is the SHA-256 bank used by pinned `ima-ng` measurements (SM3 is
//! the same width and is not in that set).

use crate::types::interface_types::HashingAlgorithm;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::eventlog::error::EventLogError;

/// Registry digest length for a TPM hash id (`None` for non-hash ids).
pub(crate) fn tpm_digest_len(alg: u16) -> Option<usize> {
    let n = HashingAlgorithm::try_from(alg).ok()?.digest_size();
    if n == 0 {
        None
    } else {
        Some(n)
    }
}

/// Algorithm id implied by an IMA template-hash width.
pub(crate) fn alg_for_digest_len(len: usize) -> Option<u16> {
    match len {
        20 => Some(HashingAlgorithm::Sha1.id()),
        32 => Some(HashingAlgorithm::Sha256.id()),
        48 => Some(HashingAlgorithm::Sha384.id()),
        64 => Some(HashingAlgorithm::Sha512.id()),
        _ => None,
    }
}

/// `Hash(prev || digest)` for one PCR bank.
pub(crate) fn extend(alg: u16, prev: &[u8], digest: &[u8]) -> Result<Vec<u8>, EventLogError> {
    let n = tpm_digest_len(alg).ok_or(EventLogError::InvalidData {
        reason: "unsupported pcr bank",
    })?;
    if prev.len() != n || digest.len() != n {
        return Err(EventLogError::InvalidData {
            reason: "digest len",
        });
    }
    hash_chunks(alg, &[prev, digest])
}

/// Hash concatenation of `chunks` with `alg`.
pub(crate) fn hash_chunks(alg: u16, chunks: &[&[u8]]) -> Result<Vec<u8>, EventLogError> {
    Ok(match alg {
        x if x == HashingAlgorithm::Sha1.id() => hash_with(Sha1::new(), chunks),
        x if x == HashingAlgorithm::Sha256.id() => hash_with(Sha256::new(), chunks),
        x if x == HashingAlgorithm::Sha384.id() => hash_with(Sha384::new(), chunks),
        x if x == HashingAlgorithm::Sha512.id() => hash_with(Sha512::new(), chunks),
        _ => {
            return Err(EventLogError::InvalidData {
                reason: "unsupported pcr bank",
            });
        }
    })
}

fn hash_with(mut hasher: impl sha2::Digest, chunks: &[&[u8]]) -> Vec<u8> {
    for chunk in chunks {
        hasher.update(chunk);
    }
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_len_and_alg_round_trip_widths() {
        assert_eq!(tpm_digest_len(HashingAlgorithm::Sha1.id()), Some(20));
        assert_eq!(tpm_digest_len(HashingAlgorithm::Sha256.id()), Some(32));
        assert_eq!(tpm_digest_len(HashingAlgorithm::Sha384.id()), Some(48));
        assert_eq!(tpm_digest_len(HashingAlgorithm::Sha512.id()), Some(64));
        assert_eq!(alg_for_digest_len(20), Some(HashingAlgorithm::Sha1.id()));
        assert_eq!(alg_for_digest_len(32), Some(HashingAlgorithm::Sha256.id()));
        assert_eq!(alg_for_digest_len(48), Some(HashingAlgorithm::Sha384.id()));
        assert_eq!(alg_for_digest_len(64), Some(HashingAlgorithm::Sha512.id()));
        assert_eq!(alg_for_digest_len(7), None);
    }

    #[test]
    fn extend_sha256_matches_hash_chunks() {
        let alg = HashingAlgorithm::Sha256.id();
        let prev = [0x11u8; 32];
        let digest = [0x22u8; 32];
        let got = extend(alg, &prev, &digest).unwrap();
        let expect = hash_chunks(alg, &[&prev, &digest]).unwrap();
        assert_eq!(got, expect);
        assert_eq!(got.len(), 32);
    }

    #[test]
    fn extend_rejects_len_mismatch_and_unknown_alg() {
        let alg = HashingAlgorithm::Sha256.id();
        assert!(extend(alg, &[0u8; 16], &[0u8; 32]).is_err());
        assert!(extend(0xffff, &[0u8; 32], &[0u8; 32]).is_err());
        assert!(hash_chunks(0xffff, &[&[0u8; 1]]).is_err());
    }
}
