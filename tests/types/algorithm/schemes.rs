//! Public marshal coverage for algorithm schemes.

use rust_tpm::types::constants::TPM_ALG_NULL;
use rust_tpm::types::{
    from_tpm_bytes, to_tpm_bytes, AlgorithmId, HashingAlgorithm, KeyedHashScheme,
};

#[test]
fn keyed_hash_scheme_null_roundtrip() {
    let scheme = KeyedHashScheme::Null;
    let bytes = to_tpm_bytes(&scheme);
    assert_eq!(from_tpm_bytes::<KeyedHashScheme>(&bytes).unwrap(), scheme);
}

#[test]
fn keyed_hash_scheme_rejects_truncated() {
    assert!(from_tpm_bytes::<KeyedHashScheme>(&[]).is_err());
    assert!(from_tpm_bytes::<KeyedHashScheme>(&[0x00]).is_err());
}

#[test]
fn keyed_hash_scheme_hmac_and_xor_roundtrip() {
    let hmac = KeyedHashScheme::Hmac(HashingAlgorithm::Sha256);
    let bytes = to_tpm_bytes(&hmac);
    assert_eq!(from_tpm_bytes::<KeyedHashScheme>(&bytes).unwrap(), hmac);

    let xor = KeyedHashScheme::Xor {
        hash: HashingAlgorithm::Sha256,
        kdf: AlgorithmId::new(TPM_ALG_NULL),
    };
    let bytes = to_tpm_bytes(&xor);
    assert_eq!(from_tpm_bytes::<KeyedHashScheme>(&bytes).unwrap(), xor);
}
