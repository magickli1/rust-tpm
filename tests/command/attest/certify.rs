//! Public `Context::certify`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, Data, HashingAlgorithm, KeyHandle, ObjectHandle, SignatureScheme};

#[test]
fn certify_mock_happy_path() {
    let sig = mock::ecdsa_sha256_signature();
    let rsp = mock::certify_sessions(&sig).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .certify(
            ObjectHandle::from(0x8000_0002),
            Some(KeyHandle::from_tpm(0x8000_0001)),
            Data::default(),
            SignatureScheme::EcDsa(HashingAlgorithm::Sha256),
        )
        .unwrap();
    assert_eq!(out.signature, sig);
}
