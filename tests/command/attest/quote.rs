//! Public `Context::quote`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, Data, HashingAlgorithm, KeyHandle, PcrSelectionList, SignatureScheme};

#[test]
fn quote_mock_happy_path() {
    let sig = mock::ecdsa_sha256_signature();
    let rsp = mock::quote_sessions(&sig).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .quote(
            KeyHandle::from_tpm(0x8000_0001),
            Data::default(),
            SignatureScheme::EcDsa(HashingAlgorithm::Sha256),
            PcrSelectionList::default(),
        )
        .unwrap();
    assert_eq!(out.signature, sig);
}
