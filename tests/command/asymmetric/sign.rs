//! Public `Context::sign`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::{HashcheckTicket, HashingAlgorithm, SignatureScheme};
use rust_tpm::{Context, Digest, KeyHandle};

#[test]
fn sign_mock_happy_path() {
    let sig = mock::ecdsa_sha256_signature();
    let rsp = mock::signature_sessions(&sig).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .sign(
            KeyHandle::from_tpm(0x8000_0001),
            Digest::try_from(vec![0x11u8; 32]).unwrap(),
            SignatureScheme::EcDsa(HashingAlgorithm::Sha256),
            HashcheckTicket::null(),
        )
        .unwrap();
    assert_eq!(out, sig);
}
