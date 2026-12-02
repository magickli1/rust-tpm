//! Public `Context::rsa_encrypt`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::{AsymmetricScheme, HashingAlgorithm, PublicKeyRsa};
use rust_tpm::{Context, Data, KeyHandle};

#[test]
fn rsa_encrypt_mock_happy_path() {
    let ct = [0x09u8, 0x09];
    let rsp = mock::rsa_message(&ct).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .rsa_encrypt(
            KeyHandle::from_tpm(0x8000_0001),
            PublicKeyRsa::try_from(vec![0x01]).unwrap(),
            AsymmetricScheme::Oaep(HashingAlgorithm::Sha256),
            Data::default(),
        )
        .unwrap();
    assert_eq!(out.as_bytes(), &ct);
}
