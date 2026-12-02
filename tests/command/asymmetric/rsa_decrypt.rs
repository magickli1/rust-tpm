//! Public `Context::rsa_decrypt`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::{AsymmetricScheme, HashingAlgorithm, PublicKeyRsa};
use rust_tpm::{Context, Data, KeyHandle};

#[test]
fn rsa_decrypt_mock_happy_path() {
    let pt = [0x07u8, 0x08];
    let rsp = mock::rsa_decrypt_sessions(&pt).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .rsa_decrypt(
            KeyHandle::from_tpm(0x8000_0001),
            PublicKeyRsa::try_from(vec![0x09, 0x09]).unwrap(),
            AsymmetricScheme::Oaep(HashingAlgorithm::Sha256),
            Data::default(),
        )
        .unwrap();
    assert_eq!(out.as_bytes(), &pt);
}
