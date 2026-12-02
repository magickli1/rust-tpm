//! Public `Context::hmac`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, HashingAlgorithm, KeyHandle, MaxBuffer};

#[test]
fn hmac_mock_happy_path() {
    let mac = [0x55u8; 32];
    let rsp = mock::hmac_out(&mac).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .hmac(
            KeyHandle::from_tpm(0x8000_0001),
            MaxBuffer::try_from(b"msg".as_slice()).unwrap(),
            HashingAlgorithm::Sha256,
        )
        .unwrap();
    assert_eq!(out.as_bytes(), &mac);
}
