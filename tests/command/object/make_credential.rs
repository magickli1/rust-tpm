//! Public `Context::make_credential`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, Digest, KeyHandle, Name};

#[test]
fn make_credential_mock_happy_path() {
    let rsp = mock::make_credential_minimal().unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .make_credential(
            KeyHandle::from_tpm(0x8000_0001),
            Digest::try_from(vec![0xaa]).unwrap(),
            Name::try_from(vec![0x00, 0x0b, 0xbb]).unwrap(),
        )
        .unwrap();
    assert!(!out.credential_blob.as_bytes().is_empty());
    assert!(!out.secret.as_bytes().is_empty());
}
