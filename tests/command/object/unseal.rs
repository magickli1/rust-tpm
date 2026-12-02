//! Public `Context::unseal`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, ObjectHandle};

#[test]
fn unseal_mock_happy_path() {
    let rsp = mock::unseal_sessions(b"payload").unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx.unseal(ObjectHandle::from(0x8000_0003)).unwrap();
    assert_eq!(out.as_bytes(), b"payload");
}
