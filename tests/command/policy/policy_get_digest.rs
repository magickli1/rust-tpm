//! Public `Context::policy_get_digest`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, PolicySession};

#[test]
fn policy_get_digest_mock_happy_path() {
    let digest = [0xabu8; 32];
    let rsp = mock::policy_digest(&digest).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .policy_get_digest(PolicySession::new(0x0300_0001).unwrap())
        .unwrap();
    assert_eq!(out.as_bytes(), &digest);
}
