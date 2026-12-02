//! Public `Context::policy_auth_value`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, PolicySession};

#[test]
fn policy_auth_value_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::success_empty()]));
    ctx.policy_auth_value(PolicySession::new(0x0300_0001).unwrap())
        .unwrap();
}
