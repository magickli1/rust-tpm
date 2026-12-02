//! Public `Context::clear`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{AuthHandle, Context};

#[test]
fn clear_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::sessions_ok(1).unwrap()]));
    ctx.clear(AuthHandle::Lockout).unwrap();
}
