//! Public `Context::self_test`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::Context;

#[test]
fn self_test_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::success_empty()]));
    ctx.self_test(true).unwrap();
}
