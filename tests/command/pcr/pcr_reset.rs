//! Public `Context::pcr_reset`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, PcrHandle};

#[test]
fn pcr_reset_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::sessions_ok(1).unwrap()]));
    ctx.pcr_reset(PcrHandle::pcr(16).unwrap()).unwrap();
}
