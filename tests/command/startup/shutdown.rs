//! Public `Context::shutdown` (offline mock).

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, StartupType};

#[test]
fn shutdown_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::success_empty()]));
    ctx.shutdown(StartupType::Clear).unwrap();
}
