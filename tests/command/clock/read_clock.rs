//! Public `Context::read_clock`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::Context;

#[test]
fn read_clock_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::read_clock(42, 99)]));
    let info = ctx.read_clock().unwrap();
    assert_eq!(info.time, 42);
    assert_eq!(info.clock_info.clock, 99);
    assert!(info.clock_info.safe);
}
