//! Offline public `Context::flush_context` (live flush stays under `flush.rs`).

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, ObjectHandle};

#[test]
fn flush_context_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::success_empty()]));
    ctx.flush_context(ObjectHandle::from(0x8000_0001)).unwrap();
}
