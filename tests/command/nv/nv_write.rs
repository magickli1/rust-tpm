//! Public `Context::nv_write`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, MaxNvBuffer, NvAuth, NvIndexHandle};

#[test]
fn nv_write_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::sessions_ok(1).unwrap()]));
    ctx.nv_write(
        NvAuth::Owner,
        NvIndexHandle::new(0x0100_00c3).unwrap(),
        MaxNvBuffer::try_from(vec![1, 2, 3, 4]).unwrap(),
        0,
    )
    .unwrap();
}
