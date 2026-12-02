//! Public `Context::nv_undefine_space`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, NvIndexHandle, Provision};

#[test]
fn nv_undefine_space_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::sessions_ok(1).unwrap()]));
    ctx.nv_undefine_space(Provision::Owner, NvIndexHandle::new(0x0100_00c3).unwrap())
        .unwrap();
}
