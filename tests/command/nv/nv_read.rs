//! Public `Context::nv_read`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, NvAuth, NvIndexHandle};

#[test]
fn nv_read_mock_happy_path() {
    let rsp = mock::nv_read_payload(&[1, 2, 3, 4]).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .nv_read(
            NvAuth::Owner,
            NvIndexHandle::new(0x0100_00c3).unwrap(),
            4,
            0,
        )
        .unwrap();
    assert_eq!(out.as_bytes(), &[1, 2, 3, 4]);
}
