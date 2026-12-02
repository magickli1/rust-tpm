//! Public `Context::get_capability`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::{CapabilityData, CapabilityType};
use rust_tpm::Context;

#[test]
fn get_capability_mock_happy_path() {
    let data = CapabilityData::Handles(vec![0x8100_0001, 0x8100_0002]);
    let rsp = mock::get_capability(false, &data);
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .get_capability(CapabilityType::Handles, 0x8100_0000, 8)
        .unwrap();
    assert!(!out.more_data);
    assert_eq!(out.capability_data, data);
}
