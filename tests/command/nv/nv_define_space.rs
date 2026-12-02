//! Public `Context::nv_define_space`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::{HashingAlgorithm, NvIndexAttributes, NvIndexHandle, NvPublicBuilder};
use rust_tpm::{Context, Provision};

#[test]
fn nv_define_space_mock_happy_path() {
    let nv_pub = NvPublicBuilder::default()
        .with_nv_index(NvIndexHandle::new(0x0100_00c3).unwrap())
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(NvIndexAttributes::owner_read_write())
        .with_data_size(4)
        .build()
        .unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::sessions_ok(1).unwrap()]));
    ctx.nv_define_space(Provision::Owner, None, nv_pub).unwrap();
}
