//! Public `Context::nv_read_public`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::{HashingAlgorithm, NvIndexAttributes, NvIndexHandle, NvPublicBuilder};
use rust_tpm::Context;

#[test]
fn nv_read_public_mock_happy_path() {
    let index = NvIndexHandle::new(0x0100_00c3).unwrap();
    let nv_public = NvPublicBuilder::default()
        .with_nv_index(index)
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(NvIndexAttributes::owner_read_write())
        .with_data_size(8)
        .build()
        .unwrap();
    let name = nv_public.name().unwrap();
    let rsp = mock::nv_read_public(&nv_public).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx.nv_read_public(index).unwrap();
    assert_eq!(out.nv_public, nv_public);
    assert_eq!(out.nv_name, name);
}
