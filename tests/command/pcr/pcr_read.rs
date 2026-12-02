//! Public `Context::pcr_read`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, HashingAlgorithm, PcrSelectionList};

#[test]
fn pcr_read_mock_happy_path() {
    let digest = [0x22u8; 32];
    let rsp = mock::pcr_read_sha256(&[&digest]).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let sel = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0]).unwrap();
    let out = ctx.pcr_read(sel).unwrap();
    assert_eq!(out.pcr_values.digests().len(), 1);
    assert_eq!(out.pcr_values.digests()[0].as_bytes(), &digest);
}
