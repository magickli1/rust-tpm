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

#[test]
fn nv_read_full_rejects_chunks_with_a_different_size() {
    use rust_tpm::{Error, HashingAlgorithm, NvIndexAttributes, NvPublicBuilder};

    let index = NvIndexHandle::new(0x0100_00c3).unwrap();
    let public = NvPublicBuilder::default()
        .with_nv_index(index)
        .with_name_alg(HashingAlgorithm::Sha256)
        .with_attributes(NvIndexAttributes::owner_read_write())
        .with_data_size(4)
        .build()
        .unwrap();
    for payload in [&[1, 2, 3][..], &[1, 2, 3, 4, 5][..]] {
        let mut ctx = Context::with_tcti(MockTcti::new(vec![
            mock::nv_read_public(&public).unwrap(),
            mock::nv_read_payload(payload).unwrap(),
        ]));
        assert!(matches!(
            rust_tpm::abstraction::nv::nv_read_full(&mut ctx, NvAuth::Owner, index),
            Err(Error::ResponseUnverified { .. })
        ));
    }
}
