//! Public `Context::create_primary`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, Data, Hierarchy, PcrSelectionList, SensitiveCreate};

#[test]
fn create_primary_mock_happy_path() {
    let public = rust_tpm::PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).unwrap();
    let rsp = mock::create_primary_sessions(0x8000_0001, &public).unwrap();
    let empty = mock::success_empty();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp, empty]));
    let out = ctx
        .create_primary(
            Hierarchy::Owner,
            SensitiveCreate::default(),
            public.clone(),
            Data::default(),
            PcrSelectionList::default(),
        )
        .unwrap();
    assert_eq!(out.object_handle.value(), 0x8000_0001);
    assert_eq!(out.out_public, public);
    drop(ctx);
}
