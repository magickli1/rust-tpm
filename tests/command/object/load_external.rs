//! Public `Context::load_external`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, Hierarchy, Sensitive};

#[test]
fn load_external_mock_happy_path() {
    let public = rust_tpm::PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).unwrap();
    let name = public.name().unwrap();
    let rsp = mock::load_external(0x8000_0003, &name);
    let empty = mock::success_empty();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp, empty]));
    let out = ctx
        .load_external(Sensitive::default(), public, Hierarchy::Null)
        .unwrap();
    assert_eq!(out.object_handle.value(), 0x8000_0003);
    assert_eq!(out.name.as_bytes(), name.as_bytes());
    drop(ctx);
}
