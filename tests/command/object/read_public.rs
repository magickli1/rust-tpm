//! Public `Context::read_public`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, ObjectHandle};

#[test]
fn read_public_mock_happy_path() {
    let public = rust_tpm::PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).unwrap();
    let name = public.name().unwrap();
    let rsp = mock::read_public(&public).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx.read_public(ObjectHandle::from(0x8000_0001)).unwrap();
    assert_eq!(out.name.as_bytes(), name.as_bytes());
    assert_eq!(out.out_public, public);
}
