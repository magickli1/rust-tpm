//! Public `Context::create`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::EccCurve;
use rust_tpm::{Context, Data, KeyHandle, PcrSelectionList, PublicBuilder, SensitiveCreate};

#[test]
fn create_mock_happy_path() {
    let public = PublicBuilder::ecc_signing(EccCurve::NistP256).unwrap();
    let rsp = mock::create_sessions(&public).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .create(
            KeyHandle::from_tpm(0x8000_0001),
            SensitiveCreate::default(),
            public.clone(),
            Data::default(),
            PcrSelectionList::default(),
        )
        .unwrap();
    assert_eq!(out.out_public, public);
    assert!(!out.out_private.as_bytes().is_empty());
}
