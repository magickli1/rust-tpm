//! Public `Context::load`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, KeyHandle, Private};

#[test]
fn load_mock_happy_path() {
    let public = rust_tpm::PublicBuilder::ecc_storage(rust_tpm::EccCurve::NistP256).unwrap();
    let name = public.name().unwrap();
    let rsp = mock::load_sessions(0x8000_0002, &name).unwrap();
    let empty = mock::success_empty();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp, empty]));
    let out = ctx
        .load(
            KeyHandle::from_tpm(0x8000_0001),
            Private::try_from(vec![0x01, 0x02]).unwrap(),
            public,
        )
        .unwrap();
    assert_eq!(out.value(), 0x8000_0002);
    assert_eq!(ctx.tr_get_name(out).unwrap().as_bytes(), name.as_bytes());
    drop(ctx);
}
