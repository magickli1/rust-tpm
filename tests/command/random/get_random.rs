//! Public `Context::get_random`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::Context;

#[test]
fn get_random_mock_happy_path() {
    let bytes = [0x11u8; 16];
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::get_random(&bytes)]));
    let out = ctx.get_random(16).unwrap();
    assert_eq!(out.as_bytes(), &bytes);
}

#[test]
fn get_random_zero_requests_empty_digest() {
    // Zero-length request still goes to the TPM; script an empty TPM2B.
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::get_random(&[])]));
    let out = ctx.get_random(0).unwrap();
    assert!(out.as_bytes().is_empty());
}
