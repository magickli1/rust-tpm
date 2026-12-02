//! Public `Context::encrypt_decrypt_2`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::{Iv, SymmetricMode};
use rust_tpm::{Context, KeyHandle, MaxBuffer};

#[test]
fn encrypt_decrypt_2_mock_happy_path() {
    let out_data = [0xaau8, 0xbb];
    let iv_out = [0x01u8];
    let rsp = mock::encrypt_decrypt_sessions(&out_data, &iv_out, 1).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .encrypt_decrypt_2(
            KeyHandle::from_tpm(0x8000_0001),
            MaxBuffer::try_from(b"xy".as_slice()).unwrap(),
            true,
            SymmetricMode::Cfb,
            Iv::try_from(vec![0x01]).unwrap(),
        )
        .unwrap();
    assert_eq!(out.out_data.as_bytes(), &out_data);
    assert_eq!(out.iv_out.as_bytes(), &iv_out);
}
