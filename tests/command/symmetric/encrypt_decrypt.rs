//! Public `Context::encrypt_decrypt`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::{Iv, SymmetricMode};
use rust_tpm::{Context, KeyHandle, MaxBuffer};

#[test]
fn encrypt_decrypt_mock_happy_path() {
    let out_data = [0x10u8, 0x20, 0x30, 0x40];
    let iv_out = [0u8; 16];
    let rsp = mock::encrypt_decrypt_sessions(&out_data, &iv_out, 1).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .encrypt_decrypt(
            KeyHandle::from_tpm(0x8000_0001),
            false,
            SymmetricMode::Cfb,
            Iv::try_from(vec![0u8; 16]).unwrap(),
            MaxBuffer::try_from(b"ping".as_slice()).unwrap(),
        )
        .unwrap();
    assert_eq!(out.out_data.as_bytes(), &out_data);
    assert_eq!(out.iv_out.as_bytes(), &iv_out);
}
