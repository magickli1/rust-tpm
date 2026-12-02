//! Public `Context::verify_signature`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::VerifiedTicket;
use rust_tpm::{Context, Digest, KeyHandle};

#[test]
fn verify_signature_mock_happy_path() {
    let sig = mock::ecdsa_sha256_signature();
    let rsp = mock::verify_signature_ticket();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let ticket = ctx
        .verify_signature(
            KeyHandle::from_tpm(0x8000_0001),
            Digest::try_from(vec![0x22u8; 32]).unwrap(),
            sig,
        )
        .unwrap();
    assert_eq!(ticket, VerifiedTicket::null());
}
