//! Public `Context::pcr_event`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::types::Event;
use rust_tpm::{Context, Digest, DigestValues, HashingAlgorithm, PcrHandle};

#[test]
fn pcr_event_mock_happy_path() {
    let digests = DigestValues::new([(
        HashingAlgorithm::Sha256,
        Digest::try_from(vec![0x33u8; 32]).unwrap(),
    )])
    .unwrap();
    let rsp = mock::pcr_event_sessions(&digests).unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![rsp]));
    let out = ctx
        .pcr_event(
            PcrHandle::pcr(16).unwrap(),
            Event::try_from(b"boot".as_slice()).unwrap(),
        )
        .unwrap();
    assert_eq!(out, digests);
}
