//! Public `Context::pcr_extend`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, Digest, DigestValues, HashingAlgorithm, PcrHandle};

#[test]
fn pcr_extend_mock_happy_path() {
    let digests = DigestValues::new([(
        HashingAlgorithm::Sha256,
        Digest::try_from(vec![0x33u8; 32]).unwrap(),
    )])
    .unwrap();
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::sessions_ok(1).unwrap()]));
    ctx.pcr_extend(PcrHandle::pcr(0).unwrap(), digests).unwrap();
}
