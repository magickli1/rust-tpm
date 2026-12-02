//! Public `Context::policy_pcr`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, Digest, HashingAlgorithm, PcrSelectionList, PolicySession};

#[test]
fn policy_pcr_mock_happy_path() {
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::success_empty()]));
    let session = PolicySession::new(0x0300_0001).unwrap();
    let sel = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0, 1]).unwrap();
    ctx.policy_pcr(session, Digest::default(), sel).unwrap();
}
