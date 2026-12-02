//! Public `Context::hash`.

use crate::mock_tcti::MockTcti;
use rust_tpm::mock;
use rust_tpm::{Context, HashingAlgorithm, Hierarchy, MaxBuffer};

#[test]
fn hash_mock_happy_path() {
    let digest = [0x44u8; 32];
    let mut ctx = Context::with_tcti(MockTcti::new(vec![mock::hash_digest(&digest)]));
    let out = ctx
        .hash(
            MaxBuffer::try_from(b"abc".as_slice()).unwrap(),
            HashingAlgorithm::Sha256,
            Hierarchy::Null,
        )
        .unwrap();
    assert_eq!(out.out_hash.as_bytes(), &digest);
}
