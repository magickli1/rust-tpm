//! Public `Context::start_auth_session` coverage (mirrors `src/command/session`).

use rust_tpm::mock;
use rust_tpm::{Context, HashingAlgorithm, SessionType, SymmetricDefinition, Tcti};

struct MockTcti {
    responses: Vec<Vec<u8>>,
    i: usize,
}

impl Tcti for MockTcti {
    fn transmit(&mut self, _command: &[u8]) -> std::result::Result<Vec<u8>, rust_tpm::tcti::Error> {
        let r = self
            .responses
            .get(self.i)
            .cloned()
            .expect("mock response exhausted");
        self.i += 1;
        Ok(r)
    }
}

#[test]
fn start_auth_session_rejects_null_hash() {
    let mut ctx = Context::with_tcti(MockTcti {
        responses: vec![],
        i: 0,
    });
    let err = ctx
        .start_auth_session(
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::Null,
            HashingAlgorithm::Null,
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("TPM_ALG_NULL"),
        "unexpected error: {err}"
    );
}

#[test]
fn start_auth_session_hmac_mock_happy_path() {
    let rsp = mock::start_auth_session_response(0x0200_0001).unwrap();
    // Extra empty: `Context` drop may FlushContext for tracked sessions.
    let empty = mock::success_empty();
    let mut ctx = Context::with_tcti(MockTcti {
        responses: vec![rsp, empty],
        i: 0,
    });
    let out = ctx
        .start_auth_session(
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )
        .unwrap();
    assert_eq!(
        out.session.handle().expect("hmac session handle").value(),
        0x0200_0001
    );
    drop(ctx);
}
