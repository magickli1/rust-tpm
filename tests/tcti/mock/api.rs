//! Public API e2e against a mock TCTI (no live TPM).

use rust_tpm::command::Context;
use rust_tpm::mock;
use rust_tpm::{MockTcti, StartupType};

#[test]
fn facade_startup_and_get_random_via_mock_tcti() {
    let random_bytes = [0xaa, 0xbb, 0xcc, 0xdd];
    let mut ctx = Context::with_tcti(MockTcti::from_responses(vec![
        mock::success_empty(),
        mock::get_random(&random_bytes),
    ]));

    ctx.startup(StartupType::Clear)
        .expect("TPM2_Startup Clear via public Context");
    let digest = ctx
        .get_random(random_bytes.len() as u16)
        .expect("TPM2_GetRandom via public Context");
    assert_eq!(digest.as_bytes(), &random_bytes);
}

#[test]
fn facade_rejects_when_mock_responses_exhausted() {
    let mut ctx = Context::with_tcti(MockTcti::from_responses(vec![mock::success_empty()]));
    ctx.startup(StartupType::Clear).expect("startup");
    let err = ctx
        .get_random(1)
        .expect_err("second command needs another mock response");
    assert!(
        err.to_string().contains("exhausted") || err.to_string().contains("tcti"),
        "unexpected error: {err}"
    );
}
