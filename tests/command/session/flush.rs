//! Owned policy session flushes; loaded-session count stays stable after failure.

use crate::common::SwtpmInstance;
use rust_tpm::{
    with_owned_policy_session, CapabilityData, CapabilityType, Context, Error, StartupType,
    SwtpmTcti,
};

fn loaded_session_count(ctx: &mut Context<SwtpmTcti>) -> rust_tpm::Result<usize> {
    let page = ctx.get_capability(
        CapabilityType::Handles,
        rust_tpm::types::constants::TPM_HT_LOADED_SESSION,
        256,
    )?;
    Ok(match page.capability_data {
        CapabilityData::Handles(h) => h.len(),
        _ => {
            return Err(Error::OutcomeUnknown {
                command: None,
                source: None,
                reason: "expected handle capabilities for loaded sessions",
            });
        }
    })
}

#[test]
fn owned_session_flush_keeps_baseline_after_failure() {
    let swtpm = SwtpmInstance::start();
    let mut client = Context::with_tcti(SwtpmTcti::from_addr(&swtpm.command_addr()).expect("addr"));
    client.startup(StartupType::Clear).expect("Startup");

    let before = loaded_session_count(&mut client).expect("cap before");
    let err = with_owned_policy_session(&mut client, |_c| -> rust_tpm::Result<()> {
        Err(Error::InvalidInput {
            reason: "injected business failure",
        })
    })
    .expect_err("business failure");
    assert!(matches!(err, Error::InvalidInput { .. }));
    let after = loaded_session_count(&mut client).expect("cap after");
    assert_eq!(
        before, after,
        "loaded session count must return to baseline after owned-session failure"
    );

    for _ in 0..8 {
        let _ = with_owned_policy_session(&mut client, |_c| -> rust_tpm::Result<()> {
            Err(Error::InvalidInput { reason: "again" })
        });
    }
    let s = client
        .start_auth_session(
            None,
            None,
            rust_tpm::SessionType::Policy,
            rust_tpm::SymmetricDefinition::Null,
            rust_tpm::HashingAlgorithm::Sha256,
        )
        .expect("new session after leak stress");
    let h = s.session.handle().expect("policy handle");
    client.flush_context(h).expect("flush");
}
