//! Command/session audit digests + GetTime against a live swtpm.
//!
//! Expects swtpm listening on the TCTI from `TCTI` / `TPM2TOOLS_TCTI`, or the
//! default `swtpm:host=127.0.0.1,port=2321`.
//!
//! ```sh
//! # Terminal 1 — match tests/common SwtpmInstance flags (ports 2321/2322):
//! STATE=$(mktemp -d)
//! swtpm socket --tpm2 -p 2321 --ctrl type=tcp,port=2322 \
//!   --flags not-need-init --tpmstate "dir=${STATE}" \
//!   --locality allow-set-locality
//!
//! # Terminal 2:
//! cargo run --example audit
//! ```

use rust_tpm::command::sessions::SessionAttributes;
use rust_tpm::types::constants::{CommandCode, TPM_CC_GET_RANDOM};
use rust_tpm::types::AttestInfo;
use rust_tpm::{
    AuthHandle, Data, HashingAlgorithm, Provision, SessionType, SignatureScheme,
    SymmetricDefinition,
};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    ctx.set_command_code_audit_status(
        Provision::Owner,
        HashingAlgorithm::Null,
        &[CommandCode::from(TPM_CC_GET_RANDOM)],
        &[],
    )?;
    let mut session = ctx
        .start_auth_session(
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )?
        .session;
    session.set_attributes(SessionAttributes::CONTINUE_SESSION | SessionAttributes::AUDIT);
    ctx.execute_with_session(Some(&mut session), |c| c.get_random(16))?;

    let command_audit = ctx.get_command_audit_digest(
        AuthHandle::Endorsement,
        None,
        Data::default(),
        SignatureScheme::Null,
    )?;
    assert!(matches!(
        command_audit.audit_info.attested(),
        AttestInfo::CommandAudit { .. }
    ));
    let handle = session.handle().expect("audit session handle");
    let session_audit = ctx.get_session_audit_digest(
        AuthHandle::Endorsement,
        None,
        handle,
        Data::default(),
        SignatureScheme::Null,
    )?;
    assert!(matches!(
        session_audit.audit_info.attested(),
        AttestInfo::SessionAudit { .. }
    ));
    ctx.flush_context(handle)?;

    let time = ctx.get_time(
        AuthHandle::Endorsement,
        None,
        Data::default(),
        SignatureScheme::Null,
    )?;
    assert!(matches!(
        time.attestation.attested(),
        AttestInfo::Time { .. }
    ));
    println!("audit: command/session digests + get_time ok");
    Ok(())
}
