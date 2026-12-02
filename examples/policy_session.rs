//! Policy session + Policy* helpers against a live swtpm.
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
//! cargo run --example policy_session
//! ```

use rust_tpm::types::constants::{CommandCode, TPM_CC_UNSEAL};
use rust_tpm::{Digest, HashingAlgorithm, PcrSelectionList, SessionType, SymmetricDefinition};

include!("support/connect.rs");

fn main() -> rust_tpm::Result<()> {
    let mut ctx = connect()?;

    let session = ctx
        .start_auth_session(
            None,
            None,
            SessionType::Policy,
            SymmetricDefinition::Null,
            HashingAlgorithm::Sha256,
        )?
        .session;
    let policy = session.policy().expect("policy session");
    let initial = ctx.policy_get_digest(policy)?;
    ctx.policy_command_code(policy, CommandCode::from(TPM_CC_UNSEAL))?;
    ctx.policy_auth_value(policy)?;
    assert_ne!(ctx.policy_get_digest(policy)?, initial);
    ctx.policy_restart(policy)?;
    assert_eq!(ctx.policy_get_digest(policy)?, initial);
    ctx.policy_password(policy)?;
    assert_ne!(ctx.policy_get_digest(policy)?, initial);
    ctx.policy_restart(policy)?;
    let selection = PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0])?;
    ctx.policy_pcr(policy, Digest::default(), selection)?;
    assert_ne!(ctx.policy_get_digest(policy)?, initial);

    ctx.flush_context(session.handle().expect("session handle"))?;
    println!("policy_session: policy helpers ok");
    Ok(())
}
