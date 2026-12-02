//! Enhanced-authorization (policy) commands.
//!
//! PolicyAuthValue / PolicyPassword mark the session so the executor sends
//! an HMAC or the clear authValue the next time the session authorizes an
//! entity; PolicyRestart clears the mark.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PolicySession;
use crate::command::structures::*;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PolicyPCR` (`pcr_digest` empty = use current PCR values).
    pub fn policy_pcr(
        &mut self,
        policy_session: PolicySession,
        pcr_digest: Digest,
        pcrs: PcrSelectionList,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_PCR)
                .handle(policy_session)
                .param(&pcr_digest)
                .param(&pcrs),
        )
    }
}
