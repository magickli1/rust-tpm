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
    /// `TPM2_PolicyTemplate`. Binds `policy_session` to `template_hash`.
    pub fn policy_template(
        &mut self,
        policy_session: PolicySession,
        template_hash: Digest,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_TEMPLATE)
                .handle(policy_session)
                .param(&template_hash),
        )
    }
}
