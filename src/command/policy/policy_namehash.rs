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
    /// `TPM2_PolicyNameHash`. Binds `policy_session` to `name_hash`.
    pub fn policy_name_hash(
        &mut self,
        policy_session: PolicySession,
        name_hash: Digest,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_NAME_HASH)
                .handle(policy_session)
                .param(&name_hash),
        )
    }
}
