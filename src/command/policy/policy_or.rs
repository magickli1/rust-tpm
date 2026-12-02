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
    /// `TPM2_PolicyOR`. Updates `policy_session` when its digest matches one entry of `p_hash_list`.
    pub fn policy_or(
        &mut self,
        policy_session: PolicySession,
        p_hash_list: DigestList,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_OR)
                .handle(policy_session)
                .param(&p_hash_list),
        )
    }
}
