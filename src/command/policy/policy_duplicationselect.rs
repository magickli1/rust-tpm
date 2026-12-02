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
    /// `TPM2_PolicyDuplicationSelect`. Binds `policy_session` to `object_name` and `new_parent_name`.
    pub fn policy_duplication_select(
        &mut self,
        policy_session: PolicySession,
        object_name: Name,
        new_parent_name: Name,
        include_object: bool,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_DUPLICATION_SELECT)
                .handle(policy_session)
                .param(&object_name)
                .param(&new_parent_name)
                .param(&include_object),
        )
    }
}
