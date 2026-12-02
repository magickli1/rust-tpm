//! Enhanced-authorization (policy) commands.
//!
//! PolicyAuthValue / PolicyPassword mark the session so the executor sends
//! an HMAC or the clear authValue the next time the session authorizes an
//! entity; PolicyRestart clears the mark.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::{NvIndexHandle, PolicySession};
use crate::command::tpmi::NvAuth;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PolicyAuthorizeNV`. Includes the policy of `nv_index` into `policy_session`.
    pub fn policy_authorize_nv(
        &mut self,
        auth_handle: NvAuth,
        nv_index: NvIndexHandle,
        policy_session: PolicySession,
    ) -> Result<()> {
        self.policy_simple(
            CommandRequest::new(TPM_CC_POLICY_AUTHORIZE_NV)
                .auth_handle(auth_handle.value())
                .handle(nv_index)
                .handle(policy_session),
        )
    }
}
