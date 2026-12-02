//! PCR commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::PcrHandle;
use crate::command::structures::Digest;
use crate::command::tpmi::{AuthHandle, HashingAlgorithm};
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_PCR_SetAuthPolicy` (platform authorization).
    pub fn pcr_set_auth_policy(
        &mut self,
        auth_handle: AuthHandle,
        auth_policy: Digest,
        hash_alg: HashingAlgorithm,
        pcr_num: PcrHandle,
    ) -> Result<()> {
        self.execute(
            CommandRequest::new(TPM_CC_PCR_SET_AUTH_POLICY)
                .auth_handle(auth_handle.value())
                .param(&auth_policy)
                .param(&hash_alg)
                .param(&pcr_num),
        )?
        .finish()
    }
}
