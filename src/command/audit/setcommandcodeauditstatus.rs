use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::{HashingAlgorithm, Provision};
use crate::tcti::Tcti;
use crate::types::marshal::encode_list;

impl<T: Tcti> Context<T> {
    /// `TPM2_SetCommandCodeAuditStatus`. Enables audit for `set_list` and clears it for `clear_list` (`audit_alg`).
    pub fn set_command_code_audit_status(
        &mut self,
        auth: Provision,
        audit_alg: HashingAlgorithm,
        set_list: &[CommandCode],
        clear_list: &[CommandCode],
    ) -> Result<()> {
        let mut params = Vec::new();
        encode_list(set_list, &mut params);
        encode_list(clear_list, &mut params);
        self.execute(
            CommandRequest::new(TPM_CC_SET_COMMAND_CODE_AUDIT_STATUS)
                .auth_handle(auth.value())
                .param(&audit_alg)
                .param(&params[..]),
        )?
        .finish()
    }
}
