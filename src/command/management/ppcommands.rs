use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::tpmi::AuthHandle;
use crate::tcti::Tcti;
use crate::types::marshal::encode_list;

impl<T: Tcti> Context<T> {
    /// `TPM2_PP_Commands` (platform authorization).
    pub fn pp_commands(
        &mut self,
        auth: AuthHandle,
        set_list: &[CommandCode],
        clear_list: &[CommandCode],
    ) -> Result<()> {
        let mut params = Vec::new();
        encode_list(set_list, &mut params);
        encode_list(clear_list, &mut params);
        self.execute(
            CommandRequest::new(TPM_CC_PP_COMMANDS)
                .auth_handle(auth.value())
                .param(&params[..]),
        )?
        .finish()
    }
}
