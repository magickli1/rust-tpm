//! Part 3 — Attached Components.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::ObjectHandle;
use crate::command::structures::MaxBuffer;
use crate::command::tpmi::NvAuth;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_AC_Send`. Returns the attached-component output ([`crate::types::ac::AcOutput`]).
    pub fn ac_send(
        &mut self,
        send_object: impl Into<ObjectHandle>,
        auth_handle: NvAuth,
        component: impl Into<ObjectHandle>,
        data_in: MaxBuffer,
    ) -> Result<crate::types::ac::AcOutput> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_AC_SEND)
                .auth_handle(send_object.into())
                .auth_handle(auth_handle.value())
                .handle(component.into())
                .param(&data_in),
        )?;
        let out = rsp.read()?;
        rsp.finish()?;
        Ok(out)
    }
}
