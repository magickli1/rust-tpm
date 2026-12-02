//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_ECDH_ZGen` → `outPoint`.
    pub fn ecdh_z_gen(&mut self, key_handle: KeyHandle, in_point: EccPoint) -> Result<EccPoint> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_ECDH_Z_GEN)
                .auth_handle(key_handle)
                .param_sized(&in_point),
        )?;
        let out = rsp.read_sized()?;
        rsp.finish()?;
        Ok(out)
    }
}
