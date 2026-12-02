//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

/// `TPM2_ECDH_KeyGen` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EcdhKeyGenResponse {
    /// Z point.
    pub z_point: EccPoint,
    /// Public point.
    pub pub_point: EccPoint,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_ECDH_KeyGen`. Returns [`EcdhKeyGenResponse`] (ephemeral public point and Z point) for `key_handle`.
    pub fn ecdh_key_gen(&mut self, key_handle: KeyHandle) -> Result<EcdhKeyGenResponse> {
        let mut rsp = self.execute(CommandRequest::new(TPM_CC_ECDH_KEY_GEN).handle(key_handle))?;
        let z_point = rsp.read_sized()?;
        let pub_point = rsp.read_sized()?;
        rsp.finish()?;
        Ok(EcdhKeyGenResponse { z_point, pub_point })
    }
}
