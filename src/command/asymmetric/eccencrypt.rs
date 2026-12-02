//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

/// `TPM2_ECC_Encrypt` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EccEncryptResponse {
    /// C1 point.
    pub c1: EccPoint,
    /// C2 encrypted payload.
    pub c2: MaxBuffer,
    /// C3 integrity digest.
    pub c3: Digest,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_ECC_Encrypt`. Returns [`EccEncryptResponse`] (C1, C2, and C3) for `plaintext`.
    pub fn ecc_encrypt(
        &mut self,
        key_handle: KeyHandle,
        plaintext: MaxBuffer,
        in_scheme: KdfScheme,
    ) -> Result<EccEncryptResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_ECC_ENCRYPT)
                .handle(key_handle)
                .param(&plaintext)
                .param(&in_scheme),
        )?;
        let c1 = rsp.read_sized()?;
        let c2 = rsp.read()?;
        let c3 = rsp.read()?;
        rsp.finish()?;
        Ok(EccEncryptResponse { c1, c2, c3 })
    }
}
