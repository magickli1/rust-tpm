//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::command::tpmi::AlgorithmId;
use crate::tcti::Tcti;

/// `TPM2_ZGen_2Phase` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ZGen2PhaseResponse {
    /// First Z point.
    pub out_z1: EccPoint,
    /// Second Z point.
    pub out_z2: EccPoint,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_ZGen_2Phase`. Returns [`ZGen2PhaseResponse`] (the two Z points).
    pub fn zgen_2phase(
        &mut self,
        key_a: KeyHandle,
        in_qs_b: EccPoint,
        in_qe_b: EccPoint,
        in_scheme: AlgorithmId,
        counter: u16,
    ) -> Result<ZGen2PhaseResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_Z_GEN_2_PHASE)
                .auth_handle(key_a)
                .param_sized(&in_qs_b)
                .param_sized(&in_qe_b)
                .param(&in_scheme)
                .param(&counter),
        )?;
        let out_z1 = rsp.read_sized()?;
        let out_z2 = rsp.read_sized()?;
        rsp.finish()?;
        Ok(ZGen2PhaseResponse { out_z1, out_z2 })
    }
}
