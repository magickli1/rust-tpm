//! Part 3 — Asymmetric Algorithm Commands (RSA, ECC, ECDH, Sign, Verify, Commit, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::*;
use crate::command::tpmi::EccCurve;
use crate::tcti::Tcti;

/// `TPM2_EC_Ephemeral` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EcEphemeralResponse {
    /// Ephemeral public point Q.
    pub q: EccPoint,
    /// Ephemeral key counter.
    pub counter: u16,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_EC_Ephemeral`. Returns [`EcEphemeralResponse`] (public point and counter) on `curve_id`.
    pub fn ec_ephemeral(&mut self, curve_id: EccCurve) -> Result<EcEphemeralResponse> {
        let mut rsp = self.execute(CommandRequest::new(TPM_CC_EC_EPHEMERAL).param(&curve_id))?;
        let q = rsp.read_sized()?;
        let counter = rsp.read()?;
        rsp.finish()?;
        Ok(EcEphemeralResponse { q, counter })
    }
}
