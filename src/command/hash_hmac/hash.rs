//! Part 3 — Hash, HMAC, and Event Sequence Commands.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::{Digest, HashcheckTicket, MaxBuffer};
use crate::command::tpmi::{HashingAlgorithm, Hierarchy};
use crate::tcti::Tcti;

/// `TPM2_Hash` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HashResponse {
    /// Digest.
    pub out_hash: Digest,
    /// Ticket proving the data did not start with `TPM_GENERATED_VALUE`.
    pub validation: HashcheckTicket,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_Hash`. Returns [`HashResponse`] (digest of `data` and a validation ticket).
    pub fn hash(
        &mut self,
        data: MaxBuffer,
        hash_alg: HashingAlgorithm,
        hierarchy: Hierarchy,
    ) -> Result<HashResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_HASH)
                .param(&data)
                .param(&hash_alg)
                .param(&hierarchy),
        )?;
        let out_hash = rsp.read()?;
        let validation = rsp.read()?;
        rsp.finish()?;
        Ok(HashResponse {
            out_hash,
            validation,
        })
    }
}
