//! Part 3 — Attestation Commands (`TPM2_Quote`, `TPM2_Certify`, audit digests, …).

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::handles::KeyHandle;
use crate::command::structures::*;
use crate::tcti::Tcti;

/// `TPM2_Quote` outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuoteResponse {
    /// Quoted attestation structure.
    pub quoted: Attest,
    /// Signature over `quoted`.
    pub signature: Signature,
}

impl<T: Tcti> Context<T> {
    /// `TPM2_Quote`. Returns [`QuoteResponse`]: attestation over `pcr_select`, signed by `sign_handle`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM and a signing key already loaded at `sign_handle`.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{
    ///     Data, HashingAlgorithm, KeyHandle, ObjectHandle, PcrSelectionList, SignatureScheme,
    ///     StartupType,
    /// };
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// let sign_handle = KeyHandle::from(ObjectHandle::from(0x8000_0000u32));
    /// let quote = ctx.quote(
    ///     sign_handle,
    ///     Data::try_from(b"nonce".to_vec())?,
    ///     SignatureScheme::Null,
    ///     PcrSelectionList::from_indices(HashingAlgorithm::Sha256, &[0])?,
    /// )?;
    /// let _ = (quote.quoted, quote.signature);
    /// # Ok(())
    /// # }
    /// ```
    pub fn quote(
        &mut self,
        sign_handle: KeyHandle,
        qualifying_data: Data,
        in_scheme: SignatureScheme,
        pcr_select: PcrSelectionList,
    ) -> Result<QuoteResponse> {
        let mut rsp = self.execute(
            CommandRequest::new(TPM_CC_QUOTE)
                .auth_handle(sign_handle)
                .param(&qualifying_data)
                .param(&in_scheme)
                .param(&pcr_select),
        )?;
        let quoted = rsp.read_sized()?;
        let signature = rsp.read()?;
        rsp.finish()?;
        Ok(QuoteResponse { quoted, signature })
    }
}
