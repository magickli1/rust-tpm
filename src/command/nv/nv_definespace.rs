//! `TPM2_NV_DefineSpace`.

use crate::command::constants::*;
use crate::command::context::{CommandRequest, Context};
use crate::command::error::Result;
use crate::command::structures::{Auth, NvPublic};
use crate::command::tpmi::Provision;
use crate::tcti::Tcti;

impl<T: Tcti> Context<T> {
    /// `TPM2_NV_DefineSpace`; the index Name is cached from `public_info`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// // Needs a live TPM. Pair with `nv_write` / `nv_read` / `nv_undefine_space`.
    /// use rust_tpm::command::Context;
    /// use rust_tpm::tcti::TctiNameConf;
    /// use rust_tpm::{
    ///     HashingAlgorithm, MaxNvBuffer, NvAuth, NvIndexAttributes, NvIndexHandle,
    ///     NvPublicBuilder, Provision, StartupType,
    /// };
    ///
    /// # fn main() -> rust_tpm::Result<()> {
    /// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
    /// ctx.startup(StartupType::Clear)?;
    ///
    /// let index = NvIndexHandle::new(0x0100_00D1)?;
    /// let payload = b"nv-demo";
    /// let size = u16::try_from(payload.len()).expect("fits u16");
    /// let public = NvPublicBuilder::default()
    ///     .with_nv_index(index)
    ///     .with_name_alg(HashingAlgorithm::Sha256)
    ///     .with_attributes(NvIndexAttributes::owner_read_write())
    ///     .with_data_size(size)
    ///     .build()?;
    /// ctx.nv_define_space(Provision::Owner, None, public)?;
    /// ctx.nv_write(NvAuth::Owner, index, MaxNvBuffer::try_from(payload.to_vec())?, 0)?;
    /// let readback = ctx.nv_read(NvAuth::Owner, index, size, 0)?;
    /// assert_eq!(readback.as_bytes(), payload);
    /// ctx.nv_undefine_space(Provision::Owner, index)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn nv_define_space(
        &mut self,
        auth_handle: Provision,
        auth: Option<Auth>,
        public_info: NvPublic,
    ) -> Result<()> {
        let auth = auth.unwrap_or_default();
        self.execute(
            CommandRequest::new(TPM_CC_NV_DEFINE_SPACE)
                .auth_handle(auth_handle.value())
                .param(&auth)
                .param_sized(&public_info),
        )?
        .finish()?;
        let index = public_info.nv_index().value();
        self.track(index, public_info.name().ok(), Some(auth));
        if let Some(e) = self.handles.get_mut(index) {
            e.nv_public = Some(public_info);
        }
        Ok(())
    }
}
