//! Helpers for reading NV indices.

use crate::command::context::Context;
use crate::command::error::{Error, Result};
use crate::tcti::Tcti;
use crate::types::constants::{CommandCode, TPM_CC_NV_READ};
use crate::types::handles::NvIndexHandle;
use crate::types::interface_types::NvAuth;

/// Max bytes per `TPM2_NV_Read` (fits in one request).
const NV_READ_CHUNK: u16 = 1024;

/// Read the whole index (`dataSize` from `TPM2_NV_ReadPublic`) in chunks.
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM and a defined NV index that is readable under Owner auth.
/// use rust_tpm::abstraction::nv::nv_read_full;
/// use rust_tpm::command::Context;
/// use rust_tpm::tcti::TctiNameConf;
/// use rust_tpm::{NvAuth, NvIndexHandle, StartupType};
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// ctx.startup(StartupType::Clear)?;
///
/// let index = NvIndexHandle::new(0x0100_00D1)?;
/// let bytes = nv_read_full(&mut ctx, NvAuth::Owner, index)?;
/// let _ = bytes;
/// # Ok(())
/// # }
/// ```
pub fn nv_read_full<T: Tcti>(
    ctx: &mut Context<T>,
    auth_handle: NvAuth,
    nv_index: NvIndexHandle,
) -> Result<Vec<u8>> {
    let size = ctx.nv_read_public(nv_index)?.nv_public.data_size();
    let mut out = Vec::with_capacity(usize::from(size));
    let mut offset = 0u16;
    while offset < size {
        let n = NV_READ_CHUNK.min(size - offset);
        let chunk = ctx.nv_read(auth_handle, nv_index, n, offset)?;
        if chunk.as_bytes().len() != usize::from(n) {
            return Err(Error::ResponseUnverified {
                command: CommandCode::from(TPM_CC_NV_READ),
                created_handle: None,
                reason: "NV_Read response length differs from requested chunk size",
            });
        }
        out.extend_from_slice(&chunk);
        offset += n;
    }
    Ok(out)
}
