//! Certificate NV write/read with DER normalization and DER-length bounds.

use crate::abstraction::identity::pem::pem_to_der;
use crate::command::context::Context;
use crate::command::error::{Error, Result};
use crate::tcti::Tcti;
use crate::types::handles::NvIndexHandle;
use crate::types::interface_types::{NvAuth, Provision};
use crate::types::{MaxNvBuffer, NvIndexAttributes};

/// Bytes per `NV_Write` / `NV_Read`. Stays under common `TPM_PT_NV_BUFFER_MAX`.
const NV_CHUNK: usize = 1024;

/// Top-level DER SEQUENCE length (definite form, short or long).
pub fn der_total_len(der: &[u8]) -> Result<usize> {
    if der.len() < 2 || der[0] != 0x30 {
        return Err(Error::InvalidInput {
            reason: "certificate DER must start with SEQUENCE",
        });
    }
    let b1 = der[1];
    if b1 & 0x80 == 0 {
        return Ok(2 + b1 as usize);
    }
    let n = (b1 & 0x7f) as usize;
    if n == 0 || n > 4 || der.len() < 2 + n {
        return Err(Error::InvalidInput {
            reason: "unsupported DER length",
        });
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | der[2 + i] as usize;
    }
    Ok(2 + n + len)
}

fn certificate_bytes(der: &[u8]) -> Result<&[u8]> {
    let need = der_total_len(der)?;
    if need > der.len() {
        return Err(Error::InvalidInput {
            reason: "certificate DER truncated",
        });
    }
    Ok(&der[..need])
}

fn require_owner_access(attrs: NvIndexAttributes, write: bool) -> Result<()> {
    if write {
        if attrs.contains(NvIndexAttributes::WRITELOCKED) {
            return Err(Error::InvalidInput {
                reason: "NV index is write-locked",
            });
        }
        if !attrs.contains(NvIndexAttributes::OWNERWRITE) {
            return Err(Error::InvalidInput {
                reason: "NV index is not owner-writable",
            });
        }
    } else if attrs.contains(NvIndexAttributes::READLOCKED)
        || !attrs.contains(NvIndexAttributes::OWNERREAD)
    {
        return Err(Error::InvalidInput {
            reason: "NV index is not owner-readable",
        });
    }
    Ok(())
}

/// Write certificate (PEM or DER) into NV at `nv_index` (`TPM2_NV_Write`).
///
/// The slot must already be defined. The written DER is read back and checked.
pub fn write_certificate_der<T: Tcti>(
    ctx: &mut Context<T>,
    nv_index: u32,
    cert_pem_or_der: &[u8],
) -> Result<()> {
    let der = pem_to_der(cert_pem_or_der)?;
    let der = certificate_bytes(&der)?;
    let index = NvIndexHandle::new(nv_index)?;
    let public = ctx.nv_read_public(index)?;
    require_owner_access(public.nv_public.attributes(), true)?;
    let cap = public.nv_public.data_size();
    if der.len() > usize::from(cap) {
        return Err(Error::InvalidInput {
            reason: "certificate larger than NV dataSize",
        });
    }
    let mut offset = 0usize;
    while offset < der.len() {
        let end = (offset + NV_CHUNK).min(der.len());
        ctx.nv_write(
            NvAuth::Owner,
            index,
            MaxNvBuffer::try_from(der[offset..end].to_vec())?,
            u16::try_from(offset).map_err(|_| Error::invalid("NV offset exceeds u16"))?,
        )?;
        offset = end;
    }
    let got = read_certificate_der(ctx, nv_index)?;
    if got.as_slice() != der {
        return Err(Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: "certificate read-back DER mismatch",
        });
    }
    Ok(())
}

/// Read certificate DER from NV (`TPM2_NV_Read`); bounds from DER length, not full `dataSize`.
pub fn read_certificate_der<T: Tcti>(ctx: &mut Context<T>, nv_index: u32) -> Result<Vec<u8>> {
    let index = NvIndexHandle::new(nv_index)?;
    let public = ctx.nv_read_public(index)?;
    require_owner_access(public.nv_public.attributes(), false)?;
    let bytes = crate::abstraction::nv::nv_read_full(ctx, NvAuth::Owner, index)?;
    let n = der_total_len(&bytes)?;
    if n > bytes.len() {
        return Err(Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: "NV certificate DER length exceeds slot contents",
        });
    }
    Ok(bytes[..n].to_vec())
}

/// Undefine the certificate NV index (`TPM2_NV_UndefineSpace`, owner authorization).
pub fn delete_certificate<T: Tcti>(ctx: &mut Context<T>, nv_index: u32) -> Result<()> {
    ctx.nv_undefine_space(Provision::Owner, NvIndexHandle::new(nv_index)?)
}

/// Read the certificate at [`super::IdentityStorage::cert_nv_index`].
///
/// # Examples
///
/// ```no_run
/// // Needs a live TPM and a defined certificate NV index.
/// use rust_tpm::command::Context;
/// use rust_tpm::abstraction::identity::{read_certificate_at, IdentityStorage};
/// use rust_tpm::tcti::TctiNameConf;
///
/// # fn main() -> rust_tpm::Result<()> {
/// let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
/// let der = read_certificate_at(&mut ctx, IdentityStorage::ek_ecc_nist_p256_h2())?;
/// assert!(!der.is_empty());
/// # Ok(())
/// # }
/// ```
pub fn read_certificate_at<T: Tcti>(
    ctx: &mut Context<T>,
    storage: super::locations::IdentityStorage,
) -> Result<Vec<u8>> {
    read_certificate_der(ctx, storage.cert_nv_index)
}

/// Write the certificate at [`super::IdentityStorage::cert_nv_index`].
pub fn write_certificate_at<T: Tcti>(
    ctx: &mut Context<T>,
    storage: super::locations::IdentityStorage,
    cert_pem_or_der: &[u8],
) -> Result<()> {
    write_certificate_der(ctx, storage.cert_nv_index, cert_pem_or_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_len_short_and_long_form() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x01];
        assert_eq!(der_total_len(&der).unwrap(), 5);
        let mut long = vec![0x30, 0x81, 0x05];
        long.extend_from_slice(&[1, 2, 3, 4, 5]);
        assert_eq!(der_total_len(&long).unwrap(), 8);
        assert!(der_total_len(&[0x31, 0x00]).is_err());
        assert!(der_total_len(&[0x30]).is_err());
        assert!(certificate_bytes(&[0x30, 0x05, 0x02, 0x01]).is_err());
    }
}
