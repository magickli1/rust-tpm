//! Certificate NV write/read with DER normalization and DER-length bounds.

use crate::abstraction::identity::pem::pem_to_der;
use crate::command::context::Context;
use crate::command::error::{Error, ResponseCode, Result};
use crate::command::types::TPM_RC_HANDLE;
use crate::tcti::Tcti;
use crate::types::constants::{CommandCode, TPM_CC_NV_READ};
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
    write_slot(ctx, index, der)?;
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

fn write_slot<T: Tcti>(ctx: &mut Context<T>, index: NvIndexHandle, bytes: &[u8]) -> Result<()> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = (offset + NV_CHUNK).min(bytes.len());
        ctx.nv_write(
            NvAuth::Owner,
            index,
            MaxNvBuffer::try_from(bytes[offset..end].to_vec())?,
            u16::try_from(offset).map_err(|_| Error::invalid("NV offset exceeds u16"))?,
        )?;
        offset = end;
    }
    Ok(())
}

/// Write concatenated certificate DER across `start..=end_inclusive` (`TPM2_NV_Write`).
///
/// `chain_der` is split into `slot_size`-byte pieces, written to consecutive
/// indexes from `start`; the last piece holds the remainder. Each index must
/// already be defined, owner-writable, and have a `dataSize` equal to its
/// piece, so the final index is no larger than the bytes it holds and
/// [`read_certificate_chain`] returns `chain_der` unchanged. All indexes are
/// checked before any write. The written range is read back and compared.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] when the range is inverted, `slot_size` is
/// zero, `chain_der` is empty or not concatenated DER, the pieces need more
/// indexes than the range holds, or an index is missing write access or has a
/// different `dataSize`. Returns [`Error::OutcomeUnknown`] when the read-back
/// bytes differ.
pub fn write_certificate_chain<T: Tcti>(
    ctx: &mut Context<T>,
    start: u32,
    end_inclusive: u32,
    chain_der: &[u8],
    slot_size: u16,
) -> Result<()> {
    if start > end_inclusive {
        return Err(Error::invalid("certificate chain range"));
    }
    if slot_size == 0 {
        return Err(Error::invalid("certificate chain slot size"));
    }
    if split_concatenated_der(chain_der)?.is_empty() {
        return Err(Error::invalid("certificate chain is empty"));
    }
    let pieces: Vec<&[u8]> = chain_der.chunks(usize::from(slot_size)).collect();
    let range_len = u64::from(end_inclusive - start) + 1;
    if pieces.len() as u64 > range_len {
        return Err(Error::invalid(
            "certificate chain does not fit in NV index range",
        ));
    }
    let mut handles = Vec::with_capacity(pieces.len());
    let mut last = start;
    for (index, piece) in (start..=end_inclusive).zip(&pieces) {
        let handle = NvIndexHandle::new(index)?;
        let public = ctx.nv_read_public(handle)?;
        require_owner_access(public.nv_public.attributes(), true)?;
        if usize::from(public.nv_public.data_size()) != piece.len() {
            return Err(Error::invalid(
                "NV dataSize differs from certificate chain slot",
            ));
        }
        handles.push(handle);
        last = index;
    }
    for (handle, piece) in handles.iter().zip(&pieces) {
        write_slot(ctx, *handle, piece)?;
    }
    if read_certificate_chain(ctx, start, last)? != chain_der {
        return Err(Error::OutcomeUnknown {
            command: None,
            source: None,
            reason: "certificate chain read-back mismatch",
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

/// Walk `start..=end_inclusive` and concatenate each defined index.
///
/// Reading stops at the first index that is not defined (`TPM_RC_HANDLE`).
/// Each slot is appended in full, so a DER certificate may span indexes.
/// EK certificates stay on [`read_certificate_der`], which returns one certificate.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] when `start` is above `end_inclusive`, the
/// index is not an NV handle, or the index is not owner-readable.
pub fn read_certificate_chain<T: Tcti>(
    ctx: &mut Context<T>,
    start: u32,
    end_inclusive: u32,
) -> Result<Vec<u8>> {
    if start > end_inclusive {
        return Err(Error::invalid("certificate chain range"));
    }
    let mut out = Vec::new();
    let mut index = start;
    loop {
        let handle = NvIndexHandle::new(index)?;
        let public = match ctx.nv_read_public(handle) {
            Ok(public) => public,
            Err(err) if index_absent(&err) => break,
            Err(err) => return Err(err),
        };
        require_owner_access(public.nv_public.attributes(), false)?;
        let size = public.nv_public.data_size();
        let mut offset = 0u16;
        while offset < size {
            let n = 1024u16.min(size - offset);
            let chunk = ctx.nv_read(NvAuth::Owner, handle, n, offset)?;
            if chunk.as_bytes().len() != usize::from(n) {
                return Err(Error::ResponseUnverified {
                    command: CommandCode::from(TPM_CC_NV_READ),
                    created_handle: None,
                    reason: "NV_Read response length differs from requested chunk size",
                });
            }
            out.extend_from_slice(chunk.as_bytes());
            offset += n;
        }
        if index == end_inclusive {
            break;
        }
        index += 1;
    }
    Ok(out)
}

/// Split a buffer of concatenated definite-length DER SEQUENCEs.
///
/// # Errors
///
/// Returns [`Error::InvalidInput`] when a value is not a SEQUENCE, its length
/// overruns the buffer, or a trailing fragment remains.
pub fn split_concatenated_der(buf: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        let n = der_total_len(&buf[off..])?;
        if n == 0 || n > buf.len() - off {
            return Err(Error::InvalidInput {
                reason: "concatenated certificate DER truncated",
            });
        }
        out.push(&buf[off..off + n]);
        off += n;
    }
    Ok(out)
}

fn index_absent(err: &Error) -> bool {
    match err {
        Error::Tpm { rc, .. } => rc.base() == ResponseCode::HANDLE || rc.raw() == TPM_RC_HANDLE,
        _ => false,
    }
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
        let first = [0x30u8, 0x03, 0x02, 0x01, 0x01];
        let second = [0x30u8, 0x03, 0x02, 0x01, 0x02];
        let mut both = Vec::new();
        both.extend_from_slice(&first);
        both.extend_from_slice(&second);
        let parts = split_concatenated_der(&both).unwrap();
        assert_eq!(parts, vec![first.as_slice(), second.as_slice()]);
        assert!(split_concatenated_der(&[0x30, 0x03, 0x02]).is_err());
        assert!(split_concatenated_der(&[]).unwrap().is_empty());
    }
}
