//! TCG-CSR-IDEVID (TPM 2.0 Keys for Device Identity and Attestation v1.10r9 §13.1).
//!
//! Big-endian. Outer `structVer` is `0x01000100`. The content `structVer` is
//! `0x00000100` and includes `bootEvntLog`. A zero size omits that payload.
//! `pad` makes the content length a multiple of 16 bytes. The signature is a
//! DER signature (algorithm identifier included) and is not part of the content.
//! The signature covers the packed content bytes ([`TcgCsrIdevId::signed_content`]).

use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::command::error::{Error, Result};
use crate::types::interface_types::HashingAlgorithm;

/// Outer version: IDevID CSR 1.0 (`0x01000100`).
pub const TCG_CSR_IDEVID_STRUCT_VER: u32 = 0x0100_0100;
/// Content version 1.0 (`0x00000100`).
pub const TCG_CSR_IDEVID_CONTENT_VER: u32 = 0x0000_0100;

const ALIGN: usize = 16;
const CONTENT_HEADER: usize = 16 * 4;
const MAX_CSR: usize = 1 << 20;

/// One TCG-CSR-IDEVID value, before or after packing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcgCsrIdevId {
    /// `TPM_ALG_ID` of the CSR hash (`hashAlgoId`).
    pub hash_alg: u16,
    /// Digest length in bytes (`hashSz`). Must match `hash_alg` when the algorithm is known.
    pub hash_sz: u32,
    /// Unterminated product model.
    pub prod_model: Vec<u8>,
    /// Unterminated product serial number.
    pub prod_serial: Vec<u8>,
    /// CA-specific data. Empty omits the field.
    pub prod_ca_data: Vec<u8>,
    /// Boot event log. Empty omits the field.
    pub boot_event_log: Vec<u8>,
    /// EK certificate bytes.
    pub ek_cert: Vec<u8>,
    /// IAK `TPMT_PUBLIC` (or the attestation public the CA expects).
    pub attest_pub: Vec<u8>,
    /// `TPM2_CertifyCreation` ticket for the attestation key.
    pub at_create_ticket: Vec<u8>,
    /// `TPM2_Certify` attestation for the attestation key.
    pub at_certify_info: Vec<u8>,
    /// Signature over `at_certify_info`.
    pub at_certify_info_signature: Vec<u8>,
    /// IDevID signing public.
    pub signing_pub: Vec<u8>,
    /// `TPM2_Certify` attestation for the signing key.
    pub sgn_certify_info: Vec<u8>,
    /// Signature over `sgn_certify_info`.
    pub sgn_certify_info_signature: Vec<u8>,
    /// Trailing pad. [`TcgCsrIdevId::zero_pad`] fills this so the content length is a multiple of 16.
    pub pad: Vec<u8>,
    /// DER signature over [`TcgCsrIdevId::signed_content`], including the algorithm identifier.
    pub signature: Vec<u8>,
}

impl TcgCsrIdevId {
    /// Replace `pad` with zeros of the length §13.1 requires.
    pub fn zero_pad(&mut self) {
        self.pad = vec![0u8; self.pad_len()];
    }

    /// Pack this value. `pad.len()` must align the content to 16 bytes (see [`TcgCsrIdevId::zero_pad`]).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.check_hash()?;
        let pad_len = self.pad_len();
        if self.pad.len() != pad_len {
            return Err(Error::invalid("TCG-CSR pad length"));
        }
        let payloads = self.payload_len()?;
        let content_len = CONTENT_HEADER + payloads + pad_len;
        if !content_len.is_multiple_of(ALIGN) {
            return Err(Error::invalid("TCG-CSR content alignment"));
        }
        let sig_len = u32_len(&self.signature)?;
        if content_len
            .saturating_add(12)
            .saturating_add(self.signature.len())
            > MAX_CSR
        {
            return Err(Error::invalid("TCG-CSR too large"));
        }
        let mut out = Vec::with_capacity(12 + content_len + self.signature.len());
        push_u32(&mut out, TCG_CSR_IDEVID_STRUCT_VER);
        push_u32(&mut out, u32_len_usize(content_len)?);
        push_u32(&mut out, sig_len);
        self.write_content(&mut out)?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Parse a packed TCG-CSR-IDEVID. Extra trailing bytes are rejected.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CSR {
            return Err(Error::invalid("TCG-CSR too large"));
        }
        if bytes.len() < 12 {
            return Err(Error::invalid("TCG-CSR truncated"));
        }
        let ver = read_u32(bytes, 0)?;
        if ver != TCG_CSR_IDEVID_STRUCT_VER {
            return Err(Error::invalid("TCG-CSR structVer"));
        }
        let contents = read_u32(bytes, 4)? as usize;
        let sig_sz = read_u32(bytes, 8)? as usize;
        let content_end = 12usize
            .checked_add(contents)
            .ok_or(Error::invalid("TCG-CSR contents"))?;
        let total = content_end
            .checked_add(sig_sz)
            .ok_or(Error::invalid("TCG-CSR signature"))?;
        if total != bytes.len() {
            return Err(Error::invalid("TCG-CSR length"));
        }
        if !contents.is_multiple_of(ALIGN) {
            return Err(Error::invalid("TCG-CSR content alignment"));
        }
        let mut csr = parse_content(&bytes[12..content_end])?;
        csr.signature = bytes[content_end..].to_vec();
        csr.check_hash()?;
        if csr.pad.len() != csr.pad_len() {
            return Err(Error::invalid("TCG-CSR pad length"));
        }
        Ok(csr)
    }

    /// Packed `TCG_IDEVID_CONTENT`. The CSR signature is over these bytes.
    pub fn signed_content(wire: &[u8]) -> Result<&[u8]> {
        if wire.len() < 12 {
            return Err(Error::invalid("TCG-CSR truncated"));
        }
        let ver = read_u32(wire, 0)?;
        if ver != TCG_CSR_IDEVID_STRUCT_VER {
            return Err(Error::invalid("TCG-CSR structVer"));
        }
        let contents = read_u32(wire, 4)? as usize;
        let start: usize = 12;
        let end = start
            .checked_add(contents)
            .ok_or(Error::invalid("TCG-CSR contents"))?;
        if end > wire.len() {
            return Err(Error::invalid("TCG-CSR contents"));
        }
        Ok(&wire[start..end])
    }

    /// Digest of the bytes after `hashSz`: the size fields, payloads, and pad.
    ///
    /// This is the hash named by `hashAlgoId`. It is not stored on the wire.
    /// [`TcgCsrIdevId::zero_pad`] first when the pad must be the §13.1 length.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when `hashAlgoId` is not SHA-256, SHA-384,
    /// or SHA-512, or when `hashSz` does not match that algorithm.
    pub fn content_digest(&self) -> Result<Vec<u8>> {
        self.check_hash()?;
        let mut content = Vec::new();
        self.write_content(&mut content)?;
        if content.len() < 12 {
            return Err(Error::invalid("TCG-CSR content"));
        }
        let tail = &content[12..];
        match HashingAlgorithm::try_from(self.hash_alg)
            .map_err(|_| Error::invalid("TCG-CSR hashAlgoId"))?
        {
            HashingAlgorithm::Sha256 => Ok(Sha256::digest(tail).as_slice().to_vec()),
            HashingAlgorithm::Sha384 => Ok(Sha384::digest(tail).as_slice().to_vec()),
            HashingAlgorithm::Sha512 => Ok(Sha512::digest(tail).as_slice().to_vec()),
            _ => Err(Error::invalid("TCG-CSR hashAlgoId")),
        }
    }

    fn pad_len(&self) -> usize {
        let payloads = self
            .prod_model
            .len()
            .saturating_add(self.prod_serial.len())
            .saturating_add(self.prod_ca_data.len())
            .saturating_add(self.boot_event_log.len())
            .saturating_add(self.ek_cert.len())
            .saturating_add(self.attest_pub.len())
            .saturating_add(self.at_create_ticket.len())
            .saturating_add(self.at_certify_info.len())
            .saturating_add(self.at_certify_info_signature.len())
            .saturating_add(self.signing_pub.len())
            .saturating_add(self.sgn_certify_info.len())
            .saturating_add(self.sgn_certify_info_signature.len());
        let base = CONTENT_HEADER.saturating_add(payloads);
        (ALIGN - (base % ALIGN)) % ALIGN
    }

    fn payload_len(&self) -> Result<usize> {
        let mut n = 0usize;
        for part in [
            self.prod_model.len(),
            self.prod_serial.len(),
            self.prod_ca_data.len(),
            self.boot_event_log.len(),
            self.ek_cert.len(),
            self.attest_pub.len(),
            self.at_create_ticket.len(),
            self.at_certify_info.len(),
            self.at_certify_info_signature.len(),
            self.signing_pub.len(),
            self.sgn_certify_info.len(),
            self.sgn_certify_info_signature.len(),
        ] {
            u32_len_usize(part)?;
            n = n
                .checked_add(part)
                .ok_or(Error::invalid("TCG-CSR field too large"))?;
        }
        Ok(n)
    }

    fn check_hash(&self) -> Result<()> {
        if self.hash_sz == 0 || self.hash_sz > 128 {
            return Err(Error::invalid("TCG-CSR hashSz"));
        }
        let alg = HashingAlgorithm::try_from(self.hash_alg)
            .map_err(|_| Error::invalid("TCG-CSR hashAlgoId"))?;
        let digest = alg.digest_size();
        if digest == 0 {
            return Err(Error::invalid("TCG-CSR hashAlgoId"));
        }
        if digest != self.hash_sz as usize {
            return Err(Error::invalid("TCG-CSR hashSz"));
        }
        Ok(())
    }

    fn write_content(&self, out: &mut Vec<u8>) -> Result<()> {
        push_u32(out, TCG_CSR_IDEVID_CONTENT_VER);
        push_u32(out, u32::from(self.hash_alg));
        push_u32(out, self.hash_sz);
        push_u32(out, u32_len(&self.prod_model)?);
        push_u32(out, u32_len(&self.prod_serial)?);
        push_u32(out, u32_len(&self.prod_ca_data)?);
        push_u32(out, u32_len(&self.boot_event_log)?);
        push_u32(out, u32_len(&self.ek_cert)?);
        push_u32(out, u32_len(&self.attest_pub)?);
        push_u32(out, u32_len(&self.at_create_ticket)?);
        push_u32(out, u32_len(&self.at_certify_info)?);
        push_u32(out, u32_len(&self.at_certify_info_signature)?);
        push_u32(out, u32_len(&self.signing_pub)?);
        push_u32(out, u32_len(&self.sgn_certify_info)?);
        push_u32(out, u32_len(&self.sgn_certify_info_signature)?);
        push_u32(out, u32_len(&self.pad)?);
        out.extend_from_slice(&self.prod_model);
        out.extend_from_slice(&self.prod_serial);
        out.extend_from_slice(&self.prod_ca_data);
        out.extend_from_slice(&self.boot_event_log);
        out.extend_from_slice(&self.ek_cert);
        out.extend_from_slice(&self.attest_pub);
        out.extend_from_slice(&self.at_create_ticket);
        out.extend_from_slice(&self.at_certify_info);
        out.extend_from_slice(&self.at_certify_info_signature);
        out.extend_from_slice(&self.signing_pub);
        out.extend_from_slice(&self.sgn_certify_info);
        out.extend_from_slice(&self.sgn_certify_info_signature);
        out.extend_from_slice(&self.pad);
        Ok(())
    }
}

fn parse_content(buf: &[u8]) -> Result<TcgCsrIdevId> {
    if buf.len() < CONTENT_HEADER {
        return Err(Error::invalid("TCG-CSR content truncated"));
    }
    let ver = read_u32(buf, 0)?;
    if ver != TCG_CSR_IDEVID_CONTENT_VER {
        return Err(Error::invalid("TCG-CSR content structVer"));
    }
    let hash_alg_u32 = read_u32(buf, 4)?;
    if hash_alg_u32 > u32::from(u16::MAX) {
        return Err(Error::invalid("TCG-CSR hashAlgoId"));
    }
    let hash_sz = read_u32(buf, 8)?;
    let sizes = [
        read_u32(buf, 12)?,
        read_u32(buf, 16)?,
        read_u32(buf, 20)?,
        read_u32(buf, 24)?,
        read_u32(buf, 28)?,
        read_u32(buf, 32)?,
        read_u32(buf, 36)?,
        read_u32(buf, 40)?,
        read_u32(buf, 44)?,
        read_u32(buf, 48)?,
        read_u32(buf, 52)?,
        read_u32(buf, 56)?,
        read_u32(buf, 60)?,
    ];
    let mut off = CONTENT_HEADER;
    let mut fields = Vec::with_capacity(sizes.len());
    for sz in sizes {
        let n = sz as usize;
        let end = off
            .checked_add(n)
            .ok_or(Error::invalid("TCG-CSR field too large"))?;
        if end > buf.len() {
            return Err(Error::invalid("TCG-CSR field exceeds content"));
        }
        fields.push(buf[off..end].to_vec());
        off = end;
    }
    if off != buf.len() {
        return Err(Error::invalid("TCG-CSR content length"));
    }
    Ok(TcgCsrIdevId {
        hash_alg: hash_alg_u32 as u16,
        hash_sz,
        prod_model: fields.remove(0),
        prod_serial: fields.remove(0),
        prod_ca_data: fields.remove(0),
        boot_event_log: fields.remove(0),
        ek_cert: fields.remove(0),
        attest_pub: fields.remove(0),
        at_create_ticket: fields.remove(0),
        at_certify_info: fields.remove(0),
        at_certify_info_signature: fields.remove(0),
        signing_pub: fields.remove(0),
        sgn_certify_info: fields.remove(0),
        sgn_certify_info_signature: fields.remove(0),
        pad: fields.remove(0),
        signature: Vec::new(),
    })
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn read_u32(buf: &[u8], at: usize) -> Result<u32> {
    let end = at
        .checked_add(4)
        .ok_or(Error::invalid("TCG-CSR truncated"))?;
    if end > buf.len() {
        return Err(Error::invalid("TCG-CSR truncated"));
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[at..end]);
    Ok(u32::from_be_bytes(b))
}

fn u32_len(bytes: &[u8]) -> Result<u32> {
    u32_len_usize(bytes.len())
}

fn u32_len_usize(n: usize) -> Result<u32> {
    u32::try_from(n).map_err(|_| Error::invalid("TCG-CSR field too large"))
}
