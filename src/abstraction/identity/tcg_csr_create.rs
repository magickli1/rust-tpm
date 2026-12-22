//! TPM-backed TCG-CSR-IDEVID creation (v1.10r9 §6.1.2, §6.1.4, §6.2.2, §13.1).

use crate::abstraction::identity::signature_der::tpm_signature_to_der;
use crate::abstraction::identity::tcg_csr_idevid::TcgCsrIdevId;
use crate::command::context::Context;
use crate::command::error::{Error, Result};
use crate::tcti::Tcti;
use crate::types::marshal::encode_sized;
use crate::types::{
    Attest, Auth, CreationTicket, Data, Digest, HashcheckTicket, HashingAlgorithm, Hierarchy,
    KeyHandle, Marshal, MaxBuffer, Signature, SignatureScheme,
};

/// IAK creation outputs for the Included Attestation Variation (§6.1.4).
///
/// Take both values from the `TPM2_CreatePrimary` that created the IAK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IakCreation {
    /// `creationHash`.
    pub creation_hash: Digest,
    /// `creationTicket`.
    pub creation_ticket: CreationTicket,
}

/// Inputs to [`create_tcg_csr_idevid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcgCsrIdevIdRequest {
    /// CSR hash (`hashAlgoId`). Must be the hash of the signing key's scheme.
    pub hash_alg: HashingAlgorithm,
    /// Unterminated product model.
    pub prod_model: Vec<u8>,
    /// Unterminated product serial number.
    pub prod_serial: Vec<u8>,
    /// CA-specific data. Empty omits the field.
    pub prod_ca_data: Vec<u8>,
    /// Boot event log. Empty omits the field.
    pub boot_event_log: Vec<u8>,
    /// EK certificate DER.
    pub ek_cert: Vec<u8>,
    /// IAK: a restricted signing key in the endorsement hierarchy.
    pub iak: KeyHandle,
    /// IDevID signing key. When set, the IAK certifies it and it signs the CSR
    /// (§6.2.2). When unset, the IAK signs the CSR (§6.1.2).
    pub idevid: Option<KeyHandle>,
    /// When set, the IAK certifies its own creation (§6.1.4).
    pub iak_creation: Option<IakCreation>,
}

/// Build and sign a TCG-CSR-IDEVID with the TPM.
///
/// - `attestPub` is the IAK `TPMT_PUBLIC` from `TPM2_ReadPublic`.
/// - With [`TcgCsrIdevIdRequest::iak_creation`], `TPM2_CertifyCreation` signed
///   by the IAK fills `atCreateTkt` (`TPMT_TK_CREATION`), `atCertifyInfo`
///   (`TPM2B_ATTEST`), and `atCertifyInfoSignature` (`TPMT_SIGNATURE`).
/// - With [`TcgCsrIdevIdRequest::idevid`], `signingPub` is the IDevID
///   `TPMT_PUBLIC`, and `TPM2_Certify` of the IDevID by the IAK fills
///   `sgnCertifyInfo` (`TPM2B_ATTEST`) and `sgnCertifyInfoSignature`
///   (`TPMT_SIGNATURE`).
///
/// The pad is zeros ([`TcgCsrIdevId::zero_pad`]). The TPM hashes
/// [`TcgCsrIdevId::signed_content`] with a hash sequence completed in the
/// endorsement hierarchy, so the ticket also lets a restricted IAK sign.
/// `TPM2_Sign` uses each key's own scheme. The result is encoded with
/// [`tpm_signature_to_der`]. Authorization for the keys comes from the
/// `Context` (empty password by default).
///
/// # Errors
///
/// Returns TPM errors from the commands above, and [`Error::InvalidInput`]
/// when the CSR cannot be packed, when the signature hash is not
/// `hash_alg`, or when the signature cannot be DER-encoded.
pub fn create_tcg_csr_idevid<T: Tcti>(
    ctx: &mut Context<T>,
    request: &TcgCsrIdevIdRequest,
) -> Result<TcgCsrIdevId> {
    let hash_sz = u32::try_from(request.hash_alg.digest_size())
        .map_err(|_| Error::invalid("TCG-CSR hashSz"))?;
    let mut csr = TcgCsrIdevId {
        hash_alg: request.hash_alg.id(),
        hash_sz,
        prod_model: request.prod_model.clone(),
        prod_serial: request.prod_serial.clone(),
        prod_ca_data: request.prod_ca_data.clone(),
        boot_event_log: request.boot_event_log.clone(),
        ek_cert: request.ek_cert.clone(),
        attest_pub: ctx.read_public(request.iak)?.out_public.to_tpm_bytes(),
        at_create_ticket: Vec::new(),
        at_certify_info: Vec::new(),
        at_certify_info_signature: Vec::new(),
        signing_pub: Vec::new(),
        sgn_certify_info: Vec::new(),
        sgn_certify_info_signature: Vec::new(),
        pad: Vec::new(),
        signature: Vec::new(),
    };

    if let Some(creation) = &request.iak_creation {
        let (attest, signature) = ctx.certify_creation(
            Some(request.iak),
            request.iak,
            Data::default(),
            creation.creation_hash.clone(),
            SignatureScheme::Null,
            creation.creation_ticket.clone(),
        )?;
        csr.at_create_ticket = creation.creation_ticket.to_tpm_bytes();
        csr.at_certify_info = sized_attest(&attest);
        csr.at_certify_info_signature = signature.to_tpm_bytes();
    }

    let signer = match request.idevid {
        Some(idevid) => {
            csr.signing_pub = ctx.read_public(idevid)?.out_public.to_tpm_bytes();
            let (attest, signature) = ctx.certify(
                idevid,
                Some(request.iak),
                Data::default(),
                SignatureScheme::Null,
            )?;
            csr.sgn_certify_info = sized_attest(&attest);
            csr.sgn_certify_info_signature = signature.to_tpm_bytes();
            idevid
        }
        None => request.iak,
    };

    csr.zero_pad();
    let wire = csr.to_bytes()?;
    let (digest, ticket) = tpm_digest(ctx, TcgCsrIdevId::signed_content(&wire)?, request.hash_alg)?;
    let signature = ctx.sign(signer, digest, SignatureScheme::Null, ticket)?;
    if signature_hash(&signature) != Some(request.hash_alg) {
        return Err(Error::invalid(
            "TCG-CSR signature hash differs from hashAlgoId",
        ));
    }
    csr.signature = tpm_signature_to_der(&signature)?;
    Ok(csr)
}

fn sized_attest(attest: &Attest) -> Vec<u8> {
    // The TPM returned this attestation as a TPM2B, so it fits a UINT16 size.
    let mut out = Vec::new();
    encode_sized(attest, &mut out);
    out
}

fn signature_hash(signature: &Signature) -> Option<HashingAlgorithm> {
    match signature {
        Signature::RsaSsa { hash, .. }
        | Signature::RsaPss { hash, .. }
        | Signature::Ecc { hash, .. } => Some(*hash),
        _ => None,
    }
}

fn tpm_digest<T: Tcti>(
    ctx: &mut Context<T>,
    data: &[u8],
    hash_alg: HashingAlgorithm,
) -> Result<(Digest, HashcheckTicket)> {
    let sequence = ctx.hash_sequence_start(Auth::default(), hash_alg)?;
    let last = data.len().saturating_sub(1) / MaxBuffer::MAX_SIZE * MaxBuffer::MAX_SIZE;
    for chunk in data[..last].chunks(MaxBuffer::MAX_SIZE) {
        ctx.sequence_update(sequence, MaxBuffer::try_from(chunk)?)?;
    }
    let done = ctx.sequence_complete(
        sequence,
        MaxBuffer::try_from(&data[last..])?,
        Hierarchy::Endorsement,
    )?;
    Ok((done.result, done.validation))
}
