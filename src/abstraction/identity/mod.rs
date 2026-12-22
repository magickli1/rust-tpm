//! TCG default identity helpers (§2.6): NV indexes, PEM→DER, certificate slot I/O, EK/IAK/IDevID.
//!
//! [`IdentityStorage`] pairs a certificate NV index with a persistent key handle.
//! Create or persist keys with [`create_ek_ecc`] / [`create_iak_ecc`], and read
//! the matching certificate with [`read_certificate_at`].
//!
//! # Examples
//!
//! End-to-end sketch (needs a live TPM and a provisioned certificate NV slot):
//!
//! ```no_run
//! use rust_tpm::command::Context;
//! use rust_tpm::abstraction::identity::{create_iak_ecc, read_certificate_at, IdentityStorage};
//! use rust_tpm::tcti::TctiNameConf;
//! use rust_tpm::StartupType;
//!
//! # fn main() -> rust_tpm::Result<()> {
//! let mut ctx = Context::new("device:/dev/tpmrm0".parse::<TctiNameConf>()?)?;
//! ctx.startup(StartupType::Clear)?;
//!
//! let storage = IdentityStorage::iak_ecc_nist_p256();
//! let (handle, persisted) = create_iak_ecc(&mut ctx, Some(storage.key_persistent))?;
//! assert!(persisted);
//! let _ = handle;
//!
//! // Platform must already have written the certificate into `cert_nv_index`.
//! let _cert_der = read_certificate_at(&mut ctx, storage)?;
//! # Ok(())
//! # }
//! ```

mod cert_nv;
mod cert_parse;
mod cert_profile;
mod device_ids;
mod ek;
mod locations;
mod nv_indexes;
mod path_validate;
mod pem;
mod provision;
mod pubkey_match;
mod signature_der;
mod tcg_csr_create;
mod tcg_csr_idevid;

pub use cert_nv::{
    delete_certificate, read_certificate_at, read_certificate_chain, read_certificate_der,
    split_concatenated_der, write_certificate_at, write_certificate_chain, write_certificate_der,
};
pub use cert_parse::{parse_certificate_summary, CertificateSummary};
pub use cert_profile::{
    parse_devid_certificate_profile, DevIdCertificateProfile, HardwareModuleName,
    PermanentIdentifier, OID_TCG_CAP_INTENDED_USE_DEVID, OID_TCG_CAP_VERIFIED_TPM_FIXED,
    OID_TCG_CAP_VERIFIED_TPM_RESIDENCY, OID_TCG_CAP_VERIFIED_TPM_RESTRICTED, OID_TCG_HW_TYPE_TPM2,
    OID_TCG_ON_EK_PERM_ID_SHA256, OID_TCG_ON_EK_PERM_ID_SHA384,
};
pub use device_ids::{
    create_iak_ecc, create_idevid_ecc, default_iak_persistent, default_idevid_persistent,
    unpersist_device_id,
};
pub use ek::{create_ek_ecc, default_ek_ecc_persistent, unpersist_ek};
pub use locations::IdentityStorage;
pub use nv_indexes::*;
pub use path_validate::{verify_cert_path, PathValidateError};
pub use pem::{der_to_pem, pem_to_der};
pub use provision::{
    prepare_identity_ecc, require_identity_key_usage, unpersist_identity, IdentityKind,
    IdentityPersist, IdentityReady,
};
pub use pubkey_match::{cert_spki_matches_tpm_public, require_cert_pubkey_match};
pub use signature_der::tpm_signature_to_der;
pub use tcg_csr_create::{create_tcg_csr_idevid, IakCreation, TcgCsrIdevIdRequest};
pub use tcg_csr_idevid::{TcgCsrIdevId, TCG_CSR_IDEVID_CONTENT_VER, TCG_CSR_IDEVID_STRUCT_VER};
