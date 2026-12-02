//! TPM 2.0 command library: Part 2 types, a TCTI transport, and a [`Context`] executor.
//!
//! [`Context`] runs Part 3 commands (`TPM2_CreatePrimary`, `TPM2_NV_Read`, `TPM2_Quote`, …).
//! Open a transport with [`tcti::TctiNameConf`] — `device`, `swtpm`, or `mssim` name/conf
//! strings, or the `TPM2TOOLS_TCTI` (compatibility) / `TCTI` environment variables — and pass it to
//! [`Context::new`]. An already-open [`tcti::Tcti`] can be wrapped with [`Context::with_tcti`].
//!
//! A rejected command is [`Error::Tpm`]. Failure before any command byte is sent is
//! [`Error::Tcti`]. A command that may have reached the TPM without a complete response
//! is [`Error::OutcomeUnknown`].
//!
//! # Modules
//!
//! * [`types`] — Part 2 structures and selectors
//! * [`tcti`] — device, swtpm, and mssim backends
//! * [`command`] — [`Context`] methods and response types (`secret`, `identity`, `capabilities`)
//! * [`eventlog`] — TCG, CEL, and IMA event logs
//! * [`marshal`] — `to_tpm_bytes` / `from_tpm_bytes` (re-export of [`types::marshal`])
//!
//! # Examples
//!
//! ```ignore
//! // Needs feature `device` and a TPM character device.
//! use rust_tpm::command::Context;
//! use rust_tpm::tcti::DeviceTcti;
//! use rust_tpm::StartupType;
//!
//! let tcti = DeviceTcti::open("/dev/tpmrm0").expect("device");
//! let mut ctx = Context::with_tcti(tcti);
//! ctx.startup(StartupType::Clear).expect("startup");
//! ```

#![warn(missing_docs)]

/// Part 2 structures, selectors, and constants.
pub mod types;

pub mod tcti;

/// [`Context`] command methods and the response types they return.
pub mod command;

/// TCG, CEL, and IMA event logs.
pub mod eventlog;

/// Wire codecs (`to_tpm_bytes` / `from_tpm_bytes`).
pub mod marshal {
    pub use crate::types::marshal::*;
    pub use crate::types::{from_tpm_bytes, to_tpm_bytes, Marshal, Unmarshal};
}

pub use command::Context;
pub use types::{from_tpm_bytes, to_tpm_bytes, Marshal, ObjectAttributes, Public, Unmarshal};

pub use command::{
    decode_response_code, prepare_identity_ecc, recover_pcr_bound_plaintext,
    recover_pcr_bound_plaintext_with_selection, recover_sealed_plaintext, seal_pcr_bound_product,
    seal_pcr_bound_product_with_selection, seal_to_durable_product, unpersist_identity,
    with_owned_policy_session, with_pcr_policy_session, AcGetCapabilityResponse, AuthSession,
    CreateLoadedResponse, CreatePrimaryResponse, CreateResponse, DecodedResponseCode,
    DuplicateResponse, Error, GetCapabilityResponse, HashResponse, IdentityKind, IdentityPersist,
    IdentityReady, LoadResponse, MakeCredentialResponse, NvReadPublicResponse, PcrAllocateResponse,
    PcrReadResponse, PolicyTicketResponse, QuoteResponse, RcSubject, ReadPublicResponse,
    ResponseCode, Result, RewrapResponse, SealProduct, SequenceCompleteResponse,
    SequenceStartResponse, StartAuthSessionResponse,
};

pub use command::{capabilities, identity, secret};

/// Mock TCTI response builders (offline tests). Prefer [`tcti::mock::responses`].
pub use tcti::mock::responses as mock;

pub use tcti::{load as tcti_load, LoadedTcti, MockTcti, Tcti, TctiKind, TctiNameConf};

#[cfg(feature = "device")]
pub use tcti::DeviceTcti;
#[cfg(feature = "mssim")]
pub use tcti::MssimTcti;
#[cfg(feature = "swtpm")]
pub use tcti::SwtpmTcti;

pub use types::{
    AlgorithmId, ArithmeticOperation, Auth, AuthHandle, AuthTicket, CapabilityData, CapabilityType,
    ClockInfo, CreationData, CreationTicket, Data, Digest, DigestList, DigestValues, EccCurve,
    EncryptedSecret, HashingAlgorithm, Hierarchy, IdObject, KeyHandle, MaxBuffer, MaxNvBuffer,
    Name, Nonce, NvAuth, NvIndexAttributes, NvIndexHandle, NvPublic, NvPublicBuilder, ObjectHandle,
    Operand, PcrHandle, PcrSelection, PcrSelectionList, PcrSelectionListBuilder, PcrSlot,
    Persistent, PolicySession, PrimaryTemplate, Private, Provision, PublicBuilder, SavedContext,
    Sensitive, SensitiveCreate, SensitiveData, SessionHandle, SessionType, Signature,
    SignatureScheme, StartupType, SymmetricDefinition, SymmetricKey, Template,
};

#[cfg(test)]
mod tests {
    use super::{Digest, ObjectAttributes, Public};
    use crate::tcti::{LoadedTcti, TctiKind};

    #[test]
    fn facade_modules_resolve() {
        let _ = std::any::type_name::<Public>();
        let _ = std::any::type_name::<ObjectAttributes>();
        let _ = std::any::type_name::<super::Context<crate::tcti::MockTcti>>();
        let bytes = super::marshal::to_tpm_bytes(&Digest::default());
        assert!(!bytes.is_empty());
    }

    #[test]
    fn loaded_tcti_reports_feature_gates() {
        // Compiles with `--no-default-features` (empty LoadedTcti enum).
        let _ = LoadedTcti::is_compiled(TctiKind::Device);
        let _ = LoadedTcti::is_compiled(TctiKind::Swtpm);
        let _ = LoadedTcti::is_compiled(TctiKind::Mssim);
        assert_eq!(
            LoadedTcti::is_compiled(TctiKind::Device),
            cfg!(feature = "device")
        );
        assert_eq!(
            LoadedTcti::is_compiled(TctiKind::Swtpm),
            cfg!(feature = "swtpm")
        );
        assert_eq!(
            LoadedTcti::is_compiled(TctiKind::Mssim),
            cfg!(feature = "mssim")
        );
    }
}
