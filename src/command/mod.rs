//! TPM 2.0 command executor ([`Context`]) over a [`crate::tcti::Tcti`].
//!
//! Methods on [`Context`] are Part 3 commands (`TPM2_CreatePrimary`, `TPM2_NV_Read`,
//! `TPM2_Quote`, …). [`secret`] and [`identity`] compose those commands for seal and
//! EK / IAK / IDevID flows. Open a transport with [`crate::tcti::TctiNameConf`] and
//! [`Context::new`], or wrap an existing transport with [`Context::with_tcti`].

pub(crate) mod ac;
pub(crate) mod act;
pub(crate) mod asymmetric;
pub(crate) mod attest;
pub(crate) mod audit;
pub mod capabilities;
pub(crate) mod capability;
pub(crate) mod clock;
pub mod context;
pub(crate) mod crypto;
pub(crate) mod da;
pub(crate) mod duplication;
pub mod error;
pub(crate) mod field_upgrade;
pub mod handles;
pub(crate) mod hash_hmac;
pub(crate) mod hierarchy;
pub mod identity;
pub(crate) mod management;
pub(crate) mod nv;
pub(crate) mod object;
pub(crate) mod pcr;
pub(crate) mod policy;
pub(crate) mod random;
pub mod secret;
pub(crate) mod session;
pub mod sessions;
pub(crate) mod startup;
pub(crate) mod symmetric;
pub(crate) mod testing;
/// Legacy wire helpers for mock tests (not the public command API).
pub mod types;

pub(crate) use crate::types::constants;
pub(crate) use crate::types::interface_types as tpmi;

pub use ac::AcGetCapabilityResponse;
pub use capabilities::{get_family_indicator, get_handles_paged, max_get_random_bytes};
pub use context::Context;
pub use context::{
    CreateLoadedResponse, CreatePrimaryResponse, CreateResponse, DuplicateResponse,
    GetCapabilityResponse, HashResponse, LoadResponse, MakeCredentialResponse,
    NvReadPublicResponse, PcrAllocateResponse, PcrReadResponse, PolicyTicketResponse,
    QuoteResponse, ReadPublicResponse, RewrapResponse, SequenceCompleteResponse,
    SequenceStartResponse, StartAuthSessionResponse,
};
pub use error::{
    decode_response_code, DecodedResponseCode, Error, RcSubject, ResponseCode, Result,
};
pub use secret::{
    prepare_identity_ecc, recover_pcr_bound_plaintext, recover_pcr_bound_plaintext_with_selection,
    recover_sealed_plaintext, seal_pcr_bound_product, seal_pcr_bound_product_with_selection,
    seal_to_durable_product, unpersist_identity, IdentityKind, IdentityPersist, IdentityReady,
    SealProduct,
};
pub use sessions::{with_owned_policy_session, with_pcr_policy_session, AuthSession};

/// In-crate command modules still import `crate::command::structures::*`; types live at the crate root.
pub(crate) mod structures {
    #![allow(
        unused_imports,
        reason = "barrel re-exports for in-crate command modules and their unit tests"
    )]
    pub(crate) use crate::types::{
        AlgorithmDetailEcc, AsymmetricScheme, Attest, Auth, AuthTicket, CapabilityData,
        CreationData, CreationTicket, Data, Digest, DigestList, DigestValues, EccParameter,
        EccPoint, EncryptedSecret, Event, HashcheckTicket, IdObject, Iv, KdfScheme, MaxBuffer,
        MaxNvBuffer, Name, Nonce, NvIndexAttributes, NvPublic, NvPublicBuilder, Operand,
        PcrSelectionList, PcrSlot, PrimaryTemplate, Private, Public, PublicBuilder, PublicKeyRsa,
        PublicParameters, RsaDecryptScheme, SavedContext, Sensitive, SensitiveCreate,
        SensitiveData, Signature, SignatureScheme, SymmetricDefinition, TaggedHash, Template,
        TimeInfo, Timeout, VerifiedTicket,
    };
}

/// Crate version string used by smoke tests and tooling.
pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Whether this build includes swtpm integration tests (`integration-swtpm` feature).
pub fn swtpm_integration_enabled() -> bool {
    cfg!(feature = "integration-swtpm")
}

/// Whether this build includes mssim integration tests (`integration-mssim` feature).
pub fn mssim_integration_enabled() -> bool {
    cfg!(feature = "integration-mssim")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_semver_like() {
        let v = crate_version();
        assert!(!v.is_empty());
        assert!(v.contains('.'));
    }
}
