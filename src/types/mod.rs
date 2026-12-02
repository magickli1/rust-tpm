//! TPM 2.0 Part 2 types and wire codecs (no TCTI, no Part 3 / [`crate::command::Context`] executor).

// §5 base scalars before later Part 2 chapters that embed them.
pub(crate) mod base;
// Leaf §10 buffers before §11–§16 composites that embed them.
pub(crate) mod structures;

pub mod ac;
pub(crate) mod algorithm;
pub(crate) mod attributes;
pub(crate) mod context;
pub(crate) mod creation;
pub(crate) mod nv;
pub(crate) mod object;
pub(crate) mod traits;

pub mod constants;
pub mod error;
pub mod handles;
pub mod interface_types;
pub mod marshal;
pub mod rc;

#[cfg(feature = "json")]
pub mod json;

pub use base::{Bool, Byte, Int16, Int32, Int64, Int8, Uint16, Uint32, Uint64, Uint8};
pub use error::{Error, Result};
pub use handles::{
    KeyHandle, NvIndexHandle, ObjectHandle, PcrHandle, Persistent, PolicySession, SessionHandle,
};
pub use interface_types::{
    AlgorithmId, ArithmeticOperation, AuthHandle, CapabilityType, EccCurve, HashingAlgorithm,
    Hierarchy, NvAuth, Provision, SessionType, StartupType, SymmetricMode,
};
pub use marshal::{Decode, Encode, Marshal, Reader, Unmarshal};
pub use rc::{decode_response_code, DecodedResponseCode, RcSubject, ResponseCode};

pub use algorithm::{
    AlgorithmDetailEcc, AsymmetricScheme, EccParameter, EccPoint, KdfScheme, KeyedHashScheme,
    PublicKeyRsa, RsaDecryptScheme, Signature, SignatureScheme, SymmetricDefinition,
};
pub use attributes::NvIndexAttributes;
pub use attributes::ObjectAttributes;
pub use context::{ContextData, SavedContext};
pub use creation::{CreationData, CreationEvidence};
pub use nv::{NvPublic, NvPublicBuilder};
pub use object::{
    EncryptedSecret, IdObject, PrimaryTemplate, Private, Public, PublicBuilder, PublicParameters,
    PublicUnique, Sensitive, SensitiveCreate, SensitiveData, Template, TemplateBytes,
};
pub use structures::{
    ActData, AlgorithmProperty, Attest, AttestInfo, AuditDigestResponse, Auth, AuthTicket,
    CapabilityData, ClockInfo, CreationTicket, Data, Digest, DigestList, DigestValues, Event,
    HashcheckTicket, Iv, MaxBuffer, MaxNvBuffer, Name, Nonce, Operand, PcrSelection,
    PcrSelectionList, PcrSelectionListBuilder, PcrSlot, SymmetricKey, TaggedHash, TaggedPcrSelect,
    TaggedPolicy, TaggedProperty, TimeInfo, Timeout, VerifiedTicket,
};

/// Serialize any sealed [`Marshal`] type (Go `tpm2.Marshal` equivalent).
pub fn to_tpm_bytes<T: Marshal + ?Sized>(v: &T) -> Vec<u8> {
    v.to_tpm_bytes()
}

/// Parse any sealed [`Unmarshal`] type (Go `tpm2.Unmarshal[T]` equivalent).
pub fn from_tpm_bytes<T: Unmarshal>(bytes: &[u8]) -> Result<T> {
    T::from_tpm_bytes(bytes)
}

#[cfg(feature = "json")]
pub use json::{from_json, to_json, TpmJson};
