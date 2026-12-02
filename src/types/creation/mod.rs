//! Part 2 §15 Creation Data.

mod creation_data;

pub use creation_data::CreationData;

use crate::types::{CreationTicket, Digest};

/// Evidence produced by the TPM when it creates an object.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreationEvidence {
    /// Creation data returned by the TPM.
    pub data: CreationData,
    /// Digest of the creation data.
    pub hash: Digest,
    /// Ticket used with the digest to certify creation.
    pub ticket: CreationTicket,
}
