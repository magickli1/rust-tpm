//! Saved TPM context (`TPMS_CONTEXT`).

use crate::types::context::context_data::ContextData;
use crate::types::error::Result;
use crate::types::marshal::{impl_marshal, Decode, Encode, Reader};

/// Saved session / object context (`TPMS_CONTEXT`).
#[doc(alias = "TPMS_CONTEXT")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedContext {
    /// Context sequence number.
    pub sequence: u64,
    /// Handle the context was saved from.
    pub saved_handle: u32,
    /// Hierarchy of the saved object.
    pub hierarchy: u32,
    /// Integrity-protected context blob.
    pub context_blob: ContextData,
}

impl Encode for SavedContext {
    fn encode(&self, out: &mut Vec<u8>) {
        self.sequence.encode(out);
        self.saved_handle.encode(out);
        self.hierarchy.encode(out);
        self.context_blob.encode(out);
    }
}

impl Decode for SavedContext {
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            sequence: r.u64()?,
            saved_handle: r.u32()?,
            hierarchy: r.u32()?,
            context_blob: ContextData::decode(r)?,
        })
    }
}

impl_marshal!(SavedContext);
