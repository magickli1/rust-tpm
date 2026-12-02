//! TCG TSS JSON Policy codecs (feature `json`).
//!
//! Encoding rules follow **TCG TSS 2.0 JSON Data Types and Policy Language
//! Specification** v0.7 revision 08 (§2 TPM data types).
//!
//! ## In scope (this crate today)
//! - §2.1 base integers / BOOL helpers (used by struct fields)
//! - §2.1.3 named constants for [`HashingAlgorithm`](crate::types::HashingAlgorithm)
//! - §2.2.1 simple TPM2B as BASE16 hex ([`Digest`](crate::types::Digest), …)
//! - §2.4 TPMS objects ([`ClockInfo`](crate::types::ClockInfo), [`ac::AcOutput`](crate::types::ac::AcOutput),
//!   [`PcrSelection`](crate::types::PcrSelection) with PCR bit-index arrays)
//! - Sensitive TPM2B: `to_json` emits `"[REDACTED]"` (no raw secrets by default)
//!
//! ## Deferred
//! - Full §3/§4 policy document language (`PolicyPassword`, `PolicyPCR`, …)
//! - Remaining TPMT/TPMS/TPML/TPMA surfaces (Public, CapabilityData, …)
//! - Complex TPM2B as embedded TPMS (when those composites gain `TpmJson`)

mod encodings;
mod error;
mod primitives;

#[cfg(test)]
mod tests;

pub use error::{Error, Result};

use serde_json::Value;

/// TCG JSON Policy encode/decode for a TPM type.
pub trait TpmJson: Sized {
    /// Encode to a JSON value in Policy normal form where defined.
    fn to_json_value(&self) -> Result<Value>;

    /// Decode from a JSON value (accepts alternate forms allowed by the spec).
    fn from_json_value(v: &Value) -> Result<Self>;

    /// Encode to a JSON text string.
    fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(&self.to_json_value()?)?)
    }

    /// Decode from a JSON text string.
    fn from_json(s: &str) -> Result<Self> {
        let v: Value = serde_json::from_str(s)?;
        Self::from_json_value(&v)
    }
}

/// Encode any [`TpmJson`] type to a JSON string.
pub fn to_json<T: TpmJson>(v: &T) -> Result<String> {
    v.to_json()
}

/// Decode any [`TpmJson`] type from a JSON string.
pub fn from_json<T: TpmJson>(s: &str) -> Result<T> {
    T::from_json(s)
}
