//! Seal, PCR-bound seal, and identity-prepare helpers.
//!
//! These functions call Part 3 commands on [`crate::command::Context`]: `TPM2_CreatePrimary`,
//! `TPM2_Create`, `TPM2_Unseal`, and `TPM2_EvictControl`.

mod identity;
mod pcr_seal;
mod seal;

pub use identity::{
    prepare_identity_ecc, require_identity_key_usage, unpersist_identity, IdentityKind,
    IdentityPersist, IdentityReady,
};
pub use pcr_seal::{
    recover_pcr_bound_plaintext, recover_pcr_bound_plaintext_with_selection,
    seal_pcr_bound_product, seal_pcr_bound_product_with_selection,
};
pub use seal::{recover_sealed_plaintext, seal_to_durable_product, SealProduct};
