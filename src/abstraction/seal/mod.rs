//! Durable sealing and recovery with password or PCR policy authorization.
//!
//! These functions call Part 3 commands on [`crate::command::Context`]: `TPM2_CreatePrimary`,
//! `TPM2_Create`, `TPM2_Unseal`, and `TPM2_EvictControl`.

mod durable;
mod pcr_seal;

pub use durable::{recover_sealed_plaintext, seal_to_durable_product, SealProduct};
pub use pcr_seal::{
    recover_pcr_bound_plaintext, recover_pcr_bound_plaintext_with_selection,
    seal_pcr_bound_product, seal_pcr_bound_product_with_selection,
};
