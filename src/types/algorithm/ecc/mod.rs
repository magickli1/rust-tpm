//! Part 2 §11 ECC parameters / structures.
//!
//! `EccParameter` (leaf TPM2B) before `EccPoint` / detail structs that embed it.

mod algorithm_detail_ecc;
mod ecc_parameter;
mod point;

pub use algorithm_detail_ecc::AlgorithmDetailEcc;
pub use ecc_parameter::EccParameter;
pub use point::EccPoint;
