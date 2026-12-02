//! Part 2 §12 sensitive area.
//!
//! Leaf TPM2B buffers before `SensitiveCreate` / `Template` composites.

mod sensitive_area;
mod sensitive_create;
mod sensitive_data;

pub use sensitive_area::Sensitive;
pub use sensitive_create::{SensitiveCreate, Template};
pub use sensitive_data::SensitiveData;
