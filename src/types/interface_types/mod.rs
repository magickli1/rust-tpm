//! Part 2 §9 Interface Types (`TPMI_*`).

mod algorithm_id;
mod arithmetic_operation;
mod auth_handle;
mod capability_type;
mod ecc_curve;
mod hashing_algorithm;
mod hierarchy;
mod nv_auth;
mod provision;
mod session_type;
mod startup_type;
mod symmetric_mode;

#[cfg(test)]
mod tests;

pub use algorithm_id::AlgorithmId;
pub use arithmetic_operation::ArithmeticOperation;
pub use auth_handle::AuthHandle;
pub use capability_type::CapabilityType;
pub use ecc_curve::EccCurve;
pub use hashing_algorithm::HashingAlgorithm;
pub use hierarchy::Hierarchy;
pub use nv_auth::NvAuth;
pub use provision::Provision;
pub use session_type::SessionType;
pub use startup_type::StartupType;
pub use symmetric_mode::SymmetricMode;

use crate::types::handles::ObjectHandle;

macro_rules! into_object_handle {
    ($($t:ty),*) => {$(
        impl From<$t> for ObjectHandle {
            fn from(v: $t) -> Self {
                ObjectHandle::from(v.value())
            }
        }
    )*};
}
into_object_handle!(Hierarchy, Provision, NvAuth, AuthHandle);
