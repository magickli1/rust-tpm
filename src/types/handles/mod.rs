//! Typed TPM handle newtypes (wire values only; lifecycle is in `tpm-command`).

#[macro_use]
mod macros;

mod conversions;
mod key_handle;
mod nv_index_handle;
mod object_handle;
mod pcr_handle;
mod persistent;
mod policy_session;
mod session_handle;

#[cfg(test)]
mod tests;

pub use key_handle::KeyHandle;
pub use nv_index_handle::NvIndexHandle;
pub use object_handle::ObjectHandle;
pub use pcr_handle::PcrHandle;
pub use persistent::Persistent;
pub use policy_session::PolicySession;
pub use session_handle::SessionHandle;
