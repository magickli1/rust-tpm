//! Part 2 §10.3 Sized Buffers (`TPM2B_*` byte buffers).
//!
//! Each leaf type file owns its `Encode`/`Decode`; [`byte_fmt`] provides hex /
//! sensitive `Debug`/`Display` formatting.

pub(crate) mod byte_fmt;

mod auth;
mod event;
mod iv;
mod max_buffer;
mod max_nv_buffer;
mod nonce;
mod operand;
mod symmetric_key;
mod timeout;
mod tpm2b_data;

#[cfg(test)]
#[allow(
    unused_imports,
    reason = "exercises TPM2B byte_fmt helpers via public re-exports"
)]
mod macro_tests;

pub use auth::Auth;
pub use event::Event;
pub use iv::Iv;
pub use max_buffer::MaxBuffer;
pub use max_nv_buffer::MaxNvBuffer;
pub use nonce::Nonce;
pub use operand::Operand;
pub use symmetric_key::SymmetricKey;
pub use timeout::Timeout;
pub use tpm2b_data::Data;
