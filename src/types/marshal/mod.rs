//! TPM wire codec.
//!
//! [`Marshal`] / [`Unmarshal`] are sealed: only rust-tpm types implement them.
//! For TPM2B-merged structures (e.g. [`crate::types::Public`]) the traits
//! emit the inner `TPMT`/`TPMS` form; the sized form is produced internally
//! where the command layout requires it.

mod hash;
mod integers;
mod reader;
mod tpm2b;
mod tpml;

pub use reader::{Decode, Encode, Reader};
pub(crate) use tpm2b::encode_tpm2b;
pub use tpm2b::{decode_sized, encode_sized};
pub use tpml::{decode_list, encode_list};

pub(crate) use hash::digest;

pub(crate) use crate::types::traits::impl_marshal;
pub use crate::types::traits::{Marshal, Unmarshal};
