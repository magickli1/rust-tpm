//! Part 2 §11 schemes (`TPMT_*_SCHEME`).

mod scheme;

pub use scheme::{AsymmetricScheme, KdfScheme, KeyedHashScheme, RsaDecryptScheme};
