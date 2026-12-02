//! TCG Canonical Event Log records (TLV).

mod parse;

pub use parse::{
    looks_like_cel, parse, serialize, synthetic_cel, CelContent, CelDigest, CelEntry, CelLog,
    CelOpaqueTlv, CEL_MAGIC,
};
