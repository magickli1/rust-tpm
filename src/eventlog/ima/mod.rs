//! Linux IMA ascii runtime measurements.

mod parse;

pub use parse::{
    ima_ng_template_hash, looks_like_ima_ascii, parse, serialize, synthetic_ima, ImaEntry, ImaLog,
    ImaNgMeasurement,
};
