//! TCG PC Client crypto-agile event log (Spec ID + `TCG_PCR_EVENT2`).

mod parse;

pub use parse::{
    looks_like_tcg, parse, serialize, synthetic_spec_id_and_event, TcgBinaryLog, TcgDigest,
    TcgDigestSize, TcgEvent, EV_NO_ACTION,
};
