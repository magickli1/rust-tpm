//! Event log tests (mirrors `src/eventlog/`).
//!
//! ```text
//! cargo test --test eventlog
//! ```

#[path = "../common/mod.rs"]
mod common;

mod acceptance_all;
mod cel;
mod fixtures_roundtrip;
mod ima;
mod tcg;
