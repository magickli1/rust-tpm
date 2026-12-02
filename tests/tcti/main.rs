//! TCTI integration tests (mirrors `src/tcti/`).
//!
//! ```text
//! cargo test --test tcti
//! ```

#[path = "../common/mod.rs"]
mod common;

mod device;
mod mock;
mod swtpm;
mod tctildr;
