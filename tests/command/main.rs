//! Command / Context integration tests (mirrors `src/command/`).
//!
//! ```text
//! cargo test --test command
//! cargo test --features integration-swtpm --test command
//! cargo test --features integration-mssim --test command
//! ```

#[path = "../common/mod.rs"]
mod common;

mod asymmetric;
mod attest;
mod capability;
mod clock;
mod da;
mod hash_hmac;
mod hierarchy;
mod identity;
mod mock_tcti;
mod nv;
mod object;
mod pcr;
mod policy;
mod random;
mod secret;
mod session;
mod startup;
mod symmetric;
mod testing;
mod wire;

#[cfg(feature = "integration-swtpm")]
mod tpm2_tools;
