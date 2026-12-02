//! Seal / NV helpers (mirrors `src/command/secret`).

mod seal_offline;

#[cfg(feature = "integration-swtpm")]
mod seal_nv;
