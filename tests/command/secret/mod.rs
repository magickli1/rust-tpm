//! Seal / NV helpers (mirrors `src/abstraction/seal`).

mod seal_offline;

#[cfg(feature = "integration-swtpm")]
mod seal_nv;
