//! Offline `Context` command contracts over `MockTcti`.
//!
//! Each case feeds predetermined request/response bytes and checks public API
//! encoding, decoding, and context side effects (no live TPM or simulator).

mod contract;
