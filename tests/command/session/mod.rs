//! Session lifecycle (mirrors `src/command/session`).

mod flush_offline;
mod startauthsession;

#[cfg(feature = "integration-swtpm")]
mod flush;
