//! Interface selectors (mirrors `src/types/interface_types`).

use rust_tpm::types::{HashingAlgorithm, Hierarchy, SessionType, StartupType};

#[test]
fn selectors_resolve() {
    let _ = StartupType::Clear;
    let _ = Hierarchy::Owner;
    let _ = HashingAlgorithm::Sha256;
    let _ = SessionType::Hmac;
}
