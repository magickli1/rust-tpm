//! Documentation / quickstart e2e: public paths described by crate rustdoc and README.

use rust_tpm::command::Context;
use rust_tpm::marshal::{from_tpm_bytes, to_tpm_bytes};
use rust_tpm::mock;
use rust_tpm::tcti::{DeviceTcti, Tcti, TctiNameConf};
use rust_tpm::{Digest, MockTcti, StartupType};

#[test]
fn documented_module_paths_resolve() {
    let _ = std::any::type_name::<Context<DeviceTcti>>();
    let _ = std::any::type_name::<dyn Tcti>();
    let _ = std::any::type_name::<TctiNameConf>();
    let _ = std::any::type_name::<rust_tpm::command::Context<DeviceTcti>>();
    let _ = std::any::type_name::<rust_tpm::types::Digest>();
    let _ = std::any::type_name::<rust_tpm::eventlog::EventLogError>();
}

#[test]
fn documented_marshal_roundtrip() {
    let digest = Digest::try_from(vec![0x11u8; 32]).expect("digest");
    let bytes = to_tpm_bytes(&digest);
    assert!(!bytes.is_empty(), "to_tpm_bytes must emit a wire encoding");
    let back: Digest = from_tpm_bytes(&bytes).expect("from_tpm_bytes");
    assert_eq!(back.as_bytes(), digest.as_bytes());
}

#[test]
fn quickstart_context_startup_shape() {
    // Same consumer shape as the crate rustdoc example, with a mock TCTI:
    //   use rust_tpm::command::Context;
    //   use rust_tpm::StartupType;
    let mut ctx = Context::with_tcti(MockTcti::from_responses(vec![mock::success_empty()]));
    ctx.startup(StartupType::Clear)
        .expect("documented Context::startup(StartupType::Clear) entry point");
}
