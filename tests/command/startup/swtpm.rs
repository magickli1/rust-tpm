//! swtpm integration: harness starts swtpm; library Startup + GetCapability.

use crate::common::SwtpmInstance;
use rust_tpm::{Context, SwtpmTcti};

#[test]
fn swtpm_on_path() {
    let output = std::process::Command::new("swtpm")
        .arg("--help")
        .output()
        .expect("swtpm must be on PATH for integration-swtpm");
    assert!(output.status.success());
}

#[test]
fn core_commands() {
    let swtpm = SwtpmInstance::start();
    let mut client =
        Context::with_tcti(SwtpmTcti::from_addr(&swtpm.command_addr()).expect("swtpm addr"));
    super::simulator_smoke::run(&mut client);
}
