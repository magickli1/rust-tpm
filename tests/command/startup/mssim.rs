//! mssim integration: harness powers on simulator; library Startup + GetCapability.
//!
//! Launch: TCG `Simulator PortNum` (positional; CI installs as `tpm_server`).
//! Platform POWER_ON/NV_ON are harness responsibilities (§6.2); library sends Startup.

use crate::common::MssimInstance;
use rust_tpm::{Context, MssimTcti};

#[test]
fn core_commands() {
    let sim = MssimInstance::start();
    let mut transport = MssimTcti::from_addr(&sim.command_addr()).expect("connect mssim sockets");
    transport.power_on_nv().expect("MS_SIM_POWER_ON + NV_ON");
    let mut client = Context::with_tcti(transport);
    super::simulator_smoke::run(&mut client);
}
