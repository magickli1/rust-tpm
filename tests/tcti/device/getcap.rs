//! Optional `/dev/tpm0` and `/dev/tpmrm0` checks (do not block default CI).
//!
//! CI smoke for `/dev/tpm0` is Ubuntu-only (`e2e.yml` `device-cuse` via swtpm CUSE).
//! Offline `--no-default-features` (dropping `device`) is unrelated to that job.

use rust_tpm::command::types::TPM_PT_FAMILY_INDICATOR_VALUE;
use rust_tpm::{Context, DeviceTcti};
use std::path::Path;

fn try_device(path: &str) {
    if !Path::new(path).exists() {
        eprintln!("skip {path}: not present");
        return;
    }
    let transport = match DeviceTcti::open(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("skip {path}: open failed: {e}");
            return;
        }
    };
    let mut client = Context::with_tcti(transport);
    match client.startup(rust_tpm::StartupType::Clear) {
        Ok(()) => {}
        Err(rust_tpm::Error::Tpm { rc, .. }) => {
            eprintln!(
                "startup on {path} returned TPM_RC 0x{:08X} (continuing to GetCapability)",
                u32::from(rc)
            );
        }
        Err(e) => panic!("startup on {path}: {e}"),
    }
    let value = rust_tpm::capabilities::get_family_indicator(&mut client)
        .unwrap_or_else(|e| panic!("GetCapability on {path}: {e}"));
    assert_eq!(value, TPM_PT_FAMILY_INDICATOR_VALUE);
}

#[test]
#[ignore = "requires /dev/tpm0 (hardware or swtpm cuse); Ubuntu e2e device-cuse only"]
fn getcap_dev_tpm0() {
    try_device("/dev/tpm0");
}

#[test]
#[ignore = "requires /dev/tpmrm0 (hardware TPM resource manager); not provided by swtpm cuse"]
fn getcap_dev_tpmrm0() {
    try_device("/dev/tpmrm0");
}
