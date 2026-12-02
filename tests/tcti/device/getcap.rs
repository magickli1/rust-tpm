//! Optional `/dev/tpm0` and `/dev/tpmrm0` checks (do not block default CI).
//!
//! CI smoke for `/dev/tpm0` is Ubuntu-only (`e2e.yml` `device-cuse` via swtpm CUSE).
//! Offline `--no-default-features` (dropping `device`) is unrelated to that job.

use rust_tpm::command::types::TPM_PT_FAMILY_INDICATOR_VALUE;
use rust_tpm::{Context, DeviceTcti};
use std::path::Path;

fn device_family_indicator(path: impl AsRef<Path>) -> rust_tpm::Result<u32> {
    let transport = DeviceTcti::open(path)?;
    let mut client = Context::with_tcti(transport);
    match client.startup(rust_tpm::StartupType::Clear) {
        Ok(()) => {}
        Err(rust_tpm::Error::Tpm { rc, .. }) if rc == rust_tpm::ResponseCode::INITIALIZE => {}
        Err(error) => return Err(error),
    }
    rust_tpm::abstraction::capability::get_family_indicator(&mut client)
}

fn check_device(path: &str) {
    let value = device_family_indicator(path).unwrap_or_else(|e| panic!("probe {path}: {e}"));
    assert_eq!(value, TPM_PT_FAMILY_INDICATOR_VALUE);
}

#[test]
fn missing_device_fails_the_probe() {
    let dir = tempfile::tempdir().unwrap();
    assert!(device_family_indicator(dir.path().join("missing-tpm")).is_err());
}

#[test]
#[ignore = "requires /dev/tpm0 (hardware or swtpm cuse); Ubuntu e2e device-cuse only"]
fn getcap_dev_tpm0() {
    check_device("/dev/tpm0");
}

#[test]
#[ignore = "requires /dev/tpmrm0 (hardware TPM resource manager); not provided by swtpm cuse"]
fn getcap_dev_tpmrm0() {
    check_device("/dev/tpmrm0");
}
