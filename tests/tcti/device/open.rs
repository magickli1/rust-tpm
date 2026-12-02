//! Public `DeviceTcti::open` error path (no real TPM device required).

use rust_tpm::DeviceTcti;

#[test]
fn open_missing_path_returns_tcti_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("rust-tpm-definitely-missing-tpm-device");
    let err = DeviceTcti::open(&path).expect_err("missing device must fail");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("tcti")
            || msg.contains("no such file")
            || msg.contains("not found")
            || msg.contains("cannot find")
            || msg.contains("os error"),
        "unexpected error: {err}"
    );
}
