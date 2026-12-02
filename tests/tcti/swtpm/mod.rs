//! Public `SwtpmTcti` API (offline; no live simulator).

use rust_tpm::{SwtpmTcti, Tcti};

#[test]
fn from_addr_parses_and_rejects() {
    let t = SwtpmTcti::from_addr("127.0.0.1:2321").unwrap();
    // Construction must not connect.
    let _ = t;
    assert!(SwtpmTcti::from_addr("no-port").is_err());
    assert!(SwtpmTcti::from_addr("host:not-a-port").is_err());
}

#[test]
fn transmit_rejects_short_command_without_connect() {
    let mut t = SwtpmTcti::new("127.0.0.1", 1);
    let err = t.transmit(&[0u8; 9]).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("shorter") || msg.contains("InvalidInput") || msg.contains("command"),
        "{msg}"
    );
}
