//! TctiNameConf parse smoke (mirrors `src/tcti/tctildr`; public API only).

use rust_tpm::tcti::{TctiKind, TctiNameConf};

#[test]
fn parse_device_and_swtpm_name_conf() {
    let d = "device:/dev/tpmrm0"
        .parse::<TctiNameConf>()
        .expect("device");
    assert_eq!(d.kind(), TctiKind::Device);
    let s = "swtpm:host=127.0.0.1,port=2321"
        .parse::<TctiNameConf>()
        .expect("swtpm");
    assert_eq!(s.kind(), TctiKind::Swtpm);
    assert_eq!(TctiKind::Device.feature_name(), "device");
}
