//! TCG-CSR-IDEVID byte vectors from independent packers (v1.10r9 §13.1).
//!
//! `rust.bin` is byte-identical to the go-keychain, go-xkms, and legacy
//! go-trusted-platform packers. `xkms-fixed.bin` swaps the zero pad for ASCII.
//! `old-*` use the retired outer `structVer` `0x00000100`; `xkms-off.bin` has no pad.

use rust_tpm::abstraction::identity::TcgCsrIdevId;
use rust_tpm::HashingAlgorithm;
use sha2::{Digest, Sha256};

const CANONICAL: &[u8] = include_bytes!("../testdata/tcg-csr-idevid/rust.bin");
const ASCII_PAD: &[u8] = include_bytes!("../testdata/tcg-csr-idevid/xkms-fixed.bin");
const NO_PAD: &[u8] = include_bytes!("../testdata/tcg-csr-idevid/xkms-off.bin");
const OLD_NO_PAD: &[u8] = include_bytes!("../testdata/tcg-csr-idevid/old-off.bin");
const OLD_PAD: &[u8] = include_bytes!("../testdata/tcg-csr-idevid/old-pad.bin");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn expected(pad: &[u8]) -> TcgCsrIdevId {
    TcgCsrIdevId {
        hash_alg: HashingAlgorithm::Sha256.id(),
        hash_sz: 32,
        prod_model: b"model-a".to_vec(),
        prod_serial: b"sn-1".to_vec(),
        prod_ca_data: Vec::new(),
        boot_event_log: b"log".to_vec(),
        ek_cert: vec![0x30, 0x00],
        attest_pub: b"IAK".to_vec(),
        at_create_ticket: Vec::new(),
        at_certify_info: b"attest".to_vec(),
        at_certify_info_signature: b"asig".to_vec(),
        signing_pub: b"IDEV".to_vec(),
        sgn_certify_info: Vec::new(),
        sgn_certify_info_signature: Vec::new(),
        pad: pad.to_vec(),
        signature: vec![0x30, 0x03, 0x02, 0x01, 0x01],
    }
}

#[test]
fn shared_packer_vector_parses_and_repacks_byte_exactly() {
    assert_eq!(
        hex(&Sha256::digest(CANONICAL)),
        "5275947ac85cf6b867c7784fdbe39f310f599071975f72d44a8bcc1e6f812684"
    );
    let csr = TcgCsrIdevId::from_bytes(CANONICAL).unwrap();
    assert_eq!(csr, expected(&[0; 15]));
    assert_eq!(csr.to_bytes().unwrap(), CANONICAL);

    let content = TcgCsrIdevId::signed_content(CANONICAL).unwrap();
    assert_eq!(content.len(), 112);
    assert_eq!(
        csr.content_digest().unwrap(),
        Sha256::digest(&content[12..]).as_slice()
    );
}

#[test]
fn non_zero_pad_vector_keeps_its_pad_bytes() {
    assert_eq!(
        hex(&Sha256::digest(ASCII_PAD)),
        "368a2df8f7f64633a124315d20003dbec2240056e7c99632b74b5b90e07aa0a7"
    );
    let csr = TcgCsrIdevId::from_bytes(ASCII_PAD).unwrap();
    assert_eq!(csr, expected(b"123456789abcdef"));
    assert_eq!(csr.to_bytes().unwrap(), ASCII_PAD);
}

#[test]
fn unpadded_and_old_version_vectors_are_rejected() {
    for (name, wire) in [
        ("xkms-off", NO_PAD),
        ("old-off", OLD_NO_PAD),
        ("old-pad", OLD_PAD),
    ] {
        assert!(TcgCsrIdevId::from_bytes(wire).is_err(), "{name}");
    }
    assert!(TcgCsrIdevId::signed_content(OLD_PAD).is_err());
}
